/*
 * Np05jHaptics.c — Dual X-Axis Linear Haptics Driver (Awinic AW86938 Left @ 0x5A + Right @ 0x5B)
 *                  + haptic_ram.bin SRAM Waveform Engine + 170 Hz F0 Calibration
 *                  + VHF SimpleHapticsController (Usage Page 0x0E) + 4D Stereo RTP Audio-to-Haptics
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 "Sun"/"Pakala") — ACPI\NUBI0503
 *
 * Phase 5 Production Parity Upgrades (v2.0):
 *   - Loads authentic NP05J haptic_ram.bin (1,779 B) from \SystemRoot\System32\drivers\haptic_ram.bin
 *     into AW86938 SRAM (RAMADDRH=0x40, RAMADDRL=0x41, RAMDATA=0x42) on both Left & Right LRAs!
 *   - Programs 170 Hz nominal LRA F0 trim (f0_pre = 1700 dHz) for crisp resonant clicks.
 *   - Registers VHF HID SimpleHapticsController (Usage Page 0x0E) so Windows 11 Touch Keyboard
 *     and OS UI haptics fire crisp hardware RAM/CONT waveforms automatically!
 *   - Adds IOCTL_NP05J_HAPTIC_PLAY_RAM (0x823) for indexed SRAM waveform playback (1..N)
 *     and IOCTL_NP05J_HAPTIC_PLAY_RTP (0x824) for low-latency stereo 4D WASAPI Audio-to-Haptics!
 *
 * v2.6 (WP-1B / WP-4, 2026-12-14):
 *   - RSTN pulse GPIO182 (L) / GPIO178 (R): LOW >= 3 ms -> HIGH -> 8 ms settle before chip-ID probe.
 *   - Trim provenance: pre-reset UEFI capture -> Device Parameters persistence -> post-reset readback
 *     -> none (see "WP-1B" block above HapEvtPrepareHardware for the rationale).
 *   - D0Entry re-checks chip ID + trim after D3/S0ix and pulses/re-inits only the chip that lost state.
 *   - Optional GpioInt (edge) for INTN GPIO171/177; polling-free fallback when absent (current DSDT).
 *   - Optional BOS1921 @0x44 on hub I2C8, probed only if HAP0._CRS provides 0x009A0000; never fatal.
 * v2.7 (Wave 2 SPB Cutover, 2026-12-14):
 *   - SPB-first transport via Windows Resource Hub on \_SB.I2C4 (0x00990000):
 *       CmResourceTypeConnection #0 (SERIAL/I2C) -> SpbTarget[0] -> 0x5A (Left AW86938)
 *       CmResourceTypeConnection #1 (SERIAL/I2C) -> SpbTarget[1] -> 0x5B (Right AW86938)
 *     When >= 1 SPB connection resource is present, NEVER maps raw 0x00990000 or calls GeniI2cInit!
 *   - Legacy raw GENI SE4 (0x00990000) fallback preserved ONLY when zero SPB resources exist (old DSDTs).
 */

#include <ntddk.h>
#include <wdf.h>
#include <vhf.h>
#include <spb.h>
#define RESHUB_USE_HELPER_ROUTINES
#include <reshub.h>
#include "../Common/Np05jHwBus.h"

#define HAP_SPB_MAX                 2U
#define AW86938_ADDR_LEFT           0x5AU
#define AW86938_ADDR_RIGHT          0x5BU

#define AW86938_REG_SRST            0x00U
#define AW86938_REG_SYSINT          0x02U /* read-to-clear interrupt status (aw8693x SYSINT) */
#define AW86938_REG_SYSINTM         0x03U /* interrupt mask (0=enabled, 1=masked) */
#define AW86938_REG_PLAYCFG1        0x06U /* bit5=BST_MODE, bits[4:0]=BST_VOUT (5..25) */
#define AW86938_REG_PLAYCFG2        0x07U /* GAIN */
#define AW86938_REG_PLAYCFG3        0x08U /* bits[1:0]: 0=RAM, 1=RTP, 2=CONT, 3=STOP; bit2=BRK_EN */
#define AW86938_REG_PLAYCFG4        0x09U /* 0x01=GO */
#define AW86938_REG_WAVCFG1         0x0AU /* Waveform slot 1 index */
#define AW86938_REG_WAVCFG9         0x12U /* Loop count bits[7:4] */
#define AW86938_REG_CONTCFG1        0x18U /* bit7=SMART_LOOP, bit5=EN_F0_DET, bits[3:0]=F0_DET_TIME */
#define AW86938_REG_CONTCFG1_PER    0x19U /* F0 period high/base (240000 / f0_pre) */
#define AW86938_REG_CONTCFG2_PER    0x1AU /* F0 tracking window period */
#define AW86938_REG_CONTCFG3_BRK    0x1CU /* bits[3:0]=cont_brk_gain */
#define AW86938_REG_CONTCFG6        0x1DU /* bit7=TRACK_EN, bits[6:0]=cont_drv1_lvl */
#define AW86938_REG_CONTCFG2        0x1EU /* cont_drv2_lvl */
#define AW86938_REG_CONTCFG3        0x1FU /* drv1_time */
#define AW86938_REG_CONTCFG4        0x20U /* drv2_time */
#define AW86938_REG_CONTCFG5_BRKT   0x21U /* cont_brk_time */
#define AW86938_REG_CONTCFG11       0x22U /* cont_track_margin (NP05J DTBO: 0x0F) */
#define AW86938_REG_CONTRD16        0x27U /* F0 detect BE16 MSB (0x27..0x28) */
#define AW86938_REG_RTPCFG1         0x2DU /* base_addr[12:8] bits[4:0] (haptic_86938.ko 0x1128) */
#define AW86938_REG_RTPCFG2         0x2EU /* base_addr[7:0] */
#define AW86938_REG_RTPCFG3         0x2FU /* FIFO AE/AF MSB nibbles */
#define AW86938_REG_RTPCFG4         0x30U /* FIFO AE LSB */
#define AW86938_REG_RTPCFG5         0x31U /* FIFO AF LSB */
#define AW86938_REG_RTPDATA         0x32U /* RTP FIFO data register */
#define AW86938_REG_GLB_STATE       0x3FU /* 0x00=STANDBY */
#define AW86938_REG_RAMADDRH        0x40U
#define AW86938_REG_RAMADDRL        0x41U
#define AW86938_REG_RAMDATA         0x42U
#define AW86938_REG_SYSCTRL1        0x43U
#define AW86938_REG_SYSCTRL3        0x45U /* bit2=RAMINIT, bit5=STANDBY_TOGGLE (haptic_86938.ko) */
#define AW86938_REG_SYSCTRL4        0x46U /* bits[6:5]=WAVDAT_12K(2), bit3=INT_MODE(1=POSEDGE), bit0=gain_bypass */
#define AW86938_REG_CHIPADDR        0x47U /* I2C addr echo */
#define AW86938_REG_ANACFG10        0x48U /* bit7=0 */
#define AW86938_REG_PRCTMODE        0x4AU /* HW overdrive protect: PREN(0x80)|PRTIME(0x3F)=0xBF */
#define AW86938_REG_PRLVL           0x4BU /* PRLVL=0x32 (50) */
#define AW86938_REG_DETCFG2         0x4CU /* bit6=CONT_EN / VBAT_MODE */
#define AW86938_REG_DETCFG1         0x4DU /* bits[6:4]=VBAT_REF(4), bits[1:0]=ADC_GO */
#define AW86938_REG_DETCFG3         0x4EU /* bit5=OFFSET_CALI, bits[6:3]=d2s_gain */
#define AW86938_REG_VBATDATAH       0x4FU /* 10-bit VBAT ADC (0x4F..0x50) */
#define AW86938_REG_UVLOCFG         0x56U /* bits[1:0]=UVLO_VOL (NP05J: 0x00) */
#define AW86938_REG_TRIMCFG5        0x5DU /* bits[6:0]=7-bit signed TRIM_LRA (haptic_86938.ko 0x3754) */
#define AW86938_REG_TMCFG           0x5EU /* 0x7D=unlock analog/trim bank, 0x00=lock (0x2f14) */
#define AW86938_REG_CHIPID_QUAL     0x64U
#define AW86938_TMCFG_UNLOCK        0x7DU
#define AW86938_TMCFG_LOCK          0x00U
#define AW86938_TRIM_LRA_MASK       0x7FU
#define AW86938_TRIM_LRA_BOUNDARY   64L   /* aw_i2c_probe 0x561c */
#define AW86938_F0_NOMINAL_DHZ      1700U /* dtbo35_np05j_board.dts: f0_pre = 0x6a4 (1700) */
#define AW86938_VBAT_NOMINAL_MV     4500U /* haptic_86938.ko vibrator_work_routine 0x7358 */
#define AW86938_GAIN_COMP_MAX       0x80U /* v3.8: 0x80 = 100% nominal ceiling (no >1.0x overdrive) */
#define AW86938_SOFT_STRENGTH_DEF   60U   /* v3.8: default 60% soft linear amplitude (10..100%) */
#define AW86938_SOFT_BST_VOL_DEF    0x0AU /* v3.8: gentle boost rail (5..15; DTBO max 0x0F) */
#define AW86938_SOFT_CLICK_WAVE_DEF 4U    /* v3.8: haptic_ram.bin Wave #4 (11.8ms peak 34/127 soft tick) */
#define AW86938_SOFT_CONT_MAX_DEF   0x22U /* v3.8: ~0.75 Vrms soft CONT cap (rated 1.0 Vrms = 0x2D) */
#define AW86938_RATED_CONT_MAX      0x2DU /* dtbo35: cont_lra_vrms=1000mV -> 45 (0x2D) hard ceiling */

#define TLMM_CFG_OFF                0x00U
#define TLMM_IN_OUT_OFF             0x04U
#define TLMM_CFG_OUT_6MA_PU         0x00000283U

/*
 * WP-1B reset timing — matches stock I2CHapticDxe (TLMM GPIO182 / GPIO178):
 *   RST LOW >= 3 ms  ->  RST HIGH  ->  8 ms settle before the first I2C access.
 */
#define HAP_RST_LOW_MS              3U
#define HAP_RST_SETTLE_MS           8U
#define HAP_RST_LEFT                0x01U
#define HAP_RST_RIGHT               0x02U

/* Trim provenance (reported via IOCTL_NP05J_HAPTIC_STATUS_EX + KdPrint) */
#define HAP_TRIM_SRC_NONE           0U   /* chip default (0) — uncalibrated */
#define HAP_TRIM_SRC_UEFI           1U   /* captured from UEFI-programmed TRIMCFG5 before reset */
#define HAP_TRIM_SRC_REGISTRY       2U   /* persisted from an earlier stock-UEFI boot (Device Parameters) */
#define HAP_TRIM_SRC_POSTRESET      3U   /* non-zero TRIMCFG5 read back after hardware reset (OTP-loaded) */
#define HAP_TRIM_SRC_F0CAL          4U   /* live F0 detection calibration persisted to Device Parameters */

/*
 * Optional Boreas BOS1921 piezo driver (DTBO[35] fragment@92: qupv3_hub_i2c8 @ 0x009A0000, addr 0x44,
 * pwren/reset = TLMM GPIO60, irq = TLMM GPIO57). Board population is UNVERIFIED, so the probe only runs
 * when the DSDT explicitly hands the I2C hub SE8 window to HAP0 (_CRS Memory32Fixed 0x009A0000) — no
 * MMIO outside _CRS is touched for it. Detection = read-only ACK of a 2-byte read (BOS19xx registers
 * are read indirectly via COMM.RDADDR; a bare read returns the default-selected register). Absence is
 * never fatal.
 */
#define BOS1921_I2C_HUB8_PA         0x009A0000ULL
#define BOS1921_PWREN_TLMM_PA       0x0F13C000ULL /* TLMM GPIO60 (only used if present in _CRS) */
#define BOS1921_ADDR                0x44U

#define HAP_MAX_IRQS                2U    /* [0] = GPIO171 (Left AW86938 INTN), [1] = GPIO177 (Right) */

/* User-mode IOCTLs on \\.\Np05jHaptics */
#define NP05J_HAPTICS_SYMLINK       L"\\DosDevices\\Np05jHaptics"
#define IOCTL_NP05J_HAPTIC_PLAY     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_HAPTIC_STOP     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x821, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_HAPTIC_STATUS   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x822, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_HAPTIC_PLAY_RAM CTL_CODE(FILE_DEVICE_UNKNOWN, 0x823, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_HAPTIC_PLAY_RTP CTL_CODE(FILE_DEVICE_UNKNOWN, 0x824, METHOD_BUFFERED, FILE_ANY_ACCESS)
/* v2.6: extended status (trim provenance, reset/IRQ telemetry, BOS1921). Legacy STATUS layout unchanged. */
#define IOCTL_NP05J_HAPTIC_STATUS_EX   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x825, METHOD_BUFFERED, FILE_ANY_ACCESS)
/* v3.8: soft linear LRA tuning (StrengthPct 10..100, BstVol 5..15, ClickWaveId 1..6, MaxContDrv2 10..45) */
#define IOCTL_NP05J_HAPTIC_SET_TUNING  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x826, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_HAPTIC_GET_TUNING  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x827, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _NP05J_HAPTIC_TUNING {
    ULONG  StrengthPct;  /* 10..100 (default 60) */
    ULONG  BstVol;       /* 5..15   (default 10 = 0x0A) */
    ULONG  ClickWaveId;  /* 1..6    (default 4 = silky 11.8ms soft tick) */
    ULONG  MaxContDrv2;  /* 10..45  (default 34 = 0x22, rated ceiling 45 = 0x2D) */
} NP05J_HAPTIC_TUNING;

#define HAPTIC_TARGET_LEFT          1U
#define HAPTIC_TARGET_RIGHT         2U
#define HAPTIC_TARGET_BOTH          3U

typedef struct _NP05J_HAPTIC_PLAY_REQ {
    ULONG  TargetMask;   /* 1=Left, 2=Right, 3=Both */
    ULONG  DurationMs;   /* 15..2000 ms */
    ULONG  Intensity;    /* 1..255 */
    ULONG  Waveform;     /* 0=CrispClick, 1=Rumble, 2=DoubleClick */
} NP05J_HAPTIC_PLAY_REQ;

typedef struct _NP05J_HAPTIC_RAM_REQ {
    ULONG  TargetMask;   /* 1=Left, 2=Right, 3=Both */
    ULONG  WaveformId;   /* 1..127 index in haptic_ram.bin */
    ULONG  Gain;         /* 0x10..0xFF (0x80 = 100% nominal) */
    ULONG  LoopCount;    /* 0 = once, 1..14 = repeat */
} NP05J_HAPTIC_RAM_REQ;

typedef struct _NP05J_HAPTIC_RTP_REQ {
    UCHAR  LeftLevel;    /* 0..255 stereo left 4D amplitude */
    UCHAR  RightLevel;   /* 0..255 stereo right 4D amplitude */
    USHORT DurationMs;   /* 10..200 ms envelope pulse */
} NP05J_HAPTIC_RTP_REQ;

typedef struct _NP05J_HAPTIC_STATUS {
    ULONG  LeftDetected;
    ULONG  RightDetected;
    UCHAR  LeftQualByte;
    UCHAR  RightQualByte;
    UCHAR  ActiveMask;
    UCHAR  RamLoaded;
    ULONG  RamBytes;
    ULONG  F0TargetDhz;  /* 1700 = 170.0 Hz */
    ULONG  VhfHapticsActive;
} NP05J_HAPTIC_STATUS;

/* v2.6 IOCTL_NP05J_HAPTIC_STATUS_EX output (Base is byte-identical to the legacy STATUS reply) */
typedef struct _NP05J_HAPTIC_STATUS_EX {
    NP05J_HAPTIC_STATUS Base;
    ULONG  Version;          /* 0x0206 */
    UCHAR  LeftTrimLra;
    UCHAR  RightTrimLra;
    UCHAR  LeftTrimSrc;      /* HAP_TRIM_SRC_* */
    UCHAR  RightTrimSrc;
    ULONG  ResetPulseCount;  /* TLMM GPIO182/178 reset pulses issued */
    ULONG  D0ReinitCount;    /* D0Entry detected chip reset/loss and re-initialised */
    ULONG  IrqConnected;     /* number of GpioInt (secondary) interrupts connected; 0 = polling only */
    ULONG  IrqHits;
    UCHAR  LastSysIntL;
    UCHAR  LastSysIntR;
    UCHAR  Bos1921Present;
    UCHAR  Bos1921Probed;
    ULONG  Bos1921Raw;
} NP05J_HAPTIC_STATUS_EX;

/* Minimal Windows 11 SimpleHapticsController HID Descriptor (Usage Page 0x0E) */
static const UCHAR gHapticsHidDescriptor[] = {
    0x05, 0x0E,                   /* Usage Page (Haptics) */
    0x09, 0x01,                   /* Usage (Simple Haptic Controller) */
    0xA1, 0x01,                   /* Collection (Application) */
    0x85, 0x01,                   /*   Report ID (1): ManualTrigger Output Report */
    0x09, 0x21,                   /*   Usage (Manual Trigger) */
    0xA1, 0x02,                   /*   Collection (Logical) */
    0x09, 0x22,                   /*     Usage (Manual Trigger Repeat Count) */
    0x15, 0x00, 0x25, 0x0A,
    0x75, 0x08, 0x95, 0x01, 0x91, 0x02, /* Output (Data,Var,Abs) */
    0x09, 0x23,                   /*     Usage (Manual Trigger Intensity) */
    0x15, 0x00, 0x25, 0x64,
    0x75, 0x08, 0x95, 0x01, 0x91, 0x02,
    0x0A, 0x03, 0x10,             /*     Usage (Waveform Click 0x1003) */
    0x15, 0x00, 0x26, 0xFF, 0x00,
    0x75, 0x10, 0x95, 0x01, 0x91, 0x02,
    0xC0,                         /*   End Collection */
    0xC0                          /* End Collection */
};

typedef struct _HAPTIC_CTX {
    WDFIOTARGET   SpbTarget[HAP_SPB_MAX];  /* [0]=0x5A Left, [1]=0x5B Right (SPB on \_SB.I2C4) */
    LARGE_INTEGER I2cConnId[HAP_SPB_MAX];
    ULONG         I2cConnCount;
    BOOLEAN       UseSpb;                  /* TRUE when >= 1 SPB resource exists -> raw 0x00990000 forbidden */
    PVOID         I2cBase;                 /* Legacy raw GENI SE4 fallback ONLY when UseSpb == FALSE */
    SIZE_T        I2cLen;
    PVOID         LeftRstBase;
    SIZE_T        LeftRstLen;
    PVOID         RightRstBase;
    SIZE_T        RightRstLen;
    VHFHANDLE     VhfHandle;
    BOOLEAN       VhfStarted;
    WDFTIMER      StopTimer;
    WDFWORKITEM   StopWorkItem;
    WDFWORKITEM   PlayWorkItem;
    WDFTIMER      VbatTimer;
    WDFWORKITEM   VbatWorkItem;
    KEVENT        VbatIdleEvent;
    KEVENT        PlayIdleEvent;
    KEVENT        StopIdleEvent;
    volatile LONG VbatActive;
    volatile LONG PlayActive;
    volatile LONG StopActive;
    WDFSPINLOCK   Lock;
    WDFWAITLOCK   I2cLock;
    BOOLEAN       LeftReady;
    BOOLEAN       RightReady;
    BOOLEAN       RamLoaded;
    PUCHAR        RamBlob;
    ULONG         RamBytes;
    volatile LONG InD3;
    volatile LONG PlaySeq;
    volatile LONG StopExpectedSeq;
    UCHAR         LeftQual;
    UCHAR         RightQual;
    UCHAR         LeftTrimLra;
    UCHAR         RightTrimLra;
    BOOLEAN       LeftTrimValid;
    BOOLEAN       RightTrimValid;
    ULONG         CachedVbatMv;
    ULONG64       VbatSampleTicks;
    ULONG         MeasuredF0L;
    ULONG         MeasuredF0R;
    UCHAR         ActiveMask;
    ULONG         PendingMode;     /* 0=CONT, 1=RAM, 2=RTP_STEREO */
    NP05J_HAPTIC_PLAY_REQ PendingPlay;
    NP05J_HAPTIC_RAM_REQ  PendingRam;
    NP05J_HAPTIC_RTP_REQ  PendingRtp;
    /* v2.6 — WP-1B reset/trim provenance + WP-4 optional interrupts + optional BOS1921 */
    BOOLEAN       LeftSeen;        /* chip ACKed at PrepareHardware (eligible for D0 re-init) */
    BOOLEAN       RightSeen;
    UCHAR         LeftTrimSrc;     /* HAP_TRIM_SRC_* */
    UCHAR         RightTrimSrc;
    ULONG         ResetPulseCount;
    ULONG         D0ReinitCount;
    WDFINTERRUPT  Irq[HAP_MAX_IRQS];
    UCHAR         IrqChip[HAP_MAX_IRQS]; /* HAP_RST_LEFT / HAP_RST_RIGHT */
    ULONG         IrqConnected;
    volatile LONG IrqHits;
    UCHAR         LastSysIntL;
    UCHAR         LastSysIntR;
    PVOID         Bos1921Base;     /* only when DSDT gives Memory32Fixed 0x009A0000 */
    SIZE_T        Bos1921Len;
    PVOID         Bos1921PwrBase;  /* only when DSDT gives Memory32Fixed 0x0F13C000 */
    SIZE_T        Bos1921PwrLen;
    BOOLEAN       Bos1921Probed;
    BOOLEAN       Bos1921Present;
    USHORT        Bos1921Raw;
    /* v3.8: soft linear LRA tuning (zero end-stop clack) */
    ULONG         StrengthPct;
    ULONG         BstVol;
    ULONG         ClickWaveId;
    ULONG         MaxContDrv2;
} HAPTIC_CTX, *PHAPTIC_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(HAPTIC_CTX, GetHapticCtx)

static const UCHAR gHapSpbAddrByIndex[HAP_SPB_MAX] = { AW86938_ADDR_LEFT, AW86938_ADDR_RIGHT };

static VOID HapDelayMs(_In_ ULONG Ms) {
    LARGE_INTEGER itv; itv.QuadPart = -((LONGLONG)Ms * 10000LL);
    KeDelayExecutionThread(KernelMode, FALSE, &itv);
}

static __inline BOOLEAN HapBusReady(_In_ PHAPTIC_CTX Ctx) {
    if (Ctx->UseSpb) {
        return (Ctx->SpbTarget[0] != NULL || Ctx->SpbTarget[1] != NULL) ? TRUE : FALSE;
    }
    return (Ctx->I2cBase != NULL) ? TRUE : FALSE;
}

static WDFIOTARGET HapSpbTargetForAddr(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr) {
    for (ULONG i = 0; i < Ctx->I2cConnCount && i < HAP_SPB_MAX; i++) {
        if (gHapSpbAddrByIndex[i] == Addr) return Ctx->SpbTarget[i];
    }
    return NULL;
}

static NTSTATUS HapI2cWriteEx(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _In_reads_(Len) const UCHAR *Buf, _In_ ULONG Len) {
    if (Ctx->UseSpb) {
        WDFIOTARGET tgt = HapSpbTargetForAddr(Ctx, Addr);
        if (tgt == NULL) return STATUS_NO_SUCH_DEVICE;
        WDF_MEMORY_DESCRIPTOR inDesc;
        WDF_REQUEST_SEND_OPTIONS opts;
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, (PVOID)Buf, Len);
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(250));
        return WdfIoTargetSendWriteSynchronously(tgt, NULL, &inDesc, NULL, &opts, NULL);
    }
    if (Ctx->I2cBase == NULL) return STATUS_DEVICE_NOT_READY;
    return GeniI2cWriteEx(Ctx->I2cBase, Addr, Buf, Len, FALSE);
}

static NTSTATUS HapI2cWriteReg8(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _In_ UCHAR Reg, _In_ UCHAR Val) {
    UCHAR tx[2] = { Reg, Val };
    return HapI2cWriteEx(Ctx, Addr, tx, 2U);
}

static NTSTATUS HapI2cReadReg8(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _In_ UCHAR Reg, _Out_ PUCHAR ValOut) {
    *ValOut = 0xFF;
    if (Ctx->UseSpb) {
        WDFIOTARGET tgt = HapSpbTargetForAddr(Ctx, Addr);
        if (tgt == NULL) return STATUS_NO_SUCH_DEVICE;
        UCHAR rx = 0xFF;
        SPB_TRANSFER_LIST_AND_ENTRIES(2) seq;
        WDF_MEMORY_DESCRIPTOR inDesc;
        WDF_REQUEST_SEND_OPTIONS opts;
        SPB_TRANSFER_LIST_INIT(&(seq.List), 2);
        seq.List.Transfers[0] = SPB_TRANSFER_LIST_ENTRY_INIT_SIMPLE(SpbTransferDirectionToDevice, 0, &Reg, 1);
        seq.List.Transfers[1] = SPB_TRANSFER_LIST_ENTRY_INIT_SIMPLE(SpbTransferDirectionFromDevice, 0, &rx, 1);
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, &seq, sizeof(seq));
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(250));
        NTSTATUS st = WdfIoTargetSendIoctlSynchronously(
            tgt, NULL, IOCTL_SPB_EXECUTE_SEQUENCE, &inDesc, NULL, &opts, NULL);
        if (NT_SUCCESS(st)) *ValOut = rx;
        return st;
    }
    if (Ctx->I2cBase == NULL) return STATUS_DEVICE_NOT_READY;
    return GeniI2cReadReg8(Ctx->I2cBase, Addr, Reg, ValOut);
}

static NTSTATUS HapI2cWriteBits8(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _In_ UCHAR Reg, _In_ UCHAR AndMask, _In_ UCHAR OrVal) {
    UCHAR cur = 0;
    NTSTATUS st = HapI2cReadReg8(Ctx, Addr, Reg, &cur);
    if (!NT_SUCCESS(st)) return st;
    return HapI2cWriteReg8(Ctx, Addr, Reg, (UCHAR)((cur & AndMask) | OrVal));
}

/* Exact haptic_86938.ko aw8693x_ram_init (0x19a8): REG 0x45 bit 2 (0x04) + 600 us settle */
static VOID Aw86938RamInit(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _In_ BOOLEAN Enable) {
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_SYSCTRL3, (UCHAR)~0x04U, Enable ? 0x04U : 0x00U);
    if (Enable) {
        HapDelayMs(1);
    }
}

static VOID Aw86938WakeOne(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr) {
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_SYSCTRL3, (UCHAR)~0x20U, 0x00U);
}

/* Exact haptic_86938.ko aw8693x_set_bst_vol: REG 0x06[4:0] clamped to [5, 25] (NP05J default 0x0F) */
static VOID Aw86938SetBstVol(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _In_ UCHAR Vol) {
    if (Vol < 5U)  Vol = 5U;
    if (Vol > 25U) Vol = 25U;
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_PLAYCFG1, (UCHAR)~0x1FU, Vol & 0x1FU);
}

/* Exact haptic_86938.ko aw8693x_play_mode (0x1dd8): 0=STANDBY, 1=RAM, 2=RTP, 3=CONT */
static VOID Aw86938PlayMode(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _In_ ULONG Mode) {
    if (Mode == 1U) { /* RAM */
        (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_PLAYCFG3, (UCHAR)~0x03U, 0x00U);
        (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_PLAYCFG3, (UCHAR)~0x04U, 0x00U);
        (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_PLAYCFG1, (UCHAR)~0x20U, 0x20U);
        (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_DETCFG2,  (UCHAR)~0x40U, 0x00U);
    } else if (Mode == 2U) { /* RTP */
        (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_PLAYCFG3, (UCHAR)~0x03U, 0x01U);
        (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_PLAYCFG3, (UCHAR)~0x04U, 0x04U);
        (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_PLAYCFG1, (UCHAR)~0x20U, 0x20U);
        (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_DETCFG2,  (UCHAR)~0x40U, 0x00U);
    } else if (Mode == 3U) { /* CONT */
        (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_PLAYCFG3, (UCHAR)~0x03U, 0x02U);
        (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_PLAYCFG3, (UCHAR)~0x04U, 0x04U);
        (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_PLAYCFG1, (UCHAR)~0x20U, 0x00U);
        (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_DETCFG2,  (UCHAR)~0x40U, 0x40U);
    } else { /* STANDBY */
        (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_SYSCTRL3, (UCHAR)~0x20U, 0x20U);
        (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_SYSCTRL3, (UCHAR)~0x20U, 0x00U);
    }
}

/* Exact haptic_86938.ko aw8693x_stop (0x334): ram_init(1) -> STOP(3)+GO(1) -> ram_init(0) -> poll 0x3F==0.
 * Break immediately on SPB/I2C error so S5/D3Final teardown can NEVER hang for 23s when I2C4 powers off! */
static VOID Aw86938StopOne(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr) {
    UCHAR glbState = 0xFFU;
    NTSTATUS st;
    Aw86938RamInit(Ctx, Addr, TRUE);
    if (!NT_SUCCESS(HapI2cWriteBits8(Ctx, Addr, AW86938_REG_PLAYCFG3, (UCHAR)~0x03U, 0x03U))) return;
    if (!NT_SUCCESS(HapI2cWriteReg8(Ctx,  Addr, AW86938_REG_PLAYCFG4, 0x01U))) return;
    Aw86938RamInit(Ctx, Addr, FALSE);
    for (ULONG i = 0; i < 40U; i++) {
        st = HapI2cReadReg8(Ctx, Addr, AW86938_REG_GLB_STATE, &glbState);
        if (!NT_SUCCESS(st)) {
            return;
        }
        if ((glbState & 0x0FU) == 0x00U) {
            return;
        }
        HapDelayMs(2);
    }
    Aw86938PlayMode(Ctx, Addr, 0U);
}

/* Exact haptic_86938.ko aw8693x_misc_para_init (0x2d2c) + DTBO NP05J tuning */
static VOID Aw86938MiscParaInit(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr) {
    UCHAR drv2Lvl = (UCHAR)((1809U * 1000U) / 40000U); /* 45 = 0x2D */
    if (drv2Lvl > 0x7FU) drv2Lvl = 0x7FU;

    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_CHIPADDR, Addr);
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_SYSCTRL4, (UCHAR)~0x79U, 0x49U); /* WAVDAT_12K | INT_MODE=POSEDGE | gain_bypass=1 */
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_CONTCFG1, (UCHAR)~0x80U, 0x00U); /* SMART_LOOP=0 (0x18[7]) */
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_CONTCFG3_BRK, (UCHAR)~0x0FU, 0x08U); /* cont_brk_gain=8 */
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_CONTCFG5_BRKT, 0x08U); /* cont_brk_time=8 */
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_CONTCFG11, 0x0FU);     /* cont_track_margin=0x0F */
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_ANACFG10, (UCHAR)~0x80U, 0x00U);

    /* Hardware overdrive & thermal protection */
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_PRCTMODE, 0xBFU); /* PREN=1 | PRTIME=0x3F */
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_PRLVL,    0x32U); /* PRLVL=50 */
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_DETCFG1, (UCHAR)~0x70U, 0x40U); /* VBAT_REF=4 */

    /* Analog / UVLO trim bank unlocked with 0x5E = 0x7D -> locked with 0x00 */
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_TMCFG, AW86938_TMCFG_UNLOCK);
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_UVLOCFG, (UCHAR)~0x03U, 0x00U); /* uvlo_vol=0 */
    (VOID)HapI2cWriteReg8(Ctx, Addr, 0x6FU, 0x1CU);
    (VOID)HapI2cWriteReg8(Ctx, Addr, 0x70U, 0x0EU);
    (VOID)HapI2cWriteReg8(Ctx, Addr, 0x72U, 0x03U);
    (VOID)HapI2cWriteReg8(Ctx, Addr, 0x77U, 0x80U);
    (VOID)HapI2cWriteReg8(Ctx, Addr, 0x7DU, 0x41U);
    (VOID)HapI2cWriteReg8(Ctx, Addr, 0x6BU, 0x25U);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_TMCFG, AW86938_TMCFG_LOCK);

    /* Preset soft resonant 170 Hz CONT parameters (0x19 = 240000/1700 = 0x8D, 0x1A = 0x6E).
     * v3.8: Keep drv1_lvl aligned with rated drv2Lvl (never 0x7F max slam!) and gentle 2-cycle attack. */
    UCHAR softBst = (UCHAR)((Ctx->BstVol >= 5U && Ctx->BstVol <= 15U) ? Ctx->BstVol : AW86938_SOFT_BST_VOL_DEF);
    UCHAR softDrv = (UCHAR)((Ctx->MaxContDrv2 >= 10U && Ctx->MaxContDrv2 <= AW86938_RATED_CONT_MAX)
        ? Ctx->MaxContDrv2 : drv2Lvl);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_CONTCFG6, (UCHAR)(0x80U | (softDrv & 0x7FU))); /* TRACK_EN=1 | soft DRV1 */
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_CONTCFG2, softDrv);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_CONTCFG3, 0x02U);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_CONTCFG4, 0x14U);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_CONTCFG1_PER, (UCHAR)(240000U / AW86938_F0_NOMINAL_DHZ));
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_CONTCFG2_PER, 0x6EU);
    Aw86938SetBstVol(Ctx, Addr, softBst);
    {
        UCHAR sysInt = 0U;
        (VOID)HapI2cReadReg8(Ctx, Addr, AW86938_REG_SYSINT, &sysInt);
        (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_SYSINTM, (UCHAR)~0x7CU, 0x20U);
    }
}

/* Exact haptic_86938.ko aw8693x_offset_cali (0x1718): BEMF ADC offset zeroing (d2s_gain=4) */
static VOID Aw86938OffsetCali(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr) {
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_DETCFG3, (UCHAR)~0x07U, 0x04U);
    Aw86938RamInit(Ctx, Addr, TRUE);
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_DETCFG3, (UCHAR)~0x78U, 0x20U);
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_DETCFG1, (UCHAR)~0x03U, 0x01U);
    HapDelayMs(3);
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_DETCFG1, (UCHAR)~0x03U, 0x00U);
    Aw86938RamInit(Ctx, Addr, FALSE);
}

/* Exact haptic_86938.ko aw8693x_get_vbat (0x13a8): 10-bit ADC 0x4F..0x50 -> mV clamped [3000, 4500] */
static ULONG Aw86938GetVbatMv(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr) {
    UCHAR hi = 0, lo = 0;
    ULONG raw10, vbat;
    Aw86938StopOne(Ctx, Addr);
    Aw86938RamInit(Ctx, Addr, TRUE);
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_DETCFG3, (UCHAR)~0x78U, 0x00U);
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_DETCFG1, (UCHAR)~0x03U, 0x01U);
    HapDelayMs(3);
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_DETCFG1, (UCHAR)~0x03U, 0x00U);
    if (NT_SUCCESS(HapI2cReadReg8(Ctx, Addr, AW86938_REG_VBATDATAH, &hi)) &&
        NT_SUCCESS(HapI2cReadReg8(Ctx, Addr, AW86938_REG_VBATDATAH + 1U, &lo))) {
        raw10 = (((ULONG)hi & 0x03U) << 8) | (ULONG)lo;
        vbat = (raw10 * 6100U) / 1023U;
    } else {
        vbat = AW86938_VBAT_NOMINAL_MV;
    }
    Aw86938RamInit(Ctx, Addr, FALSE);
    if (vbat < 3000U) vbat = 3000U;
    if (vbat > 4500U) vbat = 4500U;
    return vbat;
}

/* Exact haptic_86938.ko vibrator_work_routine (0x75ac): scale gain * 4500 / vbat_mv capped at 0xC0 */
static UCHAR Aw86938CalcVbatCompGain(_In_ UCHAR Gain, _In_ ULONG VbatMv) {
    if (VbatMv < 3000U || VbatMv >= AW86938_VBAT_NOMINAL_MV) {
        return Gain;
    }
    ULONG scaled = ((ULONG)Gain * AW86938_VBAT_NOMINAL_MV) / VbatMv;
    if (scaled > AW86938_GAIN_COMP_MAX) scaled = AW86938_GAIN_COMP_MAX;
    return (UCHAR)scaled;
}

/* Pure haptic_86938.ko cali_store (0x9580..0x9740) trim calculator for F0 within 1700 +/- 15% */
static BOOLEAN Aw86938ComputeF0TrimLra(_In_ ULONG MeasuredF0Dhz, _Out_ PUCHAR TrimRegOut) {
    ULONG minF0 = (AW86938_F0_NOMINAL_DHZ * 85U) / 100U;
    ULONG maxF0 = (AW86938_F0_NOMINAL_DHZ * 115U) / 100U;
    *TrimRegOut = 0U;
    if (MeasuredF0Dhz < minF0 || MeasuredF0Dhz > maxF0 || MeasuredF0Dhz == 0U) {
        return FALSE;
    }
    LONG step10 = (((LONG)MeasuredF0Dhz - (LONG)AW86938_F0_NOMINAL_DHZ) * 100000L) / (24L * (LONG)MeasuredF0Dhz);
    LONG q = (step10 >= 0L) ? ((step10 + 5L) / 10L) : (-((-step10 + 5L) / 10L));
    if (q <= -AW86938_TRIM_LRA_BOUNDARY || q >= AW86938_TRIM_LRA_BOUNDARY) {
        return FALSE;
    }
    LONG shifted = AW86938_TRIM_LRA_BOUNDARY + q;
    LONG regVal = (shifted >= AW86938_TRIM_LRA_BOUNDARY)
        ? (shifted - AW86938_TRIM_LRA_BOUNDARY)
        : (shifted + AW86938_TRIM_LRA_BOUNDARY);
    *TrimRegOut = (UCHAR)(regVal & AW86938_TRIM_LRA_MASK);
    return TRUE;
}

static VOID Aw86938PlayContOne(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _In_ UCHAR Intensity, _In_ ULONG VbatMv) {
    ULONG strength = (Ctx->StrengthPct >= 10U && Ctx->StrengthPct <= 100U) ? Ctx->StrengthPct : AW86938_SOFT_STRENGTH_DEF;
    ULONG maxDrv2  = (Ctx->MaxContDrv2 >= 10U && Ctx->MaxContDrv2 <= AW86938_RATED_CONT_MAX) ? Ctx->MaxContDrv2 : AW86938_SOFT_CONT_MAX_DEF;
    UCHAR bstVol   = (UCHAR)((Ctx->BstVol >= 5U && Ctx->BstVol <= 15U) ? Ctx->BstVol : AW86938_SOFT_BST_VOL_DEF);
    ULONG effInt   = ((ULONG)Intensity * strength) / 100U;
    if (effInt < 16U)  effInt = 16U;
    if (effInt > 255U) effInt = 255U;

    /* v3.8: Scale strictly within the LRA's rated 1.0 Vrms (0x2D) linear window (0x08..maxDrv2).
     * Never slam CONTCFG6=0xFF (2.8 Vrms overdrive kick) — match drv1 to drv2 for zero end-stop clack! */
    ULONG drv2Val = 0x08U + ((effInt * (maxDrv2 - 0x08U)) / 255U);
    if (drv2Val > maxDrv2) drv2Val = maxDrv2;
    UCHAR drv2 = (UCHAR)drv2Val;
    UCHAR drv1 = drv2;
    UCHAR nomGain = (UCHAR)((effInt * 0x80U) / 255U);
    if (nomGain < 0x10U) nomGain = 0x10U;
    UCHAR compGain = Aw86938CalcVbatCompGain(nomGain, VbatMv);

    Aw86938WakeOne(Ctx, Addr);
    Aw86938SetBstVol(Ctx, Addr, bstVol);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_PLAYCFG2, compGain);
    Aw86938PlayMode(Ctx, Addr, 3U); /* CONT mode */
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_CONTCFG6, (UCHAR)(0x80U | (drv1 & 0x7FU)));
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_CONTCFG2, drv2);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_CONTCFG3, 0x02U);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_CONTCFG4, 0xFFU);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_PLAYCFG4, 0x01U);
}

static VOID Aw86938PlayRamOne(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _In_ UCHAR WaveId, _In_ UCHAR Gain, _In_ UCHAR Loops, _In_ ULONG VbatMv) {
    ULONG strength = (Ctx->StrengthPct >= 10U && Ctx->StrengthPct <= 100U) ? Ctx->StrengthPct : AW86938_SOFT_STRENGTH_DEF;
    UCHAR bstVol   = (UCHAR)((Ctx->BstVol >= 5U && Ctx->BstVol <= 15U) ? Ctx->BstVol : AW86938_SOFT_BST_VOL_DEF);
    ULONG baseGain = (Gain == 0U) ? 0x80U : (ULONG)Gain;
    if (baseGain > 0x80U) baseGain = 0x80U; /* v3.8: 0x80 = 100% nominal; clamp caller >0x80 overdrive */
    ULONG scaledGain = (baseGain * strength) / 100U;
    if (scaledGain < 0x10U) scaledGain = 0x10U;
    if (scaledGain > 0x80U) scaledGain = 0x80U;
    UCHAR compGain = Aw86938CalcVbatCompGain((UCHAR)scaledGain, VbatMv);
    if (WaveId == 0U) WaveId = (UCHAR)((Ctx->ClickWaveId >= 1U && Ctx->ClickWaveId <= 6U) ? Ctx->ClickWaveId : AW86938_SOFT_CLICK_WAVE_DEF);
    Aw86938WakeOne(Ctx, Addr);
    Aw86938SetBstVol(Ctx, Addr, bstVol);
    Aw86938PlayMode(Ctx, Addr, 1U); /* RAM mode */
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_PLAYCFG2, compGain);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_WAVCFG1, WaveId & 0x7FU);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_WAVCFG9, (UCHAR)((Loops & 0x0FU) << 4));
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_PLAYCFG4, 0x01U); /* GO */
}

/* Upload haptic_ram.bin SRAM waveform image (haptic_86938.ko aw8693x_container_update 0xfe0) */
static BOOLEAN Aw86938UploadSram(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _In_reads_(Len) const UCHAR *Data, _In_ ULONG Len)
{
    if (Len < 16U || Len > 8192U) return FALSE;
    UCHAR baseHi = (UCHAR)(Data[2] & 0x1FU);
    UCHAR baseLo = Data[3];
    ULONG baseAddr = (((ULONG)baseHi) << 8) | (ULONG)baseLo;
    if (baseAddr == 0U) {
        baseAddr = 0x0800U;
        baseHi   = 0x08U;
        baseLo   = 0x00U;
    }
    ULONG ae = baseAddr >> 1;
    ULONG af = baseAddr - (baseAddr >> 2);
    UCHAR fifoCfg[3];
    fifoCfg[0] = (UCHAR)(((ae >> 8) << 4) | ((af >> 8) & 0x0FU));
    fifoCfg[1] = (UCHAR)(ae & 0xFFU);
    fifoCfg[2] = (UCHAR)(af & 0xFFU);

    Aw86938StopOne(Ctx, Addr);
    Aw86938RamInit(Ctx, Addr, TRUE);

    /* Verified REG 0x2F..0x31 FIFO thresholds + 0x2D/0x2E base_addr + 0x40/0x41 RAMADDR */
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_RTPCFG3, fifoCfg[0]);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_RTPCFG4, fifoCfg[1]);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_RTPCFG5, fifoCfg[2]);
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_RTPCFG1, (UCHAR)~0x1FU, baseHi & 0x1FU);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_RTPCFG2, baseLo);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_RAMADDRH, baseHi);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_RAMADDRL, baseLo);

    /* Burst-write SRAM bytes (skip 2-byte checksum header; 64B/transfer) */
    UCHAR burstBuf[65];
    burstBuf[0] = AW86938_REG_RAMDATA;
    for (ULONG i = 2U; i < Len; ) {
        ULONG chunk = Len - i;
        if (chunk > 64U) chunk = 64U;
        RtlCopyMemory(&burstBuf[1], &Data[i], chunk);
        if (!NT_SUCCESS(HapI2cWriteEx(Ctx, Addr, burstBuf, 1U + chunk))) {
            Aw86938RamInit(Ctx, Addr, FALSE);
            Aw86938StopOne(Ctx, Addr);
            return FALSE;
        }
        i += chunk;
    }

    /* Readback verify first min(64, Len - 2) SRAM bytes via RAMDATA 0x42 */
    ULONG verifyLen = Len - 2U;
    if (verifyLen > 64U) verifyLen = 64U;
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_RAMADDRH, baseHi);
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_RAMADDRL, baseLo);
    UCHAR verifyBuf[64];
    for (ULONG k = 0; k < verifyLen; k++) {
        verifyBuf[k] = 0U;
        if (!NT_SUCCESS(HapI2cReadReg8(Ctx, Addr, AW86938_REG_RAMDATA, &verifyBuf[k])) ||
            verifyBuf[k] != Data[2U + k]) {
            Aw86938RamInit(Ctx, Addr, FALSE);
            Aw86938StopOne(Ctx, Addr);
            return FALSE;
        }
    }

    Aw86938RamInit(Ctx, Addr, FALSE);
    Aw86938StopOne(Ctx, Addr);
    return TRUE;
}

static VOID UploadCachedRamLocked(_In_ PHAPTIC_CTX Ctx)
{
    if (!HapBusReady(Ctx) || Ctx->RamBlob == NULL || Ctx->RamBytes < 16U) return;
    BOOLEAN okL = Ctx->LeftReady  ? Aw86938UploadSram(Ctx, AW86938_ADDR_LEFT,  Ctx->RamBlob, Ctx->RamBytes) : FALSE;
    BOOLEAN okR = Ctx->RightReady ? Aw86938UploadSram(Ctx, AW86938_ADDR_RIGHT, Ctx->RamBlob, Ctx->RamBytes) : FALSE;
    if (okL || okR) {
        Ctx->RamLoaded = TRUE;
    }
}

static VOID LoadHapticRamBlob(_In_ PHAPTIC_CTX Ctx)
{
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE hFile = NULL;
    FILE_STANDARD_INFORMATION fsi;

    if (Ctx->RamBlob != NULL) {
        UploadCachedRamLocked(Ctx);
        return;
    }

    RtlInitUnicodeString(&path, L"\\SystemRoot\\System32\\drivers\\haptic_ram.bin");
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (!NT_SUCCESS(ZwCreateFile(&hFile, GENERIC_READ, &oa, &iosb, NULL,
            FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0))) {
        return;
    }

    if (NT_SUCCESS(ZwQueryInformationFile(hFile, &iosb, &fsi, sizeof(fsi), FileStandardInformation)) &&
        fsi.EndOfFile.QuadPart >= 16LL && fsi.EndOfFile.QuadPart <= 8192LL) {
        ULONG sz = (ULONG)fsi.EndOfFile.QuadPart;
        PUCHAR buf = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, sz, 'RPAH');
        if (buf != NULL) {
            if (NT_SUCCESS(ZwReadFile(hFile, NULL, NULL, NULL, &iosb, buf, sz, NULL, NULL)) &&
                iosb.Information == sz) {
                Ctx->RamBlob  = buf;
                Ctx->RamBytes = sz;
                UploadCachedRamLocked(Ctx);
            } else {
                ExFreePoolWithTag(buf, 'RPAH');
            }
        }
    }
    ZwClose(hFile);
}

static VOID HapVhfWriteReport(
    _In_ PVOID VhfClientContext,
    _In_ VHFOPERATIONHANDLE VhfOperationHandle,
    _In_opt_ PVOID VhfOperationContext,
    _In_ PHID_XFER_PACKET HidTransferPacket
    )
{
    PHAPTIC_CTX ctx = (PHAPTIC_CTX)VhfClientContext;
    NTSTATUS status = STATUS_SUCCESS;
    UNREFERENCED_PARAMETER(VhfOperationContext);

    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
        (VOID)VhfAsyncOperationComplete(VhfOperationHandle, STATUS_SUCCESS);
        return;
    }

    if (HidTransferPacket->reportId != 1U || HidTransferPacket->reportBufferLen < 4U) {
        status = STATUS_INVALID_PARAMETER;
    } else {
        UCHAR repeatCnt    = HidTransferPacket->reportBuffer[1];
        UCHAR intensityPct = HidTransferPacket->reportBuffer[2];
        USHORT waveform    = (HidTransferPacket->reportBufferLen >= 5U)
            ? (USHORT)(HidTransferPacket->reportBuffer[3] | ((USHORT)HidTransferPacket->reportBuffer[4] << 8))
            : (USHORT)HidTransferPacket->reportBuffer[3];

        if (intensityPct == 0U) {
            /* 0% intensity means silent / stop — NEVER clamp to 55%! */
            WdfSpinLockAcquire(ctx->Lock);
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
                InterlockedExchange(&ctx->StopExpectedSeq, 0); /* Explicit HID stop always takes effect */
                WdfTimerStop(ctx->StopTimer, FALSE);
                WdfWorkItemEnqueue(ctx->StopWorkItem);
            }
            WdfSpinLockRelease(ctx->Lock);
        } else {
            if (intensityPct > 100U) intensityPct = 100U;
            if (repeatCnt > 10U) repeatCnt = 10U;
            /* v3.8: AW86938 nominal 100% RAM gain is 0x80 (128), NOT 0xFF (200% overdrive!).
             * Default Windows Click (0x1003) -> ClickWaveId (Wave #4 soft 11.8ms tick, peak 34/127). */
            UCHAR scaledRam = (UCHAR)((intensityPct * 0x80U) / 100U);
            if (scaledRam < 0x18U) scaledRam = 0x18U;
            UCHAR scaledCont = (UCHAR)((intensityPct * 255U) / 100U);
            if (scaledCont < 24U) scaledCont = 24U;
            UCHAR defWave = (UCHAR)((ctx->ClickWaveId >= 1U && ctx->ClickWaveId <= 6U) ? ctx->ClickWaveId : AW86938_SOFT_CLICK_WAVE_DEF);
            UCHAR waveId = (waveform >= 1U && waveform <= 6U) ? (UCHAR)waveform : defWave;

            WdfSpinLockAcquire(ctx->Lock);
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
                if (ctx->RamLoaded) {
                    ctx->PendingMode            = 1U;
                    ctx->PendingRam.TargetMask  = HAPTIC_TARGET_BOTH;
                    ctx->PendingRam.WaveformId  = waveId;
                    ctx->PendingRam.Gain        = scaledRam;
                    ctx->PendingRam.LoopCount   = repeatCnt;
                } else {
                    ctx->PendingMode            = 0U;
                    ctx->PendingPlay.TargetMask = HAPTIC_TARGET_BOTH;
                    ctx->PendingPlay.DurationMs = 15U + ((ULONG)repeatCnt * 12U);
                    ctx->PendingPlay.Intensity  = scaledCont;
                    ctx->PendingPlay.Waveform   = (repeatCnt >= 1U) ? 2U : 0U;
                }
                WdfWorkItemEnqueue(ctx->PlayWorkItem);
            }
            WdfSpinLockRelease(ctx->Lock);
        }
    }
    (VOID)VhfAsyncOperationComplete(VhfOperationHandle, status);
}

static VOID HapStopWorkItemFunc(_In_ WDFWORKITEM WorkItem) {
    PHAPTIC_CTX ctx = GetHapticCtx(WdfWorkItemGetParentObject(WorkItem));
    LONG expectedSeq;
    if (InterlockedIncrement(&ctx->StopActive) == 1) {
        KeClearEvent(&ctx->StopIdleEvent);
    }
    expectedSeq = InterlockedCompareExchange(&ctx->StopExpectedSeq, 0, 0);
    if (!HapBusReady(ctx) || ctx->I2cLock == NULL ||
        InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
        goto Done;
    }
    WdfWaitLockAcquire(ctx->I2cLock, NULL);
    /* Re-check InD3 inside I2cLock so D3/S0ix cannot race I2C4/GENI MMIO */
    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
        /* Only stop if no newer play pulse superseded this timer/stop request */
        if (expectedSeq == 0 || InterlockedCompareExchange(&ctx->PlaySeq, 0, 0) == expectedSeq) {
            if (HapBusReady(ctx)) {
                if (ctx->LeftReady)  Aw86938StopOne(ctx, AW86938_ADDR_LEFT);
                if (ctx->RightReady) Aw86938StopOne(ctx, AW86938_ADDR_RIGHT);
            }
            ctx->ActiveMask = 0;
        }
    }
    WdfWaitLockRelease(ctx->I2cLock);
Done:
    if (InterlockedDecrement(&ctx->StopActive) == 0) {
        KeSetEvent(&ctx->StopIdleEvent, IO_NO_INCREMENT, FALSE);
    }
}

static VOID HapStopTimerFunc(_In_ WDFTIMER Timer) {
    PHAPTIC_CTX ctx = GetHapticCtx(WdfTimerGetParentObject(Timer));
    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
        WdfWorkItemEnqueue(ctx->StopWorkItem);
    }
}

static VOID HapVbatWorkItemFunc(_In_ WDFWORKITEM WorkItem) {
    PHAPTIC_CTX ctx = GetHapticCtx(WdfWorkItemGetParentObject(WorkItem));
    ULONG64 nowTicks = 0;
    if (InterlockedIncrement(&ctx->VbatActive) == 1) {
        KeClearEvent(&ctx->VbatIdleEvent);
    }
    if (!HapBusReady(ctx) || ctx->I2cLock == NULL ||
        InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0 ||
        ctx->ActiveMask != 0U) {
        goto Done;
    }
    (VOID)KeQueryInterruptTimePrecise(&nowTicks);
    WdfWaitLockAcquire(ctx->I2cLock, NULL);
    if (HapBusReady(ctx) &&
        InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0 &&
        ctx->ActiveMask == 0U &&
        (ctx->LeftReady || ctx->RightReady)) {
        UCHAR probeAddr = ctx->LeftReady ? AW86938_ADDR_LEFT : AW86938_ADDR_RIGHT;
        ctx->CachedVbatMv = Aw86938GetVbatMv(ctx, probeAddr);
        ctx->VbatSampleTicks = nowTicks;
    }
    WdfWaitLockRelease(ctx->I2cLock);
Done:
    if (InterlockedDecrement(&ctx->VbatActive) == 0) {
        KeSetEvent(&ctx->VbatIdleEvent, IO_NO_INCREMENT, FALSE);
    }
}

static VOID HapVbatTimerFunc(_In_ WDFTIMER Timer) {
    PHAPTIC_CTX ctx = GetHapticCtx(WdfTimerGetParentObject(Timer));
    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0 &&
        ctx->ActiveMask == 0U &&
        ctx->VbatWorkItem != NULL) {
        WdfWorkItemEnqueue(ctx->VbatWorkItem);
    }
}

static VOID HapPlayWorkItemFunc(_In_ WDFWORKITEM WorkItem) {
    PHAPTIC_CTX ctx = GetHapticCtx(WdfWorkItemGetParentObject(WorkItem));
    ULONG mode;
    NP05J_HAPTIC_PLAY_REQ playReq;
    NP05J_HAPTIC_RAM_REQ  ramReq;
    NP05J_HAPTIC_RTP_REQ  rtpReq;

    if (InterlockedIncrement(&ctx->PlayActive) == 1) {
        KeClearEvent(&ctx->PlayIdleEvent);
    }

    if (!HapBusReady(ctx) || ctx->I2cLock == NULL || InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
        goto Done;
    }

    /* Cancel any pending stop timer from a prior pulse before starting the new waveform */
    WdfTimerStop(ctx->StopTimer, FALSE);

    WdfSpinLockAcquire(ctx->Lock);
    mode    = ctx->PendingMode;
    playReq = ctx->PendingPlay;
    ramReq  = ctx->PendingRam;
    rtpReq  = ctx->PendingRtp;
    WdfSpinLockRelease(ctx->Lock);

    ULONG vbatMv = (ctx->CachedVbatMv >= 3000U) ? ctx->CachedVbatMv : AW86938_VBAT_NOMINAL_MV;
    LONG mySeq = InterlockedIncrement(&ctx->PlaySeq);

    if (mode == 1U && ctx->RamLoaded) {
        UCHAR active = 0;
        WdfWaitLockAcquire(ctx->I2cLock, NULL);
        if (HapBusReady(ctx) && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
            if ((ramReq.TargetMask & HAPTIC_TARGET_LEFT) && ctx->LeftReady) {
                Aw86938PlayRamOne(ctx, AW86938_ADDR_LEFT, (UCHAR)ramReq.WaveformId, (UCHAR)ramReq.Gain, (UCHAR)ramReq.LoopCount, vbatMv);
                active |= HAPTIC_TARGET_LEFT;
            }
            if ((ramReq.TargetMask & HAPTIC_TARGET_RIGHT) && ctx->RightReady) {
                Aw86938PlayRamOne(ctx, AW86938_ADDR_RIGHT, (UCHAR)ramReq.WaveformId, (UCHAR)ramReq.Gain, (UCHAR)ramReq.LoopCount, vbatMv);
                active |= HAPTIC_TARGET_RIGHT;
            }
        }
        ctx->ActiveMask = active;
        WdfWaitLockRelease(ctx->I2cLock);
        if (active != 0 && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
            ULONG ramDur = 150U * ((ramReq.LoopCount & 0x0FU) + 1U);
            if (ramDur > 1500U) ramDur = 1500U;
            InterlockedExchange(&ctx->StopExpectedSeq, mySeq);
            WdfTimerStart(ctx->StopTimer, WDF_REL_TIMEOUT_IN_MS(ramDur));
        }
        goto Done;
    }

    if (mode == 2U) {
        /* 4D Stereo Audio-to-Haptics low-latency envelope pulse */
        UCHAR active = 0;
        USHORT dur = rtpReq.DurationMs;
        if (dur < 10U) dur = 10U;
        if (dur > 200U) dur = 200U;
        WdfWaitLockAcquire(ctx->I2cLock, NULL);
        if (HapBusReady(ctx) && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
            if (rtpReq.LeftLevel >= 12U && ctx->LeftReady) {
                Aw86938PlayContOne(ctx, AW86938_ADDR_LEFT, rtpReq.LeftLevel, vbatMv);
                active |= HAPTIC_TARGET_LEFT;
            } else if (ctx->LeftReady) {
                Aw86938StopOne(ctx, AW86938_ADDR_LEFT);
            }
            if (rtpReq.RightLevel >= 12U && ctx->RightReady) {
                Aw86938PlayContOne(ctx, AW86938_ADDR_RIGHT, rtpReq.RightLevel, vbatMv);
                active |= HAPTIC_TARGET_RIGHT;
            } else if (ctx->RightReady) {
                Aw86938StopOne(ctx, AW86938_ADDR_RIGHT);
            }
        }
        ctx->ActiveMask = active;
        WdfWaitLockRelease(ctx->I2cLock);
        if (active != 0 && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
            InterlockedExchange(&ctx->StopExpectedSeq, mySeq);
            WdfTimerStart(ctx->StopTimer, WDF_REL_TIMEOUT_IN_MS(dur));
        }
        goto Done;
    }

    ULONG dur = playReq.DurationMs;
    if (dur < 15U) dur = 15U;
    if (dur > 2000U) dur = 2000U;
    UCHAR inten = (playReq.Intensity > 255U) ? 255U : (UCHAR)playReq.Intensity;
    if (inten == 0) inten = 180;

    /* v3.8: Route CrispClick (Waveform=0) and DoubleClick (Waveform=2) through shaped SRAM waveform
     * (default Wave #4: 11.8 ms silky soft tick, peak 34/127) instead of harsh raw CONT buzz! */
    if (ctx->RamLoaded && (playReq.Waveform == 0U || playReq.Waveform == 2U)) {
        UCHAR ramGain = (UCHAR)(((ULONG)inten * 0x80U) / 255U);
        if (ramGain < 0x18U) ramGain = 0x18U;
        UCHAR waveId = (UCHAR)((ctx->ClickWaveId >= 1U && ctx->ClickWaveId <= 6U) ? ctx->ClickWaveId : AW86938_SOFT_CLICK_WAVE_DEF);
        ULONG pulses = (playReq.Waveform == 2U) ? 2U : 1U;
        UCHAR active = 0;
        for (ULONG pulse = 0; pulse < pulses && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0; pulse++) {
            active = 0;
            WdfWaitLockAcquire(ctx->I2cLock, NULL);
            if (HapBusReady(ctx) && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
                if ((playReq.TargetMask & HAPTIC_TARGET_LEFT)  && ctx->LeftReady)  { Aw86938PlayRamOne(ctx, AW86938_ADDR_LEFT,  waveId, ramGain, 0U, vbatMv); active |= HAPTIC_TARGET_LEFT; }
                if ((playReq.TargetMask & HAPTIC_TARGET_RIGHT) && ctx->RightReady) { Aw86938PlayRamOne(ctx, AW86938_ADDR_RIGHT, waveId, ramGain, 0U, vbatMv); active |= HAPTIC_TARGET_RIGHT; }
            }
            ctx->ActiveMask = active;
            WdfWaitLockRelease(ctx->I2cLock);
            if (pulse + 1U < pulses && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
                HapDelayMs(70);
            }
        }
        if (active != 0 && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
            InterlockedExchange(&ctx->StopExpectedSeq, mySeq);
            WdfTimerStart(ctx->StopTimer, WDF_REL_TIMEOUT_IN_MS(80U));
        }
        goto Done;
    }

    if (playReq.Waveform == 2U) {
        for (ULONG pulse = 0; pulse < 2 && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0; pulse++) {
            WdfWaitLockAcquire(ctx->I2cLock, NULL);
            if (HapBusReady(ctx) && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
                if ((playReq.TargetMask & HAPTIC_TARGET_LEFT)  && ctx->LeftReady)  Aw86938PlayContOne(ctx, AW86938_ADDR_LEFT, inten, vbatMv);
                if ((playReq.TargetMask & HAPTIC_TARGET_RIGHT) && ctx->RightReady) Aw86938PlayContOne(ctx, AW86938_ADDR_RIGHT, inten, vbatMv);
            }
            WdfWaitLockRelease(ctx->I2cLock);
            HapDelayMs(20);
            WdfWaitLockAcquire(ctx->I2cLock, NULL);
            if (HapBusReady(ctx) && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
                if ((playReq.TargetMask & HAPTIC_TARGET_LEFT)  && ctx->LeftReady)  Aw86938StopOne(ctx, AW86938_ADDR_LEFT);
                if ((playReq.TargetMask & HAPTIC_TARGET_RIGHT) && ctx->RightReady) Aw86938StopOne(ctx, AW86938_ADDR_RIGHT);
            }
            ctx->ActiveMask = 0;
            WdfWaitLockRelease(ctx->I2cLock);
            if (pulse == 0 && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) HapDelayMs(70);
        }
        goto Done;
    }

    UCHAR active = 0;
    WdfWaitLockAcquire(ctx->I2cLock, NULL);
    if (HapBusReady(ctx) && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
        if ((playReq.TargetMask & HAPTIC_TARGET_LEFT) && ctx->LeftReady) {
            Aw86938PlayContOne(ctx, AW86938_ADDR_LEFT, inten, vbatMv);
            active |= HAPTIC_TARGET_LEFT;
        }
        if ((playReq.TargetMask & HAPTIC_TARGET_RIGHT) && ctx->RightReady) {
            Aw86938PlayContOne(ctx, AW86938_ADDR_RIGHT, inten, vbatMv);
            active |= HAPTIC_TARGET_RIGHT;
        }
    }
    ctx->ActiveMask = active;
    WdfWaitLockRelease(ctx->I2cLock);
    if (active != 0 && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
        InterlockedExchange(&ctx->StopExpectedSeq, mySeq);
        WdfTimerStart(ctx->StopTimer, WDF_REL_TIMEOUT_IN_MS(dur));
    }
Done:
    if (InterlockedDecrement(&ctx->PlayActive) == 0) {
        KeSetEvent(&ctx->PlayIdleEvent, IO_NO_INCREMENT, FALSE);
    }
}

static VOID HapEvtIoDeviceControl(
    _In_ WDFQUEUE Queue, _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength, _In_ size_t InputBufferLength, _In_ ULONG IoControlCode
    )
{
    PHAPTIC_CTX ctx = GetHapticCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t info = 0;

    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0 &&
        IoControlCode != IOCTL_NP05J_HAPTIC_STATUS &&
        IoControlCode != IOCTL_NP05J_HAPTIC_STATUS_EX) {
        WdfRequestCompleteWithInformation(Request, STATUS_DEVICE_POWERED_OFF, 0);
        return;
    }

    if (IoControlCode == IOCTL_NP05J_HAPTIC_PLAY && InputBufferLength >= sizeof(NP05J_HAPTIC_PLAY_REQ)) {
        NP05J_HAPTIC_PLAY_REQ *in = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), (PVOID *)&in, NULL);
        if (NT_SUCCESS(status)) {
            WdfSpinLockAcquire(ctx->Lock);
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
                status = STATUS_DEVICE_POWERED_OFF;
            } else {
                ctx->PendingMode = 0U;
                ctx->PendingPlay = *in;
                WdfWorkItemEnqueue(ctx->PlayWorkItem);
            }
            WdfSpinLockRelease(ctx->Lock);
        }
    } else if (IoControlCode == IOCTL_NP05J_HAPTIC_PLAY_RAM && InputBufferLength >= sizeof(NP05J_HAPTIC_RAM_REQ)) {
        NP05J_HAPTIC_RAM_REQ *in = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), (PVOID *)&in, NULL);
        if (NT_SUCCESS(status)) {
            WdfSpinLockAcquire(ctx->Lock);
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
                status = STATUS_DEVICE_POWERED_OFF;
            } else {
                ctx->PendingMode = 1U;
                ctx->PendingRam  = *in;
                WdfWorkItemEnqueue(ctx->PlayWorkItem);
            }
            WdfSpinLockRelease(ctx->Lock);
        }
    } else if (IoControlCode == IOCTL_NP05J_HAPTIC_PLAY_RTP && InputBufferLength >= sizeof(NP05J_HAPTIC_RTP_REQ)) {
        NP05J_HAPTIC_RTP_REQ *in = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), (PVOID *)&in, NULL);
        if (NT_SUCCESS(status)) {
            WdfSpinLockAcquire(ctx->Lock);
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
                status = STATUS_DEVICE_POWERED_OFF;
            } else {
                ctx->PendingMode = 2U;
                ctx->PendingRtp  = *in;
                WdfWorkItemEnqueue(ctx->PlayWorkItem);
            }
            WdfSpinLockRelease(ctx->Lock);
        }
    } else if (IoControlCode == IOCTL_NP05J_HAPTIC_STOP) {
        WdfSpinLockAcquire(ctx->Lock);
        if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
            status = STATUS_DEVICE_POWERED_OFF;
        } else {
            InterlockedExchange(&ctx->StopExpectedSeq, 0); /* Explicit STOP always takes effect */
            WdfTimerStop(ctx->StopTimer, FALSE);
            WdfWorkItemEnqueue(ctx->StopWorkItem);
            status = STATUS_SUCCESS;
        }
        WdfSpinLockRelease(ctx->Lock);
    } else if (IoControlCode == IOCTL_NP05J_HAPTIC_STATUS && OutputBufferLength >= sizeof(NP05J_HAPTIC_STATUS)) {
        NP05J_HAPTIC_STATUS *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            RtlZeroMemory(out, sizeof(*out));
            out->LeftDetected     = ctx->LeftReady ? 1U : 0U;
            out->RightDetected    = ctx->RightReady ? 1U : 0U;
            out->LeftQualByte     = ctx->LeftQual;
            out->RightQualByte    = ctx->RightQual;
            out->ActiveMask       = ctx->ActiveMask;
            out->RamLoaded        = ctx->RamLoaded ? 1U : 0U;
            out->RamBytes         = ctx->RamBytes;
            out->F0TargetDhz      = 1700U;
            out->VhfHapticsActive = ctx->VhfStarted ? 1U : 0U;
            info = sizeof(*out);
        }
    } else if (IoControlCode == IOCTL_NP05J_HAPTIC_STATUS_EX && OutputBufferLength >= sizeof(NP05J_HAPTIC_STATUS_EX)) {
        NP05J_HAPTIC_STATUS_EX *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            RtlZeroMemory(out, sizeof(*out));
            out->Base.LeftDetected     = ctx->LeftReady ? 1U : 0U;
            out->Base.RightDetected    = ctx->RightReady ? 1U : 0U;
            out->Base.LeftQualByte     = ctx->LeftQual;
            out->Base.RightQualByte    = ctx->RightQual;
            out->Base.ActiveMask       = ctx->ActiveMask;
            out->Base.RamLoaded        = ctx->RamLoaded ? 1U : 0U;
            out->Base.RamBytes         = ctx->RamBytes;
            out->Base.F0TargetDhz      = 1700U;
            out->Base.VhfHapticsActive = ctx->VhfStarted ? 1U : 0U;
            out->Version         = 0x0380U;
            out->LeftTrimLra     = ctx->LeftTrimLra;
            out->RightTrimLra    = ctx->RightTrimLra;
            out->LeftTrimSrc     = ctx->LeftTrimSrc;
            out->RightTrimSrc    = ctx->RightTrimSrc;
            out->ResetPulseCount = ctx->ResetPulseCount;
            out->D0ReinitCount   = ctx->D0ReinitCount;
            out->IrqConnected    = ctx->IrqConnected;
            out->IrqHits         = (ULONG)ctx->IrqHits;
            out->LastSysIntL     = ctx->LastSysIntL;
            out->LastSysIntR     = ctx->LastSysIntR;
            out->Bos1921Present  = ctx->Bos1921Present ? 1U : 0U;
            out->Bos1921Probed   = ctx->Bos1921Probed ? 1U : 0U;
            out->Bos1921Raw      = ctx->Bos1921Raw;
            info = sizeof(*out);
        }
    } else if (IoControlCode == IOCTL_NP05J_HAPTIC_GET_TUNING && OutputBufferLength >= sizeof(NP05J_HAPTIC_TUNING)) {
        NP05J_HAPTIC_TUNING *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            WdfSpinLockAcquire(ctx->Lock);
            out->StrengthPct = ctx->StrengthPct;
            out->BstVol      = ctx->BstVol;
            out->ClickWaveId = ctx->ClickWaveId;
            out->MaxContDrv2 = ctx->MaxContDrv2;
            WdfSpinLockRelease(ctx->Lock);
            info = sizeof(*out);
        }
    } else if (IoControlCode == IOCTL_NP05J_HAPTIC_SET_TUNING && InputBufferLength >= sizeof(NP05J_HAPTIC_TUNING)) {
        NP05J_HAPTIC_TUNING *in = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), (PVOID *)&in, NULL);
        if (NT_SUCCESS(status)) {
            ULONG str = in->StrengthPct;
            ULONG bst = in->BstVol;
            ULONG wid = in->ClickWaveId;
            ULONG mcd = in->MaxContDrv2;
            WdfSpinLockAcquire(ctx->Lock);
            if (str >= 10U && str <= 100U)                ctx->StrengthPct = str;
            if (bst >= 5U  && bst <= 15U)                 ctx->BstVol      = bst;
            if (wid >= 1U  && wid <= 6U)                  ctx->ClickWaveId = wid;
            if (mcd >= 10U && mcd <= AW86938_RATED_CONT_MAX) ctx->MaxContDrv2 = mcd;
            WdfSpinLockRelease(ctx->Lock);
            WDFKEY pkey = NULL;
            if (NT_SUCCESS(WdfDriverOpenParametersRegistryKey(WdfGetDriver(), KEY_SET_VALUE, WDF_NO_OBJECT_ATTRIBUTES, &pkey))) {
                UNICODE_STRING vn;
                RtlInitUnicodeString(&vn, L"StrengthPct"); (VOID)WdfRegistryAssignULong(pkey, &vn, ctx->StrengthPct);
                RtlInitUnicodeString(&vn, L"BstVol");      (VOID)WdfRegistryAssignULong(pkey, &vn, ctx->BstVol);
                RtlInitUnicodeString(&vn, L"ClickWaveId"); (VOID)WdfRegistryAssignULong(pkey, &vn, ctx->ClickWaveId);
                RtlInitUnicodeString(&vn, L"MaxContDrv2"); (VOID)WdfRegistryAssignULong(pkey, &vn, ctx->MaxContDrv2);
                WdfRegistryClose(pkey);
            }
            status = STATUS_SUCCESS;
        }
    }

    WdfRequestCompleteWithInformation(Request, status, info);
}

/* Exact haptic_86938.ko aw8693x_get_trim_lra (0x3754): REG 0x5D directly, 7-bit mask 0x7F */
static BOOLEAN Aw86938ReadTrimLra(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _Out_ PUCHAR TrimOut) {
    UCHAR raw = 0;
    *TrimOut = 0;
    if (NT_SUCCESS(HapI2cReadReg8(Ctx, Addr, AW86938_REG_TRIMCFG5, &raw))) {
        *TrimOut = raw & AW86938_TRIM_LRA_MASK;
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN Aw86938WriteTrimLra(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _In_ UCHAR TrimVal) {
    return NT_SUCCESS(HapI2cWriteReg8(Ctx, Addr, AW86938_REG_TRIMCFG5, TrimVal & AW86938_TRIM_LRA_MASK));
}

/* Exact haptic_86938.ko aw8693x_get_f0 (0x508): run CONT F0 detect and read 3840000 / be16(0x27..0x28) */
static ULONG Aw86938MeasureF0Dhz(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr) {
    UCHAR f0Hi = 0, f0Lo = 0, glbState = 0xFFU;
    ULONG raw, f0 = 0;
    Aw86938StopOne(Ctx, Addr);
    Aw86938MiscParaInit(Ctx, Addr);
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_CONTCFG1, (UCHAR)~0x20U, 0x20U); /* EN_F0_DET=1 */
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_CONTCFG6, 0xFFU);                 /* TRACK_EN=1 | DRV1_LVL=0x7F */
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_PLAYCFG3, (UCHAR)~0x04U, 0x04U); /* BRK_EN=1 */
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_DETCFG1, (UCHAR)~0x70U, 0x20U);
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_DETCFG3, (UCHAR)~0x07U, 0x04U);
    Aw86938PlayMode(Ctx, Addr, 3U); /* CONT */
    (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_PLAYCFG4, 0x01U); /* GO */
    HapDelayMs(20);
    for (ULONG wait = 0; wait < 40U; wait++) {
        if (NT_SUCCESS(HapI2cReadReg8(Ctx, Addr, AW86938_REG_GLB_STATE, &glbState)) &&
            (glbState & 0x0FU) == 0x00U) {
            break;
        }
        HapDelayMs(2);
    }
    if (NT_SUCCESS(HapI2cReadReg8(Ctx, Addr, AW86938_REG_CONTRD16, &f0Hi)) &&
        NT_SUCCESS(HapI2cReadReg8(Ctx, Addr, AW86938_REG_CONTRD16 + 1U, &f0Lo))) {
        raw = (((ULONG)f0Hi) << 8) | (ULONG)f0Lo;
        if (raw > 100U) {
            f0 = 3840000U / raw;
        }
    }
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_CONTCFG1, (UCHAR)~0x20U, 0x00U); /* EN_F0_DET=0 */
    (VOID)HapI2cWriteBits8(Ctx, Addr, AW86938_REG_DETCFG1, (UCHAR)~0x70U, 0x40U);  /* VBAT_REF=4 */
    Aw86938StopOne(Ctx, Addr);
    return f0;
}

/* OEM I2CHapticDxe.efi (0x175c..0x1858, 0x471c):
 *   AW86936/7/8 chip ID = BE16(REG 0x57, REG 0x58) -> 0x9360 / 0x9370 / 0x9380
 *   AW8693x qualify check = REG 0x67 bit 7 == 1 */
static BOOLEAN Aw86938IdentifyChip(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _Out_ PUCHAR QualOut, _Out_opt_ PNTSTATUS LastStOut) {
    UCHAR idHi = 0, idLo = 0, qual67 = 0xFF, reg64 = 0xFF;
    NTSTATUS st57 = HapI2cReadReg8(Ctx, Addr, 0x57U, &idHi);
    NTSTATUS st58 = NT_SUCCESS(st57) ? HapI2cReadReg8(Ctx, Addr, 0x58U, &idLo) : st57;
    if (LastStOut != NULL) *LastStOut = st58;
    *QualOut = 0xFF;
    if (NT_SUCCESS(st57) && NT_SUCCESS(st58)) {
        USHORT chipId = (USHORT)(((USHORT)idHi << 8) | idLo);
        if (NT_SUCCESS(HapI2cReadReg8(Ctx, Addr, 0x67U, &qual67))) {
            *QualOut = qual67;
        } else {
            *QualOut = idHi;
        }
        if ((chipId & 0xFF00U) == 0x9300U || (chipId & 0xFF00U) == 0x9200U ||
            (chipId & 0xFF00U) == 0x7100U || (chipId & 0xFF00U) == 0x7200U) {
            return TRUE;
        }
    }
    NTSTATUS st64 = HapI2cReadReg8(Ctx, Addr, AW86938_REG_CHIPID_QUAL, &reg64);
    if (LastStOut != NULL && !NT_SUCCESS(st58)) *LastStOut = st64;
    if (NT_SUCCESS(st64) && (reg64 & 0x80U) == 0U) {
        *QualOut = reg64;
        return TRUE;
    }
    return FALSE;
}

static VOID CaptureUefiTrimLra(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _Out_ PUCHAR TrimOut, _Out_ PBOOLEAN ValidOut) {
    UCHAR qual = 0xFF;
    UCHAR trim = 0;
    *TrimOut = 0;
    *ValidOut = FALSE;
    if (!Aw86938IdentifyChip(Ctx, Addr, &qual, NULL)) return;
    if (Aw86938ReadTrimLra(Ctx, Addr, &trim) && trim != 0U) {
        *TrimOut = trim;
        *ValidOut = TRUE;
    }
}

static BOOLEAN ProbeAw86938Chip(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _Out_ PUCHAR QualOut) {
    UCHAR qual = 0xFF;
    NTSTATUS lastSt = STATUS_UNSUCCESSFUL;
    *QualOut = 0xFF;
    for (ULONG attempt = 0; attempt < 3U; attempt++) {
        (VOID)HapI2cWriteReg8(Ctx, Addr, AW86938_REG_SRST, 0xAA);
        HapDelayMs(3);
        if (Aw86938IdentifyChip(Ctx, Addr, &qual, &lastSt)) {
            *QualOut = qual;
            Aw86938MiscParaInit(Ctx, Addr);
            Aw86938OffsetCali(Ctx, Addr);
            Aw86938StopOne(Ctx, Addr);
            return TRUE;
        }
        *QualOut = qual;
        HapDelayMs(5);
    }
    /* Diagnostic on failure: expose low byte of last SPB NTSTATUS in LastSysIntL/R and low 16 bits in Bos1921Raw */
    if (Addr == AW86938_ADDR_LEFT)  Ctx->LastSysIntL = (UCHAR)(lastSt & 0xFFU);
    if (Addr == AW86938_ADDR_RIGHT) Ctx->LastSysIntR = (UCHAR)(lastSt & 0xFFU);
    if (!Ctx->Bos1921Probed) Ctx->Bos1921Raw = (USHORT)(lastSt & 0xFFFFU);
    return FALSE;
}

/* ------------------------------------------------------------------------------------------------
 * WP-1B — hardware reset + trim provenance (v2.6)
 *
 * AW86938 trim_lra (TRIMCFG5[5:0]) is a VOLATILE calibration register: the aw8693x Linux driver
 * (haptic_hv aw8693x_upload_lra) writes it from the userspace-persisted F0 calibration value using
 * TMCFG=0x7D unlock / 0x00 lock, and a hardware reset (RSTN low) returns it to the chip default. There
 * is no OTP/efuse trim register to fetch it back from ("0x5A/0x5B" are the L/R I2C addresses, not trim
 * registers). Decision — safest order, never drives the LRA for an in-kernel calibration:
 *   1. Read TRIMCFG5 BEFORE the reset (stock I2CHapticDxe-programmed value, or the value a previous
 *      driver instance applied). Non-zero -> SRC_UEFI, persisted to Device Parameters (LeftTrimLra /
 *      RightTrimLra REG_DWORD).
 *   2. Otherwise (cold Mu-Silicium boot without the haptic DXE) load the persisted value -> SRC_REGISTRY.
 *   3. Pulse RSTN (TLMM GPIO182 = Left, GPIO178 = Right) LOW >= 3 ms -> HIGH -> 8 ms settle (stock
 *      I2CHapticDxe timing), then soft-reset + chip-ID probe.
 *   4. Still no trim: read TRIMCFG5 after the reset; non-zero = factory default -> SRC_POSTRESET
 *      (not persisted).
 *   5. Else SRC_NONE: trim stays 0 (uncalibrated but functional). aw8693x-style F0 calibration
 *      (drives the LRA and measures F0) is intentionally NOT implemented in-kernel.
 * The selected trim is re-applied after every reset / D0 re-init and after each SRAM upload.
 * Only the TLMM CFG + IN_OUT registers of GPIO182/178 are written for the reset.
 * ------------------------------------------------------------------------------------------------ */
static const UNICODE_STRING gHapLeftTrimValue  = RTL_CONSTANT_STRING(L"LeftTrimLra");
static const UNICODE_STRING gHapRightTrimValue = RTL_CONSTANT_STRING(L"RightTrimLra");

static VOID HapTlmmWriteCfgAppsOwned(_In_ PVOID Base, _In_ ULONG CfgBits)
{
    PULONG reg = (PULONG)((PUCHAR)Base + TLMM_CFG_OFF);
    ULONG cur = READ_REGISTER_ULONG(reg);
    ULONG val = (cur & ~0x3FFU) | (CfgBits & 0x3FFU);
    if ((cur & 0x0800U) != 0U) {
        val |= 0x1000U; /* SM8750 EGPIO_PRESENT (bit11) -> set EGPIO_ENABLE (bit12) for APPS TLMM ownership */
    }
    WRITE_REGISTER_ULONG(reg, val);
}

static VOID HapPulseResetPins(_In_ PHAPTIC_CTX Ctx, _In_ ULONG Mask)
{
    BOOLEAN any = FALSE;
    if ((Mask & HAP_RST_LEFT) != 0U && Ctx->LeftRstBase != NULL) {
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->LeftRstBase + TLMM_IN_OUT_OFF), 0U);
        HapTlmmWriteCfgAppsOwned(Ctx->LeftRstBase, TLMM_CFG_OUT_6MA_PU);
        any = TRUE;
    }
    if ((Mask & HAP_RST_RIGHT) != 0U && Ctx->RightRstBase != NULL) {
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->RightRstBase + TLMM_IN_OUT_OFF), 0U);
        HapTlmmWriteCfgAppsOwned(Ctx->RightRstBase, TLMM_CFG_OUT_6MA_PU);
        any = TRUE;
    }
    if (!any) return;
    HapDelayMs(HAP_RST_LOW_MS);   /* KeDelayExecutionThread never returns early -> >= 3 ms LOW */
    if ((Mask & HAP_RST_LEFT) != 0U && Ctx->LeftRstBase != NULL) {
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->LeftRstBase + TLMM_IN_OUT_OFF), 2U);
    }
    if ((Mask & HAP_RST_RIGHT) != 0U && Ctx->RightRstBase != NULL) {
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->RightRstBase + TLMM_IN_OUT_OFF), 2U);
    }
    HapDelayMs(HAP_RST_SETTLE_MS);
    Ctx->ResetPulseCount++;
}

static VOID HapTrimRegistryLoad(_In_ WDFDEVICE Device, _In_ PCUNICODE_STRING Name, _Out_ PUCHAR TrimOut, _Out_ PBOOLEAN ValidOut)
{
    WDFKEY key = NULL;
    ULONG v = 0;
    *TrimOut = 0;
    *ValidOut = FALSE;
    if (!NT_SUCCESS(WdfDeviceOpenRegistryKey(Device, PLUGPLAY_REGKEY_DEVICE, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &key))) return;
    if (NT_SUCCESS(WdfRegistryQueryULong(key, Name, &v)) && v >= 1U && v <= AW86938_TRIM_LRA_MASK) {
        *TrimOut = (UCHAR)v;
        *ValidOut = TRUE;
    }
    WdfRegistryClose(key);
}

static VOID HapTrimRegistrySave(_In_ WDFDEVICE Device, _In_ PCUNICODE_STRING Name, _In_ UCHAR Trim)
{
    WDFKEY key = NULL;
    ULONG old = 0;
    if (Trim == 0U) return;
    if (!NT_SUCCESS(WdfDeviceOpenRegistryKey(Device, PLUGPLAY_REGKEY_DEVICE, KEY_READ | KEY_SET_VALUE, WDF_NO_OBJECT_ATTRIBUTES, &key))) return;
    if (!NT_SUCCESS(WdfRegistryQueryULong(key, Name, &old)) || old != (ULONG)Trim) {
        (VOID)WdfRegistryAssignULong(key, Name, (ULONG)Trim);
    }
    WdfRegistryClose(key);
}

static VOID HapSelectPreResetTrim(_In_ WDFDEVICE Device, _In_ PCUNICODE_STRING Name,
    _Inout_ PUCHAR Trim, _Inout_ PBOOLEAN Valid, _Out_ PUCHAR Src)
{
    if (*Valid) {
        *Src = HAP_TRIM_SRC_UEFI;
        HapTrimRegistrySave(Device, Name, *Trim);
        return;
    }
    HapTrimRegistryLoad(Device, Name, Trim, Valid);
    *Src = (*Valid) ? HAP_TRIM_SRC_REGISTRY : HAP_TRIM_SRC_NONE;
}

static VOID HapPostResetTrimFallback(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _In_ BOOLEAN Ready,
    _Inout_ PUCHAR Trim, _Inout_ PBOOLEAN Valid, _Inout_ PUCHAR Src)
{
    UCHAR t = 0;
    if (!Ready || *Valid) return;
    if (Aw86938ReadTrimLra(Ctx, Addr, &t) && t != 0U) {
        *Trim = t;
        *Valid = TRUE;
        *Src = HAP_TRIM_SRC_POSTRESET;
    }
}

static VOID HapApplyTrimsLocked(_In_ PHAPTIC_CTX Ctx)
{
    if (!HapBusReady(Ctx)) return;
    if (Ctx->LeftReady && Ctx->LeftTrimValid) {
        (VOID)Aw86938WriteTrimLra(Ctx, AW86938_ADDR_LEFT, Ctx->LeftTrimLra);
    }
    if (Ctx->RightReady && Ctx->RightTrimValid) {
        (VOID)Aw86938WriteTrimLra(Ctx, AW86938_ADDR_RIGHT, Ctx->RightTrimLra);
    }
}

/* D0 re-check: chip still ACKs, qual OK and (if we own a calibrated trim) TRIMCFG5 still holds it. */
static BOOLEAN HapChipStateIntact(_In_ PHAPTIC_CTX Ctx, _In_ UCHAR Addr, _In_ UCHAR TrimSrc, _In_ UCHAR ExpectedTrim)
{
    UCHAR qual = 0xFF;
    UCHAR trim = 0;
    if (!Aw86938IdentifyChip(Ctx, Addr, &qual, NULL)) return FALSE;
    if (TrimSrc == HAP_TRIM_SRC_UEFI || TrimSrc == HAP_TRIM_SRC_REGISTRY || TrimSrc == HAP_TRIM_SRC_F0CAL) {
        if (!Aw86938ReadTrimLra(Ctx, Addr, &trim) || trim != (ExpectedTrim & AW86938_TRIM_LRA_MASK)) return FALSE;
    }
    return TRUE;
}

/* ------------------------------------------------------------------------------------------------
 * WP-4 — optional AW86938 INTN interrupts (GPIO171 Left, GPIO177 Right).
 * Only SECONDARY (GpioInt via \_SB.GIO0) edge interrupts are connected; primary GIC interrupts and
 * level-sensitive GpioInt are ignored (polling-free driver, IRQ is diagnostic + clears SYSINT so INTN
 * deasserts). With the current DSDT (no GpioInt in HAP0._CRS) nothing is connected and behaviour is
 * identical to v2.5.
 * ------------------------------------------------------------------------------------------------ */
static BOOLEAN HapEvtInterruptIsr(_In_ WDFINTERRUPT Interrupt, _In_ ULONG MessageID)
{
    PHAPTIC_CTX ctx = GetHapticCtx(WdfInterruptGetDevice(Interrupt));
    UCHAR chip = 0U;
    UCHAR v = 0U;
    UNREFERENCED_PARAMETER(MessageID);

    InterlockedIncrement(&ctx->IrqHits);
    for (ULONG i = 0; i < HAP_MAX_IRQS; i++) {
        if (ctx->Irq[i] == Interrupt) chip = ctx->IrqChip[i];
    }
    if (chip == 0U) chip = HAP_RST_LEFT | HAP_RST_RIGHT;
    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0 || ctx->I2cLock == NULL) return TRUE;

    /* PassiveHandling = TRUE -> PASSIVE_LEVEL, may block on the I2C wait lock */
    WdfWaitLockAcquire(ctx->I2cLock, NULL);
    if (HapBusReady(ctx) && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
        if ((chip & HAP_RST_LEFT) != 0U && ctx->LeftReady &&
            NT_SUCCESS(HapI2cReadReg8(ctx, AW86938_ADDR_LEFT, AW86938_REG_SYSINT, &v))) {
            ctx->LastSysIntL = v;
        }
        if ((chip & HAP_RST_RIGHT) != 0U && ctx->RightReady &&
            NT_SUCCESS(HapI2cReadReg8(ctx, AW86938_ADDR_RIGHT, AW86938_REG_SYSINT, &v))) {
            ctx->LastSysIntR = v;
        }
    }
    WdfWaitLockRelease(ctx->I2cLock);
    return TRUE;
}

static VOID HapCreateOptionalInterrupts(_In_ WDFDEVICE Device, _In_ PHAPTIC_CTX Ctx,
    _In_ WDFCMRESLIST ResourcesRaw, _In_ WDFCMRESLIST ResourcesTranslated)
{
    ULONG count = WdfCmResourceListGetCount(ResourcesTranslated);
    ULONG slot = 0U;    /* ordinal among GpioInt resources: [0] = GPIO171 (L), [1] = GPIO177 (R) */
    ULONG connected = 0U;

    for (ULONG i = 0; i < count && slot < HAP_MAX_IRQS; i++) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR desc = WdfCmResourceListGetDescriptor(ResourcesTranslated, i);
        PCM_PARTIAL_RESOURCE_DESCRIPTOR raw  = WdfCmResourceListGetDescriptor(ResourcesRaw, i);
        WDF_INTERRUPT_CONFIG icfg;
        UCHAR chip;
        ULONG slotIdx;
        NTSTATUS st;
        if (desc == NULL || raw == NULL || desc->Type != CmResourceTypeInterrupt) continue;
        if ((desc->Flags & CM_RESOURCE_INTERRUPT_SECONDARY_INTERRUPT) == 0U) continue; /* GIC SPI: not ours */
        slotIdx = slot;
        chip = (slotIdx == 0U) ? (UCHAR)HAP_RST_LEFT : (UCHAR)HAP_RST_RIGHT;
        slot++;
        if ((desc->Flags & CM_RESOURCE_INTERRUPT_LATCHED) == 0U) {
            KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                "[Np05jHaptics] GpioInt #%lu is level-sensitive — ignored (use Edge)\n", slotIdx));
            continue;
        }
        /* Preserve WDF-owned WDFINTERRUPT objects across PnP rebalance (never duplicate!) */
        if (Ctx->Irq[slotIdx] != NULL) {
            Ctx->IrqChip[slotIdx] = chip;
            continue;
        }
        WDF_INTERRUPT_CONFIG_INIT(&icfg, HapEvtInterruptIsr, NULL);
        icfg.PassiveHandling     = TRUE;
        icfg.InterruptRaw        = raw;
        icfg.InterruptTranslated = desc;
        st = WdfInterruptCreate(Device, &icfg, WDF_NO_OBJECT_ATTRIBUTES, &Ctx->Irq[slotIdx]);
        if (NT_SUCCESS(st)) {
            Ctx->IrqChip[slotIdx] = chip;
        } else {
            Ctx->Irq[slotIdx] = NULL;
            KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                "[Np05jHaptics] WdfInterruptCreate(GpioInt #%lu) failed 0x%08X — polling-free fallback\n", slotIdx, st));
        }
    }
    for (ULONG i = 0; i < HAP_MAX_IRQS; i++) {
        if (Ctx->Irq[i] != NULL) connected++;
    }
    Ctx->IrqConnected = connected;
}

/* Optional BOS1921 presence probe — only when HAP0._CRS hands over the hub SE8 window. */
static VOID HapProbeBos1921(_In_ PHAPTIC_CTX Ctx)
{
    ULONG fwRev = 0;
    ULONG savedCfg = 0;
    ULONG savedIo = 0;
    BOOLEAN drove = FALSE;
    UCHAR buf[2] = { 0xFF, 0xFF };

    if (Ctx->Bos1921Base == NULL) return;
    Ctx->Bos1921Probed = TRUE;

    if (Ctx->Bos1921PwrBase != NULL) {
        savedCfg = READ_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->Bos1921PwrBase + TLMM_CFG_OFF));
        savedIo  = READ_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->Bos1921PwrBase + TLMM_IN_OUT_OFF));
        /* Only drive GPIO60 when it is muxed as plain GPIO (FUNC=0) and not already output-high */
        if (((savedCfg >> 2) & 0xFU) == 0U && (((savedCfg & 0x200U) == 0U) || ((savedIo & 0x2U) == 0U))) {
            WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->Bos1921PwrBase + TLMM_IN_OUT_OFF), 2U);
            WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->Bos1921PwrBase + TLMM_CFG_OFF), TLMM_CFG_OUT_6MA_PU);
            drove = TRUE;
            HapDelayMs(5U);
        }
    }

    if (NT_SUCCESS(GeniI2cInit(Ctx->Bos1921Base, TRUE, &fwRev)) &&
        NT_SUCCESS(GeniI2cReadEx(Ctx->Bos1921Base, (UCHAR)BOS1921_ADDR, buf, 2U))) {
        Ctx->Bos1921Raw = (USHORT)(((USHORT)buf[0] << 8) | buf[1]);
        Ctx->Bos1921Present = (Ctx->Bos1921Raw != 0xFFFFU) ? TRUE : FALSE;
    }

    if (drove && !Ctx->Bos1921Present) {
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->Bos1921PwrBase + TLMM_CFG_OFF), savedCfg);
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->Bos1921PwrBase + TLMM_IN_OUT_OFF), savedIo);
    }
    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[Np05jHaptics] BOS1921@0x44 hub_i2c8: present=%u raw=0x%04X pwren=%u\n",
        Ctx->Bos1921Present, Ctx->Bos1921Raw, drove));
}

static NTSTATUS HapEvtPrepareHardware(_In_ WDFDEVICE Device, _In_ WDFCMRESLIST ResourcesRaw, _In_ WDFCMRESLIST ResourcesTranslated) {
    PHAPTIC_CTX ctx = GetHapticCtx(Device);
    ULONG count = WdfCmResourceListGetCount(ResourcesTranslated);
    ULONG fwRev = 0;

    /* Keep InD3=1 while probing hardware (cleared in HapEvtD0Entry under ctx->Lock) so VHF
     * callbacks active across PnP rebalance never race PrepareHardware I2C4 probing (HMI-09). */
    if (ctx->Lock != NULL) {
        WdfSpinLockAcquire(ctx->Lock);
        InterlockedExchange(&ctx->InD3, 1);
        WdfSpinLockRelease(ctx->Lock);
    } else {
        InterlockedExchange(&ctx->InD3, 1);
    }
    /* Preserve ctx->Irq[] and ctx->IrqConnected across PnP rebalance (WDF owns WDFINTERRUPT objects) */
    ctx->I2cConnCount = 0U;
    ctx->UseSpb       = FALSE;
    for (ULONG i = 0; i < HAP_SPB_MAX; i++) { ctx->SpbTarget[i] = NULL; ctx->I2cConnId[i].QuadPart = 0; }

    /* Pass 1: discover SPB I2C connection resources (I2cSerialBusV2 0x5A / 0x5B on \_SB.I2C4) */
    for (ULONG i = 0; i < count; i++) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR desc = WdfCmResourceListGetDescriptor(ResourcesTranslated, i);
        if (desc->Type == CmResourceTypeConnection &&
            desc->u.Connection.Class == CM_RESOURCE_CONNECTION_CLASS_SERIAL &&
            desc->u.Connection.Type == CM_RESOURCE_CONNECTION_TYPE_SERIAL_I2C) {
            if (ctx->I2cConnCount < HAP_SPB_MAX) {
                ctx->I2cConnId[ctx->I2cConnCount].LowPart  = desc->u.Connection.IdLowPart;
                ctx->I2cConnId[ctx->I2cConnCount].HighPart = desc->u.Connection.IdHighPart;
                ctx->I2cConnCount++;
            }
        }
    }
    ctx->UseSpb = (ctx->I2cConnCount > 0U) ? TRUE : FALSE;

    if (ctx->UseSpb) {
        /* ---- SPB mode: Windows I2C4 controller owns SE4. NEVER map 0x00990000 or call GeniI2cInit! ---- */
        for (ULONG i = 0; i < ctx->I2cConnCount; i++) {
            DECLARE_UNICODE_STRING_SIZE(path, RESOURCE_HUB_PATH_SIZE);
            WDF_OBJECT_ATTRIBUTES tattrs;
            WDF_IO_TARGET_OPEN_PARAMS params;
            WDF_OBJECT_ATTRIBUTES_INIT(&tattrs);
            tattrs.ParentObject = Device;
            if (!NT_SUCCESS(WdfIoTargetCreate(Device, &tattrs, &ctx->SpbTarget[i]))) {
                ctx->SpbTarget[i] = NULL;
                continue;
            }
            if (!NT_SUCCESS(RESOURCE_HUB_CREATE_PATH_FROM_ID(&path,
                    ctx->I2cConnId[i].LowPart, ctx->I2cConnId[i].HighPart))) {
                WdfObjectDelete(ctx->SpbTarget[i]);
                ctx->SpbTarget[i] = NULL;
                continue;
            }
            WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&params, &path, GENERIC_READ | GENERIC_WRITE);
            NTSTATUS openSt = STATUS_UNSUCCESSFUL;
            for (ULONG tries = 0; tries < 3U; tries++) {
                openSt = WdfIoTargetOpen(ctx->SpbTarget[i], &params);
                if (NT_SUCCESS(openSt)) break;
                HapDelayMs(20);
            }
            if (!NT_SUCCESS(openSt)) {
                WdfObjectDelete(ctx->SpbTarget[i]);
                ctx->SpbTarget[i] = NULL;
            }
        }
    }

    /* Pass 2: map optional reset-pin / BOS1921 MMIO (and legacy raw 0x00990000 ONLY when !UseSpb) */
    for (ULONG i = 0; i < count; i++) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR desc = WdfCmResourceListGetDescriptor(ResourcesTranslated, i);
        if (desc->Type != CmResourceTypeMemory) continue;
        ULONGLONG phys = (ULONGLONG)desc->u.Memory.Start.QuadPart;
        ULONG len = desc->u.Memory.Length;
        if (phys == 0x00990000ULL && ctx->UseSpb) continue; /* SPB mode: never touch raw I2C4 SE */
        PVOID mapped = MmMapIoSpaceEx(desc->u.Memory.Start, len, PAGE_READWRITE | PAGE_NOCACHE);
        if (mapped == NULL) continue;
        if (phys == 0x00990000ULL && ctx->I2cBase == NULL)      { ctx->I2cBase = mapped; ctx->I2cLen = len; }
        else if (phys == 0x0F1B6000ULL && ctx->LeftRstBase == NULL)  { ctx->LeftRstBase = mapped; ctx->LeftRstLen = len; }
        else if (phys == 0x0F1B2000ULL && ctx->RightRstBase == NULL) { ctx->RightRstBase = mapped; ctx->RightRstLen = len; }
        else if (phys == BOS1921_I2C_HUB8_PA && ctx->Bos1921Base == NULL)       { ctx->Bos1921Base = mapped; ctx->Bos1921Len = len; }
        else if (phys == BOS1921_PWREN_TLMM_PA && ctx->Bos1921PwrBase == NULL)  { ctx->Bos1921PwrBase = mapped; ctx->Bos1921PwrLen = len; }
        else                            { MmUnmapIoSpace(mapped, len); }
    }

    if (ctx->LeftRstBase == NULL) {
        PHYSICAL_ADDRESS pa; pa.QuadPart = 0x0F1B6000LL;
        ctx->LeftRstBase = MmMapIoSpaceEx(pa, 0x1000U, PAGE_READWRITE | PAGE_NOCACHE);
        if (ctx->LeftRstBase) ctx->LeftRstLen = 0x1000U;
    }
    if (ctx->RightRstBase == NULL) {
        PHYSICAL_ADDRESS pa; pa.QuadPart = 0x0F1B2000LL;
        ctx->RightRstBase = MmMapIoSpaceEx(pa, 0x1000U, PAGE_READWRITE | PAGE_NOCACHE);
        if (ctx->RightRstBase) ctx->RightRstLen = 0x1000U;
    }

    /* v3.8: Load soft linear LRA tuning defaults + optional Services\Np05jHaptics\Parameters overrides */
    ctx->StrengthPct = AW86938_SOFT_STRENGTH_DEF;
    ctx->BstVol      = AW86938_SOFT_BST_VOL_DEF;
    ctx->ClickWaveId = AW86938_SOFT_CLICK_WAVE_DEF;
    ctx->MaxContDrv2 = AW86938_SOFT_CONT_MAX_DEF;
    {
        WDFKEY pkey = NULL;
        if (NT_SUCCESS(WdfDriverOpenParametersRegistryKey(WdfGetDriver(), KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &pkey))) {
            UNICODE_STRING vn;
            ULONG v = 0;
            RtlInitUnicodeString(&vn, L"StrengthPct");
            if (NT_SUCCESS(WdfRegistryQueryULong(pkey, &vn, &v)) && v >= 10U && v <= 100U) ctx->StrengthPct = v;
            RtlInitUnicodeString(&vn, L"BstVol");
            if (NT_SUCCESS(WdfRegistryQueryULong(pkey, &vn, &v)) && v >= 5U && v <= 15U) ctx->BstVol = v;
            RtlInitUnicodeString(&vn, L"ClickWaveId");
            if (NT_SUCCESS(WdfRegistryQueryULong(pkey, &vn, &v)) && v >= 1U && v <= 6U) ctx->ClickWaveId = v;
            RtlInitUnicodeString(&vn, L"MaxContDrv2");
            if (NT_SUCCESS(WdfRegistryQueryULong(pkey, &vn, &v)) && v >= 10U && v <= AW86938_RATED_CONT_MAX) ctx->MaxContDrv2 = v;
            WdfRegistryClose(pkey);
        }
    }

    /* Step 1: capture the UEFI-left trim BEFORE the hardware reset wipes it */
    BOOLEAN i2cPreReady = FALSE;
    ctx->LeftTrimValid = FALSE;
    ctx->RightTrimValid = FALSE;
    if (ctx->UseSpb) {
        i2cPreReady = HapBusReady(ctx);
    } else if (ctx->I2cBase != NULL && NT_SUCCESS(GeniI2cInit(ctx->I2cBase, TRUE, &fwRev))) {
        i2cPreReady = TRUE;
    }
    if (i2cPreReady) {
        BOOLEAN leftAppsOwned  = (ctx->LeftRstBase == NULL) ||
            ((READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->LeftRstBase + TLMM_CFG_OFF)) & 0x1800U) != 0x0800U);
        BOOLEAN rightAppsOwned = (ctx->RightRstBase == NULL) ||
            ((READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->RightRstBase + TLMM_CFG_OFF)) & 0x1800U) != 0x0800U);
        if (leftAppsOwned) {
            CaptureUefiTrimLra(ctx, AW86938_ADDR_LEFT,  &ctx->LeftTrimLra,  &ctx->LeftTrimValid);
        }
        if (rightAppsOwned) {
            CaptureUefiTrimLra(ctx, AW86938_ADDR_RIGHT, &ctx->RightTrimLra, &ctx->RightTrimValid);
        }
    }
    /* Step 2: persist a fresh capture, or fall back to the value persisted on an earlier boot */
    HapSelectPreResetTrim(Device, &gHapLeftTrimValue,  &ctx->LeftTrimLra,  &ctx->LeftTrimValid,  &ctx->LeftTrimSrc);
    HapSelectPreResetTrim(Device, &gHapRightTrimValue, &ctx->RightTrimLra, &ctx->RightTrimValid, &ctx->RightTrimSrc);

    /* Step 3: RSTN pulse — LOW >= 3 ms, HIGH, 8 ms settle (I2CHapticDxe parity) BEFORE the chip-ID probe */
    HapPulseResetPins(ctx, HAP_RST_LEFT | HAP_RST_RIGHT);

    if (HapBusReady(ctx) && (ctx->UseSpb || i2cPreReady || NT_SUCCESS(GeniI2cInit(ctx->I2cBase, TRUE, &fwRev)))) {
        ctx->LeftReady  = ProbeAw86938Chip(ctx, AW86938_ADDR_LEFT,  &ctx->LeftQual);
        ctx->RightReady = ProbeAw86938Chip(ctx, AW86938_ADDR_RIGHT, &ctx->RightQual);
        ctx->LeftSeen   = ctx->LeftReady;
        ctx->RightSeen  = ctx->RightReady;
        /* Step 4: post-reset readback only if no captured / persisted trim exists */
        HapPostResetTrimFallback(ctx, AW86938_ADDR_LEFT,  ctx->LeftReady,  &ctx->LeftTrimLra,  &ctx->LeftTrimValid,  &ctx->LeftTrimSrc);
        HapPostResetTrimFallback(ctx, AW86938_ADDR_RIGHT, ctx->RightReady, &ctx->RightTrimLra, &ctx->RightTrimValid, &ctx->RightTrimSrc);
        if (ctx->LeftReady || ctx->RightReady) {
            /* v3.6.0.0: Only run audible F0 sweep if trim is not yet persisted/OTP-valid;
             * never vibrate or buzz unsolicited during Windows boot! */
            if (ctx->LeftReady && !ctx->LeftTrimValid) {
                UCHAR calTrim = 0;
                ctx->MeasuredF0L = Aw86938MeasureF0Dhz(ctx, AW86938_ADDR_LEFT);
                if (Aw86938ComputeF0TrimLra(ctx->MeasuredF0L, &calTrim)) {
                    ctx->LeftTrimLra   = calTrim;
                    ctx->LeftTrimValid = TRUE;
                    ctx->LeftTrimSrc   = HAP_TRIM_SRC_F0CAL;
                    HapTrimRegistrySave(Device, &gHapLeftTrimValue, calTrim);
                }
            }
            if (ctx->RightReady && !ctx->RightTrimValid) {
                UCHAR calTrim = 0;
                ctx->MeasuredF0R = Aw86938MeasureF0Dhz(ctx, AW86938_ADDR_RIGHT);
                if (Aw86938ComputeF0TrimLra(ctx->MeasuredF0R, &calTrim)) {
                    ctx->RightTrimLra   = calTrim;
                    ctx->RightTrimValid = TRUE;
                    ctx->RightTrimSrc   = HAP_TRIM_SRC_F0CAL;
                    HapTrimRegistrySave(Device, &gHapRightTrimValue, calTrim);
                }
            }
            LoadHapticRamBlob(ctx);
            HapApplyTrimsLocked(ctx);
            ctx->CachedVbatMv = Aw86938GetVbatMv(ctx, ctx->LeftReady ? AW86938_ADDR_LEFT : AW86938_ADDR_RIGHT);
            (VOID)KeQueryInterruptTimePrecise(&ctx->VbatSampleTicks);
        }
    }

    /* WP-4: optional GpioInt for INTN (creates only NULL slots; preserves existing WDFINTERRUPTs across rebalance) */
    HapCreateOptionalInterrupts(Device, ctx, ResourcesRaw, ResourcesTranslated);

    /* Optional BOS1921 (never fails the device; only when raw 0x009A0000 passed in legacy DSDT) */
    HapProbeBos1921(ctx);

    /* HMI-09: VHF SimpleHaptics lifecycle moved to HapEvtSelfManagedIoInit / HapEvtSelfManagedIoCleanup
     * so PnP resource rebalance NEVER calls VhfDelete(..., TRUE) inside ReleaseHardware (BSOD 0x9F). */

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[Np05jHaptics] v3.8.3 (BoundedS5D3Final+VhfSelfManagedIo Soft LRA Str=%lu%% Bst=0x%02lX Wave=#%lu MaxCont=0x%02lX SPB=%u/%u): L=%u R=%u TrimL=0x%02X(src%u) TrimR=0x%02X(src%u) Vbat=%lumV RAM=%u(%u B) VHF=%u IRQ=%u\n",
        ctx->StrengthPct, ctx->BstVol, ctx->ClickWaveId, ctx->MaxContDrv2,
        ctx->UseSpb, ctx->I2cConnCount, ctx->LeftReady, ctx->RightReady,
        ctx->LeftTrimLra, ctx->LeftTrimSrc, ctx->RightTrimLra, ctx->RightTrimSrc,
        ctx->CachedVbatMv, ctx->RamLoaded, ctx->RamBytes, ctx->VhfStarted, ctx->IrqConnected));
    return STATUS_SUCCESS;
}

static NTSTATUS HapEvtSelfManagedIoInit(_In_ WDFDEVICE Device) {
    PHAPTIC_CTX ctx = GetHapticCtx(Device);
    if (ctx->VhfHandle == NULL) {
        VHF_CONFIG vhfCfg;
        VHFHANDLE h = NULL;
        VHF_CONFIG_INIT(&vhfCfg, WdfDeviceWdmGetDeviceObject(Device),
            sizeof(gHapticsHidDescriptor), (PUCHAR)gHapticsHidDescriptor);
        vhfCfg.VendorID                        = 0x19D2;
        vhfCfg.ProductID                       = 0x0503;
        vhfCfg.VersionNumber                   = 0x0383;
        vhfCfg.VhfClientContext                = ctx;
        vhfCfg.EvtVhfAsyncOperationWriteReport = HapVhfWriteReport;
        if (NT_SUCCESS(VhfCreate(&vhfCfg, &h))) {
            if (NT_SUCCESS(VhfStart(h))) {
                ctx->VhfHandle  = h;
                ctx->VhfStarted = TRUE;
            } else {
                VhfDelete(h, TRUE);
            }
        }
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[Np05jHaptics] SelfManagedIoInit: VHF SimpleHaptics started=%u\n", ctx->VhfStarted));
    }
    return STATUS_SUCCESS;
}

static VOID HapEvtSelfManagedIoCleanup(_In_ WDFDEVICE Device) {
    PHAPTIC_CTX ctx = GetHapticCtx(Device);
    VHFHANDLE h = ctx->VhfHandle;
    ctx->VhfHandle  = NULL;
    ctx->VhfStarted = FALSE;
    if (h != NULL) {
        VhfDelete(h, TRUE);
    }
}

static NTSTATUS HapEvtD0Entry(_In_ WDFDEVICE Device, _In_ WDF_POWER_DEVICE_STATE PreviousState) {
    PHAPTIC_CTX ctx = GetHapticCtx(Device);
    if (PreviousState != WdfPowerDeviceD3Final && ctx->I2cLock != NULL) {
        ULONG fwRev = 0;
        WdfWaitLockAcquire(ctx->I2cLock, NULL);
        if (HapBusReady(ctx) && (ctx->UseSpb || NT_SUCCESS(GeniI2cInit(ctx->I2cBase, TRUE, &fwRev)))) {
            /*
             * WP-1B: after D3 / S0ix the AW86938 supply or RSTN may have dropped (trim + SRAM lost).
             * Re-probe chip ID (+ owned trim); on NACK / bad qual / trim mismatch pulse only that
             * chip's RSTN, re-probe, then the common path below re-uploads SRAM and re-applies trim.
             */
            ULONG mask = 0U;
            if (ctx->LeftSeen && (!ctx->LeftReady ||
                !HapChipStateIntact(ctx, AW86938_ADDR_LEFT, ctx->LeftTrimSrc, ctx->LeftTrimLra))) {
                mask |= HAP_RST_LEFT;
            }
            if (ctx->RightSeen && (!ctx->RightReady ||
                !HapChipStateIntact(ctx, AW86938_ADDR_RIGHT, ctx->RightTrimSrc, ctx->RightTrimLra))) {
                mask |= HAP_RST_RIGHT;
            }
            if (mask != 0U) {
                HapPulseResetPins(ctx, mask);
                if ((mask & HAP_RST_LEFT) != 0U) {
                    ctx->LeftReady = ProbeAw86938Chip(ctx, AW86938_ADDR_LEFT, &ctx->LeftQual);
                }
                if ((mask & HAP_RST_RIGHT) != 0U) {
                    ctx->RightReady = ProbeAw86938Chip(ctx, AW86938_ADDR_RIGHT, &ctx->RightQual);
                }
                ctx->D0ReinitCount++;
                KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                    "[Np05jHaptics] D0 re-init mask=0x%X -> L=%u R=%u (count=%u)\n",
                    mask, ctx->LeftReady, ctx->RightReady, ctx->D0ReinitCount));
                if (ctx->LeftReady)  Aw86938MiscParaInit(ctx, AW86938_ADDR_LEFT);
                if (ctx->RightReady) Aw86938MiscParaInit(ctx, AW86938_ADDR_RIGHT);
                UploadCachedRamLocked(ctx);
                HapApplyTrimsLocked(ctx);
            } else if (!ctx->RamLoaded && ctx->RamBlob != NULL) {
                UploadCachedRamLocked(ctx);
                HapApplyTrimsLocked(ctx);
            }
            if (ctx->LeftReady || ctx->RightReady) {
                ctx->CachedVbatMv = Aw86938GetVbatMv(ctx, ctx->LeftReady ? AW86938_ADDR_LEFT : AW86938_ADDR_RIGHT);
                (VOID)KeQueryInterruptTimePrecise(&ctx->VbatSampleTicks);
            }
        }
        WdfWaitLockRelease(ctx->I2cLock);
    }
    if (ctx->Lock != NULL) {
        WdfSpinLockAcquire(ctx->Lock);
        InterlockedExchange(&ctx->InD3, 0);
        WdfSpinLockRelease(ctx->Lock);
    } else {
        InterlockedExchange(&ctx->InD3, 0);
    }
    if (ctx->VbatTimer != NULL) {
        WdfTimerStart(ctx->VbatTimer, WDF_REL_TIMEOUT_IN_MS(30000));
    }
    return STATUS_SUCCESS;
}

static NTSTATUS HapEvtD0Exit(_In_ WDFDEVICE Device, _In_ WDF_POWER_DEVICE_STATE TargetState) {
    PHAPTIC_CTX ctx = GetHapticCtx(Device);
    if (ctx->Lock != NULL) {
        WdfSpinLockAcquire(ctx->Lock);
        InterlockedExchange(&ctx->InD3, 1);
        WdfSpinLockRelease(ctx->Lock);
    } else {
        InterlockedExchange(&ctx->InD3, 1);
    }
    WdfTimerStop(ctx->VbatTimer, TRUE);
    if (TargetState >= WdfPowerDeviceD3Final) {
        LARGE_INTEGER d3To;
        d3To.QuadPart = -1500000LL; /* 150 ms bounded S5 drain (never deadlock Restart on dead I2C4) */
        (VOID)KeWaitForSingleObject(&ctx->VbatIdleEvent, Executive, KernelMode, FALSE, &d3To);
        d3To.QuadPart = -1500000LL;
        (VOID)KeWaitForSingleObject(&ctx->PlayIdleEvent, Executive, KernelMode, FALSE, &d3To);
        WdfTimerStop(ctx->StopTimer, TRUE);
        d3To.QuadPart = -1500000LL;
        (VOID)KeWaitForSingleObject(&ctx->StopIdleEvent, Executive, KernelMode, FALSE, &d3To);
    } else {
        WdfWorkItemFlush(ctx->VbatWorkItem);
        /* Flush PlayWorkItem BEFORE stopping StopTimer so PlayWorkItem cannot re-arm StopTimer in D3! */
        WdfWorkItemFlush(ctx->PlayWorkItem);
        WdfTimerStop(ctx->StopTimer, TRUE);
        WdfWorkItemFlush(ctx->StopWorkItem);
    }
    if (ctx->I2cLock != NULL) {
        LONGLONG lockTo = WDF_REL_TIMEOUT_IN_MS(200);
        NTSTATUS lSt = (TargetState >= WdfPowerDeviceD3Final)
            ? WdfWaitLockAcquire(ctx->I2cLock, &lockTo)
            : WdfWaitLockAcquire(ctx->I2cLock, NULL);
        if (lSt == STATUS_SUCCESS) {
            if (HapBusReady(ctx) && (TargetState < WdfPowerDeviceD3Final || ctx->ActiveMask != 0U)) {
                if (ctx->LeftReady)  Aw86938StopOne(ctx, AW86938_ADDR_LEFT);
                if (ctx->RightReady) Aw86938StopOne(ctx, AW86938_ADDR_RIGHT);
            }
            ctx->ActiveMask = 0;
            WdfWaitLockRelease(ctx->I2cLock);
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS HapEvtReleaseHardware(_In_ WDFDEVICE Device, _In_ WDFCMRESLIST ResourcesTranslated) {
    PHAPTIC_CTX ctx = GetHapticCtx(Device);
    UNREFERENCED_PARAMETER(ResourcesTranslated);
    if (ctx->Lock != NULL) {
        WdfSpinLockAcquire(ctx->Lock);
        InterlockedExchange(&ctx->InD3, 1);
        WdfSpinLockRelease(ctx->Lock);
    } else {
        InterlockedExchange(&ctx->InD3, 1);
    }
    /* HMI-09: VHF handle is preserved across PnP rebalance and deleted once in HapEvtSelfManagedIoCleanup.
     * InD3=1 (set under ctx->Lock above) ensures HapVhfWriteReport stays a safe no-op across rebalance. */
    WdfTimerStop(ctx->VbatTimer, TRUE);
    WdfWorkItemFlush(ctx->VbatWorkItem);
    WdfWorkItemFlush(ctx->PlayWorkItem);
    WdfTimerStop(ctx->StopTimer, TRUE);
    WdfWorkItemFlush(ctx->StopWorkItem);
    if (ctx->I2cLock != NULL) {
        WdfWaitLockAcquire(ctx->I2cLock, NULL);
        if (HapBusReady(ctx)) {
            if (ctx->LeftReady)  Aw86938StopOne(ctx, AW86938_ADDR_LEFT);
            if (ctx->RightReady) Aw86938StopOne(ctx, AW86938_ADDR_RIGHT);
        }
        ctx->LeftReady  = FALSE;
        ctx->RightReady = FALSE;
        ctx->RamLoaded  = FALSE;
        ctx->ActiveMask = 0;
        if (ctx->I2cBase != NULL) {
            MmUnmapIoSpace(ctx->I2cBase, ctx->I2cLen);
            ctx->I2cBase = NULL;
        }
        for (ULONG i = 0; i < HAP_SPB_MAX; i++) {
            if (ctx->SpbTarget[i] != NULL) {
                WdfIoTargetClose(ctx->SpbTarget[i]);
                WdfObjectDelete(ctx->SpbTarget[i]);
                ctx->SpbTarget[i] = NULL;
            }
        }
        ctx->UseSpb = FALSE;
        ctx->I2cConnCount = 0U;
        WdfWaitLockRelease(ctx->I2cLock);
    } else {
        if (ctx->I2cBase != NULL) {
            MmUnmapIoSpace(ctx->I2cBase, ctx->I2cLen);
            ctx->I2cBase = NULL;
        }
        for (ULONG i = 0; i < HAP_SPB_MAX; i++) {
            if (ctx->SpbTarget[i] != NULL) {
                WdfIoTargetClose(ctx->SpbTarget[i]);
                WdfObjectDelete(ctx->SpbTarget[i]);
                ctx->SpbTarget[i] = NULL;
            }
        }
        ctx->UseSpb = FALSE;
        ctx->I2cConnCount = 0U;
    }
    if (ctx->RamBlob)      { ExFreePoolWithTag(ctx->RamBlob, 'RPAH'); ctx->RamBlob = NULL; ctx->RamBytes = 0; }
    if (ctx->LeftRstBase)  { MmUnmapIoSpace(ctx->LeftRstBase, ctx->LeftRstLen); ctx->LeftRstBase = NULL; }
    if (ctx->RightRstBase) { MmUnmapIoSpace(ctx->RightRstBase, ctx->RightRstLen); ctx->RightRstBase = NULL; }
    if (ctx->Bos1921Base)    { MmUnmapIoSpace(ctx->Bos1921Base, ctx->Bos1921Len); ctx->Bos1921Base = NULL; }
    if (ctx->Bos1921PwrBase) { MmUnmapIoSpace(ctx->Bos1921PwrBase, ctx->Bos1921PwrLen); ctx->Bos1921PwrBase = NULL; }
    ctx->Bos1921Probed = FALSE;
    ctx->Bos1921Present = FALSE;
    /* WDFINTERRUPT objects are owned by WDF: preserve ctx->Irq[] across PnP rebalance (never duplicate!) */
    return STATUS_SUCCESS;
}

static NTSTATUS HapEvtDeviceAdd(_In_ WDFDRIVER Driver, _Inout_ PWDFDEVICE_INIT DeviceInit) {
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_TIMER_CONFIG timerCfg;
    WDF_WORKITEM_CONFIG wiCfg;
    WDF_IO_QUEUE_CONFIG qCfg;
    WDFDEVICE device;
    PHAPTIC_CTX ctx;
    NTSTATUS status;
    UNICODE_STRING symLink;
    UNREFERENCED_PARAMETER(Driver);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware      = HapEvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware      = HapEvtReleaseHardware;
    pnp.EvtDeviceD0Entry              = HapEvtD0Entry;
    pnp.EvtDeviceD0Exit               = HapEvtD0Exit;
    pnp.EvtDeviceSelfManagedIoInit    = HapEvtSelfManagedIoInit;
    pnp.EvtDeviceSelfManagedIoCleanup = HapEvtSelfManagedIoCleanup;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    /* PnP FDO remains unnamed; device stack SDDL is applied via INF [DDInstall.HW] HKR,,Security */

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, HAPTIC_CTX);
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) return status;

    ctx = GetHapticCtx(device);
    InterlockedExchange(&ctx->InD3, 1);
    KeInitializeEvent(&ctx->VbatIdleEvent, NotificationEvent, TRUE);
    KeInitializeEvent(&ctx->PlayIdleEvent, NotificationEvent, TRUE);
    KeInitializeEvent(&ctx->StopIdleEvent, NotificationEvent, TRUE);
    RtlInitUnicodeString(&symLink, NP05J_HAPTICS_SYMLINK);
    (VOID)WdfDeviceCreateSymbolicLink(device, &symLink);

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs); attrs.ParentObject = device;
    status = WdfSpinLockCreate(&attrs, &ctx->Lock); if (!NT_SUCCESS(status)) return status;

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs); attrs.ParentObject = device;
    status = WdfWaitLockCreate(&attrs, &ctx->I2cLock); if (!NT_SUCCESS(status)) return status;

    WDF_WORKITEM_CONFIG_INIT(&wiCfg, HapPlayWorkItemFunc);
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs); attrs.ParentObject = device;
    status = WdfWorkItemCreate(&wiCfg, &attrs, &ctx->PlayWorkItem); if (!NT_SUCCESS(status)) return status;

    WDF_WORKITEM_CONFIG_INIT(&wiCfg, HapStopWorkItemFunc);
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs); attrs.ParentObject = device;
    status = WdfWorkItemCreate(&wiCfg, &attrs, &ctx->StopWorkItem); if (!NT_SUCCESS(status)) return status;

    WDF_WORKITEM_CONFIG_INIT(&wiCfg, HapVbatWorkItemFunc);
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs); attrs.ParentObject = device;
    status = WdfWorkItemCreate(&wiCfg, &attrs, &ctx->VbatWorkItem); if (!NT_SUCCESS(status)) return status;

    WDF_TIMER_CONFIG_INIT(&timerCfg, HapStopTimerFunc);
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs); attrs.ParentObject = device;
    status = WdfTimerCreate(&timerCfg, &attrs, &ctx->StopTimer); if (!NT_SUCCESS(status)) return status;

    WDF_TIMER_CONFIG_INIT_PERIODIC(&timerCfg, HapVbatTimerFunc, 30000);
    timerCfg.TolerableDelay = 5000;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs); attrs.ParentObject = device;
    status = WdfTimerCreate(&timerCfg, &attrs, &ctx->VbatTimer); if (!NT_SUCCESS(status)) return status;

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchSequential);
    qCfg.PowerManaged       = WdfFalse;
    qCfg.EvtIoDeviceControl = HapEvtIoDeviceControl;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ExecutionLevel = WdfExecutionLevelPassive;
    return WdfIoQueueCreate(device, &qCfg, &attrs, WDF_NO_HANDLE);
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath) {
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, HapEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
