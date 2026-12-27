/*
 * Np05jAudioAmp.c — WDF Dual NXP TFA9874 Smart Speaker Amplifier Driver (v3.5.0.0)
 * Target: nubia REDMAGIC Astra (NP05J, SM8750) — ACPI\NXP9874 (I2C Hub SE3 0x0098C000, @0x34 & @0x35)
 *
 * v3.5.0.0:
 *   - Eliminates stale on-disk \SystemRoot\Temp\adcm_lpass.ok gating everywhere; introduces volatile
 *     LivePrmActive (0 at boot/D0Exit/'S'/'0', 1 only on 'R'/'1' in D0 while ADCM1 interface is live).
 *   - Adds opt-in EnableWcd9395SafeInit DWORD (default 0) under Services\Np05jAudioAmp\Parameters;
 *     when 0, zero TX_MACRO/VA_MACRO/SWR2/GPIO101 MMIO is issued (preserving v3.4.0.0 safety).
 *   - When EnableWcd9395SafeInit=1 AND LivePrmActive=1 AND TfaIsLpassAllowed AND ADCM1 live, runs
 *     TB522FU-aligned WCD9395 mic init: read-only cmd_db (0x81C60000) rail check (S3G 1904mV ->
 *     L15B 1800mV -> BOB1 3032mV), SWR2 both banks 0x101C=0x0F & 0x105C=0x0F, WCD939x defaults
 *     0x3029=0x55/0x3136=0x00/0x346D=0x0E, 10 ms precharge after 0x3001=0xC0, 2 ms after
 *     0x3025=0x64, TX_MACRO 0x00D0=0/0x00D4=0/0x042C=0x0A, never reading 0x5024 as sync barrier.
 *   - Keeps I2C3 TFA9874 SmartPA speaker path 100% untouched.
 *   - Transport = Windows SPB (Resource Hub) for BOTH amplifiers. The ACPI\NXP9874 device must expose
 *     two I2cSerialBusV2 connection resources on "\\_SB.I2C3" in its _CRS, in this exact order:
 *         CmResourceTypeConnection #0 (SERIAL/I2C) -> SpbTarget[0] -> 0x34 (TFA0, "Left",  cnt "speakerR")
 *         CmResourceTypeConnection #1 (SERIAL/I2C) -> SpbTarget[1] -> 0x35 (TFA1, "Right", cnt "speaker")
 *     (The Resource Hub connection ID does not carry the slave address, so the mapping is purely by
 *      resource order. A single connection resource => only 0x34 is reachable; 0x35 reports absent.)
 *   - When >= 1 SPB connection resource exists the driver NEVER maps or touches the raw GENI SE
 *     registers at 0x0098C000 and NEVER calls GeniI2cInit (the Windows I2C3 controller owns the SE).
 *     It also publishes \KernelObjects\Np05jI2c3SpbOwned so legacy raw users (e.g. Np05jRgbLed on an
 *     old DSDT) refuse to poke the SE while SPB owns the bus.
 *   - Legacy raw GENI fallback (direct 0x0098C000) is used ONLY when the device has ZERO SPB connection
 *     resources (DSDT without I2C3). Every raw transaction runs inside a bus session that holds the
 *     cross-driver \KernelObjects\Np05jI2c3RawGeniLock and is refused while any SPB owner exists.
 *   - Embeds all 51 ZTE tfa98xx.cnt bitfields (Left @ 0x34 "speakerR" & Right @ 0x35 "speaker",
 *     TDM config 0x20..0x27 & boost peak 0x70[6:3]) directly so no external tfa98xx.cnt file is needed,
 *     while preserving optional \SystemRoot\System32\drivers\tfa98xx.cnt override if present.
 *   - Lazy SPB target/revision recovery, 250 ms SPB I2C timeouts, post-BCLK 150 ms fast re-arm,
 *     continuous active-stream PLL watchdog, and S0ix D0Exit/D0Entry recovery.
 *   - Exposes \\.\Np05jAudioAmp with IOCTL_NP05J_AMP_SET_PROFILE (0x812), GET_STATUS (0x813),
 *     TFA_GET_DIAG (0x814), REINIT (0x815), REARM (0x816), MIC_INIT (0x817 -> STATUS_NOT_SUPPORTED),
 *     MIC_DIAG (0x818 cached diag), BTSWR_CMD (0x820 fail-closed), SMARTPA_TELEM (0x821).
 */

#include <ntddk.h>
#include <wdf.h>
#include <spb.h>
#define RESHUB_USE_HELPER_ROUTINES
#include <reshub.h>
#include "../Common/Np05jHwBus.h"

/* ============================================================================
 * I2C3 (QUP I2C Hub SE3 @ 0x0098C000) cross-driver arbitration (shared contract with Np05jRgbLed)
 *   NP05J_I2C3_RAW_LOCK_NAME   : SynchronizationEvent used as a binary semaphore around every legacy
 *                                raw-GENI bus session (Np05jAudioAmp + Np05jRgbLed).
 *   NP05J_I2C3_SPB_MARKER_NAME : NotificationEvent that exists while any NP05J driver owns I2C3 via
 *                                SPB. While it exists, raw-GENI sessions are refused.
 * ============================================================================ */
#define NP05J_I2C3_RAW_LOCK_NAME     L"\\KernelObjects\\Np05jI2c3RawGeniLock"
#define NP05J_I2C3_SPB_MARKER_NAME   L"\\KernelObjects\\Np05jI2c3SpbOwned"
#define NP05J_I2C3_RAW_LOCK_WAIT_MS  250LL

NTSYSAPI NTSTATUS NTAPI ZwCreateEvent(
    _Out_ PHANDLE EventHandle, _In_ ACCESS_MASK DesiredAccess,
    _In_opt_ POBJECT_ATTRIBUTES ObjectAttributes, _In_ EVENT_TYPE EventType, _In_ BOOLEAN InitialState);

typedef struct _NP05J_I2C3_ARB {
    HANDLE  RawLockHandle;
    PKEVENT RawLock;          /* NULL if the named lock could not be created (legacy behaviour) */
    HANDLE  SpbMarkerHandle;  /* non-NULL only while THIS driver owns I2C3 via SPB */
} NP05J_I2C3_ARB;

static NTSTATUS Np05jArbCreateEvent(
    _In_z_ PCWSTR Name, _In_ EVENT_TYPE Type, _In_ BOOLEAN Initial,
    _Out_ PHANDLE OutHandle, _Out_opt_ PKEVENT *OutEvent)
{
    UNICODE_STRING n;
    OBJECT_ATTRIBUTES oa;
    HANDLE h = NULL;
    NTSTATUS st;

    *OutHandle = NULL;
    if (OutEvent != NULL) *OutEvent = NULL;
    RtlInitUnicodeString(&n, Name);
    InitializeObjectAttributes(&oa, &n, OBJ_KERNEL_HANDLE | OBJ_OPENIF, NULL, NULL);
    st = ZwCreateEvent(&h, EVENT_ALL_ACCESS, &oa, Type, Initial); /* OPENIF: shared with peer driver */
    if (!NT_SUCCESS(st)) return st;
    if (OutEvent != NULL) {
        PKEVENT ev = NULL;
        st = ObReferenceObjectByHandle(h, EVENT_ALL_ACCESS, *ExEventObjectType, KernelMode, (PVOID *)&ev, NULL);
        if (!NT_SUCCESS(st)) { ZwClose(h); return st; }
        *OutEvent = ev;
    }
    *OutHandle = h;
    return STATUS_SUCCESS;
}

static BOOLEAN Np05jArbSpbOwnedByAnyone(VOID)
{
    UNICODE_STRING n;
    OBJECT_ATTRIBUTES oa;
    HANDLE h = NULL;
    RtlInitUnicodeString(&n, NP05J_I2C3_SPB_MARKER_NAME);
    InitializeObjectAttributes(&oa, &n, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NT_SUCCESS(ZwOpenEvent(&h, SYNCHRONIZE, &oa))) {
        ZwClose(h);
        return TRUE;
    }
    return FALSE;
}

/* Raw-GENI mode only: open the shared raw lock (best effort). */
static VOID Np05jArbOpenRawLock(_Inout_ NP05J_I2C3_ARB *Arb)
{
    if (Arb->RawLock == NULL) {
        (VOID)Np05jArbCreateEvent(NP05J_I2C3_RAW_LOCK_NAME, SynchronizationEvent, TRUE,
                                  &Arb->RawLockHandle, &Arb->RawLock);
    }
}

/* SPB mode: publish ownership, then drain any in-flight raw session of a peer driver. */
static VOID Np05jArbClaimSpb(_Inout_ NP05J_I2C3_ARB *Arb)
{
    HANDLE lockH = NULL;
    PKEVENT lock = NULL;
    if (Arb->SpbMarkerHandle == NULL) {
        (VOID)Np05jArbCreateEvent(NP05J_I2C3_SPB_MARKER_NAME, NotificationEvent, TRUE,
                                  &Arb->SpbMarkerHandle, NULL);
    }
    if (NT_SUCCESS(Np05jArbCreateEvent(NP05J_I2C3_RAW_LOCK_NAME, SynchronizationEvent, TRUE, &lockH, &lock))) {
        LARGE_INTEGER to;
        to.QuadPart = -(NP05J_I2C3_RAW_LOCK_WAIT_MS * 10000LL);
        if (KeWaitForSingleObject(lock, Executive, KernelMode, FALSE, &to) == STATUS_SUCCESS) {
            (VOID)KeSetEvent(lock, IO_NO_INCREMENT, FALSE);
        }
        ObDereferenceObject(lock);
        ZwClose(lockH);
    }
}

/* Raw-GENI session begin: refused while any SPB owner exists; serialized with peer raw users. PASSIVE_LEVEL. */
static NTSTATUS Np05jArbRawAcquire(_Inout_ NP05J_I2C3_ARB *Arb)
{
    if (Arb->SpbMarkerHandle != NULL || Np05jArbSpbOwnedByAnyone()) return STATUS_DEVICE_BUSY;
    if (Arb->RawLock != NULL) {
        LARGE_INTEGER to;
        to.QuadPart = -(NP05J_I2C3_RAW_LOCK_WAIT_MS * 10000LL);
        if (KeWaitForSingleObject(Arb->RawLock, Executive, KernelMode, FALSE, &to) != STATUS_SUCCESS) {
            return STATUS_IO_TIMEOUT;
        }
        if (Np05jArbSpbOwnedByAnyone()) { /* SPB owner appeared while we waited */
            (VOID)KeSetEvent(Arb->RawLock, IO_NO_INCREMENT, FALSE);
            return STATUS_DEVICE_BUSY;
        }
    }
    return STATUS_SUCCESS;
}

static VOID Np05jArbRawRelease(_Inout_ NP05J_I2C3_ARB *Arb)
{
    if (Arb->RawLock != NULL) (VOID)KeSetEvent(Arb->RawLock, IO_NO_INCREMENT, FALSE);
}

static VOID Np05jArbClose(_Inout_ NP05J_I2C3_ARB *Arb)
{
    if (Arb->SpbMarkerHandle != NULL) { ZwClose(Arb->SpbMarkerHandle); Arb->SpbMarkerHandle = NULL; }
    if (Arb->RawLock != NULL)         { ObDereferenceObject(Arb->RawLock); Arb->RawLock = NULL; }
    if (Arb->RawLockHandle != NULL)   { ZwClose(Arb->RawLockHandle); Arb->RawLockHandle = NULL; }
}
#define TFA9874_ADDR_LEFT           0x34U
#define TFA9874_ADDR_RIGHT          0x35U

#define TFA9874_REG_SYS_CONTROL0    0x00U
#define TFA9874_REG_SYS_CONTROL1    0x01U
#define TFA9874_REG_REVISION        0x03U
#define TFA9874_REG_TDM_CONFIG0     0x20U
#define TFA9874_REG_TDM_CONFIG1     0x21U
#define TFA9874_REG_TDM_CONFIG2     0x22U
#define TFA9874_REG_AUDIO_CTRL      0x51U
#define TFA9874_REG_VOL_CTRL        0x52U
#define TFA9874_REG_BOOST_CTRL      0x70U

#define NP05J_AMP_SYMLINK           L"\\DosDevices\\Np05jAudioAmp"
#define IOCTL_NP05J_AMP_SET_PROFILE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x812, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_AMP_GET_STATUS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x813, METHOD_BUFFERED, FILE_ANY_ACCESS)
/* TFA diag IOCTLs (same codes/struct as retired Np05jRgbLed v2.16.0.0, now on \\.\Np05jAudioAmp) */
#define IOCTL_NP05J_TFA_GET_DIAG    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x814, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_TFA_REINIT      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x815, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_TFA_REARM       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x816, METHOD_BUFFERED, FILE_ANY_ACCESS)
/* WCD9395 Dual-Mic Engine IOCTLs (migrated from Np05jRgbLed v2.16.0.0 -> Np05jAudioAmp v2.3.2.0, WP-1A) */
#define IOCTL_NP05J_MIC_INIT        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x817, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_MIC_DIAG        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x818, METHOD_BUFFERED, FILE_ANY_ACCESS)
/* SM8750 BT SoundWire Master v2.1.0 Engine IOCTL (v2.7.0.0: Native ADSP aptX / aptX Adaptive Offload) */
#define IOCTL_NP05J_BTSWR_CMD       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820, METHOD_BUFFERED, FILE_ANY_ACCESS)
/* NXP TFA9874 SmartPA v3.0.0.0 Real-Time Closed-Loop Telemetry IOCTL */
#define IOCTL_NP05J_SMARTPA_TELEM   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x821, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* SM8750 NP05J Built-In Microphone Hardware (WCD9395 AMIC1+AMIC3 -> SWR2 -> TX_MACRO -> TX_CODEC_DMA_TX_3)
 * 100% verified against NP05J Linux DTS + sm8750.dtsi + pinctrl-sm8650-lpi.c + sdw_qcom.c + wcd939x.c!
 * NEVER touched at boot; requires EnableWcd9395SafeInit=1 + LivePrmActive=1 + LpassStandbyPaused=0 + ADCM1 live! */
#define SM8750_CMD_DB_PA            0x81C60000ULL /* NP05J aop_cmd_db_region@81c60000 (NOT 0x85FE0000!) */
#define SM8750_CMD_DB_SIZE          0x20000U
#define SM8750_CMD_DB_MAGIC         0x0C0330DBU
#define SM8750_TLMM_WCD_RST_PA      0x0F165000ULL /* APPS TLMM GPIO 101 (WCD9395 reset-n, active-low) */
#define SM8750_TLMM_WCD_RST_CFG     0x000003C0U   /* pull=0, func=0(gpio), drv=16mA(7<<6), oe=1(bit9) */
#define SM8750_LPASS_TLMM_PA        0x07760000ULL /* LPASS LPI TLMM (GPIO 0,1,2,14=TX SWR; GPIO 19,20=BT SWR) */
#define SM8750_LPASS_TLMM_SIZE      0x20000U
#define SM8750_LPI_SWR_CLK_CFG      0x00000844U   /* func=1, drv=4mA(1<<6), pull=0(disable), slew=1(bit11) */
#define SM8750_LPI_SWR_DATA_CFG     0x00000846U   /* func=1, drv=4mA(1<<6), pull=2(keeper),  slew=1(bit11) */
#define SM8750_LPI_BTSWR_CLK_CFG    0x0000080CU   /* GPIO19: func=3, drv=2mA(0), pull=0(disable), slew=1(bit11) */
#define SM8750_LPI_BTSWR_DATA_CFG   0x0000080EU   /* GPIO20: func=3, drv=2mA(0), pull=2(keeper),  slew=1(bit11) */
#define SM8750_LPASS_VAMACRO_PA     0x07660000ULL
#define SM8750_LPASS_TXMACRO_PA     0x06AE0000ULL
#define SM8750_LPASS_SWR2_PA        0x07630000ULL
#define SM8750_LPASS_SWR2_SIZE      0x6000U
#define SM8750_LPASS_BTSWR_PA       0x06CA0000ULL /* bt_swr_mstr (swr_master_id=5, ee_val=1, 24.576MHz MCLK) */
#define SM8750_LPASS_BTSWR_SIZE     0x6000U
#define SM8750_GANGES_EA_LO         0x08170220U   /* WCN7851 Peach (Ganges) SoundWire EA low 32b */
#define SM8750_GANGES_EA_HI         0x00000002U   /* WCN7851 Peach (Ganges) SoundWire EA high 16b */
#define TLMM_IN_OUT_OFF             0x04U

#define NP05J_BTSWR_OP_PROBE        0x00U
#define NP05J_BTSWR_OP_ENUMERATE    0x0FU
#define NP05J_BTSWR_OP_ENABLE_PORT  0x10U
#define NP05J_BTSWR_OP_DISABLE_PORT 0x11U
#define NP05J_BTSWR_OP_DEENUMERATE  0x12U

typedef struct _NP05J_BTSWR_REQ {
    ULONG Op;          /* 0=Probe, 0x0F=Enum, 0x10=EnablePort, 0x11=DisablePort, 0x12=DeEnum */
    ULONG PortId;      /* Slave port (1=RX, 4=TX; 0=auto from Direction) */
    ULONG Direction;   /* 1=RX (ADSP->BT DOUT), 0=TX (BT->ADSP DIN) */
    ULONG SampleRate;  /* 8000..384000 Hz */
} NP05J_BTSWR_REQ;

typedef struct _NP05J_BTSWR_RSP {
    ULONG DevNum;         /* +0x00: Logical SoundWire dev_num (1..11) */
    ULONG LastStatus;     /* +0x04: NTSTATUS */
    ULONG ClocksReady;    /* +0x08: 1 if ADCM1 live + LivePrmActive==1 + LpassStandbyPaused==0 */
    ULONG HwVer;          /* +0x0C: SWRM_COMP_HW_VERSION */
    ULONG CompParams;     /* +0x10: SWRM_COMP_PARAMS */
    ULONG LinkStatus;     /* +0x14: SWRM_LINK_STATUS(1) @ 0x5064 */
    ULONG McpStatus;      /* +0x18: SWRM_MCP_STATUS @ 0x104C */
    ULONG SlvStatus;      /* +0x1C: SWRM_MCP_SLV_STATUS @ 0x1090 */
    ULONG DevIdLo;        /* +0x20: SWRM_ENUMERATOR_SLAVE_DEV_ID_1(dev) */
    ULONG DevIdHi;        /* +0x24: SWRM_ENUMERATOR_SLAVE_DEV_ID_2(dev) */
    ULONG LpiGpio19;      /* +0x28: LPASS_TLMM GPIO19 (bt_swr_clk) */
    ULONG LpiGpio20;      /* +0x2C: LPASS_TLMM GPIO20 (bt_swr_data) */
    ULONG ActiveMask;     /* +0x30: Bit0=RX(mport1), Bit1=TX(mport5) */
    ULONG LastRate;       /* +0x34: Last configured sample rate */
    ULONG LastMportCtrl;  /* +0x38: Active SWRM_DP_PORT_CTRL_BANK readback */
    ULONG LastFrameCtrl;  /* +0x3C: Active SWRM_MCP_FRAME_CTRL_BANK readback */
} NP05J_BTSWR_RSP;
C_ASSERT(sizeof(NP05J_BTSWR_RSP) == 64U);

/* SM8750 APPS TLMM Primary MI2S (i2s0): GPIO 126..129 @ 0x0F17E000..0x0F181000 (EL1-safe APPS TLMM)
 * Verified against NP05J Linux DTS (pri_mi2s_active) + stock pinctrl-sun.ko / pinctrl-msm.ko:
 *   GPIO 126 = i2s0_sck, 127 = i2s0_data0, 128 = i2s0_data1, 129 = i2s0_ws (func=1)
 *   bias-disable, drive-strength=8mA (drv=3 << 6), oe=0; egpio_enable (bit 12) if egpio_present (bit 11) */
#define SM8750_TLMM_I2S0_PA         0x0F17E000ULL
#define SM8750_TLMM_I2S0_SIZE       0x4000U
#define SM8750_TLMM_I2S0_ACTIVE_CFG 0x000000C4U
#define SM8750_TLMM_EGPIO_PRESENT   (1U << 11)
#define SM8750_TLMM_EGPIO_ENABLE    (1U << 12)
#define TLMM_CFG_OFF                0x00U

#define TFA_WD_INTERVAL_MS          500U    /* 500 ms active SmartPA loop; adaptive 10 s / 30 s idle */

#define AMP_PROFILE_SPEAKER         0U
#define AMP_PROFILE_VOICE           1U
#define AMP_PROFILE_GAME            2U
#define AMP_PROFILE_STANDBY         3U

typedef struct _NP05J_AMP_PROFILE_REQ {
    ULONG  Profile;      /* 0=Speaker, 1=Voice, 2=Game, 3=Standby */
    ULONG  VolumePct;    /* 0..100 (100 = 0 dB full scale) */
} NP05J_AMP_PROFILE_REQ;

typedef struct _NP05J_AMP_STATUS {
    USHORT LeftRev;
    USHORT RightRev;
    ULONG  CurrentProfile;
    ULONG  VolumePct;
    ULONG  CntLoaded;
    ULONG  CntBytes;
    ULONG  CntRegWritesApplied;
} NP05J_AMP_STATUS;

typedef struct _NP05J_TFA_DIAG {
    USHORT LeftRev;
    USHORT RightRev;
    ULONG  CntLoaded;
    ULONG  CntSize;
    ULONG  WritesLeft;
    ULONG  WritesRight;
    /* Live register readback (16 regs): 00,01,02,04,10,11,13,14,15,17,20,21,22,23,26,61 */
    USHORT LeftRegs[16];
    USHORT RightRegs[16];
    /* SM8750 Primary MI2S (i2s0) APPS TLMM GPIO 126..129 CTL regs: pre-mux & live */
    ULONG  I2sTlmmPre[4];
    ULONG  I2sTlmmCur[4];
} NP05J_TFA_DIAG;
C_ASSERT(sizeof(NP05J_TFA_DIAG) == 116U);

typedef struct _NP05J_TFA_DIAG_V2 {
    NP05J_TFA_DIAG Base;
    ULONG          Version;
    ULONG          StructSize;
    USHORT         LeftReg16;
    USHORT         RightReg16;
    LONG           LeftTempC;
    LONG           RightTempC;
    USHORT         LeftMtp0F0;
    USHORT         RightMtp0F0;
    USHORT         LeftRe25Mohm;
    USHORT         RightRe25Mohm;
    UCHAR          LeftMtpEx;
    UCHAR          RightMtpEx;
    UCHAR          LeftMtpValid;
    UCHAR          RightMtpValid;
    USHORT         LeftFaultSticky0;
    USHORT         RightFaultSticky0;
    UCHAR          LeftOvds;
    UCHAR          RightOvds;
    UCHAR          LeftAttenSteps;
    UCHAR          RightAttenSteps;
    ULONG          LeftFaultCount;
    ULONG          RightFaultCount;
} NP05J_TFA_DIAG_V2;
C_ASSERT(sizeof(NP05J_TFA_DIAG_V2) == 164U);

typedef struct _NP05J_SMARTPA_TELEM {
    ULONG  Version;           /* 0x03000000 = NXP TFA9874 SmartPA Engine v3.0.0.0 */
    ULONG  StructSize;        /* sizeof(NP05J_SMARTPA_TELEM) = 96 */
    USHORT LeftRev;
    USHORT RightRev;
    USHORT LeftRe25Mohm;      /* Factory MTP Re25 (mOhm) */
    USHORT RightRe25Mohm;
    LONG   LeftTempC;         /* Live IC Die Temp (C) */
    LONG   RightTempC;
    ULONG  LeftVbatMv;        /* Live Battery Voltage (mV) from reg 0x15 */
    ULONG  RightVbatMv;
    ULONG  LeftVddpMv;        /* Live Smart Boost VDDP Voltage (mV) from reg 0x17 */
    ULONG  RightVddpMv;
    ULONG  LeftClipCount;     /* Hardware Class-D CLIPS (0x13[9]) trips */
    ULONG  RightClipCount;
    ULONG  LeftDcilCount;     /* Hardware DCDC Current-Limit DCIL (0x11[0]) trips */
    ULONG  RightDcilCount;
    ULONG  LeftFaultCount;    /* True polarity-verified faults (OTDS=0/UVDS=0/OVDS=0/OCDS=1/MANALARM=1) */
    ULONG  RightFaultCount;
    UCHAR  ActiveTdmspkg[2];  /* Current hardware reg 0x61[9:6] TDMSPKG */
    UCHAR  ThermalAtten[2];   /* Thermal/fault backoff steps */
    UCHAR  ClipAtten;         /* Synchronized L+R SmartPA hardware anti-clip backoff steps (0..4) */
    UCHAR  BatterySagAtten;   /* Low-battery sag guard steps (0..1) */
    UCHAR  SmartBoostActive;  /* Bit0=L DCDCA, Bit1=R DCDCA */
    UCHAR  SpeakerHealthMask; /* Bit0=L Re25 OK (3..16 Ohm), Bit1=R Re25 OK, Bit2=BattSafeguard ON, Bit3=DPSA ON */
    ULONG  SmartPaTicks;      /* Total closed-loop SmartPA evaluations */
    ULONG  Reserved[5];
} NP05J_SMARTPA_TELEM;
C_ASSERT(sizeof(NP05J_SMARTPA_TELEM) == 96U);

typedef struct _NP05J_MIC_DIAG {
    ULONG  StageReached;     /* 0=NotRun, 1=InterlockBlocked, 2=Gpio101, 3=LpiTlmm, 4=VaMacro, 5=TxMacroClk, 6=Swr2Link, 7=WcdEnum, 8=WcdCfg+BankSw, 9=TxMacroDecOK */
    ULONG  LastStatus;       /* NTSTATUS */
    ULONG  AdcmLive;         /* 1 if ADCM1 device interface is live in current boot */
    ULONG  LpassFlagOk;      /* 1 if volatile LivePrmActive==1 (live 'R'/'1' handshake, no stale file) */
    ULONG  Gpio101Cur;       /* low16=CFG, high16=IN_OUT */
    ULONG  LpiPinCfg[4];     /* GPIO 0, 1, 2, 14 live LPASS_TLMM CFG */
    ULONG  SwrHwVer;         /* SWR2 +0x0000 (expected 0x02010000) */
    ULONG  SwrLinkStatus;    /* SWR2 +0x5064 */
    ULONG  SwrMcpStatus;     /* SWR2 +0x104C (bit0 = active bank) */
    ULONG  SwrSlvStatus;     /* SWR2 +0x1090 (2 bits per dev 1..11) */
    ULONG  WcdDevNum;        /* Enumerated WCD9395 TX SoundWire dev_num (1..11) */
    ULONG  WcdDevIdLo;       /* SWRM_ENUMERATOR_SLAVE_DEV_ID_2(dev) */
    ULONG  WcdDevIdHi;       /* SWRM_ENUMERATOR_SLAVE_DEV_ID_1(dev) */
    UCHAR  WcdChipId[4];     /* WCD939X_DIGITAL_CHIP_ID0..3 (0x3401..0x3404) */
    UCHAR  WcdRegs[8];       /* ANA_BIAS, MICB1, MICB3, CH12_MUX, ANA_CLK, DIG_CLK, TX_MODE01, DP1_CH_EN */
    ULONG  TxMacroRegs[6];   /* MCLK_CTL, SWR_CTL, MUX1_CFG0, MUX2_CFG0, TX1_CTL, TX2_CTL */
    ULONG  VaMacroRegs[4];   /* VA_MACRO: 0x0000 MCLK, 0x0004 FS_CNT, 0x0008 SWR_CTL, 0x0080 TOP_CFG0 */
    ULONG  SwrExtraRegs[4];  /* SWR2: 0x0004 COMP_CFG, 0x0014 COMP_STAT, 0x0018 LM_EE, 0x5060 CLK_CTRL */
    /* v2.11 deep X-Ray telemetry (+132..+175, total 176 bytes) */
    ULONG  RouteProfile;     /* +132: active profile 0..5 */
    ULONG  SwrCompParams;    /* +136: SWR2 +0x0100 (bits[4:0]=dout, bits[9:5]=din) */
    ULONG  SwrPortCtrl[2];   /* +140: active bank [0]=DPn_PORT_CTRL, [1]=DPn_PORT_CTRL_2 (lane) */
    ULONG  TxExtraRegs[4];   /* +148: [0]=TX1_VOL, [1]=TX2_VOL, [2]=TX1_SEC2, [3]=SWR_AMIC0_CTL */
    UCHAR  WcdExtraRegs[8];  /* +164: 0x34AB MODE0, 0x34AC MODE1, 0x300E CH1, 0x300F CH2, 0x3086 SAR1, 0x3085 SAR2, 0x3026 MICB4, DP1_LANE_ACT */
    ULONG  ReservedV211;     /* +172 */
} NP05J_MIC_DIAG;
C_ASSERT(sizeof(NP05J_MIC_DIAG) == 176U);

/* NXP TFA98xx PM3_01 container binary header (verified extracted/firmware/np05j_blobs/tfa98xx.cnt) */
#pragma pack(push, 1)
typedef struct _TFA_CNT_HEADER {
    CHAR   Id[2];         /* +0x00: "PM" */
    CHAR   Version[2];    /* +0x02: "3_" */
    CHAR   SubVersion[2]; /* +0x04: "01" */
    ULONG  Size;          /* +0x06 */
    ULONG  Crc;           /* +0x0A */
    USHORT Rev;           /* +0x0E */
    CHAR   Customer[8];   /* +0x10 */
    CHAR   Application[8];/* +0x18 */
    CHAR   Type[8];       /* +0x20 */
    USHORT NDev;          /* +0x28 */
    USHORT NProf;         /* +0x2A */
    USHORT NLive;         /* +0x2C */
} TFA_CNT_HEADER;
#pragma pack(pop)
C_ASSERT(sizeof(TFA_CNT_HEADER) == 46U);

#define TFA_SPB_MAX                 2U

/* Resource-order -> 7-bit address map (WP-1A contract with DSDT \_SB.I2C3 TFA0/TFA1) */
static const UCHAR gTfaSpbAddrByIndex[TFA_SPB_MAX] = { TFA9874_ADDR_LEFT /* TFA0 */, TFA9874_ADDR_RIGHT /* TFA1 */ };

typedef struct _TFA_CTX {
    WDFDEVICE     Device;
    WDFIOTARGET   SpbTarget[TFA_SPB_MAX];   /* [0]=0x34, [1]=0x35 (CmResourceTypeConnection order) */
    LARGE_INTEGER I2cConnId[TFA_SPB_MAX];
    ULONG         I2cConnCount;             /* number of SERIAL/I2C connection resources (capped at 2) */
    BOOLEAN       UseSpb;                   /* TRUE when >= 1 SPB resource exists -> raw GENI forbidden */
    BOOLEAN       RawSessionActive;         /* raw mode only: TRUE while the I2C3 arbitration is held */
    NP05J_I2C3_ARB Arb;
    PVOID         GeniI2cBase;              /* raw fallback only (zero SPB resources) */
    SIZE_T        GeniI2cLen;
    USHORT        LeftRev;
    USHORT        RightRev;
    ULONG         CurrentProfile;
    ULONG         VolumePct;
    PUCHAR        CntBuffer;
    ULONG         CntSize;
    ULONG         CntRegWritesApplied;
    ULONG         CntWritesLeft;            /* per-amp cnt writes of the last full profile apply */
    ULONG         CntWritesRight;
    /* Primary MI2S (i2s0) APPS TLMM GPIO 126..129 pinmux (moved from Np05jRgbLed v2.16.0.0) */
    PVOID         I2sTlmmBase;
    SIZE_T        I2sTlmmLen;
    ULONG         I2sTlmmPre[4];
    /* 500 ms active SmartPA closed-loop / 10-30 s idle watchdog + fast 150 ms post-BCLK re-arm */
    WDFTIMER      WdTimer;
    WDFSPINLOCK   TimerLock;                /* Leaf spinlock serializing InD0 transitions & WdTimerStart */
    WDFWORKITEM   WdWorkItem;
    KEVENT        WdWorkIdleEvent;          /* Signaled when WdWorkItem is idle (bounded S5 D3Final drain) */
    volatile LONG WdWorkActive;
    volatile LONG InD0;
    volatile LONG D0Exiting;                /* 1 while D0Exit/ReleaseHardware is quiescing SPB/LPASS */
    volatile LONG LpassStandbyPaused;       /* 1 while qcadcm8480 released ADSP PRM clocks in S0ix ('S'/'R') */
    volatile LONG LivePrmActive;            /* 1 only after live 'R'/'1' in D0 while ADCM1 live; 0 on boot/D0Exit/'S'/'0' */
    ULONG         EnableWcd9395SafeInit;    /* Registry Parameters\EnableWcd9395SafeInit DWORD (default 0) */
    volatile LONG AmpStandbyPaused;         /* 1 while 'S' paused I2C3 speaker watchdog (decoupled from LPASS!) */
    volatile LONG AudioGateSeen;            /* qcadcm8480 stream gate has written at least once */
    volatile LONG AudioStreamActive;        /* 1 = stream playing, 0 = silent (amps intentionally PWDN) */
    volatile LONG StreamSyncPending;        /* 1 = deferred '1'/'0' stream gate sync if Lock contended */
    volatile LONG FastRearmPending;         /* 1 = wake BCLK/PLL re-arm check queued after 150 ms */
    volatile LONG MicCheckPending;          /* 1 = mic init / link check queued */
    ULONG         WdTick;
    ULONG         WdLockedStreak;
    ULONG         WdUnlockedStreak;
    WDFWAITLOCK   Lock;
    /* WCD9395 Dual-Mic Engine state (v2.4.0.0 retry + S0ix wake reset) */
    WDFWAITLOCK   MicLock;
    NP05J_MIC_DIAG MicDiag;
    BOOLEAN       MicReady;
    ULONG         MicInitAttempts;
    ULONG         MicVerifyTick;
    /* v3.0.0.0 NXP TFA9874 SmartPA Engine: true-polarity faults, CLIPS/DCIL AGC, thermal, Vbat/Vddp & MTP */
    USHORT        FaultSticky0[2];
    ULONG         FaultCount[2];
    USHORT        LastReg16[2];
    LONG          LastTempC[2];
    UCHAR         OvdsState[2];
    UCHAR         AttenSteps[2];
    UCHAR         CoolTicks[2];
    USHORT        Mtp0F0[2];
    USHORT        Re25Mohm[2];
    UCHAR         MtpEx[2];
    UCHAR         MtpValid[2];
    ULONG         LastVbatMv[2];
    ULONG         LastVddpMv[2];
    ULONG         ClipCount[2];
    ULONG         DcilCount[2];
    UCHAR         ClipAtten;
    UCHAR         ClipCleanTicks;
    UCHAR         BatterySagAtten;
    UCHAR         ActiveTdmspkg[2];
    UCHAR         SmartBoostMask;
    ULONG         SmartPaTicks;
    BOOLEAN       SmartPaRegWritten;
    volatile LONG SmartPaRegPublishPending;
    /* v2.7.0.0 SM8750 BT SoundWire Master v2.1.0 Engine state (serialized by MicLock) */
    BOOLEAN       BtSwrInited;
    UCHAR         BtSwrDevNum;
    UCHAR         BtSwrWcmdId;
    UCHAR         BtSwrRcmdId;
    ULONG         BtSwrActiveMask;
    UCHAR         BtSwrSlvPortIdx[2];       /* [0]=RX slvPortIdx (def 0), [1]=TX slvPortIdx (def 3) */
    NP05J_BTSWR_RSP BtSwrLastRsp;
} TFA_CTX, *PTFA_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(TFA_CTX, GetTfaCtx)

static __inline BOOLEAN TfaIsInD0(_In_ PTFA_CTX Ctx)
{
    return (InterlockedCompareExchange(&Ctx->InD0, 0, 0) != 0) ? TRUE : FALSE;
}

static __inline BOOLEAN TfaIsD0Exiting(_In_ PTFA_CTX Ctx)
{
    return (InterlockedCompareExchange(&Ctx->D0Exiting, 0, 0) != 0) ? TRUE : FALSE;
}

static __inline BOOLEAN TfaIsLpassAllowed(_In_ PTFA_CTX Ctx)
{
    return (TfaIsInD0(Ctx) && !TfaIsD0Exiting(Ctx) &&
            InterlockedCompareExchange(&Ctx->LpassStandbyPaused, 0, 0) == 0) ? TRUE : FALSE;
}

static VOID TfaStartWdTimerIfInD0(_In_ PTFA_CTX Ctx, _In_ ULONG Ms)
{
    if (Ctx->WdTimer == NULL) return;
    if (Ctx->TimerLock != NULL) WdfSpinLockAcquire(Ctx->TimerLock);
    if (TfaIsInD0(Ctx) && !TfaIsD0Exiting(Ctx) &&
        InterlockedCompareExchange(&Ctx->AmpStandbyPaused, 0, 0) == 0) {
        (VOID)WdfTimerStart(Ctx->WdTimer, WDF_REL_TIMEOUT_IN_MS(Ms));
    }
    if (Ctx->TimerLock != NULL) WdfSpinLockRelease(Ctx->TimerLock);
}

/* Bus session: no-op in SPB mode; acquires the cross-driver I2C3 raw arbitration in legacy mode. */
static NTSTATUS TfaBusBegin(_In_ PTFA_CTX Ctx)
{
    if (Ctx->UseSpb || Ctx->GeniI2cBase == NULL) return STATUS_SUCCESS;
    NTSTATUS st = Np05jArbRawAcquire(&Ctx->Arb);
    Ctx->RawSessionActive = NT_SUCCESS(st) ? TRUE : FALSE;
    return st;
}

static VOID TfaBusEnd(_In_ PTFA_CTX Ctx)
{
    if (Ctx->RawSessionActive) {
        Ctx->RawSessionActive = FALSE;
        Np05jArbRawRelease(&Ctx->Arb);
    }
}

static WDFIOTARGET TfaSpbTargetForAddr(_In_ PTFA_CTX Ctx, _In_ UCHAR Addr)
{
    for (ULONG i = 0; i < Ctx->I2cConnCount && i < TFA_SPB_MAX; i++) {
        if (gTfaSpbAddrByIndex[i] == Addr) return Ctx->SpbTarget[i];
    }
    return NULL;
}

static NTSTATUS TfaReadReg16(_In_ PTFA_CTX Ctx, _In_ UCHAR Addr, _In_ UCHAR Reg, _Out_ PUSHORT Value)
{
    *Value = 0;
    if (Ctx->UseSpb) {
        /* SPB mode: both 0x34 and 0x35 go through SpbTarget[idx]; never fall back to raw GENI */
        WDFIOTARGET tgt = TfaSpbTargetForAddr(Ctx, Addr);
        SPB_TRANSFER_LIST_AND_ENTRIES(2) seq;
        UCHAR rx[2] = { 0, 0 };
        WDF_MEMORY_DESCRIPTOR inDesc;
        WDF_REQUEST_SEND_OPTIONS opts;
        if (tgt == NULL) return STATUS_DEVICE_NOT_CONNECTED;
        SPB_TRANSFER_LIST_INIT(&(seq.List), 2);
        seq.List.Transfers[0] = SPB_TRANSFER_LIST_ENTRY_INIT_SIMPLE(SpbTransferDirectionToDevice, 0, &Reg, 1);
        seq.List.Transfers[1] = SPB_TRANSFER_LIST_ENTRY_INIT_SIMPLE(SpbTransferDirectionFromDevice, 0, rx, 2);
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, &seq, sizeof(seq));
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(250));
        NTSTATUS st = WdfIoTargetSendIoctlSynchronously(
            tgt, NULL, IOCTL_SPB_EXECUTE_SEQUENCE, &inDesc, NULL, &opts, NULL);
        if (NT_SUCCESS(st)) {
            *Value = (USHORT)(((USHORT)rx[0] << 8) | rx[1]);
        }
        return st;
    }
    if (Ctx->GeniI2cBase != NULL && Ctx->RawSessionActive) {
        return GeniI2cReadReg16Be(Ctx->GeniI2cBase, Addr, Reg, Value);
    }
    return STATUS_DEVICE_NOT_READY;
}

static NTSTATUS TfaWriteReg16(_In_ PTFA_CTX Ctx, _In_ UCHAR Addr, _In_ UCHAR Reg, _In_ USHORT Value)
{
    if (Ctx->UseSpb) {
        WDFIOTARGET tgt = TfaSpbTargetForAddr(Ctx, Addr);
        UCHAR tx[3] = { Reg, (UCHAR)(Value >> 8), (UCHAR)(Value & 0xFF) };
        WDF_MEMORY_DESCRIPTOR desc;
        WDF_REQUEST_SEND_OPTIONS opts;
        if (tgt == NULL) return STATUS_DEVICE_NOT_CONNECTED;
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&desc, tx, sizeof(tx));
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(250));
        return WdfIoTargetSendWriteSynchronously(tgt, NULL, &desc, NULL, &opts, NULL);
    }
    if (Ctx->GeniI2cBase != NULL && Ctx->RawSessionActive) {
        return GeniI2cWriteReg16Be(Ctx->GeniI2cBase, Addr, Reg, Value);
    }
    return STATUS_DEVICE_NOT_READY;
}

static NTSTATUS TfaWriteBitfield(_In_ PTFA_CTX Ctx, _In_ UCHAR Addr, _In_ USHORT BfCode, _In_ USHORT Val)
{
    /* NXP TFA2 bitfield encoding: bits[15:8]=reg, bits[7:4]=pos, bits[3:0]=len-1 */
    UCHAR  reg = (UCHAR)(BfCode >> 8);
    ULONG  pos = (BfCode >> 4) & 0xFU;
    ULONG  len = (BfCode & 0xFU) + 1U;
    USHORT cur = 0;
    if (pos + len > 16U) return STATUS_INVALID_PARAMETER;
    USHORT mask = (USHORT)(((1U << len) - 1U) << pos);

    NTSTATUS st = TfaReadReg16(Ctx, Addr, reg, &cur);
    if (!NT_SUCCESS(st)) return st;
    USHORT next = (USHORT)((cur & ~mask) | ((Val << pos) & mask));
    return TfaWriteReg16(Ctx, Addr, reg, next);
}

/* Load \SystemRoot\System32\drivers\tfa98xx.cnt at PASSIVE_LEVEL */
static VOID TfaLoadContainerFile(_In_ PTFA_CTX Ctx)
{
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE hFile = NULL;
    FILE_STANDARD_INFORMATION fsi;

    RtlInitUnicodeString(&path, L"\\SystemRoot\\System32\\drivers\\tfa98xx.cnt");
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    if (!NT_SUCCESS(ZwCreateFile(&hFile, GENERIC_READ, &oa, &iosb, NULL,
            FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0))) {
        return;
    }

    if (NT_SUCCESS(ZwQueryInformationFile(hFile, &iosb, &fsi, sizeof(fsi), FileStandardInformation)) &&
        fsi.EndOfFile.QuadPart >= (LONGLONG)sizeof(TFA_CNT_HEADER) &&
        fsi.EndOfFile.QuadPart <= 65536LL) {
        ULONG sz = (ULONG)fsi.EndOfFile.QuadPart;
        PUCHAR buf = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, sz, 'AFNT');
        if (buf != NULL) {
            if (NT_SUCCESS(ZwReadFile(hFile, NULL, NULL, NULL, &iosb, buf, sz, NULL, NULL)) &&
                iosb.Information == sz &&
                buf[0] == 'P' && buf[1] == 'M' && buf[2] == '3') {
                if (Ctx->CntBuffer != NULL) {
                    ExFreePoolWithTag(Ctx->CntBuffer, 'AFNT');
                }
                Ctx->CntBuffer = buf;
                Ctx->CntSize   = sz;
            } else {
                ExFreePoolWithTag(buf, 'AFNT');
            }
        }
    }
    ZwClose(hFile);
}

typedef struct _TFA_REG_PAIR {
    UCHAR  Reg;
    USHORT Val;
} TFA_REG_PAIR;

typedef struct _TFA_BF_PAIR {
    USHORT Bf;
    USHORT Val;
} TFA_BF_PAIR;

/* Goodix V1.16 rev 0x0C74 hardware defaults (verified on NP05J stereo playback) */
static const TFA_REG_PAIR gTfa9874Rev0c74Defaults[] = {
    { 0x02, 0x22C8 },
    { 0x52, 0x57DC },
    { 0x53, 0x003E },
    { 0x56, 0x0400 },
    { 0x61, 0x0110 },
    { 0x6F, 0x00A5 },
    { 0x70, 0x07F8 },
    { 0x73, 0x0047 },
    { 0x74, 0x5098 },
    { 0x75, 0x8D28 },
    { 0x80, 0x0000 },
    { 0x83, 0x0799 },
    { 0x84, 0x0081 },
};

/* Exact 51-entry ZTE tfa98xx.cnt device bitfields for DEV[0]@0x35 (Right, "speaker"):
 * sets TDM frame/slot layout (0x20..0x27), slot selection (0x26=0x01, 0x27=0x00), boost peak (0x70[6:3]=0x0A),
 * and full speaker tuning without requiring an external tfa98xx.cnt file on disk. */
static const TFA_BF_PAIR gTfa9874ZteBitfieldsRight[51] = {
    { 0x20C3U, 0x02U }, { 0x2144U, 0x1FU }, { 0x2224U, 0x1FU }, { 0x2330U, 0x01U }, { 0x2340U, 0x00U },
    { 0x26C3U, 0x01U }, { 0x2703U, 0x00U }, { 0x6802U, 0x03U }, { 0x0401U, 0x00U }, { 0x2603U, 0x01U },
    { 0x2643U, 0x00U }, { 0x2310U, 0x01U }, { 0x0240U, 0x00U }, { 0x6163U, 0x04U }, { 0x6123U, 0x0FU },
    { 0x6831U, 0x01U }, { 0x6851U, 0x02U }, { 0x0255U, 0x16U }, { 0x5257U, 0xBEU }, { 0x8790U, 0x00U },
    { 0x6505U, 0x01U }, { 0x5350U, 0x01U }, { 0x64E1U, 0x00U }, { 0x5690U, 0x00U }, { 0x6F02U, 0x05U },
    { 0x6F72U, 0x01U }, { 0x7071U, 0x03U }, { 0x7430U, 0x01U }, { 0x7494U, 0x08U }, { 0x75F0U, 0x01U },
    { 0x74F0U, 0x00U }, { 0x8001U, 0x00U }, { 0x8305U, 0x19U }, { 0x8364U, 0x1EU }, { 0x8453U, 0x04U },
    { 0x5150U, 0x00U }, { 0x5844U, 0x01U }, { 0x6F50U, 0x01U }, { 0x8510U, 0x01U }, { 0x8530U, 0x00U },
    { 0x8540U, 0x00U }, { 0x8801U, 0x02U }, { 0x8440U, 0x00U }, { 0xC4D0U, 0x00U }, { 0xB050U, 0x00U },
    { 0x7033U, 0x0AU }, { 0x7444U, 0x0AU }, { 0x7534U, 0x05U }, { 0x7584U, 0x10U }, { 0x7635U, 0x1EU },
    { 0x7695U, 0x3FU },
};

/* Exact 51-entry ZTE tfa98xx.cnt device bitfields for DEV[1]@0x34 (Left, "speakerR"):
 * distinct Left channel TDM slots (0x26C3=0, 0x2703=1, 0x2603=0, 0x2643=1) and boost peak (0x7033=0x0B). */
static const TFA_BF_PAIR gTfa9874ZteBitfieldsLeft[51] = {
    { 0x20C3U, 0x02U }, { 0x2144U, 0x1FU }, { 0x2224U, 0x1FU }, { 0x2330U, 0x01U }, { 0x2340U, 0x00U },
    { 0x26C3U, 0x00U }, { 0x2703U, 0x01U }, { 0x6802U, 0x03U }, { 0x0401U, 0x00U }, { 0x2603U, 0x00U },
    { 0x2643U, 0x01U }, { 0x2310U, 0x01U }, { 0x0240U, 0x00U }, { 0x6163U, 0x04U }, { 0x6123U, 0x0FU },
    { 0x6831U, 0x01U }, { 0x6851U, 0x02U }, { 0x0255U, 0x16U }, { 0x5257U, 0xBEU }, { 0x8790U, 0x00U },
    { 0x6505U, 0x01U }, { 0x5350U, 0x01U }, { 0x64E1U, 0x00U }, { 0x5690U, 0x00U }, { 0x6F02U, 0x05U },
    { 0x6F72U, 0x01U }, { 0x7071U, 0x03U }, { 0x7430U, 0x01U }, { 0x7494U, 0x08U }, { 0x75F0U, 0x01U },
    { 0x74F0U, 0x00U }, { 0x8001U, 0x00U }, { 0x8305U, 0x19U }, { 0x8364U, 0x1EU }, { 0x8453U, 0x04U },
    { 0x5150U, 0x00U }, { 0x5844U, 0x01U }, { 0x6F50U, 0x01U }, { 0x8510U, 0x01U }, { 0x8530U, 0x00U },
    { 0x8540U, 0x00U }, { 0x8801U, 0x02U }, { 0x8440U, 0x00U }, { 0xC4D0U, 0x00U }, { 0xB050U, 0x00U },
    { 0x7033U, 0x0BU }, { 0x7444U, 0x0AU }, { 0x7534U, 0x05U }, { 0x7584U, 0x10U }, { 0x7635U, 0x1EU },
    { 0x7695U, 0x3FU },
};

static VOID TfaDelayMs(_In_ ULONG Ms)
{
    LARGE_INTEGER itv;
    itv.QuadPart = -((LONGLONG)Ms * 10000LL);
    KeDelayExecutionThread(KernelMode, FALSE, &itv);
}

/* Abortable PASSIVE_LEVEL delay in 5 ms slices: returns FALSE immediately if InD0 drops to 0. */
static BOOLEAN TfaDelayMsAbortable(_In_ PTFA_CTX Ctx, _In_ ULONG Ms)
{
    ULONG rem = Ms;
    while (rem > 0U) {
        if (!TfaIsLpassAllowed(Ctx)) return FALSE;
        ULONG step = (rem > 5U) ? 5U : rem;
        TfaDelayMs(step);
        rem -= step;
    }
    return TfaIsLpassAllowed(Ctx);
}

/* True TFA9874 KEY1 (XOR with 0xFB seed) + KEY2 unlock so protected regs 0x52..0x88 accept writes */
static NTSTATUS TfaUnlockKeysLocked(_In_ PTFA_CTX Ctx, _In_ UCHAR Addr)
{
    USHORT seed = 0;
    NTSTATUS st = TfaWriteReg16(Ctx, Addr, 0x0FU, 0x5A6BU);
    if (!NT_SUCCESS(st)) return st;
    st = TfaReadReg16(Ctx, Addr, 0xFBU, &seed);
    if (!NT_SUCCESS(st)) return st;
    st = TfaWriteReg16(Ctx, Addr, 0xA0U, (USHORT)(seed ^ 0x005AU));
    if (!NT_SUCCESS(st)) return st;
    return TfaWriteReg16(Ctx, Addr, 0xA1U, 0x005AU);
}

/* Parse PM3_01 container descriptors starting at byte 46 (verified LE layout matching Np05jRgbLed):
 *   - Descriptor layout: type = (dsc >> 24) & 0xFF, offset = dsc & 0x00FFFFFF
 *   - Device descriptor (type 0): [0]=devLen, [2]=i2c_addr, items start at +12 (devLen-1 entries)
 *   - Regwrite (t=2): [0]=reg, [1..2]=LE val, [3..4]=LE mask; Bitfield (t=16): [0..1]=LE val, [2..3]=LE bf */
static ULONG TfaApplyCntProfile(
    _In_ PTFA_CTX Ctx,
    _In_ UCHAR Addr,
    _In_z_ const CHAR *ProfileSubstr,
    _In_ BOOLEAN IsStandby
    )
{
    ULONG applied = 0;
    if (Ctx->CntBuffer == NULL || Ctx->CntSize < sizeof(TFA_CNT_HEADER)) return 0;

    const TFA_CNT_HEADER *hdr = (const TFA_CNT_HEADER *)Ctx->CntBuffer;
    if (hdr->Id[0] != 'P' || hdr->Id[1] != 'M') return 0;

    ULONG dscOff = sizeof(TFA_CNT_HEADER); /* 46 */
    SIZE_T substrLen = strlen(ProfileSubstr);

    for (ULONG di = 0; di < (ULONG)hdr->NDev && dscOff + 4U <= Ctx->CntSize; di++, dscOff += 4U) {
        ULONG ddsc = *(const ULONG *)(Ctx->CntBuffer + dscOff);
        UCHAR dtype = (UCHAR)(ddsc >> 24);
        ULONG doff  = ddsc & 0x00FFFFFFU;
        if (dtype != 0U || doff + 12U > Ctx->CntSize) continue;

        UCHAR devLen = Ctx->CntBuffer[doff];
        UCHAR devI2c = Ctx->CntBuffer[doff + 2U];
        if (devI2c != Addr || devLen == 0U) continue;

        ULONG itemBase = doff + 12U;
        ULONG maxItems = (ULONG)devLen - 1U;
        for (ULONG k = 0; k < maxItems && (itemBase + k * 4U) + 4U <= Ctx->CntSize; k++) {
            if (TfaIsD0Exiting(Ctx)) return applied;
            ULONG item = *(const ULONG *)(Ctx->CntBuffer + itemBase + k * 4U);
            if (item == 0x06A5A5A5U || (item >> 24) == 6U) break;

            UCHAR itype = (UCHAR)(item >> 24);
            ULONG ioff  = item & 0x00FFFFFFU;

            if (!IsStandby && itype == 2U && ioff + 5U <= Ctx->CntSize) {
                UCHAR reg = Ctx->CntBuffer[ioff];
                if (reg == 0x0FU || reg == 0xA0U || reg == 0xA1U) continue;
                USHORT val  = (USHORT)(Ctx->CntBuffer[ioff + 1U] | ((USHORT)Ctx->CntBuffer[ioff + 2U] << 8));
                USHORT mask = (USHORT)(Ctx->CntBuffer[ioff + 3U] | ((USHORT)Ctx->CntBuffer[ioff + 4U] << 8));
                if (mask == 0xFFFFU) {
                    if (NT_SUCCESS(TfaWriteReg16(Ctx, Addr, reg, val))) applied++;
                } else {
                    USHORT cur = 0;
                    if (NT_SUCCESS(TfaReadReg16(Ctx, Addr, reg, &cur)) &&
                        NT_SUCCESS(TfaWriteReg16(Ctx, Addr, reg, (USHORT)((cur & ~mask) | (val & mask))))) {
                        applied++;
                    }
                }
            } else if (!IsStandby && itype == 16U && ioff + 4U <= Ctx->CntSize) {
                USHORT val = (USHORT)(Ctx->CntBuffer[ioff] | ((USHORT)Ctx->CntBuffer[ioff + 1U] << 8));
                USHORT bf  = (USHORT)(Ctx->CntBuffer[ioff + 2U] | ((USHORT)Ctx->CntBuffer[ioff + 3U] << 8));
                if (NT_SUCCESS(TfaWriteBitfield(Ctx, Addr, bf, val))) applied++;
            } else if (itype == 1U && ioff + 8U <= Ctx->CntSize) {
                ULONG nameDsc = *(const ULONG *)(Ctx->CntBuffer + ioff + 4U);
                UCHAR ntype   = (UCHAR)(nameDsc >> 24);
                ULONG noff    = nameDsc & 0x00FFFFFFU;
                if (ntype != 3U || noff + substrLen >= Ctx->CntSize) continue;

                const CHAR *pname = (const CHAR *)(Ctx->CntBuffer + noff);
                BOOLEAN match = TRUE;
                for (SIZE_T c = 0; c < substrLen; c++) {
                    if (pname[c] != ProfileSubstr[c]) { match = FALSE; break; }
                }
                if (match && pname[substrLen] != '\0' && pname[substrLen] != '.') {
                    match = FALSE;
                }
                if (!match) continue;

                ULONG plen = Ctx->CntBuffer[ioff];
                ULONG pbase = ioff + 8U;
                for (ULONG j = 0; j < plen && (pbase + j * 4U) + 4U <= Ctx->CntSize; j++) {
                    if (TfaIsD0Exiting(Ctx)) return applied;
                    ULONG pitem = *(const ULONG *)(Ctx->CntBuffer + pbase + j * 4U);
                    if (pitem == 0x06A5A5A5U || (pitem >> 24) == 6U) break;

                    UCHAR ptype = (UCHAR)(pitem >> 24);
                    ULONG poff  = pitem & 0x00FFFFFFU;
                    if (ptype == 17U) {
                        if (!IsStandby) break;
                        continue;
                    }
                    if (ptype == 2U && poff + 5U <= Ctx->CntSize) {
                        UCHAR reg = Ctx->CntBuffer[poff];
                        if (reg == 0x0FU || reg == 0xA0U || reg == 0xA1U) continue;
                        USHORT val  = (USHORT)(Ctx->CntBuffer[poff + 1U] | ((USHORT)Ctx->CntBuffer[poff + 2U] << 8));
                        USHORT mask = (USHORT)(Ctx->CntBuffer[poff + 3U] | ((USHORT)Ctx->CntBuffer[poff + 4U] << 8));
                        if (mask == 0xFFFFU) {
                            if (NT_SUCCESS(TfaWriteReg16(Ctx, Addr, reg, val))) applied++;
                        } else {
                            USHORT cur = 0;
                            if (NT_SUCCESS(TfaReadReg16(Ctx, Addr, reg, &cur)) &&
                                NT_SUCCESS(TfaWriteReg16(Ctx, Addr, reg, (USHORT)((cur & ~mask) | (val & mask))))) {
                                applied++;
                            }
                        }
                    } else if (ptype == 16U && poff + 4U <= Ctx->CntSize) {
                        USHORT val = (USHORT)(Ctx->CntBuffer[poff] | ((USHORT)Ctx->CntBuffer[poff + 1U] << 8));
                        USHORT bf  = (USHORT)(Ctx->CntBuffer[poff + 2U] | ((USHORT)Ctx->CntBuffer[poff + 3U] << 8));
                        if (NT_SUCCESS(TfaWriteBitfield(Ctx, Addr, bf, val))) applied++;
                    }
                }
                break;
            }
        }
        break;
    }
    return applied;
}

static VOID TfaStandbyBothLocked(_In_ PTFA_CTX Ctx)
{
    if (Ctx->LeftRev != 0U) {
        (VOID)TfaWriteBitfield(Ctx, TFA9874_ADDR_LEFT,  0x0030U, 0U); /* AMPE = 0 */
        (VOID)TfaWriteBitfield(Ctx, TFA9874_ADDR_LEFT,  0x0000U, 1U); /* PWDN = 1 */
    }
    if (Ctx->RightRev != 0U) {
        (VOID)TfaWriteBitfield(Ctx, TFA9874_ADDR_RIGHT, 0x0030U, 0U); /* AMPE = 0 */
        (VOID)TfaWriteBitfield(Ctx, TFA9874_ADDR_RIGHT, 0x0000U, 1U); /* PWDN = 1 */
    }
}

/* Authentic TFA9874 TDMSPKG volume control via reg 0x61[9:6] (bf 0x6163):
 *   4 = stock nominal 100% (0 dB), 3 = Game (+1.5 dB punch), 15 = max attenuation.
 * NEVER clobber protected analog/boost registers 0x51 or 0x70! */
static USHORT TfaComputeTdmspkg(_In_ ULONG Profile, _In_ ULONG VolPct)
{
    USHORT basePkg = (Profile == AMP_PROFILE_GAME) ? 3U : 4U;
    USHORT tdmspkg;
    if (VolPct > 100U) VolPct = 100U;
    tdmspkg = (VolPct == 0U) ? 15U : (USHORT)(basePkg + (((100U - VolPct) * (15U - basePkg)) / 100U));
    return (tdmspkg > 15U) ? 15U : tdmspkg;
}

/* Exact verified NP05J tfa9874_power_up() matching ZTE tfa98xx.cnt (BSSBY=1, DPSA=0, HPFBYP=0 -> zero gain pumping) */
static VOID TfaPowerUpOneLocked(_In_ PTFA_CTX Ctx, _In_ UCHAR Addr, _In_ USHORT Tdmspkg, _In_ BOOLEAN Ampe)
{
    USHORT dummy = 0;
    /* v3.3.0.0: Match ZTE NP05J tfa98xx.cnt hardware defaults — keep Battery Safeguard bypassed (BSSBY=1)
     * and DPSA disabled (DPSA=0) so bass transients never trigger 6 dB hardware sag ducking or boost rail pumping! */
    (VOID)TfaWriteBitfield(Ctx, Addr, 0x50F0U, 1U);           /* BSSBY  = 1 (Battery Safeguard BYPASSED — ZTE stock parity) */
    (VOID)TfaWriteBitfield(Ctx, Addr, 0x5150U, 0U);           /* HPFBYP = 0 (hardware 2 Hz DC-block HPF ON — ZTE stock) */
    (VOID)TfaWriteBitfield(Ctx, Addr, 0x5170U, 0U);           /* DPSA   = 0 (Dynamic Power Saving Amp OFF — zero gain swing) */
    (VOID)TfaWriteBitfield(Ctx, Addr, 0x0203U, 8U);           /* AUDFS = 8 (48 kHz) */
    (VOID)TfaWriteBitfield(Ctx, Addr, 0x6163U, Tdmspkg);      /* TDMSPKG via 0x61[9:6] */
    (VOID)TfaWriteBitfield(Ctx, Addr, 0x0120U, 1U);           /* MANSCONF = 1 */
    (VOID)TfaWriteBitfield(Ctx, Addr, 0x0040U, 1U);           /* DCA = 1 (Smart DC-DC Boost ON) */
    (VOID)TfaWriteBitfield(Ctx, Addr, 0x0030U, Ampe ? 1U : 0U); /* AMPE */
    (VOID)TfaWriteBitfield(Ctx, Addr, 0x0000U, 0U);           /* PWDN = 0 (Active!) */
    (VOID)TfaReadReg16(Ctx, Addr, 0x10U, &dummy);             /* Clear sticky POR VDDS */
}

/* SM8750 APPS TLMM GPIO 126..129 -> Primary MI2S (i2s0) function. APPS TLMM only (EL1-safe).
 * Independent of the I2C3 transport (runs in both SPB and legacy raw mode). Caller holds Ctx->Lock. */
static VOID TfaConfigureMi2sPins(_In_ PTFA_CTX Ctx, _In_ BOOLEAN SavePre)
{
    if (Ctx->I2sTlmmBase == NULL) return;
    for (ULONG p = 0; p < 4U; p++) {
        PUCHAR tile = (PUCHAR)Ctx->I2sTlmmBase + (p * 0x1000U);
        ULONG cur = READ_REGISTER_ULONG((PULONG)(tile + TLMM_CFG_OFF));
        ULONG next;
        if (SavePre) Ctx->I2sTlmmPre[p] = cur;
        next = (cur & ~0x000003FFU) | SM8750_TLMM_I2S0_ACTIVE_CFG;
        if ((cur & SM8750_TLMM_EGPIO_PRESENT) != 0U) next |= SM8750_TLMM_EGPIO_ENABLE;
        if (next != cur) WRITE_REGISTER_ULONG((PULONG)(tile + TLMM_CFG_OFF), next);
    }
}

/* Lazily open any missing SPB I/O targets and probe missing amps (with bounded retry).
 * Returns TRUE if either LeftRev or RightRev transitioned from 0 -> valid rev (caller should apply profile).
 * Caller holds Ctx->Lock + bus session. */
static BOOLEAN TfaEnsureSpbAndProbeLocked(_In_ PTFA_CTX Ctx, _In_ ULONG MaxRetries)
{
    BOOLEAN newlyFound = FALSE;
    BOOLEAN didReset = FALSE;
    ULONG attempts = (MaxRetries > 0U) ? MaxRetries : 1U;

    if (Ctx->UseSpb && Ctx->Device != NULL) {
        for (ULONG i = 0; i < Ctx->I2cConnCount && i < TFA_SPB_MAX; i++) {
            if (Ctx->SpbTarget[i] != NULL) continue;
            DECLARE_UNICODE_STRING_SIZE(path, RESOURCE_HUB_PATH_SIZE);
            WDF_IO_TARGET_OPEN_PARAMS params;
            WDF_OBJECT_ATTRIBUTES tattrs;
            WDF_OBJECT_ATTRIBUTES_INIT(&tattrs);
            tattrs.ParentObject = Ctx->Device;
            if (!NT_SUCCESS(WdfIoTargetCreate(Ctx->Device, &tattrs, &Ctx->SpbTarget[i]))) {
                Ctx->SpbTarget[i] = NULL;
                continue;
            }
            if (!NT_SUCCESS(RESOURCE_HUB_CREATE_PATH_FROM_ID(&path,
                    Ctx->I2cConnId[i].LowPart, (ULONG)Ctx->I2cConnId[i].HighPart))) {
                WdfObjectDelete(Ctx->SpbTarget[i]);
                Ctx->SpbTarget[i] = NULL;
                continue;
            }
            WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&params, &path, GENERIC_READ | GENERIC_WRITE);
            if (!NT_SUCCESS(WdfIoTargetOpen(Ctx->SpbTarget[i], &params))) {
                WdfIoTargetClose(Ctx->SpbTarget[i]);
                WdfObjectDelete(Ctx->SpbTarget[i]);
                Ctx->SpbTarget[i] = NULL;
                continue;
            }
        }
    }

    if (Ctx->LeftRev != 0U && Ctx->RightRev != 0U) {
        return FALSE;
    }

    for (ULONG a = 0; a < attempts; a++) {
        if (TfaIsD0Exiting(Ctx)) break;
        if (Ctx->LeftRev == 0U) {
            USHORT revL = 0;
            if (NT_SUCCESS(TfaReadReg16(Ctx, TFA9874_ADDR_LEFT, TFA9874_REG_REVISION, &revL)) &&
                revL != 0U && revL != 0xFFFFU) {
                Ctx->LeftRev = revL;
                (VOID)TfaWriteBitfield(Ctx, TFA9874_ADDR_LEFT, 0x0010U, 1U); /* I2CR soft reset */
                newlyFound = TRUE;
                didReset = TRUE;
            }
        }
        if (Ctx->RightRev == 0U) {
            USHORT revR = 0;
            if (NT_SUCCESS(TfaReadReg16(Ctx, TFA9874_ADDR_RIGHT, TFA9874_REG_REVISION, &revR)) &&
                revR != 0U && revR != 0xFFFFU) {
                Ctx->RightRev = revR;
                (VOID)TfaWriteBitfield(Ctx, TFA9874_ADDR_RIGHT, 0x0010U, 1U); /* I2CR soft reset */
                newlyFound = TRUE;
                didReset = TRUE;
            }
        }
        if (Ctx->LeftRev != 0U && Ctx->RightRev != 0U) break;
        if (a + 1U < attempts) TfaDelayMs(20);
    }

    if (didReset) TfaDelayMs(6);
    return newlyFound;
}

/* Detect amps (rev reg 0x03) and soft-reset (I2CR=1 + 6 ms) the ones present. Caller holds bus session. */
static VOID TfaProbeAndResetLocked(_In_ PTFA_CTX Ctx)
{
    Ctx->LeftRev = 0;
    Ctx->RightRev = 0;
    (VOID)TfaEnsureSpbAndProbeLocked(Ctx, 3U);
}

static USHORT TfaComputeEffectivePkg(_In_ PTFA_CTX Ctx, _In_ USHORT BasePkg, _In_ ULONG SideIdx)
{
    ULONG eff = (ULONG)BasePkg + (ULONG)Ctx->AttenSteps[SideIdx] +
                (ULONG)Ctx->ClipAtten + (ULONG)Ctx->BatterySagAtten;
    return (eff > 15U) ? 15U : (USHORT)eff;
}

static NTSTATUS TfaApplyProfileBoth(_In_ PTFA_CTX Ctx, _In_ ULONG Profile, _In_ ULONG VolPct)
{
    if (VolPct > 100U) VolPct = 100U;
    ULONG applied = 0;
    BOOLEAN isStandby = (Profile == AMP_PROFILE_STANDBY);
    USHORT tdmspkg = TfaComputeTdmspkg(Profile, VolPct);

    /* ZTE NP05J tfa98xx.cnt maps DEV[0]@0x35 ("speaker"/"voice"/"spk_off.standby")
     * and DEV[1]@0x34 ("speakerR"/"voiceR"/"Powerdown_All.standby") */
    const UCHAR addrs[2]  = { TFA9874_ADDR_RIGHT, TFA9874_ADDR_LEFT };
    const USHORT revs[2]  = { Ctx->RightRev,      Ctx->LeftRev      };
    const CHAR *prof35 = isStandby                    ? "spk_off.standby"
                       : (Profile == AMP_PROFILE_VOICE) ? "voice" : "speaker";
    const CHAR *prof34 = isStandby                    ? "Powerdown_All.standby"
                       : (Profile == AMP_PROFILE_VOICE) ? "voiceR" : "speakerR";

    for (ULONG idx = 0; idx < 2; idx++) {
        if (TfaIsD0Exiting(Ctx)) return STATUS_DEVICE_POWERED_OFF;
        if (revs[idx] == 0U) continue;
        UCHAR addr = addrs[idx];
        const CHAR *pname = (idx == 0) ? prof35 : prof34;

        if (isStandby) {
            (VOID)TfaWriteBitfield(Ctx, addr, 0x0030U, 0U); /* AMPE = 0 */
            (VOID)TfaWriteBitfield(Ctx, addr, 0x0000U, 1U); /* PWDN = 1 */
        } else {
            ULONG cntWrites = 0U;
            (VOID)TfaUnlockKeysLocked(Ctx, addr);
            if (revs[idx] == 0x0C74U) {
                for (ULONG d = 0; d < ARRAYSIZE(gTfa9874Rev0c74Defaults); d++) {
                    (VOID)TfaWriteReg16(Ctx, addr, gTfa9874Rev0c74Defaults[d].Reg, gTfa9874Rev0c74Defaults[d].Val);
                }
            }
            if (Ctx->CntBuffer != NULL) {
                cntWrites = TfaApplyCntProfile(Ctx, addr, pname, FALSE);
            }
            if (cntWrites == 0U) {
                const TFA_BF_PAIR *bfs = (addr == TFA9874_ADDR_LEFT)
                    ? gTfa9874ZteBitfieldsLeft
                    : gTfa9874ZteBitfieldsRight;
                SIZE_T bfCount = (addr == TFA9874_ADDR_LEFT)
                    ? ARRAYSIZE(gTfa9874ZteBitfieldsLeft)
                    : ARRAYSIZE(gTfa9874ZteBitfieldsRight);
                for (SIZE_T b = 0; b < bfCount; b++) {
                    if (TfaIsD0Exiting(Ctx)) return STATUS_DEVICE_POWERED_OFF;
                    if (NT_SUCCESS(TfaWriteBitfield(Ctx, addr, bfs[b].Bf, bfs[b].Val))) {
                        cntWrites++;
                    }
                }
            }
            applied += cntWrites;
            if (addr == TFA9874_ADDR_LEFT) Ctx->CntWritesLeft = cntWrites; else Ctx->CntWritesRight = cntWrites;

            /* Authentic NP05J TFA9874 power-up + SmartPA HW guards (while unlock keys are open), then re-hide keys */
            {
                ULONG sIdx = (addr == TFA9874_ADDR_LEFT) ? 0U : 1U;
                USHORT effPkg = TfaComputeEffectivePkg(Ctx, tdmspkg, sIdx);
                Ctx->ActiveTdmspkg[sIdx] = (UCHAR)effPkg;
                TfaPowerUpOneLocked(Ctx, addr, effPkg, (VolPct > 0U) ? TRUE : FALSE);
            }
            (VOID)TfaWriteReg16(Ctx, addr, 0x0FU, 0x0000U); /* Re-hide unlock keys */
        }
    }

    Ctx->CurrentProfile      = Profile;
    Ctx->VolumePct           = VolPct;
    Ctx->CntRegWritesApplied = applied;
    return STATUS_SUCCESS;
}

/* TFA9874 Hardware Fault Polarity (verified from ZTE tfa_dsp.c:4129-4133 & live silicon 10=0016, 13=850F):
 *   - Active-LOW faults (0 = FAULT, 1 = OK): OTDS (0x10[2]), UVDS (0x10[4]), OVDS (0x13[8])
 *   - Active-HIGH faults (1 = FAULT, 0 = OK): OCDS (0x10[3]), MANALARM (0x10[5])
 *   - Active-HIGH SmartPA telemetry (1 = TRIP): CLIPS (0x13[9]), DCIL (0x11[0]), DCDCA (0x11[1]) */
#define TFA_TEMPS_HIGH_C     85L
#define TFA_TEMPS_COOL_C     75L
#define TFA_ATTEN_MAX        8U
#define TFA_CLIP_ATTEN_MAX   4U
#define TFA_VBAT_SAG_LO_MV   3450U
#define TFA_VBAT_SAG_HI_MV   3600U

static USHORT TfaExtractTrueFault0(_In_ USHORT Sys0, _In_ USHORT St1, _In_ USHORT Reg10)
{
    USHORT faults = 0U;
    /* Only evaluate active-low OTDS/UVDS while amp is powered (PWDN=0) and clocks locked (PLLS|CLKS=1) */
    if ((Sys0 & 0x0001U) == 0U && (St1 & 0x00C0U) == 0x00C0U) {
        if ((Reg10 & (1U << 2)) == 0U) faults |= (1U << 2); /* OTDS == 0 -> Real Over-Temp Fault */
        if ((Reg10 & (1U << 4)) == 0U) faults |= (1U << 4); /* UVDS == 0 -> Real Under-Voltage Fault */
    }
    if ((Reg10 & (1U << 3)) != 0U) faults |= (1U << 3);     /* OCDS == 1 -> Real Over-Current Fault */
    if ((Reg10 & (1U << 5)) != 0U) faults |= (1U << 5);     /* MANALARM == 1 -> Real Manager Alarm */
    return faults;
}

static UCHAR TfaExtractTrueOvdsFault(_In_ USHORT Sys0, _In_ USHORT St1, _In_ USHORT Reg13)
{
    if ((Sys0 & 0x0001U) == 0U && (St1 & 0x00C0U) == 0x00C0U) {
        return ((Reg13 & (1U << 8)) == 0U) ? 1U : 0U;       /* OVDS == 0 -> Real Over-Voltage Fault */
    }
    return 0U;
}

static LONG TfaDecodeTempsC(_In_ USHORT Reg16)
{
    USHORT raw = Reg16 & 0x01FFU;
    return (raw & 0x0100U) ? (LONG)(raw | 0xFFFFFE00U) : (LONG)raw;
}

static VOID TfaPublishSmartPaRegistry(_In_ PTFA_CTX Ctx)
{
    UNICODE_STRING path, vn;
    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;
    ULONG disp = 0;

    RtlInitUnicodeString(&path,
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Np05jAudioAmp\\Parameters");
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (!NT_SUCCESS(ZwCreateKey(&hKey, KEY_SET_VALUE, &oa, 0, NULL, REG_OPTION_NON_VOLATILE, &disp)) ||
        hKey == NULL) {
        return;
    }
    {
        ULONG v;
        v = 0x03000000U;               RtlInitUnicodeString(&vn, L"SmartPaVersion");   (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = 1U;                        RtlInitUnicodeString(&vn, L"SmartPaActive");    (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = (ULONG)Ctx->Re25Mohm[0];   RtlInitUnicodeString(&vn, L"LeftRe25Mohm");     (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = (ULONG)Ctx->Re25Mohm[1];   RtlInitUnicodeString(&vn, L"RightRe25Mohm");    (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = (ULONG)Ctx->LastTempC[0];  RtlInitUnicodeString(&vn, L"LeftTempC");        (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = (ULONG)Ctx->LastTempC[1];  RtlInitUnicodeString(&vn, L"RightTempC");       (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = Ctx->LastVbatMv[0];        RtlInitUnicodeString(&vn, L"LeftVbatMv");       (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = Ctx->LastVbatMv[1];        RtlInitUnicodeString(&vn, L"RightVbatMv");      (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = Ctx->LastVddpMv[0];        RtlInitUnicodeString(&vn, L"LeftVddpMv");       (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = Ctx->LastVddpMv[1];        RtlInitUnicodeString(&vn, L"RightVddpMv");      (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = Ctx->ClipCount[0];         RtlInitUnicodeString(&vn, L"LeftClipCount");    (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = Ctx->ClipCount[1];         RtlInitUnicodeString(&vn, L"RightClipCount");   (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = Ctx->DcilCount[0];         RtlInitUnicodeString(&vn, L"LeftDcilCount");    (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = Ctx->DcilCount[1];         RtlInitUnicodeString(&vn, L"RightDcilCount");   (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = Ctx->FaultCount[0];        RtlInitUnicodeString(&vn, L"LeftFaultCount");   (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = Ctx->FaultCount[1];        RtlInitUnicodeString(&vn, L"RightFaultCount");  (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = Ctx->ActiveTdmspkg[0];     RtlInitUnicodeString(&vn, L"ActiveTdmspkgL");   (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = Ctx->ActiveTdmspkg[1];     RtlInitUnicodeString(&vn, L"ActiveTdmspkgR");   (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
        v = Ctx->ClipAtten;            RtlInitUnicodeString(&vn, L"SmartPaClipAtten"); (VOID)ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &v, sizeof(v));
    }
    ZwClose(hKey);
}

static BOOLEAN TfaReadMtpLocked(
    _In_ PTFA_CTX Ctx,
    _In_ ULONG SideIdx,
    _In_ USHORT Sys0,
    _In_ USHORT St1,
    _In_ BOOLEAN ReadStatusRegs
    )
{
    UCHAR addr = (SideIdx == 0U) ? TFA9874_ADDR_LEFT : TFA9874_ADDR_RIGHT;
    USHORT rev = (SideIdx == 0U) ? Ctx->LeftRev : Ctx->RightRev;
    USHORT f0 = 0U, re25 = 0U;

    if (SideIdx >= 2U || rev == 0U) return FALSE;
    if (Ctx->MtpValid[SideIdx]) return TRUE;
    if (ReadStatusRegs) {
        if (!NT_SUCCESS(TfaReadReg16(Ctx, addr, 0x00U, &Sys0)) ||
            !NT_SUCCESS(TfaReadReg16(Ctx, addr, 0x11U, &St1))) {
            return FALSE;
        }
    }
    /* TFA9874 MTP valid only when active (0x00[0]==0), clocks locked (0x11[7]==1), MTP idle (0x11[12]==0) */
    if ((Sys0 & 0x0001U) != 0U || (St1 & (1U << 7)) == 0U || (St1 & (1U << 12)) != 0U) {
        return FALSE;
    }
    if (!NT_SUCCESS(TfaReadReg16(Ctx, addr, 0xF0U, &f0)) ||
        !NT_SUCCESS(TfaReadReg16(Ctx, addr, 0xF5U, &re25))) {
        return FALSE;
    }
    Ctx->Mtp0F0[SideIdx]   = f0;
    Ctx->MtpEx[SideIdx]    = (UCHAR)((f0 >> 1) & 1U);
    Ctx->Re25Mohm[SideIdx] = re25;
    Ctx->MtpValid[SideIdx] = 1U;
    return TRUE;
}

/* NXP TFA9874 SmartPA v3.0.0.0 Real-Time Closed-Loop Engine:
 *   - Keeps AMPE/DCA/PLLS|CLKS|SWS armed + Battery Safeguard/DPSA active
 *   - True-polarity fault guard (OTDS=0, UVDS=0, OVDS=0, OCDS=1, MANALARM=1)
 *   - Real-time hardware CLIPS (0x13[9]) + DCIL (0x11[0]) synchronized L+R anti-clip AGC
 *   - Real-time Vbat (0x15), Vddp Smart Boost (0x17), Die Temp (0x16), and MTP Re25 (0xF5) telemetry
 * Caller holds Ctx->Lock + bus session. Returns TRUE if all present amps are locked. */
static BOOLEAN TfaWatchdogCheckLocked(_In_ PTFA_CTX Ctx)
{
    BOOLEAN allLocked = TRUE;
    const UCHAR addrs[2] = { TFA9874_ADDR_LEFT, TFA9874_ADDR_RIGHT };
    const USHORT revs[2] = { Ctx->LeftRev, Ctx->RightRev };
    const USHORT lockMask = (USHORT)((1U << 6) | (1U << 7) | (1U << 13)); /* PLLS | CLKS | SWS */
    USHORT tdmspkg = TfaComputeTdmspkg(Ctx->CurrentProfile, Ctx->VolumePct);
    BOOLEAN streamExplicitlyActive = (InterlockedCompareExchange(&Ctx->AudioGateSeen, 0, 0) != 0) &&
                                     (InterlockedCompareExchange(&Ctx->AudioStreamActive, 0, 0) != 0);
    USHORT sys0[2] = { 0, 0 }, st1[2] = { 0, 0 };
    BOOLEAN ampOk[2] = { FALSE, FALSE };
    BOOLEAN anyClipOrDcil = FALSE;
    UCHAR prevClipAtten = Ctx->ClipAtten;
    UCHAR prevSagAtten  = Ctx->BatterySagAtten;
    UCHAR prevThermAtten[2] = { Ctx->AttenSteps[0], Ctx->AttenSteps[1] };
    ULONG minVbatMv = 0xFFFFFFFFU;
    UCHAR boostMask = 0U;

    Ctx->SmartPaTicks++;

    for (ULONG i = 0; i < 2; i++) {
        USHORT st0 = 0, st3 = 0, r15 = 0, r16 = 0, r17 = 0;
        USHORT f0Bits = 0;
        UCHAR ovds = 0;
        LONG tempC = Ctx->LastTempC[i];
        BOOLEAN faultHit;
        if (!TfaIsInD0(Ctx) || TfaIsD0Exiting(Ctx)) return FALSE;
        if (revs[i] == 0U) continue;
        if (!NT_SUCCESS(TfaReadReg16(Ctx, addrs[i], 0x00U, &sys0[i])) ||
            !NT_SUCCESS(TfaReadReg16(Ctx, addrs[i], 0x11U, &st1[i]))) {
            allLocked = FALSE;
            continue;
        }
        ampOk[i] = TRUE;

        if ((st1[i] & (1U << 0)) != 0U) { /* DCIL = 1: Hardware DCDC Boost Current Limit */
            Ctx->DcilCount[i]++;
            anyClipOrDcil = TRUE;
        }
        if ((st1[i] & (1U << 1)) != 0U) { /* DCDCA = 1: Smart Boost Active */
            boostMask |= (UCHAR)(1U << i);
        }
        if (NT_SUCCESS(TfaReadReg16(Ctx, addrs[i], 0x10U, &st0))) {
            f0Bits = TfaExtractTrueFault0(sys0[i], st1[i], st0);
            if (f0Bits != 0U) {
                Ctx->FaultSticky0[i] |= f0Bits;
            }
        }
        if (NT_SUCCESS(TfaReadReg16(Ctx, addrs[i], 0x13U, &st3))) {
            ovds = TfaExtractTrueOvdsFault(sys0[i], st1[i], st3);
            Ctx->OvdsState[i] = ovds;
            if ((st3 & (1U << 9)) != 0U) { /* CLIPS = 1: Hardware Class-D Clipping */
                Ctx->ClipCount[i]++;
                anyClipOrDcil = TRUE;
            }
        }
        if (NT_SUCCESS(TfaReadReg16(Ctx, addrs[i], 0x15U, &r15))) {
            ULONG mv = (((ULONG)(r15 & 0x03FFU)) * 5500U) / 1023U;
            Ctx->LastVbatMv[i] = mv;
            if (mv > 2000U && mv < minVbatMv) minVbatMv = mv;
        }
        if (NT_SUCCESS(TfaReadReg16(Ctx, addrs[i], 0x16U, &r16))) {
            Ctx->LastReg16[i] = r16;
            /* Only trust reg 0x16 die temp when amp is powered ON (PWDN==0) & clocks locked, within [-20, 150] C */
            if ((sys0[i] & 0x0001U) == 0U && (st1[i] & lockMask) == lockMask) {
                LONG decodedC = TfaDecodeTempsC(r16);
                if (decodedC >= -20 && decodedC <= 150) {
                    tempC = decodedC;
                    Ctx->LastTempC[i] = decodedC;
                } else {
                    tempC = -999;
                }
            } else {
                tempC = -999;
            }
        }
        if (NT_SUCCESS(TfaReadReg16(Ctx, addrs[i], 0x17U, &r17))) {
            Ctx->LastVddpMv[i] = (((ULONG)(r17 & 0x03FFU)) * 13000U) / 1023U;
        }
        if (!Ctx->MtpValid[i]) {
            (VOID)TfaReadMtpLocked(Ctx, i, sys0[i], st1[i], FALSE);
        }

        faultHit = (f0Bits != 0U || ovds != 0U) ? TRUE : FALSE;
        if (faultHit) {
            Ctx->FaultCount[i]++;
            Ctx->CoolTicks[i] = 0U;
            if ((ULONG)Ctx->AttenSteps[i] + 2U <= TFA_ATTEN_MAX) {
                Ctx->AttenSteps[i] = (UCHAR)(Ctx->AttenSteps[i] + 2U);
            } else {
                Ctx->AttenSteps[i] = TFA_ATTEN_MAX;
            }
        } else if (tempC != -999 && tempC >= TFA_TEMPS_HIGH_C) {
            Ctx->CoolTicks[i] = 0U;
            if (Ctx->AttenSteps[i] < TFA_ATTEN_MAX) {
                Ctx->AttenSteps[i]++;
            }
        } else if (Ctx->AttenSteps[i] > 0U && tempC != -999 && tempC <= TFA_TEMPS_COOL_C) {
            if (++Ctx->CoolTicks[i] >= 2U) {
                Ctx->CoolTicks[i] = 0U;
                Ctx->AttenSteps[i]--;
            }
        } else {
            Ctx->CoolTicks[i] = 0U;
        }
    }

    Ctx->SmartBoostMask = boostMask;

    /* v3.3.0.0: Keep ClipCount/DcilCount/Vbat telemetry intact, but disable 500ms TDMSPKG gain stepping
     * (ClipAtten / BatterySagAtten) so bass hits never cause audible 1.5-6 dB volume dimming/pumping.
     * Peak protection is handled transparently in ADSP (-0.62 dBFS ceiling with -1.0 dBFS IIR headroom)
     * and hardware thermal/fault protection (>= 85 C) remains active above. */
    (VOID)anyClipOrDcil;
    (VOID)minVbatMv;
    Ctx->ClipAtten       = 0U;
    Ctx->ClipCleanTicks  = 0U;
    Ctx->BatterySagAtten = 0U;

    for (ULONG i = 0; i < 2; i++) {
        USHORT effPkg;
        BOOLEAN gainChanged;
        if (!TfaIsInD0(Ctx) || TfaIsD0Exiting(Ctx)) return FALSE;
        if (!ampOk[i]) continue;
        effPkg = TfaComputeEffectivePkg(Ctx, tdmspkg, i);
        gainChanged = (Ctx->AttenSteps[i] != prevThermAtten[i] ||
                       Ctx->ClipAtten != prevClipAtten ||
                       Ctx->BatterySagAtten != prevSagAtten ||
                       Ctx->ActiveTdmspkg[i] != (UCHAR)effPkg) ? TRUE : FALSE;

        if ((sys0[i] & 0x0019U) != 0x0018U || (st1[i] & lockMask) != lockMask) {
            allLocked = FALSE;
            if ((sys0[i] & 0x0019U) != 0x0018U || streamExplicitlyActive || Ctx->WdUnlockedStreak < 3U) {
                TfaConfigureMi2sPins(Ctx, FALSE);
                (VOID)TfaWriteBitfield(Ctx, addrs[i], 0x0030U, 0U); /* AMPE = 0 */
                (VOID)TfaWriteBitfield(Ctx, addrs[i], 0x0000U, 1U); /* PWDN = 1 brief toggle */
                TfaDelayMs(2);
                (VOID)TfaUnlockKeysLocked(Ctx, addrs[i]);
                Ctx->ActiveTdmspkg[i] = (UCHAR)effPkg;
                TfaPowerUpOneLocked(Ctx, addrs[i], effPkg, TRUE);
                (VOID)TfaWriteReg16(Ctx, addrs[i], 0x0FU, 0x0000U);
            }
        } else if (gainChanged) {
            (VOID)TfaUnlockKeysLocked(Ctx, addrs[i]);
            Ctx->ActiveTdmspkg[i] = (UCHAR)effPkg;
            (VOID)TfaWriteBitfield(Ctx, addrs[i], 0x6163U, effPkg);
            (VOID)TfaWriteReg16(Ctx, addrs[i], 0x0FU, 0x0000U);
        }
    }

    /* Defer Registry telemetry write until AFTER ctx->Lock is released (prevents TfaEvtIoWrite contention!) */
    if (!Ctx->SmartPaRegWritten ||
        Ctx->ClipAtten != prevClipAtten ||
        Ctx->BatterySagAtten != prevSagAtten ||
        Ctx->AttenSteps[0] != prevThermAtten[0] ||
        Ctx->AttenSteps[1] != prevThermAtten[1] ||
        (Ctx->SmartPaTicks % 60U) == 0U) {
        InterlockedExchange(&Ctx->SmartPaRegPublishPending, 1);
        Ctx->SmartPaRegWritten = TRUE;
    }

    return allLocked;
}

/* ============================================================================
 * SM8750 NP05J Built-In Microphones (WCD9395 AMIC1+AMIC3 -> SWR2 -> TX_MACRO)
 * v3.5.0.0: Opt-in via Parameters\EnableWcd9395SafeInit=1 AND strictly gated on
 * volatile LivePrmActive==1 + TfaIsLpassAllowed + ADCM1 live (NO adcm_lpass.ok!).
 * ============================================================================ */

static const GUID gGuidDevInterfaceAdcm1 = {
    0xa3f19141U, 0xa09dU, 0x40e5U, { 0x86U, 0x0fU, 0xd0U, 0xb2U, 0xb2U, 0x70U, 0x05U, 0xfeU }
};

static BOOLEAN MicFileExistsNt(_In_ PCWSTR PathStr) {
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE h = NULL;
    RtlInitUnicodeString(&path, PathStr);
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    NTSTATUS st = ZwCreateFile(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb, NULL,
        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0);
    if (NT_SUCCESS(st) && h != NULL) {
        ZwClose(h);
        return TRUE;
    }
    return FALSE;
}

static ULONG TfaReadSafeWcdInitReg(VOID) {
    UNICODE_STRING regPath, valName;
    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;
    ULONG out = 0U;
    RtlInitUnicodeString(&regPath,
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Np05jAudioAmp\\Parameters");
    InitializeObjectAttributes(&oa, &regPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (NT_SUCCESS(ZwOpenKey(&hKey, KEY_READ, &oa)) && hKey != NULL) {
        UCHAR kvBuf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
        ULONG resLen = 0;
        RtlInitUnicodeString(&valName, L"EnableWcd9395SafeInit");
        if (NT_SUCCESS(ZwQueryValueKey(hKey, &valName, KeyValuePartialInformation, kvBuf, sizeof(kvBuf), &resLen))) {
            PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)kvBuf;
            if (info->Type == REG_DWORD && info->DataLength == sizeof(ULONG)) {
                out = (*(const ULONG *)info->Data != 0U) ? 1U : 0U;
            }
        }
        ZwClose(hKey);
    }
    return out;
}

/* Read-only SM8750P cmd_db header verification (0x81C60000, magic 0x0C0330DB).
 * Documents TB522FU/NP05J rail order prerequisite: S3G (1904 mV) -> L15B (1800 mV) -> BOB1 (3032 mV)
 * without touching AOSS MSGRAM or racing qcpep8750 RPMh TCS channels. */
static BOOLEAN MicVerifyCmdDbReady(VOID) {
    PHYSICAL_ADDRESS pa;
    PVOID base;
    BOOLEAN ok = FALSE;
    pa.QuadPart = (LONGLONG)SM8750_CMD_DB_PA;
    base = MmMapIoSpaceEx(pa, 0x1000U, PAGE_READONLY | PAGE_NOCACHE);
    if (base != NULL) {
        ULONG magic = READ_REGISTER_ULONG((PULONG)((PUCHAR)base + 0x04U));
        if (magic == SM8750_CMD_DB_MAGIC) {
            ok = TRUE;
        }
        MmUnmapIoSpace(base, 0x1000U);
    }
    return ok;
}

static BOOLEAN MicIsAdcm1InterfaceLive(VOID) {
    PZZWSTR symList = NULL;
    NTSTATUS st = IoGetDeviceInterfaces(&gGuidDevInterfaceAdcm1, NULL, 0, &symList);
    if (!NT_SUCCESS(st) || symList == NULL) return FALSE;
    BOOLEAN live = (symList[0] != L'\0');
    ExFreePool(symList);
    return live;
}

static __inline ULONG MicMmioRead32(_In_ PVOID Base, _In_ ULONG Off) {
    return READ_REGISTER_ULONG((PULONG)((PUCHAR)Base + Off));
}

static __inline VOID MicMmioWrite32(_In_ PVOID Base, _In_ ULONG Off, _In_ ULONG Val) {
    WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Base + Off), Val);
}

static __inline VOID MicMmioRmw32(_In_ PVOID Base, _In_ ULONG Off, _In_ ULONG Mask, _In_ ULONG Val) {
    ULONG cur = MicMmioRead32(Base, Off);
    MicMmioWrite32(Base, Off, (cur & ~Mask) | (Val & Mask));
}

static BOOLEAN Swr2WaitWrFifoAvail(_In_ PTFA_CTX Ctx, _In_ PVOID SwrBase) {
    for (ULONG i = 0; i < 20U; i++) {
        if (!TfaIsLpassAllowed(Ctx)) return FALSE;
        ULONG st = MicMmioRead32(SwrBase, 0x5050U); /* SWRM_V2_0_CMD_FIFO_STATUS */
        if (((st >> 8) & 0x1FU) < 12U) return TRUE;
        if (i < 4U || KeGetCurrentIrql() > PASSIVE_LEVEL) {
            KeStallExecutionProcessor(50);
        } else {
            if (!TfaDelayMsAbortable(Ctx, 1)) return FALSE;
        }
    }
    return FALSE;
}

static NTSTATUS Swr2WriteReg(_In_ PTFA_CTX Ctx, _In_ PVOID SwrBase, _Inout_ PUCHAR WcmdId, _In_ UCHAR DevNum, _In_ USHORT RegAddr, _In_ UCHAR Val) {
    if (!TfaIsLpassAllowed(Ctx)) return STATUS_DEVICE_POWERED_OFF;
    if (!Swr2WaitWrFifoAvail(Ctx, SwrBase)) return TfaIsLpassAllowed(Ctx) ? STATUS_IO_TIMEOUT : STATUS_DEVICE_POWERED_OFF;
    UCHAR id;
    if (DevNum == 0x0FU) {
        id = 0x0FU; /* SWR_BROADCAST_CMD_ID */
    } else {
        *WcmdId = (*WcmdId < 14U) ? (UCHAR)(*WcmdId + 1U) : 1U;
        id = *WcmdId;
    }
    if (!TfaIsLpassAllowed(Ctx)) return STATUS_DEVICE_POWERED_OFF;
    ULONG packed = ((ULONG)RegAddr & 0xFFFFU) | ((ULONG)id << 16) | (((ULONG)DevNum & 0xFU) << 20) | ((ULONG)Val << 24);
    MicMmioWrite32(SwrBase, 0x5020U, packed); /* SWRM_V2_0_CMD_FIFO_WR_CMD */
    if (DevNum == 0x0FU) {
        if (!TfaDelayMsAbortable(Ctx, 10)) return STATUS_DEVICE_POWERED_OFF;
    } else {
        KeStallExecutionProcessor(100);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS Swr2ReadReg(_In_ PTFA_CTX Ctx, _In_ PVOID SwrBase, _Inout_ PUCHAR RcmdId, _In_ UCHAR DevNum, _In_ USHORT RegAddr, _Out_ PUCHAR OutVal) {
    *OutVal = 0;
    for (ULONG attempt = 0; attempt < 3U; attempt++) {
        if (!TfaIsLpassAllowed(Ctx)) return STATUS_DEVICE_POWERED_OFF;
        if (!Swr2WaitWrFifoAvail(Ctx, SwrBase)) return TfaIsLpassAllowed(Ctx) ? STATUS_IO_TIMEOUT : STATUS_DEVICE_POWERED_OFF;
        *RcmdId = (*RcmdId < 14U) ? (UCHAR)(*RcmdId + 1U) : 1U;
        UCHAR id = *RcmdId;
        ULONG packed = ((ULONG)RegAddr & 0xFFFFU) | ((ULONG)id << 16) | (((ULONG)DevNum & 0xFU) << 20) | (1U << 24);
        KeStallExecutionProcessor(50);
        if (!TfaIsLpassAllowed(Ctx)) return STATUS_DEVICE_POWERED_OFF;
        MicMmioWrite32(SwrBase, 0x5024U, packed); /* SWRM_V2_0_CMD_FIFO_RD_CMD */
        KeStallExecutionProcessor(100);

        BOOLEAN gotData = FALSE;
        for (ULONG p = 0; p < 16U; p++) {
            if (!TfaIsLpassAllowed(Ctx)) return STATUS_DEVICE_POWERED_OFF;
            ULONG fst = MicMmioRead32(SwrBase, 0x5050U);
            if (((fst >> 16) & 0x1FU) > 0U) { gotData = TRUE; break; }
            if (p < 4U || KeGetCurrentIrql() > PASSIVE_LEVEL) {
                KeStallExecutionProcessor(100);
            } else {
                if (!TfaDelayMsAbortable(Ctx, 1)) return STATUS_DEVICE_POWERED_OFF;
            }
        }
        if (!TfaIsLpassAllowed(Ctx)) return STATUS_DEVICE_POWERED_OFF;
        if (!gotData) {
            MicMmioWrite32(SwrBase, 0x0308U, 1U); /* SWRM_CMD_FIFO_FLUSH */
            continue;
        }
        ULONG cmdData = MicMmioRead32(SwrBase, 0x5040U); /* SWRM_V2_0_CMD_FIFO_RD_FIFO_ADDR */
        UCHAR gotId = (UCHAR)((cmdData >> 8) & 0xFU);
        if (gotId == id) {
            *OutVal = (UCHAR)(cmdData & 0xFFU);
            return STATUS_SUCCESS;
        }
        if (!TfaIsLpassAllowed(Ctx)) return STATUS_DEVICE_POWERED_OFF;
        MicMmioWrite32(SwrBase, 0x0308U, 1U); /* Flush & retry on ID mismatch */
        if (!TfaDelayMsAbortable(Ctx, 1)) return STATUS_DEVICE_POWERED_OFF;
    }
    return STATUS_IO_DEVICE_ERROR;
}

static VOID Swr2RmwReg(_In_ PTFA_CTX Ctx, _In_ PVOID SwrBase, _Inout_ PUCHAR RcmdId, _Inout_ PUCHAR WcmdId,
                       _In_ UCHAR DevNum, _In_ USHORT RegAddr, _In_ UCHAR Mask, _In_ UCHAR Val) {
    UCHAR cur = 0;
    if (!TfaIsLpassAllowed(Ctx)) return;
    if (!NT_SUCCESS(Swr2ReadReg(Ctx, SwrBase, RcmdId, DevNum, RegAddr, &cur))) {
        if (!TfaIsLpassAllowed(Ctx)) return;
        cur = 0;
    }
    (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, RegAddr, (UCHAR)((cur & ~Mask) | (Val & Mask)));
}

typedef struct _MIC_ROUTE_CFG {
    ULONG  MasterPort;  /* 1=DP1(0x1124), 2=DP2(0x1224), 3=DP3(0x1324) */
    UCHAR  Lane;        /* 0=DATA0(GPIO1), 1=DATA1(GPIO2), 2=DATA2(GPIO14) */
    UCHAR  Si;          /* sample_interval - 1: 1 for Lane 1/2, 3 for Lane 0 */
    UCHAR  Off1;        /* offset1: 0 for Lane 1/2, 1 for Lane 0 */
    UCHAR  Smic0;       /* TX_MACRO ADC_MUX CFG0 for DEC0/DEC1: 1=SWR_MIC0, 5=SWR_MIC4 */
    UCHAR  Smic1;       /* TX_MACRO ADC_MUX CFG0 for DEC2/DEC3: 2=SWR_MIC1, 6=SWR_MIC5 */
} MIC_ROUTE_CFG;

static const MIC_ROUTE_CFG gMicRouteProfiles[6] = {
    /* Profile 0 (DEFAULT — 100% upstream SM8650/SM8750 Linux c0bec4b58b8e + NP05J DTBO parity!):
     * WCD9395 DP1 (ADC1/ADC2) -> SWR2 Port 2 (0x1224) @ Lane 1 (GPIO2/DATA1, si=1, off1=0) -> TX_MACRO SWR_MIC0/1 (1/2) */
    { 2U, 1U, 1U, 0U, 1U, 2U },
    /* Profile 1 (SWR2 Port 2 @ Lane 1 -> TX_MACRO SWR_MIC4/5): */
    { 2U, 1U, 1U, 0U, 5U, 6U },
    /* Profile 2 (SWR2 Port 3 = DIN #1 @ Lane 2 / GPIO14 -> TX_MACRO SWR_MIC4/5): */
    { 3U, 2U, 1U, 0U, 5U, 6U },
    /* Profile 3 (SWR2 Port 2 @ Lane 0 / GPIO1 DATA0 fallback -> TX_MACRO SWR_MIC0/1): */
    { 2U, 0U, 3U, 1U, 1U, 2U },
    /* Profile 4 (SWR2 Port 2 @ Lane 0 / GPIO1 DATA0 fallback -> TX_MACRO SWR_MIC4/5): */
    { 2U, 0U, 3U, 1U, 5U, 6U },
    /* Profile 5 (SWR2 Port 1 = 0x1124 @ Lane 1 -> TX_MACRO SWR_MIC0/1, if dout_ports=0): */
    { 1U, 1U, 1U, 0U, 1U, 2U },
};

static ULONG MicReadSavedProfile(VOID) {
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE h = NULL;
    CHAR buf[4] = { 0 };
    RtlInitUnicodeString(&path, L"\\SystemRoot\\Temp\\np05j_mic_profile.txt");
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    NTSTATUS st = ZwCreateFile(&h, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb, NULL,
        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0);
    if (!NT_SUCCESS(st) || h == NULL) return 0U;
    st = ZwReadFile(h, NULL, NULL, NULL, &iosb, buf, sizeof(buf), NULL, NULL);
    ZwClose(h);
    if (NT_SUCCESS(st) && iosb.Information >= 1 && buf[0] >= '0' && buf[0] <= '5') {
        return (ULONG)(buf[0] - '0');
    }
    return 0U;
}

static NTSTATUS InitWcd9395MicPipeline(_In_ PTFA_CTX Ctx, _In_ BOOLEAN ForceInit, _In_ ULONG RouteProfile) {
    WdfWaitLockAcquire(Ctx->MicLock, NULL);

    if (RouteProfile >= ARRAYSIZE(gMicRouteProfiles)) RouteProfile = 0U;
    const MIC_ROUTE_CFG *cfg = &gMicRouteProfiles[RouteProfile];

    NP05J_MIC_DIAG d;
    RtlZeroMemory(&d, sizeof(d));
    d.RouteProfile = RouteProfile;
    d.AdcmLive     = MicIsAdcm1InterfaceLive() ? 1U : 0U;
    d.LpassFlagOk  = (InterlockedCompareExchange(&Ctx->LivePrmActive, 0, 0) == 1) ? 1U : 0U;

    /* STRICT v3.5.0.0 SAFETY INTERLOCK:
     *   - Default EnableWcd9395SafeInit=0 refuses all LPASS/SWR2/TX_MACRO/VA_MACRO MMIO.
     *   - Never trusts stale on-disk adcm_lpass.ok; requires volatile LivePrmActive==1 from live
     *     'R'/'1' handshake in D0, TfaIsLpassAllowed(Ctx), ADCM1 live, and no disable flag. */
    {
        BOOLEAN lpassOk = TfaIsLpassAllowed(Ctx);
        UNREFERENCED_PARAMETER(ForceInit);
        if (Ctx->EnableWcd9395SafeInit != 1U) {
            d.StageReached = 1U;
            d.LastStatus   = (ULONG)STATUS_NOT_SUPPORTED;
            Ctx->MicReady  = FALSE;
            Ctx->MicDiag   = d;
            WdfWaitLockRelease(Ctx->MicLock);
            return STATUS_NOT_SUPPORTED;
        }
        if (MicFileExistsNt(L"\\SystemRoot\\Temp\\np05j_mic_disable.flag") ||
            !d.AdcmLive || !d.LpassFlagOk || !lpassOk) {
            d.StageReached = 1U;
            d.LastStatus   = (ULONG)STATUS_DEVICE_NOT_READY;
            Ctx->MicReady  = FALSE;
            Ctx->MicDiag   = d;
            WdfWaitLockRelease(Ctx->MicLock);
            return STATUS_DEVICE_NOT_READY;
        }
        (VOID)MicVerifyCmdDbReady(); /* Read-only cmd_db (0x81C60000) sanity check for S3G/L15B/BOB1 */
    }

    PVOID gpio101Base = NULL;
    PVOID lpiTlmmBase = NULL;
    PVOID vaBase      = NULL;
    PVOID txBase      = NULL;
    PVOID swrBase     = NULL;
    NTSTATUS st       = STATUS_SUCCESS;
    PHYSICAL_ADDRESS pa;

    /* Stage 2: APPS TLMM GPIO 101 (WCD9395 active-low reset-n pulse LOW -> HIGH) */
    if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    pa.QuadPart = (LONGLONG)SM8750_TLMM_WCD_RST_PA;
    gpio101Base = MmMapIoSpaceEx(pa, 0x1000U, PAGE_READWRITE | PAGE_NOCACHE);
    if (gpio101Base == NULL) { st = STATUS_INSUFFICIENT_RESOURCES; goto Cleanup; }
    if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    MicMmioWrite32(gpio101Base, TLMM_IN_OUT_OFF, 0U);
    MicMmioWrite32(gpio101Base, TLMM_CFG_OFF, SM8750_TLMM_WCD_RST_CFG);
    if (!TfaDelayMsAbortable(Ctx, 5)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    MicMmioWrite32(gpio101Base, TLMM_IN_OUT_OFF, 2U); /* output HIGH: release WCD9395 reset! */
    if (!TfaDelayMsAbortable(Ctx, 10)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    d.Gpio101Cur   = (MicMmioRead32(gpio101Base, TLMM_CFG_OFF) & 0xFFFFU) |
                     ((MicMmioRead32(gpio101Base, TLMM_IN_OUT_OFF) & 0xFFFFU) << 16);
    d.StageReached = 2U;

    /* Stage 3: LPASS_TLMM (0x07760000) TX SoundWire GPIO 0 (clk), 1 (data0), 2 (data1), 14 (data2) */
    if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    pa.QuadPart = (LONGLONG)SM8750_LPASS_TLMM_PA;
    lpiTlmmBase = MmMapIoSpaceEx(pa, SM8750_LPASS_TLMM_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    if (lpiTlmmBase == NULL) { st = STATUS_INSUFFICIENT_RESOURCES; goto Cleanup; }
    if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    {
        static const ULONG lpiPins[4] = { 0U, 1U, 2U, 14U };
        for (ULONG i = 0; i < 4U; i++) {
            if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
            ULONG off = lpiPins[i] * 0x1000U;
            ULONG want = (i == 0U) ? SM8750_LPI_SWR_CLK_CFG : SM8750_LPI_SWR_DATA_CFG;
            MicMmioRmw32(lpiTlmmBase, off, 0x00001BFFU, want);
            d.LpiPinCfg[i] = MicMmioRead32(lpiTlmmBase, off);
        }
    }
    d.StageReached = 3U;

    /* Stage 4: LPASS_VAMACRO (0x07660000) — ACTUAL SWR2 CLOCK & RESET MASTER ON SM8750 NP05J!
     * Verified in NP05J DTBO (va-macro@7660000: qcom,is-used-swr-gpio=<1>, va_swr_master @ 0x7630000)
     * and Linux lpass_va_macro.c (sm8550_va_data: has_swr_master=true, L466-485 & L1657-1678). */
    if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    pa.QuadPart = (LONGLONG)SM8750_LPASS_VAMACRO_PA;
    vaBase = MmMapIoSpaceEx(pa, 0x1000U, PAGE_READWRITE | PAGE_NOCACHE);
    if (vaBase == NULL) { st = STATUS_INSUFFICIENT_RESOURCES; goto Cleanup; }
    if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    MicMmioRmw32(vaBase, 0x00D0U, 0xEEU, 0xCCU); /* CDC_VA_TOP_CSR_SWR_MIC_CTL0 = DIV1 */
    MicMmioRmw32(vaBase, 0x00D4U, 0xEEU, 0xCCU); /* CDC_VA_TOP_CSR_SWR_MIC_CTL1 = DIV1 */
    MicMmioRmw32(vaBase, 0x00D8U, 0xEEU, 0xCCU); /* CDC_VA_TOP_CSR_SWR_MIC_CTL2 = DIV1 */
    MicMmioRmw32(vaBase, 0x0000U, 0x01U, 0x01U); /* CDC_VA_CLK_RST_CTRL_MCLK_CONTROL */
    MicMmioRmw32(vaBase, 0x0004U, 0x03U, 0x03U); /* FS_CONTROL_EN | FS_COUNTER_CLR */
    MicMmioRmw32(vaBase, 0x0004U, 0x03U, 0x01U); /* release CLR, keep EN */
    MicMmioRmw32(vaBase, 0x0080U, 0x02U, 0x02U); /* CDC_VA_TOP_CSR_TOP_CFG0: FS_BROADCAST_EN */
    MicMmioRmw32(vaBase, 0x0008U, 0x02U, 0x02U); /* CDC_VA_CLK_RST_CTRL_SWR_CONTROL: RESET=1 */
    if (!TfaDelayMsAbortable(Ctx, 1)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    MicMmioRmw32(vaBase, 0x0008U, 0x01U, 0x01U); /* CDC_VA_CLK_RST_CTRL_SWR_CONTROL: SWR_CLK_EN=1 */
    if (!TfaDelayMsAbortable(Ctx, 1)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    MicMmioRmw32(vaBase, 0x0008U, 0x02U, 0x00U); /* CDC_VA_CLK_RST_CTRL_SWR_CONTROL: RESET=0 (keep CLK_EN=1!) */
    if (!TfaDelayMsAbortable(Ctx, 2)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    d.StageReached = 4U;

    /* Stage 5: LPASS_TXMACRO (0x06AE0000) MCLK (9.6 MHz) + SWR reset/clock enable */
    if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    pa.QuadPart = (LONGLONG)SM8750_LPASS_TXMACRO_PA;
    txBase = MmMapIoSpaceEx(pa, 0x1000U, PAGE_READWRITE | PAGE_NOCACHE);
    if (txBase == NULL) { st = STATUS_INSUFFICIENT_RESOURCES; goto Cleanup; }
    if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    MicMmioRmw32(txBase, 0x0090U, 0x01U, 0x01U); /* CDC_TX_TOP_CSR_FREQ_MCLK = 9.6 MHz */
    MicMmioRmw32(txBase, 0x0000U, 0x01U, 0x01U); /* CDC_TX_CLK_RST_CTRL_MCLK_CONTROL */
    MicMmioRmw32(txBase, 0x0004U, 0x01U, 0x01U); /* CDC_TX_CLK_RST_CTRL_FS_CNT_CONTROL */
    MicMmioRmw32(txBase, 0x0008U, 0x02U, 0x02U); /* CDC_TX_CLK_RST_CTRL_SWR_CONTROL: RESET=1 */
    if (!TfaDelayMsAbortable(Ctx, 1)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    MicMmioRmw32(txBase, 0x0008U, 0x01U, 0x01U); /* SWR_CLK_EN=1 */
    if (!TfaDelayMsAbortable(Ctx, 1)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    MicMmioRmw32(txBase, 0x0008U, 0x02U, 0x00U); /* RESET=0 (keep SWR_CLK_EN=1) */
    if (!TfaDelayMsAbortable(Ctx, 2)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    d.StageReached = 5U;

    /* Stage 6: SWR2 (0x07630000) SoundWire v2.1.0 Master SW Reset + Init & Auto-Enumeration */
    if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    pa.QuadPart = (LONGLONG)SM8750_LPASS_SWR2_PA;
    swrBase = MmMapIoSpaceEx(pa, SM8750_LPASS_SWR2_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    if (swrBase == NULL) { st = STATUS_INSUFFICIENT_RESOURCES; goto Cleanup; }
    if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    d.SwrHwVer      = MicMmioRead32(swrBase, 0x0000U); /* SWRM_COMP_HW_VERSION */
    d.SwrCompParams = MicMmioRead32(swrBase, 0x0100U); /* SWRM_COMP_PARAMS: [4:0]=dout, [9:5]=din */
    MicMmioWrite32(swrBase, 0x0008U, 0x01U);      /* SWRM_COMP_SW_RESET (sdw_qcom.c L1808 clean reset) */
    if (!TfaDelayMsAbortable(Ctx, 2)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    MicMmioWrite32(swrBase, 0x101CU, 0x0FU);      /* MCP_FRAME_CTRL_BANK0: 50 rows(1<<3) | 16 cols(7) */
    MicMmioWrite32(swrBase, 0x105CU, 0x0FU);      /* MCP_FRAME_CTRL_BANK1: match bank0 (TB522FU parity) */
    MicMmioWrite32(swrBase, 0x0500U, 0x01U);      /* SWRM_ENUMERATOR_CFG_ADDR: Auto-enum ON */
    MicMmioRmw32(swrBase, 0x1048U, 0x1FU << 17, 0x1FU << 17); /* MAX_NUM_OF_CMD_NO_PINGS = 31 */
    MicMmioWrite32(swrBase, 0x0018U, 0x01U);      /* SWRM_LINK_MANAGER_EE = CPU (1) */
    MicMmioWrite32(swrBase, 0x5060U, 0x01U);      /* SWRM_V2_0_CLK_CTRL: CLK_START */
    MicMmioWrite32(swrBase, 0x0314U, 0x80000007U);/* CMD_FIFO_CFG: CONTINUE_ON_IGNORE | RETRIES=7 */
    MicMmioWrite32(swrBase, 0x0004U, 0x01U);      /* COMP_ENABLE */
    MicMmioWrite32(swrBase, 0x0004U, 0x02U);      /* IRQ_PULSE */
    MicMmioWrite32(swrBase, 0x5008U, 0xFFFFFFFFU);/* INTERRUPT_CLEAR */
    MicMmioWrite32(swrBase, 0x5004U, 0x0001FFFFU);/* INTERRUPT_CPU_EN */
    MicMmioWrite32(swrBase, 0x0004U, 0x03U);      /* COMP_ENABLE | IRQ_PULSE */

    for (ULONG p = 0; p < 100U; p++) {
        if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
        d.SwrLinkStatus = MicMmioRead32(swrBase, 0x5064U); /* SWRM_V2_0_LINK_STATUS */
        if ((d.SwrLinkStatus & 1U) != 0U) break;
        if (!TfaDelayMsAbortable(Ctx, 1)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    }
    d.StageReached = 6U;
    if ((d.SwrLinkStatus & 1U) == 0U) { st = STATUS_IO_TIMEOUT; goto ReadTxRegs; }

    /* Stage 7: Wait for WCD9395 TX slave auto-enumeration (reg=<0 3>, DevID 0x0217010E / 0x01170223) */
    if (!TfaDelayMsAbortable(Ctx, 25)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    UCHAR wcdDev = 0;
    for (ULONG p = 0; p < 30U; p++) {
        if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
        d.SwrSlvStatus = MicMmioRead32(swrBase, 0x1090U); /* SWRM_MCP_SLV_STATUS */
        for (UCHAR dev = 1U; dev <= 11U; dev++) {
            if (((d.SwrSlvStatus >> (dev * 2U)) & 3U) == 1U) {
                ULONG idHi = MicMmioRead32(swrBase, 0x0530U + 8U * dev);
                ULONG idLo = MicMmioRead32(swrBase, 0x0534U + 8U * dev);
                if (wcdDev == 0U || ((idLo & 0xFFFFU) == 0x010EU) || ((idHi & 0xFFFFU) == 0x0217U) ||
                    ((idLo & 0xFFFFU) == 0x0223U) || ((idHi & 0xFFFFU) == 0x0117U)) {
                    wcdDev       = dev;
                    d.WcdDevNum  = dev;
                    d.WcdDevIdHi = idHi;
                    d.WcdDevIdLo = idLo;
                }
            }
        }
        if (wcdDev != 0U) break;
        if (!TfaDelayMsAbortable(Ctx, 5)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    }
    d.StageReached = 7U;
    if (wcdDev == 0U) { st = STATUS_NO_SUCH_DEVICE; goto ReadTxRegs; }

    /* Stage 8: Full WCD9395 io_init + MICBIAS1/3/4 (1.8V) + AMIC1/AMIC3 -> ADC1/ADC2 + SWR DP1 <-> Master Port */
    {
        UCHAR wcmdId = 0, rcmdId = 0;
        for (ULONG c = 0; c < 4U; c++) {
            if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
            (VOID)Swr2ReadReg(Ctx, swrBase, &rcmdId, wcdDev, (USHORT)(0x3401U + c), &d.WcdChipId[c]);
        }

        /* wcd939x_io_init() exact parity + TB522FU defaults (0x3029=0x55, 0x3136=0x00, 0x346D=0x0E) */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x3001U, 0xC0U); /* ANA_BIAS: EN | PRECHRG */
        if (!TfaDelayMsAbortable(Ctx, 10)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x3001U, 0x80U); /* ANA_BIAS: EN (PRECHRG=0) */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x3029U, 0x55U); /* TB522FU WCD939x analog default */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x3136U, 0x00U); /* TB522FU WCD939x TX default */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x346DU, 0x0EU); /* TB522FU WCD939x digital default */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x3140U, 0x3FU, 0x15U);
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x3141U, 0x3FU, 0x15U);
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x345BU, 0x02U, 0x02U); /* DMIC_CTL CLK_SCALE_EN */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x31E1U, 0x14U);        /* FE_ICTRL_STG2CASC_ULP */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x31DFU, 0x1FU, 0x08U);/* FE_ICTRL_STG2MAIN_ULP */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x306BU, 0xE0U, 0xE0U);/* MICB1_TEST_CTL_1 */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x306EU, 0xE0U, 0xE0U);/* MICB2_TEST_CTL_1 */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x3071U, 0xE0U, 0xE0U);/* MICB3_TEST_CTL_1 */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x3074U, 0xE0U, 0xE0U);/* MICB4_TEST_CTL_1 */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x308FU, 0x01U, 0x00U);/* TX_3_4_TEST_BLK_EN2 */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x30E2U, 0x03U, 0x00U);/* HPH_SURGE_EN */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x30CEU, 0x03U, 0x03U);/* HPH_OCP_CTL */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x3581U, 0x05U);        /* E_CFG0 */
        if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }

        /* Enable TX digital/analog clocks + MICBIAS1 (AMIC1/3), MICBIAS3 (AMIC4), MICBIAS4 (AMIC5) @ 1.80 V */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x3409U, 0xF0U, 0xF0U);/* DIG_CLK_CTL TXD0..3 */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x3408U, 0x18U, 0x18U);/* ANA_CLK_CTL TX+DIV2 */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x3417U, 0x07U, 0x07U);/* ANA_TX_CLK_CTL SCBIAS+ADC0+1 */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x306CU, 0x07U, 0x01U);/* MICB1_TEST_CTL_2 IBIAS */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x306FU, 0x07U, 0x01U);/* MICB2_TEST_CTL_2 */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x3072U, 0x07U, 0x01U);/* MICB3_TEST_CTL_2 IBIAS */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x3075U, 0x07U, 0x01U);/* MICB4_TEST_CTL_2 IBIAS */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x3022U, 0x50U);        /* ANA_MICB1: EN(1<<6) | 1.8V(0x10) */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x3025U, 0x64U);        /* ANA_MICB3: TB522FU 0x64 */
        if (!TfaDelayMsAbortable(Ctx, 2)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x3026U, 0x50U);        /* ANA_MICB4: EN(1<<6) | 1.8V(0x10) */
        if (!TfaDelayMsAbortable(Ctx, 3)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }

        /* Route AMIC1 -> ADC1 (ch0) & AMIC3 -> ADC2 (ch1), ADC_NORMAL (0x33) @ 9.6MHz SWR, +18dB analog gain */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x345AU, 0x0FU);        /* CDC_AMIC_CTL: AMIC1..5 */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x3127U, 0x19U);        /* TX_NEW_CH12_MUX: CH1=AMIC1(1), CH2=AMIC3(3<<3) */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x3405U, 0x00U);        /* SWR_TX_CLK_RATE: 9.6MHz both banks */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x3457U, 0x02U);        /* CDC_REQ_CTL: FS_RATE_4P8=1, NO_NOTCH=0 */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x300EU, 0x2CU);        /* ANA_TX_CH1: keep bit5 + gain=12 (+18dB) */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x300FU, 0x6CU);        /* ANA_TX_CH2: HPF1_INIT|HPF2_INIT | gain=12 */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x3410U, 0x33U);        /* TX_ANA_MODE_0_1: TXD0=NORMAL(3), TXD1=NORMAL(3) */
        Swr2RmwReg(Ctx, swrBase, &rcmdId, &wcmdId, wcdDev, 0x3409U, 0x30U, 0x30U);/* TXD0_CLK_EN | TXD1_CLK_EN */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x300FU, 0x0CU);        /* Clear HPF1/2_INIT, keep +18dB gain */
        if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }

        /* Program WCD9395 Slave DP1 (ADC1..4) <-> SWR2 Master Port (Profile 0 default: Port 2 @ Lane 1 / GPIO 2!) */
        ULONG curBank  = MicMmioRead32(swrBase, 0x104CU) & 1U;
        ULONG nextBank = curBank ^ 1U;
        USHORT bOff    = nextBank ? 0x30U : 0x20U;

        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, (USHORT)(0x00E0U + 0x10U * nextBank), 0x01U); /* HOST_CLK_DIV2_CTL */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x0102U, 0x00U); /* DP1_PORTCTRL: ISOCH | NORMAL */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x0103U, 0x00U); /* DP1_BLOCKCTRL1: wdlen = bps-1 = 0 (1-bit PDM) */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, (USHORT)(0x0100U + bOff + 1U), 0x00U);      /* DP1_BLOCKCTRL2 */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, (USHORT)(0x0100U + bOff + 2U), cfg->Si);    /* DP1_SAMPLECTRL1 */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, (USHORT)(0x0100U + bOff + 4U), cfg->Off1);  /* DP1_OFFSETCTRL1 */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, (USHORT)(0x0100U + bOff + 8U), cfg->Lane);  /* DP1_LANECTRL */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, 0x0105U, 0x03U); /* DP1_PREPARECTRL: ch0(ADC1) | ch1(ADC2) */
        for (ULONG p = 0; p < 20U; p++) {
            if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
            UCHAR pst = 0;
            if (NT_SUCCESS(Swr2ReadReg(Ctx, swrBase, &rcmdId, wcdDev, 0x0104U, &pst)) && ((pst & 0x03U) == 0U)) break;
            if (!TfaDelayMsAbortable(Ctx, 1)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
        }
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, wcdDev, (USHORT)(0x0100U + bOff + 0U), 0x03U); /* DP1_CHANNELEN: ch0 | ch1 */
        if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }

        /* Clear inactive master ports 1..3 on nextBank before programming selected MasterPort */
        for (ULONG mp = 1U; mp <= 3U; mp++) {
            ULONG pOff = 0x100U * (mp - 1U);
            MicMmioWrite32(swrBase, 0x1124U + pOff + 0x40U * nextBank, 0U);
        }
        ULONG mOff = 0x100U * (cfg->MasterPort - 1U);
        ULONG dpCtrlVal = (0x03U << 24) | ((ULONG)cfg->Off1 << 8) | (ULONG)cfg->Si;
        MicMmioWrite32(swrBase, 0x112CU + mOff, 0x00U);                           /* DPn_BLOCK_CTRL_1: bps-1 = 0 */
        MicMmioWrite32(swrBase, 0x1128U + mOff + 0x40U * nextBank, (ULONG)cfg->Lane); /* DPn_PORT_CTRL_2: lane */
        MicMmioWrite32(swrBase, 0x1134U + mOff + 0x40U * nextBank, 0x000000F0U);  /* DPn_PORT_HCTRL: HSTOP=F | HSTART=0 */
        MicMmioWrite32(swrBase, 0x1124U + mOff + 0x40U * nextBank, dpCtrlVal);    /* DPn_PORT_CTRL: chm=3 | off1 | si */

        /* Pre-bank-switch + Broadcast SDW_SCP_FRAMECTRL_B0/B1 -> atomic bank switch! */
        MicMmioWrite32(swrBase, 0x101CU + 0x40U * nextBank, 0x0FU); /* 50 rows | 16 cols */
        (VOID)Swr2WriteReg(Ctx, swrBase, &wcmdId, 0x0FU, nextBank ? 0x0070U : 0x0060U, 0x0FU);
        if (!TfaDelayMsAbortable(Ctx, 5)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
        d.SwrMcpStatus   = MicMmioRead32(swrBase, 0x104CU);
        ULONG actBank    = d.SwrMcpStatus & 1U;
        d.SwrPortCtrl[0] = MicMmioRead32(swrBase, 0x1124U + mOff + 0x40U * actBank);
        d.SwrPortCtrl[1] = MicMmioRead32(swrBase, 0x1128U + mOff + 0x40U * actBank);

        /* Snapshot live WCD9395 diagnostic registers */
        {
            USHORT chEnReg = actBank ? 0x0130U : 0x0120U;
            USHORT laneReg = actBank ? 0x0138U : 0x0128U;
            static const USHORT wcdDiagAddrs[7] = { 0x3001U, 0x3022U, 0x3025U, 0x3127U, 0x3408U, 0x3409U, 0x3410U };
            static const USHORT wcdExAddrs[7]   = { 0x34ABU, 0x34ACU, 0x300EU, 0x300FU, 0x3086U, 0x3085U, 0x3026U };
            for (ULONG r = 0; r < 7U; r++) {
                if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
                (VOID)Swr2ReadReg(Ctx, swrBase, &rcmdId, wcdDev, wcdDiagAddrs[r], &d.WcdRegs[r]);
                (VOID)Swr2ReadReg(Ctx, swrBase, &rcmdId, wcdDev, wcdExAddrs[r],   &d.WcdExtraRegs[r]);
            }
            if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
            (VOID)Swr2ReadReg(Ctx, swrBase, &rcmdId, wcdDev, chEnReg, &d.WcdRegs[7]);
            (VOID)Swr2ReadReg(Ctx, swrBase, &rcmdId, wcdDev, laneReg, &d.WcdExtraRegs[7]);
        }
    }
    d.StageReached = 8U;

    /* Stage 9: LPASS_TXMACRO (0x06AE0000) Probe Init + Decimators DEC0/DEC1 (Smic0) & DEC2/DEC3 (Smic1)
     * Exact lpass_tx_macro.c parity: SEC7=0x0A, SWR_AMIC0/1_CTL=0, HPF settle 6ms, VOL=+16dB, AMIC unmute 100ms!
     * Profile 0 default: Smic0=1 (SWR_MIC0 = SWR2 Port 2 ch0 = AMIC1), Smic1=2 (SWR_MIC1 = SWR2 Port 2 ch1 = AMIC3). */
    if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    MicMmioRmw32(txBase, 0x042CU, 0x3FU, 0x0AU); /* CDC_TX0_TX_PATH_SEC7 = 0x0A (lpass_tx_macro.c L2137) */
    MicMmioWrite32(txBase, 0x00D0U, 0x00U);      /* CDC_TX_TOP_CSR_SWR_AMIC0_CTL = DIV2 (0) */
    MicMmioWrite32(txBase, 0x00D4U, 0x00U);      /* CDC_TX_TOP_CSR_SWR_AMIC1_CTL = DIV2 (0) */
    MicMmioRmw32(txBase, 0x00C0U, 0x0EU, 0x00U); /* CDC_TX_TOP_CSR_SWR_DMIC0_CTL: default DIV2 */
    for (ULONG dec = 0; dec < 4U; dec++) {
        ULONG smic = (dec < 2U) ? (ULONG)cfg->Smic0 : (ULONG)cfg->Smic1;
        MicMmioRmw32(txBase, 0x0100U + 8U * dec, 0x0FU, smic); /* CDC_TX_INP_MUX_ADC_MUXn_CFG0 */
        MicMmioRmw32(txBase, 0x0104U + 8U * dec, 0x03U, 0x01U);/* CDC_TX_INP_MUX_ADC_MUXn_CFG1 = SWR_MIC (1) */
        MicMmioWrite32(txBase, 0x0404U + 0x80U * dec, 0x10U);  /* TX_PATH_CFG0: ADC, ADC_DEFAULT, HPF=4Hz */
        MicMmioWrite32(txBase, 0x0400U + 0x80U * dec, 0x34U);  /* TX_PATH_CTL: CLK_EN | PGA_MUTE | 48kHz(4) */
        MicMmioRmw32(txBase, 0x0418U + 0x80U * dec, 0x03U, 0x02U); /* TX_PATH_SEC2: HPF_F_CHANGE=1 */
        MicMmioRmw32(txBase, 0x0418U + 0x80U * dec, 0x03U, 0x01U); /* TX_PATH_SEC2: HPF_ZERO_NO_GATE=1 */
    }
    if (!TfaDelayMsAbortable(Ctx, 6)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    for (ULONG dec = 0; dec < 4U; dec++) {
        MicMmioWrite32(txBase, 0x040CU + 0x80U * dec, 0x10U);  /* TX_VOL_CTL: +16 dB (UCM2 TX_DEC=100) */
    }
    if (!TfaDelayMsAbortable(Ctx, 100)) { st = STATUS_DEVICE_POWERED_OFF; goto Cleanup; }
    for (ULONG dec = 0; dec < 4U; dec++) {
        MicMmioWrite32(txBase, 0x0400U + 0x80U * dec, 0x24U);  /* TX_PATH_CTL: CLK_EN | UNMUTED | 48kHz(4) */
    }
    d.StageReached = 9U;
    Ctx->MicReady  = TRUE;

ReadTxRegs:
    if (!TfaIsLpassAllowed(Ctx)) {
        st = STATUS_DEVICE_POWERED_OFF;
        goto Cleanup;
    }
    if (vaBase != NULL) {
        d.VaMacroRegs[0] = MicMmioRead32(vaBase, 0x0000U); /* VA MCLK_CONTROL */
        d.VaMacroRegs[1] = MicMmioRead32(vaBase, 0x0004U); /* VA FS_CNT_CONTROL */
        d.VaMacroRegs[2] = MicMmioRead32(vaBase, 0x0008U); /* VA SWR_CONTROL */
        d.VaMacroRegs[3] = MicMmioRead32(vaBase, 0x0080U); /* VA TOP_CFG0 */
    }
    if (swrBase != NULL) {
        d.SwrExtraRegs[0] = MicMmioRead32(swrBase, 0x0004U); /* SWRM_COMP_CFG */
        d.SwrExtraRegs[1] = MicMmioRead32(swrBase, 0x0014U); /* SWRM_COMP_STATUS */
        d.SwrExtraRegs[2] = MicMmioRead32(swrBase, 0x0018U); /* SWRM_LINK_MANAGER_EE */
        d.SwrExtraRegs[3] = MicMmioRead32(swrBase, 0x5060U); /* SWRM_V2_0_CLK_CTRL */
    }
    if (txBase != NULL) {
        d.TxMacroRegs[0] = MicMmioRead32(txBase, 0x0000U); /* MCLK_CONTROL */
        d.TxMacroRegs[1] = MicMmioRead32(txBase, 0x0008U); /* SWR_CONTROL */
        d.TxMacroRegs[2] = MicMmioRead32(txBase, 0x0108U); /* ADC_MUX1_CFG0 */
        d.TxMacroRegs[3] = MicMmioRead32(txBase, 0x0110U); /* ADC_MUX2_CFG0 */
        d.TxMacroRegs[4] = MicMmioRead32(txBase, 0x0480U); /* TX1_PATH_CTL */
        d.TxMacroRegs[5] = MicMmioRead32(txBase, 0x0500U); /* TX2_PATH_CTL */
        d.TxExtraRegs[0] = MicMmioRead32(txBase, 0x048CU); /* TX1_VOL_CTL */
        d.TxExtraRegs[1] = MicMmioRead32(txBase, 0x050CU); /* TX2_VOL_CTL */
        d.TxExtraRegs[2] = MicMmioRead32(txBase, 0x0498U); /* TX1_PATH_SEC2 */
        d.TxExtraRegs[3] = MicMmioRead32(txBase, 0x00D0U); /* SWR_AMIC0_CTL */
    }

Cleanup:
    if (swrBase != NULL)     MmUnmapIoSpace(swrBase, SM8750_LPASS_SWR2_SIZE);
    if (txBase != NULL)      MmUnmapIoSpace(txBase, 0x1000U);
    if (vaBase != NULL)      MmUnmapIoSpace(vaBase, 0x1000U);
    if (lpiTlmmBase != NULL) MmUnmapIoSpace(lpiTlmmBase, SM8750_LPASS_TLMM_SIZE);
    if (gpio101Base != NULL) MmUnmapIoSpace(gpio101Base, 0x1000U);

    d.LastStatus = (ULONG)st;
    Ctx->MicDiag = d;
    WdfWaitLockRelease(Ctx->MicLock);
    return st;
}

/* Lightweight real-time SWR2 + TX_MACRO link check (PASSIVE_LEVEL, caller holds Ctx->MicLock).
 * Safe only when EnableWcd9395SafeInit==1 && AdcmLive && LivePrmActive==1 && TfaIsLpassAllowed. */
static BOOLEAN MicCheckLiveLinkLocked(_In_ PTFA_CTX Ctx, _Inout_ NP05J_MIC_DIAG *Diag)
{
    PVOID swrBase = NULL;
    PVOID txBase  = NULL;
    PHYSICAL_ADDRESS pa;
    BOOLEAN alive = FALSE;

    if (Ctx->EnableWcd9395SafeInit != 1U) return FALSE;
    if (!TfaIsLpassAllowed(Ctx)) return FALSE;
    if (!MicIsAdcm1InterfaceLive() || InterlockedCompareExchange(&Ctx->LivePrmActive, 0, 0) != 1) return FALSE;
    if (!TfaIsLpassAllowed(Ctx)) return FALSE;

    pa.QuadPart = (LONGLONG)SM8750_LPASS_SWR2_PA;
    swrBase = MmMapIoSpaceEx(pa, SM8750_LPASS_SWR2_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    pa.QuadPart = (LONGLONG)SM8750_LPASS_TXMACRO_PA;
    txBase  = MmMapIoSpaceEx(pa, 0x1000U, PAGE_READWRITE | PAGE_NOCACHE);

    if (swrBase != NULL && TfaIsLpassAllowed(Ctx)) {
        Diag->SwrHwVer      = MicMmioRead32(swrBase, 0x0000U);
        Diag->SwrLinkStatus = MicMmioRead32(swrBase, 0x5064U);
        Diag->SwrMcpStatus  = MicMmioRead32(swrBase, 0x104CU);
        Diag->SwrSlvStatus  = MicMmioRead32(swrBase, 0x1090U);
        Diag->SwrExtraRegs[0] = MicMmioRead32(swrBase, 0x0004U);
        Diag->SwrExtraRegs[1] = MicMmioRead32(swrBase, 0x0014U);
        Diag->SwrExtraRegs[2] = MicMmioRead32(swrBase, 0x0018U);
        Diag->SwrExtraRegs[3] = MicMmioRead32(swrBase, 0x5060U);
    }
    if (txBase != NULL && TfaIsLpassAllowed(Ctx)) {
        Diag->TxMacroRegs[0] = MicMmioRead32(txBase, 0x0000U);
        Diag->TxMacroRegs[1] = MicMmioRead32(txBase, 0x0008U);
        Diag->TxMacroRegs[2] = MicMmioRead32(txBase, 0x0108U);
        Diag->TxMacroRegs[3] = MicMmioRead32(txBase, 0x0110U);
        Diag->TxMacroRegs[4] = MicMmioRead32(txBase, 0x0480U);
        Diag->TxMacroRegs[5] = MicMmioRead32(txBase, 0x0500U);
    }

    if (swrBase != NULL && txBase != NULL && TfaIsLpassAllowed(Ctx)) {
        alive = ((Diag->SwrLinkStatus & 1U) != 0U) &&
                (Diag->SwrSlvStatus != 0U) &&
                ((Diag->TxMacroRegs[4] & 0x20U) != 0U);
    }

    if (txBase != NULL)  MmUnmapIoSpace(txBase, 0x1000U);
    if (swrBase != NULL) MmUnmapIoSpace(swrBase, SM8750_LPASS_SWR2_SIZE);
    return alive;
}

static VOID MicAutoStartCheck(_In_ PTFA_CTX Ctx, _In_ BOOLEAN VerifyLiveNow) {
    BOOLEAN shouldInit = FALSE;

    if (Ctx->EnableWcd9395SafeInit != 1U) return;
    if (!TfaIsLpassAllowed(Ctx)) return;
    if (MicFileExistsNt(L"\\SystemRoot\\Temp\\np05j_mic_disable.flag")) return;
    if (!MicIsAdcm1InterfaceLive()) return;
    if (InterlockedCompareExchange(&Ctx->LivePrmActive, 0, 0) != 1) return;

    WdfWaitLockAcquire(Ctx->MicLock, NULL);
    if (!TfaIsLpassAllowed(Ctx) || InterlockedCompareExchange(&Ctx->LivePrmActive, 0, 0) != 1) {
        WdfWaitLockRelease(Ctx->MicLock);
        return;
    }
    Ctx->MicDiag.AdcmLive    = 1U;
    Ctx->MicDiag.LpassFlagOk = 1U;
    if (Ctx->MicReady) {
        if (VerifyLiveNow || (++Ctx->MicVerifyTick >= 5U)) {
            Ctx->MicVerifyTick = 0U;
            if (!MicCheckLiveLinkLocked(Ctx, &Ctx->MicDiag)) {
                Ctx->MicReady        = FALSE;
                Ctx->MicInitAttempts = 0U;
            }
        }
    }
    if (TfaIsLpassAllowed(Ctx) && !Ctx->MicReady && Ctx->MicInitAttempts < 5U) {
        Ctx->MicInitAttempts++;
        shouldInit = TRUE;
    }
    WdfWaitLockRelease(Ctx->MicLock);

    if (shouldInit && TfaIsLpassAllowed(Ctx)) {
        (VOID)InitWcd9395MicPipeline(Ctx, FALSE, MicReadSavedProfile());
    }
}

static VOID TfaWdWorkItemFunc(_In_ WDFWORKITEM WorkItem)
{
    PTFA_CTX ctx = GetTfaCtx(WdfWorkItemGetParentObject(WorkItem));
    BOOLEAN streamSync;
    BOOLEAN needLazyProbe;
    BOOLEAN streamSilent;

    if (InterlockedIncrement(&ctx->WdWorkActive) == 1) {
        KeClearEvent(&ctx->WdWorkIdleEvent);
    }

    if (InterlockedExchange(&ctx->MicCheckPending, 0) != 0 &&
        ctx->EnableWcd9395SafeInit == 1U &&
        InterlockedCompareExchange(&ctx->LivePrmActive, 0, 0) == 1) {
        MicAutoStartCheck(ctx, FALSE);
    }
    streamSync = (InterlockedExchange(&ctx->StreamSyncPending, 0) != 0);
    needLazyProbe = (ctx->LeftRev == 0U || ctx->RightRev == 0U);
    streamSilent = (InterlockedCompareExchange(&ctx->AudioGateSeen, 0, 0) != 0 &&
                    InterlockedCompareExchange(&ctx->AudioStreamActive, 0, 0) == 0);

    if (InterlockedCompareExchange(&ctx->InD0, 0, 0) == 0 || TfaIsD0Exiting(ctx)) goto Done;

    if (streamSync) {
        WdfWaitLockAcquire(ctx->Lock, NULL);
        if (InterlockedCompareExchange(&ctx->InD0, 0, 0) != 0) {
            BOOLEAN activeNow = (InterlockedCompareExchange(&ctx->AudioStreamActive, 0, 0) != 0);
            if (activeNow) TfaConfigureMi2sPins(ctx, FALSE);
            if (NT_SUCCESS(TfaBusBegin(ctx))) {
                if (activeNow) {
                    ULONG vol = (ctx->VolumePct > 0U && ctx->VolumePct <= 100U) ? ctx->VolumePct : 100U;
                    ULONG prof = (ctx->CurrentProfile == AMP_PROFILE_STANDBY) ? AMP_PROFILE_SPEAKER : ctx->CurrentProfile;
                    (VOID)TfaEnsureSpbAndProbeLocked(ctx, 1U);
                    (VOID)TfaApplyProfileBoth(ctx, prof, vol);
                } else {
                    TfaStandbyBothLocked(ctx);
                }
                TfaBusEnd(ctx);
            }
            ctx->WdLockedStreak = 0U;
            ctx->WdUnlockedStreak = 0U;
        }
        WdfWaitLockRelease(ctx->Lock);
        streamSilent = (InterlockedCompareExchange(&ctx->AudioGateSeen, 0, 0) != 0 &&
                        InterlockedCompareExchange(&ctx->AudioStreamActive, 0, 0) == 0);
    }

    if (streamSilent) {
        ctx->WdLockedStreak = 0U; /* stream intentionally silent -> amps kept in PWDN, no re-arm */
    }

    if ((!streamSilent || needLazyProbe) &&
        ctx->CurrentProfile != AMP_PROFILE_STANDBY && ctx->VolumePct != 0U) {
        WdfWaitLockAcquire(ctx->Lock, NULL);
        if (InterlockedCompareExchange(&ctx->InD0, 0, 0) != 0 && NT_SUCCESS(TfaBusBegin(ctx))) {
            if (ctx->LeftRev == 0U || ctx->RightRev == 0U) {
                BOOLEAN newlyFound = TfaEnsureSpbAndProbeLocked(ctx, 1U);
                if (newlyFound && !streamSilent) {
                    (VOID)TfaApplyProfileBoth(ctx, ctx->CurrentProfile, ctx->VolumePct);
                }
            }
            if (!streamSilent && (ctx->LeftRev != 0U || ctx->RightRev != 0U)) {
                if (TfaWatchdogCheckLocked(ctx)) {
                    ctx->WdLockedStreak++;
                    ctx->WdUnlockedStreak = 0U;
                } else {
                    ctx->WdLockedStreak = 0U;
                    ctx->WdUnlockedStreak++;
                }
            }
            TfaBusEnd(ctx);
        }
        WdfWaitLockRelease(ctx->Lock);
    }

    if (InterlockedExchange(&ctx->SmartPaRegPublishPending, 0) != 0 &&
        InterlockedCompareExchange(&ctx->InD0, 0, 0) != 0) {
        TfaPublishSmartPaRegistry(ctx);
    }

Done:
    if (InterlockedDecrement(&ctx->WdWorkActive) == 0) {
        KeSetEvent(&ctx->WdWorkIdleEvent, IO_NO_INCREMENT, FALSE);
    }
}

static VOID TfaWdTimerFunc(_In_ WDFTIMER Timer)
{
    PTFA_CTX ctx = GetTfaCtx(WdfTimerGetParentObject(Timer));
    ULONG nextMs;
    BOOLEAN streamActive;
    BOOLEAN streamSilent;
    if (!TfaIsInD0(ctx) || TfaIsD0Exiting(ctx) ||
        InterlockedCompareExchange(&ctx->AmpStandbyPaused, 0, 0) != 0) {
        return;
    }

    streamActive = (InterlockedCompareExchange(&ctx->AudioGateSeen, 0, 0) != 0 &&
                    InterlockedCompareExchange(&ctx->AudioStreamActive, 0, 0) != 0);
    streamSilent = (InterlockedCompareExchange(&ctx->AudioGateSeen, 0, 0) != 0 &&
                    InterlockedCompareExchange(&ctx->AudioStreamActive, 0, 0) == 0);

    /* v3.1.3.0 Adaptive one-shot coalesced SmartPA watchdog (ZERO 500 ms DRIPS wakeups when silent!):
     *   - Active audio playback: 500 ms for real-time CLIPS/DCIL/Vbat/Temp protection
     *   - Boot / unlocked / mic init: 1000..2000 ms
     *   - Idle / silent / Modern Standby: 30000 ms coalesced (TolerableDelay=1000 ms) */
    if (ctx->LeftRev == 0U && ctx->RightRev == 0U) {
        nextMs = 10000U;
    } else if (streamActive) {
        nextMs = TFA_WD_INTERVAL_MS;
    } else if (streamSilent) {
        nextMs = 30000U;
    } else if (ctx->WdLockedStreak >= 6U) {
        nextMs = 10000U;
    } else {
        nextMs = 1000U;
    }

    (VOID)InterlockedExchange(&ctx->FastRearmPending, 0);
    ctx->WdTick = 0U;
    WdfWorkItemEnqueue(ctx->WdWorkItem);
    TfaStartWdTimerIfInD0(ctx, nextMs);
}

/* ============================================================================
 * SM8750 BT SoundWire Master v2.1.0 Engine (bt_swr_mstr @ 0x06CA0000, master_id=5)
 * 100% parity with NP05J Linux kernel (lpass-bt-swr.c + swr-mstr-ctrl.c + btfm_swr.c).
 * STRICT FAIL-CLOSED INTERLOCK: refuses any 0x06CA0000 MMIO unless ADCM1 is live AND
 * volatile LivePrmActive == 1 (NO stale adcm_lpass.ok disk file!).
 * ============================================================================ */
static BOOLEAN BtSwrIsClockReady(_In_ PTFA_CTX Ctx)
{
    if (!TfaIsLpassAllowed(Ctx)) return FALSE;
    if (InterlockedCompareExchange(&Ctx->LivePrmActive, 0, 0) != 1) return FALSE;
    if (!MicIsAdcm1InterfaceLive()) return FALSE;
    return TRUE;
}

static ULONG BtSwrAdjustRate(_In_ ULONG Rate)
{
    switch (Rate) {
    case 44100U:  return 48000U;
    case 88200U:  return 96000U;
    case 176400U: return 192000U;
    case 352800U: return 384000U;
    default:      return Rate;
    }
}

static VOID BtSwrProgramPortBank(
    _In_ PTFA_CTX Ctx,
    _In_ PVOID SwrBase,
    _Inout_ PUCHAR WcmdId,
    _In_ UCHAR DevNum,
    _In_ ULONG SlvPortIdx,
    _In_ ULONG Mport,
    _In_ ULONG MportDir,
    _In_ ULONG Bank,
    _In_ BOOLEAN Enable,
    _In_ ULONG Offset1,
    _In_ ULONG Sinterval,
    _In_ BOOLEAN IsFrac
    )
{
    USHORT dpBase = (USHORT)(0x0100U + 0x0100U * SlvPortIdx);
    USHORT bOff   = Bank ? 0x30U : 0x20U;
    ULONG  mpBase = 0x1000U + 0x100U * Mport;

    if (!TfaIsLpassAllowed(Ctx)) return;

    if (Enable) {
        (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, (USHORT)(dpBase + bOff + 0U), 0x01U); /* CHANNEL_ENABLE */
        (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, (USHORT)(dpBase + bOff + 2U), (UCHAR)(Sinterval & 0xFFU));
        (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, (USHORT)(dpBase + bOff + 3U), (UCHAR)((Sinterval >> 8) & 0xFFU));
        (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, (USHORT)(dpBase + bOff + 4U), (UCHAR)Offset1);
        (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, (USHORT)(dpBase + bOff + 5U), 0x00U); /* OFFSET_CTRL_2 */
        (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, (USHORT)(dpBase + bOff + 6U), 0x1FU); /* HCTRL: hstart=1,hstop=F */
        (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, (USHORT)(dpBase + 0x03U),     0x0FU); /* BLOCK_CTRL_1: 16-bit */
        (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, (USHORT)(dpBase + bOff + 8U), 0x00U); /* LANE_CTRL: lane 0 */
        if (IsFrac) {
            (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, (USHORT)(dpBase + 0x02U), MportDir ? 0x02U : 0x01U);
            (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, (USHORT)(dpBase + 0xD4U), 0x04U); /* FEATURE_EN */
            (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, (USHORT)(dpBase + 0xCCU), 0x01U); /* FLOW_CTRL_N */
            (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, (USHORT)(dpBase + 0xC4U), 0x01U); /* FLOW_CTRL_M */
        } else {
            (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, (USHORT)(dpBase + 0x02U), 0x00U);
            (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, (USHORT)(dpBase + 0xD4U), 0x00U);
        }
        if (!TfaIsLpassAllowed(Ctx)) return;

        ULONG dpCtrl = (0x01U << 24) | ((Offset1 & 0xFFU) << 8) | (Sinterval & 0xFFU);
        MicMmioWrite32(SwrBase, mpBase + 0x24U + 0x40U * Bank, dpCtrl);
        MicMmioWrite32(SwrBase, mpBase + 0x3CU + 0x40U * Bank, (Sinterval >> 8) & 0xFFU);
        MicMmioWrite32(SwrBase, mpBase + 0x28U + 0x40U * Bank, 0x00U); /* lane 0 */
        MicMmioWrite32(SwrBase, mpBase + 0x2CU,                0x0FU); /* word_length=16b */
        MicMmioWrite32(SwrBase, mpBase + 0x34U + 0x40U * Bank, 0x000000F1U); /* HCTRL: hstop=F, hstart=1 */
    } else {
        (VOID)Swr2WriteReg(Ctx, SwrBase, WcmdId, DevNum, (USHORT)(dpBase + bOff + 0U), 0x00U); /* CHANNEL_ENABLE = 0 */
        if (!TfaIsLpassAllowed(Ctx)) return;
        MicMmioWrite32(SwrBase, mpBase + 0x24U + 0x40U * Bank, 0x00U);
    }
}

static NTSTATUS BtSwrHandleCmd(_In_ PTFA_CTX Ctx, _In_ const NP05J_BTSWR_REQ *Req, _Out_ NP05J_BTSWR_RSP *Rsp)
{
    NTSTATUS st = STATUS_SUCCESS;
    PVOID lpiBase = NULL;
    PVOID swrBase = NULL;
    PHYSICAL_ADDRESS pa;
    NP05J_BTSWR_RSP r;

    RtlZeroMemory(&r, sizeof(r));
    WdfWaitLockAcquire(Ctx->MicLock, NULL);

    r.ClocksReady = BtSwrIsClockReady(Ctx) ? 1U : 0U;
    r.DevNum      = Ctx->BtSwrDevNum;
    r.ActiveMask  = Ctx->BtSwrActiveMask;
    if (!r.ClocksReady || !TfaIsLpassAllowed(Ctx)) {
        st = TfaIsLpassAllowed(Ctx) ? STATUS_DEVICE_NOT_READY : STATUS_DEVICE_POWERED_OFF;
        goto Done;
    }

    pa.QuadPart = (LONGLONG)SM8750_LPASS_TLMM_PA;
    lpiBase = MmMapIoSpaceEx(pa, SM8750_LPASS_TLMM_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    pa.QuadPart = (LONGLONG)SM8750_LPASS_BTSWR_PA;
    swrBase = MmMapIoSpaceEx(pa, SM8750_LPASS_BTSWR_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    if (lpiBase == NULL || swrBase == NULL) {
        st = STATUS_INSUFFICIENT_RESOURCES;
        goto Done;
    }
    if (!TfaIsLpassAllowed(Ctx)) {
        st = STATUS_DEVICE_POWERED_OFF;
        goto Done;
    }

    r.HwVer      = MicMmioRead32(swrBase, 0x0000U);
    r.CompParams = MicMmioRead32(swrBase, 0x0100U);
    r.LpiGpio19  = MicMmioRead32(lpiBase, 19U * 0x1000U);
    r.LpiGpio20  = MicMmioRead32(lpiBase, 20U * 0x1000U);
    if (r.HwVer == 0U || r.HwVer == 0xFFFFFFFFU) {
        st = STATUS_DEVICE_HARDWARE_ERROR;
        goto Done;
    }

    if (Req->Op == NP05J_BTSWR_OP_PROBE) {
        if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }
        r.LinkStatus = MicMmioRead32(swrBase, 0x5064U);
        r.McpStatus  = MicMmioRead32(swrBase, 0x104CU);
        r.SlvStatus  = MicMmioRead32(swrBase, 0x1090U);
        if (Ctx->BtSwrDevNum >= 1U && Ctx->BtSwrDevNum <= 11U) {
            r.DevIdLo = MicMmioRead32(swrBase, 0x0530U + 8U * Ctx->BtSwrDevNum);
            r.DevIdHi = MicMmioRead32(swrBase, 0x0534U + 8U * Ctx->BtSwrDevNum);
        }
        st = STATUS_SUCCESS;
        goto Done;
    }

    if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }

    /* Configure LPASS TLMM GPIO19 (bt_swr_clk) & GPIO20 (bt_swr_data) func3 active */
    MicMmioRmw32(lpiBase, 19U * 0x1000U, 0x00001BFFU, SM8750_LPI_BTSWR_CLK_CFG);
    MicMmioRmw32(lpiBase, 20U * 0x1000U, 0x00001BFFU, SM8750_LPI_BTSWR_DATA_CFG);
    r.LpiGpio19 = MicMmioRead32(lpiBase, 19U * 0x1000U);
    r.LpiGpio20 = MicMmioRead32(lpiBase, 20U * 0x1000U);

    /* Ensure bt_swr_mstr (0x06CA0000) is initialized, linked, and has a valid slave DevNum (1..11) */
    r.LinkStatus = MicMmioRead32(swrBase, 0x5064U);
    if (Req->Op == NP05J_BTSWR_OP_ENUMERATE || !Ctx->BtSwrInited || (r.LinkStatus & 1U) == 0U || Ctx->BtSwrDevNum == 0U) {
        if (!Ctx->BtSwrInited || (r.LinkStatus & 1U) == 0U) {
            if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }
            MicMmioWrite32(swrBase, 0x0008U, 0x01U);       /* SWRM_COMP_SW_RESET */
            if (!TfaDelayMsAbortable(Ctx, 2)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }
            MicMmioWrite32(swrBase, 0x101CU, 0x002F0018U); /* MCP_FRAME_CTRL_BANK0: 64 rows(3<<3) | 2 cols(0) | ssp-1=47 */
            MicMmioWrite32(swrBase, 0x0500U, 0x01U);       /* SWRM_ENUMERATOR_CFG: Auto-enum ON */
            MicMmioRmw32(swrBase,   0x1048U, 0x1FU << 17, 0x1FU << 17); /* MAX_NUM_OF_CMD_NO_PINGS = 31 */
            MicMmioWrite32(swrBase, 0x0314U, 0x00000003U); /* CMD_FIFO_CFG: retries=3 */
            MicMmioWrite32(swrBase, 0x0018U, 0x01U);       /* SWRM_LINK_MANAGER_EE = 1 (APPS HLOS) */
            MicMmioWrite32(swrBase, 0x0714U, 0x01U);       /* SWRM_SELF_GENERATE_FRAME_SYNC = 1 (BT master!) */
            MicMmioWrite32(swrBase, 0x0004U, 0x02U);       /* COMP_CFG: IRQ_PULSE */
            MicMmioWrite32(swrBase, 0x5008U, 0xFFFFFFFFU); /* INTERRUPT_CLEAR(1) */
            MicMmioWrite32(swrBase, 0x5004U, 0x001DFDFDU); /* INTERRUPT_EN(1) */
            MicMmioWrite32(swrBase, 0x0004U, 0x03U);       /* COMP_CFG: COMP_EN | IRQ_PULSE */
            MicMmioWrite32(swrBase, 0x5060U, 0x01U);       /* SWRM_CLK_CTRL(1): CLK_START */

            for (ULONG p = 0; p < 100U; p++) {
                if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }
                r.LinkStatus = MicMmioRead32(swrBase, 0x5064U);
                if ((r.LinkStatus & 1U) != 0U) break;
                if (!TfaDelayMsAbortable(Ctx, 1)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }
            }
            if ((r.LinkStatus & 1U) == 0U) {
                st = STATUS_IO_TIMEOUT;
                goto Done;
            }
            if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }
            MicMmioRmw32(swrBase, 0x0314U, 0x80000000U, 0x80000000U); /* CONTINUE_ON_IGNORE */
            Ctx->BtSwrInited        = TRUE;
            Ctx->BtSwrDevNum        = 0U;
            Ctx->BtSwrActiveMask    = 0U;
            Ctx->BtSwrSlvPortIdx[0] = 0U;
            Ctx->BtSwrSlvPortIdx[1] = 3U;
        }

        /* Scan for WCN7851 Peach (GANGES_EA = 0x02_08170220) */
        UCHAR foundDev = 0U;
        for (ULONG p = 0; p < 25U; p++) {
            if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }
            r.SlvStatus = MicMmioRead32(swrBase, 0x1090U);
            for (UCHAR dev = 1U; dev <= 11U; dev++) {
                ULONG st2 = (r.SlvStatus >> (dev * 2U)) & 3U;
                if (st2 == 1U || st2 == 2U) {
                    ULONG idLo = MicMmioRead32(swrBase, 0x0530U + 8U * dev);
                    ULONG idHi = MicMmioRead32(swrBase, 0x0534U + 8U * dev);
                    if ((idLo == SM8750_GANGES_EA_LO && (idHi & 0xFFFFU) == SM8750_GANGES_EA_HI) || foundDev == 0U) {
                        foundDev  = dev;
                        r.DevIdLo = idLo;
                        r.DevIdHi = idHi;
                        if (idLo == SM8750_GANGES_EA_LO && (idHi & 0xFFFFU) == SM8750_GANGES_EA_HI) break;
                    }
                }
            }
            if (foundDev != 0U) break;
            if (!TfaDelayMsAbortable(Ctx, 2)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }
        }
        Ctx->BtSwrDevNum = foundDev;
        r.DevNum         = foundDev;
        if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }
        r.McpStatus      = MicMmioRead32(swrBase, 0x104CU);
        if (Req->Op == NP05J_BTSWR_OP_ENUMERATE) {
            st = (foundDev != 0U) ? STATUS_SUCCESS : STATUS_NO_SUCH_DEVICE;
            goto Done;
        }
        if (foundDev == 0U) {
            st = STATUS_NO_SUCH_DEVICE;
            goto Done;
        }
    }

    if (Req->Op == NP05J_BTSWR_OP_ENABLE_PORT || Req->Op == NP05J_BTSWR_OP_DISABLE_PORT || Req->Op == NP05J_BTSWR_OP_DEENUMERATE) {
        if (Ctx->BtSwrDevNum < 1U || Ctx->BtSwrDevNum > 11U) {
            st = STATUS_NO_SUCH_DEVICE;
            goto Done;
        }
        if (!TfaIsLpassAllowed(Ctx)) {
            st = STATUS_DEVICE_POWERED_OFF;
            goto Done;
        }

        BOOLEAN isRx      = (Req->Direction != 0U);
        ULONG slvPortIdx  = isRx ? 0U : 3U; /* Ganges: Port 1 (idx 0)=RX, Port 4 (idx 3)=TX */
        ULONG mport       = isRx ? 1U : 5U; /* DTBO: mport 1=BT_AUDIO_RX1, mport 5=BT_AUDIO_TX1 */
        ULONG mportDir    = isRx ? 0U : 1U; /* 0=DOUT (ADSP->BT), 1=DIN (BT->ADSP) */
        ULONG offset1     = isRx ? 0x00U : 0x14U;
        ULONG portBit     = isRx ? 1U : 2U;
        ULONG mpBase      = 0x1000U + 0x100U * mport;
        ULONG curBank     = MicMmioRead32(swrBase, 0x104CU) & 1U;
        ULONG nextBank    = curBank ^ 1U;

        if (Req->PortId >= 1U && Req->PortId <= 8U) {
            slvPortIdx = Req->PortId - 1U;
        }

        if (Req->Op == NP05J_BTSWR_OP_ENABLE_PORT) {
            ULONG reqRate = (Req->SampleRate >= 8000U && Req->SampleRate <= 384000U) ? Req->SampleRate : 48000U;
            ULONG adjRate = BtSwrAdjustRate(reqRate);
            BOOLEAN isFrac = (reqRate != adjRate);
            ULONG sinterval = (24576000U / adjRate) - 1U;

            /* Master PCM + Flow Control config (swr-mstr-ctrl.c:swrm_pcm_port_config) */
            MicMmioWrite32(swrBase, mpBase + 0x54U, isFrac ? 0x07U : 0x03U); /* DOUT/DIN_DP_PCM_PORT_CTRL */
            if (isFrac) {
                MicMmioWrite32(swrBase, mpBase + 0x20U, mportDir ? 0x10U : 0x08U); /* PULL / PUSH */
                MicMmioWrite32(swrBase, mpBase + 0x80U, 147U); /* M_VALID_SAMPLE */
                MicMmioWrite32(swrBase, mpBase + 0x84U, 160U); /* N_REPEAT_PERIOD */
            } else {
                MicMmioWrite32(swrBase, mpBase + 0x20U, 0x00U);
            }

            (VOID)Swr2WriteReg(Ctx, swrBase, &Ctx->BtSwrWcmdId, 0x0FU, (USHORT)(0x00E0U + 0x10U * nextBank), 0x01U);
            BtSwrProgramPortBank(Ctx, swrBase, &Ctx->BtSwrWcmdId, Ctx->BtSwrDevNum,
                slvPortIdx, mport, mportDir, nextBank, TRUE, offset1, sinterval, isFrac);
            if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }

            /* 64 rows x 16 cols @ 12.288 MHz DDR (ssp_period = 24576000 / (64*16*4000) = 6 -> 5<<16) */
            MicMmioWrite32(swrBase, 0x101CU + 0x40U * nextBank, 0x0005001FU);
            (VOID)Swr2WriteReg(Ctx, swrBase, &Ctx->BtSwrWcmdId, 0x0FU, nextBank ? 0x0070U : 0x0060U, 0x1FU);
            if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }

            /* Mirror config onto old bank */
            BtSwrProgramPortBank(Ctx, swrBase, &Ctx->BtSwrWcmdId, Ctx->BtSwrDevNum,
                slvPortIdx, mport, mportDir, curBank, TRUE, offset1, sinterval, isFrac);
            if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }

            Ctx->BtSwrSlvPortIdx[isRx ? 0U : 1U] = (UCHAR)slvPortIdx;
            Ctx->BtSwrActiveMask |= portBit;
            r.LastRate = reqRate;
        } else {
            /* Disable specific port (honoring Req->PortId / remembered custom port) or both on DeEnum */
            ULONG maskToOff = (Req->Op == NP05J_BTSWR_OP_DEENUMERATE) ? Ctx->BtSwrActiveMask : portBit;
            ULONG rxSlvPort = (Req->Op == NP05J_BTSWR_OP_DISABLE_PORT && isRx && Req->PortId >= 1U && Req->PortId <= 8U)
                ? slvPortIdx : (ULONG)Ctx->BtSwrSlvPortIdx[0];
            ULONG txSlvPort = (Req->Op == NP05J_BTSWR_OP_DISABLE_PORT && !isRx && Req->PortId >= 1U && Req->PortId <= 8U)
                ? slvPortIdx : (ULONG)Ctx->BtSwrSlvPortIdx[1];

            if (maskToOff & 1U) {
                BtSwrProgramPortBank(Ctx, swrBase, &Ctx->BtSwrWcmdId, Ctx->BtSwrDevNum, rxSlvPort, 1U, 0U, nextBank, FALSE, 0U, 0U, FALSE);
            }
            if (maskToOff & 2U) {
                BtSwrProgramPortBank(Ctx, swrBase, &Ctx->BtSwrWcmdId, Ctx->BtSwrDevNum, txSlvPort, 5U, 1U, nextBank, FALSE, 0x14U, 0U, FALSE);
            }
            if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }
            Ctx->BtSwrActiveMask &= ~maskToOff;
            ULONG frameCtrl = (Ctx->BtSwrActiveMask == 0U) ? 0x002F0018U : 0x0005001FU;
            UCHAR scpFrame  = (Ctx->BtSwrActiveMask == 0U) ? 0x18U : 0x1FU;
            MicMmioWrite32(swrBase, 0x101CU + 0x40U * nextBank, frameCtrl);
            (VOID)Swr2WriteReg(Ctx, swrBase, &Ctx->BtSwrWcmdId, 0x0FU, nextBank ? 0x0070U : 0x0060U, scpFrame);
            if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }
            if (maskToOff & 1U) {
                BtSwrProgramPortBank(Ctx, swrBase, &Ctx->BtSwrWcmdId, Ctx->BtSwrDevNum, rxSlvPort, 1U, 0U, curBank, FALSE, 0U, 0U, FALSE);
                if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }
                MicMmioWrite32(swrBase, 0x1154U, 0x00U);
                MicMmioWrite32(swrBase, 0x1120U, 0x00U);
                MicMmioWrite32(swrBase, 0x1180U, 0x01U);
                MicMmioWrite32(swrBase, 0x1184U, 0x01U);
            }
            if (maskToOff & 2U) {
                BtSwrProgramPortBank(Ctx, swrBase, &Ctx->BtSwrWcmdId, Ctx->BtSwrDevNum, txSlvPort, 5U, 1U, curBank, FALSE, 0x14U, 0U, FALSE);
                if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }
                MicMmioWrite32(swrBase, 0x1554U, 0x00U);
                MicMmioWrite32(swrBase, 0x1520U, 0x00U);
                MicMmioWrite32(swrBase, 0x1580U, 0x01U);
                MicMmioWrite32(swrBase, 0x1584U, 0x01U);
            }
        }

        if (!TfaIsLpassAllowed(Ctx)) { st = STATUS_DEVICE_POWERED_OFF; goto Done; }
        r.McpStatus     = MicMmioRead32(swrBase, 0x104CU);
        r.SlvStatus     = MicMmioRead32(swrBase, 0x1090U);
        r.LinkStatus    = MicMmioRead32(swrBase, 0x5064U);
        ULONG actBank   = r.McpStatus & 1U;
        r.LastMportCtrl = MicMmioRead32(swrBase, mpBase + 0x24U + 0x40U * actBank);
        r.LastFrameCtrl = MicMmioRead32(swrBase, 0x101CU + 0x40U * actBank);
        r.ActiveMask    = Ctx->BtSwrActiveMask;
        r.DevNum        = Ctx->BtSwrDevNum;
        if (Ctx->BtSwrDevNum >= 1U && Ctx->BtSwrDevNum <= 11U) {
            r.DevIdLo = MicMmioRead32(swrBase, 0x0530U + 8U * Ctx->BtSwrDevNum);
            r.DevIdHi = MicMmioRead32(swrBase, 0x0534U + 8U * Ctx->BtSwrDevNum);
        }
    }

Done:
    if (swrBase != NULL) MmUnmapIoSpace(swrBase, SM8750_LPASS_BTSWR_SIZE);
    if (lpiBase != NULL) MmUnmapIoSpace(lpiBase, SM8750_LPASS_TLMM_SIZE);
    r.LastStatus      = (ULONG)st;
    Ctx->BtSwrLastRsp = r;
    *Rsp              = r;
    WdfWaitLockRelease(Ctx->MicLock);
    return st;
}

static VOID TfaEvtIoDeviceControl(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ size_t InputBufferLength,
    _In_ ULONG IoControlCode
    )
{
    PTFA_CTX ctx = GetTfaCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t info = 0;

    if (InterlockedCompareExchange(&ctx->InD0, 0, 0) == 0 &&
        IoControlCode != IOCTL_NP05J_AMP_GET_STATUS) {
        WdfRequestCompleteWithInformation(Request, STATUS_DEVICE_POWERED_OFF, 0);
        return;
    }

    if (IoControlCode == IOCTL_NP05J_AMP_SET_PROFILE && InputBufferLength >= sizeof(NP05J_AMP_PROFILE_REQ)) {
        NP05J_AMP_PROFILE_REQ *req = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*req), (PVOID *)&req, NULL);
        if (NT_SUCCESS(status)) {
            WdfWaitLockAcquire(ctx->Lock, NULL);
            if (!TfaIsInD0(ctx)) {
                status = STATUS_DEVICE_POWERED_OFF;
            } else {
                TfaConfigureMi2sPins(ctx, FALSE);
                status = TfaBusBegin(ctx);
                if (NT_SUCCESS(status)) {
                    status = TfaApplyProfileBoth(ctx, req->Profile, req->VolumePct);
                    TfaBusEnd(ctx);
                }
                ctx->WdLockedStreak = 0U;
                ctx->WdUnlockedStreak = 0U;
            }
            WdfWaitLockRelease(ctx->Lock);
        }
    } else if (IoControlCode == IOCTL_NP05J_AMP_GET_STATUS && OutputBufferLength >= sizeof(NP05J_AMP_STATUS)) {
        NP05J_AMP_STATUS *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            RtlZeroMemory(out, sizeof(*out));
            out->LeftRev             = ctx->LeftRev;
            out->RightRev            = ctx->RightRev;
            out->CurrentProfile      = ctx->CurrentProfile;
            out->VolumePct           = ctx->VolumePct;
            out->CntLoaded           = (ctx->CntBuffer != NULL) ? 1U : 0U;
            out->CntBytes            = ctx->CntSize;
            out->CntRegWritesApplied = ctx->CntRegWritesApplied;
            info = sizeof(*out);
        }
    } else if (IoControlCode == IOCTL_NP05J_TFA_GET_DIAG && OutputBufferLength >= sizeof(NP05J_TFA_DIAG)) {
        BOOLEAN wantV2 = (OutputBufferLength >= sizeof(NP05J_TFA_DIAG_V2)) ? TRUE : FALSE;
        PVOID rawOut = NULL;
        SIZE_T outSize = wantV2 ? sizeof(NP05J_TFA_DIAG_V2) : sizeof(NP05J_TFA_DIAG);
        status = WdfRequestRetrieveOutputBuffer(Request, outSize, &rawOut, NULL);
        if (NT_SUCCESS(status)) {
            static const UCHAR diagRegs[16] = {
                0x00, 0x01, 0x02, 0x04, 0x10, 0x11, 0x13, 0x14,
                0x15, 0x17, 0x20, 0x21, 0x22, 0x23, 0x26, 0x61
            };
            NP05J_TFA_DIAG *out = (NP05J_TFA_DIAG *)rawOut;
            RtlZeroMemory(rawOut, outSize);
            WdfWaitLockAcquire(ctx->Lock, NULL);
            if (!TfaIsInD0(ctx)) {
                status = STATUS_DEVICE_POWERED_OFF;
            } else {
                if (NT_SUCCESS(TfaBusBegin(ctx))) {
                    USHORT st0Pre[2] = { 0U, 0U };
                    const UCHAR addrs[2] = { TFA9874_ADDR_LEFT, TFA9874_ADDR_RIGHT };
                    const USHORT lockMask = (USHORT)((1U << 6) | (1U << 7) | (1U << 13)); /* PLLS | CLKS | SWS */
                    if (ctx->LeftRev == 0U || ctx->RightRev == 0U) {
                        if (TfaEnsureSpbAndProbeLocked(ctx, 1U) && ctx->CurrentProfile != AMP_PROFILE_STANDBY && ctx->VolumePct != 0U) {
                            (VOID)TfaApplyProfileBoth(ctx, ctx->CurrentProfile, ctx->VolumePct);
                        }
                    }
                    /* Clear sticky clear-on-read STATUS_FLAGS0 (0x10) before snapshot */
                    if (ctx->LeftRev != 0U)  (VOID)TfaReadReg16(ctx, TFA9874_ADDR_LEFT,  0x10U, &st0Pre[0]);
                    if (ctx->RightRev != 0U) (VOID)TfaReadReg16(ctx, TFA9874_ADDR_RIGHT, 0x10U, &st0Pre[1]);
                    TfaDelayMs(6);
                    for (ULONG r = 0; r < 16U; r++) {
                        if (ctx->LeftRev != 0U)  (VOID)TfaReadReg16(ctx, TFA9874_ADDR_LEFT,  diagRegs[r], &out->LeftRegs[r]);
                        if (ctx->RightRev != 0U) (VOID)TfaReadReg16(ctx, TFA9874_ADDR_RIGHT, diagRegs[r], &out->RightRegs[r]);
                    }
                    for (ULONG side = 0; side < 2U; side++) {
                        USHORT rev = (side == 0U) ? ctx->LeftRev : ctx->RightRev;
                        USHORT *regs = (side == 0U) ? out->LeftRegs : out->RightRegs;
                        USHORT r16 = 0U, f0Pre, f0Post;
                        if (rev == 0U) continue;
                        f0Pre  = TfaExtractTrueFault0(regs[0], regs[5], st0Pre[side]);
                        f0Post = TfaExtractTrueFault0(regs[0], regs[5], regs[4]);
                        if ((f0Pre | f0Post) != 0U) {
                            ctx->FaultSticky0[side] |= (USHORT)(f0Pre | f0Post);
                            ctx->FaultCount[side]++;
                        }
                        ctx->OvdsState[side] = TfaExtractTrueOvdsFault(regs[0], regs[5], regs[6]);
                        if (ctx->OvdsState[side] != 0U && (f0Pre | f0Post) == 0U) {
                            ctx->FaultCount[side]++;
                        }
                        ctx->LastVbatMv[side] = (((ULONG)(regs[8] & 0x03FFU)) * 5500U) / 1023U;
                        ctx->LastVddpMv[side] = (((ULONG)(regs[9] & 0x03FFU)) * 13000U) / 1023U;
                        ctx->ActiveTdmspkg[side] = (UCHAR)((regs[15] >> 6) & 0x0FU);
                        if (NT_SUCCESS(TfaReadReg16(ctx, addrs[side], 0x16U, &r16))) {
                            ctx->LastReg16[side] = r16;
                            /* Guard LastTempC update matching TfaWatchdogCheckLocked: PWDN==0, clocks locked, [-20..150] C */
                            if ((regs[0] & 0x0001U) == 0U && (regs[5] & lockMask) == lockMask) {
                                LONG decodedC = TfaDecodeTempsC(r16);
                                if (decodedC >= -20 && decodedC <= 150) {
                                    ctx->LastTempC[side] = decodedC;
                                }
                            }
                        }
                        if (!ctx->MtpValid[side]) {
                            (VOID)TfaReadMtpLocked(ctx, side, regs[0], regs[5], FALSE);
                        }
                    }
                    TfaBusEnd(ctx);
                }
                out->LeftRev     = ctx->LeftRev;
                out->RightRev    = ctx->RightRev;
                out->CntLoaded   = (ctx->CntBuffer != NULL) ? 1U : 0U;
                out->CntSize     = ctx->CntSize;
                out->WritesLeft  = ctx->CntWritesLeft;
                out->WritesRight = ctx->CntWritesRight;
                for (ULONG p = 0; p < 4U; p++) {
                    out->I2sTlmmPre[p] = ctx->I2sTlmmPre[p];
                    if (ctx->I2sTlmmBase != NULL) {
                        PUCHAR tile = (PUCHAR)ctx->I2sTlmmBase + (p * 0x1000U);
                        out->I2sTlmmCur[p] = READ_REGISTER_ULONG((PULONG)(tile + TLMM_CFG_OFF));
                    }
                }
                if (wantV2) {
                    NP05J_TFA_DIAG_V2 *v2 = (NP05J_TFA_DIAG_V2 *)rawOut;
                    v2->Version           = 2U;
                    v2->StructSize        = sizeof(NP05J_TFA_DIAG_V2);
                    v2->LeftReg16         = ctx->LastReg16[0];
                    v2->RightReg16        = ctx->LastReg16[1];
                    v2->LeftTempC         = ctx->LastTempC[0];
                    v2->RightTempC        = ctx->LastTempC[1];
                    v2->LeftMtp0F0        = ctx->Mtp0F0[0];
                    v2->RightMtp0F0       = ctx->Mtp0F0[1];
                    v2->LeftRe25Mohm      = ctx->Re25Mohm[0];
                    v2->RightRe25Mohm     = ctx->Re25Mohm[1];
                    v2->LeftMtpEx         = ctx->MtpEx[0];
                    v2->RightMtpEx        = ctx->MtpEx[1];
                    v2->LeftMtpValid      = ctx->MtpValid[0];
                    v2->RightMtpValid     = ctx->MtpValid[1];
                    v2->LeftFaultSticky0  = ctx->FaultSticky0[0];
                    v2->RightFaultSticky0 = ctx->FaultSticky0[1];
                    v2->LeftOvds          = ctx->OvdsState[0];
                    v2->RightOvds         = ctx->OvdsState[1];
                    v2->LeftAttenSteps    = (UCHAR)(ctx->AttenSteps[0] + ctx->ClipAtten + ctx->BatterySagAtten);
                    v2->RightAttenSteps   = (UCHAR)(ctx->AttenSteps[1] + ctx->ClipAtten + ctx->BatterySagAtten);
                    v2->LeftFaultCount    = ctx->FaultCount[0];
                    v2->RightFaultCount   = ctx->FaultCount[1];
                }
                info = outSize;
            }
            WdfWaitLockRelease(ctx->Lock);
        }
    } else if (IoControlCode == IOCTL_NP05J_TFA_REINIT) {
        WdfWaitLockAcquire(ctx->Lock, NULL);
        if (!TfaIsInD0(ctx)) {
            status = STATUS_DEVICE_POWERED_OFF;
        } else {
            TfaConfigureMi2sPins(ctx, FALSE);
            status = TfaBusBegin(ctx);
            if (NT_SUCCESS(status)) {
                TfaProbeAndResetLocked(ctx);
                (VOID)TfaApplyProfileBoth(ctx, ctx->CurrentProfile, ctx->VolumePct);
                TfaBusEnd(ctx);
            }
            ctx->WdLockedStreak = 0U;
            ctx->WdUnlockedStreak = 0U;
        }
        WdfWaitLockRelease(ctx->Lock);
    } else if (IoControlCode == IOCTL_NP05J_TFA_REARM) {
        WdfWaitLockAcquire(ctx->Lock, NULL);
        if (!TfaIsInD0(ctx)) {
            status = STATUS_DEVICE_POWERED_OFF;
        } else {
            TfaConfigureMi2sPins(ctx, FALSE);
            status = TfaBusBegin(ctx);
            if (NT_SUCCESS(status)) {
                USHORT dummy = 0;
                USHORT tdmspkg = TfaComputeTdmspkg(ctx->CurrentProfile, ctx->VolumePct);
                if (ctx->LeftRev == 0U || ctx->RightRev == 0U) {
                    if (TfaEnsureSpbAndProbeLocked(ctx, 1U) && ctx->CurrentProfile != AMP_PROFILE_STANDBY && ctx->VolumePct != 0U) {
                        (VOID)TfaApplyProfileBoth(ctx, ctx->CurrentProfile, ctx->VolumePct);
                    }
                }
                TfaStandbyBothLocked(ctx);
                TfaDelayMs(3);
                if (ctx->LeftRev != 0U) {
                    USHORT effL = TfaComputeEffectivePkg(ctx, tdmspkg, 0U);
                    (VOID)TfaUnlockKeysLocked(ctx, TFA9874_ADDR_LEFT);
                    ctx->ActiveTdmspkg[0] = (UCHAR)effL;
                    TfaPowerUpOneLocked(ctx, TFA9874_ADDR_LEFT, effL, TRUE);
                    (VOID)TfaWriteReg16(ctx, TFA9874_ADDR_LEFT, 0x0FU, 0x0000U);
                }
                if (ctx->RightRev != 0U) {
                    USHORT effR = TfaComputeEffectivePkg(ctx, tdmspkg, 1U);
                    (VOID)TfaUnlockKeysLocked(ctx, TFA9874_ADDR_RIGHT);
                    ctx->ActiveTdmspkg[1] = (UCHAR)effR;
                    TfaPowerUpOneLocked(ctx, TFA9874_ADDR_RIGHT, effR, TRUE);
                    (VOID)TfaWriteReg16(ctx, TFA9874_ADDR_RIGHT, 0x0FU, 0x0000U);
                }
                TfaDelayMs(15);
                if (ctx->LeftRev != 0U)  (VOID)TfaReadReg16(ctx, TFA9874_ADDR_LEFT,  0x10U, &dummy);
                if (ctx->RightRev != 0U) (VOID)TfaReadReg16(ctx, TFA9874_ADDR_RIGHT, 0x10U, &dummy);
                TfaBusEnd(ctx);
            }
        }
        WdfWaitLockRelease(ctx->Lock);
    } else if (IoControlCode == IOCTL_NP05J_MIC_INIT) {
        BOOLEAN force = FALSE;
        ULONG profile = 0U;
        if (InputBufferLength >= sizeof(ULONG)) {
            PULONG pIn = NULL;
            if (NT_SUCCESS(WdfRequestRetrieveInputBuffer(Request, sizeof(ULONG), (PVOID *)&pIn, NULL)) && pIn != NULL) {
                force   = ((*pIn & 1U) != 0U);
                profile = (*pIn >> 4) & 0xFU;
            }
        }
        (VOID)InitWcd9395MicPipeline(ctx, force, profile);
        if (OutputBufferLength >= sizeof(NP05J_MIC_DIAG)) {
            NP05J_MIC_DIAG *out = NULL;
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL))) {
                WdfWaitLockAcquire(ctx->MicLock, NULL);
                *out = ctx->MicDiag;
                WdfWaitLockRelease(ctx->MicLock);
                info = sizeof(*out);
            }
        }
        status = STATUS_SUCCESS;
    } else if (IoControlCode == IOCTL_NP05J_MIC_DIAG && OutputBufferLength >= sizeof(NP05J_MIC_DIAG)) {
        NP05J_MIC_DIAG *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            WdfWaitLockAcquire(ctx->MicLock, NULL);
            ctx->MicDiag.AdcmLive    = MicIsAdcm1InterfaceLive() ? 1U : 0U;
            ctx->MicDiag.LpassFlagOk = (InterlockedCompareExchange(&ctx->LivePrmActive, 0, 0) == 1) ? 1U : 0U;
            if (ctx->EnableWcd9395SafeInit != 1U) {
                ctx->MicDiag.LastStatus = (ULONG)STATUS_NOT_SUPPORTED;
            }
            *out = ctx->MicDiag;
            info = sizeof(*out);
            WdfWaitLockRelease(ctx->MicLock);
        }
    } else if (IoControlCode == IOCTL_NP05J_BTSWR_CMD && InputBufferLength >= sizeof(NP05J_BTSWR_REQ)) {
        NP05J_BTSWR_REQ *req = NULL;
        NP05J_BTSWR_RSP rsp;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*req), (PVOID *)&req, NULL);
        if (NT_SUCCESS(status) && req != NULL) {
            status = BtSwrHandleCmd(ctx, req, &rsp);
            if (OutputBufferLength >= sizeof(ULONG)) {
                PVOID outBuf = NULL;
                size_t outLen = 0;
                if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, sizeof(ULONG), &outBuf, &outLen)) && outBuf != NULL) {
                    size_t copySz = (outLen >= sizeof(rsp)) ? sizeof(rsp) : sizeof(ULONG);
                    RtlCopyMemory(outBuf, &rsp, copySz);
                    info = copySz;
                }
            }
        }
    } else if (IoControlCode == IOCTL_NP05J_SMARTPA_TELEM && OutputBufferLength >= sizeof(NP05J_SMARTPA_TELEM)) {
        NP05J_SMARTPA_TELEM *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status) && out != NULL) {
            UCHAR health = 0x0CU; /* Bit2=BattSafeguard ON, Bit3=DPSA ON */
            RtlZeroMemory(out, sizeof(*out));
            WdfWaitLockAcquire(ctx->Lock, NULL);
            if (ctx->Re25Mohm[0] >= 3000U && ctx->Re25Mohm[0] <= 16000U) health |= 0x01U;
            if (ctx->Re25Mohm[1] >= 3000U && ctx->Re25Mohm[1] <= 16000U) health |= 0x02U;
            out->Version           = 0x03000000U;
            out->StructSize        = sizeof(NP05J_SMARTPA_TELEM);
            out->LeftRev           = ctx->LeftRev;
            out->RightRev          = ctx->RightRev;
            out->LeftRe25Mohm      = ctx->Re25Mohm[0];
            out->RightRe25Mohm     = ctx->Re25Mohm[1];
            out->LeftTempC         = ctx->LastTempC[0];
            out->RightTempC        = ctx->LastTempC[1];
            out->LeftVbatMv        = ctx->LastVbatMv[0];
            out->RightVbatMv       = ctx->LastVbatMv[1];
            out->LeftVddpMv        = ctx->LastVddpMv[0];
            out->RightVddpMv       = ctx->LastVddpMv[1];
            out->LeftClipCount     = ctx->ClipCount[0];
            out->RightClipCount    = ctx->ClipCount[1];
            out->LeftDcilCount     = ctx->DcilCount[0];
            out->RightDcilCount    = ctx->DcilCount[1];
            out->LeftFaultCount    = ctx->FaultCount[0];
            out->RightFaultCount   = ctx->FaultCount[1];
            out->ActiveTdmspkg[0]  = ctx->ActiveTdmspkg[0];
            out->ActiveTdmspkg[1]  = ctx->ActiveTdmspkg[1];
            out->ThermalAtten[0]   = ctx->AttenSteps[0];
            out->ThermalAtten[1]   = ctx->AttenSteps[1];
            out->ClipAtten         = ctx->ClipAtten;
            out->BatterySagAtten   = ctx->BatterySagAtten;
            out->SmartBoostActive  = ctx->SmartBoostMask;
            out->SpeakerHealthMask = health;
            out->SmartPaTicks      = ctx->SmartPaTicks;
            WdfWaitLockRelease(ctx->Lock);
            info = sizeof(*out);
        }
    }

    WdfRequestCompleteWithInformation(Request, status, info);
}

/* Stream-state & S0ix LPASS PRM interlock write gate from qcadcm8480:
 *   '1' = audio stream started (restore active speaker profile/vol)
 *   '0' = audio stream silent (PWDN amps preserving profile/vol)
 *   'S' = Modern Standby entry BEFORE qcadcm8480 releases ADSP PRM clocks (pause & drain LPASS/SWR2/BT_SWR)
 *   'R' = Modern Standby exit AFTER qcadcm8480 confirms g_CoreClocksOn==1 (resume LPASS & re-arm WCD9395 mic) */
static VOID TfaEvtIoWrite(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t Length
    )
{
    PTFA_CTX ctx = GetTfaCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS status = STATUS_SUCCESS;
    UCHAR *buf = NULL;
    size_t bufLen = 0;

    if (Length >= 1U) {
        status = WdfRequestRetrieveInputBuffer(Request, 1U, (PVOID *)&buf, &bufLen);
        if (NT_SUCCESS(status) && buf != NULL) {
            UCHAR cmd = buf[0];
            if (cmd == 'S') {
                /* Modern Standby LPASS PRM release interlock: stop all LPASS/SWR2/TX_MACRO/BT_SWR MMIO
                 * BEFORE qcadcm8480 releases the 8x ADSP PRM clocks (prevents unclocked LPASS NOC SEA!). */
                if (ctx->TimerLock != NULL) WdfSpinLockAcquire(ctx->TimerLock);
                InterlockedExchange(&ctx->LivePrmActive, 0);
                InterlockedExchange(&ctx->LpassStandbyPaused, 1);
                InterlockedExchange(&ctx->AmpStandbyPaused, 1);
                if (ctx->TimerLock != NULL) WdfSpinLockRelease(ctx->TimerLock);

                InterlockedExchange(&ctx->FastRearmPending, 0);
                InterlockedExchange(&ctx->MicCheckPending, 0);
                if (ctx->WdTimer != NULL) (VOID)WdfTimerStop(ctx->WdTimer, TRUE);

                if (ctx->MicLock != NULL) {
                    LONGLONG micTo = WDF_REL_TIMEOUT_IN_MS(500);
                    if (WdfWaitLockAcquire(ctx->MicLock, &micTo) == STATUS_SUCCESS) {
                        ctx->MicReady           = FALSE;
                        ctx->MicInitAttempts    = 0U;
                        ctx->MicVerifyTick      = 0U;
                        ctx->BtSwrInited        = FALSE;
                        ctx->BtSwrDevNum        = 0U;
                        ctx->BtSwrActiveMask    = 0U;
                        ctx->BtSwrSlvPortIdx[0] = 0U;
                        ctx->BtSwrSlvPortIdx[1] = 3U;
                        WdfWaitLockRelease(ctx->MicLock);
                    }
                }
                if (TfaIsInD0(ctx) && ctx->Lock != NULL) {
                    LONGLONG lockTo = WDF_REL_TIMEOUT_IN_MS(100);
                    if (WdfWaitLockAcquire(ctx->Lock, &lockTo) == STATUS_SUCCESS) {
                        if (TfaIsInD0(ctx) && NT_SUCCESS(TfaBusBegin(ctx))) {
                            TfaStandbyBothLocked(ctx);
                            TfaBusEnd(ctx);
                        }
                        WdfWaitLockRelease(ctx->Lock);
                    }
                }
                WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, Length);
                return;
            }
            if (cmd == 'R') {
                /* Modern Standby exit AFTER qcadcm8480 restored ADSP PRM clocks: resume LPASS & mic init. */
                if (ctx->MicLock != NULL) {
                    LONGLONG micTo = WDF_REL_TIMEOUT_IN_MS(200);
                    if (WdfWaitLockAcquire(ctx->MicLock, &micTo) == STATUS_SUCCESS) {
                        ctx->MicReady        = FALSE;
                        ctx->MicInitAttempts = 0U;
                        ctx->MicVerifyTick   = 0U;
                        WdfWaitLockRelease(ctx->MicLock);
                    }
                }
                if (ctx->TimerLock != NULL) WdfSpinLockAcquire(ctx->TimerLock);
                InterlockedExchange(&ctx->LpassStandbyPaused, 0);
                InterlockedExchange(&ctx->AmpStandbyPaused, 0);
                if (TfaIsInD0(ctx) && !TfaIsD0Exiting(ctx) && MicIsAdcm1InterfaceLive()) {
                    InterlockedExchange(&ctx->LivePrmActive, 1);
                } else {
                    InterlockedExchange(&ctx->LivePrmActive, 0);
                }
                if (ctx->TimerLock != NULL) WdfSpinLockRelease(ctx->TimerLock);

                InterlockedExchange(&ctx->MicCheckPending, 1);
                if (TfaIsInD0(ctx)) {
                    TfaStartWdTimerIfInD0(ctx, 250U);
                }
                WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, Length);
                return;
            }

            /* Fast-path when already in D3/S5: never touch SPB I2C3 or wait on ctx->Lock (fixes BSOD 0x9F!) */
            if (InterlockedCompareExchange(&ctx->InD0, 0, 0) == 0) {
                WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, Length);
                return;
            }

            BOOLEAN active = (cmd == '1' || cmd == 1U);
            LONGLONG lockTo = WDF_REL_TIMEOUT_IN_MS(100);
            InterlockedExchange(&ctx->AudioGateSeen, 1);
            InterlockedExchange(&ctx->AudioStreamActive, active ? 1 : 0);
            if (!active) {
                InterlockedExchange(&ctx->LivePrmActive, 0);
            } else if (TfaIsInD0(ctx) && !TfaIsD0Exiting(ctx) && MicIsAdcm1InterfaceLive()) {
                InterlockedExchange(&ctx->LivePrmActive, 1);
            }
            if (WdfWaitLockAcquire(ctx->Lock, &lockTo) == STATUS_SUCCESS) {
                InterlockedExchange(&ctx->StreamSyncPending, 0);
                if (InterlockedCompareExchange(&ctx->InD0, 0, 0) != 0) {
                    if (active) TfaConfigureMi2sPins(ctx, FALSE);
                    if (NT_SUCCESS(TfaBusBegin(ctx))) {
                        if (active) {
                            ULONG vol = (ctx->VolumePct > 0U && ctx->VolumePct <= 100U) ? ctx->VolumePct : 100U;
                            ULONG prof = (ctx->CurrentProfile == AMP_PROFILE_STANDBY) ? AMP_PROFILE_SPEAKER : ctx->CurrentProfile;
                            (VOID)TfaEnsureSpbAndProbeLocked(ctx, 1U);
                            (VOID)TfaApplyProfileBoth(ctx, prof, vol);
                        } else {
                            /* Preserve CurrentProfile and VolumePct across silence gating */
                            TfaStandbyBothLocked(ctx);
                        }
                        TfaBusEnd(ctx);
                    }
                    ctx->WdTick = 0U;
                    ctx->WdLockedStreak = 0U;
                    ctx->WdUnlockedStreak = 0U;
                    if (active) {
                        InterlockedExchange(&ctx->FastRearmPending, 1);
                        InterlockedExchange(&ctx->MicCheckPending, 1);
                    } else {
                        InterlockedExchange(&ctx->FastRearmPending, 0);
                    }
                }
                WdfWaitLockRelease(ctx->Lock);
                if (active) {
                    InterlockedExchange(&ctx->AmpStandbyPaused, 0);
                    TfaStartWdTimerIfInD0(ctx, 150U);
                }
            } else {
                /* Lock contended: NEVER drop '1'/'0' stream gate! Defer to WdWorkItem at 50 ms. */
                InterlockedExchange(&ctx->StreamSyncPending, 1);
                InterlockedExchange(&ctx->FastRearmPending, 1);
                if (active) {
                    InterlockedExchange(&ctx->AmpStandbyPaused, 0);
                    InterlockedExchange(&ctx->MicCheckPending, 1);
                }
                TfaStartWdTimerIfInD0(ctx, 50U);
            }
        }
    }
    WdfRequestCompleteWithInformation(Request, status, NT_SUCCESS(status) ? Length : 0U);
}

static NTSTATUS TfaEvtPrepareHardware(
    _In_ WDFDEVICE Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PTFA_CTX ctx = GetTfaCtx(Device);
    ULONG count = WdfCmResourceListGetCount(ResourcesTranslated);
    ULONG fwRev = 0;
    ULONG spbOpened = 0;
    UNREFERENCED_PARAMETER(ResourcesRaw);

    ctx->Device = Device;
    ctx->EnableWcd9395SafeInit = TfaReadSafeWcdInitReg();
    InterlockedExchange(&ctx->D0Exiting, 0);
    InterlockedExchange(&ctx->LivePrmActive, 0);      /* fail-closed until live 'R'/'1' + ADCM1 live */
    InterlockedExchange(&ctx->LpassStandbyPaused, 1); /* fail-closed until qcadcm8480 sends 'R' */
    InterlockedExchange(&ctx->AmpStandbyPaused, 0);

    /* Collect ALL SERIAL/I2C connection resources in _CRS order: #0 -> 0x34 (TFA0), #1 -> 0x35 (TFA1) */
    ctx->I2cConnCount = 0;
    for (ULONG i = 0; i < count; i++) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR desc = WdfCmResourceListGetDescriptor(ResourcesTranslated, i);
        if (desc != NULL &&
            desc->Type == CmResourceTypeConnection &&
            desc->u.Connection.Class == CM_RESOURCE_CONNECTION_CLASS_SERIAL &&
            desc->u.Connection.Type == CM_RESOURCE_CONNECTION_TYPE_SERIAL_I2C) {
            if (ctx->I2cConnCount < TFA_SPB_MAX) {
                ctx->I2cConnId[ctx->I2cConnCount].LowPart  = desc->u.Connection.IdLowPart;
                ctx->I2cConnId[ctx->I2cConnCount].HighPart = (LONG)desc->u.Connection.IdHighPart;
                ctx->I2cConnCount++;
            }
        }
    }

    if (ctx->I2cConnCount > 0U) {
        /* ---- SPB mode: Windows I2C3 controller owns SE3. NO raw 0x0098C000 map, NO GeniI2cInit. ---- */
        ctx->UseSpb = TRUE;
        Np05jArbClaimSpb(&ctx->Arb);
    } else {
        /* ---- Legacy raw fallback: ZERO SPB resources (DSDT without \_SB.I2C3). ---- */
        PHYSICAL_ADDRESS pa; pa.QuadPart = 0x0098C000LL;
        ctx->UseSpb = FALSE;
        Np05jArbOpenRawLock(&ctx->Arb);
        ctx->GeniI2cBase = MmMapIoSpaceEx(pa, 0x4000U, PAGE_READWRITE | PAGE_NOCACHE);
        if (ctx->GeniI2cBase != NULL) {
            ctx->GeniI2cLen = 0x4000U;
        }
    }

    /* Primary MI2S (i2s0) pinmux: APPS TLMM GPIO 126..129 @ 0x0F17E000 (moved from Np05jRgbLed) */
    if (ctx->I2sTlmmBase == NULL) {
        PHYSICAL_ADDRESS i2sPa; i2sPa.QuadPart = (LONGLONG)SM8750_TLMM_I2S0_PA;
        ctx->I2sTlmmBase = MmMapIoSpaceEx(i2sPa, SM8750_TLMM_I2S0_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
        if (ctx->I2sTlmmBase != NULL) ctx->I2sTlmmLen = SM8750_TLMM_I2S0_SIZE;
    }

    TfaLoadContainerFile(ctx);

    WdfWaitLockAcquire(ctx->Lock, NULL);
    TfaConfigureMi2sPins(ctx, TRUE);
    if (NT_SUCCESS(TfaBusBegin(ctx))) {
        if (!ctx->UseSpb && ctx->GeniI2cBase != NULL) {
            (VOID)GeniI2cInit(ctx->GeniI2cBase, TRUE, &fwRev);
        }
        TfaProbeAndResetLocked(ctx);   /* opens SPB targets + 3x probe retry + I2CR soft reset */
        (VOID)TfaApplyProfileBoth(ctx, AMP_PROFILE_SPEAKER, 100U);
        (VOID)TfaReadMtpLocked(ctx, 0U, 0U, 0U, TRUE);
        (VOID)TfaReadMtpLocked(ctx, 1U, 0U, 0U, TRUE);
        TfaBusEnd(ctx);
    } else {
        ctx->CurrentProfile = AMP_PROFILE_SPEAKER;
        ctx->VolumePct      = 100U;
    }
    for (ULONG i = 0; i < ctx->I2cConnCount && i < TFA_SPB_MAX; i++) {
        if (ctx->SpbTarget[i] != NULL) spbOpened++;
    }
    WdfWaitLockRelease(ctx->Lock);

    UNREFERENCED_PARAMETER(spbOpened); /* only consumed by KdPrintEx (compiled out in free builds) */
    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[Np05jAudioAmp] v3.5.0.0 Ready (VolatileLivePrm+OptInWcd9395SafeInit=%u+NoAdcmOkFile+ZteCntParity): mode=%s spb=%u/%u L=0x%04x R=0x%04x cnt=%u B (%u writes)\n",
        ctx->EnableWcd9395SafeInit,
        ctx->UseSpb ? "SPB" : (ctx->GeniI2cBase != NULL ? "RAW-GENI" : "NONE"),
        spbOpened, ctx->I2cConnCount, ctx->LeftRev, ctx->RightRev, ctx->CntSize, ctx->CntRegWritesApplied));
    return STATUS_SUCCESS;
}

static NTSTATUS TfaEvtD0Exit(_In_ WDFDEVICE Device, _In_ WDF_POWER_DEVICE_STATE TargetState)
{
    PTFA_CTX ctx = GetTfaCtx(Device);
    BOOLEAN isFinal = (TargetState >= WdfPowerDeviceD3Final) ? TRUE : FALSE;
    LONGLONG lockTo = WDF_REL_TIMEOUT_IN_MS(150);

    /* Atomically drop InD0, latch D0Exiting, clear LivePrmActive & latch LpassStandbyPaused under TimerLock! */
    if (ctx->TimerLock != NULL) WdfSpinLockAcquire(ctx->TimerLock);
    InterlockedExchange(&ctx->D0Exiting, 1);
    InterlockedExchange(&ctx->InD0, 0);
    InterlockedExchange(&ctx->LivePrmActive, 0);
    InterlockedExchange(&ctx->LpassStandbyPaused, 1);
    if (ctx->TimerLock != NULL) WdfSpinLockRelease(ctx->TimerLock);

    InterlockedExchange(&ctx->FastRearmPending, 0);
    InterlockedExchange(&ctx->MicCheckPending, 0);
    InterlockedExchange(&ctx->StreamSyncPending, 0);
    /* WdTimer only enqueues WdWorkItem (never touches I2C): synchronous stop is fast & race-free */
    if (ctx->WdTimer != NULL) (VOID)WdfTimerStop(ctx->WdTimer, TRUE);

    /* On S5 D3Final, use bounded 150 ms drain so a stalled SPB/LPASS call can NEVER deadlock Windows Restart! */
    if (isFinal) {
        LARGE_INTEGER d3To;
        d3To.QuadPart = -1500000LL; /* 150 ms max */
        (VOID)KeWaitForSingleObject(&ctx->WdWorkIdleEvent, Executive, KernelMode, FALSE, &d3To);
    } else if (ctx->WdWorkItem != NULL) {
        WdfWorkItemFlush(ctx->WdWorkItem);
    }

    if (!isFinal) {
        if (ctx->Lock != NULL && WdfWaitLockAcquire(ctx->Lock, &lockTo) == STATUS_SUCCESS) {
            if (NT_SUCCESS(TfaBusBegin(ctx))) {
                TfaStandbyBothLocked(ctx);
                TfaBusEnd(ctx);
            }
            WdfWaitLockRelease(ctx->Lock);
        }
    }

    /* Bounded MicLock drain (150 ms on S5 D3Final, 500 ms on S0ix D3) — never unbounded NULL wait! */
    if (ctx->MicLock != NULL) {
        LONGLONG micTo = WDF_REL_TIMEOUT_IN_MS(isFinal ? 150 : 500);
        if (WdfWaitLockAcquire(ctx->MicLock, &micTo) == STATUS_SUCCESS) {
            ctx->MicReady           = FALSE;
            ctx->MicInitAttempts    = 0U;
            ctx->MicVerifyTick      = 0U;
            ctx->BtSwrInited        = FALSE;
            ctx->BtSwrDevNum        = 0U;
            ctx->BtSwrActiveMask    = 0U;
            ctx->BtSwrSlvPortIdx[0] = 0U;
            ctx->BtSwrSlvPortIdx[1] = 3U;
            WdfWaitLockRelease(ctx->MicLock);
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS TfaEvtD0Entry(_In_ WDFDEVICE Device, _In_ WDF_POWER_DEVICE_STATE PreviousState)
{
    PTFA_CTX ctx = GetTfaCtx(Device);
    InterlockedExchange(&ctx->D0Exiting, 0);
    InterlockedExchange(&ctx->AmpStandbyPaused, 0);
    /* NEVER clear LpassStandbyPaused in D0Entry! Only qcadcm8480 'R' (after g_CoreClocksOn==1)
     * may resume opt-in LPASS/BT_SWR access; TX_MACRO (0x06AE0000) is permanently disabled! */
    if (PreviousState != WdfPowerDeviceD3Final && ctx->Lock != NULL) {
        ULONG fwRev = 0;
        BOOLEAN streamSilent = (InterlockedCompareExchange(&ctx->AudioGateSeen, 0, 0) != 0 &&
                                InterlockedCompareExchange(&ctx->AudioStreamActive, 0, 0) == 0);
        WdfWaitLockAcquire(ctx->Lock, NULL);
        TfaConfigureMi2sPins(ctx, FALSE);   /* TLMM may lose i2s0 mux across D3/S0ix */
        if (NT_SUCCESS(TfaBusBegin(ctx))) {
            if (!ctx->UseSpb && ctx->GeniI2cBase != NULL) {
                /* Legacy raw mode only: SE3 may have lost its config across D3 */
                (VOID)GeniI2cInit(ctx->GeniI2cBase, TRUE, &fwRev);
            }
            (VOID)TfaEnsureSpbAndProbeLocked(ctx, 1U);
            /* Skip unconditional amp power-up on silent S0ix wake (zero speaker pop / idle power) */
            if (!streamSilent && ctx->CurrentProfile != AMP_PROFILE_STANDBY) {
                TfaDelayMs(2);
                (VOID)TfaApplyProfileBoth(ctx, ctx->CurrentProfile, ctx->VolumePct);
            }
            TfaBusEnd(ctx);
        }
        WdfWaitLockRelease(ctx->Lock);
    }
    ctx->WdTick = 0U;
    ctx->WdLockedStreak = 0U;
    ctx->WdUnlockedStreak = 0U;
    if (ctx->TimerLock != NULL) WdfSpinLockAcquire(ctx->TimerLock);
    InterlockedExchange(&ctx->InD0, 1);
    if (ctx->WdTimer != NULL && InterlockedCompareExchange(&ctx->AmpStandbyPaused, 0, 0) == 0) {
        (VOID)WdfTimerStart(ctx->WdTimer, WDF_REL_TIMEOUT_IN_MS(TFA_WD_INTERVAL_MS));
    }
    if (ctx->TimerLock != NULL) WdfSpinLockRelease(ctx->TimerLock);
    return STATUS_SUCCESS;
}

static NTSTATUS TfaEvtReleaseHardware(_In_ WDFDEVICE Device, _In_ WDFCMRESLIST ResourcesTranslated)
{
    PTFA_CTX ctx = GetTfaCtx(Device);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    if (ctx->TimerLock != NULL) WdfSpinLockAcquire(ctx->TimerLock);
    InterlockedExchange(&ctx->D0Exiting, 1);
    InterlockedExchange(&ctx->InD0, 0);
    InterlockedExchange(&ctx->LivePrmActive, 0);
    InterlockedExchange(&ctx->LpassStandbyPaused, 1);
    InterlockedExchange(&ctx->AmpStandbyPaused, 1);
    if (ctx->TimerLock != NULL) WdfSpinLockRelease(ctx->TimerLock);

    if (ctx->WdTimer != NULL)    (VOID)WdfTimerStop(ctx->WdTimer, TRUE);
    if (ctx->WdWorkItem != NULL) WdfWorkItemFlush(ctx->WdWorkItem);

    /* Drain MicLock synchronously so no concurrent LPASS/SWR2/BT_SWR MMIO access can survive remove! */
    if (ctx->MicLock != NULL) {
        WdfWaitLockAcquire(ctx->MicLock, NULL);
        ctx->MicReady           = FALSE;
        ctx->MicInitAttempts    = 0U;
        ctx->MicVerifyTick      = 0U;
        ctx->BtSwrInited        = FALSE;
        ctx->BtSwrDevNum        = 0U;
        ctx->BtSwrActiveMask    = 0U;
        ctx->BtSwrSlvPortIdx[0] = 0U;
        ctx->BtSwrSlvPortIdx[1] = 3U;
        WdfWaitLockRelease(ctx->MicLock);
    }

    if (ctx->Lock != NULL) {
        WdfWaitLockAcquire(ctx->Lock, NULL);
        if (NT_SUCCESS(TfaBusBegin(ctx))) {
            TfaStandbyBothLocked(ctx);
            TfaBusEnd(ctx);
        }
        for (ULONG i = 0; i < TFA_SPB_MAX; i++) {
            if (ctx->SpbTarget[i] != NULL) {
                WdfIoTargetClose(ctx->SpbTarget[i]);
                WdfObjectDelete(ctx->SpbTarget[i]);
                ctx->SpbTarget[i] = NULL;
            }
        }
        if (ctx->GeniI2cBase) { MmUnmapIoSpace(ctx->GeniI2cBase, ctx->GeniI2cLen); ctx->GeniI2cBase = NULL; }
        if (ctx->I2sTlmmBase) { MmUnmapIoSpace(ctx->I2sTlmmBase, ctx->I2sTlmmLen); ctx->I2sTlmmBase = NULL; }
        if (ctx->CntBuffer)   { ExFreePoolWithTag(ctx->CntBuffer, 'AFNT'); ctx->CntBuffer = NULL; ctx->CntSize = 0; }
        ctx->I2cConnCount = 0;
        ctx->UseSpb = FALSE;
        Np05jArbClose(&ctx->Arb);
        WdfWaitLockRelease(ctx->Lock);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS TfaEvtDeviceAdd(_In_ WDFDRIVER Driver, _Inout_ PWDFDEVICE_INIT DeviceInit)
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_IO_QUEUE_CONFIG qCfg;
    WDF_TIMER_CONFIG timerCfg;
    WDF_WORKITEM_CONFIG wiCfg;
    WDFDEVICE device;
    PTFA_CTX ctx;
    NTSTATUS status;
    UNICODE_STRING symLink;

    UNREFERENCED_PARAMETER(Driver);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = TfaEvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware = TfaEvtReleaseHardware;
    pnp.EvtDeviceD0Entry         = TfaEvtD0Entry;
    pnp.EvtDeviceD0Exit          = TfaEvtD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    /* PnP FDO remains unnamed; device stack SDDL is applied via INF [DDInstall.HW] HKR,,Security */

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, TFA_CTX);
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) return status;

    ctx = GetTfaCtx(device);
    ctx->Device = device;
    KeInitializeEvent(&ctx->WdWorkIdleEvent, NotificationEvent, TRUE);
    ctx->LastTempC[0] = -999;
    ctx->LastTempC[1] = -999;
    ctx->BtSwrSlvPortIdx[0] = 0U;
    ctx->BtSwrSlvPortIdx[1] = 3U;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfSpinLockCreate(&attrs, &ctx->TimerLock);
    if (!NT_SUCCESS(status)) return status;

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfWaitLockCreate(&attrs, &ctx->Lock);
    if (!NT_SUCCESS(status)) return status;

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfWaitLockCreate(&attrs, &ctx->MicLock);
    if (!NT_SUCCESS(status)) return status;

    WDF_WORKITEM_CONFIG_INIT(&wiCfg, TfaWdWorkItemFunc);
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfWorkItemCreate(&wiCfg, &attrs, &ctx->WdWorkItem);
    if (!NT_SUCCESS(status)) return status;

    WDF_TIMER_CONFIG_INIT(&timerCfg, TfaWdTimerFunc);
    timerCfg.TolerableDelay         = 1000U;
    timerCfg.UseHighResolutionTimer = FALSE;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfTimerCreate(&timerCfg, &attrs, &ctx->WdTimer);
    if (!NT_SUCCESS(status)) return status;

    RtlInitUnicodeString(&symLink, NP05J_AMP_SYMLINK);
    (VOID)WdfDeviceCreateSymbolicLink(device, &symLink);

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchSequential);
    qCfg.PowerManaged       = WdfFalse;
    qCfg.EvtIoDeviceControl = TfaEvtIoDeviceControl;
    qCfg.EvtIoWrite         = TfaEvtIoWrite;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ExecutionLevel = WdfExecutionLevelPassive;
    return WdfIoQueueCreate(device, &qCfg, &attrs, WDF_NO_HANDLE);
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, TfaEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
