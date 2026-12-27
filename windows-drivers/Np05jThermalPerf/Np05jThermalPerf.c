/*
 * Np05jThermalPerf.c — Active Cooling Fan (SPMI v7 PM8550@1 LPG Ch3 + GPIO9),
 *                      TACH RPM (GPIO183), TSENS0..3, EPSS 3-Domain DVFS & PMIC Keys
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 "Sun"/"Pakala") — ACPI\NUBI0501
 *
 * 100% Binary-Verified NP05J Hardware Map:
 *   - EPSS Domains 0/1/2 : 0x17D91000, 0x17D92000, 0x17D93000 (PERF_DESIRED @ +0x920)
 *   - TSENS0..3          : 0x0C228000..0x0C22B000 (STATUS @ +0x0A0, v2.4 deci-deg C)
 *   - Fan TACH Input     : TLMM GPIO183 (0x0F1B7000 IN_OUT @ +0x04, or GpioInt in Stage 2+)
 *   - SPMI PMIC Arb v7   : Core APID Map 0x0C402000, Observer EE0 0x0C440000, Chnls 0x0C500000
 *   - Active Cooling Fan : PM8550@1 LPG Ch3 (0xEB00) -> GPIO9 (0x9000), 25 kHz (40,000 ns)
 *                          Exact soc_fan.ko 5-level curve:
 *                            Level 0 = OFF, Level 1 = 14%, Level 2 = 28%,
 *                            Level 3 = 41%, Level 4 = 55%, Level 5 = 100% MAX (GPIO9 LOW bypass)
 *   - PMIC Keys Publish  : PMK8550@0 PON_HLOS (0x1300 Gen3: bit7=KPDPWR_N, bit6=RESIN_N)
 *                          + PM8550@1 GPIO6 (0x8D00 VolUp) broadcast to Np05jButtonsHall via \Callback\Np05jPmicKeys.
 *   - PPM DVFS Handoff   : Publishes thermal ceilings & profile floor/cap to Np05jStubPep v3
 *                          over \Callback\Np05jThermalCap (zero SCMI register write races!).
 */

#include <ntddk.h>
#include <wdf.h>
#include "../Common/Np05jHwBus.h"

#define NP05J_EPSS_DOMAINS              3
#define EPSS_REG_PERF_STATE             0x320
#define EPSS_REG_PERF_DESIRED           0x920

#define TSENS_STATUS_OFFSET             0x0A0
#define TSENS_STATUS_VALID_BIT          (1U << 21)
#define TSENS_TEMP_SIGN_BIT             (1U << 11)
#define TSENS_TEMP_MASK                 0xFFFU

#define TLMM_IN_OUT_OFF                 0x04

/* PMK8550 / PM8550 SPMI peripherals (verified from dtbo_35_id0x0.dts & PmicDxeLa.efi) */
#define PM8550_SID0                     0U
#define PM8550_SID1                     1U
#define PMK8550_PON_HLOS_ADDR           0x1300U /* SID 0 Gen3 pon_hlos@1300: +0x04 TYPE(0x01), +0x05 SUB(0x09), +0x10 INT_RT_STS */
#define PMK8550_PON_GEN2_FALLBACK_ADDR  0x0800U /* SID 0 legacy Gen2 pon_hlos fallback if 0x1300 absent */
#define PON_GEN3_PWRKEY_RT_BIT          0x80U   /* interrupts = <0x0 0x13 0x7 0x3> -> KPDPWR_N */
#define PON_GEN3_RESIN_RT_BIT           0x40U   /* interrupts = <0x0 0x13 0x6 0x3> -> RESIN_N (VolDown) */
#define PON_GEN2_PWRKEY_RT_BIT          0x01U
#define PON_GEN2_RESIN_RT_BIT           0x02U
#define PM8550_GPIO6_VOLUP_ADDR         0x8D00U /* SID 1: 0x8800+(6-1)*0x100, +0x08 STATUS1 */
#define PM8550_GPIO9_FAN_ADDR           0x9000U /* SID 1: 0x8800+(9-1)*0x100, Fan PWM output */
#define PM8550_LPG_CH3_FAN_ADDR         0xEB00U /* SID 1: pwms@eb00 25 kHz PWM generator */

#define PMIC_PERPH_TYPE_REG             0x04U
#define PMIC_PERPH_SUBTYPE_REG          0x05U
#define PMIC_GPIO_STATUS1               0x08U
#define PMIC_PON_INT_RT_STS             0x10U
#define PMIC_GPIO_MODE_CTL              0x40U
#define PMIC_GPIO_DIG_VIN_CTL           0x41U
#define PMIC_GPIO_DIG_PULL_CTL          0x42U
#define PMIC_GPIO_DIG_OUT_SRC_CTL       0x44U
#define PMIC_GPIO_EN_CTL                0x46U

#define LPG_PWM_SIZE_CLK                0x41U
#define LPG_PWM_FREQ_PREDIV_CLK         0x42U
#define LPG_PWM_TYPE_CONFIG             0x43U
#define LPG_PWM_VALUE_LSB               0x44U
#define LPG_PWM_VALUE_MSB               0x45U
#define LPG_ENABLE_CONTROL              0x46U
#define LPG_PWM_SYNC                    0x47U
#define LPG_SUBTYPE_STD_9BIT            0x0BU
#define LPG_SUBTYPE_HIRES_8BIT          0x0CU
#define LPG_ENABLE_RUN_VAL              0xA4U   /* leds-qcom-lpg.ko lpg_apply: EN(0x80)|OUT(0x20)|RAMP(0x04) */

#define ZTE_FAN_MAX_STALL_RETRIES       10U     /* soc_fan.ko nb_fan_rpm_check cap */

#define FAST_POLL_MS                    50U    /* 20 Hz active poll (<50 ms key latency) */
#define IDLE_POLL_MS                    125U   /* 8 Hz coalesced poll while DisplayOff */
#define THERMAL_TICK_DIV                10U    /* 50 ms * 10 = 500 ms active thermal/fan update */
#define IDLE_THERMAL_TICK_DIV           32U    /* 125 ms * 32 = 4000 ms standby thermal/fan update */

/* User-mode IOCTLs on \\.\Np05jThermalPerf */
#define NP05J_THERMAL_SYMLINK           L"\\DosDevices\\Np05jThermalPerf"
#define IOCTL_NP05J_GET_TELEMETRY       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_SET_FAN_CTRL        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_SET_PERF_PROFILE    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GET_THERMAL_ZONES   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GET_ADAPTIVE_STATUS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_FORCE_BATT_NOTIFY   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* ADSP ChargerPD / PMIC MiniClass bridge IOCTLs (PASSIVE_LEVEL work item only) */
#define NP05J_BATT_MGR_PATH_GLOBAL      L"\\DosDevices\\Global\\QCOMBATTMGR"
#define NP05J_BATT_MGR_PATH_LOCAL       L"\\DosDevices\\QCOMBATTMGR"
#define IOCTL_BATT_MGR_GET_TAG          0x80092004U
#define IOCTL_BATT_MGR_GET_STATUS       0x80092008U
#define IOCTL_BATT_MGR_QUERY_INFO       0x8009200CU
#define IOCTL_PMIC_BATT_STATUS_NOTIFY   0x800A2008U

/* GUID_CONSOLE_DISPLAY_STATE {6fe69556-704a-47a0-8f24-c28d936fda47} */
static const GUID NP05J_GUID_CONSOLE_DISPLAY_STATE =
    { 0x6fe69556, 0x704a, 0x47a0, { 0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47 } };

/* GUID_DEVINTERFACE_PMIC_BATT_MINI {6c7ff145-be42-4ed4-adf1-2ecd06ef23b7} */
static const GUID GUID_DEVINTERFACE_PMIC_BATT_MINI =
    { 0x6c7ff145, 0xbe42, 0x4ed4, { 0xad, 0xf1, 0x2e, 0xcd, 0x06, 0xef, 0x23, 0xb7 } };

/* Fan modes */
#define FAN_MODE_AUTO                   0U
#define FAN_MODE_LEVEL                  1U /* 0..5 exact soc_fan.ko levels */
#define FAN_MODE_DUTY_PCT               2U /* 0..100% custom PWM */

/* REDMAGIC Performance Profiles */
#define PERF_PROFILE_ECO                0U
#define PERF_PROFILE_BALANCED           1U
#define PERF_PROFILE_RISE               2U
#define PERF_PROFILE_DIABLO             3U

typedef struct _NP05J_THERMAL_TELEMETRY {
    LONG   MaxDieTempDeciC;      /* Tenths of deg C (e.g. 524 = 52.4 C) */
    ULONG  FanRpm;               /* Live Fan RPM */
    ULONG  TargetFanDutyPct;     /* Applied PWM duty (0..100%) */
    ULONG  EpssDesired[3];       /* Current LUT state per domain */
    ULONG  FanMode;              /* 0=Auto, 1=Level, 2=ManualDuty */
    ULONG  FanLevel;             /* 0..5 (soc_fan.ko level) */
    ULONG  PerfProfile;          /* 0=Eco, 1=Balanced, 2=Rise, 3=Diablo */
    ULONG  SpmiReady;            /* 1 if SPMI v7 Fan PWM hardware is active */
    ULONG  PmicKeyMask;          /* Bit0=Power, Bit1=VolDown, Bit2=VolUp */
    ULONG  Reserved;
} NP05J_THERMAL_TELEMETRY;

typedef struct _NP05J_THERMAL_ZONES {
    LONG   PerfCpuDeciC;         /* TSENS0 max (CPU0..5) */
    LONG   PrimeCpuDeciC;        /* TSENS1 max (CPU6..7) */
    LONG   GpuDeciC;             /* TSENS2 max (Adreno 830) */
    LONG   SysDeciC;             /* TSENS3 max (DDR/System) */
    LONG   MaxDieDeciC;
    ULONG  DisplayOff;           /* 1 when console display is powered off */
    ULONG  StallKickCount;       /* Rotor-stall auto-kick recoveries */
    ULONG  CapPct[2];            /* Effective Domain 0 / Domain 1 caps */
    ULONG  FloorPct[2];          /* Effective Domain 0 / Domain 1 floors */
} NP05J_THERMAL_ZONES;

typedef struct _NP05J_FAN_CTRL_REQ {
    ULONG  Mode;                 /* 0=Auto, 1=Level (0..5), 2=DutyPct (0..100) */
    ULONG  Value;                /* Level 0..5 or Duty 0..100 */
} NP05J_FAN_CTRL_REQ;

typedef struct _NP05J_PERF_PROFILE_REQ {
    ULONG  Profile;              /* 0=Eco, 1=Balanced, 2=Rise, 3=Diablo */
} NP05J_PERF_PROFILE_REQ;

typedef struct _NP05J_ADAPTIVE_STATUS {
    LONG   FusedTempDeciC;        /* Weighted TSENS + GPU soak EMA temperature (0.1 C) */
    LONG   TempSlopeDeciC;        /* 2-second derivative dT (0.1 C per 2s) */
    ULONG  TargetRawDutyPct;      /* Curve + slope + fast-charge computed duty (0..100%) */
    ULONG  AppliedDutyPct;        /* Slew-limited applied PWM duty (0..100%) */
    ULONG  FastChargeCoolActive;  /* 1 when fast-charge / warm-battery floor is active */
    ULONG  DisplayCoolActive;     /* 1 when display-off smart cooldown is active */
    ULONG  BattAvailable;         /* 1 when QCOMBATTMGR responded */
    ULONG  BattPercent;           /* 0..100% computed CapacityMwh/FullCapMwh */
    ULONG  BattPowerState;        /* BATTERY_POWER_ON_LINE(1) | DISCHARGING(2) | CHARGING(4) */
    ULONG  BattCapacityMwh;
    ULONG  BattFullCapMwh;
    ULONG  BattVoltageMv;
    LONG   BattRateMw;
    LONG   BattTempDeciC;         /* 0.1 C (DeciK - 2732) */
    ULONG  BattNotifyCount;       /* Count of BatteryClassStatusNotify kicks */
    LONG   BattLastNotifyStatus;  /* Last NTSTATUS of IOCTL 0x800A2008 */
} NP05J_ADAPTIVE_STATUS;

/* Race-free thermal ceiling / profile handoff callback to Np05jStubPep v4 PPM */
#define NP05J_THERMAL_CAP_CALLBACK_NAME L"\\Callback\\Np05jThermalCap"
typedef struct _NP05J_THERMAL_CAP_MSG {
    ULONG    Version;            /* 1 */
    ULONG    PerfProfile;        /* 0..3 */
    LONG     MaxDieTempDeciC;
    ULONG    CapPct[2];          /* Domain 0 / Domain 1 max % (0..100) */
    ULONG    FloorPct[2];        /* Domain 0 / Domain 1 min % (0..100) */
    BOOLEAN *OutPepOwnsDvfs;     /* Set TRUE by Np05jStubPep when PPM owns SCMI SetReg */
} NP05J_THERMAL_CAP_MSG, *PNP05J_THERMAL_CAP_MSG;

/* Shared UEFI Runtime Variable handoff published by Np05jCpuPerfDxe (V1/V2/V3 compatible) */
#define NP05J_CPU_PERF_MAGIC            0x354A504EU /* "NPJ5" */
#define NP05J_SCMI_DOMAINS              2U
#define NP05J_MAX_OPP_LEVELS            48U

static const GUID gNp05jCpuPerfVarGuid = {
    0x4E503035, 0x4A87, 0x5043, { 0x50, 0x55, 0x50, 0x45, 0x52, 0x46, 0x01, 0x00 }
};

#pragma pack(push, 1)
typedef struct _NP05J_CPU_PERF_HANDOFF_V1 {
    ULONG     Magic;
    ULONG     Version;
    ULONG     DomainCount;
    ULONG     Reserved;
    ULONG     MinLevel[NP05J_SCMI_DOMAINS];
    ULONG     MaxLevel[NP05J_SCMI_DOMAINS];
    ULONG     AppliedLevel[NP05J_SCMI_DOMAINS];
    ULONG     FcSetPa[NP05J_SCMI_DOMAINS];
    ULONG     FcGetPa[NP05J_SCMI_DOMAINS];
    ULONGLONG MaxFreqHz[NP05J_SCMI_DOMAINS];
} NP05J_CPU_PERF_HANDOFF_V1;

typedef struct _NP05J_CPU_PERF_HANDOFF {
    NP05J_CPU_PERF_HANDOFF_V1 Base;
    ULONG     LevelCount[NP05J_SCMI_DOMAINS];
    ULONG     FreqMhz[NP05J_SCMI_DOMAINS][NP05J_MAX_OPP_LEVELS];
    ULONG     GetRegObserved[NP05J_SCMI_DOMAINS];
    ULONG     GetRegVerified[NP05J_SCMI_DOMAINS];
    ULONG     DdrInitKhz;
    ULONG     DdrTargetKhz;
    ULONG     DdrFinalKhz;
    ULONG     ShubInitKhz;
    ULONG     ShubFinalKhz;
    ULONG     McccBefore;
    ULONG     McccAfter;
    ULONG     AmuAvailable;
    ULONG     AmuTrapped;
    ULONG     CpcSsdtInstalled;
    ULONGLONG AmuPfr0;
    ULONGLONG AmuCfgr;
    ULONGLONG AmuCr;
    ULONGLONG AmuCntEnSet0;
    ULONGLONG AmuEvCntr00Delta;
    ULONGLONG AmuEvCntr01Delta;
} NP05J_CPU_PERF_HANDOFF;
#pragma pack(pop)

typedef struct _THERMAL_CTX {
    PVOID            EpssBase[NP05J_EPSS_DOMAINS];
    SIZE_T           EpssLen[NP05J_EPSS_DOMAINS];
    BOOLEAN          ScmiFcReady;
    PVOID            ScmiSetPage[NP05J_SCMI_DOMAINS];
    PULONG           ScmiSetReg[NP05J_SCMI_DOMAINS];
    PVOID            ScmiGetPage[NP05J_SCMI_DOMAINS];
    PULONG           ScmiGetReg[NP05J_SCMI_DOMAINS];
    ULONG            ScmiMinLvl[NP05J_SCMI_DOMAINS];
    ULONG            ScmiMaxLvl[NP05J_SCMI_DOMAINS];
    ULONG            ScmiLastLvl[NP05J_SCMI_DOMAINS];
    PVOID            TsensBase;
    SIZE_T           TsensLen;
    PVOID            TachGpioBase;
    SIZE_T           TachGpioLen;
    NP05J_SPMI_V7    Spmi;
    LONG             ApidFanLpg;
    LONG             ApidFanGpio9;
    LONG             ApidFanMon;     /* SID 1 0xEF00 (qcom,fan@ef00) read-only presence */
    LONG             ApidPon;
    LONG             ApidVolUp;
    BOOLEAN          SpmiFanReady;
    BOOLEAN          FanMonVerified;
    BOOLEAN          FanLdom7Present; /* pm8010m_l7 ("ldom7") 3.008V AVDD verified in cmd_db */
    ULONG            FanLdom7Addr;
    BOOLEAN          FanHwSynced;
    BOOLEAN          FanPwmRunning;
    BOOLEAN          PonVerified;
    BOOLEAN          PonIsGen3;
    UCHAR            PonSubtype;
    UCHAR            LastPonRtSts;
    UCHAR            LastVolUpSts;
    BOOLEAN          VolUpVerified;
    PCALLBACK_OBJECT PmicKeysCb;
    PCALLBACK_OBJECT ThermalCapCb;
    PVOID            DisplayPowerReg;
    volatile LONG    DisplayOff;
    volatile LONG    PowerDown;
    volatile LONG    ForceFastThermalUpdate;
    WDFTIMER         PollTimer;
    WDFINTERRUPT     TachInterrupt;
    BOOLEAN          TachInterruptActive;
    WDFSPINLOCK      HwLock;
    WDFSPINLOCK      SpmiLock;             /* Leaf spinlock serializing ALL SPMI EE0 Observer & Channel I/O (order: HwLock -> SpmiLock) */
    volatile LONG    TachPulseCount;
    BOOLEAN          TachEverSeen;
    ULONG            TachZeroStreak;
    ULONG            StallKickCooldown;
    ULONG            StallKickCount;
    ULONG            FanStallRetryCount;
    ULONG            StallRecoveryPhase;   /* 0=idle, 1=reset-off(500ms), 2=kick-100%(500ms) */
    BOOLEAN          FanStallLockedOut;
    UCHAR            LpgSubtype;           /* 0x0C=HiRes 8-bit 25kHz, 0x0B=Std 9-bit 37.5kHz */
    ULONG            LastTachBit;
    ULONG            TickCounter;
    ULONG            DisplayOffThermalDiv;
    LONG             ZoneTempDeciC[4];     /* [0]=Perf, [1]=Prime, [2]=GPU, [3]=Sys */
    LONG             LastMaxTempDeciC;
    ULONG            ThermalThrottleStage[2]; /* Per-domain hysteretic throttle stage */
    ULONG            SkinCpuStage;         /* thermal-engine.conf [SKIN_CPU_MONITOR] 0..6 stage */
    ULONG            SkinGpuStage;         /* thermal-engine.conf [SKIN_GPU_MONITOR] 0..3 stage */
    ULONG            EffCapPct[2];
    ULONG            EffFloorPct[2];
    ULONG            LastFanRpm;
    ULONG            FanMode;
    ULONG            FanLevel;
    ULONG            ManualDutyPct;
    ULONG            AppliedDutyPct;
    ULONG            SlewedDutyPct;
    ULONG            PerfProfile;
    ULONG            LastPmicKeys;
    /* REDMAGIC Smart Adaptive Fan state */
    LONG             EmaTempDeciC;
    BOOLEAN          EmaInitialized;
    LONG             TempHistDeciC[4];
    ULONG            TempHistIdx;
    LONG             TempSlopeDeciC;
    ULONG            DecelHoldTicks;
    ULONG            ZeroCoolTicks;
    ULONG            DisplayCoolActive;
    ULONG            SpinKickTicksLeft;
    ULONG            TargetRawDutyPct;
    ULONG            FastChargeCoolActive;
    /* PASSIVE_LEVEL Battery Heartbeat + BattMiniClass StatusNotify bridge */
    WDFWORKITEM      BattWorkItem;
    volatile LONG    BattWorkQueued;
    volatile LONG    BattForceNotify;
    ULONG            BattPollDiv;
    ULONG            BattNotifyDivider;
    ULONG            CachedBattTag;
    ULONG            BattMetaRefreshDiv;
    ULONG            BattAvailable;
    ULONG            BattPercent;
    ULONG            BattPowerState;
    ULONG            BattCapacityMwh;
    ULONG            BattFullCapMwh;
    ULONG            BattVoltageMv;
    LONG             BattRateMw;
    LONG             BattTempDeciC;
    ULONG            BattNotifyCount;
    LONG             BattLastNotifyStatus;
    ULONG            LastNotifiedPct;
    ULONG            LastNotifiedPowerState;
    ULONG            LastNotifiedCapMwh;
    /* Shutdown / S5 race-free synchronization */
    KEVENT           BattWorkIdleEvent;
    KEVENT           GpuClampIdleEvent;
    BOOLEAN          ShutdownNotifRegistered;
    /* Live GPU Thermal Ceiling (qcdxkm8480 FUN_140593a00 AlgMinClampPstate watcher) */
    WDFWORKITEM      GpuClampWorkItem;
    volatile LONG    GpuClampWorkQueued;
    volatile LONG    GpuClampDirty;
    volatile LONG    GpuClampTargetPstate;
    ULONG            GpuClampAppliedPstate;
    ULONG            GpuClampStage;
    LONG             GpuClampKeyIndex;     /* Cached {4d36e968...}\00XX index, -1 if unprobed */
} THERMAL_CTX, *PTHERMAL_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(THERMAL_CTX, GetThermalCtx)

/* Leaf-locked SPMI v7 helpers: SM8750 EE0 Observer (0x0C440000) shares a single hardware
 * CMD/STATUS/RDATA0 engine across all 1024 APIDs, so every SPMI read/write MUST serialize
 * under SpmiLock (strict lock hierarchy: HwLock -> SpmiLock). */
static __inline NTSTATUS SpmiReadByteLocked(
    _In_  PTHERMAL_CTX Ctx,
    _In_  ULONG        Apid,
    _In_  UCHAR        RegOff,
    _Out_ PUCHAR       OutVal
    )
{
    NTSTATUS st;
    if (Ctx->SpmiLock != NULL) {
        WdfSpinLockAcquire(Ctx->SpmiLock);
    }
    st = SpmiV7ReadByteByApid(&Ctx->Spmi, Apid, RegOff, OutVal);
    if (Ctx->SpmiLock != NULL) {
        WdfSpinLockRelease(Ctx->SpmiLock);
    }
    return st;
}

static __inline NTSTATUS SpmiWriteByteLocked(
    _In_ PTHERMAL_CTX Ctx,
    _In_ ULONG        Apid,
    _In_ UCHAR        RegOff,
    _In_ UCHAR        Val
    )
{
    NTSTATUS st;
    if (Ctx->SpmiLock != NULL) {
        WdfSpinLockAcquire(Ctx->SpmiLock);
    }
    st = SpmiV7WriteByteByApid(&Ctx->Spmi, Apid, RegOff, Val);
    if (Ctx->SpmiLock != NULL) {
        WdfSpinLockRelease(Ctx->SpmiLock);
    }
    return st;
}

/* Exact soc_fan.ko 5-level duty percentages (40,000 ns period, 25 kHz) */
static const ULONG gSocFanLevelDutyPct[6] = { 0, 14, 28, 41, 55, 100 };
static const ULONG gSocFanLevelEstRpm[6]  = { 0, 7200, 10500, 13800, 16800, 20000 };

/* Exact soc_fan.ko fan_rpm_get: 3 PPR motor over 500ms gate -> raw = pulses * 40, plus L3..L5 floor */
static ULONG ZteCompensateFanRpm(_In_ ULONG Pulses500ms, _In_ ULONG RawRpm, _In_ ULONG Level)
{
    ULONG adj = 0U;
    if (RawRpm > 4000U) {
        if (Level == 3U)      adj = 13000U + Pulses500ms;
        else if (Level == 4U) adj = 16000U + Pulses500ms;
        else if (Level >= 5U) adj = 19000U + Pulses500ms;
    }
    return (adj > RawRpm) ? adj : RawRpm;
}

/* Exact soc_fan.ko + leds-qcom-lpg.ko discrete & linear PWM tick calculation */
static VOID ZteComputeFanPwmTicks(
    _In_ UCHAR LpgSubtype,
    _In_ ULONG DutyPct,
    _Out_ PUCHAR OutLsb,
    _Out_ PUCHAR OutMsb
    )
{
    static const UCHAR kHiResTicks[5] = { 0U, 35U, 70U, 105U, 140U };
    static const USHORT kStd9Ticks[5] = { 0U, 105U, 211U, 316U, 422U };
    ULONG discreteIdx = 0U;

    if (DutyPct == 14U)      discreteIdx = 1U;
    else if (DutyPct == 28U) discreteIdx = 2U;
    else if (DutyPct == 41U) discreteIdx = 3U;
    else if (DutyPct == 55U) discreteIdx = 4U;

    if (LpgSubtype == LPG_SUBTYPE_STD_9BIT) {
        ULONG val9 = (discreteIdx != 0U) ? (ULONG)kStd9Ticks[discreteIdx] : ((DutyPct * 511U + 50U) / 100U);
        if (val9 < 0x44U) val9 = 0x44U;
        if (val9 > 511U)  val9 = 511U;
        *OutLsb = (UCHAR)(val9 & 0xFFU);
        *OutMsb = (UCHAR)((val9 >> 8) & 0x01U);
    } else {
        ULONG val8 = (discreteIdx != 0U) ? (ULONG)kHiResTicks[discreteIdx] : ((DutyPct * 255U + 50U) / 100U);
        if (val8 < 0x22U) val8 = 0x22U;
        if (val8 > 0xFFU) val8 = 0xFFU;
        *OutLsb = (UCHAR)val8;
        *OutMsb = 0x00U;
    }
}

static
LONG
ReadAllTsensZonesDeciC(
    _Inout_ PTHERMAL_CTX Ctx
    )
{
    /* Verified exact SM8750 NP05J TSENS0..3 sensor counts: { 15, 7, 16, 9 } */
    static const ULONG kTsensCounts[4] = { 15U, 7U, 16U, 9U };
    LONG overallMax = 0;
    BOOLEAN overallValid = FALSE;

    if (Ctx->TsensBase == NULL) {
        return (Ctx->LastMaxTempDeciC > 0) ? Ctx->LastMaxTempDeciC : 360;
    }

    for (ULONG ctrl = 0; ctrl < 4; ctrl++) {
        if (((SIZE_T)(ctrl + 1U) * 0x1000U) > Ctx->TsensLen) {
            break;
        }
        PUCHAR base = (PUCHAR)Ctx->TsensBase + (ctrl * 0x1000);
        LONG zMax = -300;
        BOOLEAN zValid = FALSE;
        for (ULONG s = 0; s < kTsensCounts[ctrl]; s++) {
            ULONG val = READ_REGISTER_ULONG((PULONG)(base + TSENS_STATUS_OFFSET + s * 4));
            if ((val & TSENS_STATUS_VALID_BIT) == 0) continue;
            LONG raw = (LONG)(val & TSENS_TEMP_MASK);
            if (raw & TSENS_TEMP_SIGN_BIT) raw |= ~((LONG)TSENS_TEMP_MASK);
            if (raw > -200 && raw < 1300) {
                /* Isolate GPU sensors TSENS2[1..8] for ZoneTempDeciC[2] while tracking overall die max */
                if (ctrl != 2U || (s >= 1U && s <= 8U)) {
                    if (!zValid || raw > zMax) zMax = raw;
                    zValid = TRUE;
                }
                if (!overallValid || raw > overallMax) overallMax = raw;
                overallValid = TRUE;
            }
        }
        if (zValid) {
            Ctx->ZoneTempDeciC[ctrl] = zMax;
        } else if (Ctx->ZoneTempDeciC[ctrl] == 0) {
            Ctx->ZoneTempDeciC[ctrl] = 360;
        }
    }
    if (!overallValid) {
        return (Ctx->LastMaxTempDeciC > 0) ? Ctx->LastMaxTempDeciC : 360;
    }
    return overallMax;
}

typedef struct _NP05J_TEMP_PT {
    LONG  TempDeciC;
    ULONG DutyPct;
} NP05J_TEMP_PT;

static
ULONG
LerpTempToDuty(
    _In_ LONG TempDeciC,
    _In_reads_(Count) const NP05J_TEMP_PT *Pts,
    _In_ ULONG Count
    )
{
    if (Count == 0U) return 0U;
    if (TempDeciC <= Pts[0].TempDeciC) return Pts[0].DutyPct;
    for (ULONG i = 1U; i < Count; i++) {
        if (TempDeciC <= Pts[i].TempDeciC) {
            LONG t0 = Pts[i - 1U].TempDeciC;
            LONG t1 = Pts[i].TempDeciC;
            LONG d0 = (LONG)Pts[i - 1U].DutyPct;
            LONG d1 = (LONG)Pts[i].DutyPct;
            if (t1 <= t0) return (ULONG)d1;
            LONG val = d0 + ((TempDeciC - t0) * (d1 - d0)) / (t1 - t0);
            if (val < 0) val = 0;
            if (val > 100) val = 100;
            return (ULONG)val;
        }
    }
    return Pts[Count - 1U].DutyPct;
}

static
ULONG
DutyToSocLevel(
    _In_ ULONG DutyPct
    )
{
    if (DutyPct == 0U) return 0U;
    if (DutyPct <= 18U) return 1U;
    if (DutyPct <= 32U) return 2U;
    if (DutyPct <= 46U) return 3U;
    if (DutyPct <= 75U) return 4U;
    return 5U;
}

static
ULONG
ComputeRedMagicAdaptiveFanDuty(
    _Inout_ PTHERMAL_CTX Ctx,
    _In_ BOOLEAN UpdateHistory
    )
{
    static const NP05J_TEMP_PT kEcoPts[]  = { {440, 0}, {500, 14}, {600, 22}, {700, 32}, {800, 50}, {850, 78}, {890, 100} };
    static const NP05J_TEMP_PT kBalPts[]  = { {430, 0}, {460, 14}, {540, 26}, {620, 42}, {700, 60}, {780, 82}, {840, 100} };
    static const NP05J_TEMP_PT kRisePts[] = { {350, 18}, {500, 28}, {600, 42}, {700, 58}, {780, 80}, {850, 100} };
    static const NP05J_TEMP_PT kDiabPts[] = { {350, 42}, {550, 55}, {650, 72}, {720, 88}, {780, 100} };

    /* 1. Multi-zone weighted thermal fusion + GPU/Sys soak protection */
    LONG fusedInstant = (Ctx->ZoneTempDeciC[0] * 25 +
                         Ctx->ZoneTempDeciC[1] * 30 +
                         Ctx->ZoneTempDeciC[2] * 30 +
                         Ctx->ZoneTempDeciC[3] * 15) / 100;
    LONG gpuSoak = (Ctx->ZoneTempDeciC[2] * 70 + Ctx->ZoneTempDeciC[3] * 30) / 100 + 20;
    if (gpuSoak > fusedInstant) fusedInstant = gpuSoak;
    if (Ctx->LastMaxTempDeciC - 30 > fusedInstant) fusedInstant = Ctx->LastMaxTempDeciC - 30;

    /* 2. Asymmetric EMA (fast ramp on heatup, smooth quiet decay) + 2s dT/dt slope */
    if (!Ctx->EmaInitialized) {
        Ctx->EmaTempDeciC = fusedInstant;
        for (ULONG i = 0; i < 4U; i++) Ctx->TempHistDeciC[i] = fusedInstant;
        Ctx->TempHistIdx = 0U;
        Ctx->TempSlopeDeciC = 0;
        Ctx->EmaInitialized = TRUE;
    } else if (UpdateHistory) {
        LONG alpha = (fusedInstant > Ctx->EmaTempDeciC) ? 40 : 18;
        Ctx->EmaTempDeciC = (Ctx->EmaTempDeciC * (100 - alpha) + fusedInstant * alpha) / 100;
        LONG prev2s = Ctx->TempHistDeciC[Ctx->TempHistIdx];
        Ctx->TempSlopeDeciC = Ctx->EmaTempDeciC - prev2s;
        Ctx->TempHistDeciC[Ctx->TempHistIdx] = Ctx->EmaTempDeciC;
        Ctx->TempHistIdx = (Ctx->TempHistIdx + 1U) & 3U;
    }

    ULONG slopeBoost = 0U;
    if (Ctx->TempSlopeDeciC >= 40) slopeBoost = 12U;
    else if (Ctx->TempSlopeDeciC >= 20) slopeBoost = 6U;

    /* 3. Piecewise-linear profile curve */
    ULONG duty = 0U;
    if (Ctx->PerfProfile == PERF_PROFILE_ECO) {
        duty = LerpTempToDuty(Ctx->EmaTempDeciC, kEcoPts, RTL_NUMBER_OF(kEcoPts));
    } else if (Ctx->PerfProfile == PERF_PROFILE_RISE) {
        duty = LerpTempToDuty(Ctx->EmaTempDeciC, kRisePts, RTL_NUMBER_OF(kRisePts));
    } else if (Ctx->PerfProfile == PERF_PROFILE_DIABLO) {
        duty = LerpTempToDuty(Ctx->EmaTempDeciC, kDiabPts, RTL_NUMBER_OF(kDiabPts));
    } else {
        duty = LerpTempToDuty(Ctx->EmaTempDeciC, kBalPts, RTL_NUMBER_OF(kBalPts));
    }

    if (duty > 0U || (slopeBoost >= 12U && Ctx->EmaTempDeciC >= 450)) {
        duty += slopeBoost;
        if (duty > 100U) duty = 100U;
    }

    /* 4. Fast-charge & battery-temperature floor aligned to thermal-engine.conf [BATTERY_CHARGING_CTL]
     *    (xo-therm / battery proxy: 41/43/45/47 C steps -> proactive fan ramp to prevent skin soak). */
    ULONG chargeFloor = 0U;
    if (Ctx->BattAvailable != 0U) {
        LONGLONG rate64 = (LONGLONG)Ctx->BattRateMw;
        LONGLONG absRate = (rate64 < 0LL) ? -rate64 : rate64;
        BOOLEAN fastChg = ((Ctx->BattPowerState & 4U) != 0U) && (absRate > 12000LL);
        LONG battT = Ctx->BattTempDeciC;
        if (battT >= 470) {
            chargeFloor = 78U;
        } else if (battT >= 450) {
            chargeFloor = 60U;
        } else if (battT >= 430) {
            chargeFloor = 45U;
        } else if (battT >= 410 || (fastChg && absRate >= 25000LL)) {
            chargeFloor = 32U;
        } else if (fastChg || battT >= 390) {
            chargeFloor = 22U;
        }
    }
    Ctx->FastChargeCoolActive = (chargeFloor > 0U) ? 1U : 0U;
    if (chargeFloor > duty) duty = chargeFloor;

    /* 5. Display-off smart cooldown (quiet <=18% up to ~12s at 4s cadence until <50 C, then off) */
    BOOLEAN displayOff = (InterlockedCompareExchange(&Ctx->DisplayOff, 0, 0) != 0);
    if (displayOff && Ctx->EmaTempDeciC < 620 && !Ctx->FastChargeCoolActive) {
        if (UpdateHistory) Ctx->ZeroCoolTicks++;
        if (Ctx->EmaTempDeciC < 500 || Ctx->ZeroCoolTicks >= 3U) {
            duty = 0U;
        } else if (duty > 18U) {
            duty = 18U;
        }
        Ctx->DisplayCoolActive = 1U;
    } else {
        Ctx->ZeroCoolTicks = 0U;
        Ctx->DisplayCoolActive = 0U;
    }

    Ctx->TargetRawDutyPct = duty;
    if (!UpdateHistory) {
        if (Ctx->SlewedDutyPct == 0U && duty < 14U && !Ctx->FastChargeCoolActive) {
            duty = 0U;
        }
        Ctx->SlewedDutyPct = duty;
        return duty;
    }

    /* 6. Asymmetric slew-rate limiter (+8% up / -3% down after 3s peak-hold) + 55% breakaway kick */
    ULONG cur = Ctx->SlewedDutyPct;
    ULONG newSlew = cur;

    if (cur == 0U) {
        if (duty < 14U && !Ctx->FastChargeCoolActive) {
            newSlew = 0U;
        } else if (duty > 0U) {
            if (duty < 55U) {
                Ctx->SpinKickTicksLeft = 1U;
            }
            newSlew = duty;
            Ctx->DecelHoldTicks = 6U;
        }
    } else if (duty > cur) {
        ULONG stepUp = duty - cur;
        if (stepUp > 8U) stepUp = 8U;
        newSlew = cur + stepUp;
        Ctx->DecelHoldTicks = 6U;
    } else if (duty < cur) {
        if (duty == 0U && Ctx->DisplayCoolActive != 0U) {
            Ctx->DecelHoldTicks = 0U;
            newSlew = 0U;
        } else if (Ctx->DecelHoldTicks > 0U) {
            Ctx->DecelHoldTicks--;
            newSlew = cur;
        } else {
            ULONG stepDn = cur - duty;
            if (stepDn > 3U) stepDn = 3U;
            newSlew = cur - stepDn;
            if (duty == 0U && newSlew < 14U) {
                newSlew = 0U;
            }
        }
    }

    Ctx->SlewedDutyPct = newSlew;
    return newSlew;
}

static
VOID
ApplyFanHardwareDutyLocked(
    _In_ PTHERMAL_CTX Ctx,
    _In_ ULONG DutyPct
    )
{
    if (DutyPct > 100U) DutyPct = 100U;
    if (Ctx->FanHwSynced && DutyPct == Ctx->AppliedDutyPct) {
        return;
    }
    Ctx->AppliedDutyPct = DutyPct;

    if (!Ctx->SpmiFanReady || Ctx->ApidFanLpg < 0 || Ctx->ApidFanGpio9 < 0) {
        return;
    }

    ULONG apidLpg   = (ULONG)Ctx->ApidFanLpg;
    ULONG apidGpio9 = (ULONG)Ctx->ApidFanGpio9;

    if (DutyPct == 0U) {
        (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_PWM_VALUE_LSB, 0x00);
        (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_PWM_VALUE_MSB, 0x00);
        (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_PWM_SYNC, 0x01);
        (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_ENABLE_CONTROL, 0x00);
        (VOID)SpmiWriteByteLocked(Ctx, apidGpio9, PMIC_GPIO_DIG_PULL_CTL, 0x00);
        (VOID)SpmiWriteByteLocked(Ctx, apidGpio9, PMIC_GPIO_DIG_OUT_SRC_CTL, 0x80);
        (VOID)SpmiWriteByteLocked(Ctx, apidGpio9, PMIC_GPIO_MODE_CTL, 0x01);
        (VOID)SpmiWriteByteLocked(Ctx, apidGpio9, PMIC_GPIO_EN_CTL, 0x80);
        Ctx->FanPwmRunning = FALSE;
        Ctx->FanHwSynced = TRUE;
        return;
    }

    if (DutyPct >= 100U) {
        (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_ENABLE_CONTROL, 0x00);
        (VOID)SpmiWriteByteLocked(Ctx, apidGpio9, PMIC_GPIO_MODE_CTL, 0x01);
        (VOID)SpmiWriteByteLocked(Ctx, apidGpio9, PMIC_GPIO_DIG_PULL_CTL, 0x05);
        (VOID)SpmiWriteByteLocked(Ctx, apidGpio9, PMIC_GPIO_DIG_OUT_SRC_CTL, 0x00);
        (VOID)SpmiWriteByteLocked(Ctx, apidGpio9, PMIC_GPIO_EN_CTL, 0x80);
        Ctx->FanPwmRunning = FALSE;
        Ctx->FanHwSynced = TRUE;
        return;
    }

    UCHAR pwmLsb = 0, pwmMsb = 0;
    ZteComputeFanPwmTicks(Ctx->LpgSubtype, DutyPct, &pwmLsb, &pwmMsb);

    if (Ctx->FanHwSynced && Ctx->FanPwmRunning) {
        /* Glitch-free continuous PWM sweep */
        (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_PWM_VALUE_LSB, pwmLsb);
        if (Ctx->LpgSubtype == LPG_SUBTYPE_STD_9BIT) {
            (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_PWM_VALUE_MSB, pwmMsb);
        }
        (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_PWM_SYNC, 0x01);
        return;
    }

    (VOID)SpmiWriteByteLocked(Ctx, apidGpio9, PMIC_GPIO_MODE_CTL, 0x01);
    (VOID)SpmiWriteByteLocked(Ctx, apidGpio9, PMIC_GPIO_DIG_PULL_CTL, 0x05);
    (VOID)SpmiWriteByteLocked(Ctx, apidGpio9, PMIC_GPIO_DIG_OUT_SRC_CTL, 0x82);
    (VOID)SpmiWriteByteLocked(Ctx, apidGpio9, PMIC_GPIO_EN_CTL, 0x80);

    if (Ctx->LpgSubtype == LPG_SUBTYPE_STD_9BIT) {
        /* Standard 9-bit LPG (subtype 0x0B, 37.5 kHz, div=1, exp=0) */
        (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_PWM_SIZE_CLK, 0x07);
        (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_PWM_FREQ_PREDIV_CLK, 0x00);
        (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_PWM_TYPE_CONFIG, 0x00);
    } else {
        /* Hi-res 8-bit LPG (subtype 0x0C, 25,000.0 Hz = 19.2 MHz / (3 * 256)) */
        (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_PWM_SIZE_CLK, 0x03);
        (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_PWM_FREQ_PREDIV_CLK, 0x20);
        (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_PWM_TYPE_CONFIG, 0x20);
    }
    (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_PWM_VALUE_LSB, pwmLsb);
    (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_PWM_VALUE_MSB, pwmMsb);
    (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_PWM_SYNC, 0x01);
    (VOID)SpmiWriteByteLocked(Ctx, apidLpg, LPG_ENABLE_CONTROL, LPG_ENABLE_RUN_VAL);
    Ctx->FanPwmRunning = TRUE;
    Ctx->FanHwSynced = TRUE;
}

static
VOID
ApplyEpssProfile(
    _In_ PTHERMAL_CTX Ctx,
    _In_ LONG TempDeciC
    )
{
    /* Active-fan-backed SM8750 thermal curves (4 C hysteresis):
     * Balanced & Prime curves curb V^2 heat-soak earlier before chassis warming. */
    static const LONG  kDom0Up[4]  = { 720, 780, 840, 890 };
    static const LONG  kDom0Dn[4]  = { 680, 740, 800, 850 };
    static const ULONG kDom0Cap[5] = { 100U, 86U, 72U, 56U, 38U };

    static const LONG  kDom1Up[4]  = { 680, 740, 800, 860 };
    static const LONG  kDom1Dn[4]  = { 640, 700, 760, 820 };
    static const ULONG kDom1Cap[5] = { 100U, 82U, 65U, 48U, 30U };

    BOOLEAN displayOff = (InterlockedCompareExchange(&Ctx->DisplayOff, 0, 0) != 0);
    BOOLEAN pepOwnsDvfs = FALSE;
    NP05J_THERMAL_CAP_MSG capMsg;
    PCALLBACK_OBJECT thermalCapCb = NULL;

    WdfSpinLockAcquire(Ctx->HwLock);

    ULONG profCap   = 100U;
    ULONG profFloor = 0U;
    switch (Ctx->PerfProfile) {
        case PERF_PROFILE_ECO:      profFloor = 0U;  profCap = 60U;  break;
        case PERF_PROFILE_BALANCED: profFloor = 0U;  profCap = 100U; break;
        case PERF_PROFILE_RISE:     profFloor = 25U; profCap = 100U; break;
        case PERF_PROFILE_DIABLO:   profFloor = 75U; profCap = 100U; break;
        default:                    profFloor = 0U;  profCap = 100U; break;
    }
    if (displayOff) {
        profFloor = 0U;
    }

    /* Proactive Prime-first thermal ceilings: die TSENS + thermal-engine.conf [SKIN_CPU_MONITOR] dual-gate
     * [SKIN_CPU_MONITOR] (SM8750P CLU0 max 3532 MHz, CLU1 max 4470 MHz):
     *   41/39 C -> 2400/2841 MHz (68/64%) | 43/41 C -> 2227/2649 MHz (63/59%)
     *   45/43 C -> 1996/2438 MHz (57/55%) | 47/45 C -> 1785/2246 MHz (51/50%)
     *   49/47 C -> 1785/1958 MHz (51/44%) | 51/49 C -> 1555/1689 MHz (44/38%) */
    static const LONG  kSkinCpuUp[6]   = { 410, 430, 450, 470, 490, 510 };
    static const LONG  kSkinCpuDn[6]   = { 390, 410, 430, 450, 470, 490 };
    static const ULONG kSkinDom0Cap[7] = { 100U, 68U, 63U, 57U, 51U, 51U, 44U };
    static const ULONG kSkinDom1Cap[7] = { 100U, 64U, 59U, 55U, 50U, 44U, 38U };

    LONG skinBias = 0;
    if (Ctx->PerfProfile == PERF_PROFILE_RISE) skinBias = 40;
    else if (Ctx->PerfProfile == PERF_PROFILE_DIABLO) skinBias = 70;

    ULONG skinSt = Ctx->SkinCpuStage;
    if (skinSt > 6U) skinSt = 6U;
    if (Ctx->BattAvailable != 0U && Ctx->BattTempDeciC > 150 && Ctx->BattTempDeciC < 750) {
        LONG skinT = Ctx->BattTempDeciC;
        while (skinSt < 6U && skinT >= (kSkinCpuUp[skinSt] + skinBias)) skinSt++;
        while (skinSt > 0U && skinT <  (kSkinCpuDn[skinSt - 1U] + skinBias)) skinSt--;
    } else {
        skinSt = 0U;
    }
    Ctx->SkinCpuStage = skinSt;

    LONG domTemp[2];
    domTemp[0] = (Ctx->ZoneTempDeciC[0] > (TempDeciC - 60)) ? Ctx->ZoneTempDeciC[0] : (TempDeciC - 60);
    domTemp[1] = (Ctx->ZoneTempDeciC[1] > (TempDeciC - 40)) ? Ctx->ZoneTempDeciC[1] : (TempDeciC - 40);

    for (ULONG d = 0; d < 2U; d++) {
        const LONG *upTbl   = (d == 0U) ? kDom0Up  : kDom1Up;
        const LONG *dnTbl   = (d == 0U) ? kDom0Dn  : kDom1Dn;
        const ULONG *capTbl = (d == 0U) ? kDom0Cap : kDom1Cap;
        ULONG skinCap       = (d == 0U) ? kSkinDom0Cap[skinSt] : kSkinDom1Cap[skinSt];

        ULONG st = Ctx->ThermalThrottleStage[d];
        if (st > 4U) st = 4U;
        while (st < 4U && domTemp[d] >= upTbl[st]) st++;
        while (st > 0U && domTemp[d] < dnTbl[st - 1U]) st--;
        Ctx->ThermalThrottleStage[d] = st;

        ULONG effCap = profCap;
        if (displayOff) {
            ULONG dispCap = (d == 0U) ? 20U : 0U;
            if (effCap > dispCap) effCap = dispCap;
        }
        if (capTbl[st] < effCap) effCap = capTbl[st];
        if (skinCap < effCap) effCap = skinCap;
        ULONG effFloor = (profFloor > effCap) ? effCap : profFloor;
        Ctx->EffCapPct[d]   = effCap;
        Ctx->EffFloorPct[d] = effFloor;
    }

    thermalCapCb = Ctx->ThermalCapCb;
    if (thermalCapCb != NULL) {
        capMsg.Version         = 1U;
        capMsg.PerfProfile     = Ctx->PerfProfile;
        capMsg.MaxDieTempDeciC = TempDeciC;
        capMsg.CapPct[0]       = Ctx->EffCapPct[0];
        capMsg.CapPct[1]       = Ctx->EffCapPct[1];
        capMsg.FloorPct[0]     = Ctx->EffFloorPct[0];
        capMsg.FloorPct[1]     = Ctx->EffFloorPct[1];
        capMsg.OutPepOwnsDvfs  = &pepOwnsDvfs;
    }

    WdfSpinLockRelease(Ctx->HwLock);

    if (thermalCapCb != NULL) {
        ExNotifyCallback(thermalCapCb, &capMsg, NULL);
    }

    if (pepOwnsDvfs) {
        return;
    }

    WdfSpinLockAcquire(Ctx->HwLock);
    if (InterlockedCompareExchange(&Ctx->PowerDown, 0, 0) != 0) {
        WdfSpinLockRelease(Ctx->HwLock);
        return;
    }
    if (Ctx->ScmiFcReady) {
        for (ULONG d = 0; d < NP05J_SCMI_DOMAINS; d++) {
            if (Ctx->ScmiSetReg[d] == NULL || Ctx->ScmiMaxLvl[d] <= Ctx->ScmiMinLvl[d]) {
                continue;
            }
            ULONG span = Ctx->ScmiMaxLvl[d] - Ctx->ScmiMinLvl[d];
            ULONG lvl  = Ctx->ScmiMinLvl[d] + ((span * Ctx->EffCapPct[d]) / 100U);
            if (lvl > Ctx->ScmiMaxLvl[d]) lvl = Ctx->ScmiMaxLvl[d];
            if (lvl != Ctx->ScmiLastLvl[d]) {
                WRITE_REGISTER_ULONG(Ctx->ScmiSetReg[d], lvl);
                Ctx->ScmiLastLvl[d] = lvl;
            }
        }
        WdfSpinLockRelease(Ctx->HwLock);
        return;
    }

    ULONG perfIdx, primeIdx, l3Idx;
    switch (Ctx->PerfProfile) {
        case PERF_PROFILE_ECO:      perfIdx = 14; primeIdx = 10; l3Idx = 10; break;
        case PERF_PROFILE_RISE:     perfIdx = 28; primeIdx = 24; l3Idx = 20; break;
        case PERF_PROFILE_DIABLO:   perfIdx = 34; primeIdx = 30; l3Idx = 24; break;
        case PERF_PROFILE_BALANCED:
        default:                    perfIdx = 20; primeIdx = 16; l3Idx = 14; break;
    }
    if (TempDeciC >= 820) {
        if (perfIdx > 12) perfIdx = 12;
        if (primeIdx > 8) primeIdx = 8;
        if (l3Idx > 10) l3Idx = 10;
    } else if (TempDeciC >= 750) {
        if (perfIdx > 18) perfIdx = 18;
        if (primeIdx > 14) primeIdx = 14;
    }

    ULONG target[3] = { perfIdx, primeIdx, l3Idx };
    for (ULONG d = 0; d < NP05J_EPSS_DOMAINS; d++) {
        if (Ctx->EpssBase[d] == NULL) continue;
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->EpssBase[d] + EPSS_REG_PERF_DESIRED), target[d]);
    }
    WdfSpinLockRelease(Ctx->HwLock);
}

static
ULONG
PollPmicKeysRead(
    _In_  PTHERMAL_CTX Ctx,
    _In_  ULONG        PrevMask,
    _Out_ PUCHAR       OutPonSts,
    _Out_ PUCHAR       OutVolUpSts
    )
{
    ULONG mask = 0;
    UCHAR val = 0;
    *OutPonSts = Ctx->LastPonRtSts;
    *OutVolUpSts = Ctx->LastVolUpSts;

    if (Ctx->PonVerified && Ctx->ApidPon >= 0) {
        if (NT_SUCCESS(SpmiReadByteLocked(Ctx, (ULONG)Ctx->ApidPon, PMIC_PON_INT_RT_STS, &val)) &&
            val != 0xFFU) {
            *OutPonSts = val;
            if (Ctx->PonIsGen3) {
                if (val & PON_GEN3_PWRKEY_RT_BIT) mask |= NP05J_PMIC_KEY_POWER_BIT;
                if (val & PON_GEN3_RESIN_RT_BIT)  mask |= NP05J_PMIC_KEY_VOLDOWN_BIT;
            } else {
                if (val & PON_GEN2_PWRKEY_RT_BIT) mask |= NP05J_PMIC_KEY_POWER_BIT;
                if (val & PON_GEN2_RESIN_RT_BIT)  mask |= NP05J_PMIC_KEY_VOLDOWN_BIT;
            }
        } else {
            /* Preserve previous stable PON bits on transient read error (never synthesize fake releases!) */
            mask |= (PrevMask & (NP05J_PMIC_KEY_POWER_BIT | NP05J_PMIC_KEY_VOLDOWN_BIT));
        }
    }
    if (Ctx->VolUpVerified && Ctx->ApidVolUp >= 0) {
        if (NT_SUCCESS(SpmiReadByteLocked(Ctx, (ULONG)Ctx->ApidVolUp, PMIC_GPIO_STATUS1, &val)) &&
            val != 0xFFU) {
            *OutVolUpSts = val;
            if ((val & 0x80U) != 0U && (val & 0x01U) == 0U) {
                mask |= NP05J_PMIC_KEY_VOLUP_BIT;
            }
        } else {
            mask |= (PrevMask & NP05J_PMIC_KEY_VOLUP_BIT);
        }
    }
    return mask;
}

static
BOOLEAN
TachEvtIsr(
    _In_ WDFINTERRUPT Interrupt,
    _In_ ULONG MessageID
    )
{
    PTHERMAL_CTX ctx = GetThermalCtx(WdfInterruptGetDevice(Interrupt));
    UNREFERENCED_PARAMETER(MessageID);
    InterlockedIncrement(&ctx->TachPulseCount);
    return TRUE;
}

static
NTSTATUS
TachEvtInterruptEnable(
    _In_ WDFINTERRUPT Interrupt,
    _In_ WDFDEVICE AssociatedDevice
    )
{
    PTHERMAL_CTX ctx = GetThermalCtx(AssociatedDevice);
    UNREFERENCED_PARAMETER(Interrupt);
    ctx->TachInterruptActive = TRUE;
    return STATUS_SUCCESS;
}

static
NTSTATUS
TachEvtInterruptDisable(
    _In_ WDFINTERRUPT Interrupt,
    _In_ WDFDEVICE AssociatedDevice
    )
{
    PTHERMAL_CTX ctx = GetThermalCtx(AssociatedDevice);
    UNREFERENCED_PARAMETER(Interrupt);
    ctx->TachInterruptActive = FALSE;
    return STATUS_SUCCESS;
}

static
__inline
VOID
ScheduleGpuClampWork(
    _Inout_ PTHERMAL_CTX Ctx
    )
{
    if (InterlockedCompareExchange(&Ctx->PowerDown, 0, 0) != 0) {
        return;
    }
    InterlockedExchange(&Ctx->GpuClampDirty, 1);
    if (Ctx->GpuClampWorkItem != NULL && InterlockedCompareExchange(&Ctx->GpuClampWorkQueued, 1, 0) == 0) {
        KeClearEvent(&Ctx->GpuClampIdleEvent);
        WdfWorkItemEnqueue(Ctx->GpuClampWorkItem);
    }
}

static
__inline
VOID
ScheduleBattWork(
    _Inout_ PTHERMAL_CTX Ctx
    )
{
    if (InterlockedCompareExchange(&Ctx->PowerDown, 0, 0) != 0) {
        return;
    }
    if (Ctx->BattWorkItem != NULL && InterlockedCompareExchange(&Ctx->BattWorkQueued, 1, 0) == 0) {
        KeClearEvent(&Ctx->BattWorkIdleEvent);
        WdfWorkItemEnqueue(Ctx->BattWorkItem);
    }
}

static
NTSTATUS
DisplayStatePowerCallback(
    _In_ LPCGUID SettingGuid,
    _In_reads_bytes_(ValueLength) PVOID Value,
    _In_ ULONG ValueLength,
    _Inout_opt_ PVOID Context
    )
{
    PTHERMAL_CTX ctx = (PTHERMAL_CTX)Context;
    if (ctx == NULL || Value == NULL || ValueLength < sizeof(ULONG)) {
        return STATUS_SUCCESS;
    }
    if (RtlCompareMemory(SettingGuid, &NP05J_GUID_CONSOLE_DISPLAY_STATE, sizeof(GUID)) == sizeof(GUID)) {
        ULONG state = *(const ULONG *)Value; /* 0=Off, 1=On, 2=Dimmed */
        LONG offVal = (state == 0U) ? 1L : 0L;
        LONG prev = InterlockedExchange(&ctx->DisplayOff, offVal);
        if (offVal != prev) {
            InterlockedExchange(&ctx->ForceFastThermalUpdate, 1);
            if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0 && ctx->PollTimer != NULL) {
                (VOID)WdfTimerStart(ctx->PollTimer, WDF_REL_TIMEOUT_IN_MS(FAST_POLL_MS));
            }
        }
        ScheduleGpuClampWork(ctx);
    }
    return STATUS_SUCCESS;
}

/* ============================================================================
 * Live GPU Thermal Ceiling via qcdxkm8480 FUN_140593a00 (ZwNotifyChangeKey)
 *   Key:   \Registry\Machine\SYSTEM\CurrentControlSet\Control\Class\
 *          {4d36e968-e325-11ce-bfc1-08002be10318}\00XX\Miniport\GRAPHICS\DCVS\GRAPHICS_FREQ_CONTROL
 *   Value: AlgMinClampPstate (REG_DWORD: 0=1100MHz, 1=967MHz, 2=900MHz, 3=832MHz, 4=660MHz, 5=565MHz)
 * ============================================================================ */
static
ULONG
ComputeGpuClampPstateLocked(
    _Inout_ PTHERMAL_CTX Ctx
    )
{
    LONG gpuT = Ctx->ZoneTempDeciC[2];
    LONG dieT = Ctx->LastMaxTempDeciC;
    LONG t    = (gpuT > dieT) ? gpuT : dieT;
    ULONG st  = Ctx->GpuClampStage;

    if (InterlockedCompareExchange(&Ctx->DisplayOff, 0, 0) != 0) {
        return 5U; /* 565 MHz lowest verified AlgMinClampPstate ceiling while screen is blank */
    }

    /* thermal-engine.conf [SKIN_GPU_MONITOR] skin-temp dual-gate:
     *   41/40 C -> 832 MHz (P3) | 43/41 C -> 607 MHz (~P4 660 MHz) | 47/43 C -> 525/342 MHz (P5 565 MHz) */
    ULONG skinGpuPstate = 0U;
    {
        static const LONG  kSkinGpuUp[3] = { 410, 430, 470 };
        static const LONG  kSkinGpuDn[3] = { 400, 410, 430 };
        static const ULONG kSkinGpuPs[4] = { 0U, 3U, 4U, 5U };
        LONG gpuBias = 0;
        if (Ctx->PerfProfile == PERF_PROFILE_RISE) gpuBias = 40;
        else if (Ctx->PerfProfile == PERF_PROFILE_DIABLO) gpuBias = 60;

        ULONG sg = Ctx->SkinGpuStage;
        if (sg > 3U) sg = 3U;
        if (Ctx->BattAvailable != 0U && Ctx->BattTempDeciC > 150 && Ctx->BattTempDeciC < 750) {
            LONG skinT = Ctx->BattTempDeciC;
            while (sg < 3U && skinT >= (kSkinGpuUp[sg] + gpuBias)) sg++;
            while (sg > 0U && skinT <  (kSkinGpuDn[sg - 1U] + gpuBias)) sg--;
        } else {
            sg = 0U;
        }
        Ctx->SkinGpuStage = sg;
        skinGpuPstate = kSkinGpuPs[sg];
    }

    ULONG diePstate = 0U;
    if (Ctx->PerfProfile == PERF_PROFILE_ECO) {
        if (st > 3U) st = 3U;
        if (st < 1U && t >= 660) st = 1U;
        if (st < 2U && t >= 720) st = 2U;
        if (st < 3U && t >= 780) st = 3U;
        if (st >= 3U && t <= 740) st = 2U;
        if (st >= 2U && t <= 680) st = 1U;
        if (st >= 1U && t <= 620) st = 0U;
        Ctx->GpuClampStage = st;
        diePstate = 2U + st; /* P2..P5 */
    } else if (Ctx->PerfProfile == PERF_PROFILE_RISE) {
        if (st > 3U) st = 3U;
        if (st < 1U && t >= 820) st = 1U;
        if (st < 2U && t >= 870) st = 2U;
        if (st < 3U && t >= 910) st = 3U;
        if (st >= 3U && t <= 870) st = 2U;
        if (st >= 2U && t <= 830) st = 1U;
        if (st >= 1U && t <= 780) st = 0U;
        Ctx->GpuClampStage = st;
        diePstate = st; /* P0..P3 */
    } else if (Ctx->PerfProfile == PERF_PROFILE_DIABLO) {
        if (st > 2U) st = 2U;
        if (st < 1U && t >= 880) st = 1U;
        if (st < 2U && t >= 920) st = 2U;
        if (st >= 2U && t <= 880) st = 1U;
        if (st >= 1U && t <= 840) st = 0U;
        Ctx->GpuClampStage = st;
        diePstate = st; /* P0..P2 */
    } else {
        /* Balanced (active-fan backed): P0 (1100 MHz) until 72 C, step-down at 72/78/83/88 C (4 C hysteresis) */
        if (st > 4U) st = 4U;
        if (st < 1U && t >= 720) st = 1U;
        if (st < 2U && t >= 780) st = 2U;
        if (st < 3U && t >= 830) st = 3U;
        if (st < 4U && t >= 880) st = 4U;
        if (st >= 4U && t <= 840) st = 3U;
        if (st >= 3U && t <= 790) st = 2U;
        if (st >= 2U && t <= 740) st = 1U;
        if (st >= 1U && t <= 680) st = 0U;
        Ctx->GpuClampStage = st;
        diePstate = st; /* P0..P4 */
    }

    return (skinGpuPstate > diePstate) ? skinGpuPstate : diePstate;
}

static
NTSTATUS
WriteGpuClampPstatePassive(
    _Inout_ PTHERMAL_CTX Ctx,
    _In_    ULONG        Pstate
    )
{
    WCHAR pathBuf[200];
    UNICODE_STRING keyPath;
    UNICODE_STRING valName;
    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;
    ULONG disp = 0;
    NTSTATUS st = STATUS_OBJECT_NAME_NOT_FOUND;

    if (Ctx->GpuClampKeyIndex < 0) {
        for (LONG idx = 0; idx < 32; idx++) {
            HANDLE hProbe = NULL;
            static const WCHAR prefix[] =
                L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\00";
            static const WCHAR probeSuf[] = L"\\Miniport\\GRAPHICS\\A8x";
            SIZE_T pLen = ARRAYSIZE(prefix) - 1U;
            SIZE_T sLen = ARRAYSIZE(probeSuf) - 1U;
            RtlCopyMemory(pathBuf, prefix, pLen * sizeof(WCHAR));
            pathBuf[pLen]      = (WCHAR)(L'0' + (idx / 10));
            pathBuf[pLen + 1U] = (WCHAR)(L'0' + (idx % 10));
            RtlCopyMemory(&pathBuf[pLen + 2U], probeSuf, (sLen + 1U) * sizeof(WCHAR));
            RtlInitUnicodeString(&keyPath, pathBuf);
            InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
            if (NT_SUCCESS(ZwOpenKey(&hProbe, KEY_READ, &oa))) {
                ZwClose(hProbe);
                Ctx->GpuClampKeyIndex = idx;
                break;
            }
        }
    }
    if (Ctx->GpuClampKeyIndex < 0) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    {
        static const WCHAR prefix[] =
            L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\00";
        static const WCHAR dcvsSuf[] = L"\\Miniport\\GRAPHICS\\DCVS\\GRAPHICS_FREQ_CONTROL";
        SIZE_T pLen = ARRAYSIZE(prefix) - 1U;
        SIZE_T sLen = ARRAYSIZE(dcvsSuf) - 1U;
        RtlCopyMemory(pathBuf, prefix, pLen * sizeof(WCHAR));
        pathBuf[pLen]      = (WCHAR)(L'0' + (Ctx->GpuClampKeyIndex / 10));
        pathBuf[pLen + 1U] = (WCHAR)(L'0' + (Ctx->GpuClampKeyIndex % 10));
        RtlCopyMemory(&pathBuf[pLen + 2U], dcvsSuf, (sLen + 1U) * sizeof(WCHAR));
        RtlInitUnicodeString(&keyPath, pathBuf);
        InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        st = ZwCreateKey(&hKey, KEY_SET_VALUE, &oa, 0, NULL, REG_OPTION_NON_VOLATILE, &disp);
        if (NT_SUCCESS(st) && hKey != NULL) {
            RtlInitUnicodeString(&valName, L"AlgMinClampPstate");
            st = ZwSetValueKey(hKey, &valName, 0, REG_DWORD, &Pstate, sizeof(ULONG));
            ZwClose(hKey);
            if (NT_SUCCESS(st)) {
                Ctx->GpuClampAppliedPstate = Pstate;
            }
        }
    }
    return st;
}

static
VOID
GpuClampWorkItemFunc(
    _In_ WDFWORKITEM WorkItem
    )
{
    PTHERMAL_CTX ctx = GetThermalCtx(WdfWorkItemGetParentObject(WorkItem));

    for (;;) {
        if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0) {
            InterlockedExchange(&ctx->GpuClampDirty, 0);
            KeSetEvent(&ctx->GpuClampIdleEvent, IO_NO_INCREMENT, FALSE);
            InterlockedExchange(&ctx->GpuClampWorkQueued, 0);
            return;
        }
        ULONG targetPstate = 0U;
        InterlockedExchange(&ctx->GpuClampDirty, 0);

        WdfSpinLockAcquire(ctx->HwLock);
        targetPstate = ComputeGpuClampPstateLocked(ctx);
        InterlockedExchange(&ctx->GpuClampTargetPstate, (LONG)targetPstate);
        WdfSpinLockRelease(ctx->HwLock);

        if (targetPstate != ctx->GpuClampAppliedPstate &&
            InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
            (VOID)WriteGpuClampPstatePassive(ctx, targetPstate);
        }

        if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0) {
            InterlockedExchange(&ctx->GpuClampDirty, 0);
            KeSetEvent(&ctx->GpuClampIdleEvent, IO_NO_INCREMENT, FALSE);
            InterlockedExchange(&ctx->GpuClampWorkQueued, 0);
            return;
        }
        if (InterlockedCompareExchange(&ctx->GpuClampDirty, 0, 0) == 0) {
            KeSetEvent(&ctx->GpuClampIdleEvent, IO_NO_INCREMENT, FALSE);
            InterlockedExchange(&ctx->GpuClampWorkQueued, 0);
            if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0 &&
                InterlockedCompareExchange(&ctx->GpuClampDirty, 0, 0) != 0 &&
                InterlockedCompareExchange(&ctx->GpuClampWorkQueued, 1, 0) == 0) {
                KeClearEvent(&ctx->GpuClampIdleEvent);
                continue;
            }
            return;
        }
    }
}

/* Open a temporary remote WDFIOTARGET by symbolic link / device interface name */
static
NTSTATUS
OpenBoundedRemoteTarget(
    _In_  WDFDEVICE   Device,
    _In_  PCWSTR      TargetPath,
    _In_  ACCESS_MASK DesiredAccess,
    _Out_ WDFIOTARGET *OutTarget
    )
{
    WDFIOTARGET target = NULL;
    WDF_IO_TARGET_OPEN_PARAMS openParams;
    UNICODE_STRING uPath;
    NTSTATUS status;

    *OutTarget = NULL;
    status = WdfIoTargetCreate(Device, WDF_NO_OBJECT_ATTRIBUTES, &target);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlInitUnicodeString(&uPath, TargetPath);
    WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&openParams, &uPath, DesiredAccess);
    openParams.ShareAccess = FILE_SHARE_READ | FILE_SHARE_WRITE;

    status = WdfIoTargetOpen(target, &openParams);
    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(target);
        return status;
    }

    *OutTarget = target;
    return STATUS_SUCCESS;
}

/* Strictly time-bounded synchronous IOCTL (never blocks S5->D3 shutdown!) */
static
NTSTATUS
SendBoundedTargetIoctl(
    _In_      WDFIOTARGET Target,
    _In_      ULONG       IoctlCode,
    _In_opt_  PVOID       InBuf,
    _In_      ULONG       InLen,
    _Out_opt_ PVOID       OutBuf,
    _In_      ULONG       OutLen,
    _In_      LONGLONG    TimeoutMs,
    _Out_opt_ PULONG_PTR  BytesReturned
    )
{
    WDF_MEMORY_DESCRIPTOR inDesc;
    WDF_MEMORY_DESCRIPTOR outDesc;
    WDF_REQUEST_SEND_OPTIONS opts;
    PWDF_MEMORY_DESCRIPTOR pIn  = NULL;
    PWDF_MEMORY_DESCRIPTOR pOut = NULL;
    ULONG_PTR bytes = 0;
    NTSTATUS status;

    if (InBuf != NULL && InLen > 0U) {
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, InBuf, InLen);
        pIn = &inDesc;
    }
    if (OutBuf != NULL && OutLen > 0U) {
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, OutBuf, OutLen);
        pOut = &outDesc;
    }
    WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
    WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(TimeoutMs));

    status = WdfIoTargetSendIoctlSynchronously(Target, NULL, IoctlCode, pIn, pOut, &opts, &bytes);
    if (BytesReturned != NULL) {
        *BytesReturned = bytes;
    }
    return status;
}

static
VOID
BattHeartbeatWorkItemFunc(
    _In_ WDFWORKITEM WorkItem
    )
{
    WDFDEVICE device = WdfWorkItemGetParentObject(WorkItem);
    PTHERMAL_CTX ctx = GetThermalCtx(device);

    for (;;) {
        if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0) {
            InterlockedExchange(&ctx->BattForceNotify, 0);
            KeSetEvent(&ctx->BattWorkIdleEvent, IO_NO_INCREMENT, FALSE);
            InterlockedExchange(&ctx->BattWorkQueued, 0);
            return;
        }

        BOOLEAN forceNotify = (InterlockedExchange(&ctx->BattForceNotify, 0) != 0);
        WDFIOTARGET battTarget = NULL;
        NTSTATUS status = STATUS_DEVICE_POWERED_OFF;
        if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
            status = OpenBoundedRemoteTarget(
                device, NP05J_BATT_MGR_PATH_GLOBAL, GENERIC_READ | GENERIC_WRITE, &battTarget);
        }
        if (!NT_SUCCESS(status) && InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
            status = OpenBoundedRemoteTarget(
                device, NP05J_BATT_MGR_PATH_LOCAL, GENERIC_READ | GENERIC_WRITE, &battTarget);
        }

        if (NT_SUCCESS(status) && battTarget != NULL) {
            BOOLEAN refreshMeta = forceNotify || (ctx->CachedBattTag == 0U) ||
                                  (ctx->BattFullCapMwh == 0U) || (ctx->BattMetaRefreshDiv == 0U);
            BOOLEAN refreshTemp = forceNotify || (ctx->BattTempDeciC == 0) ||
                                  ((ctx->BattMetaRefreshDiv % 3U) == 0U);

            ULONG tag = ctx->CachedBattTag;
            ULONG_PTR bytes = 0;
            if ((refreshMeta || tag == 0U) && InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                ULONG newTag = 0;
                if (NT_SUCCESS(SendBoundedTargetIoctl(battTarget, IOCTL_BATT_MGR_GET_TAG,
                                                      NULL, 0, &newTag, sizeof(newTag), 500, &bytes)) &&
                    newTag != 0U) {
                    tag = newTag;
                    ctx->CachedBattTag = newTag;
                }
            }

            ULONG stIn[3] = { tag, 0U, 0U };
            ULONG stOut[5] = { 0 };
            ULONG_PTR stInfo = 0;
            NTSTATUS stOk = STATUS_DEVICE_POWERED_OFF;
            if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                stOk = SendBoundedTargetIoctl(battTarget, IOCTL_BATT_MGR_GET_STATUS,
                                              stIn, 4U, stOut, sizeof(stOut), 500, &stInfo);
                if (!NT_SUCCESS(stOk) && stOk != STATUS_IO_TIMEOUT &&
                    stOk != STATUS_INVALID_DEVICE_STATE &&
                    InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                    stInfo = 0;
                    stOk = SendBoundedTargetIoctl(battTarget, IOCTL_BATT_MGR_GET_STATUS,
                                                  stIn, sizeof(stIn), stOut, sizeof(stOut), 500, &stInfo);
                }
                if (!NT_SUCCESS(stOk)) {
                    ctx->CachedBattTag = 0U;
                }
            }

            ULONG fullCap = ctx->BattFullCapMwh;
            LONG battTempDeciC = ctx->BattTempDeciC;
            if (NT_SUCCESS(stOk) && (refreshMeta || refreshTemp) &&
                InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                PVOID qBuf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 512, 'BTPN');
                if (qBuf != NULL) {
                    ULONG qIn[3] = { tag, 0U, 0U };
                    if (refreshMeta && InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                        RtlZeroMemory(qBuf, 512);
                        bytes = 0;
                        if (NT_SUCCESS(SendBoundedTargetIoctl(battTarget, IOCTL_BATT_MGR_QUERY_INFO,
                                                              qIn, sizeof(qIn), qBuf, 512, 500, &bytes)) &&
                            bytes >= 20U) {
                            ULONG fc = ((ULONG *)qBuf)[4];
                            if (fc > 0U && fc != 0xFFFFFFFFU) fullCap = fc;
                        }
                    }
                    if (refreshTemp && InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                        qIn[1] = 4U; /* BatteryTemperature in 0.1 Kelvin */
                        RtlZeroMemory(qBuf, 512);
                        bytes = 0;
                        if (NT_SUCCESS(SendBoundedTargetIoctl(battTarget, IOCTL_BATT_MGR_QUERY_INFO,
                                                              qIn, sizeof(qIn), qBuf, 512, 500, &bytes)) &&
                            bytes >= 4U) {
                            ULONG tempDeciK = ((ULONG *)qBuf)[0];
                            if (tempDeciK >= 2000U && tempDeciK <= 4000U) {
                                battTempDeciC = (LONG)tempDeciK - 2732;
                            }
                        }
                    }
                    ExFreePool(qBuf);
                }
            }
            ctx->BattMetaRefreshDiv = (ctx->BattMetaRefreshDiv + 1U) % 6U;

            WdfIoTargetClose(battTarget);
            WdfObjectDelete(battTarget);
            battTarget = NULL;

            if (NT_SUCCESS(stOk) && stInfo >= 16U && InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                /* stOut is valid only if IOCTL_BATT_MGR_GET_STATUS succeeded */
                ULONG pwrState = stOut[0];
                ULONG capMwh   = stOut[1];
                ULONG voltMv   = stOut[2];
                ULONG rawRate  = stOut[3];
                LONG  rateMw   = (rawRate == 0x80000000U || rawRate == 0xFFFFFFFFU) ? 0L : (LONG)rawRate;
                ULONG pct      = ctx->BattPercent;

                if (capMwh != 0xFFFFFFFFU && fullCap > 0U) {
                    ULONGLONG num = ((ULONGLONG)capMwh * 100ULL) + ((ULONGLONG)fullCap / 2ULL);
                    ULONGLONG p64 = num / (ULONGLONG)fullCap;
                    pct = (p64 > 100ULL) ? 100U : (ULONG)p64;
                }

                WdfSpinLockAcquire(ctx->HwLock);
                ctx->BattAvailable  = 1U;
                ctx->BattPowerState = pwrState;
                if (capMwh != 0xFFFFFFFFU) {
                    ctx->BattCapacityMwh = capMwh;
                }
                ctx->BattFullCapMwh = fullCap;
                ctx->BattVoltageMv  = voltMv;
                ctx->BattRateMw     = rateMw;
                ctx->BattTempDeciC  = battTempDeciC;
                ctx->BattPercent    = pct;
                WdfSpinLockRelease(ctx->HwLock);

                ctx->BattNotifyDivider++;
                ULONG effCap = (capMwh != 0xFFFFFFFFU) ? capMwh : ctx->LastNotifiedCapMwh;
                ULONG capDelta = (effCap >= ctx->LastNotifiedCapMwh)
                    ? (effCap - ctx->LastNotifiedCapMwh)
                    : (ctx->LastNotifiedCapMwh - effCap);
                BOOLEAN changed = (pct != ctx->LastNotifiedPct) ||
                                  (pwrState != ctx->LastNotifiedPowerState) ||
                                  (capDelta >= 50U);
                BOOLEAN periodic = (ctx->BattNotifyDivider >= 3U);

                if ((forceNotify || changed || periodic) && InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                    ctx->BattNotifyDivider = 0U;
                    PZZWSTR symList = NULL;
                    NTSTATUS ifSt = IoGetDeviceInterfaces(&GUID_DEVINTERFACE_PMIC_BATT_MINI, NULL, 0, &symList);
                    if (NT_SUCCESS(ifSt) && symList != NULL && symList[0] != L'\0' &&
                        InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                        WDFIOTARGET miniTarget = NULL;
                        ifSt = OpenBoundedRemoteTarget(device, symList, GENERIC_READ | GENERIC_WRITE, &miniTarget);
                        if (!NT_SUCCESS(ifSt) && InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                            ifSt = OpenBoundedRemoteTarget(device, symList, GENERIC_READ, &miniTarget);
                        }
                        if (!NT_SUCCESS(ifSt) && InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                            ifSt = OpenBoundedRemoteTarget(device, symList, FILE_READ_ATTRIBUTES, &miniTarget);
                        }
                        if (NT_SUCCESS(ifSt) && miniTarget != NULL) {
                            if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                                ifSt = SendBoundedTargetIoctl(miniTarget, IOCTL_PMIC_BATT_STATUS_NOTIFY,
                                                              NULL, 0, NULL, 0, 500, NULL);
                            }
                            WdfIoTargetClose(miniTarget);
                            WdfObjectDelete(miniTarget);
                        }
                    }
                    if (symList != NULL) {
                        ExFreePool(symList);
                    }
                    WdfSpinLockAcquire(ctx->HwLock);
                    ctx->BattLastNotifyStatus = (LONG)ifSt;
                    if (NT_SUCCESS(ifSt)) {
                        ctx->BattNotifyCount++;
                        ctx->LastNotifiedPct        = pct;
                        ctx->LastNotifiedPowerState = pwrState;
                        ctx->LastNotifiedCapMwh     = effCap;
                    }
                    WdfSpinLockRelease(ctx->HwLock);
                }
            }
        }

        if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0) {
            InterlockedExchange(&ctx->BattForceNotify, 0);
            KeSetEvent(&ctx->BattWorkIdleEvent, IO_NO_INCREMENT, FALSE);
            InterlockedExchange(&ctx->BattWorkQueued, 0);
            return;
        }
        if (InterlockedCompareExchange(&ctx->BattForceNotify, 0, 0) == 0) {
            KeSetEvent(&ctx->BattWorkIdleEvent, IO_NO_INCREMENT, FALSE);
            InterlockedExchange(&ctx->BattWorkQueued, 0);
            if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0 &&
                InterlockedCompareExchange(&ctx->BattForceNotify, 0, 0) != 0 &&
                InterlockedCompareExchange(&ctx->BattWorkQueued, 1, 0) == 0) {
                KeClearEvent(&ctx->BattWorkIdleEvent);
                continue;
            }
            return;
        }
    }
}

static
VOID
ThermalPollTimerFunc(
    _In_ WDFTIMER Timer
    )
{
    WDFDEVICE device = WdfTimerGetParentObject(Timer);
    PTHERMAL_CTX ctx = GetThermalCtx(device);
    ULONG keyMask = 0;
    UCHAR ponSts = 0, volUpSts = 0;
    BOOLEAN keysChanged = FALSE;

    if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0) {
        return;
    }

    /* 1. Fast 20 Hz poll of PM8550 hardware keys (serialized under SpmiLock, outside HwLock)
     *    + GPIO183 TACH falling-edge fallback (under HwLock so TachGpioBase cannot race unmap) */
    ULONG prevKeys = 0U;
    WdfSpinLockAcquire(ctx->HwLock);
    if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0) {
        WdfSpinLockRelease(ctx->HwLock);
        return;
    }
    if (!ctx->TachInterruptActive && ctx->TachGpioBase != NULL) {
        ULONG bit = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->TachGpioBase + TLMM_IN_OUT_OFF)) & 1U;
        if (bit != ctx->LastTachBit) {
            ctx->LastTachBit = bit;
            if (bit == 0U) { /* soc_fan.ko IRQF_TRIGGER_FALLING */
                InterlockedIncrement(&ctx->TachPulseCount);
            }
        }
    }
    prevKeys = ctx->LastPmicKeys;
    WdfSpinLockRelease(ctx->HwLock);

    keyMask = PollPmicKeysRead(ctx, prevKeys, &ponSts, &volUpSts);
    WdfSpinLockAcquire(ctx->HwLock);
    ctx->LastPonRtSts = ponSts;
    ctx->LastVolUpSts = volUpSts;
    if (keyMask != ctx->LastPmicKeys) {
        ctx->LastPmicKeys = keyMask;
        keysChanged = TRUE;
    }
    WdfSpinLockRelease(ctx->HwLock);

    if (keysChanged && ctx->PmicKeysCb != NULL) {
        ExNotifyCallback(ctx->PmicKeysCb, (PVOID)(ULONG_PTR)keyMask, NULL);
    }

    /* 2. 500 ms Active / 4000 ms DisplayOff Thermal, Smart Adaptive Fan, Stall Auto-Kick & DVFS update
     *    (one-shot coalesced timer: 50 ms screen ON -> 125 ms screen OFF) */
    BOOLEAN displayOffNow = (InterlockedCompareExchange(&ctx->DisplayOff, 0, 0) != 0);
    BOOLEAN forceFast     = (InterlockedExchange(&ctx->ForceFastThermalUpdate, 0) != 0);
    ULONG   tickThresh    = displayOffNow ? IDLE_THERMAL_TICK_DIV : THERMAL_TICK_DIV;
    ctx->TickCounter++;
    if (!forceFast && ctx->TickCounter < tickThresh) {
        if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0 && ctx->PollTimer != NULL) {
            ULONG nextMs = (!displayOffNow || keyMask != 0U) ? FAST_POLL_MS : IDLE_POLL_MS;
            (VOID)WdfTimerStart(ctx->PollTimer, WDF_REL_TIMEOUT_IN_MS(nextMs));
        }
        return;
    }
    ctx->TickCounter = 0;

    LONG pulses = InterlockedExchange(&ctx->TachPulseCount, 0);
    ULONG pulses500 = (pulses > 0) ? (displayOffNow ? (ULONG)(pulses / 8) : (ULONG)pulses) : 0U;
    LONG maxTemp = 0;

    WdfSpinLockAcquire(ctx->HwLock);
    if (pulses > 0) {
        ctx->TachEverSeen = TRUE;
    }
    ctx->LastMaxTempDeciC = ReadAllTsensZonesDeciC(ctx);
    maxTemp = ctx->LastMaxTempDeciC;

    ULONG targetDuty = 0;
    ULONG targetLevel = 0;

    if (ctx->FanMode == FAN_MODE_AUTO) {
        targetDuty = ComputeRedMagicAdaptiveFanDuty(ctx, TRUE);
        targetLevel = DutyToSocLevel(targetDuty);
        ctx->FanLevel = targetLevel;
    } else if (ctx->FanMode == FAN_MODE_LEVEL) {
        targetLevel = (ctx->FanLevel <= 5U) ? ctx->FanLevel : 5U;
        targetDuty = gSocFanLevelDutyPct[targetLevel];
        ctx->TargetRawDutyPct = targetDuty;
        ctx->SlewedDutyPct = targetDuty;
    } else {
        targetDuty = (ctx->ManualDutyPct <= 100U) ? ctx->ManualDutyPct : 100U;
        targetLevel = DutyToSocLevel(targetDuty);
        ctx->FanLevel = targetLevel;
        ctx->TargetRawDutyPct = targetDuty;
        ctx->SlewedDutyPct = targetDuty;
    }

    ULONG hwDuty = targetDuty;
    if (ctx->FanMode == FAN_MODE_AUTO && ctx->SpinKickTicksLeft > 0U) {
        ctx->SpinKickTicksLeft--;
        if (hwDuty > 0U && hwDuty < 55U) {
            hwDuty = 55U; /* 1-tick 55% breakaway pulse to overcome static rotor friction */
        }
    }

    /* ZTE soc_fan.ko nb_fan_rpm_check stall detection & bounded 10-retry recovery:
     * Trigger when level >= 1 and measured RPM <= level * 1000 (or 0 pulses in poll fallback). */
    if (ctx->StallKickCooldown > 0U) {
        ctx->StallKickCooldown--;
    }

    ULONG liveRawRpm  = pulses500 * 40U; /* soc_fan.ko: 3 PPR motor over 500ms gate */
    ULONG liveCompRpm = ZteCompensateFanRpm(pulses500, liveRawRpm, targetLevel);

    if (targetLevel == 0U || targetDuty == 0U) {
        ctx->TachZeroStreak = 0U;
        ctx->FanStallRetryCount = 0U;
        ctx->StallRecoveryPhase = 0U;
        ctx->FanStallLockedOut = FALSE;
    } else if (ctx->StallRecoveryPhase == 1U) {
        /* Phase 1: Full-stop pause completed -> Phase 2 100% spin-up kick */
        hwDuty = 100U;
        ctx->StallRecoveryPhase = 0U;
        ctx->FanHwSynced = FALSE;
    } else if (ctx->TachEverSeen && !ctx->FanStallLockedOut) {
        BOOLEAN stalled = ctx->TachInterruptActive
            ? (liveCompRpm <= (targetLevel * 1000U))
            : (pulses == 0);
        if (stalled) {
            ctx->TachZeroStreak++;
            if (ctx->TachZeroStreak >= 2U && ctx->StallKickCooldown == 0U && hwDuty < 100U) {
                if (ctx->FanStallRetryCount < ZTE_FAN_MAX_STALL_RETRIES) {
                    ctx->FanStallRetryCount++;
                    ctx->StallKickCount++;
                    ctx->TachZeroStreak = 0U;
                    ctx->StallKickCooldown = 20U; /* Max 1 stall recovery per 10 seconds */
                    ctx->StallRecoveryPhase = 1U;
                    hwDuty = 0U; /* Phase 1: clean stop before 100% breakaway kick */
                    ctx->FanHwSynced = FALSE;
                } else {
                    ctx->FanStallLockedOut = TRUE;
                    ctx->TachZeroStreak = 0U;
                }
            }
        } else {
            ctx->TachZeroStreak = 0U;
            ctx->FanStallRetryCount = 0U;
        }
    }

    if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0) {
        ApplyFanHardwareDutyLocked(ctx, 0U);
        ctx->LastFanRpm = 0U;
        WdfSpinLockRelease(ctx->HwLock);
        return;
    }

    ApplyFanHardwareDutyLocked(ctx, hwDuty);

    if (hwDuty == 0U) {
        ctx->LastFanRpm = 0U;
    } else if (pulses500 > 2U && ctx->TachInterruptActive) {
        ctx->LastFanRpm = liveCompRpm;
    } else if (ctx->FanMode == FAN_MODE_LEVEL && targetLevel <= 5U) {
        ctx->LastFanRpm = gSocFanLevelEstRpm[targetLevel];
    } else {
        ctx->LastFanRpm = 4500U + (hwDuty * 155U);
    }
    WdfSpinLockRelease(ctx->HwLock);

    ApplyEpssProfile(ctx, maxTemp);

    /* 2b. Live GPU Thermal Ceiling (qcdxkm8480 AlgMinClampPstate): enqueue PASSIVE_LEVEL write only on change */
    {
        ULONG targetGpuPstate = 0U;
        WdfSpinLockAcquire(ctx->HwLock);
        targetGpuPstate = ComputeGpuClampPstateLocked(ctx);
        WdfSpinLockRelease(ctx->HwLock);
        if (targetGpuPstate != ctx->GpuClampAppliedPstate) {
            ScheduleGpuClampWork(ctx);
        }
    }

    /* 3. Queue PASSIVE_LEVEL Battery Heartbeat (10 s active / 60 s standby) */
    ctx->BattPollDiv++;
    ULONG battThresh = (displayOffNow && ctx->FastChargeCoolActive == 0U) ? 15U : 20U;
    if (ctx->BattPollDiv >= battThresh) {
        ctx->BattPollDiv = 0U;
        ScheduleBattWork(ctx);
    }

    /* 4. Rearm adaptive one-shot coalesced poll timer (50 ms active/key held, 125 ms DisplayOff) */
    if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0 && ctx->PollTimer != NULL) {
        ULONG nextMs = (!displayOffNow || keyMask != 0U) ? FAST_POLL_MS : IDLE_POLL_MS;
        (VOID)WdfTimerStart(ctx->PollTimer, WDF_REL_TIMEOUT_IN_MS(nextMs));
    }
}

static
VOID
ThermalEvtIoDeviceControl(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ size_t InputBufferLength,
    _In_ ULONG IoControlCode
    )
{
    PTHERMAL_CTX ctx = GetThermalCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t info = 0;

    if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0) {
        WdfRequestCompleteWithInformation(Request, STATUS_DEVICE_POWERED_OFF, 0);
        return;
    }

    if (IoControlCode == IOCTL_NP05J_GET_TELEMETRY && OutputBufferLength >= sizeof(NP05J_THERMAL_TELEMETRY)) {
        NP05J_THERMAL_TELEMETRY *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            RtlZeroMemory(out, sizeof(*out));
            WdfSpinLockAcquire(ctx->HwLock);
            if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0) {
                WdfSpinLockRelease(ctx->HwLock);
                status = STATUS_DEVICE_POWERED_OFF;
            } else {
                out->MaxDieTempDeciC  = ctx->LastMaxTempDeciC;
                out->FanRpm           = ctx->LastFanRpm;
                out->TargetFanDutyPct = ctx->AppliedDutyPct;
                for (ULONG d = 0; d < NP05J_EPSS_DOMAINS; d++) {
                    if (ctx->ScmiFcReady && d < NP05J_SCMI_DOMAINS) {
                        out->EpssDesired[d] = ctx->ScmiGetReg[d]
                            ? READ_REGISTER_ULONG(ctx->ScmiGetReg[d])
                            : ctx->ScmiLastLvl[d];
                    } else {
                        out->EpssDesired[d] = ctx->EpssBase[d]
                            ? READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->EpssBase[d] + EPSS_REG_PERF_STATE))
                            : 0;
                    }
                }
                out->FanMode     = ctx->FanMode;
                out->FanLevel    = ctx->FanLevel;
                out->PerfProfile = ctx->PerfProfile;
                out->SpmiReady   = ctx->SpmiFanReady ? 1U : 0U;
                out->PmicKeyMask = ctx->LastPmicKeys;
                out->Reserved    = (ctx->PonVerified ? 1U : 0U)
                                 | (ctx->VolUpVerified ? 2U : 0U)
                                 | (ctx->PonIsGen3 ? 4U : 0U)
                                 | (((ULONG)ctx->LastPonRtSts) << 8)
                                 | (((ULONG)ctx->LastVolUpSts) << 16)
                                 | (((ULONG)ctx->PonSubtype) << 24);
                WdfSpinLockRelease(ctx->HwLock);
                info = sizeof(*out);
            }
        }
    } else if (IoControlCode == IOCTL_NP05J_GET_THERMAL_ZONES && OutputBufferLength >= sizeof(NP05J_THERMAL_ZONES)) {
        NP05J_THERMAL_ZONES *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            RtlZeroMemory(out, sizeof(*out));
            WdfSpinLockAcquire(ctx->HwLock);
            out->PerfCpuDeciC   = ctx->ZoneTempDeciC[0];
            out->PrimeCpuDeciC  = ctx->ZoneTempDeciC[1];
            out->GpuDeciC       = ctx->ZoneTempDeciC[2];
            out->SysDeciC       = ctx->ZoneTempDeciC[3];
            out->MaxDieDeciC    = ctx->LastMaxTempDeciC;
            out->DisplayOff     = (InterlockedCompareExchange(&ctx->DisplayOff, 0, 0) != 0) ? 1U : 0U;
            out->StallKickCount = ctx->StallKickCount;
            out->CapPct[0]      = ctx->EffCapPct[0];
            out->CapPct[1]      = ctx->EffCapPct[1];
            out->FloorPct[0]    = ctx->EffFloorPct[0];
            out->FloorPct[1]    = ctx->EffFloorPct[1];
            WdfSpinLockRelease(ctx->HwLock);
            info = sizeof(*out);
        }
    } else if (IoControlCode == IOCTL_NP05J_SET_FAN_CTRL && InputBufferLength >= sizeof(NP05J_FAN_CTRL_REQ)) {
        NP05J_FAN_CTRL_REQ *req = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*req), (PVOID *)&req, NULL);
        if (NT_SUCCESS(status)) {
            ULONG duty = 0;
            WdfSpinLockAcquire(ctx->HwLock);
            if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0) {
                status = STATUS_DEVICE_POWERED_OFF;
            } else {
                if (req->Mode == FAN_MODE_AUTO) {
                    ctx->FanMode = FAN_MODE_AUTO;
                    ctx->ZeroCoolTicks = 0U;
                    ctx->DecelHoldTicks = 0U;
                    duty = ComputeRedMagicAdaptiveFanDuty(ctx, FALSE);
                    ctx->FanLevel = DutyToSocLevel(duty);
                } else if (req->Mode == FAN_MODE_LEVEL) {
                    ctx->FanMode = FAN_MODE_LEVEL;
                    ctx->FanLevel = (req->Value <= 5U) ? req->Value : 5U;
                    duty = gSocFanLevelDutyPct[ctx->FanLevel];
                    ctx->TargetRawDutyPct = duty;
                    ctx->SlewedDutyPct = duty;
                    ctx->SpinKickTicksLeft = 0U;
                    ctx->DecelHoldTicks = 0U;
                } else if (req->Mode == FAN_MODE_DUTY_PCT) {
                    ctx->FanMode = FAN_MODE_DUTY_PCT;
                    ctx->ManualDutyPct = (req->Value <= 100U) ? req->Value : 100U;
                    duty = ctx->ManualDutyPct;
                    ctx->FanLevel = DutyToSocLevel(duty);
                    ctx->TargetRawDutyPct = duty;
                    ctx->SlewedDutyPct = duty;
                    ctx->SpinKickTicksLeft = 0U;
                    ctx->DecelHoldTicks = 0U;
                } else {
                    status = STATUS_INVALID_PARAMETER;
                }
                if (NT_SUCCESS(status)) {
                    ctx->FanStallRetryCount = 0U;
                    ctx->StallRecoveryPhase = 0U;
                    ctx->FanStallLockedOut  = FALSE;
                    ctx->FanHwSynced = FALSE;
                    ctx->FanPwmRunning = FALSE;
                    ApplyFanHardwareDutyLocked(ctx, duty);
                }
            }
            WdfSpinLockRelease(ctx->HwLock);
        }
    } else if (IoControlCode == IOCTL_NP05J_SET_PERF_PROFILE && InputBufferLength >= sizeof(NP05J_PERF_PROFILE_REQ)) {
        NP05J_PERF_PROFILE_REQ *req = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*req), (PVOID *)&req, NULL);
        if (NT_SUCCESS(status)) {
            if (req->Profile <= PERF_PROFILE_DIABLO) {
                LONG maxTemp = 0;
                WdfSpinLockAcquire(ctx->HwLock);
                if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0) {
                    WdfSpinLockRelease(ctx->HwLock);
                    status = STATUS_DEVICE_POWERED_OFF;
                } else {
                    ctx->PerfProfile = req->Profile;
                    if (req->Profile == PERF_PROFILE_DIABLO && ctx->GpuClampStage > 2U) {
                        ctx->GpuClampStage = 2U;
                    } else if ((req->Profile == PERF_PROFILE_RISE || req->Profile == PERF_PROFILE_ECO) &&
                               ctx->GpuClampStage > 3U) {
                        ctx->GpuClampStage = 3U;
                    }
                    maxTemp = ctx->LastMaxTempDeciC;
                    if (ctx->FanMode == FAN_MODE_AUTO) {
                        ULONG duty = ComputeRedMagicAdaptiveFanDuty(ctx, FALSE);
                        ctx->FanLevel = DutyToSocLevel(duty);
                        ApplyFanHardwareDutyLocked(ctx, duty);
                    }
                    WdfSpinLockRelease(ctx->HwLock);
                    ApplyEpssProfile(ctx, maxTemp);
                    ScheduleGpuClampWork(ctx);
                }
            } else {
                status = STATUS_INVALID_PARAMETER;
            }
        }
    } else if (IoControlCode == IOCTL_NP05J_GET_ADAPTIVE_STATUS && OutputBufferLength >= sizeof(NP05J_ADAPTIVE_STATUS)) {
        NP05J_ADAPTIVE_STATUS *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            RtlZeroMemory(out, sizeof(*out));
            WdfSpinLockAcquire(ctx->HwLock);
            out->FusedTempDeciC       = ctx->EmaInitialized ? ctx->EmaTempDeciC : ctx->LastMaxTempDeciC;
            out->TempSlopeDeciC       = ctx->TempSlopeDeciC;
            out->TargetRawDutyPct     = ctx->TargetRawDutyPct;
            out->AppliedDutyPct       = ctx->AppliedDutyPct;
            out->FastChargeCoolActive = ctx->FastChargeCoolActive;
            out->DisplayCoolActive    = ctx->DisplayCoolActive;
            out->BattAvailable        = ctx->BattAvailable;
            out->BattPercent          = ctx->BattPercent;
            out->BattPowerState       = ctx->BattPowerState;
            out->BattCapacityMwh      = ctx->BattCapacityMwh;
            out->BattFullCapMwh       = ctx->BattFullCapMwh;
            out->BattVoltageMv        = ctx->BattVoltageMv;
            out->BattRateMw           = ctx->BattRateMw;
            out->BattTempDeciC        = ctx->BattTempDeciC;
            out->BattNotifyCount      = ctx->BattNotifyCount;
            out->BattLastNotifyStatus = ctx->BattLastNotifyStatus;
            WdfSpinLockRelease(ctx->HwLock);
            info = sizeof(*out);
        }
    } else if (IoControlCode == IOCTL_NP05J_FORCE_BATT_NOTIFY) {
        InterlockedExchange(&ctx->BattForceNotify, 1);
        ScheduleBattWork(ctx);
        status = STATUS_SUCCESS;
    }

    WdfRequestCompleteWithInformation(Request, status, info);
}

static
VOID
InitScmiFastChannelFromUefi(
    _Inout_ PTHERMAL_CTX Ctx
    )
{
    UNICODE_STRING varName;
    GUID varGuid = gNp05jCpuPerfVarGuid;
    union {
        NP05J_CPU_PERF_HANDOFF H;
        UCHAR Raw[1024];
    } handoffBuf;
    ULONG varLen = sizeof(handoffBuf);
    ULONG attrs = 0;
    NTSTATUS status;
    ULONG mappedCount = 0;

    RtlZeroMemory(&handoffBuf, sizeof(handoffBuf));
    RtlInitUnicodeString(&varName, L"Np05jCpuPerfInfo");

    status = ExGetFirmwareEnvironmentVariable(&varName, &varGuid, &handoffBuf, &varLen, &attrs);
    NP05J_CPU_PERF_HANDOFF handoff = handoffBuf.H;
    if (!NT_SUCCESS(status) || varLen < sizeof(NP05J_CPU_PERF_HANDOFF_V1) ||
        handoff.Base.Magic != NP05J_CPU_PERF_MAGIC ||
        handoff.Base.Version < 1U || handoff.Base.Version > 3U ||
        handoff.Base.DomainCount != NP05J_SCMI_DOMAINS) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[Np05jThermalPerf] UEFI Np05jCpuPerfInfo unavailable (status=0x%08x len=%lu)\n",
            status, varLen));
        return;
    }

    for (ULONG d = 0; d < NP05J_SCMI_DOMAINS; d++) {
        ULONG setPa = handoff.Base.FcSetPa[d];
        ULONG getPa = handoff.Base.FcGetPa[d];
        Ctx->ScmiMinLvl[d]  = handoff.Base.MinLevel[d];
        Ctx->ScmiMaxLvl[d]  = handoff.Base.MaxLevel[d];
        Ctx->ScmiLastLvl[d] = handoff.Base.AppliedLevel[d];

        if (handoff.Base.MaxLevel[d] > handoff.Base.MinLevel[d] && handoff.Base.MaxLevel[d] <= 64U &&
            setPa >= 0x17800000U && setPa <= 0x178FFFFCU && (setPa & 0x3U) == 0U) {
            PHYSICAL_ADDRESS pagePa;
            pagePa.QuadPart = (LONGLONG)(setPa & ~0xFFFU);
            Ctx->ScmiSetPage[d] = MmMapIoSpaceEx(pagePa, 0x1000U, PAGE_READWRITE | PAGE_NOCACHE);
            if (Ctx->ScmiSetPage[d] != NULL) {
                Ctx->ScmiSetReg[d] = (PULONG)((PUCHAR)Ctx->ScmiSetPage[d] + (setPa & 0xFFFU));
                mappedCount++;
            }
        }

        if (Ctx->ScmiSetReg[d] != NULL &&
            getPa >= 0x17800000U && getPa <= 0x178FFFFCU && (getPa & 0x3U) == 0U) {
            PHYSICAL_ADDRESS pagePa;
            pagePa.QuadPart = (LONGLONG)(getPa & ~0xFFFU);
            Ctx->ScmiGetPage[d] = MmMapIoSpaceEx(pagePa, 0x1000U, PAGE_READWRITE | PAGE_NOCACHE);
            if (Ctx->ScmiGetPage[d] != NULL) {
                Ctx->ScmiGetReg[d] = (PULONG)((PUCHAR)Ctx->ScmiGetPage[d] + (getPa & 0xFFFU));
            }
        }
    }

    if (mappedCount > 0U) {
        Ctx->ScmiFcReady = TRUE;
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[Np05jThermalPerf] SM8750 SCMI FastChannel ACTIVE (v%lu): D0(Set=0x%08x Max=%lu %lluMHz) D1(Set=0x%08x Max=%lu %lluMHz)\n",
            handoff.Base.Version,
            handoff.Base.FcSetPa[0], handoff.Base.MaxLevel[0], handoff.Base.MaxFreqHz[0] / 1000000ULL,
            handoff.Base.FcSetPa[1], handoff.Base.MaxLevel[1], handoff.Base.MaxFreqHz[1] / 1000000ULL));
    }
}

static
PVOID
MapFallbackMmio(
    _In_ ULONGLONG PhysAddr,
    _In_ SIZE_T    Len
    )
{
    PHYSICAL_ADDRESS pa;
    pa.QuadPart = (LONGLONG)PhysAddr;
    return MmMapIoSpaceEx(pa, Len, PAGE_READWRITE | PAGE_NOCACHE);
}

#define SM8750_CMDDB_PHYS_BASE    0x81C60000ULL
#define SM8750_CMDDB_SIZE         0x00020000UL
#define CMD_DB_MAGIC_LE           0x0C0330DBU
#define CMD_DB_SLV_ID_VRM         4U  /* SM8750 VRM slave ID = 4 (3 is ARC!) */
#define PM8550_FAN_MON_ADDR       0xEF00U /* dtbo qcom,fan@ef00 */

#pragma pack(push, 1)
typedef struct _THM_CMD_DB_RSC_HDR {
    USHORT SlvId;
    USHORT HeaderOffset;
    USHORT DataOffset;
    USHORT Cnt;
    USHORT Version;
    USHORT Reserved[3];
} THM_CMD_DB_RSC_HDR;

typedef struct _THM_CMD_DB_HEADER {
    ULONG              Version;
    ULONG              Magic;
    THM_CMD_DB_RSC_HDR Header[8];
    ULONG              Checksum;
    ULONG              Reserved;
} THM_CMD_DB_HEADER;

typedef struct _THM_CMD_DB_ENTRY_HEADER {
    CHAR   Id[8];
    ULONG  Priority[2];
    ULONG  Addr;
    USHORT Len;
    USHORT Offset;
} THM_CMD_DB_ENTRY_HEADER;
#pragma pack(pop)

/* Read-only SM8750 cmd_db lookup for pm8010m_l7 ("ldom7", 3.008V fan AVDD voted ON by UEFI Np05jFanInitDxe). */
static
VOID
ProbeCmdDbLdom7ReadOnly(
    _Inout_ PTHERMAL_CTX Ctx
    )
{
    PHYSICAL_ADDRESS pa;
    const UCHAR *base;
    const THM_CMD_DB_HEADER *hdr;
    const CHAR key[8] = { 'l', 'd', 'o', 'm', '7', '\0', '\0', '\0' };

    Ctx->FanLdom7Present = FALSE;
    Ctx->FanLdom7Addr    = 0U;

    pa.QuadPart = (LONGLONG)SM8750_CMDDB_PHYS_BASE;
    base = (const UCHAR *)MmMapIoSpaceEx(pa, SM8750_CMDDB_SIZE, PAGE_READONLY | PAGE_NOCACHE);
    if (base == NULL) {
        return;
    }

    hdr = (const THM_CMD_DB_HEADER *)base;
    if (hdr->Version == 1U && hdr->Magic == CMD_DB_MAGIC_LE) {
        for (ULONG i = 0U; i < 8U; i++) {
            if (hdr->Header[i].SlvId != CMD_DB_SLV_ID_VRM || hdr->Header[i].Cnt == 0U) {
                continue;
            }
            ULONG tableOff = (ULONG)sizeof(THM_CMD_DB_HEADER) + (ULONG)hdr->Header[i].HeaderOffset;
            ULONG cnt = (ULONG)hdr->Header[i].Cnt;
            if (tableOff >= SM8750_CMDDB_SIZE || cnt > (SM8750_CMDDB_SIZE - tableOff) / sizeof(THM_CMD_DB_ENTRY_HEADER)) {
                continue;
            }
            const THM_CMD_DB_ENTRY_HEADER *entries = (const THM_CMD_DB_ENTRY_HEADER *)(base + tableOff);
            for (ULONG j = 0U; j < cnt; j++) {
                if (RtlEqualMemory(entries[j].Id, key, sizeof(key)) && entries[j].Addr != 0U) {
                    Ctx->FanLdom7Addr    = entries[j].Addr;
                    Ctx->FanLdom7Present = TRUE;
                    break;
                }
            }
            if (Ctx->FanLdom7Present) {
                break;
            }
        }
    }

    MmUnmapIoSpace((PVOID)base, SM8750_CMDDB_SIZE);
}

static
NTSTATUS
ThermalEvtPrepareHardware(
    _In_ WDFDEVICE Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PTHERMAL_CTX ctx = GetThermalCtx(Device);
    ULONG count = WdfCmResourceListGetCount(ResourcesTranslated);

    UNREFERENCED_PARAMETER(ResourcesRaw);

    InterlockedExchange(&ctx->PowerDown, 1);

    ctx->ApidFanLpg   = -1;
    ctx->ApidFanGpio9 = -1;
    ctx->ApidPon      = -1;
    ctx->ApidVolUp    = -1;
    ctx->FanHwSynced  = FALSE;
    ctx->PonVerified  = FALSE;
    ctx->PonIsGen3    = FALSE;
    ctx->PonSubtype   = 0U;
    ctx->LastPonRtSts = 0U;
    ctx->LastVolUpSts = 0U;
    ctx->VolUpVerified = FALSE;

    for (ULONG i = 0; i < count; i++) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR desc = WdfCmResourceListGetDescriptor(ResourcesTranslated, i);
        if (desc->Type != CmResourceTypeMemory) continue;

        ULONGLONG phys = (ULONGLONG)desc->u.Memory.Start.QuadPart;
        ULONG len = desc->u.Memory.Length;
        PVOID mapped = MmMapIoSpaceEx(desc->u.Memory.Start, len, PAGE_READWRITE | PAGE_NOCACHE);
        if (mapped == NULL) continue;

        if (phys == 0x17D91000ULL) {
            ctx->EpssBase[0] = mapped; ctx->EpssLen[0] = len;
        } else if (phys == 0x17D92000ULL) {
            ctx->EpssBase[1] = mapped; ctx->EpssLen[1] = len;
        } else if (phys == 0x17D93000ULL) {
            ctx->EpssBase[2] = mapped; ctx->EpssLen[2] = len;
        } else if (phys == 0x0C228000ULL) {
            ctx->TsensBase = mapped; ctx->TsensLen = len;
        } else if (phys == 0x0F1B7000ULL) {
            ctx->TachGpioBase = mapped; ctx->TachGpioLen = len;
        } else if (phys == 0x0C402000ULL) {
            ctx->Spmi.ApidMapBase = mapped; ctx->Spmi.ApidMapLen = len;
        } else if (phys == 0x0C42D000ULL) {
            ctx->Spmi.CnfgBase = mapped; ctx->Spmi.CnfgLen = len;
        } else if (phys == 0x0C440000ULL) {
            ctx->Spmi.ObsrvrBase = mapped; ctx->Spmi.ObsrvrLen = len;
        } else if (phys == 0x0C500000ULL) {
            ctx->Spmi.ChnlsBase = mapped; ctx->Spmi.ChnlsLen = len;
        } else {
            MmUnmapIoSpace(mapped, len);
        }
    }

    /* MmMapIoSpaceEx fallbacks so Fan PWM, TACH (GPIO183), and TSENS work on ALL ACPI Stages
     * even when qcgpio or SPMI resource arbitration omits them from THRM._CRS! */
    if (ctx->TsensBase == NULL) {
        ctx->TsensBase = MapFallbackMmio(0x0C228000ULL, 0x4000U);
        if (ctx->TsensBase != NULL) ctx->TsensLen = 0x4000U;
    }
    if (ctx->TachGpioBase == NULL) {
        ctx->TachGpioBase = MapFallbackMmio(0x0F1B7000ULL, 0x1000U);
        if (ctx->TachGpioBase != NULL) ctx->TachGpioLen = 0x1000U;
    }
    if (ctx->Spmi.ApidMapBase == NULL) {
        ctx->Spmi.ApidMapBase = MapFallbackMmio(0x0C402000ULL, 0x1000U);
        if (ctx->Spmi.ApidMapBase != NULL) ctx->Spmi.ApidMapLen = 0x1000U;
    }
    if (ctx->Spmi.CnfgBase == NULL) {
        ctx->Spmi.CnfgBase = MapFallbackMmio(0x0C42D000ULL, 0x2000U);
        if (ctx->Spmi.CnfgBase != NULL) ctx->Spmi.CnfgLen = 0x2000U;
    }
    if (ctx->Spmi.ObsrvrBase == NULL) {
        ctx->Spmi.ObsrvrBase = MapFallbackMmio(0x0C440000ULL, 0x8000U);
        if (ctx->Spmi.ObsrvrBase != NULL) ctx->Spmi.ObsrvrLen = 0x8000U;
    }
    if (ctx->Spmi.ChnlsBase == NULL) {
        ctx->Spmi.ChnlsBase = MapFallbackMmio(0x0C500000ULL, 0x00400000U);
        if (ctx->Spmi.ChnlsBase != NULL) ctx->Spmi.ChnlsLen = 0x00400000U;
    }

    /* Discover exact SPMI v7 APIDs & enforce strict EE0 ownership (zero XPU risk vs ADSP EE2) */
    ctx->ApidFanMon      = -1;
    ctx->FanMonVerified  = FALSE;
    ProbeCmdDbLdom7ReadOnly(ctx);

    if (ctx->Spmi.ApidMapBase != NULL && ctx->Spmi.CnfgBase != NULL &&
        ctx->Spmi.ObsrvrBase != NULL && ctx->Spmi.ChnlsBase != NULL) {
        ctx->ApidFanLpg   = SpmiV7FindApid(&ctx->Spmi, PM8550_SID1, PM8550_LPG_CH3_FAN_ADDR);
        ctx->ApidFanGpio9 = SpmiV7FindApid(&ctx->Spmi, PM8550_SID1, PM8550_GPIO9_FAN_ADDR);
        ctx->ApidFanMon   = SpmiV7FindApid(&ctx->Spmi, PM8550_SID1, PM8550_FAN_MON_ADDR);
        ctx->ApidPon      = SpmiV7FindApid(&ctx->Spmi, PM8550_SID0, PMK8550_PON_HLOS_ADDR);
        ctx->ApidVolUp    = SpmiV7FindApid(&ctx->Spmi, PM8550_SID1, PM8550_GPIO6_VOLUP_ADDR);

        UCHAR lpgType = 0, lpgSub = LPG_SUBTYPE_HIRES_8BIT, g9Type = 0, fanMonType = 0;
        if (ctx->ApidFanLpg >= 0 && ctx->ApidFanGpio9 >= 0 &&
            SpmiV7IsApidOwnedByEe0(&ctx->Spmi, (ULONG)ctx->ApidFanLpg) &&
            SpmiV7IsApidOwnedByEe0(&ctx->Spmi, (ULONG)ctx->ApidFanGpio9) &&
            NT_SUCCESS(SpmiReadByteLocked(ctx, (ULONG)ctx->ApidFanLpg, PMIC_PERPH_TYPE_REG, &lpgType)) &&
            NT_SUCCESS(SpmiReadByteLocked(ctx, (ULONG)ctx->ApidFanGpio9, PMIC_PERPH_TYPE_REG, &g9Type)) &&
            (lpgType == 0x0B || lpgType == 0x13) && g9Type == 0x10) {
            (VOID)SpmiReadByteLocked(ctx, (ULONG)ctx->ApidFanLpg, PMIC_PERPH_SUBTYPE_REG, &lpgSub);
            ctx->LpgSubtype = (lpgSub == LPG_SUBTYPE_STD_9BIT) ? LPG_SUBTYPE_STD_9BIT : LPG_SUBTYPE_HIRES_8BIT;
            ctx->SpmiFanReady = TRUE;
        }
        if (ctx->ApidFanMon >= 0 &&
            SpmiV7IsApidOwnedByEe0(&ctx->Spmi, (ULONG)ctx->ApidFanMon) &&
            NT_SUCCESS(SpmiReadByteLocked(ctx, (ULONG)ctx->ApidFanMon, PMIC_PERPH_TYPE_REG, &fanMonType))) {
            ctx->FanMonVerified = TRUE;
        }

        UCHAR ptype = 0, psub = 0;
        if (ctx->ApidPon >= 0 &&
            NT_SUCCESS(SpmiReadByteLocked(ctx, (ULONG)ctx->ApidPon, PMIC_PERPH_TYPE_REG, &ptype)) &&
            ptype == 0x01U) {
            (VOID)SpmiReadByteLocked(ctx, (ULONG)ctx->ApidPon, PMIC_PERPH_SUBTYPE_REG, &psub);
            ctx->PonSubtype  = psub;
            ctx->PonIsGen3   = TRUE;
            ctx->PonVerified = TRUE;
        } else {
            LONG fallbackPon = SpmiV7FindApid(&ctx->Spmi, PM8550_SID0, PMK8550_PON_GEN2_FALLBACK_ADDR);
            if (fallbackPon >= 0 &&
                NT_SUCCESS(SpmiReadByteLocked(ctx, (ULONG)fallbackPon, PMIC_PERPH_TYPE_REG, &ptype)) &&
                ptype == 0x01U) {
                (VOID)SpmiReadByteLocked(ctx, (ULONG)fallbackPon, PMIC_PERPH_SUBTYPE_REG, &psub);
                ctx->ApidPon     = fallbackPon;
                ctx->PonSubtype  = psub;
                ctx->PonIsGen3   = FALSE;
                ctx->PonVerified = TRUE;
            }
        }

        if (ctx->ApidVolUp >= 0 &&
            NT_SUCCESS(SpmiReadByteLocked(ctx, (ULONG)ctx->ApidVolUp, PMIC_PERPH_TYPE_REG, &ptype)) &&
            ptype == 0x10U) {
            UCHAR vSts = 0;
            ctx->VolUpVerified = TRUE;
            if (NT_SUCCESS(SpmiReadByteLocked(ctx, (ULONG)ctx->ApidVolUp, PMIC_GPIO_STATUS1, &vSts)) &&
                (vSts & 0x80U) == 0U &&
                SpmiV7IsApidOwnedByEe0(&ctx->Spmi, (ULONG)ctx->ApidVolUp)) {
                (VOID)SpmiWriteByteLocked(ctx, (ULONG)ctx->ApidVolUp, PMIC_GPIO_MODE_CTL, 0x00U);
                (VOID)SpmiWriteByteLocked(ctx, (ULONG)ctx->ApidVolUp, PMIC_GPIO_DIG_VIN_CTL, 0x01U);
                (VOID)SpmiWriteByteLocked(ctx, (ULONG)ctx->ApidVolUp, PMIC_GPIO_DIG_PULL_CTL, 0x00U);
                (VOID)SpmiWriteByteLocked(ctx, (ULONG)ctx->ApidVolUp, PMIC_GPIO_EN_CTL, 0x80U);
            }
        }
    }

    InitScmiFastChannelFromUefi(ctx);

    ctx->PerfProfile = PERF_PROFILE_BALANCED;
    ctx->FanMode     = FAN_MODE_AUTO;
    ctx->EffCapPct[0] = ctx->EffCapPct[1] = 100U;
    ctx->LastNotifiedPct = 0xFFFFFFFFU;
    ctx->LastNotifiedPowerState = 0xFFFFFFFFU;
    ctx->GpuClampKeyIndex = -1;
    ctx->GpuClampAppliedPstate = 0xFFFFFFFFU; /* Always clear stale non-volatile AlgMinClampPstate on warm boot */
    ctx->GpuClampStage = 0U;

    UCHAR initPon = 0, initVol = 0;
    ULONG pmicKeys = PollPmicKeysRead(ctx, 0U, &initPon, &initVol);
    WdfSpinLockAcquire(ctx->HwLock);
    /* Configure TLMM GPIO 183 (Fan TACH) input pull-up (0x0003) + enforce EGPIO_ENABLE (BIT 12) if BIT 11 set */
    if (ctx->TachGpioBase != NULL) {
        ULONG cfg = READ_REGISTER_ULONG((PULONG)ctx->TachGpioBase);
        ULONG want = (cfg & ~0x3FFU) | 0x0003U;
        if ((cfg & 0x0800U) != 0U) {
            want |= 0x1000U;
        }
        if (want != cfg) {
            WRITE_REGISTER_ULONG((PULONG)ctx->TachGpioBase, want);
        }
    }
    ctx->LastPonRtSts = initPon;
    ctx->LastVolUpSts = initVol;
    ctx->LastPmicKeys = pmicKeys;
    ctx->LastMaxTempDeciC = ReadAllTsensZonesDeciC(ctx);
    ULONG initDuty = ComputeRedMagicAdaptiveFanDuty(ctx, FALSE);
    ctx->FanLevel    = DutyToSocLevel(initDuty);
    ApplyFanHardwareDutyLocked(ctx, initDuty);
    WdfSpinLockRelease(ctx->HwLock);

    if (ctx->PmicKeysCb != NULL) {
        ExNotifyCallback(ctx->PmicKeysCb, (PVOID)(ULONG_PTR)pmicKeys, NULL);
    }

    /* Register GUID_CONSOLE_DISPLAY_STATE callback AFTER context, MMIO, and work items are ready
     * (PowerDown stays 1 during registration so synchronous initial callback cannot race init or arm PollTimer). */
    if (ctx->DisplayPowerReg == NULL) {
        (VOID)PoRegisterPowerSettingCallback(
            WdfDeviceWdmGetDeviceObject(Device),
            &NP05J_GUID_CONSOLE_DISPLAY_STATE,
            DisplayStatePowerCallback,
            ctx,
            &ctx->DisplayPowerReg
        );
    }

    InterlockedExchange(&ctx->PowerDown, 0);
    ScheduleBattWork(ctx);
    ScheduleGpuClampWork(ctx);

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[Np05jThermalPerf] v5.4.1.0 (LockedUnmap+SpmiLock+VrmSlv4+IdleEventFix+LateDisplayCb): SCMI=%u SPMI_Fan=%u (LPG=%d sub=0x%02X G9=%d EF00=%d/%u ldom7=%u@0x%X) PON=%u(gen3=%u sub=0x%02X apid=%d) VU=%u(apid=%d) Zones=[%d/%d/%d/%d]\n",
        ctx->ScmiFcReady, ctx->SpmiFanReady, ctx->ApidFanLpg, ctx->LpgSubtype, ctx->ApidFanGpio9,
        ctx->ApidFanMon, ctx->FanMonVerified, ctx->FanLdom7Present, ctx->FanLdom7Addr,
        ctx->PonVerified, ctx->PonIsGen3, ctx->PonSubtype, ctx->ApidPon,
        ctx->VolUpVerified, ctx->ApidVolUp,
        ctx->ZoneTempDeciC[0], ctx->ZoneTempDeciC[1], ctx->ZoneTempDeciC[2], ctx->ZoneTempDeciC[3]));
    return STATUS_SUCCESS;
}

static
VOID
ThermalStopFanImmediately(
    _In_ PTHERMAL_CTX Ctx,
    _In_ BOOLEAN      WaitTimer
    )
{
    /* 1. Latch PowerDown FIRST so PollTimer/work items bail out cleanly. */
    InterlockedExchange(&Ctx->PowerDown, 1);

    /* 2. Stop/drain PollTimer BEFORE zeroing hardware so no in-flight tick turns the fan back ON! */
    if (Ctx->PollTimer != NULL) {
        (VOID)WdfTimerStop(Ctx->PollTimer, WaitTimer);
    }

    /* 3. Now zero LPG duty + PM8550 GPIO9 under HwLock. */
    if (Ctx->HwLock != NULL) {
        WdfSpinLockAcquire(Ctx->HwLock);
        Ctx->FanHwSynced = FALSE;
        Ctx->FanPwmRunning = FALSE;
        Ctx->SlewedDutyPct = 0U;
        Ctx->SpinKickTicksLeft = 0U;
        Ctx->LastFanRpm = 0U;
        ApplyFanHardwareDutyLocked(Ctx, 0U);
        WdfSpinLockRelease(Ctx->HwLock);
    }
}

static
NTSTATUS
ThermalEvtShutdownPreprocess(
    _In_    WDFDEVICE Device,
    _Inout_ PIRP      Irp
    )
{
    PTHERMAL_CTX ctx = GetThermalCtx(Device);
    if (ctx != NULL) {
        /* Phase 1 Shutdown/Restart: stop fan immediately before later drivers enter S5 D3 */
        ThermalStopFanImmediately(ctx, TRUE);
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return WdfDeviceWdmDispatchPreprocessedIrp(Device, Irp);
}

static
NTSTATUS
ThermalEvtD0Exit(
    _In_ WDFDEVICE Device,
    _In_ WDF_POWER_DEVICE_STATE TargetState
    )
{
    PTHERMAL_CTX ctx = GetThermalCtx(Device);

    ThermalStopFanImmediately(ctx, TRUE);

    if (TargetState >= WdfPowerDeviceD3Final) {
        LARGE_INTEGER timeout;
        timeout.QuadPart = -3000000LL; /* 300 ms max S5 wait: never block Restart on dead QCOMBATTMGR */
        (VOID)KeWaitForSingleObject(&ctx->BattWorkIdleEvent, Executive, KernelMode, FALSE, &timeout);
        timeout.QuadPart = -3000000LL;
        (VOID)KeWaitForSingleObject(&ctx->GpuClampIdleEvent, Executive, KernelMode, FALSE, &timeout);
    } else {
        if (ctx->BattWorkItem != NULL) {
            WdfWorkItemFlush(ctx->BattWorkItem);
        }
        if (ctx->GpuClampWorkItem != NULL) {
            WdfWorkItemFlush(ctx->GpuClampWorkItem);
        }
    }
    return STATUS_SUCCESS;
}

static
NTSTATUS
ThermalEvtD0Entry(
    _In_ WDFDEVICE Device,
    _In_ WDF_POWER_DEVICE_STATE PreviousState
    )
{
    PTHERMAL_CTX ctx = GetThermalCtx(Device);

    InterlockedExchange(&ctx->PowerDown, 0);

    if (PreviousState != WdfPowerDeviceD3Final) {
        LONG maxTemp = 0;
        WdfSpinLockAcquire(ctx->HwLock);
        /* Re-ensure TLMM GPIO 183 (Fan TACH) stays input pull-up (0x0003) + EGPIO_ENABLE (BIT 12) across S0ix */
        if (ctx->TachGpioBase != NULL) {
            ULONG cfg = READ_REGISTER_ULONG((PULONG)ctx->TachGpioBase);
            ULONG want = (cfg & ~0x3FFU) | 0x0003U;
            if ((cfg & 0x0800U) != 0U) {
                want |= 0x1000U;
            }
            if (want != cfg) {
                WRITE_REGISTER_ULONG((PULONG)ctx->TachGpioBase, want);
            }
        }
        ctx->TachZeroStreak = 0U;
        ctx->FanHwSynced = FALSE;
        ctx->FanPwmRunning = FALSE;
        ctx->TickCounter = 0U;
        ctx->DisplayOffThermalDiv = 0U;
        ctx->LastMaxTempDeciC = ReadAllTsensZonesDeciC(ctx);
        maxTemp = ctx->LastMaxTempDeciC;
        {
            ULONG initDuty = 0U;
            if (ctx->FanMode == FAN_MODE_AUTO) {
                initDuty = ComputeRedMagicAdaptiveFanDuty(ctx, FALSE);
                ctx->FanLevel = DutyToSocLevel(initDuty);
            } else if (ctx->FanMode == FAN_MODE_LEVEL) {
                ULONG lvl = (ctx->FanLevel <= 5U) ? ctx->FanLevel : 5U;
                initDuty = gSocFanLevelDutyPct[lvl];
                ctx->TargetRawDutyPct = initDuty;
                ctx->SlewedDutyPct = initDuty;
            } else {
                initDuty = (ctx->ManualDutyPct <= 100U) ? ctx->ManualDutyPct : 100U;
                ctx->FanLevel = DutyToSocLevel(initDuty);
                ctx->TargetRawDutyPct = initDuty;
                ctx->SlewedDutyPct = initDuty;
            }
            ApplyFanHardwareDutyLocked(ctx, initDuty);
        }
        WdfSpinLockRelease(ctx->HwLock);

        ApplyEpssProfile(ctx, maxTemp);
        ScheduleGpuClampWork(ctx);
        ScheduleBattWork(ctx);
    }
    if (ctx->PollTimer != NULL) {
        ULONG initMs = (InterlockedCompareExchange(&ctx->DisplayOff, 0, 0) != 0) ? IDLE_POLL_MS : FAST_POLL_MS;
        (VOID)WdfTimerStart(ctx->PollTimer, WDF_REL_TIMEOUT_IN_MS(initMs));
    }
    return STATUS_SUCCESS;
}

static
VOID
ThermalEvtDeviceCleanup(
    _In_ WDFOBJECT DeviceObject
    )
{
    PTHERMAL_CTX ctx = GetThermalCtx(DeviceObject);
    if (ctx->ShutdownNotifRegistered) {
        ctx->ShutdownNotifRegistered = FALSE;
        IoUnregisterShutdownNotification(WdfDeviceWdmGetDeviceObject((WDFDEVICE)DeviceObject));
    }
    if (ctx->PmicKeysCb)   { ObDereferenceObject(ctx->PmicKeysCb);   ctx->PmicKeysCb = NULL; }
    if (ctx->ThermalCapCb) { ObDereferenceObject(ctx->ThermalCapCb); ctx->ThermalCapCb = NULL; }
}

static
NTSTATUS
ThermalEvtReleaseHardware(
    _In_ WDFDEVICE Device,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PTHERMAL_CTX ctx = GetThermalCtx(Device);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    InterlockedExchange(&ctx->PowerDown, 1);

    /* Unregister external power setting callback FIRST (BEFORE WdfTimerStop & WdfWorkItemFlush)
     * so no late callback can re-arm PollTimer or re-enqueue work items during teardown! */
    if (ctx->DisplayPowerReg != NULL) {
        (VOID)PoUnregisterPowerSettingCallback(ctx->DisplayPowerReg);
        ctx->DisplayPowerReg = NULL;
    }

    WdfTimerStop(ctx->PollTimer, TRUE);
    if (ctx->BattWorkItem != NULL) {
        WdfWorkItemFlush(ctx->BattWorkItem);
    }
    if (ctx->GpuClampWorkItem != NULL) {
        WdfWorkItemFlush(ctx->GpuClampWorkItem);
    }
    if (ctx->GpuClampKeyIndex >= 0 && ctx->GpuClampAppliedPstate != 0U) {
        (VOID)WriteGpuClampPstatePassive(ctx, 0U); /* Restore uncapped P0 on unload */
    }

    /* Snapshot and NULL all MMIO mappings under HwLock (+ leaf SpmiLock) BEFORE calling MmUnmapIoSpace,
     * eliminating MMIO use-after-unmap races against the non-power-managed IOCTL queue! */
    {
        PVOID  scmiSet[NP05J_SCMI_DOMAINS] = { NULL };
        PVOID  scmiGet[NP05J_SCMI_DOMAINS] = { NULL };
        PVOID  epss[NP05J_EPSS_DOMAINS]    = { NULL };
        SIZE_T epssLen[NP05J_EPSS_DOMAINS] = { 0 };
        PVOID  tsens = NULL, tach = NULL, apid = NULL, cnfg = NULL, obsv = NULL, chnl = NULL;
        SIZE_T tsensLen = 0, tachLen = 0, apidLen = 0, cnfgLen = 0, obsvLen = 0, chnlLen = 0;

        WdfSpinLockAcquire(ctx->HwLock);
        for (ULONG d = 0; d < NP05J_SCMI_DOMAINS; d++) {
            scmiSet[d] = ctx->ScmiSetPage[d]; ctx->ScmiSetPage[d] = NULL; ctx->ScmiSetReg[d] = NULL;
            scmiGet[d] = ctx->ScmiGetPage[d]; ctx->ScmiGetPage[d] = NULL; ctx->ScmiGetReg[d] = NULL;
        }
        ctx->ScmiFcReady = FALSE;
        for (ULONG d = 0; d < NP05J_EPSS_DOMAINS; d++) {
            epss[d] = ctx->EpssBase[d]; epssLen[d] = ctx->EpssLen[d]; ctx->EpssBase[d] = NULL;
        }
        tsens = ctx->TsensBase;        tsensLen = ctx->TsensLen;        ctx->TsensBase = NULL;
        tach  = ctx->TachGpioBase;     tachLen  = ctx->TachGpioLen;     ctx->TachGpioBase = NULL;
        ctx->SpmiFanReady   = FALSE;
        ctx->FanMonVerified = FALSE;
        ctx->PonVerified    = FALSE;
        ctx->VolUpVerified  = FALSE;
        if (ctx->SpmiLock != NULL) {
            WdfSpinLockAcquire(ctx->SpmiLock);
        }
        apid = ctx->Spmi.ApidMapBase; apidLen = ctx->Spmi.ApidMapLen; ctx->Spmi.ApidMapBase = NULL;
        cnfg = ctx->Spmi.CnfgBase;    cnfgLen = ctx->Spmi.CnfgLen;    ctx->Spmi.CnfgBase = NULL;
        obsv = ctx->Spmi.ObsrvrBase;  obsvLen = ctx->Spmi.ObsrvrLen;  ctx->Spmi.ObsrvrBase = NULL;
        chnl = ctx->Spmi.ChnlsBase;   chnlLen = ctx->Spmi.ChnlsLen;   ctx->Spmi.ChnlsBase = NULL;
        if (ctx->SpmiLock != NULL) {
            WdfSpinLockRelease(ctx->SpmiLock);
        }
        WdfSpinLockRelease(ctx->HwLock);

        for (ULONG d = 0; d < NP05J_SCMI_DOMAINS; d++) {
            if (scmiSet[d]) MmUnmapIoSpace(scmiSet[d], 0x1000U);
            if (scmiGet[d]) MmUnmapIoSpace(scmiGet[d], 0x1000U);
        }
        for (ULONG d = 0; d < NP05J_EPSS_DOMAINS; d++) {
            if (epss[d]) MmUnmapIoSpace(epss[d], epssLen[d]);
        }
        if (tsens) MmUnmapIoSpace(tsens, tsensLen);
        if (tach)  MmUnmapIoSpace(tach,  tachLen);
        if (apid)  MmUnmapIoSpace(apid,  apidLen);
        if (cnfg)  MmUnmapIoSpace(cnfg,  cnfgLen);
        if (obsv)  MmUnmapIoSpace(obsv,  obsvLen);
        if (chnl)  MmUnmapIoSpace(chnl,  chnlLen);
    }

    return STATUS_SUCCESS;
}

static
NTSTATUS
ThermalEvtDeviceAdd(
    _In_ WDFDRIVER Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit
    )
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_TIMER_CONFIG timerCfg;
    WDF_INTERRUPT_CONFIG intrCfg;
    WDF_IO_QUEUE_CONFIG qCfg;
    WDFDEVICE device;
    PTHERMAL_CTX ctx;
    NTSTATUS status;
    UNICODE_STRING symLink;
    UNICODE_STRING cbName;
    OBJECT_ATTRIBUTES oa;

    UNREFERENCED_PARAMETER(Driver);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = ThermalEvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware = ThermalEvtReleaseHardware;
    pnp.EvtDeviceD0Entry         = ThermalEvtD0Entry;
    pnp.EvtDeviceD0Exit          = ThermalEvtD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    (VOID)WdfDeviceInitAssignWdmIrpPreprocessCallback(
        DeviceInit, ThermalEvtShutdownPreprocess, IRP_MJ_SHUTDOWN, NULL, 0);

    /* PnP FDO remains unnamed; device stack SDDL is applied via INF [DDInstall.HW] HKR,,Security */

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, THERMAL_CTX);
    attrs.EvtCleanupCallback = ThermalEvtDeviceCleanup;
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) return status;

    ctx = GetThermalCtx(device);
    InterlockedExchange(&ctx->PowerDown, 1);
    ctx->PerfProfile           = PERF_PROFILE_BALANCED;
    ctx->FanMode               = FAN_MODE_AUTO;
    ctx->GpuClampKeyIndex      = -1;
    ctx->GpuClampAppliedPstate = 0xFFFFFFFFU;
    KeInitializeEvent(&ctx->BattWorkIdleEvent, NotificationEvent, TRUE);
    KeInitializeEvent(&ctx->GpuClampIdleEvent, NotificationEvent, TRUE);
    if (NT_SUCCESS(IoRegisterShutdownNotification(WdfDeviceWdmGetDeviceObject(device)))) {
        ctx->ShutdownNotifRegistered = TRUE;
    }

    RtlInitUnicodeString(&symLink, NP05J_THERMAL_SYMLINK);
    (VOID)WdfDeviceCreateSymbolicLink(device, &symLink);

    RtlInitUnicodeString(&cbName, NP05J_PMIC_KEYS_CALLBACK_NAME);
    InitializeObjectAttributes(&oa, &cbName, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    (VOID)ExCreateCallback(&ctx->PmicKeysCb, &oa, TRUE, TRUE);

    RtlInitUnicodeString(&cbName, NP05J_THERMAL_CAP_CALLBACK_NAME);
    InitializeObjectAttributes(&oa, &cbName, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    (VOID)ExCreateCallback(&ctx->ThermalCapCb, &oa, TRUE, TRUE);

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfSpinLockCreate(&attrs, &ctx->HwLock);
    if (!NT_SUCCESS(status)) return status;

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfSpinLockCreate(&attrs, &ctx->SpmiLock);
    if (!NT_SUCCESS(status)) return status;

    WDF_TIMER_CONFIG_INIT(&timerCfg, ThermalPollTimerFunc);
    timerCfg.TolerableDelay = 32U; /* Coalesced one-shot timer (50 ms active, 125 ms DisplayOff) */
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfTimerCreate(&timerCfg, &attrs, &ctx->PollTimer);
    if (!NT_SUCCESS(status)) return status;

    WDF_WORKITEM_CONFIG wiCfg;
    WDF_WORKITEM_CONFIG_INIT(&wiCfg, BattHeartbeatWorkItemFunc);
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfWorkItemCreate(&wiCfg, &attrs, &ctx->BattWorkItem);
    if (!NT_SUCCESS(status)) return status;

    WDF_WORKITEM_CONFIG_INIT(&wiCfg, GpuClampWorkItemFunc);
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfWorkItemCreate(&wiCfg, &attrs, &ctx->GpuClampWorkItem);
    if (!NT_SUCCESS(status)) return status;

    WDF_INTERRUPT_CONFIG_INIT(&intrCfg, TachEvtIsr, NULL);
    intrCfg.EvtInterruptEnable  = TachEvtInterruptEnable;
    intrCfg.EvtInterruptDisable = TachEvtInterruptDisable;
    (VOID)WdfInterruptCreate(device, &intrCfg, WDF_NO_OBJECT_ATTRIBUTES, &ctx->TachInterrupt);

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchSequential);
    qCfg.PowerManaged       = WdfFalse;
    qCfg.EvtIoDeviceControl = ThermalEvtIoDeviceControl;
    return WdfIoQueueCreate(device, &qCfg, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
}

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, ThermalEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
