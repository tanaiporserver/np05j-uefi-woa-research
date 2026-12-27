/*
 * Np05jIoctls.h — Consolidated User-Mode IOCTL Contract for ALL NP05J Custom Drivers
 */
#pragma once

#include <windows.h>
#include <winioctl.h>
#include "../Common/Np05jDisplayIoctl.h"
#include "../Common/Np05jPowerProfile.h"

/* 1. Thermal / Fan / Performance Profile (\\.\Np05jThermalPerf) */
#define NP05J_THERM_WIN32_PATH        L"\\\\.\\Np05jThermalPerf"
#define IOCTL_NP05J_GET_TELEMETRY     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_SET_FAN           CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_SET_PROFILE       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GET_THERMAL_ZONES CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GET_ADAPTIVE_STATUS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_FORCE_BATT_NOTIFY   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _NP05J_THERM_PROFILE_REQ { ULONG Profile; } NP05J_THERM_PROFILE_REQ;
typedef struct _NP05J_FAN_REQ { ULONG Mode; ULONG Value; } NP05J_FAN_REQ; /* Mode: 0=Auto, 1=Level(0..5), 2=DutyPct(0..100) */
typedef struct _NP05J_THERM_TELEMETRY {
    LONG   MaxDieTempDeciC;
    ULONG  FanRpm;
    ULONG  TargetFanDutyPct;
    ULONG  EpssDesired[3];
    ULONG  FanMode;
    ULONG  FanLevel;
    ULONG  PerfProfile;
    ULONG  SpmiReady;
    ULONG  PmicKeyMask;
    ULONG  Reserved;
} NP05J_THERM_TELEMETRY;
typedef struct _NP05J_THERM_ZONES {
    LONG   PerfCpuDeciC;
    LONG   PrimeCpuDeciC;
    LONG   GpuDeciC;
    LONG   SysDeciC;
    LONG   MaxDieDeciC;
    ULONG  DisplayOff;
    ULONG  StallKickCount;
    ULONG  CapPct[2];
    ULONG  FloorPct[2];
} NP05J_THERM_ZONES;
typedef struct _NP05J_ADAPTIVE_STATUS {
    LONG   FusedTempDeciC;
    LONG   TempSlopeDeciC;
    ULONG  TargetRawDutyPct;
    ULONG  AppliedDutyPct;
    ULONG  FastChargeCoolActive;
    ULONG  DisplayCoolActive;
    ULONG  BattAvailable;
    ULONG  BattPercent;
    ULONG  BattPowerState;
    ULONG  BattCapacityMwh;
    ULONG  BattFullCapMwh;
    ULONG  BattVoltageMv;
    LONG   BattRateMw;
    LONG   BattTempDeciC;
    ULONG  BattNotifyCount;
    LONG   BattLastNotifyStatus;
} NP05J_ADAPTIVE_STATUS;

/* 2. RGB & LampArray (\\.\Np05jRgbLed) */
#define NP05J_RGB_WIN32_PATH          L"\\\\.\\Np05jRgbLed"
#define IOCTL_NP05J_RGB_SET_STATE     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_RGB_GET_STATE     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x811, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _NP05J_RGB_STATE {
    ULONG Mode; UCHAR R, G, B, Brightness, FanLedEnable, FanR, FanG, FanB, Speed, Imax, Reserved[2];
} NP05J_RGB_STATE;
typedef struct _NP05J_RGB_STATUS {
    ULONG ChipDetected; UCHAR ChipId, DynamicLightingActive, Reserved[2];
    USHORT TfaLeftRev, TfaRightRev;
    NP05J_RGB_STATE Current;
} NP05J_RGB_STATUS;

/* 3. Audio Smart Amps & WCD9395 Dual-Mic Engine (\\.\Np05jAudioAmp) */
#define NP05J_AMP_WIN32_PATH          L"\\\\.\\Np05jAudioAmp"
#define IOCTL_NP05J_AMP_SET_PROFILE   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x812, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_AMP_GET_STATUS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x813, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_TFA_GET_DIAG      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x814, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_TFA_REINIT        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x815, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_TFA_REARM         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x816, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_MIC_INIT          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x817, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_MIC_DIAG          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x818, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _NP05J_AMP_PROFILE_REQ { ULONG Profile; ULONG VolumePct; } NP05J_AMP_PROFILE_REQ;
typedef struct _NP05J_AMP_STATUS {
    USHORT LeftRev, RightRev;
    ULONG CurrentProfile, VolumePct, CntLoaded, CntBytes, CntRegWritesApplied;
} NP05J_AMP_STATUS;
typedef struct _NP05J_TFA_DIAG {
    USHORT LeftRev;
    USHORT RightRev;
    ULONG  CntLoaded;
    ULONG  CntSize;
    ULONG  WritesLeft;
    ULONG  WritesRight;
    USHORT LeftRegs[16];
    USHORT RightRegs[16];
    ULONG  I2sTlmmPre[4];
    ULONG  I2sTlmmCur[4];
} NP05J_TFA_DIAG;
static_assert(sizeof(NP05J_TFA_DIAG) == 116U, "NP05J_TFA_DIAG V1 ABI must be 116 bytes");

typedef struct _NP05J_TFA_DIAG_V2 {
    NP05J_TFA_DIAG Base;
    ULONG          Version;         /* 2 */
    ULONG          StructSize;      /* 164 */
    USHORT         LeftReg16;       /* reg 0x16 (STATUS_FLAGS2 / TEMPS[8:0]) */
    USHORT         RightReg16;
    LONG           LeftTempC;       /* signed degC (-999 if unavailable) */
    LONG           RightTempC;
    USHORT         LeftMtp0F0;      /* reg 0xF0 (bit1 = MTPEX) */
    USHORT         RightMtp0F0;
    USHORT         LeftRe25Mohm;    /* reg 0xF5 1:1 mOhm */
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
static_assert(sizeof(NP05J_TFA_DIAG_V2) == 164U, "NP05J_TFA_DIAG_V2 ABI must be 164 bytes");

typedef struct _NP05J_MIC_DIAG {
    ULONG  StageReached;
    ULONG  LastStatus;
    ULONG  AdcmLive;
    ULONG  LpassFlagOk;
    ULONG  Gpio101Cur;
    ULONG  LpiPinCfg[4];
    ULONG  SwrHwVer;
    ULONG  SwrLinkStatus;
    ULONG  SwrMcpStatus;
    ULONG  SwrSlvStatus;
    ULONG  WcdDevNum;
    ULONG  WcdDevIdLo;
    ULONG  WcdDevIdHi;
    UCHAR  WcdChipId[4];
    UCHAR  WcdRegs[8];
    ULONG  TxMacroRegs[6];
    ULONG  VaMacroRegs[4];
    ULONG  SwrExtraRegs[4];
    ULONG  RouteProfile;
    ULONG  SwrCompParams;
    ULONG  SwrPortCtrl[2];
    ULONG  TxExtraRegs[4];
    UCHAR  WcdExtraRegs[8];
    ULONG  ReservedV211;
} NP05J_MIC_DIAG;
static_assert(sizeof(NP05J_MIC_DIAG) == 176U, "NP05J_MIC_DIAG ABI must be 176 bytes");
static_assert(IOCTL_NP05J_TFA_GET_DIAG == 0x00222050U, "IOCTL_NP05J_TFA_GET_DIAG mismatch");
static_assert(IOCTL_NP05J_MIC_INIT == 0x0022205CU, "IOCTL_NP05J_MIC_INIT mismatch");
static_assert(IOCTL_NP05J_MIC_DIAG == 0x00222060U, "IOCTL_NP05J_MIC_DIAG mismatch");

/* 4. Dual AW86938 Haptics (\\.\Np05jHaptics) */
#define NP05J_HAP_WIN32_PATH          L"\\\\.\\Np05jHaptics"
#define IOCTL_NP05J_HAPTIC_PLAY       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_HAPTIC_STOP       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x821, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_HAPTIC_STATUS     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x822, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_HAPTIC_PLAY_RAM   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x823, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_HAPTIC_PLAY_RTP   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x824, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_HAPTIC_SET_TUNING CTL_CODE(FILE_DEVICE_UNKNOWN, 0x826, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_HAPTIC_GET_TUNING CTL_CODE(FILE_DEVICE_UNKNOWN, 0x827, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _NP05J_HAPTIC_PLAY_REQ { ULONG TargetMask, DurationMs, Intensity, Waveform; } NP05J_HAPTIC_PLAY_REQ;
typedef struct _NP05J_HAPTIC_RAM_REQ  { ULONG TargetMask, WaveformId, Gain, LoopCount; } NP05J_HAPTIC_RAM_REQ;
typedef struct _NP05J_HAPTIC_RTP_REQ  { UCHAR LeftLevel, RightLevel; USHORT DurationMs; } NP05J_HAPTIC_RTP_REQ;
typedef struct _NP05J_HAPTIC_TUNING   { ULONG StrengthPct, BstVol, ClickWaveId, MaxContDrv2; } NP05J_HAPTIC_TUNING;
typedef struct _NP05J_HAPTIC_STATUS {
    ULONG LeftDetected, RightDetected;
    UCHAR LeftQualByte, RightQualByte, ActiveMask, RamLoaded;
    ULONG RamBytes, F0TargetDhz, VhfHapticsActive;
} NP05J_HAPTIC_STATUS;

/* 5. Buttons, Hall Cover & Game Space Switch (\\.\Np05jButtonsHall) */
#define NP05J_BTN_WIN32_PATH          L"\\\\.\\Np05jButtonsHall"
#define IOCTL_NP05J_GET_BTN_STATE     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x830, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_BTN_WAIT_EVENT    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x831, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define NP05J_BTN_EVT_GAMESW          (1U << 0)
#define NP05J_BTN_EVT_HALL            (1U << 1)
#define NP05J_BTN_EVT_POWER           (1U << 2)
#define NP05J_BTN_EVT_VOLUME          (1U << 3)
#define NP05J_BTN_EVT_POWER_LONG      (1U << 4) /* Power held >= 1.5 s -> SlideToShutDown */
#define NP05J_BTN_EVT_CHORD           (1U << 5) /* Power+VolUp screenshot / Power+VolDown Ctrl+Alt+Del */

typedef struct _NP05J_BUTTONS_HALL_STATE {
    ULONG GameSwitchOn, Hall1Near, Hall2Near, PmicKeyMask;
    ULONG RawGpio198, RawGpio199, RawGpio65, RawGpio66;
} NP05J_BUTTONS_HALL_STATE;
typedef struct _NP05J_BTN_EVENT {
    ULONG EventMask, Sequence;
    NP05J_BUTTONS_HALL_STATE State;
} NP05J_BTN_EVENT;

/* 6. Charge Separation & 80% Limit (\\.\Np05jChargeBypass) */
#define NP05J_CHG_WIN32_PATH          L"\\\\.\\Np05jChargeBypass"
#define IOCTL_NP05J_CHARGE_SET_BYPASS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x840, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_CHARGE_SET_LIMIT  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x841, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_CHARGE_GET_STATE  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x842, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _NP05J_CHARGE_BYPASS_REQ { ULONG BypassEnable; } NP05J_CHARGE_BYPASS_REQ;
typedef struct _NP05J_CHARGE_LIMIT_REQ  { ULONG LimitPercent; ULONG MaxCurrentMa; } NP05J_CHARGE_LIMIT_REQ;
typedef struct _NP05J_CHARGE_STATE {
    ULONG BypassEnabled, LimitPercent, MaxCurrentMa, ActiveTier;
    LONG LastTier1Status, LastTier2Status;
    ULONG ApplyCount;
} NP05J_CHARGE_STATE;

/* 7. Gaming Touch Instant Tuning (\\.\Np05jTouch) */
#define NP05J_TOUCH_WIN32_PATH        L"\\\\.\\Np05jTouch"
#define IOCTL_NP05J_TOUCH_SET_CFG     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x860, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_TOUCH_GET_CFG     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x861, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _NP05J_TOUCH_CFG {
    ULONG ReportRateMode, SensibilityLevel, FollowHandLevel, StabilityLevel;
    ULONG EdgeSuppression, CornerSuppression, DisplayRotation, GameMode;
    ULONG JitterDeadbandPx, DiagTcmVersion, DiagTouchFrames, DiagZteTuningMask;
} NP05J_TOUCH_CFG;

/* 8. Stub PEP GPU0 Power Telemetry (\\.\QCOM_PEPDriver, Np05jStubPep v4.6+) */
#define NP05J_PEP_WIN32_PATH          L"\\\\.\\QCOM_PEPDriver"
#define IOCTL_NP05J_PEP_GET_GPU_STATS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x870, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NP05J_PEP_GPU_STATS_VERSION   1U

typedef struct _NP05J_PEP_GPU_STATS {
    ULONG Version;               /* +0x00: 1 */
    ULONG StructSize;            /* +0x04: 80 */
    ULONG GpuSlumberPepMode;     /* +0x08: 0=stub/IFPC-safe, 1=GPU_CC clocks, 2=clocks+CX_GDSC */
    ULONG Gpu0Registered;        /* +0x0C: 1 when \_SB.GPU0 registered with PEP */
    ULONG Comp1FState;           /* +0x10: 0=F0(ON), 1=F1(Slumber) */
    ULONG Comp1PStateSet0;       /* +0x14: GRAPHICS_RESET */
    ULONG Comp1PStateSet2;       /* +0x18: CX_HS_MGMT */
    ULONG MmioMappedMask;        /* +0x1C: b0=GPU_CC, b1=GCC, b2=GX_RO */
    ULONG F0ToF1Count;           /* +0x20: Slumber entries */
    ULONG F1ToF0Count;           /* +0x24: Slumber exits */
    ULONG ClkGateCount;          /* +0x28: GPU_CC/GCC 6-clock gate count */
    ULONG ClkUngateCount;        /* +0x2C: GPU_CC/GCC 6-clock ungate count */
    ULONG ClkPollTimeouts;       /* +0x30: CBCR poll timeouts */
    ULONG CxGdscCollapseCount;   /* +0x34: gpu_cc_cx_gdsc collapse count */
    ULONG CxGdscUncollapseCount; /* +0x38: gpu_cc_cx_gdsc uncollapse count */
    ULONG CxGdscTimeouts;        /* +0x3C: gpu_cc_cx_gdsc poll timeouts */
    ULONG GfxResetCount;         /* +0x40: Set 0 GRAPHICS_RESET count */
    ULONG LiveCxGdscr;           /* +0x44: 0x03D99080 */
    ULONG LiveGxGdscr;           /* +0x48: 0x03D68024 (live in F0 / pre-gate snapshot in F1) */
    ULONG LiveGmuCbcr;           /* +0x4C: 0x03D990D4 */
} NP05J_PEP_GPU_STATS;

static_assert(sizeof(NP05J_PEP_GPU_STATS) == 80, "NP05J_PEP_GPU_STATS ABI must be 80 bytes");
static_assert(IOCTL_NP05J_PEP_GET_GPU_STATS == 0x002221C0U, "IOCTL_NP05J_PEP_GET_GPU_STATS mismatch");

/* 9. Stub PEP CPU PPM & SCMI Telemetry (\\.\QCOM_PEPDriver, Np05jStubPep v4.9+) */
#define IOCTL_NP05J_PEP_GET_PPM_STATS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x871, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NP05J_PEP_PPM_STATS_VERSION   2U
#define NP05J_PEP_PPM_STATS_V1_SIZE   96U

typedef struct _NP05J_PEP_PPM_STATS {
    ULONG Version;              /* +0x00: 1 (96B) or 2 (128B) */
    ULONG StructSize;           /* +0x04: byte size returned */
    ULONG PoFxRegStatus;        /* +0x08: NTSTATUS from PoFxRegisterPluginEx */
    ULONG PoFxRegSource;        /* +0x0C: 0=none, 1=DriverEntry, 2=EvtPrepareHardware */
    ULONG ScmiPepReady;         /* +0x10: 1 when both Dom0 & Dom1 ready */
    ULONG PpmUefiVarStatus;     /* +0x14: NTSTATUS from ExGetFirmwareEnvironmentVariable */
    ULONG PpmUefiVarLen;        /* +0x18: Np05jCpuPerfInfo UEFI var byte length */
    ULONG CpuAcceptedMask;      /* +0x1C: bitmask of CPU0..7 registered with PEP */
    ULONG CpuIdleStateCount;    /* +0x20: LPI state count (or 2 when PSCI C4 enabled) */
    ULONG Dom0StateCount;       /* +0x24: discrete OPP count for 6x Perf cluster */
    ULONG Dom0MinMhz;           /* +0x28: Perf min MHz */
    ULONG Dom0MaxMhz;           /* +0x2C: Perf max MHz */
    ULONG Dom0CurMhz;           /* +0x30: Perf live/last MHz */
    ULONG Dom1StateCount;       /* +0x34: discrete OPP count for 2x Prime cluster */
    ULONG Dom1MinMhz;           /* +0x38: Prime min MHz */
    ULONG Dom1MaxMhz;           /* +0x3C: Prime max MHz */
    ULONG Dom1CurMhz;           /* +0x40: Prime live/last MHz */
    ULONG PpmQueryCapCount;     /* +0x44: PEP_NOTIFY_PPM_QUERY_CAPABILITIES count */
    ULONG PpmPerfSetCount;      /* +0x48: PEP_NOTIFY_PPM_PERF_SET[_STATE] count */
    ULONG PpmIdleExecCount;     /* +0x4C: PEP_NOTIFY_PPM_IDLE_EXECUTE / LPI_PRE_EXECUTE count */
    ULONG PpmParkSelCount;      /* +0x50: PEP_NOTIFY_PPM_PARK_SELECTION[_V2] count */
    ULONG PpmParkMaskCount;     /* +0x54: PEP_NOTIFY_PPM_PARK_MASK count */
    ULONG ParkedCpuMask;        /* +0x58: latest parked bitmask from PARK_MASK */
    ULONG PpmNotifyOtherCount;  /* +0x5C: other handled PPM notifications */
    ULONGLONG PpmSeenMask;      /* +0x60: bitmask of seen PEP_NOTIFY_PPM_* (0..63) */
    ULONGLONG PpmHandledMask;   /* +0x68: bitmask of handled PEP_NOTIFY_PPM_* (0..63) */
    ULONG PpmLpiStateCount;     /* +0x70: count reported by LPI_PROCESSOR_STATES (0x23) */
    ULONG PpmFeedbackReadCount; /* +0x74: PEP_NOTIFY_PPM_FEEDBACK_READ (0x0A) count */
    ULONG Dom0NomMhz;           /* +0x78: Dom0 exact discrete Nominal MHz */
    ULONG Dom1NomMhz;           /* +0x7C: Dom1 exact discrete Nominal MHz */
} NP05J_PEP_PPM_STATS;

static_assert(sizeof(NP05J_PEP_PPM_STATS) == 128, "NP05J_PEP_PPM_STATS ABI must be 128 bytes");
static_assert(IOCTL_NP05J_PEP_GET_PPM_STATS == 0x002221C4U, "IOCTL_NP05J_PEP_GET_PPM_STATS mismatch");

/* 10. PEP Modern Standby Telemetry (0x872, 72B) */
#define IOCTL_NP05J_PEP_GET_STANDBY_STATS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x872, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NP05J_PEP_STANDBY_STATS_VERSION   1U
typedef struct _NP05J_PEP_STANDBY_STATS {
    ULONG Version;               /* +0x00: 1 */
    ULONG StructSize;            /* +0x04: 72 */
    ULONG ModernStandbyActive;   /* +0x08 */
    ULONG StandbyEnterCount;     /* +0x0C */
    ULONG StandbyExitCount;      /* +0x10 */
    ULONG PsciC4Enabled;         /* +0x14 */
    ULONG PsciC4AutoDisabled;    /* +0x18 */
    ULONG PsciC4SuccessCount;    /* +0x1C */
    ULONG PsciC4FailCount;       /* +0x20 */
    LONG  PsciC4LastErr;         /* +0x24 */
    ULONG StandbyPerfCapPct;     /* +0x28 */
    ULONG StandbyPrimeCapPct;    /* +0x2C */
    ULONG EnableDynamicDdrRpmh;  /* +0x30 */
    ULONG StandbyDdrFloorEnable; /* +0x34 */
    ULONG LastDdrMhz;            /* +0x38 */
    ULONG LastShubMhz;           /* +0x3C */
    ULONG DdrAmcCount;           /* +0x40 */
    ULONG DdrAmcBusyDrops;       /* +0x44 */
} NP05J_PEP_STANDBY_STATS;

static_assert(sizeof(NP05J_PEP_STANDBY_STATS) == 72, "NP05J_PEP_STANDBY_STATS ABI must be 72 bytes");
static_assert(IOCTL_NP05J_PEP_GET_STANDBY_STATS == 0x002221C8U, "IOCTL_NP05J_PEP_GET_STANDBY_STATS mismatch");

/* 11. Native SM8750 PEP v6.0 Telemetry (0x873, 96B) */
#define IOCTL_NP05J_PEP_GET_NATIVE_STATS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x873, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NP05J_PEP_NATIVE_STATS_VERSION    1U
typedef struct _NP05J_PEP_NATIVE_STATS {
    ULONG Version;                 /* +0x00: 1 */
    ULONG StructSize;              /* +0x04: 96 */
    ULONG RailArbiterDryRun;       /* +0x08 */
    ULONG EnableCoordS0ix;         /* +0x0C */
    ULONG EnableAossQmp;           /* +0x10 */
    ULONG LockIntSteerNoPark;      /* +0x14 */
    ULONG CmdDbValid;              /* +0x18 */
    ULONG CmdDbVrmCount;           /* +0x1C */
    ULONG RpmhAmcSubmits;          /* +0x20 */
    ULONG RpmhSleepPrograms;       /* +0x24 */
    ULONG RpmhWakePrograms;        /* +0x28 */
    ULONG RpmhTimeouts;            /* +0x2C */
    ULONG RailSweepCandidates;     /* +0x30 */
    ULONG RailSweepActualOff;      /* +0x34 */
    ULONG RailSweepBlockedHardOff; /* +0x38 */
    ULONG DpmActiveDevices;        /* +0x3C */
    ULONG DpmCrashdumpDevices;     /* +0x40 */
    ULONG AosdCount;               /* +0x44 */
    ULONG CxsdCount;               /* +0x48 */
    ULONG DdrSleepCount;           /* +0x4C */
    ULONG XpuBlockedTotal;         /* +0x50 */
    ULONG QmpTxCount;              /* +0x54 */
    ULONG QmpSuppressedCount;      /* +0x58 */
    ULONG Reserved;                /* +0x5C */
} NP05J_PEP_NATIVE_STATS;

static_assert(sizeof(NP05J_PEP_NATIVE_STATS) == 96, "NP05J_PEP_NATIVE_STATS ABI must be 96 bytes");
static_assert(IOCTL_NP05J_PEP_GET_NATIVE_STATS == 0x002221CCU, "IOCTL_NP05J_PEP_GET_NATIVE_STATS mismatch");

/* 12. Native Unified Thermal Governor Extension (\\.\Np05jUnifiedThermalGov / \\.\Np05jThermalPerf, 0x807, 64B) */
#define NP05J_UNIFIED_THERM_WIN32_PATH   L"\\\\.\\Np05jUnifiedThermalGov"
#define IOCTL_NP05J_GET_UNIFIED_THERM_STATS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NP05J_UNIFIED_THERM_STATS_VERSION 1U
typedef struct _NP05J_UNIFIED_THERM_STATS {
    ULONG Version;                 /* +0x00: 1 */
    ULONG StructSize;              /* +0x04: 64 */
    LONG  SkinDeciC;               /* +0x08 */
    LONG  BattDeciC;               /* +0x0C */
    LONG  FusedDeciC;              /* +0x10 */
    LONG  SlopeDeciC;              /* +0x14 */
    ULONG OutliersRejected;        /* +0x18 */
    ULONG Ldom7CmdDbAddr;          /* +0x1C (resolved via CMD_DB_SLV_ID_VRM=4) */
    ULONG FanTargetRawDutyPct;     /* +0x20 */
    ULONG FanAppliedDutyPct;       /* +0x24 */
    ULONG FanStallKickCount;       /* +0x28 */
    ULONG ChargeBypassRecommended; /* +0x2C */
    ULONG PerfCapPct;              /* +0x30 */
    ULONG PrimeCapPct;             /* +0x34 */
    ULONG PerfFloorPct;            /* +0x38 */
    ULONG PrimeFloorPct;           /* +0x3C */
} NP05J_UNIFIED_THERM_STATS;

static_assert(sizeof(NP05J_UNIFIED_THERM_STATS) == 64, "NP05J_UNIFIED_THERM_STATS ABI must be 64 bytes");
static_assert(IOCTL_NP05J_GET_UNIFIED_THERM_STATS == 0x0022201CU, "IOCTL_NP05J_GET_UNIFIED_THERM_STATS mismatch");

/* 13. Native PMK8550 ADC5 Gen3 SDAM Board Thermistors (0x808, 64B, ThermalGov v6.9+) */
#define IOCTL_NP05J_GET_BOARD_THERMS      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NP05J_BOARD_THERMS_VERSION        1U
typedef struct _NP05J_BOARD_THERMISTORS {
    ULONG Version;           /* +0x00: 1 */
    ULONG StructSize;        /* +0x04: 64 */
    ULONG AdcSdamReady;      /* +0x08: 1 if SID 0 0x9000/0x9100 (EE0) verified */
    ULONG ValidMask;         /* +0x0C: b0=Skin b1=Wlan b2=Xo b3=Usb b4=PmkDie b5=Pm8550Die b6=Pa1 b7=SideKey b8=Vph */
    LONG  SkinThermDeciC;    /* +0x10 */
    LONG  WlanThermDeciC;    /* +0x14 */
    LONG  XoThermDeciC;      /* +0x18 */
    LONG  UsbThermDeciC;     /* +0x1C */
    LONG  PmkDieDeciC;       /* +0x20 */
    LONG  Pm8550DieDeciC;    /* +0x24 */
    LONG  Pa1ThermDeciC;     /* +0x28 */
    LONG  SideKeyThermDeciC; /* +0x2C */
    ULONG VphPwrMv;          /* +0x30 */
    ULONG PollCount;         /* +0x34 */
    ULONG FaultCount;        /* +0x38 */
    ULONG SdamApid;          /* +0x3C */
} NP05J_BOARD_THERMISTORS;

static_assert(sizeof(NP05J_BOARD_THERMISTORS) == 64, "NP05J_BOARD_THERMISTORS ABI must be 64 bytes");
static_assert(IOCTL_NP05J_GET_BOARD_THERMS == 0x00222020U, "IOCTL_NP05J_GET_BOARD_THERMS mismatch");

