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
#include "../Common/Np05jPmicBcIoctl.h"
#include "../Common/Np05jRpmhArbIoctl.h"
#include "../Common/Np05jPowerProfile.h"
#include "Np05jThermalTypes.h"
#include "TsensVadcHub.h"
#include "ThermalPepArbiter.h"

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
#define PMIC_PON_INT_SET_TYPE           0x11U
#define PMIC_PON_INT_POLARITY_HIGH      0x12U
#define PMIC_PON_INT_POLARITY_LOW       0x13U
#define PMIC_PON_INT_LATCHED_CLR        0x14U
#define PMIC_PON_INT_EN_SET             0x15U
#define PMIC_PON_INT_LATCHED_STS        0x18U
#define PON_STANDBY_LATCH_GUARD_100NS   4000000ULL /* 400 ms settle guard after DisplayOff=1 so sleep press never bounces */
/* SM8750P SPMI PMIC Arbiter v7 EE0 Interrupt Controller (vendor_boot_5.dts qcom,spmi@c42d000, GIC SPI 746 -> GSIV 778) */
#define SPMI_V7_INTR_PA                 0x0C4C0000ULL
#define SPMI_V7_INTR_LEN                0x00010000U
#define SPMI_V7_PIC_ACC_ENABLE_OFF      0x100U     /* chnls + 0x1000*apid + 0x100 (BIT0 = enable) */
#define SPMI_V7_PIC_IRQ_STATUS_OFF      0x104U     /* chnls + 0x1000*apid + 0x104 */
#define SPMI_V7_PIC_IRQ_CLEAR_OFF       0x108U     /* chnls + 0x1000*apid + 0x108 */
#define SPMI_V7_GSIV_EE0                778U       /* PDC pin 1 -> GIC SPI 0x2ea (746) -> GSIV 778 */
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

#define DEBOUNCE_POLL_MS                25U    /* 40 Hz follow-up poll while debouncing a key edge */
#define FAST_POLL_MS                    50U    /* 20 Hz active poll (<50 ms key latency) */
#define IDLE_POLL_MS                    100U   /* 10 Hz fallback poll while DisplayOff when GSIV 778 inactive */
#define ACTIVE_POLL_TOLERABLE_DELAY_MS  15U    /* Coalesced 15 ms system-tick tolerance for PollTimer (no continuous high-res timer wakeups) */
#define STANDBY_COALESCED_POLL_MS       30000U /* 30 s coalesced housekeeping in DisplayOff + GSIV 778 HW wake IRQ */
#define STANDBY_TOLERABLE_DELAY_MS      5000U  /* DRIPS-coalescible tolerance for StandbyTimer */
#define THERMAL_TICK_DIV                5U     /* 50 ms * 5 = 250 ms active thermal/EPSS/fan update */
#define IDLE_THERMAL_TICK_DIV           40U    /* 100 ms * 40 = 4000 ms standby thermal/fan update */

/* User-mode IOCTLs on \\.\Np05jThermalPerf & \\.\Np05jUnifiedThermalGov */
#define NP05J_THERMAL_SYMLINK             L"\\DosDevices\\Np05jThermalPerf"
#define NP05J_UNIFIED_THERMAL_SYMLINK     L"\\DosDevices\\Np05jUnifiedThermalGov"
#define NP05J_THERMAL_BYPASS_CALLBACK_NAME L"\\Callback\\Np05jThermalChargeBypass"
#define NP05J_POWER_ACTION_CALLBACK_NAME   L"\\Callback\\Np05jPowerAction"
#define IOCTL_NP05J_GET_TELEMETRY         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_SET_FAN_CTRL          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_SET_PERF_PROFILE      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GET_THERMAL_ZONES     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GET_ADAPTIVE_STATUS   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_FORCE_BATT_NOTIFY     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GET_UNIFIED_THERM_STATS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GET_BOARD_THERMS        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GET_SPMI_IRQ_DIAG       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80A, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NP05J_UNIFIED_THERM_STATS_VERSION 1U
#define NP05J_BOARD_THERMS_VERSION        1U

/* PMK8550 ADC5 Gen3 SDAM (SID 0 0x9000/0x9100, verified OwnerEE=0 on live NP05J silicon) */
#define PMK8550_ADC_SDAM0_ADDR            0x9000U
#define PMK8550_ADC_SDAM1_ADDR            0x9100U
#define ADC5_GEN3_REG_HS                  0x45U
#define ADC5_GEN3_HS_READY                0x01U
#define ADC5_GEN3_REG_STATUS1             0x46U
#define ADC5_GEN3_STATUS1_EOC             0x01U
#define ADC5_GEN3_STATUS1_CONV_FAULT      0x80U
#define ADC5_GEN3_REG_EOC_STS             0x4AU
#define ADC5_GEN3_REG_EOC_CLR             0x4BU
#define ADC5_GEN3_REG_CONV_ERR_CLR        0x4EU
#define ADC5_GEN3_REG_SID                 0x4FU
#define ADC5_GEN3_REG_PERPH_CH            0x50U
#define ADC5_GEN3_REG_TIMER_SEL           0x51U
#define ADC5_GEN3_REG_DIG_PARAM           0x52U
#define ADC5_GEN3_REG_FAST_AVG            0x53U
#define ADC5_GEN3_REG_CH_SEL_CTL          0x54U
#define ADC5_GEN3_REG_DELAY_CTL           0x55U
#define ADC5_GEN3_REG_CH0_DATA0           0x5CU
#define ADC5_GEN3_REG_CH0_DATA1           0x5DU
#define ADC5_GEN3_REG_CONV_REQ            0xE5U
#define ADC5_GEN3_CAL_RATIOMETRIC         1U
#define ADC5_GEN3_CAL_ABSOLUTE            2U
#define ADC5_GEN3_FULL_SCALE_VOLT         0x70E4LL
#define ADC5_GEN3_RATIO_MAX_ADC7          16384LL
#define ADC5_GEN3_R_PU_100K               100000LL

/* Cross-driver PMK8550 SDAM0 (0x9000) serialization lock shared with qcadc8750 (v700.1.0.1+) */
#define NP05J_ADC_SDAM_LOCK_NAME          L"\\KernelObjects\\Np05jSpmiAdcSdamLock"
#define NP05J_ADC_SDAM_LOCK_WAIT_MS       250LL
#define NP05J_GPU_CLAMP_DWELL_100NS       30000000ULL /* 3.0 s minimum dwell between thermal GPU clamp writes */

NTSYSAPI NTSTATUS NTAPI ZwCreateEvent(
    _Out_ PHANDLE EventHandle,
    _In_ ACCESS_MASK DesiredAccess,
    _In_opt_ POBJECT_ATTRIBUTES ObjectAttributes,
    _In_ EVENT_TYPE EventType,
    _In_ BOOLEAN InitialState
    );

typedef struct _NP05J_BOARD_THERMISTORS {
    ULONG Version;           /* +0x00: 1 */
    ULONG StructSize;        /* +0x04: 64 */
    ULONG AdcSdamReady;      /* +0x08: 1 if SID 0 0x9000/0x9100 (EE0) verified */
    ULONG ValidMask;         /* +0x0C: b0=Skin b1=Wlan b2=Xo b3=Usb b4=PmkDie b5=Pm8550Die b6=Pa1 b7=SideKey b8=Vph */
    LONG  SkinThermDeciC;    /* +0x10: pm8550_skin_therm    (0x144) */
    LONG  WlanThermDeciC;    /* +0x14: pm8550_wlan_therm    (0x146) */
    LONG  XoThermDeciC;      /* +0x18: pmk8550_xo_therm     (0x044) */
    LONG  UsbThermDeciC;     /* +0x1C: pmih010x_usb_therm   (0x747) */
    LONG  PmkDieDeciC;       /* +0x20: pmk8550_die_temp     (0x003) */
    LONG  Pm8550DieDeciC;    /* +0x24: pm8550_die_temp      (0x103) */
    LONG  Pa1ThermDeciC;     /* +0x28: pm8550_pa_therm1     (0x147) */
    LONG  SideKeyThermDeciC; /* +0x2C: pm8550_sidekey_therm (0x14B) */
    ULONG VphPwrMv;          /* +0x30: pm8550_vph_pwr       (0x18E, mV) */
    ULONG PollCount;         /* +0x34: completed ADC5 Gen3 sweep count */
    ULONG FaultCount;        /* +0x38: conversion fault / timeout count */
    ULONG SdamApid;          /* +0x3C: EE0 SPMI APID (expected 593) */
} NP05J_BOARD_THERMISTORS;
C_ASSERT(sizeof(NP05J_BOARD_THERMISTORS) == 64);
C_ASSERT(IOCTL_NP05J_GET_BOARD_THERMS == 0x00222020U);

typedef struct _NP05J_THERMAL_BYPASS_MSG {
    ULONG Version;
    ULONG ChargeBypassRecommended;
    LONG  SkinDeciC;
    LONG  MaxDieDeciC;
} NP05J_THERMAL_BYPASS_MSG;

typedef struct _NP05J_UNIFIED_THERM_STATS {
    ULONG Version;
    ULONG StructSize;
    LONG  SkinDeciC;
    LONG  BattDeciC;
    LONG  FusedDeciC;
    LONG  SlopeDeciC;
    ULONG OutliersRejected;
    ULONG Ldom7CmdDbAddr;
    ULONG FanTargetRawDutyPct;
    ULONG FanAppliedDutyPct;
    ULONG FanStallKickCount;
    ULONG ChargeBypassRecommended;
    ULONG PerfCapPct;
    ULONG PrimeCapPct;
    ULONG PerfFloorPct;
    ULONG PrimeFloorPct;
} NP05J_UNIFIED_THERM_STATS;
C_ASSERT(sizeof(NP05J_UNIFIED_THERM_STATS) == 64);
C_ASSERT(IOCTL_NP05J_GET_UNIFIED_THERM_STATS == 0x0022201CU);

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
    PVOID            RpmhDrv2Base;    /* SM8750 apps_rsc DRV2 (0x16520000) for S5 ldom7 VRM cut */
    SIZE_T           RpmhDrv2Len;
    BOOLEAN          Ldom7CutDone;
    BOOLEAN          FanHwSynced;
    BOOLEAN          FanPwmRunning;
    BOOLEAN          PonVerified;
    BOOLEAN          PonIsGen3;
    BOOLEAN          PonLatchArmed;
    UCHAR            PonSubtype;
    UCHAR            LastPonRtSts;
    UCHAR            LastVolUpSts;
    BOOLEAN          VolUpVerified;
    ULONGLONG        DisplayOffSince100ns;
    volatile LONG    PonLatchWakeHits;
    /* v6.15.0.0: Native SM8750P SPMI PMIC Arbiter v7 EE0 Hardware Wake IRQ (0x0C4C0000, GSIV 778) */
    PVOID            SpmiIntrBase;
    SIZE_T           SpmiIntrLen;
    ULONG            Ee0ApidBitmap[32];
    BOOLEAN          SpmiIrqAssigned;
    volatile LONG    SpmiIrqActive;
    volatile LONG    SpmiPonIrqCount;
    volatile LONG    SpmiPonWakeCount;
    volatile LONG    SpmiOtherMaskedCount;
    volatile LONG    SpmiPicPollHits;
    PCALLBACK_OBJECT         PmicKeysCb;
    PCALLBACK_OBJECT         ThermalCapCb;
    PCALLBACK_OBJECT         ThermalBypassCb;
    PCALLBACK_OBJECT         PowerActionCb;
    NP05J_TSENS_HUB          CoreHub;
    NP05J_THERMAL_PEP_ARBITER CoreArb;
    PVOID                    DisplayPowerReg;
    volatile LONG    DisplayOff;
    volatile LONG    PowerDown;
    volatile LONG    ForceFastThermalUpdate;
    volatile LONG    PollInFlight;
    BOOLEAN          StandbyQuietLatchCleared;
    WDFTIMER         PollTimer;
    WDFTIMER         StandbyTimer;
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
    ULONG            TachGateSubTick;
    ULONG            TachGatePulseAccum;
    ULONG            DisplayOffThermalDiv;
    LONG             ZoneTempDeciC[4];     /* [0]=Perf, [1]=Prime, [2]=GPU, [3]=Sys */
    LONG             LastMaxTempDeciC;
    ULONG            ThermalThrottleStage[2]; /* Per-domain hysteretic throttle stage */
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
    LONG             TempHistDeciC[8];
    ULONG            TempHistIdx;
    LONG             TempSlopeDeciC;
    /* v6.10.0.0: 1.0s EMA-filtered per-domain CPU + GPU + Die temperatures */
    LONG             EmaZoneDeciC[2];
    LONG             EmaGpuDeciC;
    LONG             EmaMaxDieDeciC;
    BOOLEAN          CpuGpuEmaInitialized;
    ULONG            DecelHoldTicks;
    ULONG            ZeroCoolTicks;
    ULONG            DisplayCoolActive;
    ULONG            SpinKickTicksLeft;
    ULONG            TargetRawDutyPct;
    ULONG            FastChargeCoolActive;
    /* PASSIVE_LEVEL Battery Heartbeat + BattMiniClass StatusNotify bridge */
    WDFWORKITEM      BattWorkItem;
    WDFWAITLOCK      BattTargetLock;
    WDFIOTARGET      BattIoTarget;
    volatile LONG    BattIoTargetStale;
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
    /* Live GPU Freq + BW Clamps (qcdxkm8480 ZwNotifyChangeKey AlgMinClampPstate / AlgMaxClampPstate) */
    WDFWORKITEM      GpuClampWorkItem;
    volatile LONG    GpuClampWorkQueued;
    volatile LONG    GpuClampDirty;
    ULONG            GpuFreqTargetMin;
    ULONG            GpuFreqTargetMax;
    ULONG            GpuFreqAppliedMin;
    ULONG            GpuFreqAppliedMax;
    ULONG            GpuBwTargetMin;
    ULONG            GpuBwTargetMax;
    ULONG            GpuBwAppliedMin;
    ULONG            GpuBwAppliedMax;
    ULONG            GpuClampWriteCount;
    ULONG            GpuClampStage;
    LONG             GpuClampKeyIndex;     /* Cached {4d36e968...}\00XX index, -1 if unprobed */
    ULONGLONG        GpuClampLastWrite100ns;
    ULONG            GpuClampLastProfile;
    ULONG            GpuClampLastIsDc;
    ULONG            GpuClampLastDispOff;
    ULONG            GpuClampLastBcl;
    volatile LONG    GpuClampUrgent;
    /* v6.9.5.0: \Callback\Np05jPowerProfile subscriber + KEP5 state (published by qcpep8750 v6.13.0.0+) */
    PCALLBACK_OBJECT        PowerProfileCbObj;
    PVOID                   PowerProfileCbReg;
    ULONG                   PowerProfileSource;
    ULONG                   PowerProfileIsDc;
    ULONG                   PowerProfileCbCount;
    ULONG                   Kep5Active;
    NP05J_POWER_PROFILE_MSG LastProfileMsg;
    BOOLEAN                 HasProfileMsg;
    /* v6.3.0.0: Arbitrated RPMh ldom7 + Real BC Skin/PMIC/SMB temps + BCL protection */
    PCALLBACK_OBJECT RpmhSubmitCbObj;
    PCALLBACK_OBJECT BclNp05jCbObj;
    PVOID            BclNp05jCbReg;
    PCALLBACK_OBJECT BclPmicCbObj;
    PVOID            BclPmicCbReg;
    PCALLBACK_OBJECT BclBattMgrCbObj;
    PVOID            BclBattMgrCbReg;
    volatile LONG    BclChannelMask;       /* b0=Vph/Ibat, b1=SOC/LowBatt, b2=L1/L2, b3=Np05jBclEvent */
    volatile LONG    BclCriticalActive;
    LONG             SkinTempDeciC;
    LONG             PmicTempDeciC;
    LONG             Smb1TempDeciC;
    LONG             Smb2TempDeciC;
    BOOLEAN          SkinTempValid;
    BOOLEAN          Ldom7Powered;
    ULONG            ZeroRpmIdleTicks;
    WDFWORKITEM      FanRailWorkItem;
    volatile LONG    FanRailWorkQueued;
    volatile LONG    FanRailPendingOp;     /* 1=IdleOff, 2=PreSpinOn, 3=StallPowerCycle50ms */
    KEVENT           FanRailWorkIdleEvent;
    /* v6.9.0.0: EE0-safe PMK8550 ADC5 Gen3 SDAM Board Thermistors (dtbo_35 vadc@9000) */
    LONG             ApidAdcSdam;
    BOOLEAN          AdcSdamReady;
    ULONG            AdcValidMask;
    LONG             AdcSkinDeciC;
    LONG             AdcWlanDeciC;
    LONG             AdcXoDeciC;
    LONG             AdcUsbDeciC;
    LONG             AdcPmkDieDeciC;
    LONG             AdcPm8550DieDeciC;
    LONG             AdcPa1DeciC;
    LONG             AdcSideKeyDeciC;
    ULONG            AdcVphPwrMv;
    ULONG            AdcPollCount;
    ULONG            AdcFaultCount;
    /* v6.9.1.0: Race-free PMIC key 2-sample debounce + glitch telemetry + ADC unpopulated-channel auto-skip */
    ULONG            PmicKeysPendingMask;
    ULONG            PmicKeysDebounceCnt;
    volatile LONG    PmicKeyGlitchCount;
    UCHAR            AdcChanFailStreak[9];
    /* v6.10.0.0: Cross-driver PMK8550 SDAM0 (0x9000) SynchronizationEvent shared with qcadc8750 */
    HANDLE           AdcSdamLockHandle;
    PKEVENT          AdcSdamLock;
    /* v6.19.0.0: Stock RedMagicOS 11.0.17 thermal-engine.conf xo-therm CPU/GPU skin monitors */
    ULONG            XoCpuStage;           /* [SKIN_CPU_MONITOR] 0..6 stage (41..51 C) */
    ULONG            XoGpuStage;           /* [SKIN_GPU_MONITOR] 0..4 stage (41..50 C) */
} THERMAL_CTX, *PTHERMAL_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(THERMAL_CTX, GetThermalCtx)

static VOID Np05jAdcSdamLockOpen(_Inout_ PTHERMAL_CTX Ctx)
{
    UNICODE_STRING n;
    OBJECT_ATTRIBUTES oa;
    HANDLE h = NULL;
    PKEVENT ev = NULL;
    NTSTATUS st;

    if (Ctx->AdcSdamLock != NULL) {
        return;
    }
    RtlInitUnicodeString(&n, NP05J_ADC_SDAM_LOCK_NAME);
    InitializeObjectAttributes(&oa, &n, OBJ_KERNEL_HANDLE | OBJ_OPENIF | OBJ_CASE_INSENSITIVE, NULL, NULL);
    st = ZwCreateEvent(&h, EVENT_ALL_ACCESS, &oa, SynchronizationEvent, TRUE);
    if (!NT_SUCCESS(st)) {
        return;
    }
    st = ObReferenceObjectByHandle(h, EVENT_ALL_ACCESS, *ExEventObjectType, KernelMode, (PVOID *)&ev, NULL);
    if (!NT_SUCCESS(st)) {
        ZwClose(h);
        return;
    }
    Ctx->AdcSdamLockHandle = h;
    Ctx->AdcSdamLock       = ev;
}

static BOOLEAN Np05jAdcSdamLockAcquire(_In_ PTHERMAL_CTX Ctx)
{
    if (Ctx->AdcSdamLock == NULL) {
        return TRUE;
    }
    LARGE_INTEGER to;
    to.QuadPart = -(NP05J_ADC_SDAM_LOCK_WAIT_MS * 10000LL);
    return (KeWaitForSingleObject(Ctx->AdcSdamLock, Executive, KernelMode, FALSE, &to) == STATUS_SUCCESS) ? TRUE : FALSE;
}

static VOID Np05jAdcSdamLockRelease(_In_ PTHERMAL_CTX Ctx)
{
    if (Ctx->AdcSdamLock != NULL) {
        (VOID)KeSetEvent(Ctx->AdcSdamLock, IO_NO_INCREMENT, FALSE);
    }
}

static VOID Np05jAdcSdamLockClose(_Inout_ PTHERMAL_CTX Ctx)
{
    if (Ctx->AdcSdamLock != NULL) {
        ObDereferenceObject(Ctx->AdcSdamLock);
        Ctx->AdcSdamLock = NULL;
    }
    if (Ctx->AdcSdamLockHandle != NULL) {
        ZwClose(Ctx->AdcSdamLockHandle);
        Ctx->AdcSdamLockHandle = NULL;
    }
}

static VOID UpdateCpuGpuEmaLocked(_Inout_ PTHERMAL_CTX Ctx, _In_ BOOLEAN SnapDirect)
{
    LONG z0  = Ctx->ZoneTempDeciC[0];
    LONG z1  = Ctx->ZoneTempDeciC[1];
    LONG gpu = Ctx->ZoneTempDeciC[2];
    LONG die = Ctx->LastMaxTempDeciC;

    if (!Ctx->CpuGpuEmaInitialized || SnapDirect) {
        Ctx->EmaZoneDeciC[0]      = z0;
        Ctx->EmaZoneDeciC[1]      = z1;
        Ctx->EmaGpuDeciC          = gpu;
        Ctx->EmaMaxDieDeciC       = die;
        Ctx->CpuGpuEmaInitialized = TRUE;
    } else {
        /* 1.0 s discrete EMA at 250 ms active cadence: alpha = 22% (1 - 0.78^4 = 0.630 ~= 1 - 1/e) */
        Ctx->EmaZoneDeciC[0] = (Ctx->EmaZoneDeciC[0] * 78 + z0  * 22) / 100;
        Ctx->EmaZoneDeciC[1] = (Ctx->EmaZoneDeciC[1] * 78 + z1  * 22) / 100;
        Ctx->EmaGpuDeciC     = (Ctx->EmaGpuDeciC     * 78 + gpu * 22) / 100;
        Ctx->EmaMaxDieDeciC  = (Ctx->EmaMaxDieDeciC  * 78 + die * 22) / 100;
    }
}

/* Leaf-locked SPMI v7 helpers: SM8750 EE0 Observer (0x0C440000) shares a single hardware
 * CMD/STATUS/RDATA0 engine across all 1024 APIDs, so every SPMI read/write MUST serialize
 * under SpmiLock (strict lock hierarchy: HwLock -> SpmiLock, NEVER wait while holding SpmiLock). */
static __inline NTSTATUS SpmiReadByteLocked(
    _In_ PTHERMAL_CTX Ctx,
    _In_ ULONG        Apid,
    _In_ UCHAR        RegOff,
    _Out_ PUCHAR      OutVal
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

/* Atomic back-to-back double-read under one SpmiLock acquisition (~8 us) for PMIC key registers.
 * Rejects 0xFF bus noise or any transient mismatch between consecutive reads. */
static __inline NTSTATUS SpmiReadByteDoubleCheckedLocked(
    _In_ PTHERMAL_CTX Ctx,
    _In_ ULONG        Apid,
    _In_ UCHAR        RegOff,
    _Out_ PUCHAR      OutVal
    )
{
    UCHAR v1 = 0U, v2 = 0U;
    NTSTATUS st1, st2;
    if (Ctx->SpmiLock != NULL) {
        WdfSpinLockAcquire(Ctx->SpmiLock);
    }
    st1 = SpmiV7ReadByteByApid(&Ctx->Spmi, Apid, RegOff, &v1);
    st2 = NT_SUCCESS(st1) ? SpmiV7ReadByteByApid(&Ctx->Spmi, Apid, RegOff, &v2) : st1;
    if (Ctx->SpmiLock != NULL) {
        WdfSpinLockRelease(Ctx->SpmiLock);
    }
    if (!NT_SUCCESS(st1) || !NT_SUCCESS(st2)) {
        return !NT_SUCCESS(st1) ? st1 : st2;
    }
    if (v1 != v2 || v1 == 0xFFU) {
        return STATUS_DATA_ERROR;
    }
    *OutVal = v1;
    return STATUS_SUCCESS;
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
    /* v6.18.0.0: Cool-Hand Quiet Active Cooling curves (whisper 16% at 51.5C fused / ~57.5C die / 36.5C skin) */
    static const NP05J_TEMP_PT kEcoPts[]  = { {540, 0}, {575, 14}, {630, 22}, {700, 36}, {770, 56}, {830, 80}, {880, 100} };
    static const NP05J_TEMP_PT kBalPts[]  = { {485, 0}, {515, 16}, {570, 26}, {630, 38}, {700, 56}, {770, 78}, {840, 100} };
    static const NP05J_TEMP_PT kRisePts[] = { {440, 18}, {520, 32}, {600, 48}, {680, 68}, {760, 88}, {820, 100} };
    static const NP05J_TEMP_PT kDiabPts[] = { {380, 40}, {520, 56}, {620, 74}, {700, 90}, {760, 100} };

    /* 1. Multi-zone weighted thermal fusion + responsive hotspot clamp (-6.0 C) + cool-hand skin floor (36.5 C) */
    LONG fusedInstant = (Ctx->ZoneTempDeciC[0] * 15 +
                         Ctx->ZoneTempDeciC[1] * 15 +
                         Ctx->ZoneTempDeciC[2] * 35 +
                         Ctx->ZoneTempDeciC[3] * 35) / 100;
    LONG gpuSoakBias = (Ctx->ZoneTempDeciC[2] >= 530) ? 10 : 0;
    LONG gpuSoak = (Ctx->ZoneTempDeciC[2] * 70 + Ctx->ZoneTempDeciC[3] * 30) / 100 + gpuSoakBias;
    if (gpuSoak > fusedInstant) fusedInstant = gpuSoak;
    if (Ctx->LastMaxTempDeciC - 60 > fusedInstant) fusedInstant = Ctx->LastMaxTempDeciC - 60;
    if (Ctx->SkinTempValid && Ctx->SkinTempDeciC >= 365) {
        LONG skinFloor = Ctx->SkinTempDeciC + 165;
        if (skinFloor > fusedInstant) fusedInstant = skinFloor;
    }

    /* 2. Calmer asymmetric EMA (heatup=20%, cooldown=12%) + 2.0s (8 x 250ms) dT/dt slope */
    if (!Ctx->EmaInitialized) {
        Ctx->EmaTempDeciC = fusedInstant;
        for (ULONG i = 0; i < 8U; i++) Ctx->TempHistDeciC[i] = fusedInstant;
        Ctx->TempHistIdx = 0U;
        Ctx->TempSlopeDeciC = 0;
        Ctx->EmaInitialized = TRUE;
    } else if (UpdateHistory) {
        LONG alpha = (fusedInstant > Ctx->EmaTempDeciC) ? 20 : 12;
        Ctx->EmaTempDeciC = (Ctx->EmaTempDeciC * (100 - alpha) + fusedInstant * alpha) / 100;
        LONG prev2s = Ctx->TempHistDeciC[Ctx->TempHistIdx];
        Ctx->TempSlopeDeciC = Ctx->EmaTempDeciC - prev2s;
        Ctx->TempHistDeciC[Ctx->TempHistIdx] = Ctx->EmaTempDeciC;
        Ctx->TempHistIdx = (Ctx->TempHistIdx + 1U) & 7U;
    }

    ULONG slopeBoost = 0U;
    if (Ctx->TempSlopeDeciC >= 55) slopeBoost = 8U;
    else if (Ctx->TempSlopeDeciC >= 30) slopeBoost = 4U;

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

    if (Ctx->EmaTempDeciC >= 550 && duty > 0U) {
        duty += slopeBoost;
        if (duty > 100U) duty = 100U;
    }

    /* 4. Fast-charge & battery-temperature floor from cached ADSP telemetry
     *    Silent (0%) <= 12W on cool batt (<36 C); 16% whisper for >20W or (>12W & >=36 C) or >=38.5 C; 28% for >30W or >=41.5 C */
    ULONG chargeFloor = 0U;
    if (Ctx->BattAvailable != 0U) {
        LONGLONG rate64 = (LONGLONG)Ctx->BattRateMw;
        LONGLONG absRate = (rate64 < 0LL) ? -rate64 : rate64;
        BOOLEAN isCharging = ((Ctx->BattPowerState & 4U) != 0U);
        LONG xoT = ((Ctx->AdcValidMask & 0x04U) != 0U && Ctx->AdcXoDeciC > 150 && Ctx->AdcXoDeciC < 750)
                       ? Ctx->AdcXoDeciC : Ctx->BattTempDeciC;
        LONG skT = ((Ctx->AdcValidMask & 0x01U) != 0U && Ctx->AdcSkinDeciC > 150 && Ctx->AdcSkinDeciC < 750)
                       ? Ctx->AdcSkinDeciC : Ctx->SkinTempDeciC;
        /* thermal-engine.conf [virtual-sensor-0] (skin>=48C && xo>=45C) & [BATTERY_CHARGING_CTL] (41..47C) */
        if (skT >= 480 && xoT >= 450) {
            chargeFloor = 68U;
        } else if (xoT >= 470 || Ctx->BattTempDeciC >= 450) {
            chargeFloor = 58U;
        } else if (xoT >= 450 || Ctx->BattTempDeciC >= 430) {
            chargeFloor = 42U;
        } else if (xoT >= 430 || (isCharging && absRate > 30000LL) || Ctx->BattTempDeciC >= 415) {
            chargeFloor = 28U;
        } else if (xoT >= 410 || (isCharging && absRate > 20000LL) ||
                   (isCharging && absRate > 12000LL && Ctx->BattTempDeciC >= 360) ||
                   Ctx->BattTempDeciC >= 385) {
            chargeFloor = 16U;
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
        if (Ctx->SlewedDutyPct == 0U && duty < 12U && !Ctx->FastChargeCoolActive) {
            duty = 0U;
        }
        Ctx->SlewedDutyPct = duty;
        return duty;
    }

    /* 6. Asymmetric slew-rate limiter (+8% up / -3% down after 3s peak-hold) + 55% breakaway kick */
    ULONG cur = Ctx->SlewedDutyPct;
    ULONG newSlew = cur;

    if (cur == 0U) {
        if (duty < 12U && !Ctx->FastChargeCoolActive) {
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
            if (duty == 0U && newSlew < 12U) {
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
        /* soc_fan.ko @ 0xe8c: NP05J fan PWM on PM8550@1 GPIO9 (0x19000) is active-LOW!
         * Leaving EN_CTL=0 (Hi-Z) floats the input LOW and spins the fan at 100% full speed.
         * Drive GPIO9 actively HIGH with Pull-Up enabled to guarantee 0 RPM stop. */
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

/* S5-only RPMh VRM power-rail cut for pm8010m_l7 ("ldom7", 3.008V fan AVDD) via apps_rsc DRV2 AMC TCS2 */
static
VOID
CutLdom7S5Locked(
    _Inout_ PTHERMAL_CTX Ctx
    )
{
    /* SM8750 apps_rsc DRV2 (0x16520000): TCS_OFFSET=0xD00, TCS_DISTANCE=0x2A0, AMC TCS2 = 0x1240 */
    const ULONG tcs2Off = 0x0D00U + (2U * 0x02A0U);
    PUCHAR base;
    ULONG irqSt, ctrl, st, i;

    if (Ctx->Ldom7CutDone || !Ctx->FanLdom7Present || Ctx->FanLdom7Addr == 0U || Ctx->RpmhDrv2Base == NULL) {
        return;
    }

    base = (PUCHAR)Ctx->RpmhDrv2Base + tcs2Off;

    /* Wait briefly (<= 1 ms) for TCS2 IDLE before issuing VRM_ENABLE = 0 */
    for (i = 0U; i < 200U; i++) {
        st = READ_REGISTER_ULONG((PULONG)(base + 0x28U));
        if ((st & 1U) != 0U) {
            break;
        }
        KeStallExecutionProcessor(5U);
    }
    if ((READ_REGISTER_ULONG((PULONG)(base + 0x28U)) & 1U) == 0U) {
        return;
    }

    irqSt = READ_REGISTER_ULONG((PULONG)(base + 0x04U));
    if (irqSt != 0U) {
        WRITE_REGISTER_ULONG((PULONG)(base + 0x08U), irqSt);
    }

    /* CMD0: WRITE (0x00010108, RESPONSE_REQ=1), Addr = ldom7 + VRM_REG_ENABLE(+0x04), Data = 0 (OFF) */
    WRITE_REGISTER_ULONG((PULONG)(base + 0x34U), 0x00010108U);
    WRITE_REGISTER_ULONG((PULONG)(base + 0x38U), Ctx->FanLdom7Addr + 0x04U);
    WRITE_REGISTER_ULONG((PULONG)(base + 0x3CU), 0U);
    WRITE_REGISTER_ULONG((PULONG)(base + 0x20U), 1U); /* CMD_WAIT_FOR_CMPL = bit0 */
    WRITE_REGISTER_ULONG((PULONG)(base + 0x2CU), 1U); /* CMD_ENABLE = bit0 */

    /* 2-step AMC CONTROL trigger (BIT16 AMC_EN, then BIT16|BIT24 TRIGGER) */
    ctrl = READ_REGISTER_ULONG((PULONG)(base + 0x24U));
    ctrl = (ctrl & ~(1U << 24)) | (1U << 16);
    WRITE_REGISTER_ULONG((PULONG)(base + 0x24U), ctrl);
    (VOID)READ_REGISTER_ULONG((PULONG)(base + 0x24U));
    WRITE_REGISTER_ULONG((PULONG)(base + 0x24U), ctrl | (1U << 24));

    for (i = 0U; i < 400U; i++) {
        if ((READ_REGISTER_ULONG((PULONG)(base + 0x28U)) & 1U) != 0U) {
            break;
        }
        KeStallExecutionProcessor(5U);
    }
    irqSt = READ_REGISTER_ULONG((PULONG)(base + 0x04U));
    if (irqSt != 0U) {
        WRITE_REGISTER_ULONG((PULONG)(base + 0x08U), irqSt);
    }
    Ctx->Ldom7CutDone = TRUE;
}

static
VOID
ApplyEpssProfile(
    _In_ PTHERMAL_CTX Ctx,
    _In_ LONG TempDeciC
    )
{
    /* Smooth 6-stage 1.0s-EMA-filtered SM8750 thermal curves (v6.18.0.0 cool-hand thresholds):
     *   Balanced Dom0 (Perf):  Up {720, 760, 800, 840, 875, 910}, Down -30 deci-C
     *   Balanced Dom1 (Prime): Up {700, 740, 780, 820, 860, 900}, Down -35 deci-C
     *   Rise / Diablo offset thresholds by +60 / +100 deci-C respectively. */
    static const LONG  kDom0Up[6]  = { 720, 760, 800, 840, 875, 910 };
    static const LONG  kDom0Dn[6]  = { 690, 730, 770, 810, 845, 880 };
    static const ULONG kDom0Cap[7] = { 100U, 92U, 84U, 75U, 64U, 52U, 40U };

    static const LONG  kDom1Up[6]  = { 700, 740, 780, 820, 860, 900 };
    static const LONG  kDom1Dn[6]  = { 665, 705, 745, 785, 825, 865 };
    static const ULONG kDom1Cap[7] = { 100U, 92U, 84U, 74U, 64U, 52U, 38U };

    BOOLEAN displayOff = (InterlockedCompareExchange(&Ctx->DisplayOff, 0, 0) != 0);
    BOOLEAN pepOwnsDvfs = FALSE;
    NP05J_THERMAL_CAP_MSG capMsg;
    PCALLBACK_OBJECT thermalCapCb = NULL;

    WdfSpinLockAcquire(Ctx->HwLock);

    BOOLEAN bclProtect = (InterlockedCompareExchange(&Ctx->BclCriticalActive, 0, 0) != 0) ||
                         (Ctx->BattAvailable != 0U && Ctx->BattPercent <= 2U);
    NP05J_SUN_PROFILE_BOUNDS bounds;
    Np05jGetSunProfileBounds(
        Ctx->PerfProfile,
        Ctx->PowerProfileIsDc,
        displayOff ? 1U : 0U,
        &bounds);

    ULONG profCap[2]   = { bounds.Dom0CapPct,   bounds.Dom1CapPct };
    ULONG profFloor[2] = { bounds.Dom0FloorPct, bounds.Dom1FloorPct };
    if (displayOff || bclProtect) {
        profFloor[0] = 0U;
        profFloor[1] = 0U;
    }

    LONG profOffset = 0;
    if (Ctx->PerfProfile == PERF_PROFILE_RISE) {
        profOffset = 60;
    } else if (Ctx->PerfProfile == PERF_PROFILE_DIABLO) {
        profOffset = 100;
    }

    /* 1.0s-EMA-filtered per-domain thermal ceilings (smooth, spike-immune) */
    LONG emaDom0 = Ctx->CpuGpuEmaInitialized ? Ctx->EmaZoneDeciC[0] : Ctx->ZoneTempDeciC[0];
    LONG emaDom1 = Ctx->CpuGpuEmaInitialized ? Ctx->EmaZoneDeciC[1] : Ctx->ZoneTempDeciC[1];
    LONG emaDie  = Ctx->CpuGpuEmaInitialized ? Ctx->EmaMaxDieDeciC  : TempDeciC;
    LONG domTemp[2];
    domTemp[0] = (emaDom0 > (emaDie - 60)) ? emaDom0 : (emaDie - 60);
    domTemp[1] = (emaDom1 > (emaDie - 40)) ? emaDom1 : (emaDie - 40);

    /* v6.19.0.0: RedMagicOS 11.0.17 thermal-engine.conf [SKIN_CPU_MONITOR] on real pmk8550_xo_therm:
     *   41/39 C -> 2400/2841 MHz (68/64%) | 43/41 C -> 2227/2649 MHz (63/59%)
     *   45/43 C -> 1996/2438 MHz (57/55%) | 47/45 C -> 1785/2246 MHz (51/50%)
     *   49/47 C -> 1785/1958 MHz (51/44%) | 51/49 C -> 1555/1689 MHz (44/38%) */
    static const LONG  kXoCpuUp[6]   = { 410, 430, 450, 470, 490, 510 };
    static const LONG  kXoCpuDn[6]   = { 390, 410, 430, 450, 470, 490 };
    static const ULONG kXoDom0Cap[7] = { 100U, 68U, 63U, 57U, 51U, 51U, 44U };
    static const ULONG kXoDom1Cap[7] = { 100U, 64U, 59U, 55U, 50U, 44U, 38U };
    LONG xoBias = 0;
    if (Ctx->PerfProfile == PERF_PROFILE_RISE) xoBias = 40;
    else if (Ctx->PerfProfile == PERF_PROFILE_DIABLO) xoBias = 70;
    ULONG xoSt = Ctx->XoCpuStage;
    if (xoSt > 6U) xoSt = 6U;
    if ((Ctx->AdcValidMask & 0x04U) != 0U && Ctx->AdcXoDeciC > 150 && Ctx->AdcXoDeciC < 750) {
        LONG xoT = Ctx->AdcXoDeciC;
        while (xoSt < 6U && xoT >= (kXoCpuUp[xoSt] + xoBias)) xoSt++;
        while (xoSt > 0U && xoT <  (kXoCpuDn[xoSt - 1U] + xoBias)) xoSt--;
    } else {
        xoSt = 0U;
    }
    Ctx->XoCpuStage = xoSt;

    for (ULONG d = 0; d < 2U; d++) {
        const LONG *upTbl   = (d == 0U) ? kDom0Up  : kDom1Up;
        const LONG *dnTbl   = (d == 0U) ? kDom0Dn  : kDom1Dn;
        const ULONG *capTbl = (d == 0U) ? kDom0Cap : kDom1Cap;
        ULONG xoCap         = (d == 0U) ? kXoDom0Cap[xoSt] : kXoDom1Cap[xoSt];

        ULONG st = Ctx->ThermalThrottleStage[d];
        if (st > 6U) st = 6U;
        while (st < 6U && domTemp[d] >= (upTbl[st] + profOffset)) st++;
        while (st > 0U && domTemp[d] <  (dnTbl[st - 1U] + profOffset)) st--;
        Ctx->ThermalThrottleStage[d] = st;

        ULONG effCap = profCap[d];
        if (displayOff) {
            ULONG dispCap = (d == 0U) ? 20U : 0U;
            if (effCap > dispCap) effCap = dispCap;
        }
        if (capTbl[st] < effCap) effCap = capTbl[st];
        if (xoCap < effCap) effCap = xoCap;
        if (Ctx->CoreArb.EvalCount > 0U) {
            ULONG arbCap = (d == 0U) ? Ctx->CoreArb.LastOut.PerfCapPct : Ctx->CoreArb.LastOut.PrimeCapPct;
            if (arbCap <= 100U && arbCap < effCap) {
                effCap = arbCap;
            }
        }
        if (bclProtect) {
            ULONG bclCap = (d == 0U) ? 60U : 35U;
            if (effCap > bclCap) effCap = bclCap;
        }
        ULONG effFloor = (profFloor[d] > effCap) ? effCap : profFloor[d];
        if (bclProtect || displayOff) effFloor = 0U;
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
    if (TempDeciC >= 820 || bclProtect) {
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

static __inline UCHAR PonGetPwrKeyBit(_In_ const THERMAL_CTX *Ctx)
{
    return Ctx->PonIsGen3 ? PON_GEN3_PWRKEY_RT_BIT : PON_GEN2_PWRKEY_RT_BIT;
}

static VOID PonClearPwrKeyLatchLocked(_Inout_ PTHERMAL_CTX Ctx)
{
    if (Ctx->PonVerified && Ctx->PonLatchArmed && Ctx->ApidPon >= 0) {
        (VOID)SpmiWriteByteLocked(Ctx, (ULONG)Ctx->ApidPon, PMIC_PON_INT_LATCHED_CLR, PonGetPwrKeyBit(Ctx));
    }
}

/* Arm PMK8550 pon_hlos@1300 (EE0-owned APID) hardware rising-edge latch on KPDPWR_N (+0x11/+0x12/+0x13/+0x14/+0x15).
 * Ensures even a 20 ms quick Power Button tap during Windows 11 Restricted Standby / Austerity Mode
 * (where kernel timers coalesce to 400-1500 ms) stays latched in PMIC silicon (+0x18 INT_LATCHED_STS)! */
static VOID PonArmPwrKeyEdgeLatch(_Inout_ PTHERMAL_CTX Ctx)
{
    UCHAR pwrBit;
    UCHAR setType = 0U, polHi = 0U, polLo = 0U;

    if (!Ctx->PonVerified || Ctx->ApidPon < 0 || !SpmiV7IsApidOwnedByEe0(&Ctx->Spmi, (ULONG)Ctx->ApidPon)) {
        return;
    }
    pwrBit = PonGetPwrKeyBit(Ctx);
    (VOID)SpmiReadByteLocked(Ctx, (ULONG)Ctx->ApidPon, PMIC_PON_INT_SET_TYPE, &setType);
    (VOID)SpmiReadByteLocked(Ctx, (ULONG)Ctx->ApidPon, PMIC_PON_INT_POLARITY_HIGH, &polHi);
    (VOID)SpmiReadByteLocked(Ctx, (ULONG)Ctx->ApidPon, PMIC_PON_INT_POLARITY_LOW, &polLo);
    if (NT_SUCCESS(SpmiWriteByteLocked(Ctx, (ULONG)Ctx->ApidPon, PMIC_PON_INT_SET_TYPE, (UCHAR)(setType | pwrBit))) &&
        NT_SUCCESS(SpmiWriteByteLocked(Ctx, (ULONG)Ctx->ApidPon, PMIC_PON_INT_POLARITY_HIGH, (UCHAR)(polHi | pwrBit))) &&
        NT_SUCCESS(SpmiWriteByteLocked(Ctx, (ULONG)Ctx->ApidPon, PMIC_PON_INT_POLARITY_LOW, (UCHAR)(polLo & (UCHAR)~pwrBit))) &&
        NT_SUCCESS(SpmiWriteByteLocked(Ctx, (ULONG)Ctx->ApidPon, PMIC_PON_INT_LATCHED_CLR, pwrBit)) &&
        NT_SUCCESS(SpmiWriteByteLocked(Ctx, (ULONG)Ctx->ApidPon, PMIC_PON_INT_EN_SET, pwrBit))) {
        Ctx->PonLatchArmed = TRUE;
    }
}

static
ULONG
PollPmicKeysRead(
    _Inout_ PTHERMAL_CTX Ctx,
    _In_    ULONG        PrevMask,
    _In_    BOOLEAN      DisplayOff,
    _Out_   PUCHAR       OutPonSts,
    _Out_   PUCHAR       OutVolUpSts
    )
{
    ULONG mask = 0;
    UCHAR val = 0;
    *OutPonSts = Ctx->LastPonRtSts;
    *OutVolUpSts = Ctx->LastVolUpSts;

    if (Ctx->PonVerified && Ctx->ApidPon >= 0) {
        UCHAR pwrBit = PonGetPwrKeyBit(Ctx);
        if (NT_SUCCESS(SpmiReadByteDoubleCheckedLocked(Ctx, (ULONG)Ctx->ApidPon, PMIC_PON_INT_RT_STS, &val))) {
            *OutPonSts = val;
            if (Ctx->PonIsGen3) {
                if (val & PON_GEN3_PWRKEY_RT_BIT) mask |= NP05J_PMIC_KEY_POWER_BIT;
                if (val & PON_GEN3_RESIN_RT_BIT)  mask |= NP05J_PMIC_KEY_VOLDOWN_BIT;
            } else {
                if (val & PON_GEN2_PWRKEY_RT_BIT) mask |= NP05J_PMIC_KEY_POWER_BIT;
                if (val & PON_GEN2_RESIN_RT_BIT)  mask |= NP05J_PMIC_KEY_VOLDOWN_BIT;
            }
        } else {
            /* Preserve previous stable PON bits on transient read/mismatch error (never fake release!) */
            InterlockedIncrement(&Ctx->PmicKeyGlitchCount);
            mask |= (PrevMask & (NP05J_PMIC_KEY_POWER_BIT | NP05J_PMIC_KEY_VOLDOWN_BIT));
        }

        /* v6.14.0.0: Hardware-latched Power Button capture for Windows 11 Restricted Standby / Austerity Mode */
        if (Ctx->PonLatchArmed) {
            UCHAR latched = 0U;
            if (NT_SUCCESS(SpmiReadByteDoubleCheckedLocked(Ctx, (ULONG)Ctx->ApidPon, PMIC_PON_INT_LATCHED_STS, &latched)) &&
                (latched & pwrBit) != 0U) {
                (VOID)SpmiWriteByteLocked(Ctx, (ULONG)Ctx->ApidPon, PMIC_PON_INT_LATCHED_CLR, pwrBit);
                if (DisplayOff && (mask & NP05J_PMIC_KEY_POWER_BIT) == 0U &&
                    (PrevMask & NP05J_PMIC_KEY_POWER_BIT) == 0U) {
                    ULONGLONG now100ns = KeQueryInterruptTime();
                    if (now100ns >= Ctx->DisplayOffSince100ns + PON_STANDBY_LATCH_GUARD_100NS) {
                        mask |= NP05J_PMIC_KEY_POWER_BIT;
                        InterlockedIncrement(&Ctx->PonLatchWakeHits);
                    }
                }
            }
        }
    }
    if (Ctx->VolUpVerified && Ctx->ApidVolUp >= 0) {
        if (NT_SUCCESS(SpmiReadByteDoubleCheckedLocked(Ctx, (ULONG)Ctx->ApidVolUp, PMIC_GPIO_STATUS1, &val))) {
            *OutVolUpSts = val;
            if ((val & 0x80U) != 0U && (val & 0x01U) == 0U) {
                mask |= NP05J_PMIC_KEY_VOLUP_BIT;
            }
        } else {
            InterlockedIncrement(&Ctx->PmicKeyGlitchCount);
            mask |= (PrevMask & NP05J_PMIC_KEY_VOLUP_BIT);
        }
    }
    return mask;
}

static
VOID
SpmiV7QuiesceAndArmPonPic(
    _Inout_ PTHERMAL_CTX Ctx,
    _In_    BOOLEAN      ArmPon,
    _Out_opt_ PULONG     OutPrePendingCnt,
    _Out_opt_ PULONG     OutFirstPendingApid
    )
{
    ULONG preCnt = 0U;
    ULONG firstApid = 0xFFFFFFFFU;
    PUCHAR chnls = (PUCHAR)Ctx->Spmi.ChnlsBase;
    PUCHAR intr  = (PUCHAR)Ctx->SpmiIntrBase;

    if (OutPrePendingCnt != NULL) *OutPrePendingCnt = 0U;
    if (OutFirstPendingApid != NULL) *OutFirstPendingApid = 0xFFFFFFFFU;
    if (chnls == NULL || intr == NULL) {
        return;
    }

    /* Sweep all 32 EE0 OWNER0_ACC_STATUS words (APIDs 0..1023): clear stale EE0 IRQs and mask
     * non-PON unhandled EE0 peripherals so level-triggered GSIV 778 can NEVER storm. */
    for (ULONG w = 0U; w < 32U; w++) {
        ULONG acc = READ_REGISTER_ULONG((PULONG)(intr + (w * 4U)));
        while (acc != 0U) {
            ULONG b = 0U;
            while (((acc >> b) & 1U) == 0U && b < 32U) b++;
            acc &= ~(1U << b);
            ULONG apid = (w * 32U) + b;
            preCnt++;
            if (firstApid == 0xFFFFFFFFU) firstApid = apid;
            if ((Ctx->Ee0ApidBitmap[w] & (1U << b)) != 0U &&
                (((SIZE_T)apid * 0x1000U) + 0x10CU) <= Ctx->Spmi.ChnlsLen) {
                PUCHAR base = chnls + ((SIZE_T)apid * 0x1000U);
                ULONG st = READ_REGISTER_ULONG((PULONG)(base + SPMI_V7_PIC_IRQ_STATUS_OFF));
                WRITE_REGISTER_ULONG((PULONG)(base + SPMI_V7_PIC_IRQ_CLEAR_OFF), (st != 0U) ? st : 0xFFU);
                if (!ArmPon || (LONG)apid != Ctx->ApidPon) {
                    WRITE_REGISTER_ULONG((PULONG)(base + SPMI_V7_PIC_ACC_ENABLE_OFF), 0U);
                }
            }
        }
    }

    if (Ctx->PonVerified && Ctx->ApidPon >= 0 && (ULONG)Ctx->ApidPon < SPMI_V7_MAX_APIDS) {
        ULONG apid = (ULONG)Ctx->ApidPon;
        ULONG w = apid / 32U, b = apid % 32U;
        if ((Ctx->Ee0ApidBitmap[w] & (1U << b)) != 0U &&
            (((SIZE_T)apid * 0x1000U) + 0x10CU) <= Ctx->Spmi.ChnlsLen) {
            PUCHAR base = chnls + ((SIZE_T)apid * 0x1000U);
            ULONG st = READ_REGISTER_ULONG((PULONG)(base + SPMI_V7_PIC_IRQ_STATUS_OFF));
            WRITE_REGISTER_ULONG((PULONG)(base + SPMI_V7_PIC_IRQ_CLEAR_OFF), (st != 0U) ? st : 0xFFU);
            WRITE_REGISTER_ULONG((PULONG)(base + SPMI_V7_PIC_ACC_ENABLE_OFF), ArmPon ? 1U : 0U);
            KeMemoryBarrier();
        }
    }

    if (OutPrePendingCnt != NULL) *OutPrePendingCnt = preCnt;
    if (OutFirstPendingApid != NULL) *OutFirstPendingApid = firstApid;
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

    if (!ctx->SpmiIrqAssigned) {
        InterlockedIncrement(&ctx->TachPulseCount);
        return TRUE;
    }

    if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0 ||
        ctx->SpmiIntrBase == NULL || ctx->Spmi.ChnlsBase == NULL) {
        return FALSE;
    }

    PUCHAR intr  = (PUCHAR)ctx->SpmiIntrBase;
    PUCHAR chnls = (PUCHAR)ctx->Spmi.ChnlsBase;
    BOOLEAN claimed  = FALSE;
    BOOLEAN ponFired = FALSE;

    /* Fast path: check PMK8550 pon_hlos@1300 APID first */
    if (ctx->PonVerified && ctx->ApidPon >= 0 && (ULONG)ctx->ApidPon < SPMI_V7_MAX_APIDS) {
        ULONG apid = (ULONG)ctx->ApidPon;
        ULONG w = apid / 32U, b = apid % 32U;
        ULONG acc = READ_REGISTER_ULONG((PULONG)(intr + (w * 4U)));
        if ((acc & (1U << b)) != 0U &&
            (ctx->Ee0ApidBitmap[w] & (1U << b)) != 0U &&
            (((SIZE_T)apid * 0x1000U) + 0x10CU) <= ctx->Spmi.ChnlsLen) {
            PUCHAR base = chnls + ((SIZE_T)apid * 0x1000U);
            ULONG st = READ_REGISTER_ULONG((PULONG)(base + SPMI_V7_PIC_IRQ_STATUS_OFF));
            WRITE_REGISTER_ULONG((PULONG)(base + SPMI_V7_PIC_IRQ_CLEAR_OFF), (st != 0U) ? st : 0xFFU);
            KeMemoryBarrier();
            claimed  = TRUE;
            ponFired = TRUE;
        }
    }

    /* Level-triggered safety sweep: clear & mask any other asserted EE0 APID so GSIV 778 never storms */
    for (ULONG w = 0U; w < 32U; w++) {
        ULONG acc = READ_REGISTER_ULONG((PULONG)(intr + (w * 4U)));
        while (acc != 0U) {
            ULONG b = 0U;
            while (((acc >> b) & 1U) == 0U && b < 32U) b++;
            acc &= ~(1U << b);
            ULONG apid = (w * 32U) + b;
            if ((ctx->Ee0ApidBitmap[w] & (1U << b)) != 0U &&
                (((SIZE_T)apid * 0x1000U) + 0x10CU) <= ctx->Spmi.ChnlsLen) {
                PUCHAR base = chnls + ((SIZE_T)apid * 0x1000U);
                ULONG st = READ_REGISTER_ULONG((PULONG)(base + SPMI_V7_PIC_IRQ_STATUS_OFF));
                WRITE_REGISTER_ULONG((PULONG)(base + SPMI_V7_PIC_IRQ_CLEAR_OFF), (st != 0U) ? st : 0xFFU);
                if ((LONG)apid != ctx->ApidPon) {
                    WRITE_REGISTER_ULONG((PULONG)(base + SPMI_V7_PIC_ACC_ENABLE_OFF), 0U);
                    InterlockedIncrement(&ctx->SpmiOtherMaskedCount);
                } else {
                    ponFired = TRUE;
                }
                claimed = TRUE;
            }
        }
    }
    if (claimed) {
        KeMemoryBarrier();
    }
    if (ponFired) {
        InterlockedIncrement(&ctx->SpmiPonIrqCount);
        (VOID)WdfInterruptQueueDpcForIsr(Interrupt);
    }
    return claimed;
}

static
VOID
ThermalArmNextTimerLocked(
    _Inout_ PTHERMAL_CTX Ctx,
    _In_    BOOLEAN      DebouncingKeys,
    _In_    BOOLEAN      ForceFastPoll
    )
{
    if (InterlockedCompareExchange(&Ctx->PowerDown, 0, 0) != 0) {
        return;
    }

    BOOLEAN dispOff = (InterlockedCompareExchange(&Ctx->DisplayOff, 0, 0) != 0);
    BOOLEAN spmiIrq = (InterlockedCompareExchange(&Ctx->SpmiIrqActive, 0, 0) != 0) &&
                      Ctx->PonVerified && (Ctx->ApidPon >= 0);
    BOOLEAN keysIdle = !DebouncingKeys &&
                       (Ctx->LastPmicKeys == 0U) &&
                       (Ctx->PmicKeysPendingMask == 0U) &&
                       (Ctx->PmicKeysDebounceCnt == 0U);
    BOOLEAN fanIdle = (Ctx->AppliedDutyPct == 0U) &&
                      !Ctx->FanPwmRunning &&
                      !Ctx->Ldom7Powered &&
                      (Ctx->StallRecoveryPhase == 0U) &&
                      (InterlockedCompareExchange(&Ctx->FanRailWorkQueued, 0, 0) == 0);
    BOOLEAN guardExpired = (KeQueryInterruptTime() >= (Ctx->DisplayOffSince100ns + PON_STANDBY_LATCH_GUARD_100NS));
    BOOLEAN noPendingFast = (InterlockedCompareExchange(&Ctx->ForceFastThermalUpdate, 0, 0) == 0);

    if (!ForceFastPoll && dispOff && spmiIrq && keysIdle && fanIdle &&
        guardExpired && noPendingFast && Ctx->StandbyQuietLatchCleared &&
        Ctx->StandbyTimer != NULL) {
        if (Ctx->PollTimer != NULL) {
            (VOID)WdfTimerStop(Ctx->PollTimer, FALSE);
        }
        (VOID)WdfTimerStart(Ctx->StandbyTimer, WDF_REL_TIMEOUT_IN_MS(STANDBY_COALESCED_POLL_MS));
        return;
    }

    if (Ctx->StandbyTimer != NULL) {
        (VOID)WdfTimerStop(Ctx->StandbyTimer, FALSE);
    }
    if (Ctx->PollTimer != NULL) {
        ULONG nextMs = ForceFastPoll
            ? DEBOUNCE_POLL_MS
            : (DebouncingKeys ? DEBOUNCE_POLL_MS : ((!dispOff || !keysIdle || !fanIdle) ? FAST_POLL_MS : IDLE_POLL_MS));
        (VOID)WdfTimerStart(Ctx->PollTimer, WDF_REL_TIMEOUT_IN_MS(nextMs));
    }
}

static
VOID
TachEvtDpc(
    _In_ WDFINTERRUPT Interrupt,
    _In_ WDFOBJECT    AssociatedObject
    )
{
    PTHERMAL_CTX ctx = GetThermalCtx((WDFDEVICE)AssociatedObject);
    UNREFERENCED_PARAMETER(Interrupt);

    if (ctx == NULL || InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0) {
        return;
    }

    /* Clear PMK8550 pon_hlos peripheral latch so next press arms a fresh SPMI IRQ packet */
    PonClearPwrKeyLatchLocked(ctx);

    BOOLEAN displayOff = (InterlockedCompareExchange(&ctx->DisplayOff, 0, 0) != 0);
    if (displayOff) {
        ULONGLONG now100ns = KeQueryInterruptTime();
        if (now100ns >= ctx->DisplayOffSince100ns + PON_STANDBY_LATCH_GUARD_100NS) {
            BOOLEAN keysChanged = FALSE;
            ULONG committedKeys = 0U;
            WdfSpinLockAcquire(ctx->HwLock);
            if ((ctx->LastPmicKeys & NP05J_PMIC_KEY_POWER_BIT) == 0U) {
                ctx->LastPmicKeys        |= NP05J_PMIC_KEY_POWER_BIT;
                ctx->PmicKeysPendingMask  = ctx->LastPmicKeys;
                ctx->PmicKeysDebounceCnt  = 0U;
                committedKeys             = ctx->LastPmicKeys;
                keysChanged               = TRUE;
            }
            WdfSpinLockRelease(ctx->HwLock);
            if (keysChanged) {
                InterlockedIncrement(&ctx->SpmiPonWakeCount);
                if (ctx->PmicKeysCb != NULL) {
                    ExNotifyCallback(ctx->PmicKeysCb, (PVOID)(ULONG_PTR)committedKeys, NULL);
                }
            }
        }
    }

    /* Cancel StandbyTimer and kick PollTimer (25 ms) under HwLock to track release / active press cleanly */
    WdfSpinLockAcquire(ctx->HwLock);
    ThermalArmNextTimerLocked(ctx, TRUE, TRUE);
    WdfSpinLockRelease(ctx->HwLock);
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
    if (ctx->SpmiIrqAssigned) {
        SpmiV7QuiesceAndArmPonPic(ctx, TRUE, NULL, NULL);
        InterlockedExchange(&ctx->SpmiIrqActive, 1L);
    } else {
        ctx->TachInterruptActive = TRUE;
    }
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
    if (ctx->SpmiIrqAssigned) {
        InterlockedExchange(&ctx->SpmiIrqActive, 0L);
        SpmiV7QuiesceAndArmPonPic(ctx, FALSE, NULL, NULL);
        if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0 && ctx->HwLock != NULL) {
            WdfSpinLockAcquire(ctx->HwLock);
            ThermalArmNextTimerLocked(ctx, FALSE, FALSE);
            WdfSpinLockRelease(ctx->HwLock);
        }
    } else {
        ctx->TachInterruptActive = FALSE;
    }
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
            if (offVal != 0L) {
                ctx->DisplayOffSince100ns = KeQueryInterruptTime();
                PonClearPwrKeyLatchLocked(ctx);
                WdfSpinLockAcquire(ctx->HwLock);
                ctx->StandbyQuietLatchCleared = FALSE;
                WdfSpinLockRelease(ctx->HwLock);
            }
            InterlockedExchange(&ctx->ForceFastThermalUpdate, 1);
            InterlockedExchange(&ctx->GpuClampUrgent, 1);
            if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0 && ctx->HwLock != NULL) {
                WdfSpinLockAcquire(ctx->HwLock);
                ThermalArmNextTimerLocked(ctx, FALSE, FALSE);
                WdfSpinLockRelease(ctx->HwLock);
            }
        }
        ScheduleGpuClampWork(ctx);
    }
    return STATUS_SUCCESS;
}

/* ============================================================================
 * Live GPU Freq & BW Clamps via qcdxkm8480 ZwNotifyChangeKey (v6.11.0.0)
 *   Keys:
 *     ...\00XX\Miniport\GRAPHICS\DCVS\GRAPHICS_FREQ_CONTROL ([P0..P8], never P9)
 *     ...\00XX\Miniport\GRAPHICS\DCVS\GRAPHICS_BW_CONTROL   ([P0..P10], never P11)
 *   Values:
 *     AlgMinClampPstate (ceiling) & AlgMaxClampPstate (floor), updated in strict
 *     ordering-safe sequence (Min <= Max at every registry write).
 * ============================================================================ */
static
VOID
ComputeGpuClampTargetsLocked(
    _Inout_ PTHERMAL_CTX Ctx,
    _Out_   PULONG       OutFreqMin,
    _Out_   PULONG       OutFreqMax,
    _Out_   PULONG       OutBwMin,
    _Out_   PULONG       OutBwMax
    )
{
    /* v6.10.0.0: Decouple GPU thermal clamp from raw Prime CPU spikes using 1.0s EMA GPU + Skin floor.
     * Incorporate overall die EMA only when die >= 84.0 C (-8.0 C offset). */
    LONG emaGpu  = Ctx->CpuGpuEmaInitialized ? Ctx->EmaGpuDeciC    : Ctx->ZoneTempDeciC[2];
    LONG emaDie  = Ctx->CpuGpuEmaInitialized ? Ctx->EmaMaxDieDeciC : Ctx->LastMaxTempDeciC;
    LONG skinEff = Ctx->SkinTempValid ? (Ctx->SkinTempDeciC + 300) : 0;
    LONG gpuEff  = (emaGpu > skinEff) ? emaGpu : skinEff;
    if (emaDie >= 840) {
        LONG dieContrib = emaDie - 80;
        if (dieContrib > gpuEff) {
            gpuEff = dieContrib;
        }
    }
    LONG t    = gpuEff;
    ULONG st  = Ctx->GpuClampStage;
    BOOLEAN displayOff = (InterlockedCompareExchange(&Ctx->DisplayOff, 0, 0) != 0);
    BOOLEAN bclProtect = (InterlockedCompareExchange(&Ctx->BclCriticalActive, 0, 0) != 0) ||
                         (Ctx->BattAvailable != 0U && Ctx->BattPercent <= 2U);
    ULONG thermFreqMin = 0U;

    if (!displayOff) {
        if (Ctx->PerfProfile == PERF_PROFILE_ECO) {
            /* v6.11.0.0: 4 thermal stages scale smoothly into P7 (222 MHz, AC st=4 / DC st=3) and P8 (160 MHz, DC st=4) */
            if (st > 4U) st = 4U;
            if (st < 1U && t >= 660) st = 1U;
            if (st < 2U && t >= 720) st = 2U;
            if (st < 3U && t >= 780) st = 3U;
            if (st < 4U && t >= 840) st = 4U;
            if (st >= 4U && t <= 800) st = 3U;
            if (st >= 3U && t <= 740) st = 2U;
            if (st >= 2U && t <= 680) st = 1U;
            if (st >= 1U && t <= 620) st = 0U;
            Ctx->GpuClampStage = st;
            thermFreqMin = (Ctx->PowerProfileIsDc ? 4U : 3U) + st;
            if (thermFreqMin > NP05J_GPU_FREQ_MAX_VALID_PSTATE) {
                thermFreqMin = NP05J_GPU_FREQ_MAX_VALID_PSTATE;
            }
        } else if (Ctx->PerfProfile == PERF_PROFILE_RISE) {
            if (st > 3U) st = 3U;
            if (st < 1U && t >= 820) st = 1U;
            if (st < 2U && t >= 870) st = 2U;
            if (st < 3U && t >= 910) st = 3U;
            if (st >= 3U && t <= 870) st = 2U;
            if (st >= 2U && t <= 830) st = 1U;
            if (st >= 1U && t <= 780) st = 0U;
            Ctx->GpuClampStage = st;
            thermFreqMin = st;
        } else if (Ctx->PerfProfile == PERF_PROFILE_DIABLO) {
            if (st > 2U) st = 2U;
            if (st < 1U && t >= 880) st = 1U;
            if (st < 2U && t >= 920) st = 2U;
            if (st >= 2U && t <= 880) st = 1U;
            if (st >= 1U && t <= 840) st = 0U;
            Ctx->GpuClampStage = st;
            thermFreqMin = st;
        } else {
            /* Balanced: Up {760, 810, 850, 890} / Down {710, 760, 800, 840} deci-C (5.0 C hysteresis) */
            if (st > 4U) st = 4U;
            if (st < 1U && t >= 760) st = 1U;
            if (st < 2U && t >= 810) st = 2U;
            if (st < 3U && t >= 850) st = 3U;
            if (st < 4U && t >= 890) st = 4U;
            if (st >= 4U && t <= 840) st = 3U;
            if (st >= 3U && t <= 800) st = 2U;
            if (st >= 2U && t <= 760) st = 1U;
            if (st >= 1U && t <= 710) st = 0U;
            Ctx->GpuClampStage = st;
            thermFreqMin = st;
        }

        /* v6.19.0.0: RedMagicOS 11.0.17 thermal-engine.conf [SKIN_GPU_MONITOR] on real pmk8550_xo_therm:
         *   41/40 C -> 832 MHz (P3) | 43/41 C -> 607 MHz (~P4 660 MHz)
         *   47/43 C -> 525 MHz (~P5 443 MHz) | 50/47 C -> 342 MHz (P6) */
        static const LONG  kXoGpuUp[4] = { 410, 430, 470, 500 };
        static const LONG  kXoGpuDn[4] = { 400, 410, 430, 470 };
        static const ULONG kXoGpuPs[5] = { 0U, 3U, 4U, 5U, 6U };
        LONG xoGpuBias = 0;
        if (Ctx->PerfProfile == PERF_PROFILE_RISE) xoGpuBias = 40;
        else if (Ctx->PerfProfile == PERF_PROFILE_DIABLO) xoGpuBias = 60;
        ULONG xg = Ctx->XoGpuStage;
        if (xg > 4U) xg = 4U;
        if ((Ctx->AdcValidMask & 0x04U) != 0U && Ctx->AdcXoDeciC > 150 && Ctx->AdcXoDeciC < 750) {
            LONG xoT = Ctx->AdcXoDeciC;
            while (xg < 4U && xoT >= (kXoGpuUp[xg] + xoGpuBias)) xg++;
            while (xg > 0U && xoT <  (kXoGpuDn[xg - 1U] + xoGpuBias)) xg--;
        } else {
            xg = 0U;
        }
        Ctx->XoGpuStage = xg;
        if (kXoGpuPs[xg] > thermFreqMin) {
            thermFreqMin = kXoGpuPs[xg];
        }
    }

    uint32_t fMin = 0U, fMax = NP05J_GPU_FREQ_MAX_VALID_PSTATE;
    uint32_t bMin = 0U, bMax = NP05J_GPU_BW_MAX_VALID_PSTATE;
    Np05jComposeGpuClamps(
        Ctx->PerfProfile,
        Ctx->PowerProfileIsDc,
        displayOff ? 1U : 0U,
        bclProtect ? 1U : 0U,
        thermFreqMin,
        &fMin, &fMax, &bMin, &bMax);

    Ctx->GpuFreqTargetMin = fMin;
    Ctx->GpuFreqTargetMax = fMax;
    Ctx->GpuBwTargetMin   = bMin;
    Ctx->GpuBwTargetMax   = bMax;

    *OutFreqMin = fMin;
    *OutFreqMax = fMax;
    *OutBwMin   = bMin;
    *OutBwMax   = bMax;
}

/* Resolve the ACTIVE Adreno 830 class subkey (e.g. 0021) directly from PnP Enum\...\Driver
 * instead of stopping at stale leftover 0000! Fallback: descending scan 0099..0000. */
static
LONG
ResolveActiveGpuClassKeyIndexPassive(
    VOID
    )
{
    static const PCWSTR kEnumPaths[] = {
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Enum\\ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8\\0",
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Enum\\ACPI\\QCOM0F36\\0"
    };
    static const WCHAR kClassPrefix[] =
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\";
    static const WCHAR kProbeSuf[] = L"\\Miniport\\GRAPHICS\\A8x";
    WCHAR pathBuf[200];

    for (ULONG p = 0U; p < ARRAYSIZE(kEnumPaths); p++) {
        UNICODE_STRING enumPath, valName;
        OBJECT_ATTRIBUTES oa;
        HANDLE hEnum = NULL;
        RtlInitUnicodeString(&enumPath, kEnumPaths[p]);
        InitializeObjectAttributes(&oa, &enumPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        if (NT_SUCCESS(ZwOpenKey(&hEnum, KEY_READ, &oa)) && hEnum != NULL) {
            UCHAR infoBuf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + 160];
            ULONG resLen = 0;
            RtlInitUnicodeString(&valName, L"Driver");
            if (NT_SUCCESS(ZwQueryValueKey(hEnum, &valName, KeyValuePartialInformation,
                                           infoBuf, sizeof(infoBuf), &resLen))) {
                PKEY_VALUE_PARTIAL_INFORMATION kv = (PKEY_VALUE_PARTIAL_INFORMATION)infoBuf;
                if (kv->Type == REG_SZ && kv->DataLength >= 8U) {
                    const WCHAR *s = (const WCHAR *)kv->Data;
                    ULONG wLen = kv->DataLength / sizeof(WCHAR);
                    while (wLen > 0U && s[wLen - 1U] == L'\0') {
                        wLen--;
                    }
                    /* Parse trailing 4-digit slot after '\\', e.g. "{4d36...}\\0021" */
                    LONG slash = -1;
                    for (LONG i = (LONG)wLen - 1; i >= 0; i--) {
                        if (s[i] == L'\\') {
                            slash = i;
                            break;
                        }
                    }
                    if (slash >= 0 && (ULONG)(slash + 5) == wLen) {
                        LONG parsed = 0;
                        BOOLEAN ok = TRUE;
                        for (LONG j = 1; j <= 4; j++) {
                            WCHAR ch = s[slash + j];
                            if (ch < L'0' || ch > L'9') {
                                ok = FALSE;
                                break;
                            }
                            parsed = (parsed * 10) + (LONG)(ch - L'0');
                        }
                        if (ok && parsed >= 0 && parsed <= 9999) {
                            HANDLE hProbe = NULL;
                            UNICODE_STRING probePath;
                            OBJECT_ATTRIBUTES poa;
                            SIZE_T pLen = ARRAYSIZE(kClassPrefix) - 1U;
                            SIZE_T sLen = ARRAYSIZE(kProbeSuf) - 1U;
                            RtlCopyMemory(pathBuf, kClassPrefix, pLen * sizeof(WCHAR));
                            pathBuf[pLen + 0U] = (WCHAR)(L'0' + ((parsed / 1000) % 10));
                            pathBuf[pLen + 1U] = (WCHAR)(L'0' + ((parsed / 100) % 10));
                            pathBuf[pLen + 2U] = (WCHAR)(L'0' + ((parsed / 10) % 10));
                            pathBuf[pLen + 3U] = (WCHAR)(L'0' + (parsed % 10));
                            RtlCopyMemory(&pathBuf[pLen + 4U], kProbeSuf, (sLen + 1U) * sizeof(WCHAR));
                            RtlInitUnicodeString(&probePath, pathBuf);
                            InitializeObjectAttributes(&poa, &probePath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
                            if (NT_SUCCESS(ZwOpenKey(&hProbe, KEY_READ, &poa))) {
                                ZwClose(hProbe);
                                ZwClose(hEnum);
                                return parsed;
                            }
                        }
                    }
                }
            }
            ZwClose(hEnum);
        }
    }

    /* Fallback: scan DESCENDING 0099..0000 so newest GPU install slot wins over stale 0000 */
    for (LONG idx = 99; idx >= 0; idx--) {
        HANDLE hProbe = NULL;
        UNICODE_STRING keyPath;
        OBJECT_ATTRIBUTES oa;
        SIZE_T pLen = ARRAYSIZE(kClassPrefix) - 1U;
        SIZE_T sLen = ARRAYSIZE(kProbeSuf) - 1U;
        RtlCopyMemory(pathBuf, kClassPrefix, pLen * sizeof(WCHAR));
        pathBuf[pLen + 0U] = L'0';
        pathBuf[pLen + 1U] = L'0';
        pathBuf[pLen + 2U] = (WCHAR)(L'0' + (idx / 10));
        pathBuf[pLen + 3U] = (WCHAR)(L'0' + (idx % 10));
        RtlCopyMemory(&pathBuf[pLen + 4U], kProbeSuf, (sLen + 1U) * sizeof(WCHAR));
        RtlInitUnicodeString(&keyPath, pathBuf);
        InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        if (NT_SUCCESS(ZwOpenKey(&hProbe, KEY_READ, &oa))) {
            ZwClose(hProbe);
            return idx;
        }
    }
    return -1;
}

static
NTSTATUS
WriteGpuClampPairPassive(
    _Inout_ PTHERMAL_CTX Ctx,
    _In_    PCWSTR       SubkeySuffix,
    _In_    ULONG        CurMin,
    _In_    ULONG        CurMax,
    _In_    ULONG        NewMin,
    _In_    ULONG        NewMax,
    _In_    ULONG        MaxValidPstate,
    _Out_   PULONG       OutAppliedMin,
    _Out_   PULONG       OutAppliedMax,
    _Out_   PBOOLEAN     OutDidWrite
    )
{
    WCHAR pathBuf[240];
    UNICODE_STRING keyPath;
    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;
    ULONG disp = 0;
    NTSTATUS st = STATUS_SUCCESS;
    NP05J_GPU_CLAMP_WRITE_PLAN plan;
    ULONG curMin = CurMin, curMax = CurMax;

    *OutAppliedMin = CurMin;
    *OutAppliedMax = CurMax;
    *OutDidWrite   = FALSE;

    Np05jPlanGpuClampWrites(CurMin, CurMax, NewMin, NewMax, MaxValidPstate, &plan);
    if (plan.Count == 0U) {
        return STATUS_SUCCESS;
    }

    if (Ctx->GpuClampKeyIndex < 0) {
        Ctx->GpuClampKeyIndex = ResolveActiveGpuClassKeyIndexPassive();
    }
    if (Ctx->GpuClampKeyIndex < 0) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    {
        static const WCHAR prefix[] =
            L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\";
        SIZE_T pLen = ARRAYSIZE(prefix) - 1U;
        SIZE_T sLen = 0U;
        LONG idx = Ctx->GpuClampKeyIndex;
        while (SubkeySuffix[sLen] != L'\0') {
            sLen++;
        }
        if (pLen + 4U + sLen + 1U > ARRAYSIZE(pathBuf)) {
            return STATUS_BUFFER_OVERFLOW;
        }
        RtlCopyMemory(pathBuf, prefix, pLen * sizeof(WCHAR));
        pathBuf[pLen + 0U] = (WCHAR)(L'0' + ((idx / 1000) % 10));
        pathBuf[pLen + 1U] = (WCHAR)(L'0' + ((idx / 100) % 10));
        pathBuf[pLen + 2U] = (WCHAR)(L'0' + ((idx / 10) % 10));
        pathBuf[pLen + 3U] = (WCHAR)(L'0' + (idx % 10));
        RtlCopyMemory(&pathBuf[pLen + 4U], SubkeySuffix, (sLen + 1U) * sizeof(WCHAR));
        RtlInitUnicodeString(&keyPath, pathBuf);
        InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        st = ZwCreateKey(&hKey, KEY_SET_VALUE, &oa, 0, NULL, REG_OPTION_NON_VOLATILE, &disp);
        if (NT_SUCCESS(st) && hKey != NULL) {
            for (ULONG i = 0U; i < plan.Count; i++) {
                UNICODE_STRING valName;
                ULONG dw = (ULONG)plan.Ops[i].Value;
                RtlInitUnicodeString(
                    &valName,
                    plan.Ops[i].IsMaxClamp ? L"AlgMaxClampPstate" : L"AlgMinClampPstate");
                st = ZwSetValueKey(hKey, &valName, 0, REG_DWORD, &dw, sizeof(ULONG));
                if (!NT_SUCCESS(st)) {
                    break;
                }
                if (plan.Ops[i].IsMaxClamp) {
                    curMax = dw;
                } else {
                    curMin = dw;
                }
                *OutDidWrite = TRUE;
            }
            ZwClose(hKey);
        }
    }

    *OutAppliedMin = curMin;
    *OutAppliedMax = curMax;
    return st;
}

static
VOID
WriteAllGpuClampsPassive(
    _Inout_ PTHERMAL_CTX Ctx,
    _In_    ULONG        FreqMin,
    _In_    ULONG        FreqMax,
    _In_    ULONG        BwMin,
    _In_    ULONG        BwMax
    )
{
    static const WCHAR kFreqSuf[] = L"\\Miniport\\GRAPHICS\\DCVS\\GRAPHICS_FREQ_CONTROL";
    static const WCHAR kBwSuf[]   = L"\\Miniport\\GRAPHICS\\DCVS\\GRAPHICS_BW_CONTROL";
    ULONG curFMin, curFMax, curBMin, curBMax;
    ULONG newFMin, newFMax, newBMin, newBMax;
    BOOLEAN didF = FALSE, didB = FALSE;

    WdfSpinLockAcquire(Ctx->HwLock);
    curFMin = Ctx->GpuFreqAppliedMin;
    curFMax = Ctx->GpuFreqAppliedMax;
    curBMin = Ctx->GpuBwAppliedMin;
    curBMax = Ctx->GpuBwAppliedMax;
    WdfSpinLockRelease(Ctx->HwLock);

    (VOID)WriteGpuClampPairPassive(
        Ctx, kFreqSuf, curFMin, curFMax, FreqMin, FreqMax,
        NP05J_GPU_FREQ_MAX_VALID_PSTATE, &newFMin, &newFMax, &didF);
    (VOID)WriteGpuClampPairPassive(
        Ctx, kBwSuf, curBMin, curBMax, BwMin, BwMax,
        NP05J_GPU_BW_MAX_VALID_PSTATE, &newBMin, &newBMax, &didB);

    if (didF || didB) {
        ULONGLONG now100ns = KeQueryInterruptTime();
        ULONG dispOff = (InterlockedCompareExchange(&Ctx->DisplayOff, 0, 0) != 0) ? 1U : 0U;
        ULONG bclProt = ((InterlockedCompareExchange(&Ctx->BclCriticalActive, 0, 0) != 0) ||
                         (Ctx->BattAvailable != 0U && Ctx->BattPercent <= 2U)) ? 1U : 0U;
        WdfSpinLockAcquire(Ctx->HwLock);
        Ctx->GpuFreqAppliedMin      = newFMin;
        Ctx->GpuFreqAppliedMax      = newFMax;
        Ctx->GpuBwAppliedMin        = newBMin;
        Ctx->GpuBwAppliedMax        = newBMax;
        Ctx->GpuClampLastWrite100ns = now100ns;
        Ctx->GpuClampLastProfile    = Ctx->PerfProfile;
        Ctx->GpuClampLastIsDc       = Ctx->PowerProfileIsDc;
        Ctx->GpuClampLastDispOff    = dispOff;
        Ctx->GpuClampLastBcl        = bclProt;
        Ctx->GpuClampWriteCount++;
        WdfSpinLockRelease(Ctx->HwLock);
    }
}

static
BOOLEAN
GpuClampCooldownAllowLocked(
    _In_ PTHERMAL_CTX Ctx,
    _In_ ULONGLONG    Now100ns,
    _In_ BOOLEAN      UrgentHint
    )
{
    ULONG dispOff = (InterlockedCompareExchange(&Ctx->DisplayOff, 0, 0) != 0) ? 1U : 0U;
    ULONG bclProt = ((InterlockedCompareExchange(&Ctx->BclCriticalActive, 0, 0) != 0) ||
                     (Ctx->BattAvailable != 0U && Ctx->BattPercent <= 2U)) ? 1U : 0U;

    /* Always bypass 3.0s dwell on initial write, DisplayOff, BclCritical, or explicit profile/AC-DC switch */
    if (UrgentHint ||
        Ctx->GpuFreqAppliedMin == 0xFFFFFFFFU ||
        Ctx->GpuClampLastWrite100ns == 0ULL ||
        dispOff != Ctx->GpuClampLastDispOff ||
        bclProt != Ctx->GpuClampLastBcl ||
        Ctx->PerfProfile != Ctx->GpuClampLastProfile ||
        Ctx->PowerProfileIsDc != Ctx->GpuClampLastIsDc) {
        return TRUE;
    }

    if (Now100ns >= Ctx->GpuClampLastWrite100ns &&
        (Now100ns - Ctx->GpuClampLastWrite100ns) >= NP05J_GPU_CLAMP_DWELL_100NS) {
        return TRUE;
    }
    return FALSE;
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
        ULONG fMin = 0U, fMax = NP05J_GPU_FREQ_MAX_VALID_PSTATE;
        ULONG bMin = 0U, bMax = NP05J_GPU_BW_MAX_VALID_PSTATE;
        BOOLEAN needWrite = FALSE;
        BOOLEAN urgent = (InterlockedExchange(&ctx->GpuClampUrgent, 0) != 0);
        ULONGLONG now100ns = KeQueryInterruptTime();
        InterlockedExchange(&ctx->GpuClampDirty, 0);

        WdfSpinLockAcquire(ctx->HwLock);
        ComputeGpuClampTargetsLocked(ctx, &fMin, &fMax, &bMin, &bMax);
        BOOLEAN diff = (fMin != ctx->GpuFreqAppliedMin) || (fMax != ctx->GpuFreqAppliedMax) ||
                       (bMin != ctx->GpuBwAppliedMin)   || (bMax != ctx->GpuBwAppliedMax);
        needWrite = diff && GpuClampCooldownAllowLocked(ctx, now100ns, urgent);
        WdfSpinLockRelease(ctx->HwLock);

        if (needWrite && InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
            WriteAllGpuClampsPassive(ctx, fMin, fMax, bMin, bMax);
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

/* PnP-safe query-remove callbacks for persistent cached \_SB.PMGL WDFIOTARGET (prevents PNP 225) */
static
NTSTATUS
ThermalEvtBattTargetQueryRemove(
    _In_ WDFIOTARGET IoTarget
    )
{
    WDFDEVICE device = WdfIoTargetGetDevice(IoTarget);
    PTHERMAL_CTX ctx = GetThermalCtx(device);
    InterlockedExchange(&ctx->BattIoTargetStale, 1);
    WdfIoTargetCloseForQueryRemove(IoTarget);
    return STATUS_SUCCESS;
}

static
VOID
ThermalEvtBattTargetRemoveComplete(
    _In_ WDFIOTARGET IoTarget
    )
{
    WDFDEVICE device = WdfIoTargetGetDevice(IoTarget);
    PTHERMAL_CTX ctx = GetThermalCtx(device);
    InterlockedExchange(&ctx->BattIoTargetStale, 1);
    WdfIoTargetClose(IoTarget);
}

static
VOID
CloseCachedBattTarget(
    _Inout_ PTHERMAL_CTX Ctx
    )
{
    WDFIOTARGET target = NULL;
    if (Ctx->BattTargetLock != NULL) {
        WdfWaitLockAcquire(Ctx->BattTargetLock, NULL);
        target = Ctx->BattIoTarget;
        Ctx->BattIoTarget = NULL;
        InterlockedExchange(&Ctx->BattIoTargetStale, 0);
        WdfWaitLockRelease(Ctx->BattTargetLock);
    } else {
        target = Ctx->BattIoTarget;
        Ctx->BattIoTarget = NULL;
    }
    if (target != NULL) {
        WdfIoTargetClose(target);
        WdfObjectDelete(target);
    }
}

/* Open a temporary or persistent remote WDFIOTARGET by symbolic link / device interface name */
static
NTSTATUS
OpenBoundedRemoteTargetEx(
    _In_  WDFDEVICE   Device,
    _In_  PCWSTR      TargetPath,
    _In_  ACCESS_MASK DesiredAccess,
    _In_  BOOLEAN     AttachQueryRemove,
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
    if (AttachQueryRemove) {
        openParams.EvtIoTargetQueryRemove    = ThermalEvtBattTargetQueryRemove;
        openParams.EvtIoTargetRemoveComplete = ThermalEvtBattTargetRemoveComplete;
    }

    status = WdfIoTargetOpen(target, &openParams);
    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(target);
        return status;
    }

    *OutTarget = target;
    return STATUS_SUCCESS;
}

static
NTSTATUS
OpenBoundedRemoteTarget(
    _In_  WDFDEVICE   Device,
    _In_  PCWSTR      TargetPath,
    _In_  ACCESS_MASK DesiredAccess,
    _Out_ WDFIOTARGET *OutTarget
    )
{
    return OpenBoundedRemoteTargetEx(Device, TargetPath, DesiredAccess, FALSE, OutTarget);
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
__inline
VOID
ScheduleFanRailWork(
    _Inout_ PTHERMAL_CTX Ctx,
    _In_    LONG         Op
    )
{
    if (InterlockedCompareExchange(&Ctx->PowerDown, 0, 0) != 0 || Ctx->FanRailWorkItem == NULL) {
        return;
    }
    InterlockedExchange(&Ctx->FanRailPendingOp, Op);
    if (InterlockedCompareExchange(&Ctx->FanRailWorkQueued, 1, 0) == 0) {
        KeClearEvent(&Ctx->FanRailWorkIdleEvent);
        WdfWorkItemEnqueue(Ctx->FanRailWorkItem);
    }
}

static
VOID
ThermalBclSyncActive(
    _Inout_ PTHERMAL_CTX Ctx
    )
{
    for (;;) {
        LONG newMask = InterlockedCompareExchange(&Ctx->BclChannelMask, 0L, 0L);
        LONG crit = (newMask != 0L) ? 1L : 0L;
        if (InterlockedExchange(&Ctx->BclCriticalActive, crit) != crit) {
            InterlockedExchange(&Ctx->ForceFastThermalUpdate, 1);
            InterlockedExchange(&Ctx->GpuClampUrgent, 1);
            ScheduleGpuClampWork(Ctx);
        }
        if (InterlockedCompareExchange(&Ctx->BclChannelMask, 0L, 0L) == newMask) {
            break;
        }
    }
}

static
VOID
ThermalNativeBclCallback(
    _In_opt_ PVOID CallbackContext,
    _In_opt_ PVOID Argument1,
    _In_opt_ PVOID Argument2
    )
{
    PTHERMAL_CTX ctx = (PTHERMAL_CTX)CallbackContext;
    ULONG_PTR val = (ULONG_PTR)Argument1;
    UNREFERENCED_PARAMETER(Argument2);

    if (ctx == NULL) {
        return;
    }
    /* \Callback\Np05jBclEvent contract (Np05jChargeBypass): 1U = critical, 0U = clear.
     * NEVER dereference Argument1 as a pointer; ignore unexpected values safely. */
    if (val == 1U) {
        InterlockedOr(&ctx->BclChannelMask, 0x8L);
    } else if (val == 0U) {
        InterlockedAnd(&ctx->BclChannelMask, ~0x8L);
    } else {
        return;
    }
    ThermalBclSyncActive(ctx);
}

static
VOID
ThermalBclCallback(
    _In_opt_ PVOID CallbackContext,
    _In_opt_ PVOID Argument1,
    _In_opt_ PVOID Argument2
    )
{
    PTHERMAL_CTX ctx = (PTHERMAL_CTX)CallbackContext;
    ULONG_PTR code = (ULONG_PTR)Argument1;
    UNREFERENCED_PARAMETER(Argument2);

    if (ctx == NULL) {
        return;
    }

    /* Observed Qcfgbcl8480.sys contract: ExNotifyCallback ALWAYS passes a small integer enum
     * in Argument1, NEVER a pointer (never dereference Argument1!).
     *   0        -> CLEAR all bits (0)
     *   2 / 1    -> Channel A (Vph/Ibat):        SET / CLEAR bit 0 (0x1)
     *   5 / 6    -> Channel B (SOC/LowBatt):     SET / CLEAR bit 1 (0x2)
     *   7,8 / 9  -> Channel C (Multi-level L1/2): SET / CLEAR bit 2 (0x4)
     *   other    -> ignore safely */
    switch (code) {
        case 0U:
            InterlockedExchange(&ctx->BclChannelMask, 0L);
            break;
        case 2U:
            InterlockedOr(&ctx->BclChannelMask, 0x1L);
            break;
        case 1U:
            InterlockedAnd(&ctx->BclChannelMask, ~0x1L);
            break;
        case 5U:
            InterlockedOr(&ctx->BclChannelMask, 0x2L);
            break;
        case 6U:
            InterlockedAnd(&ctx->BclChannelMask, ~0x2L);
            break;
        case 7U:
        case 8U:
            InterlockedOr(&ctx->BclChannelMask, 0x4L);
            break;
        case 9U:
            InterlockedAnd(&ctx->BclChannelMask, ~0x4L);
            break;
        default:
            return;
    }

    ThermalBclSyncActive(ctx);
}

static
VOID
ThermalPowerProfileCallback(
    _In_opt_ PVOID CallbackContext,
    _In_opt_ PVOID Argument1,
    _In_opt_ PVOID Argument2
    )
{
    PTHERMAL_CTX ctx = (PTHERMAL_CTX)CallbackContext;
    const NP05J_POWER_PROFILE_MSG *msg = (const NP05J_POWER_PROFILE_MSG *)Argument1;
    LONG maxTemp = 0;
    BOOLEAN activeHw = FALSE;
    UNREFERENCED_PARAMETER(Argument2);

    if (ctx == NULL || msg == NULL ||
        msg->Version != NP05J_POWER_PROFILE_VERSION ||
        msg->StructSize < sizeof(NP05J_POWER_PROFILE_MSG) ||
        msg->EffectiveProfile >= NP05J_PWR_PROF_COUNT) {
        return;
    }

    WdfSpinLockAcquire(ctx->HwLock);
    ctx->PerfProfile        = msg->EffectiveProfile;
    ctx->PowerProfileSource = msg->ActiveSource;
    ctx->PowerProfileIsDc   = (msg->IsDcPower != 0U) ? 1U : 0U;
    ctx->Kep5Active         = ((msg->Flags & NP05J_POWER_FLAG_KEP5_ACTIVE) != 0U &&
                               (msg->Flags & NP05J_POWER_FLAG_LOCK_NO_PARK) == 0U) ? 1U : 0U;
    ctx->LastProfileMsg     = *msg;
    ctx->HasProfileMsg      = TRUE;
    ctx->PowerProfileCbCount++;
    NpThermalArbiterSetProfile(&ctx->CoreArb, (NP05J_THERM_PROFILE)msg->EffectiveProfile);
    NpThermalArbiterSetPowerSource(&ctx->CoreArb, (msg->IsDcPower != 0U));

    if (msg->EffectiveProfile == PERF_PROFILE_DIABLO && ctx->GpuClampStage > 2U) {
        ctx->GpuClampStage = 2U;
    } else if (msg->EffectiveProfile == PERF_PROFILE_RISE && ctx->GpuClampStage > 3U) {
        ctx->GpuClampStage = 3U;
    } else if (ctx->GpuClampStage > 4U) {
        ctx->GpuClampStage = 4U;
    }

    maxTemp = ctx->LastMaxTempDeciC;
    activeHw = (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0);
    if (activeHw && ctx->FanMode == FAN_MODE_AUTO) {
        ULONG prevDuty = ctx->AppliedDutyPct;
        ULONG duty = ComputeRedMagicAdaptiveFanDuty(ctx, FALSE);
        ctx->FanLevel = DutyToSocLevel(duty);
        if (prevDuty == 0U && duty > 0U) {
            if (ctx->StallKickCooldown < 16U) ctx->StallKickCooldown = 16U;
            ctx->TachZeroStreak = 0U;
            if (!ctx->Ldom7Powered) {
                ScheduleFanRailWork(ctx, 2);
            }
        }
        ApplyFanHardwareDutyLocked(ctx, duty);
    }
    WdfSpinLockRelease(ctx->HwLock);

    if (activeHw) {
        ApplyEpssProfile(ctx, maxTemp);
        InterlockedExchange(&ctx->GpuClampUrgent, 1);
        ScheduleGpuClampWork(ctx);
    }
}

static
VOID
WriteLdom7VrmDirectLocked(
    _Inout_ PTHERMAL_CTX Ctx,
    _In_    BOOLEAN      Enable
    )
{
    const ULONG tcs2Off = 0x0D00U + (2U * 0x02A0U);
    PUCHAR base;
    ULONG irqSt, ctrl, st, i;

    if (!Ctx->FanLdom7Present || Ctx->FanLdom7Addr == 0U || Ctx->RpmhDrv2Base == NULL) {
        return;
    }

    base = (PUCHAR)Ctx->RpmhDrv2Base + tcs2Off;
    for (i = 0U; i < 200U; i++) {
        st = READ_REGISTER_ULONG((PULONG)(base + 0x28U));
        if ((st & 1U) != 0U) {
            break;
        }
        KeStallExecutionProcessor(5U);
    }
    if ((READ_REGISTER_ULONG((PULONG)(base + 0x28U)) & 1U) == 0U) {
        return;
    }

    irqSt = READ_REGISTER_ULONG((PULONG)(base + 0x04U));
    if (irqSt != 0U) {
        WRITE_REGISTER_ULONG((PULONG)(base + 0x08U), irqSt);
    }

    WRITE_REGISTER_ULONG((PULONG)(base + 0x34U), 0x00010108U);
    WRITE_REGISTER_ULONG((PULONG)(base + 0x38U), Ctx->FanLdom7Addr + 0x04U);
    WRITE_REGISTER_ULONG((PULONG)(base + 0x3CU), Enable ? 1U : 0U);
    WRITE_REGISTER_ULONG((PULONG)(base + 0x20U), 1U);
    WRITE_REGISTER_ULONG((PULONG)(base + 0x2CU), 1U);

    ctrl = READ_REGISTER_ULONG((PULONG)(base + 0x24U));
    ctrl = (ctrl & ~(1U << 24)) | (1U << 16);
    WRITE_REGISTER_ULONG((PULONG)(base + 0x24U), ctrl);
    (VOID)READ_REGISTER_ULONG((PULONG)(base + 0x24U));
    WRITE_REGISTER_ULONG((PULONG)(base + 0x24U), ctrl | (1U << 24));

    for (i = 0U; i < 400U; i++) {
        if ((READ_REGISTER_ULONG((PULONG)(base + 0x28U)) & 1U) != 0U) {
            break;
        }
        KeStallExecutionProcessor(5U);
    }
    irqSt = READ_REGISTER_ULONG((PULONG)(base + 0x04U));
    if (irqSt != 0U) {
        WRITE_REGISTER_ULONG((PULONG)(base + 0x08U), irqSt);
    }
    Ctx->Ldom7Powered = Enable;
}

static
VOID
SetLdom7RailPassive(
    _Inout_ PTHERMAL_CTX Ctx,
    _In_    BOOLEAN      Enable,
    _In_    BOOLEAN      LatchS5Cut
    )
{
    PCALLBACK_OBJECT rpmhCb = NULL;
    ULONG ldom7Addr = 0U;
    BOOLEAN present = FALSE;
    NP05J_RPMH_SUBMIT_REQ req;

    if (Enable && InterlockedCompareExchange(&Ctx->PowerDown, 0, 0) != 0) {
        return;
    }

    if (Ctx->HwLock != NULL) {
        WdfSpinLockAcquire(Ctx->HwLock);
        present   = Ctx->FanLdom7Present;
        ldom7Addr = Ctx->FanLdom7Addr;
        rpmhCb    = Ctx->RpmhSubmitCbObj;
        WdfSpinLockRelease(Ctx->HwLock);
    }
    if (!present || ldom7Addr == 0U) {
        return;
    }

    RtlZeroMemory(&req, sizeof(req));
    if (rpmhCb != NULL && KeGetCurrentIrql() <= DISPATCH_LEVEL) {
        req.Version    = NP05J_RPMH_SUBMIT_VERSION;
        req.Op         = Enable ? NP05J_RPMH_OP_VRM_APPLY : NP05J_RPMH_OP_VRM_ENABLE;
        req.CmdDbAddr  = ldom7Addr;
        req.Enable     = Enable ? 1U : 0U;
        req.Mode       = 7U;
        req.VoltageMv  = 3008U;
        req.HeadroomMv = 150U;
        ExNotifyCallback(rpmhCb, &req, NULL);
    }

    if (Ctx->HwLock != NULL) {
        WdfSpinLockAcquire(Ctx->HwLock);
        if (req.Handled != 0) {
            /* qcpep8750 exclusively owns DRV2 TCS2 when Handled!=0; NEVER touch TCS2 directly! */
            if (NT_SUCCESS((NTSTATUS)req.Status)) {
                Ctx->Ldom7Powered = Enable;
                if (!Enable && LatchS5Cut) {
                    Ctx->Ldom7CutDone = TRUE;
                }
            }
        } else {
            WriteLdom7VrmDirectLocked(Ctx, Enable);
            if (!Enable && LatchS5Cut) {
                Ctx->Ldom7CutDone = TRUE;
            }
        }
        WdfSpinLockRelease(Ctx->HwLock);
    }
}

static
VOID
FanRailWorkItemFunc(
    _In_ WDFWORKITEM WorkItem
    )
{
    WDFDEVICE device = WdfWorkItemGetParentObject(WorkItem);
    PTHERMAL_CTX ctx = GetThermalCtx(device);

    for (;;) {
        LONG op = InterlockedExchange(&ctx->FanRailPendingOp, 0);
        if (op == 0 || InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0) {
            KeSetEvent(&ctx->FanRailWorkIdleEvent, IO_NO_INCREMENT, FALSE);
            InterlockedExchange(&ctx->FanRailWorkQueued, 0);
            return;
        }

        if (op == 1) {
            /* Idle 0-RPM > 5s ldom7 cutoff (re-verify still 0% duty before AND after cut to close TOCTOU!) */
            BOOLEAN stillZero = FALSE;
            WdfSpinLockAcquire(ctx->HwLock);
            stillZero = (ctx->AppliedDutyPct == 0U && InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0);
            WdfSpinLockRelease(ctx->HwLock);
            if (stillZero) {
                SetLdom7RailPassive(ctx, FALSE, FALSE);
                BOOLEAN restarted = FALSE;
                ULONG curDuty = 0U;
                WdfSpinLockAcquire(ctx->HwLock);
                if (ctx->AppliedDutyPct > 0U && InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                    restarted = TRUE;
                    curDuty = ctx->AppliedDutyPct;
                }
                WdfSpinLockRelease(ctx->HwLock);
                if (restarted) {
                    SetLdom7RailPassive(ctx, TRUE, FALSE);
                    if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                        WdfSpinLockAcquire(ctx->HwLock);
                        ctx->FanHwSynced = FALSE;
                        ApplyFanHardwareDutyLocked(ctx, ctx->AppliedDutyPct > 0U ? ctx->AppliedDutyPct : curDuty);
                        WdfSpinLockRelease(ctx->HwLock);
                    }
                }
            }
        } else if (op == 2) {
            /* Pre-spinup ldom7 re-enable + re-sync PWM hardware */
            SetLdom7RailPassive(ctx, TRUE, FALSE);
            if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                WdfSpinLockAcquire(ctx->HwLock);
                ULONG curDuty = ctx->AppliedDutyPct;
                ctx->FanHwSynced = FALSE;
                ApplyFanHardwareDutyLocked(ctx, curDuty);
                WdfSpinLockRelease(ctx->HwLock);
            }
        } else if (op == 3) {
            /* 50ms fan stall power-cycle: ldom7 off -> 50ms wait -> ldom7 on -> 100% kick */
            LARGE_INTEGER wait50ms;
            SetLdom7RailPassive(ctx, FALSE, FALSE);
            wait50ms.QuadPart = -50LL * 10000LL;
            (VOID)KeDelayExecutionThread(KernelMode, FALSE, &wait50ms);
            if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                LARGE_INTEGER wait10ms;
                SetLdom7RailPassive(ctx, TRUE, FALSE);
                wait10ms.QuadPart = -10LL * 10000LL;
                (VOID)KeDelayExecutionThread(KernelMode, FALSE, &wait10ms);
                if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                    WdfSpinLockAcquire(ctx->HwLock);
                    ctx->StallRecoveryPhase = 0U;
                    ctx->FanHwSynced = FALSE;
                    ctx->FanPwmRunning = FALSE;
                    ApplyFanHardwareDutyLocked(ctx, 100U);
                    WdfSpinLockRelease(ctx->HwLock);
                }
            }
        }
        if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0 &&
            InterlockedCompareExchange(&ctx->FanRailPendingOp, 0, 0) != 0) {
            continue;
        }
        KeSetEvent(&ctx->FanRailWorkIdleEvent, IO_NO_INCREMENT, FALSE);
        InterlockedExchange(&ctx->FanRailWorkQueued, 0);
        if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0 &&
            InterlockedCompareExchange(&ctx->FanRailPendingOp, 0, 0) != 0 &&
            InterlockedCompareExchange(&ctx->FanRailWorkQueued, 1, 0) == 0) {
            KeClearEvent(&ctx->FanRailWorkIdleEvent);
            continue;
        }
        return;
    }
}

static
BOOLEAN
NormalizeBcTempToDeciC(
    _In_  ULONG RawVal,
    _Out_ PLONG OutDeciC
    )
{
    LONG val = 0;

    if (OutDeciC == NULL || RawVal == 0U || RawVal == 0xFFFFFFFFU) {
        return FALSE;
    }

    if (RawVal >= 2000U && RawVal <= 4232U) {
        val = (LONG)RawVal - 2732;
    } else if (RawVal >= 10000U && RawVal <= 150000U) {
        val = (LONG)(RawVal / 100U);
    } else if (RawVal <= 1500U) {
        val = (LONG)RawVal;
    } else {
        LONG signedVal = (LONG)RawVal;
        if (signedVal >= -200 && signedVal < 0) {
            val = signedVal;
        } else if (signedVal >= -20000 && signedVal < 0) {
            val = signedVal / 100;
        } else {
            return FALSE;
        }
    }

    if (val <= 0 || val > 1250) {
        return FALSE;
    }
    *OutDeciC = val;
    return TRUE;
}

static
BOOLEAN
QueryBcTempDeciC(
    _In_  WDFIOTARGET BattTarget,
    _In_  ULONG       PropId,
    _Out_ PLONG       OutDeciC
    )
{
    NP05J_PMIC_BC_RAW_REQ req;
    NP05J_PMIC_BC_RAW_RESP resp;
    ULONG_PTR bytes = 0;
    NTSTATUS st;

    RtlZeroMemory(&req, sizeof(req));
    RtlZeroMemory(&resp, sizeof(resp));
    req.Opcode     = NP05J_BC_OP_BATTERY_STATUS_GET;
    req.BatteryId  = 0U;
    req.PropertyId = PropId;
    req.Value      = 0U;

    st = SendBoundedTargetIoctl(
        BattTarget, IOCTL_NP05J_PMIC_BC_RAW,
        &req, sizeof(req), &resp, sizeof(resp), 250, &bytes);
    if (NT_SUCCESS(st) && bytes >= sizeof(resp) && resp.RetCode == 0U) {
        return NormalizeBcTempToDeciC(resp.Value, OutDeciC);
    }
    return FALSE;
}

/* SM8750 ADSP BATT[0x0C] (BATT_TEMP) returns signed centi-degC (e.g. 3730 = 37.30 C).
 * Dedicated parser avoids misinterpreting 2000..4232 centi-degC as deci-Kelvin! */
static
BOOLEAN
QueryBcBattTempDeciC(
    _In_  WDFIOTARGET BattTarget,
    _Out_ PLONG       OutDeciC
    )
{
    NP05J_PMIC_BC_RAW_REQ req;
    NP05J_PMIC_BC_RAW_RESP resp;
    ULONG_PTR bytes = 0;
    NTSTATUS st;

    if (OutDeciC == NULL) {
        return FALSE;
    }
    RtlZeroMemory(&req, sizeof(req));
    RtlZeroMemory(&resp, sizeof(resp));
    req.Opcode     = NP05J_BC_OP_BATTERY_STATUS_GET;
    req.BatteryId  = 0U;
    req.PropertyId = NP05J_BC_PROP_BATT_TEMP;
    req.Value      = 0U;

    st = SendBoundedTargetIoctl(
        BattTarget, IOCTL_NP05J_PMIC_BC_RAW,
        &req, sizeof(req), &resp, sizeof(resp), 250, &bytes);
    if (NT_SUCCESS(st) && bytes >= sizeof(resp) && resp.RetCode == 0U &&
        resp.Value != 0U && resp.Value != 0xFFFFFFFFU) {
        LONG centiC = (LONG)resp.Value;
        if (centiC >= -2000 && centiC <= 10000) {
            *OutDeciC = centiC / 10;
            return TRUE;
        }
    }
    return FALSE;
}

typedef struct _ADC5_MAP_PT {
    LONG X;
    LONG Y;
} ADC5_MAP_PT;

/* Exact descending-X piecewise linear interpolator matching Linux qcom-vadc-common.c */
static
LONG
Adc5InterpDescMilliC(
    _In_reads_(Count) const ADC5_MAP_PT *Pts,
    _In_ ULONG                           Count,
    _In_ LONG                            X
    )
{
    if (Count == 0U) return 25000;
    if (X >= Pts[0].X) return Pts[0].Y;
    if (X <= Pts[Count - 1U].X) return Pts[Count - 1U].Y;
    for (ULONG i = 1U; i < Count; i++) {
        if (X >= Pts[i].X) {
            LONGLONG dx = (LONGLONG)Pts[i - 1U].X - (LONGLONG)Pts[i].X;
            if (dx <= 0) return Pts[i].Y;
            LONGLONG dy = (LONGLONG)Pts[i].Y - (LONGLONG)Pts[i - 1U].Y;
            LONGLONG num = dy * ((LONGLONG)Pts[i - 1U].X - (LONGLONG)X);
            return Pts[i - 1U].Y + (LONG)(num / dx);
        }
    }
    return Pts[Count - 1U].Y;
}

static
BOOLEAN
Adc5Gen3Scale100kDeciC(
    _In_  USHORT Code,
    _Out_ PLONG  OutDeciC
    )
{
    /* Exact samples from upstream Linux drivers/iio/adc/qcom-vadc-common.c adcmap7_100k[] */
    static const ADC5_MAP_PT kMap100k[] = {
        { 4250657, -40960 }, { 3005082, -35840 }, { 2149108, -30720 }, { 1553884, -25600 },
        { 1135290, -20480 }, {  837731, -15360 }, {  624032, -10240 }, {  469050,  -5120 },
        {  355598,      0 }, {  271806,   5120 }, {  209390,  10240 }, {  162519,  15360 },
        {  127046,  20480 }, {  100000,  25600 }, {   79232,  30720 }, {   63176,  35840 },
        {   50681,  40960 }, {   40897,  46080 }, {   33190,  51200 }, {   27082,  56320 },
        {   22216,  61440 }, {   18318,  66560 }, {   15180,  71680 }, {   12640,  76800 },
        {   10574,  81920 }, {    8886,  87040 }, {    7501,  92160 }, {    6358,  97280 },
        {    5412, 102400 }, {    4625, 107520 }, {    3968, 112640 }, {    3417, 117760 },
        {    2952, 122880 }, {    2560, 128000 }, {    2420, 130048 }
    };
    if (Code == 0U || Code >= (USHORT)ADC5_GEN3_RATIO_MAX_ADC7) {
        return FALSE;
    }
    LONGLONG res = ((LONGLONG)Code * ADC5_GEN3_R_PU_100K) / (ADC5_GEN3_RATIO_MAX_ADC7 - (LONGLONG)Code);
    if (res <= 0 || res > 10000000LL) {
        return FALSE;
    }
    LONG mC = Adc5InterpDescMilliC(kMap100k, RTL_NUMBER_OF(kMap100k), (LONG)res);
    LONG dC = (mC >= 0) ? ((mC + 50) / 100) : ((mC - 50) / 100);
    if (dC < -400 || dC > 1300) {
        return FALSE;
    }
    *OutDeciC = dC;
    return TRUE;
}

static
BOOLEAN
Adc5Gen3ScaleDieTempDeciC(
    _In_  USHORT Code,
    _Out_ PLONG  OutDeciC
    )
{
    /* Exact 12-point table from Linux qcom-vadc-common.c adcmap7_die_temp[] */
    static const ADC5_MAP_PT kMapDie[] = {
        { 857300, 160000 }, { 820100, 140000 }, { 782500, 120000 }, { 744600, 100000 },
        { 706400,  80000 }, { 667900,  60000 }, { 629300,  40000 }, { 590500,  20000 },
        { 551500,      0 }, { 512400, -20000 }, { 473100, -40000 }, { 433700, -60000 }
    };
    if (Code == 0U || Code > 0x7FFFU) {
        return FALSE;
    }
    LONGLONG uv = ((LONGLONG)Code * 1875000LL) / ADC5_GEN3_FULL_SCALE_VOLT;
    LONG mC = Adc5InterpDescMilliC(kMapDie, RTL_NUMBER_OF(kMapDie), (LONG)uv);
    LONG dC = (mC >= 0) ? ((mC + 50) / 100) : ((mC - 50) / 100);
    if (dC < -400 || dC > 1500) {
        return FALSE;
    }
    *OutDeciC = dC;
    return TRUE;
}

static
BOOLEAN
Adc5Gen3ReadRawPassive(
    _In_  PTHERMAL_CTX Ctx,
    _In_  UCHAR        TargetSid,
    _In_  UCHAR        Channel,
    _In_  UCHAR        CalMethod,
    _In_  UCHAR        HwSettleIdx,
    _Out_ PUSHORT      OutCode
    )
{
    LARGE_INTEGER delay500us;
    BOOLEAN ok = FALSE;
    BOOLEAN lockHeld = FALSE;
    delay500us.QuadPart = -5000LL; /* 500 us passive yield */

    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !Ctx->AdcSdamReady || Ctx->ApidAdcSdam < 0 || OutCode == NULL) {
        return FALSE;
    }
    ULONG apid = (ULONG)Ctx->ApidAdcSdam;
    if (!SpmiV7IsApidOwnedByEe0(&Ctx->Spmi, apid)) {
        return FALSE;
    }

    /* Cross-driver SDAM0 0x9000 CHAN0 serialization (shared with qcadc8750 via \KernelObjects\Np05jSpmiAdcSdamLock) */
    if (!Np05jAdcSdamLockAcquire(Ctx)) {
        return FALSE;
    }
    lockHeld = TRUE;

    /* 1. Wait for PBS handshake ready (HS==0x01 and CONV_REQ==0x00, <= 20 ms) */
    BOOLEAN hsReady = FALSE;
    for (ULONG i = 0; i < 40U; i++) {
        if (InterlockedCompareExchange(&Ctx->PowerDown, 0, 0) != 0) goto cleanup;
        UCHAR hs = 0U, req = 1U;
        if (NT_SUCCESS(SpmiReadByteLocked(Ctx, apid, ADC5_GEN3_REG_HS, &hs)) &&
            hs == ADC5_GEN3_HS_READY &&
            NT_SUCCESS(SpmiReadByteLocked(Ctx, apid, ADC5_GEN3_REG_CONV_REQ, &req)) &&
            req == 0U) {
            hsReady = TRUE;
            break;
        }
        KeDelayExecutionThread(KernelMode, FALSE, &delay500us);
    }
    if (!hsReady) {
        goto cleanup;
    }

    /* 2. Configure immediate conversion on CHAN0 via PMK8550 SDAM 0x4F..0x55 */
    UCHAR digParam = 0U;
    (VOID)SpmiReadByteLocked(Ctx, apid, ADC5_GEN3_REG_DIG_PARAM, &digParam);
    digParam = (UCHAR)((digParam & ~0x3CU) | (((CalMethod & 0x3U) << 4) | (2U << 2))); /* Decimation=2 (1360) */

    if (!NT_SUCCESS(SpmiWriteByteLocked(Ctx, apid, ADC5_GEN3_REG_SID, (UCHAR)(TargetSid & 0x0FU))) ||
        !NT_SUCCESS(SpmiWriteByteLocked(Ctx, apid, ADC5_GEN3_REG_PERPH_CH, 0x80U)) ||
        !NT_SUCCESS(SpmiWriteByteLocked(Ctx, apid, ADC5_GEN3_REG_TIMER_SEL, 0x01U)) ||
        !NT_SUCCESS(SpmiWriteByteLocked(Ctx, apid, ADC5_GEN3_REG_DIG_PARAM, digParam)) ||
        !NT_SUCCESS(SpmiWriteByteLocked(Ctx, apid, ADC5_GEN3_REG_FAST_AVG, 0x80U)) ||
        !NT_SUCCESS(SpmiWriteByteLocked(Ctx, apid, ADC5_GEN3_REG_CH_SEL_CTL, Channel)) ||
        !NT_SUCCESS(SpmiWriteByteLocked(Ctx, apid, ADC5_GEN3_REG_DELAY_CTL, (UCHAR)(HwSettleIdx & 0x0FU))) ||
        !NT_SUCCESS(SpmiWriteByteLocked(Ctx, apid, ADC5_GEN3_REG_CONV_REQ, 0x01U))) {
        goto cleanup;
    }

    /* 3. Poll EOC/FAULT completion (<= 40 ms) */
    BOOLEAN done = FALSE;
    BOOLEAN fault = FALSE;
    for (ULONG i = 0; i < 80U; i++) {
        if (InterlockedCompareExchange(&Ctx->PowerDown, 0, 0) != 0) goto cleanup;
        UCHAR req = 1U, st1 = 0U, eoc = 0U;
        if (NT_SUCCESS(SpmiReadByteLocked(Ctx, apid, ADC5_GEN3_REG_CONV_REQ, &req)) && req == 0U) {
            (VOID)SpmiReadByteLocked(Ctx, apid, ADC5_GEN3_REG_STATUS1, &st1);
            (VOID)SpmiReadByteLocked(Ctx, apid, ADC5_GEN3_REG_EOC_STS, &eoc);
            if ((st1 & ADC5_GEN3_STATUS1_CONV_FAULT) != 0U) {
                fault = TRUE;
                break;
            }
            if ((st1 & ADC5_GEN3_STATUS1_EOC) != 0U || (eoc & 0x01U) != 0U) {
                done = TRUE;
                break;
            }
        }
        KeDelayExecutionThread(KernelMode, FALSE, &delay500us);
    }

    if (fault) {
        (VOID)SpmiWriteByteLocked(Ctx, apid, ADC5_GEN3_REG_CONV_ERR_CLR, 0x01U);
        (VOID)SpmiWriteByteLocked(Ctx, apid, ADC5_GEN3_REG_PERPH_CH, 0x00U);
        (VOID)SpmiWriteByteLocked(Ctx, apid, ADC5_GEN3_REG_CONV_REQ, 0x01U);
        goto cleanup;
    }
    if (!done) {
        goto cleanup;
    }

    UCHAR lo = 0U, hi = 0U;
    BOOLEAN readOk = NT_SUCCESS(SpmiReadByteLocked(Ctx, apid, ADC5_GEN3_REG_CH0_DATA0, &lo)) &&
                     NT_SUCCESS(SpmiReadByteLocked(Ctx, apid, ADC5_GEN3_REG_CH0_DATA1, &hi));

    /* 4. Clear EOC status handshake cleanly */
    (VOID)SpmiWriteByteLocked(Ctx, apid, ADC5_GEN3_REG_EOC_CLR, 0x01U);
    (VOID)SpmiWriteByteLocked(Ctx, apid, ADC5_GEN3_REG_PERPH_CH, 0x00U);
    (VOID)SpmiWriteByteLocked(Ctx, apid, ADC5_GEN3_REG_CONV_REQ, 0x01U);

    if (!readOk) {
        goto cleanup;
    }
    USHORT code = (USHORT)((USHORT)lo | ((USHORT)hi << 8));
    if (code == 0x0000U || code == 0x8000U || code == 0xFFFFU) {
        goto cleanup;
    }
    *OutCode = code;
    ok = TRUE;

cleanup:
    if (lockHeld) {
        Np05jAdcSdamLockRelease(Ctx);
    }
    return ok;
}

static
VOID
PollAdc5Gen3BoardThermsPassive(
    _Inout_ PTHERMAL_CTX Ctx
    )
{
    ULONG mask = 0U;
    ULONG faults = 0U;
    LONG skinDc = Ctx->AdcSkinDeciC;
    LONG wlanDc = Ctx->AdcWlanDeciC;
    LONG xoDc   = Ctx->AdcXoDeciC;
    LONG usbDc  = Ctx->AdcUsbDeciC;
    LONG pmkDc  = Ctx->AdcPmkDieDeciC;
    LONG pm8Dc  = Ctx->AdcPm8550DieDeciC;
    LONG pa1Dc  = Ctx->AdcPa1DeciC;
    LONG keyDc  = Ctx->AdcSideKeyDeciC;
    ULONG vphMv = Ctx->AdcVphPwrMv;
    USHORT code = 0U;

    /* Exact SM8750P NP05J dtbo_35_id0x0.dts vadc@9000 channels (all via SID 0 0x9000 EE0 SDAM).
     * Auto-skip channels that fail >= 3 consecutive sweeps (unpopulated board thermistors) to
     * slash SPMI EE0 Observer traffic and prevent CONV_FAULT storms. */
    if (Ctx->AdcChanFailStreak[0] < 3U) {
        if (Adc5Gen3ReadRawPassive(Ctx, 1U, 0x44U, ADC5_GEN3_CAL_RATIOMETRIC, 2U, &code) && Adc5Gen3Scale100kDeciC(code, &skinDc)) {
            mask |= (1U << 0); Ctx->AdcChanFailStreak[0] = 0U;
        } else { faults++; Ctx->AdcChanFailStreak[0]++; }
    }
    if (Ctx->AdcChanFailStreak[1] < 3U) {
        if (Adc5Gen3ReadRawPassive(Ctx, 1U, 0x46U, ADC5_GEN3_CAL_RATIOMETRIC, 2U, &code) && Adc5Gen3Scale100kDeciC(code, &wlanDc)) {
            mask |= (1U << 1); Ctx->AdcChanFailStreak[1] = 0U;
        } else { faults++; Ctx->AdcChanFailStreak[1]++; }
    }
    if (Ctx->AdcChanFailStreak[2] < 3U) {
        if (Adc5Gen3ReadRawPassive(Ctx, 0U, 0x44U, ADC5_GEN3_CAL_RATIOMETRIC, 2U, &code) && Adc5Gen3Scale100kDeciC(code, &xoDc)) {
            mask |= (1U << 2); Ctx->AdcChanFailStreak[2] = 0U;
        } else { faults++; Ctx->AdcChanFailStreak[2]++; }
    }
    if (Ctx->AdcChanFailStreak[3] < 3U) {
        if (Adc5Gen3ReadRawPassive(Ctx, 7U, 0x47U, ADC5_GEN3_CAL_RATIOMETRIC, 2U, &code) && Adc5Gen3Scale100kDeciC(code, &usbDc)) {
            mask |= (1U << 3); Ctx->AdcChanFailStreak[3] = 0U;
        } else { faults++; Ctx->AdcChanFailStreak[3]++; }
    }
    if (Ctx->AdcChanFailStreak[4] < 3U) {
        if (Adc5Gen3ReadRawPassive(Ctx, 0U, 0x03U, ADC5_GEN3_CAL_ABSOLUTE, 0U, &code) && Adc5Gen3ScaleDieTempDeciC(code, &pmkDc)) {
            mask |= (1U << 4); Ctx->AdcChanFailStreak[4] = 0U;
        } else { faults++; Ctx->AdcChanFailStreak[4]++; }
    }
    if (Ctx->AdcChanFailStreak[5] < 3U) {
        if (Adc5Gen3ReadRawPassive(Ctx, 1U, 0x03U, ADC5_GEN3_CAL_ABSOLUTE, 0U, &code) && Adc5Gen3ScaleDieTempDeciC(code, &pm8Dc)) {
            mask |= (1U << 5); Ctx->AdcChanFailStreak[5] = 0U;
        } else { faults++; Ctx->AdcChanFailStreak[5]++; }
    }
    /* Confirmed unpopulated on Wi-Fi-only NP05J tablet: pm8550_pa_therm1 (0x147, ch6)
     * and pm8550_sidekey_therm (0x14B, ch7) are skipped by default to keep Err near 0. */
    if (Ctx->AdcChanFailStreak[8] < 3U) {
        if (Adc5Gen3ReadRawPassive(Ctx, 1U, 0x8EU, ADC5_GEN3_CAL_ABSOLUTE, 0U, &code) && code <= 0x7FFFU) {
            ULONG mv = (ULONG)(((LONGLONG)code * 1875LL * 3LL) / ADC5_GEN3_FULL_SCALE_VOLT);
            if (mv >= 2500U && mv <= 5500U) {
                vphMv = mv;
                mask |= (1U << 8);
                Ctx->AdcChanFailStreak[8] = 0U;
            } else { faults++; Ctx->AdcChanFailStreak[8]++; }
        } else { faults++; Ctx->AdcChanFailStreak[8]++; }
    }

    WdfSpinLockAcquire(Ctx->HwLock);
    Ctx->AdcValidMask      = mask;
    Ctx->AdcSkinDeciC      = skinDc;
    Ctx->AdcWlanDeciC      = wlanDc;
    Ctx->AdcXoDeciC        = xoDc;
    Ctx->AdcUsbDeciC       = usbDc;
    Ctx->AdcPmkDieDeciC    = pmkDc;
    Ctx->AdcPm8550DieDeciC = pm8Dc;
    Ctx->AdcPa1DeciC       = pa1Dc;
    Ctx->AdcSideKeyDeciC   = keyDc;
    Ctx->AdcVphPwrMv       = vphMv;
    Ctx->AdcPollCount++;
    Ctx->AdcFaultCount    += faults;
    if ((mask & (1U << 0)) != 0U) {
        /* Feed real PM8550 hardware skin thermistor into CoreHub fusion! */
        Ctx->SkinTempDeciC = skinDc;
        Ctx->SkinTempValid = TRUE;
    }
    WdfSpinLockRelease(Ctx->HwLock);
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

        /* Reuse persistent PnP-safe WDFIOTARGET to \_SB.PMGL (eliminates 38k/day handle open/close/dispose churn) */
        if (ctx->BattTargetLock != NULL) {
            WdfWaitLockAcquire(ctx->BattTargetLock, NULL);
        }
        if (ctx->BattIoTarget != NULL && InterlockedCompareExchange(&ctx->BattIoTargetStale, 0, 0) != 0) {
            WDFIOTARGET oldT = ctx->BattIoTarget;
            ctx->BattIoTarget = NULL;
            InterlockedExchange(&ctx->BattIoTargetStale, 0);
            WdfIoTargetClose(oldT);
            WdfObjectDelete(oldT);
        }
        if (ctx->BattIoTarget == NULL && InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
            WDFIOTARGET newT = NULL;
            status = OpenBoundedRemoteTargetEx(
                device, NP05J_BATT_MGR_PATH_GLOBAL, GENERIC_READ | GENERIC_WRITE, TRUE, &newT);
            if (!NT_SUCCESS(status) && InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                status = OpenBoundedRemoteTargetEx(
                    device, NP05J_BATT_MGR_PATH_LOCAL, GENERIC_READ | GENERIC_WRITE, TRUE, &newT);
            }
            if (NT_SUCCESS(status) && newT != NULL) {
                InterlockedExchange(&ctx->BattIoTargetStale, 0);
                ctx->BattIoTarget = newT;
            }
        }
        battTarget = ctx->BattIoTarget;
        if (battTarget != NULL) {
            status = STATUS_SUCCESS;
        }

        if (NT_SUCCESS(status) && battTarget != NULL) {
            BOOLEAN refreshMeta = forceNotify || (ctx->CachedBattTag == 0U) ||
                                  (ctx->BattFullCapMwh == 0U) || (ctx->BattMetaRefreshDiv == 0U);
            BOOLEAN refreshTemp = forceNotify || (ctx->BattTempDeciC == 0) ||
                                  ((ctx->BattMetaRefreshDiv % 3U) == 0U);

            ULONG tag = ctx->CachedBattTag;
            ULONG_PTR bytes = 0;
            /* Call IOCTL_BATT_MGR_GET_TAG ONLY when tag == 0U (stops 24s GET_TAG polling storm!) */
            if (tag == 0U && InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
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
                if (stOk == STATUS_NO_SUCH_DEVICE) {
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

            /* Throttle 5x ADSP BC_RAW thermistor sweeps from every 2s -> every 6s (% 3 == 0) */
            LONG bcBattDc = 0, skinDc = 0, pmicDc = 0, smb1Dc = 0, smb2Dc = 0;
            BOOLEAN gotBatt = FALSE, gotSkin = FALSE, gotPmic = FALSE, gotSmb1 = FALSE, gotSmb2 = FALSE;
            if ((forceNotify || (ctx->BattMetaRefreshDiv % 3U) == 0U) &&
                InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
                gotBatt = QueryBcBattTempDeciC(battTarget, &bcBattDc);
                if (gotBatt) {
                    battTempDeciC = bcBattDc;
                }
                gotSkin = QueryBcTempDeciC(battTarget, NP05J_BC_PROP_SKIN_TEMP, &skinDc);
                gotPmic = QueryBcTempDeciC(battTarget, NP05J_BC_PROP_PMIC_TEMP, &pmicDc);
                gotSmb1 = QueryBcTempDeciC(battTarget, NP05J_BC_PROP_SMB139X_TEMP1, &smb1Dc);
                gotSmb2 = QueryBcTempDeciC(battTarget, NP05J_BC_PROP_SMB139X_TEMP2, &smb2Dc);
            }
            ctx->BattMetaRefreshDiv = (ctx->BattMetaRefreshDiv + 1U) % 12U;

            /* Drop cached handle only on fatal transport/PnP error or PowerDown; otherwise keep warm! */
            if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0 ||
                InterlockedCompareExchange(&ctx->BattIoTargetStale, 0, 0) != 0 ||
                stOk == STATUS_DEVICE_REMOVED || stOk == STATUS_INVALID_DEVICE_STATE ||
                stOk == STATUS_FILE_CLOSED || stOk == STATUS_NO_SUCH_DEVICE) {
                WDFIOTARGET dropT = ctx->BattIoTarget;
                ctx->BattIoTarget = NULL;
                InterlockedExchange(&ctx->BattIoTargetStale, 0);
                if (dropT != NULL) {
                    WdfIoTargetClose(dropT);
                    WdfObjectDelete(dropT);
                }
            }
            battTarget = NULL;
            if (ctx->BattTargetLock != NULL) {
                WdfWaitLockRelease(ctx->BattTargetLock);
            }

            if (gotSkin || gotPmic || gotSmb1 || gotSmb2) {
                WdfSpinLockAcquire(ctx->HwLock);
                if (gotSkin) { ctx->SkinTempDeciC = skinDc; ctx->SkinTempValid = TRUE; }
                if (gotPmic) { ctx->PmicTempDeciC = pmicDc; }
                if (gotSmb1) { ctx->Smb1TempDeciC = smb1Dc; }
                if (gotSmb2) { ctx->Smb2TempDeciC = smb2Dc; }
                WdfSpinLockRelease(ctx->HwLock);
            }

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

                if (pct <= 2U) {
                    InterlockedExchange(&ctx->GpuClampUrgent, 1);
                    ScheduleGpuClampWork(ctx);
                }

                ctx->BattNotifyDivider++;
                ULONG effCap = (capMwh != 0xFFFFFFFFU) ? capMwh : ctx->LastNotifiedCapMwh;
                ULONG capDelta = (effCap >= ctx->LastNotifiedCapMwh)
                    ? (effCap - ctx->LastNotifiedCapMwh)
                    : (ctx->LastNotifiedCapMwh - effCap);
                BOOLEAN changed = (pct != ctx->LastNotifiedPct) ||
                                  (pwrState != ctx->LastNotifiedPowerState) ||
                                  (capDelta >= 50U);
                BOOLEAN periodic = (ctx->BattNotifyDivider >= 15U);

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
        } else {
            if (ctx->BattTargetLock != NULL) {
                WdfWaitLockRelease(ctx->BattTargetLock);
            }
        }

        /* v6.9.0.0: PASSIVE_LEVEL EE0-safe PMK8550 ADC5 Gen3 SDAM board thermistor sweep */
        if (ctx->AdcSdamReady && InterlockedCompareExchange(&ctx->PowerDown, 0, 0) == 0) {
            PollAdc5Gen3BoardThermsPassive(ctx);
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
ThermalPollCore(
    _Inout_ PTHERMAL_CTX ctx,
    _In_    BOOLEAN      FromStandbyTimer
    )
{
    ULONG keyMask = 0;
    UCHAR ponSts = 0, volUpSts = 0;
    BOOLEAN keysChanged = FALSE;

    if (InterlockedCompareExchange(&ctx->PowerDown, 0, 0) != 0) {
        return;
    }
    if (InterlockedCompareExchange(&ctx->PollInFlight, 1, 0) != 0) {
        /* Concurrent timer tick already running; bail cleanly (active tick will rearm) */
        return;
    }

    /* 1. Fast 20 Hz poll of PM8550 hardware keys (SPMI read outside HwLock!) + GPIO183 TACH falling-edge fallback */
    if (!ctx->TachInterruptActive && ctx->TachGpioBase != NULL) {
        ULONG bit = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->TachGpioBase + TLMM_IN_OUT_OFF)) & 1U;
        if (bit != ctx->LastTachBit) {
            ctx->LastTachBit = bit;
            if (bit == 0U) { /* soc_fan.ko IRQF_TRIGGER_FALLING */
                InterlockedIncrement(&ctx->TachPulseCount);
            }
        }
    }

    ULONG prevKeys = 0U;
    ULONG committedKeys = 0U;
    BOOLEAN debouncingKeys = FALSE;

    WdfSpinLockAcquire(ctx->HwLock);
    prevKeys = ctx->LastPmicKeys;
    WdfSpinLockRelease(ctx->HwLock);

    BOOLEAN displayOffForKey = (InterlockedCompareExchange(&ctx->DisplayOff, 0, 0) != 0);
    keyMask = PollPmicKeysRead(ctx, prevKeys, displayOffForKey, &ponSts, &volUpSts);
    WdfSpinLockAcquire(ctx->HwLock);
    ctx->LastPonRtSts = ponSts;
    ctx->LastVolUpSts = volUpSts;
    if (keyMask != ctx->LastPmicKeys) {
        /* v6.13.0.0 Standby Wake Fix: While DisplayOff==1 (Modern Standby DRIPS), PollPmicKeysRead()
         * ALREADY double-checked SPMI PMIC_PON_INT_RT_STS in hardware within this tick; commit a
         * Power-button press IMMEDIATELY on Sample 1 so quick taps are never dropped by 2-tick debounce! */
        BOOLEAN instantStandbyWakePress =
            displayOffForKey &&
            ((keyMask & NP05J_PMIC_KEY_POWER_BIT) != 0U) &&
            ((ctx->LastPmicKeys & NP05J_PMIC_KEY_POWER_BIT) == 0U);
        if (instantStandbyWakePress) {
            ctx->LastPmicKeys        = keyMask;
            ctx->PmicKeysPendingMask = keyMask;
            ctx->PmicKeysDebounceCnt = 0U;
            keysChanged              = TRUE;
        } else if (keyMask == ctx->PmicKeysPendingMask) {
            ctx->PmicKeysDebounceCnt++;
            if (ctx->PmicKeysDebounceCnt >= 1U) {
                /* 2 consecutive matching samples (25 ms follow-up): commit key edge cleanly */
                ctx->LastPmicKeys        = keyMask;
                ctx->PmicKeysDebounceCnt = 0U;
                keysChanged              = TRUE;
            } else {
                debouncingKeys = TRUE;
            }
        } else {
            ctx->PmicKeysPendingMask = keyMask;
            ctx->PmicKeysDebounceCnt = 0U;
            debouncingKeys           = TRUE;
        }
    } else {
        if (ctx->PmicKeysPendingMask != ctx->LastPmicKeys) {
            /* Single-sample candidate reverted before 2nd sample: reject bounce/glitch */
            InterlockedIncrement(&ctx->PmicKeyGlitchCount);
        }
        ctx->PmicKeysPendingMask = keyMask;
        ctx->PmicKeysDebounceCnt = 0U;
    }
    committedKeys = ctx->LastPmicKeys;
    WdfSpinLockRelease(ctx->HwLock);

    if (keysChanged && ctx->PmicKeysCb != NULL) {
        ExNotifyCallback(ctx->PmicKeysCb, (PVOID)(ULONG_PTR)committedKeys, NULL);
    }

    /* 2. Active (250 ms) / DisplayOff (4 s fallback or 30 s coalesced StandbyTimer) Thermal & Fan update */
    BOOLEAN displayOffNow = (InterlockedCompareExchange(&ctx->DisplayOff, 0, 0) != 0);
    BOOLEAN forceFast     = FromStandbyTimer || (InterlockedExchange(&ctx->ForceFastThermalUpdate, 0) != 0);
    ULONG   tickThresh    = displayOffNow ? IDLE_THERMAL_TICK_DIV : THERMAL_TICK_DIV;
    if (displayOffNow && !debouncingKeys && committedKeys == 0U && !ctx->StandbyQuietLatchCleared &&
        KeQueryInterruptTime() >= (ctx->DisplayOffSince100ns + PON_STANDBY_LATCH_GUARD_100NS)) {
        PonClearPwrKeyLatchLocked(ctx);
        WdfSpinLockAcquire(ctx->HwLock);
        ctx->StandbyQuietLatchCleared = TRUE;
        WdfSpinLockRelease(ctx->HwLock);
    }
    ctx->TickCounter++;
    if (!forceFast && ctx->TickCounter < tickThresh) {
        WdfSpinLockAcquire(ctx->HwLock);
        ThermalArmNextTimerLocked(ctx, debouncingKeys, FALSE);
        WdfSpinLockRelease(ctx->HwLock);
        InterlockedExchange(&ctx->PollInFlight, 0);
        return;
    }
    ctx->TickCounter = 0;

    LONG pulses = InterlockedExchange(&ctx->TachPulseCount, 0);
    ULONG pulses500 = 0U;
    BOOLEAN tachGateReady = FALSE;
    if (displayOffNow) {
        pulses500 = (pulses > 0) ? (ULONG)(pulses / 8) : 0U;
        ctx->TachGateSubTick = 0U;
        ctx->TachGatePulseAccum = 0U;
        tachGateReady = !forceFast;
    } else if (forceFast) {
        if (pulses > 0) {
            ctx->TachGatePulseAccum += (ULONG)pulses;
        }
        tachGateReady = FALSE; /* Truncated window: never evaluate stall on forceFast */
    } else {
        if (pulses > 0) {
            ctx->TachGatePulseAccum += (ULONG)pulses;
        }
        ctx->TachGateSubTick++;
        if (ctx->TachGateSubTick >= 2U) {
            /* Full 500 ms TACH gate (2 x 250 ms active thermal ticks) */
            pulses500 = ctx->TachGatePulseAccum;
            ctx->TachGateSubTick = 0U;
            ctx->TachGatePulseAccum = 0U;
            tachGateReady = TRUE;
        }
    }
    LONG maxTemp = 0;

    WdfSpinLockAcquire(ctx->HwLock);
    if (pulses > 0) {
        ctx->TachEverSeen = TRUE;
    }
    ULONG prevAppliedDuty = ctx->AppliedDutyPct;
    ctx->LastMaxTempDeciC = ReadAllTsensZonesDeciC(ctx);
    UpdateCpuGpuEmaLocked(ctx, displayOffNow);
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
            hwDuty = 55U; /* breakaway pulse to overcome static rotor friction */
        }
    }

    /* Grant 3.0s spin-up grace whenever transitioning from 0% -> >0% so rotor acceleration
     * never triggers a false stall kick (fixes StallKicks=3 off-by-one pipeline bug!). */
    if (prevAppliedDuty == 0U && hwDuty > 0U) {
        if (ctx->StallKickCooldown < 12U) {
            ctx->StallKickCooldown = 12U;
        }
        ctx->TachZeroStreak = 0U;
    }

    /* ZTE soc_fan.ko nb_fan_rpm_check stall detection & bounded 10-retry recovery:
     * ONLY evaluate on a full 500ms gate when hardware GpioInt TACH is active (20 Hz software
     * polling Nyquist-aliases 360-1000 Hz TACH!) AND fan was ALREADY running (prevAppliedDuty > 0). */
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
    } else if (tachGateReady && prevAppliedDuty > 0U &&
               ctx->TachInterruptActive && ctx->TachEverSeen && !ctx->FanStallLockedOut) {
        BOOLEAN stalled = (liveCompRpm <= (targetLevel * 1000U));
        if (stalled) {
            ctx->TachZeroStreak++;
            if (ctx->TachZeroStreak >= 3U && ctx->StallKickCooldown == 0U && hwDuty < 100U) {
                if (ctx->FanStallRetryCount < ZTE_FAN_MAX_STALL_RETRIES) {
                    ctx->FanStallRetryCount++;
                    ctx->StallKickCount++;
                    ctx->TachZeroStreak = 0U;
                    ctx->StallKickCooldown = 40U; /* Max 1 stall recovery per 10 seconds (250ms ticks) */
                    ctx->StallRecoveryPhase = 1U;
                    hwDuty = 0U; /* Phase 1: clean stop + 50ms ldom7 power-cycle before 100% kick */
                    ctx->FanHwSynced = FALSE;
                    ScheduleFanRailWork(ctx, 3);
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
        InterlockedExchange(&ctx->PollInFlight, 0);
        return;
    }

    if (hwDuty == 0U) {
        if (ctx->Ldom7Powered && ctx->StallRecoveryPhase == 0U) {
            ctx->ZeroRpmIdleTicks++;
            if (displayOffNow || ctx->ZeroRpmIdleTicks >= 20U) { /* Cut ldom7 immediately in DisplayOff, or >5s active 0 RPM */
                ScheduleFanRailWork(ctx, 1);
            }
        }
    } else {
        ctx->ZeroRpmIdleTicks = 0U;
        if (!ctx->Ldom7Powered) {
            ScheduleFanRailWork(ctx, 2); /* Re-enable ldom7 VRM before spin-up */
            if (ctx->SpinKickTicksLeft < 3U) {
                ctx->SpinKickTicksLeft = 3U;
            }
            /* Grant 4.0s grace while ldom7 VRM ramps & rotor accelerates so cold spin-up never trips false stall */
            if (ctx->StallKickCooldown < 16U) {
                ctx->StallKickCooldown = 16U;
            }
            ctx->TachZeroStreak = 0U;
        }
    }

    ApplyFanHardwareDutyLocked(ctx, hwDuty);

    if (hwDuty == 0U) {
        ctx->LastFanRpm = 0U;
    } else if (tachGateReady && pulses500 > 2U && ctx->TachInterruptActive) {
        ctx->LastFanRpm = liveCompRpm;
    } else if (!tachGateReady && ctx->LastFanRpm > 0U && ctx->TachInterruptActive) {
        /* Hold last live 500ms TACH RPM across intermediate 250ms tick */
    } else if (ctx->FanMode == FAN_MODE_LEVEL && targetLevel <= 5U) {
        ctx->LastFanRpm = gSocFanLevelEstRpm[targetLevel];
    } else {
        ctx->LastFanRpm = 4500U + (hwDuty * 155U);
    }
    WdfSpinLockRelease(ctx->HwLock);

    /* 2a. Synchronize C11 TsensVadcHub + ThermalPepArbiter BEFORE ApplyEpssProfile & notify ChargeBypass */
    {
        NP05J_THERMAL_POLICY_OUT pol;
        NP05J_THERMAL_BYPASS_MSG bypMsg;
        PCALLBACK_OBJECT bypCb = NULL;
        LONG battDc, skinDc;
        BOOLEAN fastChg;

        RtlZeroMemory(&pol, sizeof(pol));
        RtlZeroMemory(&bypMsg, sizeof(bypMsg));

        WdfSpinLockAcquire(ctx->HwLock);
        {
            LONG ts3 = (ctx->ZoneTempDeciC[3] > 0) ? ctx->ZoneTempDeciC[3] : maxTemp;
            battDc  = (ctx->BattTempDeciC > 0)
                ? ctx->BattTempDeciC
                : ((ts3 > 400) ? (ts3 - 150) : ((ts3 > 250) ? 250 : ts3));
            if (ctx->SkinTempValid) {
                skinDc = ctx->SkinTempDeciC;
            } else if (ctx->BattTempDeciC > 0) {
                LONG sysContrib = (ts3 > ctx->BattTempDeciC) ? ((ts3 - ctx->BattTempDeciC) / 5) : 0;
                skinDc = ctx->BattTempDeciC - 10 + sysContrib;
                if (skinDc < 200) skinDc = 200;
            } else {
                skinDc = (ts3 > 400) ? (ts3 - 150) : ((ts3 > 250) ? 250 : ts3);
            }
        }
        fastChg = (ctx->FastChargeCoolActive != 0U);
        (VOID)NpTsensHubUpdate(
            &ctx->CoreHub,
            ctx->ZoneTempDeciC[0],
            ctx->ZoneTempDeciC[1],
            ctx->ZoneTempDeciC[2],
            ctx->ZoneTempDeciC[3],
            skinDc,
            battDc);
        NpThermalArbiterSetProfile(&ctx->CoreArb, (NP05J_THERM_PROFILE)((ctx->PerfProfile <= PERF_PROFILE_DIABLO) ? ctx->PerfProfile : PERF_PROFILE_BALANCED));
        NpThermalArbiterSetPowerSource(&ctx->CoreArb, (ctx->PowerProfileIsDc != 0U));
        NpThermalArbiterEvaluate(&ctx->CoreArb, &ctx->CoreHub.Current, fastChg, displayOffNow, &pol);
        bypCb = ctx->ThermalBypassCb;
        bypMsg.Version                 = 1U;
        bypMsg.ChargeBypassRecommended = pol.ChargeBypassRecommended ? 1U : 0U;
        bypMsg.SkinDeciC               = skinDc;
        bypMsg.MaxDieDeciC             = ctx->CoreHub.Current.MaxDieDeciC;
        WdfSpinLockRelease(ctx->HwLock);

        ApplyEpssProfile(ctx, maxTemp);

        if (bypCb != NULL && KeGetCurrentIrql() <= DISPATCH_LEVEL) {
            ExNotifyCallback(bypCb, &bypMsg, NULL);
        }
    }

    /* 2b. Live GPU Freq + BW Clamps (qcdxkm8480 AlgMin/MaxClampPstate): enqueue PASSIVE_LEVEL write only on change + 3.0s dwell */
    {
        ULONG fMin = 0U, fMax = NP05J_GPU_FREQ_MAX_VALID_PSTATE;
        ULONG bMin = 0U, bMax = NP05J_GPU_BW_MAX_VALID_PSTATE;
        BOOLEAN shouldSchedule = FALSE;
        ULONGLONG now100ns = KeQueryInterruptTime();
        WdfSpinLockAcquire(ctx->HwLock);
        ComputeGpuClampTargetsLocked(ctx, &fMin, &fMax, &bMin, &bMax);
        BOOLEAN changed = (fMin != ctx->GpuFreqAppliedMin) || (fMax != ctx->GpuFreqAppliedMax) ||
                          (bMin != ctx->GpuBwAppliedMin)   || (bMax != ctx->GpuBwAppliedMax);
        if (changed) {
            BOOLEAN urgent = (InterlockedCompareExchange(&ctx->GpuClampUrgent, 0, 0) != 0);
            shouldSchedule = GpuClampCooldownAllowLocked(ctx, now100ns, urgent);
        }
        WdfSpinLockRelease(ctx->HwLock);
        if (shouldSchedule) {
            ScheduleGpuClampWork(ctx);
        }
    }

    /* 3. Queue PASSIVE_LEVEL Battery & Skin/PMIC/SMB Temp Heartbeat (2 s active / ~60 s standby) */
    ctx->BattPollDiv++;
    ULONG battThresh = FromStandbyTimer ? 2U : ((!displayOffNow || ctx->FastChargeCoolActive != 0U) ? 8U : 15U);
    if (ctx->BattPollDiv >= battThresh) {
        ctx->BattPollDiv = 0U;
        ScheduleBattWork(ctx);
    }

    /* 4. Rearm adaptive one-shot timer (30s coalesced StandbyTimer in DisplayOff + GSIV 778, else PollTimer) */
    WdfSpinLockAcquire(ctx->HwLock);
    ThermalArmNextTimerLocked(ctx, debouncingKeys, FALSE);
    WdfSpinLockRelease(ctx->HwLock);
    InterlockedExchange(&ctx->PollInFlight, 0);
}

static
VOID
ThermalPollTimerFunc(
    _In_ WDFTIMER Timer
    )
{
    ThermalPollCore(GetThermalCtx(WdfTimerGetParentObject(Timer)), FALSE);
}

static
VOID
ThermalStandbyTimerFunc(
    _In_ WDFTIMER Timer
    )
{
    ThermalPollCore(GetThermalCtx(WdfTimerGetParentObject(Timer)), TRUE);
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
                    ctx->TachZeroStreak = 0U;
                    if (duty > 0U && ctx->StallKickCooldown < 16U) {
                        ctx->StallKickCooldown = 16U; /* 4.0s spin-up grace after IOCTL change */
                    }
                    if (duty > 0U && !ctx->Ldom7Powered) {
                        ScheduleFanRailWork(ctx, 2);
                    } else if (duty == 0U) {
                        ctx->ZeroRpmIdleTicks = 0U;
                    }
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
                    NpThermalArbiterSetProfile(&ctx->CoreArb, (NP05J_THERM_PROFILE)req->Profile);
                    if (req->Profile == PERF_PROFILE_DIABLO && ctx->GpuClampStage > 2U) {
                        ctx->GpuClampStage = 2U;
                    } else if (req->Profile == PERF_PROFILE_RISE && ctx->GpuClampStage > 3U) {
                        ctx->GpuClampStage = 3U;
                    } else if (ctx->GpuClampStage > 4U) {
                        ctx->GpuClampStage = 4U;
                    }
                    maxTemp = ctx->LastMaxTempDeciC;
                    if (ctx->FanMode == FAN_MODE_AUTO) {
                        ULONG prevDuty = ctx->AppliedDutyPct;
                        ULONG duty = ComputeRedMagicAdaptiveFanDuty(ctx, FALSE);
                        ctx->FanLevel = DutyToSocLevel(duty);
                        if (prevDuty == 0U && duty > 0U) {
                            if (ctx->StallKickCooldown < 16U) ctx->StallKickCooldown = 16U;
                            ctx->TachZeroStreak = 0U;
                            if (!ctx->Ldom7Powered) {
                                ScheduleFanRailWork(ctx, 2);
                            }
                        }
                        ApplyFanHardwareDutyLocked(ctx, duty);
                    }
                    WdfSpinLockRelease(ctx->HwLock);
                    ApplyEpssProfile(ctx, maxTemp);
                    InterlockedExchange(&ctx->GpuClampUrgent, 1);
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
    } else if (IoControlCode == IOCTL_NP05J_GET_UNIFIED_THERM_STATS) {
        NP05J_UNIFIED_THERM_STATS *out = NULL;
        if (OutputBufferLength < sizeof(NP05J_UNIFIED_THERM_STATS)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_UNIFIED_THERM_STATS));
            return;
        }
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status) && out != NULL) {
            RtlZeroMemory(out, sizeof(*out));
            WdfSpinLockAcquire(ctx->HwLock);
            out->Version                 = NP05J_UNIFIED_THERM_STATS_VERSION;
            out->StructSize              = (ULONG)sizeof(*out);
            out->SkinDeciC               = ctx->CoreHub.Current.SkinDeciC;
            out->BattDeciC               = ctx->CoreHub.Current.BattDeciC;
            out->FusedDeciC              = ctx->CoreHub.Current.FusedDeciC;
            out->SlopeDeciC              = ctx->CoreHub.Current.SlopeDeciC;
            out->OutliersRejected        = ctx->CoreHub.Current.OutliersRejected;
            out->Ldom7CmdDbAddr          = ctx->FanLdom7Addr;
            out->FanTargetRawDutyPct     = ctx->TargetRawDutyPct;
            out->FanAppliedDutyPct       = ctx->AppliedDutyPct;
            out->FanStallKickCount       = ctx->StallKickCount;
            out->ChargeBypassRecommended = ctx->CoreArb.LastOut.ChargeBypassRecommended ? 1U : 0U;
            out->PerfCapPct              = ctx->EffCapPct[0];
            out->PrimeCapPct             = ctx->EffCapPct[1];
            out->PerfFloorPct            = ctx->EffFloorPct[0];
            out->PrimeFloorPct           = ctx->EffFloorPct[1];
            WdfSpinLockRelease(ctx->HwLock);
            info = sizeof(*out);
        }
    } else if (IoControlCode == IOCTL_NP05J_GET_BOARD_THERMS) {
        NP05J_BOARD_THERMISTORS *out = NULL;
        if (OutputBufferLength < sizeof(NP05J_BOARD_THERMISTORS)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_BOARD_THERMISTORS));
            return;
        }
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status) && out != NULL) {
            RtlZeroMemory(out, sizeof(*out));
            WdfSpinLockAcquire(ctx->HwLock);
            out->Version           = NP05J_BOARD_THERMS_VERSION;
            out->StructSize        = (ULONG)sizeof(*out);
            out->AdcSdamReady      = ctx->AdcSdamReady ? 1U : 0U;
            out->ValidMask         = ctx->AdcValidMask;
            out->SkinThermDeciC    = ctx->AdcSkinDeciC;
            out->WlanThermDeciC    = ctx->AdcWlanDeciC;
            out->XoThermDeciC      = ctx->AdcXoDeciC;
            out->UsbThermDeciC     = ctx->AdcUsbDeciC;
            out->PmkDieDeciC       = ctx->AdcPmkDieDeciC;
            out->Pm8550DieDeciC    = ctx->AdcPm8550DieDeciC;
            out->Pa1ThermDeciC     = ctx->AdcPa1DeciC;
            out->SideKeyThermDeciC = ctx->AdcSideKeyDeciC;
            out->VphPwrMv          = ctx->AdcVphPwrMv;
            out->PollCount         = ctx->AdcPollCount;
            out->FaultCount        = ctx->AdcFaultCount;
            out->SdamApid          = (ctx->ApidAdcSdam >= 0) ? (ULONG)ctx->ApidAdcSdam : 0U;
            WdfSpinLockRelease(ctx->HwLock);
            info = sizeof(*out);
        }
    } else if (IoControlCode == IOCTL_NP05J_GET_GPU_CLAMP_STATS) {
        NP05J_GPU_CLAMP_STATS *out = NULL;
        if (OutputBufferLength < sizeof(NP05J_GPU_CLAMP_STATS)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_GPU_CLAMP_STATS));
            return;
        }
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status) && out != NULL) {
            RtlZeroMemory(out, sizeof(*out));
            WdfSpinLockAcquire(ctx->HwLock);
            out->Version              = NP05J_GPU_CLAMP_STATS_VERSION;
            out->StructSize           = (uint32_t)sizeof(*out);
            out->ActiveProfile        = ctx->PerfProfile;
            out->ActiveSource         = ctx->PowerProfileSource;
            out->IsDcPower            = ctx->PowerProfileIsDc;
            out->DisplayOff           = (InterlockedCompareExchange(&ctx->DisplayOff, 0, 0) != 0) ? 1U : 0U;
            out->FreqTargetMinPstate  = ctx->GpuFreqTargetMin;
            out->FreqTargetMaxPstate  = ctx->GpuFreqTargetMax;
            out->FreqAppliedMinPstate = ctx->GpuFreqAppliedMin;
            out->FreqAppliedMaxPstate = ctx->GpuFreqAppliedMax;
            out->BwTargetMinPstate    = ctx->GpuBwTargetMin;
            out->BwTargetMaxPstate    = ctx->GpuBwTargetMax;
            out->BwAppliedMinPstate   = ctx->GpuBwAppliedMin;
            out->BwAppliedMaxPstate   = ctx->GpuBwAppliedMax;
            out->WriteCount           = ctx->GpuClampWriteCount;
            out->ProfileCbCount       = ctx->PowerProfileCbCount;
            WdfSpinLockRelease(ctx->HwLock);
            info = sizeof(*out);
        }
    } else if (IoControlCode == IOCTL_NP05J_GET_SPMI_IRQ_DIAG) {
        ULONG *out = NULL;
        if (OutputBufferLength < (12U * sizeof(ULONG))) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, 12U * sizeof(ULONG));
            return;
        }
        status = WdfRequestRetrieveOutputBuffer(Request, 12U * sizeof(ULONG), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status) && out != NULL) {
            RtlZeroMemory(out, 12U * sizeof(ULONG));
            ULONG accEn = 0xFFFFFFFFU, irqSts = 0xFFFFFFFFU, ownAcc = 0xFFFFFFFFU;
            if (ctx->SpmiIntrBase != NULL && ctx->Spmi.ChnlsBase != NULL &&
                ctx->PonVerified && ctx->ApidPon >= 0 && (ULONG)ctx->ApidPon < SPMI_V7_MAX_APIDS) {
                ULONG apid = (ULONG)ctx->ApidPon;
                if ((ctx->Ee0ApidBitmap[apid / 32U] & (1U << (apid % 32U))) != 0U &&
                    (((SIZE_T)apid * 0x1000U) + 0x10CU) <= ctx->Spmi.ChnlsLen) {
                    PUCHAR pbase = (PUCHAR)ctx->Spmi.ChnlsBase + ((SIZE_T)apid * 0x1000U);
                    accEn  = READ_REGISTER_ULONG((PULONG)(pbase + SPMI_V7_PIC_ACC_ENABLE_OFF));
                    irqSts = READ_REGISTER_ULONG((PULONG)(pbase + SPMI_V7_PIC_IRQ_STATUS_OFF));
                    ownAcc = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->SpmiIntrBase + ((apid / 32U) * 4U)));
                }
            }
            out[0]  = 1U; /* version */
            out[1]  = (ctx->SpmiIntrBase != NULL) ? 1U : 0U;
            out[2]  = ctx->SpmiIrqAssigned ? 1U : 0U;
            out[3]  = (ULONG)InterlockedCompareExchange(&ctx->SpmiIrqActive, 0, 0);
            out[4]  = (ULONG)ctx->ApidPon;
            out[5]  = accEn;
            out[6]  = irqSts;
            out[7]  = ownAcc;
            out[8]  = (ULONG)InterlockedCompareExchange(&ctx->SpmiPonIrqCount, 0, 0);
            out[9]  = (ULONG)InterlockedCompareExchange(&ctx->SpmiPonWakeCount, 0, 0);
            out[10] = (ULONG)InterlockedCompareExchange(&ctx->SpmiOtherMaskedCount, 0, 0);
            out[11] = (ULONG)InterlockedCompareExchange(&ctx->PonLatchWakeHits, 0, 0);
            info = 12U * sizeof(ULONG);
        }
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
    ULONG addr;

    Ctx->FanLdom7Present = FALSE;
    Ctx->FanLdom7Addr    = 0U;

    pa.QuadPart = (LONGLONG)SM8750_CMDDB_PHYS_BASE;
    base = (const UCHAR *)MmMapIoSpaceEx(pa, SM8750_CMDDB_SIZE, PAGE_READONLY | PAGE_NOCACHE);
    if (base == NULL) {
        return;
    }

    addr = NpTsensResolveVrmCmdDb(&Ctx->CoreHub, base, SM8750_CMDDB_SIZE, "ldom7");
    if (addr != 0U) {
        Ctx->FanLdom7Addr    = addr;
        Ctx->FanLdom7Present = TRUE;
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
    ctx->SpmiIrqAssigned = FALSE;
    InterlockedExchange(&ctx->SpmiIrqActive, 0L);
    InterlockedExchange(&ctx->SpmiPonIrqCount, 0L);
    InterlockedExchange(&ctx->SpmiPonWakeCount, 0L);
    InterlockedExchange(&ctx->SpmiOtherMaskedCount, 0L);
    InterlockedExchange(&ctx->SpmiPicPollHits, 0L);
    RtlZeroMemory(ctx->Ee0ApidBitmap, sizeof(ctx->Ee0ApidBitmap));

    for (ULONG i = 0; i < count; i++) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR desc = WdfCmResourceListGetDescriptor(ResourcesTranslated, i);
        PCM_PARTIAL_RESOURCE_DESCRIPTOR rawDesc = (i < WdfCmResourceListGetCount(ResourcesRaw))
            ? WdfCmResourceListGetDescriptor(ResourcesRaw, i) : NULL;
        if (desc->Type == CmResourceTypeInterrupt) {
            if (rawDesc != NULL && rawDesc->Type == CmResourceTypeInterrupt &&
                rawDesc->u.Interrupt.Vector == SPMI_V7_GSIV_EE0) {
                ctx->SpmiIrqAssigned = TRUE;
            }
            continue;
        }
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
        } else if (phys == SPMI_V7_INTR_PA) {
            ctx->SpmiIntrBase = mapped; ctx->SpmiIntrLen = len;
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
    if (ctx->SpmiIntrBase == NULL) {
        ctx->SpmiIntrBase = MapFallbackMmio(SPMI_V7_INTR_PA, SPMI_V7_INTR_LEN);
        if (ctx->SpmiIntrBase != NULL) ctx->SpmiIntrLen = SPMI_V7_INTR_LEN;
    }
    if (ctx->RpmhDrv2Base == NULL) {
        ctx->RpmhDrv2Base = MapFallbackMmio(0x16520000ULL, 0x00010000U);
        if (ctx->RpmhDrv2Base != NULL) ctx->RpmhDrv2Len = 0x00010000U;
    }
    ctx->Ldom7CutDone = FALSE;

    /* Discover exact SPMI v7 APIDs & enforce strict EE0 ownership (zero XPU risk vs ADSP EE2) */
    ctx->ApidFanMon      = -1;
    ctx->ApidAdcSdam     = -1;
    ctx->AdcSdamReady    = FALSE;
    ctx->FanMonVerified  = FALSE;
    RtlZeroMemory(ctx->AdcChanFailStreak, sizeof(ctx->AdcChanFailStreak));
    ctx->PmicKeysPendingMask = 0U;
    ctx->PmicKeysDebounceCnt = 0U;
    InterlockedExchange(&ctx->PmicKeyGlitchCount, 0L);
    ProbeCmdDbLdom7ReadOnly(ctx);

    if (ctx->Spmi.ApidMapBase != NULL && ctx->Spmi.CnfgBase != NULL &&
        ctx->Spmi.ObsrvrBase != NULL && ctx->Spmi.ChnlsBase != NULL) {
        ctx->ApidFanLpg   = SpmiV7FindApid(&ctx->Spmi, PM8550_SID1, PM8550_LPG_CH3_FAN_ADDR);
        ctx->ApidFanGpio9 = SpmiV7FindApid(&ctx->Spmi, PM8550_SID1, PM8550_GPIO9_FAN_ADDR);
        ctx->ApidFanMon   = SpmiV7FindApid(&ctx->Spmi, PM8550_SID1, PM8550_FAN_MON_ADDR);
        ctx->ApidPon      = SpmiV7FindApid(&ctx->Spmi, PM8550_SID0, PMK8550_PON_HLOS_ADDR);
        ctx->ApidVolUp    = SpmiV7FindApid(&ctx->Spmi, PM8550_SID1, PM8550_GPIO6_VOLUP_ADDR);
        {
            LONG apidAdc = SpmiV7FindApid(&ctx->Spmi, PM8550_SID0, PMK8550_ADC_SDAM0_ADDR);
            if (apidAdc < 0 || !SpmiV7IsApidOwnedByEe0(&ctx->Spmi, (ULONG)apidAdc)) {
                apidAdc = SpmiV7FindApid(&ctx->Spmi, PM8550_SID0, PMK8550_ADC_SDAM1_ADDR);
            }
            if (apidAdc >= 0 && SpmiV7IsApidOwnedByEe0(&ctx->Spmi, (ULONG)apidAdc)) {
                UCHAR sdamType = 0U;
                if (NT_SUCCESS(SpmiReadByteLocked(ctx, (ULONG)apidAdc, PMIC_PERPH_TYPE_REG, &sdamType)) &&
                    sdamType != 0x00U && sdamType != 0xFFU) {
                    ctx->ApidAdcSdam  = apidAdc;
                    ctx->AdcSdamReady = TRUE;
                }
            }
        }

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

        if (ctx->PonVerified) {
            PonArmPwrKeyEdgeLatch(ctx);
        }

        /* v6.15.0.0: Pre-compute EE0 APID ownership bitmap & quiesce/arm SPMI PIC for PON (APID 581) */
        for (ULONG apid = 0U; apid < SPMI_V7_MAX_APIDS; apid++) {
            if (SpmiV7IsApidOwnedByEe0(&ctx->Spmi, apid)) {
                ctx->Ee0ApidBitmap[apid / 32U] |= (1U << (apid % 32U));
            }
        }
        ULONG spmiPrePendCnt = 0U, spmiFirstPendApid = 0xFFFFFFFFU;
        ULONG ponPicAccEn = 0xFFFFFFFFU, ponPicIrqSts = 0xFFFFFFFFU, ponOwnerAcc = 0xFFFFFFFFU;
        if (ctx->SpmiIntrBase != NULL && ctx->Spmi.ChnlsBase != NULL) {
            SpmiV7QuiesceAndArmPonPic(ctx, TRUE, &spmiPrePendCnt, &spmiFirstPendApid);
            if (ctx->PonVerified && ctx->ApidPon >= 0 && (ULONG)ctx->ApidPon < SPMI_V7_MAX_APIDS) {
                ULONG apid = (ULONG)ctx->ApidPon;
                if ((ctx->Ee0ApidBitmap[apid / 32U] & (1U << (apid % 32U))) != 0U &&
                    (((SIZE_T)apid * 0x1000U) + 0x10CU) <= ctx->Spmi.ChnlsLen) {
                    PUCHAR pbase = (PUCHAR)ctx->Spmi.ChnlsBase + ((SIZE_T)apid * 0x1000U);
                    ponPicAccEn  = READ_REGISTER_ULONG((PULONG)(pbase + SPMI_V7_PIC_ACC_ENABLE_OFF));
                    ponPicIrqSts = READ_REGISTER_ULONG((PULONG)(pbase + SPMI_V7_PIC_IRQ_STATUS_OFF));
                    ponOwnerAcc  = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->SpmiIntrBase + ((apid / 32U) * 4U)));
                }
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

        /* v6.0.3: 100% XPU-safe READ-ONLY Observer probe of PMK8550 PON_PBS (SID 0, 0x0800) &
         * SDAM2 (SID 0, 0x7100) to diagnose PS_HOLD_RESET_CTL / restart_reason on live silicon. */
        {
            LONG apidPbs   = SpmiV7FindApid(&ctx->Spmi, PM8550_SID0, 0x0800U);
            LONG apidSdam2 = SpmiV7FindApid(&ctx->Spmi, PM8550_SID0, 0x7100U);
            LONG apidEusb2 = SpmiV7FindApid(&ctx->Spmi, 7U, 0xFD00U);
            ULONG pbsOwner = 0xFFFFFFFFU, sdam2Owner = 0xFFFFFFFFU, hlosOwner = 0xFFFFFFFFU;
            ULONG fanLpgOwner = 0xFFFFFFFFU, eusb2Owner = 0xFFFFFFFFU;
            ULONG pbsTypeSub = 0xFFFFFFFFU, pbsReasons = 0xFFFFFFFFU;
            ULONG pbsPsHoldCtl = 0xFFFFFFFFU, pbsPsHoldCtl2 = 0xFFFFFFFFU, pbsSwReset = 0xFFFFFFFFU;
            ULONG hlosPsHold = 0xFFFFFFFFU, sdam2Info = 0xFFFFFFFFU;

            if (ctx->ApidFanLpg >= 0) {
                fanLpgOwner = SpmiV7GetApidOwnerEe(&ctx->Spmi, (ULONG)ctx->ApidFanLpg);
            }
            if (apidEusb2 >= 0) {
                eusb2Owner = SpmiV7GetApidOwnerEe(&ctx->Spmi, (ULONG)apidEusb2);
            }
            if (ctx->ApidPon >= 0) {
                hlosOwner = SpmiV7GetApidOwnerEe(&ctx->Spmi, (ULONG)ctx->ApidPon);
                UCHAR h5a = 0xFFU, h5b = 0xFFU, h10 = 0xFFU;
                (VOID)SpmiReadByteLocked(ctx, (ULONG)ctx->ApidPon, 0x5AU, &h5a);
                (VOID)SpmiReadByteLocked(ctx, (ULONG)ctx->ApidPon, 0x5BU, &h5b);
                (VOID)SpmiReadByteLocked(ctx, (ULONG)ctx->ApidPon, 0x10U, &h10);
                hlosPsHold = ((ULONG)h10 << 16) | ((ULONG)h5b << 8) | (ULONG)h5a;
            }
            if (apidPbs >= 0) {
                pbsOwner = SpmiV7GetApidOwnerEe(&ctx->Spmi, (ULONG)apidPbs);
                UCHAR r04 = 0xFFU, r05 = 0xFFU, r08 = 0xFFU, r0a = 0xFFU, r0c = 0xFFU, r0e = 0xFFU;
                UCHAR r5a = 0xFFU, r5b = 0xFFU, r81 = 0xFFU, r82 = 0xFFU, r10 = 0xFFU;
                (VOID)SpmiReadByteLocked(ctx, (ULONG)apidPbs, 0x04U, &r04);
                (VOID)SpmiReadByteLocked(ctx, (ULONG)apidPbs, 0x05U, &r05);
                (VOID)SpmiReadByteLocked(ctx, (ULONG)apidPbs, 0x08U, &r08);
                (VOID)SpmiReadByteLocked(ctx, (ULONG)apidPbs, 0x0AU, &r0a);
                (VOID)SpmiReadByteLocked(ctx, (ULONG)apidPbs, 0x0CU, &r0c);
                (VOID)SpmiReadByteLocked(ctx, (ULONG)apidPbs, 0x0EU, &r0e);
                (VOID)SpmiReadByteLocked(ctx, (ULONG)apidPbs, 0x10U, &r10);
                (VOID)SpmiReadByteLocked(ctx, (ULONG)apidPbs, 0x5AU, &r5a);
                (VOID)SpmiReadByteLocked(ctx, (ULONG)apidPbs, 0x5BU, &r5b);
                (VOID)SpmiReadByteLocked(ctx, (ULONG)apidPbs, 0x81U, &r81);
                (VOID)SpmiReadByteLocked(ctx, (ULONG)apidPbs, 0x82U, &r82);
                pbsTypeSub    = ((ULONG)r10 << 16) | ((ULONG)r05 << 8) | (ULONG)r04;
                pbsReasons    = ((ULONG)r0e << 24) | ((ULONG)r0c << 16) | ((ULONG)r0a << 8) | (ULONG)r08;
                pbsPsHoldCtl  = (ULONG)r5a;
                pbsPsHoldCtl2 = (ULONG)r5b;
                pbsSwReset    = ((ULONG)r82 << 8) | (ULONG)r81;
            }
            if (apidSdam2 >= 0) {
                sdam2Owner = SpmiV7GetApidOwnerEe(&ctx->Spmi, (ULONG)apidSdam2);
                UCHAR s04 = 0xFFU, s05 = 0xFFU, s48 = 0xFFU, s58 = 0xFFU;
                (VOID)SpmiReadByteLocked(ctx, (ULONG)apidSdam2, 0x04U, &s04);
                (VOID)SpmiReadByteLocked(ctx, (ULONG)apidSdam2, 0x05U, &s05);
                (VOID)SpmiReadByteLocked(ctx, (ULONG)apidSdam2, 0x48U, &s48);
                (VOID)SpmiReadByteLocked(ctx, (ULONG)apidSdam2, 0x58U, &s58);
                sdam2Info = ((ULONG)s58 << 24) | ((ULONG)s48 << 16) | ((ULONG)s05 << 8) | (ULONG)s04;
            }

            {
                UNICODE_STRING paramPath, valName;
                OBJECT_ATTRIBUTES paramOa;
                HANDLE hParam = NULL;
                ULONG disp = 0;
                RtlInitUnicodeString(&paramPath,
                    L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Np05jUnifiedThermalGov\\Parameters");
                InitializeObjectAttributes(&paramOa, &paramPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
                if (NT_SUCCESS(ZwCreateKey(&hParam, KEY_SET_VALUE, &paramOa, 0, NULL, REG_OPTION_NON_VOLATILE, &disp)) &&
                    hParam != NULL) {
                    ULONG v;
                    v = (ULONG)apidPbs;     RtlInitUnicodeString(&valName, L"PonPbsApid");       (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = pbsOwner;           RtlInitUnicodeString(&valName, L"PonPbsOwnerEe");    (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = pbsTypeSub;         RtlInitUnicodeString(&valName, L"PonPbsTypeSub");    (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = pbsReasons;         RtlInitUnicodeString(&valName, L"PonPbsReasons");    (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = pbsPsHoldCtl;       RtlInitUnicodeString(&valName, L"PonPsHoldCtl");     (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = pbsPsHoldCtl2;      RtlInitUnicodeString(&valName, L"PonPsHoldCtl2");    (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = pbsSwReset;         RtlInitUnicodeString(&valName, L"PonPbsSwReset");    (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = hlosOwner;          RtlInitUnicodeString(&valName, L"PonHlosOwnerEe");   (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = hlosPsHold;         RtlInitUnicodeString(&valName, L"PonHlosPsHold");    (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = (ULONG)apidSdam2;   RtlInitUnicodeString(&valName, L"Sdam2Apid");        (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = sdam2Owner;         RtlInitUnicodeString(&valName, L"Sdam2OwnerEe");     (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = sdam2Info;          RtlInitUnicodeString(&valName, L"Sdam2RestartInfo"); (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = (ULONG)(ctx->SpmiFanReady ? 1U : 0U); RtlInitUnicodeString(&valName, L"SpmiFanReady"); (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = fanLpgOwner;        RtlInitUnicodeString(&valName, L"FanLpgOwnerEe");    (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = (ULONG)apidEusb2;   RtlInitUnicodeString(&valName, L"Eusb2Apid");        (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = eusb2Owner;         RtlInitUnicodeString(&valName, L"Eusb2OwnerEe");     (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = (ctx->SpmiIntrBase != NULL) ? 1U : 0U; RtlInitUnicodeString(&valName, L"SpmiIntrMapped"); (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = ctx->SpmiIrqAssigned ? 1U : 0U;        RtlInitUnicodeString(&valName, L"SpmiIrqAssigned"); (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = (ULONG)ctx->ApidPon;                   RtlInitUnicodeString(&valName, L"PonApid");         (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = ponPicAccEn;                           RtlInitUnicodeString(&valName, L"PonPicAccEn");     (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = ponPicIrqSts;                          RtlInitUnicodeString(&valName, L"PonPicIrqSts");    (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = ponOwnerAcc;                           RtlInitUnicodeString(&valName, L"PonOwnerAcc");     (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = spmiPrePendCnt;                        RtlInitUnicodeString(&valName, L"SpmiPrePendingCnt"); (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    v = spmiFirstPendApid;                     RtlInitUnicodeString(&valName, L"SpmiFirstPendingApid"); (VOID)ZwSetValueKey(hParam, &valName, 0, REG_DWORD, &v, sizeof(v));
                    ZwClose(hParam);
                }
            }
        }
    }

    InitScmiFastChannelFromUefi(ctx);

    ctx->PerfProfile = PERF_PROFILE_BALANCED;
    ctx->FanMode     = FAN_MODE_AUTO;
    ctx->EffCapPct[0] = ctx->EffCapPct[1] = 100U;
    ctx->LastNotifiedPct = 0xFFFFFFFFU;
    ctx->LastNotifiedPowerState = 0xFFFFFFFFU;
    ctx->GpuClampKeyIndex  = -1;
    ctx->GpuFreqTargetMin  = 0U;
    ctx->GpuFreqTargetMax  = NP05J_GPU_FREQ_MAX_VALID_PSTATE;
    ctx->GpuFreqAppliedMin = 0xFFFFFFFFU; /* Always clear stale non-volatile GPU Freq/BW clamps on warm boot */
    ctx->GpuFreqAppliedMax = 0xFFFFFFFFU;
    ctx->GpuBwTargetMin    = 0U;
    ctx->GpuBwTargetMax    = NP05J_GPU_BW_MAX_VALID_PSTATE;
    ctx->GpuBwAppliedMin   = 0xFFFFFFFFU;
    ctx->GpuBwAppliedMax   = 0xFFFFFFFFU;
    ctx->GpuClampStage     = 0U;
    ctx->GpuClampLastWrite100ns = 0ULL;
    ctx->GpuClampLastProfile    = PERF_PROFILE_BALANCED;
    ctx->GpuClampLastIsDc       = 0U;
    ctx->GpuClampLastDispOff    = 0U;
    ctx->GpuClampLastBcl        = 0U;
    InterlockedExchange(&ctx->GpuClampUrgent, 1);
    ctx->CpuGpuEmaInitialized = FALSE;
    ctx->Ldom7Powered = TRUE;
    ctx->ZeroRpmIdleTicks = 0U;
    InterlockedExchange(&ctx->BclChannelMask, 0L);
    InterlockedExchange(&ctx->BclCriticalActive, 0L);

    UCHAR initPon = 0, initVol = 0;
    ULONG pmicKeys = PollPmicKeysRead(ctx, 0U, FALSE, &initPon, &initVol);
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
    ctx->LastPonRtSts        = initPon;
    ctx->LastVolUpSts        = initVol;
    ctx->LastPmicKeys        = pmicKeys;
    ctx->PmicKeysPendingMask = pmicKeys;
    ctx->PmicKeysDebounceCnt = 0U;
    ctx->LastMaxTempDeciC = ReadAllTsensZonesDeciC(ctx);
    UpdateCpuGpuEmaLocked(ctx, TRUE);
    ULONG initDuty = ComputeRedMagicAdaptiveFanDuty(ctx, FALSE);
    ctx->FanLevel    = DutyToSocLevel(initDuty);
    if (initDuty > 0U) {
        ctx->StallKickCooldown = 16U;
    }
    ApplyFanHardwareDutyLocked(ctx, initDuty);
    WdfSpinLockRelease(ctx->HwLock);

    if (ctx->PmicKeysCb != NULL) {
        ExNotifyCallback(ctx->PmicKeysCb, (PVOID)(ULONG_PTR)pmicKeys, NULL);
    }

    /* Register external callbacks ONLY AFTER context, MMIO, and work items are fully initialized
     * (PowerDown stays 1 during registration so initial synchronous notifications cannot race init
     * or prematurely arm PollTimer before D0Entry!). */
    if (ctx->DisplayPowerReg == NULL) {
        (VOID)PoRegisterPowerSettingCallback(
            WdfDeviceWdmGetDeviceObject(Device),
            &NP05J_GUID_CONSOLE_DISPLAY_STATE,
            DisplayStatePowerCallback,
            ctx,
            &ctx->DisplayPowerReg
        );
    }

    /* Subscribe to Battery Current Limit (BCL) critical callbacks */
    {
        UNICODE_STRING bclName;
        OBJECT_ATTRIBUTES bclOa;

        if (ctx->BclNp05jCbReg == NULL) {
            RtlInitUnicodeString(&bclName, L"\\Callback\\Np05jBclEvent");
            InitializeObjectAttributes(&bclOa, &bclName, OBJ_CASE_INSENSITIVE, NULL, NULL);
            if (NT_SUCCESS(ExCreateCallback(&ctx->BclNp05jCbObj, &bclOa, TRUE, TRUE)) && ctx->BclNp05jCbObj != NULL) {
                ctx->BclNp05jCbReg = ExRegisterCallback(ctx->BclNp05jCbObj, ThermalNativeBclCallback, ctx);
            }
        }

        if (ctx->BclPmicCbReg == NULL) {
            RtlInitUnicodeString(&bclName, L"\\Callback\\PmicGlinkBCLCriticalCB");
            InitializeObjectAttributes(&bclOa, &bclName, OBJ_CASE_INSENSITIVE, NULL, NULL);
            if (NT_SUCCESS(ExCreateCallback(&ctx->BclPmicCbObj, &bclOa, TRUE, TRUE)) && ctx->BclPmicCbObj != NULL) {
                ctx->BclPmicCbReg = ExRegisterCallback(ctx->BclPmicCbObj, ThermalBclCallback, ctx);
            }
        }

        if (ctx->BclBattMgrCbReg == NULL) {
            RtlInitUnicodeString(&bclName, L"\\Callback\\BatteryManagerBCLCriticalCB");
            InitializeObjectAttributes(&bclOa, &bclName, OBJ_CASE_INSENSITIVE, NULL, NULL);
            if (NT_SUCCESS(ExCreateCallback(&ctx->BclBattMgrCbObj, &bclOa, TRUE, TRUE)) && ctx->BclBattMgrCbObj != NULL) {
                ctx->BclBattMgrCbReg = ExRegisterCallback(ctx->BclBattMgrCbObj, ThermalBclCallback, ctx);
            }
        }

        /* v6.9.5.0: Probe HKLM\...\Control\NP05J\Kep5Active (fail-closed 0 if absent) */
        {
            UNICODE_STRING kpPath;
            OBJECT_ATTRIBUTES kpOa;
            HANDLE hKp = NULL;
            ULONG kep5Val = 0U;
            RtlInitUnicodeString(&kpPath, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J");
            InitializeObjectAttributes(&kpOa, &kpPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
            if (NT_SUCCESS(ZwOpenKey(&hKp, KEY_QUERY_VALUE, &kpOa)) && hKp != NULL) {
                UCHAR kvBuf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
                UNICODE_STRING kvName;
                ULONG resLen = 0U;
                RtlInitUnicodeString(&kvName, L"Kep5Active");
                if (NT_SUCCESS(ZwQueryValueKey(hKp, &kvName, KeyValuePartialInformation, kvBuf, sizeof(kvBuf), &resLen))) {
                    PKEY_VALUE_PARTIAL_INFORMATION kv = (PKEY_VALUE_PARTIAL_INFORMATION)kvBuf;
                    if (kv->Type == REG_DWORD && kv->DataLength >= sizeof(ULONG)) {
                        ULONG rawVal = 0U;
                        RtlCopyMemory(&rawVal, kv->Data, sizeof(ULONG));
                        kep5Val = (rawVal != 0U) ? 1U : 0U;
                    }
                }
                ZwClose(hKp);
            }
            WdfSpinLockAcquire(ctx->HwLock);
            ctx->Kep5Active = kep5Val;
            WdfSpinLockRelease(ctx->HwLock);
        }

        /* v6.9.5.0: Subscribe to \Callback\Np05jPowerProfile published by qcpep8750 v6.13.0.0+ */
        if (ctx->PowerProfileCbReg == NULL) {
            RtlInitUnicodeString(&bclName, NP05J_POWER_PROFILE_CALLBACK_NAME);
            InitializeObjectAttributes(&bclOa, &bclName, OBJ_CASE_INSENSITIVE, NULL, NULL);
            if (NT_SUCCESS(ExCreateCallback(&ctx->PowerProfileCbObj, &bclOa, TRUE, TRUE)) && ctx->PowerProfileCbObj != NULL) {
                ctx->PowerProfileCbReg = ExRegisterCallback(ctx->PowerProfileCbObj, ThermalPowerProfileCallback, ctx);
            }
        }
    }

    InterlockedExchange(&ctx->PowerDown, 0);

    /* Apply initial thermal ceiling immediately so boot Prime bursts are governed from tick 0 */
    ApplyEpssProfile(ctx, ctx->LastMaxTempDeciC);

    ScheduleBattWork(ctx);
    ScheduleGpuClampWork(ctx);

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[Np05jUnifiedThermalGov] v6.18.0.0 (CoolHandFanCurve+GpuP0P8+Smooth6StgCpuEma+3sGpuClampDwell+SdamLock+KEP5=%u): SCMI=%u SPMI_Fan=%u ADC5=%u(apid=%d) (LPG=%d sub=0x%02X G9=%d EF00=%d/%u ldom7=%u@0x%X rsc=%u cb=%u) PON=%u(gen3=%u sub=0x%02X apid=%d) VU=%u(apid=%d) Zones=[%d/%d/%d/%d]\n",
        ctx->Kep5Active,
        ctx->ScmiFcReady, ctx->SpmiFanReady, ctx->AdcSdamReady, ctx->ApidAdcSdam, ctx->ApidFanLpg, ctx->LpgSubtype, ctx->ApidFanGpio9,
        ctx->ApidFanMon, ctx->FanMonVerified, ctx->FanLdom7Present, ctx->FanLdom7Addr,
        (ctx->RpmhDrv2Base != NULL) ? 1U : 0U, (ctx->RpmhSubmitCbObj != NULL) ? 1U : 0U,
        ctx->PonVerified, ctx->PonIsGen3, ctx->PonSubtype, ctx->ApidPon,
        ctx->VolUpVerified, ctx->ApidVolUp,
        ctx->ZoneTempDeciC[0], ctx->ZoneTempDeciC[1], ctx->ZoneTempDeciC[2], ctx->ZoneTempDeciC[3]));
    return STATUS_SUCCESS;
}

static
VOID
ThermalStopFanImmediately(
    _In_ PTHERMAL_CTX Ctx,
    _In_ BOOLEAN      WaitTimer,
    _In_ BOOLEAN      CutLdom7
    )
{
    PCALLBACK_OBJECT rpmhCb = NULL;
    ULONG ldom7Addr = 0U;
    BOOLEAN ldom7Present = FALSE;

    /* 1. Latch PowerDown FIRST so PollTimer/work items bail out cleanly. */
    InterlockedExchange(&Ctx->PowerDown, 1);
    InterlockedExchange(&Ctx->FanRailPendingOp, 0);

    /* 2. Stop/drain both timers BEFORE zeroing hardware so no in-flight tick turns the fan back ON! */
    if (Ctx->PollTimer != NULL) {
        (VOID)WdfTimerStop(Ctx->PollTimer, WaitTimer);
    }
    if (Ctx->StandbyTimer != NULL) {
        (VOID)WdfTimerStop(Ctx->StandbyTimer, WaitTimer);
    }

    /* 2b. On S5 PASSIVE_LEVEL cut, drain any in-flight FanRailWorkItem BEFORE cutting ldom7
     * so an active op=2/op=3 workitem cannot turn ldom7 back ON behind our back! */
    if (CutLdom7 && KeGetCurrentIrql() == PASSIVE_LEVEL) {
        LARGE_INTEGER railWait;
        railWait.QuadPart = -2500000LL; /* 250 ms bounded drain */
        (VOID)KeWaitForSingleObject(&Ctx->FanRailWorkIdleEvent, Executive, KernelMode, FALSE, &railWait);
    }

    /* 3. Stop LPG PWM, drive PM8550 GPIO9 actively HIGH (active-low OFF), & cut ldom7 on S5. */
    if (Ctx->HwLock != NULL) {
        WdfSpinLockAcquire(Ctx->HwLock);
        Ctx->FanHwSynced = FALSE;
        Ctx->FanPwmRunning = FALSE;
        Ctx->SlewedDutyPct = 0U;
        Ctx->SpinKickTicksLeft = 0U;
        Ctx->LastFanRpm = 0U;
        Ctx->ZeroRpmIdleTicks = 0U;
        ApplyFanHardwareDutyLocked(Ctx, 0U);
        ldom7Present = Ctx->FanLdom7Present;
        ldom7Addr    = Ctx->FanLdom7Addr;
        rpmhCb       = Ctx->RpmhSubmitCbObj;
        if (CutLdom7 && (rpmhCb == NULL || KeGetCurrentIrql() > DISPATCH_LEVEL)) {
            CutLdom7S5Locked(Ctx);
            Ctx->Ldom7Powered = FALSE;
        }
        WdfSpinLockRelease(Ctx->HwLock);
    }

    if (CutLdom7 && rpmhCb != NULL && ldom7Present && ldom7Addr != 0U && KeGetCurrentIrql() <= DISPATCH_LEVEL) {
        NP05J_RPMH_SUBMIT_REQ req;
        RtlZeroMemory(&req, sizeof(req));
        req.Version   = NP05J_RPMH_SUBMIT_VERSION;
        req.Op        = NP05J_RPMH_OP_VRM_ENABLE;
        req.CmdDbAddr = ldom7Addr;
        req.Enable    = 0U;
        ExNotifyCallback(rpmhCb, &req, NULL);
        if (Ctx->HwLock != NULL) {
            WdfSpinLockAcquire(Ctx->HwLock);
            if (req.Handled != 0) {
                if (NT_SUCCESS((NTSTATUS)req.Status)) {
                    Ctx->Ldom7CutDone = TRUE;
                    Ctx->Ldom7Powered = FALSE;
                }
            } else if (!Ctx->Ldom7CutDone) {
                CutLdom7S5Locked(Ctx);
                Ctx->Ldom7Powered = FALSE;
            }
            WdfSpinLockRelease(Ctx->HwLock);
        }
    }
}

static
NTSTATUS
ThermalEvtPowerPreprocess(
    _In_    WDFDEVICE Device,
    _Inout_ PIRP      Irp
    )
{
    PTHERMAL_CTX ctx = GetThermalCtx(Device);
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    if (ctx != NULL && ctx->PowerActionCb != NULL && stack != NULL &&
        (stack->MinorFunction == IRP_MN_SET_POWER || stack->MinorFunction == IRP_MN_QUERY_POWER)) {
        if (stack->Parameters.Power.Type == SystemPowerState) {
            SYSTEM_POWER_STATE sysState = stack->Parameters.Power.State.SystemState;
            POWER_ACTION shutType = stack->Parameters.Power.ShutdownType;
            if (sysState >= PowerSystemHibernate) {
                POWER_ACTION effAct = shutType;
                if (effAct == PowerActionNone) {
                    effAct = (sysState == PowerSystemHibernate) ? PowerActionHibernate : PowerActionShutdownOff;
                }
                ExNotifyCallback(ctx->PowerActionCb, (PVOID)(ULONG_PTR)effAct, (PVOID)(ULONG_PTR)sysState);
            } else if (stack->MinorFunction == IRP_MN_SET_POWER && sysState == PowerSystemWorking) {
                ExNotifyCallback(ctx->PowerActionCb, (PVOID)(ULONG_PTR)PowerActionNone, (PVOID)(ULONG_PTR)PowerSystemWorking);
            }
        } else if (stack->Parameters.Power.Type == DevicePowerState &&
                   stack->Parameters.Power.State.DeviceState >= PowerDeviceD3) {
            POWER_ACTION shutType = stack->Parameters.Power.ShutdownType;
            if (shutType == PowerActionShutdownReset ||
                shutType == PowerActionShutdownOff ||
                shutType == PowerActionShutdown ||
                shutType == PowerActionHibernate) {
                ExNotifyCallback(ctx->PowerActionCb, (PVOID)(ULONG_PTR)shutType, (PVOID)(ULONG_PTR)PowerSystemShutdown);
            }
        }
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return WdfDeviceWdmDispatchPreprocessedIrp(Device, Irp);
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
        /* Phase 1 Shutdown/Restart: drive GPIO9 HIGH + cut ldom7 AVDD immediately before S5 D3 */
        ThermalStopFanImmediately(ctx, TRUE, TRUE);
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
    BOOLEAN isS5 = (TargetState >= WdfPowerDeviceD3Final) ? TRUE : FALSE;

    ThermalStopFanImmediately(ctx, TRUE, isS5);

    if (isS5) {
        LARGE_INTEGER timeout;
        timeout.QuadPart = -3000000LL; /* 300 ms max S5 wait: never block Restart on dead QCOMBATTMGR */
        (VOID)KeWaitForSingleObject(&ctx->BattWorkIdleEvent, Executive, KernelMode, FALSE, &timeout);
        timeout.QuadPart = -3000000LL;
        (VOID)KeWaitForSingleObject(&ctx->GpuClampIdleEvent, Executive, KernelMode, FALSE, &timeout);
        timeout.QuadPart = -3000000LL;
        (VOID)KeWaitForSingleObject(&ctx->FanRailWorkIdleEvent, Executive, KernelMode, FALSE, &timeout);
        /* Restore clean uncapped GPU Freq [P0..P6] & BW [P0..P10] before S5 reboot! */
        if (ctx->GpuClampKeyIndex >= 0 &&
            (ctx->GpuFreqAppliedMin != 0U || ctx->GpuFreqAppliedMax != NP05J_GPU_FREQ_MAX_VALID_PSTATE ||
             ctx->GpuBwAppliedMin != 0U   || ctx->GpuBwAppliedMax != NP05J_GPU_BW_MAX_VALID_PSTATE)) {
            WriteAllGpuClampsPassive(ctx, 0U, NP05J_GPU_FREQ_MAX_VALID_PSTATE, 0U, NP05J_GPU_BW_MAX_VALID_PSTATE);
        }
    } else {
        if (ctx->BattWorkItem != NULL) {
            WdfWorkItemFlush(ctx->BattWorkItem);
        }
        if (ctx->GpuClampWorkItem != NULL) {
            WdfWorkItemFlush(ctx->GpuClampWorkItem);
        }
        if (ctx->FanRailWorkItem != NULL) {
            WdfWorkItemFlush(ctx->FanRailWorkItem);
        }
    }
    CloseCachedBattTarget(ctx);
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
    ctx->Ldom7CutDone = FALSE;

    if (PreviousState != WdfPowerDeviceD3Final) {
        LONG maxTemp = 0;
        ULONG initDuty = 0U;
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
        ctx->TachGateSubTick = 0U;
        ctx->TachGatePulseAccum = 0U;
        ctx->ZeroRpmIdleTicks = 0U;
        ctx->FanHwSynced = FALSE;
        ctx->FanPwmRunning = FALSE;
        ctx->TickCounter = 0U;
        ctx->DisplayOffThermalDiv = 0U;
        ctx->PmicKeysPendingMask = ctx->LastPmicKeys;
        ctx->PmicKeysDebounceCnt = 0U;
        ctx->CoreHub.HasPrev = false;
        ctx->EmaInitialized = FALSE;
        ctx->CpuGpuEmaInitialized = FALSE;
        ctx->LastMaxTempDeciC = ReadAllTsensZonesDeciC(ctx);
        UpdateCpuGpuEmaLocked(ctx, TRUE);
        maxTemp = ctx->LastMaxTempDeciC;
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
        if (initDuty > 0U && ctx->StallKickCooldown < 16U) {
            ctx->StallKickCooldown = 16U;
        }
        WdfSpinLockRelease(ctx->HwLock);

        if (initDuty > 0U) {
            SetLdom7RailPassive(ctx, TRUE, FALSE);
        }
        WdfSpinLockAcquire(ctx->HwLock);
        ApplyFanHardwareDutyLocked(ctx, initDuty);
        WdfSpinLockRelease(ctx->HwLock);

        ApplyEpssProfile(ctx, maxTemp);
        ScheduleGpuClampWork(ctx);
        ScheduleBattWork(ctx);
    }
    InterlockedExchange(&ctx->ForceFastThermalUpdate, 1);
    WdfSpinLockAcquire(ctx->HwLock);
    ThermalArmNextTimerLocked(ctx, FALSE, FALSE);
    WdfSpinLockRelease(ctx->HwLock);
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
    {
        UNICODE_STRING unifiedSymLink;
        RtlInitUnicodeString(&unifiedSymLink, NP05J_UNIFIED_THERMAL_SYMLINK);
        (VOID)IoDeleteSymbolicLink(&unifiedSymLink);
    }
    if (ctx->PmicKeysCb)      { ObDereferenceObject(ctx->PmicKeysCb);      ctx->PmicKeysCb = NULL; }
    if (ctx->ThermalCapCb)    { ObDereferenceObject(ctx->ThermalCapCb);    ctx->ThermalCapCb = NULL; }
    if (ctx->ThermalBypassCb) { ObDereferenceObject(ctx->ThermalBypassCb); ctx->ThermalBypassCb = NULL; }
    if (ctx->PowerActionCb)   { ObDereferenceObject(ctx->PowerActionCb);   ctx->PowerActionCb = NULL; }
    if (ctx->RpmhSubmitCbObj) { ObDereferenceObject(ctx->RpmhSubmitCbObj); ctx->RpmhSubmitCbObj = NULL; }
    Np05jAdcSdamLockClose(ctx);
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

    /* Unregister external async callbacks FIRST so nothing can re-arm PollTimer or workitems during teardown! */
    if (ctx->DisplayPowerReg != NULL) {
        (VOID)PoUnregisterPowerSettingCallback(ctx->DisplayPowerReg);
        ctx->DisplayPowerReg = NULL;
    }
    if (ctx->BclNp05jCbReg != NULL)     { ExUnregisterCallback(ctx->BclNp05jCbReg);     ctx->BclNp05jCbReg = NULL; }
    if (ctx->BclPmicCbReg != NULL)      { ExUnregisterCallback(ctx->BclPmicCbReg);      ctx->BclPmicCbReg = NULL; }
    if (ctx->BclBattMgrCbReg != NULL)   { ExUnregisterCallback(ctx->BclBattMgrCbReg);   ctx->BclBattMgrCbReg = NULL; }
    if (ctx->PowerProfileCbReg != NULL) { ExUnregisterCallback(ctx->PowerProfileCbReg); ctx->PowerProfileCbReg = NULL; }
    if (ctx->BclNp05jCbObj != NULL)     { ObDereferenceObject(ctx->BclNp05jCbObj);      ctx->BclNp05jCbObj = NULL; }
    if (ctx->BclPmicCbObj != NULL)      { ObDereferenceObject(ctx->BclPmicCbObj);       ctx->BclPmicCbObj = NULL; }
    if (ctx->BclBattMgrCbObj != NULL)   { ObDereferenceObject(ctx->BclBattMgrCbObj);    ctx->BclBattMgrCbObj = NULL; }
    if (ctx->PowerProfileCbObj != NULL) { ObDereferenceObject(ctx->PowerProfileCbObj);  ctx->PowerProfileCbObj = NULL; }

    WdfTimerStop(ctx->PollTimer, TRUE);
    if (ctx->StandbyTimer != NULL) {
        WdfTimerStop(ctx->StandbyTimer, TRUE);
    }
    if (ctx->BattWorkItem != NULL) {
        WdfWorkItemFlush(ctx->BattWorkItem);
    }
    if (ctx->GpuClampWorkItem != NULL) {
        WdfWorkItemFlush(ctx->GpuClampWorkItem);
    }
    if (ctx->FanRailWorkItem != NULL) {
        WdfWorkItemFlush(ctx->FanRailWorkItem);
    }
    CloseCachedBattTarget(ctx);
    if (ctx->GpuClampKeyIndex >= 0 &&
        (ctx->GpuFreqAppliedMin != 0U || ctx->GpuFreqAppliedMax != NP05J_GPU_FREQ_MAX_VALID_PSTATE ||
         ctx->GpuBwAppliedMin != 0U   || ctx->GpuBwAppliedMax != NP05J_GPU_BW_MAX_VALID_PSTATE)) {
        WriteAllGpuClampsPassive(ctx, 0U, NP05J_GPU_FREQ_MAX_VALID_PSTATE, 0U, NP05J_GPU_BW_MAX_VALID_PSTATE);
    }

    {
        PVOID scmiSet[NP05J_SCMI_DOMAINS] = { NULL };
        PVOID scmiGet[NP05J_SCMI_DOMAINS] = { NULL };
        PVOID epss[NP05J_EPSS_DOMAINS]    = { NULL };
        SIZE_T epssLen[NP05J_EPSS_DOMAINS] = { 0 };
        PVOID tsens = NULL, tach = NULL, apid = NULL, cnfg = NULL, obsv = NULL, chnl = NULL, intr = NULL, rpmh = NULL;
        SIZE_T tsensLen = 0, tachLen = 0, apidLen = 0, cnfgLen = 0, obsvLen = 0, chnlLen = 0, intrLen = 0, rpmhLen = 0;

        if (ctx->SpmiIntrBase != NULL && ctx->Spmi.ChnlsBase != NULL) {
            SpmiV7QuiesceAndArmPonPic(ctx, FALSE, NULL, NULL);
        }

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
        if (ctx->SpmiLock != NULL) {
            WdfSpinLockAcquire(ctx->SpmiLock);
        }
        apid  = ctx->Spmi.ApidMapBase; apidLen  = ctx->Spmi.ApidMapLen; ctx->Spmi.ApidMapBase = NULL;
        cnfg  = ctx->Spmi.CnfgBase;    cnfgLen  = ctx->Spmi.CnfgLen;    ctx->Spmi.CnfgBase = NULL;
        obsv  = ctx->Spmi.ObsrvrBase;  obsvLen  = ctx->Spmi.ObsrvrLen;  ctx->Spmi.ObsrvrBase = NULL;
        chnl  = ctx->Spmi.ChnlsBase;   chnlLen  = ctx->Spmi.ChnlsLen;   ctx->Spmi.ChnlsBase = NULL;
        intr  = ctx->SpmiIntrBase;     intrLen  = ctx->SpmiIntrLen;     ctx->SpmiIntrBase = NULL;
        if (ctx->SpmiLock != NULL) {
            WdfSpinLockRelease(ctx->SpmiLock);
        }
        rpmh  = ctx->RpmhDrv2Base;     rpmhLen  = ctx->RpmhDrv2Len;     ctx->RpmhDrv2Base = NULL;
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
        if (intr)  MmUnmapIoSpace(intr,  intrLen);
        if (rpmh)  MmUnmapIoSpace(rpmh,  rpmhLen);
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
    {
        UCHAR powerMinors[2] = { IRP_MN_SET_POWER, IRP_MN_QUERY_POWER };
        (VOID)WdfDeviceInitAssignWdmIrpPreprocessCallback(
            DeviceInit, ThermalEvtPowerPreprocess, IRP_MJ_POWER, powerMinors, 2);
    }

    /* PnP FDO remains unnamed; device stack SDDL is applied via INF [DDInstall.HW] HKR,,Security */

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, THERMAL_CTX);
    attrs.EvtCleanupCallback = ThermalEvtDeviceCleanup;
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) return status;

    ctx = GetThermalCtx(device);
    InterlockedExchange(&ctx->PowerDown, 1);
    ctx->PerfProfile           = PERF_PROFILE_BALANCED;
    ctx->FanMode               = FAN_MODE_AUTO;
    ctx->GpuClampKeyIndex  = -1;
    ctx->GpuFreqTargetMin  = 0U;
    ctx->GpuFreqTargetMax  = NP05J_GPU_FREQ_MAX_VALID_PSTATE;
    ctx->GpuFreqAppliedMin = 0xFFFFFFFFU;
    ctx->GpuFreqAppliedMax = 0xFFFFFFFFU;
    ctx->GpuBwTargetMin    = 0U;
    ctx->GpuBwTargetMax    = NP05J_GPU_BW_MAX_VALID_PSTATE;
    ctx->GpuBwAppliedMin   = 0xFFFFFFFFU;
    ctx->GpuBwAppliedMax   = 0xFFFFFFFFU;
    KeInitializeEvent(&ctx->BattWorkIdleEvent, NotificationEvent, TRUE);
    KeInitializeEvent(&ctx->GpuClampIdleEvent, NotificationEvent, TRUE);
    KeInitializeEvent(&ctx->FanRailWorkIdleEvent, NotificationEvent, TRUE);
    ctx->Ldom7Powered = TRUE;
    if (NT_SUCCESS(IoRegisterShutdownNotification(WdfDeviceWdmGetDeviceObject(device)))) {
        ctx->ShutdownNotifRegistered = TRUE;
    }

    RtlInitUnicodeString(&symLink, NP05J_THERMAL_SYMLINK);
    (VOID)WdfDeviceCreateSymbolicLink(device, &symLink);

    {
        /* WDF permits only one WdfDeviceCreateSymbolicLink per WDFDEVICE; chain secondary
         * \\.\Np05jUnifiedThermalGov alias via IoCreateSymbolicLink -> \DosDevices\Np05jThermalPerf. */
        UNICODE_STRING unifiedSymLink;
        RtlInitUnicodeString(&unifiedSymLink, NP05J_UNIFIED_THERMAL_SYMLINK);
        (VOID)IoDeleteSymbolicLink(&unifiedSymLink);
        (VOID)IoCreateSymbolicLink(&unifiedSymLink, &symLink);
    }

    RtlInitUnicodeString(&cbName, NP05J_PMIC_KEYS_CALLBACK_NAME);
    InitializeObjectAttributes(&oa, &cbName, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    (VOID)ExCreateCallback(&ctx->PmicKeysCb, &oa, TRUE, TRUE);

    RtlInitUnicodeString(&cbName, NP05J_THERMAL_CAP_CALLBACK_NAME);
    InitializeObjectAttributes(&oa, &cbName, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    (VOID)ExCreateCallback(&ctx->ThermalCapCb, &oa, TRUE, TRUE);

    RtlInitUnicodeString(&cbName, NP05J_THERMAL_BYPASS_CALLBACK_NAME);
    InitializeObjectAttributes(&oa, &cbName, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    (VOID)ExCreateCallback(&ctx->ThermalBypassCb, &oa, TRUE, TRUE);

    RtlInitUnicodeString(&cbName, NP05J_POWER_ACTION_CALLBACK_NAME);
    InitializeObjectAttributes(&oa, &cbName, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    (VOID)ExCreateCallback(&ctx->PowerActionCb, &oa, TRUE, TRUE);

    RtlInitUnicodeString(&cbName, NP05J_RPMH_SUBMIT_CALLBACK_NAME);
    InitializeObjectAttributes(&oa, &cbName, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    (VOID)ExCreateCallback(&ctx->RpmhSubmitCbObj, &oa, TRUE, TRUE);

    NpTsensHubInit(&ctx->CoreHub);
    NpThermalArbiterInit(&ctx->CoreArb);
    Np05jAdcSdamLockOpen(ctx);

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfSpinLockCreate(&attrs, &ctx->HwLock);
    if (!NT_SUCCESS(status)) return status;

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfSpinLockCreate(&attrs, &ctx->SpmiLock);
    if (!NT_SUCCESS(status)) return status;

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfWaitLockCreate(&attrs, &ctx->BattTargetLock);
    if (!NT_SUCCESS(status)) return status;

    WDF_TIMER_CONFIG_INIT(&timerCfg, ThermalPollTimerFunc);
    timerCfg.TolerableDelay         = ACTIVE_POLL_TOLERABLE_DELAY_MS;
    timerCfg.UseHighResolutionTimer = FALSE; /* Coalesced system-tick poll (zero high-res timer wakeups); GSIV 778 + 30s StandbyTimer handle sleep */
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfTimerCreate(&timerCfg, &attrs, &ctx->PollTimer);
    if (!NT_SUCCESS(status)) return status;

    WDF_TIMER_CONFIG_INIT(&timerCfg, ThermalStandbyTimerFunc);
    timerCfg.TolerableDelay         = STANDBY_TOLERABLE_DELAY_MS;
    timerCfg.UseHighResolutionTimer = FALSE; /* DRIPS-coalescible 30s housekeeping when DisplayOff + GSIV 778 active */
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfTimerCreate(&timerCfg, &attrs, &ctx->StandbyTimer);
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

    WDF_WORKITEM_CONFIG_INIT(&wiCfg, FanRailWorkItemFunc);
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfWorkItemCreate(&wiCfg, &attrs, &ctx->FanRailWorkItem);
    if (!NT_SUCCESS(status)) return status;

    WDF_INTERRUPT_CONFIG_INIT(&intrCfg, TachEvtIsr, TachEvtDpc);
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
