/*
 * qcpep8750.c — Native SM8750 WDF Power Engine Plug-in (PEP) + WFI/SCMI PPM + SMEM Provider
 * for nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 "Sun"/"Pakala", EL1 Gunyah Hypervisor)
 *
 * Binds ACPI\QCOM0F17 (replacing stock SC8480XP qcpep8480.sys, which crashes under Gunyah EL2
 * by issuing Glymur RPMh/CESTA/SMC requests).
 *
 * EL1 WDF integration. The optional NP05J_OLED_STANDBY build pins WFI and
 * uses Windows sleep notifications without claiming coordinated SoC idle.
 *   1. Bulletproof EL1-Safe WFI-Only + OS-Driven SCMI FastChannel PPM:
 *        - Accepts \_SB.CLU0.CPU0..CPU5 & \_SB.CLU1.CPU6..CPU7 (ACPI0010 clusters, plus legacy
 *          \_SB.CPU0..CPU7 fallback) in AcceptDeviceNotification (declines ACPI0010 containers
 *          and unrelated devices so storage/USB/PCI use standard Windows PoFx cleanly).
 *        - Overrides ACPI _LPI & inbox PSCI idle tables (OverrideLpiStates = TRUE) with a single
 *          100% EL1-safe architectural WFI idle state ("Oryon.WFI") executed via
 *          KernelInfo.ProcessorHalt(PROCESSOR_HALT_CACHE_COHERENT | PROCESSOR_HALT_CONTEXT_RETAINED)
 *          (Flags = 0x06, PROCESSOR_HALT_VIA_PSCI_CPU_SUSPEND bit 4 is ALWAYS ZERO!).
 *          Enables IDLEDISABLE=0 safely so Task Manager drops from 100% busy-spin to ~1-5% idle!
 *        - Reads UEFI Runtime Variable L"Np05jCpuPerfInfo" (V2 discrete OPP table or V1 fallback)
 *          published by Np05jCpuPerfDxe, exposes strictly-descending discrete P-states for
 *          Domain 0 (6x Oryon Perf up to 3.53 GHz) & Domain 1 (2x Oryon Prime up to 4.32 GHz),
 *          performs lockless DISPATCH_LEVEL SCMI FastChannel SetReg writes, reports live hardware
 *          clock frequency (MHz) from GetReg (0x17842068/0x17842168) without AMU/PMU traps, and
 *          coordinates thermal ceilings & Eco/Balanced/Rise/Diablo profiles with Np05jThermalPerf
 *          via \Callback\Np05jThermalCap (zero SCMI register write races!).
 *   2. \Callback\DriverQCSMEMIF, \Callback\FootswitchState, \Callback\QcModernStandby,
 *      \Device\QCOM_PEPDriver (maps SM8750 SMEM 0x81D00000, size 0x00200000).
 *   3. Authentic SM8750 cmd_db (0x81C60000, 128 KB RO) BCM Address Lookup for GPU WinGMU_5 ICB:
 *        - Looks up real SM8750 RPMh BCM addresses ("SH0"/"MC0" for EBI1 & GPU_DDR_PERF_MODE,
 *          "CN0" for GFX3D_CFG) and populates VoteVal = 0x40000000 (BCM_VCD_VALID_BIT), Flags = 0,
 *          QueryOut->NumNodes = 1 (prevents GMU RSCC hang from placeholder BcmAddr=1!).
 *   4. Master DeviceInterface {55beca03-ba2c-4fbc-9efc-ee8eca56f0c7} (fixes ADSS/CDSS/RNG0/UAR1
 *      0xC0000039 IoGetDeviceInterfaces failures!) + ALL 5 Qualcomm PEP QueryInterfaces:
 *        - {99f8bbdb-5b65-444b-adbe-5b87efedd76c} (ICB Bus Vote V1, Size=0x38, Ver=1)
 *        - {864bd1fe-4c0e-49b5-9ed0-594f8ebbc2e2} (ICB Bus Vote V2, Size=0x48, Ver=1)
 *        - {a0e1dd36-dfb9-4c0e-bbaa-78f0746be181} (Component Info V1, Size=0x28, Ver=1)
 *        - {09195dae-6bd7-4a9c-8f3b-c835873d4dae} (Component Info V2, Size=0x30, Ver=2)
 *        - {ff4f9890-6da8-4beb-a515-fca745286f3d} (Display Power Notify, Size=0x28, Ver=1)
 */

#include <ntddk.h>
#include <wdf.h>
#include <pepfx.h>
#include <acpiioct.h>
#ifdef NP05J_OLED_STANDBY
#include "../Common/Np05jOledWdf.h"
#endif
#include "../Common/Np05jRpmhArbIoctl.h"
#include "../Common/Np05jPowerProfile.h"
#include "Np05jPepTypes.h"
#include "Np05jRailArbiterTypes.h"
#include "Np05jXpuGuard.h"
#include "Np05jVpuXlat.h"
#include "CmdDbResolver.h"
#include "RpmhAggregator.h"
#include "VrmRailController.h"
#include "RailDagSequencer.h"
#include "BootRailSweeper.h"
#include "AcpiPowerResourceBridge.h"
#include "ClockGdscRefMgr.h"
#include "DpmStateMachine.h"
#include "PpmIdlePerf.h"
#include "AeobParser.h"
#include "AossQmpClient.h"
#include "QcomProfIf.h"
#include "SmemStats.h"

#define NP05J_PEP_TAG          'PEPN'
#define SM8750_SMEM_PHYS_BASE    0x81D00000ULL
#define SM8750_SMEM_SIZE         0x00200000UL
#define SM8750_PLD_PEP_PHYS_BASE 0x819F6000ULL
#define SM8750_PLD_PEP_SIZE      0x00006000UL
#define NP05J_PLD_PEP_MAGIC      0x50444C50U /* "PLDP" */
#define NP05J_PLD_PEP_VERSION    1U
#define SM8750_CMDDB_PHYS_BASE 0x81C60000ULL
#define SM8750_CMDDB_SIZE      0x00020000UL
#define CMD_DB_MAGIC_LE        0x0C0330DBU
#define BCM_VOTE_VALID_BIT     0x20000000U /* Bit 29: qcpep8480 FUN_140260508 non-zero vote valid */
#define BCM_VCD_COMMIT_BIT     0x40000000U /* Bit 30: qcpep8480 FUN_14025f8a8 last BCM in VCD commit */
#define BCM_VCD_VALID_BIT      BCM_VCD_COMMIT_BIT /* Legacy alias */

#define NP05J_SCMI_DOMAINS     2U
#define NP05J_MAX_OPP_LEVELS   48U
#define NP05J_CPU_PERF_MAGIC   0x354A504EU /* "NPJ5" */

/* SM8750 GCC_QUPV3_WRAP2_S6 RCG (BT HSUART14 \_SB.UAR1): GCC_CLK_CTL_REG (0x00110000) + 0xE77C */
#define SM8750_UAR1_RCG_PA     0x0011E77CULL
/* SM8750 apps_rsc DRV 2 (HLOS RPMh AMC) for opt-in Phase 7C dynamic DDR scaling */
#define SM8750_APPS_RSC_DRV2   0x16520000ULL
#define SM8750_APPS_RSC_SIZE   0x00010000UL

/* SM8750 GPU Power Architecture MMIO Pages (4-way verified: NP05J ClockDxe.efi,
 * vendor_boot_5.dts, Np05jGpuPrepDxe.c, upstream Linux gpucc-sm8750.c) */
#define SM8750_GPU_CC_PAGE_PA          0x03D99000ULL /* GPU_CC CX GDSC & 5 non-AON branch CBCRs */
#define SM8750_GCC_GPU_PAGE_PA         0x00171000ULL /* GCC_GPU_GEMNOC_GFX_CBCR (+0x010) */
#define SM8750_GX_CLKCTL_PAGE_PA       0x03D68000ULL /* GX_CLKCTL (STRICTLY READ-ONLY telemetry!) */

#define GPU_CC_CX_GDSCR_OFF            0x080U /* 0x03D99080: gpu_cc_cx_gdsc GDSCR (RETAIN_FF|VOTABLE) */
#define GPU_CC_CX_GDSC_CFG_OFF         0x084U /* 0x03D99084: gpu_cc_cx_gdsc CFG/STATUS (BIT16=ON, qcpep HAL 0x140229bc0) */
#define GPU_CC_CX_GDSC_HW_CTRL_OFF     0x094U /* 0x03D99094: gpu_cc_cx_gdsc HW_CTRL (BIT31=PWR_ON) */
#define QCOM_GDSC_RETAIN_FF_BIT        (1U << 11) /* 0x800: RETAIN_FF_ENABLE (qcpep HAL 0x140229bc0) */
#define QCOM_GDSC_CFG_PWR_ON_BIT       (1U << 16) /* 0x10000: CFG/STATUS power-on bit */
#define GPU_CC_AHB_CBCR_OFF            0x0BCU /* 0x03D990BC: gpu_cc_ahb_clk */
#define GPU_CC_CX_GMU_CBCR_OFF         0x0D4U /* 0x03D990D4: gpu_cc_cx_gmu_clk */
#define GPU_CC_CXO_CBCR_OFF            0x0E4U /* 0x03D990E4: gpu_cc_cxo_clk */
#define GPU_CC_HUB_CX_INT_CBCR_OFF     0x0E8U /* 0x03D990E8: gpu_cc_hub_cx_int_clk */
#define GPU_CC_MEMNOC_GFX_CBCR_OFF     0x0F4U /* 0x03D990F4: gpu_cc_memnoc_gfx_clk */
#define GCC_GPU_GEMNOC_GFX_CBCR_OFF    0x010U /* 0x00171010: gcc_gpu_gemnoc_gfx_clk */
#define GX_CLKCTL_GX_GDSCR_OFF         0x024U /* 0x03D68024: gx_clkctl_gx_gdsc (GMU-owned, RO!) */

#define QCOM_CBCR_CLK_ENABLE_BIT       (1U << 0)
#define QCOM_CBCR_CLK_OFF_BIT          (1U << 31)
#define QCOM_GDSC_SW_COLLAPSE_BIT      (1U << 0)
#define QCOM_GDSC_PWR_ON_BIT           (1U << 31)
#define NP05J_GPU_CBCR_POLL_TRIES      1000U /* 1000 x 2 us = 2 ms bounded timeout (Tier A4 fast wake) */
#define NP05J_GPU_GDSC_POLL_TRIES      2500U /* 2500 x 2 us = 5 ms bounded timeout (Tier A4 fast wake) */
#define NP05J_GPU_RESET_DELAY_STEPS    100U  /* 100 x 10 us = 1 ms TDR reset delay */

/* Read-only GPU Power/Slumber Telemetry IOCTL on \\.\QCOM_PEPDriver (0x002221C0) */
#define IOCTL_NP05J_PEP_GET_GPU_STATS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x870, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NP05J_PEP_GPU_STATS_VERSION    1U

typedef struct _NP05J_PEP_GPU_STATS {
    ULONG Version;               /* +0x00: NP05J_PEP_GPU_STATS_VERSION (1) */
    ULONG StructSize;            /* +0x04: sizeof(NP05J_PEP_GPU_STATS) (80 bytes) */
    ULONG GpuSlumberPepMode;     /* +0x08: active mode (0=stub/IFPC-safe, 1=GPU_CC clocks, 2=clocks+CX GDSC) */
    ULONG Gpu0Registered;        /* +0x0C: 1 if \_SB.GPU0 registered with PEP, else 0 */
    ULONG Comp1FState;           /* +0x10: current Comp #1 (GRAPHICS_POWER_STATES) F-state (0=F0, 1=F1) */
    ULONG Comp1PStateSet0;       /* +0x14: last GRAPHICS_RESET (Set 0) value */
    ULONG Comp1PStateSet2;       /* +0x18: last CX_HS_MGMT (Set 2) value */
    ULONG MmioMappedMask;        /* +0x1C: bit0=GPU_CC(0x03D99000), bit1=GCC(0x00171000), bit2=GX_CLKCTL_RO(0x03D68000) */
    ULONG F0ToF1Count;           /* +0x20: Comp #1 Slumber entries (DriverNotified==TRUE, IdleState>0) */
    ULONG F1ToF0Count;           /* +0x24: Comp #1 Slumber exits   (DriverNotified==FALSE, IdleState==0) */
    ULONG ClkGateCount;          /* +0x28: Mode>=1 6-clock gate executions */
    ULONG ClkUngateCount;        /* +0x2C: Mode>=1 6-clock ungate executions */
    ULONG ClkPollTimeouts;       /* +0x30: bounded CLK_OFF poll timeouts (non-fatal) */
    ULONG CxGdscCollapseCount;   /* +0x34: Mode==2 gpu_cc_cx_gdsc SW_COLLAPSE=1 writes */
    ULONG CxGdscUncollapseCount; /* +0x38: Mode==2 gpu_cc_cx_gdsc SW_COLLAPSE=0 writes */
    ULONG CxGdscTimeouts;        /* +0x3C: Mode==2 gpu_cc_cx_gdsc PWR_ON poll timeouts (non-fatal) */
    ULONG GfxResetCount;         /* +0x40: Comp #1 Set 0 (GRAPHICS_RESET) TDR resets */
    ULONG LiveCxGdscr;           /* +0x44: live read of 0x03D99080 (BIT31=PWR_ON, BIT0=SW_COLLAPSE) */
    ULONG LiveGxGdscr;           /* +0x48: live RO read of 0x03D68024 in F0, or pre-gate snapshot in F1 */
    ULONG LiveGmuCbcr;           /* +0x4C: live read of 0x03D990D4 (gpu_cc_cx_gmu_clk BIT31=CLK_OFF, BIT0=EN) */
} NP05J_PEP_GPU_STATS, *PNP05J_PEP_GPU_STATS;
C_ASSERT(sizeof(NP05J_PEP_GPU_STATS) == 80);
C_ASSERT(IOCTL_NP05J_PEP_GET_GPU_STATS == 0x002221C0U);

/* Read-only CPU PPM & SCMI Telemetry IOCTL on \\.\QCOM_PEPDriver (0x002221C4) */
#define IOCTL_NP05J_PEP_GET_PPM_STATS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x871, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NP05J_PEP_PPM_STATS_VERSION    2U
#define NP05J_PEP_PPM_STATS_V1_SIZE    96U

typedef struct _NP05J_PEP_PPM_STATS {
    ULONG Version;              /* +0x00: 1 (96B) or 2 (128B) */
    ULONG StructSize;           /* +0x04: byte size returned */
    ULONG PoFxRegStatus;        /* +0x08: NTSTATUS from PoFxRegisterPluginEx */
    ULONG PoFxRegSource;        /* +0x0C: 0=none, 1=DriverEntry, 2=EvtPrepareHardware */
    ULONG ScmiPepReady;         /* +0x10: gScmiPepReady (1 when both Dom0 & Dom1 ready) */
    ULONG PpmUefiVarStatus;     /* +0x14: NTSTATUS from ExGetFirmwareEnvironmentVariable */
    ULONG PpmUefiVarLen;        /* +0x18: Np05jCpuPerfInfo UEFI variable length */
    ULONG CpuAcceptedMask;      /* +0x1C: bitmask of CPU0..7 registered with PEP */
    ULONG CpuIdleStateCount;    /* +0x20: LPI state count (or 2 when PSCI C4 enabled) */
    ULONG Dom0StateCount;       /* +0x24: discrete OPP count for Dom0 (6x Perf) */
    ULONG Dom0MinMhz;           /* +0x28: Dom0 minimum MHz */
    ULONG Dom0MaxMhz;           /* +0x2C: Dom0 maximum MHz */
    ULONG Dom0CurMhz;           /* +0x30: Dom0 current live/last MHz */
    ULONG Dom1StateCount;       /* +0x34: discrete OPP count for Dom1 (2x Prime) */
    ULONG Dom1MinMhz;           /* +0x38: Dom1 minimum MHz */
    ULONG Dom1MaxMhz;           /* +0x3C: Dom1 maximum MHz */
    ULONG Dom1CurMhz;           /* +0x40: Dom1 current live/last MHz */
    ULONG PpmQueryCapCount;     /* +0x44: PEP_NOTIFY_PPM_QUERY_CAPABILITIES count */
    ULONG PpmPerfSetCount;      /* +0x48: PEP_NOTIFY_PPM_PERF_SET[_STATE] count */
    ULONG PpmIdleExecCount;     /* +0x4C: PEP_NOTIFY_PPM_IDLE_EXECUTE / LPI_PRE_EXECUTE count */
    ULONG PpmParkSelCount;      /* +0x50: PEP_NOTIFY_PPM_PARK_SELECTION[_V2] count */
    ULONG PpmParkMaskCount;     /* +0x54: PEP_NOTIFY_PPM_PARK_MASK count */
    ULONG ParkedCpuMask;        /* +0x58: latest parked CPU bitmask from PARK_MASK */
    ULONG PpmNotifyOtherCount;  /* +0x5C: other handled PPM notifications */
    ULONGLONG PpmSeenMask;      /* +0x60: bitmask of seen PEP_NOTIFY_PPM_* (0..63) */
    ULONGLONG PpmHandledMask;   /* +0x68: bitmask of handled PEP_NOTIFY_PPM_* (0..63) */
    ULONG PpmLpiStateCount;     /* +0x70: count reported by LPI_PROCESSOR_STATES (0x23) */
    ULONG PpmFeedbackReadCount; /* +0x74: PEP_NOTIFY_PPM_FEEDBACK_READ (0x0A) count */
    ULONG Dom0NomMhz;           /* +0x78: Dom0 exact discrete Nominal MHz */
    ULONG Dom1NomMhz;           /* +0x7C: Dom1 exact discrete Nominal MHz */
} NP05J_PEP_PPM_STATS, *PNP05J_PEP_PPM_STATS;
C_ASSERT(FIELD_OFFSET(NP05J_PEP_PPM_STATS, PpmSeenMask) == NP05J_PEP_PPM_STATS_V1_SIZE);
C_ASSERT(sizeof(NP05J_PEP_PPM_STATS) == 128);
C_ASSERT(IOCTL_NP05J_PEP_GET_PPM_STATS == 0x002221C4U);

#define IOCTL_NP05J_PEP_GET_STANDBY_STATS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x872, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NP05J_PEP_STANDBY_STATS_VERSION   1U
typedef struct _NP05J_PEP_STANDBY_STATS {
    ULONG Version;               /* +0x00: 1 */
    ULONG StructSize;            /* +0x04: sizeof(NP05J_PEP_STANDBY_STATS) == 72 */
    ULONG ModernStandbyActive;   /* +0x08: 1 while Display Off / S0ix engaged */
    ULONG StandbyEnterCount;     /* +0x0C: Display On -> Off transitions */
    ULONG StandbyExitCount;      /* +0x10: Display Off -> On transitions */
    ULONG PsciC4Enabled;         /* +0x14: Registry EnablePsciC4Retention (0/1) */
    ULONG PsciC4AutoDisabled;    /* +0x18: 1 if C4 auto-fallback triggered after >=16 PSCI errors */
    ULONG PsciC4SuccessCount;    /* +0x1C: Clean PSCI C4 returns (x0 == 0) */
    ULONG PsciC4FailCount;       /* +0x20: Failed PSCI C4 returns */
    LONG  PsciC4LastErr;         /* +0x24: Last non-zero PSCI C4 error code */
    ULONG StandbyPerfCapPct;     /* +0x28: Dom0 (Perf) % cap during Modern Standby */
    ULONG StandbyPrimeCapPct;    /* +0x2C: Dom1 (Prime) % cap during Modern Standby */
    ULONG EnableDynamicDdrRpmh;  /* +0x30: Registry EnableDynamicDdrRpmh (0/1) */
    ULONG StandbyDdrFloorEnable; /* +0x34: Force 547/350 MHz DDR/SHUB in Standby (0/1) */
    ULONG LastDdrMhz;            /* +0x38: Last RPMh DDR target MHz */
    ULONG LastShubMhz;           /* +0x3C: Last RPMh SHUB/LLCC target MHz */
    ULONG DdrAmcCount;           /* +0x40: RPMh AMC TCS0 commits executed */
    ULONG DdrAmcBusyDrops;       /* +0x44: RPMh AMC skipped due to TCS0 busy */
} NP05J_PEP_STANDBY_STATS, *PNP05J_PEP_STANDBY_STATS;
C_ASSERT(sizeof(NP05J_PEP_STANDBY_STATS) == 72);
C_ASSERT(IOCTL_NP05J_PEP_GET_STANDBY_STATS == 0x002221C8U);

/* Read-only SM8750 Native PEP Core Telemetry IOCTL on \\.\QCOM_PEPDriver (0x002221CC) */
#define IOCTL_NP05J_PEP_GET_NATIVE_STATS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x873, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NP05J_PEP_NATIVE_STATS_VERSION    1U

typedef struct _NP05J_PEP_NATIVE_STATS {
    ULONG Version;
    ULONG StructSize;
    ULONG RailArbiterDryRun;
    ULONG EnableCoordS0ix;
    ULONG EnableAossQmp;
    ULONG LockIntSteerNoPark;
    ULONG CmdDbValid;
    ULONG CmdDbVrmCount;
    ULONG RpmhAmcSubmits;
    ULONG RpmhSleepPrograms;
    ULONG RpmhWakePrograms;
    ULONG RpmhTimeouts;
    ULONG RailSweepCandidates;
    ULONG RailSweepActualOff;
    ULONG RailSweepBlockedHardOff;
    ULONG DpmActiveDevices;
    ULONG DpmCrashdumpDevices;
    ULONG AosdCount;
    ULONG CxsdCount;
    ULONG DdrSleepCount;
    ULONG XpuBlockedTotal;
    ULONG QmpTxCount;
    ULONG QmpSuppressedCount;
    ULONG Reserved;
} NP05J_PEP_NATIVE_STATS, *PNP05J_PEP_NATIVE_STATS;
C_ASSERT(sizeof(NP05J_PEP_NATIVE_STATS) == 96);
C_ASSERT(IOCTL_NP05J_PEP_GET_NATIVE_STATS == 0x002221CCU);

/* SM8750 Iris VPU35 (qcom,sun-videocc-v2 @ 0x0AAF0000 + gcc_video @ 0x00132000) */
#define SM8750_GCC_VIDEO_PAGE_PA          0x00132000ULL
#define SM8750_GCC_VIDEO_PAGE_SIZE        0x00001000U
#define GCC_VIDEO_AHB_CBCR_OFF            0x0004U
#define GCC_VIDEO_AXI0_CBCR_OFF           0x0018U
#define GCC_VIDEO_AXI1_CBCR_OFF           0x0028U
#define GCC_VIDEO_XO_CBCR_OFF             0x0038U

#define SM8750_VIDEO_CC_PA                0x0AAF0000ULL
#define SM8750_VIDEO_CC_SIZE              0x0000A000U
#define VIDEO_CC_PLL0_MODE_OFF            0x0000U
#define VIDEO_CC_PLL0_OPMODE_OFF          0x0004U
#define VIDEO_CC_PLL0_STATUS_OFF          0x000CU
#define VIDEO_CC_PLL0_L_VAL_OFF           0x0010U
#define VIDEO_CC_PLL0_ALPHA_VAL_OFF       0x0014U
#define VIDEO_CC_PLL0_USER_CTL_OFF        0x0018U
#define VIDEO_CC_PLL0_USER_CTL_U_OFF      0x001CU
#define VIDEO_CC_PLL0_CONFIG_CTL_OFF      0x0020U
#define VIDEO_CC_PLL0_CONFIG_CTL_U_OFF    0x0024U
#define VIDEO_CC_PLL0_CONFIG_CTL_U1_OFF   0x0028U
#define VIDEO_CC_MVS0_CMD_RCGR_OFF        0x8000U
#define VIDEO_CC_MVS0_CFG_RCGR_OFF        0x8004U
#define VIDEO_CC_MVS0C_BCR_OFF            0x8030U
#define VIDEO_CC_MVS0C_GDSCR_OFF          0x8034U
#define VIDEO_CC_MVS0C_DLY_ACCU_OFF       0x8040U
#define VIDEO_CC_MVS0C_CBCR_OFF           0x804CU
#define VIDEO_CC_MVS0C_FREERUN_CBCR_OFF   0x805CU
#define VIDEO_CC_MVS0_BCR_OFF             0x8064U
#define VIDEO_CC_MVS0_GDSCR_OFF           0x8068U
#define VIDEO_CC_MVS0_DLY_ACCU_OFF        0x8074U
#define VIDEO_CC_MVS0_CBCR_OFF            0x807CU
#define VIDEO_CC_MVS0_FREERUN_CBCR_OFF    0x808CU
#define VIDEO_CC_MVS0_FREERUN_MEM_OFF     0x8090U
#define VIDEO_CC_AHB_CBCR_OFF             0x80A4U
#define VIDEO_CC_XO_CBCR_OFF              0x80D4U
#define VIDEO_CC_MVS0_SHIFT_CBCR_OFF      0x80D8U
#define VIDEO_CC_MVS0C_SHIFT_CBCR_OFF     0x80DCU
#define VIDEO_CC_SLEEP_CBCR_OFF           0x80F8U
#define VIDEO_CC_V2_FIXUP_OFF             0x9F24U
#define SM8750_IRIS_WRAPPER_PA            0x0AAB0000ULL
#define SM8750_IRIS_WRAPPER_SIZE          0x00001000U
#define IRIS_WRAPPER_DEBUG_BRIDGE_LPI_CTRL_OFF 0x0054U /* WRAPPER_DEBUG_BRIDGE_LPI_CONTROL_IRIS35 */
#define IRIS_WRAPPER_DEBUG_BRIDGE_LPI_STAT_OFF 0x0058U /* WRAPPER_DEBUG_BRIDGE_LPI_STATUS_IRIS35 */
#define IRIS_WRAPPER_CPU_NOC_LPI_CTRL_OFF 0x005CU /* WRAPPER_IRIS_CPU_NOC_LPI_CONTROL */
#define IRIS_WRAPPER_CPU_NOC_LPI_STAT_OFF 0x0060U /* WRAPPER_IRIS_CPU_NOC_LPI_STATUS */
#define IRIS_WRAPPER_SPARE_0_OFF          0x0078U /* WRAPPER_IRIS_VCODEC_VPU_WRAPPER_SPARE_0 (sm8750-v2 WA = 1) */
#define IRIS_WRAPPER_CORE_PWR_STAT_OFF    0x0080U /* WRAPPER_CORE_POWER_STATUS (BIT1 = Core 0 ON) */
#define IRIS_WRAPPER_CORE_PWR_CTRL_OFF    0x0084U /* WRAPPER_CORE_POWER_CONTROL (0 = SW power ON) */
#define IRIS_WRAPPER_CORE_CLK_CFG_OFF     0x0088U /* WRAPPER_CORE_CLOCK_CONFIG (0 = clocks un-gated) */
#define SM8750_IRIS_CPU_CS_PA             0x0AAA0000ULL
#define SM8750_IRIS_CPU_CS_SIZE           0x00001000U
#define IRIS_CPU_CS_HFI_CTRL_INIT_OFF     0x0048U /* VCODEC_CPU_CS + 0x48: HFI_CTRL_INIT */
#define IRIS_CPU_CS_HFI_CTRL_STATUS_OFF   0x004CU /* VCODEC_CPU_CS + 0x4C: HFI_CTRL_STATUS (0x1=READY, 0x2=ERROR_FATAL) */
#define IRIS_CPU_CS_HFI_SFR_ADDR_OFF      0x005CU /* VCODEC_CPU_CS + 0x5C: HFI_SFR_ADDR */
#define IRIS_CPU_CS_PRESET_13C_OFF        0x013CU /* msm_vidc_sun.c sun_reg_preset_table: 0xA013C = 0x99 */
#define IRIS_CPU_CS_AHB_BRIDGE_RST_OFF    0x0160U /* msm_vidc_iris35.c CPU_CS_AHB_BRIDGE_SYNC_RESET (0x3->0x2->0x0) */
#define IRIS_CPU_CS_X2RPMH_OFF            0x0168U /* msm_vidc_iris35.c CPU_CS_X2RPMh_IRIS35 (0x3 on power-off) */
#define SM8750_IRIS_AON_WRAPPER_PA        0x0AAE0000ULL /* AON_WRAPPER (msm_vidc_iris35.c:115, RW in qcdxkm8480 0x1400735fc) */
#define SM8750_IRIS_AON_WRAPPER_SIZE      0x00001000U
#define IRIS_AON_MVP_NOC_LPI_CTRL_OFF     0x0000U /* AON_WRAPPER_MVP_NOC_LPI_CONTROL */
#define IRIS_AON_MVP_NOC_LPI_STAT_OFF     0x0004U /* AON_WRAPPER_MVP_NOC_LPI_STATUS */
#define IRIS_AON_CTL_NOC_LPI_CTRL_OFF     0x002CU /* AON_WRAPPER_MVP_VIDEO_CTL_NOC_LPI_CONTROL */
#define IRIS_AON_CTL_NOC_LPI_STAT_OFF     0x0030U /* AON_WRAPPER_MVP_VIDEO_CTL_NOC_LPI_STATUS */
#define SM8750_IRIS_VCODEC_QOS_PA         0x0AA13000ULL /* msm_vidc_sun.c sun_reg_preset_table: 0x13030..0x13448 */
#define SM8750_IRIS_VCODEC_QOS_SIZE       0x00001000U
#define QCOM_CBCR_ARES_BIT                (1U << 2) /* gcc-sun.c:3627-3628 & videocc-sun.c:412,415 ARES */
#define VIDEO_CC_PLL0_ACK_LATCH_BIT       (1U << 13) /* clk-alpha-pll.c:331 LUCID_5LPE_ALPHA_PLL_ACK_LATCH */
#define VIDEO_CC_PLL0_LATCH_INPUT_BIT     (1U << 14) /* clk-alpha-pll.c:332 LUCID_5LPE_PLL_LATCH_INPUT */

#define IOCTL_NP05J_PEP_GET_VIDEO_STATS   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x877, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NP05J_PEP_VIDEO_STATS_VERSION     1U
#define NP05J_PEP_VIDEO_STATS_V2_VERSION  2U
typedef struct _NP05J_PEP_VIDEO_STATS {
    ULONG Version;              /* +0x00: 1 (or 2 when StructSize == 128) */
    ULONG StructSize;           /* +0x04: 64 (or 128) */
    ULONG EnableVideoCcPep;     /* +0x08: Registry opt-in flag (0/1) */
    ULONG MmioMappedMask;       /* +0x0C: bit0=GCC_VIDEO, bit1=VIDEO_CC, bit2=Inited, bit3=IRIS_WRAPPER, bit4=IRIS_CPU_CS, bit5=IRIS_VCODEC_QOS */
    ULONG Comp2FState;          /* +0x10: current Comp #2 (VIDEO_POWER_STATES) F-state */
    ULONG PoweredOn;            /* +0x14: 1 when mvs0c+mvs0 GDSCs active */
    ULONG PowerOnCount;         /* +0x18: F1/F2 -> F0 transitions */
    ULONG PowerOffCount;        /* +0x1C: F0 -> F1/F2 transitions */
    ULONG ResetCount;           /* +0x20: Set 0 (VIDEO_RESET) pulses */
    ULONG RateSetCount;         /* +0x24: Set 2 (VIDEO_CORE_CLOCK_CONTROL) updates */
    ULONG CurrentFreqMhz;       /* +0x28: active video_cc_pll0 MHz (720/1014/1260/1332) */
    ULONG Timeouts;             /* +0x2C: PLL/GDSC/CBCR poll timeouts */
    ULONG LivePllMode;          /* +0x30: live VIDEO_CC_PLL0_MODE (BIT31=LOCK_DET) */
    ULONG LiveMvs0cGdscr;       /* +0x34: live video_cc_mvs0c_gdsc (BIT31=PWR_ON) */
    ULONG LiveMvs0Gdscr;        /* +0x38: live video_cc_mvs0_gdsc  (BIT31=PWR_ON) */
    ULONG LiveMvs0Cbcr;         /* +0x3C: live video_cc_mvs0_clk CBCR */
} NP05J_PEP_VIDEO_STATS, *PNP05J_PEP_VIDEO_STATS;
C_ASSERT(sizeof(NP05J_PEP_VIDEO_STATS) == 64);
typedef struct _NP05J_PEP_VIDEO_STATS_V2 {
    NP05J_PEP_VIDEO_STATS Base;
    ULONG TimeoutMask;          /* +0x40: per-step timeout bitmask (bits 0..17) */
    ULONG SnapMvs0cGdscr;       /* +0x44: post-PowerUp 0x8034 */
    ULONG SnapMvs0cCfg;         /* +0x48: post-PowerUp 0x8038 */
    ULONG SnapMvs0Gdscr;        /* +0x4C: post-PowerUp 0x8068 */
    ULONG SnapMvs0Cfg;          /* +0x50: post-PowerUp 0x806C */
    ULONG SnapMvs0cCbcr;        /* +0x54: post-PowerUp 0x804C */
    ULONG SnapMvs0cFreerun;     /* +0x58: post-PowerUp 0x805C */
    ULONG SnapMvs0Freerun;      /* +0x5C: post-PowerUp 0x808C */
    ULONG SnapMvs0FreerunMem;   /* +0x60: post-PowerUp 0x8090 */
    ULONG SnapMvs0Cbcr;         /* +0x64: post-PowerUp 0x807C */
    ULONG SnapWrapperPwrStat;   /* +0x68: post-PowerUp 0x0AAB0080 */
    ULONG SnapWrapperSpare0;    /* +0x6C: post-PowerUp 0x0AAB0078 */
    ULONG SnapWrapperClkCfg;    /* +0x70: post-PowerUp 0x0AAB0088 */
    ULONG SnapMvs0CmdRcgr;      /* +0x74: post-PowerUp 0x8000 */
    ULONG SnapMvs0CfgRcgr;      /* +0x78: post-PowerUp 0x8004 */
    ULONG SnapGccAxi0;          /* +0x7C: post-PowerUp GCC 0x00132018 */
} NP05J_PEP_VIDEO_STATS_V2, *PNP05J_PEP_VIDEO_STATS_V2;
C_ASSERT(sizeof(NP05J_PEP_VIDEO_STATS_V2) == 128);
C_ASSERT(IOCTL_NP05J_PEP_GET_VIDEO_STATS == 0x002221DCU);
#define IOCTL_NP05J_PEP_GET_VIDEO_EVENTS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x878, METHOD_BUFFERED, FILE_ANY_ACCESS)
C_ASSERT(IOCTL_NP05J_PEP_GET_VIDEO_EVENTS == 0x002221E0U);

/* SM8750 EVA (Computer Vision Engine, ACPI\QCOM0FD7):
 * Exact register map verified from evacc-sun.c, gcc-sun.c, vendor_boot_1.dts (qcom,cvp@ab00000), EVMD.bin, EVPF.bin */
#define SM8750_GCC_EVA_PAGE_PA            0x0019F000ULL
#define SM8750_GCC_EVA_PAGE_SIZE          0x00001000U
#define GCC_EVA_BCR_OFF                   0x0000U
#define GCC_EVA_AHB_CBCR_OFF              0x0004U
#define GCC_EVA_AXI0_CBCR_OFF             0x0008U
#define GCC_EVA_AXI0C_CBCR_OFF            0x0018U
#define GCC_EVA_XO_CBCR_OFF               0x001CU

#define SM8750_EVA_CC_PA                  0x0ABF0000ULL
#define SM8750_EVA_CC_SIZE                0x0000A000U
#define EVA_CC_PLL0_MODE_OFF              0x0000U
#define EVA_CC_PLL0_OPMODE_OFF            0x0004U
#define EVA_CC_PLL0_STATUS_OFF            0x000CU
#define EVA_CC_PLL0_L_VAL_OFF             0x0010U
#define EVA_CC_PLL0_ALPHA_VAL_OFF         0x0014U
#define EVA_CC_PLL0_USER_CTL_OFF          0x0018U
#define EVA_CC_PLL0_USER_CTL_U_OFF        0x001CU
#define EVA_CC_PLL0_CONFIG_CTL_OFF        0x0020U
#define EVA_CC_PLL0_CONFIG_CTL_U_OFF      0x0024U
#define EVA_CC_PLL0_CONFIG_CTL_U1_OFF     0x0028U
#define EVA_CC_MVS0_CMD_RCGR_OFF          0x8000U
#define EVA_CC_MVS0_CFG_RCGR_OFF          0x8004U
#define EVA_CC_MVS0C_BCR_OFF              0x8030U
#define EVA_CC_MVS0C_GDSCR_OFF            0x8034U
#define EVA_CC_MVS0C_CBCR_OFF             0x804CU
#define EVA_CC_MVS0C_FREERUN_CBCR_OFF     0x805CU
#define EVA_CC_MVS0_BCR_OFF               0x8064U
#define EVA_CC_MVS0_GDSCR_OFF             0x8068U
#define EVA_CC_MVS0_CBCR_OFF              0x807CU
#define EVA_CC_MVS0_FREERUN_CBCR_OFF      0x808CU
#define EVA_CC_MVS0_FREERUN_MEM_OFF       0x8090U
#define EVA_CC_INTERFACE_BCR_OFF          0x80A0U
#define EVA_CC_AHB_CBCR_OFF               0x80A4U
#define EVA_CC_XO_CBCR_OFF                0x80D4U
#define EVA_CC_MVS0_SHIFT_CBCR_OFF        0x80D8U
#define EVA_CC_MVS0C_SHIFT_CBCR_OFF       0x80DCU
#define EVA_CC_SLEEP_CBCR_OFF             0x80F8U

#define SM8750_EVA_WRAPPER_PA             0x0ABB0000ULL
#define SM8750_EVA_WRAPPER_SIZE           0x00001000U
#define EVA_WRAPPER_HW_VERSION_OFF        0x0000U
#define EVA_WRAPPER_CORE_PWR_STAT_OFF     0x0080U
#define EVA_WRAPPER_CORE_PWR_CTRL_OFF     0x0084U
#define EVA_WRAPPER_CORE_CLK_CFG_OFF      0x0088U

#define IOCTL_NP05J_PEP_GET_EVA_STATS     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x87D, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NP05J_PEP_EVA_STATS_VERSION       1U
typedef struct _NP05J_PEP_EVA_STATS {
    ULONG Version;           /* +0x00: 1 */
    ULONG StructSize;        /* +0x04: 96 */
    ULONG EnableEvaCcPep;    /* +0x08: Registry flag (default 1) */
    ULONG Eva0Registered;    /* +0x0C: 1 if \_SB.EVA0 registered */
    ULONG MmioMappedMask;    /* +0x10: bit0=GCC_EVA, bit1=EVA_CC, bit2=Inited, bit3=EVA_WRAPPER */
    ULONG Comp0FState;       /* +0x14: Comp #0 current F-state (0=F0, 1=F1) */
    ULONG PoweredOn;         /* +0x18: 1 while EVA_CC MVS0C+MVS0 live */
    ULONG PowerOnCount;      /* +0x1C */
    ULONG PowerOffCount;     /* +0x20 */
    ULONG RateSetCount;      /* +0x24 */
    ULONG CurrentFreqMhz;    /* +0x28: EVA_CC_PLL0 MHz (1050..1650) */
    ULONG Timeouts;          /* +0x2C */
    ULONG TimeoutMask;       /* +0x30 */
    ULONG LastPStateSet0;    /* +0x34: last Set 0 (eva_cc_mvs0c_clk) request */
    ULONG LastPStateSet1;    /* +0x38: last Set 1 (eva_cc_mvs0_clk) request */
    ULONG LastPStateSet2;    /* +0x3C: last Set 2 (ICB EBI1) request */
    ULONG LivePllMode;       /* +0x40: EVA_CC_PLL0_MODE (BIT31=LOCK_DET) */
    ULONG LiveMvs0cGdscr;    /* +0x44: EVA_CC_MVS0C_GDSCR (BIT31=PWR_ON) */
    ULONG LiveMvs0Gdscr;     /* +0x48: EVA_CC_MVS0_GDSCR (BIT31=PWR_ON, BIT1=HW_CTRL) */
    ULONG LiveMvs0Cbcr;      /* +0x4C: EVA_CC_MVS0_CBCR */
    ULONG LiveWrpHwVersion;  /* +0x50: 0x0ABB0000 WRAPPER_HW_VERSION (live when MVS0C ON, else snapshot) */
    ULONG LiveWrpPwrStat;    /* +0x54: 0x0ABB0080 WRAPPER_CORE_POWER_STATUS */
    ULONG LiveWrpClkCfg;     /* +0x58: 0x0ABB0088 WRAPPER_CORE_CLOCK_CONFIG */
    ULONG LiveMvs0FreerunMem;/* +0x5C: EVA_CC_MVS0_FREERUN_MEM (0x8090) */
} NP05J_PEP_EVA_STATS, *PNP05J_PEP_EVA_STATS;
C_ASSERT(sizeof(NP05J_PEP_EVA_STATS) == 96);
C_ASSERT(IOCTL_NP05J_PEP_GET_EVA_STATS == 0x002221F4U);

/* SM8750 DisplayPort 1.4 Alt-Mode & MDSS Display Core (DISP_CC @ 0x0AF00000, DP0 @ 0x0AF54000, QMP 3nm Combo PHY @ 0x088E8000) */
#define SM8750_DISP_CC_PA                 0x0AF00000ULL
#define SM8750_DISP_CC_SIZE               0x00010000U /* v6.20: expanded 0xA000->0x10000 to cover PLL0(0x0000)..RSCC(0xE07C) */
#define DISP_CC_PLL0_MODE_OFF             0x0000U
#define DISP_CC_PLL0_OPMODE_OFF           0x0004U
#define DISP_CC_PLL0_STATUS_OFF           0x000CU
#define DISP_CC_PLL0_L_VAL_OFF            0x0010U
#define DISP_CC_PLL0_ALPHA_VAL_OFF        0x0014U
#define DISP_CC_PLL0_USER_CTL_OFF         0x0018U
#define DISP_CC_PLL0_LATCH_INPUT_BIT      0x00004000U /* clk-alpha-pll.c: LUCID_5LPE_PLL_LATCH_INPUT (BIT14) */
#define DISP_CC_PLL0_ACK_LATCH_BIT        0x00002000U /* clk-alpha-pll.c: LUCID_5LPE_ALPHA_PLL_ACK_LATCH (BIT13) */
#define DISP_CC_MDSS_MDP_CBCR_OFF         0x8010U /* dispcc-sun.c: disp_cc_mdss_mdp_clk */
#define DISP_CC_MDSS_MDP_LUT_CBCR_OFF     0x8020U /* dispcc-sun.c: disp_cc_mdss_mdp_lut_clk */
#define DISP_CC_MDSS_MDP_CMD_RCGR_OFF     0x8150U /* dispcc-sun.c: disp_cc_mdss_mdp_clk_src CMD_RCGR (disp_crm VCD 1) */
#define DISP_CC_MDSS_MDP_CFG_RCGR_OFF     0x8154U /* dispcc-sun.c: disp_cc_mdss_mdp_clk_src CFG_RCGR */
#define DISP_CC_MDSS_CORE_GDSCR_OFF       0x9000U /* dispcc-sun.c: disp_cc_mdss_core_gdsc (BIT31=PWR_ON) */
#define DISP_CC_MDSS_RSCC_CBCR_OFF        0xE07CU /* dispcc-sun.c: disp_cc_mdss_rscc_vsync/ahb_clk */
#define DISP_CC_MDSS_AHB_CBCR_OFF         0x80B0U /* dispcc-sun.c: disp_cc_mdss_ahb_clk (BIT31=CLK_OFF) */
/* SM8750 disp_crm (crm@0x0AF21000, qcom,disp-crm-v2, crm-v2.c disp_crm_desc_v2) */
#define SM8750_DISP_CRM_PA                0x0AF21000ULL
#define SM8750_DISP_CRM_SIZE              0x00009000U /* covers base(0x0000), crm_c(0x6800), crm_v(0x8800), common(0x8F00) */
#define DISP_CRM_DRV0_VCD1_ST0_OFF        0x0100U     /* SW DRV0 perf_ol VCD 1 ACTIVE (0xE0 + 1*0x20 + 0x00) */
#define DISP_CRM_DRV0_VCD1_ST1_OFF        0x0104U     /* SW DRV0 perf_ol VCD 1 SLEEP  */
#define DISP_CRM_DRV0_VCD1_ST2_OFF        0x0108U     /* SW DRV0 perf_ol VCD 1 WAKE   */
#define DISP_CRM_DRV0_VCD1_FSM_OFF        0x011CU     /* SW DRV0 perf_ol VCD 1 FSM_STATUS */
#define DISP_CRM_CRMC_VCD1_AGGR_OFF       0x6810U     /* crm_c(0x6800) + AGGR_PERF_OL(0x04) + 1*0x0C */
#define DISP_CRM_CRMC_VCD1_CURR_OFF       0x6A80U     /* crm_c(0x6800) + CURR_PERF_OL(0x18) + 1*0x268 */
#define DISP_CRM_CRMV_CURR_VOL_OFF        0x880CU     /* crm_v(0x8800) + CURR_VOL_STS(0x0C) */
#define DISP_CRM_COMMON_VERSION_OFF       0x8F00U     /* common(0x8F00) + CRM_VERSION(0x00) */
#define DISP_CRM_COMMON_CFG1_OFF          0x8F04U     /* common(0x8F00) + CRM_CFG_PARAM_1(0x04) */
#define DISP_CRM_COMMON_ENABLE_OFF        0x8F0CU     /* common(0x8F00) + CRM_ENABLE(0x0C) */
#define DISP_CC_DPTX0_LINK_CBCR_OFF       0x804CU
#define DISP_CC_DPTX0_USB_RTR_CBCR_OFF    0x8050U
#define DISP_CC_DPTX0_LINK_INTF_CBCR_OFF  0x8054U
#define DISP_CC_DPTX0_CRYPTO_CBCR_OFF     0x8058U
#define DISP_CC_DPTX0_PIXEL0_CBCR_OFF     0x805CU
#define DISP_CC_DPTX0_PIXEL1_CBCR_OFF     0x8060U
#define DISP_CC_DPTX0_AUX_CBCR_OFF        0x8064U
#define DISP_CC_DPTX0_LINK_RCGR_OFF       0x81E8U
#define DISP_CC_DPTX0_PIXEL0_RCGR_OFF     0x8204U
#define DISP_CC_DPTX0_PIXEL1_RCGR_OFF     0x821CU
#define DISP_CC_DPTX0_AUX_RCGR_OFF        0x8234U

#define SM8750_DP0_AHB_PA                 0x0AF54000ULL
#define SM8750_DP0_AHB_SIZE               0x00001000U
#define DP0_AHB_HW_VERSION_OFF            0x0000U /* qcdxkm8480 HAL_DP_PhyFxnsInit reads MDP+0x154000 */
#define DP0_AHB_INTR_STATUS_OFF           0x0004U
#define DP0_AUX_HPD_CTRL_OFF              0x0200U /* 0x0AF54200 */
#define DP0_AUX_HPD_STATE_STATUS_OFF      0x0214U /* 0x0AF54214 */

#define SM8750_GCC_USB3_PAGE_PA           0x00139000ULL /* gcc-sun.c: usb30_prim_master (0x18), sleep (0x28), phy_aux (0x64), phy_com_aux (0x68) */
#define SM8750_GCC_USB3_PAGE_SIZE         0x00001000U
#define GCC_USB30_PRIM_MASTER_CBCR_OFF    0x0018U
#define GCC_USB30_PRIM_SLEEP_CBCR_OFF     0x0028U
#define GCC_USB3_PRIM_PHY_AUX_CBCR_OFF    0x0064U
#define GCC_USB3_PRIM_PHY_COM_AUX_OFF     0x0068U

#define SM8750_GCC_USB3_PHY_GDSC_PAGE_PA   0x00150000ULL /* vendor_boot_5.dts: qcom,gdsc@150018 (gcc_usb3_phy_gdsc) */
#define SM8750_GCC_USB3_PHY_GDSC_PAGE_SIZE 0x00001000U
#define GCC_USB3_PHY_GDSCR_OFF             0x0018U

#define SM8750_TCSR_USB3_CLKREF_PAGE_PA    0x0F207000ULL /* tcsrcc-sun.c: 0x0F204008 + 0x3000 = 0x0F207008 (tcsr_usb3_clkref_en) */
#define SM8750_TCSR_USB3_CLKREF_PAGE_SIZE  0x00001000U
#define TCSR_USB3_CLKREF_EN_OFF            0x0008U

#define SM8750_QMP_DP_COM_PA              0x088E8000ULL
#define SM8750_QMP_DP_COM_SIZE            0x00004000U /* +0x0000 COM, +0x3000 DP_PLL, +0x3C00 DP_PHY */
#define QMP_COM_PHY_MODE_OFF              0x0000U
#define QMP_COM_SW_RESET_OFF              0x0004U
#define QMP_COM_POWER_DOWN_OFF            0x0008U
#define QMP_COM_TYPEC_CTRL_OFF            0x0010U
#define QMP_DP_PHY_PD_CTL_OFF             0x3C18U /* 0x088EBC18 (dp_pll_3nm.c: DP_PHY_PD_CTL = +0x18) */
#define QMP_DP_PHY_STATUS_OFF             0x3CE4U /* 0x088EBCE4 (dp_pll_3nm.c: DP_PHY_STATUS = +0xE4) */

#define IOCTL_NP05J_PEP_GET_DP_STATS      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x87E, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NP05J_PEP_DP_STATS_VERSION        1U
typedef struct _NP05J_PEP_DP_STATS {
    ULONG Version;              /* +0x00: 1 */
    ULONG StructSize;           /* +0x04: 96 */
    ULONG MmioMappedMask;       /* +0x08: bit0=DISP_CC, bit1=DP0_AHB, bit2=QMP_COM, bit3=DP0_Clocked, bit4=QMP_Powered */
    ULONG LiveCoreGdscr;        /* +0x0C: DISP_CC + 0x9000 */
    ULONG LiveAhbCbcr;          /* +0x10: DISP_CC + 0x80B0 */
    ULONG LiveDptx0AuxCbcr;     /* +0x14: DISP_CC + 0x8064 */
    ULONG LiveDptx0AuxRcgr;     /* +0x18: DISP_CC + 0x8234 */
    ULONG LiveDptx0LinkCbcr;    /* +0x1C: DISP_CC + 0x804C */
    ULONG LiveDptx0LinkRcgr;    /* +0x20: DISP_CC + 0x81E8 */
    ULONG LiveDptx0LinkIntfCbcr;/* +0x24: DISP_CC + 0x8054 */
    ULONG LiveDptx0Pixel0Cbcr;  /* +0x28: DISP_CC + 0x805C */
    ULONG LiveDptx0Pixel0Rcgr;  /* +0x2C: DISP_CC + 0x8204 */
    ULONG LiveDptx0Pixel1Cbcr;  /* +0x30: DISP_CC + 0x8060 */
    ULONG LiveDptx0Pixel1Rcgr;  /* +0x34: DISP_CC + 0x821C */
    ULONG LiveDptx0CryptoCbcr;  /* +0x38: DISP_CC + 0x8058 */
    ULONG LiveDptx0UsbRtrCbcr;  /* +0x3C: DISP_CC + 0x8050 */
    ULONG LiveDpHwVersion;      /* +0x40: 0x0AF54000 (major=bits[31:28], minor=bits[27:16]) */
    ULONG LiveDpIntrStatus;     /* +0x44: 0x0AF54004 */
    ULONG LiveDpAuxHpdCtrl;     /* +0x48: 0x0AF54200 */
    ULONG LiveDpAuxHpdState;    /* +0x4C: 0x0AF54214 */
    ULONG LiveQmpPhyMode;       /* +0x50: 0x088E8000 */
    ULONG LiveQmpPowerDown;     /* +0x54: 0x088E8008 */
    ULONG LiveQmpTypecCtrl;     /* +0x58: 0x088E8010 */
    ULONG LiveQmpDpPhyStat;     /* +0x5C: (DP_PHY_PD_CTL << 16) | (DP_PHY_STATUS & 0xFFFF) */
} NP05J_PEP_DP_STATS, *PNP05J_PEP_DP_STATS;
C_ASSERT(sizeof(NP05J_PEP_DP_STATS) == 96);
C_ASSERT(IOCTL_NP05J_PEP_GET_DP_STATS == 0x002221F8U);

/* SM8750 Iris VPU35 Pre-PAS_SHUTDOWN(9) Hardware Power-Off IOCTL (called by qcdxkm8480 v114
 * XlatVedPilUnload right before IOCTL_PIL_UNLOAD_IMAGE -> PAS_SHUTDOWN(9) to match Linux
 * venus_hfi.c:860-861 __venus_power_off() -> fw_unload() and prevent SID 0x1942 CB 104 fault). */
#define IOCTL_NP05J_PEP_VIDEO_PRE_PAS_SHUTDOWN CTL_CODE(FILE_DEVICE_UNKNOWN, 0x87F, METHOD_BUFFERED, FILE_ANY_ACCESS)
C_ASSERT(IOCTL_NP05J_PEP_VIDEO_PRE_PAS_SHUTDOWN == 0x002221FCU);
#define IOCTL_NP05J_PEP_VIDEO_PRE_INIT         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x880, METHOD_BUFFERED, FILE_ANY_ACCESS)
C_ASSERT(IOCTL_NP05J_PEP_VIDEO_PRE_INIT         == 0x00222200U);

/* Read-only PSCI capability & deep-idle opt-in telemetry IOCTL on \\.\QCOM_PEPDriver (0x00222204) */
#define IOCTL_NP05J_PEP_GET_PSCI_CAPS          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x881, METHOD_BUFFERED, FILE_ANY_ACCESS)
C_ASSERT(IOCTL_NP05J_PEP_GET_PSCI_CAPS          == 0x00222204U);
#define NP05J_PEP_PSCI_CAPS_V1_SIZE            32U
#define NP05J_PEP_PSCI_CAPS_VERSION_V1         1U
#define NP05J_PEP_PSCI_CAPS_VERSION            2U

typedef struct _NP05J_PEP_PSCI_CAPS {
    /* V1 (first 32 bytes — backward-compatible layout for 32-byte callers) */
    ULONG Version;                  /* +0x00: 1 (32 B) or 2 (64 B) */
    ULONG StructSize;               /* +0x04: 32 or 64 */
    ULONG EnablePsciDeepIdle;       /* +0x08: 0=C4 only, 1=CL5, 2=SS3 apps-pc */
    ULONG PsciDeepIdleAutoDisabled; /* +0x0C: 1 if OSI missing, SetSuspMode failed, or fatal CL5/SS3 err */
    LONG  PsciFeatCpuSuspend;       /* +0x10: PSCI_FEATURES(0xC4000001) return (bit0=OSI, bit1=ExtStateId) */
    LONG  PsciFeatSetSuspMode;      /* +0x14: PSCI_FEATURES(0x8400000F) return (0=supported) */
    LONG  PsciFeatSysSuspend;       /* +0x18: PSCI_FEATURES(0xC400000E) return (0=supported) */
    ULONG Reserved;                 /* +0x1C: 0 */
    /* V2 extension (+0x20..+0x3F, 64 B total) */
    ULONG PsciVersion;              /* +0x20: PSCI_VERSION (0x84000000) e.g. 0x00010001 = v1.1 */
    LONG  SetSuspModeRc;            /* +0x24: PSCI_SET_SUSPEND_MODE(1) return (0x7FFFFFFF if not invoked) */
    LONG  DeepIdleLastErr;          /* +0x28: last non-zero PSCI_CPU_SUSPEND(CL5/SS3) return */
    ULONG DeepIdleSuccessCount;     /* +0x2C: CL5/SS3 returns with rc == 0 */
    ULONG DeepIdleDeniedCount;      /* +0x30: transient CL5/SS3 returns with rc == -3 (PSCI_DENIED) */
    ULONG DeepIdleFatalErrCount;    /* +0x34: permanent CL5/SS3 returns with rc != 0 && rc != -3 */
    ULONG Reserved2[2];             /* +0x38: 0 */
} NP05J_PEP_PSCI_CAPS, *PNP05J_PEP_PSCI_CAPS;
C_ASSERT(FIELD_OFFSET(NP05J_PEP_PSCI_CAPS, PsciVersion) == NP05J_PEP_PSCI_CAPS_V1_SIZE);
C_ASSERT(sizeof(NP05J_PEP_PSCI_CAPS) == 64U);

/* Read-only \_SB.PMGL.UPDG ACPI Eval Telemetry IOCTL on \\.\QCOM_PEPDriver (0x00222208) */
#define IOCTL_NP05J_PEP_GET_PMGL_UPDG          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x882, METHOD_BUFFERED, FILE_ANY_ACCESS)
C_ASSERT(IOCTL_NP05J_PEP_GET_PMGL_UPDG          == 0x00222208U);
#define NP05J_PEP_PMGL_UPDG_VERSION            1U

/* Read-only AOSS QMP Phase 0 RO Descriptor Snapshot & Client Telemetry IOCTL on \\.\QCOM_PEPDriver (0x00222210) */
#define IOCTL_NP05J_PEP_GET_AOSS_QMP_STATS     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x884, METHOD_BUFFERED, FILE_ANY_ACCESS)
C_ASSERT(IOCTL_NP05J_PEP_GET_AOSS_QMP_STATS    == 0x00222210U);
#define NP05J_PEP_AOSS_QMP_STATS_VERSION       1U

typedef struct _NP05J_PEP_AOSS_QMP_STATS {
    ULONG Version;               /* +0x00: 1 */
    ULONG StructSize;            /* +0x04: 108 */
    ULONG EnableAossQmp;         /* +0x08: registry gate (default 0) */
    ULONG MsgRamMapped;          /* +0x0C: 1 if 0x0C300000 mapped (RO when disabled, RW when enabled) */
    ULONG IpccMapped;            /* +0x10: 1 if 0x00406000 mapped (RW when enabled) */
    ULONG HeaderValid;           /* +0x14: 1 if MAGIC=="MAIL", VER==1, mboxOff/Size valid */
    ULONG ChannelOpen;           /* +0x18: 1 if QMP channel open & TX ready */
    ULONG ReusedExistingChannel; /* +0x1C: 1 if reused UEFI/AOP open channel */
    ULONG TxCount;               /* +0x20 */
    ULONG SuppressedCount;       /* +0x24 */
    ULONG TimeoutCount;          /* +0x28 */
    ULONG OpenErrorCount;        /* +0x2C */
    ULONG DoorbellKickCount;     /* +0x30 */
    ULONG LiveQmpMagic;          /* +0x34: 0x0C300000 + 0x00 (expect 0x4D41494C "MAIL") */
    ULONG LiveQmpVersion;        /* +0x38: +0x04 (expect 1) */
    ULONG LiveQmpFeatures;       /* +0x3C: +0x08 */
    ULONG LiveUcoreLinkState;    /* +0x40: +0x0C */
    ULONG LiveUcoreLinkAck;      /* +0x44: +0x10 */
    ULONG LiveUcoreChState;      /* +0x48: +0x14 */
    ULONG LiveUcoreChAck;        /* +0x4C: +0x18 */
    ULONG LiveMcoreLinkState;    /* +0x50: +0x24 */
    ULONG LiveMcoreLinkAck;      /* +0x54: +0x28 */
    ULONG LiveMcoreChState;      /* +0x58: +0x2C */
    ULONG LiveMcoreChAck;        /* +0x5C: +0x30 */
    ULONG LiveMcoreMboxSize;     /* +0x60: +0x34 */
    ULONG LiveMcoreMboxOffset;   /* +0x64: +0x38 */
    ULONG LiveMcoreMboxLenWord;  /* +0x68: *(0x0C300000 + McoreMboxOffset) if HeaderValid */
} NP05J_PEP_AOSS_QMP_STATS, *PNP05J_PEP_AOSS_QMP_STATS;
C_ASSERT(sizeof(NP05J_PEP_AOSS_QMP_STATS) == 108U);

#define IOCTL_NP05J_PEP_DUMP_RPMH_STATS        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x885, METHOD_BUFFERED, FILE_ANY_ACCESS)
C_ASSERT(IOCTL_NP05J_PEP_DUMP_RPMH_STATS        == 0x00222214U);
#define NP05J_PEP_RPMH_STATS_DUMP_VERSION      1U

typedef struct _NP05J_PEP_RPMH_STATS_DUMP {
    ULONG Version;               /* +0x00: 1 */
    ULONG StructSize;            /* +0x04: 1040 */
    LONG  QmpRc;                 /* +0x08: 0 if no QMP or QMP succeeded */
    ULONG QmpTxCount;            /* +0x0C: gCoreQmp.TxCount after request */
    UCHAR Raw[SM8750_RPMH_STATS_SIZE]; /* +0x10..+0x40F: full 0x400 B RO snapshot of 0x0C3F0000 */
} NP05J_PEP_RPMH_STATS_DUMP, *PNP05J_PEP_RPMH_STATS_DUMP;
C_ASSERT(sizeof(NP05J_PEP_RPMH_STATS_DUMP) == 1040U);

/* Read-only MDSS Comp #0, DISP_CC/disp_crm RO Snapshot & cmd_db BCM Telemetry IOCTL on \\.\QCOM_PEPDriver (0x0022220C) */
#define IOCTL_NP05J_PEP_GET_MDSS_BCM_STATS     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x883, METHOD_BUFFERED, FILE_ANY_ACCESS)
C_ASSERT(IOCTL_NP05J_PEP_GET_MDSS_BCM_STATS     == 0x0022220CU);
#define NP05J_PEP_MDSS_BCM_STATS_V1_SIZE       328U
#define NP05J_PEP_MDSS_BCM_STATS_VERSION_V1    1U
#define NP05J_PEP_MDSS_BCM_STATS_VERSION       2U
#define NP05J_PEP_MDSS_BCM_SLOTS               6U /* 0=MC0, 1=SH0, 2=CN0, 3=MM0, 4=MM1, 5=ACV */

typedef struct _NP05J_PEP_BCM_META {
    ULONG Addr;
    ULONG Unit;
    ULONG Width;
    ULONG Vcd;
} NP05J_PEP_BCM_META;
C_ASSERT(sizeof(NP05J_PEP_BCM_META) == 16U);

typedef struct _NP05J_PEP_MDSS_BCM_STATS {
    ULONG Version;                     /* +0x000: 1 */
    ULONG StructSize;                  /* +0x004: sizeof = 328 (0x148) */
    ULONG EnableDispCcPep;             /* +0x008: default 1 */
    ULONG EnableDispMdpClkScaling;     /* +0x00C: default 0 (gated until live RO PLL0/disp_crm check) */
    ULONG DispComp0FState;             /* +0x010: 0=F0 Active, >0=Idle/ScreenOff */
    ULONG DispComp0IdleCalls;          /* +0x014: Comp #0 idle transition count */
    ULONG DispComp0PerfCalls;          /* +0x018: Comp #0 perf request count (PSTATE_V2 + REQUEST_PERF) */
    ULONG DispComp0LastSetIdx;         /* +0x01C: last Comp #0 SetIndex seen */
    ULONGLONG DispComp0LastVal;        /* +0x020: last Comp #0 StateValue seen */
    ULONGLONG DispComp0SetLastVal[8];  /* +0x028: last StateValue per SetIndex 0..7 */
    ULONG DispComp0SetCalls[8];        /* +0x068: call count per SetIndex 0..7 */
    ULONG DispReqBwMbPerSec;           /* +0x088: raw Display requested BW (MB/s) */
    ULONG DispEffMm0MbPerSec;          /* +0x08C: effective MM0 vote (MB/s, >=1500 in F0, 0 in F1/Standby) */
    ULONG LastMm0Vote;                 /* +0x090: last encoded MM0 BCM vote word */
    ULONG LastMc0Vote;                 /* +0x094: last encoded MC0 BCM vote word */
    ULONG LastSh0Vote;                 /* +0x098: last encoded SH0 BCM vote word */
    ULONG Mm0AmcCount;                 /* +0x09C: RPMh AMC batches including MM0 */
    ULONG LastDdrMhz;                  /* +0x0A0: current MC0 DDR MHz */
    ULONG LastShubMhz;                 /* +0x0A4: current SH0 SHUB/LLCC MHz */
    ULONG ActiveUnparkedCores;         /* +0x0A8: active unparked CPU count (0..8) at last DDR rescan */
    ULONG GpuComp1FState;              /* +0x0AC: current GPU0 Comp #1 F-state (0=F0 busy, 1=F1 Slumber) */
    ULONG MmcxVrmAddr;                 /* +0x0B0: cmd_db VRM address for "mmcx.lvl" */
    ULONG DispCcMappedSize;            /* +0x0B4: mapped DISP_CC window size (0x10000 when mapped) */
    NP05J_PEP_BCM_META Bcm[NP05J_PEP_MDSS_BCM_SLOTS]; /* +0x0B8..+0x117: MC0,SH0,CN0,MM0,MM1,ACV */
    ULONG LivePll0Mode;                /* +0x118: DISP_CC + 0x0000 */
    ULONG LivePll0Status;              /* +0x11C: DISP_CC + 0x000C */
    ULONG LivePll0LVal;                /* +0x120: DISP_CC + 0x0010 */
    ULONG LivePll0UserCtl;             /* +0x124: DISP_CC + 0x0018 */
    ULONG LiveMdpCbcr;                 /* +0x128: DISP_CC + 0x8010 */
    ULONG LiveLutCbcr;                 /* +0x12C: DISP_CC + 0x8020 */
    ULONG LiveAhbCbcr;                 /* +0x130: DISP_CC + 0x80B0 */
    ULONG LiveMdpCmdRcgr;              /* +0x134: DISP_CC + 0x8150 */
    ULONG LiveMdpCfgRcgr;              /* +0x138: DISP_CC + 0x8154 */
    ULONG LiveCoreGdscr;               /* +0x13C: DISP_CC + 0x9000 */
    ULONG LiveRsccCbcr;                /* +0x140: DISP_CC + 0xE07C */
    ULONG ComputedMdpClkMhz;           /* +0x144: computed live silicon MDP MHz (19.2 * L_VAL / div) */
    /* V2 extension (+0x148..+0x16F, 40 B -> 368 B total): disp_crm (0x0AF21000) RO telemetry */
    ULONG DispCrmMappedSize;           /* +0x148: 0x9000 when disp_crm mapped */
    ULONG LiveCrmVersion;              /* +0x14C: disp_crm + 0x8F00 (CRM_VERSION) */
    ULONG LiveCrmCfgParam1;            /* +0x150: disp_crm + 0x8F04 (CRM_CFG_PARAM_1) */
    ULONG LiveCrmEnable;               /* +0x154: disp_crm + 0x8F0C (CRM_ENABLE) */
    ULONG LiveCrmVcd1AggrOl;           /* +0x158: disp_crm + 0x6810 (VCD 1 AGGR_PERF_OL) */
    ULONG LiveCrmVcd1CurrOl;           /* +0x15C: disp_crm + 0x6A80 (VCD 1 CURR_PERF_OL) */
    ULONG LiveCrmDrv0St0;              /* +0x160: disp_crm + 0x0100 (SW DRV0 VCD 1 ACTIVE OL) */
    ULONG LiveCrmDrv0Fsm;              /* +0x164: disp_crm + 0x011C (SW DRV0 VCD 1 FSM_STATUS) */
    ULONG LiveCrmVolCurr;              /* +0x168: disp_crm + 0x880C (crm_v CURR_VOL_STS) */
    ULONG DispCrmVoteCount;            /* +0x16C: disp_crm VCD 1 perf_ol votes written */
} NP05J_PEP_MDSS_BCM_STATS, *PNP05J_PEP_MDSS_BCM_STATS;
C_ASSERT(FIELD_OFFSET(NP05J_PEP_MDSS_BCM_STATS, DispComp0LastVal) == 0x20U);
C_ASSERT(FIELD_OFFSET(NP05J_PEP_MDSS_BCM_STATS, Bcm) == 0xB8U);
C_ASSERT(FIELD_OFFSET(NP05J_PEP_MDSS_BCM_STATS, DispCrmMappedSize) == NP05J_PEP_MDSS_BCM_STATS_V1_SIZE);
C_ASSERT(sizeof(NP05J_PEP_MDSS_BCM_STATS) == 368U);

typedef struct _NP05J_PEP_PMGL_UPDG {
    ULONG Version;          /* +0x00: 1 */
    ULONG StructSize;       /* +0x04: sizeof(NP05J_PEP_PMGL_UPDG) = 64 */
    LONG  AcpiStatus;       /* +0x08: raw NTSTATUS from IOCTL_ACPI_EVAL_METHOD_EX */
    ULONG OutputBytes;      /* +0x0C: bytes returned by acpi.sys */
    ULONG ArgCount;         /* +0x10: ACPI_EVAL_OUTPUT_BUFFER.Count */
    ULONG ParsedMask;       /* +0x14: bit0=UPNC, bit1=LORI, bit2=LDPA, bit3=LDPM, bit4=LPBF */
    ULONG Upnc;             /* +0x18: \_SB.PMGL.UPNC */
    ULONG Lori;             /* +0x1C: \_SB.PMGL.LORI */
    ULONG Ldpa;             /* +0x20: \_SB.PMGL.LDPA */
    ULONG Ldpm;             /* +0x24: \_SB.PMGL.LDPM */
    ULONG LpbfLen;          /* +0x28: raw LPBF buffer length from ACPI (expected 16) */
    ULONG Reserved;         /* +0x2C: 0 */
    UCHAR Lpbf[16];         /* +0x30: \_SB.PMGL.LPBF[0..15] */
} NP05J_PEP_PMGL_UPDG, *PNP05J_PEP_PMGL_UPDG;
C_ASSERT(sizeof(NP05J_PEP_PMGL_UPDG) == 64U);

/* ARM PSCI v1.0 CPU_SUSPEND / FEATURES / OSI / SM8750 DTS idle-states (vendor_boot_5.dts:249-301)
 * ARM DEN0022D Table 14 & Linux include/uapi/linux/psci.h:
 *   0x8400000E = PSCI_0_2_FN(14) = PSCI_1_0_FN_SYSTEM_SUSPEND (NEVER call for OSI!)
 *   0x8400000F = PSCI_0_2_FN(15) = PSCI_1_0_FN_SET_SUSPEND_MODE (x1=1 for OSI) */
#define PSCI_FN32_VERSION           0x84000000ULL
#define PSCI_FN64_CPU_SUSPEND       0xC4000001ULL
#define PSCI_FN32_FEATURES          0x8400000AULL
#define PSCI_FN32_SET_SUSPEND_MODE  0x8400000FULL
#define PSCI_FN64_SYSTEM_SUSPEND    0xC400000EULL
C_ASSERT(PSCI_FN32_SET_SUSPEND_MODE == 0x8400000FULL);
#define PSCI_RET_DENIED             (-3L)
#define SM8750_PSCI_C4_RET          0x00000004ULL
#define SM8750_PSCI_CL5_RET_PLL_OFF 0x01000054ULL
#define SM8750_PSCI_SS3_APPS_PC     0x0200C354ULL

/* UEFI variable published by Np05jRngDxe BeforeExitBootServices (single-core BSP OSI) */
static const GUID GUID_NP05J_PSCI_OSI_STATUS =
    { 0x87504F53U, 0x4950U, 0x4353U, { 0x9BU, 0x3EU, 0x05U, 0x05U, 0x00U, 0x00U, 0x87U, 0x50U } };

#pragma pack(push, 1)
typedef struct _NP05J_UEFI_PSCI_OSI_STATUS {
    ULONG Version;
    ULONG Size;
    LONG  FeatCpuSuspend;
    LONG  FeatSetSuspMode;
    LONG  SetModeRc;
    ULONG Flags; /* bit0=Attempted, bit1=Enabled(rc==0), bit2=FeatOsiBit, bit3=SetModeSup */
} NP05J_UEFI_PSCI_OSI_STATUS;
#pragma pack(pop)
C_ASSERT(sizeof(NP05J_UEFI_PSCI_OSI_STATUS) == 24U);

/* =========================================================================
 * Binary-verified Qualcomm SC8480XP/SM8750 PEP DeviceInterface & QI GUIDs
 * ========================================================================= */

/* Master QC PEP DeviceInterface (queried by qcsubsys8480, qcRng8480, qcuart8480, qcbluetooth8480, qcdxkm8480) */
static const GUID GUID_DEVINTERFACE_QC_PEP =
    { 0x55beca03, 0xba2c, 0x4fbc, { 0x9e, 0xfc, 0xee, 0x8e, 0xca, 0x56, 0xf0, 0xc7 } };

/* PoFxPowerControl GUID used by qcuart8480.sys to switch UAR1 RCG baud clock (3/4 Mbps BT) */
static const GUID GUID_QC_PEP_UART_CLK_CTRL =
    { 0x3404daac, 0x8e2c, 0x41e4, { 0x84, 0x58, 0x31, 0x58, 0xe5, 0xad, 0x44, 0x2b } };

/* PoFxPowerControl GUID used by qcdxkm8480.sys @ 0x1406ffe70 for Display clock source request;
 * returning STATUS_NOT_SUPPORTED cleanly invokes qcdxkm8480's built-in direct DISP_CC MMIO path
 * (0x1401852d8 -> 0x1401887a0) rather than silently skipping DSI byte/pixel clock mux writes! */
static const GUID GUID_QC_PEP_DISP_CLK_SRC =
    { 0xc9a3994a, 0xe72c, 0x4e73, { 0x8c, 0x8f, 0x41, 0x22, 0x5d, 0xcd, 0xc1, 0x54 } };

/* PoFxPowerControl GUID: POWER_CHANGE_P_STATE_V2 (qcpep8480 FUN_140120aa8/140124748; used by
 * qcdxkm8480, qceva8480, qcbcryptcipherkm8480, qcqdss8480; requires 24B OutBuf with Out[3]==3) */
static const GUID GUID_QC_PEP_PSTATE_V2 =
    { 0x9942b45e, 0x2c94, 0x41f3, { 0xa1, 0x5c, 0xc1, 0xa5, 0x91, 0xc7, 0x04, 0x69 } };

/* PoFxPowerControl GUID: POWER_GUID_XHCI_SUB_DX_STATE (qcpep8480 FUN_140122e70; inbox xHCI) */
static const GUID GUID_QC_PEP_XHCI_SUB_DX_PC =
    { 0xc0c3a6af, 0x0a87, 0x4f41, { 0xa5, 0x1d, 0x21, 0xbd, 0xe2, 0xeb, 0xbf, 0xb3 } };

/* QI_A: ICB Bandwidth Vote Table Interface V1 (qcdxkm8480 @ 0x14058c1f8, 0x1405977f4) */
static const GUID GUID_QC_PEP_ICB_V1 =
    { 0x99f8bbdb, 0x5b65, 0x444b, { 0xad, 0xbe, 0x5b, 0x87, 0xef, 0xed, 0xd7, 0x6c } };

/* QI_B: ICB Bandwidth Vote Table Interface V2 (qcdxkm8480 @ 0x1405a5d7c, 0x1405b7bc4) */
static const GUID GUID_QC_PEP_ICB_V2 =
    { 0x864bd1fe, 0x4c0e, 0x49b5, { 0x9e, 0xd0, 0x59, 0x4f, 0x8e, 0xbb, 0xc2, 0xe2 } };

/* QI_C: PEP Component Info Interface V1 (qcsubsys8480, qcuart8480, qcbluetooth8480, qcRng8480, ...) */
static const GUID GUID_QC_PEP_COMP_INFO_V1 =
    { 0xa0e1dd36, 0xdfb9, 0x4c0e, { 0xbb, 0xaa, 0x78, 0xf0, 0x74, 0x6b, 0xe1, 0x81 } };

/* QI_D: PEP Component Info Interface V2 (qcdxkm8480 AcpiPepComponentInfoSend @ 0x140564d10) */
static const GUID GUID_QC_PEP_COMP_INFO_V2 =
    { 0x09195dae, 0x6bd7, 0x4a9c, { 0x8f, 0x3b, 0xc8, 0x35, 0x87, 0x3d, 0x4d, 0xae } };

/* QI_E: GPU ACD AOSS QMP Notify (qcpep8480 0x1400cb710 -> FUN_14027a0c0 "{class: gpu, res: acd, val: %d}";
 * called by qcdxkm8480 0x140591588; returning STATUS_NOT_SUPPORTED cleanly sets DisableGmuACD!) */
static const GUID GUID_QC_PEP_GPU_ACD_QMP =
    { 0xff4f9890, 0x6da8, 0x4beb, { 0xa5, 0x15, 0xfc, 0xa7, 0x45, 0x28, 0x6f, 0x3d } };

/* QI_F: PCIe TLMM GPIO Config Interface (qcppx8480 FUN_140008280/140007e30 -> qcpep8480 0x1400cb180) */
static const GUID GUID_QC_PEP_TLMM_DEVIF =
    { 0xb923df84, 0xdc45, 0x48da, { 0xa0, 0x23, 0x65, 0xa5, 0x9e, 0xe2, 0xe6, 0x2a } };
static const GUID GUID_QC_PEP_TLMM_QI =
    { 0xa1a32ce8, 0x899d, 0x4b9b, { 0xb0, 0x89, 0xba, 0x84, 0xd1, 0xda, 0x5c, 0xaf } };

/* QI_G: USB KernelPLI Power Limit Interface (QcXhciFilter/QcUsb4Bus/QcUsb4Filter/QcUsbFnSsFilter -> qcpep 0x1400204f8) */
static const GUID GUID_QC_PEP_USB_PLI_DEVIF =
    { 0x8f366301, 0x091e, 0x4056, { 0xb9, 0x2f, 0x95, 0x8b, 0x27, 0x62, 0x5f, 0xce } };
static const GUID GUID_QC_PEP_USB_PLI_QI =
    { 0x3b96f4f2, 0xce49, 0x44d1, { 0x91, 0xf8, 0x65, 0x2b, 0x81, 0x21, 0xe9, 0x3a } };

/* QI_H: xHCI PDC / SubDx Wake State Interface (QcXhciFilter8480 -> qcpep8480 0x1400cb620 FUN_140043340) */
static const GUID GUID_QC_PEP_XHCI_SUB_DX_QI =
    { 0x902fe583, 0xd28a, 0x49c4, { 0xa8, 0xe0, 0x23, 0xef, 0xce, 0xdc, 0xf7, 0xc7 } };

/* QI_I: PEP Version Query Interface (qcpep8480 0x1400ca8d8 -> FUN_140075ad0, returns 0x00010000) */
static const GUID GUID_QC_PEP_VERSION_QI =
    { 0x8bc53ac9, 0x4e1d, 0x413b, { 0xb8, 0x1d, 0x61, 0x00, 0x34, 0x25, 0x62, 0xcd } };

/* Windows Console Display State power setting GUID (GUID_CONSOLE_DISPLAY_STATE: 0=Off, 1=On, 2=Dimmed).
 * NOTE: Previous {245d8541-...} was GUID_POWERSCHEME_PERSONALITY (16-byte scheme GUID), which falsely
 * reported Modern Standby engaged=1 while awake! */
static const GUID NP05J_GUID_CONSOLE_DISPLAY_STATE =
    { 0x6fe69556, 0x704a, 0x47a0, { 0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47 } };

/* Windows AC/DC Power Source (0=AC, 1=DC, 2=Short-Term DC) & Energy/Power Saver GUIDs */
static const GUID NP05J_GUID_ACDC_POWER_SOURCE =
    { 0x5D3E9A59, 0xE9D5, 0x4B00, { 0xA6, 0xBD, 0xFF, 0x34, 0xFF, 0x51, 0x65, 0x48 } };
static const GUID NP05J_GUID_POWER_SAVING_STATUS =
    { 0xe00958c0, 0xc213, 0x4ace, { 0xac, 0x77, 0xfe, 0xcc, 0xed, 0x2e, 0xee, 0xa5 } };
static const GUID NP05J_GUID_ENERGY_SAVER_STATUS =
    { 0x550e8400, 0xe29b, 0x41d4, { 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00 } };

/* Dynamic kernel Effective Power Mode Notification API (resolved via MmGetSystemRoutineAddress;
 * ABI-identical to wdm.h PO_EFFECTIVE_POWER_MODE_CALLBACK / PO_EPM_HANDLE on ARM64 at any NTDDI_VERSION) */
#define NP05J_PO_EFFECTIVE_POWER_MODE_V1 1U
#define NP05J_PO_EFFECTIVE_POWER_MODE_V2 2U
typedef VOID (*PFN_NP05J_PO_EPM_CB)(
    _In_ ULONG Mode,
    _In_opt_ PVOID Context
    );
typedef NTSTATUS (*PFN_NP05J_PO_REG_EPM)(
    _In_ ULONG Version,
    _In_ PFN_NP05J_PO_EPM_CB Callback,
    _In_opt_ PVOID Context,
    _Outptr_ PVOID *RegistrationHandle,
    _In_opt_ PDEVICE_OBJECT DeviceObject
    );
typedef NTSTATUS (*PFN_NP05J_PO_UNREG_EPM)(
    _In_ PVOID RegistrationHandle
    );

/* Custom UEFI Runtime Variable GUID published by Np05jCpuPerfDxe */
static const GUID gNp05jCpuPerfVarGuid =
    { 0x4E503035, 0x4A87, 0x5043, { 0x50, 0x55, 0x50, 0x45, 0x52, 0x46, 0x01, 0x00 } };

/* =========================================================================
 * Qualcomm SM8750 cmd_db v1 Structures (0x81C60000, verified against Linux cmd-db.c)
 * ========================================================================= */
#pragma pack(push, 1)
typedef struct _CMD_DB_RSC_HDR {
    USHORT SlvId;
    USHORT HeaderOffset;
    USHORT DataOffset;
    USHORT Cnt;
    USHORT Version;
    USHORT Reserved[3];
} CMD_DB_RSC_HDR;

typedef struct _CMD_DB_HEADER {
    ULONG          Version;
    ULONG          Magic;
    CMD_DB_RSC_HDR Header[8];
    ULONG          Checksum;
    ULONG          Reserved;
} CMD_DB_HEADER;

typedef struct _CMD_DB_ENTRY_HEADER {
    CHAR   Id[8];
    ULONG  Priority[2];
    ULONG  Addr;
    USHORT Len;
    USHORT Offset;
} CMD_DB_ENTRY_HEADER;

/* Shared UEFI Runtime Variable handoff published by Np05jCpuPerfDxe (V1 & V2 compatible) */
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

C_ASSERT(sizeof(CMD_DB_HEADER) == 0x90);
C_ASSERT(sizeof(CMD_DB_ENTRY_HEADER) == 0x18);

/* Race-free thermal ceiling / profile handoff callback from Np05jThermalPerf v3 */
#define NP05J_THERMAL_CAP_CALLBACK_NAME L"\\Callback\\Np05jThermalCap"
typedef struct _NP05J_THERMAL_CAP_MSG {
    ULONG    Version;            /* 1 */
    ULONG    PerfProfile;        /* 0..3 */
    LONG     MaxDieTempDeciC;
    ULONG    CapPct[2];          /* Domain 0 / Domain 1 max % (0..100) */
    ULONG    FloorPct[2];        /* Domain 0 / Domain 1 min % (0..100) */
    BOOLEAN *OutPepOwnsDvfs;     /* Set TRUE by Np05jStubPep when PPM owns SCMI SetReg */
} NP05J_THERMAL_CAP_MSG, *PNP05J_THERMAL_CAP_MSG;

/* PLD_PEP (0x819F6000, 24 KiB) power-limit telemetry shared memory layout */
typedef struct _NP05J_PLD_PEP_SHM {
    ULONG Magic;            /* +0x00: 'PLDP' (0x50444C50) */
    ULONG Version;          /* +0x04: 1 */
    ULONG Size;             /* +0x08: sizeof(NP05J_PLD_PEP_SHM) = 0x48 */
    ULONG Sequence;         /* +0x0C: Monotonic seq (odd=updating, even=stable) */
    ULONG ScmiReady;        /* +0x10: 1 when SCMI PPM owns DVFS */
    ULONG PerfProfile;      /* +0x14: 0=Eco, 1=Balanced, 2=Rise, 3=Diablo */
    LONG  MaxDieTempDeciC;  /* +0x18: Last max die temp (0.1 C) */
    ULONG CapPct[2];        /* +0x1C: Domain 0/1 thermal ceiling % (0..100) */
    ULONG FloorPct[2];      /* +0x24: Domain 0/1 profile floor % (0..100) */
    ULONG CapMhz[2];        /* +0x2C: Domain 0/1 effective ceiling MHz */
    ULONG FloorMhz[2];      /* +0x34: Domain 0/1 effective floor MHz */
    ULONG LastDdrMhz;       /* +0x3C: Last RPMh DDR target MHz (0=static UEFI) */
    ULONG LastShubMhz;      /* +0x40: Last RPMh SHUB target MHz (0=static UEFI) */
    ULONG Flags;            /* +0x44: bit0=C4Ret, bit1=DisablePpmCpc, bit2=DynDdr */
} NP05J_PLD_PEP_SHM, *PNP05J_PLD_PEP_SHM;
C_ASSERT(sizeof(NP05J_PLD_PEP_SHM) == 0x48);

/* =========================================================================
 * Qualcomm PEP QueryInterface ABI (verified against qcpep8480 & qcdxkm8480)
 * ========================================================================= */
typedef struct _QC_PEP_ICB_VOTE_RECORD {
    ULONG BcmAddr;
    ULONG VoteVal;
    ULONG Flags;
} QC_PEP_ICB_VOTE_RECORD, *PQC_PEP_ICB_VOTE_RECORD;

typedef struct _QC_PEP_ICB_BW_REQ {
    ULONGLONG Ib; /* +0x00: Instantaneous (peak) BW in bytes/sec (qcpep 0x14025dd60) */
    ULONGLONG Ab; /* +0x08: Arbitrated (average) BW in bytes/sec */
} QC_PEP_ICB_BW_REQ, *PQC_PEP_ICB_BW_REQ;

typedef struct _QC_PEP_ICB_QUERY_IN {
    const CHAR        *MasterName;
    const CHAR        *SlaveName;
    ULONG              NumRequests;
    ULONG              Reserved;
    PQC_PEP_ICB_BW_REQ Requests;
} QC_PEP_ICB_QUERY_IN, *PQC_PEP_ICB_QUERY_IN;

typedef struct _QC_PEP_ICB_QUERY_OUT {
    ULONG                    MaxEntriesOrBytes; /* +0x00: bytes in qcdxkm8480, count in qcpep8480 */
    ULONG                    Reserved;          /* +0x04 */
    PQC_PEP_ICB_VOTE_RECORD  Records;           /* +0x08 */
    ULONG                    OutCount;          /* +0x10 */
    ULONG                    NumNodes;          /* +0x14: verified qcpep8480 @ 0x14007b37c */
} QC_PEP_ICB_QUERY_OUT, *PQC_PEP_ICB_QUERY_OUT;

typedef NTSTATUS (*PFN_QC_PEP_ICB_GET_VOTE_TABLE)(
    _In_    PQC_PEP_ICB_QUERY_IN  QueryIn,
    _Inout_ PQC_PEP_ICB_QUERY_OUT QueryOut
    );

typedef NTSTATUS (*PFN_QC_PEP_ICB_GET_NUM_NODES)(
    _In_  const CHAR *MasterName,
    _In_  const CHAR *SlaveName,
    _Out_ PULONG      OutNumNodes
    );

typedef NTSTATUS (*PFN_QC_PEP_ICB_SET_MODE)(
    _In_ UCHAR Mode
    );

typedef NTSTATUS (*PFN_QC_PEP_ICB_GET_ENDPOINT_INFO)(
    _In_  const CHAR *EndpointName,
    _Out_writes_(5) PULONG OutInfo5
    );

typedef NTSTATUS (*PFN_QC_PEP_COMP_INFO_SEND_V1)(
    _In_ PVOID ComponentInfo
    );

typedef NTSTATUS (*PFN_QC_PEP_COMP_INFO_SEND_BATCH)(
    _In_  PVOID  ComponentList,
    _Out_ PULONG OutStatusBuffer
    );

typedef NTSTATUS (*PFN_QC_PEP_GPU_ACD_NOTIFY)(
    _In_ UCHAR Enable
    );

typedef NTSTATUS (*PFN_QC_PEP_TLMM_GPIO_CFG)(
    _In_ const ULONG Params[6]
    );

typedef NTSTATUS (*PFN_QC_PEP_USB_PLI_GET_INFO)(
    _In_opt_ PVOID  Context,
    _In_     ULONG  Count,
    _Out_opt_ PVOID Records,
    _Out_    PULONG RequiredCount
    );

typedef NTSTATUS (*PFN_QC_PEP_USB_PLI_LIMIT)(
    _In_opt_    PVOID Context,
    _In_        ULONG Count,
    _Inout_opt_ PVOID Records
    );

typedef NTSTATUS (*PFN_QC_PEP_XHCI_SET_SUB_DX)(
    _In_ ULONG Id,
    _In_ ULONG State
    );

typedef NTSTATUS (*PFN_QC_PEP_GET_VERSION)(
    _Out_ PULONG OutVersion
    );

/* Size = 0x38 (56 bytes), Version = 1 */
typedef struct _QC_PEP_ICB_INTERFACE_V1 {
    INTERFACE                     InterfaceHeader;
    PFN_QC_PEP_ICB_GET_VOTE_TABLE GetVoteTable;   /* +0x20 */
    PFN_QC_PEP_ICB_GET_NUM_NODES  GetNumNodes;    /* +0x28 */
    PFN_QC_PEP_ICB_SET_MODE       SetMode;        /* +0x30 */
} QC_PEP_ICB_INTERFACE_V1, *PQC_PEP_ICB_INTERFACE_V1;

/* Size = 0x48 (72 bytes), Version = 1 */
typedef struct _QC_PEP_ICB_INTERFACE_V2 {
    INTERFACE                        InterfaceHeader;
    PFN_QC_PEP_ICB_GET_VOTE_TABLE    GetVoteTable;   /* +0x20 */
    PFN_QC_PEP_ICB_GET_NUM_NODES     GetNumNodes;    /* +0x28 */
    PFN_QC_PEP_ICB_SET_MODE          SetMode;        /* +0x30 */
    PFN_QC_PEP_ICB_GET_ENDPOINT_INFO GetSlaveInfo;   /* +0x38 */
    PFN_QC_PEP_ICB_GET_ENDPOINT_INFO GetMasterInfo;  /* +0x40 */
} QC_PEP_ICB_INTERFACE_V2, *PQC_PEP_ICB_INTERFACE_V2;

/* Size = 0x28 (40 bytes), Version = 1 */
typedef struct _QC_PEP_COMP_INFO_INTERFACE_V1 {
    INTERFACE                    InterfaceHeader;
    PFN_QC_PEP_COMP_INFO_SEND_V1 SendComponentInfo; /* +0x20 */
} QC_PEP_COMP_INFO_INTERFACE_V1, *PQC_PEP_COMP_INFO_INTERFACE_V1;

/* Size = 0x30 (48 bytes), Version = 2 */
typedef struct _QC_PEP_COMP_INFO_INTERFACE_V2 {
    INTERFACE                       InterfaceHeader;
    PFN_QC_PEP_COMP_INFO_SEND_V1    SendComponentInfo;      /* +0x20 */
    PFN_QC_PEP_COMP_INFO_SEND_BATCH SendComponentInfoBatch; /* +0x28 */
} QC_PEP_COMP_INFO_INTERFACE_V2, *PQC_PEP_COMP_INFO_INTERFACE_V2;

/* Size = 0x28 (40 bytes), Version = 1 (GPU ACD AOSS QMP Notify) */
typedef struct _QC_PEP_GPU_ACD_INTERFACE {
    INTERFACE                 InterfaceHeader;
    PFN_QC_PEP_GPU_ACD_NOTIFY NotifyAcd; /* +0x20 */
} QC_PEP_GPU_ACD_INTERFACE, *PQC_PEP_GPU_ACD_INTERFACE;

/* Size = 0x28 (40 bytes), Version = 1 (PCIe TLMM GPIO Config for qcppx8480) */
typedef struct _QC_PEP_TLMM_INTERFACE {
    INTERFACE                InterfaceHeader;
    PFN_QC_PEP_TLMM_GPIO_CFG ConfigureGpio; /* +0x20 */
} QC_PEP_TLMM_INTERFACE, *PQC_PEP_TLMM_INTERFACE;

/* Size = 0x40 (64 bytes), Version = 1 (USB KernelPLI for QcXhciFilter/QcUsb4*) */
typedef struct _QC_PEP_USB_PLI_INTERFACE {
    INTERFACE                   InterfaceHeader; /* +0x00..+0x1F */
    ULONG                       PliVersion;      /* +0x20: 2 */
    ULONG                       Reserved;        /* +0x24 */
    PFN_QC_PEP_USB_PLI_GET_INFO GetLimitsInfo;   /* +0x28 */
    PFN_QC_PEP_USB_PLI_LIMIT    SetLimit;        /* +0x30 */
    PFN_QC_PEP_USB_PLI_LIMIT    GetLimit;        /* +0x38 */
} QC_PEP_USB_PLI_INTERFACE, *PQC_PEP_USB_PLI_INTERFACE;

/* Size = 0x28 (40 bytes), Version = 1 (xHCI SubDx Wake State for QcXhciFilter) */
typedef struct _QC_PEP_XHCI_SUB_DX_INTERFACE {
    INTERFACE                  InterfaceHeader;
    PFN_QC_PEP_XHCI_SET_SUB_DX SetSubDx; /* +0x20 */
} QC_PEP_XHCI_SUB_DX_INTERFACE, *PQC_PEP_XHCI_SUB_DX_INTERFACE;

/* Size = 0x28 (40 bytes), Version = 1 (PEP Version Query) */
typedef struct _QC_PEP_VERSION_INTERFACE {
    INTERFACE              InterfaceHeader;
    PFN_QC_PEP_GET_VERSION GetVersion; /* +0x20 */
} QC_PEP_VERSION_INTERFACE, *PQC_PEP_VERSION_INTERFACE;

/* POWER_CHANGE_P_STATE_V2 (GUID {9942b45e-...}) In/Out ABI (qcpep8480 FUN_140120aa8) */
typedef struct _QC_PEP_PSTATE_V2_PAIR {
    ULONG SetIndex;
    ULONG StateValue;
} QC_PEP_PSTATE_V2_PAIR;

typedef struct _QC_PEP_PSTATE_V2_IN {
    ULONG                 Version;        /* +0x00: 2 */
    ULONG                 ComponentIndex; /* +0x04 */
    ULONG                 Reserved[2];    /* +0x08..+0x0F */
    ULONGLONG             RequestContext; /* +0x10 */
    QC_PEP_PSTATE_V2_PAIR Pairs[1];       /* +0x18 */
} QC_PEP_PSTATE_V2_IN;

typedef struct _QC_PEP_PSTATE_V2_OUT {
    ULONG     Version;         /* +0x00: 2 */
    ULONG     ComponentIndex;  /* +0x04 */
    NTSTATUS  Status;          /* +0x08 */
    ULONG     CompletionState; /* +0x0C: 3 = SyncComplete */
    ULONGLONG RequestContext;  /* +0x10 */
} QC_PEP_PSTATE_V2_OUT;

/* \Callback\FootswitchState payload (0x28 bytes, qcpep8480 FUN_140138be0) */
typedef struct _QC_PEP_FOOTSWITCH_NOTIFY {
    ULONG       Version;      /* +0x00: 1 */
    ULONG       Reserved0;    /* +0x04 */
    const CHAR *DeviceName;   /* +0x08 */
    const CHAR *ResourceName; /* +0x10 */
    ULONG       Action;       /* +0x18: 1=PreEnable, 2=PostDisable, 3=PostEnable, 4=PreDisable */
    ULONG       Reserved1;    /* +0x1C */
    ULONGLONG   Reserved2;    /* +0x20 */
} QC_PEP_FOOTSWITCH_NOTIFY;

/* \Callback\QcModernStandby payload (0x10 bytes, verified from qcpep8480 @ 0x1400fe694 / 0x146969168,
 * qcpmicglink8480 PmicGlinkPower_ModernStandby_Callback @ 0x14000dbc8, qcsubsys8480 @ 0x14000ce44) */
typedef struct _QC_PEP_MODERN_STANDBY_PAYLOAD {
    ULONG Version;            /* +0x00: 1 */
    ULONG State;              /* +0x04: 0 = Active/Exit, 1 = Modern Standby Engaged (0x0F initial) */
    ULONG Reserved0;          /* +0x08: 0 */
    ULONG Reserved1;          /* +0x0C: 0 */
} QC_PEP_MODERN_STANDBY_PAYLOAD;

C_ASSERT(sizeof(QC_PEP_ICB_INTERFACE_V1)        == 0x38);
C_ASSERT(sizeof(QC_PEP_ICB_INTERFACE_V2)        == 0x48);
C_ASSERT(sizeof(QC_PEP_COMP_INFO_INTERFACE_V1)  == 0x28);
C_ASSERT(sizeof(QC_PEP_COMP_INFO_INTERFACE_V2)  == 0x30);
C_ASSERT(sizeof(QC_PEP_GPU_ACD_INTERFACE)       == 0x28);
C_ASSERT(sizeof(QC_PEP_TLMM_INTERFACE)          == 0x28);
C_ASSERT(sizeof(QC_PEP_USB_PLI_INTERFACE)       == 0x40);
C_ASSERT(sizeof(QC_PEP_XHCI_SUB_DX_INTERFACE)   == 0x28);
C_ASSERT(sizeof(QC_PEP_VERSION_INTERFACE)       == 0x28);
C_ASSERT(sizeof(QC_PEP_ICB_QUERY_OUT)           == 0x18);
C_ASSERT(sizeof(QC_PEP_PSTATE_V2_OUT)           == 0x18);
C_ASSERT(sizeof(QC_PEP_FOOTSWITCH_NOTIFY)       == 0x28);
C_ASSERT(sizeof(QC_PEP_MODERN_STANDBY_PAYLOAD)  == 0x10);

/* =========================================================================
 * Global Non-Paged PPM / SCMI / cmd_db State (IRQL <= HIGH_LEVEL safe!)
 * ========================================================================= */
typedef struct DECLSPEC_CACHEALIGN _NP05J_PEP_CPU {
    ULONG         CpuIndex;
    ULONG         Domain;
    POHANDLE      KernelHandle;
    BOOLEAN       Registered;
    volatile LONG IdleExecCount;
} NP05J_PEP_CPU, *PNP05J_PEP_CPU;

typedef struct _NP05J_SCMI_DOMAIN_STATE {
    BOOLEAN          Ready;
    PVOID            SetPage;
    volatile ULONG  *SetReg;
    PVOID            GetPage;
    volatile ULONG  *GetReg;
    ULONG            MinLevel;
    ULONG            MaxLevel;
    ULONG            StateCount;                           /* Strictly descending discrete states */
    ULONG            StateFreqMhz[NP05J_MAX_OPP_LEVELS];   /* [0] = highest MHz, [N-1] = lowest MHz */
    ULONG            StateScmiLvl[NP05J_MAX_OPP_LEVELS];   /* Corresponding SCMI level index */
    ULONG            LevelToMhz[64];                       /* Fast lookup: SCMI level -> MHz */
    ULONG            MinFreqMhz;
    ULONG            NominalFreqMhz;
    ULONG            MaxFreqMhz;
    volatile LONG    OsRequestedMhz;                       /* Last uncapped OS PERF_SET frequency */
    volatile LONG    LastWrittenLevel;
    volatile LONG    DesiredLevel;                         /* Lock-free latest-wins SCMI target level */
    volatile LONG    WriteBusy;                            /* Lock-free single-writer token for SetReg */
    volatile LONG    ThermalCapPct;                        /* 0..100 from Np05jThermalPerf */
    volatile LONG    ThermalFloorPct;                      /* 0..100 from Np05jThermalPerf */
} NP05J_SCMI_DOMAIN_STATE;

static PEP_KERNEL_INFORMATION  gKernelInfo;
static NP05J_PEP_CPU           gCpus[NP05J_CPU_COUNT];
static NP05J_SCMI_DOMAIN_STATE gDom[NP05J_SCMI_DOMAINS];
static volatile LONG           gScmiPepReady = 0;

/* PoFx early registration & CPU PPM telemetry state */
static volatile LONG           gPepRegistered      = 0;
static volatile LONG           gPepRegInProgress   = 0;
static LONG                    gPoFxRegStatus      = (LONG)STATUS_PENDING;
static ULONG                   gPoFxRegSource      = 0U; /* 1=DriverEntry, 2=EvtPrepareHardware */
static ULONG                   gPpmUefiVarStatus   = (ULONG)STATUS_PENDING;
static ULONG                   gPpmUefiVarLen      = 0U;
static volatile LONG           gCpuAcceptedMask    = 0;
DECLSPEC_CACHEALIGN static volatile LONG   gPpmQueryCapCount     = 0;
DECLSPEC_CACHEALIGN static volatile LONG   gPpmPerfSetCount      = 0;
DECLSPEC_CACHEALIGN static volatile LONG   gPpmIdleExecCount     = 0;
DECLSPEC_CACHEALIGN static volatile LONG   gPpmParkSelCount      = 0;
DECLSPEC_CACHEALIGN static volatile LONG   gPpmParkMaskCount     = 0;
DECLSPEC_CACHEALIGN static volatile LONG   gPpmParkedMask        = 0;
DECLSPEC_CACHEALIGN static volatile LONG   gPpmNotifyOtherCount  = 0;
DECLSPEC_CACHEALIGN static volatile LONG64 gPpmSeenMask          = 0;
DECLSPEC_CACHEALIGN static volatile LONG64 gPpmHandledMask       = 0;
static volatile LONG           gPpmLpiStateCount   = 0;
DECLSPEC_CACHEALIGN static volatile LONG   gPpmFeedbackReadCount = 0;

/* Provisioning SoC Identifier (PEP_NOTIFY_PPM_QUERY_PROVISIONING_SOC_IDENTIFIER 0x30)
 * Cached at PASSIVE_LEVEL in EvtDeviceAdd from HKR\DcvsConfig\SocIdentifier with native fallback. */
static WCHAR  gProvisioningSocId[64]  = L"Snapdragon.Sun.8750.ZTE.NP05J";
static USHORT gProvisioningSocIdBytes = (USHORT)(29U * sizeof(WCHAR));

/* Safe-by-default Registry toggles (HKLM\...\Services\Np05jStubPep\Parameters) */
static ULONG gEnablePsciC4Retention = 1U; /* Production default 1: +Oryon.C4Ret PSCI 0x4 (auto-fallback WFI) */
static ULONG gDisablePpmForCpc      = 0U; /* Default 0: PEP PPM; 1: defer to ACPI _CPC v3 */
static ULONG gEnableDynamicDdrRpmh  = 1U; /* Production default 1: RPMh AMC dynamic LPDDR5X/SHUB (547..4761M) */
static ULONG gGpuSlumberPepMode     = 1U; /* Production default 1: safe 6-clk gate on Slumber (v6.17: never collapse gpu_cc_cx_gdsc without KGSL_SMMU save/restore!) */
static ULONG gEnableAmuFeedback     = 1U; /* Production default 1: AMU feedback (auto-gated by gAmuSafe!=0, GetReg MHz fallback) */
static ULONG gEnableGpuIcbScaling   = 1U; /* Production default 1: 2-node SH0+MC0 dynamic GPU ICB scaling (live-verified) */
static ULONG gStandbyPerfCapPct     = 20U;/* Standby Dom0 cap % (~1.3 GHz Perf max when Screen OFF) */
static ULONG gStandbyPrimeCapPct    = 0U; /* Standby Dom1 cap % (0% = MinFreq Prime when Screen OFF) */
static ULONG gStandbyDdrFloorEnable = 1U; /* Drop DDR/SHUB to 547/350 MHz immediately on Standby entry */
static ULONG gSleepTcsZeroBcm       = 0U; /* Opt-in: 0=547/350 floor, 1=zero MC0/SH0/MM0/CN0, 2=+ACV, 3=+cx.lvl+xo.lvl, 4=+mmcx/mx/mxc (Standby+DispOff ONLY) */
static ULONG gEnablePdcWakeupTime   = 0U; /* Opt-in: write apps_rsc DRV2 +0x40/+0x38 RSC_DRV_PDC_WAKEUP_TIME before SS3 */
static ULONG gEnableSmemStatsDiag   = 0U; /* Opt-in: 1=read SMEM v12 APSS/ADSP/CDSP sleep stats (APPS/Global partitions ONLY) */
static ULONG gSleepTcsCmdCount      = 0U; /* Telemetry: commands programmed into SLEEP TCS3 */
static ULONG gSleepTcsCxAddr        = 0U; /* Telemetry: resolved cmd_db ARC address for cx.lvl */
static ULONG gSleepTcsXoAddr        = 0U; /* Telemetry: resolved cmd_db ARC address for xo.lvl */
static ULONG gSleepTcsMmcxAddr      = 0U; /* Telemetry: resolved cmd_db ARC address for mmcx.lvl (Mode 2) */
static ULONG gSleepTcsMxAddr        = 0U; /* Telemetry: resolved cmd_db ARC address for mx.lvl (Mode 2) */
static ULONG gSleepTcsMxcAddr       = 0U; /* Telemetry: resolved cmd_db ARC address for mxc.lvl (Mode 2) */
static volatile LONG gDdrSleepTcsProgrammed = 0; /* 0=unprogrammed, 1=Active/ScreenOn, 2=Standby+DispOff(+mmcx/mx/mxc) */
DECLSPEC_CACHEALIGN static volatile ULONGLONG gCpuNextWakeupTicks[8] = {
    0x00FFFFFFFFFFFFFFULL, 0x00FFFFFFFFFFFFFFULL, 0x00FFFFFFFFFFFFFFULL, 0x00FFFFFFFFFFFFFFULL,
    0x00FFFFFFFFFFFFFFULL, 0x00FFFFFFFFFFFFFFULL, 0x00FFFFFFFFFFFFFFULL, 0x00FFFFFFFFFFFFFFULL
};
DECLSPEC_CACHEALIGN static volatile LONG gPdcWakeupWriteCount = 0;
static volatile LONG gPdcWakeupLastDeltaMs = 0;
static volatile LONG gPdcWakeupLastHi      = 0;
static volatile LONG gPdcWakeupLastLo      = 0;
/* v6.31: Kernel-mode 5s in-Standby AOP CX/DDR vote & apps_rsc TCS3 snapshot (immune to user-mode DAM freeze) */
static volatile LONG gSbSnapCount          = 0;
static volatile LONG gSbCompPack           = 0;
static volatile LONG gSbCxPack0            = 0;
static volatile LONG gSbCxPack1            = 0;
static volatile LONG gSbCxPack2            = 0;
static volatile LONG gSbDdrHlosRaw         = 0;
static volatile LONG gSbDdrGpuRaw          = 0;
static volatile LONG gSbDdrAudioRaw        = 0;
static volatile LONG gSbRscTcs3Ctrl        = 0;
static volatile LONG gSbRscTcs3Stat        = 0;
static volatile LONG gSbRscTcs3En          = 0;
static ULONG gAmuSafe               = 0U; /* Set 1 ONLY if UEFI proved AmuAvailable && !AmuTrapped */
static volatile LONG gSystemShutdownActive = 0; /* 1 during S5/Restart: force WFI + quiesce DDR RPMh */
static ULONG         gEnablePsciDeepIdle       = 0U; /* Opt-in: 0=C4 only, 1=CL5 0x01000054, 2=SS3 apps-pc 0x0200C354 */
static volatile LONG gPsciFeaturesProbed       = 0;
static volatile LONG gPsciDeepIdleAutoDisabled = 0;
static volatile LONG gPsciVersion              = 0;
static volatile LONG gPsciSetSuspModeRc        = 0x7FFFFFFFL;
static volatile LONG gPsciUefiOsiFlags         = 0; /* 0x87500000 | uefiFlags when Np05jPsciOsiStatus read */
static volatile LONG gPsciDeepIdleLastErr      = 0;
static volatile LONG gPsciFeatCpuSuspend       = -1;
static volatile LONG gPsciFeatSetSuspMode      = -1;
static volatile LONG gPsciFeatSysSuspend       = -1;
DECLSPEC_CACHEALIGN static volatile LONG gPsciDeepIdleSuccessCount  = 0;
DECLSPEC_CACHEALIGN static volatile LONG gPsciDeepIdleDeniedCount   = 0;
DECLSPEC_CACHEALIGN static volatile LONG gPsciDeepIdleFatalErrCount = 0;
static volatile LONG gPsciSs3AutoDisabled                           = 0;
static volatile LONG gPsciSs3LastErr                                = 0;
DECLSPEC_CACHEALIGN static volatile LONG gPsciSs3AttemptCount       = 0;
DECLSPEC_CACHEALIGN static volatile LONG gPsciSs3SuccessCount       = 0;
DECLSPEC_CACHEALIGN static volatile LONG gPsciSs3DeniedCount        = 0;
DECLSPEC_CACHEALIGN static volatile LONG gPsciSs3FatalErrCount      = 0;
DECLSPEC_CACHEALIGN static volatile LONG gPsciIdleCpuMask           = 0;
static volatile LONG gPsciC4AutoDisabled  = 0;
DECLSPEC_CACHEALIGN static volatile LONG gPsciC4SuccessCount = 0;
DECLSPEC_CACHEALIGN static volatile LONG gPsciC4FailCount    = 0;
static volatile LONG gPsciC4LastErr       = 0;
static volatile LONG gStandbyEnterCount   = 0;
static volatile LONG gStandbyExitCount    = 0;
static volatile LONG gDdrAmcCount         = 0;
static volatile LONG gDdrAmcBusyDrops     = 0;
static volatile LONG gBclActiveMask       = 0; /* bits0..2=Qcfgbcl ChA/B/C, bit3=NativeBclEvent(1/0), bits4..6=NativeBclEvent enum */
static volatile LONG gBclCriticalActive   = 0; /* Derived from gBclActiveMask != 0 */
static FAST_MUTEX    gRpmhLock;
static volatile LONG gRpmhLockInitialized = 0;
static volatile LONG gDdrRescanNeeded     = 0;
static volatile LONG gModernStandbyActive = 0;
static volatile LONG gGpuAcdCallCount     = 0;
static volatile LONG gGpuAcdLastVal       = 0;
static volatile LONG gPstateV2Count       = 0;
static PCALLBACK_OBJECT gFootswitchCbGlobal    = NULL;
static PCALLBACK_OBJECT gModernStandbyCbGlobal = NULL;
static QC_PEP_MODERN_STANDBY_PAYLOAD gModernStandbyPayload = { 1U, 0x0FU, 0U, 0U };

/* SM8750 GPU0 (Adreno 830 v2) Slumber / CX GDSC / Live GX RO Telemetry State (guarded by gGpuPowerLock) */
static KSPIN_LOCK gGpuPowerLock;
static PVOID      gGpuCcPage             = NULL; /* 0x03D99000 (RO in Mode 0, RW in Mode 1/2) */
static PVOID      gGccGpuPage            = NULL; /* 0x00171000 (RO in Mode 0, RW in Mode 1/2) */
static PVOID      gGxClkCtlRoPage        = NULL; /* 0x03D68000 (STRICTLY PAGE_READONLY | PAGE_NOCACHE) */
static BOOLEAN    gGpuCcWritable         = FALSE;
static BOOLEAN    gGpuClksGated          = FALSE;
static BOOLEAN    gGpuCxCollapsed        = FALSE;
static BOOLEAN    gGpuCxVoteGpu0         = TRUE;  /* GPU0 active vote on gpu_cc_cx_gdsc (0x03D99080) */
static ULONG      gGpuCxVoteSmmuCount    = 0U;    /* Active AeoB SMMU/MMU1 votes on gpu_cc_cx_gdsc */
static ULONG      gAeobCxGdscDeferCount  = 0U;    /* CX collapse deferrals due to shared GPU0+SMMU refcount */
static ULONG      gAeobCxGdscSmmuOnCount = 0U;
static ULONG      gAeobCxGdscSmmuOffCount = 0U;
static ULONG      gGpu0Registered        = 0U;
static ULONG      gGpuComp1FState        = 0U;
static ULONG      gGpuComp1Set0          = 0U;
static ULONG      gGpuComp1Set2          = 0U;
static ULONG      gGpuF0ToF1Count        = 0U;
static ULONG      gGpuF1ToF0Count        = 0U;
static ULONG      gGpuClkGateCount       = 0U;
static ULONG      gGpuClkUngateCount     = 0U;
static ULONG      gGpuClkPollTimeouts    = 0U;
static ULONG      gGpuCxCollapseCount    = 0U;
static ULONG      gGpuCxUncollapseCount  = 0U;
static ULONG      gGpuCxTimeouts         = 0U;
static ULONG      gGpuGfxResetCount      = 0U;
static ULONG      gGpuLastGxGdscr        = 0U;
static ULONG      gGpuGxStillOnAborts    = 0U;
static ULONG      gGpuD0HwRestoreCount   = 0U;

/* SM8750 Iris VPU35 (GPU0 Comp #2 VIDEO_POWER_STATES) VIDEO_CC @ 0x0AAF0000 State (opt-in EnableVideoCcPep=1) */
static ULONG      gEnableVideoCcPep      = 0U; /* Safe default 0: zero VIDEO_CC MMIO unless opted in for VPU35 pilot */
static ULONG      gEnableVideoDynamicClk = 1U; /* v6.12.5.0: dynamic mmcx.lvl ARC + glitch-free TAYCAN_ELU PLL0 slewing */
static ULONG      gVideoMaxPllMhz        = 1600U; /* Capped <= 1600 MHz (533 MHz core; vdd_mxc stays safe @ VDD_LOWER_D1!) */
static KSPIN_LOCK gVideoPowerLock;
static PVOID      gGccVideoPage          = NULL; /* 0x00132000 RW|NC when gEnableVideoCcPep != 0 */
static PVOID      gVideoCcPage           = NULL; /* 0x0AAF0000 (0xA000 B) RW|NC when gEnableVideoCcPep != 0 */
static PVOID      gIrisWrapperPage       = NULL; /* 0x0AAB0000 (0x1000 B) RW|NC when gEnableVideoCcPep != 0 */
static PVOID      gIrisCpuCsPage         = NULL; /* 0x0AAA0000 (0x1000 B) RW|NC when gEnableVideoCcPep != 0 */
static PVOID      gIrisAonPage           = NULL; /* 0x0AAE0000 (0x1000 B) RW|NC for AON_WRAPPER NoC LPI handshake */
static PVOID      gIrisVcodecQosPage     = NULL; /* 0x0AA13000 (0x1000 B) RW|NC for sun_reg_preset_table */
static ULONG      gVideoMmcxAddr         = 0U;
static ULONG      gVideoMmcxCurIdx       = 0U;
static ULONG      gVideoMmcxCurVlvl      = 0U;
static ULONG      gVideoMmcxVotes        = 0U;
static ULONG      gVideoPllSlewCount     = 0U;
static ULONG      gVideoAresResetCount   = 0U;
static BOOLEAN    gVideoCcInited         = FALSE;
static BOOLEAN    gVideoPoweredOn        = FALSE;
static BOOLEAN    gVideoTdrPowerOffPend  = FALSE; /* Set on setIdx=1 stVal=2; triggers BCR reset on 2->1 TDR recovery */
static BOOLEAN    gVideoSawD3            = FALSE; /* Set on GPU0 D3 (!Complete); forces live re-init check on D0 resume */
static BOOLEAN    gVideoPasShutdownActive = FALSE; /* Set on IOCTL 0x87F before PAS_SHUTDOWN(9); cleared on explicit VPU PowerUp */
static ULONG      gVideoPrePasShutdownCount = 0U;
static ULONG      gVideoPreInitCount        = 0U;
static BOOLEAN    Np05jVideoVoteMmcxLocked(_In_ USHORT MinVlvl);
static BOOLEAN    Np05jVideoEnsureAhbLocked(VOID);
static VOID       Np05jVideoLogEventLocked(_In_ ULONG Op, _In_ ULONG ArgA, _In_ ULONG ArgB);
static VOID       Np05jVideoPowerDownLocked(_In_ BOOLEAN FullPowerOff);
static VOID       Np05jVideoPowerUpLocked(VOID);
static ULONG      gVideoComp2FState      = 2U; /* Start in F2 PWR_OFF until GPU0 Comp #2 enters F0 */
static ULONG      gVideoPowerOnCount     = 0U;
static ULONG      gVideoPowerOffCount    = 0U;
static ULONG      gVideoResetCount       = 0U;
static ULONG      gVideoRateSetCount     = 0U;
static ULONG      gVideoCurrentFreqMhz   = 720U;
static ULONG      gVideoTimeouts         = 0U;
static ULONG      gVideoTimeoutMask      = 0U;
static ULONG      gVideoSnapOn[15]       = { 0U };
static ULONG      gVideoEventLog[16]     = { 0U };
static ULONG      gVideoEventIdx         = 0U;

/* GPU-3 Phase 2: Comp #2 Video AXI/LLC BW -> RPMh BCM (MC0 DDR + SH0 LLCC) arbitration state.
 * Safe SM8750P ceiling: 15 GB/s / 4761 MHz DDR / 1211 MHz SHUB; cleanly zeroed on F2/D3/PowerDown. */
#define NP05J_VIDEO_MAX_BW_BYTES      15000000000ULL /* 15 GB/s safe SM8750P cap */
#define NP05J_VIDEO_MAX_DDR_MHZ       4761U          /* SM8750P LPDDR5X-9600 top bin */
#define NP05J_VIDEO_MAX_SHUB_MHZ      1211U          /* SM8750P GEMNOC/LLCC top bin */
#define NP05J_VIDEO_BW_MAX_STATES     128U
#define NP05J_VIDEO_BW_MAX_SETS       16U
#define NP05J_VBW_KIND_NONE           0U
#define NP05J_VBW_KIND_AXI            1U /* VIDEO_AXI_PORT_BW (ma_107.bin G2MD Set 3) */
#define NP05J_VBW_KIND_LLC_AXI        2U /* VIDEO_LLC_AXI_PORT_BW (ma_107.bin G2MD Set 4) */
#define NP05J_VBW_KIND_DEC_AXI        3U /* VIDEO_DEC_AXI_PORT0_BW */
#define NP05J_VBW_KIND_ENC_AXI        4U /* VIDEO_ENC_AXI_PORT0_BW */

typedef struct _NP05J_VIDEO_BW_SET_INFO {
    ULONG     Kind;
    BOOLEAN   IsDiscrete;
    BOOLEAN   HasDiscreteBw;
    ULONG     DiscreteCount;
    ULONGLONG DiscreteBw[NP05J_VIDEO_BW_MAX_STATES];
} NP05J_VIDEO_BW_SET_INFO;

static NP05J_VIDEO_BW_SET_INFO gVideoBwSets[NP05J_VIDEO_BW_MAX_SETS];
static BOOLEAN                 gVideoBwSetsInited     = FALSE;
static ULONGLONG               gVideoAxiEbi1BwBytes   = 0ULL;
static ULONGLONG               gVideoLlcEbi1BwBytes   = 0ULL;
static ULONGLONG               gVideoLlcSh0BwBytes    = 0ULL;
static ULONGLONG               gVideoDecAxiBwBytes    = 0ULL;
static ULONGLONG               gVideoEncAxiBwBytes    = 0ULL;
static ULONG                   gVideoBwVoteCount      = 0U;
static volatile LONG           gVideoReqDdrMhz        = 0;
static volatile LONG           gVideoReqShubMhz       = 0;

/* SM8750 EVA (ACPI\QCOM0FD7 Comp #0) EVA_CC @ 0x0ABF0000 + GCC_EVA @ 0x0019F000 State */
static ULONG      gEnableEvaCcPep        = 1U;    /* Production default 1: powers on ONLY when EVA0 registers */
static ULONG      gEvaMaxPllMhz          = 1500U; /* 1500 MHz PLL0 -> 500 MHz core (safe @ vdd_mxc LOWER_D1 & mmcx NOM) */
static KSPIN_LOCK gEvaPowerLock;
static PVOID      gGccEvaPage            = NULL;  /* 0x0019F000 (0x1000 B) RW|NC */
static PVOID      gEvaCcPage             = NULL;  /* 0x0ABF0000 (0xA000 B) RW|NC */
static PVOID      gEvaWrapperPage        = NULL;  /* 0x0ABB0000 (0x1000 B) RW|NC */
static BOOLEAN    gEvaCcInited           = FALSE;
static BOOLEAN    gEvaPoweredOn          = FALSE;
static BOOLEAN    gEvaSawD3              = FALSE;
static ULONG      gEva0Registered        = 0U;
static ULONG      gEvaComp0FState        = 1U;
static ULONG      gEvaPowerOnCount       = 0U;
static ULONG      gEvaPowerOffCount      = 0U;
static ULONG      gEvaRateSetCount       = 0U;
static ULONG      gEvaCurrentFreqMhz     = 1050U;
static ULONG      gEvaTimeouts           = 0U;
static ULONG      gEvaTimeoutMask        = 0U;
static ULONG      gEvaLastSet0           = 0U;
static ULONG      gEvaLastSet1           = 0U;
static ULONG      gEvaLastSet2           = 0U;
static ULONG      gEvaMmcxCurIdx         = 0U;
static ULONG      gEvaMmcxVotes          = 0U;
static ULONG      gEvaSnapHwVersion      = 0U;
static ULONG      gEvaSnapWrpPwrStat     = 0U;
static ULONG      gEvaSnapWrpClkCfg      = 0U;

/* SM8750 DP0 / DISP_CC / QMP 3nm Combo PHY (GPU0 Comp #8 EX1_POWER_STATES) + MDSS Comp #0 Telemetry */
static ULONG      gEnableDp0CcPep          = 1U;    /* Production default 1: powers DISP_CC dptx0_* on GPU0 Comp #8 F0 */
static ULONG      gEnableDispCcPep         = 1U;    /* v6.20 default 1: GPU0 Comp #0 MM0 MNOC BW arbitration + DISP_CC RO telemetry */
static ULONG      gEnableDispMdpClkScaling = 0U;    /* v6.21 default 0: strictly gated until live RO disp_crm snapshot verified */
static ULONG      gDispMdpClkTargetMhz     = 575U;  /* v6.37 default 575: SM8750 dispcc-sun.c TAYCAN_ELU PLL0 532/575 MHz (500=legacy hidDiv=3, 0=off) */
static volatile LONG gDispMdpClkMhz        = 0;     /* Live computed DISP_CC_MDSS_MDP_CLK MHz */
static volatile LONG gDispMdpCfgRcgr       = 0;     /* Live DISP_CC_MDSS_MDP_CFG_RCGR (0x0AF08154) */
static volatile LONG gDispMdpClkSwitchCnt  = 0;     /* Total glitch-free MDP_CFG_RCGR / PLL0 switches */
#define NP05J_DISP_MAX_SETS        9U
#define NP05J_DISP_MAX_STATES      64U
#define NP05J_DP0_KIND_NONE        0U
#define NP05J_DP0_KIND_CORE_CLK    1U /* INTERNAL1_CORE_CLOCK_CONTROL (Set 3, Hz) */
#define NP05J_DP0_KIND_EBI_BW      2U /* INTERNAL1_EBI_BANDWIDTH (Set 4, B/s) */
#define NP05J_DP0_KIND_EBI_IB      3U /* INTERNAL1_EBI_INSTANT_BANDWIDTH (Set 5, B/s) */
#define NP05J_DP0_KIND_BRIGHTNESS  4U /* INTERNAL_BRIGHTNESS_POWER (Set 6, discrete) */
typedef struct _NP05J_DISP_PSTATE_SET_INFO {
    ULONG     Kind;
    BOOLEAN   IsDiscrete;
    BOOLEAN   HasDiscreteVals;
    ULONG     DiscreteCount;
    ULONGLONG DiscreteVals[NP05J_DISP_MAX_STATES];
} NP05J_DISP_PSTATE_SET_INFO;
static NP05J_DISP_PSTATE_SET_INFO gDispComp0Sets[NP05J_DISP_MAX_SETS];
static BOOLEAN           gDispComp0SetsInited = FALSE;
static volatile LONG     gDispComp0SetsRegCnt = 0;
static ULONG             gDispComp0Set8Calls  = 0U;
static ULONGLONG         gDispComp0Set8LastVal = 0ULL;
static volatile LONG     gDispReqMdpClkMhz    = 0;     /* From Comp #0 Set[3] INTERNAL1_CORE_CLOCK_CONTROL */
static volatile LONG     gDispCoreClkCalls    = 0;
static volatile LONG     gDispReqEbiAbMb      = 0;     /* From Comp #0 Set[4] INTERNAL1_EBI_BANDWIDTH */
static volatile LONG     gDispReqEbiIbMb      = 0;     /* From Comp #0 Set[5] INTERNAL1_EBI_INSTANT_BANDWIDTH */
static volatile LONG     gDispBrightnessState = 0;     /* From Comp #0 Set[6] INTERNAL_BRIGHTNESS_POWER (telemetry only) */
static volatile LONG     gDispBrightnessCalls = 0;
static volatile LONG     gDispPll0LVal        = 0;
static volatile LONG     gDispPll0AlphaVal    = 0;
static volatile LONG     gDispPllSlewOkCnt    = 0;
static volatile LONG     gDispPllLatchFailCnt = 0;
static volatile LONG     gDispMmcxVlvl        = 0;
static volatile LONG     gDispMxVlvl          = 0;

#define NP05J_UNKNOWN_PC_MAX_SLOTS 16U
typedef struct _NP05J_UNKNOWN_PC_SLOT {
    GUID  Guid;
    ULONG Count;
    ULONG LastInSize;
    ULONG LastOutSize;
    ULONG LastInWord0;
    ULONG LastInWord1;
    ULONG DevFlags; /* bit0=Gpu0, bit1=Eva0, bit2=Spi */
} NP05J_UNKNOWN_PC_SLOT;
static KSPIN_LOCK            gUnknownPcLock;
static NP05J_UNKNOWN_PC_SLOT gUnknownPcSlots[NP05J_UNKNOWN_PC_MAX_SLOTS];
static ULONG                 gUnknownPcUniqueCount = 0U;
static volatile LONG         gUnknownPcTotalCount  = 0;

static __inline ULONG Np05jComputeDispMdpMhz(_In_ ULONG LVal, _In_ ULONG AlphaVal, _In_ ULONG Denom)
{
    if (LVal == 0U || Denom == 0U) return 0U;
    ULONGLONG num = ((((ULONGLONG)(LVal & 0xFFU)) << 16) + (ULONGLONG)(AlphaVal & 0xFFFFU)) * 38400ULL;
    ULONGLONG den = (ULONGLONG)Denom * 65536000ULL;
    return (ULONG)((num + (den >> 1)) / den);
}

static VOID Np05jDispInitComp0SetDefaultsLocked(VOID)
{
    static const ULONGLONG kFallbackCoreClkHz[10] = {
        575000000ULL, 532000000ULL, 417000000ULL, 337000000ULL, 207000000ULL,
        156000000ULL, 100000000ULL,  85710000ULL,  19200000ULL,         0ULL
    };
    if (gDispComp0SetsInited) {
        return;
    }
    RtlZeroMemory(gDispComp0Sets, sizeof(gDispComp0Sets));
    gDispComp0Sets[3].Kind            = NP05J_DP0_KIND_CORE_CLK;
    gDispComp0Sets[3].IsDiscrete      = TRUE;
    gDispComp0Sets[3].HasDiscreteVals = TRUE;
    gDispComp0Sets[3].DiscreteCount   = 10U;
    for (ULONG i = 0U; i < 10U; i++) {
        gDispComp0Sets[3].DiscreteVals[i] = kFallbackCoreClkHz[i];
    }
    gDispComp0Sets[4].Kind            = NP05J_DP0_KIND_EBI_BW;
    gDispComp0Sets[4].IsDiscrete      = TRUE;
    gDispComp0Sets[5].Kind            = NP05J_DP0_KIND_EBI_IB;
    gDispComp0Sets[5].IsDiscrete      = TRUE;
    gDispComp0Sets[6].Kind            = NP05J_DP0_KIND_BRIGHTNESS;
    gDispComp0Sets[6].IsDiscrete      = TRUE;
    gDispComp0SetsInited              = TRUE;
}
static PVOID      gDispCrmPage             = NULL;  /* 0x0AF21000 (0x9000 B) RW|NC when gEnableDispMdpClkScaling!=0, else RO|NC */
static BOOLEAN    gDispCrmWritable         = FALSE;
static volatile LONG gDispCrmVoteCount     = 0;
static volatile LONG gDispCrmLastPerfOl    = -1;
static KSPIN_LOCK gDispComp0Lock;
static volatile LONG gDispComp0FState      = 0;     /* 0=F0 Active (boot default), >0=Idle/ScreenOff */
static volatile LONG gDispComp0IdleCalls   = 0;
static volatile LONG gDispComp0F1ToF0Count = 0;
static volatile LONG gDispComp0F0ToF1Count = 0;
static volatile LONG gDispComp0PerfCalls   = 0;
static volatile LONG gVpuComp2IdleCalls    = 0;
static volatile LONG gVpuComp2F1Count      = 0;
static volatile LONG gVpuComp2F2Count      = 0;
static volatile LONG gDpComp8IdleCalls     = 0;
static ULONG      gDispComp0LastSetIdx     = 0U;
static ULONGLONG  gDispComp0LastVal        = 0ULL;
static ULONGLONG  gDispComp0SetLastVal[8]  = { 0 };
static ULONG      gDispComp0SetCalls[8]    = { 0 };
static volatile LONG gDispReqBwMbPerSec    = 0;     /* Raw Display BW demand (MB/s) */
static volatile LONG gDispEffMm0MbPerSec   = 0;     /* Effective MM0 vote (MB/s, >=1500 in F0, 0 in F1/Standby) */
static volatile LONG gLastMc0Vote          = 0;
static volatile LONG gLastSh0Vote          = 0;
static volatile LONG gLastMm0Vote          = 0;
static volatile LONG gMm0AmcCount          = 0;
static volatile LONG gLastActiveUnparked   = 0;
#define NP05J_DISP_MM0_F0_FLOOR_MBPS       1500U    /* Safe Dual-DSI DSC underrun floor in Display F0 */
#define NP05J_DISP_MM0_CAP_MBPS            30000U
static KSPIN_LOCK gDpStatsLock;
static PVOID      gDispCcPage            = NULL;  /* 0x0AF00000 (0xA000 B) RW|NC when gEnableDp0CcPep!=0, else RO|NC */
static PVOID      gDp0AhbPage            = NULL;  /* 0x0AF54000 (0x1000 B) RO|NC */
static PVOID      gGccUsb3Page           = NULL;  /* 0x00139000 (0x1000 B) RW|NC when gEnableDp0CcPep!=0, else RO|NC */
static PVOID      gQmpDpComPage          = NULL;  /* 0x088E8000 (0x4000 B) RO|NC */
static PVOID      gGccUsb3PhyPage        = NULL;  /* 0x00150000 (0x1000 B) RW|NC (gcc_usb3_phy_gdsc @ +0x18) */
static PVOID      gTcsrUsb3ClkrefPage    = NULL;  /* 0x0F207000 (0x1000 B) RW|NC (tcsr_usb3_clkref_en @ +0x08) */
static BOOLEAN    gDispCcWritable        = FALSE;
static BOOLEAN    gGccUsb3Writable       = FALSE;
static BOOLEAN    gDpComp8Active         = FALSE;
static BOOLEAN    gDpSawD3               = FALSE;
static BOOLEAN    gDpComp8SeenF0         = FALSE;
static ULONG      gDpComp8FState         = 1U;
static ULONG      gDpComp8PowerOnCount   = 0U;
static ULONG      gDpComp8PowerOffCount  = 0U;
static ULONG      gDpComp8Timeouts       = 0U;
static ULONG      gDpComp8TimeoutMask    = 0U;

/* v6.12.8.0 Native PEP & Core Bridge State (Live-verified SM8750 EL1 defaults) */
static ULONG gRailArbiterDryRun     = 0U; /* Default 0: safe dtbo_35 camera-only LDO sweep (ldom1/2/4/5/6); all active rails AllowHardOff=false */
static ULONG gEnableCoordS0ix       = 1U; /* Production default 1: Platform Idle State 0 + QCOM_SOC DPM DRIPS (live-verified) */
static ULONG gEnableAossQmp         = 0U; /* Default 0: suppress AOSS QMP writes until opted in */
static ULONG gLockIntSteerNoPark      = 1U; /* Fail-closed mirror: (!gKep5AntiVgicActive) */
static ULONG gKep5CoreParkingOverride = NP05J_KEP5_OVERRIDE_AUTO; /* 0=auto, 1=force lock, 2=force unlock */
static ULONG gKep5MailboxProbed       = 0U;
static ULONG gKep5MailboxValid        = 0U;
static ULONG gKep5MailboxArmed        = 0U;
static ULONG gKep5MailboxFlags        = 0U;
static ULONG gKep5MailboxShellSz      = 0U;
static ULONG gKep5AntiVgicActive      = 0U; /* 1 only when KEP5 GIC pre-mask verified active (or override==2) */
static ULONG gKep5RegPublished        = 0U;
static ULONG gEnableCpussSleepStats   = 1U; /* Production default 1: RO rpmh-stats-v4 @ 0x0C3F0000 (hyp.img RO, zero XPU traps) */
static ULONG gEnablePepDirectPsciReset = 1U; /* Default 1: issue PSCI_SYSTEM_RESET (0x84000009) / PSCI_SYSTEM_OFF (0x84000008) + MPM_PS_HOLD fallback in PEP_NOTIFY_PPM_ENTER_SYSTEM_STATE before HalpStopOtherProcessors/Gicv3ShutdownDistributor */
#define SM8750_MPM_PS_HOLD_PA          0x0C264000ULL
static PVOID         gPsHoldPage               = NULL; /* Pre-mapped 0x0C264000 RW|NC for HIGH_LEVEL fallback if PSCI SMC returns */
#define NP05J_POWER_ACTION_CALLBACK_NAME L"\\Callback\\Np05jPowerAction"
static volatile LONG gFinalPowerActionIssued   = 0;    /* Atomic single-CPU latch preventing multi-CPU SMC race */
static volatile LONG gLastSystemShutdownAction = 0; /* POWER_ACTION recorded from IRP_MJ_POWER(SystemPowerState) */
static volatile LONG gPowerActionWdogTightened = 0; /* 1 once leaf \Callback\Np05jPowerAction tightened S5 watchdog */
static volatile LONG gLastPsciResetRet         = 0; /* Diagnostic return code if PSCI SMC returns */
static KTIMER        gShutdownWdogTimer;
static KDPC          gShutdownWdogDpc;
static PCALLBACK_OBJECT gPowerActionCbObj      = NULL;
static PVOID            gPowerActionCbReg      = NULL;
static VOID Np05jPowerActionCallback(_In_opt_ PVOID CallbackContext, _In_opt_ PVOID Argument1, _In_opt_ PVOID Argument2);

static PVOID            gCmdDbPage        = NULL; /* 0x81C60000 RO */
static PVOID            gQcomSocStatsPage = NULL; /* 0x0C3F0000 RO (rpmh-stats-v4 AOSD/CXSD/DDR, hyp.img RO, no XPU lock) */
static PVOID            gAopMsgRamPage    = NULL; /* 0x0C300000 RO (Phase 0) when gEnableAossQmp==0, RW when !=0 */
static PVOID            gIpccMprocPage    = NULL; /* 0x00406000 RW when gEnableAossQmp != 0 (SEND_ID @ +0x0C) */
static KSPIN_LOCK       gRpmhCoreLock;
static KIRQL            gRpmhCoreOldIrql  = PASSIVE_LEVEL;
static BOOLEAN          gRpmhCoreLockHeld = FALSE;
static KSPIN_LOCK       gDpmCoreLock;
static PCALLBACK_OBJECT gNp05jBclCbObj    = NULL;
static PVOID            gNp05jBclCbReg    = NULL;

static NP05J_CMD_DB_CTX        gCoreCmdDb;
static NP05J_RPMH_AGGREGATOR   gCoreRpmh;
static NP05J_RAIL_ARBITER      gCoreRailArb;
static NP05J_BOOT_RAIL_SWEEPER gCoreSweeper;
static NP05J_ACPI_PR_BRIDGE    gCorePrBridge;
static NP05J_CLOCK_GDSC_MGR    gCoreClkMgr;
static NP05J_DPM_MACHINE       gCoreDpm;
static NP05J_PPM_MANAGER       gCorePpm;
static NP05J_AEOB_TABLE        gCoreAeob;
static KSPIN_LOCK              gAeobVclkLock;
static NP05J_AEOB_GRAPH        gCoreAeobGraph;
static NP05J_AEOB_VCLK_TABLE   gCoreAeobVclk;
static UCHAR                   gAeobLoadScratch[4096];
static ULONG                   gAeobGraphSource    = 0U; /* 1=embedded SM8750 SMMC, 2=reg bin, 3=reg file */
static volatile LONG           gAeobAcpiPrepHits   = 0;
static volatile LONG           gAeobDpmRegCount    = 0;
static volatile LONG           gAeobFStateExecCount = 0;
static NP05J_AOSS_QMP_CLIENT   gCoreQmp;
static BOOLEAN                 gNativeCoreReady = FALSE;
static NP05J_HAL_OPS           gCoreHal;
#ifdef NP05J_COORD_S0IX

#if !defined(NP05J_OLED_STANDBY)
#error The v31 coordinated profile requires the OLED lifecycle callbacks
#endif
#include "CoordPep.h"
#else
#include "CoordIdle.h"

#define NP_COORD_STATS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x876, METHOD_BUFFERED, FILE_READ_ACCESS)
typedef struct {
    ULONG Version, Size, Requested, Mapped, Online, CpuMask, ClockHz, Offset;
    ULONGLONG Attempts, Empty, Rejected, Transitions, Ticks, Residency100ns;
    ULONG Vetoes, Contention, LastCount, Shutdown;
} NP_COORD_STATS_V1;
C_ASSERT(sizeof(NP_COORD_STATS_V1) == 96);
C_ASSERT(NP_COORD_STATS == 0x002261D8U);

static ULONG         gStdCoordOffset     = 0U;
static ULONG         gStdCoordClock      = 0U;
static ULONG         gStdCoordLastCount  = 0U;
static volatile LONG gStdCoordMapped     = 0;
static volatile LONG gStdCoordEpoch      = 0;
static volatile LONG gStdCoordVetoes     = 0;
static volatile LONG gStdCoordContention = 0;
static volatile LONG gStdCoordSampling   = 0;
static volatile LONG gStdCoordBusy       = 0;
static NP_CX_TOTAL   gStdCoordTotal;

static uint32_t NpStdCoordRead(void *ctx, uint32_t offset)
{
    if (ctx == NULL || (offset & 3U) != 0U || offset > SM8750_RPMH_STATS_SIZE - 4U) {
        return 0U;
    }
    return READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx + offset));
}

static BOOLEAN NpStdCoordTryLock(VOID)
{
    if (InterlockedCompareExchange(&gStdCoordBusy, 1, 0) == 0) {
        return TRUE;
    }
    InterlockedIncrement(&gStdCoordContention);
    return FALSE;
}

static VOID NpStdCoordUnlock(VOID)
{
    InterlockedExchange(&gStdCoordBusy, 0);
}

static BOOLEAN NpStdCoordReady(VOID)
{
    return (gEnableCoordS0ix != 0U) &&
           (InterlockedCompareExchange(&gCpuAcceptedMask, 0, 0) == 0xFF) &&
           (InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) == 0);
}

static VOID NpStdCoordOffline(VOID)
{
    InterlockedExchange(&gStdCoordMapped, 0);
    InterlockedIncrement(&gStdCoordEpoch);
}

static VOID NpStdCoordInit(VOID)
{
    NP_CX_SAMPLE sample;
    uint32_t offset = 0U;

    InterlockedExchange(&gStdCoordMapped, 0);
    InterlockedIncrement(&gStdCoordEpoch);
    gStdCoordClock = (ULONG)_ReadStatusReg(ARM64_CNTFRQ_EL0);
    if (gQcomSocStatsPage == NULL || gStdCoordClock != NP_XO_HZ) {
        return;
    }
    if (!NpStdCoordTryLock()) {
        return;
    }
    if (NpFindCxsd(NpStdCoordRead, gQcomSocStatsPage, &offset) &&
        NpReadCxsd(NpStdCoordRead, gQcomSocStatsPage, offset, &sample)) {
        gStdCoordOffset    = offset;
        gStdCoordLastCount = sample.Count;
        InterlockedExchange(&gStdCoordMapped, 1);
    }
    NpStdCoordUnlock();
}

typedef struct _NP_STD_COORD_WINDOW {
    LONG         Epoch;
    BOOLEAN      Owner;
    BOOLEAN      Valid;
    ULONGLONG    Start;
    NP_CX_SAMPLE Before;
} NP_STD_COORD_WINDOW;

static VOID NpStdCoordBegin(_Out_ NP_STD_COORD_WINDOW *window)
{
    RtlZeroMemory(window, sizeof(*window));
    if (!NpStdCoordReady()) {
        return;
    }
    if (InterlockedCompareExchange(&gStdCoordSampling, 1, 0) != 0) {
        InterlockedIncrement(&gStdCoordContention);
        return;
    }
    window->Owner = TRUE;
    window->Valid = FALSE;
    window->Epoch = InterlockedCompareExchange(&gStdCoordEpoch, 0, 0);
    window->Start = _ReadStatusReg(ARM64_CNTVCT_EL0);
    if (InterlockedCompareExchange(&gStdCoordMapped, 0, 0) != 0 && NpStdCoordTryLock()) {
        window->Valid = (InterlockedCompareExchange(&gStdCoordMapped, 0, 0) != 0) &&
                        (gQcomSocStatsPage != NULL) &&
                        NpReadCxsd(NpStdCoordRead, gQcomSocStatsPage, gStdCoordOffset, &window->Before);
        NpStdCoordUnlock();
    }
}

static VOID NpStdCoordEnd(_Inout_ NP_STD_COORD_WINDOW *window, _In_ BOOLEAN success)
{
    if (!window->Owner) {
        return;
    }
    if (NpStdCoordTryLock()) {
        if (InterlockedCompareExchange(&gStdCoordMapped, 0, 0) != 0 && gQcomSocStatsPage != NULL) {
            NP_CX_SAMPLE after;
            RtlZeroMemory(&after, sizeof(after));
            BOOLEAN good = success && window->Valid && NpStdCoordReady() &&
                           NpReadCxsd(NpStdCoordRead, gQcomSocStatsPage, gStdCoordOffset, &after) &&
                           (InterlockedCompareExchange(&gStdCoordEpoch, 0, 0) == window->Epoch);
            ULONGLONG now = _ReadStatusReg(ARM64_CNTVCT_EL0);
            if (good) {
                gStdCoordLastCount = after.Count;
            }
            (void)NpCreditCxsd(&gStdCoordTotal, &window->Before, &after,
                               (now >= window->Start) ? (now - window->Start) : 0ULL,
                               good && now >= window->Start);
        } else {
            gStdCoordTotal.Attempts++;
            gStdCoordTotal.Empty++;
        }
        NpStdCoordUnlock();
    }
    window->Owner = FALSE;
    InterlockedExchange(&gStdCoordSampling, 0);
}

static BOOLEAN NpStdCoordSnapshot(_Out_ NP_COORD_STATS_V1 *out)
{
    if (out == NULL || !NpStdCoordTryLock()) {
        return FALSE;
    }
    if (InterlockedCompareExchange(&gStdCoordMapped, 0, 0) != 0 && gQcomSocStatsPage != NULL) {
        NP_CX_SAMPLE cur;
        if (NpReadCxsd(NpStdCoordRead, gQcomSocStatsPage, gStdCoordOffset, &cur)) {
            gStdCoordLastCount = cur.Count;
        }
    }
    out->Version        = 1U;
    out->Size           = (ULONG)sizeof(*out);
    out->Requested      = gEnableCoordS0ix;
    out->Mapped         = (ULONG)InterlockedCompareExchange(&gStdCoordMapped, 0, 0);
    out->Online         = NpStdCoordReady() ? 1U : 0U;
    out->CpuMask        = (ULONG)InterlockedCompareExchange(&gCpuAcceptedMask, 0, 0);
    out->ClockHz        = gStdCoordClock;
    out->Offset         = gStdCoordOffset;
    out->Attempts       = gStdCoordTotal.Attempts;
    out->Empty          = gStdCoordTotal.Empty;
    out->Rejected       = gStdCoordTotal.Rejected;
    out->Transitions    = gStdCoordTotal.Transitions;
    out->Ticks          = gStdCoordTotal.Ticks;
    out->Residency100ns = NpTicks100ns(gStdCoordTotal.Ticks);
    out->Vetoes         = (ULONG)InterlockedCompareExchange(&gStdCoordVetoes, 0, 0);
    out->Contention     = (ULONG)InterlockedCompareExchange(&gStdCoordContention, 0, 0);
    out->LastCount      = gStdCoordLastCount;
    out->Shutdown       = (ULONG)InterlockedCompareExchange(&gSystemShutdownActive, 0, 0);
    NpStdCoordUnlock();
    return TRUE;
}
#endif

/* WP-1D: EL1-safe TLMM sleep GPIO park/restore (EXCLUDES TZ-reserved GPIO 43!)
 * Only whitelisted pins {51, 108, 171, 177, 178, 182} may be programmed. */
#define SM8750_TLMM_GPIO_BASE          0x0F100000ULL
#define SM8750_TLMM_PIN_SIZE           0x1000U
#define TLMM_GPIO_CTL_OFF              0x00U
#define TLMM_GPIO_IN_OUT_OFF           0x04U
#define NP05J_SLEEP_GPIO_COUNT         6U

typedef struct _NP05J_SLEEP_GPIO_PIN {
    ULONG   Pin;
    ULONG   SleepCtl;
    ULONG   SleepOut;
    BOOLEAN DriveOut;
    PVOID   BaseVa;
    ULONG   SavedCtl;
    ULONG   SavedOut;
    BOOLEAN SavedValid;
} NP05J_SLEEP_GPIO_PIN;

static KSPIN_LOCK           gSleepGpioLock;
static ULONG                gEnableSleepGpioPark = 1U;
static BOOLEAN              gSleepGpiosMapped    = FALSE;
static BOOLEAN              gSleepGpiosParked    = FALSE;
static NP05J_SLEEP_GPIO_PIN gSleepPins[NP05J_SLEEP_GPIO_COUNT] = {
    /* Pin  SleepCtl   SleepOut DriveOut (DTBO[35] / SoC DTS sleep configs) */
    {  51U, 0x0283U,   2U,      TRUE,  NULL, 0U, 0U, FALSE }, /* Touch SPI4 CS: gpio, 6mA, PU, OE=1, HIGH */
    { 108U, 0x0001U,   0U,      FALSE, NULL, 0U, 0U, FALSE }, /* fmtag@57 IRQ:  gpio, 2mA, PD, IN */
    { 171U, 0x0003U,   0U,      FALSE, NULL, 0U, 0U, FALSE }, /* Haptics L IRQ: gpio, 2mA, PU, IN */
    { 177U, 0x0003U,   0U,      FALSE, NULL, 0U, 0U, FALSE }, /* Haptics R IRQ: gpio, 2mA, PU, IN */
    { 178U, 0x0201U,   0U,      TRUE,  NULL, 0U, 0U, FALSE }, /* Haptics R RST: gpio, 2mA, PD, OE=1, LOW */
    { 182U, 0x0201U,   0U,      TRUE,  NULL, 0U, 0U, FALSE }, /* Haptics L RST: gpio, 2mA, PD, OE=1, LOW */
};

/* \_SB.UAR1 (BT HSUART14) handle & GCC_QUPV3_WRAP2_S6 RCG @ 0x0011E77C */
static ULONG         gUar1HandleTag    = 0x55415231U;
static PVOID         gUar1RcgPage      = NULL;
static volatile ULONG *gUar1RcgRegs    = NULL;
static volatile LONG gUar1RegCount     = 0;
static volatile LONG gUar1PwrCtrlCount = 0;
static volatile LONG gUar1LastReq      = 0;
static volatile LONG gUar1LastIdx      = -1;
static volatile LONG gUar1LastCmd      = 0;
static volatile LONG gUar1LastCfg      = 0;
static volatile LONG gUar1LastM        = 0;
static volatile LONG gUar1LastN        = 0;
static volatile LONG gUar1LastD        = 0;
static volatile LONG gUar1LastDfsr     = 0;
static volatile LONG gUar1Timeouts     = 0;
static WDFWORKITEM   gUar1TelemWork    = NULL;
static volatile LONG gUar1TelemQueued  = 0;

/* Non-paged P-state stub slots for GPU0 (Adreno 830 / MDSS Display), DSP subsystems
 * (ADSS/CDSS/SOCS/SPSS) & Audio PDOs (qcadcm8480/QCASCD8480/qcaucd8480) */
#define NP05J_MAX_PERF_STUB_DEVS   48U
#define NP05J_MAX_PERF_STUB_COMPS  32U
#define NP05J_MAX_PERF_STUB_SETS   16U

typedef struct _NP05J_PEP_PERF_DEV {
    volatile LONG InUse;
    BOOLEAN       IsGpu0;
    BOOLEAN       IsSpi;
    BOOLEAN       IsEva0;
    BOOLEAN       IsSmmu;
    ULONG         AeobCompCount;
    ULONG         AeobCompFState[NP05J_AEOB_MAX_COMPONENTS];
    CHAR          AeobDevicePath[NP05J_AEOB_DEV_PATH_CAP];
    ULONGLONG     CurrentState[NP05J_MAX_PERF_STUB_COMPS][NP05J_MAX_PERF_STUB_SETS];
} NP05J_PEP_PERF_DEV, *PNP05J_PEP_PERF_DEV;

static NP05J_PEP_PERF_DEV gPerfStubDevs[NP05J_MAX_PERF_STUB_DEVS];

/* SM8750 QUPv3 SE discrete SPI frequencies (Hz) for qcspi8480.sys (PEP-supplied P-states) */
static const ULONGLONG gSpiFreqTableHz[] = {
    7372800ULL, 14745600ULL, 19200000ULL, 25000000ULL,
    32000000ULL, 48000000ULL, 50000000ULL, 75000000ULL, 100000000ULL
};
#define NP05J_SPI_FREQ_COUNT ((ULONG)(sizeof(gSpiFreqTableHz) / sizeof(gSpiFreqTableHz[0])))

/* Cached authentic SM8750 cmd_db BCM addresses & full 8B aux metadata (unit_size, width, vcd) */
static ULONG  gBcmAddrDdr     = 0;
static ULONG  gBcmAddrCnoc    = 0;
static ULONG  gBcmAddrMc0     = 0;
static ULONG  gBcmUnitMc0     = 1000U;
static USHORT gBcmWidthMc0    = 4U;
static UCHAR  gBcmVcdMc0      = 0U;
static ULONG  gBcmAddrSh0     = 0;
static ULONG  gBcmUnitSh0     = 1000U;
static USHORT gBcmWidthSh0    = 16U;
static UCHAR  gBcmVcdSh0      = 1U;
static ULONG  gBcmUnitCn0     = 1000U;
static USHORT gBcmWidthCn0    = 4U;
static UCHAR  gBcmVcdCn0      = 2U;
static ULONG  gBcmAddrMm0     = 0;
static ULONG  gBcmUnitMm0     = 1000U;
static USHORT gBcmWidthMm0    = 16U;
static UCHAR  gBcmVcdMm0      = 0U;
static ULONG  gBcmAddrMm1     = 0;
static ULONG  gBcmUnitMm1     = 1000U;
static USHORT gBcmWidthMm1    = 16U;
static UCHAR  gBcmVcdMm1      = 0U;
static ULONG  gBcmAddrAcv     = 0;
static ULONG  gBcmUnitAcv     = 1000U;
static USHORT gBcmWidthAcv    = 4U;
static UCHAR  gBcmVcdAcv      = 0U;
static ULONG  gVrmAddrMmcx    = 0;

/* Opt-in Phase 7C apps_rsc DRV 2 dynamic DDR/LLCC scaling state */
static PVOID         gRpmhDrv2Base  = NULL;
static PVOID         gSmemVaGlobal  = NULL;

static
uint32_t
Np05jSmemRead32(
    void    *Ctx,
    uint32_t ByteOffset
    )
{
    if (Ctx == NULL || ByteOffset + 4U > SM8750_SMEM_SIZE) {
        return 0U;
    }
    return READ_REGISTER_ULONG((PULONG)((PUCHAR)Ctx + ByteOffset));
}
static KDPC          gDdrDpc;
static KTIMER        gDdrDebounceTimer;
static WDFWORKITEM   gDdrWorkItem   = NULL;
static volatile LONG     gDdrWorkQueued      = 0;
static volatile LONG     gLastDdrMhz         = 0;
static volatile LONG     gLastShubMhz        = 0;
static volatile LONGLONG gLastDdrTime100ns   = 0;
static volatile LONG     gDdrTimerIsSlowDown = 0;

static
VOID
Np05jCancelDdrDpcAndTimer(
    VOID
    )
{
    BOOLEAN removed = FALSE;
    InterlockedExchange(&gDdrTimerIsSlowDown, 0);
    if (KeGetCurrentIrql() <= DISPATCH_LEVEL) {
        if (KeCancelTimer(&gDdrDebounceTimer)) {
            removed = TRUE;
        }
        if (KeRemoveQueueDpc(&gDdrDpc)) {
            removed = TRUE;
        }
    }
    if (removed) {
        InterlockedExchange(&gDdrWorkQueued, 0);
    }
}

/* PLD_PEP (0x819F6000, 24 KiB) power-limit shared memory state (<= DISPATCH_LEVEL only) */
static KSPIN_LOCK                  gPldPepLock;
static volatile NP05J_PLD_PEP_SHM *gPldPepVa        = NULL;
static ULONG                       gPldPepSeq       = 0U;
static volatile LONG               gPerfProfile     = NP05J_PWR_PROF_BALANCED; /* Default: Balanced */
static volatile LONG               gMaxDieTempDeciC = 0;

/* Native SM8750 ("sun") Power Profile Authority state (v6.12.23.0) */
static KSPIN_LOCK                  gPowerProfileLock;
static PCALLBACK_OBJECT            gPowerProfileCbGlobal      = NULL;
static volatile LONG               gPowerActiveSource         = NP05J_PWR_SRC_WINSLIDER;
static volatile LONG               gWinEffectiveMode          = NP05J_WIN_EPM_BALANCED;
static volatile LONG               gIsDcPower                 = 0;
static volatile LONG               gPowerSavingStatus         = 0;
static volatile LONG               gEnergySaverStatus         = 0;
static volatile LONG               gManualLockActive          = 0;
static volatile LONG               gManualProfile             = NP05J_PWR_PROF_BALANCED;
static volatile LONG               gGameSwitchActive          = 0;
static volatile LONG               gGameSwitchProfile         = NP05J_PWR_PROF_DIABLO;
static volatile LONG               gWinEpmRegistered          = 0;
static volatile LONG               gPowerProfileSeq           = 0;
static volatile LONG               gPowerProfileCbNotifyCount = 0;
static volatile LONG               gWinEpmCbCount             = 0;
static volatile LONG               gProfDomCapPct[NP05J_SCMI_DOMAINS]   = { 100, 100 };
static volatile LONG               gProfDomFloorPct[NP05J_SCMI_DOMAINS] = { 0, 0 };
static volatile LONG               gProfDomMaxMhz[NP05J_SCMI_DOMAINS]   = { 3532, 4320 };
static volatile LONG               gProfMc0MinMhz             = NP05J_MC0_MIN_MHZ;
static volatile LONG               gProfMc0MaxMhz             = NP05J_MC0_MAX_MHZ;
static volatile LONG               gProfSh0MinMhz             = NP05J_SH0_MIN_MHZ;
static volatile LONG               gProfSh0MaxMhz             = NP05J_SH0_MAX_MHZ;
static volatile LONG               gProfGpuFreqMin            = 0;
static volatile LONG               gProfGpuFreqMax            = (LONG)NP05J_GPU_FREQ_MAX_VALID_PSTATE;
static volatile LONG               gProfGpuBwMin              = 0;
static volatile LONG               gProfGpuBwMax              = (LONG)NP05J_GPU_BW_MAX_VALID_PSTATE;
static NP05J_POWER_PROFILE_MSG     gLastPowerProfileMsg       = { 0 };
static BOOLEAN                     gHasLastPowerProfileMsg    = FALSE;

/* =========================================================================
 * SM8750 cmd_db (0x81C60000) Read-Only BCM Address + Aux UnitSize Lookup
 * ========================================================================= */
static
ULONG
LookupCmdDbBcmEntry(
    _In_      const UCHAR *Base,
    _In_      ULONG        Size,
    _In_      const CHAR  *Name,
    _Out_opt_ PULONG       OutUnitSize,
    _Out_opt_ PUSHORT      OutWidth,
    _Out_opt_ PUCHAR       OutVcd
    )
{
    const CMD_DB_HEADER *hdr;
    CHAR key[8];
    ULONG i, j;

    if (OutUnitSize != NULL) *OutUnitSize = 1000U;
    if (OutWidth    != NULL) *OutWidth    = 4U;
    if (OutVcd      != NULL) *OutVcd      = 0U;
    if (Base == NULL || Size < sizeof(CMD_DB_HEADER) || Name == NULL) {
        return 0;
    }

    hdr = (const CMD_DB_HEADER *)Base;
    if (hdr->Version != 1U || hdr->Magic != CMD_DB_MAGIC_LE) {
        return 0;
    }

    RtlZeroMemory(key, sizeof(key));
    for (i = 0; i < 8 && Name[i] != '\0'; i++) {
        key[i] = Name[i];
    }

    for (i = 0; i < 8; i++) {
        if (hdr->Header[i].SlvId != CMD_DB_SLV_ID_BCM || hdr->Header[i].Cnt == 0) {
            continue;
        }
        ULONG tableOff = (ULONG)sizeof(CMD_DB_HEADER) + (ULONG)hdr->Header[i].HeaderOffset;
        ULONG dataBase = (ULONG)sizeof(CMD_DB_HEADER) + (ULONG)hdr->Header[i].DataOffset;
        ULONG cnt = (ULONG)hdr->Header[i].Cnt;
        if (tableOff >= Size || cnt > (Size - tableOff) / sizeof(CMD_DB_ENTRY_HEADER)) {
            continue;
        }
        const CMD_DB_ENTRY_HEADER *entries = (const CMD_DB_ENTRY_HEADER *)(Base + tableOff);
        for (j = 0; j < cnt; j++) {
            BOOLEAN match = TRUE;
            for (ULONG k = 0; k < 8; k++) {
                if (entries[j].Id[k] != key[k]) {
                    match = FALSE;
                    break;
                }
            }
            if (match && entries[j].Addr != 0) {
                ULONG auxOff = dataBase + (ULONG)entries[j].Offset;
                /* Exact qcpep8480 FUN_14025fb90 cmd_db aux layout:
                 *   aux[0..3] = uint32 unit_size
                 *   aux[4..5] = uint16 bcm_width
                 *   aux[6]    = uint8  vcd */
                if (OutUnitSize != NULL && entries[j].Len >= 4U && auxOff + 4U <= Size) {
                    ULONG unit = *(const ULONG *)(Base + auxOff);
                    if (unit > 0U && unit < 0x10000000U) {
                        *OutUnitSize = unit;
                    }
                }
                if (OutWidth != NULL && entries[j].Len >= 6U && auxOff + 6U <= Size) {
                    USHORT width = *(const USHORT *)(Base + auxOff + 4U);
                    if (width > 0U && width <= 64U) {
                        *OutWidth = width;
                    }
                }
                if (OutVcd != NULL && entries[j].Len >= 7U && auxOff + 7U <= Size) {
                    *OutVcd = *(const UCHAR *)(Base + auxOff + 6U);
                }
                return entries[j].Addr;
            }
        }
    }
    return 0;
}

static
VOID
InitCmdDbBcmAddresses(
    VOID
    )
{
    PHYSICAL_ADDRESS pa;
    PUCHAR base;
    static const CHAR *kDdrCandidates[4]  = { "SH0", "MC0", "SH5", "MC4" };
    static const CHAR *kCnocCandidates[3] = { "CN0", "SH0", "MC0" };
    ULONG i;

    if (gBcmAddrDdr != 0U) {
        return;
    }

    pa.QuadPart = (LONGLONG)SM8750_CMDDB_PHYS_BASE;
    base = (PUCHAR)MmMapIoSpaceEx(pa, SM8750_CMDDB_SIZE, PAGE_READONLY | PAGE_NOCACHE);
    if (base == NULL) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[Np05jStubPep] MmMapIoSpaceEx(cmd_db 0x%llx) failed\n", SM8750_CMDDB_PHYS_BASE));
        return;
    }

    gBcmAddrMc0 = LookupCmdDbBcmEntry(base, SM8750_CMDDB_SIZE, "MC0", &gBcmUnitMc0, &gBcmWidthMc0, &gBcmVcdMc0);
    gBcmAddrSh0 = LookupCmdDbBcmEntry(base, SM8750_CMDDB_SIZE, "SH0", &gBcmUnitSh0, &gBcmWidthSh0, &gBcmVcdSh0);
    gBcmAddrMm0 = LookupCmdDbBcmEntry(base, SM8750_CMDDB_SIZE, "MM0", &gBcmUnitMm0, &gBcmWidthMm0, &gBcmVcdMm0);
    gBcmAddrMm1 = LookupCmdDbBcmEntry(base, SM8750_CMDDB_SIZE, "MM1", &gBcmUnitMm1, &gBcmWidthMm1, &gBcmVcdMm1);
    gBcmAddrAcv = LookupCmdDbBcmEntry(base, SM8750_CMDDB_SIZE, "ACV", &gBcmUnitAcv, &gBcmWidthAcv, &gBcmVcdAcv);
    if (gBcmAddrMm0 != 0U || gBcmAddrMm1 != 0U || gBcmAddrAcv != 0U) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[qcpep8750] cmd_db MNOC/ACV: MM0=0x%08lx(u=%lu w=%u vcd=%u) MM1=0x%08lx(u=%lu w=%u) ACV=0x%08lx(u=%lu w=%u)\n",
            gBcmAddrMm0, gBcmUnitMm0, gBcmWidthMm0, gBcmVcdMm0,
            gBcmAddrMm1, gBcmUnitMm1, gBcmWidthMm1,
            gBcmAddrAcv, gBcmUnitAcv, gBcmWidthAcv));
    }

    for (i = 0; i < 4; i++) {
        ULONG addr = LookupCmdDbBcmEntry(base, SM8750_CMDDB_SIZE, kDdrCandidates[i], NULL, NULL, NULL);
        if (addr != 0) {
            gBcmAddrDdr = addr;
            KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                "[Np05jStubPep] cmd_db DDR BCM '%s' -> 0x%08lx (MC0: u=%lu w=%u vcd=%u | SH0: u=%lu w=%u vcd=%u)\n",
                kDdrCandidates[i], addr,
                gBcmUnitMc0, gBcmWidthMc0, gBcmVcdMc0,
                gBcmUnitSh0, gBcmWidthSh0, gBcmVcdSh0));
            break;
        }
    }

    for (i = 0; i < 3; i++) {
        ULONG addr = LookupCmdDbBcmEntry(base, SM8750_CMDDB_SIZE, kCnocCandidates[i], &gBcmUnitCn0, &gBcmWidthCn0, &gBcmVcdCn0);
        if (addr != 0) {
            gBcmAddrCnoc = addr;
            KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                "[Np05jStubPep] cmd_db CNOC BCM '%s' -> 0x%08lx (u=%lu w=%u vcd=%u)\n",
                kCnocCandidates[i], addr, gBcmUnitCn0, gBcmWidthCn0, gBcmVcdCn0));
            break;
        }
    }

    if (gBcmAddrCnoc == 0) {
        gBcmAddrCnoc = gBcmAddrDdr;
    }

    MmUnmapIoSpace(base, SM8750_CMDDB_SIZE);
}

static
BOOLEAN
AsciiContainsInsensitive(
    _In_opt_ const CHAR *Haystack,
    _In_     const CHAR *Needle
    )
{
    if (Haystack == NULL || Needle == NULL || Needle[0] == '\0') {
        return FALSE;
    }
    for (ULONG i = 0; Haystack[i] != '\0' && i < 128U; i++) {
        ULONG j = 0;
        while (Needle[j] != '\0') {
            CHAR c1 = Haystack[i + j];
            CHAR c2 = Needle[j];
            if (c1 == '\0') {
                return FALSE;
            }
            if (c1 >= 'a' && c1 <= 'z') c1 = (CHAR)(c1 - 'a' + 'A');
            if (c2 >= 'a' && c2 <= 'z') c2 = (CHAR)(c2 - 'a' + 'A');
            if (c1 != c2) {
                break;
            }
            j++;
        }
        if (Needle[j] == '\0') {
            return TRUE;
        }
    }
    return FALSE;
}

/* =========================================================================
 * Authentic qcpep8480.sys ICB BCM VCD Vote Encoder
 * Verified bit-for-bit against FUN_14025ed90 + FUN_140260508 + FUN_14025f8a8:
 *   ib_scaled = ceil(Ib * bcm_width / node_width)
 *   ab_scaled = ceil(Ab * bcm_width / (node_width * node_ports))
 *   y = (ib_scaled == 0) ? 0 : (ib_scaled < unit) ? 1 : min(0x3FFF, ib_scaled / unit)
 *   x = (ab_scaled == 0) ? 0 : min(0x3FFF, (ab_scaled + unit - 1) / unit)
 *   vote = (raw != 0) ? (raw | BCM_VOTE_VALID_BIT) : 0
 *   if (isCommit): vote |= BCM_VCD_COMMIT_BIT; flags = 1;
 * ========================================================================= */
static
VOID
Np05jEncodeBcmVote(
    _In_  ULONGLONG IbBytesPerSec,
    _In_  ULONGLONG AbBytesPerSec,
    _In_  ULONG     UnitSize,
    _In_  ULONG     BcmWidth,
    _In_  ULONG     NodeWidth,
    _In_  ULONG     NodePorts,
    _In_  BOOLEAN   IsCommit,
    _Out_ PULONG    OutVoteVal,
    _Out_ PULONG    OutFlags
    )
{
    ULONGLONG unit  = (UnitSize  > 0U) ? (ULONGLONG)UnitSize  : 1000ULL;
    ULONGLONG bw    = (BcmWidth  > 0U) ? (ULONGLONG)BcmWidth  : 4ULL;
    ULONGLONG nw    = (NodeWidth > 0U) ? (ULONGLONG)NodeWidth : bw;
    ULONGLONG nwp   = nw * ((NodePorts > 0U) ? (ULONGLONG)NodePorts : 1ULL);
    ULONGLONG ibS   = (IbBytesPerSec == 0ULL) ? 0ULL : ((IbBytesPerSec * bw + nw  - 1ULL) / nw);
    ULONGLONG abS   = (AbBytesPerSec == 0ULL) ? 0ULL : ((AbBytesPerSec * bw + nwp - 1ULL) / nwp);
    ULONGLONG y64   = (ibS == 0ULL) ? 0ULL : ((ibS < unit) ? 1ULL : (ibS / unit));
    ULONGLONG x64   = (abS == 0ULL) ? 0ULL : ((abS + unit - 1ULL) / unit);
    ULONG y         = (y64 > 0x3FFFULL) ? 0x3FFFU : (ULONG)y64;
    ULONG x         = (x64 > 0x3FFFULL) ? 0x3FFFU : (ULONG)x64;
    ULONG raw       = ((x & 0x3FFFU) << 14) | (y & 0x3FFFU);
    ULONG vote      = (raw != 0U) ? (raw | BCM_VOTE_VALID_BIT) : 0U;

    if (IsCommit) {
        vote |= BCM_VCD_COMMIT_BIT;
        *OutFlags = 1U;
    } else {
        *OutFlags = 0U;
    }
    *OutVoteVal = vote;
}

static
BOOLEAN
Np05jIsEbi1Route(
    _In_opt_ const CHAR *SlaveName
    )
{
    return AsciiContainsInsensitive(SlaveName, "EBI1") ||
           AsciiContainsInsensitive(SlaveName, "LLCC");
}

/* =========================================================================
 * Qualcomm PEP QueryInterface Handlers
 * ========================================================================= */
static
NTSTATUS
Np05jPepIcbGetVoteTable(
    _In_    PQC_PEP_ICB_QUERY_IN  QueryIn,
    _Inout_ PQC_PEP_ICB_QUERY_OUT QueryOut
    )
{
    ULONG count;
    ULONG numNodes;
    ULONG totalRecords;
    ULONG outIdx = 0U;
    BOOLEAN isCfg;
    BOOLEAN isEbi1;

    if (QueryIn == NULL || QueryOut == NULL || QueryOut->Records == NULL ||
        QueryIn->NumRequests == 0 || QueryOut->MaxEntriesOrBytes == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    /* qcdxkm8480 FUN_1405bce98 masks MC0's low-BW (<10.944 GB/s) VoteVal with & 0xFFFFFFF0 when
     * GPU_DDR_PERF_MODE succeeds; returning STATUS_NOT_SUPPORTED cleanly clears bit 37 and keeps
     * EBI1 SH0+MC0 DDR votes intact. */
    if (AsciiContainsInsensitive(QueryIn->SlaveName, "PERF")) {
        return STATUS_NOT_SUPPORTED;
    }

    count = QueryIn->NumRequests;
    if (count > 256U) {
        return STATUS_INVALID_PARAMETER;
    }

    isCfg  = AsciiContainsInsensitive(QueryIn->SlaveName, "CFG");
    isEbi1 = (!isCfg) && Np05jIsEbi1Route(QueryIn->SlaveName);

    /* Safe default (gEnableGpuIcbScaling == 0): exact v4.10.0.0 silicon-proven GPU ICB ABI
     * (1-node SH0/CN0, VoteVal=0x40000000, Flags=0 -> never stalls WinGMU_5 H2F_MSG_BW_TABLE!). */
    if (gEnableGpuIcbScaling == 0U) {
        ULONG bcmAddr = isCfg ? gBcmAddrCnoc : gBcmAddrDdr;
        if (QueryOut->MaxEntriesOrBytes < count) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        RtlZeroMemory(QueryOut->Records, (SIZE_T)count * sizeof(QC_PEP_ICB_VOTE_RECORD));
        for (ULONG i = 0U; i < count; ++i) {
            QueryOut->Records[i].BcmAddr = bcmAddr;
            QueryOut->Records[i].VoteVal = (bcmAddr != 0U) ? BCM_VCD_COMMIT_BIT : 0U;
            QueryOut->Records[i].Flags   = 0U;
        }
        QueryOut->OutCount = count;
        QueryOut->NumNodes = 1U;
        return STATUS_SUCCESS;
    }

    /* Opt-in (EnableGpuIcbScaling=1): SM8750 2-node SH0+MC0 dynamic BCM VCD vote table */
    numNodes = (isEbi1 && gBcmAddrSh0 != 0U && gBcmAddrMc0 != 0U) ? 2U : 1U;
    if (QueryOut->MaxEntriesOrBytes < (count * numNodes)) {
        if (numNodes == 2U && QueryOut->MaxEntriesOrBytes >= count) {
            numNodes = 1U;
        } else {
            return STATUS_BUFFER_TOO_SMALL;
        }
    }

    totalRecords = count * numNodes;
    RtlZeroMemory(QueryOut->Records, (SIZE_T)totalRecords * sizeof(QC_PEP_ICB_VOTE_RECORD));

    for (ULONG i = 0U; i < count; ++i) {
        ULONGLONG ib = (QueryIn->Requests != NULL) ? QueryIn->Requests[i].Ib : 0ULL;
        ULONGLONG ab = (QueryIn->Requests != NULL) ? QueryIn->Requests[i].Ab : 0ULL;

        if (isCfg) {
            ULONG addr = gBcmAddrCnoc;
            ULONG vote = 0U, flags = 0U;
            if (addr != 0U) {
                Np05jEncodeBcmVote(ib, ab, gBcmUnitCn0, gBcmWidthCn0, gBcmWidthCn0, 1U, TRUE, &vote, &flags);
            }
            QueryOut->Records[outIdx].BcmAddr = addr;
            QueryOut->Records[outIdx].VoteVal = vote;
            QueryOut->Records[outIdx].Flags   = flags;
            outIdx++;
        } else if (numNodes == 2U) {
            BOOLEAN shCommit = (gBcmVcdSh0 != gBcmVcdMc0) ? TRUE : FALSE;
            ULONG vote = 0U, flags = 0U;

            /* Node 0: SH0 (GEMNOC / LLCC / SHUB) */
            Np05jEncodeBcmVote(ib, ab, gBcmUnitSh0, gBcmWidthSh0, 16U, 2U, shCommit, &vote, &flags);
            QueryOut->Records[outIdx].BcmAddr = gBcmAddrSh0;
            QueryOut->Records[outIdx].VoteVal = vote;
            QueryOut->Records[outIdx].Flags   = flags;
            outIdx++;

            /* Node 1: MC0 (LPDDR5X memory controller; ma_107.bin GRAPHICS_BW_CONTROL passes 1-ch IB
             * up to 19,046,400,000 B/s = 4761.6 MHz * 4 B, so NodeWidth=4U matches MC0 width 1:1
             * while NodePorts=4U gives nwp=16U for 4-channel aggregate AB!) */
            Np05jEncodeBcmVote(ib, ab, gBcmUnitMc0, gBcmWidthMc0, 4U, 4U, TRUE, &vote, &flags);
            QueryOut->Records[outIdx].BcmAddr = gBcmAddrMc0;
            QueryOut->Records[outIdx].VoteVal = vote;
            QueryOut->Records[outIdx].Flags   = flags;
            outIdx++;
        } else {
            /* Single-node DDR / GPU_DDR_PERF_MODE (MC0 preferred to match EBI1 Node 1; keep 16U on SH0 fallback) */
            ULONG addr      = (gBcmAddrMc0 != 0U) ? gBcmAddrMc0  : gBcmAddrDdr;
            ULONG unit      = (gBcmAddrMc0 != 0U) ? gBcmUnitMc0  : gBcmUnitSh0;
            ULONG width     = (gBcmAddrMc0 != 0U) ? gBcmWidthMc0 : gBcmWidthSh0;
            ULONG nodeWidth = (gBcmAddrMc0 != 0U) ? 4U           : 16U;
            ULONG nodePorts = (gBcmAddrMc0 != 0U) ? 4U           : 2U;
            ULONG vote      = 0U, flags = 0U;
            if (addr != 0U) {
                Np05jEncodeBcmVote(ib, ab, unit, width, nodeWidth, nodePorts, TRUE, &vote, &flags);
            }
            QueryOut->Records[outIdx].BcmAddr = addr;
            QueryOut->Records[outIdx].VoteVal = vote;
            QueryOut->Records[outIdx].Flags   = flags;
            outIdx++;
        }
    }

    QueryOut->OutCount = outIdx;
    QueryOut->NumNodes = numNodes;
    return STATUS_SUCCESS;
}

static
NTSTATUS
Np05jPepIcbGetNumNodes(
    _In_  const CHAR *MasterName,
    _In_  const CHAR *SlaveName,
    _Out_ PULONG      OutNumNodes
    )
{
    if (MasterName == NULL || SlaveName == NULL || OutNumNodes == NULL) {
        return STATUS_UNSUCCESSFUL;
    }
    if (AsciiContainsInsensitive(SlaveName, "PERF")) {
        *OutNumNodes = 0U;
        return STATUS_NOT_SUPPORTED;
    }
    if (gEnableGpuIcbScaling != 0U &&
        !AsciiContainsInsensitive(SlaveName, "CFG") &&
        Np05jIsEbi1Route(SlaveName) &&
        gBcmAddrSh0 != 0U && gBcmAddrMc0 != 0U) {
        *OutNumNodes = 2U; /* SH0 + MC0 (<= 8 bound in qcdxkm8480) */
    } else {
        *OutNumNodes = 1U;
    }
    return STATUS_SUCCESS;
}

static
NTSTATUS
Np05jPepIcbSetMode(
    _In_ UCHAR Mode
    )
{
    UNREFERENCED_PARAMETER(Mode);
    return STATUS_SUCCESS;
}

static
NTSTATUS
Np05jPepIcbGetEndpointInfo(
    _In_            const CHAR *EndpointName,
    _Out_writes_(5) PULONG      OutInfo5
    )
{
    if (EndpointName == NULL || OutInfo5 == NULL) {
        return STATUS_UNSUCCESSFUL;
    }
    if (gEnableGpuIcbScaling == 0U) {
        RtlZeroMemory(OutInfo5, 5U * sizeof(ULONG));
        return STATUS_SUCCESS;
    }
    /* Authentic SM8750 ICB endpoint geometry (qcpep8480 FUN_14025b8e8 cases 7/8):
     *   [0]=IcbId, [1]=NumPorts, [2]=BusWidthBytes, [3]=BcmUnitSize, [4]=MaxClkKhz */
    if (AsciiContainsInsensitive(EndpointName, "EBI1") || AsciiContainsInsensitive(EndpointName, "DDR")) {
        OutInfo5[0] = 0x200U;
        OutInfo5[1] = 4U;
        OutInfo5[2] = 16U;
        OutInfo5[3] = gBcmUnitMc0 ? gBcmUnitMc0 : 1000U;
        OutInfo5[4] = 4761000U; /* SM8750 LPDDR5X-9600 top bin */
    } else if (AsciiContainsInsensitive(EndpointName, "CFG") || AsciiContainsInsensitive(EndpointName, "CNOC")) {
        OutInfo5[0] = 0x201U;
        OutInfo5[1] = 1U;
        OutInfo5[2] = 8U;
        OutInfo5[3] = gBcmUnitCn0 ? gBcmUnitCn0 : 1000U;
        OutInfo5[4] = 200000U;
    } else if (AsciiContainsInsensitive(EndpointName, "GFX3D") || AsciiContainsInsensitive(EndpointName, "LLCC")) {
        OutInfo5[0] = 0x100U;
        OutInfo5[1] = 2U;
        OutInfo5[2] = 16U;
        OutInfo5[3] = gBcmUnitSh0 ? gBcmUnitSh0 : 1000U;
        OutInfo5[4] = 1211000U; /* SM8750 LLCC/SHUB top bin */
    } else {
        OutInfo5[0] = 1U;
        OutInfo5[1] = 1U;
        OutInfo5[2] = 8U;
        OutInfo5[3] = 1000U;
        OutInfo5[4] = 1000000U;
    }
    return STATUS_SUCCESS;
}

static
NTSTATUS
Np05jPepCompInfoSendV1(
    _In_ PVOID ComponentInfo
    )
{
    UNREFERENCED_PARAMETER(ComponentInfo);
    return STATUS_SUCCESS;
}

static
NTSTATUS
Np05jPepCompInfoSendBatch(
    _In_  PVOID  ComponentList,
    _Out_ PULONG OutStatusBuffer
    )
{
    if (ComponentList == NULL || OutStatusBuffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    /* qcdxkm8480 @ 0x140564fa4 checks OutStatusBuffer[0] == 0 && OutStatusBuffer[1] == 0 */
    OutStatusBuffer[0] = 0;
    OutStatusBuffer[1] = 0;
    return STATUS_SUCCESS;
}

/* QI_E: GPU ACD AOSS QMP Notify (qcpep8480 0x1400cb710 -> FUN_14027a0c0).
 * Verified in qcdxkm8480 FUN_1405a2738: returning STATUS_SUCCESS (0) cleanly exits
 * early without sending a secondary GMU HFI disable message (0xc0000040b) that can fail StartDevice! */
static
NTSTATUS
Np05jPepGpuAcdNotify(
    _In_ UCHAR Enable
    )
{
    InterlockedIncrement(&gGpuAcdCallCount);
    InterlockedExchange(&gGpuAcdLastVal, (LONG)Enable);
    return STATUS_SUCCESS;
}

static
BOOLEAN
Np05jIsWhitelistedSleepGpio(
    _In_  ULONG  Pin,
    _Out_ PUSHORT OutSlot
    )
{
    for (ULONG i = 0U; i < NP05J_SLEEP_GPIO_COUNT; i++) {
        if (gSleepPins[i].Pin == Pin) {
            *OutSlot = (USHORT)i;
            return TRUE;
        }
    }
    return FALSE;
}

static
VOID
Np05jPepMapSleepGpiosOnce(
    VOID
    )
{
    if (gSleepGpiosMapped) {
        return;
    }
    for (ULONG i = 0U; i < NP05J_SLEEP_GPIO_COUNT; i++) {
        if (gSleepPins[i].BaseVa == NULL) {
            PHYSICAL_ADDRESS pa;
            pa.QuadPart = (LONGLONG)(SM8750_TLMM_GPIO_BASE + ((ULONGLONG)gSleepPins[i].Pin * 0x1000ULL));
            gSleepPins[i].BaseVa = MmMapIoSpaceEx(pa, SM8750_TLMM_PIN_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
        }
    }
    gSleepGpiosMapped = TRUE;
}

static
VOID
Np05jPepUnmapSleepGpios(
    VOID
    )
{
    KIRQL oldIrql;
    PVOID vas[NP05J_SLEEP_GPIO_COUNT];
    RtlZeroMemory(vas, sizeof(vas));

    KeAcquireSpinLock(&gSleepGpioLock, &oldIrql);
    for (ULONG i = 0U; i < NP05J_SLEEP_GPIO_COUNT; i++) {
        vas[i] = gSleepPins[i].BaseVa;
        gSleepPins[i].BaseVa     = NULL;
        gSleepPins[i].SavedValid = FALSE;
    }
    gSleepGpiosParked = FALSE;
    gSleepGpiosMapped = FALSE;
    KeReleaseSpinLock(&gSleepGpioLock, oldIrql);

    for (ULONG i = 0U; i < NP05J_SLEEP_GPIO_COUNT; i++) {
        if (vas[i] != NULL) {
            MmUnmapIoSpace(vas[i], SM8750_TLMM_PIN_SIZE);
        }
    }
}

static
VOID
Np05jPepParkSleepGpios(
    VOID
    )
{
    KIRQL oldIrql = PASSIVE_LEVEL;
    BOOLEAN useLock = (KeGetCurrentIrql() <= DISPATCH_LEVEL);
    if (gEnableSleepGpioPark == 0U || !gSleepGpiosMapped) {
        return;
    }
    if (useLock) {
        KeAcquireSpinLock(&gSleepGpioLock, &oldIrql);
    }
    if (!gSleepGpiosParked) {
        for (ULONG i = 0U; i < NP05J_SLEEP_GPIO_COUNT; i++) {
            PUCHAR base = (PUCHAR)gSleepPins[i].BaseVa;
            if (base == NULL) {
                continue;
            }
            ULONG ctl = READ_REGISTER_ULONG((PULONG)(base + TLMM_GPIO_CTL_OFF));
            ULONG io  = READ_REGISTER_ULONG((PULONG)(base + TLMM_GPIO_IN_OUT_OFF));
            gSleepPins[i].SavedCtl   = ctl;
            gSleepPins[i].SavedOut   = io;
            gSleepPins[i].SavedValid = TRUE;

            if (gSleepPins[i].DriveOut) {
                ULONG newIo = (io & ~0x2U) | (gSleepPins[i].SleepOut & 0x2U);
                WRITE_REGISTER_ULONG((PULONG)(base + TLMM_GPIO_IN_OUT_OFF), newIo);
            }
            {
                ULONG nextCtl = (ctl & ~0x3FFU) | (gSleepPins[i].SleepCtl & 0x3FFU);
                if ((ctl & 0x0800U) != 0U) {
                    nextCtl |= 0x1000U;
                }
                WRITE_REGISTER_ULONG((PULONG)(base + TLMM_GPIO_CTL_OFF), nextCtl);
            }
        }
        gSleepGpiosParked = TRUE;
    }
    if (useLock) {
        KeReleaseSpinLock(&gSleepGpioLock, oldIrql);
    }
}

static
VOID
Np05jPepRestoreSleepGpios(
    VOID
    )
{
    KIRQL oldIrql = PASSIVE_LEVEL;
    BOOLEAN useLock = (KeGetCurrentIrql() <= DISPATCH_LEVEL);
    if (gEnableSleepGpioPark == 0U || !gSleepGpiosMapped) {
        return;
    }
    if (useLock) {
        KeAcquireSpinLock(&gSleepGpioLock, &oldIrql);
    }
    if (gSleepGpiosParked) {
        for (ULONG i = 0U; i < NP05J_SLEEP_GPIO_COUNT; i++) {
            PUCHAR base = (PUCHAR)gSleepPins[i].BaseVa;
            if (base == NULL || !gSleepPins[i].SavedValid) {
                continue;
            }
            if (gSleepPins[i].DriveOut) {
                WRITE_REGISTER_ULONG((PULONG)(base + TLMM_GPIO_IN_OUT_OFF), gSleepPins[i].SavedOut);
            }
            WRITE_REGISTER_ULONG((PULONG)(base + TLMM_GPIO_CTL_OFF), gSleepPins[i].SavedCtl);
            gSleepPins[i].SavedValid = FALSE;
        }
        gSleepGpiosParked = FALSE;
    }
    if (useLock) {
        KeReleaseSpinLock(&gSleepGpioLock, oldIrql);
    }
}

/* QI_F: PCIe TLMM GPIO Config (qcppx8480 FUN_140007e30 -> qcpep8480 FUN_140072e30)
 * Fail-closed EL1 whitelist: Params = { GpioPin, Func, Dir(0=In,1=Out), Pull(0..3), Drv(0..7), OutVal(0/1) }.
 * TZ-reserved GPIOs (40..43, 74) and any non-whitelisted pin cleanly no-op returning STATUS_SUCCESS. */
static
NTSTATUS
Np05jPepTlmmConfigureGpio(
    _In_ const ULONG Params[6]
    )
{
    USHORT slot = 0U;
    ULONG  pin, func, dir, pull, drv, val;
    PUCHAR base;
    KIRQL  oldIrql;

    if (Params == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    pin  = Params[0];
    func = Params[1];
    dir  = Params[2];
    pull = Params[3];
    drv  = Params[4];
    val  = Params[5];

    /* Hard EL1 safety guard: NEVER touch TZ-reserved GPIOs 40..43, 74 */
    if ((pin >= 40U && pin <= 43U) || pin == 74U) {
        return STATUS_SUCCESS;
    }
    if (!Np05jIsWhitelistedSleepGpio(pin, &slot)) {
        return STATUS_SUCCESS;
    }
    if (func > 15U || dir > 1U || pull > 3U || drv > 7U || val > 1U) {
        return STATUS_INVALID_PARAMETER;
    }

    {
        ULONG ctlBits = (pull & 0x3U) | ((func & 0xFU) << 2) | ((drv & 0x7U) << 6) | ((dir & 0x1U) << 9);
        KeAcquireSpinLock(&gSleepGpioLock, &oldIrql);
        base = (PUCHAR)gSleepPins[slot].BaseVa;
        if (base != NULL) {
            if (dir == 1U) {
                ULONG io = READ_REGISTER_ULONG((PULONG)(base + TLMM_GPIO_IN_OUT_OFF));
                ULONG newIo = (val != 0U) ? (io | 0x2U) : (io & ~0x2U);
                WRITE_REGISTER_ULONG((PULONG)(base + TLMM_GPIO_IN_OUT_OFF), newIo);
            }
            {
                ULONG cur = READ_REGISTER_ULONG((PULONG)(base + TLMM_GPIO_CTL_OFF));
                ULONG next = (cur & ~0x3FFU) | ctlBits;
                if ((cur & 0x0800U) != 0U) {
                    next |= 0x1000U;
                }
                WRITE_REGISTER_ULONG((PULONG)(base + TLMM_GPIO_CTL_OFF), next);
            }
        }
        KeReleaseSpinLock(&gSleepGpioLock, oldIrql);
    }
    return STATUS_SUCCESS;
}

/* QI_G: USB KernelPLI Power Limit Interface (QcXhciFilter / QcUsb4*) */
static
NTSTATUS
Np05jPepUsbPliGetLimitsInfo(
    _In_opt_  PVOID  Context,
    _In_      ULONG  Count,
    _Out_opt_ PVOID  Records,
    _Out_     PULONG RequiredCount
    )
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Count);
    UNREFERENCED_PARAMETER(Records);
    if (RequiredCount == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *RequiredCount = 0U;
    return STATUS_SUCCESS;
}

static
NTSTATUS
Np05jPepUsbPliSetLimit(
    _In_opt_    PVOID Context,
    _In_        ULONG Count,
    _Inout_opt_ PVOID Records
    )
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Count);
    UNREFERENCED_PARAMETER(Records);
    return STATUS_SUCCESS;
}

static
NTSTATUS
Np05jPepUsbPliGetLimit(
    _In_opt_    PVOID Context,
    _In_        ULONG Count,
    _Inout_opt_ PVOID Records
    )
{
    UNREFERENCED_PARAMETER(Context);
    if (Records != NULL && Count > 0U) {
        /* Zero limit value dwords [2..3] in each 16B PLI limit record */
        ULONG *rec = (ULONG *)Records;
        for (ULONG i = 0U; i < Count && i < 64U; i++) {
            rec[i * 4U + 2U] = 0U;
            rec[i * 4U + 3U] = 0U;
        }
    }
    return STATUS_SUCCESS;
}

/* QI_H: xHCI PDC / SubDx Wake State (QcXhciFilter8480 -> qcpep8480 FUN_140043340) */
static
NTSTATUS
Np05jPepXhciSetSubDx(
    _In_ ULONG Id,
    _In_ ULONG State
    )
{
    if (Id == 0U || State == 0U) {
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

/* QI_I: PEP Version Query (qcpep8480 FUN_140075ad0) */
static
NTSTATUS
Np05jPepGetVersion(
    _Out_ PULONG OutVersion
    )
{
    if (OutVersion == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *OutVersion = 0x00010000U;
    return STATUS_SUCCESS;
}

static
VOID
Np05jNotifyFootswitch(
    _In_ const CHAR *DeviceName,
    _In_ const CHAR *ResourceName,
    _In_ ULONG       Action
    )
{
    PCALLBACK_OBJECT cb = gFootswitchCbGlobal;
    if (cb == NULL || KeGetCurrentIrql() > DISPATCH_LEVEL) {
        return;
    }
    QC_PEP_FOOTSWITCH_NOTIFY payload;
    RtlZeroMemory(&payload, sizeof(payload));
    payload.Version      = 1U;
    payload.DeviceName   = DeviceName;
    payload.ResourceName = ResourceName;
    payload.Action       = Action;
    ExNotifyCallback(cb, &payload, NULL);
}

/* =========================================================================
 * SM8750 SCMI FastChannel + Thermal Ceiling Callback Coordination
 * ========================================================================= */
static
VOID
Np05jPublishPldPepLimits(
    VOID
    )
{
    KIRQL oldIrql;
    volatile NP05J_PLD_PEP_SHM *shm;
    ULONG capPct[NP05J_SCMI_DOMAINS];
    ULONG floorPct[NP05J_SCMI_DOMAINS];
    ULONG capMhz[NP05J_SCMI_DOMAINS];
    ULONG floorMhz[NP05J_SCMI_DOMAINS];
    ULONG scmiReady;
    ULONG perfProfile;
    LONG  maxDieTemp;
    ULONG lastDdrMhz;
    ULONG lastShubMhz;
    ULONG flags;

    KeAcquireSpinLock(&gPldPepLock, &oldIrql);
    shm = gPldPepVa;
    if (shm == NULL) {
        KeReleaseSpinLock(&gPldPepLock, oldIrql);
        return;
    }

    for (ULONG d = 0; d < NP05J_SCMI_DOMAINS; d++) {
        NP05J_SCMI_DOMAIN_STATE *ds = &gDom[d];
        ULONG thermCap = (ULONG)InterlockedCompareExchange(&ds->ThermalCapPct, 0, 0);
        ULONG profCap  = (ULONG)InterlockedCompareExchange(&gProfDomCapPct[d], 0, 0);
        ULONG profMax  = (ULONG)InterlockedCompareExchange(&gProfDomMaxMhz[d], 0, 0);
        ULONG profFlr  = (ULONG)InterlockedCompareExchange(&gProfDomFloorPct[d], 0, 0);
        ULONG dispOff  = (InterlockedCompareExchange(&gModernStandbyActive, 0, 0) != 0) ? 1U : 0U;
        ULONG sbCap    = (d == 0U) ? gStandbyPerfCapPct : gStandbyPrimeCapPct;
        ULONG bclAct   = (InterlockedCompareExchange(&gBclCriticalActive, 0, 0) != 0) ? 1U : 0U;
        ULONG bclCap   = (d == 0U) ? 75U : 65U;
        ULONG cp = (thermCap <= 100U) ? thermCap : 100U;
        ULONG fp = (profFlr <= 100U) ? profFlr : 100U;
        if (profCap < cp) cp = profCap;
        if (bclAct != 0U) {
            if (cp > bclCap) cp = bclCap;
            fp = 0U;
        }
        if (dispOff != 0U) {
            if (cp > sbCap) cp = sbCap;
            fp = 0U;
        }
        if (fp > cp) fp = cp;
        capPct[d]   = cp;
        floorPct[d] = fp;
        if (ds->Ready && ds->MaxFreqMhz > ds->MinFreqMhz) {
            uint32_t outCap = 0U, outFlr = 0U;
            (void)Np05jApplyCpuDomainBoundsMhz(
                ds->MaxFreqMhz, ds->MinFreqMhz, ds->MaxFreqMhz,
                thermCap, profCap, profMax, profFlr,
                dispOff, sbCap, bclAct, bclCap,
                &outCap, &outFlr);
            capMhz[d]   = outCap;
            floorMhz[d] = outFlr;
        } else {
            capMhz[d]   = 0U;
            floorMhz[d] = 0U;
        }
    }

    scmiReady   = (InterlockedCompareExchange(&gScmiPepReady, 0, 0) != 0) ? 1U : 0U;
    perfProfile = (ULONG)InterlockedCompareExchange(&gPerfProfile, 0, 0);
    maxDieTemp  = InterlockedCompareExchange(&gMaxDieTempDeciC, 0, 0);
    lastDdrMhz  = (ULONG)InterlockedCompareExchange(&gLastDdrMhz, 0, 0);
    lastShubMhz = (ULONG)InterlockedCompareExchange(&gLastShubMhz, 0, 0);
    flags = ((gEnablePsciC4Retention != 0U) ? 1U : 0U) |
            ((gDisablePpmForCpc      != 0U) ? 2U : 0U) |
            ((gEnableDynamicDdrRpmh  != 0U) ? 4U : 0U) |
            ((gGpuSlumberPepMode     &  3U) << 3);

    /* Seqlock publish using strict 32-bit MMIO writes (PAGE_NOCACHE ARM64 safe) */
    gPldPepSeq = (gPldPepSeq + 1U) | 1U;
    WRITE_REGISTER_ULONG((PULONG)&shm->Sequence, gPldPepSeq);
    KeMemoryBarrier();

    WRITE_REGISTER_ULONG((PULONG)&shm->Magic,           NP05J_PLD_PEP_MAGIC);
    WRITE_REGISTER_ULONG((PULONG)&shm->Version,         NP05J_PLD_PEP_VERSION);
    WRITE_REGISTER_ULONG((PULONG)&shm->Size,            (ULONG)sizeof(NP05J_PLD_PEP_SHM));
    WRITE_REGISTER_ULONG((PULONG)&shm->ScmiReady,       scmiReady);
    WRITE_REGISTER_ULONG((PULONG)&shm->PerfProfile,     perfProfile);
    WRITE_REGISTER_ULONG((PULONG)&shm->MaxDieTempDeciC, (ULONG)maxDieTemp);
    WRITE_REGISTER_ULONG((PULONG)&shm->CapPct[0],       capPct[0]);
    WRITE_REGISTER_ULONG((PULONG)&shm->CapPct[1],       capPct[1]);
    WRITE_REGISTER_ULONG((PULONG)&shm->FloorPct[0],     floorPct[0]);
    WRITE_REGISTER_ULONG((PULONG)&shm->FloorPct[1],     floorPct[1]);
    WRITE_REGISTER_ULONG((PULONG)&shm->CapMhz[0],       capMhz[0]);
    WRITE_REGISTER_ULONG((PULONG)&shm->CapMhz[1],       capMhz[1]);
    WRITE_REGISTER_ULONG((PULONG)&shm->FloorMhz[0],     floorMhz[0]);
    WRITE_REGISTER_ULONG((PULONG)&shm->FloorMhz[1],     floorMhz[1]);
    WRITE_REGISTER_ULONG((PULONG)&shm->LastDdrMhz,      lastDdrMhz);
    WRITE_REGISTER_ULONG((PULONG)&shm->LastShubMhz,     lastShubMhz);
    WRITE_REGISTER_ULONG((PULONG)&shm->Flags,           flags);

    KeMemoryBarrier();
    gPldPepSeq = (gPldPepSeq + 1U) & ~1U;
    WRITE_REGISTER_ULONG((PULONG)&shm->Sequence, gPldPepSeq);

    KeReleaseSpinLock(&gPldPepLock, oldIrql);
}

static
VOID
Np05jApplyScmiDomainFreqMhz(
    _In_ ULONG Domain,
    _In_ ULONG DesiredMhz
    );

static
VOID
Np05jPepThermalCapCallback(
    _In_opt_ PVOID CallbackContext,
    _In_opt_ PVOID Argument1,
    _In_opt_ PVOID Argument2
    )
{
    PNP05J_THERMAL_CAP_MSG msg = (PNP05J_THERMAL_CAP_MSG)Argument1;
    UNREFERENCED_PARAMETER(CallbackContext);
    UNREFERENCED_PARAMETER(Argument2);

    if (msg == NULL || msg->Version != 1U) {
        return;
    }

    for (ULONG d = 0; d < NP05J_SCMI_DOMAINS; d++) {
        LONG cap = (LONG)((msg->CapPct[d] <= 100U) ? msg->CapPct[d] : 100U);
        LONG flr = (LONG)((msg->FloorPct[d] <= (ULONG)cap) ? msg->FloorPct[d] : (ULONG)cap);
        InterlockedExchange(&gDom[d].ThermalCapPct, cap);
        InterlockedExchange(&gDom[d].ThermalFloorPct, flr);
    }

    /* qcpep8750 is the authoritative SM8750 Power Profile owner: never let periodic
     * \Callback\Np05jThermalCap telemetry overwrite gPerfProfile or active source! */
    InterlockedExchange(&gMaxDieTempDeciC, msg->MaxDieTempDeciC);

    /* Immediately enforce updated ceiling/floor on SCMI FastChannel SetReg so thermal
     * throttling takes effect even when Windows PPM does not emit a new PERF_SET. */
    if (gDisablePpmForCpc == 0U && InterlockedCompareExchange(&gScmiPepReady, 0, 0) != 0) {
        for (ULONG d = 0; d < NP05J_SCMI_DOMAINS; d++) {
            NP05J_SCMI_DOMAIN_STATE *ds = &gDom[d];
            if (ds->Ready && ds->SetReg != NULL) {
                LONG lastLvl = InterlockedCompareExchange(&ds->LastWrittenLevel, 0, 0);
                ULONG curMhz = (lastLvl >= 0 && lastLvl < 64 && ds->LevelToMhz[lastLvl] != 0U)
                    ? ds->LevelToMhz[lastLvl]
                    : ds->MaxFreqMhz;
                LONG osReq = InterlockedCompareExchange(&ds->OsRequestedMhz, 0, 0);
                ULONG targetMhz = (osReq > 0) ? (ULONG)osReq : curMhz;
                Np05jApplyScmiDomainFreqMhz(d, targetMhz);
            }
        }
    }

    if (msg->OutPepOwnsDvfs != NULL) {
        *msg->OutPepOwnsDvfs = (gDisablePpmForCpc == 0U &&
                                InterlockedCompareExchange(&gScmiPepReady, 0, 0) != 0) ? TRUE : FALSE;
    }

    Np05jPublishPldPepLimits();
}

static
VOID
Np05jRpmhSubmitCallback(
    _In_opt_ PVOID CallbackContext,
    _In_opt_ PVOID Argument1,
    _In_opt_ PVOID Argument2
    )
{
    NP05J_RPMH_SUBMIT_REQ *req = (NP05J_RPMH_SUBMIT_REQ *)Argument1;
    NP05J_RPMH_CMD cmds[4];
    uint32_t cnt = 0U;
    int rc;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(CallbackContext);
    UNREFERENCED_PARAMETER(Argument2);

    if (req == NULL) {
        return;
    }

    if (req->Version != NP05J_RPMH_SUBMIT_VERSION || req->CmdDbAddr == 0U) {
        req->Status = (LONG)STATUS_INVALID_PARAMETER;
        InterlockedExchange(&req->Handled, 1);
        return;
    }

    if (!gCoreRpmh.Initialized || gRpmhDrv2Base == NULL) {
        req->Status = (LONG)STATUS_DEVICE_NOT_READY;
        InterlockedExchange(&req->Handled, 1);
        return;
    }

    RtlZeroMemory(cmds, sizeof(cmds));

    if (req->Op == NP05J_RPMH_OP_VRM_ENABLE) {
        cmds[0].Addr        = req->CmdDbAddr + NP05J_VRM_ENABLE_OFF;
        cmds[0].Data        = (req->Enable != 0U) ? 1U : 0U;
        cmds[0].WaitForCmpl = 1U;
        cnt = 1U;
    } else if (req->Op == NP05J_RPMH_OP_VRM_APPLY) {
        if (req->Enable != 0U) {
            if (req->VoltageMv > 0U) {
                cmds[cnt].Addr        = req->CmdDbAddr + NP05J_VRM_VOLTAGE_OFF;
                cmds[cnt].Data        = (uint32_t)req->VoltageMv;
                cmds[cnt].WaitForCmpl = 0U;
                cnt++;
            }
            cmds[cnt].Addr        = req->CmdDbAddr + NP05J_VRM_MODE_OFF;
            cmds[cnt].Data        = (uint32_t)req->Mode;
            cmds[cnt].WaitForCmpl = 0U;
            cnt++;
            if (req->HeadroomMv > 0U) {
                cmds[cnt].Addr        = req->CmdDbAddr + NP05J_VRM_HEADROOM_OFF;
                cmds[cnt].Data        = (uint32_t)req->HeadroomMv;
                cmds[cnt].WaitForCmpl = 0U;
                cnt++;
            }
            cmds[cnt].Addr        = req->CmdDbAddr + NP05J_VRM_ENABLE_OFF;
            cmds[cnt].Data        = 1U;
            cmds[cnt].WaitForCmpl = 1U;
            cnt++;
        } else {
            cmds[0].Addr        = req->CmdDbAddr + NP05J_VRM_ENABLE_OFF;
            cmds[0].Data        = 0U;
            cmds[0].WaitForCmpl = 1U;
            cnt = 1U;
        }
    } else {
        req->Status = (LONG)STATUS_INVALID_PARAMETER;
        InterlockedExchange(&req->Handled, 1);
        return;
    }

    rc = NpRpmhSubmitRawBatchEx(&gCoreRpmh, NP05J_RPMH_ACTIVE, cmds, cnt, true);
    switch (rc) {
    case NP_OK:
        status = STATUS_SUCCESS;
        break;
    case NP_ERR_TIMEOUT:
        status = STATUS_IO_TIMEOUT;
        break;
    case NP_ERR_BUSY:
        status = STATUS_DEVICE_BUSY;
        break;
    case NP_ERR_GUARD:
    case NP_ERR_DENIED:
        status = STATUS_ACCESS_DENIED;
        break;
    default:
        status = STATUS_UNSUCCESSFUL;
        break;
    }

    req->Status = (LONG)status;
    InterlockedExchange(&req->Handled, 1);
}

static
VOID
InitScmiFastChannelForPpm(
    VOID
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
    ULONG readyCount = 0;

    if (InterlockedCompareExchange(&gScmiPepReady, 0, 0) != 0) {
        return;
    }

    RtlZeroMemory(&handoffBuf, sizeof(handoffBuf));
    RtlInitUnicodeString(&varName, L"Np05jCpuPerfInfo");
    status = ExGetFirmwareEnvironmentVariable(&varName, &varGuid, &handoffBuf, &varLen, &attrs);
    gPpmUefiVarStatus = (ULONG)status;
    gPpmUefiVarLen    = varLen;
    NP05J_CPU_PERF_HANDOFF handoff = handoffBuf.H;
    if (!NT_SUCCESS(status) ||
        varLen < sizeof(NP05J_CPU_PERF_HANDOFF_V1) ||
        handoff.Base.Magic != NP05J_CPU_PERF_MAGIC) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[Np05jStubPep] Np05jCpuPerfInfo UEFI var unavailable (st=0x%08x len=%lu); WFI-only PPM active\n",
            status, varLen));
        return;
    }

    BOOLEAN isV2 = (handoff.Base.Version >= 2U && varLen >= FIELD_OFFSET(NP05J_CPU_PERF_HANDOFF, GetRegObserved));
    if (varLen >= FIELD_OFFSET(NP05J_CPU_PERF_HANDOFF, CpcSsdtInstalled) &&
        handoff.AmuAvailable != 0U && handoff.AmuTrapped == 0U) {
        gAmuSafe = 1U;
    }

    for (ULONG d = 0; d < NP05J_SCMI_DOMAINS; d++) {
        NP05J_SCMI_DOMAIN_STATE *ds = &gDom[d];
        if (ds->Ready) {
            readyCount++;
            continue;
        }
        ULONG setPa = handoff.Base.FcSetPa[d];
        ULONG getPa = handoff.Base.FcGetPa[d];
        ULONG minL  = handoff.Base.MinLevel[d];
        ULONG maxL  = handoff.Base.MaxLevel[d];

        ds->ThermalCapPct    = 100;
        ds->ThermalFloorPct  = 0;
        ds->OsRequestedMhz   = 0;
        ds->LastWrittenLevel = -1;

        if (setPa == 0 || maxL <= minL || maxL >= 64U) {
            continue;
        }

        /* Map 4 KiB page containing SetPerfLevel FastChannel register */
        PHYSICAL_ADDRESS pa;
        pa.QuadPart = (LONGLONG)(setPa & ~0xFFFU);
        ds->SetPage = MmMapIoSpaceEx(pa, 0x1000, PAGE_READWRITE | PAGE_NOCACHE);
        if (ds->SetPage == NULL) {
            continue;
        }
        ds->SetReg = (volatile ULONG *)((PUCHAR)ds->SetPage + (setPa & 0xFFFU));

        if (getPa != 0) {
            pa.QuadPart = (LONGLONG)(getPa & ~0xFFFU);
            ds->GetPage = MmMapIoSpaceEx(pa, 0x1000, PAGE_READONLY | PAGE_NOCACHE);
            if (ds->GetPage != NULL) {
                ds->GetReg = (volatile ULONG *)((PUCHAR)ds->GetPage + (getPa & 0xFFFU));
            }
        }

        ds->MinLevel = minL;
        ds->MaxLevel = maxL;

        /* Build Level -> MHz table (preferring authentic V2 discrete OPP table from ClockDxe) */
        ULONG maxMhz = (ULONG)(handoff.Base.MaxFreqHz[d] / 1000000ULL);
        if (maxMhz < 1000U || maxMhz > 5500U) {
            maxMhz = (d == 0) ? 3532U : 4320U;
        }
        ULONG minMhzFallback = (d == 0) ? 384U : 614U;

        for (ULONG l = 0; l < 64U; l++) {
            ULONG mhz = 0;
            if (isV2 && l >= minL && (l - minL) < NP05J_MAX_OPP_LEVELS && (l - minL) < handoff.LevelCount[d]) {
                mhz = handoff.FreqMhz[d][l - minL];
            }
            if (mhz == 0 && l >= minL && l <= maxL) {
                ULONG span = maxL - minL;
                mhz = minMhzFallback + ((maxMhz - minMhzFallback) * (l - minL)) / span;
            }
            ds->LevelToMhz[l] = mhz;
        }

        /* Build strictly DESCENDING discrete P-state array required by Windows PPM:
         *   States[0] = highest MHz (MaxLevel) .. States[Count-1] = lowest MHz (MinLevel) */
        ULONG cnt = 0;
        ULONG prevMhz = 0xFFFFFFFFU;
        for (LONG l = (LONG)maxL; l >= (LONG)minL && cnt < NP05J_MAX_OPP_LEVELS; l--) {
            ULONG mhz = ds->LevelToMhz[l];
            if (mhz == 0 || mhz >= prevMhz) {
                continue;
            }
            ds->StateFreqMhz[cnt] = mhz;
            ds->StateScmiLvl[cnt] = (ULONG)l;
            prevMhz = mhz;
            cnt++;
        }

        if (cnt < 2U) {
            MmUnmapIoSpace(ds->SetPage, 0x1000);
            ds->SetPage = NULL;
            ds->SetReg  = NULL;
            if (ds->GetPage != NULL) {
                MmUnmapIoSpace(ds->GetPage, 0x1000);
                ds->GetPage = NULL;
                ds->GetReg  = NULL;
            }
            continue;
        }

        ds->StateCount = cnt;
        ds->MaxFreqMhz = ds->StateFreqMhz[0];
        ds->MinFreqMhz = ds->StateFreqMhz[cnt - 1U];

        /* Select exact discrete OPP matching ~56% SM8750P efficiency knee (~2147 / ~2866 MHz)
         * for NominalPerformance / NominalRate so PerfBoostMode=3 (EfficientEnabled) cruises
         * <=2.2 / <=2.85 GHz efficiently and reserves 2.3-4.32 GHz for genuine bursts. */
        ULONG nomTarget = ds->MinFreqMhz + (((ds->MaxFreqMhz - ds->MinFreqMhz) * 56U) / 100U);
        ULONG loIdx = (cnt >= 3U) ? 1U : 0U;
        ULONG hiIdx = (cnt >= 3U) ? (cnt - 2U) : (cnt - 1U);
        ULONG bestNomIdx = loIdx;
        ULONG bestDiff = 0xFFFFFFFFU;
        for (ULONG idx = loIdx; idx <= hiIdx; idx++) {
            ULONG f = ds->StateFreqMhz[idx];
            ULONG diff = (f >= nomTarget) ? (f - nomTarget) : (nomTarget - f);
            if (diff < bestDiff) {
                bestDiff = diff;
                bestNomIdx = idx;
            }
        }
        ds->NominalFreqMhz = ds->StateFreqMhz[bestNomIdx];

        /* Leave LastWrittenLevel/DesiredLevel = -1 so the first OS PERF_SET_STATE always writes SetReg */
        ds->LastWrittenLevel = -1;
        ds->DesiredLevel     = -1;
        ds->WriteBusy        = 0;
        ds->Ready = TRUE;
        readyCount++;

        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[Np05jStubPep] SCMI PPM Dom%lu: %lu states (%lu/%lu/%lu MHz), SetPA=0x%08lx GetPA=0x%08lx\n",
            d, cnt, ds->MinFreqMhz, ds->NominalFreqMhz, ds->MaxFreqMhz, setPa, getPa));
    }

    if (readyCount == NP05J_SCMI_DOMAINS) {
        InterlockedExchange(&gScmiPepReady, 1);
    }
}

static
VOID
CleanupScmiFastChannelForPpm(
    VOID
    )
{
    InterlockedExchange(&gScmiPepReady, 0);
    for (ULONG d = 0; d < NP05J_SCMI_DOMAINS; d++) {
        gDom[d].Ready  = FALSE;
        gDom[d].SetReg = NULL;
        gDom[d].GetReg = NULL;
        if (gDom[d].SetPage != NULL) {
            MmUnmapIoSpace(gDom[d].SetPage, 0x1000);
            gDom[d].SetPage = NULL;
        }
        if (gDom[d].GetPage != NULL) {
            MmUnmapIoSpace(gDom[d].GetPage, 0x1000);
            gDom[d].GetPage = NULL;
        }
    }
}

/* =========================================================================
 * Device Context & Callbacks
 * ========================================================================= */
typedef struct _NP05J_PEP_CONTEXT {
    PEPHANDLE        PepHandle;
    BOOLEAN          Registered;
    BOOLEAN          CallbacksInitialized;
    PVOID            SmemVa;
    PHYSICAL_ADDRESS SmemPa;
    ULONG            SmemSize;
    PVOID            PldPepVa;
    PHYSICAL_ADDRESS PldPepPa;
    ULONG            PldPepSize;
    PCALLBACK_OBJECT SmemCallbackObj;
    PVOID            SmemCallbackReg;
    PCALLBACK_OBJECT FootswitchCallbackObj;
    PCALLBACK_OBJECT ModernStandbyCallbackObj;
    PCALLBACK_OBJECT DeepStandbyCallbackObj;
    PCALLBACK_OBJECT PmicSmemUpdatedCallbackObj;
    PCALLBACK_OBJECT BclCallbackObj;
    PVOID            BclCallbackReg;
    PVOID            ModernStandbyPowerReg;
    PCALLBACK_OBJECT ThermalCapCallbackObj;
    PVOID            ThermalCapCallbackReg;
    PCALLBACK_OBJECT RpmhSubmitCallbackObj;
    PVOID            RpmhSubmitCallbackReg;
    PCALLBACK_OBJECT       PowerProfileCallbackObj;
    PVOID                  WinEpmRegHandle;
    PFN_NP05J_PO_UNREG_EPM WinEpmUnregFn;
    PVOID                  AcDcPowerReg;
    PVOID                  PowerSavingPowerReg;
    PVOID                  EnergySaverPowerReg;
#ifdef NP05J_OLED_STANDBY
    ACPI_INTERFACE_STANDARD2 Acpi;
    KSPIN_LOCK StandbyLock;
    WDFWORKITEM StandbyWork;
    NP05J_OLED_STATS_V1 Oled;
    BOOLEAN StandbyStopping;
    BOOLEAN StandbyInD0;
    BOOLEAN StandbyQueued;
#else
    KSPIN_LOCK ModernStandbyNotifyLock;
    WDFWORKITEM ModernStandbyNotifyWork;
    WDFTIMER    StandbyDiagTimer;
    ULONG ModernStandbyTarget;
    ULONG ModernStandbyApplied;
    BOOLEAN ModernStandbyNotifyQueued;
    BOOLEAN ModernStandbyNotifyStopping;
#endif
    BOOLEAN          ShutdownNotifRegistered;
} NP05J_PEP_CONTEXT, *PNP05J_PEP_CONTEXT;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(NP05J_PEP_CONTEXT, GetPepContext)

static
VOID
Np05jPepBclCriticalCallback(
    _In_opt_ PVOID CallbackContext,
    _In_opt_ PVOID Argument1,
    _In_opt_ PVOID Argument2
    )
{
    ULONG evt = (ULONG)(ULONG_PTR)Argument1;
    UNREFERENCED_PARAMETER(CallbackContext);
    UNREFERENCED_PARAMETER(Argument2);

    /* Verified Qcfgbcl8480.sys (SHA-256 f3dd98b5...) 3-channel integer enum in Argument1
     * (NEVER dereference as pointer!):
     *   evt 2     = ChA Active -> set   bit 0;  evt 1 = ChA Clear -> clear bit 0
     *   evt 5     = ChB Active -> set   bit 1;  evt 6 = ChB Clear -> clear bit 1
     *   evt 7 | 8 = ChC Active -> set   bit 2;  evt 9 = ChC Clear -> clear bit 2
     *   evt 0     = All Clear  -> clear bits 0..2 */
    if (evt == 2U) {
        InterlockedOr(&gBclActiveMask, 0x1);
    } else if (evt == 1U) {
        InterlockedAnd(&gBclActiveMask, ~0x1);
    } else if (evt == 5U) {
        InterlockedOr(&gBclActiveMask, 0x2);
    } else if (evt == 6U) {
        InterlockedAnd(&gBclActiveMask, ~0x2);
    } else if (evt == 7U || evt == 8U) {
        InterlockedOr(&gBclActiveMask, 0x4);
    } else if (evt == 9U) {
        InterlockedAnd(&gBclActiveMask, ~0x4);
    } else if (evt == 0U) {
        InterlockedAnd(&gBclActiveMask, ~0x7);
    } else {
        return;
    }
    InterlockedExchange(&gBclCriticalActive,
        (InterlockedCompareExchange(&gBclActiveMask, 0, 0) != 0) ? 1 : 0);

    if (gDisablePpmForCpc == 0U && InterlockedCompareExchange(&gScmiPepReady, 0, 0) != 0) {
        for (ULONG d = 0U; d < NP05J_SCMI_DOMAINS; d++) {
            NP05J_SCMI_DOMAIN_STATE *ds = &gDom[d];
            if (ds->Ready && ds->SetReg != NULL) {
                LONG osReq = InterlockedCompareExchange(&ds->OsRequestedMhz, 0, 0);
                ULONG targetMhz = (osReq > 0) ? (ULONG)osReq : ds->NominalFreqMhz;
                Np05jApplyScmiDomainFreqMhz(d, targetMhz);
            }
        }
    }
}

/* =========================================================================
 * v6.0.1.0 Freestanding Core HAL Bridge, Crashdump, Native BCL & Init
 * ========================================================================= */
static
uint32_t
QcPepHalRead32(
    void    *Ctx,
    uint64_t PhysAddr,
    uint32_t Offset
    )
{
    uint64_t targetPa = PhysAddr + (uint64_t)Offset;
    UNREFERENCED_PARAMETER(Ctx);

    if (PhysAddr == NP05J_RPMH_DRV2_PHYS && gRpmhDrv2Base != NULL && Offset + 4U <= SM8750_APPS_RSC_SIZE) {
        return READ_REGISTER_ULONG((PULONG)((PUCHAR)gRpmhDrv2Base + Offset));
    }
    if (gEnableCpussSleepStats != 0U &&
        PhysAddr == SM8750_RPMH_STATS_PA &&
        gQcomSocStatsPage != NULL &&
        Offset + 4U <= SM8750_RPMH_STATS_SIZE) {
        return READ_REGISTER_ULONG((PULONG)((PUCHAR)gQcomSocStatsPage + Offset));
    }
    if (PhysAddr == NP05J_AOP_MSGRAM_QMP_PHYS && gAopMsgRamPage != NULL && Offset + 4U <= NP05J_AOP_MSGRAM_QMP_SIZE) {
        return READ_REGISTER_ULONG((PULONG)((PUCHAR)gAopMsgRamPage + Offset));
    }
    if (targetPa >= SM8750_GPU_CC_PAGE_PA && (targetPa + 4ULL) <= (SM8750_GPU_CC_PAGE_PA + 0x1000ULL)) {
        uint32_t val = 0U;
        KIRQL oldIrql = PASSIVE_LEVEL;
        BOOLEAN useLock = (KeGetCurrentIrql() <= DISPATCH_LEVEL);
        if (useLock) {
            KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
        }
        if (gGpuCcPage != NULL) {
            val = READ_REGISTER_ULONG((PULONG)((PUCHAR)gGpuCcPage + (ULONG)(targetPa - SM8750_GPU_CC_PAGE_PA)));
        }
        if (useLock) {
            KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
        }
        return val;
    }
    if (targetPa >= SM8750_GCC_GPU_PAGE_PA && (targetPa + 4ULL) <= (SM8750_GCC_GPU_PAGE_PA + 0x1000ULL)) {
        uint32_t val = 0U;
        KIRQL oldIrql = PASSIVE_LEVEL;
        BOOLEAN useLock = (KeGetCurrentIrql() <= DISPATCH_LEVEL);
        if (useLock) {
            KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
        }
        if (gGccGpuPage != NULL) {
            val = READ_REGISTER_ULONG((PULONG)((PUCHAR)gGccGpuPage + (ULONG)(targetPa - SM8750_GCC_GPU_PAGE_PA)));
        }
        if (useLock) {
            KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
        }
        return val;
    }
    if (targetPa >= SM8750_GX_CLKCTL_PAGE_PA && (targetPa + 4ULL) <= (SM8750_GX_CLKCTL_PAGE_PA + 0x1000ULL)) {
        uint32_t val = 0U;
        KIRQL oldIrql = PASSIVE_LEVEL;
        BOOLEAN useLock = (KeGetCurrentIrql() <= DISPATCH_LEVEL);
        if (useLock) {
            KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
        }
        if (gGxClkCtlRoPage != NULL) {
            val = READ_REGISTER_ULONG((PULONG)((PUCHAR)gGxClkCtlRoPage + (ULONG)(targetPa - SM8750_GX_CLKCTL_PAGE_PA)));
        }
        if (useLock) {
            KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
        }
        return val;
    }
    return 0U;
}

static
void
QcPepHalWrite32(
    void    *Ctx,
    uint64_t PhysAddr,
    uint32_t Offset,
    uint32_t Value
    )
{
    uint64_t targetPa = PhysAddr + (uint64_t)Offset;
    UNREFERENCED_PARAMETER(Ctx);

    if (!NpXpuCheckMmioRange(targetPa, 4ULL, true)) {
        return;
    }
    if (PhysAddr == NP05J_RPMH_DRV2_PHYS && gRpmhDrv2Base != NULL && Offset + 4U <= SM8750_APPS_RSC_SIZE) {
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)gRpmhDrv2Base + Offset), Value);
        return;
    }
    if (PhysAddr == NP05J_AOP_MSGRAM_QMP_PHYS && gEnableAossQmp != 0U && gAopMsgRamPage != NULL && Offset + 4U <= NP05J_AOP_MSGRAM_QMP_SIZE) {
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)gAopMsgRamPage + Offset), Value);
        return;
    }
    if (PhysAddr == NP05J_IPCC_MPROC_PHYS && gEnableAossQmp != 0U && gIpccMprocPage != NULL && Offset == NP05J_IPCC_REG_SEND_ID_OFF) {
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)gIpccMprocPage + Offset), Value);
        return;
    }
    if (targetPa >= SM8750_GPU_CC_PAGE_PA && (targetPa + 4ULL) <= (SM8750_GPU_CC_PAGE_PA + 0x1000ULL)) {
        KIRQL oldIrql = PASSIVE_LEVEL;
        BOOLEAN useLock = (KeGetCurrentIrql() <= DISPATCH_LEVEL);
        if (useLock) {
            KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
        }
        if (gGpuCcPage != NULL && gGpuCcWritable) {
            WRITE_REGISTER_ULONG((PULONG)((PUCHAR)gGpuCcPage + (ULONG)(targetPa - SM8750_GPU_CC_PAGE_PA)), Value);
        }
        if (useLock) {
            KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
        }
        return;
    }
    if (targetPa >= SM8750_GCC_GPU_PAGE_PA && (targetPa + 4ULL) <= (SM8750_GCC_GPU_PAGE_PA + 0x1000ULL)) {
        KIRQL oldIrql = PASSIVE_LEVEL;
        BOOLEAN useLock = (KeGetCurrentIrql() <= DISPATCH_LEVEL);
        if (useLock) {
            KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
        }
        if (gGccGpuPage != NULL && gGpuCcWritable) {
            WRITE_REGISTER_ULONG((PULONG)((PUCHAR)gGccGpuPage + (ULONG)(targetPa - SM8750_GCC_GPU_PAGE_PA)), Value);
        }
        if (useLock) {
            KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
        }
        return;
    }
}

static
void
QcPepHalUdelay(
    void    *Ctx,
    uint32_t Microseconds
    )
{
    UNREFERENCED_PARAMETER(Ctx);
    KeStallExecutionProcessor((ULONG)Microseconds);
}

static
void
QcPepHalLock(
    void *Ctx
    )
{
    UNREFERENCED_PARAMETER(Ctx);
    /* Crashdump runs at HIGH_LEVEL with other CPUs frozen; never acquire spinlock > DISPATCH_LEVEL. */
    if (KeGetCurrentIrql() <= DISPATCH_LEVEL) {
        KIRQL oldIrql;
        KeAcquireSpinLock(&gRpmhCoreLock, &oldIrql);
        gRpmhCoreOldIrql  = oldIrql;
        gRpmhCoreLockHeld = TRUE;
    }
}

static
void
QcPepHalUnlock(
    void *Ctx
    )
{
    UNREFERENCED_PARAMETER(Ctx);
    if (KeGetCurrentIrql() <= DISPATCH_LEVEL && gRpmhCoreLockHeld) {
        KIRQL oldIrql = gRpmhCoreOldIrql;
        gRpmhCoreLockHeld = FALSE;
        KeReleaseSpinLock(&gRpmhCoreLock, oldIrql);
    }
}

static
VOID
Np05jUnicodeToAscii64(
    _In_opt_                     PCUNICODE_STRING Src,
    _Out_writes_(NP05J_DPM_PATH_CAP) CHAR        *Dst
    )
{
    ULONG i = 0U;
    if (Dst == NULL) {
        return;
    }
    if (Src != NULL && Src->Buffer != NULL) {
        ULONG chars = Src->Length / sizeof(WCHAR);
        while (i + 1U < NP05J_DPM_PATH_CAP && i < chars && Src->Buffer[i] != L'\0') {
            WCHAR ch = Src->Buffer[i];
            Dst[i] = (ch < 0x80U) ? (CHAR)ch : '?';
            i++;
        }
    }
    Dst[i] = '\0';
}

static
VOID
Np05jCopyAsciiToUnicode(
    _In_opt_ const CHAR      *Src,
    _Inout_  PUNICODE_STRING  Dst
    )
{
    USHORT maxChars;
    USHORT i = 0U;
    if (Dst == NULL || Dst->Buffer == NULL || Dst->MaximumLength < sizeof(WCHAR)) {
        return;
    }
    maxChars = (USHORT)((Dst->MaximumLength / sizeof(WCHAR)) - 1U);
    if (Src != NULL) {
        while (i < maxChars && Src[i] != '\0') {
            Dst->Buffer[i] = (WCHAR)(UCHAR)Src[i];
            i++;
        }
    }
    Dst->Buffer[i] = L'\0';
    Dst->Length = (USHORT)(i * sizeof(WCHAR));
}

static
uint64_t
Np05jPepNowUs(
    VOID
    )
{
    return (uint64_t)(KeQueryInterruptTime() / 10ULL);
}

static
BOOLEAN
QcPepPowerOnCrashdumpDevice(
    _In_ PPEP_CRASHDUMP_INFORMATION CrashdumpInformation
    )
{
    if (CrashdumpInformation != NULL && CrashdumpInformation->DeviceHandle != NULL) {
        KIRQL dpmIrql = PASSIVE_LEVEL;
        BOOLEAN useLock = (KeGetCurrentIrql() <= DISPATCH_LEVEL);
        if (useLock) {
            KeAcquireSpinLock(&gDpmCoreLock, &dpmIrql);
        }
        if (gNativeCoreReady) {
            (void)NpDpmPowerOnCrashdump(&gCoreDpm, (uint64_t)(ULONG_PTR)CrashdumpInformation->DeviceHandle);
        }
        if (useLock) {
            KeReleaseSpinLock(&gDpmCoreLock, dpmIrql);
        }
    }
    return TRUE;
}

static
VOID
Np05jPepNativeBclCallback(
    _In_opt_ PVOID CallbackContext,
    _In_opt_ PVOID Argument1,
    _In_opt_ PVOID Argument2
    )
{
    ULONG evt = (ULONG)(ULONG_PTR)Argument1;
    UNREFERENCED_PARAMETER(CallbackContext);
    UNREFERENCED_PARAMETER(Argument2);

    /* Never dereference Argument1 as a pointer.
     * \Callback\Np05jBclEvent uses separate mask bits (bits 3..6) so it never collides with
     * \Callback\BatteryManagerBCLCriticalCB (bits 0..2, Qcfgbcl8480.sys):
     *   - Np05jChargeBypass boolean: 1=native active -> bit 3; 0=clear -> clears bits 3..6
     *   - Optional Qcfgbcl enum: 2=ChA(bit4), 5/6=ChB(bit5), 7|8/9=ChC(bit6), 0=clear all native bits
     * Unknown values (3, 4, >9) are ignored without latching BCL active. */
    if (evt == 1U) {
        InterlockedOr(&gBclActiveMask, 0x8);
    } else if (evt == 2U) {
        InterlockedOr(&gBclActiveMask, 0x10);
    } else if (evt == 5U) {
        InterlockedOr(&gBclActiveMask, 0x20);
    } else if (evt == 6U) {
        InterlockedAnd(&gBclActiveMask, ~0x20);
    } else if (evt == 7U || evt == 8U) {
        InterlockedOr(&gBclActiveMask, 0x40);
    } else if (evt == 9U) {
        InterlockedAnd(&gBclActiveMask, ~0x40);
    } else if (evt == 0U) {
        InterlockedAnd(&gBclActiveMask, ~0x78);
    } else {
        return;
    }
    InterlockedExchange(&gBclCriticalActive,
        (InterlockedCompareExchange(&gBclActiveMask, 0, 0) != 0) ? 1 : 0);

    if (gDisablePpmForCpc == 0U && InterlockedCompareExchange(&gScmiPepReady, 0, 0) != 0) {
        for (ULONG d = 0U; d < NP05J_SCMI_DOMAINS; d++) {
            NP05J_SCMI_DOMAIN_STATE *ds = &gDom[d];
            if (ds->Ready && ds->SetReg != NULL) {
                LONG osReq = InterlockedCompareExchange(&ds->OsRequestedMhz, 0, 0);
                ULONG targetMhz = (osReq > 0) ? (ULONG)osReq : ds->NominalFreqMhz;
                Np05jApplyScmiDomainFreqMhz(d, targetMhz);
            }
        }
    }
}

static
VOID
Np05jInitNativeCoreOnce(
    VOID
    )
{
    PHYSICAL_ADDRESS pa;
    NP05J_PEP_CONFIG cfg;
    static const CHAR kDefaultAeob[] = "GPU0=4,0;UFS0=4,0;PCI0=4,0;ADSS=4,0;CDSS=4,0;";

    if (gNativeCoreReady) {
        return;
    }

    NpXpuGuardReset();

    if (gCmdDbPage == NULL) {
        pa.QuadPart = (LONGLONG)SM8750_CMDDB_PHYS_BASE;
        gCmdDbPage = MmMapIoSpaceEx(pa, SM8750_CMDDB_SIZE, PAGE_READONLY | PAGE_NOCACHE);
    }
    if (gEnableCpussSleepStats != 0U && gQcomSocStatsPage == NULL &&
        NpXpuCheckMmioRange(SM8750_RPMH_STATS_PA, SM8750_RPMH_STATS_SIZE, false)) {
        pa.QuadPart = (LONGLONG)SM8750_RPMH_STATS_PA;
        gQcomSocStatsPage = MmMapIoSpaceEx(pa, SM8750_RPMH_STATS_SIZE, PAGE_READONLY | PAGE_NOCACHE);
    }
#ifndef NP05J_COORD_S0IX
    NpStdCoordInit();
#endif
    if (gRpmhDrv2Base == NULL &&
        NpXpuCheckMmioRange(NP05J_RPMH_DRV2_PHYS, NP05J_RPMH_DRV2_SIZE, true)) {
        pa.QuadPart = (LONGLONG)SM8750_APPS_RSC_DRV2;
        gRpmhDrv2Base = MmMapIoSpaceEx(pa, SM8750_APPS_RSC_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    }
    /* v6.22 Phase 0: always map 0x0C300000 (RO when EnableAossQmp==0, RW when !=0) for live QMP header snapshot */
    if (gAopMsgRamPage == NULL &&
        NpXpuCheckMmioRange(NP05J_AOP_MSGRAM_QMP_PHYS, NP05J_AOP_MSGRAM_QMP_SIZE, (gEnableAossQmp != 0U))) {
        pa.QuadPart = (LONGLONG)NP05J_AOP_MSGRAM_QMP_PHYS;
        gAopMsgRamPage = MmMapIoSpaceEx(
            pa,
            NP05J_AOP_MSGRAM_QMP_SIZE,
            (gEnableAossQmp != 0U ? PAGE_READWRITE : PAGE_READONLY) | PAGE_NOCACHE);
    }
    if (gEnableAossQmp != 0U && gIpccMprocPage == NULL &&
        NpXpuCheckMmioRange(NP05J_IPCC_MPROC_PHYS, NP05J_IPCC_MPROC_SIZE, true)) {
        pa.QuadPart = (LONGLONG)NP05J_IPCC_MPROC_PHYS;
        gIpccMprocPage = MmMapIoSpaceEx(pa, NP05J_IPCC_MPROC_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    }

    RtlZeroMemory(&gCoreHal, sizeof(gCoreHal));
    gCoreHal.Ctx     = NULL;
    gCoreHal.Read32  = QcPepHalRead32;
    gCoreHal.Write32 = QcPepHalWrite32;
    gCoreHal.Udelay  = QcPepHalUdelay;
    gCoreHal.Lock    = QcPepHalLock;
    gCoreHal.Unlock  = QcPepHalUnlock;

    if (gCmdDbPage != NULL) {
        (void)NpCmdDbInit(&gCoreCmdDb, gCmdDbPage, SM8750_CMDDB_SIZE);
    } else {
        RtlZeroMemory(&gCoreCmdDb, sizeof(gCoreCmdDb));
    }

    NpPepInitDefaultConfig(&cfg);
    cfg.RailArbiterDryRun    = gRailArbiterDryRun;
    cfg.EnableCoordS0ix      = gEnableCoordS0ix;
    cfg.EnableDynamicDdrRpmh = gEnableDynamicDdrRpmh;
    cfg.GpuSlumberPepMode    = gGpuSlumberPepMode;
    cfg.EnableAossQmp        = gEnableAossQmp;
    cfg.EnablePsciC4         = gEnablePsciC4Retention;
    cfg.LockIntSteerNoPark   = gLockIntSteerNoPark;

    (void)NpRpmhInit(&gCoreRpmh, &gCoreHal, (gRailArbiterDryRun != 0U && gEnableDynamicDdrRpmh == 0U));
    (void)NpRpmhRegisterBcmNode(&gCoreRpmh, &gCoreCmdDb, "MC0", 0U, 4U, 1000U, 16U, 4U);
    (void)NpRpmhRegisterBcmNode(&gCoreRpmh, &gCoreCmdDb, "SH0", 1U, 16U, 1000U, 16U, 2U);
    (void)NpRpmhRegisterBcmNode(&gCoreRpmh, &gCoreCmdDb, "CN0", 2U, 4U, 1000U, 4U, 1U);

    (void)NpRailArbiterInit(&gCoreRailArb, &gCoreRpmh, &gCoreCmdDb, (gRailArbiterDryRun != 0U));
    (void)NpBootSweeperInit(&gCoreSweeper, &gCoreRailArb, (gRailArbiterDryRun != 0U));
    (void)NpBootSweeperRunPass(&gCoreSweeper, NULL);
    (void)NpAcpiPrInit(&gCorePrBridge, &gCoreRailArb);
    (void)NpClkGdscInit(&gCoreClkMgr, &gCoreHal, gGpuSlumberPepMode);
    (void)NpPpmInit(&gCorePpm, &cfg, gEnablePsciC4Retention);
    (void)NpAeobParseBuffer(&gCoreAeob, kDefaultAeob, (uint32_t)(sizeof(kDefaultAeob) - 1U));
    if (!gCoreAeobGraph.Valid) {
        const uint8_t *smmcBuf = NULL;
        uint32_t smmcLen = 0U;
        NpAeobVclkInit(&gCoreAeobVclk);
        NpAeobGetDefaultSm8750Smmc(&smmcBuf, &smmcLen);
        if (NpAeobParseGraph(&gCoreAeobGraph, smmcBuf, smmcLen) == NP_OK) {
            gAeobGraphSource = 1U;
        }
    }
    (void)NpAossQmpInit(&gCoreQmp, &gCoreHal, (gEnableAossQmp != 0U && gIpccMprocPage != NULL));
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "[qcpep8750] AOSS QMP Phase0: en=%u mapped=%u ipcc=%u magic=0x%08x ver=%u mboxOff=0x%x mboxSz=0x%x uLink=0x%x mLinkAck=0x%x uCh=0x%x mChAck=0x%x valid=%u open=%u reused=%u\n",
        gEnableAossQmp,
        (gAopMsgRamPage != NULL) ? 1U : 0U,
        (gIpccMprocPage != NULL) ? 1U : 0U,
        gCoreQmp.LastSnapshot.Magic,
        gCoreQmp.LastSnapshot.Version,
        gCoreQmp.LastSnapshot.McoreMboxOffset,
        gCoreQmp.LastSnapshot.McoreMboxSize,
        gCoreQmp.LastSnapshot.UcoreLinkState,
        gCoreQmp.LastSnapshot.McoreLinkAck,
        gCoreQmp.LastSnapshot.UcoreChState,
        gCoreQmp.LastSnapshot.McoreChAck,
        gCoreQmp.LastSnapshot.HeaderValid ? 1U : 0U,
        gCoreQmp.ChannelOpen ? 1U : 0U,
        gCoreQmp.ReusedExistingChannel ? 1U : 0U);

    {
        KIRQL dpmIrql;
        KeAcquireSpinLock(&gDpmCoreLock, &dpmIrql);
        if (!gNativeCoreReady) {
            /* Pass NULL ClkMgr so GPU_CC/CX GDSC MMIO stays exclusively serialized under gGpuPowerLock */
            (void)NpDpmInit(&gCoreDpm, &gCoreHal, &gCorePrBridge, NULL, (gEnableCoordS0ix != 0U));
            if (gEnableCpussSleepStats != 0U && gQcomSocStatsPage != NULL) {
                (void)NpDpmReadSocResidency(&gCoreDpm, NULL);
            }
            gNativeCoreReady = TRUE;
        }
        KeReleaseSpinLock(&gDpmCoreLock, dpmIrql);
    }
}

static
VOID
Np05jTriggerDdrRescanImmediate(
    VOID
    )
{
    if ((gEnableDynamicDdrRpmh == 0U && gEnableDispCcPep == 0U) ||
        InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) != 0) {
        return;
    }
    InterlockedExchange(&gDdrRescanNeeded, 1);
    if (InterlockedCompareExchangePointer((PVOID volatile *)&gDdrWorkItem, NULL, NULL) != NULL) {
        LONGLONG now100ns = (LONGLONG)KeQueryInterruptTime();
        InterlockedExchange64(&gLastDdrTime100ns, now100ns);
        if (KeGetCurrentIrql() <= DISPATCH_LEVEL &&
            InterlockedCompareExchange(&gDdrTimerIsSlowDown, 0, 1) == 1 &&
            KeCancelTimer(&gDdrDebounceTimer)) {
            if (!KeInsertQueueDpc(&gDdrDpc, NULL, NULL)) {
                InterlockedExchange(&gDdrWorkQueued, 0);
            }
            return;
        }
        if (InterlockedCompareExchange(&gDdrWorkQueued, 1, 0) == 0) {
            if (!KeInsertQueueDpc(&gDdrDpc, NULL, NULL)) {
                InterlockedExchange(&gDdrWorkQueued, 0);
            }
        }
    }
}

static
ULONG
Np05jReadDomainCurMhz(
    _In_ ULONG Dom
    );

static
VOID
Np05jFillPowerProfileStatusSnapshot(
    _Out_ NP05J_PEP_POWER_PROFILE_STATUS *OutStatus
    )
{
    NP05J_POWER_ARB_INPUT in;
    NP05J_POWER_ARB_OUTPUT arb;
    KIRQL oldIrql;
    ULONG seq, winEpm, extraFlags, manProf, gameProf;
    ULONG dom0Cur = 0U, dom1Cur = 0U;
    uint32_t cap0 = 0U, cap1 = 0U;

    RtlZeroMemory(OutStatus, sizeof(*OutStatus));
    RtlZeroMemory(&in, sizeof(in));

    KeAcquireSpinLock(&gPowerProfileLock, &oldIrql);
    in.WinEffectiveMode   = (uint32_t)gWinEffectiveMode;
    in.EnergySaverOn      = (gPowerSavingStatus != 0 || gEnergySaverStatus != 0) ? 1U : 0U;
    in.IsDcPower          = (gIsDcPower != 0) ? 1U : 0U;
    in.ManualLockActive   = (gManualLockActive != 0) ? 1U : 0U;
    in.ManualProfile      = (uint32_t)gManualProfile;
    in.GameSwitchActive   = (gGameSwitchActive != 0) ? 1U : 0U;
    in.GameSwitchProfile  = (uint32_t)gGameSwitchProfile;
    in.DisplayOff         = (InterlockedCompareExchange(&gModernStandbyActive, 0, 0) != 0) ? 1U : 0U;
    in.LockIntSteerNoPark = (gLockIntSteerNoPark != 0U) ? 1U : 0U;
    in.Kep5AntiVgicActive = (gKep5AntiVgicActive != 0U) ? 1U : 0U;
    seq        = (ULONG)gPowerProfileSeq;
    winEpm     = (ULONG)gWinEffectiveMode;
    manProf    = (ULONG)gManualProfile;
    gameProf   = (ULONG)gGameSwitchProfile;
    extraFlags = ((in.GameSwitchActive != 0U) ? NP05J_POWER_FLAG_GAMESWITCH_ACTIVE : 0U) |
                 ((in.ManualLockActive != 0U) ? NP05J_POWER_FLAG_MANUAL_LOCK_ACTIVE : 0U) |
                 ((gWinEpmRegistered != 0)    ? NP05J_POWER_FLAG_WIN_EPM_REGISTERED : 0U);
    Np05jPowerProfileArbitrate(&in, &arb);
    KeReleaseSpinLock(&gPowerProfileLock, oldIrql);

    if (InterlockedCompareExchange(&gScmiPepReady, 0, 0) != 0) {
        dom0Cur = Np05jReadDomainCurMhz(0U);
        dom1Cur = Np05jReadDomainCurMhz(1U);
        for (ULONG d = 0U; d < NP05J_SCMI_DOMAINS; d++) {
            NP05J_SCMI_DOMAIN_STATE *ds = &gDom[d];
            if (ds->Ready && ds->MaxFreqMhz > ds->MinFreqMhz) {
                uint32_t cMhz = 0U, fMhz = 0U;
                (void)Np05jApplyCpuDomainBoundsMhz(
                    ds->MaxFreqMhz, ds->MinFreqMhz, ds->MaxFreqMhz,
                    (uint32_t)InterlockedCompareExchange(&ds->ThermalCapPct, 0, 0),
                    (uint32_t)InterlockedCompareExchange(&gProfDomCapPct[d], 0, 0),
                    (uint32_t)InterlockedCompareExchange(&gProfDomMaxMhz[d], 0, 0),
                    (uint32_t)InterlockedCompareExchange(&gProfDomFloorPct[d], 0, 0),
                    in.DisplayOff,
                    (d == 0U) ? gStandbyPerfCapPct : gStandbyPrimeCapPct,
                    (InterlockedCompareExchange(&gBclCriticalActive, 0, 0) != 0) ? 1U : 0U,
                    (d == 0U) ? 75U : 65U,
                    &cMhz, &fMhz);
                if (d == 0U) cap0 = cMhz; else cap1 = cMhz;
            }
        }
    }

    Np05jFillPowerProfileMsg(
        &arb, seq, winEpm, extraFlags,
        (uint16_t)(dom0Cur & 0xFFFFU),
        (uint16_t)(dom1Cur & 0xFFFFU),
        &OutStatus->Msg);
    OutStatus->ManualProfile       = manProf;
    OutStatus->GameSwitchProfile   = gameProf;
    OutStatus->ActiveDdrMhz        = (uint32_t)InterlockedCompareExchange(&gLastDdrMhz, 0, 0);
    OutStatus->ActiveShubMhz       = (uint32_t)InterlockedCompareExchange(&gLastShubMhz, 0, 0);
    OutStatus->Dom0CapMhz          = cap0;
    OutStatus->Dom1CapMhz          = cap1;
    OutStatus->CallbackNotifyCount = (uint32_t)InterlockedCompareExchange(&gPowerProfileCbNotifyCount, 0, 0);
    OutStatus->WinEpmCallbackCount = (uint32_t)InterlockedCompareExchange(&gWinEpmCbCount, 0, 0);
}

static
VOID
Np05jRecomputeAndPublishPowerProfile(
    _In_ BOOLEAN ForceNotify
    )
{
    NP05J_POWER_ARB_INPUT in;
    NP05J_POWER_ARB_OUTPUT arb;
    NP05J_POWER_PROFILE_MSG msg;
    PCALLBACK_OBJECT cb = NULL;
    KIRQL oldIrql;
    BOOLEAN changed = FALSE;
    ULONG extraFlags = 0U;

    RtlZeroMemory(&in, sizeof(in));
    RtlZeroMemory(&msg, sizeof(msg));

    KeAcquireSpinLock(&gPowerProfileLock, &oldIrql);
    in.WinEffectiveMode   = (uint32_t)gWinEffectiveMode;
    in.EnergySaverOn      = (gPowerSavingStatus != 0 || gEnergySaverStatus != 0) ? 1U : 0U;
    in.IsDcPower          = (gIsDcPower != 0) ? 1U : 0U;
    in.ManualLockActive   = (gManualLockActive != 0) ? 1U : 0U;
    in.ManualProfile      = (uint32_t)gManualProfile;
    in.GameSwitchActive   = (gGameSwitchActive != 0) ? 1U : 0U;
    in.GameSwitchProfile  = (uint32_t)gGameSwitchProfile;
    in.DisplayOff         = (InterlockedCompareExchange(&gModernStandbyActive, 0, 0) != 0) ? 1U : 0U;
    in.LockIntSteerNoPark = (gLockIntSteerNoPark != 0U) ? 1U : 0U;
    in.Kep5AntiVgicActive = (gKep5AntiVgicActive != 0U) ? 1U : 0U;

    Np05jPowerProfileArbitrate(&in, &arb);

    extraFlags = ((in.GameSwitchActive != 0U) ? NP05J_POWER_FLAG_GAMESWITCH_ACTIVE : 0U) |
                 ((in.ManualLockActive != 0U) ? NP05J_POWER_FLAG_MANUAL_LOCK_ACTIVE : 0U) |
                 ((gWinEpmRegistered != 0)    ? NP05J_POWER_FLAG_WIN_EPM_REGISTERED : 0U);

    if (!gHasLastPowerProfileMsg ||
        gLastPowerProfileMsg.EffectiveProfile != arb.EffectiveProfile ||
        gLastPowerProfileMsg.ActiveSource     != arb.ActiveSource ||
        gLastPowerProfileMsg.WinEffectiveMode != in.WinEffectiveMode ||
        gLastPowerProfileMsg.IsDcPower        != arb.IsDcPower ||
        gLastPowerProfileMsg.EnergySaverOn    != arb.EnergySaverOn ||
        gLastPowerProfileMsg.DisplayOff       != arb.DisplayOff ||
        ((gLastPowerProfileMsg.Flags & (NP05J_POWER_FLAG_LOCK_NO_PARK | NP05J_POWER_FLAG_KEP5_ACTIVE)) !=
         ((arb.LockIntSteerNoPark ? NP05J_POWER_FLAG_LOCK_NO_PARK : 0U) |
          (arb.Kep5AntiVgicActive ? NP05J_POWER_FLAG_KEP5_ACTIVE : 0U))) ||
        gLastPowerProfileMsg.Dom0CapPct       != (uint16_t)arb.Bounds.Dom0CapPct ||
        gLastPowerProfileMsg.Dom1CapPct       != (uint16_t)arb.Bounds.Dom1CapPct ||
        gLastPowerProfileMsg.Mc0MaxMhz        != (uint16_t)arb.Bounds.Mc0MaxMhz ||
        gLastPowerProfileMsg.GpuFreqMinPstate != (uint8_t)arb.Bounds.GpuFreqMinPstate ||
        gLastPowerProfileMsg.GpuFreqMaxPstate != (uint8_t)arb.Bounds.GpuFreqMaxPstate ||
        gLastPowerProfileMsg.GpuBwMaxPstate   != (uint8_t)arb.Bounds.GpuBwMaxPstate) {
        changed = TRUE;
        gPowerProfileSeq++;
    }

    InterlockedExchange(&gPerfProfile,        (LONG)arb.EffectiveProfile);
    InterlockedExchange(&gPowerActiveSource,  (LONG)arb.ActiveSource);
    InterlockedExchange(&gProfDomCapPct[0],   (LONG)arb.Bounds.Dom0CapPct);
    InterlockedExchange(&gProfDomFloorPct[0], (LONG)arb.Bounds.Dom0FloorPct);
    InterlockedExchange(&gProfDomMaxMhz[0],   (LONG)arb.Bounds.Dom0MaxMhz);
    InterlockedExchange(&gProfDomCapPct[1],   (LONG)arb.Bounds.Dom1CapPct);
    InterlockedExchange(&gProfDomFloorPct[1], (LONG)arb.Bounds.Dom1FloorPct);
    InterlockedExchange(&gProfDomMaxMhz[1],   (LONG)arb.Bounds.Dom1MaxMhz);
    InterlockedExchange(&gProfMc0MinMhz,      (LONG)arb.Bounds.Mc0MinMhz);
    InterlockedExchange(&gProfMc0MaxMhz,      (LONG)arb.Bounds.Mc0MaxMhz);
    InterlockedExchange(&gProfSh0MinMhz,      (LONG)arb.Bounds.Sh0MinMhz);
    InterlockedExchange(&gProfSh0MaxMhz,      (LONG)arb.Bounds.Sh0MaxMhz);
    InterlockedExchange(&gProfGpuFreqMin,     (LONG)arb.Bounds.GpuFreqMinPstate);
    InterlockedExchange(&gProfGpuFreqMax,     (LONG)arb.Bounds.GpuFreqMaxPstate);
    InterlockedExchange(&gProfGpuBwMin,       (LONG)arb.Bounds.GpuBwMinPstate);
    InterlockedExchange(&gProfGpuBwMax,       (LONG)arb.Bounds.GpuBwMaxPstate);

    Np05jFillPowerProfileMsg(
        &arb, (uint32_t)gPowerProfileSeq, in.WinEffectiveMode, extraFlags, 0U, 0U, &msg);
    gLastPowerProfileMsg    = msg;
    gHasLastPowerProfileMsg = TRUE;

    if ((changed || ForceNotify) && gPowerProfileCbGlobal != NULL) {
        cb = gPowerProfileCbGlobal;
        ObReferenceObject(cb);
    }
    KeReleaseSpinLock(&gPowerProfileLock, oldIrql);

    if (changed || ForceNotify) {
        if (InterlockedCompareExchange(&gScmiPepReady, 0, 0) != 0) {
            msg.Dom0CurMhz = (uint16_t)(Np05jReadDomainCurMhz(0U) & 0xFFFFU);
            msg.Dom1CurMhz = (uint16_t)(Np05jReadDomainCurMhz(1U) & 0xFFFFU);
        }
        if (cb != NULL) {
            if (KeGetCurrentIrql() <= DISPATCH_LEVEL) {
                InterlockedIncrement(&gPowerProfileCbNotifyCount);
                ExNotifyCallback(cb, &msg, NULL);
            }
            ObDereferenceObject(cb);
        }
        if (gDisablePpmForCpc == 0U && InterlockedCompareExchange(&gScmiPepReady, 0, 0) != 0) {
            for (ULONG d = 0U; d < NP05J_SCMI_DOMAINS; d++) {
                NP05J_SCMI_DOMAIN_STATE *ds = &gDom[d];
                if (ds->Ready && ds->SetReg != NULL) {
                    LONG osReq = InterlockedCompareExchange(&ds->OsRequestedMhz, 0, 0);
                    ULONG targetMhz = (osReq > 0) ? (ULONG)osReq : ds->NominalFreqMhz;
                    Np05jApplyScmiDomainFreqMhz(d, targetMhz);
                }
            }
        }
        Np05jTriggerDdrRescanImmediate();
        Np05jPublishPldPepLimits();
    } else if (cb != NULL) {
        ObDereferenceObject(cb);
    }
}

static
VOID
Np05jWinEffectivePowerModeCb(
    _In_ ULONG Mode,
    _In_opt_ PVOID Context
    )
{
    KIRQL oldIrql;
    UNREFERENCED_PARAMETER(Context);

    InterlockedIncrement(&gWinEpmCbCount);
    KeAcquireSpinLock(&gPowerProfileLock, &oldIrql);
    gWinEffectiveMode = (LONG)Mode;
    KeReleaseSpinLock(&gPowerProfileLock, oldIrql);
    Np05jRecomputeAndPublishPowerProfile(FALSE);
}

static
NTSTATUS
Np05jAcDcPowerSettingCb(
    _In_ LPCGUID SettingGuid,
    _In_reads_bytes_(ValueLength) PVOID Value,
    _In_ ULONG ValueLength,
    _Inout_opt_ PVOID Context
    )
{
    UNREFERENCED_PARAMETER(SettingGuid);
    UNREFERENCED_PARAMETER(Context);
    if (Value != NULL && ValueLength >= sizeof(ULONG)) {
        /* GUID_ACDC_POWER_SOURCE: 0=AC, 1=DC, 2=Short-term DC */
        LONG isDc = (*(const ULONG *)Value != 0U) ? 1L : 0L;
        KIRQL oldIrql;
        KeAcquireSpinLock(&gPowerProfileLock, &oldIrql);
        gIsDcPower = isDc;
        KeReleaseSpinLock(&gPowerProfileLock, oldIrql);
        Np05jRecomputeAndPublishPowerProfile(FALSE);
    }
    return STATUS_SUCCESS;
}

static
NTSTATUS
Np05jPowerSavingSettingCb(
    _In_ LPCGUID SettingGuid,
    _In_reads_bytes_(ValueLength) PVOID Value,
    _In_ ULONG ValueLength,
    _Inout_opt_ PVOID Context
    )
{
    UNREFERENCED_PARAMETER(SettingGuid);
    UNREFERENCED_PARAMETER(Context);
    if (Value != NULL && ValueLength >= sizeof(ULONG)) {
        LONG saver = (*(const ULONG *)Value != 0U) ? 1L : 0L;
        KIRQL oldIrql;
        KeAcquireSpinLock(&gPowerProfileLock, &oldIrql);
        gPowerSavingStatus = saver;
        KeReleaseSpinLock(&gPowerProfileLock, oldIrql);
        Np05jRecomputeAndPublishPowerProfile(FALSE);
    }
    return STATUS_SUCCESS;
}

static
NTSTATUS
Np05jEnergySaverSettingCb(
    _In_ LPCGUID SettingGuid,
    _In_reads_bytes_(ValueLength) PVOID Value,
    _In_ ULONG ValueLength,
    _Inout_opt_ PVOID Context
    )
{
    UNREFERENCED_PARAMETER(SettingGuid);
    UNREFERENCED_PARAMETER(Context);
    if (Value != NULL && ValueLength >= sizeof(ULONG)) {
        /* ENERGY_SAVER_STATUS: 0=Off, 1=Standard, 2=HighSavings */
        LONG saver = (*(const ULONG *)Value != 0U) ? 1L : 0L;
        KIRQL oldIrql;
        KeAcquireSpinLock(&gPowerProfileLock, &oldIrql);
        gEnergySaverStatus = saver;
        KeReleaseSpinLock(&gPowerProfileLock, oldIrql);
        Np05jRecomputeAndPublishPowerProfile(FALSE);
    }
    return STATUS_SUCCESS;
}

#ifdef NP05J_OLED_STANDBY
#include "../Common/Np05jOledWorker.h"
#else
static __inline VOID Np05jScheduleUar1Telemetry(VOID);

static
VOID
Np05jStandbyDiagTimerFunc(
    _In_ WDFTIMER Timer
    )
{
    UNREFERENCED_PARAMETER(Timer);
    if (InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) != 0 ||
        InterlockedCompareExchange(&gModernStandbyActive, 0, 0) == 0 ||
        !gNativeCoreReady ||
        gQcomSocStatsPage == NULL) {
        return;
    }

    {
        ULONG c0 = (ULONG)InterlockedCompareExchange(&gDispComp0FState, 0, 0) & 0xFFU;
        ULONG c1 = gGpuComp1FState & 0xFFU;
        ULONG c2 = gVideoComp2FState & 0xFFU;
        ULONG c8 = gDpComp8FState & 0xFFU;
        InterlockedExchange(&gSbCompPack, (LONG)(c0 | (c1 << 8) | (c2 << 16) | (c8 << 24)));
    }

    if (gRpmhDrv2Base != NULL) {
        PUCHAR tcs3 = (PUCHAR)gRpmhDrv2Base + NP05J_RPMH_TCS_OFFSET + (3U * NP05J_RPMH_TCS_DISTANCE);
        InterlockedExchange(&gSbRscTcs3Ctrl, (LONG)READ_REGISTER_ULONG((PULONG)(tcs3 + NP05J_TCS_CONTROL_OFF)));
        InterlockedExchange(&gSbRscTcs3Stat, (LONG)READ_REGISTER_ULONG((PULONG)(tcs3 + NP05J_TCS_STATUS_OFF)));
        InterlockedExchange(&gSbRscTcs3En,   (LONG)READ_REGISTER_ULONG((PULONG)(tcs3 + NP05J_TCS_CMD_ENABLE_OFF)));
    }

    /* 1. Ask AOP via QMP for live in-Standby 26-DRV CX votes */
    if (NpAossQmpSendRaw(&gCoreQmp, "{class: misc_debug, res: cx_vote}") == NP_OK) {
        volatile const UCHAR *raw = (volatile const UCHAR *)gQcomSocStatsPage;
        ULONG entryCnt = READ_REGISTER_ULONG((PULONG)(raw + 0xBCU));
        if (entryCnt > 0U && entryCnt < 21U) {
            ULONG vbase = 0xC0U + (entryCnt * 16U);
            if (vbase + 28U <= SM8750_RPMH_STATS_SIZE) {
                UCHAR v[28];
                for (ULONG i = 0U; i < 28U; i += 4U) {
                    ULONG w = READ_REGISTER_ULONG((PULONG)(raw + vbase + i));
                    v[i + 0U] = (UCHAR)(w & 0xFFU);
                    v[i + 1U] = (UCHAR)((w >> 8) & 0xFFU);
                    v[i + 2U] = (UCHAR)((w >> 16) & 0xFFU);
                    v[i + 3U] = (UCHAR)((w >> 24) & 0xFFU);
                }
                InterlockedExchange(&gSbCxPack0, (LONG)((ULONG)v[0] | ((ULONG)v[2] << 8) | ((ULONG)v[5] << 16) | ((ULONG)v[9] << 24)));
                InterlockedExchange(&gSbCxPack1, (LONG)((ULONG)v[10] | ((ULONG)v[11] << 8) | ((ULONG)v[17] << 16) | ((ULONG)v[18] << 24)));
                InterlockedExchange(&gSbCxPack2, (LONG)((ULONG)v[22] | ((ULONG)v[23] << 8) | ((ULONG)v[24] << 16) | ((entryCnt & 0xFFU) << 24)));
            }
        }
    }

    /* 2. Ask AOP via QMP for live in-Standby 26-DRV DDR votes */
    if (NpAossQmpSendRaw(&gCoreQmp, "{class: ddr, res: drvs_ddr_votes}") == NP_OK) {
        volatile const UCHAR *raw = (volatile const UCHAR *)gQcomSocStatsPage;
        ULONG entryCnt = READ_REGISTER_ULONG((PULONG)(raw + 0xBCU));
        if (entryCnt > 0U && entryCnt < 21U) {
            ULONG vbase = 0xC0U + (entryCnt * 16U);
            if (vbase + (28U * 4U) <= SM8750_RPMH_STATS_SIZE) {
                InterlockedExchange(&gSbDdrHlosRaw,  (LONG)READ_REGISTER_ULONG((PULONG)(raw + vbase + (2U * 4U))));
                InterlockedExchange(&gSbDdrAudioRaw, (LONG)READ_REGISTER_ULONG((PULONG)(raw + vbase + (5U * 4U))));
                InterlockedExchange(&gSbDdrGpuRaw,   (LONG)READ_REGISTER_ULONG((PULONG)(raw + vbase + (9U * 4U))));
            }
        }
    }

    InterlockedIncrement(&gSbSnapCount);
    Np05jScheduleUar1Telemetry();
}

static
VOID
Np05jModernStandbyNotifyWorker(
    _In_ WDFWORKITEM Work
    )
{
    PNP05J_PEP_CONTEXT ctx = GetPepContext(WdfWorkItemGetParentObject(Work));
    if (ctx == NULL) {
        return;
    }

    for (;;) {
        KIRQL oldIrql;
        ULONG target;
        PCALLBACK_OBJECT cb;

        KeAcquireSpinLock(&ctx->ModernStandbyNotifyLock, &oldIrql);
        target = ctx->ModernStandbyTarget;
        if (ctx->ModernStandbyNotifyStopping ||
            ctx->ModernStandbyApplied == target ||
            InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) != 0) {
            ctx->ModernStandbyNotifyQueued = FALSE;
            KeReleaseSpinLock(&ctx->ModernStandbyNotifyLock, oldIrql);
            return;
        }
        ctx->ModernStandbyApplied = target;
        cb = gModernStandbyCbGlobal;
        if (cb != NULL) {
            ObReferenceObject(cb);
        }
        KeReleaseSpinLock(&ctx->ModernStandbyNotifyLock, oldIrql);

        if (cb != NULL) {
            /* Authentic Qualcomm \Callback\QcModernStandby ABI (verified live on silicon + qcpep8480 @ 0x146969168,
             * qcsubsys8480 @ 0x14000ceb0 where SMP2P 0x1000=APPS_AWAKE & 0x0=APPS_ASLEEP, qcpmicglink8480 @ 0x14000dc14
             * where w1=1 Active & w1=2 Standby): Argument1 is a 16-byte QC_PEP_MODERN_STANDBY_PAYLOAD* with
             * State: 0 = Active / Exit Standby, 1 = Modern Standby Engaged. Dispatched asynchronously on a
             * coalescing PASSIVE_LEVEL work item so third-party listeners can NEVER stall Modern Standby wake. */
            QC_PEP_MODERN_STANDBY_PAYLOAD localPayload;
            localPayload.Version   = 1U;
            localPayload.State     = target;
            localPayload.Reserved0 = 0U;
            localPayload.Reserved1 = 0U;
            if (KeGetCurrentIrql() <= DISPATCH_LEVEL) {
                ExNotifyCallback(cb, &localPayload, NULL);
            }
            ObDereferenceObject(cb);
        }
        if (ctx->StandbyDiagTimer != NULL) {
            if (target != 0U) {
                (VOID)WdfTimerStart(ctx->StandbyDiagTimer, WDF_REL_TIMEOUT_IN_MS(5000));
            } else {
                (VOID)WdfTimerStop(ctx->StandbyDiagTimer, FALSE);
            }
        }
    }
}

static
NTSTATUS
Np05jModernStandbyPowerSettingCb(
    _In_                        LPCGUID SettingGuid,
    _In_reads_bytes_(ValueLength) PVOID Value,
    _In_                        ULONG   ValueLength,
    _Inout_opt_                 PVOID   Context
    )
{
    PNP05J_PEP_CONTEXT ctx = (PNP05J_PEP_CONTEXT)Context;
    UNREFERENCED_PARAMETER(SettingGuid);
    if (Value != NULL && ValueLength >= sizeof(ULONG)) {
        /* GUID_CONSOLE_DISPLAY_STATE: 0=Display Off (Standby engaged=1), 1=On / 2=Dimmed (Active=0) */
        ULONG engaged = (*(const ULONG *)Value == 0U) ? 1U : 0U;
        LONG prev = InterlockedExchange(&gModernStandbyActive, (LONG)engaged);
        if (engaged != 0U && prev == 0L) {
            InterlockedIncrement(&gStandbyEnterCount);
        } else if (engaged == 0U && prev != 0L) {
            InterlockedIncrement(&gStandbyExitCount);
        }
        gModernStandbyPayload.Version   = 1U;
        gModernStandbyPayload.Reserved0 = 0U;
        gModernStandbyPayload.Reserved1 = 0U;
        InterlockedExchange((volatile LONG *)&gModernStandbyPayload.State, (LONG)engaged);

        /* Immediately enforce Standby CPU floor on entry and restore Nominal/OS request on wake */
        if (gDisablePpmForCpc == 0U && InterlockedCompareExchange(&gScmiPepReady, 0, 0) != 0) {
            for (ULONG d = 0U; d < NP05J_SCMI_DOMAINS; d++) {
                NP05J_SCMI_DOMAIN_STATE *ds = &gDom[d];
                if (ds->Ready && ds->SetReg != NULL) {
                    ULONG targetMhz;
                    if (engaged != 0U) {
                        targetMhz = ds->MinFreqMhz;
                    } else {
                        LONG osReq = InterlockedCompareExchange(&ds->OsRequestedMhz, 0, 0);
                        targetMhz = (osReq > 0) ? (ULONG)osReq : ds->NominalFreqMhz;
                    }
                    Np05jApplyScmiDomainFreqMhz(d, targetMhz);
                }
            }
        }
        if (engaged != (ULONG)(prev != 0L ? 1U : 0U)) {
            Np05jTriggerDdrRescanImmediate();
        }
        Np05jRecomputeAndPublishPowerProfile(engaged != (ULONG)(prev != 0L ? 1U : 0U));

        /* Offload third-party \Callback\QcModernStandby listeners to coalescing work item
         * so GUID_CONSOLE_DISPLAY_STATE returns to PopBroadcastPowerSetting in < 0.1 ms. */
        if (ctx != NULL && ctx->ModernStandbyNotifyWork != NULL && gModernStandbyCbGlobal != NULL) {
            KIRQL oldIrql;
            BOOLEAN enqueue = FALSE;
            KeAcquireSpinLock(&ctx->ModernStandbyNotifyLock, &oldIrql);
            if (!ctx->ModernStandbyNotifyStopping) {
                ctx->ModernStandbyTarget = engaged;
                if (ctx->ModernStandbyApplied != engaged && !ctx->ModernStandbyNotifyQueued) {
                    ctx->ModernStandbyNotifyQueued = TRUE;
                    enqueue = TRUE;
                }
            }
            KeReleaseSpinLock(&ctx->ModernStandbyNotifyLock, oldIrql);
            if (enqueue) {
                WdfWorkItemEnqueue(ctx->ModernStandbyNotifyWork);
            }
        }
    }
    return STATUS_SUCCESS;
}
#endif

DRIVER_INITIALIZE DriverEntry;
EVT_WDF_DRIVER_DEVICE_ADD Np05jPepEvtDeviceAdd;
EVT_WDF_DEVICE_PREPARE_HARDWARE Np05jPepEvtPrepareHardware;
EVT_WDF_DEVICE_RELEASE_HARDWARE Np05jPepEvtReleaseHardware;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL Np05jPepEvtIoDeviceControl;

static
NTSTATUS
Np05jPepInitSmemAndCallbacks(
    _In_    WDFDEVICE          Device,
    _Inout_ PNP05J_PEP_CONTEXT Ctx
    )
{
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING name;

    UNREFERENCED_PARAMETER(Device);

    if (Ctx->CallbacksInitialized) {
        return STATUS_SUCCESS;
    }

    /* 1. Map SM8750 SMEM region (0x81D00000, 2 MiB, NonCached) for EL1 diagnostic access */
    Ctx->SmemPa.QuadPart = (LONGLONG)SM8750_SMEM_PHYS_BASE;
    Ctx->SmemSize = SM8750_SMEM_SIZE;
    Ctx->SmemVa = MmMapIoSpaceEx(
        Ctx->SmemPa,
        Ctx->SmemSize,
        PAGE_READWRITE | PAGE_NOCACHE
    );
    if (Ctx->SmemVa == NULL) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[Np05jStubPep] MmMapIoSpaceEx(SMEM 0x%llx) failed; continuing without SMEM VA\n",
            SM8750_SMEM_PHYS_BASE));
    } else {
        gSmemVaGlobal = Ctx->SmemVa;
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[Np05jStubPep] Mapped SM8750 SMEM PA=0x%llx Size=0x%lx -> VA=%p\n",
            SM8750_SMEM_PHYS_BASE, Ctx->SmemSize, Ctx->SmemVa));
    }

    /* 1b. Map SM8750 PLD_PEP power-limit shared memory (0x819F6000, 24 KiB, NonCached) */
    Ctx->PldPepPa.QuadPart = (LONGLONG)SM8750_PLD_PEP_PHYS_BASE;
    Ctx->PldPepSize = SM8750_PLD_PEP_SIZE;
    Ctx->PldPepVa = MmMapIoSpaceEx(
        Ctx->PldPepPa,
        Ctx->PldPepSize,
        PAGE_READWRITE | PAGE_NOCACHE
    );
    if (Ctx->PldPepVa == NULL) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[Np05jStubPep] MmMapIoSpaceEx(PLD_PEP 0x%llx) failed; continuing without PLD_PEP telemetry\n",
            SM8750_PLD_PEP_PHYS_BASE));
    } else {
        KIRQL oldIrql;
        PULONG words = (PULONG)Ctx->PldPepVa;
        for (ULONG i = 0; i < (ULONG)(sizeof(NP05J_PLD_PEP_SHM) / sizeof(ULONG)); i++) {
            WRITE_REGISTER_ULONG(words + i, 0U);
        }
        KeAcquireSpinLock(&gPldPepLock, &oldIrql);
        gPldPepVa  = (volatile NP05J_PLD_PEP_SHM *)Ctx->PldPepVa;
        gPldPepSeq = 0U;
        KeReleaseSpinLock(&gPldPepLock, oldIrql);
        Np05jPublishPldPepLimits();
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[Np05jStubPep] Mapped SM8750 PLD_PEP PA=0x%llx Size=0x%lx -> VA=%p\n",
            SM8750_PLD_PEP_PHYS_BASE, Ctx->PldPepSize, Ctx->PldPepVa));
    }

    /* 2. Create \Callback\DriverQCSMEMIF object early (owned/notified by qcglink8480.sys) */
    RtlInitUnicodeString(&name, L"\\Callback\\DriverQCSMEMIF");
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    (VOID)ExCreateCallback(&Ctx->SmemCallbackObj, &oa, TRUE, TRUE);
    Ctx->SmemCallbackReg = NULL;

    /* 3. Create \Callback\FootswitchState (expected by qcdxkm8480 / qceva8480 / audio) */
    RtlInitUnicodeString(&name, L"\\Callback\\FootswitchState");
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    if (NT_SUCCESS(ExCreateCallback(&Ctx->FootswitchCallbackObj, &oa, TRUE, TRUE))) {
        gFootswitchCbGlobal = Ctx->FootswitchCallbackObj;
    }

    /* 4. Create \Callback\QcModernStandby (expected by PMIC-GLink / Thermal / Sensors) */
    RtlInitUnicodeString(&name, L"\\Callback\\QcModernStandby");
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    if (NT_SUCCESS(ExCreateCallback(&Ctx->ModernStandbyCallbackObj, &oa, TRUE, TRUE))) {
        gModernStandbyCbGlobal = Ctx->ModernStandbyCallbackObj;
    }

    /* 4b. Create \Callback\QcDeepStandby (qcbluetooth8480 FUN_14000dee0) & \Callback\pmicGlinkSMEMUpdatedCB */
    RtlInitUnicodeString(&name, L"\\Callback\\QcDeepStandby");
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    (VOID)ExCreateCallback(&Ctx->DeepStandbyCallbackObj, &oa, TRUE, TRUE);

    RtlInitUnicodeString(&name, L"\\Callback\\pmicGlinkSMEMUpdatedCB");
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    (VOID)ExCreateCallback(&Ctx->PmicSmemUpdatedCallbackObj, &oa, TRUE, TRUE);

    /* 4c. Register \Callback\BatteryManagerBCLCriticalCB listener (Qcfgbcl8480 -> brownout protection) */
    RtlInitUnicodeString(&name, L"\\Callback\\BatteryManagerBCLCriticalCB");
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NT_SUCCESS(ExCreateCallback(&Ctx->BclCallbackObj, &oa, TRUE, TRUE)) &&
        Ctx->BclCallbackObj != NULL) {
        Ctx->BclCallbackReg = ExRegisterCallback(Ctx->BclCallbackObj, Np05jPepBclCriticalCallback, NULL);
    }

#ifdef NP05J_OLED_STANDBY
    NpStandbySubscribe(Device, Ctx);
#else
    /* 4d. Subscribe to GUID_CONSOLE_DISPLAY_STATE to accurately drive \Callback\QcModernStandby */
    {
        KIRQL msIrql;
        KeAcquireSpinLock(&Ctx->ModernStandbyNotifyLock, &msIrql);
        Ctx->ModernStandbyNotifyStopping = FALSE;
        KeReleaseSpinLock(&Ctx->ModernStandbyNotifyLock, msIrql);
    }
    (VOID)PoRegisterPowerSettingCallback(
        NULL,
        &NP05J_GUID_CONSOLE_DISPLAY_STATE,
        Np05jModernStandbyPowerSettingCb,
        Ctx,
        &Ctx->ModernStandbyPowerReg
    );
#endif
    /* 5. Create & register \Callback\Np05jThermalCap (coordinates DVFS caps with Np05jThermalPerf) */
    RtlInitUnicodeString(&name, NP05J_THERMAL_CAP_CALLBACK_NAME);
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NT_SUCCESS(ExCreateCallback(&Ctx->ThermalCapCallbackObj, &oa, TRUE, TRUE)) &&
        Ctx->ThermalCapCallbackObj != NULL) {
        Ctx->ThermalCapCallbackReg = ExRegisterCallback(
            Ctx->ThermalCapCallbackObj,
            Np05jPepThermalCapCallback,
            NULL
        );
    }

    /* 6. Subscribe to \Callback\Np05jBclEvent (Np05jChargeBypass v3.0+ BCL notifications) */
    RtlInitUnicodeString(&name, L"\\Callback\\Np05jBclEvent");
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NT_SUCCESS(ExCreateCallback(&gNp05jBclCbObj, &oa, TRUE, TRUE)) &&
        gNp05jBclCbObj != NULL) {
        gNp05jBclCbReg = ExRegisterCallback(
            gNp05jBclCbObj,
            Np05jPepNativeBclCallback,
            NULL
        );
    }

    /* 7. Create & register \Callback\Np05jRpmhSubmit for arbitrated DRV2 TCS access */
    RtlInitUnicodeString(&name, NP05J_RPMH_SUBMIT_CALLBACK_NAME);
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NT_SUCCESS(ExCreateCallback(&Ctx->RpmhSubmitCallbackObj, &oa, TRUE, TRUE)) &&
        Ctx->RpmhSubmitCallbackObj != NULL) {
        Ctx->RpmhSubmitCallbackReg = ExRegisterCallback(
            Ctx->RpmhSubmitCallbackObj,
            Np05jRpmhSubmitCallback,
            NULL
        );
    }

    /* 7b. Subscribe to \Callback\Np05jPowerAction (early S5 PowerAction latch from leaf ACPI\NUBI0501) */
    if (gPowerActionCbObj == NULL) {
        RtlInitUnicodeString(&name, NP05J_POWER_ACTION_CALLBACK_NAME);
        InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
        if (NT_SUCCESS(ExCreateCallback(&gPowerActionCbObj, &oa, TRUE, TRUE)) &&
            gPowerActionCbObj != NULL) {
            gPowerActionCbReg = ExRegisterCallback(
                gPowerActionCbObj,
                Np05jPowerActionCallback,
                NULL
            );
        }
    }

    /* 8. Native SM8750 ("sun") Power Profile Controller (v6.12.23.0):
     *    Create \Callback\Np05jPowerProfile, subscribe to AC/DC + Energy/Power Saver +
     *    Windows 11 PoRegisterForEffectivePowerModeNotifications(V2) via MmGetSystemRoutineAddress. */
    RtlInitUnicodeString(&name, NP05J_POWER_PROFILE_CALLBACK_NAME);
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    if (NT_SUCCESS(ExCreateCallback(&Ctx->PowerProfileCallbackObj, &oa, TRUE, TRUE)) &&
        Ctx->PowerProfileCallbackObj != NULL) {
        KIRQL ppIrql;
        KeAcquireSpinLock(&gPowerProfileLock, &ppIrql);
        gPowerProfileCbGlobal = Ctx->PowerProfileCallbackObj;
        KeReleaseSpinLock(&gPowerProfileLock, ppIrql);
    }

    {
        PDEVICE_OBJECT wdmDev = (Device != NULL) ? WdfDeviceWdmGetDeviceObject(Device) : NULL;
        (VOID)PoRegisterPowerSettingCallback(
            wdmDev,
            &NP05J_GUID_ACDC_POWER_SOURCE,
            Np05jAcDcPowerSettingCb,
            NULL,
            &Ctx->AcDcPowerReg
        );
        (VOID)PoRegisterPowerSettingCallback(
            wdmDev,
            &NP05J_GUID_POWER_SAVING_STATUS,
            Np05jPowerSavingSettingCb,
            NULL,
            &Ctx->PowerSavingPowerReg
        );
        (VOID)PoRegisterPowerSettingCallback(
            wdmDev,
            &NP05J_GUID_ENERGY_SAVER_STATUS,
            Np05jEnergySaverSettingCb,
            NULL,
            &Ctx->EnergySaverPowerReg
        );

        UNICODE_STRING regFnName, unregFnName;
        RtlInitUnicodeString(&regFnName, L"PoRegisterForEffectivePowerModeNotifications");
        RtlInitUnicodeString(&unregFnName, L"PoUnregisterFromEffectivePowerModeNotifications");
        PFN_NP05J_PO_REG_EPM pRegEpm = (PFN_NP05J_PO_REG_EPM)MmGetSystemRoutineAddress(&regFnName);
        PFN_NP05J_PO_UNREG_EPM pUnregEpm = (PFN_NP05J_PO_UNREG_EPM)MmGetSystemRoutineAddress(&unregFnName);
        if (pRegEpm != NULL && pUnregEpm != NULL) {
            PVOID hEpm = NULL;
            NTSTATUS epmSt = pRegEpm(NP05J_PO_EFFECTIVE_POWER_MODE_V2, Np05jWinEffectivePowerModeCb, NULL, &hEpm, wdmDev);
            if (!NT_SUCCESS(epmSt)) {
                epmSt = pRegEpm(NP05J_PO_EFFECTIVE_POWER_MODE_V1, Np05jWinEffectivePowerModeCb, NULL, &hEpm, wdmDev);
            }
            if (NT_SUCCESS(epmSt) && hEpm != NULL) {
                Ctx->WinEpmRegHandle = hEpm;
                Ctx->WinEpmUnregFn   = pUnregEpm;
                InterlockedExchange(&gWinEpmRegistered, 1L);
            }
        }
    }

    Np05jRecomputeAndPublishPowerProfile(TRUE);

    Ctx->CallbacksInitialized = TRUE;
    return STATUS_SUCCESS;
}

static
ULONG
Np05jReadDomainCurMhz(
    _In_ ULONG Dom
    )
{
    if (Dom >= NP05J_SCMI_DOMAINS || !gDom[Dom].Ready) {
        return 0U;
    }
    ULONG curMhz = gDom[Dom].MaxFreqMhz;
    if (gDom[Dom].GetReg != NULL) {
        ULONG rawLvl = READ_REGISTER_ULONG((PULONG)gDom[Dom].GetReg);
        if (rawLvl < 64U && gDom[Dom].LevelToMhz[rawLvl] != 0U) {
            curMhz = gDom[Dom].LevelToMhz[rawLvl];
        } else if (rawLvl >= 300U && rawLvl <= 5500U) {
            curMhz = rawLvl; /* Direct MHz reporting fallback */
        }
    } else {
        LONG lastLvl = InterlockedCompareExchange(&gDom[Dom].LastWrittenLevel, 0, 0);
        if (lastLvl >= 0 && lastLvl < 64 && gDom[Dom].LevelToMhz[lastLvl] != 0) {
            curMhz = gDom[Dom].LevelToMhz[lastLvl];
        }
    }
    return curMhz;
}

VOID
Np05jPepEvtIoDeviceControl(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ size_t InputBufferLength,
    _In_ ULONG IoControlCode
    )
{
    UNREFERENCED_PARAMETER(Queue);
    UNREFERENCED_PARAMETER(InputBufferLength);

    if (IoControlCode == NP_COORD_STATS) {
        NP_COORD_STATS_V1 *out = NULL;
        NTSTATUS status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
#ifdef NP05J_COORD_S0IX
        if (NT_SUCCESS(status) && !NpCoordSnapshot(out)) status = STATUS_DEVICE_BUSY;
#else
        if (NT_SUCCESS(status) && !NpStdCoordSnapshot(out)) status = STATUS_DEVICE_BUSY;
#endif
        WdfRequestCompleteWithInformation(Request, status, NT_SUCCESS(status) ? sizeof(*out) : 0);
        return;
    }
#ifdef NP05J_OLED_STANDBY
    if (IoControlCode == NP05J_OLED_STATS) {
        NpStandbyReadStats(Queue, Request);
        return;
    }
#endif
    if (IoControlCode == IOCTL_NP05J_PEP_GET_GPU_STATS) {
        PNP05J_PEP_GPU_STATS outStats = NULL;
        size_t outLen = 0;
        NTSTATUS status;
        KIRQL oldIrql;

        if (OutputBufferLength < sizeof(NP05J_PEP_GPU_STATS)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_PEP_GPU_STATS));
            return;
        }

        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_PEP_GPU_STATS), (PVOID *)&outStats, &outLen);
        if (!NT_SUCCESS(status) || outStats == NULL) {
            WdfRequestCompleteWithInformation(Request, status, 0);
            return;
        }

        RtlZeroMemory(outStats, sizeof(NP05J_PEP_GPU_STATS));
        outStats->Version    = NP05J_PEP_GPU_STATS_VERSION;
        outStats->StructSize = (ULONG)sizeof(NP05J_PEP_GPU_STATS);

        KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
        outStats->GpuSlumberPepMode     = gGpuSlumberPepMode;
        outStats->Gpu0Registered        = gGpu0Registered;
        outStats->Comp1FState           = gGpuComp1FState;
        outStats->Comp1PStateSet0       = gGpuComp1Set0;
        outStats->Comp1PStateSet2       = gGpuComp1Set2;
        outStats->MmioMappedMask        = ((gGpuCcPage      != NULL) ? 1U : 0U) |
                                          ((gGccGpuPage     != NULL) ? 2U : 0U) |
                                          ((gGxClkCtlRoPage != NULL) ? 4U : 0U);
        outStats->F0ToF1Count           = gGpuF0ToF1Count;
        outStats->F1ToF0Count           = gGpuF1ToF0Count;
        outStats->ClkGateCount          = gGpuClkGateCount;
        outStats->ClkUngateCount        = gGpuClkUngateCount;
        outStats->ClkPollTimeouts       = gGpuClkPollTimeouts;
        outStats->CxGdscCollapseCount   = gGpuCxCollapseCount;
        outStats->CxGdscUncollapseCount = gGpuCxUncollapseCount;
        outStats->CxGdscTimeouts        = gGpuCxTimeouts;
        outStats->GfxResetCount         = gGpuGfxResetCount;

        /* GPU_CC registers (0x03D99080, 0x03D990D4) sit behind gcc_gpu_cfg_ahb_clk (always ON) */
        if (gGpuCcPage != NULL) {
            const volatile ULONG *cxGdscr = (const volatile ULONG *)((const UCHAR *)gGpuCcPage + GPU_CC_CX_GDSCR_OFF);
            const volatile ULONG *gmuCbcr = (const volatile ULONG *)((const UCHAR *)gGpuCcPage + GPU_CC_CX_GMU_CBCR_OFF);
            outStats->LiveCxGdscr = READ_REGISTER_ULONG((PULONG)cxGdscr);
            outStats->LiveGmuCbcr = READ_REGISTER_ULONG((PULONG)gmuCbcr);
        }

        /* GX_CLKCTL (0x03D68024) depends on gpu_cc_ahb_clk & gpu_cc_cx_gdsc (DTS L9216/9219):
         * Read live ONLY in F0 when clocks & CX GDSC are guaranteed ON; otherwise return pre-gate snapshot! */
        if (gGxClkCtlRoPage != NULL && gGpuComp1FState == 0U && !gGpuClksGated && !gGpuCxCollapsed) {
            const volatile ULONG *gxGdscr = (const volatile ULONG *)((const UCHAR *)gGxClkCtlRoPage + GX_CLKCTL_GX_GDSCR_OFF);
            ULONG gxVal = READ_REGISTER_ULONG((PULONG)gxGdscr);
            gGpuLastGxGdscr       = gxVal;
            outStats->LiveGxGdscr = gxVal;
        } else {
            outStats->LiveGxGdscr = gGpuLastGxGdscr;
        }
        KeReleaseSpinLock(&gGpuPowerLock, oldIrql);

        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(NP05J_PEP_GPU_STATS));
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_GET_PPM_STATS) {
        PNP05J_PEP_PPM_STATS outStats = NULL;
        size_t outLen = 0;
        size_t reqSize = (OutputBufferLength >= sizeof(NP05J_PEP_PPM_STATS))
            ? sizeof(NP05J_PEP_PPM_STATS)
            : NP05J_PEP_PPM_STATS_V1_SIZE;
        ULONG lpiCount = (ULONG)InterlockedCompareExchange(&gPpmLpiStateCount, 0, 0);
        NTSTATUS status;

        if (OutputBufferLength < NP05J_PEP_PPM_STATS_V1_SIZE) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_PEP_PPM_STATS));
            return;
        }

        status = WdfRequestRetrieveOutputBuffer(Request, reqSize, (PVOID *)&outStats, &outLen);
        if (!NT_SUCCESS(status) || outStats == NULL) {
            WdfRequestCompleteWithInformation(Request, status, 0);
            return;
        }

        RtlZeroMemory(outStats, reqSize);
        outStats->Version             = (reqSize >= sizeof(NP05J_PEP_PPM_STATS)) ? NP05J_PEP_PPM_STATS_VERSION : 1U;
        outStats->StructSize          = (ULONG)reqSize;
        outStats->PoFxRegStatus       = (ULONG)gPoFxRegStatus;
        outStats->PoFxRegSource       = gPoFxRegSource;
        outStats->ScmiPepReady        = (ULONG)InterlockedCompareExchange(&gScmiPepReady, 0, 0);
        outStats->PpmUefiVarStatus    = gPpmUefiVarStatus;
        outStats->PpmUefiVarLen       = gPpmUefiVarLen;
        outStats->CpuAcceptedMask     = (ULONG)InterlockedCompareExchange(&gCpuAcceptedMask, 0, 0);
        {
            BOOLEAN cl5Live = (gEnablePsciDeepIdle != 0U && gEnablePsciC4Retention != 0U &&
                               InterlockedCompareExchange(&gPsciFeaturesProbed, 0, 0) == 2 &&
                               InterlockedCompareExchange(&gPsciDeepIdleAutoDisabled, 0, 0) == 0 &&
                               InterlockedCompareExchange(&gPsciSetSuspModeRc, 0, 0) == 0L);
            outStats->CpuIdleStateCount = (gEnablePsciC4Retention != 0U) ? (cl5Live ? 3U : 2U) : lpiCount;
        }
#ifdef NP05J_COORD_S0IX
        if (gEnableCoordS0ix) outStats->CpuIdleStateCount = 1U;
#endif
        outStats->Dom0StateCount      = gDom[0].Ready ? gDom[0].StateCount : 0U;
        outStats->Dom0MinMhz          = gDom[0].Ready ? gDom[0].MinFreqMhz : 0U;
        outStats->Dom0MaxMhz          = gDom[0].Ready ? gDom[0].MaxFreqMhz : 0U;
        outStats->Dom0CurMhz          = Np05jReadDomainCurMhz(0U);
        outStats->Dom1StateCount      = gDom[1].Ready ? gDom[1].StateCount : 0U;
        outStats->Dom1MinMhz          = gDom[1].Ready ? gDom[1].MinFreqMhz : 0U;
        outStats->Dom1MaxMhz          = gDom[1].Ready ? gDom[1].MaxFreqMhz : 0U;
        outStats->Dom1CurMhz          = Np05jReadDomainCurMhz(1U);
        outStats->PpmQueryCapCount    = (ULONG)InterlockedCompareExchange(&gPpmQueryCapCount, 0, 0);
        outStats->PpmPerfSetCount     = (ULONG)InterlockedCompareExchange(&gPpmPerfSetCount, 0, 0);
        {
            ULONG totalIdle = (ULONG)InterlockedCompareExchange(&gPpmIdleExecCount, 0, 0);
            for (ULONG c = 0; c < NP05J_CPU_COUNT; c++) {
                totalIdle += (ULONG)gCpus[c].IdleExecCount;
            }
            outStats->PpmIdleExecCount = totalIdle;
        }
        outStats->PpmParkSelCount     = (ULONG)InterlockedCompareExchange(&gPpmParkSelCount, 0, 0);
        outStats->PpmParkMaskCount    = (ULONG)InterlockedCompareExchange(&gPpmParkMaskCount, 0, 0);
        outStats->ParkedCpuMask       = (ULONG)InterlockedCompareExchange(&gPpmParkedMask, 0, 0);
        outStats->PpmNotifyOtherCount = (ULONG)InterlockedCompareExchange(&gPpmNotifyOtherCount, 0, 0);

        if (reqSize >= sizeof(NP05J_PEP_PPM_STATS)) {
            outStats->PpmSeenMask          = (ULONGLONG)InterlockedCompareExchange64(&gPpmSeenMask, 0, 0);
            outStats->PpmHandledMask       = (ULONGLONG)InterlockedCompareExchange64(&gPpmHandledMask, 0, 0);
            outStats->PpmLpiStateCount     = lpiCount;
            outStats->PpmFeedbackReadCount = (ULONG)InterlockedCompareExchange(&gPpmFeedbackReadCount, 0, 0);
            outStats->Dom0NomMhz           = gDom[0].Ready ? gDom[0].NominalFreqMhz : 0U;
            outStats->Dom1NomMhz           = gDom[1].Ready ? gDom[1].NominalFreqMhz : 0U;
        }

        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, reqSize);
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_GET_STANDBY_STATS) {
        PNP05J_PEP_STANDBY_STATS outStats = NULL;
        size_t outLen = 0;
        NTSTATUS status;

        if (OutputBufferLength < sizeof(NP05J_PEP_STANDBY_STATS)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_PEP_STANDBY_STATS));
            return;
        }

        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_PEP_STANDBY_STATS), (PVOID *)&outStats, &outLen);
        if (!NT_SUCCESS(status) || outStats == NULL) {
            WdfRequestCompleteWithInformation(Request, status, 0);
            return;
        }

        RtlZeroMemory(outStats, sizeof(*outStats));
        outStats->Version               = NP05J_PEP_STANDBY_STATS_VERSION;
        outStats->StructSize            = (ULONG)sizeof(*outStats);
        outStats->ModernStandbyActive   = (ULONG)InterlockedCompareExchange(&gModernStandbyActive, 0, 0);
        outStats->StandbyEnterCount     = (ULONG)InterlockedCompareExchange(&gStandbyEnterCount, 0, 0);
        outStats->StandbyExitCount      = (ULONG)InterlockedCompareExchange(&gStandbyExitCount, 0, 0);
        outStats->PsciC4Enabled         = (gEnablePsciC4Retention != 0U) ? 1U : 0U;
        outStats->PsciC4AutoDisabled    = (ULONG)InterlockedCompareExchange(&gPsciC4AutoDisabled, 0, 0);
        outStats->PsciC4SuccessCount    = (ULONG)InterlockedCompareExchange(&gPsciC4SuccessCount, 0, 0);
        outStats->PsciC4FailCount       = (ULONG)InterlockedCompareExchange(&gPsciC4FailCount, 0, 0);
        outStats->PsciC4LastErr         = InterlockedCompareExchange(&gPsciC4LastErr, 0, 0);
        outStats->StandbyPerfCapPct     = gStandbyPerfCapPct;
        outStats->StandbyPrimeCapPct    = gStandbyPrimeCapPct;
        outStats->EnableDynamicDdrRpmh  = gEnableDynamicDdrRpmh;
        outStats->StandbyDdrFloorEnable = gStandbyDdrFloorEnable;
        outStats->LastDdrMhz            = (ULONG)InterlockedCompareExchange(&gLastDdrMhz, 0, 0);
        outStats->LastShubMhz           = (ULONG)InterlockedCompareExchange(&gLastShubMhz, 0, 0);
        outStats->DdrAmcCount           = (ULONG)InterlockedCompareExchange(&gDdrAmcCount, 0, 0);
        outStats->DdrAmcBusyDrops       = (ULONG)InterlockedCompareExchange(&gDdrAmcBusyDrops, 0, 0);

        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(*outStats));
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_GET_PSCI_CAPS) {
        PNP05J_PEP_PSCI_CAPS outCaps = NULL;
        size_t outLen = 0;
        NTSTATUS status;
        BOOLEAN wantV2;
        size_t reqSize;

        if (OutputBufferLength < NP05J_PEP_PSCI_CAPS_V1_SIZE) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_PEP_PSCI_CAPS));
            return;
        }

        wantV2 = (OutputBufferLength >= sizeof(NP05J_PEP_PSCI_CAPS)) ? TRUE : FALSE;
        reqSize = wantV2 ? sizeof(NP05J_PEP_PSCI_CAPS) : NP05J_PEP_PSCI_CAPS_V1_SIZE;

        status = WdfRequestRetrieveOutputBuffer(Request, reqSize, (PVOID *)&outCaps, &outLen);
        if (!NT_SUCCESS(status) || outCaps == NULL || outLen < reqSize) {
            WdfRequestCompleteWithInformation(Request, NT_SUCCESS(status) ? STATUS_BUFFER_TOO_SMALL : status, 0);
            return;
        }

        RtlZeroMemory(outCaps, reqSize);
        outCaps->Version                  = wantV2 ? NP05J_PEP_PSCI_CAPS_VERSION : NP05J_PEP_PSCI_CAPS_VERSION_V1;
        outCaps->StructSize               = (ULONG)reqSize;
        outCaps->EnablePsciDeepIdle       = gEnablePsciDeepIdle;
        outCaps->PsciDeepIdleAutoDisabled = (ULONG)InterlockedCompareExchange(&gPsciDeepIdleAutoDisabled, 0, 0);
        outCaps->PsciFeatCpuSuspend       = InterlockedCompareExchange(&gPsciFeatCpuSuspend, 0, 0);
        outCaps->PsciFeatSetSuspMode      = InterlockedCompareExchange(&gPsciFeatSetSuspMode, 0, 0);
        outCaps->PsciFeatSysSuspend       = InterlockedCompareExchange(&gPsciFeatSysSuspend, 0, 0);
        outCaps->Reserved                 = 0U;

        if (wantV2) {
            outCaps->PsciVersion           = (ULONG)InterlockedCompareExchange(&gPsciVersion, 0, 0);
            outCaps->SetSuspModeRc         = InterlockedCompareExchange(&gPsciSetSuspModeRc, 0, 0);
            outCaps->Reserved2[0]          = (ULONG)InterlockedCompareExchange(&gPsciUefiOsiFlags, 0, 0);
            outCaps->DeepIdleLastErr       = InterlockedCompareExchange(&gPsciDeepIdleLastErr, 0, 0);
            outCaps->DeepIdleSuccessCount  = (ULONG)InterlockedCompareExchange(&gPsciDeepIdleSuccessCount, 0, 0);
            outCaps->DeepIdleDeniedCount   = (ULONG)InterlockedCompareExchange(&gPsciDeepIdleDeniedCount, 0, 0);
            outCaps->DeepIdleFatalErrCount = (ULONG)InterlockedCompareExchange(&gPsciDeepIdleFatalErrCount, 0, 0);
            outCaps->Reserved2[1]          = (ULONG)InterlockedCompareExchange(&gPsciSs3SuccessCount, 0, 0);
        }

        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, reqSize);
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_GET_MDSS_BCM_STATS) {
        PNP05J_PEP_MDSS_BCM_STATS outMdss = NULL;
        size_t outLen = 0;
        NTSTATUS status;
        KIRQL oldIrql;
        size_t reqSize;

        if (OutputBufferLength < NP05J_PEP_MDSS_BCM_STATS_V1_SIZE) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_PEP_MDSS_BCM_STATS));
            return;
        }
        reqSize = (OutputBufferLength >= sizeof(NP05J_PEP_MDSS_BCM_STATS))
                ? sizeof(NP05J_PEP_MDSS_BCM_STATS)
                : NP05J_PEP_MDSS_BCM_STATS_V1_SIZE;
        status = WdfRequestRetrieveOutputBuffer(Request, reqSize, (PVOID *)&outMdss, &outLen);
        if (!NT_SUCCESS(status) || outMdss == NULL || outLen < reqSize) {
            WdfRequestCompleteWithInformation(Request, NT_SUCCESS(status) ? STATUS_BUFFER_TOO_SMALL : status, 0);
            return;
        }

        RtlZeroMemory(outMdss, reqSize);
        outMdss->Version                 = (reqSize >= sizeof(NP05J_PEP_MDSS_BCM_STATS))
                                         ? NP05J_PEP_MDSS_BCM_STATS_VERSION
                                         : NP05J_PEP_MDSS_BCM_STATS_VERSION_V1;
        outMdss->StructSize              = (ULONG)reqSize;
        outMdss->EnableDispCcPep         = gEnableDispCcPep;
        outMdss->EnableDispMdpClkScaling = gEnableDispMdpClkScaling;
        outMdss->DispComp0FState         = (ULONG)InterlockedCompareExchange(&gDispComp0FState, 0, 0);
        outMdss->DispComp0IdleCalls      = (ULONG)InterlockedCompareExchange(&gDispComp0IdleCalls, 0, 0);
        outMdss->DispComp0PerfCalls      = (ULONG)InterlockedCompareExchange(&gDispComp0PerfCalls, 0, 0);

        KeAcquireSpinLock(&gDispComp0Lock, &oldIrql);
        outMdss->DispComp0LastSetIdx     = gDispComp0LastSetIdx;
        outMdss->DispComp0LastVal        = gDispComp0LastVal;
        for (ULONG idx = 0U; idx < 8U; idx++) {
            outMdss->DispComp0SetLastVal[idx] = gDispComp0SetLastVal[idx];
            outMdss->DispComp0SetCalls[idx]   = gDispComp0SetCalls[idx];
        }
        KeReleaseSpinLock(&gDispComp0Lock, oldIrql);

        outMdss->DispReqBwMbPerSec       = (ULONG)InterlockedCompareExchange(&gDispReqBwMbPerSec, 0, 0);
        outMdss->DispEffMm0MbPerSec      = (ULONG)InterlockedCompareExchange(&gDispEffMm0MbPerSec, 0, 0);
        outMdss->LastMm0Vote             = (ULONG)InterlockedCompareExchange(&gLastMm0Vote, 0, 0);
        outMdss->LastMc0Vote             = (ULONG)InterlockedCompareExchange(&gLastMc0Vote, 0, 0);
        outMdss->LastSh0Vote             = (ULONG)InterlockedCompareExchange(&gLastSh0Vote, 0, 0);
        outMdss->Mm0AmcCount             = (ULONG)InterlockedCompareExchange(&gMm0AmcCount, 0, 0);
        outMdss->LastDdrMhz              = (ULONG)InterlockedCompareExchange(&gLastDdrMhz, 0, 0);
        outMdss->LastShubMhz             = (ULONG)InterlockedCompareExchange(&gLastShubMhz, 0, 0);
        outMdss->ActiveUnparkedCores     = (ULONG)InterlockedCompareExchange(&gLastActiveUnparked, 0, 0);
        outMdss->GpuComp1FState          = gGpuComp1FState;

        /* v6.21 (#481 fix): "mmcx.lvl" is a cmd_db ARC resource (CMD_DB_SLV_ID_ARC = 3), NOT VRM (4)! */
        if (gVrmAddrMmcx == 0U && gCoreCmdDb.Valid) {
            NP05J_CMD_DB_ENTRY arcEnt;
            if (NpCmdDbLookup(&gCoreCmdDb, CMD_DB_SLV_ID_ARC, "mmcx.lvl", &arcEnt) == NP_OK) {
                gVrmAddrMmcx = arcEnt.Addr;
            }
        }
        outMdss->MmcxVrmAddr             = gVrmAddrMmcx;

        outMdss->Bcm[0].Addr = gBcmAddrMc0;  outMdss->Bcm[0].Unit = gBcmUnitMc0; outMdss->Bcm[0].Width = gBcmWidthMc0; outMdss->Bcm[0].Vcd = gBcmVcdMc0;
        outMdss->Bcm[1].Addr = gBcmAddrSh0;  outMdss->Bcm[1].Unit = gBcmUnitSh0; outMdss->Bcm[1].Width = gBcmWidthSh0; outMdss->Bcm[1].Vcd = gBcmVcdSh0;
        outMdss->Bcm[2].Addr = gBcmAddrCnoc; outMdss->Bcm[2].Unit = gBcmUnitCn0; outMdss->Bcm[2].Width = gBcmWidthCn0; outMdss->Bcm[2].Vcd = gBcmVcdCn0;
        outMdss->Bcm[3].Addr = gBcmAddrMm0;  outMdss->Bcm[3].Unit = gBcmUnitMm0; outMdss->Bcm[3].Width = gBcmWidthMm0; outMdss->Bcm[3].Vcd = gBcmVcdMm0;
        outMdss->Bcm[4].Addr = gBcmAddrMm1;  outMdss->Bcm[4].Unit = gBcmUnitMm1; outMdss->Bcm[4].Width = gBcmWidthMm1; outMdss->Bcm[4].Vcd = gBcmVcdMm1;
        outMdss->Bcm[5].Addr = gBcmAddrAcv;  outMdss->Bcm[5].Unit = gBcmUnitAcv; outMdss->Bcm[5].Width = gBcmWidthAcv; outMdss->Bcm[5].Vcd = gBcmVcdAcv;

        if (gDispCcPage != NULL) {
            const UCHAR *dcc = (const UCHAR *)gDispCcPage;
            outMdss->DispCcMappedSize = SM8750_DISP_CC_SIZE;
            outMdss->LivePll0Mode     = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_MODE_OFF));
            outMdss->LivePll0Status   = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_STATUS_OFF));
            outMdss->LivePll0LVal     = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_L_VAL_OFF));
            outMdss->LivePll0UserCtl  = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_USER_CTL_OFF));
            outMdss->LiveMdpCbcr      = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CBCR_OFF));
            outMdss->LiveLutCbcr      = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_LUT_CBCR_OFF));
            outMdss->LiveAhbCbcr      = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_AHB_CBCR_OFF));
            outMdss->LiveMdpCmdRcgr   = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CMD_RCGR_OFF));
            outMdss->LiveMdpCfgRcgr   = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CFG_RCGR_OFF));
            outMdss->LiveCoreGdscr    = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_CORE_GDSCR_OFF));
            outMdss->LiveRsccCbcr     = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_RSCC_CBCR_OFF));

            ULONG srcSel = (outMdss->LiveMdpCfgRcgr >> 8U) & 0x7U;
            ULONG hidDiv = outMdss->LiveMdpCfgRcgr & 0x1FU;
            ULONG denom  = (hidDiv > 0U) ? (hidDiv + 1U) : 2U;
            if (srcSel == 0U) {
                outMdss->ComputedMdpClkMhz = (19200U * 2U + denom * 500U) / (denom * 1000U);
                if (outMdss->ComputedMdpClkMhz == 0U) outMdss->ComputedMdpClkMhz = 19U;
            } else {
                ULONG lval  = outMdss->LivePll0LVal & 0xFFU;
                ULONG alpha = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_ALPHA_VAL_OFF)) & 0xFFFFU;
                if (lval > 0U) {
                    outMdss->ComputedMdpClkMhz = Np05jComputeDispMdpMhz(lval, alpha, denom);
                }
            }
        }

        if (reqSize >= sizeof(NP05J_PEP_MDSS_BCM_STATS)) {
            outMdss->DispCrmVoteCount = (ULONG)InterlockedCompareExchange(&gDispCrmVoteCount, 0, 0);
            if (gDispCrmPage != NULL) {
                const UCHAR *crm = (const UCHAR *)gDispCrmPage;
                outMdss->DispCrmMappedSize = SM8750_DISP_CRM_SIZE;
                outMdss->LiveCrmVersion    = READ_REGISTER_ULONG((PULONG)(crm + DISP_CRM_COMMON_VERSION_OFF));
                outMdss->LiveCrmCfgParam1  = READ_REGISTER_ULONG((PULONG)(crm + DISP_CRM_COMMON_CFG1_OFF));
                outMdss->LiveCrmEnable     = READ_REGISTER_ULONG((PULONG)(crm + DISP_CRM_COMMON_ENABLE_OFF));
                outMdss->LiveCrmVcd1AggrOl = READ_REGISTER_ULONG((PULONG)(crm + DISP_CRM_CRMC_VCD1_AGGR_OFF));
                outMdss->LiveCrmVcd1CurrOl = READ_REGISTER_ULONG((PULONG)(crm + DISP_CRM_CRMC_VCD1_CURR_OFF));
                outMdss->LiveCrmDrv0St0    = READ_REGISTER_ULONG((PULONG)(crm + DISP_CRM_DRV0_VCD1_ST0_OFF));
                outMdss->LiveCrmDrv0Fsm    = READ_REGISTER_ULONG((PULONG)(crm + DISP_CRM_DRV0_VCD1_FSM_OFF));
                outMdss->LiveCrmVolCurr    = READ_REGISTER_ULONG((PULONG)(crm + DISP_CRM_CRMV_CURR_VOL_OFF));
            }
        }

        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, reqSize);
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_GET_PMGL_UPDG) {
        PNP05J_PEP_PMGL_UPDG outUpdg = NULL;
        size_t outLen = 0;
        NTSTATUS status;
        WDFDEVICE device;
        WDFIOTARGET ioTarget;
        PUCHAR poolBuf = NULL;
        const ULONG acpiOutCap = 512U;
        const SIZE_T poolSz = sizeof(ACPI_EVAL_INPUT_BUFFER_EX) + acpiOutCap;

        if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
            WdfRequestCompleteWithInformation(Request, STATUS_INVALID_DEVICE_STATE, 0);
            return;
        }
        if (OutputBufferLength < sizeof(NP05J_PEP_PMGL_UPDG)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_PEP_PMGL_UPDG));
            return;
        }

        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_PEP_PMGL_UPDG), (PVOID *)&outUpdg, &outLen);
        if (!NT_SUCCESS(status) || outUpdg == NULL || outLen < sizeof(*outUpdg)) {
            WdfRequestCompleteWithInformation(Request, NT_SUCCESS(status) ? STATUS_BUFFER_TOO_SMALL : status, 0);
            return;
        }

        RtlZeroMemory(outUpdg, sizeof(*outUpdg));
        outUpdg->Version    = NP05J_PEP_PMGL_UPDG_VERSION;
        outUpdg->StructSize = (ULONG)sizeof(*outUpdg);

        device = WdfIoQueueGetDevice(Queue);
        ioTarget = (device != NULL) ? WdfDeviceGetIoTarget(device) : NULL;
        if (ioTarget == NULL) {
            outUpdg->AcpiStatus = (LONG)STATUS_INVALID_DEVICE_STATE;
            WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(*outUpdg));
            return;
        }

        poolBuf = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, poolSz, NP05J_PEP_TAG);
        if (poolBuf == NULL) {
            outUpdg->AcpiStatus = (LONG)STATUS_INSUFFICIENT_RESOURCES;
            WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(*outUpdg));
            return;
        }

        {
            PACPI_EVAL_INPUT_BUFFER_EX acpiIn = (PACPI_EVAL_INPUT_BUFFER_EX)poolBuf;
            PUCHAR acpiOutRaw = poolBuf + sizeof(ACPI_EVAL_INPUT_BUFFER_EX);
            WDF_MEMORY_DESCRIPTOR inDesc;
            WDF_MEMORY_DESCRIPTOR outDesc;
            WDF_REQUEST_SEND_OPTIONS sendOpts;
            ULONG_PTR acpiBytes = 0;
            NTSTATUS acpiSt;
            static const CHAR kUpdgMethod[] = "\\_SB.PMGL.UPDG";

            acpiIn->Signature = ACPI_EVAL_INPUT_BUFFER_SIGNATURE_EX;
            RtlCopyMemory(acpiIn->MethodName, kUpdgMethod, sizeof(kUpdgMethod));

            WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, acpiIn, (ULONG)sizeof(ACPI_EVAL_INPUT_BUFFER_EX));
            WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, acpiOutRaw, acpiOutCap);
            WDF_REQUEST_SEND_OPTIONS_INIT(&sendOpts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
            WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&sendOpts, WDF_REL_TIMEOUT_IN_MS(2000));

            acpiSt = WdfIoTargetSendIoctlSynchronously(
                ioTarget,
                NULL,
                IOCTL_ACPI_EVAL_METHOD_EX,
                &inDesc,
                &outDesc,
                &sendOpts,
                &acpiBytes
            );

            outUpdg->AcpiStatus  = (LONG)acpiSt;
            outUpdg->OutputBytes = (ULONG)((acpiBytes <= (ULONG_PTR)acpiOutCap) ? acpiBytes : (ULONG_PTR)acpiOutCap);

            if (NT_SUCCESS(acpiSt) &&
                outUpdg->OutputBytes >= (ULONG)FIELD_OFFSET(ACPI_EVAL_OUTPUT_BUFFER, Argument)) {
                ULONG obSig = 0, obLen = 0, obCount = 0;
                RtlCopyMemory(&obSig, acpiOutRaw + FIELD_OFFSET(ACPI_EVAL_OUTPUT_BUFFER, Signature), sizeof(ULONG));
                RtlCopyMemory(&obLen, acpiOutRaw + FIELD_OFFSET(ACPI_EVAL_OUTPUT_BUFFER, Length), sizeof(ULONG));
                RtlCopyMemory(&obCount, acpiOutRaw + FIELD_OFFSET(ACPI_EVAL_OUTPUT_BUFFER, Count), sizeof(ULONG));

                if (obSig == ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE &&
                    obLen >= (ULONG)FIELD_OFFSET(ACPI_EVAL_OUTPUT_BUFFER, Argument)) {
                    ULONG validLen = (obLen <= outUpdg->OutputBytes) ? obLen : outUpdg->OutputBytes;
                    PUCHAR cur = acpiOutRaw + FIELD_OFFSET(ACPI_EVAL_OUTPUT_BUFFER, Argument);
                    PUCHAR end = acpiOutRaw + validLen;
                    const SIZE_T hdrSz = FIELD_OFFSET(ACPI_METHOD_ARGUMENT, Data);

                    outUpdg->ArgCount = obCount;

                    /* Handle optional single-element ACPI_METHOD_ARGUMENT_PACKAGE wrapper */
                    if (obCount == 1U && (SIZE_T)(end - cur) >= hdrSz) {
                        USHORT wrapType = 0, wrapLen = 0;
                        RtlCopyMemory(&wrapType, cur + FIELD_OFFSET(ACPI_METHOD_ARGUMENT, Type), sizeof(USHORT));
                        RtlCopyMemory(&wrapLen, cur + FIELD_OFFSET(ACPI_METHOD_ARGUMENT, DataLength), sizeof(USHORT));
                        if (wrapType == ACPI_METHOD_ARGUMENT_PACKAGE &&
                            (SIZE_T)(end - cur) >= hdrSz + (SIZE_T)wrapLen) {
                            end = cur + hdrSz + (SIZE_T)wrapLen;
                            cur = cur + hdrSz;
                        }
                    }

                    for (ULONG idx = 0U; idx < 5U && (SIZE_T)(end - cur) >= hdrSz; idx++) {
                        USHORT aType = 0, aLen = 0;
                        SIZE_T payloadLen;
                        SIZE_T stepLen;

                        RtlCopyMemory(&aType, cur + FIELD_OFFSET(ACPI_METHOD_ARGUMENT, Type), sizeof(USHORT));
                        RtlCopyMemory(&aLen, cur + FIELD_OFFSET(ACPI_METHOD_ARGUMENT, DataLength), sizeof(USHORT));

                        payloadLen = (aLen > (USHORT)sizeof(ULONG)) ? (SIZE_T)aLen : sizeof(ULONG);
                        stepLen = hdrSz + payloadLen;
                        if (stepLen < hdrSz || (SIZE_T)(end - cur) < stepLen) {
                            break;
                        }

                        if (idx < 4U && aType == ACPI_METHOD_ARGUMENT_INTEGER) {
                            ULONGLONG v64 = 0ULL;
                            SIZE_T copySz = ((SIZE_T)aLen <= sizeof(v64)) ? (SIZE_T)aLen : sizeof(v64);
                            if (copySz > 0U && copySz <= payloadLen) {
                                RtlCopyMemory(&v64, cur + hdrSz, copySz);
                                if (idx == 0U) outUpdg->Upnc = (ULONG)v64;
                                else if (idx == 1U) outUpdg->Lori = (ULONG)v64;
                                else if (idx == 2U) outUpdg->Ldpa = (ULONG)v64;
                                else if (idx == 3U) outUpdg->Ldpm = (ULONG)v64;
                                outUpdg->ParsedMask |= (1U << idx);
                            }
                        } else if (idx == 4U && aType == ACPI_METHOD_ARGUMENT_BUFFER) {
                            SIZE_T copySz = ((SIZE_T)aLen <= sizeof(outUpdg->Lpbf))
                                ? (SIZE_T)aLen : sizeof(outUpdg->Lpbf);
                            outUpdg->LpbfLen = (ULONG)aLen;
                            if (copySz > 0U && copySz <= payloadLen) {
                                RtlCopyMemory(outUpdg->Lpbf, cur + hdrSz, copySz);
                            }
                            outUpdg->ParsedMask |= (1U << 4);
                        }

                        cur += stepLen;
                    }
                }
            }
        }

        ExFreePoolWithTag(poolBuf, NP05J_PEP_TAG);
        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(*outUpdg));
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_GET_AOSS_QMP_STATS) {
        PNP05J_PEP_AOSS_QMP_STATS outStats = NULL;
        SIZE_T outLen = 0;
        NTSTATUS status;
        NP05J_AOSS_QMP_SNAPSHOT snap;

        if (OutputBufferLength < sizeof(NP05J_PEP_AOSS_QMP_STATS)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_PEP_AOSS_QMP_STATS));
            return;
        }
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_PEP_AOSS_QMP_STATS), (PVOID *)&outStats, &outLen);
        if (!NT_SUCCESS(status) || outStats == NULL) {
            WdfRequestCompleteWithInformation(Request, status, 0);
            return;
        }

        RtlZeroMemory(outStats, sizeof(*outStats));
        RtlZeroMemory(&snap, sizeof(snap));
        outStats->Version       = NP05J_PEP_AOSS_QMP_STATS_VERSION;
        outStats->StructSize    = (ULONG)sizeof(*outStats);
        outStats->EnableAossQmp = gEnableAossQmp;
        outStats->MsgRamMapped  = (gAopMsgRamPage != NULL) ? 1U : 0U;
        outStats->IpccMapped    = (gIpccMprocPage != NULL) ? 1U : 0U;

        if (gNativeCoreReady) {
            if (gAopMsgRamPage != NULL) {
                (void)NpAossQmpReadSnapshot(&gCoreQmp, &snap);
            } else {
                snap = gCoreQmp.LastSnapshot;
            }
            outStats->HeaderValid           = snap.HeaderValid ? 1U : 0U;
            outStats->ChannelOpen           = gCoreQmp.ChannelOpen ? 1U : 0U;
            outStats->ReusedExistingChannel = gCoreQmp.ReusedExistingChannel ? 1U : 0U;
            outStats->TxCount               = gCoreQmp.TxCount;
            outStats->SuppressedCount       = gCoreQmp.SuppressedCount;
            outStats->TimeoutCount          = gCoreQmp.TimeoutCount;
            outStats->OpenErrorCount        = gCoreQmp.OpenErrorCount;
            outStats->DoorbellKickCount     = gCoreQmp.DoorbellKickCount;
            outStats->LiveQmpMagic          = snap.Magic;
            outStats->LiveQmpVersion        = snap.Version;
            outStats->LiveQmpFeatures       = snap.Features;
            outStats->LiveUcoreLinkState    = snap.UcoreLinkState;
            outStats->LiveUcoreLinkAck      = snap.UcoreLinkAck;
            outStats->LiveUcoreChState      = snap.UcoreChState;
            outStats->LiveUcoreChAck        = snap.UcoreChAck;
            outStats->LiveMcoreLinkState    = snap.McoreLinkState;
            outStats->LiveMcoreLinkAck      = snap.McoreLinkAck;
            outStats->LiveMcoreChState      = snap.McoreChState;
            outStats->LiveMcoreChAck        = snap.McoreChAck;
            outStats->LiveMcoreMboxSize     = snap.McoreMboxSize;
            outStats->LiveMcoreMboxOffset   = snap.McoreMboxOffset;
            outStats->LiveMcoreMboxLenWord  = snap.McoreMboxLenWord;
        }
        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(*outStats));
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_DUMP_RPMH_STATS) {
        PNP05J_PEP_RPMH_STATS_DUMP outDump = NULL;
        size_t outLen = 0;
        ULONG mode = 0U;
        NTSTATUS status;

        if (OutputBufferLength < sizeof(NP05J_PEP_RPMH_STATS_DUMP)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_PEP_RPMH_STATS_DUMP));
            return;
        }
        if (InputBufferLength >= sizeof(ULONG)) {
            PULONG inMode = NULL;
            size_t inLen = 0;
            if (NT_SUCCESS(WdfRequestRetrieveInputBuffer(Request, sizeof(ULONG), (PVOID *)&inMode, &inLen)) &&
                inMode != NULL && inLen >= sizeof(ULONG)) {
                mode = *inMode;
            }
        }
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_PEP_RPMH_STATS_DUMP), (PVOID *)&outDump, &outLen);
        if (!NT_SUCCESS(status) || outDump == NULL) {
            WdfRequestCompleteWithInformation(Request, status, 0);
            return;
        }

        RtlZeroMemory(outDump, sizeof(*outDump));
        outDump->Version    = NP05J_PEP_RPMH_STATS_DUMP_VERSION;
        outDump->StructSize = (ULONG)sizeof(*outDump);

        if (mode == 4U) {
            /* On-demand ONLY (never at boot): compact all SMEM $TOC (0x81EFF000) 0x60-byte entries into Raw */
            if (gSmemVaGlobal != NULL) {
                PUCHAR toc = (PUCHAR)gSmemVaGlobal + (SM8750_SMEM_SIZE - 0x1000U);
                ULONG *dst = (ULONG *)outDump->Raw;
                ULONG magic = READ_REGISTER_ULONG((PULONG)(toc + 0x00U));
                ULONG ver   = READ_REGISTER_ULONG((PULONG)(toc + 0x04U));
                ULONG num   = READ_REGISTER_ULONG((PULONG)(toc + 0x08U));
                ULONG cap   = (num > NP_SMEM_TOC_MAX_ENTRIES) ? NP_SMEM_TOC_MAX_ENTRIES : num;
                dst[0] = magic;
                dst[1] = ver;
                dst[2] = num;
                dst[3] = NP_SMEM_TOC_ENTRY_STRIDE;
                for (ULONG i = 0U; i < cap; i++) {
                    ULONG eo = 0x20U + (i * NP_SMEM_TOC_ENTRY_STRIDE);
                    ULONG di = 4U + (i * 4U);
                    if (eo + 0x10U > 0x1000U || (di + 4U) * sizeof(ULONG) > SM8750_RPMH_STATS_SIZE) {
                        break;
                    }
                    dst[di + 0U] = READ_REGISTER_ULONG((PULONG)(toc + eo + 0x00U));
                    dst[di + 1U] = READ_REGISTER_ULONG((PULONG)(toc + eo + 0x04U));
                    dst[di + 2U] = READ_REGISTER_ULONG((PULONG)(toc + eo + 0x08U));
                    dst[di + 3U] = READ_REGISTER_ULONG((PULONG)(toc + eo + 0x0CU));
                }
            }
            WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(*outDump));
            return;
        }
        if (mode == 5U) {
            /* On-demand ONLY (never at boot): read SMEM v12 subsystem sleep stats (APPS/Global partitions ONLY) */
            ULONG *dst = (ULONG *)outDump->Raw;
            uint32_t tocMagic = 0U, tocCnt = 0U;
            static const struct { int32_t Pid; uint16_t Item; } kItems[6] = {
                { -1, NP_SMEM_ITEM_APSS_SLEEP  },
                {  2, NP_SMEM_ITEM_ADSP_SLEEP  },
                {  2, NP_SMEM_ITEM_ADSP_ISLAND },
                {  5, NP_SMEM_ITEM_CDSP_SLEEP  },
                {  0, NP_SMEM_ITEM_GPU_SLEEP   },
                {  0, NP_SMEM_ITEM_DISP_SLEEP  },
            };
            if (gSmemVaGlobal != NULL) {
                for (ULONG k = 0U; k < 6U; k++) {
                    NP_SMEM_SLEEP_RECORD rec;
                    (VOID)NpSmemReadSubsystemSleep(
                        Np05jSmemRead32, gSmemVaGlobal, SM8750_SMEM_SIZE,
                        kItems[k].Pid, kItems[k].Item, &rec,
                        (k == 0U) ? &tocMagic : NULL,
                        (k == 0U) ? &tocCnt : NULL);
                    ULONG base = 4U + (k * 8U);
                    dst[base + 0U] = rec.Found ? 1U : 0U;
                    dst[base + 1U] = rec.StatType;
                    dst[base + 2U] = rec.Count;
                    dst[base + 3U] = rec.AccumulatedMs;
                    dst[base + 4U] = (ULONG)(rec.LastEnteredAt & 0xFFFFFFFFULL);
                    dst[base + 5U] = (ULONG)(rec.LastEnteredAt >> 32);
                    dst[base + 6U] = (ULONG)(rec.LastExitedAt & 0xFFFFFFFFULL);
                    dst[base + 7U] = (ULONG)(rec.LastExitedAt >> 32);
                }
            }
            dst[0] = tocMagic;
            dst[1] = tocCnt;
            dst[2] = 6U;
            dst[3] = 0x534D454DU; /* "SMEM" */
            WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(*outDump));
            return;
        }
        if (mode == 6U) {
            /* On-demand ONLY (never at boot): dump safe apps_rsc DRV2 header + PDC wakeup + TCS3 regs */
            ULONG *dst = (ULONG *)outDump->Raw;
            if (gRpmhDrv2Base != NULL) {
                PUCHAR d2 = (PUCHAR)gRpmhDrv2Base;
                PUCHAR t3 = d2 + NP05J_RPMH_TCS_OFFSET + (3U * NP05J_RPMH_TCS_DISTANCE);
                PUCHAR t5 = d2 + NP05J_RPMH_TCS_OFFSET + (5U * NP05J_RPMH_TCS_DISTANCE);
                dst[0]  = 0x32565244U; /* "DRV2" */
                dst[1]  = READ_REGISTER_ULONG((PULONG)(d2 + 0x000U));
                dst[2]  = READ_REGISTER_ULONG((PULONG)(d2 + 0x004U));
                dst[3]  = READ_REGISTER_ULONG((PULONG)(d2 + 0x00CU));
                dst[4]  = READ_REGISTER_ULONG((PULONG)(d2 + 0x038U));
                dst[5]  = READ_REGISTER_ULONG((PULONG)(d2 + 0x040U));
                dst[6]  = READ_REGISTER_ULONG((PULONG)(t3 + NP05J_TCS_CMD_WAIT_CMPL_OFF));
                dst[7]  = READ_REGISTER_ULONG((PULONG)(t3 + NP05J_TCS_CONTROL_OFF));
                dst[8]  = READ_REGISTER_ULONG((PULONG)(t3 + NP05J_TCS_STATUS_OFF));
                dst[9]  = READ_REGISTER_ULONG((PULONG)(t3 + NP05J_TCS_CMD_ENABLE_OFF));
                dst[10] = READ_REGISTER_ULONG((PULONG)(t5 + NP05J_TCS_CMD_WAIT_CMPL_OFF));
                dst[11] = READ_REGISTER_ULONG((PULONG)(t5 + NP05J_TCS_CONTROL_OFF));
                dst[12] = READ_REGISTER_ULONG((PULONG)(t5 + NP05J_TCS_STATUS_OFF));
                dst[13] = READ_REGISTER_ULONG((PULONG)(t5 + NP05J_TCS_CMD_ENABLE_OFF));
            }
            WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(*outDump));
            return;
        }
        if (gNativeCoreReady && mode >= 1U && mode <= 3U) {
            static const char *kQmpStatsCmds[3] = {
                "{class: misc_debug, res: cx_vote}",
                "{class: ddr, res: drvs_ddr_votes}",
                "{class: ddr, action: freqsync}"
            };
            outDump->QmpRc = (LONG)NpAossQmpSendRaw(&gCoreQmp, kQmpStatsCmds[mode - 1U]);
        }
        if (gNativeCoreReady) {
            outDump->QmpTxCount = gCoreQmp.TxCount;
        }
        if (gQcomSocStatsPage != NULL) {
            volatile const ULONG *src = (volatile const ULONG *)gQcomSocStatsPage;
            ULONG *dst = (ULONG *)outDump->Raw;
            for (ULONG i = 0U; i < (SM8750_RPMH_STATS_SIZE / sizeof(ULONG)); i++) {
                dst[i] = READ_REGISTER_ULONG((PULONG)&src[i]);
            }
        }
        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(*outDump));
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_GET_NATIVE_STATS) {
        PNP05J_PEP_NATIVE_STATS outStats = NULL;
        size_t outLen = 0;
        NTSTATUS status;
        NP05J_XPU_GUARD_STATS xpuSt;

        if (OutputBufferLength < sizeof(NP05J_PEP_NATIVE_STATS)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_PEP_NATIVE_STATS));
            return;
        }

        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_PEP_NATIVE_STATS), (PVOID *)&outStats, &outLen);
        if (!NT_SUCCESS(status) || outStats == NULL) {
            WdfRequestCompleteWithInformation(Request, status, 0);
            return;
        }

        RtlZeroMemory(outStats, sizeof(*outStats));
        outStats->Version              = NP05J_PEP_NATIVE_STATS_VERSION;
        outStats->StructSize           = (ULONG)sizeof(*outStats);
        outStats->RailArbiterDryRun    = gRailArbiterDryRun;
        outStats->EnableCoordS0ix      = gEnableCoordS0ix;
        outStats->EnableAossQmp        = gEnableAossQmp;
        outStats->LockIntSteerNoPark   = gLockIntSteerNoPark;

        {
            KIRQL dpmIrql;
            KeAcquireSpinLock(&gDpmCoreLock, &dpmIrql);
            if (gNativeCoreReady) {
                if (gEnableCpussSleepStats != 0U && gQcomSocStatsPage != NULL) {
                    (void)NpDpmReadSocResidency(&gCoreDpm, NULL);
                }
                outStats->CmdDbValid              = gCoreCmdDb.Valid ? 1U : 0U;
                outStats->CmdDbVrmCount           = NpCmdDbCountEntries(&gCoreCmdDb, CMD_DB_SLV_ID_VRM);
                outStats->RpmhAmcSubmits          = gCoreRpmh.AmcSubmitCount;
                outStats->RpmhSleepPrograms       = gCoreRpmh.SleepProgramCount;
                outStats->RpmhWakePrograms        = gCoreRpmh.WakeProgramCount;
                outStats->RpmhTimeouts            = gCoreRpmh.TimeoutCount;
                outStats->RailSweepCandidates     = gCoreSweeper.LastReport.CandidateMask;
                outStats->RailSweepActualOff      = gCoreSweeper.LastReport.ActualOffMask;
                outStats->RailSweepBlockedHardOff = gCoreSweeper.LastReport.BlockedHardOffCount;
                outStats->DpmActiveDevices        = gCoreDpm.ActiveDevCount;
                outStats->DpmCrashdumpDevices     = gCoreDpm.CrashdumpDevCount;
                outStats->AosdCount               = gCoreDpm.LastSocStats.AosdCount;
                outStats->CxsdCount               = gCoreDpm.LastSocStats.CxsdCount;
                outStats->DdrSleepCount           = gCoreDpm.LastSocStats.DdrSleepCount;
                outStats->QmpTxCount              = gCoreQmp.TxCount;
                outStats->QmpSuppressedCount      = gCoreQmp.SuppressedCount;
            }
            KeReleaseSpinLock(&gDpmCoreLock, dpmIrql);
        }
        NpXpuGuardGetStats(&xpuSt);
#ifdef NP05J_COORD_S0IX
        NP_COORD_STATS_V1 snapshot;
        if (NpCoordSnapshot(&snapshot)) outStats->CxsdCount = snapshot.LastCount;
#endif
        outStats->XpuBlockedTotal = xpuSt.MmIoBlocked + xpuSt.GpioBlocked + xpuSt.SpmiBlocked + xpuSt.SmcBlocked;

        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(*outStats));
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_GET_VIDEO_STATS) {
        BOOLEAN wantV2 = (OutputBufferLength >= sizeof(NP05J_PEP_VIDEO_STATS_V2)) ? TRUE : FALSE;
        SIZE_T outLen = wantV2 ? sizeof(NP05J_PEP_VIDEO_STATS_V2) : sizeof(NP05J_PEP_VIDEO_STATS);
        PVOID outBuf = NULL;
        PNP05J_PEP_VIDEO_STATS outStats = NULL;
        NTSTATUS status;
        KIRQL oldIrql;

        if (OutputBufferLength < sizeof(NP05J_PEP_VIDEO_STATS)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_PEP_VIDEO_STATS));
            return;
        }
        status = WdfRequestRetrieveOutputBuffer(Request, outLen, &outBuf, NULL);
        if (!NT_SUCCESS(status) || outBuf == NULL) {
            WdfRequestCompleteWithInformation(Request, status, 0);
            return;
        }
        RtlZeroMemory(outBuf, outLen);
        outStats = (PNP05J_PEP_VIDEO_STATS)outBuf;
        outStats->Version          = wantV2 ? NP05J_PEP_VIDEO_STATS_V2_VERSION : NP05J_PEP_VIDEO_STATS_VERSION;
        outStats->StructSize       = (ULONG)outLen;
        outStats->EnableVideoCcPep = gEnableVideoCcPep;

        KeAcquireSpinLock(&gVideoPowerLock, &oldIrql);
        outStats->MmioMappedMask = ((gGccVideoPage       != NULL) ? 1U : 0U) |
                                   ((gVideoCcPage        != NULL) ? 2U : 0U) |
                                   (gVideoCcInited                ? 4U : 0U) |
                                   ((gIrisWrapperPage    != NULL) ? 8U : 0U) |
                                   ((gIrisCpuCsPage      != NULL) ? 16U : 0U) |
                                   ((gIrisVcodecQosPage  != NULL) ? 32U : 0U) |
                                   ((gIrisAonPage        != NULL) ? 64U : 0U);
        outStats->Comp2FState    = gVideoComp2FState;
        outStats->PoweredOn      = gVideoPoweredOn ? 1U : 0U;
        outStats->PowerOnCount   = gVideoPowerOnCount;
        outStats->PowerOffCount  = gVideoPowerOffCount;
        outStats->ResetCount     = gVideoResetCount;
        outStats->RateSetCount   = gVideoRateSetCount;
        outStats->CurrentFreqMhz = gVideoCurrentFreqMhz;
        outStats->Timeouts       = gVideoTimeouts;
        if (gVideoCcPage != NULL && gVideoCcInited && Np05jVideoEnsureAhbLocked()) {
            const UCHAR *vcc = (const UCHAR *)gVideoCcPage;
            outStats->LivePllMode    = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_PLL0_MODE_OFF));
            outStats->LiveMvs0cGdscr = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_GDSCR_OFF));
            outStats->LiveMvs0Gdscr  = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_GDSCR_OFF));
            outStats->LiveMvs0Cbcr   = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_CBCR_OFF));
        }
        if (wantV2) {
            PNP05J_PEP_VIDEO_STATS_V2 v2 = (PNP05J_PEP_VIDEO_STATS_V2)outBuf;
            v2->TimeoutMask        = gVideoTimeoutMask;
            v2->SnapMvs0cGdscr     = gVideoSnapOn[0];
            v2->SnapMvs0cCfg       = gVideoSnapOn[1];
            v2->SnapMvs0Gdscr      = gVideoSnapOn[2];
            v2->SnapMvs0Cfg        = gVideoSnapOn[3];
            v2->SnapMvs0cCbcr      = gVideoSnapOn[4];
            v2->SnapMvs0cFreerun   = gVideoSnapOn[5];
            v2->SnapMvs0Freerun    = gVideoSnapOn[6];
            v2->SnapMvs0FreerunMem = gVideoSnapOn[7];
            v2->SnapMvs0Cbcr       = gVideoSnapOn[8];
            v2->SnapWrapperPwrStat = gVideoSnapOn[9];
            if (gIrisWrapperPage != NULL && gVideoPoweredOn &&
                (outStats->LiveMvs0cGdscr & 0x80000000U) != 0U) {
                const UCHAR *wrp = (const UCHAR *)gIrisWrapperPage;
                /* Live WRAPPER_INTR_STATUS (+0x0C) & WRAPPER_INTR_MASK (+0x10) */
                v2->SnapWrapperSpare0 = READ_REGISTER_ULONG((PULONG)(wrp + 0x0CU));
                v2->SnapWrapperClkCfg = READ_REGISTER_ULONG((PULONG)(wrp + 0x10U));
            } else {
                v2->SnapWrapperSpare0 = gVideoSnapOn[10];
                v2->SnapWrapperClkCfg = gVideoSnapOn[11];
            }
            if (gIrisCpuCsPage != NULL && gVideoPoweredOn &&
                (outStats->LiveMvs0cGdscr & 0x80000000U) != 0U) {
                const UCHAR *cpu = (const UCHAR *)gIrisCpuCsPage;
                /* Live VCODEC_CPU_CS telemetry (reusing tail snapshot slots for ABI compatibility) */
                v2->SnapMvs0CmdRcgr = READ_REGISTER_ULONG((PULONG)(cpu + IRIS_CPU_CS_HFI_CTRL_INIT_OFF));
                v2->SnapMvs0CfgRcgr = READ_REGISTER_ULONG((PULONG)(cpu + IRIS_CPU_CS_HFI_CTRL_STATUS_OFF));
                v2->SnapGccAxi0     = READ_REGISTER_ULONG((PULONG)(cpu + IRIS_CPU_CS_HFI_SFR_ADDR_OFF));
            } else {
                v2->SnapMvs0CmdRcgr = gVideoSnapOn[12];
                v2->SnapMvs0CfgRcgr = gVideoSnapOn[13];
                v2->SnapGccAxi0     = gVideoSnapOn[14];
            }
        }
        KeReleaseSpinLock(&gVideoPowerLock, oldIrql);

        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, outLen);
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_GET_VIDEO_EVENTS) {
        PULONG outEv = NULL;
        NTSTATUS status;
        KIRQL oldIrql;
        BOOLEAN wantXray = (OutputBufferLength >= 1024U) ? TRUE : FALSE;
        BOOLEAN wantExt  = (OutputBufferLength >= 192U) ? TRUE : FALSE;
        SIZE_T outLen    = wantXray ? 1024U : (wantExt ? 192U : sizeof(gVideoEventLog));

        if (OutputBufferLength < sizeof(gVideoEventLog)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(gVideoEventLog));
            return;
        }
        status = WdfRequestRetrieveOutputBuffer(Request, outLen, (PVOID *)&outEv, NULL);
        if (!NT_SUCCESS(status) || outEv == NULL) {
            WdfRequestCompleteWithInformation(Request, status, 0);
            return;
        }
        RtlZeroMemory(outEv, outLen);
        KeAcquireSpinLock(&gVideoPowerLock, &oldIrql);
        RtlCopyMemory(outEv, gVideoEventLog, sizeof(gVideoEventLog));
        if (wantExt) {
            BOOLEAN mvs0cOn = FALSE;
            if (gVideoCcPage != NULL && gVideoCcInited && Np05jVideoEnsureAhbLocked()) {
                const UCHAR *vcc = (const UCHAR *)gVideoCcPage;
                ULONG mvs0cG = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_GDSCR_OFF));
                mvs0cOn = (gVideoPoweredOn && ((mvs0cG & 0x80000000U) != 0U)) ? TRUE : FALSE;
                outEv[40] = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_CMD_RCGR_OFF));
                outEv[41] = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_CFG_RCGR_OFF));
                outEv[42] = mvs0cG;
                outEv[43] = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_GDSCR_OFF));
                outEv[44] = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_CBCR_OFF));
                outEv[45] = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_CBCR_OFF));
                outEv[46] = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_FREERUN_MEM_OFF));
                outEv[47] = gVideoEventIdx;
            }
            if (mvs0cOn && gIrisCpuCsPage != NULL) {
                const UCHAR *cpu = (const UCHAR *)gIrisCpuCsPage;
                for (ULONG i = 0U; i < 16U; i++) {
                    outEv[16U + i] = READ_REGISTER_ULONG((PULONG)(cpu + 0x40U + (i * 4U)));
                }
                if (wantXray) {
                    for (ULONG i = 0U; i < 8U; i++) {
                        outEv[48U + i] = READ_REGISTER_ULONG((PULONG)(cpu + 0x00U + (i * 4U)));
                        outEv[56U + i] = READ_REGISTER_ULONG((PULONG)(cpu + 0x140U + (i * 4U)));
                    }
                }
            }
            if (mvs0cOn && gIrisWrapperPage != NULL) {
                const UCHAR *wrp = (const UCHAR *)gIrisWrapperPage;
                outEv[32] = READ_REGISTER_ULONG((PULONG)(wrp + 0x00U));
                outEv[33] = READ_REGISTER_ULONG((PULONG)(wrp + 0x08U));
                outEv[34] = READ_REGISTER_ULONG((PULONG)(wrp + 0x0CU));
                outEv[35] = READ_REGISTER_ULONG((PULONG)(wrp + 0x10U));
                outEv[36] = READ_REGISTER_ULONG((PULONG)(wrp + 0x78U));
                outEv[37] = READ_REGISTER_ULONG((PULONG)(wrp + 0x80U));
                outEv[38] = READ_REGISTER_ULONG((PULONG)(wrp + 0x84U));
                outEv[39] = READ_REGISTER_ULONG((PULONG)(wrp + 0x88U));
            }
        }
        if (wantXray) {
            outEv[248] = gVideoMmcxAddr;
            outEv[249] = (gVideoMmcxCurIdx << 16) | (gVideoMmcxCurVlvl & 0xFFFFU);
            outEv[250] = gVideoMmcxVotes;
            outEv[251] = gVideoPllSlewCount;
            outEv[252] = gVideoAresResetCount;
            outEv[253] = gVideoCurrentFreqMhz;
            outEv[254] = gEnableVideoDynamicClk;
            outEv[255] = gVideoMaxPllMhz;
        }
        KeReleaseSpinLock(&gVideoPowerLock, oldIrql);

        if (wantXray && KeGetCurrentIrql() == PASSIVE_LEVEL &&
            NpXpuCheckMmioRange(0x15000000ULL, 0x100000ULL, false)) {
            PHYSICAL_ADDRESS smmuPa;
            smmuPa.QuadPart = 0x15000000LL;
            const UCHAR *smmu = (const UCHAR *)MmMapIoSpaceEx(smmuPa, 0x100000U, PAGE_READONLY | PAGE_NOCACHE);
            if (smmu != NULL) {
                ULONG idr0     = READ_REGISTER_ULONG((PULONG)(smmu + 0x0020U));
                ULONG idr1     = READ_REGISTER_ULONG((PULONG)(smmu + 0x0024U));
                ULONG sgfsr    = READ_REGISTER_ULONG((PULONG)(smmu + 0x0048U));
                ULONG sgfsynr0 = READ_REGISTER_ULONG((PULONG)(smmu + 0x0050U));
                ULONG pageSize = ((idr1 & 0x80000000U) != 0U) ? 65536U : 4096U;
                ULONG numPage  = 1U << (((idr1 >> 28) & 0x7U) + 1U);
                ULONG cbSpace  = numPage * pageSize;
                ULONG numCb    = idr1 & 0xFFU;
                ULONG numSmr   = idr0 & 0xFFU;
                if (numCb > 128U) numCb = 128U;
                if (numSmr > 160U) numSmr = 160U; /* SM8750P APPS_SMMU NUMSMRG = 132 (IDR0=0x4C017E84) */

                outEv[64] = idr0;
                outEv[65] = idr1;
                outEv[66] = sgfsr;
                outEv[67] = sgfsynr0;

                const ULONG targetSids[2] = { 0x1940U, 0x1947U };
                ULONG cbFound[2]   = { 0xFFFFFFFFU, 0xFFFFFFFFU };
                ULONG smrFound[2]  = { 0xFFFFFFFFU, 0xFFFFFFFFU };
                ULONG s2crFound[2] = { 0U, 0U };

                for (ULONG i = 0U; i < numSmr; i++) {
                    ULONG smr = READ_REGISTER_ULONG((PULONG)(smmu + 0x0800U + (i * 4U)));
                    if ((smr & 0x80000000U) == 0U) continue;
                    ULONG sid  = smr & 0x7FFFU;
                    ULONG mask = (smr >> 16) & 0x7FFFU;
                    ULONG comb = (~mask) & 0x7FFFU;
                    for (ULONG k = 0U; k < 2U; k++) {
                        if (cbFound[k] == 0xFFFFFFFFU && ((targetSids[k] & comb) == (sid & comb))) {
                            ULONG s2cr = READ_REGISTER_ULONG((PULONG)(smmu + 0x0C00U + (i * 4U)));
                            smrFound[k]  = i;
                            s2crFound[k] = s2cr;
                            cbFound[k]   = s2cr & 0xFFU;
                        }
                    }
                }

                for (ULONG k = 0U; k < 2U; k++) {
                    ULONG baseIdx = 68U + (k * 12U);
                    outEv[baseIdx + 0U] = (smrFound[k] << 16) | (cbFound[k] & 0xFFFFU);
                    outEv[baseIdx + 1U] = s2crFound[k];
                    if (cbFound[k] < numCb && (cbSpace + (cbFound[k] + 1U) * pageSize) <= 0x100000U) {
                        const UCHAR *cbBase = smmu + cbSpace + (cbFound[k] * pageSize);
                        outEv[baseIdx + 2U]  = READ_REGISTER_ULONG((PULONG)(cbBase + 0x00U)); /* SCTLR */
                        outEv[baseIdx + 3U]  = READ_REGISTER_ULONG((PULONG)(cbBase + 0x30U)); /* TCR */
                        outEv[baseIdx + 4U]  = READ_REGISTER_ULONG((PULONG)(cbBase + 0x20U)); /* TTBR0_LO */
                        outEv[baseIdx + 5U]  = READ_REGISTER_ULONG((PULONG)(cbBase + 0x24U)); /* TTBR0_HI */
                        outEv[baseIdx + 6U]  = READ_REGISTER_ULONG((PULONG)(cbBase + 0x38U)); /* MAIR0 */
                        outEv[baseIdx + 7U]  = READ_REGISTER_ULONG((PULONG)(cbBase + 0x58U)); /* FSR */
                        outEv[baseIdx + 8U]  = READ_REGISTER_ULONG((PULONG)(cbBase + 0x60U)); /* FAR_LO */
                        outEv[baseIdx + 9U]  = READ_REGISTER_ULONG((PULONG)(cbBase + 0x64U)); /* FAR_HI */
                        outEv[baseIdx + 10U] = READ_REGISTER_ULONG((PULONG)(cbBase + 0x68U)); /* FSYNR0 */
                        outEv[baseIdx + 11U] = READ_REGISTER_ULONG((PULONG)(smmu + pageSize + (cbFound[k] * 4U))); /* CBAR */
                    }
                }

                /* Walk cbFound[0] (SID 0x1940) 4KB Stage-1 page tables for QTBL/CMDQ/MSGQ/SFR/Sync/DBGQ */
                if (cbFound[0] < numCb && (outEv[70] & 1U) != 0U) {
                    ULONGLONG ttbr0 = (((ULONGLONG)(outEv[73] & 0xFFFFU)) << 32) | ((ULONGLONG)(outEv[72] & 0xFFFFF000U));
                    ULONG t0sz      = outEv[71] & 0x3FU;
                    ULONG inBits    = (t0sz <= 48U) ? (64U - t0sz) : 32U;
                    ULONG startLvl  = (inBits > 39U) ? 0U : ((inBits > 30U) ? 1U : 2U);

                    const struct { ULONGLONG Iova; ULONG OutIdx; ULONG Bytes; } probes[5] = {
                        { 0xDF000000ULL,  96U, 192U }, /* QTBL + 3 queue headers */
                        { 0xDF000144ULL, 144U, 128U }, /* CMDQ[0x21..0x40] (first session packet) */
                        { 0xDF020140ULL, 176U, 128U }, /* MSGQ[0x20..0x3F] (unread Packet #3 & #4!) */
                        { 0xDF061000ULL, 208U, 128U }, /* SFR (4KB-aligned for vpu35_4v.mbn & 0xFFFFF000) */
                        { 0xDF0620C0ULL, 240U,  32U }, /* SyncBuffer (preserve outEv[248..255] for VPU mmcx/PLL/ARES telemetry!) */
                    };

                    for (ULONG p = 0U; p < 5U; p++) {
                        ULONGLONG iova    = probes[p].Iova;
                        ULONGLONG tablePa = ttbr0;
                        ULONGLONG leafPa  = 0ULL;
                        ULONGLONG lastDsc = 0ULL;
                        for (ULONG lvl = startLvl; lvl <= 3U; lvl++) {
                            ULONG shift = 12U + ((3U - lvl) * 9U);
                            ULONG bits  = (lvl == startLvl && (inBits - shift) < 9U) ? (inBits - shift) : 9U;
                            ULONGLONG idx = (iova >> shift) & ((1ULL << bits) - 1ULL);
                            MM_COPY_ADDRESS src;
                            SIZE_T copied = 0;
                            ULONGLONG desc = 0ULL;
                            src.PhysicalAddress.QuadPart = (LONGLONG)(tablePa + (idx * 8ULL));
                            if (!NT_SUCCESS(MmCopyMemory(&desc, src, sizeof(desc), MM_COPY_MEMORY_PHYSICAL, &copied)) || copied != sizeof(desc)) {
                                break;
                            }
                            lastDsc = desc;
                            if ((desc & 1ULL) == 0ULL) break;
                            if (lvl < 3U) {
                                if ((desc & 2ULL) == 0ULL) {
                                    ULONGLONG mask = (1ULL << shift) - 1ULL;
                                    leafPa = (desc & 0x0000FFFFFFFFF000ULL & ~mask) | (iova & mask);
                                    break;
                                }
                                tablePa = desc & 0x0000FFFFFFFFF000ULL;
                            } else {
                                if ((desc & 3ULL) == 3ULL) {
                                    leafPa = (desc & 0x0000FFFFFFFFF000ULL) | (iova & 0xFFFULL);
                                }
                            }
                        }
                        if (p == 0U) {
                            outEv[92] = (ULONG)(leafPa & 0xFFFFFFFFULL);
                            outEv[93] = (ULONG)(leafPa >> 32);
                            outEv[94] = (ULONG)(lastDsc & 0xFFFFFFFFULL);
                            outEv[95] = (ULONG)(lastDsc >> 32);
                        }
                        if (leafPa != 0ULL) {
                            MM_COPY_ADDRESS src;
                            SIZE_T copied = 0;
                            src.PhysicalAddress.QuadPart = (LONGLONG)leafPa;
                            (VOID)MmCopyMemory(&outEv[probes[p].OutIdx], src, probes[p].Bytes, MM_COPY_MEMORY_PHYSICAL, &copied);
                        }
                    }
                }

                MmUnmapIoSpace((PVOID)smmu, 0x100000U);
            }
        }

        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, outLen);
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_GET_EVA_STATS) {
        PNP05J_PEP_EVA_STATS outStats = NULL;
        NTSTATUS status;
        KIRQL oldIrql;

        if (OutputBufferLength < sizeof(NP05J_PEP_EVA_STATS)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_PEP_EVA_STATS));
            return;
        }
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_PEP_EVA_STATS), (PVOID *)&outStats, NULL);
        if (!NT_SUCCESS(status) || outStats == NULL) {
            WdfRequestCompleteWithInformation(Request, status, 0);
            return;
        }
        RtlZeroMemory(outStats, sizeof(*outStats));
        outStats->Version        = NP05J_PEP_EVA_STATS_VERSION;
        outStats->StructSize     = sizeof(NP05J_PEP_EVA_STATS);
        outStats->EnableEvaCcPep = gEnableEvaCcPep;

        KeAcquireSpinLock(&gEvaPowerLock, &oldIrql);
        outStats->Eva0Registered = gEva0Registered;
        outStats->MmioMappedMask = ((gGccEvaPage     != NULL) ? 1U : 0U) |
                                   ((gEvaCcPage      != NULL) ? 2U : 0U) |
                                   (gEvaCcInited              ? 4U : 0U) |
                                   ((gEvaWrapperPage != NULL) ? 8U : 0U);
        outStats->Comp0FState    = gEvaComp0FState;
        outStats->PoweredOn      = gEvaPoweredOn ? 1U : 0U;
        outStats->PowerOnCount   = gEvaPowerOnCount;
        outStats->PowerOffCount  = gEvaPowerOffCount;
        outStats->RateSetCount   = gEvaRateSetCount;
        outStats->CurrentFreqMhz = gEvaCurrentFreqMhz;
        outStats->Timeouts       = gEvaTimeouts;
        outStats->TimeoutMask    = gEvaTimeoutMask;
        outStats->LastPStateSet0 = gEvaLastSet0;
        outStats->LastPStateSet1 = gEvaLastSet1;
        outStats->LastPStateSet2 = gEvaLastSet2;
        outStats->LiveWrpHwVersion = gEvaSnapHwVersion;
        outStats->LiveWrpPwrStat   = gEvaSnapWrpPwrStat;
        outStats->LiveWrpClkCfg    = gEvaSnapWrpClkCfg;
        if (gEvaCcPage != NULL && gEvaCcInited) {
            const UCHAR *ecc = (const UCHAR *)gEvaCcPage;
            outStats->LivePllMode        = READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_PLL0_MODE_OFF));
            outStats->LiveMvs0cGdscr     = READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0C_GDSCR_OFF));
            outStats->LiveMvs0Gdscr      = READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0_GDSCR_OFF));
            outStats->LiveMvs0Cbcr       = READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0_CBCR_OFF));
            outStats->LiveMvs0FreerunMem = READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0_FREERUN_MEM_OFF));
            if (gEvaWrapperPage != NULL && gEvaPoweredOn &&
                (outStats->LiveMvs0cGdscr & QCOM_GDSC_PWR_ON_BIT) != 0U) {
                const UCHAR *wrp = (const UCHAR *)gEvaWrapperPage;
                outStats->LiveWrpHwVersion = READ_REGISTER_ULONG((PULONG)(wrp + EVA_WRAPPER_HW_VERSION_OFF));
                outStats->LiveWrpPwrStat   = READ_REGISTER_ULONG((PULONG)(wrp + EVA_WRAPPER_CORE_PWR_STAT_OFF));
                outStats->LiveWrpClkCfg    = READ_REGISTER_ULONG((PULONG)(wrp + EVA_WRAPPER_CORE_CLK_CFG_OFF));
            }
        }
        KeReleaseSpinLock(&gEvaPowerLock, oldIrql);

        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(NP05J_PEP_EVA_STATS));
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_GET_DP_STATS) {
        PNP05J_PEP_DP_STATS outStats = NULL;
        NTSTATUS status;
        KIRQL oldIrql;

        if (OutputBufferLength < sizeof(NP05J_PEP_DP_STATS)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_PEP_DP_STATS));
            return;
        }
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_PEP_DP_STATS), (PVOID *)&outStats, NULL);
        if (!NT_SUCCESS(status) || outStats == NULL) {
            WdfRequestCompleteWithInformation(Request, status, 0);
            return;
        }
        RtlZeroMemory(outStats, sizeof(*outStats));
        outStats->Version    = NP05J_PEP_DP_STATS_VERSION;
        outStats->StructSize = sizeof(NP05J_PEP_DP_STATS);

        KeAcquireSpinLock(&gDpStatsLock, &oldIrql);
        outStats->MmioMappedMask = ((gDispCcPage         != NULL) ? 1U : 0U) |
                                   ((gDp0AhbPage         != NULL) ? 2U : 0U) |
                                   ((gQmpDpComPage       != NULL) ? 4U : 0U) |
                                   ((gGccUsb3Page        != NULL) ? 32U : 0U) |
                                   (gDpComp8Active                ? 0x100U : 0U) |
                                   (gDpComp8SeenF0                ? 0x200U : 0U) |
                                   ((gGccUsb3PhyPage     != NULL) ? 0x400U : 0U) |
                                   ((gTcsrUsb3ClkrefPage != NULL) ? 0x800U : 0U) |
                                   (gDispCcWritable               ? 0x1000U : 0U) |
                                   (gGccUsb3Writable              ? 0x2000U : 0U) |
                                   ((gDpComp8PowerOnCount & 0xFFU) << 16) |
                                   ((gDpComp8TimeoutMask  & 0xFFU) << 24);
        if (gDispCcPage != NULL) {
            const UCHAR *dcc = (const UCHAR *)gDispCcPage;
            outStats->LiveCoreGdscr         = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_CORE_GDSCR_OFF));
            outStats->LiveAhbCbcr           = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_AHB_CBCR_OFF));
            outStats->LiveDptx0AuxCbcr      = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_AUX_CBCR_OFF));
            outStats->LiveDptx0AuxRcgr      = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_AUX_RCGR_OFF));
            outStats->LiveDptx0LinkCbcr     = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_LINK_CBCR_OFF));
            outStats->LiveDptx0LinkRcgr     = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_LINK_RCGR_OFF));
            outStats->LiveDptx0LinkIntfCbcr = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_LINK_INTF_CBCR_OFF));
            outStats->LiveDptx0Pixel0Cbcr   = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_PIXEL0_CBCR_OFF));
            outStats->LiveDptx0Pixel0Rcgr   = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_PIXEL0_RCGR_OFF));
            outStats->LiveDptx0Pixel1Cbcr   = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_PIXEL1_CBCR_OFF));
            outStats->LiveDptx0Pixel1Rcgr   = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_PIXEL1_RCGR_OFF));
            outStats->LiveDptx0CryptoCbcr   = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_CRYPTO_CBCR_OFF));
            outStats->LiveDptx0UsbRtrCbcr   = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_USB_RTR_CBCR_OFF));

            /* Fail-closed clock gate #1: DP0 AHB (0x0AF54000) requires MDSS core GDSC PWR_ON
             * AND disp_cc_mdss_ahb_clk unhalted (BIT31 == 0). */
            if (gDp0AhbPage != NULL &&
                outStats->LiveAhbCbcr != 0xFFFFFFFFU &&
                (outStats->LiveCoreGdscr & QCOM_GDSC_PWR_ON_BIT) != 0U &&
                (outStats->LiveAhbCbcr & 0x80000000U) == 0U) {
                const UCHAR *dp0 = (const UCHAR *)gDp0AhbPage;
                outStats->MmioMappedMask   |= 8U;
                outStats->LiveDpHwVersion   = READ_REGISTER_ULONG((PULONG)(dp0 + DP0_AHB_HW_VERSION_OFF));
                outStats->LiveDpIntrStatus  = READ_REGISTER_ULONG((PULONG)(dp0 + DP0_AHB_INTR_STATUS_OFF));
                /* Fail-closed clock gate #2: DP0 AUX (0x0AF54200) strictly requires dptx0_aux_clk running! */
                if ((outStats->LiveDptx0AuxCbcr & 0x80000000U) == 0U &&
                    (outStats->LiveDptx0AuxCbcr & 1U) != 0U) {
                    outStats->MmioMappedMask   |= 64U;
                    outStats->LiveDpAuxHpdCtrl  = READ_REGISTER_ULONG((PULONG)(dp0 + DP0_AUX_HPD_CTRL_OFF));
                    outStats->LiveDpAuxHpdState = READ_REGISTER_ULONG((PULONG)(dp0 + DP0_AUX_HPD_STATE_STATUS_OFF));
                }
            }
        }
        /* Fail-closed clock gate #3: QMP USB3+DP COM (0x088E8000) requires gcc_usb30_prim_master_clk
         * AND gcc_usb3_prim_phy_com_aux_clk unhalted (BIT31 == 0). Never touch unclocked QMP! */
        if (gGccUsb3Page != NULL && gQmpDpComPage != NULL) {
            const UCHAR *gusb = (const UCHAR *)gGccUsb3Page;
            ULONG usbMst = READ_REGISTER_ULONG((PULONG)(gusb + GCC_USB30_PRIM_MASTER_CBCR_OFF));
            ULONG comAux = READ_REGISTER_ULONG((PULONG)(gusb + GCC_USB3_PRIM_PHY_COM_AUX_OFF));
            if (usbMst != 0xFFFFFFFFU && comAux != 0xFFFFFFFFU &&
                (usbMst & 0x80000000U) == 0U && (comAux & 0x80000000U) == 0U) {
                const UCHAR *qmp = (const UCHAR *)gQmpDpComPage;
                outStats->MmioMappedMask  |= 16U;
                outStats->LiveQmpPhyMode   = READ_REGISTER_ULONG((PULONG)(qmp + QMP_COM_PHY_MODE_OFF));
                outStats->LiveQmpPowerDown = READ_REGISTER_ULONG((PULONG)(qmp + QMP_COM_POWER_DOWN_OFF));
                outStats->LiveQmpTypecCtrl = READ_REGISTER_ULONG((PULONG)(qmp + QMP_COM_TYPEC_CTRL_OFF));
                /* Fail-closed clock gate #4: QMP DP PHY (0x088EBC00) strictly requires DP mode (BIT1) + PWR_UP + dptx0_aux_clk! */
                if ((outStats->LiveQmpPowerDown & 1U) != 0U &&
                    (outStats->LiveQmpPhyMode & 2U) != 0U &&
                    (outStats->LiveDptx0AuxCbcr & 0x80000000U) == 0U) {
                    ULONG pdCtl = READ_REGISTER_ULONG((PULONG)(qmp + QMP_DP_PHY_PD_CTL_OFF));
                    ULONG pStat = READ_REGISTER_ULONG((PULONG)(qmp + QMP_DP_PHY_STATUS_OFF));
                    outStats->MmioMappedMask  |= 128U;
                    outStats->LiveQmpDpPhyStat = ((pdCtl & 0xFFFFU) << 16) | (pStat & 0xFFFFU);
                }
            }
        }
        KeReleaseSpinLock(&gDpStatsLock, oldIrql);

        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(NP05J_PEP_DP_STATS));
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_VIDEO_PRE_PAS_SHUTDOWN) {
        KIRQL oldIrql;
        ULONG countNow = 0U;

        KeAcquireSpinLock(&gVideoPowerLock, &oldIrql);
        Np05jVideoLogEventLocked(0x0FU, gVideoPoweredOn ? 1U : 0U, gVideoComp2FState);
        if (gEnableVideoCcPep != 0U && gVideoCcPage != NULL && gVideoCcInited && Np05jVideoEnsureAhbLocked()) {
            PUCHAR vcc = (PUCHAR)gVideoCcPage;
            /* Mask VPU wrapper IRQs at WRAPPER_INTR_MASK (0x0AAB0010 = 0x77) while MVS0C GDSC is still ON */
            if (gIrisWrapperPage != NULL && gVideoPoweredOn &&
                (READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_GDSCR_OFF)) & QCOM_GDSC_PWR_ON_BIT) != 0U) {
                WRITE_REGISTER_ULONG((PULONG)((PUCHAR)gIrisWrapperPage + 0x10U), 0x77U);
                KeMemoryBarrier();
            }
            Np05jVideoPowerDownLocked(TRUE);
            WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_BCR_OFF),  1U);
            WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_BCR_OFF), 1U);
            KeStallExecutionProcessor(50U);
            WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_BCR_OFF), 0U);
            WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_BCR_OFF),  0U);
            KeMemoryBarrier();
        }
        gVideoPasShutdownActive = TRUE;
        gVideoPrePasShutdownCount++;
        countNow = gVideoPrePasShutdownCount;
        KeReleaseSpinLock(&gVideoPowerLock, oldIrql);
        if (gEnableVideoCcPep != 0U && gEnableDynamicDdrRpmh != 0U) {
            Np05jTriggerDdrRescanImmediate();
        }

        if (OutputBufferLength >= sizeof(ULONG)) {
            PULONG outCnt = NULL;
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, sizeof(ULONG), (PVOID *)&outCnt, NULL)) &&
                outCnt != NULL) {
                *outCnt = countNow;
                WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(ULONG));
                return;
            }
        }
        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, 0);
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_VIDEO_PRE_INIT) {
        KIRQL oldIrql;
        ULONG countNow = 0U;

        KeAcquireSpinLock(&gVideoPowerLock, &oldIrql);
        Np05jVideoLogEventLocked(0x10U, gVideoPoweredOn ? 1U : 0U, gVideoPasShutdownActive ? 1U : 0U);
        if (gEnableVideoCcPep != 0U && gVideoCcPage != NULL && Np05jVideoEnsureAhbLocked()) {
            BOOLEAN needUp = !gVideoCcInited || !gVideoPoweredOn || gVideoPasShutdownActive;
            if (!needUp) {
                const UCHAR *vcc = (const UCHAR *)gVideoCcPage;
                ULONG pllMode  = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_PLL0_MODE_OFF));
                ULONG mvs0cG   = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_GDSCR_OFF));
                ULONG mvs0G    = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_GDSCR_OFF));
                ULONG mvs0Cbcr = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_CBCR_OFF));
                needUp = ((pllMode & 0x80000001U) != 0x80000001U) ||
                         ((mvs0cG & QCOM_GDSC_PWR_ON_BIT) == 0U) ||
                         ((mvs0G & QCOM_GDSC_PWR_ON_BIT) == 0U) ||
                         ((mvs0Cbcr & QCOM_CBCR_CLK_OFF_BIT) != 0U);
            }
            if (needUp) {
                Np05jVideoPowerUpLocked();
            } else {
                gVideoPasShutdownActive = FALSE;
            }
        } else {
            gVideoPasShutdownActive = FALSE;
        }
        gVideoPreInitCount++;
        countNow = gVideoPreInitCount;
        KeReleaseSpinLock(&gVideoPowerLock, oldIrql);

        if (OutputBufferLength >= sizeof(ULONG)) {
            PULONG outCnt = NULL;
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, sizeof(ULONG), (PVOID *)&outCnt, NULL)) &&
                outCnt != NULL) {
                *outCnt = countNow;
                WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(ULONG));
                return;
            }
        }
        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, 0);
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_SET_POWER_PROFILE) {
        NP05J_PEP_SET_PROFILE_REQ *req = NULL;
        NTSTATUS status = WdfRequestRetrieveInputBuffer(Request, sizeof(*req), (PVOID *)&req, NULL);
        if (!NT_SUCCESS(status) || req == NULL || req->Version != NP05J_POWER_PROFILE_VERSION) {
            WdfRequestCompleteWithInformation(Request, STATUS_INVALID_PARAMETER, 0);
            return;
        }
        KIRQL ppIrql;
        NTSTATUS opStatus = STATUS_SUCCESS;
        KeAcquireSpinLock(&gPowerProfileLock, &ppIrql);
        if (req->Op == NP05J_SET_PROF_OP_SET_AUTO) {
            gManualLockActive = 0L;
        } else if (req->Op == NP05J_SET_PROF_OP_SET_MANUAL) {
            if (req->Enable != 0U) {
                if (req->Profile >= NP05J_PWR_PROF_COUNT) {
                    opStatus = STATUS_INVALID_PARAMETER;
                } else {
                    gManualProfile    = (LONG)req->Profile;
                    gManualLockActive = 1L;
                }
            } else {
                gManualLockActive = 0L;
            }
        } else if (req->Op == NP05J_SET_PROF_OP_SET_GAMESWITCH) {
            if (req->Enable != 0U) {
                gGameSwitchProfile = (req->Profile == (uint32_t)NP05J_PWR_PROF_RISE)
                    ? (LONG)NP05J_PWR_PROF_RISE
                    : (LONG)NP05J_PWR_PROF_DIABLO;
                gGameSwitchActive  = 1L;
            } else {
                gGameSwitchActive  = 0L;
            }
        } else if (req->Op == NP05J_SET_PROF_OP_SYNC_WIN_EPM) {
            if (req->Profile > (uint32_t)NP05J_WIN_EPM_MIXED_REALITY) {
                opStatus = STATUS_INVALID_PARAMETER;
            } else {
                gWinEffectiveMode = (LONG)req->Profile;
            }
        } else {
            opStatus = STATUS_INVALID_PARAMETER;
        }
        KeReleaseSpinLock(&gPowerProfileLock, ppIrql);

        if (!NT_SUCCESS(opStatus)) {
            WdfRequestCompleteWithInformation(Request, opStatus, 0);
            return;
        }
        Np05jRecomputeAndPublishPowerProfile(TRUE);
        if (OutputBufferLength >= sizeof(NP05J_POWER_PROFILE_MSG)) {
            PVOID outBuf = NULL;
            size_t wantSz = (OutputBufferLength >= sizeof(NP05J_PEP_POWER_PROFILE_STATUS))
                ? sizeof(NP05J_PEP_POWER_PROFILE_STATUS)
                : sizeof(NP05J_POWER_PROFILE_MSG);
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, wantSz, &outBuf, NULL)) && outBuf != NULL) {
                NP05J_PEP_POWER_PROFILE_STATUS st;
                Np05jFillPowerProfileStatusSnapshot(&st);
                RtlCopyMemory(outBuf, &st, wantSz);
                WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, wantSz);
                return;
            }
        }
        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, 0);
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_GET_POWER_PROFILE) {
        if (OutputBufferLength < sizeof(NP05J_POWER_PROFILE_MSG)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_PEP_POWER_PROFILE_STATUS));
            return;
        }
        size_t outSz = (OutputBufferLength >= sizeof(NP05J_PEP_POWER_PROFILE_STATUS))
            ? sizeof(NP05J_PEP_POWER_PROFILE_STATUS)
            : sizeof(NP05J_POWER_PROFILE_MSG);
        PVOID outBuf = NULL;
        NTSTATUS status = WdfRequestRetrieveOutputBuffer(Request, outSz, &outBuf, NULL);
        if (NT_SUCCESS(status) && outBuf != NULL) {
            NP05J_PEP_POWER_PROFILE_STATUS st;
            Np05jFillPowerProfileStatusSnapshot(&st);
            RtlCopyMemory(outBuf, &st, outSz);
            WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, outSz);
            return;
        }
        WdfRequestCompleteWithInformation(Request, status, 0);
        return;
    }

    if (IoControlCode == IOCTL_NP05J_PEP_GET_KEP5_AEOB) {
        NP05J_PEP_KEP5_AEOB_STATS *outStats = NULL;
        NTSTATUS status;
        KIRQL oldIrql;

        if (OutputBufferLength < sizeof(NP05J_PEP_KEP5_AEOB_STATS)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_PEP_KEP5_AEOB_STATS));
            return;
        }
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_PEP_KEP5_AEOB_STATS), (PVOID *)&outStats, NULL);
        if (!NT_SUCCESS(status) || outStats == NULL) {
            WdfRequestCompleteWithInformation(Request, status, 0);
            return;
        }

        RtlZeroMemory(outStats, sizeof(*outStats));
        outStats->Version            = NP05J_KEP5_AEOB_STATS_VERSION;
        outStats->StructSize         = (uint32_t)sizeof(*outStats);
        outStats->Kep5MailboxProbed  = gKep5MailboxProbed;
        outStats->Kep5MailboxValid   = gKep5MailboxValid;
        outStats->Kep5MailboxArmed   = gKep5MailboxArmed;
        outStats->Kep5MailboxFlags   = gKep5MailboxFlags;
        outStats->Kep5MailboxShellSz = gKep5MailboxShellSz;
        outStats->Kep5Override       = gKep5CoreParkingOverride;
        outStats->Kep5AntiVgicActive = gKep5AntiVgicActive;
        outStats->LockIntSteerNoPark = gLockIntSteerNoPark;
        outStats->Kep5RegPublished   = gKep5RegPublished;
        outStats->AeobGraphValid     = gCoreAeobGraph.Valid ? 1U : 0U;
        outStats->AeobSource         = gAeobGraphSource;
        outStats->AeobDeviceCount    = gCoreAeobGraph.DeviceCount;
        outStats->AeobAcpiPrepHits   = (uint32_t)InterlockedCompareExchange(&gAeobAcpiPrepHits, 0, 0);
        outStats->AeobDpmRegCount    = (uint32_t)InterlockedCompareExchange(&gAeobDpmRegCount, 0, 0);
        outStats->AeobFStateExecCount = (uint32_t)InterlockedCompareExchange(&gAeobFStateExecCount, 0, 0);

        KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
        outStats->Gpu0CxGdscVote     = gGpuCxVoteGpu0 ? 1U : 0U;
        outStats->SmmuCxGdscRefCount = gGpuCxVoteSmmuCount;
        outStats->CxGdscDeferCount   = gAeobCxGdscDeferCount;
        outStats->CxGdscSmmuOnCount  = gAeobCxGdscSmmuOnCount;
        outStats->CxGdscSmmuOffCount = gAeobCxGdscSmmuOffCount;
        KeReleaseSpinLock(&gGpuPowerLock, oldIrql);

        KeAcquireSpinLock(&gAeobVclkLock, &oldIrql);
        {
            const NP05J_AEOB_VCLK_ENTRY *e;
            e = NpAeobVclkFind(&gCoreAeobVclk, "gcc_hlos1_vote_mmu_tcu_clk");
            if (e != NULL) {
                outStats->VclkMmuTcuRef   = e->RefCount;
                outStats->VclkMmuTcuVotes = e->VoteOnCount + e->VoteOffCount;
            }
            e = NpAeobVclkFind(&gCoreAeobVclk, "gpu_cc_hlos1_vote_gpu_smmu_clk");
            if (e != NULL) {
                outStats->VclkGpuCcSmmuRef   = e->RefCount;
                outStats->VclkGpuCcSmmuVotes = e->VoteOnCount + e->VoteOffCount;
            }
            e = NpAeobVclkFind(&gCoreAeobVclk, "gcc_hlos1_vote_gpu_smmu_clk");
            if (e != NULL) {
                outStats->VclkGccGpuSmmuRef   = e->RefCount;
                outStats->VclkGccGpuSmmuVotes = e->VoteOnCount + e->VoteOffCount;
            }
            outStats->VclkTotalOnVotes  = gCoreAeobVclk.TotalOnVotes;
            outStats->VclkTotalOffVotes = gCoreAeobVclk.TotalOffVotes;
        }
        KeReleaseSpinLock(&gAeobVclkLock, oldIrql);

        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(*outStats));
        return;
    }

    if (Np05jVpuXlatHandleIoctl(Request, IoControlCode, InputBufferLength, OutputBufferLength)) {
        return;
    }

    if (QcomProfIfDispatch(Request, IoControlCode, InputBufferLength, OutputBufferLength)) {
        return;
    }

    WdfRequestCompleteWithInformation(Request, STATUS_NOT_SUPPORTED, 0);
}

/* =========================================================================
 * Strictly IRQL-Safe (<= HIGH_LEVEL) CPU DeviceId Matcher
 * ("\_SB.CLU0.CPU0..CPU5", "\_SB.CLU1.CPU6..CPU7", legacy "\_SB.CPU0..CPU7", or "ACPI0007\0..7")
 * ========================================================================= */
static
BOOLEAN
Np05jUnicodeContainsAsciiI(
    _In_opt_ PCUNICODE_STRING Str,
    _In_     const CHAR      *Needle
    );

static
BOOLEAN
Np05jParseCpuIndex(
    _In_opt_ PCUNICODE_STRING DeviceId,
    _Out_    PULONG           CpuIdxOut
    )
{
    if (DeviceId == NULL || DeviceId->Buffer == NULL || DeviceId->Length < (5 * sizeof(WCHAR))) {
        return FALSE;
    }

    ULONG chars = DeviceId->Length / sizeof(WCHAR);
    const WCHAR *b = DeviceId->Buffer;

    /* Ignore trailing NUL if present */
    while (chars > 0 && b[chars - 1] == L'\0') {
        chars--;
    }
    if (chars >= 5) {
        WCHAR sep = b[chars - 5];
        WCHAR c0  = b[chars - 4];
        WCHAR c1  = b[chars - 3];
        WCHAR c2  = b[chars - 2];
        WCHAR dig = b[chars - 1];

        if ((sep == L'.' || sep == L'\\') &&
            (c0 == L'C' || c0 == L'c') &&
            (c1 == L'P' || c1 == L'p') &&
            (c2 == L'U' || c2 == L'u') &&
            (dig >= L'0' && dig < (WCHAR)(L'0' + NP05J_CPU_COUNT))) {
            *CpuIdxOut = (ULONG)(dig - L'0');
            return TRUE;
        }
    }

    /* Fallback for ACPI0007 instance paths (e.g. ACPI\ACPI0007\0..7) */
    if (chars >= 2 && Np05jUnicodeContainsAsciiI(DeviceId, "ACPI0007")) {
        WCHAR dig = b[chars - 1];
        WCHAR prev = b[chars - 2];
        if ((prev == L'\\' || prev == L'.' || prev == L'_' || prev == L'#') &&
            dig >= L'0' && dig < (WCHAR)(L'0' + NP05J_CPU_COUNT)) {
            *CpuIdxOut = (ULONG)(dig - L'0');
            return TRUE;
        }
    }
    return FALSE;
}

static
BOOLEAN
Np05jIsUar1DeviceId(
    _In_opt_ PCUNICODE_STRING DeviceId
    )
{
    if (DeviceId == NULL || DeviceId->Buffer == NULL || DeviceId->Length < (5 * sizeof(WCHAR))) {
        return FALSE;
    }
    ULONG chars = DeviceId->Length / sizeof(WCHAR);
    const WCHAR *b = DeviceId->Buffer;
    while (chars > 0 && b[chars - 1] == L'\0') {
        chars--;
    }
    if (chars < 5) {
        return FALSE;
    }
    WCHAR sep = b[chars - 5];
    WCHAR u0  = b[chars - 4];
    WCHAR u1  = b[chars - 3];
    WCHAR u2  = b[chars - 2];
    WCHAR u3  = b[chars - 1];
    return ((sep == L'.' || sep == L'\\') &&
            (u0 == L'U' || u0 == L'u') &&
            (u1 == L'A' || u1 == L'a') &&
            (u2 == L'R' || u2 == L'r') &&
            (u3 == L'1'));
}

static
BOOLEAN
Np05jUnicodeContainsAsciiI(
    _In_opt_ PCUNICODE_STRING Str,
    _In_     const CHAR      *Needle
    )
{
    if (Str == NULL || Str->Buffer == NULL || Needle == NULL || Needle[0] == '\0') {
        return FALSE;
    }
    ULONG chars = Str->Length / sizeof(WCHAR);
    for (ULONG i = 0; i < chars; i++) {
        ULONG j = 0;
        while (Needle[j] != '\0' && (i + j) < chars) {
            WCHAR c1 = Str->Buffer[i + j];
            WCHAR c2 = (WCHAR)(UCHAR)Needle[j];
            if (c1 >= L'a' && c1 <= L'z') c1 = (WCHAR)(c1 - L'a' + L'A');
            if (c2 >= L'a' && c2 <= L'z') c2 = (WCHAR)(c2 - L'a' + L'A');
            if (c1 != c2) break;
            j++;
        }
        if (Needle[j] == '\0') {
            return TRUE;
        }
    }
    return FALSE;
}

static
BOOLEAN
Np05jIsGpu0DeviceId(
    _In_opt_ PCUNICODE_STRING DeviceId
    )
{
    return Np05jUnicodeContainsAsciiI(DeviceId, ".GPU0") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\GPU0") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM0F36");
}

static
BOOLEAN
Np05jIsEva0DeviceId(
    _In_opt_ PCUNICODE_STRING DeviceId
    )
{
    return Np05jUnicodeContainsAsciiI(DeviceId, ".EVA0") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\EVA0") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM0FD7");
}

static
BOOLEAN
Np05jIsSmmuDeviceId(
    _In_opt_ PCUNICODE_STRING DeviceId
    )
{
    return Np05jUnicodeContainsAsciiI(DeviceId, ".SMMU") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\SMMU") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".MMU0") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\MMU0") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".MMU1") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\MMU1") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM0FF9") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM0F09") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM0C09");
}

static
PNP05J_PEP_PERF_DEV
Np05jHandleToPerfDev(
    _In_opt_ PEPHANDLE Handle
    )
{
    ULONG_PTR p = (ULONG_PTR)Handle;
    ULONG_PTR base = (ULONG_PTR)&gPerfStubDevs[0];
    if (p < base || p >= base + sizeof(gPerfStubDevs)) {
        return NULL;
    }
    if (((p - base) % sizeof(NP05J_PEP_PERF_DEV)) != 0) {
        return NULL;
    }
    return (PNP05J_PEP_PERF_DEV)Handle;
}

static
BOOLEAN
Np05jIsSpiDeviceId(
    _In_opt_ PCUNICODE_STRING DeviceId
    )
{
    return Np05jUnicodeContainsAsciiI(DeviceId, "QCOM0F0E") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".SPI") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\SPI");
}

static
BOOLEAN
Np05jIsDxkmTelemetryDeviceId(
    _In_opt_ PCUNICODE_STRING DeviceId
    )
{
    /* Defense-in-depth for DXKM GPU_/VIDEO_/VIDEO2_ telemetry nodes if ever queried by PoFx
     * (trailing underscore guarantees zero collision with \_SB.GPU0). */
    return Np05jUnicodeContainsAsciiI(DeviceId, ".GPU_") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\GPU_") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".VIDEO_") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\VIDEO_") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".VIDEO2_") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\VIDEO2_");
}

static
BOOLEAN
Np05jIsPerfStubDeviceId(
    _In_opt_ PCUNICODE_STRING DeviceId
    )
{
    /* GPU0 (Adreno 830 / MDSS Display), ACPI DSP Subsystems (qcsubsys8480: ADSS/CDSS/SCCP/SPSS/MPSS/SOCS),
     * Downstream Audio PDOs (QCOM0F22/0FF6/0FB7), EVA (QCOM0FD7), Crypto (QCOM1032), QDSS (QCOM0F56),
     * stock QUPv3 SPI (QCOM0F0E, PEP-supplied frequency table), and DXKM telemetry stubs. */
    return Np05jIsGpu0DeviceId(DeviceId) ||
           Np05jIsSmmuDeviceId(DeviceId) ||
           Np05jIsSpiDeviceId(DeviceId) ||
           Np05jIsDxkmTelemetryDeviceId(DeviceId) ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".ADSS") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\ADSS") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".CDSS") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\CDSS") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".SOCS") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\SOCS") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".SCCP") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\SCCP") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".SPSS") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\SPSS") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".MPSS") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".EVA0") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\EVA0") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".QCE0") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\QCE0") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".QDSS") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM0F1B") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM0FA6") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM1036") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM0F8D") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM103B") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM0F20") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM0FD7") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM1032") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM0F56") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM0F22") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM0FF6") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "QCOM0FB7") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".ADCM") ||
           Np05jUnicodeContainsAsciiI(DeviceId, "\\ADCM") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".ASCD") ||
           Np05jUnicodeContainsAsciiI(DeviceId, ".AUCD");
}

/* =========================================================================
 * SM8750 GPU0 Comp #1 (GRAPHICS_POWER_STATES) Clock & CX GDSC Helpers
 * All helpers below MUST be called with gGpuPowerLock held (<= DISPATCH_LEVEL).
 * Zero GPU_CC/GCC writes ever execute when gGpuSlumberPepMode == 0 or !gGpuCcWritable.
 * ========================================================================= */
static
VOID
Np05jGpuCbcrEnableLocked(
    _In_ volatile ULONG *Reg
    )
{
    ULONG v = READ_REGISTER_ULONG((PULONG)Reg);
    WRITE_REGISTER_ULONG((PULONG)Reg, v | QCOM_CBCR_CLK_ENABLE_BIT);
    for (ULONG t = 0; t < NP05J_GPU_CBCR_POLL_TRIES; t++) {
        v = READ_REGISTER_ULONG((PULONG)Reg);
        ULONG st = (v >> 28) & 0xFU; /* ClockDxe.efi 0xf80c: ON when bits[31:28] in {0, 2} */
        if (st == 0U || st == 2U) {
            return;
        }
        KeStallExecutionProcessor(2U);
    }
    gGpuClkPollTimeouts++;
}

static
VOID
Np05jGpuCbcrDisableLocked(
    _In_ volatile ULONG *Reg,
    _In_ BOOLEAN PollClkOff,
    _In_ ULONG DelayUs
    )
{
    ULONG v = READ_REGISTER_ULONG((PULONG)Reg);
    WRITE_REGISTER_ULONG((PULONG)Reg, v & ~QCOM_CBCR_CLK_ENABLE_BIT);
    if (PollClkOff) {
        for (ULONG t = 0; t < NP05J_GPU_CBCR_POLL_TRIES; t++) {
            v = READ_REGISTER_ULONG((PULONG)Reg);
            if ((v & QCOM_CBCR_CLK_OFF_BIT) != 0U) {
                return;
            }
            KeStallExecutionProcessor(2U);
        }
        gGpuClkPollTimeouts++;
    } else if (DelayUs > 0U) {
        KeStallExecutionProcessor(DelayUs);
    }
}

static
VOID
Np05jGpuGate6ClocksLocked(
    VOID
    )
{
    if (!gGpuCcWritable || gGpuCcPage == NULL || gGccGpuPage == NULL) {
        return;
    }
    PUCHAR cc  = (PUCHAR)gGpuCcPage;
    PUCHAR gcc = (PUCHAR)gGccGpuPage;

    /* Reverse G1MD order with exact upstream SM8750 gpucc-sm8750.c / gcc-sm8750.c halt semantics:
     *   - gpu_cc_ahb_clk       (0x90BC): BRANCH_HALT_DELAY -> 10 us settle, do NOT poll CLK_OFF
     *   - gpu_cc_cxo_clk       (0x90E4): BRANCH_HALT       -> poll CLK_OFF == 1
     *   - gpu_cc_cx_gmu_clk    (0x90D4): BRANCH_HALT_VOTED -> clear BIT0, no CLK_OFF poll (HW/GMU vote)
     *   - gpu_cc_memnoc_gfx    (0x90F4): BRANCH_HALT_VOTED -> clear BIT0, no CLK_OFF poll
     *   - gcc_gpu_gemnoc_gfx  (0x171010): BRANCH_HALT_VOTED -> clear BIT0, no CLK_OFF poll
     *   - gpu_cc_hub_cx_int    (0x90E8): BRANCH_HALT_VOTED -> clear BIT0, no CLK_OFF poll */
    Np05jGpuCbcrDisableLocked((volatile ULONG *)(cc  + GPU_CC_AHB_CBCR_OFF),         FALSE, 10U);
    Np05jGpuCbcrDisableLocked((volatile ULONG *)(cc  + GPU_CC_CXO_CBCR_OFF),         TRUE,   0U);
    Np05jGpuCbcrDisableLocked((volatile ULONG *)(cc  + GPU_CC_CX_GMU_CBCR_OFF),      FALSE,  0U);
    Np05jGpuCbcrDisableLocked((volatile ULONG *)(cc  + GPU_CC_MEMNOC_GFX_CBCR_OFF),  FALSE,  0U);
    Np05jGpuCbcrDisableLocked((volatile ULONG *)(gcc + GCC_GPU_GEMNOC_GFX_CBCR_OFF), FALSE,  0U);
    Np05jGpuCbcrDisableLocked((volatile ULONG *)(cc  + GPU_CC_HUB_CX_INT_CBCR_OFF),  FALSE,  0U);

    gGpuClksGated = TRUE;
    gGpuClkGateCount++;
}

static
VOID
Np05jGpuUngate6ClocksLocked(
    VOID
    )
{
    if (!gGpuCcWritable || gGpuCcPage == NULL || gGccGpuPage == NULL) {
        return;
    }
    PUCHAR cc  = (PUCHAR)gGpuCcPage;
    PUCHAR gcc = (PUCHAR)gGccGpuPage;

    /* Forward G1MD order (6 non-AON branch CBCRs) */
    Np05jGpuCbcrEnableLocked((volatile ULONG *)(cc  + GPU_CC_HUB_CX_INT_CBCR_OFF));
    Np05jGpuCbcrEnableLocked((volatile ULONG *)(gcc + GCC_GPU_GEMNOC_GFX_CBCR_OFF));
    Np05jGpuCbcrEnableLocked((volatile ULONG *)(cc  + GPU_CC_MEMNOC_GFX_CBCR_OFF));
    Np05jGpuCbcrEnableLocked((volatile ULONG *)(cc  + GPU_CC_CX_GMU_CBCR_OFF));
    Np05jGpuCbcrEnableLocked((volatile ULONG *)(cc  + GPU_CC_CXO_CBCR_OFF));
    Np05jGpuCbcrEnableLocked((volatile ULONG *)(cc  + GPU_CC_AHB_CBCR_OFF));

    gGpuClksGated = FALSE;
    gGpuClkUngateCount++;
}

static
VOID
Np05jGpuCxGdscEnableLocked(
    VOID
    )
{
    if (!gGpuCcWritable || gGpuCcPage == NULL) {
        return;
    }
    volatile ULONG *gdscr  = (volatile ULONG *)((PUCHAR)gGpuCcPage + GPU_CC_CX_GDSCR_OFF);
    volatile ULONG *cfgReg = (volatile ULONG *)((PUCHAR)gGpuCcPage + GPU_CC_CX_GDSC_CFG_OFF);
    volatile ULONG *hwCtrl = (volatile ULONG *)((PUCHAR)gGpuCcPage + GPU_CC_CX_GDSC_HW_CTRL_OFF);
    ULONG v = READ_REGISTER_ULONG((PULONG)gdscr);

    /* Exact qcpep8480 GDSC HAL (WHQL 0x140229bc0): ensure BIT11 (RETAIN_FF_ENABLE) before clearing SW_COLLAPSE */
    if ((v & QCOM_GDSC_RETAIN_FF_BIT) == 0U) {
        v |= QCOM_GDSC_RETAIN_FF_BIT;
        WRITE_REGISTER_ULONG((PULONG)gdscr, v);
    }
    WRITE_REGISTER_ULONG((PULONG)gdscr, v & ~QCOM_GDSC_SW_COLLAPSE_BIT);

    /* Poll BIT31 PWR_ON on GDSCR (0x03D99080) & HW_CTRL (0x03D99094), plus qcpep HAL BIT16 on CFG (0x03D99084) */
    BOOLEAN ok = FALSE;
    for (ULONG t = 0; t < NP05J_GPU_GDSC_POLL_TRIES; t++) {
        ULONG g = READ_REGISTER_ULONG((PULONG)gdscr);
        ULONG c = READ_REGISTER_ULONG((PULONG)cfgReg);
        ULONG h = READ_REGISTER_ULONG((PULONG)hwCtrl);
        if ((((g & QCOM_GDSC_PWR_ON_BIT) != 0U) && ((h & QCOM_GDSC_PWR_ON_BIT) != 0U)) ||
            ((c & QCOM_GDSC_CFG_PWR_ON_BIT) != 0U)) {
            ok = TRUE;
            break;
        }
        KeStallExecutionProcessor(2U);
    }
    if (!ok) {
        gGpuCxTimeouts++;
    }
    gGpuCxCollapsed = FALSE;
    gGpuCxUncollapseCount++;
}

static
VOID
Np05jGpuCxGdscDisableLocked(
    VOID
    )
{
    if (!gGpuCcWritable || gGpuCcPage == NULL) {
        return;
    }
    volatile ULONG *gdscr = (volatile ULONG *)((PUCHAR)gGpuCcPage + GPU_CC_CX_GDSCR_OFF);
    ULONG v = READ_REGISTER_ULONG((PULONG)gdscr);
    /* ClockDxe.efi 0xfb60: gpu_cc_cx_gdsc is VOTABLE (SMMU vote GDSCs untouched to protect kgsl_smmu),
     * so set SW_COLLAPSE=1 without spinning on PWR_ON==0. */
    WRITE_REGISTER_ULONG((PULONG)gdscr, v | QCOM_GDSC_SW_COLLAPSE_BIT);
    gGpuCxCollapsed = TRUE;
    gGpuCxCollapseCount++;
}

static
VOID
Np05jGpuSnapshotGxGdscrLocked(
    VOID
    )
{
    if (gGxClkCtlRoPage != NULL && !gGpuClksGated && !gGpuCxCollapsed) {
        const volatile ULONG *gxGdscr = (const volatile ULONG *)((const UCHAR *)gGxClkCtlRoPage + GX_CLKCTL_GX_GDSCR_OFF);
        gGpuLastGxGdscr = READ_REGISTER_ULONG((PULONG)gxGdscr);
    }
}

/* Wait up to 300 us for GX_GDSCR (0x03D68024) BIT31 (PWR_ON) == 0 before gating
 * gpu_cc_ahb_clk / gpu_cc_cx_gmu_clk or collapsing gpu_cc_cx_gdsc.
 * Collapsing CX underneath a live GX triggers AHB Fence Drop Mode -> 0x133 DPC_WATCHDOG_VIOLATION. */
static
BOOLEAN
Np05jGpuWaitGxCollapsedLocked(
    VOID
    )
{
    if (gGxClkCtlRoPage == NULL || gGpuClksGated || gGpuCxCollapsed) {
        return TRUE;
    }
    const volatile ULONG *gxGdscr = (const volatile ULONG *)((const UCHAR *)gGxClkCtlRoPage + GX_CLKCTL_GX_GDSCR_OFF);
    for (ULONG t = 0U; t < 150U; t++) {
        ULONG v = READ_REGISTER_ULONG((PULONG)gxGdscr);
        gGpuLastGxGdscr = v;
        if ((v & QCOM_GDSC_PWR_ON_BIT) == 0U) {
            return TRUE;
        }
        KeStallExecutionProcessor(2U);
    }
    gGpuGxStillOnAborts++;
    return FALSE;
}

/* Inspect ACTUAL hardware CX GDSC & key GPU_CC CBCRs (immune to SW/HW desync across Modern Standby). */
static
VOID
Np05jGpuQueryHwStateLocked(
    _Out_ PBOOLEAN OutCxCollapsed,
    _Out_ PBOOLEAN OutClksGated
    )
{
    BOOLEAN cxOff  = gGpuCxCollapsed;
    BOOLEAN clkOff = gGpuClksGated;

    if (gGpuCcPage != NULL) {
        const UCHAR *cc = (const UCHAR *)gGpuCcPage;
        ULONG gdscr = READ_REGISTER_ULONG((PULONG)(cc + GPU_CC_CX_GDSCR_OFF));
        ULONG ahb   = READ_REGISTER_ULONG((PULONG)(cc + GPU_CC_AHB_CBCR_OFF));
        ULONG cxo   = READ_REGISTER_ULONG((PULONG)(cc + GPU_CC_CXO_CBCR_OFF));
        ULONG gmu   = READ_REGISTER_ULONG((PULONG)(cc + GPU_CC_CX_GMU_CBCR_OFF));
        if (((gdscr & QCOM_GDSC_SW_COLLAPSE_BIT) != 0U) || ((gdscr & QCOM_GDSC_PWR_ON_BIT) == 0U)) {
            cxOff = TRUE;
        }
        if (((ahb & QCOM_CBCR_CLK_ENABLE_BIT) == 0U) ||
            ((cxo & QCOM_CBCR_CLK_ENABLE_BIT) == 0U) ||
            ((cxo & QCOM_CBCR_CLK_OFF_BIT) != 0U) ||
            ((gmu & QCOM_CBCR_CLK_ENABLE_BIT) == 0U)) {
            clkOff = TRUE;
        }
    }
    *OutCxCollapsed = cxOff;
    *OutClksGated   = clkOff;
}

/* Safe GRAPHICS_RESET (Comp #1 Set 0 == 1): gate 6 clocks BEFORE CX collapse,
 * hold reset 1 ms, uncollapse CX, then ungate all 6 clocks so GMU FW reloads cleanly. */
static
VOID
Np05jGpuHandleGfxResetLocked(
    VOID
    )
{
    gGpuGfxResetCount++;
    gGpuCxVoteGpu0 = TRUE;
    if (gGpuSlumberPepMode == 0U || !gGpuCcWritable) {
        return;
    }
    Np05jGpuSnapshotGxGdscrLocked();
    if (!gGpuClksGated) {
        Np05jGpuGate6ClocksLocked();
    }
    if (gGpuSlumberPepMode >= 2U) {
        if (gGpuCxVoteSmmuCount == 0U) {
            Np05jGpuCxGdscDisableLocked();
            for (ULONG step = 0U; step < NP05J_GPU_RESET_DELAY_STEPS; step++) {
                KeStallExecutionProcessor(10U);
            }
            Np05jGpuCxGdscEnableLocked();
        } else {
            gAeobCxGdscDeferCount++;
            if (gGpuCxCollapsed) {
                Np05jGpuCxGdscEnableLocked();
            }
        }
        gGpuComp1Set2 = 1U;
    }
    Np05jGpuUngate6ClocksLocked();
    gGpuComp1FState = 0U;
}

/* Safe CX_HS_MGMT (Comp #1 Set 2: 1=CX ON, 2=CX OFF): keep 6-clock gating strictly paired with CX GDSC. */
static
VOID
Np05jGpuHandleCxHsMgmtLocked(
    _In_ ULONG StateVal
    )
{
    if (gGpuSlumberPepMode == 0U || !gGpuCcWritable) {
        return;
    }
    if (StateVal == 1U) {
        BOOLEAN hwCxOff = FALSE, hwClkOff = FALSE;
        gGpuCxVoteGpu0 = TRUE;
        Np05jGpuQueryHwStateLocked(&hwCxOff, &hwClkOff);
        if (gGpuSlumberPepMode >= 2U && (gGpuCxCollapsed || hwCxOff)) {
            Np05jGpuCxGdscEnableLocked();
        }
        if (gGpuClksGated || hwClkOff) {
            Np05jGpuUngate6ClocksLocked();
        }
        gGpuComp1FState = 0U;
    } else if (StateVal == 2U) {
        gGpuCxVoteGpu0 = FALSE;
        if (InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) != 0) {
            return;
        }
        if (!Np05jGpuWaitGxCollapsedLocked()) {
            return;
        }
        if (!gGpuClksGated) {
            Np05jGpuGate6ClocksLocked();
        }
        if (gGpuSlumberPepMode >= 2U && !gGpuCxCollapsed) {
            if (gGpuCxVoteSmmuCount == 0U) {
                Np05jGpuCxGdscDisableLocked();
            } else {
                gAeobCxGdscDeferCount++;
            }
        }
    }
}

/* =========================================================================
 * AeobParser v2 ('AeoB' TLV) Execution Engine & KEP5 Fail-Closed Handshake
 * ========================================================================= */
static NP05J_AEOB_GRAPH gAeobTempGraph;

static
VOID
Np05jAeobEnsureDefaultLoaded(
    VOID
    )
{
    if (!gCoreAeobGraph.Valid) {
        const uint8_t *smmcBuf = NULL;
        uint32_t smmcLen = 0U;
        NpAeobGetDefaultSm8750Smmc(&smmcBuf, &smmcLen);
        if (NpAeobParseGraph(&gCoreAeobGraph, smmcBuf, smmcLen) == NP_OK) {
            gAeobGraphSource = 1U;
        }
    }
}

static
VOID
Np05jLoadAeobGraphFromRegOrFallback(
    _In_opt_ WDFDEVICE Device
    )
{
    WDFKEY hwKey = NULL;
    WDFKEY resKey = NULL;
    UNICODE_STRING subName;
    UNICODE_STRING valName;
    ULONG valueLen = 0U;
    ULONG valueType = 0U;

    Np05jAeobEnsureDefaultLoaded();
    if (Device == NULL || KeGetCurrentIrql() != PASSIVE_LEVEL || gAeobGraphSource >= 2U) {
        return;
    }

    if (!NT_SUCCESS(WdfDeviceOpenRegistryKey(
            Device, PLUGPLAY_REGKEY_DEVICE, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &hwKey)) ||
        hwKey == NULL) {
        return;
    }

    RtlInitUnicodeString(&subName, L"Resources");
    if (NT_SUCCESS(WdfRegistryOpenKey(hwKey, &subName, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &resKey)) &&
        resKey != NULL) {
        RtlInitUnicodeString(&valName, L"SMMU");
        RtlZeroMemory(gAeobLoadScratch, sizeof(gAeobLoadScratch));
        if (NT_SUCCESS(WdfRegistryQueryValue(
                resKey, &valName, sizeof(gAeobLoadScratch) - sizeof(WCHAR),
                gAeobLoadScratch, &valueLen, &valueType)) &&
            valueLen > 0U) {
            if (valueType == REG_BINARY && valueLen >= NP05J_AEOB_V2_HEADER_SIZE) {
                if (NpAeobParseGraph(&gAeobTempGraph, gAeobLoadScratch, valueLen) == NP_OK) {
                    gCoreAeobGraph = gAeobTempGraph;
                    gAeobGraphSource = 2U;
                }
            } else if ((valueType == REG_SZ || valueType == REG_EXPAND_SZ) && valueLen >= sizeof(WCHAR)) {
                WCHAR pathBuf[260];
                const WCHAR *src = (const WCHAR *)gAeobLoadScratch;
                ULONG srcChars = valueLen / sizeof(WCHAR);
                ULONG dstPos = 0U;
                while (srcChars > 0U && src[srcChars - 1U] == L'\0') {
                    srcChars--;
                }
                if (srcChars >= 3U && src[1] == L':' && src[2] == L'\\') {
                    pathBuf[0] = L'\\'; pathBuf[1] = L'?'; pathBuf[2] = L'?'; pathBuf[3] = L'\\';
                    dstPos = 4U;
                }
                for (ULONG i = 0U; i < srcChars && (dstPos + 1U) < 260U; i++) {
                    pathBuf[dstPos++] = src[i];
                }
                pathBuf[dstPos] = L'\0';
                if (dstPos >= 4U && pathBuf[0] == L'\\') {
                    UNICODE_STRING filePath;
                    OBJECT_ATTRIBUTES oa;
                    IO_STATUS_BLOCK iosb;
                    HANDLE hFile = NULL;
                    RtlInitUnicodeString(&filePath, pathBuf);
                    InitializeObjectAttributes(&oa, &filePath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
                    RtlZeroMemory(&iosb, sizeof(iosb));
                    if (NT_SUCCESS(ZwCreateFile(
                            &hFile, FILE_GENERIC_READ, &oa, &iosb, NULL,
                            FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
                            FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0U)) &&
                        hFile != NULL) {
                        RtlZeroMemory(gAeobLoadScratch, sizeof(gAeobLoadScratch));
                        RtlZeroMemory(&iosb, sizeof(iosb));
                        if (NT_SUCCESS(ZwReadFile(
                                hFile, NULL, NULL, NULL, &iosb,
                                gAeobLoadScratch, sizeof(gAeobLoadScratch), NULL, NULL)) &&
                            iosb.Information >= NP05J_AEOB_V2_HEADER_SIZE) {
                            if (NpAeobParseGraph(&gAeobTempGraph, gAeobLoadScratch, (uint32_t)iosb.Information) == NP_OK) {
                                gCoreAeobGraph = gAeobTempGraph;
                                gAeobGraphSource = 3U;
                            }
                        }
                        ZwClose(hFile);
                    }
                }
            }
        }
        WdfRegistryClose(resKey);
    }
    WdfRegistryClose(hwKey);
}

static
VOID
Np05jAeobExecuteFState(
    _In_ const CHAR *DevicePath,
    _In_ ULONG       ComponentIndex,
    _In_ ULONG       TargetFState
    )
{
    const NP05J_AEOB_FSTATE *fs;

    if (!gCoreAeobGraph.Valid || DevicePath == NULL || DevicePath[0] == '\0') {
        return;
    }

    fs = NpAeobFindFState(&gCoreAeobGraph, DevicePath, ComponentIndex, TargetFState);
    if (fs == NULL && TargetFState > 1U) {
        fs = NpAeobFindFState(&gCoreAeobGraph, DevicePath, ComponentIndex, 1U);
    }
    if (fs == NULL) {
        return;
    }

    InterlockedIncrement(&gAeobFStateExecCount);

    for (uint32_t i = 0U; i < fs->ActionCount; i++) {
        const NP05J_AEOB_ACTION *act = &fs->Actions[i];
        if (act->Kind == NP05J_AEOB_RES_FOOTSWITCH &&
            NpPepStrEqual(act->Name, "gpu_cc_cx_gdsc")) {
            BOOLEAN notifyUp = FALSE;
            BOOLEAN notifyDn = FALSE;
            KIRQL oldIrql;

            KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
            if (act->Action == NP05J_AEOB_ACTION_VOTE_ON) {
                gGpuCxVoteSmmuCount++;
                gAeobCxGdscSmmuOnCount++;
                if (gGpuSlumberPepMode >= 2U && gGpuCcWritable) {
                    BOOLEAN hwCxOff = FALSE, hwClkOff = FALSE;
                    Np05jGpuQueryHwStateLocked(&hwCxOff, &hwClkOff);
                    UNREFERENCED_PARAMETER(hwClkOff);
                    if (gGpuCxCollapsed || hwCxOff) {
                        Np05jGpuCxGdscEnableLocked();
                        gGpuComp1Set2 = 1U;
                        notifyUp = TRUE;
                    }
                }
            } else if (act->Action == NP05J_AEOB_ACTION_VOTE_OFF) {
                if (gGpuCxVoteSmmuCount > 0U) {
                    gGpuCxVoteSmmuCount--;
                }
                gAeobCxGdscSmmuOffCount++;
                if (gGpuCxVoteSmmuCount == 0U) {
                    if (!gGpuCxVoteGpu0 &&
                        gGpuSlumberPepMode >= 2U && gGpuCcWritable &&
                        !gGpuCxCollapsed && gGpuClksGated &&
                        InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) == 0 &&
                        Np05jGpuWaitGxCollapsedLocked()) {
                        Np05jGpuCxGdscDisableLocked();
                        gGpuComp1Set2 = 2U;
                        notifyDn = TRUE;
                    } else if (gGpuCxVoteGpu0) {
                        gAeobCxGdscDeferCount++;
                    }
                }
            }
            KeReleaseSpinLock(&gGpuPowerLock, oldIrql);

            if (notifyUp) {
                Np05jNotifyFootswitch(DevicePath, "gpu_cc_cx_gdsc/enable", 3U);
            } else if (notifyDn) {
                Np05jNotifyFootswitch(DevicePath, "gpu_cc_cx_gdsc/enable", 2U);
            }
        } else {
            /* Virtual refcount-tracked clock/footswitch vote: 0 unverified MMIO writes (100% XPU-safe!) */
            KIRQL vIrql;
            KeAcquireSpinLock(&gAeobVclkLock, &vIrql);
            (void)NpAeobVclkVote(&gCoreAeobVclk, act->Kind, act->Name, act->Action, NULL);
            KeReleaseSpinLock(&gAeobVclkLock, vIrql);
        }
    }
}

static
VOID
Np05jProbeKep5MailboxAndPublish(
    _In_ BOOLEAN WriteRegistry
    )
{
    if (gKep5MailboxProbed == 0U &&
        NpXpuCheckMmioRange(NP05J_FDT_MAILBOX_PA, 0x1000ULL, false)) {
        PHYSICAL_ADDRESS pa;
        PVOID va;
        pa.QuadPart = (LONGLONG)NP05J_FDT_MAILBOX_PA;
        va = MmMapIoSpaceEx(pa, 0x1000U, PAGE_READONLY | PAGE_NOCACHE);
        if (va != NULL) {
            NP05J_KEP5_MAILBOX mbx;
            const volatile ULONG *src = (const volatile ULONG *)((const UCHAR *)va + NP05J_KEP5_MBX_OFFSET);
            ULONG words[8];
            for (ULONG i = 0U; i < 8U; i++) {
                words[i] = READ_REGISTER_ULONG((PULONG)(src + i));
            }
            MmUnmapIoSpace(va, 0x1000U);

            RtlCopyMemory(&mbx, words, sizeof(mbx));
            gKep5MailboxProbed = 1U;
            gKep5MailboxValid  = Np05jKep5ValidateMailbox(&mbx);
            gKep5MailboxArmed  = Np05jKep5IsGicPremaskArmed(&mbx);
            gKep5MailboxFlags  = gKep5MailboxValid ? mbx.Flags : 0U;
            gKep5MailboxShellSz = gKep5MailboxValid ? mbx.ShellSz : 0U;
        }
    }

    gKep5AntiVgicActive = Np05jKep5ResolveActive(gKep5MailboxArmed, gKep5CoreParkingOverride);
    gLockIntSteerNoPark = (gKep5AntiVgicActive != 0U) ? 0U : 1U;
    if (gNativeCoreReady) {
        NpPpmSetKep5LockState(&gCorePpm, (gKep5AntiVgicActive != 0U));
    }

    if (WriteRegistry && KeGetCurrentIrql() == PASSIVE_LEVEL) {
        UNICODE_STRING keyPath;
        OBJECT_ATTRIBUTES oa;
        HANDLE hKey = NULL;
        RtlInitUnicodeString(&keyPath, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J");
        InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        if (NT_SUCCESS(ZwCreateKey(&hKey, KEY_SET_VALUE | KEY_CREATE_SUB_KEY, &oa, 0U, NULL, REG_OPTION_NON_VOLATILE, NULL)) &&
            hKey != NULL) {
            UNICODE_STRING vn;
            ULONG vActive = gKep5AntiVgicActive;
            ULONG vFlags  = gKep5MailboxFlags;
            ULONG vOver   = gKep5CoreParkingOverride;
            RtlInitUnicodeString(&vn, L"Kep5Active");
            if (NT_SUCCESS(ZwSetValueKey(hKey, &vn, 0U, REG_DWORD, &vActive, sizeof(vActive)))) {
                gKep5RegPublished = 1U;
            }
            RtlInitUnicodeString(&vn, L"Kep5MailboxFlags");
            (VOID)ZwSetValueKey(hKey, &vn, 0U, REG_DWORD, &vFlags, sizeof(vFlags));
            RtlInitUnicodeString(&vn, L"Kep5Override");
            (VOID)ZwSetValueKey(hKey, &vn, 0U, REG_DWORD, &vOver, sizeof(vOver));
            ZwClose(hKey);
        }
    }
}

/* =========================================================================
 * SM8750 Iris VPU35 (GPU0 Comp #2 VIDEO_POWER_STATES) VIDEO_CC @ 0x0AAF0000
 * + GCC_VIDEO @ 0x00132000 Engine (exact videocc-sun.c + gcc-sun.c + TAYCAN_ELU)
 * Strictly gated on gEnableVideoCcPep != 0; ALL helpers require gVideoPowerLock.
 * ========================================================================= */
static
VOID
Np05jVideoCbcrEnableLocked(
    _In_ volatile ULONG *Reg,
    _In_ BOOLEAN         PollHalt,
    _In_ ULONG           StepBit
    )
{
    ULONG v = READ_REGISTER_ULONG((PULONG)Reg);
    WRITE_REGISTER_ULONG((PULONG)Reg, v | QCOM_CBCR_CLK_ENABLE_BIT);
    if (!PollHalt) {
        KeStallExecutionProcessor(5U);
        return;
    }
    for (ULONG t = 0U; t < 200U; t++) {
        v = READ_REGISTER_ULONG((PULONG)Reg);
        ULONG st = (v >> 28) & 0xFU;
        if (st == 0U || st == 2U) {
            return;
        }
        KeStallExecutionProcessor(10U);
    }
    gVideoTimeouts++;
    if (StepBit < 32U) {
        gVideoTimeoutMask |= (1U << StepBit);
    }
}

static
VOID
Np05jVideoCbcrDisableLocked(
    _In_ volatile ULONG *Reg,
    _In_ BOOLEAN         PollOff,
    _In_ ULONG           StepBit
    )
{
    ULONG v = READ_REGISTER_ULONG((PULONG)Reg);
    WRITE_REGISTER_ULONG((PULONG)Reg, v & ~QCOM_CBCR_CLK_ENABLE_BIT);
    if (!PollOff) {
        KeStallExecutionProcessor(5U);
        return;
    }
    for (ULONG t = 0U; t < 200U; t++) {
        v = READ_REGISTER_ULONG((PULONG)Reg);
        if ((v & QCOM_CBCR_CLK_OFF_BIT) != 0U) {
            return;
        }
        KeStallExecutionProcessor(10U);
    }
    gVideoTimeouts++;
    if (StepBit < 32U) {
        gVideoTimeoutMask |= (1U << StepBit);
    }
}

static
VOID
Np05jVideoPllEnableLocked(
    _In_ PUCHAR Vcc,
    _In_ ULONG  LVal,
    _In_ ULONG  AlphaVal,
    _In_ ULONG  FreqMhz
    )
{
    ULONG mode = READ_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_MODE_OFF));
    ULONG opm  = READ_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_OPMODE_OFF));
    ULONG curL = READ_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_L_VAL_OFF)) & 0xFFU;
    ULONG curA = READ_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_ALPHA_VAL_OFF)) & 0xFFFFU;

    if ((mode & 0x80000001U) == 0x80000001U && (opm & 1U) != 0U && curL == LVal && curA == AlphaVal) {
        gVideoCurrentFreqMhz = FreqMhz;
        return;
    }

    /* TAYCAN_ELU (lucid_evo) clean disable -> reprogram -> RUN -> lock */
    if ((mode & 1U) != 0U) {
        WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_MODE_OFF), mode & ~1U); /* clear OUTCTRL */
        WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_OPMODE_OFF), 0U);        /* STANDBY */
        KeStallExecutionProcessor(5U);
    }

    /* Exact videocc-sun.c:48-57 video_cc_pll0_config (cal_l = 0x44 in bits [23:16] & [31:24]) */
    WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_L_VAL_OFF),
                         (LVal & 0xFFU) | (0x44U << 16) | (0x44U << 24));
    WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_ALPHA_VAL_OFF), AlphaVal & 0xFFFFU);
    WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_CONFIG_CTL_OFF),    0x19660387U);
    WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_CONFIG_CTL_U_OFF),  0x098060A0U);
    WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_CONFIG_CTL_U1_OFF), 0xB416CB20U);
    WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_USER_CTL_OFF),      0x00000007U); /* PLL_OUT_MASK */
    WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_USER_CTL_U_OFF),    0x00000002U);

    mode = READ_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_MODE_OFF));
    WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_MODE_OFF), (mode & ~1U) | 0x4U); /* PLL_RESET_N */
    WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_OPMODE_OFF), 1U);                /* PLL_RUN */

    BOOLEAN locked = FALSE;
    for (ULONG t = 0U; t < 200U; t++) {
        if ((READ_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_MODE_OFF)) & 0x80000000U) != 0U) {
            locked = TRUE;
            break;
        }
        KeStallExecutionProcessor(10U);
    }
    if (!locked) {
        gVideoTimeouts++;
        gVideoTimeoutMask |= (1U << 2U);
    }
    mode = READ_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_MODE_OFF));
    WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_MODE_OFF), mode | 1U); /* PLL_OUTCTRL */
    KeStallExecutionProcessor(5U);
    gVideoCurrentFreqMhz = FreqMhz;
}

static
VOID
Np05jVideoLogEventLocked(
    _In_ ULONG Op,
    _In_ ULONG ArgA,
    _In_ ULONG ArgB
    )
{
    ULONG idx = gVideoEventIdx & 0xFU;
    gVideoEventLog[idx] = ((Op & 0xFFU) << 24) | ((ArgA & 0xFFU) << 16) | (ArgB & 0xFFFFU);
    gVideoEventIdx++;
}

static
BOOLEAN
Np05jVideoEnsureAhbLocked(
    VOID
    )
{
    if (gEnableVideoCcPep == 0U || gGccVideoPage == NULL || gVideoCcPage == NULL) {
        return FALSE;
    }
    /* 1. Guarantee shared APSS DRV 2 mmcx.lvl >= NOM (256) before ANY VIDEO_CC (0x0AAFxxxx) access. */
    if (gEnableVideoDynamicClk != 0U && gVideoMmcxVotes == 0U) {
        (VOID)Np05jVideoVoteMmcxLocked(256U);
    }

    PUCHAR gcc = (PUCHAR)gGccVideoPage;
    /* 2. Guarantee GCC_VIDEO_AHB_CBCR (0x00132004) has CLK_ENABLE=1 (exact gcc-sun.c:3713).
     *    NOTE: On SM8750, GCC_VIDEO_AHB_CBCR is an HWCG branch whose BIT31 (CLK_OFF) stays 1
     *    when the CNOC_CFG bus is idle (BRANCH_HALT_SKIP), so NEVER poll CLK_OFF on 0x00132004! */
    ULONG ahb = READ_REGISTER_ULONG((PULONG)(gcc + GCC_VIDEO_AHB_CBCR_OFF));
    if ((ahb & QCOM_CBCR_CLK_ENABLE_BIT) == 0U) {
        WRITE_REGISTER_ULONG((PULONG)(gcc + GCC_VIDEO_AHB_CBCR_OFF), ahb | QCOM_CBCR_CLK_ENABLE_BIT);
        KeMemoryBarrier();
        KeStallExecutionProcessor(5U);
    }

    /* 3. Keep GCC_VIDEO_XO_CBCR (0x00132038) enabled */
    ULONG xo = READ_REGISTER_ULONG((PULONG)(gcc + GCC_VIDEO_XO_CBCR_OFF));
    if ((xo & QCOM_CBCR_CLK_ENABLE_BIT) == 0U || (xo & QCOM_CBCR_CLK_OFF_BIT) != 0U) {
        Np05jVideoCbcrEnableLocked((volatile ULONG *)(gcc + GCC_VIDEO_XO_CBCR_OFF), TRUE, 1U);
    }

    /* 4. Keep VIDEO_CC_AHB_CBCR (0x0AAF80A4) enabled (safe now that GCC_VIDEO_AHB is un-halted) */
    PUCHAR vcc = (PUCHAR)gVideoCcPage;
    ULONG vahb = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_AHB_CBCR_OFF));
    if ((vahb & QCOM_CBCR_CLK_ENABLE_BIT) == 0U || (vahb & QCOM_CBCR_CLK_OFF_BIT) != 0U) {
        Np05jVideoCbcrEnableLocked((volatile ULONG *)(vcc + VIDEO_CC_AHB_CBCR_OFF), TRUE, 3U);
    }
    return TRUE;
}

static
VOID
Np05jVideoCcInitOnceLocked(
    VOID
    )
{
    if (!Np05jVideoEnsureAhbLocked()) {
        return;
    }
    PUCHAR gcc = (PUCHAR)gGccVideoPage;
    PUCHAR vcc = (PUCHAR)gVideoCcPage;

    /* 1. GCC_VIDEO AXI0/AXI1 (AHB/XO already guaranteed un-halted by Np05jVideoEnsureAhbLocked) */
    Np05jVideoCbcrEnableLocked((volatile ULONG *)(gcc + GCC_VIDEO_AXI0_CBCR_OFF), FALSE, 31U);
    Np05jVideoCbcrEnableLocked((volatile ULONG *)(gcc + GCC_VIDEO_AXI1_CBCR_OFF), FALSE, 31U);

    if (gVideoCcInited) {
        ULONG pllMode = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_PLL0_MODE_OFF));
        ULONG v2Fixup = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_V2_FIXUP_OFF));
        if ((pllMode & 0x80000001U) == 0x80000001U && (v2Fixup & 1U) != 0U) {
            return;
        }
        /* Modern Standby / MMCX collapse cleared VIDEO_CC PLL0/fixups -> re-init */
        gVideoCcInited = FALSE;
    }

    /* 2. Configure & lock video_cc_pll0 @ 720 MHz (VDD_LOWER_D1 safe default) */
    Np05jVideoPllEnableLocked(vcc, 0x25U, 0x8000U, 720U);

    /* 3. Exact videocc-sun.c:494-509 probe fixups & always-on clocks */
    ULONG v;
    v = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_DLY_ACCU_OFF));
    WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_DLY_ACCU_OFF), v | (0xFU << 21));
    v = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_DLY_ACCU_OFF));
    WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_DLY_ACCU_OFF), v | (0xFU << 21));

    /* SM8750 v2 (qcom,sun-videocc-v2) fixup: 0x9F24 |= BIT(0) */
    v = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_V2_FIXUP_OFF));
    WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_V2_FIXUP_OFF), v | 1U);

    /* Keep video_cc_ahb_clk, video_cc_sleep_clk, video_cc_xo_clk always ON */
    Np05jVideoCbcrEnableLocked((volatile ULONG *)(vcc + VIDEO_CC_AHB_CBCR_OFF),   TRUE,  3U);
    Np05jVideoCbcrEnableLocked((volatile ULONG *)(vcc + VIDEO_CC_SLEEP_CBCR_OFF), FALSE, 31U);
    Np05jVideoCbcrEnableLocked((volatile ULONG *)(vcc + VIDEO_CC_XO_CBCR_OFF),    TRUE,  4U);

    /* 4. Route video_cc_mvs0_clk_src (+0x8000) to P_VIDEO_CC_PLL0_OUT_MAIN (src=1, hid_div=1) */
    WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_CFG_RCGR_OFF), 0x00000101U);
    v = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_CMD_RCGR_OFF));
    WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_CMD_RCGR_OFF), v | 1U);
    for (ULONG t = 0U; t < 100U; t++) {
        if ((READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_CMD_RCGR_OFF)) & 1U) == 0U) {
            break;
        }
        KeStallExecutionProcessor(5U);
    }

    gVideoCcInited = TRUE;
}

static
VOID
Np05jVideoGdscEnableLocked(
    _In_ volatile ULONG *Gdscr,
    _In_ BOOLEAN         EnableHwCtrl,
    _In_ ULONG           StepBit
    )
{
    volatile ULONG *cfgGdscr = Gdscr + 1; /* CFG_GDSCR = gdscr + 0x4 (videocc-sun.c POLL_CFG_GDSCR) */
    ULONG v = READ_REGISTER_ULONG((PULONG)Gdscr);
    /* Exact gdsc.c:288-323: ensure SW_COLLAPSE=0 & HW_CONTROL=0 first, poll CFG_GDSCR BIT16 */
    v = (v | QCOM_GDSC_RETAIN_FF_BIT) & ~(QCOM_GDSC_SW_COLLAPSE_BIT | 0x2U);
    WRITE_REGISTER_ULONG((PULONG)Gdscr, v);

    BOOLEAN onOk = FALSE;
    for (ULONG t = 0U; t < 500U; t++) {
        ULONG g = READ_REGISTER_ULONG((PULONG)Gdscr);
        ULONG c = READ_REGISTER_ULONG((PULONG)cfgGdscr);
        if ((c & QCOM_GDSC_CFG_PWR_ON_BIT) != 0U || (g & QCOM_GDSC_PWR_ON_BIT) != 0U) {
            onOk = TRUE;
            break;
        }
        KeStallExecutionProcessor(10U);
    }
    if (!onOk) {
        gVideoTimeouts++;
        if (StepBit < 32U) {
            gVideoTimeoutMask |= (1U << StepBit);
        }
    }
    KeStallExecutionProcessor(2U);

    /* videocc-sun.c:385 video_cc_mvs0_gdsc has HW_CTRL (BIT1): hand off to WRAPPER_CORE_POWER_CONTROL */
    if (EnableHwCtrl) {
        v = READ_REGISTER_ULONG((PULONG)Gdscr);
        WRITE_REGISTER_ULONG((PULONG)Gdscr, v | 0x2U | QCOM_GDSC_RETAIN_FF_BIT);
        KeStallExecutionProcessor(2U);
    }
}

static
VOID
Np05jVideoGdscDisableLocked(
    _In_ volatile ULONG *Gdscr,
    _In_ BOOLEAN         HasHwCtrl,
    _In_ ULONG           StepBit
    )
{
    volatile ULONG *cfgGdscr = Gdscr + 1; /* CFG_GDSCR = gdscr + 0x4 (BIT15 = GDSC_POWER_DOWN_COMPLETE) */
    ULONG v = READ_REGISTER_ULONG((PULONG)Gdscr);
    /* Exact gdsc.c:335-357: if HW_CTRL, clear BIT1 and poll ON before asserting SW_COLLAPSE */
    if (HasHwCtrl && (v & 0x2U) != 0U) {
        WRITE_REGISTER_ULONG((PULONG)Gdscr, v & ~0x2U);
        KeStallExecutionProcessor(2U);
        for (ULONG t = 0U; t < 200U; t++) {
            ULONG c = READ_REGISTER_ULONG((PULONG)cfgGdscr);
            if ((c & QCOM_GDSC_CFG_PWR_ON_BIT) != 0U) {
                break;
            }
            KeStallExecutionProcessor(10U);
        }
        v = READ_REGISTER_ULONG((PULONG)Gdscr);
    }
    WRITE_REGISTER_ULONG((PULONG)Gdscr, (v & ~0x2U) | QCOM_GDSC_SW_COLLAPSE_BIT);
    for (ULONG t = 0U; t < 500U; t++) {
        ULONG g = READ_REGISTER_ULONG((PULONG)Gdscr);
        ULONG c = READ_REGISTER_ULONG((PULONG)cfgGdscr);
        if ((c & (1U << 15)) != 0U || ((g & QCOM_GDSC_PWR_ON_BIT) == 0U && (c & QCOM_GDSC_CFG_PWR_ON_BIT) == 0U)) {
            return;
        }
        KeStallExecutionProcessor(10U);
    }
    gVideoTimeouts++;
    if (StepBit < 32U) {
        gVideoTimeoutMask |= (1U << StepBit);
    }
}

static
VOID
Np05jVideoApplyPresetsLocked(
    VOID
    )
{
    if (gEnableVideoCcPep == 0U || gVideoCcPage == NULL) {
        return;
    }
    const UCHAR *vcc = (const UCHAR *)gVideoCcPage;
    ULONG mvs0cG   = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_GDSCR_OFF));
    ULONG mvs0G    = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_GDSCR_OFF));
    ULONG mvs0Cbcr = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_CBCR_OFF));

    /* Exact msm_vidc_sun.c:2953-2966 sun_reg_preset_table (applied ONLY after rails + clocks are live):
     *   0xB0088 -> 0x0        (WRAPPER_CORE_CLOCK_CONFIG, needs MVS0C ON)
     *   0xA013C -> 0x99       (VCODEC_CPU_CS + 0x13C, needs MVS0C ON)
     *   0x13030..0x13448      (VCODEC QoS/NoC presets, needs MVS0 + WRAPPER core + MVS0_CBCR ON) */
    if ((mvs0cG & QCOM_GDSC_PWR_ON_BIT) != 0U) {
        if (gIrisWrapperPage != NULL) {
            PUCHAR wrp = (PUCHAR)gIrisWrapperPage;
            WRITE_REGISTER_ULONG((PULONG)(wrp + IRIS_WRAPPER_CORE_CLK_CFG_OFF), 0U);
        }
        if (gIrisCpuCsPage != NULL) {
            PUCHAR cpu = (PUCHAR)gIrisCpuCsPage;
            WRITE_REGISTER_ULONG((PULONG)(cpu + IRIS_CPU_CS_PRESET_13C_OFF), 0x00000099U);
        }
    }

    if (gIrisVcodecQosPage != NULL &&
        (mvs0cG & QCOM_GDSC_PWR_ON_BIT) != 0U &&
        (mvs0G & QCOM_GDSC_PWR_ON_BIT) != 0U &&
        (mvs0Cbcr & QCOM_CBCR_CLK_OFF_BIT) == 0U) {
        BOOLEAN wrpCoreOn = TRUE;
        if (gIrisWrapperPage != NULL) {
            wrpCoreOn = ((READ_REGISTER_ULONG((PULONG)((PUCHAR)gIrisWrapperPage + IRIS_WRAPPER_CORE_PWR_STAT_OFF)) & 0x2U) != 0U);
        }
        if (wrpCoreOn) {
            PUCHAR qos = (PUCHAR)gIrisVcodecQosPage;
            WRITE_REGISTER_ULONG((PULONG)(qos + 0x0030U), 0x33332211U);
            WRITE_REGISTER_ULONG((PULONG)(qos + 0x0034U), 0x44444444U);
            WRITE_REGISTER_ULONG((PULONG)(qos + 0x0038U), 0x00001011U);
            WRITE_REGISTER_ULONG((PULONG)(qos + 0x0040U), 0xFFAA5500U);
            WRITE_REGISTER_ULONG((PULONG)(qos + 0x0048U), 0x000000FFU);
            WRITE_REGISTER_ULONG((PULONG)(qos + 0x0430U), 0x33332211U);
            WRITE_REGISTER_ULONG((PULONG)(qos + 0x0434U), 0x44444444U);
            WRITE_REGISTER_ULONG((PULONG)(qos + 0x0438U), 0x00001011U);
            WRITE_REGISTER_ULONG((PULONG)(qos + 0x0440U), 0xFFAA5500U);
            WRITE_REGISTER_ULONG((PULONG)(qos + 0x0448U), 0x000000FFU);
            KeMemoryBarrier();
        }
    }
}

static
BOOLEAN
Np05jVideoVoteMmcxLocked(
    _In_ USHORT MinVlvl
    );

static
VOID
Np05jVideoSelectOpp(
    _In_  ULONG   TargetPllMhz,
    _Out_ PULONG  OutPllMhz,
    _Out_ PULONG  OutLVal,
    _Out_ PULONG  OutAlphaVal,
    _Out_ PUSHORT OutMmcxVlvl
    )
{
    /* Exact SM8750 videocc-sun.c:135-173 & msm_vidc_sun.c:3110 (scaling_ratio = 3):
     *   PLL0 720  MHz (L=0x25, A=0x8000) -> 240 MHz core | mmcx LOW_SVS_D1 (56)
     *   PLL0 1014 MHz (L=0x34, A=0xD000) -> 338 MHz core | mmcx LOW_SVS    (64)
     *   PLL0 1260 MHz (L=0x41, A=0xA000) -> 420 MHz core | mmcx SVS        (128)
     *   PLL0 1332 MHz (L=0x45, A=0x6000) -> 444 MHz core | mmcx SVS_L1     (192)
     *   PLL0 1600 MHz (L=0x53, A=0x5555) -> 533 MHz core | mmcx NOM        (256)
     * Note: vdd_mxc supports up to 1600 MHz at VDD_LOWER_D1 (videocc-sun.c:78). */
    typedef struct _VPU_OPP {
        ULONG  PllMhz;
        ULONG  LVal;
        ULONG  AlphaVal;
        USHORT MmcxVlvl;
    } VPU_OPP;
    static const VPU_OPP kOpps[5] = {
        {  720U, 0x25U, 0x8000U,  56U },
        { 1014U, 0x34U, 0xD000U,  64U },
        { 1260U, 0x41U, 0xA000U, 128U },
        { 1332U, 0x45U, 0x6000U, 192U },
        { 1600U, 0x53U, 0x5555U, 256U },
    };
    ULONG cap = (gVideoMaxPllMhz > 1600U) ? 1600U : gVideoMaxPllMhz;
    if (cap < 720U) {
        cap = 720U;
    }
    ULONG tgt = (TargetPllMhz > cap) ? cap : TargetPllMhz;
    ULONG oppIdx = 0U;
    for (ULONG i = 0U; i < 5U; i++) {
        oppIdx = i;
        if (kOpps[i].PllMhz >= tgt) {
            break;
        }
    }
    *OutPllMhz   = kOpps[oppIdx].PllMhz;
    *OutLVal     = kOpps[oppIdx].LVal;
    *OutAlphaVal = kOpps[oppIdx].AlphaVal;
    *OutMmcxVlvl = kOpps[oppIdx].MmcxVlvl;
}

static
BOOLEAN
Np05jVideoPllSwitchParkedLocked(
    _In_ PUCHAR Vcc,
    _In_ ULONG  LVal,
    _In_ ULONG  AlphaVal,
    _In_ ULONG  FreqMhz
    )
{
    ULONG mode = READ_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_MODE_OFF));
    ULONG opm  = READ_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_OPMODE_OFF));
    ULONG curL = READ_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_L_VAL_OFF)) & 0xFFU;
    ULONG curA = READ_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_PLL0_ALPHA_VAL_OFF)) & 0xFFFFU;

    if ((mode & 0x80000001U) == 0x80000001U && (opm & 1U) != 0U && curL == LVal && curA == AlphaVal) {
        gVideoCurrentFreqMhz = FreqMhz;
        return TRUE;
    }

    /* Exact SM8750 clk_rcg2_shared_ops + clk_taycan_elu_pll_set_rate pattern:
     * NEVER pulse LUCID_5LPE LATCH_INPUT across a >2x VCO jump (720 -> 1600 MHz) while
     * video_cc_mvs0_clk_src is live on PLL0 (glitches Xtensa at DCVS frame #16!).
     * Park RCG on BI_TCXO (src=0, 19.2 MHz) -> cleanly relock PLL0 -> switch RCG back to PLL0. */
    WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_MVS0_CFG_RCGR_OFF), 0x00000001U);
    ULONG cmd = READ_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_MVS0_CMD_RCGR_OFF));
    WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_MVS0_CMD_RCGR_OFF), cmd | 1U);
    for (ULONG t = 0U; t < 100U; t++) {
        if ((READ_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_MVS0_CMD_RCGR_OFF)) & 1U) == 0U) {
            break;
        }
        KeStallExecutionProcessor(5U);
    }

    Np05jVideoPllEnableLocked(Vcc, LVal, AlphaVal, FreqMhz);

    WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_MVS0_CFG_RCGR_OFF), 0x00000101U);
    cmd = READ_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_MVS0_CMD_RCGR_OFF));
    WRITE_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_MVS0_CMD_RCGR_OFF), cmd | 1U);
    for (ULONG t = 0U; t < 100U; t++) {
        if ((READ_REGISTER_ULONG((PULONG)(Vcc + VIDEO_CC_MVS0_CMD_RCGR_OFF)) & 1U) == 0U) {
            break;
        }
        KeStallExecutionProcessor(5U);
    }
    gVideoPllSlewCount++;
    return TRUE;
}

static
VOID
Np05jVideoPowerUpLocked(
    VOID
    )
{
    if (gEnableVideoCcPep == 0U || gGccVideoPage == NULL || gVideoCcPage == NULL) {
        return;
    }
    PUCHAR gcc = (PUCHAR)gGccVideoPage;
    PUCHAR vcc = (PUCHAR)gVideoCcPage;
    /* Ensure mmcx.lvl >= NOM (256) on shared APSS DRV 2 (NEVER drop below Display DPU floor!) */
    BOOLEAN mmcxOk = FALSE;
    if (gEnableVideoDynamicClk != 0U) {
        mmcxOk = Np05jVideoVoteMmcxLocked(256U);
    }
    if (!Np05jVideoEnsureAhbLocked()) {
        return;
    }
    Np05jVideoCcInitOnceLocked();

    /* Lock VIDEO_CC_PLL0 directly at gVideoMaxPllMhz (1600 MHz -> 533 MHz core) BEFORE enabling
     * MVS0C/MVS0 GDSCs so VPU wakes at full speed from frame #0 with ZERO mid-frame PLL glitches! */
    if (gEnableVideoDynamicClk != 0U && mmcxOk) {
        ULONG oppPll = 720U, oppL = 0x25U, oppA = 0x8000U;
        USHORT oppVlvl = 256U;
        Np05jVideoSelectOpp(gVideoMaxPllMhz, &oppPll, &oppL, &oppA, &oppVlvl);
        if (gVideoCurrentFreqMhz != oppPll) {
            (VOID)Np05jVideoPllSwitchParkedLocked(vcc, oppL, oppA, oppPll);
        }
    }

    /* Exact msm_vidc_iris35.c:705-767 order:
     * 1. Controller: mvs0c_gdsc -> gcc_video_axi1 -> mvs0c_shift/freerun/clk */
    Np05jVideoGdscEnableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0C_GDSCR_OFF), FALSE, 5U);
    Np05jVideoCbcrEnableLocked((volatile ULONG *)(gcc + GCC_VIDEO_AXI1_CBCR_OFF),        FALSE, 31U);
    Np05jVideoCbcrEnableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0C_SHIFT_CBCR_OFF),  FALSE, 31U);
    Np05jVideoCbcrEnableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0C_FREERUN_CBCR_OFF), TRUE, 6U);
    Np05jVideoCbcrEnableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0C_CBCR_OFF),         TRUE, 7U);

    /* 2. Hardware: mvs0_gdsc (with HW_CTRL=1) -> WRAPPER_CORE_POWER_CONTROL=0 (poll BIT1==1)
     *    -> SM8750-v2 SPARE_0=1 & CORE_CLK_CFG=0 -> gcc_video_axi0 -> mvs0_freerun_mem/cbcr -> mvs0_clk */
    Np05jVideoGdscEnableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0_GDSCR_OFF), TRUE, 8U);

    if (gIrisWrapperPage != NULL) {
        PUCHAR wrp = (PUCHAR)gIrisWrapperPage;
        WRITE_REGISTER_ULONG((PULONG)(wrp + IRIS_WRAPPER_CORE_PWR_CTRL_OFF), 0U);
        BOOLEAN wrpOk = FALSE;
        for (ULONG t = 0U; t < 200U; t++) {
            if ((READ_REGISTER_ULONG((PULONG)(wrp + IRIS_WRAPPER_CORE_PWR_STAT_OFF)) & 0x2U) != 0U) {
                wrpOk = TRUE;
                break;
            }
            KeStallExecutionProcessor(10U);
        }
        if (!wrpOk) {
            gVideoTimeouts++;
            gVideoTimeoutMask |= (1U << 9U);
        }
        /* msm_vidc_iris35.c:305-308 (qcom,sm8750-vidc-v2 FW WA) + sun_reg_preset_table */
        WRITE_REGISTER_ULONG((PULONG)(wrp + IRIS_WRAPPER_SPARE_0_OFF),  1U);
        WRITE_REGISTER_ULONG((PULONG)(wrp + IRIS_WRAPPER_CORE_CLK_CFG_OFF), 0U);
    }

    Np05jVideoCbcrEnableLocked((volatile ULONG *)(gcc + GCC_VIDEO_AXI0_CBCR_OFF), FALSE, 31U);

    /* clk-branch.c:169-190: video_cc_mvs0_freerun_clk inverted mem_enable (0x8090 BIT3=0 -> poll ack 0xC00) */
    {
        ULONG mem = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_FREERUN_MEM_OFF));
        WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_FREERUN_MEM_OFF), mem & ~0x8U);
        BOOLEAN memOk = FALSE;
        for (ULONG t = 0U; t < 200U; t++) {
            if ((READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_FREERUN_MEM_OFF)) & 0xC00U) != 0U) {
                memOk = TRUE;
                break;
            }
            KeStallExecutionProcessor(2U);
        }
        if (!memOk) {
            gVideoTimeouts++;
            gVideoTimeoutMask |= (1U << 10U);
        }
    }
    Np05jVideoCbcrEnableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0_SHIFT_CBCR_OFF),   FALSE, 31U);
    Np05jVideoCbcrEnableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0_FREERUN_CBCR_OFF), TRUE,  11U);
    Np05jVideoCbcrEnableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0_CBCR_OFF),         FALSE, 31U);

    /* 3. Apply full SM8750 sun_reg_preset_table (0xB0088, 0x13030..0x13448, 0xA013C) once MVS0/MVS0C are live */
    Np05jVideoApplyPresetsLocked();

    /* Capture post-PowerUp register snapshot while clocks & GDSCs are live */
    gVideoSnapOn[0]  = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_GDSCR_OFF));
    gVideoSnapOn[1]  = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_GDSCR_OFF + 4U));
    gVideoSnapOn[2]  = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_GDSCR_OFF));
    gVideoSnapOn[3]  = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_GDSCR_OFF + 4U));
    gVideoSnapOn[4]  = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_CBCR_OFF));
    gVideoSnapOn[5]  = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_FREERUN_CBCR_OFF));
    gVideoSnapOn[6]  = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_FREERUN_CBCR_OFF));
    gVideoSnapOn[7]  = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_FREERUN_MEM_OFF));
    gVideoSnapOn[8]  = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_CBCR_OFF));
    if (gIrisWrapperPage != NULL) {
        PUCHAR wrp = (PUCHAR)gIrisWrapperPage;
        gVideoSnapOn[9]  = READ_REGISTER_ULONG((PULONG)(wrp + IRIS_WRAPPER_CORE_PWR_STAT_OFF));
        gVideoSnapOn[10] = READ_REGISTER_ULONG((PULONG)(wrp + IRIS_WRAPPER_SPARE_0_OFF));
        gVideoSnapOn[11] = READ_REGISTER_ULONG((PULONG)(wrp + IRIS_WRAPPER_CORE_CLK_CFG_OFF));
    }
    gVideoSnapOn[12] = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_CMD_RCGR_OFF));
    gVideoSnapOn[13] = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_CFG_RCGR_OFF));
    gVideoSnapOn[14] = READ_REGISTER_ULONG((PULONG)(gcc + GCC_VIDEO_AXI0_CBCR_OFF));

    gVideoPoweredOn = TRUE;
    gVideoPasShutdownActive = FALSE;
    gVideoComp2FState = 0U;
    gVideoPowerOnCount++;
}

static
BOOLEAN
Np05jVideoVoteMmcxLocked(
    _In_ USHORT MinVlvl
    )
{
    uint32_t addr = 0U;
    uint32_t arcIdx = 0U;
    uint16_t actualVlvl = 0U;

    /* CRITICAL SM8750 Windows APSS safety: apps_rsc DRV 2 mmcx.lvl is SHARED with the live
     * OLED Display DPU (MDSS 60-165 Hz). NEVER lower mmcx.lvl below NOM (256) or 0 (OFF),
     * otherwise AOP drops VDD_MMCX under live MDSS scanout -> instant Kernel-Power 41 reset! */
    if (MinVlvl < 256U) {
        MinVlvl = 256U;
    }

    if (!gCoreCmdDb.Valid || !gCoreRpmh.Initialized || gRpmhDrv2Base == NULL) {
        return FALSE;
    }
    if (NpCmdDbResolveArcCorner(&gCoreCmdDb, "mmcx.lvl", MinVlvl, &addr, &arcIdx, &actualVlvl) != NP_OK || addr == 0U) {
        return FALSE;
    }
    gVideoMmcxAddr = addr;
    if (gVideoMmcxVotes > 0U && gVideoMmcxCurIdx == arcIdx) {
        return TRUE;
    }

    NP05J_RPMH_CMD cmd;
    cmd.Addr        = addr;
    cmd.Data        = arcIdx;
    cmd.WaitForCmpl = 1U;
    cmd.Reserved[0] = 0U;
    cmd.Reserved[1] = 0U;
    cmd.Reserved[2] = 0U;

    if (NpRpmhSubmitRawBatchEx(&gCoreRpmh, NP05J_RPMH_ACTIVE, &cmd, 1U, true) != NP_OK) {
        return FALSE;
    }
    gVideoMmcxCurIdx  = arcIdx;
    gVideoMmcxCurVlvl = actualVlvl;
    gVideoMmcxVotes++;
    return TRUE;
}

/* Parked TAYCAN_ELU PLL switch is implemented above in Np05jVideoPllSwitchParkedLocked. */

static
VOID
Np05jVideoNocLpiHandshakeLocked(
    _In_ volatile ULONG *CtrlReg,
    _In_ volatile ULONG *StatReg
    )
{
    ULONG c = READ_REGISTER_ULONG((PULONG)CtrlReg);
    WRITE_REGISTER_ULONG((PULONG)CtrlReg, c | 1U);
    ULONG s = READ_REGISTER_ULONG((PULONG)StatReg);
    for (ULONG retry = 0U; retry < 50U && ((s & 1U) == 0U) && ((s & 6U) != 0U); retry++) {
        WRITE_REGISTER_ULONG((PULONG)CtrlReg, c & ~1U);
        KeStallExecutionProcessor(10U);
        WRITE_REGISTER_ULONG((PULONG)CtrlReg, c | 1U);
        s = READ_REGISTER_ULONG((PULONG)StatReg);
    }
    for (ULONG t = 0U; t < 50U; t++) {
        if ((READ_REGISTER_ULONG((PULONG)StatReg) & 1U) != 0U) {
            break;
        }
        KeStallExecutionProcessor(10U);
    }
    c = READ_REGISTER_ULONG((PULONG)CtrlReg);
    WRITE_REGISTER_ULONG((PULONG)CtrlReg, c & ~1U);
}

static
VOID
Np05jVideoPowerDownLocked(
    _In_ BOOLEAN FullPowerOff
    )
{
    if (gEnableVideoCcPep == 0U || gVideoCcPage == NULL || !gVideoCcInited) {
        return;
    }
    if (!FullPowerOff && gVideoComp2FState != 0U) {
        return;
    }
    if (!Np05jVideoEnsureAhbLocked()) {
        return;
    }
    PUCHAR vcc = (PUCHAR)gVideoCcPage;
    PUCHAR gcc = (PUCHAR)gGccVideoPage;

    if (FullPowerOff) {
        /* Keep VIDEO_CC_PLL0 locked at its clean frequency (MVS0/MVS0C GDSCs cut 100% of VPU power;
         * avoids dropping to 720 MHz and needing a mid-decode 720->1600 MHz jump on next clip!). */
        ULONG mvs0cG = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_GDSCR_OFF));
        ULONG mvs0G  = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_GDSCR_OFF));
        BOOLEAN mvs0cLive = ((mvs0cG & QCOM_GDSC_PWR_ON_BIT) != 0U) ? TRUE : FALSE;
        BOOLEAN mvs0Live  = (mvs0cLive && ((mvs0G & QCOM_GDSC_PWR_ON_BIT) != 0U)) ? TRUE : FALSE;

        /* Always mask VPU wrapper IRQs (0x0AAB0010 = 0x77) while MVS0C GDSC is still ON */
        if (mvs0cLive && gIrisWrapperPage != NULL) {
            WRITE_REGISTER_ULONG((PULONG)((PUCHAR)gIrisWrapperPage + 0x10U), 0x77U);
            KeMemoryBarrier();
        }

        /* 2. Exact msm_vidc_iris35.c:420-501 hardware power-off: MNoC LPI + AHB2AHB bridge sync reset */
        if (mvs0Live) {
            if (gIrisWrapperPage != NULL) {
                PUCHAR wrp = (PUCHAR)gIrisWrapperPage;
                if (READ_REGISTER_ULONG((PULONG)(wrp + IRIS_WRAPPER_CORE_CLK_CFG_OFF)) != 0U) {
                    WRITE_REGISTER_ULONG((PULONG)(wrp + IRIS_WRAPPER_CORE_CLK_CFG_OFF), 0U);
                }
            }
            if (gIrisAonPage != NULL) {
                PUCHAR aon = (PUCHAR)gIrisAonPage;
                Np05jVideoNocLpiHandshakeLocked(
                    (volatile ULONG *)(aon + IRIS_AON_MVP_NOC_LPI_CTRL_OFF),
                    (volatile ULONG *)(aon + IRIS_AON_MVP_NOC_LPI_STAT_OFF));
            }
            if (gIrisCpuCsPage != NULL) {
                PUCHAR cpu = (PUCHAR)gIrisCpuCsPage;
                WRITE_REGISTER_ULONG((PULONG)(cpu + IRIS_CPU_CS_AHB_BRIDGE_RST_OFF), 0x3U);
                WRITE_REGISTER_ULONG((PULONG)(cpu + IRIS_CPU_CS_AHB_BRIDGE_RST_OFF), 0x2U);
                WRITE_REGISTER_ULONG((PULONG)(cpu + IRIS_CPU_CS_AHB_BRIDGE_RST_OFF), 0x0U);
                KeMemoryBarrier();
            }
        }
    }

    Np05jVideoCbcrDisableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0_CBCR_OFF),         FALSE, 31U);
    Np05jVideoCbcrDisableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0_FREERUN_CBCR_OFF), TRUE,  13U);
    Np05jVideoCbcrDisableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0_SHIFT_CBCR_OFF),   FALSE, 31U);
    /* clk-branch.c:192-213: inverted mem_disable (0x8090 BIT3=1 -> poll ack 0xC00 == 0) AFTER clock gate */
    {
        ULONG mem = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_FREERUN_MEM_OFF));
        WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_FREERUN_MEM_OFF), mem | 0x8U);
        BOOLEAN memOk = FALSE;
        for (ULONG t = 0U; t < 200U; t++) {
            if ((READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_FREERUN_MEM_OFF)) & 0xC00U) == 0U) {
                memOk = TRUE;
                break;
            }
            KeStallExecutionProcessor(2U);
        }
        if (!memOk) {
            gVideoTimeouts++;
            gVideoTimeoutMask |= (1U << 12U);
        }
    }

    if (FullPowerOff) {
        Np05jVideoGdscDisableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0_GDSCR_OFF), TRUE, 14U);

        /* 3. Exact msm_vidc_iris35.c:525-601 controller power-off: X2RPMh + CPU/CTL NoC LPI + Debug bridge */
        ULONG mvs0cG = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_GDSCR_OFF));
        if ((mvs0cG & QCOM_GDSC_PWR_ON_BIT) != 0U) {
            if (gIrisCpuCsPage != NULL) {
                WRITE_REGISTER_ULONG((PULONG)((PUCHAR)gIrisCpuCsPage + IRIS_CPU_CS_X2RPMH_OFF), 0x3U);
            }
            if (gIrisWrapperPage != NULL) {
                PUCHAR wrp = (PUCHAR)gIrisWrapperPage;
                Np05jVideoNocLpiHandshakeLocked(
                    (volatile ULONG *)(wrp + IRIS_WRAPPER_CPU_NOC_LPI_CTRL_OFF),
                    (volatile ULONG *)(wrp + IRIS_WRAPPER_CPU_NOC_LPI_STAT_OFF));
            }
            if (gIrisAonPage != NULL) {
                PUCHAR aon = (PUCHAR)gIrisAonPage;
                Np05jVideoNocLpiHandshakeLocked(
                    (volatile ULONG *)(aon + IRIS_AON_CTL_NOC_LPI_CTRL_OFF),
                    (volatile ULONG *)(aon + IRIS_AON_CTL_NOC_LPI_STAT_OFF));
            }
            if (gIrisWrapperPage != NULL) {
                PUCHAR wrp = (PUCHAR)gIrisWrapperPage;
                WRITE_REGISTER_ULONG((PULONG)(wrp + IRIS_WRAPPER_DEBUG_BRIDGE_LPI_CTRL_OFF), 0U);
                for (ULONG t = 0U; t < 100U; t++) {
                    if (READ_REGISTER_ULONG((PULONG)(wrp + IRIS_WRAPPER_DEBUG_BRIDGE_LPI_STAT_OFF)) == 0U) {
                        break;
                    }
                    KeStallExecutionProcessor(10U);
                }
            }
        }

        /* Gate MVS0C & GCC AXI clocks BEFORE collapsing MVS0C GDSC (fixes ToMask bits 15/16!) */
        Np05jVideoCbcrDisableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0C_CBCR_OFF),         TRUE,  15U);
        Np05jVideoCbcrDisableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0C_FREERUN_CBCR_OFF), TRUE,  16U);
        Np05jVideoCbcrDisableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0C_SHIFT_CBCR_OFF),   FALSE, 31U);
        if (gcc != NULL) {
            Np05jVideoCbcrDisableLocked((volatile ULONG *)(gcc + GCC_VIDEO_AXI1_CBCR_OFF), FALSE, 31U);
            Np05jVideoCbcrDisableLocked((volatile ULONG *)(gcc + GCC_VIDEO_AXI0_CBCR_OFF), FALSE, 31U);
        }

        Np05jVideoGdscDisableLocked((volatile ULONG *)(vcc + VIDEO_CC_MVS0C_GDSCR_OFF), FALSE, 17U);

        /* 4. Exact msm_vidc_iris35.c:639-672 4-ARES Async Reset (fixes permanent post-TDR CCE 1 wedge!):
         *    GCC_VIDEO_AXI1_CLK_ARES (0x0028:2), GCC_VIDEO_AXI0_CLK_ARES (0x0018:2),
         *    VIDEO_CC_MVS0C_FREERUN_CLK_ARES (0x805C:2), VIDEO_CC_MVS0_FREERUN_CLK_ARES (0x808C:2)
         *    held 450 us (Linux usleep_range(400, 500)), then deasserted in reverse order! */
        if (gcc != NULL) {
            ULONG a1 = READ_REGISTER_ULONG((PULONG)(gcc + GCC_VIDEO_AXI1_CBCR_OFF));
            ULONG a0 = READ_REGISTER_ULONG((PULONG)(gcc + GCC_VIDEO_AXI0_CBCR_OFF));
            WRITE_REGISTER_ULONG((PULONG)(gcc + GCC_VIDEO_AXI1_CBCR_OFF), a1 | QCOM_CBCR_ARES_BIT);
            WRITE_REGISTER_ULONG((PULONG)(gcc + GCC_VIDEO_AXI0_CBCR_OFF), a0 | QCOM_CBCR_ARES_BIT);
        }
        {
            ULONG fc = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_FREERUN_CBCR_OFF));
            ULONG f0 = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_FREERUN_CBCR_OFF));
            WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_FREERUN_CBCR_OFF), fc | QCOM_CBCR_ARES_BIT);
            WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_FREERUN_CBCR_OFF),  f0 | QCOM_CBCR_ARES_BIT);
            KeMemoryBarrier();
            KeStallExecutionProcessor(450U);
            WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_FREERUN_CBCR_OFF),  f0 & ~QCOM_CBCR_ARES_BIT);
            WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_FREERUN_CBCR_OFF), fc & ~QCOM_CBCR_ARES_BIT);
        }
        if (gcc != NULL) {
            ULONG a0 = READ_REGISTER_ULONG((PULONG)(gcc + GCC_VIDEO_AXI0_CBCR_OFF));
            ULONG a1 = READ_REGISTER_ULONG((PULONG)(gcc + GCC_VIDEO_AXI1_CBCR_OFF));
            WRITE_REGISTER_ULONG((PULONG)(gcc + GCC_VIDEO_AXI0_CBCR_OFF), a0 & ~QCOM_CBCR_ARES_BIT);
            WRITE_REGISTER_ULONG((PULONG)(gcc + GCC_VIDEO_AXI1_CBCR_OFF), a1 & ~QCOM_CBCR_ARES_BIT);
        }
        KeMemoryBarrier();
        gVideoAresResetCount++;

        /* Keep shared APSS DRV 2 mmcx.lvl at NOM floor (MVS0/MVS0C GDSCs already cut VPU power!) */
        /* GPU-3 Phase 2: release Video DDR/LLCC BW votes on full power-off so standby/DDR sleep is never blocked. */
        gVideoAxiEbi1BwBytes = 0ULL;
        gVideoLlcEbi1BwBytes = 0ULL;
        gVideoLlcSh0BwBytes  = 0ULL;
        gVideoDecAxiBwBytes  = 0ULL;
        gVideoEncAxiBwBytes  = 0ULL;
        InterlockedExchange(&gVideoReqDdrMhz,  0);
        InterlockedExchange(&gVideoReqShubMhz, 0);
        gVideoPoweredOn = FALSE;
        gVideoComp2FState = 2U;
    } else {
        gVideoComp2FState = 1U;
    }
    gVideoPowerOffCount++;
}

static
VOID
Np05jVideoResetLocked(
    VOID
    )
{
    if (!Np05jVideoEnsureAhbLocked()) {
        return;
    }
    PUCHAR vcc = (PUCHAR)gVideoCcPage;
    gVideoTdrPowerOffPend = FALSE;
    gVideoResetCount++;
    Np05jVideoCcInitOnceLocked();
    /* Always execute full Iris35 NoC LPI + AHB bridge reset + 4-ARES (450 us) teardown on reset */
    Np05jVideoPowerDownLocked(TRUE);
    WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_BCR_OFF),  1U);
    WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_BCR_OFF), 1U);
    KeStallExecutionProcessor(50U);
    WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_BCR_OFF), 0U);
    WRITE_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_BCR_OFF),  0U);
    KeStallExecutionProcessor(50U);
    Np05jVideoPowerUpLocked();
}

static
VOID
Np05jVideoSetRateLocked(
    _In_ ULONGLONG ReqVal
    )
{
    if (!Np05jVideoEnsureAhbLocked()) {
        return;
    }
    Np05jVideoCcInitOnceLocked();
    if (!gVideoPoweredOn) {
        Np05jVideoPowerUpLocked();
    }
    gVideoRateSetCount++;

    if (gEnableVideoDynamicClk == 0U) {
        return;
    }

    /* Keep active VPU locked at gVideoMaxPllMhz (1600 MHz -> 533 MHz core) with ZERO mid-frame
     * PLL switching (mmcx.lvl is already pinned >= NOM 256 for shared OLED MDSS, and GDSCs cut
     * idle VPU power). Only perform a clean BI_TCXO-parked switch if early boot started at 720 MHz. */
    (VOID)ReqVal;
    ULONG oppPll = 720U, oppL = 0x25U, oppA = 0x8000U;
    USHORT oppVlvl = 256U;
    Np05jVideoSelectOpp(gVideoMaxPllMhz, &oppPll, &oppL, &oppA, &oppVlvl);
    if (gVideoCurrentFreqMhz == oppPll) {
        return;
    }
    if (!Np05jVideoVoteMmcxLocked(oppVlvl)) {
        return;
    }
    (VOID)Np05jVideoPllSwitchParkedLocked((PUCHAR)gVideoCcPage, oppL, oppA, oppPll);
}

/* =========================================================================
 * GPU-3 Phase 2: Comp #2 Video AXI/LLC Bandwidth -> RPMh BCM (MC0 + SH0)
 * Binary-verified against qcdxkmbase8480_ma_107.bin (PMCL + G2MD) and
 * qcdxkm8480.sys PAGEDATA @ 0x1409515f0..0x1409522a0:
 *   Set 3 = VIDEO_AXI_PORT_BW     (36 states: 0..33 = (34-i)*700 MB/s, 34..35 = 0)
 *   Set 4 = VIDEO_LLC_AXI_PORT_BW (114 states: 0..112 = (113-i)*200 MB/s EBI1 & (113-i)*44 MB/s LLCC, 113 = 0)
 *   Legacy/named sets: VIDEO_DEC_AXI_PORT0_BW, VIDEO_ENC_AXI_PORT0_BW
 * All helpers below require gVideoPowerLock; caller triggers Np05jTriggerDdrRescanImmediate() unlocked.
 * ========================================================================= */
static
VOID
Np05jVideoInitBwDefaultsLocked(
    VOID
    )
{
    if (!gVideoBwSetsInited) {
        RtlZeroMemory(gVideoBwSets, sizeof(gVideoBwSets));
        gVideoBwSets[3].Kind       = NP05J_VBW_KIND_AXI;
        gVideoBwSets[3].IsDiscrete = TRUE;
        gVideoBwSets[4].Kind       = NP05J_VBW_KIND_LLC_AXI;
        gVideoBwSets[4].IsDiscrete = TRUE;
        gVideoBwSetsInited = TRUE;
    }
}

static
BOOLEAN
Np05jVideoIsBwSetIndexLocked(
    _In_ ULONG SetIdx
    )
{
    Np05jVideoInitBwDefaultsLocked();
    if (SetIdx >= NP05J_VIDEO_BW_MAX_SETS) {
        return FALSE;
    }
    return (gVideoBwSets[SetIdx].Kind != NP05J_VBW_KIND_NONE) ? TRUE : FALSE;
}

static
ULONG
Np05jVideoQuantizeDdrMhz(
    _In_ ULONGLONG Ebi1BwBytes
    )
{
    if (Ebi1BwBytes == 0ULL) {
        return 0U;
    }
    if (Ebi1BwBytes > NP05J_VIDEO_MAX_BW_BYTES) {
        Ebi1BwBytes = NP05J_VIDEO_MAX_BW_BYTES;
    }
    /* 4-channel LPDDR5X aggregate effective width = 12 B/cycle (16 B/cycle * 75% efficiency) */
    ULONG reqMhz = (ULONG)((Ebi1BwBytes + 11999999ULL) / 12000000ULL);
    if      (reqMhz <=  547U) return  547U;
    else if (reqMhz <= 1353U) return 1353U;
    else if (reqMhz <= 1555U) return 1555U;
    else if (reqMhz <= 2092U) return 2092U;
    else if (reqMhz <= 3187U) return 3187U;
    else if (reqMhz <= 3686U) return 3686U;
    else if (reqMhz <= 4224U) return 4224U;
    else                      return NP05J_VIDEO_MAX_DDR_MHZ;
}

static
ULONG
Np05jVideoQuantizeShubMhz(
    _In_ ULONGLONG Sh0BwBytes
    )
{
    if (Sh0BwBytes == 0ULL) {
        return 0U;
    }
    if (Sh0BwBytes > NP05J_VIDEO_MAX_BW_BYTES) {
        Sh0BwBytes = NP05J_VIDEO_MAX_BW_BYTES;
    }
    /* GEMNOC/LLCC SH0 width = 16 B/cycle (15 GB/s -> 938 -> 1066 MHz, <= 1211 MHz) */
    ULONG reqMhz = (ULONG)((Sh0BwBytes + 15999999ULL) / 16000000ULL);
    if      (reqMhz <=  350U) return  350U;
    else if (reqMhz <=  533U) return  533U;
    else if (reqMhz <=  806U) return  806U;
    else if (reqMhz <=  933U) return  933U;
    else if (reqMhz <= 1066U) return 1066U;
    else                      return NP05J_VIDEO_MAX_SHUB_MHZ;
}

static
BOOLEAN
Np05jVideoRecomputeBwVoteLocked(
    _In_ BOOLEAN ForceZero
    )
{
    ULONG targetDdr  = 0U;
    ULONG targetShub = 0U;

    if (!ForceZero && gEnableVideoCcPep != 0U && gEnableDynamicDdrRpmh != 0U && gVideoComp2FState == 0U) {
        ULONGLONG decEncBw = gVideoDecAxiBwBytes + gVideoEncAxiBwBytes;
        ULONGLONG ebi1Bw   = gVideoAxiEbi1BwBytes;
        if (gVideoLlcEbi1BwBytes > ebi1Bw) {
            ebi1Bw = gVideoLlcEbi1BwBytes;
        }
        if (decEncBw > ebi1Bw) {
            ebi1Bw = decEncBw;
        }
        ULONGLONG sh0Bw = (gVideoLlcSh0BwBytes > 0ULL) ? gVideoLlcSh0BwBytes : (ebi1Bw / 2ULL);
        targetDdr  = Np05jVideoQuantizeDdrMhz(ebi1Bw);
        targetShub = Np05jVideoQuantizeShubMhz(sh0Bw);
    }

    LONG prevDdr  = InterlockedExchange(&gVideoReqDdrMhz,  (LONG)targetDdr);
    LONG prevShub = InterlockedExchange(&gVideoReqShubMhz, (LONG)targetShub);
    return (prevDdr != (LONG)targetDdr || prevShub != (LONG)targetShub) ? TRUE : FALSE;
}

static
BOOLEAN
Np05jVideoClearBwVotesLocked(
    VOID
    )
{
    gVideoAxiEbi1BwBytes = 0ULL;
    gVideoLlcEbi1BwBytes = 0ULL;
    gVideoLlcSh0BwBytes  = 0ULL;
    gVideoDecAxiBwBytes  = 0ULL;
    gVideoEncAxiBwBytes  = 0ULL;
    return Np05jVideoRecomputeBwVoteLocked(TRUE);
}

static
BOOLEAN
Np05jVideoHandleBwPerfStateLocked(
    _In_ ULONG     SetIdx,
    _In_ ULONGLONG StateVal
    )
{
    Np05jVideoInitBwDefaultsLocked();
    if (SetIdx >= NP05J_VIDEO_BW_MAX_SETS) {
        return FALSE;
    }
    const NP05J_VIDEO_BW_SET_INFO *info = &gVideoBwSets[SetIdx];
    ULONG kind = info->Kind;
    if (kind == NP05J_VBW_KIND_NONE) {
        return FALSE;
    }

    ULONGLONG ebi1Bw = 0ULL;
    ULONGLONG llcBw  = 0ULL;

    if (kind == NP05J_VBW_KIND_AXI) {
        if (info->HasDiscreteBw && StateVal < (ULONGLONG)info->DiscreteCount) {
            ebi1Bw = info->DiscreteBw[(ULONG)StateVal];
        } else if (StateVal <= 33ULL) {
            ebi1Bw = (34ULL - StateVal) * 700000000ULL;
        } else if (StateVal <= 35ULL) {
            ebi1Bw = 0ULL;
        } else if (StateVal >= 1000000ULL) {
            ebi1Bw = StateVal;
        } else {
            ebi1Bw = StateVal * 1000ULL;
        }
        gVideoAxiEbi1BwBytes = ebi1Bw;
    } else if (kind == NP05J_VBW_KIND_LLC_AXI) {
        if (info->HasDiscreteBw && StateVal < (ULONGLONG)info->DiscreteCount) {
            ebi1Bw = info->DiscreteBw[(ULONG)StateVal];
            llcBw  = (StateVal <= 112ULL) ? ((113ULL - StateVal) * 44000000ULL) : ((ebi1Bw * 22ULL) / 100ULL);
        } else if (StateVal <= 112ULL) {
            ebi1Bw = (113ULL - StateVal) * 200000000ULL;
            llcBw  = (113ULL - StateVal) *  44000000ULL;
        } else if (StateVal == 113ULL) {
            ebi1Bw = 0ULL;
            llcBw  = 0ULL;
        } else if (StateVal >= 1000000ULL) {
            ebi1Bw = StateVal;
            llcBw  = StateVal;
        } else {
            ebi1Bw = StateVal * 1000ULL;
            llcBw  = StateVal * 1000ULL;
        }
        gVideoLlcEbi1BwBytes = ebi1Bw;
        gVideoLlcSh0BwBytes  = llcBw;
    } else if (kind == NP05J_VBW_KIND_DEC_AXI || kind == NP05J_VBW_KIND_ENC_AXI) {
        if (info->HasDiscreteBw && StateVal < (ULONGLONG)info->DiscreteCount) {
            ebi1Bw = info->DiscreteBw[(ULONG)StateVal];
        } else if (StateVal == 0ULL) {
            ebi1Bw = 0ULL;
        } else if (StateVal >= 1000000ULL) {
            ebi1Bw = StateVal;
        } else if (StateVal <= 33ULL) {
            ebi1Bw = (34ULL - StateVal) * 700000000ULL;
        } else if (StateVal <= 35ULL) {
            ebi1Bw = 0ULL;
        } else {
            ebi1Bw = StateVal * 1000ULL;
        }
        if (kind == NP05J_VBW_KIND_DEC_AXI) {
            gVideoDecAxiBwBytes = ebi1Bw;
        } else {
            gVideoEncAxiBwBytes = ebi1Bw;
        }
    }

    gVideoBwVoteCount++;
    BOOLEAN changed = Np05jVideoRecomputeBwVoteLocked(FALSE);
    Np05jVideoLogEventLocked(6U, SetIdx, (ULONG)InterlockedCompareExchange(&gVideoReqDdrMhz, 0, 0));
    return changed;
}

/* =========================================================================
 * SM8750 EVA (ACPI\QCOM0FD7 Comp #0) EVA_CC @ 0x0ABF0000 + GCC_EVA @ 0x0019F000
 * + EVA_WRAPPER @ 0x0ABB0000 Engine (exact evacc-sun.c + gcc-sun.c + TAYCAN_ELU)
 * Strictly gated on gEnableEvaCcPep != 0; ALL helpers require gEvaPowerLock.
 * ========================================================================= */
static
VOID
Np05jEvaCbcrEnableLocked(
    _In_ volatile ULONG *Reg,
    _In_ BOOLEAN         PollHalt,
    _In_ ULONG           StepBit
    )
{
    ULONG v = READ_REGISTER_ULONG((PULONG)Reg);
    WRITE_REGISTER_ULONG((PULONG)Reg, v | QCOM_CBCR_CLK_ENABLE_BIT);
    if (!PollHalt) {
        KeStallExecutionProcessor(5U);
        return;
    }
    for (ULONG t = 0U; t < 200U; t++) {
        v = READ_REGISTER_ULONG((PULONG)Reg);
        ULONG st = (v >> 28) & 0xFU;
        if (st == 0U || st == 2U) {
            return;
        }
        KeStallExecutionProcessor(10U);
    }
    gEvaTimeouts++;
    if (StepBit < 32U) {
        gEvaTimeoutMask |= (1U << StepBit);
    }
}

static
VOID
Np05jEvaGdscEnableLocked(
    _In_ volatile ULONG *Gdscr,
    _In_ BOOLEAN         EnableHwCtrl,
    _In_ ULONG           StepBit
    )
{
    volatile ULONG *cfgGdscr = Gdscr + 1; /* CFG_GDSCR = gdscr + 0x4 */
    ULONG v = READ_REGISTER_ULONG((PULONG)Gdscr);
    v = (v | QCOM_GDSC_RETAIN_FF_BIT) & ~(QCOM_GDSC_SW_COLLAPSE_BIT | 0x2U);
    WRITE_REGISTER_ULONG((PULONG)Gdscr, v);

    BOOLEAN onOk = FALSE;
    for (ULONG t = 0U; t < 500U; t++) {
        ULONG g = READ_REGISTER_ULONG((PULONG)Gdscr);
        ULONG c = READ_REGISTER_ULONG((PULONG)cfgGdscr);
        if ((c & QCOM_GDSC_CFG_PWR_ON_BIT) != 0U || (g & QCOM_GDSC_PWR_ON_BIT) != 0U) {
            onOk = TRUE;
            break;
        }
        KeStallExecutionProcessor(10U);
    }
    if (!onOk) {
        gEvaTimeouts++;
        if (StepBit < 32U) {
            gEvaTimeoutMask |= (1U << StepBit);
        }
    }
    KeStallExecutionProcessor(2U);

    if (EnableHwCtrl) {
        v = READ_REGISTER_ULONG((PULONG)Gdscr);
        WRITE_REGISTER_ULONG((PULONG)Gdscr, v | 0x2U | QCOM_GDSC_RETAIN_FF_BIT);
        KeStallExecutionProcessor(2U);
    }
}

static
BOOLEAN
Np05jEvaVoteMmcxLocked(
    _In_ USHORT MinVlvl
    )
{
    uint32_t addr = 0U;
    uint32_t arcIdx = 0U;
    uint16_t actualVlvl = 0U;

    /* NEVER drop shared APSS DRV 2 mmcx.lvl below NOM (256) (shared with live OLED MDSS). */
    if (MinVlvl < 256U) {
        MinVlvl = 256U;
    }
    if (!gCoreCmdDb.Valid || !gCoreRpmh.Initialized || gRpmhDrv2Base == NULL) {
        return FALSE;
    }
    if (NpCmdDbResolveArcCorner(&gCoreCmdDb, "mmcx.lvl", MinVlvl, &addr, &arcIdx, &actualVlvl) != NP_OK || addr == 0U) {
        return FALSE;
    }
    if (gEvaMmcxVotes > 0U && gEvaMmcxCurIdx == arcIdx) {
        return TRUE;
    }

    NP05J_RPMH_CMD cmd;
    cmd.Addr        = addr;
    cmd.Data        = arcIdx;
    cmd.WaitForCmpl = 1U;
    cmd.Reserved[0] = 0U;
    cmd.Reserved[1] = 0U;
    cmd.Reserved[2] = 0U;
    if (NpRpmhSubmitRawBatchEx(&gCoreRpmh, NP05J_RPMH_ACTIVE, &cmd, 1U, true) != NP_OK) {
        return FALSE;
    }
    gEvaMmcxCurIdx = arcIdx;
    gEvaMmcxVotes++;
    return TRUE;
}

static
VOID
Np05jEvaSelectOpp(
    _In_  ULONG   TargetPllMhz,
    _Out_ PULONG  OutPllMhz,
    _Out_ PULONG  OutLVal,
    _Out_ PULONG  OutAlphaVal,
    _Out_ PUSHORT OutMmcxVlvl
    )
{
    /* Exact SM8750 evacc-sun.c:134-168 ftbl_eva_cc_mvs0_clk_src (div = 3 -> 350..550 MHz core):
     *   1050 MHz (L=0x36, A=0xB000) | mmcx LOWER_D1 (56)
     *   1200 MHz (L=0x3E, A=0x8000) | mmcx LOWER    (64)
     *   1350 MHz (L=0x46, A=0x5000) | mmcx LOW      (128)
     *   1500 MHz (L=0x4E, A=0x2000) | mmcx LOW_L1   (192)  (vdd_mxc safe @ LOWER_D1 <= 1600 MHz)
     *   1650 MHz (L=0x55, A=0xF000) | mmcx NOM      (256) */
    typedef struct _EVA_OPP {
        ULONG  PllMhz;
        ULONG  LVal;
        ULONG  AlphaVal;
        USHORT MmcxVlvl;
    } EVA_OPP;
    static const EVA_OPP kEvaOpps[5] = {
        { 1050U, 0x36U, 0xB000U, 256U },
        { 1200U, 0x3EU, 0x8000U, 256U },
        { 1350U, 0x46U, 0x5000U, 256U },
        { 1500U, 0x4EU, 0x2000U, 256U },
        { 1650U, 0x55U, 0xF000U, 256U },
    };
    ULONG cap = (gEvaMaxPllMhz > 1650U) ? 1650U : gEvaMaxPllMhz;
    if (cap < 1050U) {
        cap = 1050U;
    }
    ULONG tgt = (TargetPllMhz > cap) ? cap : TargetPllMhz;
    ULONG oppIdx = 0U;
    for (ULONG i = 0U; i < 5U; i++) {
        oppIdx = i;
        if (kEvaOpps[i].PllMhz >= tgt) {
            break;
        }
    }
    *OutPllMhz   = kEvaOpps[oppIdx].PllMhz;
    *OutLVal     = kEvaOpps[oppIdx].LVal;
    *OutAlphaVal = kEvaOpps[oppIdx].AlphaVal;
    *OutMmcxVlvl = kEvaOpps[oppIdx].MmcxVlvl;
}

static
VOID
Np05jEvaPllEnableLocked(
    _In_ PUCHAR Ecc,
    _In_ ULONG  LVal,
    _In_ ULONG  AlphaVal,
    _In_ ULONG  FreqMhz
    )
{
    ULONG mode = READ_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_MODE_OFF));
    ULONG opm  = READ_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_OPMODE_OFF));
    ULONG curL = READ_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_L_VAL_OFF)) & 0xFFU;
    ULONG curA = READ_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_ALPHA_VAL_OFF)) & 0xFFFFU;

    if ((mode & 0x80000001U) == 0x80000001U && (opm & 1U) != 0U && curL == LVal && curA == AlphaVal) {
        gEvaCurrentFreqMhz = FreqMhz;
        return;
    }

    if ((mode & 1U) != 0U) {
        WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_MODE_OFF), mode & ~1U); /* clear OUTCTRL */
        WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_OPMODE_OFF), 0U);       /* STANDBY */
        KeStallExecutionProcessor(5U);
    }

    /* Exact evacc-sun.c:47-56 eva_cc_pll0_config (TAYCAN_ELU, cal_l = 0x44) */
    WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_L_VAL_OFF),
                         (LVal & 0xFFU) | (0x44U << 16) | (0x44U << 24));
    WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_ALPHA_VAL_OFF), AlphaVal & 0xFFFFU);
    WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_CONFIG_CTL_OFF),    0x19660387U);
    WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_CONFIG_CTL_U_OFF),  0x098060A0U);
    WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_CONFIG_CTL_U1_OFF), 0xB416CB20U);
    WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_USER_CTL_OFF),      0x00000007U); /* PLL_OUT_MASK */
    WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_USER_CTL_U_OFF),    0x00000002U);

    mode = READ_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_MODE_OFF));
    WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_MODE_OFF), (mode & ~1U) | 0x4U); /* PLL_RESET_N */
    WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_OPMODE_OFF), 1U);                /* PLL_RUN */

    BOOLEAN locked = FALSE;
    for (ULONG t = 0U; t < 200U; t++) {
        if ((READ_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_MODE_OFF)) & 0x80000000U) != 0U) {
            locked = TRUE;
            break;
        }
        KeStallExecutionProcessor(10U);
    }
    if (!locked) {
        gEvaTimeouts++;
        gEvaTimeoutMask |= (1U << 2U);
    }
    mode = READ_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_MODE_OFF));
    WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_MODE_OFF), mode | 1U); /* PLL_OUTCTRL */
    KeStallExecutionProcessor(5U);
    gEvaCurrentFreqMhz = FreqMhz;
}

static
BOOLEAN
Np05jEvaPllSwitchParkedLocked(
    _In_ PUCHAR Ecc,
    _In_ ULONG  LVal,
    _In_ ULONG  AlphaVal,
    _In_ ULONG  FreqMhz
    )
{
    ULONG mode = READ_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_MODE_OFF));
    ULONG opm  = READ_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_OPMODE_OFF));
    ULONG curL = READ_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_L_VAL_OFF)) & 0xFFU;
    ULONG curA = READ_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_PLL0_ALPHA_VAL_OFF)) & 0xFFFFU;

    if ((mode & 0x80000001U) == 0x80000001U && (opm & 1U) != 0U && curL == LVal && curA == AlphaVal) {
        gEvaCurrentFreqMhz = FreqMhz;
        return TRUE;
    }

    /* Park eva_cc_mvs0_clk_src on BI_TCXO (src=0) -> relock TAYCAN_ELU PLL0 -> switch back to PLL0 */
    WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_MVS0_CFG_RCGR_OFF), 0x00000001U);
    ULONG cmd = READ_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_MVS0_CMD_RCGR_OFF));
    WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_MVS0_CMD_RCGR_OFF), cmd | 1U);
    for (ULONG t = 0U; t < 100U; t++) {
        if ((READ_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_MVS0_CMD_RCGR_OFF)) & 1U) == 0U) {
            break;
        }
        KeStallExecutionProcessor(5U);
    }

    Np05jEvaPllEnableLocked(Ecc, LVal, AlphaVal, FreqMhz);

    WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_MVS0_CFG_RCGR_OFF), 0x00000101U);
    cmd = READ_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_MVS0_CMD_RCGR_OFF));
    WRITE_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_MVS0_CMD_RCGR_OFF), cmd | 1U);
    for (ULONG t = 0U; t < 100U; t++) {
        if ((READ_REGISTER_ULONG((PULONG)(Ecc + EVA_CC_MVS0_CMD_RCGR_OFF)) & 1U) == 0U) {
            break;
        }
        KeStallExecutionProcessor(5U);
    }
    return TRUE;
}

static
VOID
Np05jEvaCcInitOnceLocked(
    VOID
    )
{
    if (gEnableEvaCcPep == 0U || gGccEvaPage == NULL || gEvaCcPage == NULL) {
        return;
    }
    PUCHAR gcc = (PUCHAR)gGccEvaPage;
    PUCHAR ecc = (PUCHAR)gEvaCcPage;

    /* 1. GCC_EVA clocks (gcc-sun.c: gcc_eva_ahb/xo/axi0c/axi0) */
    Np05jEvaCbcrEnableLocked((volatile ULONG *)(gcc + GCC_EVA_AHB_CBCR_OFF),   FALSE, 0U);
    Np05jEvaCbcrEnableLocked((volatile ULONG *)(gcc + GCC_EVA_XO_CBCR_OFF),    TRUE,  1U);
    Np05jEvaCbcrEnableLocked((volatile ULONG *)(gcc + GCC_EVA_AXI0C_CBCR_OFF), FALSE, 31U);
    Np05jEvaCbcrEnableLocked((volatile ULONG *)(gcc + GCC_EVA_AXI0_CBCR_OFF),  FALSE, 31U);

    if (gEvaCcInited) {
        ULONG pllMode = READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_PLL0_MODE_OFF));
        if ((pllMode & 0x80000001U) == 0x80000001U) {
            return;
        }
        gEvaCcInited = FALSE;
    }

    /* 2. Lock eva_cc_pll0 @ 1050 MHz default (evacc-sun.c:48-56) */
    Np05jEvaPllEnableLocked(ecc, 0x36U, 0xB000U, 1050U);

    /* 3. Always-on EVA_CC clocks (evacc-sun.c:435-437) */
    Np05jEvaCbcrEnableLocked((volatile ULONG *)(ecc + EVA_CC_AHB_CBCR_OFF),   TRUE,  3U);
    Np05jEvaCbcrEnableLocked((volatile ULONG *)(ecc + EVA_CC_SLEEP_CBCR_OFF), FALSE, 31U);
    Np05jEvaCbcrEnableLocked((volatile ULONG *)(ecc + EVA_CC_XO_CBCR_OFF),    TRUE,  4U);

    /* 4. Route eva_cc_mvs0_clk_src (+0x8000) to P_EVA_CC_PLL0_OUT_MAIN (src=1, hid_div=1) */
    WRITE_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0_CFG_RCGR_OFF), 0x00000101U);
    ULONG v = READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0_CMD_RCGR_OFF));
    WRITE_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0_CMD_RCGR_OFF), v | 1U);
    for (ULONG t = 0U; t < 100U; t++) {
        if ((READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0_CMD_RCGR_OFF)) & 1U) == 0U) {
            break;
        }
        KeStallExecutionProcessor(5U);
    }

    gEvaCcInited = TRUE;
}

static
VOID
Np05jEvaPowerUpLocked(
    VOID
    )
{
    if (gEnableEvaCcPep == 0U || gGccEvaPage == NULL || gEvaCcPage == NULL) {
        return;
    }
    PUCHAR gcc = (PUCHAR)gGccEvaPage;
    PUCHAR ecc = (PUCHAR)gEvaCcPage;

    BOOLEAN mmcxOk = Np05jEvaVoteMmcxLocked(256U);
    Np05jEvaCcInitOnceLocked();

    /* Start EVA_CC_PLL0 at 1050 MHz min OPP while idle (gEvaRateSetCount == 0); scale up to
     * gEvaMaxPllMhz (1500 MHz -> 500 MHz core) cleanly in Np05jEvaSetRateLocked() on first CV workload! */
    if (mmcxOk) {
        ULONG bootTarget = (gEvaRateSetCount > 0U) ? gEvaMaxPllMhz : 1050U;
        ULONG oppPll = 1050U, oppL = 0x36U, oppA = 0xB000U;
        USHORT oppVlvl = 256U;
        Np05jEvaSelectOpp(bootTarget, &oppPll, &oppL, &oppA, &oppVlvl);
        if (gEvaCurrentFreqMhz != oppPll) {
            (VOID)Np05jEvaPllSwitchParkedLocked(ecc, oppL, oppA, oppPll);
        }
    }

    /* 1. Controller domain: eva_cc_mvs0c_gdsc -> gcc_eva_axi0c -> mvs0c_shift/freerun/clk */
    Np05jEvaGdscEnableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0C_GDSCR_OFF), FALSE, 5U);
    Np05jEvaCbcrEnableLocked((volatile ULONG *)(gcc + GCC_EVA_AXI0C_CBCR_OFF),        FALSE, 31U);
    Np05jEvaCbcrEnableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0C_SHIFT_CBCR_OFF),   FALSE, 31U);
    Np05jEvaCbcrEnableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0C_FREERUN_CBCR_OFF), TRUE,  6U);
    Np05jEvaCbcrEnableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0C_CBCR_OFF),         TRUE,  7U);

    /* 2. Core domain: eva_cc_mvs0_gdsc (HW_CTRL=1) -> EVA WRAPPER_CORE_POWER_CONTROL=0 & preset 0xB0088=0 */
    Np05jEvaGdscEnableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0_GDSCR_OFF), TRUE, 8U);

    if (gEvaWrapperPage != NULL) {
        PUCHAR wrp = (PUCHAR)gEvaWrapperPage;
        WRITE_REGISTER_ULONG((PULONG)(wrp + EVA_WRAPPER_CORE_PWR_CTRL_OFF), 0U);
        BOOLEAN wrpOk = FALSE;
        for (ULONG t = 0U; t < 200U; t++) {
            if ((READ_REGISTER_ULONG((PULONG)(wrp + EVA_WRAPPER_CORE_PWR_STAT_OFF)) & 0x2U) != 0U) {
                wrpOk = TRUE;
                break;
            }
            KeStallExecutionProcessor(10U);
        }
        if (!wrpOk) {
            gEvaTimeouts++;
            gEvaTimeoutMask |= (1U << 9U);
        }
        /* vendor_boot_1.dts qcom,cvp@ab00000: qcom,reg-presets = <0xb0088 0x00> */
        WRITE_REGISTER_ULONG((PULONG)(wrp + EVA_WRAPPER_CORE_CLK_CFG_OFF), 0U);
        KeMemoryBarrier();
        gEvaSnapHwVersion  = READ_REGISTER_ULONG((PULONG)(wrp + EVA_WRAPPER_HW_VERSION_OFF));
        gEvaSnapWrpPwrStat = READ_REGISTER_ULONG((PULONG)(wrp + EVA_WRAPPER_CORE_PWR_STAT_OFF));
        gEvaSnapWrpClkCfg  = READ_REGISTER_ULONG((PULONG)(wrp + EVA_WRAPPER_CORE_CLK_CFG_OFF));
    }

    /* 3. Core clocks + evacc-sun.c inverted mem_enable (0x8090 BIT3=0 -> poll ack 0xC00) */
    Np05jEvaCbcrEnableLocked((volatile ULONG *)(gcc + GCC_EVA_AXI0_CBCR_OFF), FALSE, 31U);
    {
        ULONG mem = READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0_FREERUN_MEM_OFF));
        WRITE_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0_FREERUN_MEM_OFF), mem & ~0x8U);
        BOOLEAN memOk = FALSE;
        for (ULONG t = 0U; t < 200U; t++) {
            if ((READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0_FREERUN_MEM_OFF)) & 0xC00U) != 0U) {
                memOk = TRUE;
                break;
            }
            KeStallExecutionProcessor(2U);
        }
        if (!memOk) {
            gEvaTimeouts++;
            gEvaTimeoutMask |= (1U << 10U);
        }
    }
    Np05jEvaCbcrEnableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0_SHIFT_CBCR_OFF),   FALSE, 31U);
    Np05jEvaCbcrEnableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0_FREERUN_CBCR_OFF), TRUE,  11U);
    Np05jEvaCbcrEnableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0_CBCR_OFF),         FALSE, 31U);

    gEvaPoweredOn = TRUE;
    gEvaComp0FState = 0U;
    gEvaPowerOnCount++;
}

static
VOID
Np05jEvaCbcrDisableLocked(
    _In_ volatile ULONG *Reg,
    _In_ BOOLEAN         PollOff,
    _In_ ULONG           StepBit
    )
{
    ULONG v = READ_REGISTER_ULONG((PULONG)Reg);
    WRITE_REGISTER_ULONG((PULONG)Reg, v & ~QCOM_CBCR_CLK_ENABLE_BIT);
    if (!PollOff) {
        KeStallExecutionProcessor(5U);
        return;
    }
    for (ULONG t = 0U; t < 200U; t++) {
        if ((READ_REGISTER_ULONG((PULONG)Reg) & QCOM_CBCR_CLK_OFF_BIT) != 0U) {
            return;
        }
        KeStallExecutionProcessor(10U);
    }
    gEvaTimeouts++;
    if (StepBit < 32U) {
        gEvaTimeoutMask |= (1U << StepBit);
    }
}

static
VOID
Np05jEvaGdscDisableLocked(
    _In_ volatile ULONG *Gdscr,
    _In_ BOOLEAN         ClearHwCtrl,
    _In_ ULONG           StepBit
    )
{
    ULONG v = READ_REGISTER_ULONG((PULONG)Gdscr);
    if (ClearHwCtrl) {
        v &= ~0x2U;
        WRITE_REGISTER_ULONG((PULONG)Gdscr, v);
        KeStallExecutionProcessor(2U);
    }
    WRITE_REGISTER_ULONG((PULONG)Gdscr, v | QCOM_GDSC_SW_COLLAPSE_BIT);
    for (ULONG t = 0U; t < 500U; t++) {
        if ((READ_REGISTER_ULONG((PULONG)Gdscr) & QCOM_GDSC_PWR_ON_BIT) == 0U) {
            return;
        }
        KeStallExecutionProcessor(10U);
    }
    gEvaTimeouts++;
    if (StepBit < 32U) {
        gEvaTimeoutMask |= (1U << StepBit);
    }
}

static
VOID
Np05jEvaPowerDownLocked(
    VOID
    )
{
    if (gEnableEvaCcPep == 0U || gEvaCcPage == NULL || !gEvaPoweredOn) {
        return;
    }
    PUCHAR ecc = (PUCHAR)gEvaCcPage;
    PUCHAR gcc = (PUCHAR)gGccEvaPage;

    /* Exact reverse of Np05jEvaPowerUpLocked(): gate MVS0 core clocks + inverted mem_disable ->
     * collapse MVS0 GDSC -> gate MVS0C & GCC AXI clocks -> collapse MVS0C GDSC.
     * Shared APSS DRV 2 mmcx.lvl >= 256 floor is preserved untouched for live OLED/GPU/Video. */
    Np05jEvaCbcrDisableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0_CBCR_OFF),         FALSE, 31U);
    Np05jEvaCbcrDisableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0_FREERUN_CBCR_OFF), TRUE,  12U);
    Np05jEvaCbcrDisableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0_SHIFT_CBCR_OFF),   FALSE, 31U);
    {
        ULONG mem = READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0_FREERUN_MEM_OFF));
        WRITE_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0_FREERUN_MEM_OFF), mem | 0x8U);
        BOOLEAN memOk = FALSE;
        for (ULONG t = 0U; t < 200U; t++) {
            if ((READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0_FREERUN_MEM_OFF)) & 0xC00U) == 0U) {
                memOk = TRUE;
                break;
            }
            KeStallExecutionProcessor(2U);
        }
        if (!memOk) {
            gEvaTimeouts++;
            gEvaTimeoutMask |= (1U << 13U);
        }
    }
    Np05jEvaGdscDisableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0_GDSCR_OFF), TRUE, 14U);

    Np05jEvaCbcrDisableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0C_CBCR_OFF),         TRUE,  15U);
    Np05jEvaCbcrDisableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0C_FREERUN_CBCR_OFF), TRUE,  16U);
    Np05jEvaCbcrDisableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0C_SHIFT_CBCR_OFF),   FALSE, 31U);
    if (gcc != NULL) {
        Np05jEvaCbcrDisableLocked((volatile ULONG *)(gcc + GCC_EVA_AXI0_CBCR_OFF),  FALSE, 31U);
        Np05jEvaCbcrDisableLocked((volatile ULONG *)(gcc + GCC_EVA_AXI0C_CBCR_OFF), FALSE, 31U);
    }
    Np05jEvaGdscDisableLocked((volatile ULONG *)(ecc + EVA_CC_MVS0C_GDSCR_OFF), FALSE, 17U);

    gEvaPoweredOn = FALSE;
    gEvaComp0FState = 1U;
    gEvaPowerOffCount++;
}

static
VOID
Np05jEvaSetRateLocked(
    _In_ ULONGLONG ReqVal
    )
{
    if (gEnableEvaCcPep == 0U || gEvaCcPage == NULL) {
        return;
    }
    Np05jEvaCcInitOnceLocked();
    if (!gEvaPoweredOn) {
        Np05jEvaPowerUpLocked();
    }
    gEvaRateSetCount++;

    /* Keep active EVA cleanly locked at gEvaMaxPllMhz (1500 MHz -> 500 MHz core) with ZERO
     * mid-frame PLL glitches on Xtensa; only perform a BI_TCXO-parked switch if not yet at target. */
    (VOID)ReqVal;
    ULONG oppPll = 1050U, oppL = 0x36U, oppA = 0xB000U;
    USHORT oppVlvl = 256U;
    Np05jEvaSelectOpp(gEvaMaxPllMhz, &oppPll, &oppL, &oppA, &oppVlvl);
    if (gEvaCurrentFreqMhz == oppPll) {
        return;
    }
    if (!Np05jEvaVoteMmcxLocked(oppVlvl)) {
        return;
    }
    (VOID)Np05jEvaPllSwitchParkedLocked((PUCHAR)gEvaCcPage, oppL, oppA, oppPll);
}

/* =========================================================================
 * SM8750 DisplayPort 1.4 Alt-Mode (GPU0 Comp #8 EX1_POWER_STATES / EXTERNAL1)
 * Powers tcsr_usb3_clkref_en + gcc_usb3_phy_gdsc + GCC USB3 PHY aux/sleep
 * and DISP_CC dptx0_* RCGs/CBCRs on F1 -> F0. On F0 -> F1, gates ONLY the 7
 * DISP_CC dptx0_* CBCRs and re-parks RCGs on BI_TCXO — NEVER touches USB3!
 * ========================================================================= */
static
VOID
Np05jDp0ParkRcgTcxoLocked(
    _In_ PUCHAR DccBase,
    _In_ ULONG  RcgrOff,
    _In_ ULONG  TimeoutBit
    )
{
    volatile ULONG *cmdReg = (volatile ULONG *)(DccBase + RcgrOff);
    volatile ULONG *cfgReg = (volatile ULONG *)(DccBase + RcgrOff + 4U);
    WRITE_REGISTER_ULONG((PULONG)cfgReg, 0U); /* SRC_SEL=0 (BI_TCXO 19.2 MHz), SRC_DIV=0, MODE=0 */
    KeMemoryBarrier();
    ULONG cmd = READ_REGISTER_ULONG((PULONG)cmdReg);
    WRITE_REGISTER_ULONG((PULONG)cmdReg, cmd | 1U); /* CMD_UPDATE */
    BOOLEAN ok = FALSE;
    for (ULONG t = 0U; t < 200U; t++) {
        if ((READ_REGISTER_ULONG((PULONG)cmdReg) & 1U) == 0U) {
            ok = TRUE;
            break;
        }
        KeStallExecutionProcessor(5U);
    }
    if (!ok) {
        gDpComp8Timeouts++;
        gDpComp8TimeoutMask |= (1U << (TimeoutBit & 7U));
    }
}

static
VOID
Np05jDp0CbcrEnableLocked(
    _In_ volatile ULONG *CbcrReg,
    _In_ ULONG           TimeoutBit
    )
{
    ULONG val = READ_REGISTER_ULONG((PULONG)CbcrReg);
    if ((val & 1U) == 0U) {
        WRITE_REGISTER_ULONG((PULONG)CbcrReg, val | 1U);
    }
    BOOLEAN ok = FALSE;
    for (ULONG t = 0U; t < 200U; t++) {
        if ((READ_REGISTER_ULONG((PULONG)CbcrReg) & 0x80000000U) == 0U) {
            ok = TRUE;
            break;
        }
        KeStallExecutionProcessor(5U);
    }
    if (!ok) {
        gDpComp8Timeouts++;
        gDpComp8TimeoutMask |= (1U << (TimeoutBit & 7U));
    }
}

static
VOID
Np05jDp0PowerUpLocked(
    VOID
    )
{
    if (gEnableDp0CcPep == 0U || gDispCcPage == NULL || !gDispCcWritable) {
        return;
    }
    PUCHAR dcc = (PUCHAR)gDispCcPage;
    ULONG coreGdsc = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_CORE_GDSCR_OFF));
    ULONG ahbCbcr  = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_AHB_CBCR_OFF));
    if (ahbCbcr == 0xFFFFFFFFU ||
        (coreGdsc & QCOM_GDSC_PWR_ON_BIT) == 0U ||
        (ahbCbcr & 0x80000000U) != 0U) {
        gDpComp8Timeouts++;
        gDpComp8TimeoutMask |= 0x01U;
        return;
    }

    /* 1. TCSR USB3/DP combo PHY 19.2 MHz reference clock enable (0x0F207008 BIT0) */
    if (gTcsrUsb3ClkrefPage != NULL) {
        volatile ULONG *tcsrReg = (volatile ULONG *)((PUCHAR)gTcsrUsb3ClkrefPage + TCSR_USB3_CLKREF_EN_OFF);
        ULONG tv = READ_REGISTER_ULONG((PULONG)tcsrReg);
        if ((tv & 1U) == 0U) {
            WRITE_REGISTER_ULONG((PULONG)tcsrReg, tv | 1U);
            KeMemoryBarrier();
            KeStallExecutionProcessor(10U);
        }
    }

    /* 2. Uncollapse gcc_usb3_phy_gdsc (0x00150018 BIT0=0, poll BIT31==1) */
    if (gGccUsb3PhyPage != NULL) {
        volatile ULONG *gdscReg = (volatile ULONG *)((PUCHAR)gGccUsb3PhyPage + GCC_USB3_PHY_GDSCR_OFF);
        ULONG gv = READ_REGISTER_ULONG((PULONG)gdscReg);
        if ((gv & 1U) != 0U || (gv & QCOM_GDSC_PWR_ON_BIT) == 0U) {
            WRITE_REGISTER_ULONG((PULONG)gdscReg, gv & ~1U);
            BOOLEAN ok = FALSE;
            for (ULONG t = 0U; t < 200U; t++) {
                if ((READ_REGISTER_ULONG((PULONG)gdscReg) & QCOM_GDSC_PWR_ON_BIT) != 0U) {
                    ok = TRUE;
                    break;
                }
                KeStallExecutionProcessor(10U);
            }
            if (!ok) {
                gDpComp8Timeouts++;
                gDpComp8TimeoutMask |= 0x02U;
            }
        }
    }

    /* 3. Ensure GCC USB3/DP combo PHY aux & sleep clocks are unhalted */
    if (gGccUsb3Page != NULL && gGccUsb3Writable) {
        PUCHAR gusb = (PUCHAR)gGccUsb3Page;
        Np05jDp0CbcrEnableLocked((volatile ULONG *)(gusb + GCC_USB30_PRIM_SLEEP_CBCR_OFF),  2U);
        Np05jDp0CbcrEnableLocked((volatile ULONG *)(gusb + GCC_USB3_PRIM_PHY_AUX_CBCR_OFF), 2U);
        Np05jDp0CbcrEnableLocked((volatile ULONG *)(gusb + GCC_USB3_PRIM_PHY_COM_AUX_OFF),  2U);
    }

    /* 4. Park DPTX0 RCGs on BI_TCXO (SRC_SEL=0) BEFORE enabling CBCRs if currently inactive,
     *    so CBCRs unhalt immediately without waiting for an unlocked DP PHY PLL.
     *    Keep AUX_RCGR glitch-free if AUX_CBCR is already running cleanly on BI_TCXO (F1 keep-alive). */
    if (!gDpComp8Active) {
        ULONG auxCbcr = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_AUX_CBCR_OFF));
        ULONG auxCfg  = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_AUX_RCGR_OFF + 4U));
        if ((auxCbcr & 0x80000000U) != 0U || (auxCbcr & 1U) == 0U || (auxCfg & 0x71FU) != 0U) {
            Np05jDp0ParkRcgTcxoLocked(dcc, DISP_CC_DPTX0_AUX_RCGR_OFF, 3U);
        }
        Np05jDp0ParkRcgTcxoLocked(dcc, DISP_CC_DPTX0_LINK_RCGR_OFF,   3U);
        Np05jDp0ParkRcgTcxoLocked(dcc, DISP_CC_DPTX0_PIXEL0_RCGR_OFF, 3U);
        Np05jDp0ParkRcgTcxoLocked(dcc, DISP_CC_DPTX0_PIXEL1_RCGR_OFF, 3U);
    }

    /* 5. Enable all 7 SM8750 DISP_CC DPTX0 branch CBCRs */
    Np05jDp0CbcrEnableLocked((volatile ULONG *)(dcc + DISP_CC_DPTX0_AUX_CBCR_OFF),       4U);
    Np05jDp0CbcrEnableLocked((volatile ULONG *)(dcc + DISP_CC_DPTX0_LINK_CBCR_OFF),      5U);
    Np05jDp0CbcrEnableLocked((volatile ULONG *)(dcc + DISP_CC_DPTX0_USB_RTR_CBCR_OFF),   5U);
    Np05jDp0CbcrEnableLocked((volatile ULONG *)(dcc + DISP_CC_DPTX0_LINK_INTF_CBCR_OFF), 5U);
    Np05jDp0CbcrEnableLocked((volatile ULONG *)(dcc + DISP_CC_DPTX0_CRYPTO_CBCR_OFF),    5U);
    Np05jDp0CbcrEnableLocked((volatile ULONG *)(dcc + DISP_CC_DPTX0_PIXEL0_CBCR_OFF),    6U);
    Np05jDp0CbcrEnableLocked((volatile ULONG *)(dcc + DISP_CC_DPTX0_PIXEL1_CBCR_OFF),    6U);

    gDpComp8Active = TRUE;
    gDpComp8SeenF0 = TRUE;
    gDpComp8FState = 0U;
    gDpComp8PowerOnCount++;
}

static
VOID
Np05jDp0PowerDownLocked(
    VOID
    )
{
    if (gEnableDp0CcPep == 0U || gDispCcPage == NULL || !gDispCcWritable) {
        return;
    }
    PUCHAR dcc = (PUCHAR)gDispCcPage;
    ULONG coreGdsc = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_CORE_GDSCR_OFF));
    ULONG ahbCbcr  = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_AHB_CBCR_OFF));
    if (ahbCbcr == 0xFFFFFFFFU ||
        (coreGdsc & QCOM_GDSC_PWR_ON_BIT) == 0U ||
        (ahbCbcr & 0x80000000U) != 0U) {
        gDpComp8Active = FALSE;
        gDpComp8PowerOffCount++;
        return;
    }
    /* Gate ONLY the 6 link/pixel/crypto DISP_CC dptx0_* CBCRs; NEVER gate shared USB3 GCC/GDSC/TCSR,
     * and keep DISP_CC_DPTX0_AUX_CBCR_OFF (0x0AF08064, 19.2 MHz BI_TCXO) UN-GATED while
     * disp_cc_mdss_core_gdsc is ON so KMD HAL_DP_Interrupt_{GetStatus,Disable} on 0x0AF542xx can
     * never trigger a CNOC_CFG + GEM_NOC unclocked bus fault when Comp #8 is in F1! */
    static const ULONG kDpCbcrOffs[6] = {
        DISP_CC_DPTX0_PIXEL1_CBCR_OFF,
        DISP_CC_DPTX0_PIXEL0_CBCR_OFF,
        DISP_CC_DPTX0_CRYPTO_CBCR_OFF,
        DISP_CC_DPTX0_LINK_INTF_CBCR_OFF,
        DISP_CC_DPTX0_USB_RTR_CBCR_OFF,
        DISP_CC_DPTX0_LINK_CBCR_OFF
    };
    for (ULONG i = 0U; i < 6U; i++) {
        volatile ULONG *reg = (volatile ULONG *)(dcc + kDpCbcrOffs[i]);
        ULONG v = READ_REGISTER_ULONG((PULONG)reg);
        if ((v & 1U) != 0U) {
            WRITE_REGISTER_ULONG((PULONG)reg, v & ~1U);
        }
    }
    KeMemoryBarrier();
    /* Re-park link/pixel RCGs on BI_TCXO so next F1->F0 starts with a live root clock */
    Np05jDp0ParkRcgTcxoLocked(dcc, DISP_CC_DPTX0_LINK_RCGR_OFF,   7U);
    Np05jDp0ParkRcgTcxoLocked(dcc, DISP_CC_DPTX0_PIXEL0_RCGR_OFF, 7U);
    Np05jDp0ParkRcgTcxoLocked(dcc, DISP_CC_DPTX0_PIXEL1_RCGR_OFF, 7U);

    gDpComp8Active = FALSE;
    gDpComp8PowerOffCount++;
}

static
VOID
Np05jDp0HandlePerfStateLocked(
    _In_ ULONG     SetIdx,
    _In_ ULONGLONG StateVal
    )
{
    if (gEnableDp0CcPep == 0U || gDispCcPage == NULL || !gDispCcWritable) {
        return;
    }
    if (SetIdx == 0U && StateVal == 1ULL) {
        /* EXTERNAL1_RESET: safe DISP_CC dptx0 cycle (keeps AUX_CBCR alive, never touches USB3!) */
        if (gDpComp8Active) {
            Np05jDp0PowerDownLocked();
        }
        Np05jDp0PowerUpLocked();
    } else if ((SetIdx == 1U || SetIdx == 2U || SetIdx == 5U) && StateVal != 0ULL) {
        /* Set 1 = EXTERNAL1_FOOTSWITCH_OVERRIDE, Set 2 = EXTERNAL1_CORE_CLOCK_CONTROL,
         * Set 5 = EXTERNAL1_SCAN_CONTROL: ensure TCSR/GDSC/GCC + all 7 DPTX0 CBCRs are enabled. */
        const UCHAR *dcc = (const UCHAR *)gDispCcPage;
        ULONG auxCbcr  = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_AUX_CBCR_OFF));
        ULONG linkCbcr = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_LINK_CBCR_OFF));
        if (!gDpComp8Active ||
            (auxCbcr & 0x80000000U) != 0U ||
            (linkCbcr & 0x80000000U) != 0U) {
            Np05jDp0PowerUpLocked();
        }
    }
}

static
VOID
Np05jDp0SnoopDispClkSrc(
    _In_reads_bytes_(InBufferSize) const VOID *InBuffer,
    _In_ SIZE_T                                InBufferSize
    )
{
    if (gEnableDp0CcPep == 0U || gDispCcPage == NULL || !gDispCcWritable) {
        return;
    }
    if (InBuffer == NULL || InBufferSize < 0xD0U) {
        return;
    }
    const UCHAR *buf = (const UCHAR *)InBuffer;
    ULONG magic = 0U;
    RtlCopyMemory(&magic, buf + 0xB8U, sizeof(magic));
    if (magic != 0x5250504DU) { /* 'MPPR' (qcdxkm8480 @ 0x1406ffe68 / 0x140008148) */
        return;
    }
    /* Strictly bounded prefix check inside [0..0x7F]: "disp_cc_mdss_dptx0_" (19 chars) */
    static const CHAR kPrefix[] = "disp_cc_mdss_dptx0_";
    const SIZE_T kPrefixLen = sizeof(kPrefix) - 1U;
    if (RtlCompareMemory(buf, kPrefix, kPrefixLen) != kPrefixLen) {
        return;
    }
    CHAR suffix[64];
    SIZE_T n = 0U;
    while (n < sizeof(suffix) - 1U && (kPrefixLen + n) < 0x80U) {
        CHAR ch = (CHAR)buf[kPrefixLen + n];
        if (ch == '\0') {
            break;
        }
        suffix[n++] = ch;
    }
    suffix[n] = '\0';

    ULONG targetCbcrOff = 0U;
    if (n >= 3U && RtlCompareMemory(suffix, "aux", 3U) == 3U) {
        targetCbcrOff = DISP_CC_DPTX0_AUX_CBCR_OFF;
    } else if (n >= 10U && RtlCompareMemory(suffix, "usb_router", 10U) == 10U) {
        targetCbcrOff = DISP_CC_DPTX0_USB_RTR_CBCR_OFF;
    } else if (n >= 9U && RtlCompareMemory(suffix, "link_intf", 9U) == 9U) {
        targetCbcrOff = DISP_CC_DPTX0_LINK_INTF_CBCR_OFF;
    } else if (n >= 4U && RtlCompareMemory(suffix, "link", 4U) == 4U) {
        targetCbcrOff = DISP_CC_DPTX0_LINK_CBCR_OFF;
    } else if (n >= 6U && RtlCompareMemory(suffix, "crypto", 6U) == 6U) {
        targetCbcrOff = DISP_CC_DPTX0_CRYPTO_CBCR_OFF;
    } else if (n >= 6U && RtlCompareMemory(suffix, "pixel0", 6U) == 6U) {
        targetCbcrOff = DISP_CC_DPTX0_PIXEL0_CBCR_OFF;
    } else if (n >= 6U && RtlCompareMemory(suffix, "pixel1", 6U) == 6U) {
        targetCbcrOff = DISP_CC_DPTX0_PIXEL1_CBCR_OFF;
    } else {
        return;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&gDpStatsLock, &oldIrql);
    if (!gDpComp8Active) {
        Np05jDp0PowerUpLocked();
    } else {
        PUCHAR dcc = (PUCHAR)gDispCcPage;
        ULONG coreGdsc = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_CORE_GDSCR_OFF));
        ULONG ahbCbcr  = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_AHB_CBCR_OFF));
        if (ahbCbcr != 0xFFFFFFFFU &&
            (coreGdsc & QCOM_GDSC_PWR_ON_BIT) != 0U &&
            (ahbCbcr & 0x80000000U) == 0U) {
            /* Enable CBCR only if CLK_ENABLE (BIT0) is cleared; never stall on unlocked DP PHY PLL */
            volatile ULONG *cbcr = (volatile ULONG *)(dcc + targetCbcrOff);
            if ((READ_REGISTER_ULONG((PULONG)cbcr) & 1U) == 0U) {
                Np05jDp0CbcrEnableLocked(cbcr, 5U);
            }
            volatile ULONG *auxCbcr = (volatile ULONG *)(dcc + DISP_CC_DPTX0_AUX_CBCR_OFF);
            if ((READ_REGISTER_ULONG((PULONG)auxCbcr) & 1U) == 0U) {
                Np05jDp0CbcrEnableLocked(auxCbcr, 4U);
            }
        }
    }
    KeReleaseSpinLock(&gDpStatsLock, oldIrql);
}

/* =========================================================================
 * SM8750 GCC_QUPV3_WRAP2_S6 RCG (0x0011E77C) Clock Switching for BT HSUART14
 * 100% binary-verified against NP05J ClockDxe.efi (pFreqTable @ 0x359f8:
 * SRC=6 GPLL0_EVEN 300 MHz, SRC=1 GPLL0 600 MHz) and qcuart8480.sys (0x140007ff4).
 * ========================================================================= */
typedef struct _NP05J_RCG_ENTRY {
    ULONG  FreqHz;
    USHORT SrcSel;  /* 6=gpll0_even(300M), 1=gpll0(600M) */
    USHORT HidDiv;  /* 2*div - 1 (1=bypass) */
    USHORT M;
    USHORT N;       /* 0 -> integer divider only (MODE=0); >0 -> dual-edge M/N (MODE=2) */
} NP05J_RCG_ENTRY;

static const NP05J_RCG_ENTRY gUar1RcgTable[12] = {
    {   7372800U, 6U,  1U,   384U, 15625U }, /* PState 0:  115200 bps (300M * 384/15625) */
    {  14745600U, 6U,  1U,   768U, 15625U }, /* PState 1:  921600 bps (300M * 768/15625) */
    {  29491200U, 6U,  1U,  1536U, 15625U }, /* PState 2:  1.8432M    (300M * 1536/15625) */
    {  32000000U, 6U,  1U,     8U,    75U }, /* PState 3:  2 Mbps     (300M * 8/75) */
    {  48000000U, 6U,  1U,     4U,    25U }, /* PState 4:  3 Mbps BT  (300M * 4/25) */
    {  64000000U, 6U,  1U,    16U,    75U }, /* PState 5:  4 Mbps BT  (300M * 16/75) */
    {  80000000U, 6U,  1U,     4U,    15U }, /* PState 6:  80 MHz     (300M * 4/15) */
    {  96000000U, 6U,  1U,     8U,    25U }, /* PState 7:  96 MHz     (300M * 8/25) */
    {  51200000U, 6U,  1U,    64U,   375U }, /* PState 8:  51.2 MHz LOW_SVS (300M * 64/375, 3.2 Mbps BT @ CLK_DIV=1) */
    { 112000000U, 6U,  1U,    28U,    75U }, /* PState 9:  112 MHz    (300M * 28/75) */
    { 117964800U, 6U,  1U,  6144U, 15625U }, /* PState 10: 117.9648M  (300M * 6144/15625) */
    { 128000000U, 1U,  1U,    16U,    75U }, /* PState 11: 128 MHz    (600M * 16/75) */
};

static
VOID
Np05jSnapshotUar1RcgRegs(
    VOID
    )
{
    if (gUar1RcgRegs == NULL) {
        return;
    }
    InterlockedExchange(&gUar1LastCmd,  (LONG)READ_REGISTER_ULONG((PULONG)&gUar1RcgRegs[0]));
    InterlockedExchange(&gUar1LastCfg,  (LONG)READ_REGISTER_ULONG((PULONG)&gUar1RcgRegs[1]));
    InterlockedExchange(&gUar1LastM,    (LONG)READ_REGISTER_ULONG((PULONG)&gUar1RcgRegs[2]));
    InterlockedExchange(&gUar1LastN,    (LONG)READ_REGISTER_ULONG((PULONG)&gUar1RcgRegs[3]));
    InterlockedExchange(&gUar1LastD,    (LONG)READ_REGISTER_ULONG((PULONG)&gUar1RcgRegs[4]));
    InterlockedExchange(&gUar1LastDfsr, (LONG)READ_REGISTER_ULONG((PULONG)&gUar1RcgRegs[5]));
}

static
VOID
Np05jUar1TelemWorkCallback(
    _In_ WDFWORKITEM WorkItem
    )
{
    WDFDEVICE device = (WDFDEVICE)WdfWorkItemGetParentObject(WorkItem);
    WDFDRIVER driver;
    WDFKEY key = NULL;
    UNICODE_STRING name;

    InterlockedExchange(&gUar1TelemQueued, 0);
    if (device == NULL) {
        return;
    }
    driver = WdfDeviceGetDriver(device);
    if (driver == NULL) {
        return;
    }
    if (!NT_SUCCESS(WdfDriverOpenParametersRegistryKey(driver, KEY_SET_VALUE, WDF_NO_OBJECT_ATTRIBUTES, &key))) {
        return;
    }

    static const struct {
        PCWSTR Name;
        volatile LONG *Ptr;
    } kUar1RegFields[] = {
        { L"Uar1RegCount",     &gUar1RegCount     },
        { L"Uar1PwrCtrlCount", &gUar1PwrCtrlCount },
        { L"Uar1LastReq",      &gUar1LastReq      },
        { L"Uar1LastIdx",      &gUar1LastIdx      },
        { L"Uar1LastCmd",      &gUar1LastCmd      },
        { L"Uar1LastCfg",      &gUar1LastCfg      },
        { L"Uar1LastM",        &gUar1LastM        },
        { L"Uar1LastN",        &gUar1LastN        },
        { L"Uar1LastD",        &gUar1LastD        },
        { L"Uar1LastDfsr",     &gUar1LastDfsr     },
        { L"Uar1Timeouts",     &gUar1Timeouts     },
    };
    for (ULONG i = 0; i < (ULONG)(sizeof(kUar1RegFields) / sizeof(kUar1RegFields[0])); i++) {
        RtlInitUnicodeString(&name, kUar1RegFields[i].Name);
        (VOID)WdfRegistryAssignULong(key, &name, (ULONG)InterlockedCompareExchange(kUar1RegFields[i].Ptr, 0, 0));
    }

    /* v6.25: Publish SC8480XP QCOM REF GPU0 multi-component (Comp #0/#1/#2/#8) + PSCI C3 telemetry under Parameters\Status */
    {
        WDFKEY statusKey = NULL;
        UNICODE_STRING subName;
        RtlInitUnicodeString(&subName, L"Status");
        if (NT_SUCCESS(WdfRegistryCreateKey(
                key, &subName, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, NULL, WDF_NO_OBJECT_ATTRIBUTES, &statusKey)) &&
            statusKey != NULL) {
            ULONG comp1F = 0U, comp1On = 0U, comp1Off = 0U;
            ULONG comp2F = 0U, comp2On = 0U, comp2Off = 0U;
            ULONG comp8F = 0U, comp8Act = 0U, comp8On = 0U, comp8Off = 0U, comp8Tmo = 0U;
            KIRQL snapIrql;

            KeAcquireSpinLock(&gGpuPowerLock, &snapIrql);
            comp1F   = gGpuComp1FState;
            comp1On  = gGpuF1ToF0Count;
            comp1Off = gGpuF0ToF1Count;
            KeReleaseSpinLock(&gGpuPowerLock, snapIrql);

            KeAcquireSpinLock(&gVideoPowerLock, &snapIrql);
            comp2F   = gVideoComp2FState;
            comp2On  = gVideoPowerOnCount;
            comp2Off = gVideoPowerOffCount;
            KeReleaseSpinLock(&gVideoPowerLock, snapIrql);

            KeAcquireSpinLock(&gDpStatsLock, &snapIrql);
            comp8F   = gDpComp8FState;
            comp8Act = gDpComp8Active ? 1U : 0U;
            comp8On  = gDpComp8PowerOnCount;
            comp8Off = gDpComp8PowerOffCount;
            comp8Tmo = gDpComp8Timeouts;
            KeReleaseSpinLock(&gDpStatsLock, snapIrql);

            ULONG rpmhAos = 0U, rpmhCxs = 0U, rpmhDdr = 0U;
            if (gQcomSocStatsPage != NULL) {
                volatile const UCHAR *sp = (volatile const UCHAR *)gQcomSocStatsPage;
                for (ULONG si = 0U; si < 3U; si++) {
                    ULONG off = 0x48U + (si * 0x20U);
                    ULONG tag = READ_REGISTER_ULONG((PULONG)(sp + off)) | 0x20202020U;
                    ULONG cnt = READ_REGISTER_ULONG((PULONG)(sp + off + 4U));
                    if (tag == 0x64736F61U) { rpmhAos = cnt; }      /* "aosd" */
                    else if (tag == 0x64737863U) { rpmhCxs = cnt; } /* "cxsd" */
                    else if ((tag & 0x00FFFFFFU) == 0x00726464U) { rpmhDdr = cnt; } /* "ddr" */
                }
            }
            struct {
                PCWSTR Name;
                ULONG  Val;
            } statusFields[] = {
                { L"DriverVersion",      0x06370100U },
                { L"Comp0FState",        (ULONG)InterlockedCompareExchange(&gDispComp0FState, 0, 0) },
                { L"Comp0IdleCalls",     (ULONG)InterlockedCompareExchange(&gDispComp0IdleCalls, 0, 0) },
                { L"Comp0F1ToF0",        (ULONG)InterlockedCompareExchange(&gDispComp0F1ToF0Count, 0, 0) },
                { L"Comp0F0ToF1",        (ULONG)InterlockedCompareExchange(&gDispComp0F0ToF1Count, 0, 0) },
                { L"Comp0PerfCalls",     (ULONG)InterlockedCompareExchange(&gDispComp0PerfCalls, 0, 0) },
                { L"DispMdpClkTargetMhz",gDispMdpClkTargetMhz },
                { L"MdpClkMhz",          (ULONG)InterlockedCompareExchange(&gDispMdpClkMhz, 0, 0) },
                { L"MdpCfgRcgr",         (ULONG)InterlockedCompareExchange(&gDispMdpCfgRcgr, 0, 0) },
                { L"MdpClkSwitchCount",  (ULONG)InterlockedCompareExchange(&gDispMdpClkSwitchCnt, 0, 0) },
                { L"DispReqMdpClkMhz",   (ULONG)InterlockedCompareExchange(&gDispReqMdpClkMhz, 0, 0) },
                { L"DispPll0LVal",       (ULONG)InterlockedCompareExchange(&gDispPll0LVal, 0, 0) },
                { L"DispPll0AlphaVal",   (ULONG)InterlockedCompareExchange(&gDispPll0AlphaVal, 0, 0) },
                { L"DispPllSlewOkCnt",   (ULONG)InterlockedCompareExchange(&gDispPllSlewOkCnt, 0, 0) },
                { L"DispPllLatchFailCnt",(ULONG)InterlockedCompareExchange(&gDispPllLatchFailCnt, 0, 0) },
                { L"DispMmcxVlvl",       (ULONG)InterlockedCompareExchange(&gDispMmcxVlvl, 0, 0) },
                { L"DispMxVlvl",         (ULONG)InterlockedCompareExchange(&gDispMxVlvl, 0, 0) },
                { L"DispCoreClkCalls",   (ULONG)InterlockedCompareExchange(&gDispCoreClkCalls, 0, 0) },
                { L"DispReqEbiAbMb",     (ULONG)InterlockedCompareExchange(&gDispReqEbiAbMb, 0, 0) },
                { L"DispReqEbiIbMb",     (ULONG)InterlockedCompareExchange(&gDispReqEbiIbMb, 0, 0) },
                { L"DispEffMm0MbPerSec", (ULONG)InterlockedCompareExchange(&gDispEffMm0MbPerSec, 0, 0) },
                { L"DispBrightnessState",(ULONG)InterlockedCompareExchange(&gDispBrightnessState, 0, 0) },
                { L"DispBrightnessCalls",(ULONG)InterlockedCompareExchange(&gDispBrightnessCalls, 0, 0) },
                { L"DispComp0SetsReg",   (ULONG)InterlockedCompareExchange(&gDispComp0SetsRegCnt, 0, 0) },
                { L"DispSet3Calls",      gDispComp0SetCalls[3] },
                { L"DispSet4Calls",      gDispComp0SetCalls[4] },
                { L"DispSet5Calls",      gDispComp0SetCalls[5] },
                { L"DispSet6Calls",      gDispComp0SetCalls[6] },
                { L"DispSet3Last",       (ULONG)(gDispComp0SetLastVal[3] & 0xFFFFFFFFULL) },
                { L"DispSet4Last",       (ULONG)(gDispComp0SetLastVal[4] & 0xFFFFFFFFULL) },
                { L"DispSet6Last",       (ULONG)(gDispComp0SetLastVal[6] & 0xFFFFFFFFULL) },
                { L"UnknownPcTotalCount",(ULONG)InterlockedCompareExchange(&gUnknownPcTotalCount, 0, 0) },
                { L"UnknownPcUniqueCount",gUnknownPcUniqueCount },
                { L"Comp1FState",        comp1F },
                { L"Comp1F1ToF0",        comp1On },
                { L"Comp1F0ToF1",        comp1Off },
                { L"Comp2FState",        comp2F },
                { L"Comp2IdleCalls",     (ULONG)InterlockedCompareExchange(&gVpuComp2IdleCalls, 0, 0) },
                { L"Comp2PowerOn",       comp2On },
                { L"Comp2PowerOff",      comp2Off },
                { L"Comp2F1Count",       (ULONG)InterlockedCompareExchange(&gVpuComp2F1Count, 0, 0) },
                { L"Comp2F2Count",       (ULONG)InterlockedCompareExchange(&gVpuComp2F2Count, 0, 0) },
                { L"Comp8FState",        comp8F },
                { L"Comp8Active",        comp8Act },
                { L"Comp8IdleCalls",     (ULONG)InterlockedCompareExchange(&gDpComp8IdleCalls, 0, 0) },
                { L"Comp8PowerOn",       comp8On },
                { L"Comp8PowerOff",      comp8Off },
                { L"Comp8Timeouts",      comp8Tmo },
                { L"PsciIdleStateCount", (gEnablePsciC4Retention != 0U)
                    ? ((gEnablePsciDeepIdle != 0U &&
                        InterlockedCompareExchange(&gPsciFeaturesProbed, 0, 0) == 2 &&
                        InterlockedCompareExchange(&gPsciDeepIdleAutoDisabled, 0, 0) == 0 &&
                        InterlockedCompareExchange(&gPsciSetSuspModeRc, 0, 0) == 0L) ? 3U : 2U)
                    : 1U },
                { L"PsciDeepOk",         (ULONG)InterlockedCompareExchange(&gPsciDeepIdleSuccessCount, 0, 0) },
                { L"PsciUefiOsiFlags",   (ULONG)InterlockedCompareExchange(&gPsciUefiOsiFlags, 0, 0) },
                { L"PsciSs3Attempts",    (ULONG)InterlockedCompareExchange(&gPsciSs3AttemptCount, 0, 0) },
                { L"PsciSs3Success",     (ULONG)InterlockedCompareExchange(&gPsciSs3SuccessCount, 0, 0) },
                { L"PsciSs3Denied",      (ULONG)InterlockedCompareExchange(&gPsciSs3DeniedCount, 0, 0) },
                { L"PsciSs3FatalErr",    (ULONG)InterlockedCompareExchange(&gPsciSs3FatalErrCount, 0, 0) },
                { L"PsciSs3LastErr",     (ULONG)InterlockedCompareExchange(&gPsciSs3LastErr, 0, 0) },
                { L"PsciSs3AutoDisabled",(ULONG)InterlockedCompareExchange(&gPsciSs3AutoDisabled, 0, 0) },
                { L"StandbyEnterCount",  (ULONG)InterlockedCompareExchange(&gStandbyEnterCount, 0, 0) },
                { L"StandbyExitCount",   (ULONG)InterlockedCompareExchange(&gStandbyExitCount, 0, 0) },
                { L"DpmSocResetCount",   gCoreDpm.AccountingResetCount },
                { L"SleepTcsZeroBcm",    gSleepTcsZeroBcm },
                { L"SleepTcsCmdCount",   gSleepTcsCmdCount },
                { L"SleepTcsCxAddr",     gSleepTcsCxAddr },
                { L"SleepTcsXoAddr",     gSleepTcsXoAddr },
                { L"SleepTcsMmcxAddr",   gSleepTcsMmcxAddr },
                { L"SleepTcsMxAddr",     gSleepTcsMxAddr },
                { L"SleepTcsMxcAddr",    gSleepTcsMxcAddr },
                { L"SleepTcsMode",       (ULONG)InterlockedCompareExchange(&gDdrSleepTcsProgrammed, 0, 0) },
                { L"EnablePdcWakeupTime",gEnablePdcWakeupTime },
                { L"PdcWakeupWrites",    (ULONG)InterlockedCompareExchange(&gPdcWakeupWriteCount, 0, 0) },
                { L"PdcWakeupLastDeltaMs",(ULONG)InterlockedCompareExchange(&gPdcWakeupLastDeltaMs, 0, 0) },
                { L"PdcWakeupLastHi",    (ULONG)InterlockedCompareExchange(&gPdcWakeupLastHi, 0, 0) },
                { L"PdcWakeupLastLo",    (ULONG)InterlockedCompareExchange(&gPdcWakeupLastLo, 0, 0) },
                { L"SbSnapCount",        (ULONG)InterlockedCompareExchange(&gSbSnapCount, 0, 0) },
                { L"SbCompPack",         (ULONG)InterlockedCompareExchange(&gSbCompPack, 0, 0) },
                { L"SbCxPack0",          (ULONG)InterlockedCompareExchange(&gSbCxPack0, 0, 0) },
                { L"SbCxPack1",          (ULONG)InterlockedCompareExchange(&gSbCxPack1, 0, 0) },
                { L"SbCxPack2",          (ULONG)InterlockedCompareExchange(&gSbCxPack2, 0, 0) },
                { L"SbDdrHlosRaw",       (ULONG)InterlockedCompareExchange(&gSbDdrHlosRaw, 0, 0) },
                { L"SbDdrGpuRaw",        (ULONG)InterlockedCompareExchange(&gSbDdrGpuRaw, 0, 0) },
                { L"SbDdrAudioRaw",      (ULONG)InterlockedCompareExchange(&gSbDdrAudioRaw, 0, 0) },
                { L"SbRscTcs3Ctrl",      (ULONG)InterlockedCompareExchange(&gSbRscTcs3Ctrl, 0, 0) },
                { L"SbRscTcs3Stat",      (ULONG)InterlockedCompareExchange(&gSbRscTcs3Stat, 0, 0) },
                { L"SbRscTcs3En",        (ULONG)InterlockedCompareExchange(&gSbRscTcs3En, 0, 0) },
                { L"RpmhAosCnt",         rpmhAos },
                { L"RpmhCxsCnt",         rpmhCxs },
                { L"RpmhDdrCnt",         rpmhDdr },
            };
            for (ULONG i = 0; i < (ULONG)(sizeof(statusFields) / sizeof(statusFields[0])); i++) {
                RtlInitUnicodeString(&name, statusFields[i].Name);
                (VOID)WdfRegistryAssignULong(statusKey, &name, statusFields[i].Val);
            }
            /* Snapshot and publish unhandled PEP_DPM_POWER_CONTROL_REQUEST GUIDs (UnknownPc0..15) */
            {
                NP05J_UNKNOWN_PC_SLOT snapSlots[NP05J_UNKNOWN_PC_MAX_SLOTS];
                ULONG snapCnt = 0U;
                KIRQL pcIrql;
                KeAcquireSpinLock(&gUnknownPcLock, &pcIrql);
                snapCnt = gUnknownPcUniqueCount;
                if (snapCnt > NP05J_UNKNOWN_PC_MAX_SLOTS) snapCnt = NP05J_UNKNOWN_PC_MAX_SLOTS;
                for (ULONG si = 0U; si < snapCnt; si++) {
                    snapSlots[si] = gUnknownPcSlots[si];
                }
                KeReleaseSpinLock(&gUnknownPcLock, pcIrql);

                static const WCHAR kHex[16] = L"0123456789ABCDEF";
                for (ULONG si = 0U; si < snapCnt; si++) {
                    WCHAR kName[16];
                    WCHAR vBuf[144];
                    ULONG p = 0U;
                    ULONG kp = 0U;
                    const WCHAR *kPfx = L"UnknownPc";
                    while (kPfx[kp] != L'\0') { kName[kp] = kPfx[kp]; kp++; }
                    if (si >= 10U) { kName[kp++] = (WCHAR)(L'0' + (si / 10U)); }
                    kName[kp++] = (WCHAR)(L'0' + (si % 10U));
                    kName[kp] = L'\0';

                    const GUID *g = &snapSlots[si].Guid;
                    vBuf[p++] = L'{';
                    for (INT b = 7; b >= 0; b--) vBuf[p++] = kHex[(g->Data1 >> (b * 4)) & 0xFU];
                    vBuf[p++] = L'-';
                    for (INT b = 3; b >= 0; b--) vBuf[p++] = kHex[(g->Data2 >> (b * 4)) & 0xFU];
                    vBuf[p++] = L'-';
                    for (INT b = 3; b >= 0; b--) vBuf[p++] = kHex[(g->Data3 >> (b * 4)) & 0xFU];
                    vBuf[p++] = L'-';
                    for (INT b = 0; b < 2; b++) {
                        vBuf[p++] = kHex[(g->Data4[b] >> 4) & 0xFU];
                        vBuf[p++] = kHex[g->Data4[b] & 0xFU];
                    }
                    vBuf[p++] = L'-';
                    for (INT b = 2; b < 8; b++) {
                        vBuf[p++] = kHex[(g->Data4[b] >> 4) & 0xFU];
                        vBuf[p++] = kHex[g->Data4[b] & 0xFU];
                    }
                    vBuf[p++] = L'}';
                    /* Append " cnt=N in=X out=Y w0=0xHHHHHHHH w1=0xHHHHHHHH d=G" */
                    const struct { PCWSTR Lbl; ULONG Val; BOOLEAN Hex; } fields[6] = {
                        { L" cnt=", snapSlots[si].Count,       FALSE },
                        { L" in=",  snapSlots[si].LastInSize,  FALSE },
                        { L" out=", snapSlots[si].LastOutSize, FALSE },
                        { L" w0=0x",snapSlots[si].LastInWord0, TRUE  },
                        { L" w1=0x",snapSlots[si].LastInWord1, TRUE  },
                        { L" d=",   snapSlots[si].DevFlags,    FALSE },
                    };
                    for (ULONG fi = 0U; fi < 6U; fi++) {
                        PCWSTR lbl = fields[fi].Lbl;
                        while (*lbl != L'\0' && p < 140U) vBuf[p++] = *lbl++;
                        if (fields[fi].Hex) {
                            for (INT b = 7; b >= 0 && p < 143U; b--) {
                                vBuf[p++] = kHex[(fields[fi].Val >> (b * 4)) & 0xFU];
                            }
                        } else {
                            WCHAR dig[12];
                            ULONG dp = 0U;
                            ULONG tv = fields[fi].Val;
                            if (tv == 0U) {
                                dig[dp++] = L'0';
                            } else {
                                while (tv > 0U && dp < 11U) {
                                    dig[dp++] = (WCHAR)(L'0' + (tv % 10U));
                                    tv /= 10U;
                                }
                            }
                            while (dp > 0U && p < 143U) vBuf[p++] = dig[--dp];
                        }
                    }
                    vBuf[p] = L'\0';
                    UNICODE_STRING uVal;
                    RtlInitUnicodeString(&name, kName);
                    RtlInitUnicodeString(&uVal, vBuf);
                    (VOID)WdfRegistryAssignUnicodeString(statusKey, &name, &uVal);
                }
            }
            WdfRegistryClose(statusKey);
        }
    }

    WdfRegistryClose(key);
}

static
__inline
VOID
Np05jScheduleUar1Telemetry(
    VOID
    )
{
    WDFWORKITEM wi = (WDFWORKITEM)InterlockedCompareExchangePointer((PVOID volatile *)&gUar1TelemWork, NULL, NULL);
    if (wi != NULL && InterlockedCompareExchange(&gUar1TelemQueued, 1, 0) == 0) {
        WdfWorkItemEnqueue(wi);
    }
}

static
VOID
Np05jRecordUnknownPowerControl(
    _In_ const GUID *Code,
    _In_opt_ PEPHANDLE DeviceHandle,
    _In_opt_ PVOID InBuf,
    _In_ SIZE_T InSz,
    _In_ SIZE_T OutSz
    )
{
    ULONG devFlags = 0U;
    ULONG w0 = 0U, w1 = 0U;
    KIRQL oldIrql;
    BOOLEAN changed = FALSE;

    PNP05J_PEP_PERF_DEV dev = Np05jHandleToPerfDev(DeviceHandle);
    if (dev != NULL) {
        if (dev->IsGpu0) devFlags |= 0x1U;
        if (dev->IsEva0) devFlags |= 0x2U;
        if (dev->IsSpi)  devFlags |= 0x4U;
    }
    if (InBuf != NULL && InSz >= sizeof(ULONG)) {
        w0 = ((const ULONG *)InBuf)[0];
        if (InSz >= 2U * sizeof(ULONG)) {
            w1 = ((const ULONG *)InBuf)[1];
        }
    }

    KeAcquireSpinLock(&gUnknownPcLock, &oldIrql);
    ULONG found = NP05J_UNKNOWN_PC_MAX_SLOTS;
    for (ULONG i = 0U; i < gUnknownPcUniqueCount; i++) {
        if (RtlCompareMemory(&gUnknownPcSlots[i].Guid, Code, sizeof(GUID)) == sizeof(GUID)) {
            found = i;
            break;
        }
    }
    if (found < NP05J_UNKNOWN_PC_MAX_SLOTS) {
        gUnknownPcSlots[found].Count++;
        gUnknownPcSlots[found].LastInSize  = (ULONG)InSz;
        gUnknownPcSlots[found].LastOutSize = (ULONG)OutSz;
        gUnknownPcSlots[found].LastInWord0 = w0;
        gUnknownPcSlots[found].LastInWord1 = w1;
        gUnknownPcSlots[found].DevFlags   |= devFlags;
        if (gUnknownPcSlots[found].Count <= 4U || (gUnknownPcSlots[found].Count & 0x3FU) == 0U) {
            changed = TRUE;
        }
    } else if (gUnknownPcUniqueCount < NP05J_UNKNOWN_PC_MAX_SLOTS) {
        ULONG idx = gUnknownPcUniqueCount++;
        gUnknownPcSlots[idx].Guid        = *Code;
        gUnknownPcSlots[idx].Count       = 1U;
        gUnknownPcSlots[idx].LastInSize  = (ULONG)InSz;
        gUnknownPcSlots[idx].LastOutSize = (ULONG)OutSz;
        gUnknownPcSlots[idx].LastInWord0 = w0;
        gUnknownPcSlots[idx].LastInWord1 = w1;
        gUnknownPcSlots[idx].DevFlags    = devFlags;
        changed = TRUE;
    }
    KeReleaseSpinLock(&gUnknownPcLock, oldIrql);

    InterlockedIncrement(&gUnknownPcTotalCount);
    if (changed) {
        Np05jScheduleUar1Telemetry();
    }
}

static
NTSTATUS
Np05jSetUar1RcgClock(
    _In_ ULONG ReqVal,
    _Out_opt_ PULONG AppliedIdx
    )
{
    ULONG idx = 4U; /* Default PState 4 = 48 MHz (3 Mbps BT) */
    if (ReqVal < 12U) {
        idx = ReqVal;
    } else if (ReqVal >= 1000000U) {
        ULONG bestDiff = 0xFFFFFFFFU;
        for (ULONG i = 0; i < 12U; i++) {
            ULONG f = gUar1RcgTable[i].FreqHz;
            ULONG diff = (f >= ReqVal) ? (f - ReqVal) : (ReqVal - f);
            if (diff < bestDiff) {
                bestDiff = diff;
                idx = i;
            }
        }
    }
    if (AppliedIdx != NULL) {
        *AppliedIdx = idx;
    }
    InterlockedExchange(&gUar1LastReq, (LONG)ReqVal);
    InterlockedExchange(&gUar1LastIdx, (LONG)idx);
    if (gUar1RcgRegs == NULL) {
        Np05jScheduleUar1Telemetry();
        return STATUS_SUCCESS;
    }

    const NP05J_RCG_ENTRY *e = &gUar1RcgTable[idx];
    ULONG oldCfg = READ_REGISTER_ULONG((PULONG)&gUar1RcgRegs[1]);
    ULONG cfg = (oldCfg & 0xFFEFC8E0U) | 0x00100000U |
                ((ULONG)(e->SrcSel & 0x7U) << 8) | ((ULONG)(e->HidDiv & 0x1FU));
    if (e->N > 0U && e->M > 0U && e->N > e->M) {
        ULONG nReg = (~(ULONG)(e->N - e->M)) & 0xFFFFU;
        ULONG dReg = (~(ULONG)e->N) & 0xFFFFU;
        cfg |= (2U << 12); /* Dual-Edge M/N mode */
        WRITE_REGISTER_ULONG((PULONG)&gUar1RcgRegs[2], (ULONG)e->M); /* M @ +0x08 */
        WRITE_REGISTER_ULONG((PULONG)&gUar1RcgRegs[3], nReg);        /* N @ +0x0C */
        WRITE_REGISTER_ULONG((PULONG)&gUar1RcgRegs[4], dReg);        /* D @ +0x10 */
    } else {
        WRITE_REGISTER_ULONG((PULONG)&gUar1RcgRegs[2], 0U);
        WRITE_REGISTER_ULONG((PULONG)&gUar1RcgRegs[3], 0U);
        WRITE_REGISTER_ULONG((PULONG)&gUar1RcgRegs[4], 0U);
    }

    WRITE_REGISTER_ULONG((PULONG)&gUar1RcgRegs[1], cfg); /* CFG_RCGR @ +0x04 */
    ULONG cmd = READ_REGISTER_ULONG((PULONG)&gUar1RcgRegs[0]);
    WRITE_REGISTER_ULONG((PULONG)&gUar1RcgRegs[0], cmd | 1U); /* CMD_RCGR.UPDATE */

    BOOLEAN updated = FALSE;
    for (ULONG t = 0; t < 200U; t++) {
        cmd = READ_REGISTER_ULONG((PULONG)&gUar1RcgRegs[0]);
        if ((cmd & 1U) == 0U) {
            updated = TRUE;
            break;
        }
        KeStallExecutionProcessor(2U);
    }
    if (!updated) {
        InterlockedIncrement(&gUar1Timeouts);
    }
    Np05jSnapshotUar1RcgRegs();
    Np05jScheduleUar1Telemetry();
    return STATUS_SUCCESS;
}

/* =========================================================================
 * Opt-in Phase 7C Dynamic DDR/LLCC RPMh AMC Scaling (apps_rsc DRV 2 @ 0x16520000)
 * Strictly disabled by default (EnableDynamicDdrRpmh == 0).
 * RSC v3 register layout 100% binary-verified from NP05J RpmhDxe.efi (0x6cc0..0x7970):
 *   tcs0 = DRV2 + 0xD00:
 *     +0x08 IRQ_CLEAR, +0x20 CMD_WAIT_FOR_CMPL, +0x24 CONTROL (bit16=AMC_EN, bit24=TRIG),
 *     +0x28 STATUS (bit0=IDLE), +0x2C CMD_ENABLE,
 *     +0x34/+0x38/+0x3C CMD0 (MSGID/ADDR/DATA), +0x4C/+0x50/+0x54 CMD1 (stride 0x18).
 * ========================================================================= */
static
VOID
Np05jSendRpmhAmcTriple(
    _In_ ULONG Addr0,
    _In_ ULONG Data0,
    _In_ ULONG Addr1,
    _In_ ULONG Data1,
    _In_ ULONG Addr2,
    _In_ ULONG Data2
    )
{
    NP05J_RPMH_CMD cmds[3];
    ULONG cnt = 0U;
    int rc;

    if (gRpmhDrv2Base == NULL || Addr0 == 0U || !gCoreRpmh.Initialized) {
        return;
    }

    RtlZeroMemory(cmds, sizeof(cmds));
    cmds[cnt].Addr        = Addr0;
    cmds[cnt].Data        = Data0;
    cmds[cnt].WaitForCmpl = 1U;
    cnt++;
    if (Addr1 != 0U) {
        cmds[cnt].Addr        = Addr1;
        cmds[cnt].Data        = Data1;
        cmds[cnt].WaitForCmpl = 1U;
        cnt++;
    }
    if (Addr2 != 0U) {
        cmds[cnt].Addr        = Addr2;
        cmds[cnt].Data        = Data2;
        cmds[cnt].WaitForCmpl = 1U;
        cnt++;
    }

    rc = NpRpmhSubmitRawBatch(&gCoreRpmh, NP05J_RPMH_ACTIVE, cmds, cnt);
    if (rc == NP_OK) {
        InterlockedIncrement(&gDdrAmcCount);
        if (Addr2 != 0U) {
            InterlockedIncrement(&gMm0AmcCount);
        }
    } else {
        InterlockedIncrement(&gDdrAmcBusyDrops);
    }
}

static
VOID
Np05jProgramRpmhSleepWakeBcm(
    _In_ ULONG ActiveVoteMc,
    _In_ ULONG ActiveVoteSh,
    _In_ ULONG ActiveVoteMm
    )
{
    NP05J_RPMH_CMD cmds[NP05J_RPMH_MAX_CMDS];
    uint32_t cxAddr   = 0U, cxNomIdx   = 0U;
    uint32_t xoAddr   = 0U, xoOnIdx    = 0U;
    uint32_t mmcxAddr = 0U, mmcxNomIdx = 0U;
    uint32_t mxAddr   = 0U, mxNomIdx   = 0U;
    uint32_t mxcAddr  = 0U, mxcNomIdx  = 0U;
    LONG wantMode;

    if (gRpmhDrv2Base == NULL || gBcmAddrMc0 == 0U || !gCoreRpmh.Initialized ||
        InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) != 0) {
        return;
    }

    /* Mode 2 (+mmcx/mx/mxc zero in SLEEP TCS3) is STRICTLY gated on Modern Standby AND OLED Display OFF (F1+) */
    wantMode = (gSleepTcsZeroBcm >= 4U &&
                InterlockedCompareExchange(&gModernStandbyActive, 0, 0) != 0 &&
                InterlockedCompareExchange(&gDispComp0FState, 0, 0) != 0) ? 2L : 1L;

    if (gSleepTcsZeroBcm >= 3U && gCoreCmdDb.Valid) {
        uint16_t vlvl = 0U;
        if (NpCmdDbResolveArcCorner(&gCoreCmdDb, "cx.lvl", 256U, &cxAddr, &cxNomIdx, &vlvl) != NP_OK) {
            cxAddr = 0U;
            cxNomIdx = 0U;
        }
        {
            NP05J_CMD_DB_ENTRY xoEnt;
            if (NpCmdDbLookup(&gCoreCmdDb, CMD_DB_SLV_ID_ARC, "xo.lvl", &xoEnt) == NP_OK &&
                xoEnt.Addr != 0U && xoEnt.HasArcAux && xoEnt.ArcLevelCount > 0U) {
                xoAddr = xoEnt.Addr;
                xoOnIdx = 0U;
                for (uint32_t i = 0U; i < (uint32_t)xoEnt.ArcLevelCount; i++) {
                    if (xoEnt.ArcLevels[i] != 0U) {
                        xoOnIdx = i;
                    } else if (i > 0U) {
                        break;
                    }
                }
                if (xoOnIdx == 0U) {
                    xoOnIdx = 3U; /* SM8750 standard xo.lvl ON corner */
                }
            }
        }
        gSleepTcsCxAddr = cxAddr;
        gSleepTcsXoAddr = xoAddr;

        if (wantMode == 2L) {
            if (NpCmdDbResolveArcCorner(&gCoreCmdDb, "mmcx.lvl", 256U, &mmcxAddr, &mmcxNomIdx, &vlvl) != NP_OK) {
                mmcxAddr = 0U;
                mmcxNomIdx = 0U;
            }
            if (NpCmdDbResolveArcCorner(&gCoreCmdDb, "mx.lvl", 256U, &mxAddr, &mxNomIdx, &vlvl) != NP_OK) {
                mxAddr = 0U;
                mxNomIdx = 0U;
            }
            if (NpCmdDbResolveArcCorner(&gCoreCmdDb, "mxc.lvl", 256U, &mxcAddr, &mxcNomIdx, &vlvl) != NP_OK) {
                mxcAddr = 0U;
                mxcNomIdx = 0U;
            }
            gSleepTcsMmcxAddr = mmcxAddr;
            gSleepTcsMxAddr   = mxAddr;
            gSleepTcsMxcAddr  = mxcAddr;
        }
    }

    /* Program RPMh SLEEP TCS (TCS3) on first call or whenever Mode 1 <-> Mode 2 changes:
     *   SleepTcsZeroBcm == 0 (default): 547/350 MHz DDR/SHUB floor + MM0=0
     *   SleepTcsZeroBcm == 1 (opt-in):  0 (0x40000000 commit-only) for MC0/SH0/MM0/CN0
     *   SleepTcsZeroBcm == 2 (opt-in):  + ACV=0 (releases DDR/XO keepalive)
     *   SleepTcsZeroBcm == 3 (opt-in):  + xo.lvl=0 + cx.lvl=0
     *   SleepTcsZeroBcm == 4 (opt-in):  + mmcx.lvl=0 + mxc.lvl=0 + mx.lvl=0 ONLY while Standby+DispOff (Mode 2) */
    if (InterlockedExchange(&gDdrSleepTcsProgrammed, wantMode) != wantMode) {
        ULONG slpMc = 0U, slpSh = 0U, slpMm = 0U, f0 = 0U, f1 = 0U, f2 = 0U;
        ULONG cnt = 0U;
        if (gSleepTcsZeroBcm >= 1U) {
            slpMc = NP05J_BCM_VOTE_COMMIT_BIT;
            slpSh = NP05J_BCM_VOTE_COMMIT_BIT;
            slpMm = NP05J_BCM_VOTE_COMMIT_BIT;
        } else {
            Np05jEncodeBcmVote(547ULL * 1000000ULL * 16ULL, 0ULL,
                               gBcmUnitMc0, gBcmWidthMc0, 16U, 4U, TRUE, &slpMc, &f0);
            Np05jEncodeBcmVote(350ULL * 1000000ULL * 16ULL, 0ULL,
                               gBcmUnitSh0, gBcmWidthSh0, 16U, 2U, TRUE, &slpSh, &f1);
            Np05jEncodeBcmVote(0ULL, 0ULL,
                               gBcmUnitMm0, gBcmWidthMm0, gBcmWidthMm0, 1U, TRUE, &slpMm, &f2);
        }
        UNREFERENCED_PARAMETER(f0);
        UNREFERENCED_PARAMETER(f1);
        UNREFERENCED_PARAMETER(f2);
        RtlZeroMemory(cmds, sizeof(cmds));
        cmds[cnt].Addr = gBcmAddrMc0; cmds[cnt].Data = slpMc; cmds[cnt].WaitForCmpl = 0U; cnt++;
        if (gBcmAddrSh0 != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = gBcmAddrSh0; cmds[cnt].Data = slpSh; cmds[cnt].WaitForCmpl = 0U; cnt++;
        }
        if (gEnableDispCcPep != 0U && gBcmAddrMm0 != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = gBcmAddrMm0; cmds[cnt].Data = slpMm; cmds[cnt].WaitForCmpl = 0U; cnt++;
        }
        if (gSleepTcsZeroBcm >= 1U && gBcmAddrCnoc != 0U &&
            gBcmAddrCnoc != gBcmAddrMc0 && gBcmAddrCnoc != gBcmAddrSh0 && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = gBcmAddrCnoc; cmds[cnt].Data = NP05J_BCM_VOTE_COMMIT_BIT; cmds[cnt].WaitForCmpl = 0U; cnt++;
        }
        if (gSleepTcsZeroBcm >= 2U && gBcmAddrAcv != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = gBcmAddrAcv; cmds[cnt].Data = NP05J_BCM_VOTE_COMMIT_BIT; cmds[cnt].WaitForCmpl = 0U; cnt++;
        }
        if (gSleepTcsZeroBcm >= 3U && xoAddr != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = xoAddr; cmds[cnt].Data = 0U; cmds[cnt].WaitForCmpl = 0U; cnt++;
        }
        /* Child-before-parent sleep order: mmcx -> cx -> mxc -> mx */
        if (wantMode == 2L && mmcxAddr != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = mmcxAddr; cmds[cnt].Data = 0U; cmds[cnt].WaitForCmpl = 0U; cnt++;
        }
        if (gSleepTcsZeroBcm >= 3U && cxAddr != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = cxAddr; cmds[cnt].Data = 0U; cmds[cnt].WaitForCmpl = 0U; cnt++;
        }
        if (wantMode == 2L && mxcAddr != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = mxcAddr; cmds[cnt].Data = 0U; cmds[cnt].WaitForCmpl = 0U; cnt++;
        }
        if (wantMode == 2L && mxAddr != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = mxAddr; cmds[cnt].Data = 0U; cmds[cnt].WaitForCmpl = 0U; cnt++;
        }
        gSleepTcsCmdCount = cnt;
        (void)NpRpmhInvalidateState(&gCoreRpmh, NP05J_RPMH_SLEEP);
        (void)NpRpmhSubmitRawBatch(&gCoreRpmh, NP05J_RPMH_SLEEP, cmds, cnt);
    }

    /* Sync RPMh WAKE TCS (TCS5) in strict parent-before-child voltage-first order with WaitForCmpl=1
     * so apps_rsc waits for AOP mx/mxc/cx/mmcx/XO/DDR ramp-up BEFORE releasing Oryon CPUs from SS3! */
    {
        ULONG cnt = 0U;
        uint32_t wkWait = (gSleepTcsZeroBcm >= 2U) ? 1U : 0U;
        RtlZeroMemory(cmds, sizeof(cmds));
        if (wantMode == 2L && mxAddr != 0U && mxNomIdx != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = mxAddr; cmds[cnt].Data = mxNomIdx; cmds[cnt].WaitForCmpl = 1U; cnt++;
        }
        if (wantMode == 2L && mxcAddr != 0U && mxcNomIdx != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = mxcAddr; cmds[cnt].Data = mxcNomIdx; cmds[cnt].WaitForCmpl = 1U; cnt++;
        }
        if (gSleepTcsZeroBcm >= 3U && cxAddr != 0U && cxNomIdx != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = cxAddr; cmds[cnt].Data = cxNomIdx; cmds[cnt].WaitForCmpl = 1U; cnt++;
        }
        if (wantMode == 2L && mmcxAddr != 0U && mmcxNomIdx != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = mmcxAddr; cmds[cnt].Data = mmcxNomIdx; cmds[cnt].WaitForCmpl = 1U; cnt++;
        }
        if (gSleepTcsZeroBcm >= 3U && xoAddr != 0U && xoOnIdx != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = xoAddr; cmds[cnt].Data = xoOnIdx; cmds[cnt].WaitForCmpl = 1U; cnt++;
        }
        if (gSleepTcsZeroBcm >= 2U && gBcmAddrAcv != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = gBcmAddrAcv;
            cmds[cnt].Data = NP05J_BCM_VOTE_COMMIT_BIT | NP05J_BCM_VOTE_VALID_BIT | 0x8U;
            cmds[cnt].WaitForCmpl = 1U;
            cnt++;
        }
        if (cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = gBcmAddrMc0; cmds[cnt].Data = ActiveVoteMc; cmds[cnt].WaitForCmpl = wkWait; cnt++;
        }
        if (gBcmAddrSh0 != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = gBcmAddrSh0; cmds[cnt].Data = ActiveVoteSh; cmds[cnt].WaitForCmpl = wkWait; cnt++;
        }
        if (gEnableDispCcPep != 0U && gBcmAddrMm0 != 0U && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = gBcmAddrMm0; cmds[cnt].Data = ActiveVoteMm; cmds[cnt].WaitForCmpl = wkWait; cnt++;
        }
        if (gSleepTcsZeroBcm >= 1U && gBcmAddrCnoc != 0U &&
            gBcmAddrCnoc != gBcmAddrMc0 && gBcmAddrCnoc != gBcmAddrSh0 && cnt < NP05J_RPMH_MAX_CMDS) {
            cmds[cnt].Addr = gBcmAddrCnoc;
            cmds[cnt].Data = NP05J_BCM_VOTE_COMMIT_BIT | NP05J_BCM_VOTE_VALID_BIT | 1U;
            cmds[cnt].WaitForCmpl = wkWait;
            cnt++;
        }
        (void)NpRpmhInvalidateState(&gCoreRpmh, NP05J_RPMH_WAKE);
        (void)NpRpmhSubmitRawBatch(&gCoreRpmh, NP05J_RPMH_WAKE, cmds, cnt);
    }
}

static
VOID
Np05jApplyDispMdpClkTarget(
    VOID
    )
{
    PUCHAR dcc;
    ULONG gdscr, pllMode, origLValReg, lval, origAlpha, alpha, curCfg, srcSel, curHid, targetHid, newCfg, denom, mhz;
    ULONG reqMhz, effTargetMhz;

    if (gEnableDispCcPep == 0U || gDispCcPage == NULL || !gDispCcWritable) {
        return;
    }

    dcc = (PUCHAR)gDispCcPage;
    gdscr = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_CORE_GDSCR_OFF));
    if ((gdscr & 0x80000000U) == 0U) {
        return;
    }

    pllMode     = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_MODE_OFF));
    origLValReg = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_L_VAL_OFF));
    lval        = origLValReg & 0xFFU;
    origAlpha   = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_ALPHA_VAL_OFF));
    alpha       = origAlpha & 0xFFFFU;
    curCfg      = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CFG_RCGR_OFF));
    srcSel      = (curCfg >> 8U) & 0x7U;
    curHid      = curCfg & 0x1FU;

    /* Snapshot current live MHz (with 16-bit fractional ALPHA) before any change */
    denom = (curHid > 0U) ? (curHid + 1U) : 2U;
    if (srcSel == 1U && lval > 0U) {
        mhz = Np05jComputeDispMdpMhz(lval, alpha, denom);
    } else {
        mhz = 19U;
    }
    InterlockedExchange(&gDispMdpCfgRcgr,   (LONG)curCfg);
    InterlockedExchange(&gDispMdpClkMhz,    (LONG)mhz);
    InterlockedExchange(&gDispPll0LVal,     (LONG)lval);
    InterlockedExchange(&gDispPll0AlphaVal, (LONG)alpha);

    /* Never fight hardware disp_crm if it is enabled; target==0 disables direct RCGR/PLL tuning */
    if (gDispMdpClkTargetMhz == 0U) {
        return;
    }
    if (gDispCrmPage != NULL) {
        ULONG crmEn = READ_REGISTER_ULONG((PULONG)((const UCHAR *)gDispCrmPage + DISP_CRM_COMMON_ENABLE_OFF));
        if ((crmEn & 1U) != 0U) {
            return;
        }
    }

    /* Fail-closed silicon guard: require PLL0 locked + RUN + SRC_SEL=1 + valid L_VAL + PASSIVE_LEVEL */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL ||
        (pllMode & 0x80000005U) != 0x80000005U ||
        srcSel != 1U || lval < 20U || lval > 96U) {
        return;
    }

    reqMhz = (ULONG)InterlockedCompareExchange(&gDispReqMdpClkMhz, 0, 0);
    if (reqMhz == 0U) {
        effTargetMhz = gDispMdpClkTargetMhz;
    } else {
        effTargetMhz = reqMhz;
        if (gDispMdpClkTargetMhz >= 417U && effTargetMhz < 417U) {
            effTargetMhz = 417U; /* Active-F0 floor prevents 120/165 Hz OLED underrun */
        }
        if (effTargetMhz > gDispMdpClkTargetMhz) {
            effTargetMhz = gDispMdpClkTargetMhz;
        }
    }

    /* Branch A: Legacy zero-PLL-slew hidDiv mode (DispMdpClkTargetMhz <= 500 on stock UEFI L=52, A=0) */
    if (effTargetMhz <= 500U && lval == 52U && alpha == 0U && gDispMdpClkTargetMhz <= 500U) {
        if (effTargetMhz >= 450U) {
            targetHid = 3U; /* div 2   -> 499.2 MHz */
        } else if (effTargetMhz >= 380U) {
            targetHid = 4U; /* div 2.5 -> 399.4 MHz */
        } else {
            targetHid = 5U; /* div 3   -> 332.8 MHz */
        }
        newCfg = (curCfg & ~0x1FU) | (targetHid & 0x1FU);
        if (newCfg == curCfg) {
            return;
        }
        if (targetHid < curHid && gCoreCmdDb.Valid && gCoreRpmh.Initialized) {
            uint32_t arcAddr = 0U, arcIdx = 0U;
            uint16_t resolvedVlvl = 0U;
            if (NpCmdDbResolveArcCorner(&gCoreCmdDb, "mmcx.lvl", 256U, &arcAddr, &arcIdx, &resolvedVlvl) == NP_OK &&
                arcAddr != 0U) {
                NP05J_RPMH_CMD cmd;
                gVrmAddrMmcx    = arcAddr;
                cmd.Addr        = arcAddr;
                cmd.Data        = arcIdx;
                cmd.WaitForCmpl = 1U;
                (void)NpRpmhSubmitRawBatch(&gCoreRpmh, NP05J_RPMH_ACTIVE, &cmd, 1U);
                InterlockedExchange(&gDispMmcxVlvl, (LONG)resolvedVlvl);
            }
        }
        WRITE_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CFG_RCGR_OFF), newCfg);
        __asm__ __volatile__("dsb sy" ::: "memory");
        {
            ULONG cmdVal = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CMD_RCGR_OFF));
            WRITE_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CMD_RCGR_OFF), cmdVal | 1U);
            __asm__ __volatile__("dsb sy" ::: "memory");
            for (ULONG waitUs = 0U; waitUs < 500U; waitUs++) {
                if ((READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CMD_RCGR_OFF)) & 1U) == 0U) {
                    break;
                }
                KeStallExecutionProcessor(1U);
            }
        }
        curCfg = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CFG_RCGR_OFF));
        curHid = curCfg & 0x1FU;
        denom  = (curHid > 0U) ? (curHid + 1U) : 2U;
        mhz    = Np05jComputeDispMdpMhz(lval, alpha, denom);
        InterlockedExchange(&gDispMdpCfgRcgr,   (LONG)curCfg);
        InterlockedExchange(&gDispMdpClkMhz,    (LONG)mhz);
        InterlockedIncrement(&gDispMdpClkSwitchCnt);
        Np05jScheduleUar1Telemetry();
        return;
    }

    /* Branch B: SM8750 dispcc-sun.c (L895-939) glitch-free TAYCAN_ELU PLL0 slew at hidDiv = 5 (div 3.0) */
    {
        ULONG wantL, wantA;
        USHORT needVlvl;
        if (effTargetMhz >= 550U) {
            wantL = 0x59U; wantA = 0xD800U; needVlvl = 320U; /* 575.0 MHz @ NOM_L1 (320) */
        } else if (effTargetMhz >= 480U) {
            wantL = 0x53U; wantA = 0x2000U; needVlvl = 256U; /* 532.0 MHz @ NOM (256) */
        } else if (effTargetMhz >= 380U) {
            wantL = 0x41U; wantA = 0x2800U; needVlvl = 256U; /* 417.0 MHz @ NOM (256) */
        } else {
            wantL = 0x34U; wantA = 0xA800U; needVlvl = 256U; /* 337.0 MHz @ NOM (256) */
        }

        ULONG curMmcx = (ULONG)InterlockedCompareExchange(&gDispMmcxVlvl, 0, 0);
        ULONG curMx   = (ULONG)InterlockedCompareExchange(&gDispMxVlvl,   0, 0);
        BOOLEAN freqMatches = (lval == wantL && alpha == wantA && curHid == 5U);

        if (freqMatches && curMmcx != 0U && curMx != 0U &&
            curMmcx == (ULONG)needVlvl && curMx == (ULONG)needVlvl) {
            return;
        }

        /* Resolve mmcx.lvl AND mx.lvl via cmd_db ARC for target corner */
        uint32_t mmcxAddr = 0U, mmcxIdx = 0U, mxAddr = 0U, mxIdx = 0U;
        uint16_t mmcxRes = 0U, mxRes = 0U;
        BOOLEAN mmcxOk = FALSE, mxOk = FALSE;
        if (gCoreCmdDb.Valid && gCoreRpmh.Initialized) {
            if (NpCmdDbResolveArcCorner(&gCoreCmdDb, "mmcx.lvl", needVlvl, &mmcxAddr, &mmcxIdx, &mmcxRes) == NP_OK && mmcxAddr != 0U) {
                mmcxOk = TRUE;
                gVrmAddrMmcx = mmcxAddr;
            }
            if (NpCmdDbResolveArcCorner(&gCoreCmdDb, "mx.lvl", needVlvl, &mxAddr, &mxIdx, &mxRes) == NP_OK && mxAddr != 0U) {
                mxOk = TRUE;
            }
        }
        /* Fail-closed: if NOM_L1 (320) cannot be confirmed on BOTH mmcx and mx, clamp to 532 MHz @ NOM (256) */
        if (needVlvl > 256U && (!mmcxOk || !mxOk)) {
            wantL = 0x53U; wantA = 0x2000U; needVlvl = 256U;
            mmcxOk = FALSE; mxOk = FALSE;
            if (gCoreCmdDb.Valid && gCoreRpmh.Initialized) {
                if (NpCmdDbResolveArcCorner(&gCoreCmdDb, "mmcx.lvl", needVlvl, &mmcxAddr, &mmcxIdx, &mmcxRes) == NP_OK && mmcxAddr != 0U) {
                    mmcxOk = TRUE;
                    gVrmAddrMmcx = mmcxAddr;
                }
                if (NpCmdDbResolveArcCorner(&gCoreCmdDb, "mx.lvl", needVlvl, &mxAddr, &mxIdx, &mxRes) == NP_OK && mxAddr != 0U) {
                    mxOk = TRUE;
                }
            }
            freqMatches = (lval == wantL && alpha == wantA && curHid == 5U);
            if (freqMatches && curMmcx != 0U && curMx != 0U &&
                curMmcx == (ULONG)needVlvl && curMx == (ULONG)needVlvl) {
                return;
            }
        }

        BOOLEAN raiseOrInitVoltage = (curMmcx < (ULONG)needVlvl || curMx < (ULONG)needVlvl);
        BOOLEAN lowerVoltageAfter  = (!raiseOrInitVoltage && (curMmcx > (ULONG)needVlvl || curMx > (ULONG)needVlvl));

        /* Step B1: Voltage-first sequencing ONLY when raising or initializing mmcx.lvl / mx.lvl */
        if (raiseOrInitVoltage && (mmcxOk || mxOk)) {
            NP05J_RPMH_CMD vCmds[2];
            ULONG vCnt = 0U;
            int vRc;
            if (mmcxOk) { vCmds[vCnt].Addr = mmcxAddr; vCmds[vCnt].Data = mmcxIdx; vCmds[vCnt].WaitForCmpl = 1U; vCnt++; }
            if (mxOk)   { vCmds[vCnt].Addr = mxAddr;   vCmds[vCnt].Data = mxIdx;   vCmds[vCnt].WaitForCmpl = 1U; vCnt++; }
            vRc = NpRpmhSubmitRawBatch(&gCoreRpmh, NP05J_RPMH_ACTIVE, vCmds, vCnt);
            if (vRc == NP_OK) {
                if (mmcxOk) InterlockedExchange(&gDispMmcxVlvl, (LONG)mmcxRes);
                if (mxOk)   InterlockedExchange(&gDispMxVlvl,   (LONG)mxRes);
            } else if (needVlvl > 256U) {
                /* Fail-closed: never slew PLL0 above NOM (532 MHz) if NOM_L1 (320) RPMh vote failed */
                return;
            }
        }

        /* Already at target PLL0 L/ALPHA and hidDiv=5; only initial/down voltage vote was needed */
        if (freqMatches) {
            if (lowerVoltageAfter && (mmcxOk || mxOk)) {
                NP05J_RPMH_CMD vCmds[2];
                ULONG vCnt = 0U;
                int vRc;
                if (mmcxOk) { vCmds[vCnt].Addr = mmcxAddr; vCmds[vCnt].Data = mmcxIdx; vCmds[vCnt].WaitForCmpl = 1U; vCnt++; }
                if (mxOk)   { vCmds[vCnt].Addr = mxAddr;   vCmds[vCnt].Data = mxIdx;   vCmds[vCnt].WaitForCmpl = 1U; vCnt++; }
                vRc = NpRpmhSubmitRawBatch(&gCoreRpmh, NP05J_RPMH_ACTIVE, vCmds, vCnt);
                if (vRc == NP_OK) {
                    if (mmcxOk) InterlockedExchange(&gDispMmcxVlvl, (LONG)mmcxRes);
                    if (mxOk)   InterlockedExchange(&gDispMxVlvl,   (LONG)mxRes);
                }
            }
            return;
        }

        /* Step B2: Zero-overshoot divider-first (set hidDiv=5 / div 3.0 BEFORE raising PLL0) */
        if (curHid != 5U) {
            ULONG div5Cfg = (curCfg & ~0x1FU) | 5U;
            WRITE_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CFG_RCGR_OFF), div5Cfg);
            __asm__ __volatile__("dsb sy" ::: "memory");
            ULONG cmdVal = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CMD_RCGR_OFF));
            WRITE_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CMD_RCGR_OFF), cmdVal | 1U);
            __asm__ __volatile__("dsb sy" ::: "memory");
            for (ULONG waitUs = 0U; waitUs < 500U; waitUs++) {
                if ((READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CMD_RCGR_OFF)) & 1U) == 0U) {
                    break;
                }
                KeStallExecutionProcessor(1U);
            }
            curCfg = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CFG_RCGR_OFF));
            curHid = curCfg & 0x1FU;
        }

        /* Step B3: Glitch-free TAYCAN_ELU PLL0 dynamic latch (clk-alpha-pll.c L2038-2076) */
        ULONG newLValReg = (origLValReg & ~0xFFU) | (wantL & 0xFFU); /* preserve cal_l=0x44 in bits [31:16] */
        WRITE_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_L_VAL_OFF), newLValReg);
        WRITE_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_ALPHA_VAL_OFF), wantA & 0xFFFFU);
        __asm__ __volatile__("dsb sy" ::: "memory");

        ULONG modeIn = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_MODE_OFF));
        WRITE_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_MODE_OFF), modeIn | DISP_CC_PLL0_LATCH_INPUT_BIT);
        __asm__ __volatile__("dsb sy" ::: "memory");
        KeStallExecutionProcessor(2U);

        ULONG ackMode = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_MODE_OFF));
        WRITE_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_MODE_OFF), ackMode & ~DISP_CC_PLL0_LATCH_INPUT_BIT);
        __asm__ __volatile__("dsb sy" ::: "memory");

        if ((ackMode & DISP_CC_PLL0_ACK_LATCH_BIT) != 0U) {
            BOOLEAN pllLocked = FALSE;
            for (ULONG waitUs = 0U; waitUs < 500U; waitUs++) {
                if ((READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_MODE_OFF)) & 0x80000000U) != 0U) {
                    pllLocked = TRUE;
                    break;
                }
                KeStallExecutionProcessor(1U);
            }
            KeStallExecutionProcessor(100U);
            InterlockedIncrement(&gDispPllSlewOkCnt);
            InterlockedIncrement(&gDispMdpClkSwitchCnt);
            /* Step B4: Voltage-down ONLY AFTER PLL0 has slewed down, locked, and settled 100 us */
            if (lowerVoltageAfter && pllLocked && (mmcxOk || mxOk)) {
                NP05J_RPMH_CMD vCmds[2];
                ULONG vCnt = 0U;
                int vRc;
                if (mmcxOk) { vCmds[vCnt].Addr = mmcxAddr; vCmds[vCnt].Data = mmcxIdx; vCmds[vCnt].WaitForCmpl = 1U; vCnt++; }
                if (mxOk)   { vCmds[vCnt].Addr = mxAddr;   vCmds[vCnt].Data = mxIdx;   vCmds[vCnt].WaitForCmpl = 1U; vCnt++; }
                vRc = NpRpmhSubmitRawBatch(&gCoreRpmh, NP05J_RPMH_ACTIVE, vCmds, vCnt);
                if (vRc == NP_OK) {
                    if (mmcxOk) InterlockedExchange(&gDispMmcxVlvl, (LONG)mmcxRes);
                    if (mxOk)   InterlockedExchange(&gDispMxVlvl,   (LONG)mxRes);
                }
            }
        } else {
            /* Fail-closed fallback: restore original PLL0 L/ALPHA and return stock L=52 back to hidDiv=3 (499.2 MHz) */
            WRITE_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_L_VAL_OFF), origLValReg);
            WRITE_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_ALPHA_VAL_OFF), origAlpha);
            __asm__ __volatile__("dsb sy" ::: "memory");
            InterlockedIncrement(&gDispPllLatchFailCnt);
            if ((origLValReg & 0xFFU) == 52U) {
                ULONG div3Cfg = (curCfg & ~0x1FU) | 3U;
                WRITE_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CFG_RCGR_OFF), div3Cfg);
                __asm__ __volatile__("dsb sy" ::: "memory");
                ULONG cmdVal = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CMD_RCGR_OFF));
                WRITE_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CMD_RCGR_OFF), cmdVal | 1U);
                __asm__ __volatile__("dsb sy" ::: "memory");
                for (ULONG waitUs = 0U; waitUs < 500U; waitUs++) {
                    if ((READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CMD_RCGR_OFF)) & 1U) == 0U) {
                        break;
                    }
                    KeStallExecutionProcessor(1U);
                }
            }
        }

        curCfg = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_MDP_CFG_RCGR_OFF));
        curHid = curCfg & 0x1FU;
        lval   = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_L_VAL_OFF)) & 0xFFU;
        alpha  = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_PLL0_ALPHA_VAL_OFF)) & 0xFFFFU;
        denom  = (curHid > 0U) ? (curHid + 1U) : 2U;
        mhz    = Np05jComputeDispMdpMhz(lval, alpha, denom);
        InterlockedExchange(&gDispMdpCfgRcgr,   (LONG)curCfg);
        InterlockedExchange(&gDispMdpClkMhz,    (LONG)mhz);
        InterlockedExchange(&gDispPll0LVal,     (LONG)lval);
        InterlockedExchange(&gDispPll0AlphaVal, (LONG)alpha);
        Np05jScheduleUar1Telemetry();
    }
}

static
VOID
Np05jDispCrmVotePerfOl(
    _In_ ULONG PerfOl,
    _In_ USHORT MinMmcxVlvl
    )
{
    PUCHAR crm;
    ULONG crmEn;
    ULONG clampedOl = (PerfOl <= 6U) ? PerfOl : 6U;
    USHORT safeVlvl = (MinMmcxVlvl >= 256U) ? MinMmcxVlvl : 256U; /* NEVER drop shared OLED mmcx.lvl below NOM (256)! */

    if (gEnableDispMdpClkScaling == 0U || gDispCrmPage == NULL || !gDispCrmWritable) {
        return;
    }
    crm = (PUCHAR)gDispCrmPage;
    crmEn = READ_REGISTER_ULONG((PULONG)(crm + DISP_CRM_COMMON_ENABLE_OFF));
    if ((crmEn & 1U) == 0U) {
        return;
    }

    /* Voltage-first sequencing via SM8750 cmd_db ARC "mmcx.lvl" (never lower mmcx below NOM 256) */
    if (gCoreCmdDb.Valid && gCoreRpmh.Initialized) {
        uint32_t arcAddr = 0U, arcIdx = 0U;
        uint16_t resolvedVlvl = 0U;
        if (NpCmdDbResolveArcCorner(&gCoreCmdDb, "mmcx.lvl", safeVlvl, &arcAddr, &arcIdx, &resolvedVlvl) == NP_OK &&
            arcAddr != 0U) {
            NP05J_RPMH_CMD cmd;
            gVrmAddrMmcx = arcAddr;
            cmd.Addr        = arcAddr;
            cmd.Data        = arcIdx;
            cmd.WaitForCmpl = 1U;
            (void)NpRpmhSubmitRawBatch(&gCoreRpmh, NP05J_RPMH_ACTIVE, &cmd, 1U);
        }
    }

    if ((LONG)clampedOl != InterlockedCompareExchange(&gDispCrmLastPerfOl, 0, 0)) {
        WRITE_REGISTER_ULONG((PULONG)(crm + DISP_CRM_DRV0_VCD1_ST0_OFF), clampedOl & 0x7U);
        WRITE_REGISTER_ULONG((PULONG)(crm + DISP_CRM_DRV0_VCD1_ST2_OFF), clampedOl & 0x7U);
        InterlockedExchange(&gDispCrmLastPerfOl, (LONG)clampedOl);
        InterlockedIncrement(&gDispCrmVoteCount);
    }
}

static
VOID
Np05jDispHandleComp0PerfState(
    _In_ ULONG     SetIndex,
    _In_ ULONGLONG StateValue
    )
{
    KIRQL oldIrql;
    BOOLEAN triggerDdr = FALSE;
    ULONG val32 = (ULONG)(StateValue & 0xFFFFFFFFULL);

    InterlockedIncrement(&gDispComp0PerfCalls);
    KeAcquireSpinLock(&gDispComp0Lock, &oldIrql);
    Np05jDispInitComp0SetDefaultsLocked();
    gDispComp0LastSetIdx = SetIndex;
    gDispComp0LastVal    = (ULONGLONG)val32;
    if (SetIndex < 8U) {
        gDispComp0SetLastVal[SetIndex] = (ULONGLONG)val32;
        gDispComp0SetCalls[SetIndex]++;
    } else if (SetIndex == 8U) {
        gDispComp0Set8LastVal = (ULONGLONG)val32;
        gDispComp0Set8Calls++;
    }

    /* Strictly dispatch by PMCL Comp #0 set kind:
     *   Set[3] INTERNAL1_CORE_CLOCK_CONTROL -> gDispReqMdpClkMhz ONLY (never MM0 BW!)
     *   Set[4] INTERNAL1_EBI_BANDWIDTH      -> gDispReqEbiAbMb -> MM0 BW
     *   Set[5] INTERNAL1_EBI_INSTANT_BW     -> gDispReqEbiIbMb -> MM0 BW
     *   Set[6] INTERNAL_BRIGHTNESS_POWER    -> telemetry only (never MM0 BW or disp_crm!) */
    if (gEnableDispCcPep != 0U && SetIndex < NP05J_DISP_MAX_SETS) {
        const NP05J_DISP_PSTATE_SET_INFO *info = &gDispComp0Sets[SetIndex];
        if (info->Kind == NP05J_DP0_KIND_CORE_CLK) {
            ULONGLONG hz = 0ULL;
            if (info->HasDiscreteVals && val32 < info->DiscreteCount) {
                hz = info->DiscreteVals[val32];
            } else if (val32 >= 1000000U) {
                hz = (ULONGLONG)val32;
            }
            ULONG reqMhz = (ULONG)((hz + 500000ULL) / 1000000ULL);
            InterlockedIncrement(&gDispCoreClkCalls);
            if ((LONG)reqMhz != InterlockedExchange(&gDispReqMdpClkMhz, (LONG)reqMhz)) {
                triggerDdr = TRUE;
            }
        } else if (info->Kind == NP05J_DP0_KIND_EBI_BW || info->Kind == NP05J_DP0_KIND_EBI_IB) {
            ULONGLONG bytesPerSec = 0ULL;
            if (info->HasDiscreteVals && val32 < info->DiscreteCount) {
                bytesPerSec = info->DiscreteVals[val32];
            } else if (val32 >= 1000000U) {
                bytesPerSec = (ULONGLONG)val32;
            }
            ULONG mb = (ULONG)(bytesPerSec / 1000000ULL);
            if (info->Kind == NP05J_DP0_KIND_EBI_BW) {
                InterlockedExchange(&gDispReqEbiAbMb, (LONG)mb);
            } else {
                InterlockedExchange(&gDispReqEbiIbMb, (LONG)mb);
            }
            ULONG ab = (ULONG)InterlockedCompareExchange(&gDispReqEbiAbMb, 0, 0);
            ULONG ib = (ULONG)InterlockedCompareExchange(&gDispReqEbiIbMb, 0, 0);
            ULONG reqMb = (ab >= ib) ? ab : ib;
            if (reqMb > NP05J_DISP_MM0_CAP_MBPS) {
                reqMb = NP05J_DISP_MM0_CAP_MBPS;
            }
            if ((LONG)reqMb != InterlockedExchange(&gDispReqBwMbPerSec, (LONG)reqMb)) {
                triggerDdr = TRUE;
            }
        } else if (info->Kind == NP05J_DP0_KIND_BRIGHTNESS) {
            InterlockedExchange(&gDispBrightnessState, (LONG)val32);
            InterlockedIncrement(&gDispBrightnessCalls);
        }
    }
    KeReleaseSpinLock(&gDispComp0Lock, oldIrql);

    if (triggerDdr && (gEnableDynamicDdrRpmh != 0U || gEnableDispCcPep != 0U)) {
        Np05jTriggerDdrRescanImmediate();
    }
}

static
VOID
Np05jDdrRpmhWorkItemCallback(
    _In_ WDFWORKITEM WorkItem
    )
{
    UNREFERENCED_PARAMETER(WorkItem);

    for (;;) {
        if (InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) != 0) {
            InterlockedExchange(&gDdrWorkQueued, 0);
            break;
        }
        InterlockedExchange(&gDdrRescanNeeded, 0);

        if (InterlockedCompareExchange(&gDispComp0FState, 0, 0) == 0) {
            Np05jApplyDispMdpClkTarget();
        }
        if (gEnableDynamicDdrRpmh != 0U && gRpmhDrv2Base != NULL && gBcmAddrMc0 != 0U) {
            /* SM8750P profile-aware Gold (Dom0) + Prime (Dom1) DDR & LLCC curves derived from
             * ZTE SM8750 vendor_boot_1.dts:13589-13640 (memlat gold/prime + gold-compute).
             * Whenever both Prime cores (CPU6..7, mask 0xC0) are parked, treat mhz1 = 0 so the
             * parked Prime domain never inflates MC0/SH0. */
            ULONG mhz0 = 0U, mhz1 = 0U;
            LONG l0 = InterlockedCompareExchange(&gDom[0].LastWrittenLevel, 0, 0);
            LONG l1 = InterlockedCompareExchange(&gDom[1].LastWrittenLevel, 0, 0);
            ULONG parkedMask = (ULONG)InterlockedCompareExchange(&gPpmParkedMask, 0, 0);
            ULONG activeUnparked = 0U;
            for (ULONG c = 0U; c < 8U; c++) {
                if (((parkedMask >> c) & 1U) == 0U) {
                    activeUnparked++;
                }
            }
            InterlockedExchange(&gLastActiveUnparked, (LONG)activeUnparked);
            if (l0 >= 0 && l0 < 64) mhz0 = gDom[0].LevelToMhz[l0];
            if ((parkedMask & 0xC0U) != 0xC0U && l1 >= 0 && l1 < 64) {
                mhz1 = gDom[1].LevelToMhz[l1];
            }

            BOOLEAN gpuBusy = (gGpuComp1FState == 0U);
            BOOLEAN standbyNow = (InterlockedCompareExchange(&gModernStandbyActive, 0, 0) != 0);
            BOOLEAN dispActive = (InterlockedCompareExchange(&gDispComp0FState, 0, 0) == 0);
            ULONG targetDdrMhz  = 547U;
            ULONG targetShubMhz = 350U;
            ULONG effMm0Mb      = 0U;
            ULONG prof = (ULONG)InterlockedCompareExchange(&gPerfProfile, 0, 0);
            if (gStandbyDdrFloorEnable != 0U && standbyNow) {
                /* Lowest verified SM8750 vendor_boot_1.dts DDR/LLCC bin in Modern Standby; MM0=0 */
                targetDdrMhz = 547U; targetShubMhz = 350U; effMm0Mb = 0U;
            } else {
                ULONG ddr0, sh0, ddr1, sh1;
                if (prof == 0U) {
                    /* Eco (Battery Saver): conservative ZTE memlat ladder (clamped <= 2736/3187 MHz below) */
                    if      (mhz0 <= 1132U) ddr0 =  547U;
                    else if (mhz0 <= 1708U) ddr0 = 1353U;
                    else if (mhz0 <= 2284U) ddr0 = 1555U;
                    else if (mhz0 <= 2918U) ddr0 = 2092U;
                    else if (mhz0 <= 3340U) ddr0 = 3187U;
                    else                    ddr0 = 3686U;

                    if      (mhz0 <= 1516U) sh0  =  350U;
                    else if (mhz0 <= 2284U) sh0  =  533U;
                    else if (mhz0 <= 3129U) sh0  =  806U;
                    else                    sh0  =  933U;

                    if      (mhz1 <= 1497U) ddr1 =  547U;
                    else if (mhz1 <= 2035U) ddr1 = 1353U;
                    else if (mhz1 <= 2572U) ddr1 = 2092U;
                    else if (mhz1 <= 3110U) ddr1 = 3187U;
                    else                    ddr1 = 3686U;

                    if      (mhz1 <= 1497U) sh1  =  350U;
                    else if (mhz1 <= 2304U) sh1  =  533U;
                    else if (mhz1 <= 2900U) sh1  =  806U;
                    else                    sh1  =  933U;
                } else if (prof == 1U) {
                    /* Balanced (v6.20, #473 fix): stays ultra-cool at idle (547/350 MHz when quiet),
                     * while letting Balanced DC memory/multi-core/GPU bursts (Dom0 1555-1785 / Dom1 >= 1700
                     * / activeUnparked >= 4) scale cleanly to full LPDDR5X-9522 (4761/1211 MHz)! */
                    if (activeUnparked <= 2U && mhz0 <= 1132U && mhz1 <= 1228U && !gpuBusy) {
                        ddr0 = 547U;  sh0 = 350U;
                        ddr1 = 547U;  sh1 = 350U;
                    } else {
                        if      (mhz0 <= 1132U) ddr0 =  547U;
                        else if (mhz0 <= 1324U) ddr0 = 1353U;
                        else if (mhz0 <= 1555U) ddr0 = 2092U;
                        else if (mhz0 <= 1785U) ddr0 = 3686U;
                        else if (mhz0 <= 2284U) ddr0 = 4224U;
                        else                    ddr0 = 4761U;

                        if      (mhz0 <= 1132U) sh0  =  350U;
                        else if (mhz0 <= 1324U) sh0  =  533U;
                        else if (mhz0 <= 1555U) sh0  =  806U;
                        else if (mhz0 <= 1785U) sh0  =  933U;
                        else if (mhz0 <= 2284U) sh0  = 1066U;
                        else                    sh0  = 1211U;

                        if      (mhz1 <= 1228U) ddr1 =  547U; /* Parked (0) or idle Prime OPP */
                        else if (mhz1 <= 1497U) ddr1 = 2092U;
                        else if (mhz1 <= 1766U) ddr1 = 3686U;
                        else if (mhz1 <= 2035U) ddr1 = 4224U;
                        else                    ddr1 = 4761U;

                        if      (mhz1 <= 1228U) sh1  =  350U;
                        else if (mhz1 <= 1497U) sh1  =  806U;
                        else if (mhz1 <= 1766U) sh1  =  933U;
                        else if (mhz1 <= 2035U) sh1  = 1066U;
                        else                    sh1  = 1211U;

                        /* Multi-core memory-bound burst boost (e.g. 8T STREAM at EPP=45/65 Dom0=1555-1785) */
                        if (activeUnparked >= 4U && (mhz0 >= 1555U || mhz1 >= 1497U)) {
                            if (ddr0 < 4761U) ddr0 = 4761U;
                            if (sh0  < 1211U) sh0  = 1211U;
                        } else if (gpuBusy && mhz0 >= 1324U) {
                            if (ddr0 < 3187U) ddr0 = 3187U;
                            if (sh0  <  933U) sh0  =  933U;
                        }
                    }
                } else {
                    /* Rise / Diablo (prof >= 2): aggressive ZTE memlat Gold/Prime tables */
                    if      (mhz0 <=  750U) ddr0 =  547U;
                    else if (mhz0 <= 1132U) ddr0 = 1353U;
                    else if (mhz0 <= 1516U) ddr0 = 2092U;
                    else if (mhz0 <= 1785U) ddr0 = 3686U;
                    else if (mhz0 <= 2284U) ddr0 = 4224U;
                    else                    ddr0 = 4761U;

                    if      (mhz0 <= 1132U) sh0  =  350U;
                    else if (mhz0 <= 1516U) sh0  =  806U;
                    else if (mhz0 <= 1785U) sh0  =  933U;
                    else if (mhz0 <= 2284U) sh0  = 1066U;
                    else                    sh0  = 1211U;

                    if      (mhz1 <= 1020U) ddr1 =  547U;
                    else if (mhz1 <= 1500U) ddr1 = 2092U;
                    else if (mhz1 <= 1766U) ddr1 = 3686U;
                    else if (mhz1 <= 2304U) ddr1 = 4224U;
                    else                    ddr1 = 4761U;

                    if      (mhz1 <= 1230U) sh1  =  350U;
                    else if (mhz1 <= 1766U) sh1  =  933U;
                    else if (mhz1 <= 2304U) sh1  = 1066U;
                    else                    sh1  = 1211U;
                }

                targetDdrMhz  = (ddr1 > ddr0) ? ddr1 : ddr0;
                targetShubMhz = (sh1  > sh0)  ? sh1  : sh0;

                /* GPU-3 Phase 2: arbitrate Iris VPU35 Comp #2 AXI/LLC BW demand into MC0/SH0 */
                if (gEnableVideoCcPep != 0U) {
                    ULONG vidDdr  = (ULONG)InterlockedCompareExchange(&gVideoReqDdrMhz,  0, 0);
                    ULONG vidShub = (ULONG)InterlockedCompareExchange(&gVideoReqShubMhz, 0, 0);
                    if (vidDdr  > NP05J_VIDEO_MAX_DDR_MHZ)  vidDdr  = NP05J_VIDEO_MAX_DDR_MHZ;
                    if (vidShub > NP05J_VIDEO_MAX_SHUB_MHZ) vidShub = NP05J_VIDEO_MAX_SHUB_MHZ;
                    if (vidDdr  > targetDdrMhz)  targetDdrMhz  = vidDdr;
                    if (vidShub > targetShubMhz) targetShubMhz = vidShub;
                }

                /* v6.20 MDSS Comp #0 -> MM0 MNOC + safe F0 underrun floor (>= 1500 MB/s in F0, 0 in F1) */
                if (gEnableDispCcPep != 0U && dispActive) {
                    ULONG reqDispMb = (ULONG)InterlockedCompareExchange(&gDispReqBwMbPerSec, 0, 0);
                    if (reqDispMb > NP05J_DISP_MM0_CAP_MBPS) {
                        reqDispMb = NP05J_DISP_MM0_CAP_MBPS;
                    }
                    effMm0Mb = (reqDispMb > NP05J_DISP_MM0_F0_FLOOR_MBPS)
                             ? reqDispMb
                             : NP05J_DISP_MM0_F0_FLOOR_MBPS;
                    /* Arbitrate real Display BW demand above floor into MC0/SH0 */
                    if (reqDispMb > NP05J_DISP_MM0_F0_FLOOR_MBPS) {
                        ULONG dispDdr = Np05jVideoQuantizeDdrMhz((ULONGLONG)reqDispMb * 1000000ULL);
                        if (dispDdr > targetDdrMhz) {
                            targetDdrMhz = dispDdr;
                        }
                    }
                } else {
                    effMm0Mb = 0U;
                }

                /* Apply per-profile AC/DC MC0/SH0 floors & ceilings (including Eco 2736/806M DC, 3187/806M AC) */
                {
                    uint32_t clampedDdr = targetDdrMhz, clampedShub = targetShubMhz;
                    Np05jClampDdrShubMhz(
                        targetDdrMhz,
                        targetShubMhz,
                        (uint32_t)InterlockedCompareExchange(&gProfMc0MinMhz, 0, 0),
                        (uint32_t)InterlockedCompareExchange(&gProfMc0MaxMhz, 0, 0),
                        (uint32_t)InterlockedCompareExchange(&gProfSh0MinMhz, 0, 0),
                        (uint32_t)InterlockedCompareExchange(&gProfSh0MaxMhz, 0, 0),
                        0U,
                        &clampedDdr,
                        &clampedShub);
                    targetDdrMhz  = clampedDdr;
                    targetShubMhz = clampedShub;
                }
            }

            ULONG voteMc = 0U, flagsMc = 0U;
            ULONG voteSh = 0U, flagsSh = 0U;
            ULONG voteMm = 0U, flagsMm = 0U;
            Np05jEncodeBcmVote((ULONGLONG)targetDdrMhz  * 1000000ULL * 16ULL, 0ULL,
                               gBcmUnitMc0, gBcmWidthMc0, 16U, 4U, TRUE, &voteMc, &flagsMc);
            Np05jEncodeBcmVote((ULONGLONG)targetShubMhz * 1000000ULL * 16ULL, 0ULL,
                               gBcmUnitSh0, gBcmWidthSh0, 16U, 2U, TRUE, &voteSh, &flagsSh);
            if (gEnableDispCcPep != 0U && gBcmAddrMm0 != 0U) {
                ULONGLONG mmBw = (ULONGLONG)effMm0Mb * 1000000ULL;
                Np05jEncodeBcmVote(mmBw, mmBw,
                                   gBcmUnitMm0, gBcmWidthMm0, gBcmWidthMm0, 1U, TRUE, &voteMm, &flagsMm);
            }
            UNREFERENCED_PARAMETER(flagsMc);
            UNREFERENCED_PARAMETER(flagsSh);
            UNREFERENCED_PARAMETER(flagsMm);

            if ((LONG)targetDdrMhz != InterlockedCompareExchange(&gLastDdrMhz, 0, 0) ||
                (LONG)targetShubMhz != InterlockedCompareExchange(&gLastShubMhz, 0, 0) ||
                (LONG)effMm0Mb != InterlockedCompareExchange(&gDispEffMm0MbPerSec, 0, 0)) {
                InterlockedExchange(&gLastDdrMhz, (LONG)targetDdrMhz);
                InterlockedExchange(&gLastShubMhz, (LONG)targetShubMhz);
                InterlockedExchange(&gDispEffMm0MbPerSec, (LONG)effMm0Mb);
                InterlockedExchange(&gLastMc0Vote, (LONG)voteMc);
                InterlockedExchange(&gLastSh0Vote, (LONG)voteSh);
                InterlockedExchange(&gLastMm0Vote, (LONG)voteMm);
                Np05jPublishPldPepLimits();

                InterlockedExchange64(&gLastDdrTime100ns, (LONGLONG)KeQueryInterruptTime());
                Np05jSendRpmhAmcTriple(
                    gBcmAddrMc0, voteMc,
                    gBcmAddrSh0, voteSh,
                    (gEnableDispCcPep != 0U) ? gBcmAddrMm0 : 0U, voteMm);
                Np05jProgramRpmhSleepWakeBcm(voteMc, voteSh, voteMm);
            } else if (gSleepTcsZeroBcm >= 4U) {
                LONG wantMode = (InterlockedCompareExchange(&gModernStandbyActive, 0, 0) != 0 &&
                                 InterlockedCompareExchange(&gDispComp0FState, 0, 0) != 0) ? 2L : 1L;
                if (InterlockedCompareExchange(&gDdrSleepTcsProgrammed, 0, 0) != wantMode) {
                    Np05jProgramRpmhSleepWakeBcm(voteMc, voteSh, voteMm);
                }
            }
        }

        if (InterlockedCompareExchange(&gDdrRescanNeeded, 0, 0) == 0) {
            InterlockedExchange(&gDdrWorkQueued, 0);
            if (InterlockedCompareExchange(&gDdrRescanNeeded, 0, 0) != 0 &&
                InterlockedCompareExchange(&gDdrWorkQueued, 1, 0) == 0) {
                continue;
            }
            break;
        }
    }
}

/* =========================================================================
 * PEP_ACCEPT_DEVICE_NOTIFICATION:
 * Accepts \_SB.CLU0.CPU0..5 / \_SB.CLU1.CPU6..7 (or legacy \_SB.CPU0..7) for EL1-safe
 * WFI/PSCI-C4 + SCMI PPM, and \_SB.UAR1 (BT RCG 0x0011E77C baud clock control).
 * ========================================================================= */
static
BOOLEAN
Np05jPepAcceptDeviceNotification(
    _In_ ULONG Notification,
    _Inout_ PVOID Data
    )
{
    ULONG cpuIdx = 0;

    if (Data == NULL) {
        return FALSE;
    }

    switch (Notification) {
    case PEP_DPM_PREPARE_DEVICE: {
        PPEP_PREPARE_DEVICE prep = (PPEP_PREPARE_DEVICE)Data;
        prep->DeviceAccepted = Np05jParseCpuIndex(prep->DeviceId, &cpuIdx) ||
                               Np05jIsUar1DeviceId(prep->DeviceId) ||
                               Np05jIsPerfStubDeviceId(prep->DeviceId);
        return TRUE;
    }
    case PEP_DPM_ABANDON_DEVICE: {
        PPEP_ABANDON_DEVICE abandon = (PPEP_ABANDON_DEVICE)Data;
        abandon->DeviceAccepted = Np05jParseCpuIndex(abandon->DeviceId, &cpuIdx) ||
                                  Np05jIsUar1DeviceId(abandon->DeviceId) ||
                                  Np05jIsPerfStubDeviceId(abandon->DeviceId);
        return TRUE;
    }
    case PEP_DPM_REGISTER_DEVICE: {
        PPEP_REGISTER_DEVICE_V2 reg = (PPEP_REGISTER_DEVICE_V2)Data;
        if (Np05jParseCpuIndex(reg->DeviceId, &cpuIdx)) {
            gCpus[cpuIdx].CpuIndex     = cpuIdx;
            gCpus[cpuIdx].Domain       = (cpuIdx < 6U) ? 0U : 1U;
            gCpus[cpuIdx].KernelHandle = reg->KernelHandle;
            gCpus[cpuIdx].Registered   = TRUE;
            InterlockedOr(&gCpuAcceptedMask, (LONG)(1U << cpuIdx));
            reg->DeviceHandle          = (PEPHANDLE)&gCpus[cpuIdx];
            reg->DeviceAccepted        = PepDeviceAccepted;
        } else if (Np05jIsUar1DeviceId(reg->DeviceId)) {
            reg->DeviceHandle          = (PEPHANDLE)&gUar1HandleTag;
            reg->DeviceAccepted        = PepDeviceAccepted;
            InterlockedIncrement(&gUar1RegCount);
            Np05jScheduleUar1Telemetry();
        } else if (Np05jIsPerfStubDeviceId(reg->DeviceId)) {
            BOOLEAN isGpu0 = Np05jIsGpu0DeviceId(reg->DeviceId);
            BOOLEAN isSpi  = Np05jIsSpiDeviceId(reg->DeviceId);
            BOOLEAN isEva0 = Np05jIsEva0DeviceId(reg->DeviceId);
            BOOLEAN isSmmu = Np05jIsSmmuDeviceId(reg->DeviceId);
            PNP05J_PEP_PERF_DEV slot = NULL;
            for (ULONG i = 0; i < NP05J_MAX_PERF_STUB_DEVS; i++) {
                if (InterlockedCompareExchange(&gPerfStubDevs[i].InUse, 1, 0) == 0) {
                    RtlZeroMemory(gPerfStubDevs[i].CurrentState, sizeof(gPerfStubDevs[i].CurrentState));
                    RtlZeroMemory(gPerfStubDevs[i].AeobCompFState, sizeof(gPerfStubDevs[i].AeobCompFState));
                    RtlZeroMemory(gPerfStubDevs[i].AeobDevicePath, sizeof(gPerfStubDevs[i].AeobDevicePath));
                    gPerfStubDevs[i].IsGpu0 = isGpu0;
                    gPerfStubDevs[i].IsSpi  = isSpi;
                    gPerfStubDevs[i].IsEva0 = isEva0;
                    gPerfStubDevs[i].IsSmmu = isSmmu;
                    gPerfStubDevs[i].AeobCompCount = 0U;
                    slot = &gPerfStubDevs[i];
                    break;
                }
            }
            if (slot != NULL) {
                if (isGpu0) {
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
                    gGpu0Registered = 1U;
                    gGpuComp1FState = 0U;
                    gGpuCxVoteGpu0  = TRUE;
                    KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
                    if (gEnableVideoCcPep != 0U) {
                        KeAcquireSpinLock(&gVideoPowerLock, &oldIrql);
                        Np05jVideoLogEventLocked(1U, 0U, (reg->Register != NULL) ? reg->Register->ComponentCount : 0U);
                        Np05jVideoPowerUpLocked();
                        KeReleaseSpinLock(&gVideoPowerLock, oldIrql);
                    }
                    /* Windows PoFx registers all GPU0 components already in F0 without sending an
                     * initial F1->F0 idle-state notify. Power up DP0 (Comp #8 EX1_POWER_STATES)
                     * here alongside Video so cold-boot KMD DP_Host_Open/HAL_DP_Init on 0x0AF5420C
                     * never hits an unclocked DISP_CC dptx0_aux_clk bus fault! */
                    if (gEnableDp0CcPep != 0U) {
                        KeAcquireSpinLock(&gDpStatsLock, &oldIrql);
                        Np05jDp0PowerUpLocked();
                        KeReleaseSpinLock(&gDpStatsLock, oldIrql);
                    }
                } else if (isEva0) {
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gEvaPowerLock, &oldIrql);
                    gEva0Registered = 1U;
                    if (gEnableEvaCcPep != 0U) {
                        Np05jEvaPowerUpLocked();
                    }
                    KeReleaseSpinLock(&gEvaPowerLock, oldIrql);
                } else if (isSmmu) {
                    CHAR smmuPath[NP05J_DPM_PATH_CAP];
                    const NP05J_AEOB_DEVICE *aeobDev;
                    ULONG regComps = (reg->Register != NULL) ? reg->Register->ComponentCount : 0U;

                    Np05jAeobEnsureDefaultLoaded();
                    Np05jUnicodeToAscii64(reg->DeviceId, smmuPath);
                    aeobDev = NpAeobFindDevice(&gCoreAeobGraph, smmuPath);
                    if (aeobDev == NULL) {
                        if (Np05jUnicodeContainsAsciiI(reg->DeviceId, "MMU0")) {
                            aeobDev = NpAeobFindDevice(&gCoreAeobGraph, "\\_SB.MMU0");
                        } else if (Np05jUnicodeContainsAsciiI(reg->DeviceId, "MMU1")) {
                            aeobDev = NpAeobFindDevice(&gCoreAeobGraph, "\\_SB.MMU1");
                        } else {
                            aeobDev = NpAeobFindDevice(&gCoreAeobGraph, "\\_SB.SMMU");
                        }
                    }
                    if (aeobDev != NULL) {
                        ULONG cnt = (regComps > 0U && regComps < aeobDev->ComponentCount)
                            ? regComps
                            : aeobDev->ComponentCount;
                        if (cnt > NP05J_AEOB_MAX_COMPONENTS) {
                            cnt = NP05J_AEOB_MAX_COMPONENTS;
                        }
                        NpPepCopyStr(slot->AeobDevicePath, sizeof(slot->AeobDevicePath), aeobDev->DevicePath);
                        slot->AeobCompCount = cnt;
                        InterlockedIncrement(&gAeobDpmRegCount);
                        /* Windows PoFx registers components already in F0 Active: acquire initial F0 votes */
                        for (ULONG c = 0U; c < cnt; c++) {
                            slot->AeobCompFState[c] = 0U;
                            Np05jAeobExecuteFState(slot->AeobDevicePath, c, 0U);
                        }
                    }
                }
                reg->DeviceHandle   = (PEPHANDLE)slot;
                reg->DeviceAccepted = PepDeviceAccepted;
            } else {
                reg->DeviceHandle   = NULL;
                reg->DeviceAccepted = PepDeviceNotAccepted;
            }
        } else {
            reg->DeviceHandle          = NULL;
            reg->DeviceAccepted        = PepDeviceNotAccepted;
        }
        if (reg->DeviceAccepted == PepDeviceAccepted && reg->DeviceHandle != NULL) {
            CHAR pathBuf[NP05J_DPM_PATH_CAP];
            KIRQL dpmIrql;
            Np05jUnicodeToAscii64(reg->DeviceId, pathBuf);
            KeAcquireSpinLock(&gDpmCoreLock, &dpmIrql);
            if (gNativeCoreReady) {
                (void)NpDpmRegisterDevice(
                    &gCoreDpm,
                    (uint64_t)(ULONG_PTR)reg->DeviceHandle,
                    pathBuf,
                    (reg->Register != NULL) ? reg->Register->ComponentCount : 0U);
            }
            KeReleaseSpinLock(&gDpmCoreLock, dpmIrql);
        }
        return TRUE;
    }
    case PEP_DPM_UNREGISTER_DEVICE: {
        PPEP_UNREGISTER_DEVICE unreg = (PPEP_UNREGISTER_DEVICE)Data;
        ULONG_PTR p = (ULONG_PTR)unreg->DeviceHandle;
        ULONG_PTR cpuBase = (ULONG_PTR)&gCpus[0];
        PNP05J_PEP_PERF_DEV dev = Np05jHandleToPerfDev(unreg->DeviceHandle);
        if (unreg->DeviceHandle != NULL) {
            KIRQL dpmIrql;
            KeAcquireSpinLock(&gDpmCoreLock, &dpmIrql);
            if (gNativeCoreReady) {
                (void)NpDpmUnregisterDevice(&gCoreDpm, (uint64_t)(ULONG_PTR)unreg->DeviceHandle);
            }
            KeReleaseSpinLock(&gDpmCoreLock, dpmIrql);
        }
        if (p >= cpuBase && p < cpuBase + sizeof(gCpus) &&
            (p - cpuBase) % sizeof(gCpus[0]) == 0U) {
            PNP05J_PEP_CPU cpu = (PNP05J_PEP_CPU)unreg->DeviceHandle;
            cpu->Registered = FALSE;
#ifdef NP05J_COORD_S0IX
            InterlockedAnd(&gCpuAcceptedMask, ~(LONG)(1U << cpu->CpuIndex));
            cpu->KernelHandle = NULL;
            InterlockedIncrement(&gCoordEpoch);
#else
            InterlockedAnd(&gCpuAcceptedMask, ~(LONG)(1U << cpu->CpuIndex));
            cpu->KernelHandle = NULL;
            InterlockedIncrement(&gStdCoordEpoch);
#endif
        } else if (dev != NULL) {
            if (dev->IsGpu0) {
                KIRQL oldIrql;
                KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
                gGpu0Registered = 0U;
                KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
                dev->IsGpu0 = FALSE;
            }
            if (dev->IsEva0) {
                KIRQL oldIrql;
                KeAcquireSpinLock(&gEvaPowerLock, &oldIrql);
                gEva0Registered = 0U;
                KeReleaseSpinLock(&gEvaPowerLock, oldIrql);
                dev->IsEva0 = FALSE;
            }
            if (dev->IsSmmu) {
                for (ULONG c = 0U; c < dev->AeobCompCount && c < NP05J_AEOB_MAX_COMPONENTS; c++) {
                    if (dev->AeobCompFState[c] == 0U && dev->AeobDevicePath[0] != '\0') {
                        dev->AeobCompFState[c] = 1U;
                        Np05jAeobExecuteFState(dev->AeobDevicePath, c, 1U);
                    }
                }
                dev->IsSmmu = FALSE;
                dev->AeobCompCount = 0U;
                dev->AeobDevicePath[0] = '\0';
            }
            dev->IsSpi = FALSE;
            InterlockedExchange(&dev->InUse, 0);
        }
        return TRUE;
    }
    case PEP_DPM_DEVICE_STARTED:
    case PEP_DPM_SYSTEM_LATENCY_UPDATE:
    case PEP_DPM_POWER_CONTROL_COMPLETE:
    case PEP_DPM_REGISTER_DEBUGGER:
        return TRUE;
    case PEP_DPM_RESET_SOC_SUBSYSTEM_ACCOUNTING: {
        PPEP_RESET_SOC_SUBSYSTEM_ACCOUNTING rst = (PPEP_RESET_SOC_SUBSYSTEM_ACCOUNTING)Data;
        UNREFERENCED_PARAMETER(rst);
        {
            KIRQL dpmIrql;
            KeAcquireSpinLock(&gDpmCoreLock, &dpmIrql);
            if (gNativeCoreReady) {
                (void)NpDpmResetSocSubsystemAccounting(&gCoreDpm, Np05jPepNowUs());
            }
            KeReleaseSpinLock(&gDpmCoreLock, dpmIrql);
        }
        return TRUE;
    }
    case PEP_DPM_DEVICE_POWER_STATE: {
        PPEP_DEVICE_POWER_STATE ps = (PPEP_DEVICE_POWER_STATE)Data;
        PNP05J_PEP_PERF_DEV dev = Np05jHandleToPerfDev(ps->DeviceHandle);
        if (ps->DeviceHandle != NULL && !ps->Complete) {
            KIRQL dpmIrql;
            KeAcquireSpinLock(&gDpmCoreLock, &dpmIrql);
            if (gNativeCoreReady) {
                (void)NpDpmSetDeviceDState(
                    &gCoreDpm,
                    (uint64_t)(ULONG_PTR)ps->DeviceHandle,
                    (uint32_t)ps->PowerState,
                    Np05jPepNowUs());
            }
            KeReleaseSpinLock(&gDpmCoreLock, dpmIrql);
        }
        if (dev != NULL && dev->IsGpu0 && !ps->Complete) {
            if (ps->PowerState >= PowerDeviceD3) {
                if (gEnableVideoCcPep != 0U) {
                    BOOLEAN triggerDdr = FALSE;
                    KIRQL vIrql;
                    KeAcquireSpinLock(&gVideoPowerLock, &vIrql);
                    gVideoSawD3 = TRUE;
                    triggerDdr = Np05jVideoClearBwVotesLocked();
                    Np05jVideoLogEventLocked(0x0BU, (ULONG)ps->PowerState, gVideoPoweredOn ? 1U : 0U);
                    KeReleaseSpinLock(&gVideoPowerLock, vIrql);
                    if (triggerDdr && gEnableDynamicDdrRpmh != 0U) {
                        Np05jTriggerDdrRescanImmediate();
                    }
                }
                if (gEnableDp0CcPep != 0U) {
                    KIRQL dIrql;
                    KeAcquireSpinLock(&gDpStatsLock, &dIrql);
                    gDpSawD3 = TRUE;
                    KeReleaseSpinLock(&gDpStatsLock, dIrql);
                }
            } else if (ps->PowerState == PowerDeviceD0) {
                BOOLEAN notifyUp = FALSE;
                BOOLEAN notifyVideoUp = FALSE;
                BOOLEAN hwCxOff = FALSE;
                BOOLEAN hwClkOff = FALSE;
                KIRQL oldIrql;
                KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
                gGpuCxVoteGpu0 = TRUE;
                Np05jGpuQueryHwStateLocked(&hwCxOff, &hwClkOff);
                if (gGpuSlumberPepMode >= 2U && gGpuCcWritable && (gGpuCxCollapsed || hwCxOff)) {
                    if (!gGpuCxCollapsed && hwCxOff) {
                        gGpuD0HwRestoreCount++;
                    }
                    Np05jGpuCxGdscEnableLocked();
                    gGpuComp1Set2 = 1U;
                    notifyUp = TRUE;
                }
                if (gGpuSlumberPepMode >= 1U && gGpuCcWritable && (gGpuClksGated || hwClkOff)) {
                    if (!gGpuClksGated && hwClkOff) {
                        gGpuD0HwRestoreCount++;
                    }
                    Np05jGpuUngate6ClocksLocked();
                }
                gGpuComp1FState = 0U;
                KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
                if (notifyUp) {
                    Np05jNotifyFootswitch("\\_SB.GPU0", "gpu_cc_cx_gdsc/enable", 3U);
                }
                /* Modern Standby (506 -> 507) D0 resume: verify & restore Iris VPU35 MVS0C/MVS0/WRAPPER + presets */
                if (gEnableVideoCcPep != 0U && gGccVideoPage != NULL && gVideoCcPage != NULL) {
                    KIRQL vIrql;
                    KeAcquireSpinLock(&gVideoPowerLock, &vIrql);
                    ULONG d3Flag = gVideoSawD3 ? 1U : 0U;
                    gVideoSawD3 = FALSE;
                    if (d3Flag != 0U) {
                        /* Force fresh RPMh mmcx.lvl >= NOM vote across Modern Standby wake */
                        gVideoMmcxVotes = 0U;
                    }
                    if (Np05jVideoEnsureAhbLocked()) {
                        const UCHAR *vcc = (const UCHAR *)gVideoCcPage;
                        ULONG pllMode  = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_PLL0_MODE_OFF));
                        ULONG mvs0cG   = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0C_GDSCR_OFF));
                        ULONG mvs0G    = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_GDSCR_OFF));
                        ULONG mvs0Cbcr = READ_REGISTER_ULONG((PULONG)(vcc + VIDEO_CC_MVS0_CBCR_OFF));
                        ULONG wrpStat  = 0x2U;
                        if ((mvs0cG & QCOM_GDSC_PWR_ON_BIT) != 0U && gIrisWrapperPage != NULL) {
                            wrpStat = READ_REGISTER_ULONG((PULONG)((const UCHAR *)gIrisWrapperPage + IRIS_WRAPPER_CORE_PWR_STAT_OFF));
                        }
                        BOOLEAN needVideoReinit = (d3Flag != 0U) ||
                                                  !gVideoPoweredOn ||
                                                  ((pllMode & 0x80000001U) != 0x80000001U) ||
                                                  ((mvs0cG & QCOM_GDSC_PWR_ON_BIT) == 0U) ||
                                                  ((mvs0G & QCOM_GDSC_PWR_ON_BIT) == 0U) ||
                                                  ((mvs0Cbcr & QCOM_CBCR_CLK_OFF_BIT) != 0U) ||
                                                  ((wrpStat & 0x2U) == 0U);
                        if (needVideoReinit && !gVideoPasShutdownActive) {
                            ULONG reasonBits = (d3Flag) |
                                               (((pllMode & 0x80000001U) != 0x80000001U) ? 2U : 0U) |
                                               (((mvs0cG & QCOM_GDSC_PWR_ON_BIT) == 0U) ? 4U : 0U) |
                                               (((mvs0G & QCOM_GDSC_PWR_ON_BIT) == 0U) ? 8U : 0U) |
                                               (((wrpStat & 0x2U) == 0U) ? 16U : 0U);
                            Np05jVideoLogEventLocked(0x0CU, reasonBits, gVideoPoweredOn ? 1U : 0U);
                            Np05jVideoPowerUpLocked();
                            notifyVideoUp = TRUE;
                        }
                    }
                    KeReleaseSpinLock(&gVideoPowerLock, vIrql);
                    if (notifyVideoUp) {
                        Np05jNotifyFootswitch("\\_SB.GPU0", "video_cc_mvs0c_gdsc/enable", 3U);
                    }
                }
                /* Modern Standby (506 -> 507) D0 resume: verify & restore DP0 (Comp #8) clocks/GDSC */
                if (gEnableDp0CcPep != 0U && gDispCcPage != NULL && gDispCcWritable) {
                    KIRQL dIrql;
                    KeAcquireSpinLock(&gDpStatsLock, &dIrql);
                    BOOLEAN dpSawD3 = gDpSawD3;
                    gDpSawD3 = FALSE;
                    const UCHAR *dcc = (const UCHAR *)gDispCcPage;
                    ULONG coreGdsc = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_CORE_GDSCR_OFF));
                    ULONG ahbCbcr  = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_MDSS_AHB_CBCR_OFF));
                    if (ahbCbcr != 0xFFFFFFFFU &&
                        (coreGdsc & QCOM_GDSC_PWR_ON_BIT) != 0U &&
                        (ahbCbcr & 0x80000000U) == 0U) {
                        ULONG auxCbcr  = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_AUX_CBCR_OFF));
                        ULONG linkCbcr = READ_REGISTER_ULONG((PULONG)(dcc + DISP_CC_DPTX0_LINK_CBCR_OFF));
                        BOOLEAN hwAuxOff  = ((auxCbcr & 0x80000000U) != 0U || (auxCbcr & 1U) == 0U);
                        BOOLEAN hwLinkOff = ((linkCbcr & 0x80000000U) != 0U || (linkCbcr & 1U) == 0U);
                        if (dpSawD3 || !gDpComp8Active || hwAuxOff || hwLinkOff) {
                            if (dpSawD3 || hwAuxOff || hwLinkOff) {
                                /* Force safe BI_TCXO RCG re-park before re-enabling CBCRs after D3/clock loss */
                                gDpComp8Active = FALSE;
                            }
                            Np05jDp0PowerUpLocked();
                        }
                    }
                    KeReleaseSpinLock(&gDpStatsLock, dIrql);
                }
            }
        } else if (dev != NULL && dev->IsEva0 && !ps->Complete && gEnableEvaCcPep != 0U) {
            if (ps->PowerState >= PowerDeviceD3) {
                KIRQL eIrql;
                KeAcquireSpinLock(&gEvaPowerLock, &eIrql);
                gEvaSawD3 = TRUE;
                Np05jEvaPowerDownLocked();
                KeReleaseSpinLock(&gEvaPowerLock, eIrql);
            } else if (ps->PowerState == PowerDeviceD0 && gGccEvaPage != NULL && gEvaCcPage != NULL) {
                BOOLEAN notifyEvaUp = FALSE;
                KIRQL eIrql;
                KeAcquireSpinLock(&gEvaPowerLock, &eIrql);
                const UCHAR *ecc = (const UCHAR *)gEvaCcPage;
                ULONG pllMode  = READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_PLL0_MODE_OFF));
                ULONG mvs0cG   = READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0C_GDSCR_OFF));
                ULONG mvs0G    = READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0_GDSCR_OFF));
                ULONG mvs0Cbcr = READ_REGISTER_ULONG((PULONG)(ecc + EVA_CC_MVS0_CBCR_OFF));
                ULONG wrpStat  = 0x2U;
                if ((mvs0cG & QCOM_GDSC_PWR_ON_BIT) != 0U && gEvaWrapperPage != NULL) {
                    wrpStat = READ_REGISTER_ULONG((PULONG)((const UCHAR *)gEvaWrapperPage + EVA_WRAPPER_CORE_PWR_STAT_OFF));
                }
                BOOLEAN needEvaReinit = gEvaSawD3 ||
                                        !gEvaPoweredOn ||
                                        ((pllMode & 0x80000001U) != 0x80000001U) ||
                                        ((mvs0cG & QCOM_GDSC_PWR_ON_BIT) == 0U) ||
                                        ((mvs0G & QCOM_GDSC_PWR_ON_BIT) == 0U) ||
                                        ((mvs0Cbcr & QCOM_CBCR_CLK_OFF_BIT) != 0U) ||
                                        ((wrpStat & 0x2U) == 0U);
                gEvaSawD3 = FALSE;
                if (needEvaReinit) {
                    Np05jEvaPowerUpLocked();
                    notifyEvaUp = TRUE;
                }
                KeReleaseSpinLock(&gEvaPowerLock, eIrql);
                if (notifyEvaUp) {
                    Np05jNotifyFootswitch("\\_SB.EVA0", "eva_cc_mvs0c_gdsc/enable", 3U);
                }
            }
        }
        return TRUE;
    }
    case PEP_DPM_NOTIFY_COMPONENT_IDLE_STATE: {
        PPEP_NOTIFY_COMPONENT_IDLE_STATE idle = (PPEP_NOTIFY_COMPONENT_IDLE_STATE)Data;
        PNP05J_PEP_PERF_DEV dev = Np05jHandleToPerfDev(idle->DeviceHandle);
        if (idle->DeviceHandle != NULL &&
            ((!idle->DriverNotified && idle->IdleState == 0U) ||
             (idle->DriverNotified && idle->IdleState > 0U))) {
            KIRQL dpmIrql;
            KeAcquireSpinLock(&gDpmCoreLock, &dpmIrql);
            if (gNativeCoreReady) {
                (void)NpDpmSetComponentFState(
                    &gCoreDpm,
                    (uint64_t)(ULONG_PTR)idle->DeviceHandle,
                    idle->Component,
                    idle->IdleState,
                    Np05jPepNowUs());
            }
            KeReleaseSpinLock(&gDpmCoreLock, dpmIrql);
        }
        /* v6.20/v6.25: Track \_SB.GPU0 Comp #0 (G0MC Primary DSI/MDSS Core) F-state & MM0 MNOC arbitration */
        if (dev != NULL && dev->IsGpu0 && idle->Component == 0U) {
            if (!idle->DriverNotified && idle->IdleState == 0U) {
                InterlockedExchange(&gDispComp0FState, 0);
                InterlockedIncrement(&gDispComp0IdleCalls);
                InterlockedIncrement(&gDispComp0F1ToF0Count);
                Np05jScheduleUar1Telemetry();
                if (gEnableDispCcPep != 0U && gEnableDynamicDdrRpmh != 0U) {
                    Np05jTriggerDdrRescanImmediate();
                }
            } else if (idle->DriverNotified && idle->IdleState > 0U) {
                InterlockedExchange(&gDispComp0FState, (LONG)idle->IdleState);
                InterlockedIncrement(&gDispComp0IdleCalls);
                InterlockedIncrement(&gDispComp0F0ToF1Count);
                Np05jScheduleUar1Telemetry();
                if (gEnableDispCcPep != 0U && gEnableDynamicDdrRpmh != 0U) {
                    Np05jTriggerDdrRescanImmediate();
                }
            }
        }
        /* Binary-verified qcpep8480.sys @ 0x1401037a0..0x1401037f4:
         * Act strictly on \_SB.GPU0 Comp #1 (GRAPHICS_POWER_STATES) for the 2 active transitions:
         *   1. (!DriverNotified && IdleState == 0): F1 -> F0 power-up BEFORE KMD SlumberExit + GmuFw reload
         *   2. (DriverNotified  && IdleState >  0): F0 -> F1 power-down AFTER KMD A8xGmuSlumberEnter */
        if (dev != NULL && dev->IsGpu0 && idle->Component == 1U) {
            if (!idle->DriverNotified && idle->IdleState == 0U) {
                BOOLEAN notifyUp = FALSE;
                BOOLEAN hwCxOff = FALSE;
                BOOLEAN hwClkOff = FALSE;
                KIRQL oldIrql;
                KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
                gGpuF1ToF0Count++;
                gGpuCxVoteGpu0 = TRUE;
                Np05jGpuQueryHwStateLocked(&hwCxOff, &hwClkOff);
                if (gGpuSlumberPepMode >= 2U && gGpuCcWritable && (gGpuCxCollapsed || hwCxOff)) {
                    Np05jGpuCxGdscEnableLocked();
                    gGpuComp1Set2 = 1U;
                    notifyUp = TRUE;
                }
                if (gGpuSlumberPepMode >= 1U && gGpuCcWritable && (gGpuClksGated || hwClkOff)) {
                    Np05jGpuUngate6ClocksLocked();
                }
                gGpuComp1FState = 0U;
                KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
                if (notifyUp) {
                    Np05jNotifyFootswitch("\\_SB.GPU0", "gpu_cc_cx_gdsc/enable", 3U);
                }
            } else if (idle->DriverNotified && idle->IdleState > 0U) {
                BOOLEAN notifyDn = FALSE;
                KIRQL oldIrql;
                KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
                gGpuF0ToF1Count++;
                gGpuComp1FState = idle->IdleState;
                gGpuCxVoteGpu0 = FALSE;
                /* Guard against AHB Fence Drop Mode (0x133 DPC_WATCHDOG_VIOLATION):
                 * NEVER gate GPU_CC clocks or collapse CX while GX_GDSCR PWR_ON==1 or during S5!
                 * Refcount-coordinated with AeoB MMU1/SMMU: collapse CX ONLY when gGpuCxVoteSmmuCount == 0! */
                if (gGpuSlumberPepMode >= 1U && gGpuCcWritable &&
                    InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) == 0 &&
                    Np05jGpuWaitGxCollapsedLocked()) {
                    if (!gGpuClksGated) {
                        Np05jGpuGate6ClocksLocked();
                    }
                    if (gGpuSlumberPepMode >= 2U && !gGpuCxCollapsed) {
                        if (gGpuCxVoteSmmuCount == 0U) {
                            Np05jGpuCxGdscDisableLocked();
                            gGpuComp1Set2 = 2U;
                            notifyDn = TRUE;
                        } else {
                            gAeobCxGdscDeferCount++;
                        }
                    }
                }
                KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
                if (notifyDn) {
                    Np05jNotifyFootswitch("\\_SB.GPU0", "gpu_cc_cx_gdsc/enable", 2U);
                }
            }
        }
        /* AeobParser v2 ('AeoB' TLV) SMMU (\_SB.SMMU / \_SB.MMU0 / \_SB.MMU1) F-State transitions */
        if (dev != NULL && dev->IsSmmu &&
            dev->AeobDevicePath[0] != '\0' &&
            idle->Component < NP05J_AEOB_MAX_COMPONENTS) {
            if (!idle->DriverNotified && idle->IdleState == 0U) {
                if (dev->AeobCompFState[idle->Component] != 0U) {
                    dev->AeobCompFState[idle->Component] = 0U;
                    Np05jAeobExecuteFState(dev->AeobDevicePath, idle->Component, 0U);
                }
            } else if (idle->DriverNotified && idle->IdleState > 0U) {
                if (dev->AeobCompFState[idle->Component] == 0U) {
                    dev->AeobCompFState[idle->Component] = idle->IdleState;
                    Np05jAeobExecuteFState(dev->AeobDevicePath, idle->Component, idle->IdleState);
                }
            }
        }
        /* SM8750 Iris VPU35 (ma_107.bin Comp #2 VIDEO_POWER_STATES: F0=ALL_ON, F1=CLK_OFF, F2=PWR_OFF) */
        if (dev != NULL && dev->IsGpu0 && idle->Component == 2U) {
            if (!idle->DriverNotified && idle->IdleState == 0U) {
                InterlockedIncrement(&gVpuComp2IdleCalls);
                if (gEnableVideoCcPep != 0U) {
                    BOOLEAN triggerDdr = FALSE;
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gVideoPowerLock, &oldIrql);
                    Np05jVideoLogEventLocked(2U, 0U, (ULONG)idle->IdleState);
                    if (!gVideoPoweredOn) {
                        Np05jVideoPowerUpLocked();
                    } else {
                        gVideoComp2FState = 0U;
                        gVideoPowerOnCount++;
                    }
                    triggerDdr = Np05jVideoRecomputeBwVoteLocked(FALSE);
                    KeReleaseSpinLock(&gVideoPowerLock, oldIrql);
                    if (triggerDdr && gEnableDynamicDdrRpmh != 0U) {
                        Np05jTriggerDdrRescanImmediate();
                    }
                    Np05jNotifyFootswitch("\\_SB.GPU0", "video_cc_mvs0c_gdsc/enable", 3U);
                } else {
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gVideoPowerLock, &oldIrql);
                    gVideoComp2FState = 0U;
                    KeReleaseSpinLock(&gVideoPowerLock, oldIrql);
                }
                Np05jScheduleUar1Telemetry();
            } else if (idle->DriverNotified && idle->IdleState > 0U) {
                InterlockedIncrement(&gVpuComp2IdleCalls);
                if (idle->IdleState == 1U) {
                    InterlockedIncrement(&gVpuComp2F1Count);
                } else {
                    InterlockedIncrement(&gVpuComp2F2Count);
                }
                if (gEnableVideoCcPep != 0U) {
                    /* Do NOT yank mvs0_freerun_mem or mvs0_clk while SM8750 Xtensa owns IFPC
                     * (mvs0_gdsc already has HW_CTRL=1 for hardware auto-collapse; forcing
                     * mvs0_freerun_mem BIT3=1 from APSS crashes Xtensa -> HFI_CTRL_STATUS=0x3).
                     * GPU-3 Phase 2: release Video DDR/LLCC BW votes on F1/F2 (clear completely on F2 PWR_OFF). */
                    BOOLEAN triggerDdr = FALSE;
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gVideoPowerLock, &oldIrql);
                    Np05jVideoLogEventLocked(3U, (ULONG)idle->IdleState, 0U);
                    gVideoComp2FState = (ULONG)idle->IdleState;
                    gVideoPowerOffCount++;
                    if (idle->IdleState >= 2U) {
                        triggerDdr = Np05jVideoClearBwVotesLocked();
                    } else {
                        triggerDdr = Np05jVideoRecomputeBwVoteLocked(TRUE);
                    }
                    KeReleaseSpinLock(&gVideoPowerLock, oldIrql);
                    if (triggerDdr && gEnableDynamicDdrRpmh != 0U) {
                        Np05jTriggerDdrRescanImmediate();
                    }
                } else {
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gVideoPowerLock, &oldIrql);
                    gVideoComp2FState = (ULONG)idle->IdleState;
                    KeReleaseSpinLock(&gVideoPowerLock, oldIrql);
                }
                Np05jScheduleUar1Telemetry();
            }
        }
        /* SM8750 DisplayPort 1.4 Alt-Mode (GPU0 Comp #8 G8MC EX1_POWER_STATES: F0=ALL_ON, F1=PWR_OFF) */
        if (dev != NULL && dev->IsGpu0 && idle->Component == 8U) {
            if (!idle->DriverNotified && idle->IdleState == 0U) {
                KIRQL oldIrql;
                InterlockedIncrement(&gDpComp8IdleCalls);
                KeAcquireSpinLock(&gDpStatsLock, &oldIrql);
                if (gEnableDp0CcPep != 0U) {
                    Np05jDp0PowerUpLocked();
                } else {
                    gDpComp8FState = 0U;
                }
                KeReleaseSpinLock(&gDpStatsLock, oldIrql);
                Np05jScheduleUar1Telemetry();
            } else if (idle->DriverNotified && idle->IdleState > 0U) {
                KIRQL oldIrql;
                InterlockedIncrement(&gDpComp8IdleCalls);
                KeAcquireSpinLock(&gDpStatsLock, &oldIrql);
                gDpComp8FState = (ULONG)idle->IdleState;
                if (gEnableDp0CcPep != 0U &&
                    InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) == 0 && gDpComp8Active) {
                    Np05jDp0PowerDownLocked();
                }
                KeReleaseSpinLock(&gDpStatsLock, oldIrql);
                Np05jScheduleUar1Telemetry();
            }
        }
        /* SM8750 EVA (EVMD.bin Comp #0: F0=ACTIVE, F1=IDLE; MVS0_GDSCR has HW_CTRL=1 for Xtensa IFPC) */
        if (dev != NULL && dev->IsEva0 && idle->Component == 0U && gEnableEvaCcPep != 0U) {
            if (!idle->DriverNotified && idle->IdleState == 0U) {
                KIRQL oldIrql;
                KeAcquireSpinLock(&gEvaPowerLock, &oldIrql);
                if (!gEvaPoweredOn) {
                    Np05jEvaPowerUpLocked();
                } else {
                    gEvaComp0FState = 0U;
                    gEvaPowerOnCount++;
                }
                KeReleaseSpinLock(&gEvaPowerLock, oldIrql);
                Np05jNotifyFootswitch("\\_SB.EVA0", "eva_cc_mvs0c_gdsc/enable", 3U);
            } else if (idle->DriverNotified && idle->IdleState > 0U) {
                KIRQL oldIrql;
                KeAcquireSpinLock(&gEvaPowerLock, &oldIrql);
                gEvaComp0FState = (ULONG)idle->IdleState;
                gEvaPowerOffCount++;
                KeReleaseSpinLock(&gEvaPowerLock, oldIrql);
            }
        }
        idle->Completed = TRUE;
        return TRUE;
    }
    case PEP_DPM_WORK: {
        PPEP_WORK work = (PPEP_WORK)Data;
        work->NeedWork = FALSE;
        return TRUE;
    }
    case PEP_DPM_POWER_CONTROL_REQUEST: {
        PPEP_POWER_CONTROL_REQUEST req = (PPEP_POWER_CONTROL_REQUEST)Data;
        if (req->DeviceHandle == (PEPHANDLE)&gUar1HandleTag &&
            req->PowerControlCode != NULL &&
            RtlCompareMemory(req->PowerControlCode, &GUID_QC_PEP_UART_CLK_CTRL, sizeof(GUID)) == sizeof(GUID)) {
            /* Binary-verified qcuart8480.sys @ 0x1400080ec..0x140008174:
             * InBuffer  (8B)  = { ULONG Op (0), ULONG PState (0..11) }
             * OutBuffer (12B) = { ULONG Status (3=OK), ULONG Reserved (0), ULONG AppliedPState } */
            ULONG reqVal = 4U; /* Default PState 4 = 48 MHz (3 Mbps BT) */
            ULONG appliedIdx = 4U;
            InterlockedIncrement(&gUar1PwrCtrlCount);
            if (req->InBuffer != NULL && req->InBufferSize >= 2U * sizeof(ULONG)) {
                const ULONG *inWords = (const ULONG *)req->InBuffer;
                reqVal = inWords[1];
            } else if (req->InBuffer != NULL && req->InBufferSize >= sizeof(ULONG)) {
                reqVal = *(const ULONG *)req->InBuffer;
            }
            req->Status = Np05jSetUar1RcgClock(reqVal, &appliedIdx);
            if (req->OutBuffer != NULL && req->OutBufferSize >= 3U * sizeof(ULONG)) {
                ULONG *outWords = (ULONG *)req->OutBuffer;
                outWords[0] = 3U;          /* qcuart8480 requires OutBuf[0] == 3 */
                outWords[1] = 0U;          /* qcuart8480 requires OutBuf[1] == 0 */
                outWords[2] = appliedIdx;  /* qcuart8480 requires OutBuf[2] == InBuf[1] */
                req->BytesReturned = 3U * sizeof(ULONG);
            } else {
                req->BytesReturned = 0;
            }
            return TRUE;
        }
        if (req->PowerControlCode != NULL &&
            RtlCompareMemory(req->PowerControlCode, &GUID_QC_PEP_DISP_CLK_SRC, sizeof(GUID)) == sizeof(GUID)) {
            /* Snoop 'MPPR' requests for "disp_cc_mdss_dptx0_*" to ensure CBCRs are enabled, while
             * still returning STATUS_NOT_SUPPORTED so qcdxkm8480 programs its RCG/CDIV mux itself. */
            Np05jDp0SnoopDispClkSrc(req->InBuffer, req->InBufferSize);
            req->BytesReturned = 0;
            req->Status = STATUS_NOT_SUPPORTED;
            return TRUE;
        }
        /* POWER_CHANGE_P_STATE_V2 (qcpep8480 FUN_140120aa8/140124748):
         * Used by qcdxkm8480, qceva8480, qcbcryptcipherkm8480, qcqdss8480.
         * OutBuffer (0x18 B): Version=2, ComponentIndex, Status=0, CompletionState=3 (SyncComplete), RequestContext. */
        if (req->PowerControlCode != NULL &&
            RtlCompareMemory(req->PowerControlCode, &GUID_QC_PEP_PSTATE_V2, sizeof(GUID)) == sizeof(GUID)) {
            InterlockedIncrement(&gPstateV2Count);
            if (req->InBuffer == NULL || req->InBufferSize < sizeof(QC_PEP_PSTATE_V2_IN) ||
                req->OutBuffer == NULL || req->OutBufferSize < sizeof(QC_PEP_PSTATE_V2_OUT)) {
                req->BytesReturned = 0;
                req->Status = STATUS_INVALID_PARAMETER;
                return TRUE;
            }
            const QC_PEP_PSTATE_V2_IN *inV2 = (const QC_PEP_PSTATE_V2_IN *)req->InBuffer;
            QC_PEP_PSTATE_V2_OUT *outV2 = (QC_PEP_PSTATE_V2_OUT *)req->OutBuffer;
            RtlZeroMemory(outV2, sizeof(*outV2));
            if (inV2->Version != 2U) {
                outV2->Version         = 0U;
                outV2->ComponentIndex  = inV2->ComponentIndex;
                outV2->Status          = STATUS_INVALID_PARAMETER;
                outV2->CompletionState = 6U;
                outV2->RequestContext  = inV2->RequestContext;
                req->BytesReturned     = sizeof(*outV2);
                req->Status            = STATUS_INVALID_PARAMETER;
                return TRUE;
            }
            PNP05J_PEP_PERF_DEV dev = Np05jHandleToPerfDev(req->DeviceHandle);
            ULONG pairCount = 1U + (ULONG)((req->InBufferSize - sizeof(QC_PEP_PSTATE_V2_IN)) / sizeof(QC_PEP_PSTATE_V2_PAIR));
            if (pairCount > NP05J_MAX_PERF_STUB_SETS) {
                pairCount = NP05J_MAX_PERF_STUB_SETS;
            }
            for (ULONG i = 0U; i < pairCount; i++) {
                ULONG setIdx = inV2->Pairs[i].SetIndex;
                ULONG stVal  = inV2->Pairs[i].StateValue;
                if (dev != NULL && inV2->ComponentIndex < NP05J_MAX_PERF_STUB_COMPS && setIdx < NP05J_MAX_PERF_STUB_SETS) {
                    dev->CurrentState[inV2->ComponentIndex][setIdx] = (ULONGLONG)stVal;
                }
                if (dev != NULL && dev->IsGpu0 && inV2->ComponentIndex == 0U) {
                    Np05jDispHandleComp0PerfState(setIdx, (ULONGLONG)stVal);
                } else if (dev != NULL && dev->IsGpu0 && inV2->ComponentIndex == 1U && (setIdx == 0U || setIdx == 2U)) {
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
                    if (setIdx == 0U) {
                        gGpuComp1Set0 = stVal;
                        if (stVal == 1U) {
                            Np05jGpuHandleGfxResetLocked();
                        }
                    } else if (setIdx == 2U) {
                        gGpuComp1Set2 = stVal;
                        Np05jGpuHandleCxHsMgmtLocked(stVal);
                    }
                    KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
                } else if (dev != NULL && dev->IsGpu0 && inV2->ComponentIndex == 2U && gEnableVideoCcPep != 0U &&
                           (setIdx == 0U || setIdx == 1U || setIdx == 2U || setIdx == 3U || setIdx == 4U || setIdx == 5U || setIdx < NP05J_VIDEO_BW_MAX_SETS)) {
                    BOOLEAN triggerDdr = FALSE;
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gVideoPowerLock, &oldIrql);
                    if (setIdx == 0U || setIdx == 1U || setIdx == 2U || setIdx == 5U) {
                        Np05jVideoLogEventLocked(4U, setIdx, (stVal > 0xFFFFU) ? (stVal / 1000000U) : stVal);
                    }
                    if (setIdx == 0U) {
                        if (stVal == 1U) {
                            /* Only collapse/reset MVS0C when quiesced via XlatVedPilUnload (IOCTL 0x87F)!
                             * Ripping MVS0C GDSC while qcdxkm8480 DIRQL ISRs are live causes 0x0AAB000C NOCERR! */
                            if (!gVideoPoweredOn || gVideoPasShutdownActive) {
                                Np05jVideoResetLocked();
                            } else {
                                Np05jVideoLogEventLocked(0x0EU, 4U, 0U);
                                if (Np05jVideoEnsureAhbLocked()) {
                                    Np05jVideoApplyPresetsLocked();
                                }
                            }
                        } else if (stVal == 2U) {
                            /* Defer MVS0C GDSC collapse to coordinated IOCTL 0x87F (after DIRQL ISR quiesce).
                             * MVS0 GDSC already uses HW_CTRL=1 IFPC for hardware idle power savings. */
                            gVideoTdrPowerOffPend = TRUE;
                            Np05jVideoLogEventLocked(0x11U, 4U, gVideoPasShutdownActive ? 1U : 0U);
                        }
                    } else if (setIdx == 1U) {
                        if (stVal == 1U) {
                            if (gVideoTdrPowerOffPend) {
                                if (!gVideoPoweredOn || gVideoPasShutdownActive) {
                                    /* Quiesced TDR recovery (setIdx=1: 2 -> 1): force MVS0/MVS0C BCR reset + presets */
                                    Np05jVideoLogEventLocked(0x0DU, 4U, 1U);
                                    Np05jVideoResetLocked();
                                } else {
                                    /* Idle 2 -> 1 without PilUnload: keep MVS0C live, refresh AHB + presets safely */
                                    gVideoTdrPowerOffPend = FALSE;
                                    Np05jVideoLogEventLocked(0x0EU, 4U, 1U);
                                    if (Np05jVideoEnsureAhbLocked()) {
                                        Np05jVideoApplyPresetsLocked();
                                    }
                                }
                            } else if (!gVideoPoweredOn) {
                                Np05jVideoPowerUpLocked();
                            }
                        } else if (stVal == 2U) {
                            gVideoTdrPowerOffPend = TRUE;
                            Np05jVideoLogEventLocked(0x12U, 4U, gVideoPasShutdownActive ? 1U : 0U);
                        }
                    } else if (setIdx == 2U) {
                        Np05jVideoSetRateLocked((ULONGLONG)stVal);
                    } else if (setIdx == 5U) {
                        if (stVal != 0U && !gVideoPoweredOn) {
                            Np05jVideoPowerUpLocked();
                        }
                    } else if (Np05jVideoIsBwSetIndexLocked(setIdx)) {
                        triggerDdr = Np05jVideoHandleBwPerfStateLocked(setIdx, (ULONGLONG)stVal);
                    }
                    KeReleaseSpinLock(&gVideoPowerLock, oldIrql);
                    if (triggerDdr && gEnableDynamicDdrRpmh != 0U) {
                        Np05jTriggerDdrRescanImmediate();
                    }
                } else if (dev != NULL && dev->IsGpu0 && inV2->ComponentIndex == 8U && gEnableDp0CcPep != 0U &&
                           (setIdx == 0U || setIdx == 1U || setIdx == 2U || setIdx == 5U)) {
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gDpStatsLock, &oldIrql);
                    Np05jDp0HandlePerfStateLocked(setIdx, (ULONGLONG)stVal);
                    KeReleaseSpinLock(&gDpStatsLock, oldIrql);
                } else if (dev != NULL && dev->IsEva0 && inV2->ComponentIndex == 0U && gEnableEvaCcPep != 0U &&
                           setIdx <= 2U) {
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gEvaPowerLock, &oldIrql);
                    if (setIdx == 0U) {
                        gEvaLastSet0 = stVal;
                        Np05jEvaSetRateLocked((ULONGLONG)stVal);
                    } else if (setIdx == 1U) {
                        gEvaLastSet1 = stVal;
                        Np05jEvaSetRateLocked((ULONGLONG)stVal);
                    } else {
                        gEvaLastSet2 = stVal;
                    }
                    KeReleaseSpinLock(&gEvaPowerLock, oldIrql);
                }
            }
            outV2->Version         = 2U;
            outV2->ComponentIndex  = inV2->ComponentIndex;
            outV2->Status          = STATUS_SUCCESS;
            outV2->CompletionState = 3U; /* SyncComplete (required by qcbcryptcipherkm8480 / qceva8480) */
            outV2->RequestContext  = inV2->RequestContext;
            req->BytesReturned     = sizeof(*outV2);
            req->Status            = STATUS_SUCCESS;
            return TRUE;
        }
        /* POWER_GUID_XHCI_SUB_DX_STATE (qcpep8480 FUN_140122e70) */
        if (req->PowerControlCode != NULL &&
            RtlCompareMemory(req->PowerControlCode, &GUID_QC_PEP_XHCI_SUB_DX_PC, sizeof(GUID)) == sizeof(GUID)) {
            req->BytesReturned = 0;
            if (req->InBuffer == NULL || req->InBufferSize < sizeof(ULONG)) {
                req->Status = STATUS_INVALID_PARAMETER;
            } else {
                ULONG subDx = *(const ULONG *)req->InBuffer;
                req->Status = (subDx == 1U || subDx == 2U) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
            }
            return TRUE;
        }
        if (req->PowerControlCode != NULL) {
            Np05jRecordUnknownPowerControl(req->PowerControlCode, req->DeviceHandle,
                                           req->InBuffer, req->InBufferSize, req->OutBufferSize);
        }
        if (req->OutBuffer != NULL && req->OutBufferSize > 0) {
            RtlZeroMemory(req->OutBuffer, req->OutBufferSize);
        }
        req->BytesReturned = 0;
        req->Status = STATUS_SUCCESS;
        return TRUE;
    }
    case PEP_DPM_QUERY_COMPONENT_PERF_CAPABILTIES: {
        PPEP_QUERY_COMPONENT_PERF_CAPABILITIES cap = (PPEP_QUERY_COMPONENT_PERF_CAPABILITIES)Data;
        PNP05J_PEP_PERF_DEV dev = Np05jHandleToPerfDev(cap->DeviceHandle);
        cap->SetCount = (dev != NULL && dev->IsSpi && cap->Component == 0U) ? 1U : 0U;
        return TRUE;
    }
    case PEP_DPM_QUERY_COMPONENT_PERF_SET: {
        PPEP_QUERY_COMPONENT_PERF_SET ps = (PPEP_QUERY_COMPONENT_PERF_SET)Data;
        PNP05J_PEP_PERF_DEV dev = Np05jHandleToPerfDev(ps->DeviceHandle);
        if (dev != NULL && dev->IsSpi && ps->Component == 0U && ps->Set == 0U) {
            ps->Flags          = 0ULL;
            ps->Unit           = PepPerfStateUnitFrequency;
            ps->Type           = PepPerfStateTypeDiscrete;
            ps->Discrete.Count = NP05J_SPI_FREQ_COUNT;
            return TRUE;
        }
        return FALSE;
    }
    case PEP_DPM_QUERY_COMPONENT_PERF_SET_NAME: {
        PPEP_QUERY_COMPONENT_PERF_SET_NAME pn = (PPEP_QUERY_COMPONENT_PERF_SET_NAME)Data;
        PNP05J_PEP_PERF_DEV dev = Np05jHandleToPerfDev(pn->DeviceHandle);
        if (dev != NULL && dev->IsSpi && pn->Component == 0U && pn->Set == 0U) {
            static const WCHAR kSpiSetName[] = L"SPI_CLK";
            USHORT reqBytes = (USHORT)sizeof(kSpiSetName);
            if (pn->Name == NULL || pn->NameSize < reqBytes) {
                pn->NameSize = reqBytes;
            } else {
                RtlCopyMemory(pn->Name, kSpiSetName, reqBytes);
                pn->NameSize = reqBytes;
            }
            return TRUE;
        }
        return FALSE;
    }
    case PEP_DPM_QUERY_COMPONENT_PERF_STATES: {
        PPEP_QUERY_COMPONENT_PERF_STATES pss = (PPEP_QUERY_COMPONENT_PERF_STATES)Data;
        PNP05J_PEP_PERF_DEV dev = Np05jHandleToPerfDev(pss->DeviceHandle);
        if (dev != NULL && dev->IsSpi && pss->Component == 0U && pss->Set == 0U && pss->States != NULL) {
            for (ULONG i = 0U; i < NP05J_SPI_FREQ_COUNT; i++) {
                pss->States[i].Value   = gSpiFreqTableHz[i];
                pss->States[i].Context = NULL;
            }
            return TRUE;
        }
        return FALSE;
    }
    case PEP_DPM_REGISTER_COMPONENT_PERF_STATES: {
        /* Accept driver-provided PO_FX_COMPONENT_PERF_INFO (SUBSYS_PSTATE_SET, ADCM_PSTATE_SET,
         * ASCD/AUCD) and capture GPU0 Comp #2 Video AXI/LLC BW perf sets for GPU-3 Phase 2! */
        PPEP_REGISTER_COMPONENT_PERF_STATES regPs = (PPEP_REGISTER_COMPONENT_PERF_STATES)Data;
        PNP05J_PEP_PERF_DEV dev = Np05jHandleToPerfDev(regPs->DeviceHandle);
        if (dev != NULL && dev->IsGpu0 && regPs->Component == 0U && regPs->PerfStateInfo != NULL) {
            PPEP_COMPONENT_PERF_INFO pinfo = regPs->PerfStateInfo;
            ULONG setCnt = pinfo->SetCount;
            if (setCnt > NP05J_DISP_MAX_SETS) {
                setCnt = NP05J_DISP_MAX_SETS;
            }
            KIRQL oldIrql;
            KeAcquireSpinLock(&gDispComp0Lock, &oldIrql);
            Np05jDispInitComp0SetDefaultsLocked();
            for (ULONG s = 0U; s < setCnt; s++) {
                const PEP_COMPONENT_PERF_SET *ps = &pinfo->PerfStateSets[s];
                ULONG kind = NP05J_DP0_KIND_NONE;
                if (Np05jUnicodeContainsAsciiI(&ps->Name, "CORE_CLOCK_CONTROL")) {
                    kind = NP05J_DP0_KIND_CORE_CLK;
                } else if (Np05jUnicodeContainsAsciiI(&ps->Name, "EBI_INSTANT_BANDWIDTH")) {
                    kind = NP05J_DP0_KIND_EBI_IB;
                } else if (Np05jUnicodeContainsAsciiI(&ps->Name, "EBI_BANDWIDTH")) {
                    kind = NP05J_DP0_KIND_EBI_BW;
                } else if (Np05jUnicodeContainsAsciiI(&ps->Name, "BRIGHTNESS_POWER")) {
                    kind = NP05J_DP0_KIND_BRIGHTNESS;
                }
                if (kind != NP05J_DP0_KIND_NONE) {
                    NP05J_DISP_PSTATE_SET_INFO *dst = &gDispComp0Sets[s];
                    dst->Kind            = kind;
                    dst->IsDiscrete      = (ps->Type == PepPerfStateTypeDiscrete) ? TRUE : FALSE;
                    dst->HasDiscreteVals = FALSE;
                    dst->DiscreteCount   = 0U;
                    if (ps->Type == PepPerfStateTypeDiscrete &&
                        ps->Discrete.States != NULL &&
                        ps->Discrete.Count > 0U) {
                        ULONG cnt = ps->Discrete.Count;
                        if (cnt > NP05J_DISP_MAX_STATES) {
                            cnt = NP05J_DISP_MAX_STATES;
                        }
                        BOOLEAN hasRealVal = FALSE;
                        for (ULONG k = 0U; k < cnt; k++) {
                            ULONGLONG v = ps->Discrete.States[k].Value;
                            dst->DiscreteVals[k] = v;
                            if (v >= 1000000ULL) {
                                hasRealVal = TRUE;
                            }
                        }
                        dst->DiscreteCount   = cnt;
                        dst->HasDiscreteVals = hasRealVal;
                    }
                }
            }
            KeReleaseSpinLock(&gDispComp0Lock, oldIrql);
            InterlockedIncrement(&gDispComp0SetsRegCnt);
        }
        if (dev != NULL && dev->IsGpu0 && regPs->Component == 2U && regPs->PerfStateInfo != NULL) {
            PPEP_COMPONENT_PERF_INFO pinfo = regPs->PerfStateInfo;
            ULONG setCnt = pinfo->SetCount;
            if (setCnt > NP05J_VIDEO_BW_MAX_SETS) {
                setCnt = NP05J_VIDEO_BW_MAX_SETS;
            }
            KIRQL oldIrql;
            KeAcquireSpinLock(&gVideoPowerLock, &oldIrql);
            Np05jVideoInitBwDefaultsLocked();
            for (ULONG s = 0U; s < setCnt; s++) {
                const PEP_COMPONENT_PERF_SET *ps = &pinfo->PerfStateSets[s];
                ULONG kind = NP05J_VBW_KIND_NONE;
                if (Np05jUnicodeContainsAsciiI(&ps->Name, "VIDEO_DEC_AXI_PORT0_BW")) {
                    kind = NP05J_VBW_KIND_DEC_AXI;
                } else if (Np05jUnicodeContainsAsciiI(&ps->Name, "VIDEO_ENC_AXI_PORT0_BW")) {
                    kind = NP05J_VBW_KIND_ENC_AXI;
                } else if (Np05jUnicodeContainsAsciiI(&ps->Name, "VIDEO_LLC_AXI_PORT_BW")) {
                    kind = NP05J_VBW_KIND_LLC_AXI;
                } else if (Np05jUnicodeContainsAsciiI(&ps->Name, "VIDEO_AXI_PORT_BW")) {
                    kind = NP05J_VBW_KIND_AXI;
                }
                if (kind != NP05J_VBW_KIND_NONE) {
                    NP05J_VIDEO_BW_SET_INFO *dst = &gVideoBwSets[s];
                    dst->Kind          = kind;
                    dst->IsDiscrete    = (ps->Type == PepPerfStateTypeDiscrete) ? TRUE : FALSE;
                    dst->HasDiscreteBw = FALSE;
                    dst->DiscreteCount = 0U;
                    if (ps->Type == PepPerfStateTypeDiscrete &&
                        ps->Discrete.States != NULL &&
                        ps->Discrete.Count > 0U) {
                        ULONG cnt = ps->Discrete.Count;
                        if (cnt > NP05J_VIDEO_BW_MAX_STATES) {
                            cnt = NP05J_VIDEO_BW_MAX_STATES;
                        }
                        BOOLEAN hasRealBw = FALSE;
                        for (ULONG k = 0U; k < cnt; k++) {
                            ULONGLONG v = ps->Discrete.States[k].Value;
                            dst->DiscreteBw[k] = v;
                            if (v >= 1000000ULL) {
                                hasRealBw = TRUE;
                            }
                        }
                        dst->DiscreteCount = cnt;
                        dst->HasDiscreteBw = hasRealBw;
                    }
                }
            }
            KeReleaseSpinLock(&gVideoPowerLock, oldIrql);
        }
        return TRUE;
    }
    case PEP_DPM_REQUEST_COMPONENT_PERF_STATE: {
        PPEP_REQUEST_COMPONENT_PERF_STATE req = (PPEP_REQUEST_COMPONENT_PERF_STATE)Data;
        PNP05J_PEP_PERF_DEV dev = Np05jHandleToPerfDev(req->DeviceHandle);
        if (dev != NULL &&
            req->Component < NP05J_MAX_PERF_STUB_COMPS &&
            req->PerfRequests != NULL) {
            for (ULONG i = 0; i < req->PerfRequestsCount; i++) {
                ULONG setIdx = req->PerfRequests[i].Set;
                ULONGLONG stateVal = req->PerfRequests[i].StateValue;
                if (setIdx < NP05J_MAX_PERF_STUB_SETS) {
                    dev->CurrentState[req->Component][setIdx] = stateVal;
                }
                /* Binary-verified ma_107.bin G1MD Comp #1 P-state sets:
                 *   Set 0 = GRAPHICS_RESET (StateValue == 1: CX OFF -> 1 ms -> CX ON)
                 *   Set 2 = CX_HS_MGMT     (StateValue == 1: CX ON; StateValue == 2: CX OFF) */
                if (dev->IsGpu0 && req->Component == 0U) {
                    BOOLEAN isDisc = FALSE;
                    KIRQL dIrql;
                    KeAcquireSpinLock(&gDispComp0Lock, &dIrql);
                    if (setIdx < NP05J_DISP_MAX_SETS && gDispComp0SetsInited) {
                        isDisc = gDispComp0Sets[setIdx].IsDiscrete;
                    }
                    KeReleaseSpinLock(&gDispComp0Lock, dIrql);
                    ULONGLONG dispArg = (isDisc || stateVal > 100000000000ULL)
                                      ? (ULONGLONG)req->PerfRequests[i].StateIndex
                                      : stateVal;
                    Np05jDispHandleComp0PerfState(setIdx, dispArg);
                } else if (dev->IsGpu0 && req->Component == 1U && (setIdx == 0U || setIdx == 2U)) {
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
                    if (setIdx == 0U) {
                        gGpuComp1Set0 = (ULONG)stateVal;
                        if (stateVal == 1ULL) {
                            Np05jGpuHandleGfxResetLocked();
                        }
                    } else if (setIdx == 2U) {
                        gGpuComp1Set2 = (ULONG)stateVal;
                        Np05jGpuHandleCxHsMgmtLocked((ULONG)stateVal);
                    }
                    KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
                } else if (dev->IsGpu0 && req->Component == 2U && gEnableVideoCcPep != 0U &&
                           (setIdx == 0U || setIdx == 1U || setIdx == 2U || setIdx == 3U || setIdx == 4U || setIdx == 5U || setIdx < NP05J_VIDEO_BW_MAX_SETS)) {
                    BOOLEAN triggerDdr = FALSE;
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gVideoPowerLock, &oldIrql);
                    if (setIdx == 0U || setIdx == 1U || setIdx == 2U || setIdx == 5U) {
                        Np05jVideoLogEventLocked(5U, setIdx, (stateVal > 0xFFFFULL) ? (ULONG)(stateVal / 1000000ULL) : (ULONG)stateVal);
                    }
                    if (setIdx == 0U) {
                        if (stateVal == 1ULL) {
                            if (!gVideoPoweredOn || gVideoPasShutdownActive) {
                                Np05jVideoResetLocked();
                            } else {
                                Np05jVideoLogEventLocked(0x0EU, 5U, 0U);
                                if (Np05jVideoEnsureAhbLocked()) {
                                    Np05jVideoApplyPresetsLocked();
                                }
                            }
                        } else if (stateVal == 2ULL) {
                            gVideoTdrPowerOffPend = TRUE;
                            Np05jVideoLogEventLocked(0x11U, 5U, gVideoPasShutdownActive ? 1U : 0U);
                        }
                    } else if (setIdx == 1U) {
                        if (stateVal == 1ULL) {
                            if (gVideoTdrPowerOffPend) {
                                if (!gVideoPoweredOn || gVideoPasShutdownActive) {
                                    /* Quiesced TDR recovery (setIdx=1: 2 -> 1): force MVS0/MVS0C BCR reset + presets */
                                    Np05jVideoLogEventLocked(0x0DU, 5U, 1U);
                                    Np05jVideoResetLocked();
                                } else {
                                    gVideoTdrPowerOffPend = FALSE;
                                    Np05jVideoLogEventLocked(0x0EU, 5U, 1U);
                                    if (Np05jVideoEnsureAhbLocked()) {
                                        Np05jVideoApplyPresetsLocked();
                                    }
                                }
                            } else if (!gVideoPoweredOn) {
                                Np05jVideoPowerUpLocked();
                            }
                        } else if (stateVal == 2ULL) {
                            gVideoTdrPowerOffPend = TRUE;
                            Np05jVideoLogEventLocked(0x12U, 5U, gVideoPasShutdownActive ? 1U : 0U);
                        }
                    } else if (setIdx == 2U) {
                        Np05jVideoSetRateLocked(stateVal);
                    } else if (setIdx == 5U) {
                        if (stateVal != 0ULL && !gVideoPoweredOn) {
                            Np05jVideoPowerUpLocked();
                        }
                    } else if (Np05jVideoIsBwSetIndexLocked(setIdx)) {
                        /* qcdxkm8480 @ 0x140009b74 writes 32-bit StateIndex for Discrete sets! */
                        ULONGLONG bwArg = (gVideoBwSets[setIdx].IsDiscrete || stateVal > 100000000000ULL)
                                        ? (ULONGLONG)req->PerfRequests[i].StateIndex
                                        : stateVal;
                        triggerDdr = Np05jVideoHandleBwPerfStateLocked(setIdx, bwArg);
                    }
                    KeReleaseSpinLock(&gVideoPowerLock, oldIrql);
                    if (triggerDdr && gEnableDynamicDdrRpmh != 0U) {
                        Np05jTriggerDdrRescanImmediate();
                    }
                } else if (dev->IsGpu0 && req->Component == 8U && gEnableDp0CcPep != 0U &&
                           (setIdx == 0U || setIdx == 1U || setIdx == 2U || setIdx == 5U)) {
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gDpStatsLock, &oldIrql);
                    Np05jDp0HandlePerfStateLocked(setIdx, stateVal);
                    KeReleaseSpinLock(&gDpStatsLock, oldIrql);
                } else if (dev->IsEva0 && req->Component == 0U && gEnableEvaCcPep != 0U && setIdx <= 2U) {
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gEvaPowerLock, &oldIrql);
                    if (setIdx == 0U) {
                        gEvaLastSet0 = (ULONG)stateVal;
                        Np05jEvaSetRateLocked(stateVal);
                    } else if (setIdx == 1U) {
                        gEvaLastSet1 = (ULONG)stateVal;
                        Np05jEvaSetRateLocked(stateVal);
                    } else {
                        gEvaLastSet2 = (ULONG)stateVal;
                    }
                    KeReleaseSpinLock(&gEvaPowerLock, oldIrql);
                }
            }
        }
        req->Succeeded = TRUE;
        req->Completed = TRUE;
        return TRUE;
    }
    case PEP_DPM_QUERY_CURRENT_COMPONENT_PERF_STATE: {
        PPEP_QUERY_CURRENT_COMPONENT_PERF_STATE q = (PPEP_QUERY_CURRENT_COMPONENT_PERF_STATE)Data;
        PNP05J_PEP_PERF_DEV dev = Np05jHandleToPerfDev(q->DeviceHandle);
        if (dev != NULL &&
            q->Component < NP05J_MAX_PERF_STUB_COMPS &&
            q->Set < NP05J_MAX_PERF_STUB_SETS) {
            q->StateValue = dev->CurrentState[q->Component][q->Set];
        } else {
            q->StateValue = 0ULL;
        }
        return TRUE;
    }
    case PEP_DPM_REGISTER_CRASHDUMP_DEVICE: {
        PPEP_REGISTER_CRASHDUMP_DEVICE cd = (PPEP_REGISTER_CRASHDUMP_DEVICE)Data;
        cd->PowerOnDumpDeviceCallback = QcPepPowerOnCrashdumpDevice;
        if (cd->DeviceHandle != NULL) {
            KIRQL dpmIrql;
            KeAcquireSpinLock(&gDpmCoreLock, &dpmIrql);
            if (gNativeCoreReady) {
                (void)NpDpmSetCrashdumpDevice(&gCoreDpm, (uint64_t)(ULONG_PTR)cd->DeviceHandle, true);
            }
            KeReleaseSpinLock(&gDpmCoreLock, dpmIrql);
        }
        return TRUE;
    }
    case PEP_DPM_DEVICE_IDLE_CONSTRAINTS: {
        PPEP_DEVICE_PLATFORM_CONSTRAINTS dc = (PPEP_DEVICE_PLATFORM_CONSTRAINTS)Data;
#ifdef NP05J_COORD_S0IX
        /* Processor idle is C1 with context retained, never device D3. */
        if (NpCoordCpuConstraint(dc)) return TRUE;
#else
        if (dc->MinimumDStates != NULL && dc->PlatformStateCount > 0U) {
            ULONG_PTR hp = (ULONG_PTR)dc->DeviceHandle;
            ULONG_PTR cb = (ULONG_PTR)&gCpus[0];
            if (hp >= cb && hp < cb + sizeof(gCpus) && ((hp - cb) % sizeof(gCpus[0])) == 0U) {
                for (ULONG i = 0U; i < dc->PlatformStateCount; i++) {
                    dc->MinimumDStates[i] = PowerDeviceD0;
                }
                return TRUE;
            }
        }
#endif
        if (dc->MinimumDStates != NULL && dc->PlatformStateCount > 0U) {
            uint32_t tmp[8];
            uint32_t n = (dc->PlatformStateCount < 8U) ? dc->PlatformStateCount : 8U;
            int qrc = NP_ERR_INVAL;
            {
                KIRQL dpmIrql;
                KeAcquireSpinLock(&gDpmCoreLock, &dpmIrql);
                if (gNativeCoreReady) {
                    qrc = NpDpmQueryDeviceIdleConstraints(&gCoreDpm, (uint64_t)(ULONG_PTR)dc->DeviceHandle, n, tmp);
                }
                KeReleaseSpinLock(&gDpmCoreLock, dpmIrql);
            }
            if (qrc == NP_OK) {
                for (uint32_t i = 0U; i < n; i++) {
                    dc->MinimumDStates[i] = (DEVICE_POWER_STATE)tmp[i];
                }
                for (ULONG i = n; i < dc->PlatformStateCount; i++) {
                    dc->MinimumDStates[i] = PowerDeviceD0;
                }
            } else {
                for (ULONG i = 0U; i < dc->PlatformStateCount; i++) {
                    dc->MinimumDStates[i] = PowerDeviceD0;
                }
            }
        }
        return TRUE;
    }
    case PEP_DPM_COMPONENT_IDLE_CONSTRAINTS: {
        PPEP_COMPONENT_PLATFORM_CONSTRAINTS cc = (PPEP_COMPONENT_PLATFORM_CONSTRAINTS)Data;
        if (cc->MinimumFStates != NULL && cc->PlatformStateCount > 0U) {
            uint32_t tmp[8];
            uint32_t n = (cc->PlatformStateCount < 8U) ? cc->PlatformStateCount : 8U;
            int qrc = NP_ERR_INVAL;
            {
                KIRQL dpmIrql;
                KeAcquireSpinLock(&gDpmCoreLock, &dpmIrql);
                if (gNativeCoreReady) {
                    qrc = NpDpmQueryComponentIdleConstraints(&gCoreDpm, (uint64_t)(ULONG_PTR)cc->DeviceHandle, cc->Component, n, tmp);
                }
                KeReleaseSpinLock(&gDpmCoreLock, dpmIrql);
            }
            if (qrc == NP_OK) {
                for (uint32_t i = 0U; i < n; i++) {
                    cc->MinimumFStates[i] = tmp[i];
                }
            } else {
                for (ULONG i = 0U; i < cc->PlatformStateCount; i++) {
                    cc->MinimumFStates[i] = 0U;
                }
            }
        }
        return TRUE;
    }
#ifdef NP05J_COORD_S0IX
    case PEP_DPM_QUERY_SOC_SUBSYSTEM_COUNT:
        ((PPEP_QUERY_SOC_SUBSYSTEM_COUNT)Data)->SubsystemCount = 0;
        return TRUE;
#else
    case PEP_DPM_QUERY_SOC_SUBSYSTEM_COUNT: {
        PPEP_QUERY_SOC_SUBSYSTEM_COUNT cnt = (PPEP_QUERY_SOC_SUBSYSTEM_COUNT)Data;
        ULONG subCnt = 0U;
        if (gEnableCoordS0ix != 0U) {
            KIRQL dpmIrql;
            KeAcquireSpinLock(&gDpmCoreLock, &dpmIrql);
            if (gNativeCoreReady) {
                subCnt = NpDpmGetSocSubsystemCount(&gCoreDpm, cnt->PlatformIdleStateIndex);
            }
            KeReleaseSpinLock(&gDpmCoreLock, dpmIrql);
        }
        cnt->SubsystemCount = subCnt;
        return TRUE;
    }
    case PEP_DPM_QUERY_SOC_SUBSYSTEM: {
        PPEP_QUERY_SOC_SUBSYSTEM sub = (PPEP_QUERY_SOC_SUBSYSTEM)Data;
        NP05J_SOC_SUBSYS_INFO info;
        int qrc = NP_ERR_INVAL;
        if (gEnableCoordS0ix == 0U) {
            return FALSE;
        }
        {
            KIRQL dpmIrql;
            KeAcquireSpinLock(&gDpmCoreLock, &dpmIrql);
            if (gNativeCoreReady) {
                qrc = NpDpmQuerySocSubsystem(&gCoreDpm, sub->PlatformIdleStateIndex, sub->SubsystemIndex, &info);
            }
            KeReleaseSpinLock(&gDpmCoreLock, dpmIrql);
        }
        if (qrc != NP_OK) {
            return FALSE;
        }
        sub->SubsystemHandle = (PVOID)(ULONG_PTR)(sub->SubsystemIndex + 1U);
        Np05jCopyAsciiToUnicode(info.ParentName, &sub->ParentName);
        Np05jCopyAsciiToUnicode(info.SubsystemName, &sub->SubsystemName);
        sub->MetadataCount = 0U;
        return TRUE;
    }
    case PEP_DPM_QUERY_SOC_SUBSYSTEM_BLOCKING_TIME: {
        PPEP_QUERY_SOC_SUBSYSTEM_BLOCKING_TIME blk = (PPEP_QUERY_SOC_SUBSYSTEM_BLOCKING_TIME)Data;
        NP05J_SOC_SUBSYS_INFO info;
        ULONG idx = (ULONG)(ULONG_PTR)blk->SubsystemHandle;
        int qrc = NP_ERR_INVAL;
        if (gEnableCoordS0ix == 0U || idx == 0U) {
            blk->BlockingTime = 0ULL;
            return FALSE;
        }
        {
            KIRQL dpmIrql;
            KeAcquireSpinLock(&gDpmCoreLock, &dpmIrql);
            if (gNativeCoreReady) {
                if (gEnableCpussSleepStats != 0U && gQcomSocStatsPage != NULL) {
                    (void)NpDpmReadSocResidency(&gCoreDpm, NULL);
                }
                qrc = NpDpmQuerySocSubsystemAt(&gCoreDpm, blk->PlatformIdleStateIndex, idx - 1U, Np05jPepNowUs(), &info);
            }
            KeReleaseSpinLock(&gDpmCoreLock, dpmIrql);
        }
        if (qrc != NP_OK) {
            blk->BlockingTime = 0ULL;
            return FALSE;
        }
        blk->BlockingTime = info.BlockingTimeUs * 10ULL;
        return TRUE;
    }
    case PEP_DPM_QUERY_SOC_SUBSYSTEM_METADATA: {
        PPEP_QUERY_SOC_SUBSYSTEM_METADATA md = (PPEP_QUERY_SOC_SUBSYSTEM_METADATA)Data;
        md->MetadataCount = 0U;
        return (gEnableCoordS0ix != 0U) ? TRUE : FALSE;
    }
#endif
    default:
        return FALSE;
    }
}

/* =========================================================================
 * EL1-Safe Pure Architectural ARM64 WFI + Opt-in PSCI C4 Core Retention
 * ========================================================================= */
static
NTSTATUS
Np05jWfiHaltRoutine(
    _Inout_opt_ PVOID Context
    )
{
    UNREFERENCED_PARAMETER(Context);
    _DataSynchronizationBarrier();
    __wfi();
    return STATUS_SUCCESS;
}

#ifdef NP05J_OLED_STANDBY
#define Np05jPsciC4HaltRoutine Np05jWfiHaltRoutine
static __forceinline VOID Np05jProbePsciFeatures(VOID) {}
#else
static
LONGLONG
Np05jPsciSmc1(
    _In_ ULONGLONG FuncId,
    _In_ ULONGLONG Arg1
    )
{
    register ULONGLONG r0 __asm__("x0") = FuncId;
    register ULONGLONG r1 __asm__("x1") = Arg1;
    register ULONGLONG r2 __asm__("x2") = 0ULL;
    register ULONGLONG r3 __asm__("x3") = 0ULL;
    register ULONGLONG r4 __asm__("x4") = 0ULL;
    register ULONGLONG r5 __asm__("x5") = 0ULL;
    register ULONGLONG r6 __asm__("x6") = 0ULL;
    register ULONGLONG r7 __asm__("x7") = 0ULL;
    _DataSynchronizationBarrier();
    __asm__ __volatile__(
        "smc #0"
        : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3), "+r"(r4), "+r"(r5), "+r"(r6), "+r"(r7)
        :
        : "x8", "x9", "x10", "x11",
          "x12", "x13", "x14", "x15", "x16", "x17", "cc", "memory"
    );
    return (LONGLONG)r0;
}

static
VOID
Np05jProbePsciFeatures(VOID)
{
    if (InterlockedCompareExchange(&gPsciFeaturesProbed, 1, 0) != 0) {
        return;
    }
    LONG ver  = (LONG)Np05jPsciSmc1(PSCI_FN32_VERSION, 0ULL);
    LONG fCpu = (LONG)Np05jPsciSmc1(PSCI_FN32_FEATURES, PSCI_FN64_CPU_SUSPEND);
    LONG fSet = (LONG)Np05jPsciSmc1(PSCI_FN32_FEATURES, PSCI_FN32_SET_SUSPEND_MODE);
    LONG fSys = (LONG)Np05jPsciSmc1(PSCI_FN32_FEATURES, PSCI_FN64_SYSTEM_SUSPEND);
    InterlockedExchange(&gPsciVersion, ver);
    InterlockedExchange(&gPsciFeatCpuSuspend, fCpu);
    InterlockedExchange(&gPsciFeatSetSuspMode, fSet);
    InterlockedExchange(&gPsciFeatSysSuspend, fSys);

    /* v6.23: Read volatile UEFI variable L"Np05jPsciOsiStatus" set by Np05jRngDxe on single-core
     * BSP before ExitBootServices. If UEFI already enabled OSI (Flags bit1 && SetModeRc==0), honor
     * it directly without failing on SMP PSCI_DENIED (-3)! */
    BOOLEAN uefiOsiEnabled = FALSE;
    if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
        UNICODE_STRING varName;
        GUID varGuid = GUID_NP05J_PSCI_OSI_STATUS;
        NP05J_UEFI_PSCI_OSI_STATUS uefiOsi;
        ULONG varLen = (ULONG)sizeof(uefiOsi);
        ULONG attrs = 0U;
        RtlZeroMemory(&uefiOsi, sizeof(uefiOsi));
        RtlInitUnicodeString(&varName, L"Np05jPsciOsiStatus");
        if (NT_SUCCESS(ExGetFirmwareEnvironmentVariable(&varName, &varGuid, &uefiOsi, &varLen, &attrs)) &&
            varLen >= sizeof(uefiOsi) &&
            uefiOsi.Version == 1U &&
            uefiOsi.Size == sizeof(uefiOsi)) {
            InterlockedExchange(&gPsciUefiOsiFlags, (LONG)(0x87500000UL | (uefiOsi.Flags & 0xFFFFUL)));
            if ((uefiOsi.Flags & 2U) != 0U && uefiOsi.SetModeRc == 0L) {
                uefiOsiEnabled = TRUE;
                InterlockedExchange(&gPsciSetSuspModeRc, 0L);
            }
        }
    }

    if (gEnablePsciDeepIdle >= 1U) {
        if (fCpu >= 0 && (fCpu & 1L) != 0 && fSet == 0L) {
            if (!uefiOsiEnabled) {
                LONG setRc = (LONG)Np05jPsciSmc1(PSCI_FN32_SET_SUSPEND_MODE, 1ULL /* OSI */);
                InterlockedExchange(&gPsciSetSuspModeRc, setRc);
                if (setRc != 0L) {
                    InterlockedExchange(&gPsciDeepIdleAutoDisabled, 1);
                }
            }
        } else {
            /* Gunyah EL2 did not advertise PSCI OSI mode: fail closed to C4 */
            InterlockedExchange(&gPsciDeepIdleAutoDisabled, 1);
        }
    }
    /* Publish completion (2) only after OSI check & gPsciDeepIdleAutoDisabled are settled */
    InterlockedExchange(&gPsciFeaturesProbed, 2);
}

static
NTSTATUS
Np05jPsciC4HaltRoutine(
    _Inout_opt_ PVOID Context
    )
{
    ULONGLONG powerState = (Context != NULL) ? (ULONGLONG)(ULONG_PTR)Context : SM8750_PSCI_C4_RET;
    if (InterlockedCompareExchange(&gPsciC4AutoDisabled, 0, 0) != 0) {
        _DataSynchronizationBarrier();
        __wfi();
        return STATUS_SUCCESS;
    }
    /* Context-retained PSCI_CPU_SUSPEND (C4=0x04 default; opt-in CL5=0x01000054 / SS3=0x0200C354
     * only when EnablePsciDeepIdle!=0 and OSI probe passed). Explicitly clear x4..x7. */
    if (powerState == SM8750_PSCI_SS3_APPS_PC) {
        InterlockedIncrement(&gPsciSs3AttemptCount);
        LONGLONG ss3Rc = Np05jPsciSmc1(PSCI_FN64_CPU_SUSPEND, SM8750_PSCI_SS3_APPS_PC);
        LONG ss3Rc32 = (LONG)ss3Rc;
        if (ss3Rc32 == 0L) {
            InterlockedIncrement(&gPsciSs3SuccessCount);
            InterlockedIncrement(&gPsciDeepIdleSuccessCount);
            InterlockedIncrement(&gPsciC4SuccessCount);
            return STATUS_SUCCESS;
        }
        InterlockedExchange(&gPsciSs3LastErr, ss3Rc32);
        if (ss3Rc32 == PSCI_RET_DENIED) {
            InterlockedIncrement(&gPsciSs3DeniedCount);
            InterlockedIncrement(&gPsciDeepIdleDeniedCount);
        } else {
            /* Permanent SS3 rejection (-1/-2): fail closed to CL5 without disabling CL5 */
            InterlockedIncrement(&gPsciSs3FatalErrCount);
            InterlockedExchange(&gPsciSs3AutoDisabled, 1);
        }
        powerState = SM8750_PSCI_CL5_RET_PLL_OFF;
    }
    LONGLONG rc = Np05jPsciSmc1(PSCI_FN64_CPU_SUSPEND, powerState);
    LONG rc32 = (LONG)rc;
    if (powerState != SM8750_PSCI_C4_RET) {
        if (rc32 == 0L) {
            InterlockedIncrement(&gPsciDeepIdleSuccessCount);
            InterlockedIncrement(&gPsciC4SuccessCount);
            return STATUS_SUCCESS;
        }
        InterlockedExchange(&gPsciDeepIdleLastErr, rc32);
        if (rc32 == PSCI_RET_DENIED) {
            /* Transient PSCI OSI race (-3 DENIED): count & fall back to C4 for this entry only */
            InterlockedIncrement(&gPsciDeepIdleDeniedCount);
        } else {
            /* Permanent CL5 rejection (-1/-2/etc.): fail closed to C4 for this boot */
            InterlockedIncrement(&gPsciDeepIdleFatalErrCount);
            InterlockedExchange(&gPsciDeepIdleAutoDisabled, 1);
        }
        rc = Np05jPsciSmc1(PSCI_FN64_CPU_SUSPEND, SM8750_PSCI_C4_RET);
        rc32 = (LONG)rc;
    }
    if (rc32 != 0L) {
        InterlockedExchange(&gPsciC4LastErr, rc32);
        if (InterlockedIncrement(&gPsciC4FailCount) >= 16L) {
            InterlockedExchange(&gPsciC4AutoDisabled, 1);
        }
        /* Never busy-spin if Gunyah rejected PSCI C4; halt cleanly with WFI */
        _DataSynchronizationBarrier();
        __wfi();
    } else {
        InterlockedIncrement(&gPsciC4SuccessCount);
    }
    return STATUS_SUCCESS;
}
#endif

static __forceinline BOOLEAN Np05jIsPsciDeepIdleEffective(VOID)
{
    if (gEnablePsciDeepIdle == 0U || gEnablePsciC4Retention == 0U) {
        return FALSE;
    }
    if (InterlockedCompareExchange(&gPsciFeaturesProbed, 0, 0) == 0) {
        Np05jProbePsciFeatures();
    }
    return (InterlockedCompareExchange(&gPsciFeaturesProbed, 0, 0) == 2 &&
            InterlockedCompareExchange(&gPsciDeepIdleAutoDisabled, 0, 0) == 0 &&
            InterlockedCompareExchange(&gPsciSetSuspModeRc, 0, 0) == 0L) ? TRUE : FALSE;
}

static
VOID
Np05jDdrRpmhDpcRoutine(
    _In_     PKDPC Dpc,
    _In_opt_ PVOID DeferredContext,
    _In_opt_ PVOID SystemArgument1,
    _In_opt_ PVOID SystemArgument2
    )
{
    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(DeferredContext);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);
    InterlockedExchange(&gDdrTimerIsSlowDown, 0);
    if (InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) != 0) {
        InterlockedExchange(&gDdrWorkQueued, 0);
        return;
    }
    WDFWORKITEM wi = (WDFWORKITEM)InterlockedCompareExchangePointer((PVOID volatile *)&gDdrWorkItem, NULL, NULL);
    if (wi != NULL && InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) == 0) {
        WdfWorkItemEnqueue(wi);
    } else {
        InterlockedExchange(&gDdrWorkQueued, 0);
    }
}

static
__inline
PNP05J_PEP_CPU
Np05jHandleToCpu(
    _In_ PEPHANDLE Handle
    )
{
    ULONG_PTR p = (ULONG_PTR)Handle;
    ULONG_PTR base = (ULONG_PTR)&gCpus[0];
    if (p < base || p >= base + sizeof(gCpus)) {
        return NULL;
    }
    if (((p - base) % sizeof(NP05J_PEP_CPU)) != 0) {
        return NULL;
    }
    return (PNP05J_PEP_CPU)Handle;
}

static
VOID
Np05jApplyScmiDomainFreqMhz(
    _In_ ULONG Domain,
    _In_ ULONG DesiredMhz
    )
{
    NP05J_SCMI_DOMAIN_STATE *ds = &gDom[Domain];
    if (!ds->Ready || ds->SetReg == NULL || ds->StateCount == 0) {
        return;
    }

    /* Apply thermal ceiling, SM8750 profile AC/DC cap & floor, BCL brownout protection & Display-OFF clamp */
    ULONG thermCapPct = (ULONG)InterlockedCompareExchange(&ds->ThermalCapPct, 0, 0);
    ULONG profCapPct  = (ULONG)InterlockedCompareExchange(&gProfDomCapPct[Domain], 0, 0);
    ULONG profMaxMhz  = (ULONG)InterlockedCompareExchange(&gProfDomMaxMhz[Domain], 0, 0);
    ULONG profFloorPct = (ULONG)InterlockedCompareExchange(&gProfDomFloorPct[Domain], 0, 0);
    ULONG dispOff     = (InterlockedCompareExchange(&gModernStandbyActive, 0, 0) != 0) ? 1U : 0U;
    ULONG sbCap       = (Domain == 0U) ? gStandbyPerfCapPct : gStandbyPrimeCapPct;
    ULONG bclAct      = (InterlockedCompareExchange(&gBclCriticalActive, 0, 0) != 0) ? 1U : 0U;
    ULONG bclCap      = (Domain == 0U) ? 75U : 65U;
    uint32_t capMhz   = ds->MaxFreqMhz;
    uint32_t floorMhz = ds->MinFreqMhz;

    /* v6.14.0.0: Whenever both Prime cores (CPU6..7, mask 0xC0) are parked, force Dom1 SCMI
     * frequency to MinFreqMhz (1017 MHz) so parked Prime never stays latched at a boost OPP. */
    if (Domain == 1U && (((ULONG)InterlockedCompareExchange(&gPpmParkedMask, 0, 0) & 0xC0U) == 0xC0U)) {
        DesiredMhz   = ds->MinFreqMhz;
        profFloorPct = 0U;
    }

    DesiredMhz = Np05jApplyCpuDomainBoundsMhz(
        DesiredMhz,
        ds->MinFreqMhz,
        ds->MaxFreqMhz,
        thermCapPct,
        profCapPct,
        profMaxMhz,
        profFloorPct,
        dispOff,
        sbCap,
        bclAct,
        bclCap,
        &capMhz,
        &floorMhz);

    /* States[] is strictly DESCENDING ([0]=max MHz .. [Count-1]=min MHz).
     * v6.14.0.0: Use nearest-OPP rounding when DesiredMhz < MaxFreqMhz instead of always rounding UP. */
    ULONG bestIdx;
    if (DesiredMhz >= ds->MaxFreqMhz) {
        bestIdx = 0U;
    } else if (DesiredMhz <= ds->MinFreqMhz) {
        bestIdx = ds->StateCount - 1U;
    } else {
        bestIdx = ds->StateCount - 1U;
        ULONG bestDiff = 0xFFFFFFFFU;
        for (LONG i = (LONG)ds->StateCount - 1; i >= 0; i--) {
            ULONG f = ds->StateFreqMhz[i];
            ULONG diff = (f >= DesiredMhz) ? (f - DesiredMhz) : (DesiredMhz - f);
            if (diff < bestDiff) {
                bestDiff = diff;
                bestIdx = (ULONG)i;
            }
        }
    }
    /* Never exceed ThermalCapPct ceiling: step down to highest OPP <= capMhz */
    while (ds->StateFreqMhz[bestIdx] > capMhz && (bestIdx + 1U) < ds->StateCount) {
        bestIdx++;
    }
    /* Honor non-zero profile floor without violating capMhz */
    while (ds->StateFreqMhz[bestIdx] < floorMhz && bestIdx > 0U && ds->StateFreqMhz[bestIdx - 1U] <= capMhz) {
        bestIdx--;
    }

    /* Lock-free latest-wins single-writer publish so concurrent cores never reorder MMIO writes */
    LONG targetLvl = (LONG)ds->StateScmiLvl[bestIdx];
    InterlockedExchange(&ds->DesiredLevel, targetLvl);

    BOOLEAN wroteAny = FALSE;
    BOOLEAN isRampUp = FALSE;
    for (;;) {
        if (InterlockedCompareExchange(&ds->WriteBusy, 1, 0) != 0) {
            break;
        }
        for (;;) {
            LONG want = InterlockedCompareExchange(&ds->DesiredLevel, 0, 0);
            LONG prev = InterlockedCompareExchange(&ds->LastWrittenLevel, 0, 0);
            if (want < 0 || want == prev) {
                break;
            }
            if (prev < 0 || want > prev) {
                isRampUp = TRUE;
            }
            WRITE_REGISTER_ULONG((PULONG)ds->SetReg, (ULONG)want);
            InterlockedExchange(&ds->LastWrittenLevel, want);
            wroteAny = TRUE;
        }
        InterlockedExchange(&ds->WriteBusy, 0);
        LONG recheck = InterlockedCompareExchange(&ds->DesiredLevel, 0, 0);
        if (recheck < 0 || recheck == InterlockedCompareExchange(&ds->LastWrittenLevel, 0, 0)) {
            break;
        }
    }

    if (wroteAny && gEnableDynamicDdrRpmh != 0U &&
        InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) == 0) {
        InterlockedExchange(&gDdrRescanNeeded, 1);
        if (InterlockedCompareExchangePointer((PVOID volatile *)&gDdrWorkItem, NULL, NULL) != NULL) {
            /* v6.14.0.0: Asymmetric DDR/SH0 debounce: 30 ms ramp-up, 180 ms ramp-down */
            LONGLONG now100ns = (LONGLONG)KeQueryInterruptTime();
            LONGLONG last100ns = InterlockedCompareExchange64(&gLastDdrTime100ns, 0LL, 0LL);
            LONGLONG elapsed100ns = (now100ns >= last100ns) ? (now100ns - last100ns) : 0LL;
            LONGLONG minInterval100ns = isRampUp ? 300000LL : 1800000LL; /* 30 ms up / 180 ms down */

            if (isRampUp && KeGetCurrentIrql() <= DISPATCH_LEVEL &&
                InterlockedCompareExchange(&gDdrTimerIsSlowDown, 0, 1) == 1 &&
                KeCancelTimer(&gDdrDebounceTimer)) {
                /* Preempt pending 180 ms ramp-down timer immediately on burst ramp-up */
                if (elapsed100ns >= 300000LL) {
                    InterlockedExchange64(&gLastDdrTime100ns, now100ns);
                    if (!KeInsertQueueDpc(&gDdrDpc, NULL, NULL)) {
                        InterlockedExchange(&gDdrWorkQueued, 0);
                    }
                } else {
                    LARGE_INTEGER due;
                    due.QuadPart = -300000LL; /* 30 ms relative */
                    (VOID)KeSetTimer(&gDdrDebounceTimer, due, &gDdrDpc);
                }
            } else if (elapsed100ns >= minInterval100ns) {
                if (InterlockedCompareExchange(&gDdrWorkQueued, 1, 0) == 0) {
                    InterlockedExchange(&gDdrTimerIsSlowDown, 0);
                    InterlockedExchange64(&gLastDdrTime100ns, now100ns);
                    if (!KeInsertQueueDpc(&gDdrDpc, NULL, NULL)) {
                        InterlockedExchange(&gDdrWorkQueued, 0);
                    }
                }
            } else if (KeGetCurrentIrql() <= DISPATCH_LEVEL) {
                if (InterlockedCompareExchange(&gDdrWorkQueued, 1, 0) == 0) {
                    LARGE_INTEGER due;
                    due.QuadPart = isRampUp ? -300000LL : -1800000LL; /* 30 ms up / 180 ms down */
                    (VOID)KeSetTimer(&gDdrDebounceTimer, due, &gDdrDpc);
                    if (!isRampUp) {
                        InterlockedExchange(&gDdrTimerIsSlowDown, 1);
                    }
                }
            }
        }
    }
}

/* =========================================================================
 * PEP_ACCEPT_PROCESSOR_NOTIFICATION (WFI + Opt-in PSCI C4 + SCMI DVFS)
 * Strictly IRQL-safe (callable at DISPATCH_LEVEL / HIGH_LEVEL!).
 * ========================================================================= */
#if defined(NP05J_V311)
static __declspec(noinline) VOID Np05jFinalSystemReset(VOID)
{
    register ULONGLONG r0 __asm__("x0") = 0x84000009ULL; /* PSCI_SYSTEM_RESET */
    register ULONGLONG r1 __asm__("x1") = 0ULL;
    register ULONGLONG r2 __asm__("x2") = 0ULL;
    register ULONGLONG r3 __asm__("x3") = 0ULL;
    register ULONGLONG r4 __asm__("x4") = 0ULL;
    register ULONGLONG r5 __asm__("x5") = 0ULL;
    register ULONGLONG r6 __asm__("x6") = 0ULL;
    register ULONGLONG r7 __asm__("x7") = 0ULL;
    __asm__ __volatile__(
        "dsb sy\n\t"
        "isb\n\t"
        "smc #0"
        : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3), "+r"(r4), "+r"(r5), "+r"(r6), "+r"(r7)
        :
        : "x8", "x9", "x10", "x11",
          "x12", "x13", "x14", "x15", "x16", "x17", "cc", "memory"
    );
    InterlockedExchange(&gLastPsciResetRet, (LONG)r0);
}
#elif !defined(NP05J_OLED_STANDBY)
static __declspec(noinline) VOID Np05jFinalSystemPowerAction(_In_ POWER_ACTION Action)
{
    ULONGLONG smcId;
    if (Action == PowerActionShutdownReset) {
        smcId = 0x84000009ULL; /* PSCI_SYSTEM_RESET */
    } else if (Action == PowerActionShutdownOff || Action == PowerActionShutdown) {
        smcId = 0x84000008ULL; /* PSCI_SYSTEM_OFF */
    } else {
        return;
    }

    /* Atomic single-CPU latch: prevents multi-core race when Windows broadcasts system state */
    if (InterlockedCompareExchange(&gFinalPowerActionIssued, 1, 0) != 0) {
        return;
    }

    /* Do NOT poke VIDEO_CC (0x0AAF0000) locklessly at HIGH_LEVEL/DISPATCH_LEVEL before
     * PSCI_SYSTEM_RESET: PSCI reset tears down the video subsystem in EL3/TZ hardware,
     * while touching VIDEO_CC when GCC_VIDEO_AHB_CBCR is gated risks an SEA/NoC hang. */
    __asm__ __volatile__(
        "msr daifset, #0xf\n\t"
        "dsb sy\n\t"
        "isb"
        ::: "memory"
    );

    /* Issue PSCI_SYSTEM_RESET (0x84000009) / PSCI_SYSTEM_OFF (0x84000008) FIRST
     * (matching working Stage 5 v41; with qcscm8480 v685.13804.30.2 D3Final fix
     * Windows cleanly reaches Event 13 and PEP_NOTIFY_PPM_ENTER_SYSTEM_STATE).
     * Never touch MPM_PS_HOLD (0x0C264000) before PSCI_SYSTEM_RESET because on
     * SM8750 PMK8550 Gen3 PON, dropping PS_HOLD without PSCI configuring HARD_RESET
     * (or hitting EL2 XPU) causes a black-screen hang; keep it as fallback only. */
    register ULONGLONG r0 __asm__("x0") = smcId;
    register ULONGLONG r1 __asm__("x1") = 0ULL;
    register ULONGLONG r2 __asm__("x2") = 0ULL;
    register ULONGLONG r3 __asm__("x3") = 0ULL;
    register ULONGLONG r4 __asm__("x4") = 0ULL;
    register ULONGLONG r5 __asm__("x5") = 0ULL;
    register ULONGLONG r6 __asm__("x6") = 0ULL;
    register ULONGLONG r7 __asm__("x7") = 0ULL;
    __asm__ __volatile__(
        "dsb sy\n\t"
        "isb\n\t"
        "smc #0"
        : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3), "+r"(r4), "+r"(r5), "+r"(r6), "+r"(r7)
        :
        : "x8", "x9", "x10", "x11",
          "x12", "x13", "x14", "x15", "x16", "x17", "cc", "memory"
    );
    InterlockedExchange(&gLastPsciResetRet, (LONG)r0);

    if (Action == PowerActionShutdownReset && gPsHoldPage != NULL) {
        WRITE_REGISTER_ULONG((volatile ULONG *)gPsHoldPage, 0U);
        __asm__ __volatile__("dsb sy\n\tisb" ::: "memory");
        KeStallExecutionProcessor(50000U);
    }
}

static __inline POWER_ACTION Np05jResolveFinalShutdownAction(_In_ LONG RecordedAction)
{
    /*
     * Only an explicit Windows Restart (PowerActionShutdownReset == 5) may issue
     * PSCI_SYSTEM_RESET (0x84000009). Explicit ShutdownOff (6), Shutdown (4),
     * Hibernate/FastStartup S4 power-off (3), AND any uncaptured/watchdog action (0)
     * MUST issue PSCI_SYSTEM_OFF (0x84000008) so Windows Shutdown never turns into
     * an unintended Restart.
     */
    if (RecordedAction == (LONG)PowerActionShutdownReset) {
        return PowerActionShutdownReset;
    }
    return PowerActionShutdownOff;
}

static
VOID
Np05jShutdownWdogDpcRoutine(
    _In_     PKDPC Dpc,
    _In_opt_ PVOID DeferredContext,
    _In_opt_ PVOID SystemArgument1,
    _In_opt_ PVOID SystemArgument2
    )
{
    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(DeferredContext);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);

    if (gEnablePepDirectPsciReset == 0U) {
        return;
    }
    LONG rawAct = InterlockedCompareExchange(&gLastSystemShutdownAction, 0, 0);
    POWER_ACTION act = Np05jResolveFinalShutdownAction(rawAct);
    InterlockedExchange(&gSystemShutdownActive, 1);
    Np05jCancelDdrDpcAndTimer();
    __asm__ __volatile__("dsb sy\n\tisb" ::: "memory");
    KeStallExecutionProcessor(20000U);
    Np05jFinalSystemPowerAction(act);
}
#endif

static
BOOLEAN
Np05jPepAcceptProcessorNotification(
    _In_ PEPHANDLE Handle,
    _In_ ULONG Notification,
    _Inout_ PVOID Data
    )
{
    PNP05J_PEP_CPU cpu = Np05jHandleToCpu(Handle);
    ULONG dom = (cpu != NULL) ? cpu->Domain : 0U;
    BOOLEAN dvfsReady = (gDisablePpmForCpc == 0U && gScmiPepReady != 0 && gDom[dom].Ready);
    BOOLEAN psciCl5Active = Np05jIsPsciDeepIdleEffective();
    ULONG idleCount = (gEnablePsciC4Retention != 0U)
        ? (psciCl5Active ? 3U : 2U)
        : ((gEnableCoordS0ix != 0U) ? 1U : 0U);
#ifdef NP05J_COORD_S0IX
    if (gEnableCoordS0ix) idleCount = 1U;
#endif
    BOOLEAN handled = FALSE;

    if (Notification < 64U) {
        ULONGLONG bit = (1ULL << Notification);
        if (((ULONGLONG)gPpmSeenMask & bit) == 0ULL) {
            InterlockedOr64(&gPpmSeenMask, (LONG64)bit);
        }
    }

    /* PEP_NOTIFY_PPM_ENUMERATE_BOOT_VETOES (0x1A) & 0x31 may pass Data == NULL */
    if (Notification == PEP_NOTIFY_PPM_ENUMERATE_BOOT_VETOES || Notification == 0x31U) {
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        goto Done;
    }

    if (Data == NULL) {
        goto Done;
    }

#ifdef NP05J_COORD_S0IX
    if (gEnableCoordS0ix && NpCoordQuery(Notification, Data)) {
        handled = TRUE;
        goto Done;
    }
#endif
    switch (Notification) {
    /* 1. Preserve DSDT _LPI ("NCC.C1" pure EL1 WFI) by default; override when PSCI C4 or Coord S0ix enabled */
    case PEP_NOTIFY_PPM_LPI_SUPPORTED: {
        PPEP_PPM_LPI_SUPPORTED lpi = (PPEP_PPM_LPI_SUPPORTED)Data;
        lpi->OverrideLpiStates = (gEnablePsciC4Retention != 0U || gEnableCoordS0ix != 0U) ? TRUE : FALSE;
#ifdef NP05J_COORD_S0IX
        if (gEnableCoordS0ix) lpi->OverrideLpiStates = TRUE;
#endif
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_LPI_PROCESSOR_STATES: {
        PPEP_PPM_LPI_PROCESSOR_STATES lps = (PPEP_PPM_LPI_PROCESSOR_STATES)Data;
        if ((ULONG)gPpmLpiStateCount != lps->Count) {
            InterlockedExchange(&gPpmLpiStateCount, (LONG)lps->Count);
        }
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_LPI_COORDINATED_STATES: {
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_LPI_PRE_EXECUTE: {
        PPEP_PPM_LPI_PRE_EXECUTE pre = (PPEP_PPM_LPI_PRE_EXECUTE)Data;
        pre->Status = STATUS_SUCCESS;
        if (cpu != NULL) {
            cpu->IdleExecCount++;
        } else {
            InterlockedIncrement(&gPpmIdleExecCount);
        }
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_LPI_COMPLETE: {
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_CAPABILITIES: {
        PPEP_PPM_QUERY_CAPABILITIES cap = (PPEP_PPM_QUERY_CAPABILITIES)Data;
        cap->FeedbackCounterCount          = dvfsReady ? 1U : 0U;
        cap->IdleStateCount                = idleCount;
        cap->PerformanceStatesSupported    = dvfsReady;
        cap->ParkingSupported              = TRUE;
        cap->DiscretePerformanceStateCount = dvfsReady ? (UCHAR)gDom[dom].StateCount : 0U;
        cap->Reserved                      = 0U;
        InterlockedIncrement(&gPpmQueryCapCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_IDLE_STATES_V2: {
        PPEP_PPM_QUERY_IDLE_STATES_V2 q = (PPEP_PPM_QUERY_IDLE_STATES_V2)Data;
        if (q->Count >= 1U) {
            RtlZeroMemory(&q->IdleStates[0], sizeof(PEP_PROCESSOR_IDLE_STATE_V2));
            q->IdleStates[0].Interruptible         = 1;
            q->IdleStates[0].CacheCoherent         = 1;
            q->IdleStates[0].ThreadContextRetained = 1;
            /* Native PEP WFI is not an index into ACPI _CST. NP05J provides
             * _LPI only; fxppm.sys rejects CStateType != 0 with 0xC000000D when no _CST exists. */
            q->IdleStates[0].CStateType            = 0;
            q->IdleStates[0].WakesSpuriously       = 1;
            q->IdleStates[0].PlatformOnly          = 0;
            q->IdleStates[0].Autonomous            = 0;
            q->IdleStates[0].Latency               = 1; /* 100 ns */
            q->IdleStates[0].BreakEvenDuration     = 1; /* 100 ns */
        }
        if (gEnablePsciC4Retention != 0U && q->Count >= 2U) {
            PPEP_PROCESSOR_IDLE_STATE_V2 idleArr = q->IdleStates;
            RtlZeroMemory(&idleArr[1], sizeof(PEP_PROCESSOR_IDLE_STATE_V2));
            idleArr[1].Interruptible         = 1;
            idleArr[1].CacheCoherent         = 1;
            idleArr[1].ThreadContextRetained = 1;
            idleArr[1].CStateType            = 0; /* Non-_CST native PEP state (PSCI C4) */
            idleArr[1].WakesSpuriously       = 1;
            idleArr[1].PlatformOnly          = 0;
            idleArr[1].Autonomous            = 0;
            /* Perf (dom 0): 222/560 us; Prime (dom 1): 302/686 us (100 ns units) */
            idleArr[1].Latency               = (dom == 0U) ? 2220U : 3020U;
            idleArr[1].BreakEvenDuration     = (dom == 0U) ? 5600U : 6860U;
        }
        if (psciCl5Active && q->Count >= 3U) {
            PPEP_PROCESSOR_IDLE_STATE_V2 idleArr = q->IdleStates;
            RtlZeroMemory(&idleArr[2], sizeof(PEP_PROCESSOR_IDLE_STATE_V2));
            idleArr[2].Interruptible         = 1;
            idleArr[2].CacheCoherent         = 1;
            /* ARM PSCI Extended StateID bit30==0 (Standby/Retention "ret-pll-off", np05j.dts L274/L284) */
            idleArr[2].ThreadContextRetained = 1;
            idleArr[2].CStateType            = 0; /* Non-_CST native PEP state (PSCI OSI CL5) */
            idleArr[2].WakesSpuriously       = 1;
            idleArr[2].PlatformOnly          = 0;
            idleArr[2].Autonomous            = 0;
            /* SM8750 np05j.dts L275-289: entry=2150us + exit=1983us = 4133us; min-residency=9144us */
            idleArr[2].Latency               = 41330U; /* 100 ns units */
            idleArr[2].BreakEvenDuration     = 91440U; /* 100 ns units */
        }
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_PROCESSOR_STATE_NAME: {
        PPEP_PPM_QUERY_STATE_NAME sn = (PPEP_PPM_QUERY_STATE_NAME)Data;
        static const WCHAR kWfiName[] = L"Oryon.WFI";
        static const WCHAR kC4Name[]  = L"Oryon.C4Ret";
        static const WCHAR kCl5Name[] = L"Oryon.CL5Ret";
        const WCHAR *src = NULL;
        USHORT reqChars = 0;

        if (sn->StateIndex == 0U) {
            src = kWfiName;
            reqChars = (USHORT)RTL_NUMBER_OF(kWfiName);
        } else if (sn->StateIndex == 1U && gEnablePsciC4Retention != 0U) {
            src = kC4Name;
            reqChars = (USHORT)RTL_NUMBER_OF(kC4Name);
        } else if (sn->StateIndex == 2U && psciCl5Active) {
            src = kCl5Name;
            reqChars = (USHORT)RTL_NUMBER_OF(kCl5Name);
        } else {
            break;
        }
        /* Per WDK PEP_PPM_QUERY_STATE_NAME, NameSize is measured in WCHARs (including NUL). */
        if (sn->Name != NULL && sn->NameSize >= reqChars) {
            RtlCopyMemory(sn->Name, src, (SIZE_T)reqChars * sizeof(WCHAR));
        }
        sn->NameSize = reqChars;
        handled = TRUE;
        break;
    }

#ifdef NP05J_COORD_S0IX
    /* Never fall back to the old synthetic platform definition on malformed input. */
    case PEP_NOTIFY_PPM_QUERY_PLATFORM_STATES:
        if (!gEnableCoordS0ix) {
            ((PPEP_PPM_QUERY_PLATFORM_STATES)Data)->PlatformStateCount = 0;
            handled = TRUE;
        }
        break;
    case PEP_NOTIFY_PPM_QUERY_VETO_REASONS:
        if (!gEnableCoordS0ix) {
            ((PPEP_PPM_QUERY_VETO_REASONS)Data)->VetoReasonCount = 0;
            handled = TRUE;
        }
        break;
    case PEP_NOTIFY_PPM_TEST_IDLE_STATE:
        if (!gEnableCoordS0ix) {
            ((PPEP_PPM_TEST_IDLE_STATE)Data)->VetoReason = PEP_IDLE_VETO_NONE;
            handled = TRUE;
        }
        break;
#else
    case PEP_NOTIFY_PPM_QUERY_PLATFORM_STATES: {
        PPEP_PPM_QUERY_PLATFORM_STATES ps = (PPEP_PPM_QUERY_PLATFORM_STATES)Data;
        ps->PlatformStateCount = (gEnableCoordS0ix != 0U) ? 1U : 0U;
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_PLATFORM_STATE: {
        PPEP_PPM_QUERY_PLATFORM_STATE qs = (PPEP_PPM_QUERY_PLATFORM_STATE)Data;
        qs->State.DependencyArrayUsed = 0U;
        if (gEnableCoordS0ix != 0U && qs->StateIndex == 0U &&
            qs->State.DependencyArrayCount >= NP_S0IX_CPUS - 1U) {
            BOOLEAN allReady = TRUE;
            for (ULONG i = 0U; i < NP_S0IX_CPUS; i++) {
                if (!gCpus[i].Registered || gCpus[i].KernelHandle == NULL) {
                    allReady = FALSE;
                    break;
                }
            }
            if (allReady) {
                ULONG depStateIdx = Np05jIsPsciDeepIdleEffective() ? 1U : 0U;
                qs->State.InitiatingProcessor = gCpus[0].KernelHandle;
                qs->State.InitiatingState     = depStateIdx;
                qs->State.Latency             = NP_EXIT_100NS;
                qs->State.BreakEvenDuration   = NP_MIN_100NS;
                for (ULONG i = 1U; i < NP_S0IX_CPUS; i++) {
                    qs->State.DependencyArray[i - 1U] = (PEP_PROCESSOR_IDLE_DEPENDENCY){
                        gCpus[i].KernelHandle, depStateIdx, TRUE, TRUE
                    };
                }
                qs->State.DependencyArrayUsed = NP_S0IX_CPUS - 1U;
                InterlockedIncrement(&gPpmNotifyOtherCount);
                handled = TRUE;
            }
        }
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_PLATFORM_STATE_RESIDENCIES: {
        PPEP_PPM_PLATFORM_STATE_RESIDENCIES r = (PPEP_PPM_PLATFORM_STATE_RESIDENCIES)Data;
        if (r->States != NULL && r->Count > 0U) {
            RtlZeroMemory(r->States, r->Count * sizeof(PEP_PPM_PLATFORM_STATE_RESIDENCY));
            if (gEnableCoordS0ix != 0U) {
                NP_COORD_STATS_V1 snap;
                if (NpStdCoordSnapshot(&snap) && snap.Mapped != 0U) {
                    r->States[0].Residency       = snap.Residency100ns;
                    r->States[0].TransitionCount = snap.Transitions;
                }
            }
        }
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_COORDINATED_STATES: {
        PPEP_PPM_QUERY_COORDINATED_STATES cs = (PPEP_PPM_QUERY_COORDINATED_STATES)Data;
        if (gEnableCoordS0ix != 0U) {
            if (cs->Count < 1U) {
                break;
            }
            cs->States[0].Latency               = NP_EXIT_100NS;
            cs->States[0].BreakEvenDuration     = NP_MIN_100NS;
            cs->States[0].DependencyCount       = NP_S0IX_CPUS;
            cs->States[0].MaximumDependencySize = (gEnablePsciC4Retention != 0U) ? 2U : 1U;
            cs->Count = 1U;
        } else {
            cs->Count = 0U;
        }
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_COORDINATED_DEPENDENCY: {
        PPEP_PPM_QUERY_COORDINATED_DEPENDENCY cd = (PPEP_PPM_QUERY_COORDINATED_DEPENDENCY)Data;
        PPEP_COORDINATED_DEPENDENCY_OPTION opts = cd->Options;
        cd->DependencySizeUsed = 0U;
        if (gEnableCoordS0ix == 0U || cd->StateIndex != 0U ||
            cd->DependencyIndex >= NP_S0IX_CPUS || cd->DependencySize == 0U) {
            break;
        }
        PNP05J_PEP_CPU depCpu = &gCpus[cd->DependencyIndex];
        if (!depCpu->Registered || depCpu->KernelHandle == NULL) {
            break;
        }
        cd->TargetProcessor = depCpu->KernelHandle;
        if (psciCl5Active) {
            /* PSCI OSI CL5/SS3: accept Option 0 (Oryon.C4Ret = state 1) and Option 1 (Oryon.CL5Ret = state 2)
             * so all dependent CPUs are genuinely inside PSCI_CPU_SUSPEND (never bare WFI). */
            opts[0].ExpectedStateIndex = 1U;
            opts[0].LooseDependency    = TRUE;
            opts[0].InitiatingState    = TRUE;
            opts[0].DependentState     = TRUE;
            cd->DependencySizeUsed     = 1U;
            if (cd->DependencySize >= 2U) {
                opts[1].ExpectedStateIndex = 2U;
                opts[1].LooseDependency    = TRUE;
                opts[1].InitiatingState    = TRUE;
                opts[1].DependentState     = TRUE;
                cd->DependencySizeUsed     = 2U;
            }
        } else {
            /* Option 0: Oryon.WFI (state 0); WakesSpuriously=1 mandates LooseDependency=TRUE */
            opts[0].ExpectedStateIndex = 0U;
            opts[0].LooseDependency    = TRUE;
            opts[0].InitiatingState    = TRUE;
            opts[0].DependentState     = TRUE;
            cd->DependencySizeUsed     = 1U;
            /* Option 1: Oryon.C4Ret (state 1, PSCI core retention) when enabled */
            if (gEnablePsciC4Retention != 0U && cd->DependencySize >= 2U) {
                opts[1].ExpectedStateIndex = 1U;
                opts[1].LooseDependency    = TRUE;
                opts[1].InitiatingState    = TRUE;
                opts[1].DependentState     = TRUE;
                cd->DependencySizeUsed     = 2U;
            }
        }
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_COORDINATED_STATE_NAME: {
        static const WCHAR kCoordName[] = L"NP05J.GuestIdle";
        PPEP_PPM_QUERY_STATE_NAME sn = (PPEP_PPM_QUERY_STATE_NAME)Data;
        if (gEnableCoordS0ix == 0U || sn->StateIndex != 0U) {
            break;
        }
        USHORT reqChars = (USHORT)RTL_NUMBER_OF(kCoordName);
        if (sn->Name != NULL && sn->NameSize >= reqChars) {
            RtlCopyMemory(sn->Name, kCoordName, sizeof(kCoordName));
        }
        sn->NameSize = reqChars;
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_VETO_REASONS: {
        PPEP_PPM_QUERY_VETO_REASONS vr = (PPEP_PPM_QUERY_VETO_REASONS)Data;
        vr->VetoReasonCount = (gEnableCoordS0ix != 0U) ? 1U : 0U;
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_VETO_REASON: {
        static const WCHAR kVetoReason[] = L"NP05J platform unavailable";
        PPEP_PPM_QUERY_VETO_REASON qv = (PPEP_PPM_QUERY_VETO_REASON)Data;
        if (gEnableCoordS0ix != 0U && qv->VetoReason == 1U) {
            /* Per WDK PEP_PPM_QUERY_VETO_REASON (pep_x.h), NameSize is in BYTES (including NUL). */
            USHORT reqBytes = (USHORT)sizeof(kVetoReason);
            if (qv->Name != NULL && qv->NameSize >= reqBytes) {
                RtlCopyMemory(qv->Name, kVetoReason, reqBytes);
            }
            qv->NameSize = reqBytes;
        } else {
            qv->NameSize = 0U;
        }
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_TEST_IDLE_STATE: {
        PPEP_PPM_TEST_IDLE_STATE t = (PPEP_PPM_TEST_IDLE_STATE)Data;
        t->VetoReason = PEP_IDLE_VETO_NONE;
        if (gEnableCoordS0ix != 0U &&
            t->PlatformState != PEP_PLATFORM_IDLE_STATE_NONE &&
            (t->PlatformState != 0U || !NpStdCoordReady())) {
            t->VetoReason = 1U;
            InterlockedIncrement(&gStdCoordVetoes);
        }
        handled = TRUE;
        break;
    }

#endif
    case PEP_NOTIFY_PPM_IDLE_PRE_EXECUTE: {
        PPEP_PPM_IDLE_EXECUTE pre = (PPEP_PPM_IDLE_EXECUTE)Data;
#ifdef NP05J_COORD_S0IX
        if (pre->PlatformState != PEP_PLATFORM_IDLE_STATE_NONE &&
            (pre->PlatformState != 0 || !NpCoordReady())) {
            pre->Status = STATUS_DEVICE_NOT_READY;
            handled = TRUE;
            break;
        }
#else
        if (gEnableCoordS0ix != 0U &&
            pre->PlatformState != PEP_PLATFORM_IDLE_STATE_NONE &&
            (pre->PlatformState != 0U || !NpStdCoordReady())) {
            pre->Status = STATUS_DEVICE_NOT_READY;
            handled = TRUE;
            break;
        }
#endif
        pre->Status = STATUS_SUCCESS;
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_IDLE_EXECUTE: {
        PPEP_PPM_IDLE_EXECUTE ex = (PPEP_PPM_IDLE_EXECUTE)Data;
#ifdef NP05J_COORD_S0IX
        /* PlatformState is the deepest coordinated platform state in V2,
         * and has the same offset in legacy PEP_PPM_IDLE_EXECUTE. */
        NP_COORD_WINDOW window = {0};
        if (ex->PlatformState == 0 && cpu && cpu->Registered)
            NpCoordBegin(&window);
#else
        NP_STD_COORD_WINDOW stdWindow = {0};
        if (gEnableCoordS0ix != 0U && ex->PlatformState == 0U && cpu != NULL && cpu->Registered) {
            NpStdCoordBegin(&stdWindow);
        }
#endif
        BOOLEAN usePsci = ((ex->ProcessorState == 1U || ex->ProcessorState == 2U) &&
                           gEnablePsciC4Retention != 0U &&
                           InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) == 0);
        PPROCESSOR_HALT_ROUTINE haltFn = usePsci ? Np05jPsciC4HaltRoutine : Np05jWfiHaltRoutine;
        ULONGLONG psciParam = SM8750_PSCI_C4_RET;
        LONG cpuBit = 0L;
        if (usePsci && cpu != NULL && cpu->CpuIndex < NP_S0IX_CPUS) {
            if (gEnablePdcWakeupTime != 0U) {
                ULONGLONG ctl = 0ULL, cval = 0ULL;
                __asm__ __volatile__("mrs %0, cntv_ctl_el0" : "=r"(ctl));
                if ((ctl & 3ULL) == 1ULL) { /* ENABLE=1 && IMASK=0 */
                    __asm__ __volatile__("mrs %0, cntv_cval_el0" : "=r"(cval));
                    gCpuNextWakeupTicks[cpu->CpuIndex] = cval;
                } else {
                    gCpuNextWakeupTicks[cpu->CpuIndex] = 0x00FFFFFFFFFFFFFFULL;
                }
            }
            cpuBit = (1L << cpu->CpuIndex);
            LONG idleMask = InterlockedOr(&gPsciIdleCpuMask, cpuBit) | cpuBit;
            LONG clusterMask = (cpu->Domain == 0U) ? 0x3FL : 0xC0L;
            if (psciCl5Active &&
                (ex->ProcessorState == 2U || ex->PlatformState == 0U) &&
                (idleMask & clusterMask) == clusterMask) {
                if (ex->PlatformState == 0U &&
                    gEnablePsciDeepIdle >= 2U &&
                    InterlockedCompareExchange(&gPsciSs3AutoDisabled, 0, 0) == 0 &&
                    (idleMask & 0xFFL) == 0xFFL &&
                    InterlockedCompareExchange(&gModernStandbyActive, 0, 0) != 0) {
                    psciParam = SM8750_PSCI_SS3_APPS_PC;
                    if (gEnablePdcWakeupTime != 0U && gRpmhDrv2Base != NULL) {
                        ULONGLONG now = _ReadStatusReg(ARM64_CNTVCT_EL0);
                        ULONGLONG minWake = 0x00FFFFFFFFFFFFFFULL;
                        for (ULONG ci = 0U; ci < NP_S0IX_CPUS; ci++) {
                            ULONGLONG cw = gCpuNextWakeupTicks[ci];
                            if (cw < minWake) {
                                minWake = cw;
                            }
                        }
                        if (minWake == 0x00FFFFFFFFFFFFFFULL) {
                            minWake = now + (19200000ULL * 30ULL); /* +30s safety cap if no timer armed */
                        }
                        if (minWake > now) {
                            ULONG lo = (ULONG)(minWake & 0xFFFFFFFFULL);
                            ULONG hi = (ULONG)(((minWake >> 32) & 0x00FFFFFFULL) | 0x80000000ULL);
                            PUCHAR drv2 = (PUCHAR)gRpmhDrv2Base;
                            /* Exact SM8750P qcom_rpmh.ko rpmh_rsc_write_next_wakeup order: LO (+0x40) FIRST, HI|BIT31 (+0x38) SECOND */
                            WRITE_REGISTER_ULONG((PULONG)(drv2 + 0x40U), lo);
                            WRITE_REGISTER_ULONG((PULONG)(drv2 + 0x38U), hi);
                            __asm__ __volatile__("dsb sy" ::: "memory");
                            InterlockedIncrement(&gPdcWakeupWriteCount);
                            InterlockedExchange(&gPdcWakeupLastDeltaMs, (LONG)((minWake - now) / 19200ULL));
                            InterlockedExchange(&gPdcWakeupLastHi, (LONG)hi);
                            InterlockedExchange(&gPdcWakeupLastLo, (LONG)lo);
                        }
                    }
                } else {
                    psciParam = SM8750_PSCI_CL5_RET_PLL_OFF;
                }
            }
        } else if (usePsci && ex->PlatformState == 0U && psciCl5Active) {
            psciParam = (gEnablePsciDeepIdle >= 2U &&
                         InterlockedCompareExchange(&gPsciSs3AutoDisabled, 0, 0) == 0 &&
                         InterlockedCompareExchange(&gModernStandbyActive, 0, 0) != 0)
                ? SM8750_PSCI_SS3_APPS_PC
                : SM8750_PSCI_CL5_RET_PLL_OFF;
        }
        PVOID haltCtx = usePsci ? (PVOID)(ULONG_PTR)psciParam : NULL;
        if (cpu != NULL) {
            cpu->IdleExecCount++;
        } else {
            InterlockedIncrement(&gPpmIdleExecCount);
        }
        if (gKernelInfo.ProcessorHalt != NULL) {
            ex->Status = gKernelInfo.ProcessorHalt(
                PROCESSOR_HALT_CACHE_COHERENT | PROCESSOR_HALT_CONTEXT_RETAINED,
                haltCtx,
                haltFn
            );
        } else {
            ex->Status = haltFn(haltCtx);
        }
        if (cpuBit != 0L) {
            if (gEnablePdcWakeupTime != 0U && cpu != NULL && cpu->CpuIndex < NP_S0IX_CPUS) {
                gCpuNextWakeupTicks[cpu->CpuIndex] = 0x00FFFFFFFFFFFFFFULL;
            }
            InterlockedAnd(&gPsciIdleCpuMask, ~cpuBit);
        }
#ifdef NP05J_COORD_S0IX
        NpCoordEnd(&window, NT_SUCCESS(ex->Status));
#else
        NpStdCoordEnd(&stdWindow, NT_SUCCESS(ex->Status));
#endif
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_PARK_SELECTION: {
        PPEP_PPM_PARK_SELECTION ps = (PPEP_PPM_PARK_SELECTION)Data;
        NP05J_PARK_POLICY_CTX parkCtx;
        C_ASSERT(NP05J_PARK_PREF_NONE     == PROCESSOR_PARK_PREFERENCE_NONE);
        C_ASSERT(NP05J_PARK_PREF_PARKED   == PROCESSOR_PARK_PREFERENCE_PARKED);
        C_ASSERT(NP05J_PARK_PREF_UNPARKED == PROCESSOR_PARK_PREFERENCE_UNPARKED);
        parkCtx.LockIntSteerNoPark = gLockIntSteerNoPark;
        parkCtx.EffectiveProfile   = (uint32_t)InterlockedCompareExchange(&gPerfProfile, 0, 0);
        parkCtx.WinEffectiveMode   = (uint32_t)InterlockedCompareExchange(&gWinEffectiveMode, 0, 0);
        parkCtx.GameSwitchActive   = (InterlockedCompareExchange(&gGameSwitchActive, 0, 0) != 0) ? 1U : 0U;
        parkCtx.IsDcPower          = (InterlockedCompareExchange(&gIsDcPower, 0, 0) != 0) ? 1U : 0U;
        parkCtx.Constrained        = (InterlockedCompareExchange(&gDom[0].ThermalCapPct, 0, 0) <= 80 ||
                                      InterlockedCompareExchange(&gDom[1].ThermalCapPct, 0, 0) <= 75) ? 1U : 0U;
        parkCtx.BclCritical        = (InterlockedCompareExchange(&gBclCriticalActive, 0, 0) != 0) ? 1U : 0U;
        parkCtx.DisplayOff         = (InterlockedCompareExchange(&gModernStandbyActive, 0, 0) != 0) ? 1U : 0U;
        if (ps->Processors != NULL) {
            for (ULONG i = 0; i < ps->Count; i++) {
                PNP05J_PEP_CPU pCpu = Np05jHandleToCpu(ps->Processors[i].Processor);
                if (pCpu != NULL) {
                    ps->Processors[i].PepPreference = (UCHAR)NpPpmSelectCoreParkPreference(
                        pCpu->CpuIndex, pCpu->Domain, &parkCtx);
                } else {
                    ps->Processors[i].PepPreference = (gLockIntSteerNoPark != 0U)
                        ? PROCESSOR_PARK_PREFERENCE_UNPARKED
                        : PROCESSOR_PARK_PREFERENCE_NONE;
                }
            }
        }
        InterlockedIncrement(&gPpmParkSelCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_PARK_SELECTION_V2: {
        PPEP_PPM_PARK_SELECTION_V2 ps = (PPEP_PPM_PARK_SELECTION_V2)Data;
        NP05J_PARK_POLICY_CTX parkCtx;
        parkCtx.LockIntSteerNoPark = gLockIntSteerNoPark;
        parkCtx.EffectiveProfile   = (uint32_t)InterlockedCompareExchange(&gPerfProfile, 0, 0);
        parkCtx.WinEffectiveMode   = (uint32_t)InterlockedCompareExchange(&gWinEffectiveMode, 0, 0);
        parkCtx.GameSwitchActive   = (InterlockedCompareExchange(&gGameSwitchActive, 0, 0) != 0) ? 1U : 0U;
        parkCtx.IsDcPower          = (InterlockedCompareExchange(&gIsDcPower, 0, 0) != 0) ? 1U : 0U;
        parkCtx.Constrained        = (InterlockedCompareExchange(&gDom[0].ThermalCapPct, 0, 0) <= 80 ||
                                      InterlockedCompareExchange(&gDom[1].ThermalCapPct, 0, 0) <= 75) ? 1U : 0U;
        parkCtx.BclCritical        = (InterlockedCompareExchange(&gBclCriticalActive, 0, 0) != 0) ? 1U : 0U;
        parkCtx.DisplayOff         = (InterlockedCompareExchange(&gModernStandbyActive, 0, 0) != 0) ? 1U : 0U;
        if (ps->Processors != NULL) {
            for (ULONG i = 0; i < ps->Count; i++) {
                PNP05J_PEP_CPU pCpu = Np05jHandleToCpu(ps->Processors[i].Processor);
                if (pCpu != NULL) {
                    ps->Processors[i].PepPreference = (UCHAR)NpPpmSelectCoreParkPreference(
                        pCpu->CpuIndex, pCpu->Domain, &parkCtx);
                } else {
                    ps->Processors[i].PepPreference = (gLockIntSteerNoPark != 0U)
                        ? PROCESSOR_PARK_PREFERENCE_UNPARKED
                        : PROCESSOR_PARK_PREFERENCE_NONE;
                }
            }
        }
        InterlockedIncrement(&gPpmParkSelCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_PARK_MASK: {
        PPEP_PPM_PARK_MASK pm = (PPEP_PPM_PARK_MASK)Data;
        ULONG mask = 0U;
        if (pm->Processors != NULL) {
            for (ULONG i = 0; i < pm->Count; i++) {
                PNP05J_PEP_CPU pCpu = Np05jHandleToCpu(pm->Processors[i].Processor);
                if (pCpu != NULL && pm->Processors[i].Parked) {
                    mask |= (1U << pCpu->CpuIndex);
                }
            }
        }
        {
            uint32_t effMask = 0U;
            if (gNativeCoreReady) {
                (void)NpPpmSetParkMask(&gCorePpm, mask, &effMask);
            }
        }
        LONG prevMask = InterlockedExchange(&gPpmParkedMask, (LONG)mask);
        InterlockedIncrement(&gPpmParkMaskCount);
        /* v6.14.0.0: Drop parked Prime domain (CPU6..7 = 0xC0) to MinFreqMhz (1017 MHz) and
         * restore OsRequestedMhz immediately when either Prime core unparks. */
        if (gDisablePpmForCpc == 0U && InterlockedCompareExchange(&gScmiPepReady, 0, 0) != 0 &&
            gDom[1].Ready && gDom[1].SetReg != NULL) {
            BOOLEAN wasPrimeParked = (((ULONG)prevMask & 0xC0U) == 0xC0U);
            BOOLEAN nowPrimeParked = ((mask & 0xC0U) == 0xC0U);
            if (nowPrimeParked) {
                Np05jApplyScmiDomainFreqMhz(1U, gDom[1].MinFreqMhz);
                if (!wasPrimeParked) {
                    InterlockedExchange(&gDdrRescanNeeded, 1);
                }
            } else if (wasPrimeParked) {
                LONG osReq1 = InterlockedCompareExchange(&gDom[1].OsRequestedMhz, 0, 0);
                ULONG restoreMhz = (osReq1 > 0) ? (ULONG)osReq1 : gDom[1].NominalFreqMhz;
                Np05jApplyScmiDomainFreqMhz(1U, restoreMhz);
                InterlockedExchange(&gDdrRescanNeeded, 1);
            }
        }
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_IDLE_COMPLETE:
    case PEP_NOTIFY_PPM_PERF_CHECK_COMPLETE:
        handled = TRUE;
        break;

    case PEP_NOTIFY_PPM_ENTER_SYSTEM_STATE: {
        PPEP_PPM_ENTER_SYSTEM_STATE ess = (PPEP_PPM_ENTER_SYSTEM_STATE)Data;
#ifdef NP05J_COORD_S0IX
        if (ess->TargetState == PowerSystemShutdown) {
            NpCoordShutdown();
#ifdef NP05J_V311
            if (NpCoordCommitRestart()) Np05jFinalSystemReset();
#endif
        }
#else
        if (ess != NULL && ess->TargetState >= PowerSystemShutdown) {
            InterlockedExchange(&gSystemShutdownActive, 1);
            KeCancelTimer(&gShutdownWdogTimer);
            NpStdCoordOffline();
            Np05jCancelDdrDpcAndTimer();
        } else if (ess != NULL && ess->TargetState == PowerSystemHibernate) {
            /* Quiesce coordinated stats and DDR timer before hiberfil snapshot */
            NpStdCoordOffline();
            Np05jCancelDdrDpcAndTimer();
        }
        if (ess != NULL && ess->TargetState >= PowerSystemSleeping1) {
            Np05jPepParkSleepGpios();
        }
#ifndef NP05J_OLED_STANDBY
        /*
         * Track 1 (v6.2.0.0): On Windows Restart (PowerActionShutdownReset == 5)
         * AND Shutdown (PowerActionShutdownOff == 6 / PowerActionShutdown == 4),
         * PopInvokeSystemStateHandler invokes PEP_NOTIFY_PPM_ENTER_SYSTEM_STATE
         * AFTER NTFS/registry/Event 13/bootstat.dat/D3Final are flushed, and
         * IMMEDIATELY BEFORE HalpShutdownBroadcast -> HalpStopOtherProcessors ->
         * Gicv3ShutdownDistributor (which hangs under Gunyah EL2 on SM8750).
         * Issue PSCI_SYSTEM_RESET (0x84000009) or PSCI_SYSTEM_OFF (0x84000008)
         * with atomic single-CPU latch + IRQ mask + MPM_PS_HOLD (0x0C264000) fallback.
         */
        if (ess != NULL && ess->TargetState >= PowerSystemShutdown &&
            gEnablePepDirectPsciReset != 0U) {
            LONG rawAct = InterlockedCompareExchange(&gLastSystemShutdownAction, 0, 0);
            POWER_ACTION act = Np05jResolveFinalShutdownAction(rawAct);
            /* Drain pending UFS write-back cache / bootstat.dat writes before EL3 cuts power */
            __asm__ __volatile__("dsb sy\n\tisb" ::: "memory");
            KeStallExecutionProcessor(20000U);
            __asm__ __volatile__("dsb sy\n\tisb" ::: "memory");
            Np05jFinalSystemPowerAction(act);
        }
#endif
#endif
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_RESUME_FROM_SYSTEM_STATE:
        InterlockedExchange(&gSystemShutdownActive, 0);
        InterlockedExchange(&gFinalPowerActionIssued, 0);
        /* S4 resume resync: cold boot resets apps_rsc SLEEP TCS, GPU/Video/EVA CC, and RPMh stats */
        InterlockedExchange(&gDdrSleepTcsProgrammed, 0);
        gGpuClksGated   = FALSE;
        gGpuCxCollapsed = FALSE;
        gGpuCxVoteGpu0  = TRUE;
        gVideoPoweredOn = FALSE;
        gEvaPoweredOn   = FALSE;
#ifndef NP05J_COORD_S0IX
        NpStdCoordInit();
#endif
        Np05jPepRestoreSleepGpios();
        handled = TRUE;
        break;

    case PEP_NOTIFY_PPM_IS_PROCESSOR_HALTED: {
        PPEP_PPM_IS_PROCESSOR_HALTED h = (PPEP_PPM_IS_PROCESSOR_HALTED)Data;
        h->Halted = FALSE;
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_INITIATE_WAKE: {
        PPEP_PPM_INITIATE_WAKE w = (PPEP_PPM_INITIATE_WAKE)Data;
        w->NeedInterruptForCompletion = FALSE;
        handled = TRUE;
        break;
    }

    /* 2. OS-Driven SM8750 CPUCP SCMI FastChannel DVFS (Domain 0: 6x Perf, Domain 1: 2x Prime) */
    case PEP_NOTIFY_PPM_QUERY_PERF_CAPABILITIES: {
        if (!dvfsReady) break;
        PPEP_PPM_QUERY_PERF_CAPABILITIES pc = (PPEP_PPM_QUERY_PERF_CAPABILITIES)Data;
        pc->HighestPerformance         = gDom[dom].MaxFreqMhz;
        pc->NominalPerformance         = gDom[dom].NominalFreqMhz;
        pc->LowestNonlinearPerformance = gDom[dom].MinFreqMhz;
        pc->LowestPerformance          = gDom[dom].MinFreqMhz;
        pc->DomainId                   = dom;
        pc->DomainMembers              = (dom == 0U) ? 6U : 2U;
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_DOMAIN_INFO: {
        if (!dvfsReady) break;
        PPEP_PPM_QUERY_DOMAIN_INFO di = (PPEP_PPM_QUERY_DOMAIN_INFO)Data;
        di->DomainId                              = dom;
        di->CoordinationType                      = PROCESSOR_DOMAIN_COORDINATION_SW_ANY;
        di->IdleProcessorsDiscounted              = TRUE;
        di->SchedulerDirectedTransitionsSupported = TRUE;
        di->AffinitizePerfSet                     = FALSE;
        di->WorstCaseTransitionLatency            = 500U; /* 50 us in 100 ns units (SCMI FastChannel MMIO) */
        di->WorstCaseTransitionOverhead           = 50U;  /* 5 us */
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_DISCRETE_PERF_STATES: {
        if (!dvfsReady) break;
        PPEP_PPM_QUERY_DISCRETE_PERF_STATES dps = (PPEP_PPM_QUERY_DISCRETE_PERF_STATES)Data;
        ULONG n = (dps->Count < gDom[dom].StateCount) ? dps->Count : gDom[dom].StateCount;
        for (ULONG i = 0; i < n; i++) {
            RtlZeroMemory(&dps->States[i], sizeof(PEP_PROCESSOR_PERF_STATE));
            dps->States[i].Performance = gDom[dom].StateFreqMhz[i];
            dps->States[i].Frequency   = gDom[dom].StateFreqMhz[i];
        }
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_PERF_CONSTRAINTS: {
        if (!dvfsReady) break;
        PPEP_PPM_PERF_CONSTRAINTS c = (PPEP_PPM_PERF_CONSTRAINTS)Data;
        ULONG thermCap = (ULONG)InterlockedCompareExchange(&gDom[dom].ThermalCapPct, 0, 0);
        ULONG profCap  = (ULONG)InterlockedCompareExchange(&gProfDomCapPct[dom], 0, 0);
        ULONG profMax  = (ULONG)InterlockedCompareExchange(&gProfDomMaxMhz[dom], 0, 0);
        BOOLEAN bcl    = (InterlockedCompareExchange(&gBclCriticalActive, 0, 0) != 0);
        BOOLEAN sb     = (InterlockedCompareExchange(&gModernStandbyActive, 0, 0) != 0);
        uint32_t outCapMhz = gDom[dom].MaxFreqMhz, outFlrMhz = gDom[dom].MinFreqMhz;
        (void)Np05jApplyCpuDomainBoundsMhz(
            gDom[dom].MaxFreqMhz,
            gDom[dom].MinFreqMhz,
            gDom[dom].MaxFreqMhz,
            thermCap,
            profCap,
            profMax,
            0U,
            sb ? 1U : 0U,
            (dom == 0U) ? gStandbyPerfCapPct : gStandbyPrimeCapPct,
            bcl ? 1U : 0U,
            (dom == 0U) ? 75U : 65U,
            &outCapMhz,
            &outFlrMhz);
        ULONG guaranteed = outCapMhz;
        /* fxppm.sys 0x140031484 invariant: GuaranteedPerformanceLimit MUST stay <= NominalFreqMhz! */
        if (guaranteed > gDom[dom].NominalFreqMhz) {
            guaranteed = gDom[dom].NominalFreqMhz;
        }
        if (guaranteed < gDom[dom].MinFreqMhz) {
            guaranteed = gDom[dom].MinFreqMhz;
        }
        c->GuaranteedPerformanceLimit = guaranteed;
        c->LimitReasons               = ((thermCap < 100U && !sb && !bcl) ? PERFORMANCE_LIMIT_THERMAL : 0U) |
                                        ((bcl || sb || profCap < 100U) ? PERFORMANCE_LIMIT_POWER : 0U);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_PERF_EPP_SUPPORT: {
        PPEP_PPM_QUERY_PERF_EPP_SUPPORT epp = (PPEP_PPM_QUERY_PERF_EPP_SUPPORT)Data;
        epp->EnergyPerformancePreferenceSupported = FALSE;
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_AUTONOMOUS_SUPPORT: {
        PPEP_PPM_QUERY_PERF_AUTONOMOUS_SUPPORT aut = (PPEP_PPM_QUERY_PERF_AUTONOMOUS_SUPPORT)Data;
        aut->AutonomousCapability = PROCESSOR_AUTONOMOUS_CAPABILITY_UNSUPPORTED;
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_PROVISIONING_SOC_IDENTIFIER: {
        PPEP_PPM_PROVISIONING_SOC_IDENTIFIER soc =
            (PPEP_PPM_PROVISIONING_SOC_IDENTIFIER)Data;
        USHORT reqBytes = gProvisioningSocIdBytes;
        if (soc->Length == 0U || soc->SocIdentifier == NULL) {
            /* Size probe: return exact UTF-16LE byte count (matches qcpep8480.sys @ 0xb9ec4..0xb9ee0) */
            soc->Length = reqBytes;
            InterlockedIncrement(&gPpmNotifyOtherCount);
            handled = TRUE;
            break;
        }
        if (soc->Length < reqBytes) {
            soc->Length = reqBytes;
            handled = FALSE;
            break;
        }
        RtlCopyMemory(soc->SocIdentifier, gProvisioningSocId, reqBytes);
        if (soc->Length >= (USHORT)(reqBytes + sizeof(WCHAR))) {
            soc->SocIdentifier[reqBytes / sizeof(WCHAR)] = L'\0';
        }
        soc->Length = reqBytes;
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_PERF_SET_STATE: {
        if (!dvfsReady) break;
        PPEP_PPM_PERF_SET_STATE ps = (PPEP_PPM_PERF_SET_STATE)Data;
        ULONG idx = ps->DesiredPerformanceState;
        if (idx >= gDom[dom].StateCount) {
            idx = gDom[dom].StateCount - 1U;
        }
        ULONG reqMhz = gDom[dom].StateFreqMhz[idx];
        InterlockedIncrement(&gPpmPerfSetCount);
        InterlockedExchange(&gDom[dom].OsRequestedMhz, (LONG)reqMhz);
        Np05jApplyScmiDomainFreqMhz(dom, reqMhz);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_PERF_SET: {
        if (!dvfsReady) break;
        PPEP_PPM_PERF_SET ps = (PPEP_PPM_PERF_SET)Data;
        ULONG desired = ps->DesiredPerformance;
        if (desired < ps->MinimumPerformance) desired = ps->MinimumPerformance;
        if (ps->MaximumPerformance > 0 && desired > ps->MaximumPerformance) {
            desired = ps->MaximumPerformance;
        }
        InterlockedIncrement(&gPpmPerfSetCount);
        InterlockedExchange(&gDom[dom].OsRequestedMhz, (LONG)desired);
        Np05jApplyScmiDomainFreqMhz(dom, desired);
        handled = TRUE;
        break;
    }

    /* 3. Hardware Frequency / Opt-in AMU Relative Performance Feedback Counter */
    case PEP_NOTIFY_PPM_QUERY_FEEDBACK_COUNTERS: {
        if (!dvfsReady) break;
        PPEP_PPM_QUERY_FEEDBACK_COUNTERS qf = (PPEP_PPM_QUERY_FEEDBACK_COUNTERS)Data;
        if (qf->Count >= 1U) {
            RtlZeroMemory(&qf->Counters[0], sizeof(PEP_PROCESSOR_FEEDBACK_COUNTER));
            if (gEnableAmuFeedback != 0U && gAmuSafe != 0U) {
                /* qcpep8480 0x14000f058: Affinitized + DiscountIdle relative AMU performance counter */
                qf->Counters[0].Affinitized  = 1;
                qf->Counters[0].Type         = PROCESSOR_FEEDBACK_TYPE_RELATIVE;
                qf->Counters[0].Counter      = PROCESSOR_FEEDBACK_COUNTER_PERFORMANCE;
                qf->Counters[0].DiscountIdle = 1;
                qf->Counters[0].NominalRate  = gDom[dom].NominalFreqMhz;
            } else {
                qf->Counters[0].Affinitized  = 0;
                qf->Counters[0].Type         = PROCESSOR_FEEDBACK_TYPE_INSTANTANEOUS;
                qf->Counters[0].Counter      = PROCESSOR_FEEDBACK_COUNTER_FREQUENCY;
                qf->Counters[0].DiscountIdle = 0;
                qf->Counters[0].NominalRate  = gDom[dom].NominalFreqMhz;
            }
        }
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_FEEDBACK_READ: {
        if (!dvfsReady) break;
        PPEP_PPM_FEEDBACK_READ fb = (PPEP_PPM_FEEDBACK_READ)Data;
        if (fb->CounterIndex != 0U) {
            break;
        }
        InterlockedIncrement(&gPpmFeedbackReadCount);
        if (gEnableAmuFeedback != 0U && gAmuSafe != 0U) {
            /* Exact qcpep8480 0x14008bbb0 AMU formula (overflow-safe for multi-year uptime):
             *   ActualCount  = AMEVCNTR00_EL0 (core cycles delivered)
             *   NominalCount = (AMEVCNTR01_EL0 / 192) * scale + ((AMEVCNTR01_EL0 % 192) * scale) / 192 */
            ULONG64 coreCycles = 0ULL;
            ULONG64 refTicks   = 0ULL;
            ULONG64 scale      = (ULONG64)gDom[dom].NominalFreqMhz * 10ULL;
            __asm__ __volatile__("mrs %0, S3_3_C13_C4_0" : "=r"(coreCycles));
            __asm__ __volatile__("mrs %0, S3_3_C13_C4_1" : "=r"(refTicks));
            fb->ActualCount  = coreCycles;
            fb->NominalCount = (refTicks / 192ULL) * scale + ((refTicks % 192ULL) * scale) / 192ULL;
        } else {
            fb->InstantaneousValue = (ULONG64)Np05jReadDomainCurMhz(dom);
        }
        handled = TRUE;
        break;
    }

    default:
        break;
    }

Done:
    if (handled && Notification < 64U) {
        ULONGLONG bit = (1ULL << Notification);
        if (((ULONGLONG)gPpmHandledMask & bit) == 0ULL) {
            InterlockedOr64(&gPpmHandledMask, (LONG64)bit);
        }
    }
    return handled;
}

/* =========================================================================
 * PEP_ACCEPT_ACPI_NOTIFICATION:
 * Decline ACPI device ownership so ACPI.sys handles standard _PS0/_PS3 cleanly.
 * ========================================================================= */
static
BOOLEAN
Np05jPepAcceptAcpiNotification(
    _In_ ULONG Notification,
    _Inout_ PVOID Data
    )
{
    if (Data == NULL) {
        return FALSE;
    }

    switch (Notification) {
    case PEP_NOTIFY_ACPI_PREPARE_DEVICE: {
        PPEP_ACPI_PREPARE_DEVICE prep = (PPEP_ACPI_PREPARE_DEVICE)Data;
        if (prep->AcpiDeviceName != NULL && gCoreAeobGraph.Valid) {
            CHAR acpiPath[NP05J_DPM_PATH_CAP];
            Np05jUnicodeToAscii64(prep->AcpiDeviceName, acpiPath);
            if (NpAeobFindDevice(&gCoreAeobGraph, acpiPath) != NULL) {
                InterlockedIncrement(&gAeobAcpiPrepHits);
            }
        }
        prep->DeviceAccepted = FALSE;
        prep->OutputFlags = PEP_ACPI_PREPARE_DEVICE_OUTPUT_FLAG_NONE;
        return TRUE;
    }
    case PEP_NOTIFY_ACPI_ABANDON_DEVICE: {
        PPEP_ACPI_ABANDON_DEVICE abandon = (PPEP_ACPI_ABANDON_DEVICE)Data;
        abandon->DeviceAccepted = FALSE;
        return TRUE;
    }
    case PEP_NOTIFY_ACPI_UNREGISTER_DEVICE:
        return TRUE;
    case PEP_NOTIFY_ACPI_WORK: {
        PPEP_WORK work = (PPEP_WORK)Data;
        work->NeedWork = FALSE;
        return TRUE;
    }
    default:
        return FALSE;
    }
}

static
VOID
LoadNp05jPepRegistryOverrides(
    _In_ WDFDRIVER Driver
    )
{
#ifdef NP05J_OLED_STANDBY
    /* This isolated build must not inherit experimental MMIO/PSCI choices
     * from a previous instance of the same boot-start service. */
    UNREFERENCED_PARAMETER(Driver);
    gEnablePsciC4Retention = gEnablePepDirectPsciReset = 0U;
    gEnableDynamicDdrRpmh = gStandbyDdrFloorEnable = 0U;
    gEnableAmuFeedback = gEnableCpussSleepStats = 0U;
    gGpuSlumberPepMode = gEnableGpuIcbScaling = gEnableVideoCcPep = gEnableEvaCcPep = gEnableDp0CcPep = 0U;
    gEnableSleepGpioPark = gEnableCoordS0ix = gEnableAossQmp = 0U;
    gRailArbiterDryRun = gLockIntSteerNoPark = 1U;
    gKep5CoreParkingOverride = NP05J_KEP5_OVERRIDE_FORCE_LOCK;
    gKep5AntiVgicActive = 0U;
#ifdef NP05J_COORD_S0IX
    /* Read explicit lab settings once before PoFx registration.
     * Missing, malformed or stale service settings leave coordination off. */
    WDFKEY key = NULL;
    if (NT_SUCCESS(WdfDriverOpenParametersRegistryKey(Driver, KEY_READ,
                    WDF_NO_OBJECT_ATTRIBUTES, &key)) && key) {
        UNICODE_STRING valueName;
        ULONG value = 0;
        RtlInitUnicodeString(&valueName, L"EnableCoordS0ix");
        if (NT_SUCCESS(WdfRegistryQueryULong(key, &valueName, &value)) && value == 1U)
            gEnableCoordS0ix = 1U;
#ifdef NP05J_V311
        value = 0;
        RtlInitUnicodeString(&valueName, L"EnablePepDirectPsciReset");
        if (NT_SUCCESS(WdfRegistryQueryULong(key, &valueName, &value)) && value == 1U)
            gEnablePepDirectPsciReset = 1U;
#endif
        WdfRegistryClose(key);
    }
#endif
#else
    WDFKEY key = NULL;
    if (!NT_SUCCESS(WdfDriverOpenParametersRegistryKey(Driver, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &key)) || key == NULL) {
        return;
    }
    UNICODE_STRING valName;
    ULONG val = 0;

    RtlInitUnicodeString(&valName, L"EnablePsciC4Retention");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnablePsciC4Retention = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"EnablePsciDeepIdle");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnablePsciDeepIdle = (val <= 2U) ? val : 0U;
    }
    RtlInitUnicodeString(&valName, L"DisablePpmForCpc");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gDisablePpmForCpc = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"EnableDynamicDdrRpmh");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnableDynamicDdrRpmh = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"GpuSlumberPepMode");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gGpuSlumberPepMode = (val <= 2U) ? val : 0U; /* Clamp invalid >2 safely to 0 */
    }
    RtlInitUnicodeString(&valName, L"EnableAmuFeedback");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnableAmuFeedback = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"EnableGpuIcbScaling");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnableGpuIcbScaling = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"EnableSleepGpioPark");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnableSleepGpioPark = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"StandbyPerfCapPct");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gStandbyPerfCapPct = (val <= 100U) ? val : 100U;
    }
    RtlInitUnicodeString(&valName, L"StandbyPrimeCapPct");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gStandbyPrimeCapPct = (val <= 100U) ? val : 100U;
    }
    RtlInitUnicodeString(&valName, L"StandbyDdrFloorEnable");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gStandbyDdrFloorEnable = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"SleepTcsZeroBcm");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gSleepTcsZeroBcm = (val <= 4U) ? val : 0U;
    }
    RtlInitUnicodeString(&valName, L"EnablePdcWakeupTime");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnablePdcWakeupTime = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"EnableSmemStatsDiag");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnableSmemStatsDiag = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"RailArbiterDryRun");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gRailArbiterDryRun = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"EnableCoordS0ix");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnableCoordS0ix = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"EnableAossQmp");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnableAossQmp = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"Kep5CoreParkingOverride");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gKep5CoreParkingOverride = (val <= NP05J_KEP5_OVERRIDE_FORCE_UNLOCK) ? val : NP05J_KEP5_OVERRIDE_AUTO;
    }
    RtlInitUnicodeString(&valName, L"EnableCpussSleepStats");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnableCpussSleepStats = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"EnablePepDirectPsciReset");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnablePepDirectPsciReset = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"EnableVideoCcPep");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnableVideoCcPep = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"EnableVideoDynamicClk");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnableVideoDynamicClk = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"VideoMaxPllMhz");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        if (val >= 720U && val <= 1600U) {
            gVideoMaxPllMhz = val;
        }
    }
    RtlInitUnicodeString(&valName, L"EnableEvaCcPep");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnableEvaCcPep = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"EvaMaxPllMhz");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        if (val >= 1050U && val <= 1650U) {
            gEvaMaxPllMhz = val;
        }
    }
    RtlInitUnicodeString(&valName, L"EnableDp0CcPep");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnableDp0CcPep = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"Dp0PepEnable");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnableDp0CcPep = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"EnableDispCcPep");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnableDispCcPep = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"EnableDispMdpClkScaling");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnableDispMdpClkScaling = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"DispMdpClkTargetMhz");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gDispMdpClkTargetMhz = (val <= 575U) ? val : 575U;
    }
    WdfRegistryClose(key);
#endif
}

static
VOID
Np05jMapPlatformMmioOnce(
    VOID
    )
{
    PHYSICAL_ADDRESS pa;

    InitCmdDbBcmAddresses();
    InitScmiFastChannelForPpm();
#ifndef NP05J_OLED_STANDBY
    Np05jPepMapSleepGpiosOnce();
#endif

    /* Map GCC_QUPV3_WRAP2_S6 RCG (0x0011E77C) for \_SB.UAR1 BT 3M/3.2M/4M clock switching */
    if (gUar1RcgPage == NULL) {
        pa.QuadPart = (LONGLONG)(SM8750_UAR1_RCG_PA & ~0xFFFULL);
        gUar1RcgPage = MmMapIoSpaceEx(pa, 0x1000U, PAGE_READWRITE | PAGE_NOCACHE);
        if (gUar1RcgPage != NULL) {
            gUar1RcgRegs = (volatile ULONG *)((PUCHAR)gUar1RcgPage + (SM8750_UAR1_RCG_PA & 0xFFFU));
            Np05jSnapshotUar1RcgRegs();
        }
    }

    /* Pre-map SM8750 MPM_PS_HOLD (0x0C264000) at PASSIVE_LEVEL for HIGH_LEVEL fallback */
    if (gPsHoldPage == NULL) {
        pa.QuadPart = (LONGLONG)SM8750_MPM_PS_HOLD_PA;
        gPsHoldPage = MmMapIoSpaceEx(pa, 0x1000U, PAGE_READWRITE | PAGE_NOCACHE);
    }

    /* Always map apps_rsc DRV 2 (XPU-validated) so arbitrated \Callback\Np05jRpmhSubmit works even with DryRun=1 */
    if (gRpmhDrv2Base == NULL &&
        NpXpuCheckMmioRange(NP05J_RPMH_DRV2_PHYS, NP05J_RPMH_DRV2_SIZE, true)) {
        pa.QuadPart = (LONGLONG)SM8750_APPS_RSC_DRV2;
        gRpmhDrv2Base = MmMapIoSpaceEx(pa, SM8750_APPS_RSC_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    }

    /* Map SM8750 GPU Power Architecture pages:
     * - Mode 0: GPU_CC & GCC mapped PAGE_READONLY | PAGE_NOCACHE (MMU-enforced zero writes!)
     * - Mode 1/2: GPU_CC & GCC mapped PAGE_READWRITE | PAGE_NOCACHE
     * - GX_CLKCTL (0x03D68000): ALWAYS PAGE_READONLY | PAGE_NOCACHE (GMU-owned telemetry) */
    if (gGpuCcPage == NULL || gGccGpuPage == NULL || gGxClkCtlRoPage == NULL) {
        ULONG ccProt = (gGpuSlumberPepMode >= 1U)
            ? (PAGE_READWRITE | PAGE_NOCACHE)
            : (PAGE_READONLY | PAGE_NOCACHE);
        PVOID ccPage  = NULL;
        PVOID gccPage = NULL;
        PVOID gxPage  = NULL;
        KIRQL oldIrql;

        if (gGpuCcPage == NULL) {
            pa.QuadPart = (LONGLONG)SM8750_GPU_CC_PAGE_PA;
            ccPage  = MmMapIoSpaceEx(pa, 0x1000U, ccProt);
        }
        if (gGccGpuPage == NULL) {
            pa.QuadPart = (LONGLONG)SM8750_GCC_GPU_PAGE_PA;
            gccPage = MmMapIoSpaceEx(pa, 0x1000U, ccProt);
        }
        if (gGxClkCtlRoPage == NULL) {
            pa.QuadPart = (LONGLONG)SM8750_GX_CLKCTL_PAGE_PA;
            gxPage  = MmMapIoSpaceEx(pa, 0x1000U, PAGE_READONLY | PAGE_NOCACHE);
        }

        KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
        if (gGpuCcPage == NULL) {
            gGpuCcPage = ccPage;
            ccPage = NULL;
        }
        if (gGccGpuPage == NULL) {
            gGccGpuPage = gccPage;
            gccPage = NULL;
        }
        if (gGxClkCtlRoPage == NULL) {
            gGxClkCtlRoPage = gxPage;
            gxPage = NULL;
        }
        gGpuCcWritable = (gGpuSlumberPepMode >= 1U && gGpuCcPage != NULL && gGccGpuPage != NULL) ? TRUE : FALSE;
        KeReleaseSpinLock(&gGpuPowerLock, oldIrql);

        if (ccPage  != NULL) MmUnmapIoSpace(ccPage,  0x1000U);
        if (gccPage != NULL) MmUnmapIoSpace(gccPage, 0x1000U);
        if (gxPage  != NULL) MmUnmapIoSpace(gxPage,  0x1000U);
    }

    /* Opt-in SM8750 Iris VPU35 VIDEO_CC @ 0x0AAF0000 + GCC_VIDEO @ 0x00132000 + WRAPPER @ 0x0AAB0000 + CPU_CS @ 0x0AAA0000 + AON @ 0x0AAE0000 + VCODEC_QOS @ 0x0AA13000 */
    if (gEnableVideoCcPep != 0U &&
        (gGccVideoPage == NULL || gVideoCcPage == NULL || gIrisWrapperPage == NULL ||
         gIrisCpuCsPage == NULL || gIrisAonPage == NULL || gIrisVcodecQosPage == NULL)) {
        PVOID vGcc = NULL;
        PVOID vCc  = NULL;
        PVOID vWrp = NULL;
        PVOID vCpu = NULL;
        PVOID vAon = NULL;
        PVOID vQos = NULL;
        KIRQL oldIrql;

        if (gGccVideoPage == NULL) {
            pa.QuadPart = (LONGLONG)SM8750_GCC_VIDEO_PAGE_PA;
            vGcc = MmMapIoSpaceEx(pa, SM8750_GCC_VIDEO_PAGE_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
        }
        if (gVideoCcPage == NULL) {
            pa.QuadPart = (LONGLONG)SM8750_VIDEO_CC_PA;
            vCc = MmMapIoSpaceEx(pa, SM8750_VIDEO_CC_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
        }
        if (gIrisWrapperPage == NULL) {
            pa.QuadPart = (LONGLONG)SM8750_IRIS_WRAPPER_PA;
            vWrp = MmMapIoSpaceEx(pa, SM8750_IRIS_WRAPPER_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
        }
        if (gIrisCpuCsPage == NULL) {
            pa.QuadPart = (LONGLONG)SM8750_IRIS_CPU_CS_PA;
            vCpu = MmMapIoSpaceEx(pa, SM8750_IRIS_CPU_CS_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
        }
        if (gIrisAonPage == NULL) {
            pa.QuadPart = (LONGLONG)SM8750_IRIS_AON_WRAPPER_PA;
            vAon = MmMapIoSpaceEx(pa, SM8750_IRIS_AON_WRAPPER_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
        }
        if (gIrisVcodecQosPage == NULL) {
            pa.QuadPart = (LONGLONG)SM8750_IRIS_VCODEC_QOS_PA;
            vQos = MmMapIoSpaceEx(pa, SM8750_IRIS_VCODEC_QOS_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
        }

        KeAcquireSpinLock(&gVideoPowerLock, &oldIrql);
        if (gGccVideoPage == NULL) {
            gGccVideoPage = vGcc;
            vGcc = NULL;
        }
        if (gVideoCcPage == NULL) {
            gVideoCcPage = vCc;
            vCc = NULL;
        }
        if (gIrisWrapperPage == NULL) {
            gIrisWrapperPage = vWrp;
            vWrp = NULL;
        }
        if (gIrisCpuCsPage == NULL) {
            gIrisCpuCsPage = vCpu;
            vCpu = NULL;
        }
        if (gIrisAonPage == NULL) {
            gIrisAonPage = vAon;
            vAon = NULL;
        }
        if (gIrisVcodecQosPage == NULL) {
            gIrisVcodecQosPage = vQos;
            vQos = NULL;
        }
        /* Pre-power-on Iris VPU35 BEFORE GPU0 DxgkDdiStartDevice -> VedInitVideoCore runs
         * (dxgkrnl only calls PoFxRegisterDevice AFTER DxgkDdiStartDevice returns!). */
        if (gGccVideoPage != NULL && gVideoCcPage != NULL && !gVideoPoweredOn) {
            Np05jVideoLogEventLocked(0x0AU, 0U, 0U);
            Np05jVideoPowerUpLocked();
        }
        KeReleaseSpinLock(&gVideoPowerLock, oldIrql);

        if (vGcc != NULL) MmUnmapIoSpace(vGcc, SM8750_GCC_VIDEO_PAGE_SIZE);
        if (vCc  != NULL) MmUnmapIoSpace(vCc,  SM8750_VIDEO_CC_SIZE);
        if (vWrp != NULL) MmUnmapIoSpace(vWrp, SM8750_IRIS_WRAPPER_SIZE);
        if (vCpu != NULL) MmUnmapIoSpace(vCpu, SM8750_IRIS_CPU_CS_SIZE);
        if (vAon != NULL) MmUnmapIoSpace(vAon, SM8750_IRIS_AON_WRAPPER_SIZE);
        if (vQos != NULL) MmUnmapIoSpace(vQos, SM8750_IRIS_VCODEC_QOS_SIZE);
    }

    /* SM8750 EVA (ACPI\QCOM0FD7): pre-map GCC_EVA @ 0x0019F000 + EVA_CC @ 0x0ABF0000 + EVA_WRAPPER @ 0x0ABB0000
     * (XPU-validated; hardware stays unpowered with zero idle draw until \_SB.EVA0 registers with PoFx). */
    if (gEnableEvaCcPep != 0U &&
        (gGccEvaPage == NULL || gEvaCcPage == NULL || gEvaWrapperPage == NULL)) {
        PVOID eGcc = NULL;
        PVOID eCc  = NULL;
        PVOID eWrp = NULL;
        KIRQL oldIrql;

        if (gGccEvaPage == NULL && NpXpuCheckMmioRange(SM8750_GCC_EVA_PAGE_PA, SM8750_GCC_EVA_PAGE_SIZE, true)) {
            pa.QuadPart = (LONGLONG)SM8750_GCC_EVA_PAGE_PA;
            eGcc = MmMapIoSpaceEx(pa, SM8750_GCC_EVA_PAGE_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
        }
        if (gEvaCcPage == NULL && NpXpuCheckMmioRange(SM8750_EVA_CC_PA, SM8750_EVA_CC_SIZE, true)) {
            pa.QuadPart = (LONGLONG)SM8750_EVA_CC_PA;
            eCc = MmMapIoSpaceEx(pa, SM8750_EVA_CC_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
        }
        if (gEvaWrapperPage == NULL && NpXpuCheckMmioRange(SM8750_EVA_WRAPPER_PA, SM8750_EVA_WRAPPER_SIZE, true)) {
            pa.QuadPart = (LONGLONG)SM8750_EVA_WRAPPER_PA;
            eWrp = MmMapIoSpaceEx(pa, SM8750_EVA_WRAPPER_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
        }

        KeAcquireSpinLock(&gEvaPowerLock, &oldIrql);
        if (gGccEvaPage == NULL) {
            gGccEvaPage = eGcc;
            eGcc = NULL;
        }
        if (gEvaCcPage == NULL) {
            gEvaCcPage = eCc;
            eCc = NULL;
        }
        if (gEvaWrapperPage == NULL) {
            gEvaWrapperPage = eWrp;
            eWrp = NULL;
        }
        KeReleaseSpinLock(&gEvaPowerLock, oldIrql);

        if (eGcc != NULL) MmUnmapIoSpace(eGcc, SM8750_GCC_EVA_PAGE_SIZE);
        if (eCc  != NULL) MmUnmapIoSpace(eCc,  SM8750_EVA_CC_SIZE);
        if (eWrp != NULL) MmUnmapIoSpace(eWrp, SM8750_EVA_WRAPPER_SIZE);
    }

    /* SM8750 DP0 / DISP_CC / GCC_USB3 / QMP 3nm Combo PHY:
     * DISP_CC + GCC_USB3 + USB3_PHY_GDSC + TCSR_USB3_CLKREF mapped RW|NC when gEnableDp0CcPep!=0
     * for GPU0 Comp #8 (EXTERNAL1) power/clock management; DP0_AHB & QMP_COM remain strictly RO|NC. */
    if (gDispCcPage == NULL || gDp0AhbPage == NULL || gGccUsb3Page == NULL || gQmpDpComPage == NULL ||
        (gEnableDp0CcPep != 0U && (gGccUsb3PhyPage == NULL || gTcsrUsb3ClkrefPage == NULL))) {
        PVOID dCc     = NULL;
        PVOID dDp0    = NULL;
        PVOID dUsb    = NULL;
        PVOID dQmp    = NULL;
        PVOID dPhyGd  = NULL;
        PVOID dTcsr   = NULL;
        BOOLEAN dCcWr  = FALSE;
        BOOLEAN dUsbWr = FALSE;
        KIRQL oldIrql;

        if (gDispCcPage == NULL) {
            if ((gEnableDp0CcPep != 0U || (gEnableDispCcPep != 0U && gDispMdpClkTargetMhz != 0U)) &&
                NpXpuCheckMmioRange(SM8750_DISP_CC_PA, SM8750_DISP_CC_SIZE, true)) {
                pa.QuadPart = (LONGLONG)SM8750_DISP_CC_PA;
                dCc = MmMapIoSpaceEx(pa, SM8750_DISP_CC_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
                dCcWr = (dCc != NULL);
            } else if (NpXpuCheckMmioRange(SM8750_DISP_CC_PA, SM8750_DISP_CC_SIZE, false)) {
                pa.QuadPart = (LONGLONG)SM8750_DISP_CC_PA;
                dCc = MmMapIoSpaceEx(pa, SM8750_DISP_CC_SIZE, PAGE_READONLY | PAGE_NOCACHE);
            }
        }
        /* v6.21: Map disp_crm (0x0AF21000, 0x9000 B) RO by default (RW only when EnableDispMdpClkScaling != 0) */
        if (gDispCrmPage == NULL) {
            PVOID crmMap = NULL;
            BOOLEAN crmWr = FALSE;
            if (gEnableDispMdpClkScaling != 0U && NpXpuCheckMmioRange(SM8750_DISP_CRM_PA, SM8750_DISP_CRM_SIZE, true)) {
                pa.QuadPart = (LONGLONG)SM8750_DISP_CRM_PA;
                crmMap = MmMapIoSpaceEx(pa, SM8750_DISP_CRM_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
                crmWr = (crmMap != NULL);
            } else if (NpXpuCheckMmioRange(SM8750_DISP_CRM_PA, SM8750_DISP_CRM_SIZE, false)) {
                pa.QuadPart = (LONGLONG)SM8750_DISP_CRM_PA;
                crmMap = MmMapIoSpaceEx(pa, SM8750_DISP_CRM_SIZE, PAGE_READONLY | PAGE_NOCACHE);
            }
            if (crmMap != NULL) {
                gDispCrmPage     = crmMap;
                gDispCrmWritable = crmWr;
            }
        }
        if (gDp0AhbPage == NULL && NpXpuCheckMmioRange(SM8750_DP0_AHB_PA, SM8750_DP0_AHB_SIZE, false)) {
            pa.QuadPart = (LONGLONG)SM8750_DP0_AHB_PA;
            dDp0 = MmMapIoSpaceEx(pa, SM8750_DP0_AHB_SIZE, PAGE_READONLY | PAGE_NOCACHE);
        }
        if (gGccUsb3Page == NULL) {
            if (gEnableDp0CcPep != 0U && NpXpuCheckMmioRange(SM8750_GCC_USB3_PAGE_PA, SM8750_GCC_USB3_PAGE_SIZE, true)) {
                pa.QuadPart = (LONGLONG)SM8750_GCC_USB3_PAGE_PA;
                dUsb = MmMapIoSpaceEx(pa, SM8750_GCC_USB3_PAGE_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
                dUsbWr = (dUsb != NULL);
            } else if (NpXpuCheckMmioRange(SM8750_GCC_USB3_PAGE_PA, SM8750_GCC_USB3_PAGE_SIZE, false)) {
                pa.QuadPart = (LONGLONG)SM8750_GCC_USB3_PAGE_PA;
                dUsb = MmMapIoSpaceEx(pa, SM8750_GCC_USB3_PAGE_SIZE, PAGE_READONLY | PAGE_NOCACHE);
            }
        }
        if (gQmpDpComPage == NULL && NpXpuCheckMmioRange(SM8750_QMP_DP_COM_PA, SM8750_QMP_DP_COM_SIZE, false)) {
            pa.QuadPart = (LONGLONG)SM8750_QMP_DP_COM_PA;
            dQmp = MmMapIoSpaceEx(pa, SM8750_QMP_DP_COM_SIZE, PAGE_READONLY | PAGE_NOCACHE);
        }
        if (gEnableDp0CcPep != 0U && gGccUsb3PhyPage == NULL &&
            NpXpuCheckMmioRange(SM8750_GCC_USB3_PHY_GDSC_PAGE_PA, SM8750_GCC_USB3_PHY_GDSC_PAGE_SIZE, true)) {
            pa.QuadPart = (LONGLONG)SM8750_GCC_USB3_PHY_GDSC_PAGE_PA;
            dPhyGd = MmMapIoSpaceEx(pa, SM8750_GCC_USB3_PHY_GDSC_PAGE_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
        }
        if (gEnableDp0CcPep != 0U && gTcsrUsb3ClkrefPage == NULL &&
            NpXpuCheckMmioRange(SM8750_TCSR_USB3_CLKREF_PAGE_PA, SM8750_TCSR_USB3_CLKREF_PAGE_SIZE, true)) {
            pa.QuadPart = (LONGLONG)SM8750_TCSR_USB3_CLKREF_PAGE_PA;
            dTcsr = MmMapIoSpaceEx(pa, SM8750_TCSR_USB3_CLKREF_PAGE_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
        }

        KeAcquireSpinLock(&gDpStatsLock, &oldIrql);
        if (gDispCcPage == NULL)         { gDispCcPage = dCc;            gDispCcWritable  = dCcWr;  dCc    = NULL; }
        if (gDp0AhbPage == NULL)         { gDp0AhbPage = dDp0;           dDp0             = NULL; }
        if (gGccUsb3Page == NULL)        { gGccUsb3Page = dUsb;          gGccUsb3Writable = dUsbWr; dUsb   = NULL; }
        if (gQmpDpComPage == NULL)       { gQmpDpComPage = dQmp;         dQmp             = NULL; }
        if (gGccUsb3PhyPage == NULL)     { gGccUsb3PhyPage = dPhyGd;     dPhyGd           = NULL; }
        if (gTcsrUsb3ClkrefPage == NULL) { gTcsrUsb3ClkrefPage = dTcsr;  dTcsr            = NULL; }
        KeReleaseSpinLock(&gDpStatsLock, oldIrql);

        if (dCc    != NULL) MmUnmapIoSpace(dCc,    SM8750_DISP_CC_SIZE);
        if (dDp0   != NULL) MmUnmapIoSpace(dDp0,   SM8750_DP0_AHB_SIZE);
        if (dUsb   != NULL) MmUnmapIoSpace(dUsb,   SM8750_GCC_USB3_PAGE_SIZE);
        if (dQmp   != NULL) MmUnmapIoSpace(dQmp,   SM8750_QMP_DP_COM_SIZE);
        if (dPhyGd != NULL) MmUnmapIoSpace(dPhyGd, SM8750_GCC_USB3_PHY_GDSC_PAGE_SIZE);
        if (dTcsr  != NULL) MmUnmapIoSpace(dTcsr,  SM8750_TCSR_USB3_CLKREF_PAGE_SIZE);
    }

    Np05jInitNativeCoreOnce();
    Np05jApplyDispMdpClkTarget();
}

static
NTSTATUS
Np05jPepRegisterWithPoFxGlobal(
    _In_ ULONG SourceTag
    )
{
    PEP_INFORMATION pepInfo;
    NTSTATUS status;

    if (InterlockedCompareExchange(&gPepRegistered, 0, 0) != 0) {
        return STATUS_SUCCESS;
    }
    if (InterlockedCompareExchange(&gPepRegInProgress, 1, 0) != 0) {
        return STATUS_SUCCESS;
    }
    if (InterlockedCompareExchange(&gPepRegistered, 0, 0) != 0) {
        InterlockedExchange(&gPepRegInProgress, 0);
        return STATUS_SUCCESS;
    }

    RtlZeroMemory(&pepInfo, sizeof(pepInfo));
    pepInfo.Version                     = PEP_INFORMATION_VERSION;
    pepInfo.Size                        = sizeof(pepInfo);
    pepInfo.AcceptDeviceNotification    = Np05jPepAcceptDeviceNotification;
    pepInfo.AcceptAcpiNotification      = Np05jPepAcceptAcpiNotification;
    pepInfo.AcceptProcessorNotification = Np05jPepAcceptProcessorNotification;

    RtlZeroMemory(&gKernelInfo, sizeof(gKernelInfo));
    gKernelInfo.Version = PEP_KERNEL_INFORMATION_VERSION;
    gKernelInfo.Size    = sizeof(gKernelInfo);

    status = PoFxRegisterPluginEx(&pepInfo, PEP_FLAG_WORKER_CONCURRENCY, &gKernelInfo);
    gPoFxRegStatus = (LONG)status;
    gPoFxRegSource = SourceTag;

    if (NT_SUCCESS(status)) {
        InterlockedExchange(&gPepRegistered, 1);
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[qcpep8750] v6.15.0.0 PoFxRegisterPluginEx(src=%lu) OK (SCMI=%ld C4=%lu DeepIdle=%lu PsciVer=0x%08lX SetMode=%ld PsciFeat=%ld/%ld/%ld CPC=%lu DynDDR=%lu DryRun=%lu S0ix=%lu QMP=%lu KEP5=%lu(mbx=%lu/%lu,ovr=%lu) NoPark=%lu AeoB=%lu(devs=%lu) GpuMode=%lu AMU=%lu/%lu SocStats=%lu PsciRst=%lu UAR1_RCG=%p)\n",
            SourceTag, gScmiPepReady, gEnablePsciC4Retention, gEnablePsciDeepIdle,
            (ULONG)InterlockedCompareExchange(&gPsciVersion, 0, 0),
            InterlockedCompareExchange(&gPsciSetSuspModeRc, 0, 0),
            InterlockedCompareExchange(&gPsciFeatCpuSuspend, 0, 0),
            InterlockedCompareExchange(&gPsciFeatSetSuspMode, 0, 0),
            InterlockedCompareExchange(&gPsciFeatSysSuspend, 0, 0),
            gDisablePpmForCpc, gEnableDynamicDdrRpmh,
            gRailArbiterDryRun, gEnableCoordS0ix, gEnableAossQmp,
            gKep5AntiVgicActive, gKep5MailboxValid, gKep5MailboxArmed, gKep5CoreParkingOverride,
            gLockIntSteerNoPark, gAeobGraphSource, (ULONG)gCoreAeobGraph.DeviceCount,
            gGpuSlumberPepMode, gEnableAmuFeedback, gAmuSafe, gEnableCpussSleepStats, gEnablePepDirectPsciReset, gUar1RcgRegs));
    } else {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[qcpep8750] PoFxRegisterPluginEx(src=%lu) failed: 0x%08x\n", SourceTag, status));
    }

    InterlockedExchange(&gPepRegInProgress, 0);
    return status;
}

NTSTATUS
Np05jPepEvtPrepareHardware(
    _In_ WDFDEVICE Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PNP05J_PEP_CONTEXT ctx = GetPepContext(Device);
    UNREFERENCED_PARAMETER(ResourcesRaw);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    Np05jProbeKep5MailboxAndPublish(TRUE);
    Np05jLoadAeobGraphFromRegOrFallback(Device);
    Np05jMapPlatformMmioOnce();
    if (gEnableDp0CcPep != 0U) {
        KIRQL dpIrql;
        KeAcquireSpinLock(&gDpStatsLock, &dpIrql);
        if (!gDpComp8Active) {
            Np05jDp0PowerUpLocked();
        }
        KeReleaseSpinLock(&gDpStatsLock, dpIrql);
    }
    Np05jProbePsciFeatures();
    (VOID)Np05jPepInitSmemAndCallbacks(Device, ctx);
#ifdef NP05J_COORD_S0IX
    NpCoordPrepare(ResourcesTranslated);
#endif
    Np05jScheduleUar1Telemetry();

    if (InterlockedCompareExchange(&gPepRegistered, 0, 0) == 0) {
        NTSTATUS status = Np05jPepRegisterWithPoFxGlobal(2U);
        if (NT_SUCCESS(status)) {
            ctx->Registered = TRUE;
        }
        return status;
    }
    ctx->Registered = TRUE;
    return STATUS_SUCCESS;
}

#if !defined(NP05J_COORD_S0IX) && !defined(NP05J_OLED_STANDBY)
static
VOID
Np05jPowerActionCallback(
    _In_opt_ PVOID CallbackContext,
    _In_opt_ PVOID Argument1,
    _In_opt_ PVOID Argument2
    )
{
    POWER_ACTION shutType = (POWER_ACTION)(ULONG_PTR)Argument1;
    SYSTEM_POWER_STATE sysState = (SYSTEM_POWER_STATE)(ULONG_PTR)Argument2;
    UNREFERENCED_PARAMETER(CallbackContext);

    if (sysState >= PowerSystemHibernate) {
        if (shutType == PowerActionShutdownReset ||
            shutType == PowerActionShutdownOff ||
            shutType == PowerActionShutdown ||
            shutType == PowerActionHibernate) {
            InterlockedExchange(&gLastSystemShutdownAction, (LONG)shutType);
            if (InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) != 0 &&
                sysState >= PowerSystemShutdown &&
                gEnablePepDirectPsciReset != 0U &&
                InterlockedCompareExchange(&gPowerActionWdogTightened, 1, 0) == 0) {
                /* Action is now unambiguously latched after Event 13 & NTFS unmount:
                 * tighten pre-D3Final fallback watchdog from 60s -> 45s so any third-party
                 * D3Final stall executes the exact requested PSCI reset/off cleanly! */
                LARGE_INTEGER due;
                due.QuadPart = -450000000LL; /* 45.0s */
                KeSetTimer(&gShutdownWdogTimer, due, &gShutdownWdogDpc);
            }
        }
    } else if (sysState == PowerSystemWorking) {
        KeCancelTimer(&gShutdownWdogTimer);
        InterlockedExchange(&gLastSystemShutdownAction, 0);
        InterlockedExchange(&gPowerActionWdogTightened, 0);
        InterlockedExchange(&gFinalPowerActionIssued, 0);
    }
}
#else
static
VOID
Np05jPowerActionCallback(
    _In_opt_ PVOID CallbackContext,
    _In_opt_ PVOID Argument1,
    _In_opt_ PVOID Argument2
    )
{
    UNREFERENCED_PARAMETER(CallbackContext);
    UNREFERENCED_PARAMETER(Argument1);
    UNREFERENCED_PARAMETER(Argument2);
}
#endif

static
NTSTATUS
Np05jPepEvtShutdownPreprocess(
    _In_    WDFDEVICE Device,
    _Inout_ PIRP      Irp
    )
{
    UNREFERENCED_PARAMETER(Device);
#ifdef NP05J_COORD_S0IX
    NpCoordShutdown();
#else
    InterlockedExchange(&gSystemShutdownActive, 1);
    Np05jCancelDdrDpcAndTimer();
#ifndef NP05J_OLED_STANDBY
    /* Runs via IoRegisterLastChanceShutdownNotification AFTER Event 13, registry flush,
     * and NTFS unmount/flush, immediately BEFORE PopSetDevicesSystemState sends D3Final
     * to GPU0 -> PIL0 -> TREE -> SCM0 -> PEP0. Because PEP0 is a root _DEP provider and
     * receives IRP_MN_SET_POWER(ShutdownType) LAST after all dependent devices complete
     * D3Final (live Event 200 measured 15.7s..39.6s), use a 45.0s pre-S5 safety net so
     * normal Shutdown/Restart always delivers ShutdownType before the watchdog fires,
     * while any genuine 300s 0x9F deadlock still terminates cleanly (and never reboots
     * an uncaptured Shutdown). */
    if (gEnablePepDirectPsciReset != 0U) {
        LARGE_INTEGER due;
        InterlockedExchange(&gPowerActionWdogTightened, 0);
        due.QuadPart = -600000000LL; /* 60.0s pre-D3Final safety net (tightened to 45s once PowerAction latched) */
        KeSetTimer(&gShutdownWdogTimer, due, &gShutdownWdogDpc);
    }
#endif
#endif
    IoSkipCurrentIrpStackLocation(Irp);
    return WdfDeviceWdmDispatchPreprocessedIrp(Device, Irp);
}

static
NTSTATUS
Np05jPepEvtPowerPreprocess(
    _In_    WDFDEVICE Device,
    _Inout_ PIRP      Irp
    )
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
#ifdef NP05J_COORD_S0IX
    if (stack && stack->MinorFunction == IRP_MN_SET_POWER &&
        stack->Parameters.Power.Type == SystemPowerState) {
        NpCoordSystemPower(stack->Parameters.Power.State.SystemState,
                           stack->Parameters.Power.ShutdownType);
    }
#else
    if (stack != NULL &&
        (stack->MinorFunction == IRP_MN_SET_POWER || stack->MinorFunction == IRP_MN_QUERY_POWER)) {
        if (stack->Parameters.Power.Type == SystemPowerState) {
            SYSTEM_POWER_STATE sysState = stack->Parameters.Power.State.SystemState;
            POWER_ACTION shutType = stack->Parameters.Power.ShutdownType;
            if (sysState >= PowerSystemHibernate) {
                if (shutType != PowerActionNone) {
                    InterlockedExchange(&gLastSystemShutdownAction, (LONG)shutType);
                } else if (sysState == PowerSystemHibernate) {
                    (VOID)InterlockedCompareExchange(&gLastSystemShutdownAction, (LONG)PowerActionHibernate, 0);
                } else {
                    (VOID)InterlockedCompareExchange(&gLastSystemShutdownAction, (LONG)PowerActionShutdownOff, 0);
                }
#ifndef NP05J_OLED_STANDBY
                if (stack->MinorFunction == IRP_MN_SET_POWER &&
                    sysState >= PowerSystemShutdown &&
                    gEnablePepDirectPsciReset != 0U) {
                    LARGE_INTEGER due;
                    due.QuadPart = -350000000LL; /* 35.0s tightened safety net once PEP0 reaches S5 */
                    KeSetTimer(&gShutdownWdogTimer, due, &gShutdownWdogDpc);
                }
#endif
            } else if (stack->MinorFunction == IRP_MN_SET_POWER &&
                       sysState == PowerSystemWorking) {
                KeCancelTimer(&gShutdownWdogTimer);
                InterlockedExchange(&gLastSystemShutdownAction, 0);
                InterlockedExchange(&gPowerActionWdogTightened, 0);
                InterlockedExchange(&gFinalPowerActionIssued, 0);
            }
        } else if (stack->Parameters.Power.Type == DevicePowerState &&
                   stack->Parameters.Power.State.DeviceState >= PowerDeviceD3) {
            POWER_ACTION shutType = stack->Parameters.Power.ShutdownType;
            if (shutType == PowerActionShutdownReset ||
                shutType == PowerActionShutdownOff ||
                shutType == PowerActionShutdown ||
                shutType == PowerActionHibernate) {
                (VOID)InterlockedCompareExchange(&gLastSystemShutdownAction, (LONG)shutType, 0);
            }
        }
    }
#endif
    IoSkipCurrentIrpStackLocation(Irp);
    return WdfDeviceWdmDispatchPreprocessedIrp(Device, Irp);
}

static
NTSTATUS
Np05jPepEvtD0Entry(
    _In_ WDFDEVICE Device,
    _In_ WDF_POWER_DEVICE_STATE PreviousState
    )
{
    UNREFERENCED_PARAMETER(Device);
    UNREFERENCED_PARAMETER(PreviousState);
    KeCancelTimer(&gShutdownWdogTimer);
    InterlockedExchange(&gSystemShutdownActive, 0);
    InterlockedExchange(&gLastSystemShutdownAction, 0);
    InterlockedExchange(&gPowerActionWdogTightened, 0);
    InterlockedExchange(&gFinalPowerActionIssued, 0);
#ifdef NP05J_OLED_STANDBY
    /* A fresh D0 epoch must not inherit an earlier display-off or cap. */
    NpStandbyEvent(GetPepContext(Device), NpStandbyReset);
#endif
#ifdef NP05J_COORD_S0IX
    if (GetPepContext(Device)->Oled.Subscriptions == 3U && NpCoordGet(&gCoordMapped))
        InterlockedExchange(&gCoordOnline, 1);
#endif
    return STATUS_SUCCESS;
}

static
NTSTATUS
Np05jPepEvtD0Exit(
    _In_ WDFDEVICE Device,
    _In_ WDF_POWER_DEVICE_STATE TargetState
    )
{
    UNREFERENCED_PARAMETER(Device);
#ifdef NP05J_COORD_S0IX
    NpCoordOffline();
    if (TargetState == WdfPowerDeviceD3Final) NpCoordShutdown();
#endif
#ifdef NP05J_OLED_STANDBY
    NpStandbyQuiesce(GetPepContext(Device));
#endif
    if (TargetState >= WdfPowerDeviceD3) {
        InterlockedExchange(&gSystemShutdownActive, 1);
        Np05jCancelDdrDpcAndTimer();
    }
    return STATUS_SUCCESS;
}

static
VOID
Np05jPepEvtDeviceCleanup(
    _In_ WDFOBJECT DeviceObject
    )
{
    PNP05J_PEP_CONTEXT ctx = GetPepContext(DeviceObject);
    if (ctx != NULL && ctx->ShutdownNotifRegistered) {
        ctx->ShutdownNotifRegistered = FALSE;
        IoUnregisterShutdownNotification(WdfDeviceWdmGetDeviceObject((WDFDEVICE)DeviceObject));
    }
}

NTSTATUS
Np05jPepEvtReleaseHardware(
    _In_ WDFDEVICE Device,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PNP05J_PEP_CONTEXT ctx = GetPepContext(Device);
#ifdef NP05J_OLED_STANDBY
    NpStandbyUnsubscribe(ctx);
#endif
    BOOLEAN keepBootMmio = (InterlockedCompareExchange(&gPepRegistered, 0, 0) != 0);
#ifdef NP05J_COORD_S0IX
    NpCoordRelease(keepBootMmio);
#endif
    WDFWORKITEM ddrWi = (WDFWORKITEM)InterlockedExchangePointer((PVOID volatile *)&gDdrWorkItem, NULL);
    WDFWORKITEM uarWi = (WDFWORKITEM)InterlockedExchangePointer((PVOID volatile *)&gUar1TelemWork, NULL);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    KeCancelTimer(&gShutdownWdogTimer);
    Np05jCancelDdrDpcAndTimer();
#ifndef NP05J_COORD_S0IX
    KeFlushQueuedDpcs();
#endif
    if (ddrWi != NULL) {
        WdfWorkItemFlush(ddrWi);
    }
    if (uarWi != NULL) {
        WdfWorkItemFlush(uarWi);
    }
    if (!keepBootMmio) {
        Np05jPepUnmapSleepGpios();
        if (gPsHoldPage != NULL) {
            MmUnmapIoSpace(gPsHoldPage, 0x1000U);
            gPsHoldPage = NULL;
        }
        if (gRpmhDrv2Base != NULL) {
            MmUnmapIoSpace(gRpmhDrv2Base, SM8750_APPS_RSC_SIZE);
            gRpmhDrv2Base = NULL;
        }
        if (gUar1RcgPage != NULL) {
            gUar1RcgRegs = NULL;
            MmUnmapIoSpace(gUar1RcgPage, 0x1000U);
            gUar1RcgPage = NULL;
        }
        {
            KIRQL oldIrql;
            PVOID ccPage  = NULL;
            PVOID gccPage = NULL;
            PVOID gxPage  = NULL;
            KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
            ccPage          = gGpuCcPage;
            gccPage         = gGccGpuPage;
            gxPage          = gGxClkCtlRoPage;
            gGpuCcPage      = NULL;
            gGccGpuPage     = NULL;
            gGxClkCtlRoPage = NULL;
            gGpuCcWritable  = FALSE;
            KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
            if (ccPage  != NULL) MmUnmapIoSpace(ccPage,  0x1000U);
            if (gccPage != NULL) MmUnmapIoSpace(gccPage, 0x1000U);
            if (gxPage  != NULL) MmUnmapIoSpace(gxPage,  0x1000U);
        }
        {
            KIRQL oldIrql;
            PVOID vGcc = NULL;
            PVOID vCc  = NULL;
            PVOID vWrp = NULL;
            PVOID vCpu = NULL;
            PVOID vAon = NULL;
            PVOID vQos = NULL;
            KeAcquireSpinLock(&gVideoPowerLock, &oldIrql);
            vGcc               = gGccVideoPage;
            vCc                = gVideoCcPage;
            vWrp               = gIrisWrapperPage;
            vCpu               = gIrisCpuCsPage;
            vAon               = gIrisAonPage;
            vQos               = gIrisVcodecQosPage;
            gGccVideoPage      = NULL;
            gVideoCcPage       = NULL;
            gIrisWrapperPage   = NULL;
            gIrisCpuCsPage     = NULL;
            gIrisAonPage       = NULL;
            gIrisVcodecQosPage = NULL;
            gVideoCcInited     = FALSE;
            gVideoPoweredOn    = FALSE;
            gVideoTdrPowerOffPend = FALSE;
            gVideoSawD3        = FALSE;
            gVideoPasShutdownActive = FALSE;
            KeReleaseSpinLock(&gVideoPowerLock, oldIrql);
            if (vGcc != NULL) MmUnmapIoSpace(vGcc, SM8750_GCC_VIDEO_PAGE_SIZE);
            if (vCc  != NULL) MmUnmapIoSpace(vCc,  SM8750_VIDEO_CC_SIZE);
            if (vWrp != NULL) MmUnmapIoSpace(vWrp, SM8750_IRIS_WRAPPER_SIZE);
            if (vCpu != NULL) MmUnmapIoSpace(vCpu, SM8750_IRIS_CPU_CS_SIZE);
            if (vAon != NULL) MmUnmapIoSpace(vAon, SM8750_IRIS_AON_WRAPPER_SIZE);
            if (vQos != NULL) MmUnmapIoSpace(vQos, SM8750_IRIS_VCODEC_QOS_SIZE);
        }
        {
            KIRQL oldIrql;
            PVOID eGcc = NULL;
            PVOID eCc  = NULL;
            PVOID eWrp = NULL;
            KeAcquireSpinLock(&gEvaPowerLock, &oldIrql);
            eGcc            = gGccEvaPage;
            eCc             = gEvaCcPage;
            eWrp            = gEvaWrapperPage;
            gGccEvaPage     = NULL;
            gEvaCcPage      = NULL;
            gEvaWrapperPage = NULL;
            gEvaCcInited    = FALSE;
            gEvaPoweredOn   = FALSE;
            gEvaSawD3       = FALSE;
            KeReleaseSpinLock(&gEvaPowerLock, oldIrql);
            if (eGcc != NULL) MmUnmapIoSpace(eGcc, SM8750_GCC_EVA_PAGE_SIZE);
            if (eCc  != NULL) MmUnmapIoSpace(eCc,  SM8750_EVA_CC_SIZE);
            if (eWrp != NULL) MmUnmapIoSpace(eWrp, SM8750_EVA_WRAPPER_SIZE);
        }
        {
            KIRQL oldIrql;
            PVOID dCc    = NULL;
            PVOID dCrm   = NULL;
            PVOID dDp0   = NULL;
            PVOID dUsb   = NULL;
            PVOID dQmp   = NULL;
            PVOID dPhyGd = NULL;
            PVOID dTcsr  = NULL;
            KeAcquireSpinLock(&gDpStatsLock, &oldIrql);
            dCc                 = gDispCcPage;
            dCrm                = gDispCrmPage;
            dDp0                = gDp0AhbPage;
            dUsb                = gGccUsb3Page;
            dQmp                = gQmpDpComPage;
            dPhyGd              = gGccUsb3PhyPage;
            dTcsr               = gTcsrUsb3ClkrefPage;
            gDispCcPage         = NULL;
            gDispCrmPage        = NULL;
            gDispCrmWritable    = FALSE;
            gDp0AhbPage         = NULL;
            gGccUsb3Page        = NULL;
            gQmpDpComPage       = NULL;
            gGccUsb3PhyPage     = NULL;
            gTcsrUsb3ClkrefPage = NULL;
            gDispCcWritable     = FALSE;
            gGccUsb3Writable    = FALSE;
            gDpComp8Active      = FALSE;
            gDpSawD3            = FALSE;
            KeReleaseSpinLock(&gDpStatsLock, oldIrql);
            if (dCc    != NULL) MmUnmapIoSpace(dCc,    SM8750_DISP_CC_SIZE);
            if (dCrm   != NULL) MmUnmapIoSpace(dCrm,   SM8750_DISP_CRM_SIZE);
            if (dDp0   != NULL) MmUnmapIoSpace(dDp0,   SM8750_DP0_AHB_SIZE);
            if (dUsb   != NULL) MmUnmapIoSpace(dUsb,   SM8750_GCC_USB3_PAGE_SIZE);
            if (dQmp   != NULL) MmUnmapIoSpace(dQmp,   SM8750_QMP_DP_COM_SIZE);
            if (dPhyGd != NULL) MmUnmapIoSpace(dPhyGd, SM8750_GCC_USB3_PHY_GDSC_PAGE_SIZE);
            if (dTcsr  != NULL) MmUnmapIoSpace(dTcsr,  SM8750_TCSR_USB3_CLKREF_PAGE_SIZE);
        }
    }
    if (ctx->ThermalCapCallbackReg != NULL) {
        ExUnregisterCallback(ctx->ThermalCapCallbackReg);
        ctx->ThermalCapCallbackReg = NULL;
    }
    if (ctx->RpmhSubmitCallbackReg != NULL) {
        ExUnregisterCallback(ctx->RpmhSubmitCallbackReg);
        ctx->RpmhSubmitCallbackReg = NULL;
    }
    {
        PVOID bclReg = InterlockedExchangePointer(&gNp05jBclCbReg, NULL);
        if (bclReg != NULL) {
            ExUnregisterCallback(bclReg);
        }
    }
    {
        KIRQL oldIrql;
        PVOID pldVa = NULL;
        KeAcquireSpinLock(&gPldPepLock, &oldIrql);
        pldVa = (PVOID)gPldPepVa;
        gPldPepVa = NULL;
        KeReleaseSpinLock(&gPldPepLock, oldIrql);
        if (pldVa != NULL) {
            MmUnmapIoSpace(pldVa, ctx->PldPepSize);
        }
        ctx->PldPepVa = NULL;
    }
    if (ctx->ThermalCapCallbackObj != NULL) {
        ObDereferenceObject(ctx->ThermalCapCallbackObj);
        ctx->ThermalCapCallbackObj = NULL;
    }
    if (ctx->RpmhSubmitCallbackObj != NULL) {
        ObDereferenceObject(ctx->RpmhSubmitCallbackObj);
        ctx->RpmhSubmitCallbackObj = NULL;
    }
    {
        PCALLBACK_OBJECT bclObj = (PCALLBACK_OBJECT)InterlockedExchangePointer((PVOID volatile *)&gNp05jBclCbObj, NULL);
        if (bclObj != NULL) {
            ObDereferenceObject(bclObj);
        }
    }
    if (ctx->SmemCallbackReg != NULL) {
        ExUnregisterCallback(ctx->SmemCallbackReg);
        ctx->SmemCallbackReg = NULL;
    }
    if (ctx->SmemCallbackObj != NULL) {
        ObDereferenceObject(ctx->SmemCallbackObj);
        ctx->SmemCallbackObj = NULL;
    }
    if (ctx->WinEpmRegHandle != NULL && ctx->WinEpmUnregFn != NULL) {
        (VOID)ctx->WinEpmUnregFn(ctx->WinEpmRegHandle);
        ctx->WinEpmRegHandle = NULL;
        ctx->WinEpmUnregFn   = NULL;
        InterlockedExchange(&gWinEpmRegistered, 0L);
    }
    if (ctx->AcDcPowerReg != NULL) {
        (VOID)PoUnregisterPowerSettingCallback(ctx->AcDcPowerReg);
        ctx->AcDcPowerReg = NULL;
    }
    if (ctx->PowerSavingPowerReg != NULL) {
        (VOID)PoUnregisterPowerSettingCallback(ctx->PowerSavingPowerReg);
        ctx->PowerSavingPowerReg = NULL;
    }
    if (ctx->EnergySaverPowerReg != NULL) {
        (VOID)PoUnregisterPowerSettingCallback(ctx->EnergySaverPowerReg);
        ctx->EnergySaverPowerReg = NULL;
    }
    if (ctx->ModernStandbyPowerReg != NULL) {
        (VOID)PoUnregisterPowerSettingCallback(ctx->ModernStandbyPowerReg);
        ctx->ModernStandbyPowerReg = NULL;
    }
#ifndef NP05J_OLED_STANDBY
    {
        KIRQL msIrql;
        KeAcquireSpinLock(&ctx->ModernStandbyNotifyLock, &msIrql);
        ctx->ModernStandbyNotifyStopping = TRUE;
        KeReleaseSpinLock(&ctx->ModernStandbyNotifyLock, msIrql);
    }
    if (ctx->StandbyDiagTimer != NULL) {
        (VOID)WdfTimerStop(ctx->StandbyDiagTimer, TRUE);
    }
    if (ctx->ModernStandbyNotifyWork != NULL) {
        WdfWorkItemFlush(ctx->ModernStandbyNotifyWork);
    }
#endif
    if (ctx->PowerProfileCallbackObj != NULL) {
        KIRQL ppIrql;
        KeAcquireSpinLock(&gPowerProfileLock, &ppIrql);
        gPowerProfileCbGlobal = NULL;
        KeReleaseSpinLock(&gPowerProfileLock, ppIrql);
        ObDereferenceObject(ctx->PowerProfileCallbackObj);
        ctx->PowerProfileCallbackObj = NULL;
    }
    if (gPowerActionCbReg != NULL) {
        ExUnregisterCallback(gPowerActionCbReg);
        gPowerActionCbReg = NULL;
    }
    if (gPowerActionCbObj != NULL) {
        ObDereferenceObject(gPowerActionCbObj);
        gPowerActionCbObj = NULL;
    }
    if (ctx->BclCallbackReg != NULL) {
        ExUnregisterCallback(ctx->BclCallbackReg);
        ctx->BclCallbackReg = NULL;
    }
    if (ctx->BclCallbackObj != NULL) {
        ObDereferenceObject(ctx->BclCallbackObj);
        ctx->BclCallbackObj = NULL;
    }
    if (ctx->DeepStandbyCallbackObj != NULL) {
        ObDereferenceObject(ctx->DeepStandbyCallbackObj);
        ctx->DeepStandbyCallbackObj = NULL;
    }
    if (ctx->PmicSmemUpdatedCallbackObj != NULL) {
        ObDereferenceObject(ctx->PmicSmemUpdatedCallbackObj);
        ctx->PmicSmemUpdatedCallbackObj = NULL;
    }
    if (ctx->FootswitchCallbackObj != NULL) {
        gFootswitchCbGlobal = NULL;
        ObDereferenceObject(ctx->FootswitchCallbackObj);
        ctx->FootswitchCallbackObj = NULL;
    }
    if (ctx->ModernStandbyCallbackObj != NULL) {
        gModernStandbyCbGlobal = NULL;
        ObDereferenceObject(ctx->ModernStandbyCallbackObj);
        ctx->ModernStandbyCallbackObj = NULL;
    }
    if (ctx->SmemVa != NULL) {
        gSmemVaGlobal = NULL;
        MmUnmapIoSpace(ctx->SmemVa, ctx->SmemSize);
        ctx->SmemVa = NULL;
    }
    ctx->CallbacksInitialized = FALSE;
    if (!keepBootMmio) {
        {
            KIRQL dpmIrql;
            KeAcquireSpinLock(&gDpmCoreLock, &dpmIrql);
            gNativeCoreReady = FALSE;
            KeReleaseSpinLock(&gDpmCoreLock, dpmIrql);
        }
        if (gCmdDbPage != NULL) {
            MmUnmapIoSpace(gCmdDbPage, SM8750_CMDDB_SIZE);
            gCmdDbPage = NULL;
        }
        if (gQcomSocStatsPage != NULL) {
#ifndef NP05J_COORD_S0IX
            NpStdCoordOffline();
#endif
            MmUnmapIoSpace(gQcomSocStatsPage, SM8750_RPMH_STATS_SIZE);
            gQcomSocStatsPage = NULL;
        }
        if (gAopMsgRamPage != NULL) {
            MmUnmapIoSpace(gAopMsgRamPage, NP05J_AOP_MSGRAM_QMP_SIZE);
            gAopMsgRamPage = NULL;
        }
        if (gIpccMprocPage != NULL) {
            MmUnmapIoSpace(gIpccMprocPage, NP05J_IPCC_MPROC_SIZE);
            gIpccMprocPage = NULL;
        }
        CleanupScmiFastChannelForPpm();
    }
    return STATUS_SUCCESS;
}

NTSTATUS
Np05jPepEvtDeviceAdd(
    _In_ WDFDRIVER Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit
    )
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnpCallbacks;
    WDF_IO_QUEUE_CONFIG queueConfig;
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_WORKITEM_CONFIG wiConfig;
    WDFDEVICE device;
    UNICODE_STRING deviceName;
    UNICODE_STRING symLink;
    NTSTATUS status;

#ifndef NP05J_COORD_S0IX
    LoadNp05jPepRegistryOverrides(Driver);
#endif
    Np05jProbeKep5MailboxAndPublish(TRUE);

    RtlInitUnicodeString(&deviceName, L"\\Device\\QCOM_PEPDriver");
    status = WdfDeviceInitAssignName(DeviceInit, &deviceName);
    if (!NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[Np05jStubPep] WdfDeviceInitAssignName failed: 0x%08x\n", status));
    }

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnpCallbacks);
    pnpCallbacks.EvtDevicePrepareHardware = Np05jPepEvtPrepareHardware;
    pnpCallbacks.EvtDeviceReleaseHardware = Np05jPepEvtReleaseHardware;
    pnpCallbacks.EvtDeviceD0Entry         = Np05jPepEvtD0Entry;
    pnpCallbacks.EvtDeviceD0Exit          = Np05jPepEvtD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnpCallbacks);

    (VOID)WdfDeviceInitAssignWdmIrpPreprocessCallback(
        DeviceInit, Np05jPepEvtShutdownPreprocess, IRP_MJ_SHUTDOWN, NULL, 0);
    {
        UCHAR powerMinors[2] = { IRP_MN_SET_POWER, IRP_MN_QUERY_POWER };
        (VOID)WdfDeviceInitAssignWdmIrpPreprocessCallback(
            DeviceInit, Np05jPepEvtPowerPreprocess, IRP_MJ_POWER, powerMinors, 2);
    }

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, NP05J_PEP_CONTEXT);
    attrs.EvtCleanupCallback = Np05jPepEvtDeviceCleanup;
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    Np05jLoadAeobGraphFromRegOrFallback(device);
    /* Read optional HKR\DcvsConfig\SocIdentifier (REG_MULTI_SZ or REG_SZ) once at PASSIVE_LEVEL
     * so PEP_NOTIFY_PPM_QUERY_PROVISIONING_SOC_IDENTIFIER (0x30) is lockless & DISPATCH-safe. */
    {
        WDFKEY hwKey = NULL;
        if (NT_SUCCESS(WdfDeviceOpenRegistryKey(
                device, PLUGPLAY_REGKEY_DEVICE, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &hwKey)) &&
            hwKey != NULL) {
            WDFKEY dcvsKey = NULL;
            UNICODE_STRING subName;
            RtlInitUnicodeString(&subName, L"DcvsConfig");
            if (NT_SUCCESS(WdfRegistryOpenKey(
                    hwKey, &subName, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &dcvsKey)) &&
                dcvsKey != NULL) {
                UNICODE_STRING valName;
                WDFCOLLECTION col = NULL;
                RtlInitUnicodeString(&valName, L"SocIdentifier");
                if (NT_SUCCESS(WdfCollectionCreate(WDF_NO_OBJECT_ATTRIBUTES, &col)) && col != NULL) {
                    if (NT_SUCCESS(WdfRegistryQueryMultiString(
                            dcvsKey, &valName, WDF_NO_OBJECT_ATTRIBUTES, col)) &&
                        WdfCollectionGetCount(col) > 0U) {
                        WDFSTRING firstStr = (WDFSTRING)WdfCollectionGetItem(col, 0U);
                        UNICODE_STRING ustr;
                        WdfStringGetUnicodeString(firstStr, &ustr);
                        if (ustr.Length >= sizeof(WCHAR) &&
                            ustr.Length < (USHORT)(sizeof(gProvisioningSocId) - sizeof(WCHAR))) {
                            RtlZeroMemory(gProvisioningSocId, sizeof(gProvisioningSocId));
                            RtlCopyMemory(gProvisioningSocId, ustr.Buffer, ustr.Length);
                            gProvisioningSocIdBytes = ustr.Length;
                        }
                    }
                    WdfObjectDelete(col);
                }
                WdfRegistryClose(dcvsKey);
            }
            WdfRegistryClose(hwKey);
        }
    }
    {
        PNP05J_PEP_CONTEXT ctx = GetPepContext(device);
        if (ctx != NULL && NT_SUCCESS(IoRegisterLastChanceShutdownNotification(WdfDeviceWdmGetDeviceObject(device)))) {
            ctx->ShutdownNotifRegistered = TRUE;
        }
    }

#ifdef NP05J_OLED_STANDBY
    {
        PNP05J_PEP_CONTEXT ctx = GetPepContext(device);
        KeInitializeSpinLock(&ctx->StandbyLock);
        WDF_WORKITEM_CONFIG_INIT(&wiConfig, NpStandbyWorker);
        wiConfig.AutomaticSerialization = FALSE;
        WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
        attrs.ParentObject = device;
        status = WdfWorkItemCreate(&wiConfig, &attrs, &ctx->StandbyWork);
        if (!NT_SUCCESS(status)) return status;
    }
#else
    {
        PNP05J_PEP_CONTEXT ctx = GetPepContext(device);
        KeInitializeSpinLock(&ctx->ModernStandbyNotifyLock);
        ctx->ModernStandbyTarget         = 0U;
        ctx->ModernStandbyApplied        = 0xFFFFFFFFU;
        ctx->ModernStandbyNotifyQueued   = FALSE;
        ctx->ModernStandbyNotifyStopping = FALSE;
        WDF_WORKITEM_CONFIG_INIT(&wiConfig, Np05jModernStandbyNotifyWorker);
        wiConfig.AutomaticSerialization = FALSE;
        WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
        attrs.ParentObject = device;
        (VOID)WdfWorkItemCreate(&wiConfig, &attrs, &ctx->ModernStandbyNotifyWork);
        {
            WDF_TIMER_CONFIG tCfg;
            WDF_TIMER_CONFIG_INIT(&tCfg, Np05jStandbyDiagTimerFunc);
            tCfg.AutomaticSerialization = FALSE;
            WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
            attrs.ParentObject = device;
            attrs.ExecutionLevel = WdfExecutionLevelPassive;
            (VOID)WdfTimerCreate(&tCfg, &attrs, &ctx->StandbyDiagTimer);
        }
    }
#endif
    WDF_WORKITEM_CONFIG_INIT(&wiConfig, Np05jDdrRpmhWorkItemCallback);
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    (VOID)WdfWorkItemCreate(&wiConfig, &attrs, &gDdrWorkItem);

    WDF_WORKITEM_CONFIG_INIT(&wiConfig, Np05jUar1TelemWorkCallback);
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    (VOID)WdfWorkItemCreate(&wiConfig, &attrs, &gUar1TelemWork);

    RtlInitUnicodeString(&symLink, L"\\DosDevices\\QCOM_PEPDriver");
    (VOID)WdfDeviceCreateSymbolicLink(device, &symLink);

    (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_DEVINTERFACE_QC_PEP, NULL);

    {
        WDF_QUERY_INTERFACE_CONFIG qiConfig;
        QC_PEP_ICB_INTERFACE_V1 icbV1;
        QC_PEP_ICB_INTERFACE_V2 icbV2;
        QC_PEP_COMP_INFO_INTERFACE_V1 compV1;
        QC_PEP_COMP_INFO_INTERFACE_V2 compV2;
        QC_PEP_GPU_ACD_INTERFACE gpuAcd;
        QC_PEP_TLMM_INTERFACE tlmmIf;
        QC_PEP_USB_PLI_INTERFACE usbPli;
        QC_PEP_XHCI_SUB_DX_INTERFACE xhciSubDx;
        QC_PEP_VERSION_INTERFACE pepVer;

        /* 1. QI_A: ICB Bus Vote V1 */
        RtlZeroMemory(&icbV1, sizeof(icbV1));
        icbV1.InterfaceHeader.Size = sizeof(icbV1);
        icbV1.InterfaceHeader.Version = 1;
        icbV1.InterfaceHeader.Context = (PVOID)device;
        icbV1.InterfaceHeader.InterfaceReference = WdfDeviceInterfaceReferenceNoOp;
        icbV1.InterfaceHeader.InterfaceDereference = WdfDeviceInterfaceDereferenceNoOp;
        icbV1.GetVoteTable = Np05jPepIcbGetVoteTable;
        icbV1.GetNumNodes  = Np05jPepIcbGetNumNodes;
        icbV1.SetMode      = Np05jPepIcbSetMode;
        (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_QC_PEP_ICB_V1, NULL);
        WDF_QUERY_INTERFACE_CONFIG_INIT(&qiConfig, (PINTERFACE)&icbV1, &GUID_QC_PEP_ICB_V1, NULL);
        (VOID)WdfDeviceAddQueryInterface(device, &qiConfig);

        /* 2. QI_B: ICB Bus Vote V2 */
        RtlZeroMemory(&icbV2, sizeof(icbV2));
        icbV2.InterfaceHeader.Size = sizeof(icbV2);
        icbV2.InterfaceHeader.Version = 1;
        icbV2.InterfaceHeader.Context = (PVOID)device;
        icbV2.InterfaceHeader.InterfaceReference = WdfDeviceInterfaceReferenceNoOp;
        icbV2.InterfaceHeader.InterfaceDereference = WdfDeviceInterfaceDereferenceNoOp;
        icbV2.GetVoteTable  = Np05jPepIcbGetVoteTable;
        icbV2.GetNumNodes   = Np05jPepIcbGetNumNodes;
        icbV2.SetMode       = Np05jPepIcbSetMode;
        icbV2.GetSlaveInfo  = Np05jPepIcbGetEndpointInfo;
        icbV2.GetMasterInfo = Np05jPepIcbGetEndpointInfo;
        (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_QC_PEP_ICB_V2, NULL);
        WDF_QUERY_INTERFACE_CONFIG_INIT(&qiConfig, (PINTERFACE)&icbV2, &GUID_QC_PEP_ICB_V2, NULL);
        (VOID)WdfDeviceAddQueryInterface(device, &qiConfig);

        /* 3. QI_C: Component Info V1 */
        RtlZeroMemory(&compV1, sizeof(compV1));
        compV1.InterfaceHeader.Size = sizeof(compV1);
        compV1.InterfaceHeader.Version = 1;
        compV1.InterfaceHeader.Context = (PVOID)device;
        compV1.InterfaceHeader.InterfaceReference = WdfDeviceInterfaceReferenceNoOp;
        compV1.InterfaceHeader.InterfaceDereference = WdfDeviceInterfaceDereferenceNoOp;
        compV1.SendComponentInfo = Np05jPepCompInfoSendV1;
        (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_QC_PEP_COMP_INFO_V1, NULL);
        WDF_QUERY_INTERFACE_CONFIG_INIT(&qiConfig, (PINTERFACE)&compV1, &GUID_QC_PEP_COMP_INFO_V1, NULL);
        (VOID)WdfDeviceAddQueryInterface(device, &qiConfig);

        /* 4. QI_D: Component Info V2 */
        RtlZeroMemory(&compV2, sizeof(compV2));
        compV2.InterfaceHeader.Size = sizeof(compV2);
        compV2.InterfaceHeader.Version = 2;
        compV2.InterfaceHeader.Context = (PVOID)device;
        compV2.InterfaceHeader.InterfaceReference = WdfDeviceInterfaceReferenceNoOp;
        compV2.InterfaceHeader.InterfaceDereference = WdfDeviceInterfaceDereferenceNoOp;
        compV2.SendComponentInfo      = Np05jPepCompInfoSendV1;
        compV2.SendComponentInfoBatch = Np05jPepCompInfoSendBatch;
        (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_QC_PEP_COMP_INFO_V2, NULL);
        WDF_QUERY_INTERFACE_CONFIG_INIT(&qiConfig, (PINTERFACE)&compV2, &GUID_QC_PEP_COMP_INFO_V2, NULL);
        (VOID)WdfDeviceAddQueryInterface(device, &qiConfig);

        /* 5. QI_E: GPU ACD AOSS QMP Notify (qcdxkm8480 0x140591588) */
        RtlZeroMemory(&gpuAcd, sizeof(gpuAcd));
        gpuAcd.InterfaceHeader.Size = sizeof(gpuAcd);
        gpuAcd.InterfaceHeader.Version = 1;
        gpuAcd.InterfaceHeader.Context = (PVOID)device;
        gpuAcd.InterfaceHeader.InterfaceReference = WdfDeviceInterfaceReferenceNoOp;
        gpuAcd.InterfaceHeader.InterfaceDereference = WdfDeviceInterfaceDereferenceNoOp;
        gpuAcd.NotifyAcd = Np05jPepGpuAcdNotify;
        (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_QC_PEP_GPU_ACD_QMP, NULL);
        WDF_QUERY_INTERFACE_CONFIG_INIT(&qiConfig, (PINTERFACE)&gpuAcd, &GUID_QC_PEP_GPU_ACD_QMP, NULL);
        (VOID)WdfDeviceAddQueryInterface(device, &qiConfig);

        /* 6. QI_F: PCIe TLMM GPIO Config (qcppx8480 FUN_140008280/140007e30) */
        RtlZeroMemory(&tlmmIf, sizeof(tlmmIf));
        tlmmIf.InterfaceHeader.Size = sizeof(tlmmIf);
        tlmmIf.InterfaceHeader.Version = 1;
        tlmmIf.InterfaceHeader.Context = (PVOID)device;
        tlmmIf.InterfaceHeader.InterfaceReference = WdfDeviceInterfaceReferenceNoOp;
        tlmmIf.InterfaceHeader.InterfaceDereference = WdfDeviceInterfaceDereferenceNoOp;
        tlmmIf.ConfigureGpio = Np05jPepTlmmConfigureGpio;
        (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_QC_PEP_TLMM_DEVIF, NULL);
        (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_QC_PEP_TLMM_QI, NULL);
        WDF_QUERY_INTERFACE_CONFIG_INIT(&qiConfig, (PINTERFACE)&tlmmIf, &GUID_QC_PEP_TLMM_QI, NULL);
        (VOID)WdfDeviceAddQueryInterface(device, &qiConfig);

        /* 7. QI_G: USB KernelPLI Power Limit Interface (QcXhciFilter / QcUsb4*) */
        RtlZeroMemory(&usbPli, sizeof(usbPli));
        usbPli.InterfaceHeader.Size = sizeof(usbPli);
        usbPli.InterfaceHeader.Version = 1;
        usbPli.InterfaceHeader.Context = (PVOID)device;
        usbPli.InterfaceHeader.InterfaceReference = WdfDeviceInterfaceReferenceNoOp;
        usbPli.InterfaceHeader.InterfaceDereference = WdfDeviceInterfaceDereferenceNoOp;
        usbPli.PliVersion    = 2U;
        usbPli.GetLimitsInfo = Np05jPepUsbPliGetLimitsInfo;
        usbPli.SetLimit      = Np05jPepUsbPliSetLimit;
        usbPli.GetLimit      = Np05jPepUsbPliGetLimit;
        (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_QC_PEP_USB_PLI_DEVIF, NULL);
        WDF_QUERY_INTERFACE_CONFIG_INIT(&qiConfig, (PINTERFACE)&usbPli, &GUID_QC_PEP_USB_PLI_QI, NULL);
        (VOID)WdfDeviceAddQueryInterface(device, &qiConfig);

        /* 8. QI_H: xHCI PDC / SubDx Wake State (QcXhciFilter8480) */
        RtlZeroMemory(&xhciSubDx, sizeof(xhciSubDx));
        xhciSubDx.InterfaceHeader.Size = sizeof(xhciSubDx);
        xhciSubDx.InterfaceHeader.Version = 1;
        xhciSubDx.InterfaceHeader.Context = (PVOID)device;
        xhciSubDx.InterfaceHeader.InterfaceReference = WdfDeviceInterfaceReferenceNoOp;
        xhciSubDx.InterfaceHeader.InterfaceDereference = WdfDeviceInterfaceDereferenceNoOp;
        xhciSubDx.SetSubDx = Np05jPepXhciSetSubDx;
        (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_QC_PEP_XHCI_SUB_DX_QI, NULL);
        WDF_QUERY_INTERFACE_CONFIG_INIT(&qiConfig, (PINTERFACE)&xhciSubDx, &GUID_QC_PEP_XHCI_SUB_DX_QI, NULL);
        (VOID)WdfDeviceAddQueryInterface(device, &qiConfig);

        /* 9. QI_I: PEP Version Query (qcpep8480 FUN_140075ad0) */
        RtlZeroMemory(&pepVer, sizeof(pepVer));
        pepVer.InterfaceHeader.Size = sizeof(pepVer);
        pepVer.InterfaceHeader.Version = 1;
        pepVer.InterfaceHeader.Context = (PVOID)device;
        pepVer.InterfaceHeader.InterfaceReference = WdfDeviceInterfaceReferenceNoOp;
        pepVer.InterfaceHeader.InterfaceDereference = WdfDeviceInterfaceDereferenceNoOp;
        pepVer.GetVersion = Np05jPepGetVersion;
        (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_QC_PEP_VERSION_QI, NULL);
        WDF_QUERY_INTERFACE_CONFIG_INIT(&qiConfig, (PINTERFACE)&pepVer, &GUID_QC_PEP_VERSION_QI, NULL);
        (VOID)WdfDeviceAddQueryInterface(device, &qiConfig);

        /* 10. Qualcomm Profiler 3.0 Glymur DeviceInterface ({500F6F98-A276-45E5-9873-EF4480B0F696}) */
        (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_QCPEP_PROFILER_GLYMUR, NULL);
    }

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queueConfig, WdfIoQueueDispatchParallel);
    queueConfig.EvtIoDeviceControl = Np05jPepEvtIoDeviceControl;
    status = WdfIoQueueCreate(device, &queueConfig, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    return STATUS_SUCCESS;
}

static
void
Np05jFillQcomProfSnapshot(
    QCOM_PROF_SNAPSHOT *OutSnap
    )
{
    if (OutSnap == NULL) {
        return;
    }
    RtlZeroMemory(OutSnap, sizeof(*OutSnap));
    OutSnap->Timestamp100ns = (uint64_t)KeQueryInterruptTime();
    OutSnap->PStateCount    = (gDom[0].Ready && gDom[0].StateCount > 0U) ? gDom[0].StateCount : 16U;

    if (InterlockedCompareExchange(&gScmiPepReady, 0, 0) != 0) {
        for (ULONG d = 0U; d < QCPEP_PROF_CLUSTER_COUNT && d < NP05J_SCMI_DOMAINS; d++) {
            NP05J_SCMI_DOMAIN_STATE *ds = &gDom[d];
            ULONG curMhz = Np05jReadDomainCurMhz(d);
            OutSnap->DomCurMhz[d] = curMhz;
            OutSnap->DomMaxMhz[d] = ds->Ready ? ds->MaxFreqMhz : curMhz;

            uint8_t pIdx = 0U;
            if (ds->Ready && ds->StateCount > 0U) {
                for (ULONG s = 0U; s < ds->StateCount; s++) {
                    if (curMhz >= ds->StateFreqMhz[s]) {
                        pIdx = (uint8_t)s;
                        break;
                    }
                    pIdx = (uint8_t)s;
                }
            }
            OutSnap->DomCurPState[d] = pIdx;

            LONG thermPct = InterlockedCompareExchange(&ds->ThermalCapPct, 0, 0);
            if (thermPct > 0L && thermPct < 100L && ds->Ready && ds->MaxFreqMhz > ds->MinFreqMhz) {
                OutSnap->DomThermalActive[d] = 1U;
                OutSnap->DomCapMhz[d] = ds->MinFreqMhz +
                    (ULONG)(((ULONGLONG)(ds->MaxFreqMhz - ds->MinFreqMhz) * (ULONGLONG)thermPct) / 100ULL);
            } else {
                OutSnap->DomThermalActive[d] = 0U;
                OutSnap->DomCapMhz[d] = OutSnap->DomMaxMhz[d];
            }
        }
    }

    OutSnap->BclActive    = (InterlockedCompareExchange(&gBclCriticalActive, 0, 0) != 0) ? 1U : 0U;
    OutSnap->PsciC4Count  = (uint64_t)(ULONG)InterlockedCompareExchange(&gPsciC4SuccessCount, 0, 0);
    OutSnap->PerfSetCount = (uint64_t)(ULONG)InterlockedCompareExchange(&gPpmPerfSetCount, 0, 0);
    OutSnap->SocSleepCount = (uint64_t)gCoreDpm.LastSocStats.AosdCount +
                             (uint64_t)gCoreDpm.LastSocStats.CxsdCount +
                             (uint64_t)gCoreDpm.LastSocStats.DdrSleepCount;
    for (ULONG c = 0U; c < QCPEP_PROF_CORE_COUNT && c < NP05J_CPU_COUNT; c++) {
        OutSnap->CoreIdleCount[c] = (uint64_t)(ULONG)InterlockedCompareExchange(&gCpus[c].IdleExecCount, 0, 0);
    }

    OutSnap->ActiveDdrMhz  = (uint32_t)InterlockedCompareExchange(&gLastDdrMhz, 0, 0);
    OutSnap->ActiveShubMhz = (uint32_t)InterlockedCompareExchange(&gLastShubMhz, 0, 0);
    OutSnap->GpuActive     = (gGpuComp1FState == 0U && !gGpuClksGated) ? 1U : 0U;
    OutSnap->VideoActive   = gVideoPoweredOn ? 1U : 0U;
}

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    WDF_DRIVER_CONFIG config;
    WDFDRIVER driver = NULL;
    NTSTATUS status;

    KeInitializeSpinLock(&gPldPepLock);
    KeInitializeSpinLock(&gPowerProfileLock);
    KeInitializeSpinLock(&gGpuPowerLock);
    KeInitializeSpinLock(&gVideoPowerLock);
    KeInitializeSpinLock(&gEvaPowerLock);
    KeInitializeSpinLock(&gDpStatsLock);
    KeInitializeSpinLock(&gDispComp0Lock);
    KeInitializeSpinLock(&gUnknownPcLock);
    KeInitializeSpinLock(&gSleepGpioLock);
    KeInitializeSpinLock(&gRpmhCoreLock);
    KeInitializeSpinLock(&gDpmCoreLock);
    KeInitializeSpinLock(&gAeobVclkLock);
    NpAeobVclkInit(&gCoreAeobVclk);
    ExInitializeFastMutex(&gRpmhLock);
    InterlockedExchange(&gRpmhLockInitialized, 1);
    KeInitializeDpc(&gDdrDpc, Np05jDdrRpmhDpcRoutine, NULL);
    KeInitializeTimer(&gDdrDebounceTimer);
    KeInitializeTimer(&gShutdownWdogTimer);
#if !defined(NP05J_OLED_STANDBY) && !defined(NP05J_COORD_S0IX)
    KeInitializeDpc(&gShutdownWdogDpc, Np05jShutdownWdogDpcRoutine, NULL);
#endif

#ifdef NP05J_V311
    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[qcpep8750] DriverEntry v6.11.0.0 PEP-native WFI, RPMh v4 + Arbitrated DRV2\n"));
#elif defined(NP05J_COORD_S0IX)
    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[qcpep8750] DriverEntry v6.11.0.0 coordinated guest idle, RPMh v4 + Arbitrated DRV2\n"));
#elif defined(NP05J_OLED_STANDBY)
    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[qcpep8750] DriverEntry v6.11.0.0 OLED lab, WFI/SCMI, Arbitrated DRV2\n"));
#else
    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[qcpep8750] DriverEntry v6.16.0.0 — SM8750 EL1 Native PEP (LeafPowerActionLatch+GpuP0P8+KEP5+AeobV2+PowerProfile+MobilePPM/DDR+CMD_DB/RPMh/RailArbiter/ClockGdsc/VideoCC/Dp0CC/DPM/PPM/QMP + WFI/SCMI/SMEM/QIs/PSCI-Reset/PSCI-OSI/PMGL-UPDG)\n"));
#endif

    WDF_DRIVER_CONFIG_INIT(&config, Np05jPepEvtDeviceAdd);
    config.EvtDriverUnload = (PFN_WDF_DRIVER_UNLOAD)Np05jVpuXlatUnload;
    status = WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &config, &driver);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (driver != NULL) {
        LoadNp05jPepRegistryOverrides(driver);
    }
    Np05jProbeKep5MailboxAndPublish(TRUE);
    Np05jMapPlatformMmioOnce();
    if (gEnableDp0CcPep != 0U) {
        KIRQL dpIrql;
        KeAcquireSpinLock(&gDpStatsLock, &dpIrql);
        if (!gDpComp8Active) {
            Np05jDp0PowerUpLocked();
        }
        KeReleaseSpinLock(&gDpStatsLock, dpIrql);
    }
    Np05jProbePsciFeatures();
    Np05jVpuXlatInit();
    QcomProfIfRegisterSnapshotProvider(Np05jFillQcomProfSnapshot);
    (VOID)Np05jPepRegisterWithPoFxGlobal(1U);
    return STATUS_SUCCESS;
}
