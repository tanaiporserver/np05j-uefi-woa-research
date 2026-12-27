/*
 * Np05jStubPep.c — Production WDF Power Engine Plug-in (PEP) + WFI/SCMI PPM + SMEM Provider
 * for nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 "Sun"/"Pakala", EL1 Gunyah Hypervisor)
 *
 * Binds ACPI\QCOM0F17 (replacing stock SC8480XP qcpep8480.sys, which crashes under Gunyah EL2
 * by issuing Glymur RPMh/CESTA/SMC requests).
 *
 * Production EL1 Architecture (v3.0.0.0):
 *   1. Bulletproof EL1-Safe WFI-Only + OS-Driven SCMI FastChannel PPM:
 *        - Accepts ONLY \_SB.CPU0..CPU7 in AcceptDeviceNotification (declines all other devices
 *          so storage/USB/PCI/GPU use standard Windows PoFx cleanly with zero EL2 SMC/RPMh).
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
#ifdef NP05J_OLED_STANDBY
#include "../Common/Np05jOledWdf.h"
#endif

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
#define CMD_DB_SLV_ID_BCM      5U
#define BCM_VOTE_VALID_BIT     0x20000000U /* Bit 29: qcpep8480 FUN_140260508 non-zero vote valid */
#define BCM_VCD_COMMIT_BIT     0x40000000U /* Bit 30: qcpep8480 FUN_14025f8a8 last BCM in VCD commit */
#define BCM_VCD_VALID_BIT      BCM_VCD_COMMIT_BIT /* Legacy alias */

#define NP05J_CPU_COUNT        8U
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
#define NP05J_GPU_CBCR_POLL_TRIES      200U /* 200 x 10 us = 2 ms bounded timeout */
#define NP05J_GPU_GDSC_POLL_TRIES      500U /* 500 x 10 us = 5 ms bounded timeout */
#define NP05J_GPU_RESET_DELAY_STEPS    100U /* 100 x 10 us = 1 ms TDR reset delay */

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
    ULONG ModernStandbyActive;   /* +0x08: standby policy, not hardware DRIPS */
    ULONG StandbyEnterCount;     /* +0x0C: standby policy entries */
    ULONG StandbyExitCount;      /* +0x10: standby policy exits */
    ULONG PsciC4Enabled;         /* +0x14: Registry EnablePsciC4Retention (0/1) */
    ULONG PsciC4AutoDisabled;    /* +0x18: 1 if C4 auto-fallback triggered after >=16 PSCI errors */
    ULONG PsciC4SuccessCount;    /* +0x1C: Clean PSCI C4 returns (x0 == 0) */
    ULONG PsciC4FailCount;       /* +0x20: Failed PSCI C4 returns */
    LONG  PsciC4LastErr;         /* +0x24: Last non-zero PSCI C4 error code */
    ULONG StandbyPerfCapPct;     /* +0x28: Dom0 (Perf) % cap during Modern Standby */
    ULONG StandbyPrimeCapPct;    /* +0x2C: Dom1 (Prime) % cap during Modern Standby */
    ULONG EnableDynamicDdrRpmh;  /* +0x30: Registry EnableDynamicDdrRpmh (0/1) */
    ULONG StandbyDdrFloorEnable; /* +0x34: Force 1353/533 MHz DDR/SHUB in Standby (0/1) */
    ULONG LastDdrMhz;            /* +0x38: Last RPMh DDR target MHz */
    ULONG LastShubMhz;           /* +0x3C: Last RPMh SHUB/LLCC target MHz */
    ULONG DdrAmcCount;           /* +0x40: RPMh AMC TCS0 commits executed */
    ULONG DdrAmcBusyDrops;       /* +0x44: RPMh AMC skipped due to TCS0 busy */
} NP05J_PEP_STANDBY_STATS, *PNP05J_PEP_STANDBY_STATS;
C_ASSERT(sizeof(NP05J_PEP_STANDBY_STATS) == 72);
C_ASSERT(IOCTL_NP05J_PEP_GET_STANDBY_STATS == 0x002221C8U);

/* ARM PSCI v1.0 CPU_SUSPEND SMC64 + SM8750 Oryon C4 Core Retention state */
#define PSCI_FN64_CPU_SUSPEND  0xC4000001ULL
#define SM8750_PSCI_C4_RET     0x00000004ULL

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

/* Safe-by-default Registry toggles (HKLM\...\Services\Np05jStubPep\Parameters) */
static ULONG gEnablePsciC4Retention = 0U; /* Default 0: pure WFI; 1: +Oryon.C4Ret PSCI 0x4 */
static ULONG gDisablePpmForCpc      = 0U; /* Default 0: PEP PPM; 1: defer to ACPI _CPC v3 */
static ULONG gEnableDynamicDdrRpmh  = 0U; /* Default 0: UEFI static DDR; 1: RPMh AMC (4761M top) */
static ULONG gGpuSlumberPepMode     = 0U; /* Default 0: IFPC-safe stub; 1: 6-clk gate; 2: +CX GDSC */
static ULONG gEnableAmuFeedback     = 1U; /* Default 1: AMU relative feedback when gAmuSafe!=0 (0=GetReg MHz fallback) */
static ULONG gEnableGpuIcbScaling   = 0U; /* Default 0: v4.10 proven 1-node 0x40000000/Flags=0; 1: opt-in 2-node SH0+MC0 */
static ULONG gStandbyPerfCapPct     = 20U;/* Standby Dom0 cap % (~1.3 GHz Perf max when Screen OFF) */
static ULONG gStandbyPrimeCapPct    = 0U; /* Standby Dom1 cap % (0% = MinFreq Prime when Screen OFF) */
static ULONG gStandbyDdrFloorEnable = 1U; /* Drop DDR/SHUB to 1353/533 MHz immediately on Standby entry */
static ULONG gAmuSafe               = 0U; /* Set 1 ONLY if UEFI proved AmuAvailable && !AmuTrapped */
static volatile LONG gSystemShutdownActive = 0; /* 1 during S5/Restart: force WFI + quiesce DDR RPMh */
static volatile LONG gPsciC4AutoDisabled  = 0;
DECLSPEC_CACHEALIGN static volatile LONG gPsciC4SuccessCount = 0;
DECLSPEC_CACHEALIGN static volatile LONG gPsciC4FailCount    = 0;
static volatile LONG gPsciC4LastErr       = 0;
static volatile LONG gStandbyEnterCount   = 0;
static volatile LONG gStandbyExitCount    = 0;
static volatile LONG gDdrAmcCount         = 0;
static volatile LONG gDdrAmcBusyDrops     = 0;
static volatile LONG gBclActiveMask       = 0; /* bit0=VPH brownout (set 2, clr 1), bit1=LowSoC (set 6, clr 5) */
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
static volatile LONG gParkRotTick         = 0;

/* SM8750 GPU0 (Adreno 830 v2) Slumber / CX GDSC / Live GX RO Telemetry State (guarded by gGpuPowerLock) */
static KSPIN_LOCK gGpuPowerLock;
static PVOID      gGpuCcPage             = NULL; /* 0x03D99000 (RO in Mode 0, RW in Mode 1/2) */
static PVOID      gGccGpuPage            = NULL; /* 0x00171000 (RO in Mode 0, RW in Mode 1/2) */
static PVOID      gGxClkCtlRoPage        = NULL; /* 0x03D68000 (STRICTLY PAGE_READONLY | PAGE_NOCACHE) */
static BOOLEAN    gGpuCcWritable         = FALSE;
static BOOLEAN    gGpuClksGated          = FALSE;
static BOOLEAN    gGpuCxCollapsed        = FALSE;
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
#define NP05J_MAX_PERF_STUB_DEVS   24U
#define NP05J_MAX_PERF_STUB_COMPS  32U
#define NP05J_MAX_PERF_STUB_SETS   16U

typedef struct _NP05J_PEP_PERF_DEV {
    volatile LONG InUse;
    BOOLEAN       IsGpu0;
    BOOLEAN       IsSpi;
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

/* Opt-in Phase 7C apps_rsc DRV 2 dynamic DDR/LLCC scaling state */
static PVOID         gRpmhDrv2Base  = NULL;
static KDPC          gDdrDpc;
static WDFWORKITEM   gDdrWorkItem   = NULL;
static volatile LONG gDdrWorkQueued = 0;
static volatile LONG gLastDdrMhz    = 0;
static volatile LONG gLastShubMhz   = 0;
static LONGLONG      gLastDdrTick   = 0;

/* PLD_PEP (0x819F6000, 24 KiB) power-limit shared memory state (<= DISPATCH_LEVEL only) */
static KSPIN_LOCK                  gPldPepLock;
static volatile NP05J_PLD_PEP_SHM *gPldPepVa        = NULL;
static ULONG                       gPldPepSeq       = 0U;
static volatile LONG               gPerfProfile     = 1; /* Default: Balanced */
static volatile LONG               gMaxDieTempDeciC = 0;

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

            /* Node 1: MC0 (LPDDR5X memory controller; matches GPU_DDR_PERF_MODE BCM addr!) */
            Np05jEncodeBcmVote(ib, ab, gBcmUnitMc0, gBcmWidthMc0, 16U, 4U, TRUE, &vote, &flags);
            QueryOut->Records[outIdx].BcmAddr = gBcmAddrMc0;
            QueryOut->Records[outIdx].VoteVal = vote;
            QueryOut->Records[outIdx].Flags   = flags;
            outIdx++;
        } else {
            /* Single-node DDR / GPU_DDR_PERF_MODE (MC0 preferred to match EBI1 Node 1) */
            ULONG addr  = (gBcmAddrMc0 != 0U) ? gBcmAddrMc0 : gBcmAddrDdr;
            ULONG unit  = (gBcmAddrMc0 != 0U) ? gBcmUnitMc0 : gBcmUnitSh0;
            ULONG width = (gBcmAddrMc0 != 0U) ? gBcmWidthMc0 : gBcmWidthSh0;
            ULONG vote  = 0U, flags = 0U;
            if (addr != 0U) {
                Np05jEncodeBcmVote(ib, ab, unit, width, 16U, 4U, TRUE, &vote, &flags);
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
    KIRQL oldIrql;
    if (gEnableSleepGpioPark == 0U || !gSleepGpiosMapped) {
        return;
    }
    KeAcquireSpinLock(&gSleepGpioLock, &oldIrql);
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
            WRITE_REGISTER_ULONG((PULONG)(base + TLMM_GPIO_CTL_OFF), (ctl & ~0x3FFU) | (gSleepPins[i].SleepCtl & 0x3FFU));
        }
        gSleepGpiosParked = TRUE;
    }
    KeReleaseSpinLock(&gSleepGpioLock, oldIrql);
}

static
VOID
Np05jPepRestoreSleepGpios(
    VOID
    )
{
    KIRQL oldIrql;
    if (gEnableSleepGpioPark == 0U || !gSleepGpiosMapped) {
        return;
    }
    KeAcquireSpinLock(&gSleepGpioLock, &oldIrql);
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
    KeReleaseSpinLock(&gSleepGpioLock, oldIrql);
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

    base = (PUCHAR)gSleepPins[slot].BaseVa;
    if (base == NULL) {
        return STATUS_SUCCESS;
    }

    {
        ULONG ctlBits = (pull & 0x3U) | ((func & 0xFU) << 2) | ((drv & 0x7U) << 6) | ((dir & 0x1U) << 9);
        KeAcquireSpinLock(&gSleepGpioLock, &oldIrql);
        if (dir == 1U) {
            ULONG io = READ_REGISTER_ULONG((PULONG)(base + TLMM_GPIO_IN_OUT_OFF));
            ULONG newIo = (val != 0U) ? (io | 0x2U) : (io & ~0x2U);
            WRITE_REGISTER_ULONG((PULONG)(base + TLMM_GPIO_IN_OUT_OFF), newIo);
        }
        {
            ULONG cur = READ_REGISTER_ULONG((PULONG)(base + TLMM_GPIO_CTL_OFF));
            WRITE_REGISTER_ULONG((PULONG)(base + TLMM_GPIO_CTL_OFF), (cur & ~0x3FFU) | ctlBits);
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
        ULONG cp = (ULONG)InterlockedCompareExchange(&ds->ThermalCapPct, 0, 0);
        ULONG fp = (ULONG)InterlockedCompareExchange(&ds->ThermalFloorPct, 0, 0);
        if (cp > 100U) {
            cp = 100U;
        }
        if (fp > cp) {
            fp = cp;
        }
        capPct[d]   = cp;
        floorPct[d] = fp;
        if (ds->Ready && ds->MaxFreqMhz > ds->MinFreqMhz) {
            ULONG span = ds->MaxFreqMhz - ds->MinFreqMhz;
            capMhz[d]   = ds->MinFreqMhz + ((span * cp) / 100U);
            floorMhz[d] = ds->MinFreqMhz + ((span * fp) / 100U);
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

    InterlockedExchange(&gPerfProfile, (LONG)msg->PerfProfile);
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
        *msg->OutPepOwnsDvfs = (gScmiPepReady != 0) ? TRUE : FALSE;
    }

    Np05jPublishPldPepLimits();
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
        ULONG minMhzFallback = (d == 0) ? 748U : 1017U;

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

        /* Select exact discrete OPP matching ~72% span for NominalPerformance / NominalRate */
        ULONG nomTarget = ds->MinFreqMhz + (((ds->MaxFreqMhz - ds->MinFreqMhz) * 72U) / 100U);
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
#ifdef NP05J_OLED_STANDBY
    ACPI_INTERFACE_STANDARD2 Acpi;
    KSPIN_LOCK StandbyLock;
    WDFWORKITEM StandbyWork;
    NP05J_OLED_STATS_V1 Oled;
    BOOLEAN StandbyStopping;
    BOOLEAN StandbyInD0;
    BOOLEAN StandbyQueued;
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

    /* Qcfgbcl8480 / qcpep8480 0x1401e4de0 authentic event enum:
     *   evt 0 = clear all
     *   evt 1 = FgBclNotifyVphNormal   -> clear bit 0 (NOT critical!)
     *   evt 2 = FgBclNotifyVphCritical -> set   bit 0
     *   evt 5 = FgBclNotifySocNormal   -> clear bit 1
     *   evt 6 = FgBclNotifySocCritical -> set   bit 1 */
    if (evt == 2U) {
        InterlockedOr(&gBclActiveMask, 1);
    } else if (evt == 1U) {
        InterlockedAnd(&gBclActiveMask, ~1);
    } else if (evt == 6U) {
        InterlockedOr(&gBclActiveMask, 2);
    } else if (evt == 5U) {
        InterlockedAnd(&gBclActiveMask, ~2);
    } else if (evt == 0U) {
        InterlockedExchange(&gBclActiveMask, 0);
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
Np05jTriggerDdrRescanImmediate(
    VOID
    )
{
    if (gEnableDynamicDdrRpmh == 0U || InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) != 0) {
        return;
    }
    InterlockedExchange(&gDdrRescanNeeded, 1);
    if (InterlockedCompareExchangePointer((PVOID volatile *)&gDdrWorkItem, NULL, NULL) != NULL) {
        LARGE_INTEGER now;
        KeQueryTickCount(&now);
        gLastDdrTick = now.QuadPart;
        if (InterlockedCompareExchange(&gDdrWorkQueued, 1, 0) == 0) {
            if (!KeInsertQueueDpc(&gDdrDpc, NULL, NULL)) {
                InterlockedExchange(&gDdrWorkQueued, 0);
            }
        }
    }
}

#include "../Common/Np05jOledWorker.h"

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
    /* Console display state is only one input in the native OLED profile. */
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
        outStats->CpuIdleStateCount   = (gEnablePsciC4Retention != 0U) ? 2U : lpiCount;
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

    WdfRequestCompleteWithInformation(Request, STATUS_NOT_SUPPORTED, 0);
}

/* =========================================================================
 * Strictly IRQL-Safe (<= HIGH_LEVEL) CPU DeviceId Matcher ("\_SB.CPU0..CPU7")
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
Np05jIsPerfStubDeviceId(
    _In_opt_ PCUNICODE_STRING DeviceId
    )
{
    /* GPU0 (Adreno 830 / MDSS Display), ACPI DSP Subsystems (qcsubsys8480: ADSS/CDSS/SCCP/SPSS/MPSS/SOCS),
     * Downstream Audio PDOs (QCOM0F22/0FF6/0FB7), EVA (QCOM0FD7), Crypto (QCOM1032), QDSS (QCOM0F56),
     * and stock QUPv3 SPI (QCOM0F0E, PEP-supplied frequency table). */
    return Np05jIsGpu0DeviceId(DeviceId) ||
           Np05jIsSpiDeviceId(DeviceId) ||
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
        KeStallExecutionProcessor(10U);
    }
    gGpuClkPollTimeouts++;
}

static
VOID
Np05jGpuCbcrDisableLocked(
    _In_ volatile ULONG *Reg
    )
{
    ULONG v = READ_REGISTER_ULONG((PULONG)Reg);
    WRITE_REGISTER_ULONG((PULONG)Reg, v & ~QCOM_CBCR_CLK_ENABLE_BIT);
    for (ULONG t = 0; t < NP05J_GPU_CBCR_POLL_TRIES; t++) {
        v = READ_REGISTER_ULONG((PULONG)Reg);
        if ((v & QCOM_CBCR_CLK_OFF_BIT) != 0U) {
            return;
        }
        KeStallExecutionProcessor(10U);
    }
    gGpuClkPollTimeouts++;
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

    /* Reverse G1MD order (6 non-AON branch CBCRs; AON/critical CBCRs stay ON) */
    Np05jGpuCbcrDisableLocked((volatile ULONG *)(cc  + GPU_CC_AHB_CBCR_OFF));
    Np05jGpuCbcrDisableLocked((volatile ULONG *)(cc  + GPU_CC_CXO_CBCR_OFF));
    Np05jGpuCbcrDisableLocked((volatile ULONG *)(cc  + GPU_CC_CX_GMU_CBCR_OFF));
    Np05jGpuCbcrDisableLocked((volatile ULONG *)(cc  + GPU_CC_MEMNOC_GFX_CBCR_OFF));
    Np05jGpuCbcrDisableLocked((volatile ULONG *)(gcc + GCC_GPU_GEMNOC_GFX_CBCR_OFF));
    Np05jGpuCbcrDisableLocked((volatile ULONG *)(cc  + GPU_CC_HUB_CX_INT_CBCR_OFF));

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
        KeStallExecutionProcessor(10U);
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
Np05jSendRpmhAmcPair(
    _In_ ULONG Addr0,
    _In_ ULONG Data0,
    _In_ ULONG Addr1,
    _In_ ULONG Data1
    )
{
    if (gRpmhDrv2Base == NULL || Addr0 == 0U) {
        return;
    }
    BOOLEAN locked = FALSE;
    if (InterlockedCompareExchange(&gRpmhLockInitialized, 0, 0) != 0 && KeGetCurrentIrql() <= APC_LEVEL) {
        ExAcquireFastMutex(&gRpmhLock);
        locked = TRUE;
    }

    PUCHAR tcs0 = (PUCHAR)gRpmhDrv2Base + 0xD00U;
    /* Wait briefly for TCS 0 idle (STATUS @ +0x28, bit 0 == 1) */
    for (ULONG t = 0; t < 100U; t++) {
        if ((READ_REGISTER_ULONG((PULONG)(tcs0 + 0x28)) & 1U) != 0U) {
            break;
        }
        KeStallExecutionProcessor(2U);
    }
    if ((READ_REGISTER_ULONG((PULONG)(tcs0 + 0x28)) & 1U) == 0U) {
        if (locked) {
            ExReleaseFastMutex(&gRpmhLock);
        }
        InterlockedIncrement(&gDdrAmcBusyDrops);
        return; /* Busy — skip this tick rather than stall */
    }

    ULONG mask = 1U;
    WRITE_REGISTER_ULONG((PULONG)(tcs0 + 0x08), 1U);          /* IRQ_CLEAR for TCS 0 */
    WRITE_REGISTER_ULONG((PULONG)(tcs0 + 0x34), 0x00010108U); /* CMD0 MSGID: write+resp+len=8 */
    WRITE_REGISTER_ULONG((PULONG)(tcs0 + 0x38), Addr0);
    WRITE_REGISTER_ULONG((PULONG)(tcs0 + 0x3C), Data0);
    if (Addr1 != 0U) {
        mask |= 2U;
        WRITE_REGISTER_ULONG((PULONG)(tcs0 + 0x4C), 0x00010108U); /* CMD1 (stride 0x18) */
        WRITE_REGISTER_ULONG((PULONG)(tcs0 + 0x50), Addr1);
        WRITE_REGISTER_ULONG((PULONG)(tcs0 + 0x54), Data1);
    }
    WRITE_REGISTER_ULONG((PULONG)(tcs0 + 0x20), mask); /* CMD_WAIT_FOR_CMPL */
    WRITE_REGISTER_ULONG((PULONG)(tcs0 + 0x2C), mask); /* CMD_ENABLE */

    /* RpmhDxe.efi 0x6cd8..0x6cf0: ensure AMC_MODE_EN (bit 16), clear TRIGGER (bit 24), then set TRIGGER */
    ULONG ctrl = READ_REGISTER_ULONG((PULONG)(tcs0 + 0x24));
    ctrl = (ctrl | 0x00010000U) & ~0x01000000U;
    WRITE_REGISTER_ULONG((PULONG)(tcs0 + 0x24), ctrl);
    ctrl = READ_REGISTER_ULONG((PULONG)(tcs0 + 0x24));
    WRITE_REGISTER_ULONG((PULONG)(tcs0 + 0x24), ctrl | 0x01000000U);

    /* Wait briefly for TCS 0 idle & acknowledge TCS 0 IRQ */
    for (ULONG t = 0; t < 100U; t++) {
        if ((READ_REGISTER_ULONG((PULONG)(tcs0 + 0x28)) & 1U) != 0U) {
            break;
        }
        KeStallExecutionProcessor(2U);
    }
    WRITE_REGISTER_ULONG((PULONG)(tcs0 + 0x08), 1U); /* IRQ_CLEAR */
    InterlockedIncrement(&gDdrAmcCount);

    if (locked) {
        ExReleaseFastMutex(&gRpmhLock);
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

        if (gEnableDynamicDdrRpmh != 0U && gRpmhDrv2Base != NULL && gBcmAddrMc0 != 0U) {
            /* Map max active CPU domain frequency -> NP05J vendor_boot_7.dts memlat DDR/LLCC curves */
            ULONG mhz0 = 0U, mhz1 = 0U;
            LONG l0 = InterlockedCompareExchange(&gDom[0].LastWrittenLevel, 0, 0);
            LONG l1 = InterlockedCompareExchange(&gDom[1].LastWrittenLevel, 0, 0);
            if (l0 >= 0 && l0 < 64) mhz0 = gDom[0].LevelToMhz[l0];
            if (l1 >= 0 && l1 < 64) mhz1 = gDom[1].LevelToMhz[l1];
            ULONG peakCpuMhz = (mhz1 > mhz0) ? mhz1 : mhz0;

            ULONG targetDdrMhz  = 2092U;
            ULONG targetShubMhz = 806U;
            ULONG prof = (ULONG)InterlockedCompareExchange(&gPerfProfile, 0, 0);
            if (gStandbyDdrFloorEnable != 0U &&
                InterlockedCompareExchange(&gModernStandbyActive, 0, 0) != 0) {
                /* Lowest verified SM8750 vendor_boot_7.dts DDR/LLCC bin in Modern Standby */
                targetDdrMhz = 1353U; targetShubMhz = 533U;
            } else if (peakCpuMhz <= 1100U) {
                targetDdrMhz = 1353U; targetShubMhz = 533U;
            } else if (peakCpuMhz <= 1800U) {
                targetDdrMhz = 2092U; targetShubMhz = 600U;
            } else if (peakCpuMhz <= 2600U) {
                targetDdrMhz = 3187U; targetShubMhz = 806U;
            } else if (peakCpuMhz <= 3400U) {
                targetDdrMhz = 3686U; targetShubMhz = 933U;
            } else if (peakCpuMhz <= 3800U && prof < 2U) {
                targetDdrMhz = 4224U; targetShubMhz = 1066U;
            } else {
                /* SM8750 vendor_boot_6.dts top bin: LPDDR5X-9600 (4761 MHz) + LLCC 1211 MHz */
                targetDdrMhz = 4761U; targetShubMhz = 1211U;
            }

            if ((LONG)targetDdrMhz != InterlockedCompareExchange(&gLastDdrMhz, 0, 0) ||
                (LONG)targetShubMhz != InterlockedCompareExchange(&gLastShubMhz, 0, 0)) {
                InterlockedExchange(&gLastDdrMhz, (LONG)targetDdrMhz);
                InterlockedExchange(&gLastShubMhz, (LONG)targetShubMhz);
                Np05jPublishPldPepLimits();

                /* Authentic qcpep8480 BCM VCD vote (bit30=COMMIT | bit29=VALID | x<<14 | y):
                 *   DDR  BW = targetDdrMhz  * 16 B/cycle (4x32-bit LPDDR5X)
                 *   SHUB BW = targetShubMhz * 16 B/cycle (LLCC/GEMNOC) */
                ULONG voteMc = 0U, flagsMc = 0U;
                ULONG voteSh = 0U, flagsSh = 0U;
                Np05jEncodeBcmVote((ULONGLONG)targetDdrMhz  * 1000000ULL * 16ULL, 0ULL,
                                   gBcmUnitMc0, gBcmWidthMc0, 16U, 4U, TRUE, &voteMc, &flagsMc);
                Np05jEncodeBcmVote((ULONGLONG)targetShubMhz * 1000000ULL * 16ULL, 0ULL,
                                   gBcmUnitSh0, gBcmWidthSh0, 16U, 2U, TRUE, &voteSh, &flagsSh);
                UNREFERENCED_PARAMETER(flagsMc);
                UNREFERENCED_PARAMETER(flagsSh);

                Np05jSendRpmhAmcPair(gBcmAddrMc0, voteMc, gBcmAddrSh0, voteSh);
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
 * Accepts \_SB.CPU0..CPU7 (EL1-safe WFI + SCMI PPM) and \_SB.UAR1 (BT RCG
 * 0x0011E77C baud clock control); declines ALL other peripheral devices.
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
            PNP05J_PEP_PERF_DEV slot = NULL;
            for (ULONG i = 0; i < NP05J_MAX_PERF_STUB_DEVS; i++) {
                if (InterlockedCompareExchange(&gPerfStubDevs[i].InUse, 1, 0) == 0) {
                    RtlZeroMemory(gPerfStubDevs[i].CurrentState, sizeof(gPerfStubDevs[i].CurrentState));
                    gPerfStubDevs[i].IsGpu0 = isGpu0;
                    gPerfStubDevs[i].IsSpi  = isSpi;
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
                    KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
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
        return TRUE;
    }
    case PEP_DPM_UNREGISTER_DEVICE: {
        PPEP_UNREGISTER_DEVICE unreg = (PPEP_UNREGISTER_DEVICE)Data;
        ULONG_PTR p = (ULONG_PTR)unreg->DeviceHandle;
        ULONG_PTR cpuBase = (ULONG_PTR)&gCpus[0];
        PNP05J_PEP_PERF_DEV dev = Np05jHandleToPerfDev(unreg->DeviceHandle);
        if (p >= cpuBase && p < cpuBase + sizeof(gCpus)) {
            PNP05J_PEP_CPU cpu = (PNP05J_PEP_CPU)unreg->DeviceHandle;
            cpu->Registered = FALSE;
        } else if (dev != NULL) {
            if (dev->IsGpu0) {
                KIRQL oldIrql;
                KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
                gGpu0Registered = 0U;
                KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
                dev->IsGpu0 = FALSE;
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
    case PEP_DPM_RESET_SOC_SUBSYSTEM_ACCOUNTING:
        return TRUE;
    case PEP_DPM_COMPONENT_IDLE_CONSTRAINTS:
        /* No platform idle states advertised. Decline an inconsistent
         * nonempty request rather than report uninitialized constraints. */
        return ((PPEP_COMPONENT_PLATFORM_CONSTRAINTS)Data)->PlatformStateCount == 0;
    case PEP_DPM_DEVICE_IDLE_CONSTRAINTS:
        return ((PPEP_DEVICE_PLATFORM_CONSTRAINTS)Data)->PlatformStateCount == 0;
    case PEP_DPM_DEVICE_POWER_STATE: {
        PPEP_DEVICE_POWER_STATE ps = (PPEP_DEVICE_POWER_STATE)Data;
        PNP05J_PEP_PERF_DEV dev = Np05jHandleToPerfDev(ps->DeviceHandle);
        if (dev != NULL && dev->IsGpu0 && ps->PowerState == PowerDeviceD0 && !ps->Complete) {
            BOOLEAN notifyUp = FALSE;
            KIRQL oldIrql;
            KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
            if (gGpuSlumberPepMode >= 2U && gGpuCcWritable && gGpuCxCollapsed) {
                Np05jGpuCxGdscEnableLocked();
                gGpuComp1Set2 = 1U;
                notifyUp = TRUE;
            }
            if (gGpuSlumberPepMode >= 1U && gGpuCcWritable && gGpuClksGated) {
                Np05jGpuUngate6ClocksLocked();
            }
            gGpuComp1FState = 0U;
            KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
            if (notifyUp) {
                Np05jNotifyFootswitch("\\_SB.GPU0", "gpu_cc_cx_gdsc/enable", 3U);
            }
        }
        return TRUE;
    }
    case PEP_DPM_NOTIFY_COMPONENT_IDLE_STATE: {
        PPEP_NOTIFY_COMPONENT_IDLE_STATE idle = (PPEP_NOTIFY_COMPONENT_IDLE_STATE)Data;
        PNP05J_PEP_PERF_DEV dev = Np05jHandleToPerfDev(idle->DeviceHandle);
        /* Binary-verified qcpep8480.sys @ 0x1401037a0..0x1401037f4:
         * Act strictly on \_SB.GPU0 Comp #1 (GRAPHICS_POWER_STATES) for the 2 active transitions:
         *   1. (!DriverNotified && IdleState == 0): F1 -> F0 power-up BEFORE KMD SlumberExit + GmuFw reload
         *   2. (DriverNotified  && IdleState >  0): F0 -> F1 power-down AFTER KMD A8xGmuSlumberEnter */
        if (dev != NULL && dev->IsGpu0 && idle->Component == 1U) {
            if (!idle->DriverNotified && idle->IdleState == 0U) {
                BOOLEAN notifyUp = FALSE;
                KIRQL oldIrql;
                KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
                gGpuF1ToF0Count++;
                if (gGpuSlumberPepMode >= 2U && gGpuCcWritable) {
                    Np05jGpuCxGdscEnableLocked();
                    gGpuComp1Set2 = 1U;
                    notifyUp = TRUE;
                }
                if (gGpuSlumberPepMode >= 1U && gGpuCcWritable) {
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
                /* Capture GX headswitch status BEFORE gating gpu_cc_ahb_clk / CX GDSC */
                Np05jGpuSnapshotGxGdscrLocked();
                gGpuF0ToF1Count++;
                gGpuComp1FState = idle->IdleState;
                if (gGpuSlumberPepMode >= 1U && gGpuCcWritable) {
                    Np05jGpuGate6ClocksLocked();
                }
                if (gGpuSlumberPepMode >= 2U && gGpuCcWritable) {
                    Np05jGpuCxGdscDisableLocked();
                    gGpuComp1Set2 = 2U;
                    notifyDn = TRUE;
                }
                KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
                if (notifyDn) {
                    Np05jNotifyFootswitch("\\_SB.GPU0", "gpu_cc_cx_gdsc/enable", 2U);
                }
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
                if (dev != NULL && dev->IsGpu0 && inV2->ComponentIndex == 1U && (setIdx == 0U || setIdx == 2U)) {
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
                    if (setIdx == 0U) {
                        gGpuComp1Set0 = stVal;
                        if (stVal == 1U) {
                            gGpuGfxResetCount++;
                            if (gGpuSlumberPepMode == 2U && gGpuCcWritable) {
                                Np05jGpuSnapshotGxGdscrLocked();
                                Np05jGpuCxGdscDisableLocked();
                                for (ULONG step = 0; step < NP05J_GPU_RESET_DELAY_STEPS; step++) {
                                    KeStallExecutionProcessor(10U);
                                }
                                Np05jGpuCxGdscEnableLocked();
                                gGpuComp1Set2 = 1U;
                            }
                        }
                    } else if (setIdx == 2U) {
                        gGpuComp1Set2 = stVal;
                        if (gGpuSlumberPepMode == 2U && gGpuCcWritable) {
                            if (stVal == 1U) {
                                Np05jGpuCxGdscEnableLocked();
                            } else if (stVal == 2U) {
                                Np05jGpuSnapshotGxGdscrLocked();
                                Np05jGpuCxGdscDisableLocked();
                            }
                        }
                    }
                    KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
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
         * ASCD/AUCD) so PoFxRegisterComponentPerfStates(Flags=0) returns STATUS_SUCCESS! */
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
                if (dev->IsGpu0 && req->Component == 1U && (setIdx == 0U || setIdx == 2U)) {
                    KIRQL oldIrql;
                    KeAcquireSpinLock(&gGpuPowerLock, &oldIrql);
                    if (setIdx == 0U) {
                        gGpuComp1Set0 = (ULONG)stateVal;
                        if (stateVal == 1ULL) {
                            gGpuGfxResetCount++;
                            if (gGpuSlumberPepMode == 2U && gGpuCcWritable) {
                                Np05jGpuSnapshotGxGdscrLocked();
                                Np05jGpuCxGdscDisableLocked();
                                for (ULONG step = 0; step < NP05J_GPU_RESET_DELAY_STEPS; step++) {
                                    KeStallExecutionProcessor(10U);
                                }
                                Np05jGpuCxGdscEnableLocked();
                                gGpuComp1Set2 = 1U;
                            }
                        }
                    } else if (setIdx == 2U) {
                        gGpuComp1Set2 = (ULONG)stateVal;
                        if (gGpuSlumberPepMode == 2U && gGpuCcWritable) {
                            if (stateVal == 1ULL) {
                                Np05jGpuCxGdscEnableLocked();
                            } else if (stateVal == 2ULL) {
                                Np05jGpuSnapshotGxGdscrLocked();
                                Np05jGpuCxGdscDisableLocked();
                            }
                        }
                    }
                    KeReleaseSpinLock(&gGpuPowerLock, oldIrql);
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
    case PEP_DPM_QUERY_SOC_SUBSYSTEM_COUNT: {
        PPEP_QUERY_SOC_SUBSYSTEM_COUNT cnt = (PPEP_QUERY_SOC_SUBSYSTEM_COUNT)Data;
        cnt->SubsystemCount = 0;
        return TRUE;
    }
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
#else
static
NTSTATUS
Np05jPsciC4HaltRoutine(
    _Inout_opt_ PVOID Context
    )
{
    UNREFERENCED_PARAMETER(Context);
    if (InterlockedCompareExchange(&gPsciC4AutoDisabled, 0, 0) != 0) {
        _DataSynchronizationBarrier();
        __wfi();
        return STATUS_SUCCESS;
    }
    /* Core retention (PSCI power_state = 0x00000004): Gunyah preserves full EL1
     * architectural context & cache coherency across return from SMC #0. */
    register ULONGLONG r0 __asm__("x0") = PSCI_FN64_CPU_SUSPEND;
    register ULONGLONG r1 __asm__("x1") = SM8750_PSCI_C4_RET;
    register ULONGLONG r2 __asm__("x2") = 0ULL;
    register ULONGLONG r3 __asm__("x3") = 0ULL;
    _DataSynchronizationBarrier();
    __asm__ __volatile__(
        "smc #0"
        : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3)
        :
        : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11",
          "x12", "x13", "x14", "x15", "x16", "x17", "cc", "memory"
    );
    if ((LONGLONG)r0 != 0LL) {
        InterlockedExchange(&gPsciC4LastErr, (LONG)r0);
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

    /* Apply thermal ceiling, BCL brownout protection, Modern Standby clamp & profile floor */
    ULONG capPct   = (ULONG)InterlockedCompareExchange(&ds->ThermalCapPct, 0, 0);
    ULONG floorPct = (ULONG)InterlockedCompareExchange(&ds->ThermalFloorPct, 0, 0);
    if (InterlockedCompareExchange(&gModernStandbyActive, 0, 0) != 0) {
        ULONG sbCap = (Domain == 0U) ? gStandbyPerfCapPct : gStandbyPrimeCapPct;
        if (capPct > sbCap) {
            capPct = sbCap;
        }
        floorPct = 0U;
    }
    if (InterlockedCompareExchange(&gBclCriticalActive, 0, 0) != 0) {
        ULONG bclCap = (Domain == 0U) ? 75U : 65U;
        if (capPct > bclCap) {
            capPct = bclCap;
        }
    }
    if (capPct > 100U) capPct = 100U;
    if (floorPct > capPct) floorPct = capPct;

    ULONG spanMhz  = (ds->MaxFreqMhz > ds->MinFreqMhz) ? (ds->MaxFreqMhz - ds->MinFreqMhz) : 0U;
    ULONG capMhz   = ds->MinFreqMhz + ((spanMhz * capPct) / 100U);
    ULONG floorMhz = ds->MinFreqMhz + ((spanMhz * floorPct) / 100U);

    if (DesiredMhz > capMhz)   DesiredMhz = capMhz;
    if (DesiredMhz < floorMhz) DesiredMhz = floorMhz;

    /* States[] is strictly DESCENDING ([0]=max MHz .. [Count-1]=min MHz). */
    ULONG bestIdx = ds->StateCount - 1U;
    for (LONG i = (LONG)ds->StateCount - 1; i >= 0; i--) {
        if (ds->StateFreqMhz[i] >= DesiredMhz) {
            bestIdx = (ULONG)i;
            break;
        }
        if (i == 0) {
            bestIdx = 0U;
        }
    }
    /* Never exceed ThermalCapPct ceiling: step down to highest OPP <= capMhz */
    while (ds->StateFreqMhz[bestIdx] > capMhz && (bestIdx + 1U) < ds->StateCount) {
        bestIdx++;
    }

    /* Lock-free latest-wins single-writer publish so concurrent cores never reorder MMIO writes */
    LONG targetLvl = (LONG)ds->StateScmiLvl[bestIdx];
    InterlockedExchange(&ds->DesiredLevel, targetLvl);

    BOOLEAN wroteAny = FALSE;
    for (;;) {
        if (InterlockedCompareExchange(&ds->WriteBusy, 1, 0) != 0) {
            break;
        }
        for (;;) {
            LONG want = InterlockedCompareExchange(&ds->DesiredLevel, 0, 0);
            if (want < 0 || want == InterlockedCompareExchange(&ds->LastWrittenLevel, 0, 0)) {
                break;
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
            LARGE_INTEGER now;
            KeQueryTickCount(&now);
            if ((now.QuadPart - gLastDdrTick) >= 6LL) { /* ~90-100 ms */
                if (InterlockedCompareExchange(&gDdrWorkQueued, 1, 0) == 0) {
                    gLastDdrTick = now.QuadPart;
                    if (!KeInsertQueueDpc(&gDdrDpc, NULL, NULL)) {
                        InterlockedExchange(&gDdrWorkQueued, 0);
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
    ULONG idleCount = (gEnablePsciC4Retention != 0U) ? 2U : 0U;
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

    switch (Notification) {
    /* 1. Preserve DSDT _LPI ("NCC.C1" pure EL1 WFI) by default; override only when PSCI C4 enabled */
    case PEP_NOTIFY_PPM_LPI_SUPPORTED: {
        PPEP_PPM_LPI_SUPPORTED lpi = (PPEP_PPM_LPI_SUPPORTED)Data;
        lpi->OverrideLpiStates = (gEnablePsciC4Retention != 0U) ? TRUE : FALSE;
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
            q->IdleStates[0].CStateType            = 1; /* C1 WFI */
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
            idleArr[1].CStateType            = 2; /* C4 Core Retention (PSCI 0x4) */
            idleArr[1].WakesSpuriously       = 1;
            idleArr[1].PlatformOnly          = 0;
            idleArr[1].Autonomous            = 0;
            /* Perf (dom 0): 222/560 us; Prime (dom 1): 302/686 us (100 ns units) */
            idleArr[1].Latency               = (dom == 0U) ? 2220U : 3020U;
            idleArr[1].BreakEvenDuration     = (dom == 0U) ? 5600U : 6860U;
        }
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_PROCESSOR_STATE_NAME: {
        PPEP_PPM_QUERY_STATE_NAME sn = (PPEP_PPM_QUERY_STATE_NAME)Data;
        static const WCHAR kWfiName[] = L"Oryon.WFI";
        static const WCHAR kC4Name[]  = L"Oryon.C4Ret";
        const WCHAR *src = NULL;
        USHORT reqBytes = 0;

        if (sn->StateIndex == 0U) {
            src = kWfiName;
            reqBytes = (USHORT)sizeof(kWfiName);
        } else if (sn->StateIndex == 1U && gEnablePsciC4Retention != 0U) {
            src = kC4Name;
            reqBytes = (USHORT)sizeof(kC4Name);
        } else {
            break;
        }
        if (sn->Name == NULL || sn->NameSize < reqBytes) {
            sn->NameSize = reqBytes;
            handled = TRUE;
            break;
        }
        RtlCopyMemory(sn->Name, src, reqBytes);
        sn->NameSize = reqBytes;
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_PLATFORM_STATES: {
        PPEP_PPM_QUERY_PLATFORM_STATES ps = (PPEP_PPM_QUERY_PLATFORM_STATES)Data;
        ps->PlatformStateCount = 0U;
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_PLATFORM_STATE_RESIDENCIES: {
        PPEP_PPM_PLATFORM_STATE_RESIDENCIES r = (PPEP_PPM_PLATFORM_STATE_RESIDENCIES)Data;
        if (r->States != NULL && r->Count > 0U) {
            RtlZeroMemory(r->States, r->Count * sizeof(PEP_PPM_PLATFORM_STATE_RESIDENCY));
        }
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_COORDINATED_STATES: {
        PPEP_PPM_QUERY_COORDINATED_STATES cs = (PPEP_PPM_QUERY_COORDINATED_STATES)Data;
        cs->Count = 0U;
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_QUERY_VETO_REASONS: {
        PPEP_PPM_QUERY_VETO_REASONS vr = (PPEP_PPM_QUERY_VETO_REASONS)Data;
        vr->VetoReasonCount = 0U;
        InterlockedIncrement(&gPpmNotifyOtherCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_TEST_IDLE_STATE: {
        PPEP_PPM_TEST_IDLE_STATE t = (PPEP_PPM_TEST_IDLE_STATE)Data;
        t->VetoReason = PEP_IDLE_VETO_NONE;
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_IDLE_PRE_EXECUTE: {
        PPEP_PPM_IDLE_EXECUTE pre = (PPEP_PPM_IDLE_EXECUTE)Data;
        pre->Status = STATUS_SUCCESS;
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_IDLE_EXECUTE: {
        PPEP_PPM_IDLE_EXECUTE ex = (PPEP_PPM_IDLE_EXECUTE)Data;
        PPROCESSOR_HALT_ROUTINE haltFn = (ex->ProcessorState == 1U &&
                                          gEnablePsciC4Retention != 0U &&
                                          InterlockedCompareExchange(&gSystemShutdownActive, 0, 0) == 0)
            ? Np05jPsciC4HaltRoutine
            : Np05jWfiHaltRoutine;
        if (cpu != NULL) {
            cpu->IdleExecCount++;
        } else {
            InterlockedIncrement(&gPpmIdleExecCount);
        }
        if (gKernelInfo.ProcessorHalt != NULL) {
            ex->Status = gKernelInfo.ProcessorHalt(
                PROCESSOR_HALT_CACHE_COHERENT | PROCESSOR_HALT_CONTEXT_RETAINED,
                NULL,
                haltFn
            );
        } else {
            ex->Status = haltFn(NULL);
        }
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_PARK_SELECTION: {
        PPEP_PPM_PARK_SELECTION ps = (PPEP_PPM_PARK_SELECTION)Data;
        ULONG prof = (ULONG)InterlockedCompareExchange(&gPerfProfile, 0, 0);
        BOOLEAN parkPrime = (prof == 0U || InterlockedCompareExchange(&gBclCriticalActive, 0, 0) != 0);
        if (ps->Processors != NULL) {
            for (ULONG i = 0; i < ps->Count; i++) {
                PNP05J_PEP_CPU pCpu = Np05jHandleToCpu(ps->Processors[i].Processor);
                if (parkPrime && pCpu != NULL && pCpu->Domain == 1U) {
                    ps->Processors[i].PepPreference = PROCESSOR_PARK_PREFERENCE_PARKED;
                } else {
                    ps->Processors[i].PepPreference = PROCESSOR_PARK_PREFERENCE_NONE;
                }
            }
        }
        InterlockedIncrement(&gPpmParkSelCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_PARK_SELECTION_V2: {
        PPEP_PPM_PARK_SELECTION_V2 ps = (PPEP_PPM_PARK_SELECTION_V2)Data;
        ULONG prof = (ULONG)InterlockedCompareExchange(&gPerfProfile, 0, 0);
        BOOLEAN parkPrime = (prof == 0U || InterlockedCompareExchange(&gBclCriticalActive, 0, 0) != 0);
        /* Match qcpep8480 0x140275220: in Eco/BCL mode, prefer parking high-leakage Prime cores
         * (CPU6/7) and rotate one preferred unparked Perf core (CPU0..5) to spread die heat. */
        ULONG rotCore = ((ULONG)InterlockedIncrement(&gParkRotTick) >> 8) % 6U;
        if (ps->Processors != NULL) {
            for (ULONG i = 0; i < ps->Count; i++) {
                PNP05J_PEP_CPU pCpu = Np05jHandleToCpu(ps->Processors[i].Processor);
                if (parkPrime && pCpu != NULL) {
                    if (pCpu->Domain == 1U) {
                        ps->Processors[i].PepPreference = PROCESSOR_PARK_PREFERENCE_PARKED;
                    } else if (pCpu->CpuIndex == rotCore) {
                        ps->Processors[i].PepPreference = PROCESSOR_PARK_PREFERENCE_UNPARKED;
                    } else {
                        ps->Processors[i].PepPreference = PROCESSOR_PARK_PREFERENCE_NONE;
                    }
                } else {
                    ps->Processors[i].PepPreference = PROCESSOR_PARK_PREFERENCE_NONE;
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
        InterlockedExchange(&gPpmParkedMask, (LONG)mask);
        InterlockedIncrement(&gPpmParkMaskCount);
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_IDLE_COMPLETE:
    case PEP_NOTIFY_PPM_PERF_CHECK_COMPLETE:
        handled = TRUE;
        break;

    case PEP_NOTIFY_PPM_ENTER_SYSTEM_STATE: {
        PPEP_PPM_ENTER_SYSTEM_STATE ess = (PPEP_PPM_ENTER_SYSTEM_STATE)Data;
        if (ess != NULL && ess->TargetState >= PowerSystemShutdown) {
            InterlockedExchange(&gSystemShutdownActive, 1);
            if (KeRemoveQueueDpc(&gDdrDpc)) {
                InterlockedExchange(&gDdrWorkQueued, 0);
            }
        }
        Np05jPepParkSleepGpios();
        handled = TRUE;
        break;
    }

    case PEP_NOTIFY_PPM_RESUME_FROM_SYSTEM_STATE:
        InterlockedExchange(&gSystemShutdownActive, 0);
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
        ULONG capPct = (ULONG)InterlockedCompareExchange(&gDom[dom].ThermalCapPct, 0, 0);
        BOOLEAN bcl  = (InterlockedCompareExchange(&gBclCriticalActive, 0, 0) != 0);
        BOOLEAN sb   = (InterlockedCompareExchange(&gModernStandbyActive, 0, 0) != 0);
        if (sb) {
            ULONG sbCap = (dom == 0U) ? gStandbyPerfCapPct : gStandbyPrimeCapPct;
            if (capPct > sbCap) capPct = sbCap;
        }
        if (bcl) {
            ULONG bclCap = (dom == 0U) ? 75U : 65U;
            if (capPct > bclCap) capPct = bclCap;
        }
        if (capPct > 100U) capPct = 100U;
        ULONG span = gDom[dom].MaxFreqMhz - gDom[dom].MinFreqMhz;
        ULONG guaranteed = gDom[dom].MinFreqMhz + ((span * capPct) / 100U);
        /* fxppm.sys 0x140031484 invariant: GuaranteedPerformanceLimit MUST stay <= NominalFreqMhz! */
        if (guaranteed > gDom[dom].NominalFreqMhz) {
            guaranteed = gDom[dom].NominalFreqMhz;
        }
        if (guaranteed < gDom[dom].MinFreqMhz) {
            guaranteed = gDom[dom].MinFreqMhz;
        }
        c->GuaranteedPerformanceLimit = guaranteed;
        c->LimitReasons               = ((capPct < 100U && !sb && !bcl) ? PERFORMANCE_LIMIT_THERMAL : 0U) |
                                        ((bcl || sb) ? PERFORMANCE_LIMIT_POWER : 0U);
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
    /* Do not inherit old lab opt-ins for C4, hardware clock collapse, AMU,
     * GPIO parking or DDR transactions. Keep the existing EL1 WFI table. */
    gEnableSleepGpioPark = gEnableAmuFeedback = gStandbyDdrFloorEnable = 0U;
#endif
    WDFKEY key = NULL;
    if (!NT_SUCCESS(WdfDriverOpenParametersRegistryKey(Driver, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &key)) || key == NULL) {
        return;
    }
    UNICODE_STRING valName;
    ULONG val = 0;

#ifndef NP05J_OLED_STANDBY
    RtlInitUnicodeString(&valName, L"EnablePsciC4Retention");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gEnablePsciC4Retention = (val != 0U) ? 1U : 0U;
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
#endif
    RtlInitUnicodeString(&valName, L"StandbyPerfCapPct");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gStandbyPerfCapPct = (val <= 100U) ? val : 100U;
    }
    RtlInitUnicodeString(&valName, L"StandbyPrimeCapPct");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gStandbyPrimeCapPct = (val <= 100U) ? val : 100U;
    }
#ifndef NP05J_OLED_STANDBY
    RtlInitUnicodeString(&valName, L"StandbyDdrFloorEnable");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        gStandbyDdrFloorEnable = (val != 0U) ? 1U : 0U;
    }
#endif
    WdfRegistryClose(key);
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
    Np05jPepMapSleepGpiosOnce();

    /* Map GCC_QUPV3_WRAP2_S6 RCG (0x0011E77C) for \_SB.UAR1 BT 3M/3.2M/4M clock switching */
    if (gUar1RcgPage == NULL) {
        pa.QuadPart = (LONGLONG)(SM8750_UAR1_RCG_PA & ~0xFFFULL);
        gUar1RcgPage = MmMapIoSpaceEx(pa, 0x1000U, PAGE_READWRITE | PAGE_NOCACHE);
        if (gUar1RcgPage != NULL) {
            gUar1RcgRegs = (volatile ULONG *)((PUCHAR)gUar1RcgPage + (SM8750_UAR1_RCG_PA & 0xFFFU));
            Np05jSnapshotUar1RcgRegs();
        }
    }

    /* Map apps_rsc DRV 2 ONLY when user explicitly opted into EnableDynamicDdrRpmh=1 */
    if (gEnableDynamicDdrRpmh != 0U && gRpmhDrv2Base == NULL) {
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
            "[Np05jStubPep] v5.2.0.0 PoFxRegisterPluginEx(src=%lu) OK (SCMI=%ld C4=%lu CPC=%lu DynDDR=%lu SbCap=%lu/%lu SbDdr=%lu GpuMode=%lu GpuIcb=%lu AMU=%lu/%lu SleepPark=%lu UAR1_RCG=%p)\n",
            SourceTag, gScmiPepReady, gEnablePsciC4Retention, gDisablePpmForCpc, gEnableDynamicDdrRpmh, gStandbyPerfCapPct, gStandbyPrimeCapPct, gStandbyDdrFloorEnable, gGpuSlumberPepMode, gEnableGpuIcbScaling, gEnableAmuFeedback, gAmuSafe, gEnableSleepGpioPark, gUar1RcgRegs));
    } else {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[Np05jStubPep] PoFxRegisterPluginEx(src=%lu) failed: 0x%08x\n", SourceTag, status));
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

    Np05jMapPlatformMmioOnce();
    (VOID)Np05jPepInitSmemAndCallbacks(Device, ctx);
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

static
NTSTATUS
Np05jPepEvtShutdownPreprocess(
    _In_    WDFDEVICE Device,
    _Inout_ PIRP      Irp
    )
{
    UNREFERENCED_PARAMETER(Device);
    InterlockedExchange(&gSystemShutdownActive, 1);
    if (KeRemoveQueueDpc(&gDdrDpc)) {
        InterlockedExchange(&gDdrWorkQueued, 0);
    }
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
    InterlockedExchange(&gSystemShutdownActive, 0);
#ifdef NP05J_OLED_STANDBY
    /* A fresh D0 epoch must not inherit an earlier display-off or cap. */
    NpStandbyEvent(GetPepContext(Device), NpStandbyReset);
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
#ifdef NP05J_OLED_STANDBY
    NpStandbyQuiesce(GetPepContext(Device));
#endif
    if (TargetState >= WdfPowerDeviceD3) {
        InterlockedExchange(&gSystemShutdownActive, 1);
        if (KeRemoveQueueDpc(&gDdrDpc)) {
            InterlockedExchange(&gDdrWorkQueued, 0);
        }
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
    WDFWORKITEM ddrWi = (WDFWORKITEM)InterlockedExchangePointer((PVOID volatile *)&gDdrWorkItem, NULL);
    WDFWORKITEM uarWi = (WDFWORKITEM)InterlockedExchangePointer((PVOID volatile *)&gUar1TelemWork, NULL);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    if (KeRemoveQueueDpc(&gDdrDpc)) {
        InterlockedExchange(&gDdrWorkQueued, 0);
    }
    KeFlushQueuedDpcs();
    if (ddrWi != NULL) {
        WdfWorkItemFlush(ddrWi);
    }
    if (uarWi != NULL) {
        WdfWorkItemFlush(uarWi);
    }
    if (!keepBootMmio) {
        Np05jPepUnmapSleepGpios();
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
    }
    if (ctx->ThermalCapCallbackReg != NULL) {
        ExUnregisterCallback(ctx->ThermalCapCallbackReg);
        ctx->ThermalCapCallbackReg = NULL;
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
    if (ctx->SmemCallbackReg != NULL) {
        ExUnregisterCallback(ctx->SmemCallbackReg);
        ctx->SmemCallbackReg = NULL;
    }
    if (ctx->SmemCallbackObj != NULL) {
        ObDereferenceObject(ctx->SmemCallbackObj);
        ctx->SmemCallbackObj = NULL;
    }
    if (ctx->ModernStandbyPowerReg != NULL) {
        (VOID)PoUnregisterPowerSettingCallback(ctx->ModernStandbyPowerReg);
        ctx->ModernStandbyPowerReg = NULL;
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
        MmUnmapIoSpace(ctx->SmemVa, ctx->SmemSize);
        ctx->SmemVa = NULL;
    }
    ctx->CallbacksInitialized = FALSE;
    if (!keepBootMmio) {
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

    LoadNp05jPepRegistryOverrides(Driver);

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

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, NP05J_PEP_CONTEXT);
    attrs.EvtCleanupCallback = Np05jPepEvtDeviceCleanup;
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    {
        PNP05J_PEP_CONTEXT ctx = GetPepContext(device);
        if (ctx != NULL && NT_SUCCESS(IoRegisterShutdownNotification(WdfDeviceWdmGetDeviceObject(device)))) {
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
    }

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queueConfig, WdfIoQueueDispatchParallel);
    queueConfig.EvtIoDeviceControl = Np05jPepEvtIoDeviceControl;
    status = WdfIoQueueCreate(device, &queueConfig, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    return STATUS_SUCCESS;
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
    KeInitializeSpinLock(&gGpuPowerLock);
    KeInitializeSpinLock(&gSleepGpioLock);
    ExInitializeFastMutex(&gRpmhLock);
    InterlockedExchange(&gRpmhLockInitialized, 1);
    KeInitializeDpc(&gDdrDpc, Np05jDdrRpmhDpcRoutine, NULL);

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[Np05jStubPep] DriverEntry v5.2.0.0 — S5-Quiesced SM8750 PEP (WFI on S5, Quiesce DDR RPMh, PSCI C4 Auto-Fallback, Instant Standby CPU/DDR Floor, SleepGPIO Park, RSC v3, Lock-Free SCMI, GPU ICB+ACD)\n"));

    WDF_DRIVER_CONFIG_INIT(&config, Np05jPepEvtDeviceAdd);
    status = WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &config, &driver);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (driver != NULL) {
        LoadNp05jPepRegistryOverrides(driver);
    }
    Np05jMapPlatformMmioOnce();
    (VOID)Np05jPepRegisterWithPoFxGlobal(1U);
    return STATUS_SUCCESS;
}
