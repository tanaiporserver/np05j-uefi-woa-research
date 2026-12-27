/*
 * DpmStateMachine.h — DPM Device/Component State, Crashdump, Idle Constraints & QCOM_SOC DRIPS.SS1
 */
#ifndef NP05J_DPM_STATE_MACHINE_H
#define NP05J_DPM_STATE_MACHINE_H

#include "Np05jPepTypes.h"
#include "Np05jXpuGuard.h"
#include "AcpiPowerResourceBridge.h"
#include "ClockGdscRefMgr.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NP05J_DPM_MAX_DEVS      64U
#define NP05J_DPM_MAX_COMPS      8U
#define NP05J_DPM_MAX_PSETS      8U
#define NP05J_DPM_PATH_CAP      64U
#define NP05J_SOC_SUBSYS_COUNT   8U

typedef enum _NP05J_DPM_DEV_CLASS {
    NP05J_DEV_GENERIC = 0,
    NP05J_DEV_GPU0,
    NP05J_DEV_UFS0,
    NP05J_DEV_PCI0,
    NP05J_DEV_UAR1,
    NP05J_DEV_SPI,
    NP05J_DEV_DSP,
    NP05J_DEV_USB,
    NP05J_DEV_AUDIO,
    NP05J_DEV_DISPLAY,
    NP05J_DEV_TELEMETRY
} NP05J_DPM_DEV_CLASS;

typedef struct _NP05J_DPM_DEVICE {
    bool                InUse;
    uint64_t            HandleId;
    char                AcpiPath[NP05J_DPM_PATH_CAP];
    NP05J_DPM_DEV_CLASS DevClass;
    uint32_t            ComponentCount;
    uint32_t            CurrentDState; /* 1=D0, 2=D1, 3=D2, 4=D3 */
    bool                IsCrashdump;
    uint32_t            CompFState[NP05J_DPM_MAX_COMPS];
    uint64_t            CompPState[NP05J_DPM_MAX_COMPS][NP05J_DPM_MAX_PSETS];
    uint64_t            ActiveStartUs;
    uint64_t            BlockingTimeUs;
    uint32_t            DStateTransitions;
    uint32_t            FStateTransitions;
} NP05J_DPM_DEVICE;

typedef struct _NP05J_SOC_SUBSYS_INFO {
    uint32_t    Index;
    const char *ParentName;
    const char *SubsystemName;
    uint64_t    BlockingTimeUs;
} NP05J_SOC_SUBSYS_INFO;

typedef struct _NP05J_SOC_RESIDENCY {
    bool     Mapped;
    uint32_t AosdCount;
    uint64_t AosdAccumTicks;
    uint32_t CxsdCount;
    uint64_t CxsdAccumTicks;
    uint32_t DdrSleepCount;
} NP05J_SOC_RESIDENCY;

typedef struct _NP05J_DPM_MACHINE {
    NP05J_HAL_OPS         Hal;
    NP05J_ACPI_PR_BRIDGE *PrBridge;
    NP05J_CLOCK_GDSC_MGR *ClkMgr;
    bool                  EnableCoordS0ix;
    uint32_t              ActiveDevCount;
    uint32_t              CrashdumpDevCount;
    uint32_t              CrashdumpWakeCount;
    uint64_t              DripsTargetResidencyUs;
    uint64_t              AccountingResetUs;
    uint32_t              AccountingResetCount;
    NP05J_SOC_RESIDENCY   LastSocStats;
    NP05J_DPM_DEVICE      Devices[NP05J_DPM_MAX_DEVS];
} NP05J_DPM_MACHINE;

int NpDpmInit(
    NP05J_DPM_MACHINE    *Dpm,
    const NP05J_HAL_OPS  *Hal,
    NP05J_ACPI_PR_BRIDGE *PrBridge,
    NP05J_CLOCK_GDSC_MGR *ClkMgr,
    bool                  EnableCoordS0ix);

int NpDpmRegisterDevice(
    NP05J_DPM_MACHINE *Dpm,
    uint64_t           HandleId,
    const char        *AcpiPath,
    uint32_t           ComponentCount);

int NpDpmUnregisterDevice(NP05J_DPM_MACHINE *Dpm, uint64_t HandleId);

NP05J_DPM_DEVICE *NpDpmFindDevice(NP05J_DPM_MACHINE *Dpm, uint64_t HandleId);

int NpDpmSetDeviceDState(
    NP05J_DPM_MACHINE *Dpm,
    uint64_t           HandleId,
    uint32_t           PowerState,
    uint64_t           NowUs);

int NpDpmSetComponentFState(
    NP05J_DPM_MACHINE *Dpm,
    uint64_t           HandleId,
    uint32_t           Component,
    uint32_t           FState,
    uint64_t           NowUs);

int NpDpmSetComponentPState(
    NP05J_DPM_MACHINE *Dpm,
    uint64_t           HandleId,
    uint32_t           Component,
    uint32_t           PerfSet,
    uint64_t           Value);

int NpDpmSetCrashdumpDevice(NP05J_DPM_MACHINE *Dpm, uint64_t HandleId, bool IsCrashdump);
int NpDpmPowerOnCrashdump(NP05J_DPM_MACHINE *Dpm, uint64_t HandleId);

int NpDpmQueryDeviceIdleConstraints(
    NP05J_DPM_MACHINE *Dpm,
    uint64_t           HandleId,
    uint32_t           PlatformStateCount,
    uint32_t          *OutMinDStates);

int NpDpmQueryComponentIdleConstraints(
    NP05J_DPM_MACHINE *Dpm,
    uint64_t           HandleId,
    uint32_t           Component,
    uint32_t           PlatformStateCount,
    uint32_t          *OutMinFStates);

uint32_t NpDpmGetSocSubsystemCount(const NP05J_DPM_MACHINE *Dpm, uint32_t PlatformIdleIdx);
int NpDpmResetSocSubsystemAccounting(NP05J_DPM_MACHINE *Dpm, uint64_t NowUs);
int NpDpmQuerySocSubsystemAt(
    const NP05J_DPM_MACHINE *Dpm,
    uint32_t                 PlatformIdleIdx,
    uint32_t                 SubsystemIdx,
    uint64_t                 NowUs,
    NP05J_SOC_SUBSYS_INFO   *OutInfo);
int NpDpmQuerySocSubsystem(
    const NP05J_DPM_MACHINE *Dpm,
    uint32_t                 PlatformIdleIdx,
    uint32_t                 SubsystemIdx,
    NP05J_SOC_SUBSYS_INFO   *OutInfo);

int NpDpmReadSocResidency(NP05J_DPM_MACHINE *Dpm, NP05J_SOC_RESIDENCY *OutStats);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_DPM_STATE_MACHINE_H */
