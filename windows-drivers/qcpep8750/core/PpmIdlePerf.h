/*
 * PpmIdlePerf.h — Oryon 8-Core (6P + 2Prime) PPM, SCMI OPP & Coordinated Idle Manager
 */
#ifndef NP05J_PPM_IDLE_PERF_H
#define NP05J_PPM_IDLE_PERF_H

#include "Np05jPepTypes.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NP05J_MAX_OPPS_PER_CLUSTER 32U
#define NP05J_VETO_REASON_COUNT     4U

/* Mirrors WDK pep_x.h PROCESSOR_PARK_PREFERENCE_* values bit-for-bit */
#define NP05J_PARK_PREF_NONE        0U
#define NP05J_PARK_PREF_PARKED      1U
#define NP05J_PARK_PREF_UNPARKED    2U

typedef struct _NP05J_PARK_POLICY_CTX {
    uint32_t LockIntSteerNoPark; /* 1=fail-closed (force all 8 UNPARKED); 0=KEP5 active */
    uint32_t EffectiveProfile;   /* NP05J_PWR_PROF_ECO(0)..DIABLO(3) */
    uint32_t WinEffectiveMode;   /* NP05J_WIN_EPM_* (0..6) */
    uint32_t GameSwitchActive;   /* 0 or 1 */
    uint32_t IsDcPower;          /* 0=AC, 1=DC */
    uint32_t Constrained;        /* 1 if thermal/power constrained */
    uint32_t BclCritical;        /* 1 if BCL brownout critical */
    uint32_t DisplayOff;         /* 1 if Modern Standby / Display OFF */
} NP05J_PARK_POLICY_CTX;

typedef struct _NP05J_CLUSTER_OPP {
    uint32_t StateCount;
    uint32_t FreqMhz[NP05J_MAX_OPPS_PER_CLUSTER];
    uint32_t MinMhz;
    uint32_t NomMhz;
    uint32_t MaxMhz;
    uint32_t CurrentMhz;
    uint32_t CapPct;
    uint32_t FloorPct;
} NP05J_CLUSTER_OPP;

typedef struct _NP05J_PPM_MANAGER {
    bool              Initialized;
    bool              EnableCoordS0ix;
    bool              EnablePsciC4;
    bool              LockIntSteerNoPark; /* CPMINCORES=100 anti-vGIC protection */
    uint32_t          AcceptedCpuMask;
    uint32_t          ParkedCpuMask;
    uint32_t          CoordIdleEnterCount;
    uint32_t          CoordIdleExitCount;
    uint32_t          VetoCount[NP05J_VETO_REASON_COUNT];
    uint64_t          TotalResidencyUs;
    NP05J_CLUSTER_OPP Clusters[2]; /* 0=Perf(CPU0..5), 1=Prime(CPU6..7) */
} NP05J_PPM_MANAGER;

int NpPpmInit(NP05J_PPM_MANAGER *Ppm, const NP05J_PEP_CONFIG *Cfg, uint32_t EnablePsciC4);
int NpPpmSetClusterOpps(
    NP05J_PPM_MANAGER *Ppm,
    uint32_t           ClusterIdx,
    const uint32_t    *FreqMhzList,
    uint32_t           Count);
int NpPpmSetThermalCap(NP05J_PPM_MANAGER *Ppm, uint32_t ClusterIdx, uint32_t CapPct, uint32_t FloorPct);
uint32_t NpPpmSelectDiscreteMhz(const NP05J_PPM_MANAGER *Ppm, uint32_t ClusterIdx, uint32_t RequestedPct);
int NpPpmUpdatePerf(NP05J_PPM_MANAGER *Ppm, uint32_t CpuIdx, uint32_t RequestedPct, uint32_t *OutAppliedMhz);
int NpPpmAcceptProcessor(NP05J_PPM_MANAGER *Ppm, uint32_t CpuIdx);
int NpPpmSetParkMask(NP05J_PPM_MANAGER *Ppm, uint32_t DesiredParkMask, uint32_t *OutEffectiveParkMask);
void NpPpmSetKep5LockState(NP05J_PPM_MANAGER *Ppm, bool Kep5AntiVgicActive);
uint32_t NpPpmSelectCoreParkPreference(
    uint32_t                     CpuIdx,
    uint32_t                     Domain,
    const NP05J_PARK_POLICY_CTX *Ctx);
void NpPpmRecordPlatformIdle(NP05J_PPM_MANAGER *Ppm, bool Entered, uint64_t DeltaUs, uint32_t VetoIdx);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_PPM_IDLE_PERF_H */
