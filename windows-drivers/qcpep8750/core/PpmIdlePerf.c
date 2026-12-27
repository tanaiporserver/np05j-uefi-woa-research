/*
 * PpmIdlePerf.c — Oryon 8-Core PPM, Thermal Clamp, and Anti-vGIC Parking Safety
 */
#include "PpmIdlePerf.h"

static const uint32_t kDefaultPerfMhz[] = {
    384U, 556U, 748U, 940U, 1132U, 1324U, 1516U, 1708U, 1900U, 2092U,
    2284U, 2496U, 2707U, 2918U, 3129U, 3340U, 3532U
};

static const uint32_t kDefaultPrimeMhz[] = {
    614U, 806U, 960U, 1228U, 1497U, 1766U, 2035U, 2304U, 2572U, 2841U,
    3110U, 3379U, 3648U, 3916U, 4185U, 4320U
};

int NpPpmInit(NP05J_PPM_MANAGER *Ppm, const NP05J_PEP_CONFIG *Cfg, uint32_t EnablePsciC4) {
    if (Ppm == NULL) {
        return NP_ERR_INVAL;
    }
    NpPepZeroMem(Ppm, sizeof(*Ppm));
    Ppm->EnableCoordS0ix = (Cfg != NULL) ? (Cfg->EnableCoordS0ix != 0U) : false;
    Ppm->EnablePsciC4 = (EnablePsciC4 != 0U);
    Ppm->LockIntSteerNoPark = (Cfg != NULL) ? (Cfg->LockIntSteerNoPark != 0U) : true;

    (void)NpPpmSetClusterOpps(Ppm, 0U, kDefaultPerfMhz, (uint32_t)(sizeof(kDefaultPerfMhz) / sizeof(kDefaultPerfMhz[0])));
    (void)NpPpmSetClusterOpps(Ppm, 1U, kDefaultPrimeMhz, (uint32_t)(sizeof(kDefaultPrimeMhz) / sizeof(kDefaultPrimeMhz[0])));
    Ppm->Clusters[0].CapPct = 100U;
    Ppm->Clusters[0].FloorPct = 0U;
    Ppm->Clusters[1].CapPct = 100U;
    Ppm->Clusters[1].FloorPct = 0U;
    Ppm->Initialized = true;
    return NP_OK;
}

int NpPpmSetClusterOpps(
    NP05J_PPM_MANAGER *Ppm,
    uint32_t           ClusterIdx,
    const uint32_t    *FreqMhzList,
    uint32_t           Count) {
    NP05J_CLUSTER_OPP *cl;
    uint32_t n;

    if (Ppm == NULL || ClusterIdx > 1U || FreqMhzList == NULL || Count == 0U) {
        return NP_ERR_INVAL;
    }
    cl = &Ppm->Clusters[ClusterIdx];
    n = (Count > NP05J_MAX_OPPS_PER_CLUSTER) ? NP05J_MAX_OPPS_PER_CLUSTER : Count;
    cl->StateCount = n;
    for (uint32_t i = 0U; i < n; i++) {
        cl->FreqMhz[i] = FreqMhzList[i];
    }
    cl->MinMhz = cl->FreqMhz[0];
    cl->MaxMhz = cl->FreqMhz[n - 1U];
    /* Nominal index ~65% up the OPP curve */
    cl->NomMhz = cl->FreqMhz[(n * 2U) / 3U];
    if (cl->CurrentMhz < cl->MinMhz || cl->CurrentMhz > cl->MaxMhz) {
        cl->CurrentMhz = cl->NomMhz;
    }
    return NP_OK;
}

int NpPpmSetThermalCap(NP05J_PPM_MANAGER *Ppm, uint32_t ClusterIdx, uint32_t CapPct, uint32_t FloorPct) {
    NP05J_CLUSTER_OPP *cl;
    if (Ppm == NULL || ClusterIdx > 1U) {
        return NP_ERR_INVAL;
    }
    cl = &Ppm->Clusters[ClusterIdx];
    if (CapPct < 10U) CapPct = 10U;
    if (CapPct > 100U) CapPct = 100U;
    if (FloorPct > CapPct) FloorPct = CapPct;
    cl->CapPct = CapPct;
    cl->FloorPct = FloorPct;
    return NP_OK;
}

uint32_t NpPpmSelectDiscreteMhz(const NP05J_PPM_MANAGER *Ppm, uint32_t ClusterIdx, uint32_t RequestedPct) {
    const NP05J_CLUSTER_OPP *cl;
    uint32_t clamped_pct;
    uint32_t target_mhz;

    if (Ppm == NULL || ClusterIdx > 1U || Ppm->Clusters[ClusterIdx].StateCount == 0U) {
        return 0U;
    }
    cl = &Ppm->Clusters[ClusterIdx];
    clamped_pct = RequestedPct;
    if (clamped_pct < cl->FloorPct) clamped_pct = cl->FloorPct;
    if (clamped_pct > cl->CapPct) clamped_pct = cl->CapPct;
    if (clamped_pct > 100U) clamped_pct = 100U;

    target_mhz = cl->MinMhz + (((cl->MaxMhz - cl->MinMhz) * clamped_pct) / 100U);
    for (uint32_t i = 0U; i < cl->StateCount; i++) {
        if (cl->FreqMhz[i] >= target_mhz) {
            return cl->FreqMhz[i];
        }
    }
    return cl->MaxMhz;
}

int NpPpmUpdatePerf(NP05J_PPM_MANAGER *Ppm, uint32_t CpuIdx, uint32_t RequestedPct, uint32_t *OutAppliedMhz) {
    uint32_t cl_idx = (CpuIdx >= NP05J_PERF_CLUSTER_CPUS) ? 1U : 0U;
    uint32_t mhz;

    if (Ppm == NULL || !Ppm->Initialized || CpuIdx >= NP05J_CPU_COUNT) {
        return NP_ERR_INVAL;
    }
    mhz = NpPpmSelectDiscreteMhz(Ppm, cl_idx, RequestedPct);
    Ppm->Clusters[cl_idx].CurrentMhz = mhz;
    if (OutAppliedMhz != NULL) {
        *OutAppliedMhz = mhz;
    }
    return NP_OK;
}

int NpPpmAcceptProcessor(NP05J_PPM_MANAGER *Ppm, uint32_t CpuIdx) {
    if (Ppm == NULL || CpuIdx >= NP05J_CPU_COUNT) {
        return NP_ERR_INVAL;
    }
    Ppm->AcceptedCpuMask |= (1U << CpuIdx);
    return NP_OK;
}

int NpPpmSetParkMask(NP05J_PPM_MANAGER *Ppm, uint32_t DesiredParkMask, uint32_t *OutEffectiveParkMask) {
    uint32_t eff;
    if (Ppm == NULL) {
        return NP_ERR_INVAL;
    }
    /* Fail-closed safety: forbid core parking when LockIntSteerNoPark is active so Windows
     * never steers SPI IRQs across old UEFI without KEP5 GICv3 pre-mask protection.
     * When KEP5 is active, CPU0 (bit 0) remains the unparked anchor core. */
    eff = Ppm->LockIntSteerNoPark ? 0U : (DesiredParkMask & 0xFFU);
    Ppm->ParkedCpuMask = eff;
    if (OutEffectiveParkMask != NULL) {
        *OutEffectiveParkMask = eff;
    }
    return NP_OK;
}

void NpPpmSetKep5LockState(NP05J_PPM_MANAGER *Ppm, bool Kep5AntiVgicActive) {
    if (Ppm == NULL) {
        return;
    }
    Ppm->LockIntSteerNoPark = !Kep5AntiVgicActive;
    if (Ppm->LockIntSteerNoPark) {
        Ppm->ParkedCpuMask = 0U;
    }
}

uint32_t NpPpmSelectCoreParkPreference(
    uint32_t                     CpuIdx,
    uint32_t                     Domain,
    const NP05J_PARK_POLICY_CTX *Ctx)
{
    bool parkPrime;
    bool maxPerfAc;

    /* Fail-closed when context missing or KEP5 not verified active (LockIntSteerNoPark != 0) */
    if (Ctx == NULL || Ctx->LockIntSteerNoPark != 0U) {
        return NP05J_PARK_PREF_UNPARKED;
    }

    /* CPU0 is ALWAYS the unparked anchor core for VSYNC/Touch/UFS low-latency IRQs */
    if (CpuIdx == 0U) {
        return NP05J_PARK_PREF_UNPARKED;
    }

    /* Thermal/BCL/Display-OFF safety beats performance overlays: park 2x Prime (Domain 1) first */
    if (Ctx->BclCritical != 0U || Ctx->Constrained != 0U || Ctx->DisplayOff != 0U) {
        return (Domain == 1U) ? NP05J_PARK_PREF_PARKED : NP05J_PARK_PREF_NONE;
    }

    /* MaxPerformanceOverlay (Rise/Diablo) or GameSpace on AC: keep all 8 cores unparked (0-lag Gaming) */
    maxPerfAc = (Ctx->IsDcPower == 0U) &&
                (Ctx->GameSwitchActive != 0U ||
                 Ctx->EffectiveProfile == 2U /* RISE */ ||
                 Ctx->EffectiveProfile == 3U /* DIABLO */);
    if (maxPerfAc) {
        return NP05J_PARK_PREF_UNPARKED;
    }

    /* Eco or Balanced (both AC and DC, unless GameSwitch is active): prefer parking 2x Prime
     * (CPU6..7, 2.47x dynamic power) first so Windows PPM keeps Perf CPU0..5 scaling elastically
     * (Park=0xC0/0xCC) instead of parking 4 Perf cores while keeping Prime awake (Park=0x3C). */
    parkPrime = (Ctx->GameSwitchActive == 0U) &&
                (Ctx->EffectiveProfile == 0U /* ECO */ ||
                 Ctx->EffectiveProfile == 1U /* BALANCED */);
    if (parkPrime) {
        return (Domain == 1U) ? NP05J_PARK_PREF_PARKED : NP05J_PARK_PREF_NONE;
    }

    /* Rise/Diablo DC (and GameSwitch DC): CPU0 already UNPARKED above; CPU1..CPU7 NONE (free PPM parking) */
    return NP05J_PARK_PREF_NONE;
}

void NpPpmRecordPlatformIdle(NP05J_PPM_MANAGER *Ppm, bool Entered, uint64_t DeltaUs, uint32_t VetoIdx) {
    if (Ppm == NULL) {
        return;
    }
    if (Entered) {
        Ppm->CoordIdleEnterCount++;
        Ppm->TotalResidencyUs += DeltaUs;
    } else {
        Ppm->CoordIdleExitCount++;
        if (VetoIdx < NP05J_VETO_REASON_COUNT) {
            Ppm->VetoCount[VetoIdx]++;
        }
    }
}
