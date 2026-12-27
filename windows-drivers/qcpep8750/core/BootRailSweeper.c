/*
 * BootRailSweeper.c — Post-Boot Unused Rail Sweeper
 * NEVER turns off ldob5 (USB-C PHY) or ldob1 (Hall) or rails when DryRun is enabled.
 */
#include "BootRailSweeper.h"

int NpBootSweeperInit(
    NP05J_BOOT_RAIL_SWEEPER *Sweeper,
    NP05J_RAIL_ARBITER      *Arb,
    bool                     DryRun) {
    if (Sweeper == NULL || Arb == NULL || !Arb->Initialized) {
        return NP_ERR_INVAL;
    }
    NpPepZeroMem(Sweeper, sizeof(*Sweeper));
    Sweeper->Arb = Arb;
    Sweeper->DryRun = DryRun || Arb->DryRun;
    return NP_OK;
}

int NpBootSweeperRunPass(
    NP05J_BOOT_RAIL_SWEEPER *Sweeper,
    NP05J_SWEEP_REPORT      *OutReport) {
    NP05J_SWEEP_REPORT rep;

    if (Sweeper == NULL || Sweeper->Arb == NULL || !Sweeper->Arb->Initialized) {
        return NP_ERR_INVAL;
    }

    NpPepZeroMem(&rep, sizeof(rep));
    rep.DryRun = (Sweeper->DryRun || Sweeper->Arb->DryRun) ? 1U : 0U;

    /* Sweep children before parents (reverse ID order satisfies NP05J DAG) */
    for (int i = (int)NP05J_RAIL_COUNT - 1; i >= 0; i--) {
        NP05J_RAIL_ID id = (NP05J_RAIL_ID)i;
        const NP05J_RAIL_DESC *desc = NpRailGetDesc(id);
        NP05J_RAIL_RUNTIME *rt = &Sweeper->Arb->Rails[(uint32_t)id];

        if (desc == NULL) {
            continue;
        }
        rep.RailsInspected++;

        if (rt->RefCount != 0U) {
            continue;
        }
        if (!desc->AllowHardOff) {
            rep.BlockedHardOffCount++;
            continue;
        }

        rep.CandidateOffCount++;
        rep.CandidateMask |= (1U << (uint32_t)id);

        if (rep.DryRun == 0U) {
            if (NpRailForceOffSafe(Sweeper->Arb, id) == NP_OK && rt->AppliedEnable == 0U) {
                rep.ActualOffCount++;
                rep.ActualOffMask |= (1U << (uint32_t)id);
            }
        }
    }

    Sweeper->LastReport = rep;
    if (OutReport != NULL) {
        *OutReport = rep;
    }
    return NP_OK;
}
