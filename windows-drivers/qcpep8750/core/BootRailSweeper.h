/*
 * BootRailSweeper.h — Post-Boot Unused Rail Sweeper (Respects DryRun & AllowHardOff)
 */
#ifndef NP05J_BOOT_RAIL_SWEEPER_H
#define NP05J_BOOT_RAIL_SWEEPER_H

#include "RailDagSequencer.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct _NP05J_BOOT_RAIL_SWEEPER {
    NP05J_RAIL_ARBITER *Arb;
    bool                DryRun;
    NP05J_SWEEP_REPORT  LastReport;
} NP05J_BOOT_RAIL_SWEEPER;

int NpBootSweeperInit(
    NP05J_BOOT_RAIL_SWEEPER *Sweeper,
    NP05J_RAIL_ARBITER      *Arb,
    bool                     DryRun);

int NpBootSweeperRunPass(
    NP05J_BOOT_RAIL_SWEEPER *Sweeper,
    NP05J_SWEEP_REPORT      *OutReport);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_BOOT_RAIL_SWEEPER_H */
