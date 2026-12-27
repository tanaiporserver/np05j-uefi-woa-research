/*
 * RailDagSequencer.h — Real NP05J SM8750 Power Rail DAG & Refcount Arbitrator
 */
#ifndef NP05J_RAIL_DAG_SEQUENCER_H
#define NP05J_RAIL_DAG_SEQUENCER_H

#include "Np05jRailArbiterTypes.h"
#include "CmdDbResolver.h"
#include "VrmRailController.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct _NP05J_RAIL_ARBITER {
    NP05J_RPMH_AGGREGATOR *Rpmh;
    bool                   DryRun;
    bool                   Initialized;
    NP05J_RAIL_RUNTIME     Rails[NP05J_RAIL_COUNT];
} NP05J_RAIL_ARBITER;

int NpRailArbiterInit(
    NP05J_RAIL_ARBITER     *Arb,
    NP05J_RPMH_AGGREGATOR  *Rpmh,
    const NP05J_CMD_DB_CTX *CmdDb,
    bool                    DryRun);

const NP05J_RAIL_DESC *NpRailGetDesc(NP05J_RAIL_ID Id);
int NpRailFindByName(const char *Name, NP05J_RAIL_ID *OutId);

int NpRailVoteClient(
    NP05J_RAIL_ARBITER *Arb,
    NP05J_RAIL_ID       RailId,
    uint32_t            ClientTag,
    bool                Enable,
    uint32_t            MinMv,
    uint32_t            Mode);

int NpRailForceOffSafe(
    NP05J_RAIL_ARBITER *Arb,
    NP05J_RAIL_ID       RailId);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_RAIL_DAG_SEQUENCER_H */
