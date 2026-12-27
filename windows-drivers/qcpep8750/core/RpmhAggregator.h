/*
 * RpmhAggregator.h — Unified SM8750 apps_rsc DRV2 (0x16520000) & BCM VCD Aggregator
 * TCS Map (vendor_boot_5.dts:6988): AMC = 0..2, SLEEP = 3..4, WAKE = 5..6
 */
#ifndef NP05J_RPMH_AGGREGATOR_H
#define NP05J_RPMH_AGGREGATOR_H

#include "Np05jPepTypes.h"
#include "CmdDbResolver.h"
#include "Np05jXpuGuard.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NP05J_MAX_BCM_NODES      12U
#define NP05J_MAX_BCM_CLIENTS    16U

typedef struct _NP05J_BCM_CLIENT_REQ {
    bool     InUse;
    uint32_t ClientTag;
    uint64_t IbBytesPerSec;
    uint64_t AbBytesPerSec;
} NP05J_BCM_CLIENT_REQ;

typedef struct _NP05J_BCM_NODE {
    bool                 Valid;
    char                 Name[9];
    uint32_t             CmdDbAddr;
    uint32_t             BwUnit;
    uint16_t             BcmWidth;
    uint8_t              VcdId;
    uint8_t              NodeWidth;
    uint8_t              NodePorts;
    uint32_t             LastEncodedVote;
    NP05J_BCM_CLIENT_REQ Clients[NP05J_MAX_BCM_CLIENTS];
} NP05J_BCM_NODE;

typedef struct _NP05J_RPMH_AGGREGATOR {
    NP05J_HAL_OPS  Hal;
    bool           Initialized;
    bool           DryRun;
    uint32_t       AmcCursor;
    uint32_t       SleepCursor;
    uint32_t       WakeCursor;
    uint32_t       AmcSubmitCount;
    uint32_t       SleepProgramCount;
    uint32_t       WakeProgramCount;
    uint32_t       BcmFlushCount;
    uint32_t       TimeoutCount;
    uint32_t       LastTcsUsed;
    uint32_t       NodeCount;
    NP05J_BCM_NODE Nodes[NP05J_MAX_BCM_NODES];
} NP05J_RPMH_AGGREGATOR;

int NpRpmhInit(
    NP05J_RPMH_AGGREGATOR *Agg,
    const NP05J_HAL_OPS   *Hal,
    bool                   DryRun);

int NpRpmhSubmitRawBatch(
    NP05J_RPMH_AGGREGATOR *Agg,
    NP05J_RPMH_STATE       State,
    const NP05J_RPMH_CMD  *Cmds,
    uint32_t               Count);

int NpRpmhSubmitRawBatchEx(
    NP05J_RPMH_AGGREGATOR *Agg,
    NP05J_RPMH_STATE       State,
    const NP05J_RPMH_CMD  *Cmds,
    uint32_t               Count,
    bool                   ForceHw);

int NpRpmhInvalidateState(
    NP05J_RPMH_AGGREGATOR *Agg,
    NP05J_RPMH_STATE       State);

void NpRpmhEncodeBcmVote(
    uint64_t  IbBytesPerSec,
    uint64_t  AbBytesPerSec,
    uint32_t  UnitSize,
    uint16_t  BcmWidth,
    uint16_t  NodeWidth,
    uint8_t   NodePorts,
    bool      IsCommit,
    uint32_t *OutVoteVal);

int NpRpmhRegisterBcmNode(
    NP05J_RPMH_AGGREGATOR  *Agg,
    const NP05J_CMD_DB_CTX *CmdDb,
    const char             *Name,
    uint8_t                 FallbackVcd,
    uint16_t                FallbackWidth,
    uint32_t                FallbackUnit,
    uint8_t                 NodeWidth,
    uint8_t                 NodePorts);

int NpRpmhVoteBcmNode(
    NP05J_RPMH_AGGREGATOR *Agg,
    const char            *NodeName,
    uint32_t               ClientTag,
    uint64_t               IbBytesPerSec,
    uint64_t               AbBytesPerSec);

int NpRpmhFlushBcmVcds(
    NP05J_RPMH_AGGREGATOR *Agg,
    NP05J_RPMH_STATE       State);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_RPMH_AGGREGATOR_H */
