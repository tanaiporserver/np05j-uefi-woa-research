/*
 * VrmRailController.h — SM8750 VRM & ARC Regulator Controller via Unified RpmhAggregator
 */
#ifndef NP05J_VRM_RAIL_CONTROLLER_H
#define NP05J_VRM_RAIL_CONTROLLER_H

#include "RpmhAggregator.h"

#ifdef __cplusplus
extern "C" {
#endif

/* SM8750 VRM register sub-offsets from CMD_DB VRM base address */
#define NP05J_VRM_VOLTAGE_OFF    0x00U
#define NP05J_VRM_ENABLE_OFF     0x04U
#define NP05J_VRM_MODE_OFF       0x08U
#define NP05J_VRM_HEADROOM_OFF   0x0CU

int NpVrmApplyRegulator(
    NP05J_RPMH_AGGREGATOR *Agg,
    NP05J_RPMH_STATE       State,
    uint32_t               CmdDbVrmBase,
    bool                   Enable,
    uint32_t               VoltageMv,
    uint32_t               Mode,
    uint32_t               HeadroomMv);

int NpArcApplyCorner(
    NP05J_RPMH_AGGREGATOR *Agg,
    NP05J_RPMH_STATE       State,
    uint32_t               CmdDbArcBase,
    uint32_t               CornerLevel);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_VRM_RAIL_CONTROLLER_H */
