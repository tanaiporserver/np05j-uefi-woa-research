/*
 * VrmRailController.c — VRM (SlvId=4) & ARC (SlvId=3) Commands Routed Exclusively
 * Through Shared RpmhSubmitRawBatch() DRV2 Lock & TCS Allocator
 */
#include "VrmRailController.h"

int NpVrmApplyRegulator(
    NP05J_RPMH_AGGREGATOR *Agg,
    NP05J_RPMH_STATE       State,
    uint32_t               CmdDbVrmBase,
    bool                   Enable,
    uint32_t               VoltageMv,
    uint32_t               Mode,
    uint32_t               HeadroomMv) {
    NP05J_RPMH_CMD cmds[4];
    uint32_t cnt = 0U;

    if (Agg == NULL || !Agg->Initialized || CmdDbVrmBase == 0U) {
        return NP_ERR_INVAL;
    }

    NpPepZeroMem(cmds, sizeof(cmds));

    if (Enable) {
        if (VoltageMv > 0U) {
            cmds[cnt].Addr = CmdDbVrmBase + NP05J_VRM_VOLTAGE_OFF;
            cmds[cnt].Data = VoltageMv;
            cmds[cnt].WaitForCmpl = 0U;
            cnt++;
        }
        cmds[cnt].Addr = CmdDbVrmBase + NP05J_VRM_MODE_OFF;
        cmds[cnt].Data = Mode;
        cmds[cnt].WaitForCmpl = 0U;
        cnt++;

        if (HeadroomMv > 0U) {
            cmds[cnt].Addr = CmdDbVrmBase + NP05J_VRM_HEADROOM_OFF;
            cmds[cnt].Data = HeadroomMv;
            cmds[cnt].WaitForCmpl = 0U;
            cnt++;
        }

        cmds[cnt].Addr = CmdDbVrmBase + NP05J_VRM_ENABLE_OFF;
        cmds[cnt].Data = 1U;
        cmds[cnt].WaitForCmpl = 1U;
        cnt++;
    } else {
        cmds[cnt].Addr = CmdDbVrmBase + NP05J_VRM_ENABLE_OFF;
        cmds[cnt].Data = 0U;
        cmds[cnt].WaitForCmpl = 1U;
        cnt++;
    }

    return NpRpmhSubmitRawBatch(Agg, State, cmds, cnt);
}

int NpArcApplyCorner(
    NP05J_RPMH_AGGREGATOR *Agg,
    NP05J_RPMH_STATE       State,
    uint32_t               CmdDbArcBase,
    uint32_t               CornerLevel) {
    NP05J_RPMH_CMD cmd;

    if (Agg == NULL || !Agg->Initialized || CmdDbArcBase == 0U) {
        return NP_ERR_INVAL;
    }

    NpPepZeroMem(&cmd, sizeof(cmd));
    cmd.Addr = CmdDbArcBase;
    cmd.Data = CornerLevel;
    cmd.WaitForCmpl = 1U;
    return NpRpmhSubmitRawBatch(Agg, State, &cmd, 1U);
}
