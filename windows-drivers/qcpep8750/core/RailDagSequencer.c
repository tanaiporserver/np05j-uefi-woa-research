/*
 * RailDagSequencer.c — Verified NP05J SM8750 Rail Table, Dependency DAG & Hard-Off Protection
 * CRITICAL Silicon Rules (verified against extracted/dtbo_dts/dtbo_35_id0x0.dts:__fixups__):
 *   - ldob1 (1800 mV Hall Always-On) MUST have AllowHardOff = false
 *   - ldob4 (1800 mV OLED TVDD + Synaptics Touch VIO!) MUST have AllowHardOff = false
 *   - ldob5 (3100 mV USB-C eUSB2 Repeater) MUST have AllowHardOff = false
 *   - ldob14 (3200 mV Synaptics Touch AVDD) MUST have AllowHardOff = false
 *   - ldob15 (1800 mV USB-C Redriver + WCD9395 Audio) MUST have AllowHardOff = false
 *   - ldom3 (2800-3300 mV I2C8 FM Tag) MUST have AllowHardOff = false
 *   - ldom7 (3008 mV Fan AVDD) managed dynamically by Np05jUnifiedThermalGov (AllowHardOff = false for BootSweeper)
 *   - gfx.lvl / gpu_cc_cx_gdsc managed exclusively by GPU PEP Slumber Mode 2 (AllowHardOff = false for BootSweeper)
 *   - ONLY camera-only PM8010M rails (ldom1/2/4/5/6, zero Windows consumers in dtbo_35:3976-3981) have AllowHardOff = true
 *   - VRM lookups use CMD_DB_SLV_ID_VRM = 4U (NOT 3!)
 */
#include "RailDagSequencer.h"

static const NP05J_RAIL_DESC gNp05jRailTable[NP05J_RAIL_COUNT] = {
    { NP05J_RAIL_MX_LVL,           "mx.lvl",         NP05J_RAIL_KIND_ARC,  CMD_DB_SLV_ID_ARC, NP05J_RAIL_NO_PARENT,        0U, false, 3U,    1U,    7U,    0U, 0U,   0ULL },
    { NP05J_RAIL_CX_LVL,           "cx.lvl",         NP05J_RAIL_KIND_ARC,  CMD_DB_SLV_ID_ARC, NP05J_RAIL_MX_LVL,           0U, false, 3U,    1U,    7U,    0U, 0U,   0ULL },
    { NP05J_RAIL_GFX_LVL,          "gfx.lvl",        NP05J_RAIL_KIND_ARC,  CMD_DB_SLV_ID_ARC, NP05J_RAIL_MX_LVL,           0U, false, 0U,    0U,    7U,    0U, 0U,   0ULL },
    { NP05J_RAIL_GPU_CX_GDSC,      "gpu_cc_cx_gdsc", NP05J_RAIL_KIND_GDSC, 0U,                NP05J_RAIL_CX_LVL,           0U, false, 0U,    0U,    0U,    0U, 0U,   NP05J_GPU_CC_CX_GDSC_BASE },
    { NP05J_RAIL_LDOM7_FAN,        "ldom7",          NP05J_RAIL_KIND_VRM,  CMD_DB_SLV_ID_VRM, NP05J_RAIL_NO_PARENT,        0U, false, 3008U, 3000U, 3008U, 7U, 150U, 0ULL },
    { NP05J_RAIL_LDOB1_HALL,       "ldob1",          NP05J_RAIL_KIND_VRM,  CMD_DB_SLV_ID_VRM, NP05J_RAIL_NO_PARENT,        0U, false, 1800U, 1800U, 1800U, 7U, 100U, 0ULL },
    { NP05J_RAIL_LDOB4_TOUCH_VIO,  "ldob4",          NP05J_RAIL_KIND_VRM,  CMD_DB_SLV_ID_VRM, NP05J_RAIL_NO_PARENT,        0U, false, 1800U, 1800U, 1800U, 7U, 100U, 0ULL },
    { NP05J_RAIL_LDOB14_TOUCH_AVDD,"ldob14",         NP05J_RAIL_KIND_VRM,  CMD_DB_SLV_ID_VRM, NP05J_RAIL_LDOB4_TOUCH_VIO,  0U, false, 3200U, 3008U, 3300U, 7U, 150U, 0ULL },
    { NP05J_RAIL_LDOB5_USBC_PHY,   "ldob5",          NP05J_RAIL_KIND_VRM,  CMD_DB_SLV_ID_VRM, NP05J_RAIL_NO_PARENT,        0U, false, 3100U, 3008U, 3104U, 7U, 150U, 0ULL },
    { NP05J_RAIL_LDOB15_USBC_WCD,  "ldob15",         NP05J_RAIL_KIND_VRM,  CMD_DB_SLV_ID_VRM, NP05J_RAIL_LDOB5_USBC_PHY,   0U, false, 1800U, 1800U, 1800U, 7U, 100U, 0ULL },
    { NP05J_RAIL_LDOM3_I2C8,       "ldom3",          NP05J_RAIL_KIND_VRM,  CMD_DB_SLV_ID_VRM, NP05J_RAIL_NO_PARENT,        0U, false, 3300U, 2800U, 3304U, 7U, 150U, 0ULL },
    /* Unused Camera-only PM8010M rails (safe to gate OFF on Windows boot) */
    { NP05J_RAIL_LDOM1_CAM,        "ldom1",          NP05J_RAIL_KIND_VRM,  CMD_DB_SLV_ID_VRM, NP05J_RAIL_NO_PARENT,        0U, true,  1104U, 1104U, 1200U, 4U, 100U, 0ULL },
    { NP05J_RAIL_LDOM2_CAM,        "ldom2",          NP05J_RAIL_KIND_VRM,  CMD_DB_SLV_ID_VRM, NP05J_RAIL_NO_PARENT,        0U, true,  1056U, 1056U, 1100U, 4U, 100U, 0ULL },
    { NP05J_RAIL_LDOM4_CAM,        "ldom4",          NP05J_RAIL_KIND_VRM,  CMD_DB_SLV_ID_VRM, NP05J_RAIL_NO_PARENT,        0U, true,  2800U, 2800U, 3200U, 4U, 150U, 0ULL },
    { NP05J_RAIL_LDOM5_CAM,        "ldom5",          NP05J_RAIL_KIND_VRM,  CMD_DB_SLV_ID_VRM, NP05J_RAIL_NO_PARENT,        0U, true,  1800U, 1800U, 1800U, 4U, 100U, 0ULL },
    { NP05J_RAIL_LDOM6_CAM,        "ldom6",          NP05J_RAIL_KIND_VRM,  CMD_DB_SLV_ID_VRM, NP05J_RAIL_NO_PARENT,        0U, true,  2800U, 2800U, 2800U, 4U, 150U, 0ULL },
};

#define NP05J_GDSC_PWR_ON_BIT       (1U << 31)
#define NP05J_GDSC_SW_COLLAPSE_BIT  (1U << 0)
#define NP05J_GDSC_POLL_MAX_ITERS   1000U

const NP05J_RAIL_DESC *NpRailGetDesc(NP05J_RAIL_ID Id) {
    if ((uint32_t)Id >= (uint32_t)NP05J_RAIL_COUNT) {
        return NULL;
    }
    return &gNp05jRailTable[(uint32_t)Id];
}

int NpRailFindByName(const char *Name, NP05J_RAIL_ID *OutId) {
    if (Name == NULL || OutId == NULL) {
        return NP_ERR_INVAL;
    }
    for (uint32_t i = 0U; i < (uint32_t)NP05J_RAIL_COUNT; i++) {
        if (NpPepStrEqual(gNp05jRailTable[i].Name, Name)) {
            *OutId = gNp05jRailTable[i].Id;
            return NP_OK;
        }
    }
    return NP_ERR_NOENT;
}

static int ApplyGdscState(NP05J_RAIL_ARBITER *Arb, const NP05J_RAIL_DESC *Desc, bool Enable) {
    const NP05J_HAL_OPS *hal = &Arb->Rpmh->Hal;
    uint32_t gdscr;

    if (!NpXpuCheckMmioRange(Desc->MmioBase, NP05J_GPU_CC_CX_GDSC_SIZE, true)) {
        return NP_ERR_GUARD;
    }
    if (Arb->DryRun) {
        return NP_OK;
    }
    gdscr = hal->Read32(hal->Ctx, Desc->MmioBase, NP05J_GPU_CC_CX_GDSCR_OFF);
    if (Enable) {
        if ((gdscr & NP05J_GPU_CC_CX_RETAIN_FF) == 0U) {
            gdscr |= NP05J_GPU_CC_CX_RETAIN_FF;
            hal->Write32(hal->Ctx, Desc->MmioBase, NP05J_GPU_CC_CX_GDSCR_OFF, gdscr);
        }
        gdscr &= ~NP05J_GDSC_SW_COLLAPSE_BIT;
        hal->Write32(hal->Ctx, Desc->MmioBase, NP05J_GPU_CC_CX_GDSCR_OFF, gdscr);
        for (uint32_t i = 0U; i < NP05J_GDSC_POLL_MAX_ITERS; i++) {
            if ((hal->Read32(hal->Ctx, Desc->MmioBase, NP05J_GPU_CC_CX_GDSCR_OFF) & NP05J_GDSC_PWR_ON_BIT) != 0U) {
                break;
            }
            if (hal->Udelay != NULL) {
                hal->Udelay(hal->Ctx, 1U);
            }
        }
    } else {
        gdscr |= NP05J_GDSC_SW_COLLAPSE_BIT;
        hal->Write32(hal->Ctx, Desc->MmioBase, NP05J_GPU_CC_CX_GDSCR_OFF, gdscr);
    }
    return NP_OK;
}

static int RecomputeAndCommitRail(NP05J_RAIL_ARBITER *Arb, NP05J_RAIL_ID RailId, uint32_t Depth) {
    const NP05J_RAIL_DESC *desc = NpRailGetDesc(RailId);
    NP05J_RAIL_RUNTIME *rt;
    uint32_t active_clients = 0U;
    uint32_t target_mv = 0U;
    uint32_t target_mode = 0U;
    bool want_enable;
    int status = NP_OK;

    if (desc == NULL || Depth > NP05J_RAIL_COUNT) {
        return NP_ERR_INVAL;
    }
    rt = &Arb->Rails[(uint32_t)RailId];

    for (uint32_t i = 0U; i < NP05J_RAIL_MAX_CLIENTS; i++) {
        if (rt->Clients[i].InUse && rt->Clients[i].Enable) {
            active_clients++;
            if (rt->Clients[i].MinMv > target_mv) {
                target_mv = rt->Clients[i].MinMv;
            }
            if (rt->Clients[i].Mode > target_mode) {
                target_mode = rt->Clients[i].Mode;
            }
        }
    }

    want_enable = (active_clients > 0U);
    if (!want_enable && !desc->AllowHardOff) {
        /* Protected rail (AllowHardOff == false): D3/OFF vote is a strict no-op —
         * do NOT force GDSC/VRM/ARC ON or vote parent cx.lvl/mx.lvl ON during D3! */
        bool had_active = (rt->RefCount > 0U);
        rt->RefCount = 0U;
        if (had_active && desc->ParentRail != NP05J_RAIL_NO_PARENT) {
            (void)NpRailVoteClient(Arb, (NP05J_RAIL_ID)desc->ParentRail, 0x80000000U | (uint32_t)RailId, false, 0U, 0U);
        }
        return NP_OK;
    }
    if (want_enable && target_mv < desc->DefaultMv) {
        target_mv = desc->DefaultMv;
    }
    if (target_mv > desc->MaxMv && desc->MaxMv > 0U) {
        target_mv = desc->MaxMv;
    }
    if (want_enable && target_mode == 0U) {
        target_mode = desc->DefaultMode;
    }

    /* DAG Rule: Turn parent ON before child */
    if (want_enable && desc->ParentRail != NP05J_RAIL_NO_PARENT) {
        status = NpRailVoteClient(Arb, (NP05J_RAIL_ID)desc->ParentRail, 0x80000000U | (uint32_t)RailId, true, 0U, 0U);
        if (status != NP_OK) {
            return status;
        }
    }

    if (desc->Kind == NP05J_RAIL_KIND_GDSC) {
        status = ApplyGdscState(Arb, desc, want_enable);
    } else if (rt->CmdDbAddr != 0U && !Arb->DryRun) {
        if (desc->Kind == NP05J_RAIL_KIND_VRM) {
            status = NpVrmApplyRegulator(
                Arb->Rpmh,
                NP05J_RPMH_ACTIVE,
                rt->CmdDbAddr,
                want_enable,
                target_mv,
                target_mode,
                desc->DefaultHeadroomMv);
        } else {
            status = NpArcApplyCorner(
                Arb->Rpmh,
                NP05J_RPMH_ACTIVE,
                rt->CmdDbAddr,
                want_enable ? target_mv : 0U);
        }
    }

    if (status == NP_OK) {
        if (rt->AppliedEnable != (want_enable ? 1U : 0U) || rt->AppliedMv != target_mv || rt->AppliedMode != target_mode) {
            rt->ChangeCount++;
        }
        rt->RefCount = active_clients;
        rt->AppliedEnable = want_enable ? 1U : 0U;
        rt->AppliedMv = want_enable ? target_mv : 0U;
        rt->AppliedMode = want_enable ? target_mode : 0U;
        rt->AppliedHeadroomMv = desc->DefaultHeadroomMv;
    }

    /* DAG Rule: Release parent reference after child powers down */
    if (!want_enable && desc->ParentRail != NP05J_RAIL_NO_PARENT) {
        (void)NpRailVoteClient(Arb, (NP05J_RAIL_ID)desc->ParentRail, 0x80000000U | (uint32_t)RailId, false, 0U, 0U);
    }

    return status;
}

int NpRailArbiterInit(
    NP05J_RAIL_ARBITER     *Arb,
    NP05J_RPMH_AGGREGATOR  *Rpmh,
    const NP05J_CMD_DB_CTX *CmdDb,
    bool                    DryRun) {
    if (Arb == NULL || Rpmh == NULL || !Rpmh->Initialized) {
        return NP_ERR_INVAL;
    }
    NpPepZeroMem(Arb, sizeof(*Arb));
    Arb->Rpmh = Rpmh;
    Arb->DryRun = DryRun;

    for (uint32_t i = 0U; i < (uint32_t)NP05J_RAIL_COUNT; i++) {
        const NP05J_RAIL_DESC *desc = &gNp05jRailTable[i];
        NP05J_RAIL_RUNTIME *rt = &Arb->Rails[i];
        if (CmdDb != NULL && desc->Kind != NP05J_RAIL_KIND_GDSC) {
            rt->CmdDbAddr = NpCmdDbLookupAddr(CmdDb, desc->CmdDbSlvId, desc->Name);
        }
        if (!desc->AllowHardOff) {
            rt->AppliedEnable = 1U;
            rt->AppliedMv = desc->DefaultMv;
            rt->AppliedMode = desc->DefaultMode;
        }
    }

    Arb->Initialized = true;
    return NP_OK;
}

int NpRailVoteClient(
    NP05J_RAIL_ARBITER *Arb,
    NP05J_RAIL_ID       RailId,
    uint32_t            ClientTag,
    bool                Enable,
    uint32_t            MinMv,
    uint32_t            Mode) {
    NP05J_RAIL_RUNTIME *rt;
    int slot = -1;

    if (Arb == NULL || !Arb->Initialized || (uint32_t)RailId >= (uint32_t)NP05J_RAIL_COUNT || ClientTag == 0U) {
        return NP_ERR_INVAL;
    }
    rt = &Arb->Rails[(uint32_t)RailId];

    for (uint32_t i = 0U; i < NP05J_RAIL_MAX_CLIENTS; i++) {
        if (rt->Clients[i].InUse && rt->Clients[i].ClientTag == ClientTag) {
            slot = (int)i;
            break;
        }
        if (!rt->Clients[i].InUse && slot < 0) {
            slot = (int)i;
        }
    }
    if (slot < 0) {
        return NP_ERR_NOMEM;
    }

    if (Enable) {
        rt->Clients[slot].InUse = true;
        rt->Clients[slot].ClientTag = ClientTag;
        rt->Clients[slot].Enable = true;
        rt->Clients[slot].MinMv = MinMv;
        rt->Clients[slot].Mode = Mode;
    } else {
        rt->Clients[slot].InUse = false;
        rt->Clients[slot].Enable = false;
        rt->Clients[slot].MinMv = 0U;
        rt->Clients[slot].Mode = 0U;
    }

    return RecomputeAndCommitRail(Arb, RailId, 0U);
}

int NpRailForceOffSafe(NP05J_RAIL_ARBITER *Arb, NP05J_RAIL_ID RailId) {
    const NP05J_RAIL_DESC *desc = NpRailGetDesc(RailId);
    NP05J_RAIL_RUNTIME *rt;

    if (Arb == NULL || !Arb->Initialized || desc == NULL) {
        return NP_ERR_INVAL;
    }
    if (!desc->AllowHardOff) {
        return NP_ERR_DENIED;
    }
    rt = &Arb->Rails[(uint32_t)RailId];
    if (rt->RefCount != 0U) {
        return NP_ERR_BUSY;
    }
    return RecomputeAndCommitRail(Arb, RailId, 0U);
}
