/*
 * RpmhAggregator.c — Unified SM8750 apps_rsc DRV2 (0x16520000) & BCM VCD Engine
 * Fixes applied:
 *  - TCS slots match vendor_boot_5.dts: AMC=0..2, SLEEP=3..4, WAKE=5..6
 *  - 2-step CONTROL (+0x24) AMC trigger verified against pep.zip FUN_14023ea70
 *  - BCM votes use Bit 29 (VALID) + Bit 30 (VCD COMMIT), NEVER Bit 31
 *  - Single DRV2 lock serializes AMC, SLEEP/WAKE, VRM, and BCM batches
 */
#include "RpmhAggregator.h"

#define NP05J_TCS_POLL_MAX_ITERS 2000U
#define NP05J_TCS_POLL_STEP_US   5U

static inline uint32_t TcsRegOffset(uint32_t TcsIdx, uint32_t RegOff) {
    return NP05J_RPMH_TCS_OFFSET + (TcsIdx * NP05J_RPMH_TCS_DISTANCE) + RegOff;
}

static inline void HalLock(const NP05J_HAL_OPS *Hal) {
    if (Hal != NULL && Hal->Lock != NULL) {
        Hal->Lock(Hal->Ctx);
    }
}

static inline void HalUnlock(const NP05J_HAL_OPS *Hal) {
    if (Hal != NULL && Hal->Unlock != NULL) {
        Hal->Unlock(Hal->Ctx);
    }
}

static inline void HalUdelay(const NP05J_HAL_OPS *Hal, uint32_t Us) {
    if (Hal != NULL && Hal->Udelay != NULL) {
        Hal->Udelay(Hal->Ctx, Us);
    }
}

static uint32_t GetStateBaseAndCount(NP05J_RPMH_STATE State, uint32_t *OutCount) {
    switch (State) {
    case NP05J_RPMH_ACTIVE:
        *OutCount = NP05J_RPMH_AMC_COUNT;
        return NP05J_RPMH_AMC_START;
    case NP05J_RPMH_SLEEP:
        *OutCount = NP05J_RPMH_SLEEP_COUNT;
        return NP05J_RPMH_SLEEP_START;
    case NP05J_RPMH_WAKE:
        *OutCount = NP05J_RPMH_WAKE_COUNT;
        return NP05J_RPMH_WAKE_START;
    default:
        *OutCount = 0U;
        return 0U;
    }
}

static void ProgramTcsCommandsLocked(
    const NP05J_HAL_OPS  *Hal,
    uint32_t              TcsIdx,
    const NP05J_RPMH_CMD *Cmds,
    uint32_t              Count,
    bool                  IsAmc) {
    uint32_t wait_mask = 0U;
    uint32_t enable_mask = 0U;
    uint32_t irq_st;

    irq_st = Hal->Read32(Hal->Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(TcsIdx, NP05J_TCS_IRQ_STATUS_OFF));
    if (irq_st != 0U) {
        Hal->Write32(Hal->Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(TcsIdx, NP05J_TCS_IRQ_CLEAR_OFF), irq_st);
    }

    for (uint32_t i = 0U; i < Count; i++) {
        uint32_t cmd_base = TcsRegOffset(TcsIdx, NP05J_TCS_CMD0_MSGID_OFF + (i * NP05J_TCS_CMD_STRIDE));
        uint32_t msg_id = NP05J_RPMH_MSGID_WRITE;
        if (Cmds[i].WaitForCmpl != 0U || IsAmc) {
            msg_id |= (1U << 8);
            wait_mask |= (1U << i);
        }
        enable_mask |= (1U << i);
        Hal->Write32(Hal->Ctx, NP05J_RPMH_DRV2_PHYS, cmd_base + 0x00U, msg_id);
        Hal->Write32(Hal->Ctx, NP05J_RPMH_DRV2_PHYS, cmd_base + 0x04U, Cmds[i].Addr);
        Hal->Write32(Hal->Ctx, NP05J_RPMH_DRV2_PHYS, cmd_base + 0x08U, Cmds[i].Data);
    }

    Hal->Write32(Hal->Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(TcsIdx, NP05J_TCS_CMD_WAIT_CMPL_OFF), wait_mask);
    Hal->Write32(Hal->Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(TcsIdx, NP05J_TCS_CMD_ENABLE_OFF), enable_mask);
}

int NpRpmhInit(
    NP05J_RPMH_AGGREGATOR *Agg,
    const NP05J_HAL_OPS   *Hal,
    bool                   DryRun) {
    if (Agg == NULL || Hal == NULL || Hal->Read32 == NULL || Hal->Write32 == NULL) {
        return NP_ERR_INVAL;
    }
    if (!NpXpuCheckMmioRange(NP05J_RPMH_DRV2_PHYS, NP05J_RPMH_DRV2_SIZE, true)) {
        return NP_ERR_GUARD;
    }
    NpPepZeroMem(Agg, sizeof(*Agg));
    Agg->Hal = *Hal;
    Agg->DryRun = DryRun;
    Agg->Initialized = true;
    return NP_OK;
}

int NpRpmhSubmitRawBatch(
    NP05J_RPMH_AGGREGATOR *Agg,
    NP05J_RPMH_STATE       State,
    const NP05J_RPMH_CMD  *Cmds,
    uint32_t               Count) {
    return NpRpmhSubmitRawBatchEx(Agg, State, Cmds, Count, false);
}

int NpRpmhSubmitRawBatchEx(
    NP05J_RPMH_AGGREGATOR *Agg,
    NP05J_RPMH_STATE       State,
    const NP05J_RPMH_CMD  *Cmds,
    uint32_t               Count,
    bool                   ForceHw) {
    uint32_t base_tcs, tcs_cnt;
    uint32_t tcs_idx;
    int status = NP_OK;

    if (Agg == NULL || !Agg->Initialized || Cmds == NULL || Count == 0U || Count > NP05J_RPMH_MAX_CMDS) {
        return NP_ERR_INVAL;
    }
    if (!NpXpuCheckMmioRange(NP05J_RPMH_DRV2_PHYS, NP05J_RPMH_DRV2_SIZE, true)) {
        return NP_ERR_GUARD;
    }

    base_tcs = GetStateBaseAndCount(State, &tcs_cnt);
    if (tcs_cnt == 0U) {
        return NP_ERR_INVAL;
    }

    if (Agg->DryRun && !ForceHw) {
        HalLock(&Agg->Hal);
        tcs_idx = base_tcs;
        if (State == NP05J_RPMH_ACTIVE) {
            tcs_idx = base_tcs + (Agg->AmcCursor % tcs_cnt);
            Agg->AmcCursor++;
            Agg->AmcSubmitCount++;
        } else if (State == NP05J_RPMH_SLEEP) {
            tcs_idx = base_tcs + (Agg->SleepCursor % tcs_cnt);
            Agg->SleepCursor++;
            Agg->SleepProgramCount++;
        } else {
            tcs_idx = base_tcs + (Agg->WakeCursor % tcs_cnt);
            Agg->WakeCursor++;
            Agg->WakeProgramCount++;
        }
        Agg->LastTcsUsed = tcs_idx;
        HalUnlock(&Agg->Hal);
        return NP_OK;
    }

    HalLock(&Agg->Hal);

    if (State == NP05J_RPMH_ACTIVE) {
        bool found = false;
        tcs_idx = base_tcs;
        for (uint32_t off = 0U; off < tcs_cnt; off++) {
            uint32_t cand = base_tcs + ((Agg->AmcCursor + off) % tcs_cnt);
            uint32_t st = Agg->Hal.Read32(Agg->Hal.Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(cand, NP05J_TCS_STATUS_OFF));
            if ((st & NP05J_TCS_STATUS_IDLE_BIT) != 0U) {
                tcs_idx = cand;
                Agg->AmcCursor = (cand - base_tcs) + 1U;
                found = true;
                break;
            }
        }
        if (!found) {
            status = NP_ERR_BUSY;
            goto out_unlock;
        }

        ProgramTcsCommandsLocked(&Agg->Hal, tcs_idx, Cmds, Count, true);

        /* 2-step CONTROL (+0x24) trigger verified against pep.zip FUN_14023ea70 */
        {
            uint32_t ctrl = Agg->Hal.Read32(Agg->Hal.Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(tcs_idx, NP05J_TCS_CONTROL_OFF));
            ctrl = (ctrl | NP05J_TCS_CTRL_AMC_EN_BIT) & ~NP05J_TCS_CTRL_TRIGGER_BIT;
            Agg->Hal.Write32(Agg->Hal.Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(tcs_idx, NP05J_TCS_CONTROL_OFF), ctrl);
            Agg->Hal.Write32(
                Agg->Hal.Ctx,
                NP05J_RPMH_DRV2_PHYS,
                TcsRegOffset(tcs_idx, NP05J_TCS_CONTROL_OFF),
                ctrl | NP05J_TCS_CTRL_AMC_EN_BIT | NP05J_TCS_CTRL_TRIGGER_BIT);
        }

        /* Bounded wait for TCS idle completion */
        {
            bool completed = false;
            for (uint32_t iter = 0U; iter < NP05J_TCS_POLL_MAX_ITERS; iter++) {
                uint32_t st = Agg->Hal.Read32(Agg->Hal.Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(tcs_idx, NP05J_TCS_STATUS_OFF));
                if ((st & NP05J_TCS_STATUS_IDLE_BIT) != 0U) {
                    completed = true;
                    break;
                }
                HalUdelay(&Agg->Hal, NP05J_TCS_POLL_STEP_US);
            }
            if (!completed) {
                Agg->TimeoutCount++;
                status = NP_ERR_TIMEOUT;
            } else {
                uint32_t irq_done = Agg->Hal.Read32(Agg->Hal.Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(tcs_idx, NP05J_TCS_IRQ_STATUS_OFF));
                if (irq_done != 0U) {
                    Agg->Hal.Write32(Agg->Hal.Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(tcs_idx, NP05J_TCS_IRQ_CLEAR_OFF), irq_done);
                }
            }
        }
        Agg->AmcSubmitCount++;
    } else if (State == NP05J_RPMH_SLEEP) {
        tcs_idx = base_tcs + (Agg->SleepCursor % tcs_cnt);
        Agg->SleepCursor++;
        {
            uint32_t ctrl = Agg->Hal.Read32(Agg->Hal.Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(tcs_idx, NP05J_TCS_CONTROL_OFF));
            ctrl &= ~(NP05J_TCS_CTRL_AMC_EN_BIT | NP05J_TCS_CTRL_TRIGGER_BIT);
            Agg->Hal.Write32(Agg->Hal.Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(tcs_idx, NP05J_TCS_CONTROL_OFF), ctrl);
        }
        ProgramTcsCommandsLocked(&Agg->Hal, tcs_idx, Cmds, Count, false);
        Agg->SleepProgramCount++;
    } else {
        tcs_idx = base_tcs + (Agg->WakeCursor % tcs_cnt);
        Agg->WakeCursor++;
        {
            uint32_t ctrl = Agg->Hal.Read32(Agg->Hal.Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(tcs_idx, NP05J_TCS_CONTROL_OFF));
            ctrl &= ~(NP05J_TCS_CTRL_AMC_EN_BIT | NP05J_TCS_CTRL_TRIGGER_BIT);
            Agg->Hal.Write32(Agg->Hal.Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(tcs_idx, NP05J_TCS_CONTROL_OFF), ctrl);
        }
        ProgramTcsCommandsLocked(&Agg->Hal, tcs_idx, Cmds, Count, false);
        Agg->WakeProgramCount++;
    }

    Agg->LastTcsUsed = tcs_idx;

out_unlock:
    HalUnlock(&Agg->Hal);
    return status;
}

int NpRpmhInvalidateState(NP05J_RPMH_AGGREGATOR *Agg, NP05J_RPMH_STATE State) {
    uint32_t base_tcs, tcs_cnt;
    if (Agg == NULL || !Agg->Initialized) {
        return NP_ERR_INVAL;
    }
    base_tcs = GetStateBaseAndCount(State, &tcs_cnt);
    if (tcs_cnt == 0U || State == NP05J_RPMH_ACTIVE) {
        return NP_ERR_INVAL;
    }
    HalLock(&Agg->Hal);
    if (!Agg->DryRun) {
        for (uint32_t i = 0U; i < tcs_cnt; i++) {
            uint32_t idx = base_tcs + i;
            Agg->Hal.Write32(Agg->Hal.Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(idx, NP05J_TCS_CMD_ENABLE_OFF), 0U);
            Agg->Hal.Write32(Agg->Hal.Ctx, NP05J_RPMH_DRV2_PHYS, TcsRegOffset(idx, NP05J_TCS_CMD_WAIT_CMPL_OFF), 0U);
        }
    }
    if (State == NP05J_RPMH_SLEEP) {
        Agg->SleepCursor = 0U;
    } else {
        Agg->WakeCursor = 0U;
    }
    HalUnlock(&Agg->Hal);
    return NP_OK;
}

void NpRpmhEncodeBcmVote(
    uint64_t  IbBytesPerSec,
    uint64_t  AbBytesPerSec,
    uint32_t  UnitSize,
    uint16_t  BcmWidth,
    uint16_t  NodeWidth,
    uint8_t   NodePorts,
    bool      IsCommit,
    uint32_t *OutVoteVal) {
    uint64_t unit = (UnitSize > 0U) ? (uint64_t)UnitSize : 1000ULL;
    uint64_t bw = (BcmWidth > 0U) ? (uint64_t)BcmWidth : 4ULL;
    uint64_t nw = (NodeWidth > 0U) ? (uint64_t)NodeWidth : bw;
    uint64_t nwp = nw * ((NodePorts > 0U) ? (uint64_t)NodePorts : 1ULL);
    uint64_t ib_s = (IbBytesPerSec == 0ULL) ? 0ULL : ((IbBytesPerSec * bw + nw - 1ULL) / nw);
    uint64_t ab_s = (AbBytesPerSec == 0ULL) ? 0ULL : ((AbBytesPerSec * bw + nwp - 1ULL) / nwp);
    uint64_t y64 = (ib_s == 0ULL) ? 0ULL : ((ib_s < unit) ? 1ULL : (ib_s / unit));
    uint64_t x64 = (ab_s == 0ULL) ? 0ULL : ((ab_s + unit - 1ULL) / unit);
    uint32_t y = (y64 > 0x3FFFULL) ? 0x3FFFU : (uint32_t)y64;
    uint32_t x = (x64 > 0x3FFFULL) ? 0x3FFFU : (uint32_t)x64;
    uint32_t raw = ((x & NP05J_BCM_FIELD_MASK) << 14) | (y & NP05J_BCM_FIELD_MASK);
    uint32_t vote = (raw != 0U) ? (raw | NP05J_BCM_VOTE_VALID_BIT) : 0U;

    if (IsCommit) {
        vote |= NP05J_BCM_VOTE_COMMIT_BIT;
    }
    if (OutVoteVal != NULL) {
        *OutVoteVal = vote;
    }
}

static int FindBcmNodeIndex(const NP05J_RPMH_AGGREGATOR *Agg, const char *Name) {
    for (uint32_t i = 0U; i < Agg->NodeCount; i++) {
        if (Agg->Nodes[i].Valid && NpPepStrEqual(Agg->Nodes[i].Name, Name)) {
            return (int)i;
        }
    }
    return -1;
}

int NpRpmhRegisterBcmNode(
    NP05J_RPMH_AGGREGATOR  *Agg,
    const NP05J_CMD_DB_CTX *CmdDb,
    const char             *Name,
    uint8_t                 FallbackVcd,
    uint16_t                FallbackWidth,
    uint32_t                FallbackUnit,
    uint8_t                 NodeWidth,
    uint8_t                 NodePorts) {
    NP05J_CMD_DB_ENTRY ent;
    NP05J_BCM_NODE *node;
    int existing;

    if (Agg == NULL || !Agg->Initialized || Name == NULL || Name[0] == '\0') {
        return NP_ERR_INVAL;
    }
    existing = FindBcmNodeIndex(Agg, Name);
    if (existing >= 0) {
        node = &Agg->Nodes[existing];
    } else {
        if (Agg->NodeCount >= NP05J_MAX_BCM_NODES) {
            return NP_ERR_NOMEM;
        }
        node = &Agg->Nodes[Agg->NodeCount++];
        NpPepZeroMem(node, sizeof(*node));
    }

    NpPepCopyStr(node->Name, sizeof(node->Name), Name);
    node->VcdId = FallbackVcd;
    node->BcmWidth = (FallbackWidth > 0U) ? FallbackWidth : 4U;
    node->BwUnit = (FallbackUnit > 0U) ? FallbackUnit : 1000U;
    node->NodeWidth = (NodeWidth > 0U) ? NodeWidth : (uint8_t)node->BcmWidth;
    node->NodePorts = (NodePorts > 0U) ? NodePorts : 1U;

    if (CmdDb != NULL && NpCmdDbLookup(CmdDb, CMD_DB_SLV_ID_BCM, Name, &ent) == NP_OK) {
        node->CmdDbAddr = ent.Addr;
        if (ent.HasBcmAux) {
            if (ent.BcmAux.BwUnit > 0U && ent.BcmAux.BwUnit < 0x10000000U) {
                node->BwUnit = ent.BcmAux.BwUnit;
            }
            if (ent.BcmAux.BcmPort > 0U && ent.BcmAux.BcmPort <= 64U) {
                node->BcmWidth = ent.BcmAux.BcmPort;
            }
            node->VcdId = ent.BcmAux.ClkId;
        }
    }

    node->Valid = (node->CmdDbAddr != 0U);
    return node->Valid ? NP_OK : NP_ERR_NOENT;
}

int NpRpmhVoteBcmNode(
    NP05J_RPMH_AGGREGATOR *Agg,
    const char            *NodeName,
    uint32_t               ClientTag,
    uint64_t               IbBytesPerSec,
    uint64_t               AbBytesPerSec) {
    int idx;
    NP05J_BCM_NODE *node;
    int free_slot = -1;

    if (Agg == NULL || !Agg->Initialized || NodeName == NULL || ClientTag == 0U) {
        return NP_ERR_INVAL;
    }
    idx = FindBcmNodeIndex(Agg, NodeName);
    if (idx < 0) {
        return NP_ERR_NOENT;
    }
    node = &Agg->Nodes[idx];

    for (uint32_t i = 0U; i < NP05J_MAX_BCM_CLIENTS; i++) {
        if (node->Clients[i].InUse && node->Clients[i].ClientTag == ClientTag) {
            node->Clients[i].IbBytesPerSec = IbBytesPerSec;
            node->Clients[i].AbBytesPerSec = AbBytesPerSec;
            return NP_OK;
        }
        if (!node->Clients[i].InUse && free_slot < 0) {
            free_slot = (int)i;
        }
    }
    if (free_slot < 0) {
        return NP_ERR_NOMEM;
    }
    node->Clients[free_slot].InUse = true;
    node->Clients[free_slot].ClientTag = ClientTag;
    node->Clients[free_slot].IbBytesPerSec = IbBytesPerSec;
    node->Clients[free_slot].AbBytesPerSec = AbBytesPerSec;
    return NP_OK;
}

int NpRpmhFlushBcmVcds(NP05J_RPMH_AGGREGATOR *Agg, NP05J_RPMH_STATE State) {
    bool vcd_done[NP05J_MAX_BCM_NODES];
    NP05J_RPMH_CMD batch[NP05J_RPMH_MAX_CMDS];
    uint32_t batch_cnt = 0U;
    int status = NP_OK;

    if (Agg == NULL || !Agg->Initialized) {
        return NP_ERR_INVAL;
    }
    NpPepZeroMem(vcd_done, sizeof(vcd_done));

    /* Group nodes strictly by VcdId so COMMIT (Bit 30) sits ONLY on last node of each VCD */
    for (uint32_t i = 0U; i < Agg->NodeCount; i++) {
        uint8_t cur_vcd;
        uint32_t vcd_indices[NP05J_MAX_BCM_NODES];
        uint32_t vcd_count = 0U;

        if (!Agg->Nodes[i].Valid || vcd_done[i]) {
            continue;
        }
        cur_vcd = Agg->Nodes[i].VcdId;

        for (uint32_t j = i; j < Agg->NodeCount; j++) {
            if (Agg->Nodes[j].Valid && !vcd_done[j] && Agg->Nodes[j].VcdId == cur_vcd) {
                vcd_done[j] = true;
                vcd_indices[vcd_count++] = j;
            }
        }

        for (uint32_t k = 0U; k < vcd_count; k++) {
            NP05J_BCM_NODE *node = &Agg->Nodes[vcd_indices[k]];
            uint64_t max_ib = 0ULL;
            uint64_t sum_ab = 0ULL;
            uint32_t vote = 0U;
            bool is_last_in_vcd = (k + 1U == vcd_count);

            for (uint32_t c = 0U; c < NP05J_MAX_BCM_CLIENTS; c++) {
                if (!node->Clients[c].InUse) {
                    continue;
                }
                if (node->Clients[c].IbBytesPerSec > max_ib) {
                    max_ib = node->Clients[c].IbBytesPerSec;
                }
                sum_ab += node->Clients[c].AbBytesPerSec;
            }

            NpRpmhEncodeBcmVote(
                max_ib,
                sum_ab,
                node->BwUnit,
                node->BcmWidth,
                node->NodeWidth,
                node->NodePorts,
                is_last_in_vcd,
                &vote);
            node->LastEncodedVote = vote;

            batch[batch_cnt].Addr = node->CmdDbAddr;
            batch[batch_cnt].Data = vote;
            batch[batch_cnt].WaitForCmpl = is_last_in_vcd ? 1U : 0U;
            batch[batch_cnt].Reserved[0] = 0U;
            batch[batch_cnt].Reserved[1] = 0U;
            batch[batch_cnt].Reserved[2] = 0U;
            batch_cnt++;

            if (batch_cnt == NP05J_RPMH_MAX_CMDS && is_last_in_vcd) {
                status = NpRpmhSubmitRawBatch(Agg, State, batch, batch_cnt);
                if (status != NP_OK) {
                    return status;
                }
                batch_cnt = 0U;
            } else if (batch_cnt == NP05J_RPMH_MAX_CMDS - 1U && !is_last_in_vcd) {
                /* Do not overflow before end of VCD */
                status = NpRpmhSubmitRawBatch(Agg, State, batch, batch_cnt);
                if (status != NP_OK) {
                    return status;
                }
                batch_cnt = 0U;
            }
        }

        if (batch_cnt > 0U) {
            status = NpRpmhSubmitRawBatch(Agg, State, batch, batch_cnt);
            if (status != NP_OK) {
                return status;
            }
            batch_cnt = 0U;
        }
    }

    Agg->BcmFlushCount++;
    return NP_OK;
}
