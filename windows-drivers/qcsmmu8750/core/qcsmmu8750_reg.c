/*
 * qcsmmu8750_reg.c — Upgrade 4: Freestanding OFFI / CTXI / S2CB Registry Policy Overlay Parser
 *
 * Strictly layered UNDER the immutable 177-row hyp.img VMID 0x03 EL1 Firewall (QcSmmuIsSidAllowedHlos):
 *   1. OFFI (7-byte page offset map):
 *        [0]=GR0, [1]=GR1, [2]=IMP0, [3]=PMU, [4]=SSD, [5]=IMP1, [6]=CB0
 *        APPS: {0x00, 0x01, 0x02, 0x03, 0x04, 0xFF, 0x80}
 *        KGSL: {0x00, 0x01, 0x02, 0x03, 0xFF, 0x06, 0x20}
 *   2. CTXI (N * 3-byte triples):
 *        (ClientId, CbIdx, Acvm)
 *   3. S2CB (M * 5-byte tuples):
 *        (0xFF, SidHi, SidLo, MaskHi, MaskLo)
 *
 * IMMUTABLE FIREWALL INVARIANTS:
 *   - Every (Target, Sid, Mask) parsed from S2CB MUST pass QcSmmuIsSidAllowedHlos().
 *   - Non-HLOS ACVMs (CP_B/CP_P/CP_NP), non-VMID-0x03 SIDs (KGSL SID 2/3, Display 0x0801, Video 0x1942),
 *     and Passthrough-No-Touch SIDs (UFS 0x0060, USB0 0x0040, PCIe0 0x1400/0x007F, QUP1 0x00B6/0x00A3)
 *     are ALWAYS rejected and counted in RegOverlay.RejectedCount + NonHlosRejectedHwCount!
 *   - APPS_SMMU dynamic CB hints MUST stay strictly inside CB 6..82 (except Display MDP handoff).
 *   - KGSL_SMMU enforces CB0/CB1 adjacency lock (SID 0 -> CB0, SID 1 -> CB1, never TZ CPZ CB2).
 */
#include "../include/qcsmmu8750_internal.h"

void QcSmmuRegOverlayInit(QCSMMU_REG_OVERLAY *Ov) {
    if (!Ov) return;
    UINT8 *p = (UINT8 *)Ov;
    for (SIZE_T i = 0; i < sizeof(*Ov); i++) p[i] = 0U;
}

static BOOLEAN is_valid_acvm(UINT8 Acvm) {
    return (Acvm == (UINT8)SMMU_E_ACVM_HLOS ||
            Acvm == (UINT8)SMMU_E_ACVM_CP_BITSTREAM ||
            Acvm == (UINT8)SMMU_E_ACVM_CP_PIXEL ||
            Acvm == (UINT8)SMMU_E_ACVM_CP_NP) ? 1 : 0;
}

static BOOLEAN is_cb_allowed_for_target(QCSMMU_SMMU_TARGET Target, UINT8 ClientId, UINT8 Acvm, UINT8 CbIdx) {
    if (Target == QCSMMU_TARGET_APPS_SMMU) {
        if (Acvm == (UINT8)SMMU_E_ACVM_HLOS) {
            if (ClientId == (UINT8)SMMU_E_CLIENT_ID_MDP) {
                /* MDP may reference XBL CB2 or a placeholder CB in 6..82 (runtime reuses live MdpCb) */
                return (CbIdx == 2U || (CbIdx >= SM8750_APPS_SMMU_HLOS_CB_MIN && CbIdx <= SM8750_APPS_SMMU_HLOS_CB_MAX)) ? 1 : 0;
            }
            return (CbIdx >= SM8750_APPS_SMMU_HLOS_CB_MIN && CbIdx <= SM8750_APPS_SMMU_HLOS_CB_MAX) ? 1 : 0;
        }
        /* Non-HLOS ACVM metadata entries never bind HW CBs, but still must not point outside valid CB range */
        return (CbIdx < SM8750_APPS_SMMU_MAX_CB) ? 1 : 0;
    }

    /* KGSL_SMMU: strictly GPU client, CB < 25, NEVER TZ CPZ CB 2 */
    if (ClientId != (UINT8)SMMU_E_CLIENT_ID_GPU) return 0;
    if (CbIdx >= 25U) return 0;
    if (Acvm == (UINT8)SMMU_E_ACVM_HLOS && CbIdx == 2U) return 0;
    return 1;
}

static BOOLEAN profile_sids_match(const SM8750_ARID_PROFILE *Prof, UINT8 NumSids, const SM8750_SID_PAIR *Sids) {
    if (Prof->NumSids != NumSids) return 0;
    for (UINT8 i = 0; i < NumSids; i++) {
        BOOLEAN found = 0;
        for (UINT8 j = 0; j < Prof->NumSids; j++) {
            if (Prof->Sids[j].Sid == Sids[i].Sid && Prof->Sids[j].Mask == Sids[i].Mask) {
                found = 1;
                break;
            }
        }
        if (!found) return 0;
    }
    return 1;
}

BOOLEAN QcSmmuRegParseOffi(QCSMMU_DEVICE_CTX *Ctx, QCSMMU_SMMU_TARGET Target,
                           const UINT8 *Buf, SIZE_T Len)
{
    if (!Ctx || !Buf) return 0;
    if (Target != QCSMMU_TARGET_APPS_SMMU && Target != QCSMMU_TARGET_KGSL_SMMU) {
        Ctx->RegOverlay.RejectedCount++;
        return 0;
    }
    if (Len != QCSMMU_OFFI_BYTES) {
        Ctx->RegOverlay.RejectedCount++;
        return 0;
    }

    UINT8 gr0 = Buf[0];
    UINT8 gr1 = Buf[1];
    UINT8 cb0 = Buf[6];
    UINT64 span = (Target == QCSMMU_TARGET_APPS_SMMU) ? SM8750_APPS_SMMU_SPAN : SM8750_KGSL_SMMU_SPAN;

    /* Validate ARM MMU-500 geometry: GR0=0, GR1=1, CB0 non-zero and strictly inside MMIO span */
    if (gr0 != 0U || gr1 != 1U || cb0 == 0U || cb0 == 0xFFU || ((UINT64)cb0 * 0x1000ULL) >= span) {
        Ctx->RegOverlay.RejectedCount++;
        return 0;
    }

    QCSMMU_OFFI_MAP *m = &Ctx->RegOverlay.Offi[(UINT32)Target];
    m->Valid    = 1;
    m->Gr0Page  = Buf[0];
    m->Gr1Page  = Buf[1];
    m->Imp0Page = Buf[2];
    m->PmuPage  = Buf[3];
    m->SsdPage  = Buf[4];
    m->Imp1Page = Buf[5];
    m->Cb0Page  = Buf[6];
    Ctx->RegOverlay.AcceptedCount++;
    return 1;
}

UINT32 QcSmmuRegParseCtxi(QCSMMU_DEVICE_CTX *Ctx, QCSMMU_SMMU_TARGET Target,
                          const UINT8 *Buf, SIZE_T Len)
{
    if (!Ctx || !Buf) return 0U;
    if (Target != QCSMMU_TARGET_APPS_SMMU && Target != QCSMMU_TARGET_KGSL_SMMU) {
        Ctx->RegOverlay.RejectedCount++;
        return 0U;
    }
    if (Len < 3U || (Len % 3U) != 0U) {
        Ctx->RegOverlay.RejectedCount++;
        return 0U;
    }

    UINT32 accepted = 0U;
    SIZE_T count = Len / 3U;
    UINT32 tgt = (UINT32)Target;

    for (SIZE_T i = 0; i < count; i++) {
        UINT8 client_id = Buf[i * 3U + 0U];
        UINT8 cb_idx    = Buf[i * 3U + 1U];
        UINT8 acvm      = Buf[i * 3U + 2U];

        if (client_id >= (UINT8)SMMU_E_CLIENT_ID_MAX || !is_valid_acvm(acvm)) {
            Ctx->RegOverlay.RejectedCount++;
            continue;
        }
        if (!is_cb_allowed_for_target(Target, client_id, acvm, cb_idx)) {
            Ctx->RegOverlay.RejectedCount++;
            QcSmmuAtomicInc(&Ctx->NonHlosRejectedHwCount);
            continue;
        }
        if (Ctx->RegOverlay.CtxiCount[tgt] >= QCSMMU_MAX_CTXI_ENTRIES) {
            Ctx->RegOverlay.RejectedCount++;
            continue;
        }

        QCSMMU_CTXI_ENTRY *ent = &Ctx->RegOverlay.Ctxi[tgt][Ctx->RegOverlay.CtxiCount[tgt]++];
        ent->ClientId = client_id;
        ent->CbIdx    = cb_idx;
        ent->Acvm     = acvm;
        ent->Valid    = 1;
        Ctx->RegOverlay.AcceptedCount++;
        accepted++;
    }
    return accepted;
}

BOOLEAN QcSmmuRegApplyS2cb(QCSMMU_DEVICE_CTX *Ctx, QCSMMU_SMMU_TARGET Target,
                           UINT8 ClientId, UINT8 Acvm, UINT8 CbIdx,
                           const UINT8 *Buf, SIZE_T Len)
{
    if (!Ctx || !Buf) return 0;
    if (Target != QCSMMU_TARGET_APPS_SMMU && Target != QCSMMU_TARGET_KGSL_SMMU) {
        Ctx->RegOverlay.RejectedCount++;
        return 0;
    }
    if (ClientId >= (UINT8)SMMU_E_CLIENT_ID_MAX || !is_valid_acvm(Acvm) || Len < 5U || (Len % 5U) != 0U) {
        Ctx->RegOverlay.RejectedCount++;
        return 0;
    }

    /* Non-HLOS ACVM can NEVER install hardware StreamIDs at EL1! */
    if (Acvm != (UINT8)SMMU_E_ACVM_HLOS) {
        Ctx->RegOverlay.RejectedCount++;
        QcSmmuAtomicInc(&Ctx->NonHlosRejectedHwCount);
        return 0;
    }

    /* Enforce CB window & target-client firewall rules */
    if (!is_cb_allowed_for_target(Target, ClientId, Acvm, CbIdx)) {
        Ctx->RegOverlay.RejectedCount++;
        QcSmmuAtomicInc(&Ctx->NonHlosRejectedHwCount);
        return 0;
    }

    SIZE_T num_tuples = Len / 5U;
    if (num_tuples == 0U || num_tuples > 5U) {
        Ctx->RegOverlay.RejectedCount++;
        return 0;
    }

    SM8750_SID_PAIR parsed[5];
    UINT8 min_iova_bits = 48U;
    BOOLEAN is_mdp_handoff = 0;

    for (SIZE_T i = 0; i < num_tuples; i++) {
        UINT8 marker = Buf[i * 5U + 0U];
        UINT16 sid   = (UINT16)(((UINT16)Buf[i * 5U + 1U] << 8) | (UINT16)Buf[i * 5U + 2U]);
        UINT16 mask  = (UINT16)(((UINT16)Buf[i * 5U + 3U] << 8) | (UINT16)Buf[i * 5U + 4U]);

        if (marker != 0xFFU || (sid & 0x8000U) != 0U || (mask & 0x8000U) != 0U) {
            Ctx->RegOverlay.RejectedCount++;
            return 0;
        }

        /* IMMUTABLE 177-ROW hyp.img VMID 0x03 FIREWALL — ZERO EXCEPTIONS! */
        if (!QcSmmuIsSidAllowedHlos(Target, sid, mask)) {
            Ctx->RegOverlay.RejectedCount++;
            QcSmmuAtomicInc(&Ctx->NonHlosRejectedHwCount);
            return 0;
        }

        /* KGSL CB0/CB1 adjacency lock: SID 0 -> CB0, SID 1 -> CB1, others -> CB >= 3 (never CB0/CB1/CB2) */
        if (Target == QCSMMU_TARGET_KGSL_SMMU) {
            if (sid == 0x0000U && CbIdx != 0U) {
                Ctx->RegOverlay.RejectedCount++;
                QcSmmuAtomicInc(&Ctx->NonHlosRejectedHwCount);
                return 0;
            }
            if (sid == 0x0001U && CbIdx != 1U) {
                Ctx->RegOverlay.RejectedCount++;
                QcSmmuAtomicInc(&Ctx->NonHlosRejectedHwCount);
                return 0;
            }
            if (sid != 0x0000U && sid != 0x0001U && CbIdx <= 2U) {
                Ctx->RegOverlay.RejectedCount++;
                QcSmmuAtomicInc(&Ctx->NonHlosRejectedHwCount);
                return 0;
            }
        }

        if (Target == QCSMMU_TARGET_APPS_SMMU &&
            sid == SM8750_APPS_SMMU_MDP_SID && mask == SM8750_APPS_SMMU_MDP_MASK) {
            is_mdp_handoff = 1;
        }

        UINT8 qtb_bits = QcSmmuGetQtbMaxIovaBits(Target, sid);
        if (qtb_bits < min_iova_bits) min_iova_bits = qtb_bits;

        parsed[i].Sid  = sid;
        parsed[i].Mask = mask;
    }

    /* Check if exact (ClientId, HLOS, Sids) already exists in built-in or overlay profiles */
    for (UINT32 i = 0; i < SM8750_ARID_PROFILE_COUNT; i++) {
        const SM8750_ARID_PROFILE *bp = &g_Sm8750AridProfiles[i];
        if ((UINT8)bp->ClientId == ClientId && bp->Acvm == SMMU_E_ACVM_HLOS &&
            profile_sids_match(bp, (UINT8)num_tuples, parsed)) {
            Ctx->RegOverlay.AcceptedCount++;
            return 1;
        }
    }
    for (UINT32 i = 0; i < Ctx->RegOverlay.OverlayProfileCount; i++) {
        const SM8750_ARID_PROFILE *op = &Ctx->RegOverlay.OverlayProfiles[i];
        if ((UINT8)op->ClientId == ClientId && op->Acvm == SMMU_E_ACVM_HLOS &&
            profile_sids_match(op, (UINT8)num_tuples, parsed)) {
            Ctx->RegOverlay.AcceptedCount++;
            return 1;
        }
    }

    if (Ctx->RegOverlay.OverlayProfileCount >= QCSMMU_MAX_OVERLAY_PROFILES) {
        Ctx->RegOverlay.RejectedCount++;
        return 0;
    }

    UINT32 idx = Ctx->RegOverlay.OverlayProfileCount++;
    SM8750_ARID_PROFILE *np = &Ctx->RegOverlay.OverlayProfiles[idx];
    np->ClientId    = (SMMU_E_CLIENT_ID)ClientId;
    np->AridBase    = (((UINT32)ClientId & 0xFFU) << 24) | ((UINT32)SM8750_VMID_HLOS << 16) | (0x8000U + (idx * 0x20U));
    np->Acvm        = SMMU_E_ACVM_HLOS;
    if (Target == QCSMMU_TARGET_KGSL_SMMU) {
        np->BindKind    = QCSMMU_BIND_KGSL_HLOS;
        np->PreferredCb = (INT8)CbIdx;
    } else if (is_mdp_handoff) {
        np->BindKind    = QCSMMU_BIND_APPS_MDP_HANDOFF;
        np->PreferredCb = -1;
    } else {
        np->BindKind    = QCSMMU_BIND_APPS_HLOS;
        np->PreferredCb = Ctx->DynamicCbAssignment ? -1 : (INT8)CbIdx;
    }
    np->MaxIovaBits = min_iova_bits;
    np->NumSids     = (UINT8)num_tuples;
    np->EnableBit   = QcSmmuClientIdToEnableBit((SMMU_E_CLIENT_ID)ClientId, Target);
    if (np->EnableBit == 0U) {
        np->EnableBit = (Target == QCSMMU_TARGET_KGSL_SMMU) ? QCSMMU_EN_KGSL : QCSMMU_EN_CRYPTO;
    }
    for (SIZE_T i = 0; i < num_tuples; i++) {
        np->Sids[i] = parsed[i];
    }
    for (SIZE_T i = num_tuples; i < 5U; i++) {
        np->Sids[i].Sid  = 0U;
        np->Sids[i].Mask = 0U;
    }
    np->GroupName = "REG_S2CB_OVERLAY";
    Ctx->RegOverlay.AcceptedCount++;
    return 1;
}
