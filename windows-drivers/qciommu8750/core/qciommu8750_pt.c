/*
 * qciommu8750_pt.c — Native ARMv8L 4KB Multi-Level Page Table Engine
 *
 * Exact bit-level parity with stock qciommu8480.sys (verified via REA + Ghidra 12.2):
 *   - TranslatePageAttr          (0x14003abb8, ev_28609969...)
 *   - SmmuGetCacheTypeFromAttr   (0x140011d10, ev_a359f6f3...)
 *   - SmmuGetAPFromAttribute     (0x140012438, ev_08800fc8...)
 *   - SmmuSetPtAttribute         (0x140012998, ev_c7b7717f...)
 *   - SmmuSetPtEntry             (0x1400132a0, ev_18da8d09...)
 *   - SmmuGetTxSZValue           (0x1400110a8, ev_3bfd6e7c...)
 *   - SMMUGetNumOfLevelPTRequired(0x140010f88) / TopLevel (0x140011018)
 *   - SmmuPageTableBind / UnBind (0x140024f80 / 0x140026a68)
 */
#include "../include/qciommu8750_internal.h"

static __inline void pt_dsb_ishst(void) {
#ifndef QCIOMMU8750_HOST_TEST
    __asm__ __volatile__("dsb ishst" ::: "memory");
#endif
}

/* Exact bit-for-bit replica of qciommu8480!TranslatePageAttr (0x14003abb8) */
UINT32 QcIommuTranslateVcmAttrToPtAttr(UINT32 VcmAttr) {
    UINT32 pt = 0U;
    UINT32 b5 = (VcmAttr >> 5) & 1U;
    UINT32 b6 = (VcmAttr >> 6) & 1U;
    UINT32 b7 = (VcmAttr >> 7) & 1U;
    UINT32 b8 = (VcmAttr >> 8) & 1U;
    UINT32 b9 = (VcmAttr >> 9) & 1U;

    if (b9 && b6 && b5) {
        pt = 0x10U;       /* AP = 3 */
    } else if (b9 && b5 && !b6) {
        pt = 0x40U;       /* AP = 2 */
    } else if (b8 && b6 && b5) {
        pt = 0x20U;       /* AP = 1 */
    } else if (b8 && b5 && !b6) {
        pt = 0x80U;       /* AP = 0 */
    }

    if (!b7 && b5) pt |= 1U; /* PXN */
    if (!b7 && b6) pt |= 2U; /* UXN */
    if ((VcmAttr >> 4) & 1U) pt |= 4U; /* NS = 0 */

    if (VcmAttr & (1U << 0)) {
        pt |= 0x00100U;   /* AttrIndx 2 (0x44 NC/NC) */
    } else if (VcmAttr & (1U << 13)) {
        pt |= 0x10000U;   /* Unsupported */
    } else if (VcmAttr & (1U << 14)) {
        pt |= 0x00800U;   /* AttrIndx 3 (0x77 WB-RWA) */
    } else if (VcmAttr & (1U << 20)) {
        pt |= 0x01000U;   /* AttrIndx 4 (0xCF) */
    } else if (VcmAttr & (1U << 16)) {
        pt |= 0x02000U;   /* AttrIndx 5 (0xF4) */
    } else if (VcmAttr & (1U << 17)) {
        pt |= 0x04000U;   /* AttrIndx 6 (0xFF) */
    } else if (VcmAttr & (1U << 18)) {
        pt |= 0x08000U;   /* AttrIndx 7 (0xEF) */
    } else if (VcmAttr & (1U << 19)) {
        pt |= 0x00400U;   /* AttrIndx 0 (0xE4) */
    } else {
        /* Default safe fallback when caller leaves cache bits clear: NC/NC (AttrIndx 2) */
        pt |= 0x00100U;
    }

    /* Default AP fallback when caller leaves permission bits clear: EL0/EL1 RW (0x20) */
    if ((pt & 0xF0U) == 0U) {
        pt |= 0x20U;
    }
    return pt;
}

/* Exact bit-for-bit replica of SmmuGetCacheTypeFromAttribute + SmmuGetAPFromAttribute + SmmuSetPtAttribute + SmmuSetPtEntry */
NTSTATUS QcIommuEncodeL3Pte(UINT64 PhysAddr, UINT32 PtAttr, UINT64 *OutPte) {
    if (!OutPte) return STATUS_INVALID_PARAMETER;

    UINT32 cache_bits = PtAttr & 0x1FF00U;
    UINT32 attr_idx;
    switch (cache_bits) {
    case 0x00100U: attr_idx = 2U; break; /* 0x44 OUTER_NC_INNER_NC */
    case 0x00400U: attr_idx = 0U; break; /* 0xE4 OUTER_WB_RA_NT_INNER_NC */
    case 0x00800U: attr_idx = 3U; break; /* 0x77 OUTER_WB_RWA_INNER_WB_RWA */
    case 0x01000U: attr_idx = 4U; break; /* 0xCF OUTER_WB_nRWA_NT_INNER_WB_RWA_NT */
    case 0x02000U: attr_idx = 5U; break; /* 0xF4 OUTER_WB_RWA_NT_INNER_NC */
    case 0x04000U: attr_idx = 6U; break; /* 0xFF OUTER_WB_RWA_NT_INNER_WB_RWA_NT */
    case 0x08000U: attr_idx = 7U; break; /* 0xEF OUTER_WB_RA_NT_INNER_WB_RWA_NT */
    default:
        return STATUS_NOT_SUPPORTED;
    }

    UINT32 ap;
    switch (PtAttr & 0xF0U) {
    case 0x80U: ap = 0U; break; /* EL1 RW */
    case 0x20U: ap = 1U; break; /* EL0/EL1 RW */
    case 0x40U: ap = 2U; break; /* EL1 RO */
    case 0x10U: ap = 3U; break; /* EL0/EL1 RO */
    default:
        return STATUS_UNSUCCESSFUL;
    }

    UINT64 pxn = (PtAttr & 1U) ? 1ULL : 0ULL;
    UINT64 uxn = (PtAttr & 2U) ? 1ULL : 0ULL;
    UINT64 ns  = ((PtAttr & 4U) == 0U) ? 1ULL : 0ULL;
    UINT64 ng  = (((PtAttr >> 24) & 1U) == 0U) ? 1ULL : 0ULL;

    UINT64 pte = 3ULL /* Valid 4KB L3 page descriptor (bits 1:0 = 0b11) */
               | ((UINT64)(attr_idx & 7U) << 2)
               | (ns << 5)
               | ((UINT64)(ap & 3U) << 6)
               | (2ULL << 8)  /* SH = 0b10 (Outer Shareable, exact qciommu8480 parity 0x200) */
               | (1ULL << 10) /* AF = 1 (0x400) */
               | (ng << 11)
               | (PhysAddr & 0x0000FFFFFFFFF000ULL)
               | (pxn << 53)
               | (uxn << 54);

    *OutPte = pte;
    return STATUS_SUCCESS;
}

static UINT32 msb64(UINT64 v) {
    UINT32 pos = 0U;
    while (v >>= 1) pos++;
    return pos;
}

static UINT32 lsb64(UINT64 v) {
    if (v == 0ULL) return 0U;
    UINT32 pos = 0U;
    while ((v & 1ULL) == 0ULL) { v >>= 1; pos++; }
    return pos;
}

/* Exact match to SmmuGetTxSZValue (0x1400110a8) + SmmuFindTTBRRangeId (0x140010268) */
UINT8 QcIommuComputeInputSize(UINT64 StartAddr, UINT64 Len, SMMU_PAGETABLE_RANGE Range) {
    if (Len == 0ULL) return 32U;

    if (Range == SMMU_PT_HIGH_RANGE) {
        UINT32 top_bit = msb64(StartAddr);
        UINT32 low_bit = lsb64(StartAddr);
        if (top_bit >= 31U) {
            UINT32 txsz = (low_bit <= 48U) ? (64U - low_bit) : 16U;
            if (txsz < 16U) txsz = 16U;
            if (txsz > 39U) txsz = 39U;
            UINT32 in_sz = 64U - txsz;
            if (in_sz < 25U) in_sz = 25U;
            if (in_sz > 48U) in_sz = 48U;
            return (UINT8)in_sz;
        }
        return 39U;
    }

    /* Low range (TTBR0): cover [0 .. StartAddr + Len - 1], clamped to [25..48] bits */
    UINT64 end_addr = (StartAddr + Len > StartAddr) ? (StartAddr + Len - 1ULL) : 0x0000FFFFFFFFFFFFULL;
    UINT32 bits = (end_addr == 0ULL) ? 25U : (msb64(end_addr) + 1U);
    if (bits < 25U) bits = 25U;
    if (bits > 48U) bits = 48U;
    return (UINT8)bits;
}

static QCIOMMU_PT_PAGE *pt_alloc_page(BOOLEAN io_coherent) {
    QCIOMMU_PT_PAGE *node = (QCIOMMU_PT_PAGE *)QcIommuAllocZero(sizeof(QCIOMMU_PT_PAGE));
    if (!node) return NULL;

    UINT64 pa = 0ULL;
    UINT64 *va = (UINT64 *)QcIommuAllocPhysPage(&pa);
    if (!va) {
        QcIommuFree(node);
        return NULL;
    }
    node->Va = va;
    node->Pa = pa;
    if (!io_coherent) {
        QcIommuCleanCacheLine(va, 4096U);
    }
    return node;
}

static void pt_free_page_recursive(QCIOMMU_PT_PAGE *node, UINT32 level) {
    if (!node) return;
    if (level < 3U) {
        for (UINT32 i = 0; i < 512U; i++) {
            if (node->Children[i]) {
                pt_free_page_recursive(node->Children[i], level + 1U);
                node->Children[i] = NULL;
            }
        }
    }
    if (node->Va) {
        QcIommuFreePhysPage(node->Va);
        node->Va = NULL;
    }
    QcIommuFree(node);
}

static __inline UINT32 pt_level_index(UINT64 va, UINT32 level) {
    /* level 0: [47:39], level 1: [38:30], level 2: [29:21], level 3: [20:12] */
    UINT32 shift = 12U + (3U - level) * 9U;
    return (UINT32)((va >> shift) & 0x1FFULL);
}

static __inline UINT64 pt_mask_va(const QCIOMMU_PAGETABLE *Pt, UINT64 Va) {
    if (Pt->InputSize >= 48U) return Va & 0x0000FFFFFFFFFFFFULL;
    return Va & ((1ULL << Pt->InputSize) - 1ULL);
}

/* Walk (and optionally allocate intermediate tables) down to L3 node for Va */
static QCIOMMU_PT_PAGE *pt_walk_to_l3_locked(QCIOMMU_PAGETABLE *Pt, UINT64 Va, BOOLEAN Create) {
    QCIOMMU_PT_PAGE *cur = Pt->RootPage;
    if (!cur) return NULL;
    UINT64 mva = pt_mask_va(Pt, Va);

    for (UINT32 lvl = Pt->TopLevel; lvl < 3U; lvl++) {
        UINT32 idx = pt_level_index(mva, lvl);
        QCIOMMU_PT_PAGE *child = cur->Children[idx];
        if (!child) {
            if (!Create) return NULL;
            child = pt_alloc_page(Pt->IoCoherentPtw);
            if (!child) return NULL;
            cur->Children[idx] = child;
            /* Ensure zero-fill of newly allocated L2/L3 table is visible in Inner Shareable
             * domain before publishing the valid table descriptor to a coherent SMMU PTW. */
            if (Pt->IoCoherentPtw) {
                pt_dsb_ishst();
            }
            /* ARMv8L table descriptor: bits[1:0]=0b11, bits[47:12]=NextLevelTablePA */
            UINT64 desc = (child->Pa & 0x0000FFFFFFFFF000ULL) | 3ULL;
            cur->Va[idx] = desc;
            cur->RefCount++;
            if (!Pt->IoCoherentPtw) {
                QcIommuCleanCacheLine(&cur->Va[idx], sizeof(UINT64));
            } else {
                pt_dsb_ishst();
            }
        }
        cur = child;
    }
    return cur;
}

/* ==================== Public PageTable API ==================== */

NTSTATUS QcIommuPtAlloc(QCIOMMU_DEVICE_CTX *Ctx, UINT64 StartAddr, UINT64 Len,
                        SMMU_PAGETABLE_RANGE Range, BOOLEAN CachePts, QCIOMMU_PAGETABLE **OutPt)
{
    if (!Ctx || !OutPt) return STATUS_INVALID_PARAMETER;
    QCIOMMU_PAGETABLE *pt = (QCIOMMU_PAGETABLE *)QcIommuAllocZero(sizeof(QCIOMMU_PAGETABLE));
    if (!pt) return STATUS_INSUFFICIENT_RESOURCES;

    if (Range == SMMU_PT_AUTO_DETECT_RANGE) {
        Range = SMMU_PT_LOW_RANGE;
    }

    UINT8 in_sz = QcIommuComputeInputSize(StartAddr, Len, Range);
    UINT32 txsz = 64U - (UINT32)in_sz;

    /* Exact thresholds observed in SMMUGetNumOfLevelPTRequired (0x140010f88) & TopLevel (0x140011018) */
    UINT8 num_lvls, top_lvl;
    if (txsz <= 24U) {
        num_lvls = 4U; top_lvl = 0U; /* 40..48b */
    } else if (txsz <= 33U) {
        num_lvls = 3U; top_lvl = 1U; /* 31..39b */
    } else {
        num_lvls = 2U; top_lvl = 2U; /* 25..30b */
    }

    pt->Magic         = 0x50543730U; /* 'PT70' */
    pt->StartAddr     = StartAddr;
    pt->Length        = Len;
    pt->PtRange       = Range;
    pt->InputSize     = in_sz;
    pt->TopLevel      = top_lvl;
    pt->NumLevels     = num_lvls;
    pt->CachePts      = CachePts;
    pt->IoCoherentPtw = Ctx->IoCoherentPtw;
    pt->ParentCtx     = Ctx;
    QcIommuSpinLockInit(&pt->Lock);

    pt->RootPage = pt_alloc_page(pt->IoCoherentPtw);
    if (!pt->RootPage) {
        QcIommuFree(pt);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    QcIommuAtomicInc(&Ctx->ActivePtCount);
    *OutPt = pt;
    return STATUS_SUCCESS;
}

void QcIommuPtFree(QCIOMMU_PAGETABLE *Pt) {
    if (!Pt) return;
    QCIOMMU_DEVICE_CTX *ctx = Pt->ParentCtx;
    if (Pt->RootPage) {
        pt_free_page_recursive(Pt->RootPage, Pt->TopLevel);
        Pt->RootPage = NULL;
    }
    Pt->Magic = 0U;
    QcIommuFree(Pt);
    if (ctx) QcIommuAtomicDec(&ctx->ActivePtCount);
}

NTSTATUS QcIommuPtReserveRange(QCIOMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size) {
    if (!Pt || !Pt->RootPage || Size == 0ULL || Size > 0x0001000000000000ULL) {
        return STATUS_INVALID_PARAMETER;
    }
    UINT64 cur_va  = Va & ~0xFFFULL;
    UINT64 aligned = (Size + 0xFFFULL) & ~0xFFFULL;
    if (aligned == 0ULL || aligned < Size || (cur_va + aligned) < cur_va) {
        return STATUS_INVALID_PARAMETER;
    }
    UINT64 end_va = cur_va + aligned;

    KIRQL irql = QcIommuSpinLockAcquire(&Pt->Lock);
    /* Pre-allocate L2/L3 tables on 2MB boundaries covering [cur_va, end_va) */
    while (cur_va < end_va) {
        if (!pt_walk_to_l3_locked(Pt, cur_va, 1)) {
            QcIommuSpinLockRelease(&Pt->Lock, irql);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        UINT64 next_2m = (cur_va & ~0x1FFFFFULL) + 0x200000ULL;
        cur_va = (next_2m > cur_va && next_2m < end_va) ? next_2m : end_va;
    }
    QcIommuSpinLockRelease(&Pt->Lock, irql);
    return STATUS_SUCCESS;
}

void QcIommuPtUnreserveRange(QCIOMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size) {
    /* L3 tables are retained cleanly until PtFree (zero race with concurrent TLB walks). */
    (void)Pt; (void)Va; (void)Size;
}

void QcIommuPtFlushBoundDomains(QCIOMMU_PAGETABLE *Pt, UINT64 BaseVa, UINT64 PageCount, BOOLEAN LastLevel) {
    if (!Pt) return;

    QCIOMMU_DOMAIN *doms[QCIOMMU_MAX_BOUND_CBS];
    UINT32 count = 0U;

    KIRQL irql = QcIommuSpinLockAcquire(&Pt->Lock);
    count = Pt->BoundCount;
    if (count > QCIOMMU_MAX_BOUND_CBS) count = QCIOMMU_MAX_BOUND_CBS;
    for (UINT32 i = 0; i < count; i++) {
        doms[i] = Pt->BoundDomains[i];
    }
    QcIommuSpinLockRelease(&Pt->Lock, irql);

    if (count == 0U) return;

    if (PageCount > 0ULL && PageCount <= (UINT64)QCIOMMU_TLB_VA_FLUSH_MAX) {
        UINT64 bva = BaseVa & ~0xFFFULL;
        for (UINT32 d = 0; d < count; d++) {
            QcIommuHwFlushDomainVaRange(doms[d], LastLevel, bva, (UINT32)PageCount);
        }
    } else {
        for (UINT32 d = 0; d < count; d++) {
            QcIommuHwFlushDomain(doms[d]);
        }
    }
}

static void pt_flush_bound_va_list(QCIOMMU_PAGETABLE *Pt, BOOLEAN LastLevel, UINT32 Count, const UINT64 *VaList) {
    if (!Pt || !VaList || Count == 0U) return;

    QCIOMMU_DOMAIN *doms[QCIOMMU_MAX_BOUND_CBS];
    UINT32 count = 0U;

    KIRQL irql = QcIommuSpinLockAcquire(&Pt->Lock);
    count = Pt->BoundCount;
    if (count > QCIOMMU_MAX_BOUND_CBS) count = QCIOMMU_MAX_BOUND_CBS;
    for (UINT32 i = 0; i < count; i++) {
        doms[i] = Pt->BoundDomains[i];
    }
    QcIommuSpinLockRelease(&Pt->Lock, irql);

    if (count == 0U) return;

    for (UINT32 d = 0; d < count; d++) {
        QcIommuHwFlushDomainVaList(doms[d], LastLevel, Count, VaList);
    }
}

static __inline BOOLEAN pt_is_contig_run_pfns(const UINT64 *Pfns) {
    UINT64 p0 = Pfns[0];
    if ((p0 & 15ULL) != 0ULL) return 0;
    for (UINT32 m = 1U; m < 16U; m++) {
        if (Pfns[m] != p0 + (UINT64)m) return 0;
    }
    return 1;
}

static __inline BOOLEAN pt_group_has_contig_locked(const QCIOMMU_PT_PAGE *L3, UINT32 GrpIdx) {
    for (UINT32 m = 0U; m < 16U; m++) {
        if ((L3->Va[GrpIdx + m] & QCIOMMU_PTE_CONTIG_BIT) != 0ULL) return 1;
    }
    return 0;
}

static void pt_clear_group_contig_locked(const QCIOMMU_PAGETABLE *Pt, QCIOMMU_PT_PAGE *L3, UINT32 GrpIdx) {
    for (UINT32 m = 0U; m < 16U; m++) {
        L3->Va[GrpIdx + m] &= ~QCIOMMU_PTE_CONTIG_BIT;
    }
    if (!Pt->IoCoherentPtw) {
        QcIommuCleanCacheLine(&L3->Va[GrpIdx], 16U * sizeof(UINT64));
    }
}

/*
 * ARMv8 Break-Before-Make (BBM) Range Breaker:
 *   - Scans [BaseVa, BaseVa + NumPages*4K) across existing L3 tables in 512-entry chunks.
 *   - If NO valid PTE exists in the entire range, returns 0 with ZERO writes (allows callers
 *     to skip redundant TLB flushes on Invalid -> Valid maps!).
 *   - If ANY valid PTE exists:
 *       1. On any 16-entry (64 KiB) Contiguous group partially overlapping [idx, idx + chunk),
 *          clears QCIOMMU_PTE_CONTIG_BIT on ALL surviving siblings and expands the flush bounds
 *          to cover the full 64 KiB group!
 *       2. Zeroes all valid PTEs in [idx, idx + chunk) and decrements RefCount.
 *       3. Issues cache clean (if !IoCoherentPtw) / dsb ishst and returns 1 with exact
 *          [OutFlushStart, OutFlushEnd) bounds for caller TLB invalidation!
 */
static BOOLEAN pt_break_range_locked(QCIOMMU_PAGETABLE *Pt, UINT64 BaseVa, UINT64 NumPages,
                                     UINT64 *OutFlushStart, UINT64 *OutFlushEnd)
{
    BOOLEAN had_valid  = 0;
    UINT64 flush_start = ~0ULL;
    UINT64 flush_end   = 0ULL;
    UINT64 i           = 0ULL;

    while (i < NumPages) {
        UINT64 page_va = BaseVa + (i << 12);
        UINT32 idx     = pt_level_index(pt_mask_va(Pt, page_va), 3U);
        UINT64 rem     = NumPages - i;
        UINT32 chunk   = (rem < (UINT64)(512U - idx)) ? (UINT32)rem : (512U - idx);

        QCIOMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 0);
        if (!l3) {
            i += (UINT64)chunk;
            continue;
        }

        BOOLEAN chunk_valid = 0;
        for (UINT32 k = 0U; k < chunk; k++) {
            if ((l3->Va[idx + k] & 1ULL) != 0ULL) {
                chunk_valid = 1;
                break;
            }
        }
        if (!chunk_valid) {
            i += (UINT64)chunk;
            continue;
        }

        had_valid = 1;
        UINT64 l3_base_va = page_va & ~0x1FFFFFULL;
        UINT64 c_start    = page_va;
        UINT64 c_end      = page_va + ((UINT64)chunk << 12);

        /* Check head & tail 16-entry (64 KiB) groups for partial CONTIG_BIT overlap */
        UINT32 grp_first = idx & ~15U;
        UINT32 grp_last  = (idx + chunk - 1U) & ~15U;
        if ((grp_first < idx || (grp_first + 16U) > (idx + chunk)) &&
            pt_group_has_contig_locked(l3, grp_first)) {
            pt_clear_group_contig_locked(Pt, l3, grp_first);
            UINT64 gs = l3_base_va + ((UINT64)grp_first << 12);
            UINT64 ge = gs + 0x10000ULL;
            if (gs < c_start) c_start = gs;
            if (ge > c_end)   c_end   = ge;
        }
        if (grp_last != grp_first &&
            (grp_last < idx || (grp_last + 16U) > (idx + chunk)) &&
            pt_group_has_contig_locked(l3, grp_last)) {
            pt_clear_group_contig_locked(Pt, l3, grp_last);
            UINT64 gs = l3_base_va + ((UINT64)grp_last << 12);
            UINT64 ge = gs + 0x10000ULL;
            if (gs < c_start) c_start = gs;
            if (ge > c_end)   c_end   = ge;
        }

        for (UINT32 k = 0U; k < chunk; k++) {
            UINT32 e = idx + k;
            if ((l3->Va[e] & 1ULL) != 0ULL) {
                if (l3->RefCount > 0U) l3->RefCount--;
                l3->Va[e] = 0ULL;
            }
        }
        if (!Pt->IoCoherentPtw) {
            QcIommuCleanCacheLine(&l3->Va[idx], (SIZE_T)chunk * sizeof(UINT64));
        }

        if (c_start < flush_start) flush_start = c_start;
        if (c_end   > flush_end)   flush_end   = c_end;
        i += (UINT64)chunk;
    }

    if (had_valid && Pt->IoCoherentPtw) {
        pt_dsb_ishst();
    }
    if (OutFlushStart) *OutFlushStart = flush_start;
    if (OutFlushEnd)   *OutFlushEnd   = flush_end;
    return had_valid;
}

NTSTATUS QcIommuPtMapPages(QCIOMMU_PAGETABLE *Pt, UINT64 Va, const UINT64 *Pfns, UINT64 NumPages, UINT32 PtAttr) {
    if (!Pt || !Pfns || NumPages == 0ULL || NumPages > (1ULL << 37)) return STATUS_INVALID_PARAMETER;

    /* Hoist L3 PTE attribute template ONCE outside loop */
    UINT64 pte_tpl = 0ULL;
    NTSTATUS st = QcIommuEncodeL3Pte(0ULL, PtAttr, &pte_tpl);
    if (st < 0) return st;

    UINT64 base_va = Va & ~0xFFFULL;
    UINT64 span    = NumPages << 12;
    if ((base_va + span) < base_va) return STATUS_INVALID_PARAMETER;

    KIRQL irql = QcIommuSpinLockAcquire(&Pt->Lock);

    /* Strict ARMv8 BBM: if overwriting any existing valid PTEs, break & flush them BEFORE writing new PTEs.
     * On Invalid (0) -> Valid maps (fast path), had_valid == 0 -> ZERO TLB flush! */
    UINT64 brk_start = 0ULL, brk_end = 0ULL;
    if (pt_break_range_locked(Pt, base_va, NumPages, &brk_start, &brk_end)) {
        QcIommuSpinLockRelease(&Pt->Lock, irql);
        QcIommuPtFlushBoundDomains(Pt, brk_start, (brk_end - brk_start) >> 12, 1);
        irql = QcIommuSpinLockAcquire(&Pt->Lock);
    }

    /* 512-entry inner L3 loop with ARMv8 64 KiB Contiguous (bit 52) detection */
    UINT64 i = 0ULL;
    while (i < NumPages) {
        UINT64 page_va = base_va + (i << 12);
        UINT32 idx     = pt_level_index(pt_mask_va(Pt, page_va), 3U);
        UINT64 rem     = NumPages - i;
        UINT32 chunk   = (rem < (UINT64)(512U - idx)) ? (UINT32)rem : (512U - idx);

        QCIOMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 1);
        if (!l3) {
            if (Pt->IoCoherentPtw) pt_dsb_ishst();
            QcIommuSpinLockRelease(&Pt->Lock, irql);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        UINT32 k = 0U;
        while (k < chunk) {
            UINT32 e = idx + k;
            if ((e & 15U) == 0U && (chunk - k) >= 16U && pt_is_contig_run_pfns(&Pfns[i + (UINT64)k])) {
                UINT64 c_tpl = pte_tpl | QCIOMMU_PTE_CONTIG_BIT;
                UINT64 pa0   = Pfns[i + (UINT64)k] << 12;
                for (UINT32 m = 0U; m < 16U; m++) {
                    if ((l3->Va[e + m] & 1ULL) == 0ULL) l3->RefCount++;
                    l3->Va[e + m] = c_tpl | ((pa0 + ((UINT64)m << 12)) & 0x0000FFFFFFFFF000ULL);
                }
                k += 16U;
            } else {
                UINT64 pa = Pfns[i + (UINT64)k] << 12;
                if ((l3->Va[e] & 1ULL) == 0ULL) l3->RefCount++;
                l3->Va[e] = pte_tpl | (pa & 0x0000FFFFFFFFF000ULL);
                k++;
            }
        }
        if (!Pt->IoCoherentPtw) {
            QcIommuCleanCacheLine(&l3->Va[idx], (SIZE_T)chunk * sizeof(UINT64));
        }
        i += (UINT64)chunk;
    }
    if (Pt->IoCoherentPtw) {
        pt_dsb_ishst();
    }

    QcIommuSpinLockRelease(&Pt->Lock, irql);
    return STATUS_SUCCESS;
}

NTSTATUS QcIommuPtMapContiguous(QCIOMMU_PAGETABLE *Pt, UINT64 Va, UINT64 PhysAddr, UINT64 Size, UINT32 PtAttr) {
    if (!Pt || Size == 0ULL || Size > 0x0001000000000000ULL ||
        (Size & 0xFFFULL) != 0ULL || (PhysAddr & 0xFFFULL) != 0ULL) {
        return STATUS_INVALID_PARAMETER;
    }

    UINT64 pte_tpl = 0ULL;
    NTSTATUS st = QcIommuEncodeL3Pte(0ULL, PtAttr, &pte_tpl);
    if (st < 0) return st;

    UINT64 base_va = Va & ~0xFFFULL;
    if ((base_va + Size) < base_va || (PhysAddr + Size) < PhysAddr) {
        return STATUS_INVALID_PARAMETER;
    }
    UINT64 num_pages = Size >> 12;
    KIRQL irql = QcIommuSpinLockAcquire(&Pt->Lock);

    UINT64 brk_start = 0ULL, brk_end = 0ULL;
    if (pt_break_range_locked(Pt, base_va, num_pages, &brk_start, &brk_end)) {
        QcIommuSpinLockRelease(&Pt->Lock, irql);
        QcIommuPtFlushBoundDomains(Pt, brk_start, (brk_end - brk_start) >> 12, 1);
        irql = QcIommuSpinLockAcquire(&Pt->Lock);
    }

    UINT64 i = 0ULL;
    while (i < num_pages) {
        UINT64 page_va = base_va + (i << 12);
        UINT32 idx     = pt_level_index(pt_mask_va(Pt, page_va), 3U);
        UINT64 rem     = num_pages - i;
        UINT32 chunk   = (rem < (UINT64)(512U - idx)) ? (UINT32)rem : (512U - idx);

        QCIOMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 1);
        if (!l3) {
            if (Pt->IoCoherentPtw) pt_dsb_ishst();
            QcIommuSpinLockRelease(&Pt->Lock, irql);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        UINT32 k = 0U;
        while (k < chunk) {
            UINT32 e  = idx + k;
            UINT64 pa = PhysAddr + ((i + (UINT64)k) << 12);
            if ((e & 15U) == 0U && (chunk - k) >= 16U && (pa & 0xFFFFULL) == 0ULL) {
                UINT64 c_tpl = pte_tpl | QCIOMMU_PTE_CONTIG_BIT;
                for (UINT32 m = 0U; m < 16U; m++) {
                    if ((l3->Va[e + m] & 1ULL) == 0ULL) l3->RefCount++;
                    l3->Va[e + m] = c_tpl | ((pa + ((UINT64)m << 12)) & 0x0000FFFFFFFFF000ULL);
                }
                k += 16U;
            } else {
                if ((l3->Va[e] & 1ULL) == 0ULL) l3->RefCount++;
                l3->Va[e] = pte_tpl | (pa & 0x0000FFFFFFFFF000ULL);
                k++;
            }
        }
        if (!Pt->IoCoherentPtw) {
            QcIommuCleanCacheLine(&l3->Va[idx], (SIZE_T)chunk * sizeof(UINT64));
        }
        i += (UINT64)chunk;
    }
    if (Pt->IoCoherentPtw) {
        pt_dsb_ishst();
    }

    QcIommuSpinLockRelease(&Pt->Lock, irql);
    return STATUS_SUCCESS;
}

/* Batched Ghost-Page fill helper for ApiVcmBackFill: ONE spinlock, ONE dsb ishst, ZERO CONTIG_BIT! */
NTSTATUS QcIommuPtMapFillPfn(QCIOMMU_PAGETABLE *Pt, UINT64 Va, UINT64 SinglePfn, UINT64 NumPages, UINT32 PtAttr) {
    if (!Pt || NumPages == 0ULL || NumPages > (1ULL << 37)) return STATUS_INVALID_PARAMETER;

    UINT64 fill_pte = 0ULL;
    NTSTATUS st = QcIommuEncodeL3Pte(SinglePfn << 12, PtAttr, &fill_pte);
    if (st < 0) return st;

    UINT64 base_va = Va & ~0xFFFULL;
    UINT64 span    = NumPages << 12;
    if ((base_va + span) < base_va) return STATUS_INVALID_PARAMETER;

    KIRQL irql = QcIommuSpinLockAcquire(&Pt->Lock);

    UINT64 brk_start = 0ULL, brk_end = 0ULL;
    if (pt_break_range_locked(Pt, base_va, NumPages, &brk_start, &brk_end)) {
        QcIommuSpinLockRelease(&Pt->Lock, irql);
        QcIommuPtFlushBoundDomains(Pt, brk_start, (brk_end - brk_start) >> 12, 1);
        irql = QcIommuSpinLockAcquire(&Pt->Lock);
    }

    UINT64 i = 0ULL;
    while (i < NumPages) {
        UINT64 page_va = base_va + (i << 12);
        UINT32 idx     = pt_level_index(pt_mask_va(Pt, page_va), 3U);
        UINT64 rem     = NumPages - i;
        UINT32 chunk   = (rem < (UINT64)(512U - idx)) ? (UINT32)rem : (512U - idx);

        QCIOMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 1);
        if (!l3) {
            if (i > 0ULL) {
                (void)pt_break_range_locked(Pt, base_va, i, NULL, NULL);
            } else if (Pt->IoCoherentPtw) {
                pt_dsb_ishst();
            }
            QcIommuSpinLockRelease(&Pt->Lock, irql);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        for (UINT32 k = 0U; k < chunk; k++) {
            UINT32 e = idx + k;
            if ((l3->Va[e] & 1ULL) == 0ULL) l3->RefCount++;
            l3->Va[e] = fill_pte; /* NEVER set QCIOMMU_PTE_CONTIG_BIT on repeated ghost PFN! */
        }
        if (!Pt->IoCoherentPtw) {
            QcIommuCleanCacheLine(&l3->Va[idx], (SIZE_T)chunk * sizeof(UINT64));
        }
        i += (UINT64)chunk;
    }
    if (Pt->IoCoherentPtw) {
        pt_dsb_ishst();
    }

    QcIommuSpinLockRelease(&Pt->Lock, irql);
    return STATUS_SUCCESS;
}

NTSTATUS QcIommuPtUnmapRange(QCIOMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size) {
    if (!Pt || Size == 0ULL || Size > 0x0001000000000000ULL) return STATUS_INVALID_PARAMETER;

    UINT64 base_va = Va & ~0xFFFULL;
    UINT64 aligned = (Size + 0xFFFULL) & ~0xFFFULL;
    if (aligned == 0ULL || aligned < Size || (base_va + aligned) < base_va) {
        return STATUS_INVALID_PARAMETER;
    }
    UINT64 num_pages = aligned >> 12;

    UINT64 brk_start = 0ULL, brk_end = 0ULL;
    KIRQL irql = QcIommuSpinLockAcquire(&Pt->Lock);
    BOOLEAN had_valid = pt_break_range_locked(Pt, base_va, num_pages, &brk_start, &brk_end);
    QcIommuSpinLockRelease(&Pt->Lock, irql);

    if (had_valid && brk_end > brk_start) {
        QcIommuPtFlushBoundDomains(Pt, brk_start, (brk_end - brk_start) >> 12, 1);
    }
    return STATUS_SUCCESS;
}

NTSTATUS QcIommuPtSetAttrRange(QCIOMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size, UINT32 PtAttr) {
    if (!Pt || Size == 0ULL || Size > 0x0001000000000000ULL) return STATUS_INVALID_PARAMETER;
    UINT64 pte_tpl = 0ULL;
    NTSTATUS st = QcIommuEncodeL3Pte(0ULL, PtAttr, &pte_tpl);
    if (st < 0) return st;

    UINT64 base_va = Va & ~0xFFFULL;
    UINT64 aligned = (Size + 0xFFFULL) & ~0xFFFULL;
    if (aligned == 0ULL || aligned < Size || (base_va + aligned) < base_va) {
        return STATUS_INVALID_PARAMETER;
    }
    UINT64 num_pages = aligned >> 12;
    BOOLEAN had_valid  = 0;
    UINT64 flush_start = ~0ULL;
    UINT64 flush_end   = 0ULL;

    KIRQL irql = QcIommuSpinLockAcquire(&Pt->Lock);
    UINT64 i = 0ULL;
    while (i < num_pages) {
        UINT64 page_va = base_va + (i << 12);
        UINT32 idx     = pt_level_index(pt_mask_va(Pt, page_va), 3U);
        UINT64 rem     = num_pages - i;
        UINT32 chunk   = (rem < (UINT64)(512U - idx)) ? (UINT32)rem : (512U - idx);

        QCIOMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 0);
        if (!l3) {
            i += (UINT64)chunk;
            continue;
        }

        BOOLEAN chunk_valid = 0;
        for (UINT32 k = 0U; k < chunk; k++) {
            if ((l3->Va[idx + k] & 1ULL) != 0ULL) {
                chunk_valid = 1;
                break;
            }
        }
        if (!chunk_valid) {
            i += (UINT64)chunk;
            continue;
        }

        had_valid = 1;
        UINT64 l3_base_va = page_va & ~0x1FFFFFULL;
        UINT64 c_start    = page_va;
        UINT64 c_end      = page_va + ((UINT64)chunk << 12);

        /* Clear CONTIG_BIT on any partially-overlapped 64 KiB group so sibling attributes stay uniform */
        UINT32 grp_first = idx & ~15U;
        UINT32 grp_last  = (idx + chunk - 1U) & ~15U;
        if ((grp_first < idx || (grp_first + 16U) > (idx + chunk)) &&
            pt_group_has_contig_locked(l3, grp_first)) {
            pt_clear_group_contig_locked(Pt, l3, grp_first);
            UINT64 gs = l3_base_va + ((UINT64)grp_first << 12);
            UINT64 ge = gs + 0x10000ULL;
            if (gs < c_start) c_start = gs;
            if (ge > c_end)   c_end   = ge;
        }
        if (grp_last != grp_first &&
            (grp_last < idx || (grp_last + 16U) > (idx + chunk)) &&
            pt_group_has_contig_locked(l3, grp_last)) {
            pt_clear_group_contig_locked(Pt, l3, grp_last);
            UINT64 gs = l3_base_va + ((UINT64)grp_last << 12);
            UINT64 ge = gs + 0x10000ULL;
            if (gs < c_start) c_start = gs;
            if (ge > c_end)   c_end   = ge;
        }

        for (UINT32 k = 0U; k < chunk; k++) {
            UINT32 e   = idx + k;
            UINT64 old = l3->Va[e];
            if ((old & 1ULL) == 0ULL) continue;
            UINT64 pa     = old & 0x0000FFFFFFFFF000ULL;
            UINT64 contig = old & QCIOMMU_PTE_CONTIG_BIT; /* Preserved only on fully-covered 64K groups */
            l3->Va[e]     = pte_tpl | contig | pa;
        }
        if (!Pt->IoCoherentPtw) {
            QcIommuCleanCacheLine(&l3->Va[idx], (SIZE_T)chunk * sizeof(UINT64));
        }

        if (c_start < flush_start) flush_start = c_start;
        if (c_end   > flush_end)   flush_end   = c_end;
        i += (UINT64)chunk;
    }
    if (had_valid && Pt->IoCoherentPtw) {
        pt_dsb_ishst();
    }
    QcIommuSpinLockRelease(&Pt->Lock, irql);

    if (had_valid && flush_end > flush_start) {
        QcIommuPtFlushBoundDomains(Pt, flush_start, (flush_end - flush_start) >> 12, 1);
    }
    return STATUS_SUCCESS;
}

/* Exact parity with SmmuPartialMapUnmap (0x14002b528, ev_c675528f...): PhysAddr is a PFN (<< 12)! */
NTSTATUS QcIommuPtPartialMapUnmap(QCIOMMU_PAGETABLE *Pt, UINT64 BaseVa, UINT64 ResSize,
                                  PSMMU_PARTIAL_MAP_PAGE_LIST List, UINT32 PtAttr)
{
    if (!Pt || !List || !List->pPageMap || ResSize == 0ULL) return STATUS_INVALID_PARAMETER;

    UINT64 pte_tpl = 0ULL;
    NTSTATUS st = QcIommuEncodeL3Pte(0ULL, PtAttr, &pte_tpl);
    if (st < 0) return st;

    UINT64 base_va   = BaseVa & ~0xFFFULL;
    UINT64 max_pages = ResSize >> 12;
    if (max_pages == 0ULL || (base_va + ResSize) < base_va) {
        return STATUS_INVALID_PARAMETER;
    }

    /* Fail-closed: validate ALL PageOffset bounds BEFORE mutating any PTEs! */
    for (UINT64 i = 0; i < List->NumberOfEntries; i++) {
        if ((UINT64)List->pPageMap[i].PageOffset >= max_pages) {
            return STATUS_INVALID_PARAMETER;
        }
    }
    if (List->NumberOfEntries == 0ULL) {
        return STATUS_SUCCESS;
    }

    UINT64  flush_vas[64];
    UINT32  flush_va_cnt      = 0U;
    BOOLEAN flush_va_overflow = 0;
    BOOLEAN had_valid         = 0;
    BOOLEAN need_bbm_break    = 0;
    UINT64  min_va            = ~0ULL;
    UINT64  max_va            = 0ULL;

    KIRQL irql = QcIommuSpinLockAcquire(&Pt->Lock);

    /* Phase 1: check if any entry overwrites a valid PTE or touches a 64 KiB CONTIG_BIT group */
    for (UINT64 i = 0; i < List->NumberOfEntries; i++) {
        const SMMU_PARTIAL_MAP_PAGE *ent = &List->pPageMap[i];
        UINT64 page_va = base_va + ((UINT64)ent->PageOffset << 12);
        QCIOMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 0);
        if (!l3) continue;
        UINT32 idx = pt_level_index(pt_mask_va(Pt, page_va), 3U);
        UINT64 old = l3->Va[idx];
        if ((old & 1ULL) == 0ULL) continue;

        had_valid = 1;
        if ((ent->MapUnmapAttrib.Raw & 1U) != 0U || (old & QCIOMMU_PTE_CONTIG_BIT) != 0ULL) {
            need_bbm_break = 1;
        }
    }

    /* If any Map entry overwrites a valid PTE or touches a CONTIG_BIT group, perform strict ARMv8 BBM:
     * break all affected valid entries & clear CONTIG_BIT on full 16-entry groups, flush TLB, then map! */
    if (need_bbm_break) {
        for (UINT64 i = 0; i < List->NumberOfEntries; i++) {
            const SMMU_PARTIAL_MAP_PAGE *ent = &List->pPageMap[i];
            UINT64 page_va = base_va + ((UINT64)ent->PageOffset << 12);
            QCIOMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 0);
            if (!l3) continue;
            UINT32 idx = pt_level_index(pt_mask_va(Pt, page_va), 3U);
            UINT64 old = l3->Va[idx];
            if ((old & 1ULL) == 0ULL) continue;

            if ((old & QCIOMMU_PTE_CONTIG_BIT) != 0ULL) {
                UINT32 grp = idx & ~15U;
                pt_clear_group_contig_locked(Pt, l3, grp);
                UINT64 grp_va = page_va & ~0xFFFFULL;
                if (grp_va < min_va) min_va = grp_va;
                if ((grp_va + 0xF000ULL) > max_va) max_va = grp_va + 0xF000ULL;
                flush_va_overflow = 1;
            } else {
                if (page_va < min_va) min_va = page_va;
                if (page_va > max_va) max_va = page_va;
                if (flush_va_cnt < 64U) flush_vas[flush_va_cnt++] = page_va;
                else flush_va_overflow = 1;
            }

            if (l3->RefCount > 0U) l3->RefCount--;
            l3->Va[idx] = 0ULL;
            if (!Pt->IoCoherentPtw) {
                QcIommuCleanCacheLine(&l3->Va[idx], sizeof(UINT64));
            }
        }
        if (Pt->IoCoherentPtw) pt_dsb_ishst();
        QcIommuSpinLockRelease(&Pt->Lock, irql);

        if (max_va >= min_va) {
            UINT64 span_pages = ((max_va - min_va) >> 12) + 1ULL;
            if (span_pages <= (UINT64)QCIOMMU_TLB_VA_FLUSH_MAX) {
                QcIommuPtFlushBoundDomains(Pt, min_va, span_pages, 1);
            } else if (!flush_va_overflow && flush_va_cnt > 0U) {
                pt_flush_bound_va_list(Pt, 1, flush_va_cnt, flush_vas);
            } else {
                QcIommuPtFlushBoundDomains(Pt, min_va, 0ULL, 0);
            }
        }

        /* Re-acquire lock and apply Map=1 entries (all unmaps were already cleared & flushed!) */
        irql = QcIommuSpinLockAcquire(&Pt->Lock);
        for (UINT64 i = 0; i < List->NumberOfEntries; i++) {
            const SMMU_PARTIAL_MAP_PAGE *ent = &List->pPageMap[i];
            if ((ent->MapUnmapAttrib.Raw & 1U) == 0U) continue;
            UINT64 page_va = base_va + ((UINT64)ent->PageOffset << 12);
            QCIOMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 1);
            if (!l3) {
                if (Pt->IoCoherentPtw) pt_dsb_ishst();
                QcIommuSpinLockRelease(&Pt->Lock, irql);
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            UINT32 idx = pt_level_index(pt_mask_va(Pt, page_va), 3U);
            UINT64 pa  = ent->PhysAddr << 12;
            if ((l3->Va[idx] & 1ULL) == 0ULL) l3->RefCount++;
            l3->Va[idx] = pte_tpl | (pa & 0x0000FFFFFFFFF000ULL);
            if (!Pt->IoCoherentPtw) {
                QcIommuCleanCacheLine(&l3->Va[idx], sizeof(UINT64));
            }
        }
        if (Pt->IoCoherentPtw) pt_dsb_ishst();
        QcIommuSpinLockRelease(&Pt->Lock, irql);
        return STATUS_SUCCESS;
    }

    /* Fast path: only Invalid -> Valid maps and/or non-CONTIG unmaps */
    for (UINT64 i = 0; i < List->NumberOfEntries; i++) {
        const SMMU_PARTIAL_MAP_PAGE *ent = &List->pPageMap[i];
        UINT64 page_va = base_va + ((UINT64)ent->PageOffset << 12);
        if ((ent->MapUnmapAttrib.Raw & 1U) != 0U) {
            QCIOMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 1);
            if (!l3) {
                if (Pt->IoCoherentPtw) pt_dsb_ishst();
                QcIommuSpinLockRelease(&Pt->Lock, irql);
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            UINT32 idx = pt_level_index(pt_mask_va(Pt, page_va), 3U);
            UINT64 pa  = ent->PhysAddr << 12;
            if ((l3->Va[idx] & 1ULL) == 0ULL) l3->RefCount++;
            l3->Va[idx] = pte_tpl | (pa & 0x0000FFFFFFFFF000ULL);
            if (!Pt->IoCoherentPtw) {
                QcIommuCleanCacheLine(&l3->Va[idx], sizeof(UINT64));
            }
        } else {
            QCIOMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 0);
            if (!l3) continue;
            UINT32 idx = pt_level_index(pt_mask_va(Pt, page_va), 3U);
            if ((l3->Va[idx] & 1ULL) != 0ULL) {
                if (l3->RefCount > 0U) l3->RefCount--;
                l3->Va[idx] = 0ULL;
                if (!Pt->IoCoherentPtw) {
                    QcIommuCleanCacheLine(&l3->Va[idx], sizeof(UINT64));
                }
                if (page_va < min_va) min_va = page_va;
                if (page_va > max_va) max_va = page_va;
                if (flush_va_cnt < 64U) flush_vas[flush_va_cnt++] = page_va;
                else flush_va_overflow = 1;
            }
        }
    }
    if (Pt->IoCoherentPtw) {
        pt_dsb_ishst();
    }
    QcIommuSpinLockRelease(&Pt->Lock, irql);

    /* Only flush TLB if at least one existing valid PTE was unmapped! */
    if (had_valid && max_va >= min_va) {
        UINT64 span_pages = ((max_va - min_va) >> 12) + 1ULL;
        if (span_pages <= (UINT64)QCIOMMU_TLB_VA_FLUSH_MAX) {
            QcIommuPtFlushBoundDomains(Pt, min_va, span_pages, 1);
        } else if (!flush_va_overflow && flush_va_cnt > 0U) {
            pt_flush_bound_va_list(Pt, 1, flush_va_cnt, flush_vas);
        } else {
            QcIommuPtFlushBoundDomains(Pt, min_va, 0ULL, 0);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS QcIommuPtLookupPfn(QCIOMMU_PAGETABLE *Pt, UINT64 Va, UINT64 *OutPfn) {
    if (!Pt || !OutPfn) return STATUS_INVALID_PARAMETER;
    KIRQL irql = QcIommuSpinLockAcquire(&Pt->Lock);
    QCIOMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, Va, 0);
    if (!l3) {
        QcIommuSpinLockRelease(&Pt->Lock, irql);
        return STATUS_UNSUCCESSFUL;
    }
    UINT32 idx = pt_level_index(pt_mask_va(Pt, Va), 3U);
    UINT64 pte = l3->Va[idx];
    QcIommuSpinLockRelease(&Pt->Lock, irql);
    if ((pte & 1ULL) == 0ULL) return STATUS_UNSUCCESSFUL;
    *OutPfn = (pte & 0x0000FFFFFFFFF000ULL) >> 12;
    return STATUS_SUCCESS;
}

/* ==================== Domain <-> PageTable Binding (TTBR0 Low + TTBR1 High) ==================== */

static void pt_add_bound_domain(QCIOMMU_PAGETABLE *Pt, QCIOMMU_DOMAIN *Dom) {
    KIRQL irql = QcIommuSpinLockAcquire(&Pt->Lock);
    for (UINT32 i = 0; i < Pt->BoundCount; i++) {
        if (Pt->BoundDomains[i] == Dom) {
            QcIommuSpinLockRelease(&Pt->Lock, irql);
            return;
        }
    }
    if (Pt->BoundCount < QCIOMMU_MAX_BOUND_CBS) {
        Pt->BoundDomains[Pt->BoundCount++] = Dom;
    }
    QcIommuSpinLockRelease(&Pt->Lock, irql);
}

static void pt_remove_bound_domain(QCIOMMU_PAGETABLE *Pt, QCIOMMU_DOMAIN *Dom) {
    KIRQL irql = QcIommuSpinLockAcquire(&Pt->Lock);
    for (UINT32 i = 0; i < Pt->BoundCount; i++) {
        if (Pt->BoundDomains[i] == Dom) {
            Pt->BoundDomains[i] = Pt->BoundDomains[Pt->BoundCount - 1U];
            Pt->BoundDomains[Pt->BoundCount - 1U] = NULL;
            Pt->BoundCount--;
            break;
        }
    }
    QcIommuSpinLockRelease(&Pt->Lock, irql);
}

static void build_domain_hw_cfg(QCIOMMU_DOMAIN *Dom, BOOLEAN TranslationEnabled, QCIOMMU_CB_HW_CONFIG *Cfg) {
    Cfg->Ttbr0              = (Dom->LowPt  && Dom->LowPt->RootPage)  ? Dom->LowPt->RootPage->Pa  : 0ULL;
    Cfg->Ttbr1              = (Dom->HighPt && Dom->HighPt->RootPage) ? Dom->HighPt->RootPage->Pa : 0ULL;
    Cfg->Mair0              = QCIOMMU_ARM64_MAIR0_VALUE;
    Cfg->Mair1              = QCIOMMU_ARM64_MAIR1_VALUE;
    Cfg->InputSize0         = Dom->LowPt  ? Dom->LowPt->InputSize  : 32U;
    Cfg->InputSize1         = Dom->HighPt ? Dom->HighPt->InputSize : 32U;
    Cfg->CoherentTableWalks = Dom->ParentCtx ? Dom->ParentCtx->IoCoherentPtw : 1;
    Cfg->TranslationEnabled = TranslationEnabled;
}

NTSTATUS QcIommuPtBindDomain(QCIOMMU_DOMAIN *Dom, QCIOMMU_PAGETABLE *Pt) {
    if (!Dom || !Pt || !Dom->ParentCtx) return STATUS_INVALID_PARAMETER;

    KIRQL irql = QcIommuSpinLockAcquire(&Dom->Lock);
    if (Pt->PtRange == SMMU_PT_HIGH_RANGE) {
        if (Dom->HighPt != NULL && Dom->HighPt != Dom->ParentCtx->DefaultEmptyPt) {
            QcIommuSpinLockRelease(&Dom->Lock, irql);
            return STATUS_UNSUCCESSFUL;
        }
        Dom->HighPt = Pt;
    } else {
        if (Dom->LowPt != NULL && Dom->LowPt != Dom->ParentCtx->DefaultEmptyPt) {
            QcIommuSpinLockRelease(&Dom->Lock, irql);
            return STATUS_UNSUCCESSFUL;
        }
        Dom->LowPt = Pt;
    }

    QCIOMMU_CB_HW_CONFIG cfg;
    build_domain_hw_cfg(Dom, 1, &cfg);
    NTSTATUS st = QcIommuHwAttachAndConfigure(Dom, &cfg);
    if (st < 0) {
        if (Pt->PtRange == SMMU_PT_HIGH_RANGE) Dom->HighPt = NULL;
        else Dom->LowPt = NULL;
        QcIommuSpinLockRelease(&Dom->Lock, irql);
        return st;
    }
    Dom->Status = SMMU_DOMAIN_ATTACHED;
    QcIommuSpinLockRelease(&Dom->Lock, irql);

    pt_add_bound_domain(Pt, Dom);
    return STATUS_SUCCESS;
}

NTSTATUS QcIommuPtUnbindDomain(QCIOMMU_DOMAIN *Dom, QCIOMMU_PAGETABLE *Pt) {
    if (!Dom || !Pt || !Dom->ParentCtx) return STATUS_INVALID_PARAMETER;

    pt_remove_bound_domain(Pt, Dom);

    KIRQL irql = QcIommuSpinLockAcquire(&Dom->Lock);
    if (Dom->LowPt == Pt) {
        Dom->LowPt = NULL;
    } else if (Dom->HighPt == Pt) {
        Dom->HighPt = NULL;
    } else {
        QcIommuSpinLockRelease(&Dom->Lock, irql);
        return STATUS_INVALID_PARAMETER;
    }

    BOOLEAN any_bound = (Dom->LowPt != NULL && Dom->LowPt != Dom->ParentCtx->DefaultEmptyPt) ||
                        (Dom->HighPt != NULL && Dom->HighPt != Dom->ParentCtx->DefaultEmptyPt);

    if (any_bound) {
        QCIOMMU_CB_HW_CONFIG cfg;
        build_domain_hw_cfg(Dom, 1, &cfg);
        QcIommuHwReconfigure(Dom, &cfg);
    } else {
        QcIommuHwDetach(Dom);
        Dom->Status = SMMU_DOMAIN_DETACHED;
    }
    QcIommuSpinLockRelease(&Dom->Lock, irql);
    return STATUS_SUCCESS;
}

NTSTATUS QcIommuPtSetDomainPassThrough(QCIOMMU_DOMAIN *Dom, BOOLEAN EnablePassThrough) {
    if (!Dom || !Dom->ParentCtx) return STATUS_INVALID_PARAMETER;

    KIRQL irql = QcIommuSpinLockAcquire(&Dom->Lock);
    if (Dom->Status == SMMU_DOMAIN_DETACHED) {
        QcIommuSpinLockRelease(&Dom->Lock, irql);
        return STATUS_SUCCESS;
    }
    QCIOMMU_CB_HW_CONFIG cfg;
    build_domain_hw_cfg(Dom, EnablePassThrough ? 0 : 1, &cfg);
    NTSTATUS st = QcIommuHwReconfigure(Dom, &cfg);
    if (st >= 0) {
        Dom->Status = EnablePassThrough ? SMMU_DOMAIN_ATTACHED_IN_PASSTHROUGH : SMMU_DOMAIN_ATTACHED;
    }
    QcIommuSpinLockRelease(&Dom->Lock, irql);
    return st;
}
