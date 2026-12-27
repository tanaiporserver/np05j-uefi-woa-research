/*
 * qcsmmu8750_pt.c — Upgrade 5: ARMv8L 4KB / 64KB Contiguous / 2MB L2 Superpage Engine
 *                   + Zero-Flush I/O-Coherent PTW Fast-Path (EnableIOCoherentPTW=1 -> dsb ishst)
 *                   + ASID-Targeted Range TLBI
 *
 * Key invariants:
 *   - EnableIOCoherentPTW == 1 (dma-coherent on SM8750P apps_smmu & kgsl_smmu):
 *       ZERO dc cvac / KeFlushIoBuffers calls on page-table descriptor updates; uses `dsb ishst` only!
 *   - Supports all 3 ARMv8L leaf granularities seamlessly:
 *       * 2 MiB L2 Block superpages (bits[1:0] = 0b01 at L2 when VA, PA, & size are 2 MiB aligned)
 *       * 64 KiB Contiguous L3 PTEs (CONTIG bit 52 on 16-page aligned contiguous runs)
 *       * 4 KiB L3 PTEs (bits[1:0] = 0b11 at L3)
 *   - Strict ARMv8 Break-Before-Make (BBM) on 2 MiB block splits, 64 KiB CONTIG partial unmap/overwrite,
 *     and live PTE overwrites; zero TLB flush on Invalid (0) -> Valid maps!
 */
#include "../include/qcsmmu8750_internal.h"

static __inline void pt_publish_coherent(const QCSMMU_PAGETABLE *Pt) {
#ifndef QCSMMU8750_HOST_TEST
    __asm__ __volatile__("dsb ishst" ::: "memory");
#endif
    if (Pt && Pt->ParentCtx) {
        QcSmmuAtomicInc(&Pt->ParentCtx->CoherentPtwBarrierCount);
    }
}

static __inline void pt_publish_range(const QCSMMU_PAGETABLE *Pt, PVOID Va, SIZE_T Bytes) {
    if (Pt->IoCoherentPtw) {
        pt_publish_coherent(Pt);
    } else {
        QcSmmuCleanCacheLine(Va, Bytes);
        if (Pt->ParentCtx) {
            QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
        }
    }
}

/* Exact TranslatePageAttr parity */
UINT32 QcSmmuTranslateVcmAttrToPtAttr(UINT32 VcmAttr) {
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
        pt |= 0x00100U;
    }

    if ((pt & 0xF0U) == 0U) {
        pt |= 0x20U;
    }
    return pt;
}

NTSTATUS QcSmmuEncodeL3Pte(UINT64 PhysAddr, UINT32 PtAttr, UINT64 *OutPte) {
    if (!OutPte) return STATUS_INVALID_PARAMETER;

    UINT32 cache_bits = PtAttr & 0x1FF00U;
    UINT32 attr_idx;
    switch (cache_bits) {
    case 0x00100U: attr_idx = 2U; break;
    case 0x00400U: attr_idx = 0U; break;
    case 0x00800U: attr_idx = 3U; break;
    case 0x01000U: attr_idx = 4U; break;
    case 0x02000U: attr_idx = 5U; break;
    case 0x04000U: attr_idx = 6U; break;
    case 0x08000U: attr_idx = 7U; break;
    default:
        return STATUS_NOT_SUPPORTED;
    }

    UINT32 ap;
    switch (PtAttr & 0xF0U) {
    case 0x80U: ap = 0U; break;
    case 0x20U: ap = 1U; break;
    case 0x40U: ap = 2U; break;
    case 0x10U: ap = 3U; break;
    default:
        return STATUS_UNSUCCESSFUL;
    }

    UINT64 pxn = (PtAttr & 1U) ? 1ULL : 0ULL;
    UINT64 uxn = (PtAttr & 2U) ? 1ULL : 0ULL;
    UINT64 ns  = ((PtAttr & 4U) == 0U) ? 1ULL : 0ULL;
    UINT64 ng  = (((PtAttr >> 24) & 1U) == 0U) ? 1ULL : 0ULL;

    UINT64 pte = 3ULL /* Valid 4KB L3 page descriptor (0b11) */
               | ((UINT64)(attr_idx & 7U) << 2)
               | (ns << 5)
               | ((UINT64)(ap & 3U) << 6)
               | (2ULL << 8)  /* SH = 0b10 Outer Shareable */
               | (1ULL << 10) /* AF = 1 */
               | (ng << 11)
               | (PhysAddr & 0x0000FFFFFFFFF000ULL)
               | (pxn << 53)
               | (uxn << 54);

    *OutPte = pte;
    return STATUS_SUCCESS;
}

/* ARMv8L 2 MiB Level-2 Block Descriptor (bits[1:0] = 0b01, PA aligned to 2 MiB) */
NTSTATUS QcSmmuEncodeL2BlockPte(UINT64 PhysAddr, UINT32 PtAttr, UINT64 *OutPte) {
    if (!OutPte || (PhysAddr & 0x1FFFFFULL) != 0ULL) return STATUS_INVALID_PARAMETER;
    UINT64 l3 = 0ULL;
    NTSTATUS st = QcSmmuEncodeL3Pte(PhysAddr, PtAttr, &l3);
    if (st < 0) return st;
    /* L2 block has identical lower/upper attributes, bits[1:0]=0b01, RES0[20:12]=0, PA[47:21] */
    *OutPte = (l3 & ~0x00000000001FF003ULL) | 1ULL;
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

UINT8 QcSmmuComputeInputSize(UINT64 StartAddr, UINT64 Len, SMMU_PAGETABLE_RANGE Range) {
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

    UINT64 end_addr = (StartAddr + Len > StartAddr) ? (StartAddr + Len - 1ULL) : 0x0000FFFFFFFFFFFFULL;
    UINT32 bits = (end_addr == 0ULL) ? 25U : (msb64(end_addr) + 1U);
    if (bits < 25U) bits = 25U;
    if (bits > 48U) bits = 48U;
    return (UINT8)bits;
}

static PVOID pt_pool_alloc_phys(QCSMMU_DEVICE_CTX *Ctx, UINT64 *OutPa) {
    if (Ctx && Ctx->EnablePtCaching) {
        PVOID  va = NULL;
        UINT64 pa = 0ULL;
        KIRQL irql = QcSmmuSpinLockAcquire(&Ctx->PtPagePool.Lock);
        if (Ctx->PtPagePool.Count > 0U) {
            UINT32 idx = --Ctx->PtPagePool.Count;
            va = Ctx->PtPagePool.Va[idx];
            pa = Ctx->PtPagePool.Pa[idx];
            Ctx->PtPagePool.Va[idx] = NULL;
            Ctx->PtPagePool.Pa[idx] = 0ULL;
        }
        QcSmmuSpinLockRelease(&Ctx->PtPagePool.Lock, irql);
        if (va) {
            if (OutPa) *OutPa = pa;
            QcSmmuAtomicInc(&Ctx->PtPoolHitCount);
            return va;
        }
    }
    PVOID va = QcSmmuAllocPhysPage(OutPa);
    if (va && Ctx) {
        QcSmmuAtomicInc(&Ctx->PtPoolMissCount);
    }
    return va;
}

static void pt_pool_free_phys(QCSMMU_DEVICE_CTX *Ctx, PVOID Va, UINT64 Pa) {
    if (!Va) return;
    if (Ctx && Ctx->EnablePtCaching && Pa != 0ULL) {
        volatile UINT64 *q = (volatile UINT64 *)Va;
        for (UINT32 i = 0U; i < 512U; i++) {
            q[i] = 0ULL;
        }
        KIRQL irql = QcSmmuSpinLockAcquire(&Ctx->PtPagePool.Lock);
        if (Ctx->PtPagePool.Count < QCSMMU_PT_POOL_MAX_PAGES) {
            UINT32 idx = Ctx->PtPagePool.Count++;
            Ctx->PtPagePool.Va[idx] = Va;
            Ctx->PtPagePool.Pa[idx] = Pa;
            QcSmmuSpinLockRelease(&Ctx->PtPagePool.Lock, irql);
            return;
        }
        QcSmmuSpinLockRelease(&Ctx->PtPagePool.Lock, irql);
    }
    QcSmmuFreePhysPage(Va);
}

void QcSmmuPtPoolDrain(QCSMMU_DEVICE_CTX *Ctx) {
    if (!Ctx) return;
    for (;;) {
        PVOID  batch_va[32];
        UINT32 n = 0U;
        KIRQL irql = QcSmmuSpinLockAcquire(&Ctx->PtPagePool.Lock);
        while (Ctx->PtPagePool.Count > 0U && n < 32U) {
            UINT32 idx = --Ctx->PtPagePool.Count;
            batch_va[n] = Ctx->PtPagePool.Va[idx];
            Ctx->PtPagePool.Va[idx] = NULL;
            Ctx->PtPagePool.Pa[idx] = 0ULL;
            n++;
        }
        QcSmmuSpinLockRelease(&Ctx->PtPagePool.Lock, irql);
        if (n == 0U) break;
        for (UINT32 i = 0U; i < n; i++) {
            QcSmmuFreePhysPage(batch_va[i]);
        }
    }
}

static QCSMMU_PT_PAGE *pt_alloc_page(const QCSMMU_PAGETABLE *Pt) {
    QCSMMU_PT_PAGE *node = (QCSMMU_PT_PAGE *)QcSmmuAllocZero(sizeof(QCSMMU_PT_PAGE));
    if (!node) return NULL;

    UINT64 pa = 0ULL;
    UINT64 *va = (UINT64 *)pt_pool_alloc_phys(Pt->ParentCtx, &pa);
    if (!va) {
        QcSmmuFree(node);
        return NULL;
    }
    node->Va = va;
    node->Pa = pa;
    if (!Pt->IoCoherentPtw) {
        QcSmmuCleanCacheLine(va, 4096U);
        if (Pt->ParentCtx) {
            QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
        }
    }
    return node;
}

static void pt_free_page_recursive(QCSMMU_DEVICE_CTX *Ctx, QCSMMU_PT_PAGE *node, UINT32 level) {
    if (!node) return;
    if (level < 3U) {
        for (UINT32 i = 0; i < 512U; i++) {
            if (node->Children[i]) {
                pt_free_page_recursive(Ctx, node->Children[i], level + 1U);
                node->Children[i] = NULL;
            }
        }
    }
    if (node->Va) {
        pt_pool_free_phys(Ctx, node->Va, node->Pa);
        node->Va = NULL;
    }
    QcSmmuFree(node);
}

static __inline UINT32 pt_level_index(UINT64 va, UINT32 level) {
    UINT32 shift = 12U + (3U - level) * 9U;
    return (UINT32)((va >> shift) & 0x1FFULL);
}

static __inline UINT64 pt_mask_va(const QCSMMU_PAGETABLE *Pt, UINT64 Va) {
    if (Pt->InputSize >= 48U) return Va & 0x0000FFFFFFFFFFFFULL;
    return Va & ((1ULL << Pt->InputSize) - 1ULL);
}

/* Walk (and optionally allocate intermediate tables) down to Level 2 (2 MiB granularity) */
static QCSMMU_PT_PAGE *pt_walk_to_l2_locked(QCSMMU_PAGETABLE *Pt, UINT64 Va, BOOLEAN Create) {
    QCSMMU_PT_PAGE *cur = Pt->RootPage;
    if (!cur) return NULL;
    UINT64 mva = pt_mask_va(Pt, Va);

    for (UINT32 lvl = Pt->TopLevel; lvl < 2U; lvl++) {
        UINT32 idx = pt_level_index(mva, lvl);
        QCSMMU_PT_PAGE *child = cur->Children[idx];
        if (!child) {
            if (!Create) return NULL;
            child = pt_alloc_page(Pt);
            if (!child) return NULL;
            cur->Children[idx] = child;
            if (Pt->IoCoherentPtw) pt_publish_coherent(Pt);
            UINT64 desc = (child->Pa & 0x0000FFFFFFFFF000ULL) | 3ULL;
            cur->Va[idx] = desc;
            cur->RefCount++;
            pt_publish_range(Pt, &cur->Va[idx], sizeof(UINT64));
        }
        cur = child;
    }
    return cur;
}

/*
 * Split an existing 2 MiB L2 Block descriptor into 512 × 4 KiB L3 page descriptors
 * using strict ARMv8 Break-Before-Make (BBM). Caller holds Pt->Lock; this helper temporarily
 * drops Pt->Lock for the non-last-level TLB invalidation and re-acquires it before returning!
 */
static QCSMMU_PT_PAGE *pt_split_l2_block_bbm(QCSMMU_PAGETABLE *Pt, QCSMMU_PT_PAGE *L2,
                                             UINT32 Idx2, UINT64 BlockVa, KIRQL *IrqlPtr)
{
    UINT64 old_desc = L2->Va[Idx2];
    if ((old_desc & 3ULL) != 1ULL) {
        return L2->Children[Idx2];
    }

    QCSMMU_PT_PAGE *new_l3 = pt_alloc_page(Pt);
    if (!new_l3) return NULL;

    UINT64 base_pa = old_desc & 0x0000FFFFFFE00000ULL;
    UINT64 attr    = (old_desc & ~0x0000FFFFFFFFF000ULL & ~3ULL) | 3ULL; /* Convert 0b01 block -> 0b11 L3 page */
    for (UINT32 e = 0U; e < 512U; e++) {
        new_l3->Va[e] = attr | ((base_pa + ((UINT64)e << 12)) & 0x0000FFFFFFFFF000ULL);
    }
    new_l3->RefCount = 512U;
    pt_publish_range(Pt, new_l3->Va, 4096U);

    /* Step 1 (BREAK): invalidate L2 block entry */
    L2->Va[Idx2] = 0ULL;
    pt_publish_range(Pt, &L2->Va[Idx2], sizeof(UINT64));

    /* Step 2 (TLBI): drop lock, issue ASID-scoped non-last-level TLB flush to evict 2 MiB block */
    QcSmmuSpinLockRelease(&Pt->Lock, *IrqlPtr);
    QcSmmuPtFlushBoundDomains(Pt, BlockVa & ~0x1FFFFFULL, 0ULL, 0);
    *IrqlPtr = QcSmmuSpinLockAcquire(&Pt->Lock);

    /* Step 3 (MAKE): re-verify slot wasn't replaced concurrently, then install L3 table */
    if (L2->Children[Idx2] != NULL) {
        pt_free_page_recursive(Pt->ParentCtx, new_l3, 3U);
        return L2->Children[Idx2];
    }
    L2->Children[Idx2] = new_l3;
    L2->Va[Idx2] = (new_l3->Pa & 0x0000FFFFFFFFF000ULL) | 3ULL;
    pt_publish_range(Pt, &L2->Va[Idx2], sizeof(UINT64));

    if (Pt->ParentCtx) {
        QcSmmuAtomicInc(&Pt->ParentCtx->Superpage2MbSplitCount);
    }
    return new_l3;
}

/* Walk down to L3 table; returns NULL if L2 holds a 2 MiB block (unless SplitBlock=1 with IrqlPtr) */
static QCSMMU_PT_PAGE *pt_walk_to_l3_locked(QCSMMU_PAGETABLE *Pt, UINT64 Va, BOOLEAN Create,
                                            BOOLEAN SplitBlock, KIRQL *IrqlPtr)
{
    QCSMMU_PT_PAGE *l2 = pt_walk_to_l2_locked(Pt, Va, Create);
    if (!l2) return NULL;
    UINT64 mva  = pt_mask_va(Pt, Va);
    UINT32 idx2 = pt_level_index(mva, 2U);

    if ((l2->Va[idx2] & 3ULL) == 1ULL) {
        if (!SplitBlock || !IrqlPtr) return NULL;
        return pt_split_l2_block_bbm(Pt, l2, idx2, Va & ~0x1FFFFFULL, IrqlPtr);
    }

    QCSMMU_PT_PAGE *l3 = l2->Children[idx2];
    if (!l3) {
        if (!Create) return NULL;
        l3 = pt_alloc_page(Pt);
        if (!l3) return NULL;
        l2->Children[idx2] = l3;
        if (Pt->IoCoherentPtw) pt_publish_coherent(Pt);
        l2->Va[idx2] = (l3->Pa & 0x0000FFFFFFFFF000ULL) | 3ULL;
        l2->RefCount++;
        pt_publish_range(Pt, &l2->Va[idx2], sizeof(UINT64));
    }
    return l3;
}

/* ==================== Public PageTable API ==================== */

NTSTATUS QcSmmuPtAlloc(QCSMMU_DEVICE_CTX *Ctx, UINT64 StartAddr, UINT64 Len,
                       SMMU_PAGETABLE_RANGE Range, BOOLEAN CachePts, QCSMMU_PAGETABLE **OutPt)
{
    if (!Ctx || !OutPt) return STATUS_INVALID_PARAMETER;
    QCSMMU_PAGETABLE *pt = (QCSMMU_PAGETABLE *)QcSmmuAllocZero(sizeof(QCSMMU_PAGETABLE));
    if (!pt) return STATUS_INSUFFICIENT_RESOURCES;

    if (Range == SMMU_PT_AUTO_DETECT_RANGE) {
        Range = SMMU_PT_LOW_RANGE;
    }

    UINT8 in_sz = QcSmmuComputeInputSize(StartAddr, Len, Range);
    UINT32 txsz = 64U - (UINT32)in_sz;

    UINT8 num_lvls, top_lvl;
    if (txsz <= 24U) {
        num_lvls = 4U; top_lvl = 0U; /* 40..48b */
    } else if (txsz <= 33U) {
        num_lvls = 3U; top_lvl = 1U; /* 31..39b */
    } else {
        num_lvls = 2U; top_lvl = 2U; /* 25..30b */
    }

    pt->Magic         = QCSMMU_PT_MAGIC; /* 'PT87' */
    pt->StartAddr     = StartAddr;
    pt->Length        = Len;
    pt->PtRange       = Range;
    pt->InputSize     = in_sz;
    pt->TopLevel      = top_lvl;
    pt->NumLevels     = num_lvls;
    pt->CachePts      = CachePts;
    pt->IoCoherentPtw = Ctx->IoCoherentPtw;
    pt->ParentCtx     = Ctx;
    QcSmmuSpinLockInit(&pt->Lock);

    pt->RootPage = pt_alloc_page(pt);
    if (!pt->RootPage) {
        QcSmmuFree(pt);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    QcSmmuAtomicInc(&Ctx->ActivePtCount);
    *OutPt = pt;
    return STATUS_SUCCESS;
}

static void build_domain_hw_cfg(QCSMMU_DOMAIN *Dom, BOOLEAN TranslationEnabled, QCSMMU_CB_HW_CONFIG *Cfg);

void QcSmmuPtFree(QCSMMU_PAGETABLE *Pt) {
    if (!Pt) return;
    QCSMMU_DEVICE_CTX *ctx = Pt->ParentCtx;

    /* Unbind any domains recorded in BoundDomains BEFORE freeing Pt (prevents D0Exit UAF) */
    QCSMMU_DOMAIN *bound[QCSMMU_MAX_BOUND_CBS];
    UINT32 bcnt = 0U;
    KIRQL pt_irql = QcSmmuSpinLockAcquire(&Pt->Lock);
    bcnt = Pt->BoundCount;
    if (bcnt > QCSMMU_MAX_BOUND_CBS) bcnt = QCSMMU_MAX_BOUND_CBS;
    for (UINT32 i = 0U; i < bcnt; i++) {
        bound[i] = Pt->BoundDomains[i];
    }
    QcSmmuSpinLockRelease(&Pt->Lock, pt_irql);

    for (UINT32 i = 0U; i < bcnt; i++) {
        if (bound[i]) {
            (void)QcSmmuPtUnbindDomain(bound[i], Pt);
        }
    }

    /* Defensive sweep: clear any lingering LowPt/HighPt back-references across all domains */
    if (ctx) {
        for (UINT32 i = 0U; i < ctx->DomainCount && i < QCSMMU_TOTAL_DOMAIN_SLOTS; i++) {
            QCSMMU_DOMAIN *dom = &ctx->Domains[i];
            KIRQL dom_irql = QcSmmuSpinLockAcquire(&dom->Lock);
            BOOLEAN matched = 0;
            if (dom->LowPt == Pt) {
                dom->LowPt = NULL;
                matched = 1;
            }
            if (dom->HighPt == Pt) {
                dom->HighPt = NULL;
                matched = 1;
            }
            if (matched) {
                BOOLEAN any_bound = (dom->LowPt != NULL && dom->LowPt != ctx->DefaultEmptyPt) ||
                                    (dom->HighPt != NULL && dom->HighPt != ctx->DefaultEmptyPt);
                if (!any_bound) {
                    if (dom->AttachedHw) {
                        QcSmmuSpinLockRelease(&dom->Lock, dom_irql);
                        (void)QcSmmuHwDetach(dom);
                        dom_irql = QcSmmuSpinLockAcquire(&dom->Lock);
                    }
                    if (!dom->LowPt && !dom->HighPt) {
                        dom->Status = SMMU_DOMAIN_DETACHED;
                    }
                } else if (dom->AttachedHw) {
                    QCSMMU_CB_HW_CONFIG cfg;
                    build_domain_hw_cfg(dom, (BOOLEAN)(dom->Status != SMMU_DOMAIN_ATTACHED_IN_PASSTHROUGH), &cfg);
                    QcSmmuSpinLockRelease(&dom->Lock, dom_irql);
                    (void)QcSmmuHwReconfigure(dom, &cfg);
                    continue;
                }
            }
            QcSmmuSpinLockRelease(&dom->Lock, dom_irql);
        }
    }

    Pt->Magic = 0U;
    if (Pt->RootPage) {
        pt_free_page_recursive(ctx, Pt->RootPage, Pt->TopLevel);
        Pt->RootPage = NULL;
    }
    QcSmmuFree(Pt);
    if (ctx) QcSmmuAtomicDec(&ctx->ActivePtCount);
}

NTSTATUS QcSmmuPtReserveRange(QCSMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size) {
    if (!Pt || !Pt->RootPage || Size == 0ULL || Size > 0x0001000000000000ULL) {
        return STATUS_INVALID_PARAMETER;
    }
    UINT64 cur_va  = Va & ~0xFFFULL;
    UINT64 aligned = (Size + 0xFFFULL) & ~0xFFFULL;
    if (aligned == 0ULL || aligned < Size || (cur_va + aligned) < cur_va) {
        return STATUS_INVALID_PARAMETER;
    }
    UINT64 end_va = cur_va + aligned;

    /* Pre-allocate down to L2 so L2 slots remain open for 2 MiB Block superpages OR L3 tables! */
    KIRQL irql = QcSmmuSpinLockAcquire(&Pt->Lock);
    while (cur_va < end_va) {
        if (!pt_walk_to_l2_locked(Pt, cur_va, 1)) {
            QcSmmuSpinLockRelease(&Pt->Lock, irql);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        UINT64 next_1g = (cur_va & ~0x3FFFFFFFULL) + 0x40000000ULL;
        cur_va = (next_1g > cur_va && next_1g < end_va) ? next_1g : end_va;
    }
    QcSmmuSpinLockRelease(&Pt->Lock, irql);
    return STATUS_SUCCESS;
}

void QcSmmuPtUnreserveRange(QCSMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size) {
    (void)Pt; (void)Va; (void)Size;
}

void QcSmmuPtFlushBoundDomains(QCSMMU_PAGETABLE *Pt, UINT64 BaseVa, UINT64 PageCount, BOOLEAN LastLevel) {
    if (!Pt) return;

    QCSMMU_DOMAIN *doms[QCSMMU_MAX_BOUND_CBS];
    UINT32 count = 0U;

    KIRQL irql = QcSmmuSpinLockAcquire(&Pt->Lock);
    count = Pt->BoundCount;
    if (count > QCSMMU_MAX_BOUND_CBS) count = QCSMMU_MAX_BOUND_CBS;
    for (UINT32 i = 0; i < count; i++) {
        doms[i] = Pt->BoundDomains[i];
    }
    QcSmmuSpinLockRelease(&Pt->Lock, irql);

    if (count == 0U) return;

    if (PageCount > 0ULL && PageCount <= (UINT64)QCSMMU_TLB_VA_FLUSH_MAX) {
        UINT64 bva = BaseVa & ~0xFFFULL;
        for (UINT32 d = 0; d < count; d++) {
            QcSmmuHwFlushDomainVaRange(doms[d], LastLevel, bva, (UINT32)PageCount);
        }
    } else {
        for (UINT32 d = 0; d < count; d++) {
            QcSmmuHwFlushDomain(doms[d]);
        }
    }
}

static void pt_flush_bound_va_list(QCSMMU_PAGETABLE *Pt, BOOLEAN LastLevel, UINT32 Count, const UINT64 *VaList) {
    if (!Pt || !VaList || Count == 0U) return;

    QCSMMU_DOMAIN *doms[QCSMMU_MAX_BOUND_CBS];
    UINT32 count = 0U;

    KIRQL irql = QcSmmuSpinLockAcquire(&Pt->Lock);
    count = Pt->BoundCount;
    if (count > QCSMMU_MAX_BOUND_CBS) count = QCSMMU_MAX_BOUND_CBS;
    for (UINT32 i = 0; i < count; i++) {
        doms[i] = Pt->BoundDomains[i];
    }
    QcSmmuSpinLockRelease(&Pt->Lock, irql);

    if (count == 0U) return;

    for (UINT32 d = 0; d < count; d++) {
        QcSmmuHwFlushDomainVaList(doms[d], LastLevel, Count, VaList);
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

static __inline BOOLEAN pt_is_2mb_block_run_pfns(const UINT64 *Pfns) {
    UINT64 p0 = Pfns[0];
    if ((p0 & 511ULL) != 0ULL) return 0;
    for (UINT32 m = 1U; m < 512U; m++) {
        if (Pfns[m] != p0 + (UINT64)m) return 0;
    }
    return 1;
}

static __inline BOOLEAN pt_group_has_contig_locked(const QCSMMU_PT_PAGE *L3, UINT32 GrpIdx) {
    for (UINT32 m = 0U; m < 16U; m++) {
        if ((L3->Va[GrpIdx + m] & QCSMMU_PTE_CONTIG_BIT) != 0ULL) return 1;
    }
    return 0;
}

static void pt_clear_group_contig_locked(const QCSMMU_PAGETABLE *Pt, QCSMMU_PT_PAGE *L3, UINT32 GrpIdx) {
    for (UINT32 m = 0U; m < 16U; m++) {
        L3->Va[GrpIdx + m] &= ~QCSMMU_PTE_CONTIG_BIT;
    }
    if (!Pt->IoCoherentPtw) {
        QcSmmuCleanCacheLine(&L3->Va[GrpIdx], 16U * sizeof(UINT64));
        if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
    }
}

/*
 * ARMv8 Break-Before-Make (BBM) Range Breaker (handles 2 MiB L2 Blocks, 64 KiB CONTIG, & 4 KiB L3):
 *   - Full 2 MiB L2 block covered -> clears L2 block directly (0 L3 alloc), sets *OutNonLeaf = 1.
 *   - Partial overlap of 2 MiB L2 block -> splits block via pt_split_l2_block_bbm first, then breaks L3 range.
 *   - Partial overlap of 64 KiB CONTIG group -> clears CONTIG bit on siblings and expands flush bounds.
 */
static BOOLEAN pt_break_range_locked(QCSMMU_PAGETABLE *Pt, UINT64 BaseVa, UINT64 NumPages,
                                     KIRQL *IrqlPtr, UINT64 *OutFlushStart, UINT64 *OutFlushEnd,
                                     BOOLEAN *OutNonLeaf,
                                     QCSMMU_PT_PAGE **ReclaimList, UINT32 ReclaimCap, UINT32 *OutReclaimCount)
{
    BOOLEAN had_valid  = 0;
    BOOLEAN non_leaf   = 0;
    UINT64 flush_start = ~0ULL;
    UINT64 flush_end   = 0ULL;
    UINT64 i           = 0ULL;

    if (OutReclaimCount) *OutReclaimCount = 0U;

    while (i < NumPages) {
        UINT64 page_va = BaseVa + (i << 12);
        UINT64 mva     = pt_mask_va(Pt, page_va);
        UINT32 idx2    = pt_level_index(mva, 2U);
        UINT32 idx3    = pt_level_index(mva, 3U);
        UINT64 rem     = NumPages - i;
        UINT32 chunk   = (rem < (UINT64)(512U - idx3)) ? (UINT32)rem : (512U - idx3);

        QCSMMU_PT_PAGE *l2 = pt_walk_to_l2_locked(Pt, page_va, 0);
        if (!l2) {
            i += (UINT64)chunk;
            continue;
        }

        /* Case A: 2 MiB L2 Block descriptor */
        if ((l2->Va[idx2] & 3ULL) == 1ULL) {
            if (idx3 == 0U && chunk == 512U) {
                /* Whole 2 MiB block unmap/overwrite: clear L2 block entry directly! */
                l2->Va[idx2] = 0ULL;
                if (l2->RefCount > 0U) l2->RefCount--;
                if (!Pt->IoCoherentPtw) {
                    QcSmmuCleanCacheLine(&l2->Va[idx2], sizeof(UINT64));
                    if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
                }
                had_valid = 1;
                non_leaf  = 1;
                UINT64 bs = page_va;
                UINT64 be = page_va + 0x200000ULL;
                if (bs < flush_start) flush_start = bs;
                if (be > flush_end)   flush_end   = be;
                i += 512ULL;
                continue;
            }
            /* Partial hit on a 2 MiB block -> BBM split into L3 first! */
            if (!pt_split_l2_block_bbm(Pt, l2, idx2, page_va & ~0x1FFFFFULL, IrqlPtr)) {
                i += (UINT64)chunk;
                continue;
            }
            /* Re-evaluate now that L2 points to the newly split L3 table */
        }

        QCSMMU_PT_PAGE *l3 = l2->Children[idx2];
        if (!l3) {
            i += (UINT64)chunk;
            continue;
        }

        BOOLEAN chunk_valid = 0;
        for (UINT32 k = 0U; k < chunk; k++) {
            if ((l3->Va[idx3 + k] & 1ULL) != 0ULL) {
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

        UINT32 grp_first = idx3 & ~15U;
        UINT32 grp_last  = (idx3 + chunk - 1U) & ~15U;
        if ((grp_first < idx3 || (grp_first + 16U) > (idx3 + chunk)) &&
            pt_group_has_contig_locked(l3, grp_first)) {
            pt_clear_group_contig_locked(Pt, l3, grp_first);
            UINT64 gs = l3_base_va + ((UINT64)grp_first << 12);
            UINT64 ge = gs + 0x10000ULL;
            if (gs < c_start) c_start = gs;
            if (ge > c_end)   c_end   = ge;
        }
        if (grp_last != grp_first &&
            (grp_last < idx3 || (grp_last + 16U) > (idx3 + chunk)) &&
            pt_group_has_contig_locked(l3, grp_last)) {
            pt_clear_group_contig_locked(Pt, l3, grp_last);
            UINT64 gs = l3_base_va + ((UINT64)grp_last << 12);
            UINT64 ge = gs + 0x10000ULL;
            if (gs < c_start) c_start = gs;
            if (ge > c_end)   c_end   = ge;
        }

        for (UINT32 k = 0U; k < chunk; k++) {
            UINT32 e = idx3 + k;
            if ((l3->Va[e] & 1ULL) != 0ULL) {
                if (l3->RefCount > 0U) l3->RefCount--;
                l3->Va[e] = 0ULL;
            }
        }
        if (!Pt->IoCoherentPtw) {
            QcSmmuCleanCacheLine(&l3->Va[idx3], (SIZE_T)chunk * sizeof(UINT64));
            if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
        }

        /* Unlink empty L3 table for deferred reclamation AFTER non-leaf TLBI */
        if (l3->RefCount == 0U && !Pt->CachePts && ReclaimList && OutReclaimCount && *OutReclaimCount < ReclaimCap) {
            l2->Va[idx2]       = 0ULL;
            l2->Children[idx2] = NULL;
            if (l2->RefCount > 0U) l2->RefCount--;
            if (!Pt->IoCoherentPtw) {
                QcSmmuCleanCacheLine(&l2->Va[idx2], sizeof(UINT64));
                if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
            }
            non_leaf = 1;
            ReclaimList[(*OutReclaimCount)++] = l3;
        }

        if (c_start < flush_start) flush_start = c_start;
        if (c_end   > flush_end)   flush_end   = c_end;
        i += (UINT64)chunk;
    }

    if (had_valid && Pt->IoCoherentPtw) {
        pt_publish_coherent(Pt);
    }
    if (OutFlushStart) *OutFlushStart = flush_start;
    if (OutFlushEnd)   *OutFlushEnd   = flush_end;
    if (OutNonLeaf)    *OutNonLeaf    = non_leaf;
    return had_valid;
}

NTSTATUS QcSmmuPtMapPages(QCSMMU_PAGETABLE *Pt, UINT64 Va, const UINT64 *Pfns, UINT64 NumPages, UINT32 PtAttr) {
    if (!Pt || !Pfns || NumPages == 0ULL || NumPages > (1ULL << 37)) return STATUS_INVALID_PARAMETER;

    UINT64 pte_tpl = 0ULL;
    NTSTATUS st = QcSmmuEncodeL3Pte(0ULL, PtAttr, &pte_tpl);
    if (st < 0) return st;

    UINT64 base_va = Va & ~0xFFFULL;
    UINT64 span    = NumPages << 12;
    if ((base_va + span) < base_va) return STATUS_INVALID_PARAMETER;

    KIRQL irql = QcSmmuSpinLockAcquire(&Pt->Lock);

    UINT64 brk_start = 0ULL, brk_end = 0ULL;
    BOOLEAN non_leaf = 0;
    if (pt_break_range_locked(Pt, base_va, NumPages, &irql, &brk_start, &brk_end, &non_leaf, NULL, 0U, NULL)) {
        QcSmmuSpinLockRelease(&Pt->Lock, irql);
        QcSmmuPtFlushBoundDomains(Pt, brk_start, non_leaf ? 0ULL : ((brk_end - brk_start) >> 12), non_leaf ? 0 : 1);
        irql = QcSmmuSpinLockAcquire(&Pt->Lock);
    }

    UINT64 i = 0ULL;
    while (i < NumPages) {
        UINT64 page_va = base_va + (i << 12);
        UINT64 mva     = pt_mask_va(Pt, page_va);
        UINT32 idx2    = pt_level_index(mva, 2U);
        UINT32 idx3    = pt_level_index(mva, 3U);
        UINT64 rem     = NumPages - i;

        /* Upgrade 5: True 2 MiB L2 Block superpage fast-path when 2MB VA/PA aligned & 512 contiguous PFNs */
        if (idx3 == 0U && rem >= 512ULL && pt_is_2mb_block_run_pfns(&Pfns[i])) {
            QCSMMU_PT_PAGE *l2 = pt_walk_to_l2_locked(Pt, page_va, 1);
            if (!l2) {
                if (Pt->IoCoherentPtw) pt_publish_coherent(Pt);
                QcSmmuSpinLockRelease(&Pt->Lock, irql);
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            if (l2->Children[idx2] == NULL) {
                UINT64 blk_pte = 0ULL;
                if (QcSmmuEncodeL2BlockPte(Pfns[i] << 12, PtAttr, &blk_pte) == STATUS_SUCCESS) {
                    if ((l2->Va[idx2] & 1ULL) == 0ULL) l2->RefCount++;
                    l2->Va[idx2] = blk_pte;
                    if (!Pt->IoCoherentPtw) {
                        QcSmmuCleanCacheLine(&l2->Va[idx2], sizeof(UINT64));
                        if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
                    }
                    if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->Superpage2MbMapCount);
                    i += 512ULL;
                    continue;
                }
            }
        }

        UINT32 chunk = (rem < (UINT64)(512U - idx3)) ? (UINT32)rem : (512U - idx3);
        QCSMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 1, 1, &irql);
        if (!l3) {
            if (Pt->IoCoherentPtw) pt_publish_coherent(Pt);
            QcSmmuSpinLockRelease(&Pt->Lock, irql);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        UINT32 k = 0U;
        while (k < chunk) {
            UINT32 e = idx3 + k;
            if ((e & 15U) == 0U && (chunk - k) >= 16U && pt_is_contig_run_pfns(&Pfns[i + (UINT64)k])) {
                UINT64 c_tpl = pte_tpl | QCSMMU_PTE_CONTIG_BIT;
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
            QcSmmuCleanCacheLine(&l3->Va[idx3], (SIZE_T)chunk * sizeof(UINT64));
            if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
        }
        i += (UINT64)chunk;
    }
    if (Pt->IoCoherentPtw) {
        pt_publish_coherent(Pt);
    }

    QcSmmuSpinLockRelease(&Pt->Lock, irql);
    return STATUS_SUCCESS;
}

NTSTATUS QcSmmuPtMapContiguous(QCSMMU_PAGETABLE *Pt, UINT64 Va, UINT64 PhysAddr, UINT64 Size, UINT32 PtAttr) {
    if (!Pt || Size == 0ULL || Size > 0x0001000000000000ULL ||
        (Size & 0xFFFULL) != 0ULL || (PhysAddr & 0xFFFULL) != 0ULL) {
        return STATUS_INVALID_PARAMETER;
    }

    UINT64 pte_tpl = 0ULL;
    NTSTATUS st = QcSmmuEncodeL3Pte(0ULL, PtAttr, &pte_tpl);
    if (st < 0) return st;

    UINT64 base_va = Va & ~0xFFFULL;
    if ((base_va + Size) < base_va || (PhysAddr + Size) < PhysAddr) {
        return STATUS_INVALID_PARAMETER;
    }
    UINT64 num_pages = Size >> 12;
    KIRQL irql = QcSmmuSpinLockAcquire(&Pt->Lock);

    UINT64 brk_start = 0ULL, brk_end = 0ULL;
    BOOLEAN non_leaf = 0;
    if (pt_break_range_locked(Pt, base_va, num_pages, &irql, &brk_start, &brk_end, &non_leaf, NULL, 0U, NULL)) {
        QcSmmuSpinLockRelease(&Pt->Lock, irql);
        QcSmmuPtFlushBoundDomains(Pt, brk_start, non_leaf ? 0ULL : ((brk_end - brk_start) >> 12), non_leaf ? 0 : 1);
        irql = QcSmmuSpinLockAcquire(&Pt->Lock);
    }

    UINT64 i = 0ULL;
    while (i < num_pages) {
        UINT64 page_va = base_va + (i << 12);
        UINT64 pa_cur  = PhysAddr + (i << 12);
        UINT64 mva     = pt_mask_va(Pt, page_va);
        UINT32 idx2    = pt_level_index(mva, 2U);
        UINT32 idx3    = pt_level_index(mva, 3U);
        UINT64 rem     = num_pages - i;

        /* Upgrade 5: True 2 MiB L2 Block superpage when VA, PA, and remaining >= 2 MiB */
        if (idx3 == 0U && rem >= 512ULL && (pa_cur & 0x1FFFFFULL) == 0ULL) {
            QCSMMU_PT_PAGE *l2 = pt_walk_to_l2_locked(Pt, page_va, 1);
            if (!l2) {
                if (Pt->IoCoherentPtw) pt_publish_coherent(Pt);
                QcSmmuSpinLockRelease(&Pt->Lock, irql);
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            if (l2->Children[idx2] == NULL) {
                UINT64 blk_pte = 0ULL;
                if (QcSmmuEncodeL2BlockPte(pa_cur, PtAttr, &blk_pte) == STATUS_SUCCESS) {
                    if ((l2->Va[idx2] & 1ULL) == 0ULL) l2->RefCount++;
                    l2->Va[idx2] = blk_pte;
                    if (!Pt->IoCoherentPtw) {
                        QcSmmuCleanCacheLine(&l2->Va[idx2], sizeof(UINT64));
                        if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
                    }
                    if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->Superpage2MbMapCount);
                    i += 512ULL;
                    continue;
                }
            }
        }

        UINT32 chunk = (rem < (UINT64)(512U - idx3)) ? (UINT32)rem : (512U - idx3);
        QCSMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 1, 1, &irql);
        if (!l3) {
            if (Pt->IoCoherentPtw) pt_publish_coherent(Pt);
            QcSmmuSpinLockRelease(&Pt->Lock, irql);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        UINT32 k = 0U;
        while (k < chunk) {
            UINT32 e  = idx3 + k;
            UINT64 pa = PhysAddr + ((i + (UINT64)k) << 12);
            if ((e & 15U) == 0U && (chunk - k) >= 16U && (pa & 0xFFFFULL) == 0ULL) {
                UINT64 c_tpl = pte_tpl | QCSMMU_PTE_CONTIG_BIT;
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
            QcSmmuCleanCacheLine(&l3->Va[idx3], (SIZE_T)chunk * sizeof(UINT64));
            if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
        }
        i += (UINT64)chunk;
    }
    if (Pt->IoCoherentPtw) {
        pt_publish_coherent(Pt);
    }

    QcSmmuSpinLockRelease(&Pt->Lock, irql);
    return STATUS_SUCCESS;
}

NTSTATUS QcSmmuPtMapFillPfn(QCSMMU_PAGETABLE *Pt, UINT64 Va, UINT64 SinglePfn, UINT64 NumPages, UINT32 PtAttr) {
    if (!Pt || NumPages == 0ULL || NumPages > (1ULL << 37)) return STATUS_INVALID_PARAMETER;

    UINT64 fill_pte = 0ULL;
    NTSTATUS st = QcSmmuEncodeL3Pte(SinglePfn << 12, PtAttr, &fill_pte);
    if (st < 0) return st;

    UINT64 base_va = Va & ~0xFFFULL;
    UINT64 span    = NumPages << 12;
    if ((base_va + span) < base_va) return STATUS_INVALID_PARAMETER;

    KIRQL irql = QcSmmuSpinLockAcquire(&Pt->Lock);

    UINT64 brk_start = 0ULL, brk_end = 0ULL;
    BOOLEAN non_leaf = 0;
    if (pt_break_range_locked(Pt, base_va, NumPages, &irql, &brk_start, &brk_end, &non_leaf, NULL, 0U, NULL)) {
        QcSmmuSpinLockRelease(&Pt->Lock, irql);
        QcSmmuPtFlushBoundDomains(Pt, brk_start, non_leaf ? 0ULL : ((brk_end - brk_start) >> 12), non_leaf ? 0 : 1);
        irql = QcSmmuSpinLockAcquire(&Pt->Lock);
    }

    UINT64 i = 0ULL;
    while (i < NumPages) {
        UINT64 page_va = base_va + (i << 12);
        UINT32 idx     = pt_level_index(pt_mask_va(Pt, page_va), 3U);
        UINT64 rem     = NumPages - i;
        UINT32 chunk   = (rem < (UINT64)(512U - idx)) ? (UINT32)rem : (512U - idx);

        QCSMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 1, 1, &irql);
        if (!l3) {
            if (i > 0ULL) {
                (void)pt_break_range_locked(Pt, base_va, i, &irql, NULL, NULL, NULL, NULL, 0U, NULL);
            } else if (Pt->IoCoherentPtw) {
                pt_publish_coherent(Pt);
            }
            QcSmmuSpinLockRelease(&Pt->Lock, irql);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        for (UINT32 k = 0U; k < chunk; k++) {
            UINT32 e = idx + k;
            if ((l3->Va[e] & 1ULL) == 0ULL) l3->RefCount++;
            l3->Va[e] = fill_pte; /* NEVER set CONTIG_BIT on repeated ghost PFN */
        }
        if (!Pt->IoCoherentPtw) {
            QcSmmuCleanCacheLine(&l3->Va[idx], (SIZE_T)chunk * sizeof(UINT64));
            if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
        }
        i += (UINT64)chunk;
    }
    if (Pt->IoCoherentPtw) {
        pt_publish_coherent(Pt);
    }

    QcSmmuSpinLockRelease(&Pt->Lock, irql);
    return STATUS_SUCCESS;
}

NTSTATUS QcSmmuPtUnmapRange(QCSMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size) {
    if (!Pt || Size == 0ULL || Size > 0x0001000000000000ULL) return STATUS_INVALID_PARAMETER;

    UINT64 base_va = Va & ~0xFFFULL;
    UINT64 aligned = (Size + 0xFFFULL) & ~0xFFFULL;
    if (aligned == 0ULL || aligned < Size || (base_va + aligned) < base_va) {
        return STATUS_INVALID_PARAMETER;
    }
    UINT64 num_pages = aligned >> 12;

    QCSMMU_PT_PAGE *reclaim[64];
    UINT32 reclaim_cnt = 0U;
    UINT64 brk_start = 0ULL, brk_end = 0ULL;
    BOOLEAN non_leaf = 0;
    KIRQL irql = QcSmmuSpinLockAcquire(&Pt->Lock);
    BOOLEAN had_valid = pt_break_range_locked(Pt, base_va, num_pages, &irql, &brk_start, &brk_end, &non_leaf,
                                              reclaim, 64U, &reclaim_cnt);
    QcSmmuSpinLockRelease(&Pt->Lock, irql);

    if (had_valid && brk_end > brk_start) {
        QcSmmuPtFlushBoundDomains(Pt, brk_start, non_leaf ? 0ULL : ((brk_end - brk_start) >> 12), non_leaf ? 0 : 1);
    }

    if (reclaim_cnt > 0U) {
        QCSMMU_DEVICE_CTX *ctx = Pt->ParentCtx;
        for (UINT32 r = 0U; r < reclaim_cnt; r++) {
            QCSMMU_PT_PAGE *node = reclaim[r];
            if (node->Va) {
                pt_pool_free_phys(ctx, node->Va, node->Pa);
                node->Va = NULL;
            }
            QcSmmuFree(node);
            if (ctx) QcSmmuAtomicInc(&ctx->L3ReclaimedCount);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS QcSmmuPtSetAttrRange(QCSMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size, UINT32 PtAttr) {
    if (!Pt || Size == 0ULL || Size > 0x0001000000000000ULL) return STATUS_INVALID_PARAMETER;
    UINT64 pte_tpl = 0ULL;
    NTSTATUS st = QcSmmuEncodeL3Pte(0ULL, PtAttr, &pte_tpl);
    if (st < 0) return st;

    UINT64 base_va = Va & ~0xFFFULL;
    UINT64 aligned = (Size + 0xFFFULL) & ~0xFFFULL;
    if (aligned == 0ULL || aligned < Size || (base_va + aligned) < base_va) {
        return STATUS_INVALID_PARAMETER;
    }
    UINT64 num_pages   = aligned >> 12;
    BOOLEAN had_valid  = 0;
    BOOLEAN non_leaf   = 0;
    UINT64 flush_start = ~0ULL;
    UINT64 flush_end   = 0ULL;

    KIRQL irql = QcSmmuSpinLockAcquire(&Pt->Lock);
    UINT64 i = 0ULL;
    while (i < num_pages) {
        UINT64 page_va = base_va + (i << 12);
        UINT64 mva     = pt_mask_va(Pt, page_va);
        UINT32 idx2    = pt_level_index(mva, 2U);
        UINT32 idx3    = pt_level_index(mva, 3U);
        UINT64 rem     = num_pages - i;
        UINT32 chunk   = (rem < (UINT64)(512U - idx3)) ? (UINT32)rem : (512U - idx3);

        QCSMMU_PT_PAGE *l2 = pt_walk_to_l2_locked(Pt, page_va, 0);
        if (!l2) {
            i += (UINT64)chunk;
            continue;
        }

        /* Handle 2 MiB L2 block descriptor */
        if ((l2->Va[idx2] & 3ULL) == 1ULL) {
            if (idx3 == 0U && chunk == 512U) {
                UINT64 pa2m = l2->Va[idx2] & 0x0000FFFFFFE00000ULL;
                UINT64 new_blk = 0ULL;
                if (QcSmmuEncodeL2BlockPte(pa2m, PtAttr, &new_blk) == STATUS_SUCCESS) {
                    l2->Va[idx2] = new_blk;
                    if (!Pt->IoCoherentPtw) {
                        QcSmmuCleanCacheLine(&l2->Va[idx2], sizeof(UINT64));
                        if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
                    }
                    had_valid = 1;
                    non_leaf  = 1;
                    if (page_va < flush_start) flush_start = page_va;
                    if ((page_va + 0x200000ULL) > flush_end) flush_end = page_va + 0x200000ULL;
                }
                i += 512ULL;
                continue;
            }
            if (!pt_split_l2_block_bbm(Pt, l2, idx2, page_va & ~0x1FFFFFULL, &irql)) {
                i += (UINT64)chunk;
                continue;
            }
        }

        QCSMMU_PT_PAGE *l3 = l2->Children[idx2];
        if (!l3) {
            i += (UINT64)chunk;
            continue;
        }

        BOOLEAN chunk_valid = 0;
        for (UINT32 k = 0U; k < chunk; k++) {
            if ((l3->Va[idx3 + k] & 1ULL) != 0ULL) {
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

        UINT32 grp_first = idx3 & ~15U;
        UINT32 grp_last  = (idx3 + chunk - 1U) & ~15U;
        if ((grp_first < idx3 || (grp_first + 16U) > (idx3 + chunk)) &&
            pt_group_has_contig_locked(l3, grp_first)) {
            pt_clear_group_contig_locked(Pt, l3, grp_first);
            UINT64 gs = l3_base_va + ((UINT64)grp_first << 12);
            UINT64 ge = gs + 0x10000ULL;
            if (gs < c_start) c_start = gs;
            if (ge > c_end)   c_end   = ge;
        }
        if (grp_last != grp_first &&
            (grp_last < idx3 || (grp_last + 16U) > (idx3 + chunk)) &&
            pt_group_has_contig_locked(l3, grp_last)) {
            pt_clear_group_contig_locked(Pt, l3, grp_last);
            UINT64 gs = l3_base_va + ((UINT64)grp_last << 12);
            UINT64 ge = gs + 0x10000ULL;
            if (gs < c_start) c_start = gs;
            if (ge > c_end)   c_end   = ge;
        }

        for (UINT32 k = 0U; k < chunk; k++) {
            UINT32 e   = idx3 + k;
            UINT64 old = l3->Va[e];
            if ((old & 1ULL) == 0ULL) continue;
            UINT64 pa     = old & 0x0000FFFFFFFFF000ULL;
            UINT64 contig = old & QCSMMU_PTE_CONTIG_BIT;
            l3->Va[e]     = pte_tpl | contig | pa;
        }
        if (!Pt->IoCoherentPtw) {
            QcSmmuCleanCacheLine(&l3->Va[idx3], (SIZE_T)chunk * sizeof(UINT64));
            if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
        }

        if (c_start < flush_start) flush_start = c_start;
        if (c_end   > flush_end)   flush_end   = c_end;
        i += (UINT64)chunk;
    }
    if (had_valid && Pt->IoCoherentPtw) {
        pt_publish_coherent(Pt);
    }
    QcSmmuSpinLockRelease(&Pt->Lock, irql);

    if (had_valid && flush_end > flush_start) {
        QcSmmuPtFlushBoundDomains(Pt, flush_start, non_leaf ? 0ULL : ((flush_end - flush_start) >> 12), non_leaf ? 0 : 1);
    }
    return STATUS_SUCCESS;
}

NTSTATUS QcSmmuPtPartialMapUnmap(QCSMMU_PAGETABLE *Pt, UINT64 BaseVa, UINT64 ResSize,
                                 PSMMU_PARTIAL_MAP_PAGE_LIST List, UINT32 PtAttr)
{
    if (!Pt || !List || !List->pPageMap || ResSize == 0ULL) return STATUS_INVALID_PARAMETER;

    UINT64 pte_tpl = 0ULL;
    NTSTATUS st = QcSmmuEncodeL3Pte(0ULL, PtAttr, &pte_tpl);
    if (st < 0) return st;

    UINT64 base_va   = BaseVa & ~0xFFFULL;
    UINT64 max_pages = ResSize >> 12;
    if (max_pages == 0ULL || (base_va + ResSize) < base_va) {
        return STATUS_INVALID_PARAMETER;
    }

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

    KIRQL irql = QcSmmuSpinLockAcquire(&Pt->Lock);

    /* Phase 1: check valid overwrites, CONTIG_BIT groups, or 2 MiB blocks (split if hit) */
    for (UINT64 i = 0; i < List->NumberOfEntries; i++) {
        const SMMU_PARTIAL_MAP_PAGE *ent = &List->pPageMap[i];
        UINT64 page_va = base_va + ((UINT64)ent->PageOffset << 12);
        QCSMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 0, 1, &irql);
        if (!l3) continue;
        UINT32 idx = pt_level_index(pt_mask_va(Pt, page_va), 3U);
        UINT64 old = l3->Va[idx];
        if ((old & 1ULL) == 0ULL) continue;

        had_valid = 1;
        if ((ent->MapUnmapAttrib.Raw & 1U) != 0U || (old & QCSMMU_PTE_CONTIG_BIT) != 0ULL) {
            need_bbm_break = 1;
        }
    }

    if (need_bbm_break) {
        for (UINT64 i = 0; i < List->NumberOfEntries; i++) {
            const SMMU_PARTIAL_MAP_PAGE *ent = &List->pPageMap[i];
            UINT64 page_va = base_va + ((UINT64)ent->PageOffset << 12);
            QCSMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 0, 1, &irql);
            if (!l3) continue;
            UINT32 idx = pt_level_index(pt_mask_va(Pt, page_va), 3U);
            UINT64 old = l3->Va[idx];
            if ((old & 1ULL) == 0ULL) continue;

            if ((old & QCSMMU_PTE_CONTIG_BIT) != 0ULL) {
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
                QcSmmuCleanCacheLine(&l3->Va[idx], sizeof(UINT64));
                if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
            }
        }
        if (Pt->IoCoherentPtw) pt_publish_coherent(Pt);
        QcSmmuSpinLockRelease(&Pt->Lock, irql);

        if (max_va >= min_va) {
            UINT64 span_pages = ((max_va - min_va) >> 12) + 1ULL;
            if (span_pages <= (UINT64)QCSMMU_TLB_VA_FLUSH_MAX) {
                QcSmmuPtFlushBoundDomains(Pt, min_va, span_pages, 1);
            } else if (!flush_va_overflow && flush_va_cnt > 0U) {
                pt_flush_bound_va_list(Pt, 1, flush_va_cnt, flush_vas);
            } else {
                QcSmmuPtFlushBoundDomains(Pt, min_va, 0ULL, 0);
            }
        }

        irql = QcSmmuSpinLockAcquire(&Pt->Lock);
        for (UINT64 i = 0; i < List->NumberOfEntries; i++) {
            const SMMU_PARTIAL_MAP_PAGE *ent = &List->pPageMap[i];
            if ((ent->MapUnmapAttrib.Raw & 1U) == 0U) continue;
            UINT64 page_va = base_va + ((UINT64)ent->PageOffset << 12);
            QCSMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 1, 1, &irql);
            if (!l3) {
                if (Pt->IoCoherentPtw) pt_publish_coherent(Pt);
                QcSmmuSpinLockRelease(&Pt->Lock, irql);
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            UINT32 idx = pt_level_index(pt_mask_va(Pt, page_va), 3U);
            UINT64 pa  = ent->PhysAddr << 12;
            if ((l3->Va[idx] & 1ULL) == 0ULL) l3->RefCount++;
            l3->Va[idx] = pte_tpl | (pa & 0x0000FFFFFFFFF000ULL);
            if (!Pt->IoCoherentPtw) {
                QcSmmuCleanCacheLine(&l3->Va[idx], sizeof(UINT64));
                if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
            }
        }
        if (Pt->IoCoherentPtw) pt_publish_coherent(Pt);
        QcSmmuSpinLockRelease(&Pt->Lock, irql);
        return STATUS_SUCCESS;
    }

    /* Fast path */
    for (UINT64 i = 0; i < List->NumberOfEntries; i++) {
        const SMMU_PARTIAL_MAP_PAGE *ent = &List->pPageMap[i];
        UINT64 page_va = base_va + ((UINT64)ent->PageOffset << 12);
        if ((ent->MapUnmapAttrib.Raw & 1U) != 0U) {
            QCSMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 1, 1, &irql);
            if (!l3) {
                if (Pt->IoCoherentPtw) pt_publish_coherent(Pt);
                QcSmmuSpinLockRelease(&Pt->Lock, irql);
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            UINT32 idx = pt_level_index(pt_mask_va(Pt, page_va), 3U);
            UINT64 pa  = ent->PhysAddr << 12;
            if ((l3->Va[idx] & 1ULL) == 0ULL) l3->RefCount++;
            l3->Va[idx] = pte_tpl | (pa & 0x0000FFFFFFFFF000ULL);
            if (!Pt->IoCoherentPtw) {
                QcSmmuCleanCacheLine(&l3->Va[idx], sizeof(UINT64));
                if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
            }
        } else {
            QCSMMU_PT_PAGE *l3 = pt_walk_to_l3_locked(Pt, page_va, 0, 1, &irql);
            if (!l3) continue;
            UINT32 idx = pt_level_index(pt_mask_va(Pt, page_va), 3U);
            if ((l3->Va[idx] & 1ULL) != 0ULL) {
                if (l3->RefCount > 0U) l3->RefCount--;
                l3->Va[idx] = 0ULL;
                if (!Pt->IoCoherentPtw) {
                    QcSmmuCleanCacheLine(&l3->Va[idx], sizeof(UINT64));
                    if (Pt->ParentCtx) QcSmmuAtomicInc(&Pt->ParentCtx->NonCoherentCacheFlushCount);
                }
                if (page_va < min_va) min_va = page_va;
                if (page_va > max_va) max_va = page_va;
                if (flush_va_cnt < 64U) flush_vas[flush_va_cnt++] = page_va;
                else flush_va_overflow = 1;
            }
        }
    }
    if (Pt->IoCoherentPtw) {
        pt_publish_coherent(Pt);
    }
    QcSmmuSpinLockRelease(&Pt->Lock, irql);

    if (had_valid && max_va >= min_va) {
        UINT64 span_pages = ((max_va - min_va) >> 12) + 1ULL;
        if (span_pages <= (UINT64)QCSMMU_TLB_VA_FLUSH_MAX) {
            QcSmmuPtFlushBoundDomains(Pt, min_va, span_pages, 1);
        } else if (!flush_va_overflow && flush_va_cnt > 0U) {
            pt_flush_bound_va_list(Pt, 1, flush_va_cnt, flush_vas);
        } else {
            QcSmmuPtFlushBoundDomains(Pt, min_va, 0ULL, 0);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS QcSmmuPtLookupPfn(QCSMMU_PAGETABLE *Pt, UINT64 Va, UINT64 *OutPfn) {
    if (!Pt || !OutPfn) return STATUS_INVALID_PARAMETER;
    KIRQL irql = QcSmmuSpinLockAcquire(&Pt->Lock);
    QCSMMU_PT_PAGE *l2 = pt_walk_to_l2_locked(Pt, Va, 0);
    if (!l2) {
        QcSmmuSpinLockRelease(&Pt->Lock, irql);
        return STATUS_UNSUCCESSFUL;
    }
    UINT64 mva  = pt_mask_va(Pt, Va);
    UINT32 idx2 = pt_level_index(mva, 2U);
    UINT64 desc = l2->Va[idx2];
    if ((desc & 3ULL) == 1ULL) {
        /* 2 MiB L2 Block descriptor */
        UINT64 pa = (desc & 0x0000FFFFFFE00000ULL) | (Va & 0x1FF000ULL);
        QcSmmuSpinLockRelease(&Pt->Lock, irql);
        *OutPfn = pa >> 12;
        return STATUS_SUCCESS;
    }
    QCSMMU_PT_PAGE *l3 = l2->Children[idx2];
    if (!l3) {
        QcSmmuSpinLockRelease(&Pt->Lock, irql);
        return STATUS_UNSUCCESSFUL;
    }
    UINT32 idx3 = pt_level_index(mva, 3U);
    UINT64 pte  = l3->Va[idx3];
    QcSmmuSpinLockRelease(&Pt->Lock, irql);
    if ((pte & 1ULL) == 0ULL) return STATUS_UNSUCCESSFUL;
    *OutPfn = (pte & 0x0000FFFFFFFFF000ULL) >> 12;
    return STATUS_SUCCESS;
}

NTSTATUS QcSmmuPtLookupPfnRange(QCSMMU_PAGETABLE *Pt, UINT64 BaseVa, UINT64 NumPages, UINT64 *OutPfns) {
    if (!Pt || !OutPfns || NumPages == 0ULL || NumPages > (1ULL << 37)) return STATUS_INVALID_PARAMETER;
    UINT64 base_va = BaseVa & ~0xFFFULL;
    UINT64 span = NumPages << 12;
    if ((base_va + span) < base_va) return STATUS_INVALID_PARAMETER;

    KIRQL irql = QcSmmuSpinLockAcquire(&Pt->Lock);
    UINT64 i = 0ULL;
    while (i < NumPages) {
        UINT64 page_va = base_va + (i << 12);
        UINT64 mva     = pt_mask_va(Pt, page_va);
        UINT32 idx2    = pt_level_index(mva, 2U);
        UINT32 idx3    = pt_level_index(mva, 3U);
        UINT64 rem     = NumPages - i;
        UINT32 chunk   = (rem < (UINT64)(512U - idx3)) ? (UINT32)rem : (512U - idx3);

        QCSMMU_PT_PAGE *l2 = pt_walk_to_l2_locked(Pt, page_va, 0);
        if (!l2) {
            QcSmmuSpinLockRelease(&Pt->Lock, irql);
            return STATUS_UNSUCCESSFUL;
        }
        UINT64 desc = l2->Va[idx2];
        if ((desc & 3ULL) == 1ULL) {
            UINT64 base_pfn = (desc & 0x0000FFFFFFE00000ULL) >> 12;
            for (UINT32 k = 0U; k < chunk; k++) {
                OutPfns[i + (UINT64)k] = base_pfn + (UINT64)(idx3 + k);
            }
        } else {
            QCSMMU_PT_PAGE *l3 = l2->Children[idx2];
            if (!l3) {
                QcSmmuSpinLockRelease(&Pt->Lock, irql);
                return STATUS_UNSUCCESSFUL;
            }
            for (UINT32 k = 0U; k < chunk; k++) {
                UINT64 pte = l3->Va[idx3 + k];
                if ((pte & 1ULL) == 0ULL) {
                    QcSmmuSpinLockRelease(&Pt->Lock, irql);
                    return STATUS_UNSUCCESSFUL;
                }
                OutPfns[i + (UINT64)k] = (pte & 0x0000FFFFFFFFF000ULL) >> 12;
            }
        }
        i += (UINT64)chunk;
    }
    QcSmmuSpinLockRelease(&Pt->Lock, irql);
    return STATUS_SUCCESS;
}

/* ==================== Domain <-> PageTable Binding (TTBR0 Low + TTBR1 High) ==================== */

static void pt_add_bound_domain(QCSMMU_PAGETABLE *Pt, QCSMMU_DOMAIN *Dom) {
    KIRQL irql = QcSmmuSpinLockAcquire(&Pt->Lock);
    for (UINT32 i = 0; i < Pt->BoundCount; i++) {
        if (Pt->BoundDomains[i] == Dom) {
            QcSmmuSpinLockRelease(&Pt->Lock, irql);
            return;
        }
    }
    if (Pt->BoundCount < QCSMMU_MAX_BOUND_CBS) {
        Pt->BoundDomains[Pt->BoundCount++] = Dom;
    }
    QcSmmuSpinLockRelease(&Pt->Lock, irql);
}

static void pt_remove_bound_domain(QCSMMU_PAGETABLE *Pt, QCSMMU_DOMAIN *Dom) {
    KIRQL irql = QcSmmuSpinLockAcquire(&Pt->Lock);
    for (UINT32 i = 0; i < Pt->BoundCount; i++) {
        if (Pt->BoundDomains[i] == Dom) {
            Pt->BoundDomains[i] = Pt->BoundDomains[Pt->BoundCount - 1U];
            Pt->BoundDomains[Pt->BoundCount - 1U] = NULL;
            Pt->BoundCount--;
            break;
        }
    }
    QcSmmuSpinLockRelease(&Pt->Lock, irql);
}

static void build_domain_hw_cfg(QCSMMU_DOMAIN *Dom, BOOLEAN TranslationEnabled, QCSMMU_CB_HW_CONFIG *Cfg) {
    if (!TranslationEnabled) {
        Cfg->Ttbr0              = 0ULL;
        Cfg->Ttbr1              = 0ULL;
        Cfg->Mair0              = QCSMMU_ARM64_MAIR0_VALUE;
        Cfg->Mair1              = QCSMMU_ARM64_MAIR1_VALUE;
        Cfg->InputSize0         = 32U;
        Cfg->InputSize1         = 32U;
        Cfg->CoherentTableWalks = Dom->ParentCtx ? Dom->ParentCtx->IoCoherentPtw : 1;
        Cfg->TranslationEnabled = 0;
        return;
    }
    BOOLEAN low_ok  = (Dom->LowPt  && Dom->LowPt->Magic  == QCSMMU_PT_MAGIC && Dom->LowPt->RootPage)  ? 1 : 0;
    BOOLEAN high_ok = (Dom->HighPt && Dom->HighPt->Magic == QCSMMU_PT_MAGIC && Dom->HighPt->RootPage) ? 1 : 0;
    Cfg->Ttbr0              = low_ok  ? Dom->LowPt->RootPage->Pa  : 0ULL;
    Cfg->Ttbr1              = high_ok ? Dom->HighPt->RootPage->Pa : 0ULL;
    Cfg->Mair0              = QCSMMU_ARM64_MAIR0_VALUE;
    Cfg->Mair1              = QCSMMU_ARM64_MAIR1_VALUE;
    Cfg->InputSize0         = low_ok  ? Dom->LowPt->InputSize  : 32U;
    Cfg->InputSize1         = high_ok ? Dom->HighPt->InputSize : 32U;
    Cfg->CoherentTableWalks = Dom->ParentCtx ? Dom->ParentCtx->IoCoherentPtw : 1;
    Cfg->TranslationEnabled = 1;
}

NTSTATUS QcSmmuPtBindDomain(QCSMMU_DOMAIN *Dom, QCSMMU_PAGETABLE *Pt) {
    if (!Dom || !Pt || Pt->Magic != QCSMMU_PT_MAGIC || !Dom->ParentCtx) return STATUS_INVALID_PARAMETER;

    QCSMMU_CB_HW_CONFIG cfg;
    KIRQL irql = QcSmmuSpinLockAcquire(&Dom->Lock);
    if (Pt->PtRange == SMMU_PT_HIGH_RANGE) {
        if (Dom->HighPt != NULL && Dom->HighPt != Dom->ParentCtx->DefaultEmptyPt) {
            QcSmmuSpinLockRelease(&Dom->Lock, irql);
            return STATUS_UNSUCCESSFUL;
        }
        Dom->HighPt = Pt;
    } else {
        if (Dom->LowPt != NULL && Dom->LowPt != Dom->ParentCtx->DefaultEmptyPt) {
            QcSmmuSpinLockRelease(&Dom->Lock, irql);
            return STATUS_UNSUCCESSFUL;
        }
        Dom->LowPt = Pt;
    }
    build_domain_hw_cfg(Dom, 1, &cfg);
    QcSmmuSpinLockRelease(&Dom->Lock, irql);

    NTSTATUS st = QcSmmuHwAttachAndConfigure(Dom, &cfg);

    irql = QcSmmuSpinLockAcquire(&Dom->Lock);
    if (st < 0) {
        if (Pt->PtRange == SMMU_PT_HIGH_RANGE) {
            if (Dom->HighPt == Pt) Dom->HighPt = NULL;
        } else {
            if (Dom->LowPt == Pt) Dom->LowPt = NULL;
        }
        QcSmmuSpinLockRelease(&Dom->Lock, irql);
        return st;
    }
    Dom->Status = SMMU_DOMAIN_ATTACHED;
    QcSmmuSpinLockRelease(&Dom->Lock, irql);

    pt_add_bound_domain(Pt, Dom);
    return STATUS_SUCCESS;
}

NTSTATUS QcSmmuPtUnbindDomain(QCSMMU_DOMAIN *Dom, QCSMMU_PAGETABLE *Pt) {
    if (!Dom || !Pt || !Dom->ParentCtx) return STATUS_INVALID_PARAMETER;

    pt_remove_bound_domain(Pt, Dom);

    QCSMMU_CB_HW_CONFIG cfg;
    BOOLEAN any_bound = 0;
    KIRQL irql = QcSmmuSpinLockAcquire(&Dom->Lock);
    if (Dom->LowPt == Pt) {
        Dom->LowPt = NULL;
    } else if (Dom->HighPt == Pt) {
        Dom->HighPt = NULL;
    } else {
        QcSmmuSpinLockRelease(&Dom->Lock, irql);
        return STATUS_INVALID_PARAMETER;
    }

    any_bound = (Dom->LowPt != NULL && Dom->LowPt != Dom->ParentCtx->DefaultEmptyPt) ||
                (Dom->HighPt != NULL && Dom->HighPt != Dom->ParentCtx->DefaultEmptyPt);
    if (any_bound) {
        build_domain_hw_cfg(Dom, 1, &cfg);
    }
    QcSmmuSpinLockRelease(&Dom->Lock, irql);

    if (any_bound) {
        (void)QcSmmuHwReconfigure(Dom, &cfg);
    } else {
        (void)QcSmmuHwDetach(Dom);
        irql = QcSmmuSpinLockAcquire(&Dom->Lock);
        if ((Dom->LowPt == NULL || Dom->LowPt == Dom->ParentCtx->DefaultEmptyPt) &&
            (Dom->HighPt == NULL || Dom->HighPt == Dom->ParentCtx->DefaultEmptyPt)) {
            Dom->Status = SMMU_DOMAIN_DETACHED;
        }
        QcSmmuSpinLockRelease(&Dom->Lock, irql);
    }
    return STATUS_SUCCESS;
}

NTSTATUS QcSmmuPtSetDomainPassThrough(QCSMMU_DOMAIN *Dom, BOOLEAN EnablePassThrough) {
    if (!Dom || !Dom->ParentCtx) return STATUS_INVALID_PARAMETER;

    QCSMMU_CB_HW_CONFIG cfg;
    KIRQL irql = QcSmmuSpinLockAcquire(&Dom->Lock);
    if (Dom->Status == SMMU_DOMAIN_DETACHED) {
        QcSmmuSpinLockRelease(&Dom->Lock, irql);
        return STATUS_SUCCESS;
    }
    build_domain_hw_cfg(Dom, EnablePassThrough ? 0 : 1, &cfg);
    QcSmmuSpinLockRelease(&Dom->Lock, irql);

    NTSTATUS st = QcSmmuHwReconfigure(Dom, &cfg);
    if (st >= 0) {
        irql = QcSmmuSpinLockAcquire(&Dom->Lock);
        if (Dom->Status != SMMU_DOMAIN_DETACHED) {
            Dom->Status = EnablePassThrough ? SMMU_DOMAIN_ATTACHED_IN_PASSTHROUGH : SMMU_DOMAIN_ATTACHED;
        }
        QcSmmuSpinLockRelease(&Dom->Lock, irql);
    }
    return st;
}
