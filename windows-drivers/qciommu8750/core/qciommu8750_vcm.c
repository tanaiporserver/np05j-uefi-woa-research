/*
 * qciommu8750_vcm.c — Native VCM, Virtual Memory Allocator, Bounds, Reservations, & 47-Slot ABI
 *
 * Exact behavioral parity with stock qciommu8480.sys (Vcm.obj, VcmExportApi.obj, VcmManagement.obj):
 *   - AlignPow -> align_bytes = (1ULL << AlignPow) * 0x400ULL (0x14005e538..0x14005e55c)
 *   - VcmReserve default AlignPow = 2 (4KB); VcmCreateBound AlignPow = 10 (1MB)
 *   - VcmCreate Barker = 0x01020304, Res Barker = 0x04030201, Bound = 0x02040608, Avcm = 0x05060708
 *   - Guard page (+4KB VA when (attr >> 10) & 1 and EnableGuardPages != 0)
 *   - Ghost page backfill (VcmBackFill / VcmBackUnfill)
 *   - Partial map/unmap (VcmPartialBackUnback, requires res attr bit 11)
 *   - Bounds (VcmCreateBound / VcmReserve*InBound / VcmBackInBound / VcmUnbackInBound)
 */
#include "../include/qciommu8750_internal.h"

/* ==================== MDL Helpers (Kernel vs Host Test) ==================== */

static UINT64 mdl_get_page_count(PMDL Mdl) {
    if (!Mdl) return 0ULL;
#ifdef QCIOMMU8750_HOST_TEST
    UINT64 off = ((UINT64)(uintptr_t)Mdl->StartVa + (UINT64)Mdl->ByteOffset) & 0xFFFULL;
    return (off + (UINT64)Mdl->ByteCount + 0xFFFULL) >> 12;
#else
    UINT64 off = ((UINT64)(ULONG_PTR)MmGetMdlVirtualAddress(Mdl)) & 0xFFFULL;
    return (off + (UINT64)MmGetMdlByteCount(Mdl) + 0xFFFULL) >> 12;
#endif
}

static UINT64 *mdl_get_pfn_array(PMDL Mdl) {
#ifdef QCIOMMU8750_HOST_TEST
    return (UINT64 *)(void *)(Mdl + 1);
#else
    return (UINT64 *)MmGetMdlPfnArray(Mdl);
#endif
}

/* ==================== Doubly-Linked Virtual Memory Interval Allocator ==================== */

static QCIOMMU_VIRTMEM_BLK *vm_init(UINT64 StartAddr, UINT64 Len) {
    if (Len == 0ULL) return NULL;
    QCIOMMU_VIRTMEM_BLK *blk = (QCIOMMU_VIRTMEM_BLK *)QcIommuAllocZero(sizeof(QCIOMMU_VIRTMEM_BLK));
    if (!blk) return NULL;
    blk->VirtAddr = StartAddr;
    blk->Size     = Len;
    blk->Status   = QCIOMMU_VM_FREE;
    return blk;
}

static void vm_deinit(QCIOMMU_VIRTMEM_BLK *Head) {
    QCIOMMU_VIRTMEM_BLK *cur = Head;
    while (cur) {
        QCIOMMU_VIRTMEM_BLK *nxt = cur->Next;
        QcIommuFree(cur);
        cur = nxt;
    }
}

static BOOLEAN vm_has_active_reservation(const QCIOMMU_VIRTMEM_BLK *Head) {
    for (const QCIOMMU_VIRTMEM_BLK *cur = Head; cur != NULL; cur = cur->Next) {
        if (cur->Status != QCIOMMU_VM_FREE) return 1;
    }
    return 0;
}

static UINT64 vm_align_pow_to_bytes(UINT32 AlignPow) {
    /* Exact observed formula from VcmManagementVirtmemAlloc (0x14005e538..0x14005e55c) */
    if (AlignPow >= 22U) return 0ULL;
    UINT64 bytes = (1ULL << AlignPow) * 0x400ULL;
    if (bytes < 0x1000ULL) bytes = 0x1000ULL;
    return bytes;
}

static BOOLEAN vm_alloc(QCIOMMU_VIRTMEM_BLK **HeadPtr, UINT64 Size, QCIOMMU_RES *Res,
                        UINT32 AlignPow, BOOLEAN IsBound, UINT64 *OutVa)
{
    if (!HeadPtr || !(*HeadPtr) || Size == 0ULL || !OutVa) return 0;
    UINT64 align = vm_align_pow_to_bytes(AlignPow);
    if (align == 0ULL) return 0;

    for (QCIOMMU_VIRTMEM_BLK *cur = *HeadPtr; cur != NULL; cur = cur->Next) {
        if (cur->Status != QCIOMMU_VM_FREE || cur->Size < Size) continue;

        UINT64 aligned = (cur->VirtAddr + align - 1ULL) & ~(align - 1ULL);
        if (aligned < cur->VirtAddr) continue; /* overflow */
        UINT64 prefix = aligned - cur->VirtAddr;
        if (prefix > cur->Size || (cur->Size - prefix) < Size) continue;
        UINT64 suffix = (cur->Size - prefix) - Size;

        /* Prepend free prefix if needed */
        if (prefix > 0ULL) {
            QCIOMMU_VIRTMEM_BLK *pre = (QCIOMMU_VIRTMEM_BLK *)QcIommuAllocZero(sizeof(QCIOMMU_VIRTMEM_BLK));
            if (!pre) return 0;
            pre->VirtAddr = cur->VirtAddr;
            pre->Size     = prefix;
            pre->Status   = QCIOMMU_VM_FREE;
            pre->Prev     = cur->Prev;
            pre->Next     = cur;
            if (cur->Prev) cur->Prev->Next = pre;
            else *HeadPtr = pre;
            cur->Prev     = pre;
            cur->VirtAddr = aligned;
            cur->Size    -= prefix;
        }

        /* Append free suffix if needed */
        if (suffix > 0ULL) {
            QCIOMMU_VIRTMEM_BLK *suf = (QCIOMMU_VIRTMEM_BLK *)QcIommuAllocZero(sizeof(QCIOMMU_VIRTMEM_BLK));
            if (!suf) return 0;
            suf->VirtAddr = cur->VirtAddr + Size;
            suf->Size     = suffix;
            suf->Status   = QCIOMMU_VM_FREE;
            suf->Prev     = cur;
            suf->Next     = cur->Next;
            if (cur->Next) cur->Next->Prev = suf;
            cur->Next = suf;
            cur->Size = Size;
        }

        cur->Status  = QCIOMMU_VM_RESERVED;
        cur->IsBound = IsBound;
        cur->Res     = Res;
        *OutVa = cur->VirtAddr;
        return 1;
    }
    return 0;
}

static BOOLEAN vm_alloc_at(QCIOMMU_VIRTMEM_BLK **HeadPtr, UINT64 ReqVa, UINT64 Size,
                           QCIOMMU_RES *Res, UINT64 *OutVa)
{
    if (!HeadPtr || !(*HeadPtr) || Size == 0ULL || !OutVa) return 0;
    UINT64 req_end = ReqVa + Size;
    if (req_end < ReqVa) return 0;

    for (QCIOMMU_VIRTMEM_BLK *cur = *HeadPtr; cur != NULL; cur = cur->Next) {
        if (cur->Status != QCIOMMU_VM_FREE) continue;
        UINT64 blk_end = cur->VirtAddr + cur->Size;
        if (ReqVa < cur->VirtAddr || req_end > blk_end) continue;

        UINT64 prefix = ReqVa - cur->VirtAddr;
        UINT64 suffix = blk_end - req_end;

        if (prefix > 0ULL) {
            QCIOMMU_VIRTMEM_BLK *pre = (QCIOMMU_VIRTMEM_BLK *)QcIommuAllocZero(sizeof(QCIOMMU_VIRTMEM_BLK));
            if (!pre) return 0;
            pre->VirtAddr = cur->VirtAddr;
            pre->Size     = prefix;
            pre->Status   = QCIOMMU_VM_FREE;
            pre->Prev     = cur->Prev;
            pre->Next     = cur;
            if (cur->Prev) cur->Prev->Next = pre;
            else *HeadPtr = pre;
            cur->Prev     = pre;
            cur->VirtAddr = ReqVa;
            cur->Size    -= prefix;
        }

        if (suffix > 0ULL) {
            QCIOMMU_VIRTMEM_BLK *suf = (QCIOMMU_VIRTMEM_BLK *)QcIommuAllocZero(sizeof(QCIOMMU_VIRTMEM_BLK));
            if (!suf) return 0;
            suf->VirtAddr = req_end;
            suf->Size     = suffix;
            suf->Status   = QCIOMMU_VM_FREE;
            suf->Prev     = cur;
            suf->Next     = cur->Next;
            if (cur->Next) cur->Next->Prev = suf;
            cur->Next = suf;
            cur->Size = Size;
        }

        cur->Status  = QCIOMMU_VM_RESERVED;
        cur->IsBound = 0;
        cur->Res     = Res;
        *OutVa = cur->VirtAddr;
        return 1;
    }
    return 0;
}

static BOOLEAN vm_free(QCIOMMU_VIRTMEM_BLK **HeadPtr, UINT64 Va) {
    if (!HeadPtr || !(*HeadPtr)) return 0;
    for (QCIOMMU_VIRTMEM_BLK *cur = *HeadPtr; cur != NULL; cur = cur->Next) {
        if (cur->VirtAddr != Va) continue;
        if (cur->Status == QCIOMMU_VM_FREE) return 0;

        cur->Status  = QCIOMMU_VM_FREE;
        cur->IsBound = 0;
        cur->Res     = NULL;

        /* Coalesce with next free block */
        if (cur->Next && cur->Next->Status == QCIOMMU_VM_FREE) {
            QCIOMMU_VIRTMEM_BLK *nxt = cur->Next;
            cur->Size += nxt->Size;
            cur->Next  = nxt->Next;
            if (nxt->Next) nxt->Next->Prev = cur;
            QcIommuFree(nxt);
        }
        /* Coalesce with previous free block */
        if (cur->Prev && cur->Prev->Status == QCIOMMU_VM_FREE) {
            QCIOMMU_VIRTMEM_BLK *prv = cur->Prev;
            prv->Size += cur->Size;
            prv->Next  = cur->Next;
            if (cur->Next) cur->Next->Prev = prv;
            QcIommuFree(cur);
        }
        return 1;
    }
    return 0;
}

static QCIOMMU_RES *vm_find_res(const QCIOMMU_VIRTMEM_BLK *Head, UINT64 DevAddr) {
    for (const QCIOMMU_VIRTMEM_BLK *cur = Head; cur != NULL; cur = cur->Next) {
        if (cur->Status != QCIOMMU_VM_FREE && cur->Res != NULL &&
            DevAddr >= cur->VirtAddr && DevAddr < (cur->VirtAddr + cur->Size)) {
            return cur->Res;
        }
    }
    return NULL;
}

static void vm_set_status(QCIOMMU_VIRTMEM_BLK *Head, UINT64 Va, QCIOMMU_VM_BLK_STATUS Status) {
    for (QCIOMMU_VIRTMEM_BLK *cur = Head; cur != NULL; cur = cur->Next) {
        if (cur->VirtAddr == Va) {
            cur->Status = Status;
            return;
        }
    }
}

/* ==================== Attribute Validation (Observed: FUN_1400396e0 / 3ab48) ==================== */

static BOOLEAN is_valid_vcm_attrib(UINT32 Attr) {
    /* At most 1 ACVM bit in {bit2=0x4, bit3=0x8, bit4=0x10, bit5=0x20, bit6=0x40} */
    UINT32 count = 0U;
    for (UINT32 m = 4U; m <= 0x40U; m <<= 1) {
        if ((Attr & m) != 0U) count++;
    }
    return count < 2U;
}

static BOOLEAN is_sum_within_49bit(UINT64 Start, UINT64 Len) {
    if (Len == 0ULL || Start + Len < Start) return 0;
    return (Start + Len) <= (1ULL << 49);
}

static BOOLEAN is_valid_ctx(PVOID Context) {
    QCIOMMU_DEVICE_CTX *ctx = (QCIOMMU_DEVICE_CTX *)Context;
    return (ctx != NULL &&
            ctx->BarkerFront == QCIOMMU_CONFIG_BARKER_FRONT &&
            ctx->BarkerBack  == QCIOMMU_CONFIG_BARKER_BACK);
}

/* ==================== Domain Initialization & Cleanup ==================== */

NTSTATUS QcIommuInitDomains(QCIOMMU_DEVICE_CTX *Ctx) {
    if (!Ctx) return STATUS_INVALID_PARAMETER;

    for (UINT32 i = 0; i < SM8750_ARID_PROFILE_COUNT; i++) {
        QCIOMMU_DOMAIN *dom = &Ctx->Domains[i];
        dom->Magic      = 0x444F4D37U; /* 'DOM7' */
        dom->Profile    = &g_Sm8750AridProfiles[i];
        dom->ParentCtx  = Ctx;
        dom->Status     = SMMU_DOMAIN_DETACHED;
        dom->CbIndex    = -1;
        for (UINT32 s = 0; s < QCIOMMU_DOM_MAX_SMRS; s++) dom->SmrSlots[s] = -1;
        QcIommuSpinLockInit(&dom->Lock);
    }

    /* Allocate shared 4KB zeroed Ghost Page for VcmBackFill */
    Ctx->GhostPageVa = QcIommuAllocPhysPage(&Ctx->GhostPagePa);
    if (!Ctx->GhostPageVa) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* Allocate shared DefaultEmptyPt */
    NTSTATUS st = QcIommuPtAlloc(Ctx, 0ULL, 0x2000000ULL, SMMU_PT_LOW_RANGE, 0, &Ctx->DefaultEmptyPt);
    if (st < 0) {
        QcIommuFreePhysPage(Ctx->GhostPageVa);
        Ctx->GhostPageVa = NULL;
        Ctx->GhostPagePa = 0ULL;
        return st;
    }
    return STATUS_SUCCESS;
}

void QcIommuCleanupDomains(QCIOMMU_DEVICE_CTX *Ctx) {
    if (!Ctx) return;
    for (UINT32 i = 0; i < SM8750_ARID_PROFILE_COUNT; i++) {
        QCIOMMU_DOMAIN *dom = &Ctx->Domains[i];
        KIRQL irql = QcIommuSpinLockAcquire(&dom->Lock);
        if (dom->AttachedHw) {
            QcIommuHwDetach(dom);
        }
        dom->LowPt  = NULL;
        dom->HighPt = NULL;
        dom->Status = SMMU_DOMAIN_DETACHED;
        QcIommuSpinLockRelease(&dom->Lock, irql);
    }
    if (Ctx->DefaultEmptyPt) {
        QcIommuPtFree(Ctx->DefaultEmptyPt);
        Ctx->DefaultEmptyPt = NULL;
    }
    if (Ctx->GhostPageVa) {
        QcIommuFreePhysPage(Ctx->GhostPageVa);
        Ctx->GhostPageVa = NULL;
        Ctx->GhostPagePa = 0ULL;
    }
}

NTSTATUS QcIommuSetMdpPassThrough(QCIOMMU_DEVICE_CTX *Ctx, BOOLEAN EnablePassThrough) {
    if (!Ctx) return STATUS_INVALID_PARAMETER;
    for (UINT32 i = 0; i < SM8750_ARID_PROFILE_COUNT; i++) {
        if (Ctx->Domains[i].Profile && Ctx->Domains[i].Profile->AridBase == Ctx->MdpArid) {
            return QcIommuPtSetDomainPassThrough(&Ctx->Domains[i], EnablePassThrough);
        }
    }
    return STATUS_SUCCESS;
}

/* ==================== All 47 SMMU_DRIVER_INTERFACE_2 Export Functions ==================== */

static NTSTATUS ApiSmmuSetState(PVOID Context, BOOLEAN Enable) {
    (void)Context; (void)Enable;
    return STATUS_NOT_SUPPORTED; /* Exact qciommu8480 0x140055350 parity */
}

static NTSTATUS ApiSmmuSetPowerState(PVOID Context, BOOLEAN On, SMMU_E_CLIENT_ID ClientId) {
    (void)Context; (void)On; (void)ClientId;
    return STATUS_NOT_SUPPORTED; /* Exact qciommu8480 0x140055380 parity */
}

static NTSTATUS ApiSmmuGetContextBankConfig(PVOID Context, SMMU_E_CLIENT_ID ClientId, PSMMU_CB_INFO_PACK Pack) {
    (void)Context; (void)ClientId; (void)Pack;
    return STATUS_NOT_SUPPORTED; /* Exact qciommu8480 0x1400553b0 parity */
}

static NTSTATUS ApiSmmuRegisterIsr(PVOID Context, SMMU_E_CLIENT_ID ClientId, PFN_SMMU_ISR_CB Isr, PVOID ClientCtx) {
    (void)Context; (void)ClientId; (void)Isr; (void)ClientCtx;
    return STATUS_NOT_SUPPORTED;
}

static NTSTATUS ApiSmmuUnregisterIsr(PVOID Context, SMMU_E_CLIENT_ID ClientId) {
    if (!is_valid_ctx(Context) || (UINT32)ClientId >= (UINT32)SMMU_E_CLIENT_ID_MAX) {
        return STATUS_INVALID_PARAMETER;
    }
    QCIOMMU_DEVICE_CTX *ctx = (QCIOMMU_DEVICE_CTX *)Context;
    ctx->FaultCallbacks[(UINT32)ClientId].Callback  = NULL;
    ctx->FaultCallbacks[(UINT32)ClientId].ClientCtx = NULL;
    return STATUS_SUCCESS;
}

static NTSTATUS ApiIommuRegisterFaultCallBack(PVOID Context, SMMU_E_CLIENT_ID ClientId,
                                              PFN_IOMMU_FAULT_CB Callback, PVOID ClientCtx)
{
    if (!is_valid_ctx(Context) || (UINT32)ClientId >= (UINT32)SMMU_E_CLIENT_ID_MAX) {
        return STATUS_INVALID_PARAMETER;
    }
    QCIOMMU_DEVICE_CTX *ctx = (QCIOMMU_DEVICE_CTX *)Context;
    ctx->FaultCallbacks[(UINT32)ClientId].Callback  = Callback;
    ctx->FaultCallbacks[(UINT32)ClientId].ClientCtx = ClientCtx;
    return STATUS_SUCCESS;
}

static NTSTATUS ApiSmmuTestTranslation(UINT64 Handle, UINT32 Flags, UINT64 Va, UINT64 *PaOut, UINT32 *StatusOut) {
    (void)Handle; (void)Flags; (void)Va; (void)PaOut; (void)StatusOut;
    return STATUS_NOT_SUPPORTED;
}

static NTSTATUS ApiSmmuSetPRRCfg(PVOID Context, UINT64 Value) {
    (void)Context; (void)Value;
    return STATUS_NOT_SUPPORTED;
}

static NTSTATUS ApiSmmuUnsetPRRCfg(PVOID Context) {
    (void)Context;
    return STATUS_NOT_SUPPORTED;
}

static BOOLEAN ApiIsMSFTHyperVEnabled(void) {
    return 1; /* Exact qciommu8480 0x140055720 parity — directs clients to IommuGetARIDConfig */
}

/* Exact parity with SmmuInternalGetARIDInfo (0x140028fb8, ev_8a5101be...) */
static NTSTATUS ApiIommuGetARIDConfig(PVOID Context, SMMU_E_CLIENT_ID ClientId,
                                      PDEVICE_OBJECT Pdo, PSMMU_ARID_INFO_PACK Pack)
{
    if (!is_valid_ctx(Context) || !Pack) return STATUS_INVALID_PARAMETER;
    QCIOMMU_DEVICE_CTX *ctx = (QCIOMMU_DEVICE_CTX *)Context;

    UINT8 *p = (UINT8 *)Pack;
    for (SIZE_T i = 0; i < sizeof(SMMU_ARID_INFO_PACK); i++) p[i] = 0;

    for (UINT32 i = 0; i < SM8750_ARID_PROFILE_COUNT; i++) {
        QCIOMMU_DOMAIN *dom = &ctx->Domains[i];
        if (dom->Profile->ClientId != ClientId) continue;
        if (Pack->Count >= SMMU_MAX_ARID_PACK_COUNT) break;

        dom->ClientPdo = Pdo;
        SMMU_ARID_INFO *ent = &Pack->SmmuARIDInfo[Pack->Count];
        ent->ARIDBase       = dom->Profile->AridBase;
        ent->SmmuARIDHandle = (UINT64)(uintptr_t)dom;
        ent->eACVM          = dom->Profile->Acvm;
        Pack->Count++;
    }
    return (Pack->Count > 0ULL) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

/* Exact parity with VcmInternalCreate (0x14003ad78, ev_436ab53e...) */
static UINT64 ApiVcmCreate(UINT64 StartAddr, UINT64 Len, UINT32 Attr) {
    QCIOMMU_DEVICE_CTX *ctx = g_QcIommuCtx;
    if (!ctx || !is_valid_vcm_attrib(Attr) || !is_sum_within_49bit(StartAddr, Len)) {
        return 0ULL;
    }

    QCIOMMU_VCM *vcm = (QCIOMMU_VCM *)QcIommuAllocZero(sizeof(QCIOMMU_VCM));
    if (!vcm) return 0ULL;

    vcm->VirtMemHead = vm_init(StartAddr, Len);
    if (!vcm->VirtMemHead) {
        QcIommuFree(vcm);
        return 0ULL;
    }

    vcm->VcmBarker       = QCIOMMU_VCM_BARKER;
    vcm->AssocStatus     = 0U; /* deassoc */
    vcm->PageTableStatus = 1U; /* notexist */
    vcm->PageTable       = NULL;
    vcm->VcmStartAddr    = StartAddr;
    vcm->Len             = Len;
    vcm->Attr            = ctx->EnablePtCaching ? (Attr | VCM_CREATE_ATTR_PT_CACHED) : (Attr & ~VCM_CREATE_ATTR_PT_CACHED);
    vcm->ParentCtx       = ctx;
    QcIommuSpinLockInit(&vcm->Lock);

    QcIommuAtomicInc(&ctx->ActiveVcmCount);
    return (UINT64)(uintptr_t)vcm;
}

static NTSTATUS ApiVcmFree(UINT64 VcmHandle) {
    QCIOMMU_VCM *vcm = (QCIOMMU_VCM *)(uintptr_t)VcmHandle;
    if (!vcm || vcm->VcmBarker != QCIOMMU_VCM_BARKER) return STATUS_INVALID_PARAMETER;

    KIRQL irql = QcIommuSpinLockAcquire(&vcm->Lock);
    if (vcm->VcmBarker != QCIOMMU_VCM_BARKER ||
        vcm->AvcmCount > 0U ||
        vm_has_active_reservation(vcm->VirtMemHead)) {
        QcIommuSpinLockRelease(&vcm->Lock, irql);
        return STATUS_UNSUCCESSFUL;
    }

    QCIOMMU_DEVICE_CTX  *ctx = vcm->ParentCtx;
    QCIOMMU_PAGETABLE   *pt  = vcm->PageTable;
    QCIOMMU_VIRTMEM_BLK *vm  = vcm->VirtMemHead;
    vcm->PageTable   = NULL;
    vcm->VirtMemHead = NULL;
    vcm->VcmBarker   = 0U;
    QcIommuSpinLockRelease(&vcm->Lock, irql);

    if (pt) {
        QcIommuPtFree(pt);
    }
    vm_deinit(vm);
    QcIommuFree(vcm);
    if (ctx) QcIommuAtomicDec(&ctx->ActiveVcmCount);
    return STATUS_SUCCESS;
}

static UINT64 vcm_reserve_common(QCIOMMU_VCM *Vcm, QCIOMMU_BOUND *Bound,
                                 UINT64 Len, UINT32 AlignPow, UINT64 ReqVa, BOOLEAN FixedVa, UINT32 Attr)
{
    if (!Vcm || Vcm->VcmBarker != QCIOMMU_VCM_BARKER) return 0ULL;
    if (Vcm->AssocStatus != 1U || !Vcm->PageTable || Len == 0ULL) return 0ULL;
    if (Bound && (Bound->Attr & VCM_BOUND_ATTR_BACK_IN_BOUND) != 0U) return 0ULL;
    if (FixedVa && (ReqVa & 0x3FFULL) != 0ULL) return 0ULL;
    if (!FixedVa && AlignPow >= 22U) return 0ULL;

    if (Len > ((1ULL << 49) - 0x2000ULL)) return 0ULL;
    UINT64 aligned_len = (Len + 0xFFFULL) & ~0xFFFULL;
    if (aligned_len == 0ULL || aligned_len < Len) return 0ULL;
    BOOLEAN add_guard  = ((Attr & VCM_RES_ATTR_GUARD_PAGE) != 0U &&
                          Vcm->ParentCtx && Vcm->ParentCtx->EnableGuardPages) ? 1 : 0;
    UINT64 alloc_len   = aligned_len + (add_guard ? 0x1000ULL : 0ULL);
    if (alloc_len < aligned_len) return 0ULL;

    QCIOMMU_RES *res = (QCIOMMU_RES *)QcIommuAllocZero(sizeof(QCIOMMU_RES));
    if (!res) return 0ULL;

    QCIOMMU_VIRTMEM_BLK **head_ptr = Bound ? &Bound->VirtMemHead : &Vcm->VirtMemHead;

    KIRQL irql = QcIommuSpinLockAcquire(&Vcm->Lock);
    UINT64 va = 0ULL;
    BOOLEAN ok = FixedVa ? vm_alloc_at(head_ptr, ReqVa & ~0xFFFULL, alloc_len, res, &va)
                         : vm_alloc(head_ptr, alloc_len, res, AlignPow, 0, &va);
    QcIommuSpinLockRelease(&Vcm->Lock, irql);

    if (!ok) {
        QcIommuFree(res);
        return 0ULL;
    }

    /* Skip redundant PT pre-reservation when Bound already pre-reserved PT (matches 0x14004ab98) */
    if (!Bound || (Bound->Attr & VCM_BOUND_ATTR_PRE_RESERVE_PT) == 0U) {
        NTSTATUS st = QcIommuPtReserveRange(Vcm->PageTable, va, aligned_len);
        if (st < 0) {
            irql = QcIommuSpinLockAcquire(&Vcm->Lock);
            vm_free(head_ptr, va);
            QcIommuSpinLockRelease(&Vcm->Lock, irql);
            QcIommuFree(res);
            return 0ULL;
        }
    }

    res->ResBarker = QCIOMMU_RES_BARKER;
    res->Vcm       = Vcm;
    res->Bound     = Bound;
    res->Addr      = va;
    res->Size      = aligned_len;
    res->AllocSize = alloc_len;
    res->Attr      = Attr;
    res->Status    = 0U;

    if (Vcm->ParentCtx) QcIommuAtomicInc(&Vcm->ParentCtx->ActiveResCount);
    return (UINT64)(uintptr_t)res;
}

static UINT64 ApiVcmReserve(UINT64 VcmHandle, UINT64 Len, UINT32 Attr) {
    return vcm_reserve_common((QCIOMMU_VCM *)(uintptr_t)VcmHandle, NULL, Len, 2U, 0ULL, 0, Attr);
}

static UINT64 ApiVcmReserveAligned(UINT64 VcmHandle, UINT64 Len, UINT32 AlignPow, UINT32 Attr) {
    return vcm_reserve_common((QCIOMMU_VCM *)(uintptr_t)VcmHandle, NULL, Len, AlignPow, 0ULL, 0, Attr);
}

/* Exact stock qciommu8480!VcmInternalReserveAt (0x14003e860) ABI: (VcmHandle, Len, Va, Attr) */
static UINT64 ApiVcmReserveAt(UINT64 VcmHandle, UINT64 Len, UINT64 Va, UINT32 Attr) {
    return vcm_reserve_common((QCIOMMU_VCM *)(uintptr_t)VcmHandle, NULL, Len, 2U, Va, 1, Attr);
}

static NTSTATUS ApiVcmUnreserve(UINT64 ResHandle) {
    QCIOMMU_RES *res = (QCIOMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCIOMMU_RES_BARKER || !res->Vcm) return STATUS_INVALID_PARAMETER;
    QCIOMMU_VCM *vcm = res->Vcm;

    if (res->Status == 1U || res->BackFilled) {
        QcIommuPtUnmapRange(vcm->PageTable, res->Addr, res->Size);
        res->Status     = 0U;
        res->BackFilled = 0;
    }
    QcIommuPtUnreserveRange(vcm->PageTable, res->Addr, res->Size);

    QCIOMMU_VIRTMEM_BLK **head_ptr = res->Bound ? &res->Bound->VirtMemHead : &vcm->VirtMemHead;
    KIRQL irql = QcIommuSpinLockAcquire(&vcm->Lock);
    vm_free(head_ptr, res->Addr);
    QcIommuSpinLockRelease(&vcm->Lock, irql);

    res->ResBarker = 0U;
    QcIommuFree(res);
    if (vcm->ParentCtx) QcIommuAtomicDec(&vcm->ParentCtx->ActiveResCount);
    return STATUS_SUCCESS;
}

static NTSTATUS ApiVcmSetReservationAttr(UINT64 ResHandle, UINT32 Attr) {
    QCIOMMU_RES *res = (QCIOMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCIOMMU_RES_BARKER || !res->Vcm) return STATUS_INVALID_PARAMETER;
    res->Attr = Attr;
    if (res->Status == 1U && res->Vcm->PageTable) {
        UINT32 pt_attr = QcIommuTranslateVcmAttrToPtAttr(Attr);
        return QcIommuPtSetAttrRange(res->Vcm->PageTable, res->Addr, res->Size, pt_attr);
    }
    return STATUS_SUCCESS;
}

static UINT32 ApiVcmGetReservationAttr(UINT64 ResHandle) {
    QCIOMMU_RES *res = (QCIOMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCIOMMU_RES_BARKER) return 0U;
    return res->Attr;
}

static NTSTATUS ApiVcmBack(UINT64 ResHandle, PMDL Mdl) {
    QCIOMMU_RES *res = (QCIOMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCIOMMU_RES_BARKER || !res->Vcm || !Mdl) return STATUS_INVALID_PARAMETER;
    if ((res->Attr & VCM_RES_ATTR_PARTIAL_MAP) != 0U) return STATUS_INVALID_PARAMETER;
    if (res->Status == 1U) return STATUS_INVALID_PARAMETER;

    UINT64 num_pages = mdl_get_page_count(Mdl);
    if (num_pages == 0ULL || (num_pages << 12) > res->Size) return STATUS_INVALID_PARAMETER;

    UINT32 pt_attr = QcIommuTranslateVcmAttrToPtAttr(res->Attr);
    NTSTATUS st = QcIommuPtMapPages(res->Vcm->PageTable, res->Addr, mdl_get_pfn_array(Mdl), num_pages, pt_attr);
    if (st < 0) return st;

    res->NumberOfBackingPages = num_pages;
    res->Status = 1U;
    KIRQL irql = QcIommuSpinLockAcquire(&res->Vcm->Lock);
    vm_set_status(res->Bound ? res->Bound->VirtMemHead : res->Vcm->VirtMemHead, res->Addr, QCIOMMU_VM_COMMITTED);
    QcIommuSpinLockRelease(&res->Vcm->Lock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS ApiVcmBackContiguous(UINT64 ResHandle, UINT64 PhysAddr, UINT64 Len) {
    QCIOMMU_RES *res = (QCIOMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCIOMMU_RES_BARKER || !res->Vcm) return STATUS_INVALID_PARAMETER;
    if ((res->Attr & VCM_RES_ATTR_PARTIAL_MAP) != 0U) return STATUS_INVALID_PARAMETER;
    if (res->Status == 1U || Len == 0ULL || Len > res->Size || (Len & 0xFFFULL) != 0ULL || (PhysAddr & 0xFFFULL) != 0ULL) {
        return STATUS_INVALID_PARAMETER;
    }

    UINT32 pt_attr = QcIommuTranslateVcmAttrToPtAttr(res->Attr);
    NTSTATUS st = QcIommuPtMapContiguous(res->Vcm->PageTable, res->Addr, PhysAddr, Len, pt_attr);
    if (st < 0) return st;

    res->NumberOfBackingPages = Len >> 12;
    res->Status = 1U;
    KIRQL irql = QcIommuSpinLockAcquire(&res->Vcm->Lock);
    vm_set_status(res->Bound ? res->Bound->VirtMemHead : res->Vcm->VirtMemHead, res->Addr, QCIOMMU_VM_COMMITTED);
    QcIommuSpinLockRelease(&res->Vcm->Lock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS ApiVcmUnback(UINT64 ResHandle) {
    QCIOMMU_RES *res = (QCIOMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCIOMMU_RES_BARKER || !res->Vcm) return STATUS_INVALID_PARAMETER;
    if (res->Status == 0U && !res->BackFilled) return STATUS_SUCCESS;

    NTSTATUS st = QcIommuPtUnmapRange(res->Vcm->PageTable, res->Addr, res->Size);
    res->NumberOfBackingPages = 0ULL;
    res->Status     = 0U;
    res->BackFilled = 0;
    KIRQL irql = QcIommuSpinLockAcquire(&res->Vcm->Lock);
    vm_set_status(res->Bound ? res->Bound->VirtMemHead : res->Vcm->VirtMemHead, res->Addr, QCIOMMU_VM_RESERVED);
    QcIommuSpinLockRelease(&res->Vcm->Lock, irql);
    return st;
}

static UINT64 ApiVcmAssoc(UINT64 VcmHandle, UINT64 DevHandle, UINT32 Attr) {
    QCIOMMU_VCM *vcm = (QCIOMMU_VCM *)(uintptr_t)VcmHandle;
    QCIOMMU_DOMAIN *dom = (QCIOMMU_DOMAIN *)(uintptr_t)DevHandle;
    if (!vcm || vcm->VcmBarker != QCIOMMU_VCM_BARKER || !dom || dom->Magic != 0x444F4D37U) {
        return 0ULL;
    }

    /* Check ACVM compatibility (matches FUN_140044d00: allow if bits match OR domain is HLOS=4) */
    if (((UINT32)dom->Profile->Acvm & vcm->Attr) == 0U && dom->Profile->Acvm != SMMU_E_ACVM_HLOS) {
        return 0ULL;
    }

    /* Lazy PageTable allocation on first VcmAssoc (exact FUN_140045864..458ac parity!),
     * serialized under vcm->Lock so concurrent VcmAssoc calls cannot leak or clobber PageTable. */
    KIRQL irql = QcIommuSpinLockAcquire(&vcm->Lock);
    BOOLEAN need_pt = (vcm->PageTableStatus != 0U || !vcm->PageTable) ? 1 : 0;
    QcIommuSpinLockRelease(&vcm->Lock, irql);

    if (need_pt) {
        SMMU_PAGETABLE_RANGE range = (Attr & VCM_ASSOC_ATTR_HIGH_RANGE) ? SMMU_PT_HIGH_RANGE : SMMU_PT_LOW_RANGE;
        BOOLEAN pt_cached = (vcm->Attr & VCM_CREATE_ATTR_PT_CACHED) ? 1 : 0;
        QCIOMMU_PAGETABLE *new_pt = NULL;
        NTSTATUS st = QcIommuPtAlloc(vcm->ParentCtx, vcm->VcmStartAddr, vcm->Len,
                                     range, pt_cached, &new_pt);
        if (st < 0) return 0ULL;

        QCIOMMU_PAGETABLE *drop_pt = NULL;
        irql = QcIommuSpinLockAcquire(&vcm->Lock);
        if (vcm->PageTableStatus != 0U || !vcm->PageTable) {
            vcm->PageTable       = new_pt;
            vcm->PageTableStatus = 0U; /* exist */
        } else {
            drop_pt = new_pt;
        }
        QcIommuSpinLockRelease(&vcm->Lock, irql);
        if (drop_pt) {
            QcIommuPtFree(drop_pt);
        }
    }

    QCIOMMU_AVCM *avcm = (QCIOMMU_AVCM *)QcIommuAllocZero(sizeof(QCIOMMU_AVCM));
    if (!avcm) return 0ULL;

    avcm->AvcmBarker = QCIOMMU_AVCM_BARKER;
    avcm->Vcm        = vcm;
    avcm->Domain     = dom;
    avcm->Attr       = Attr;
    avcm->Status     = 1U; /* inactive */

    irql = QcIommuSpinLockAcquire(&vcm->Lock);
    avcm->NextInVcm   = vcm->AvcmListHead;
    vcm->AvcmListHead = avcm;
    vcm->AvcmCount++;
    vcm->AssocStatus  = 1U; /* assoc */
    QcIommuSpinLockRelease(&vcm->Lock, irql);

    if (vcm->ParentCtx) QcIommuAtomicInc(&vcm->ParentCtx->ActiveAvcmCount);
    return (UINT64)(uintptr_t)avcm;
}

static NTSTATUS ApiVcmDeassoc(UINT64 AvcmHandle) {
    QCIOMMU_AVCM *avcm = (QCIOMMU_AVCM *)(uintptr_t)AvcmHandle;
    if (!avcm || avcm->AvcmBarker != QCIOMMU_AVCM_BARKER || !avcm->Vcm) return STATUS_INVALID_PARAMETER;
    if (avcm->Status == 0U) return STATUS_UNSUCCESSFUL; /* must deactivate first */

    QCIOMMU_VCM *vcm = avcm->Vcm;
    KIRQL irql = QcIommuSpinLockAcquire(&vcm->Lock);
    QCIOMMU_AVCM **pp = &vcm->AvcmListHead;
    while (*pp) {
        if (*pp == avcm) {
            *pp = avcm->NextInVcm;
            if (vcm->AvcmCount > 0U) vcm->AvcmCount--;
            break;
        }
        pp = &(*pp)->NextInVcm;
    }
    if (vcm->AvcmCount == 0U) {
        vcm->AssocStatus = 0U;
    }
    QcIommuSpinLockRelease(&vcm->Lock, irql);

    avcm->AvcmBarker = 0U;
    QcIommuFree(avcm);
    if (vcm->ParentCtx) QcIommuAtomicDec(&vcm->ParentCtx->ActiveAvcmCount);
    return STATUS_SUCCESS;
}

static NTSTATUS ApiVcmActivate(UINT64 AvcmHandle) {
    QCIOMMU_AVCM *avcm = (QCIOMMU_AVCM *)(uintptr_t)AvcmHandle;
    if (!avcm || avcm->AvcmBarker != QCIOMMU_AVCM_BARKER || !avcm->Vcm || !avcm->Domain) {
        return STATUS_INVALID_PARAMETER;
    }
    if (avcm->Status == 0U) return STATUS_UNSUCCESSFUL; /* already active */

    NTSTATUS st = QcIommuPtBindDomain(avcm->Domain, avcm->Vcm->PageTable);
    if (st < 0) return st;
    avcm->Status = 0U; /* active */
    return STATUS_SUCCESS;
}

static NTSTATUS ApiVcmDeactivate(UINT64 AvcmHandle) {
    QCIOMMU_AVCM *avcm = (QCIOMMU_AVCM *)(uintptr_t)AvcmHandle;
    if (!avcm || avcm->AvcmBarker != QCIOMMU_AVCM_BARKER || !avcm->Vcm || !avcm->Domain) {
        return STATUS_INVALID_PARAMETER;
    }
    if (avcm->Status != 0U) return STATUS_UNSUCCESSFUL; /* not active */

    NTSTATUS st = QcIommuPtUnbindDomain(avcm->Domain, avcm->Vcm->PageTable);
    if (st < 0) return st;
    avcm->Status = 1U; /* inactive */
    return STATUS_SUCCESS;
}

/* Exact stock qciommu8480!VcmGetDevAddr (0x140058770) parity: returns 1ULL on error (0x0 is a valid VA!) */
static UINT64 ApiVcmGetDevAddr(UINT64 ResHandle) {
    QCIOMMU_RES *res = (QCIOMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCIOMMU_RES_BARKER) return 1ULL;
    return res->Addr;
}

static UINT64 ApiVcmGetReservation(UINT64 VcmHandle, UINT64 DevAddr) {
    QCIOMMU_VCM *vcm = (QCIOMMU_VCM *)(uintptr_t)VcmHandle;
    if (!vcm || vcm->VcmBarker != QCIOMMU_VCM_BARKER) return 0ULL;
    KIRQL irql = QcIommuSpinLockAcquire(&vcm->Lock);
    QCIOMMU_RES *res = vm_find_res(vcm->VirtMemHead, DevAddr);
    QcIommuSpinLockRelease(&vcm->Lock, irql);
    return (UINT64)(uintptr_t)res;
}

static UINT64 ApiVcmCreateBound(UINT64 VcmHandle, UINT64 Len, UINT32 Attr) {
    QCIOMMU_VCM *vcm = (QCIOMMU_VCM *)(uintptr_t)VcmHandle;
    if (!vcm || vcm->VcmBarker != QCIOMMU_VCM_BARKER || Len == 0ULL || vcm->AssocStatus != 1U) {
        return 0ULL;
    }
    /* Observed in VcmInternalCreateBound (ev_621804ed...): bit2 requires bit1! */
    if ((Attr & VCM_BOUND_ATTR_BACK_IN_BOUND) != 0U && (Attr & VCM_BOUND_ATTR_PRE_RESERVE_PT) == 0U) {
        return 0ULL;
    }

    if (Len > ((1ULL << 49) - 0x1000ULL)) return 0ULL;
    UINT64 aligned_len = (Len + 0xFFFULL) & ~0xFFFULL;
    if (aligned_len == 0ULL || aligned_len < Len) return 0ULL;
    QCIOMMU_BOUND *bnd = (QCIOMMU_BOUND *)QcIommuAllocZero(sizeof(QCIOMMU_BOUND));
    if (!bnd) return 0ULL;

    /* AlignPow = 10 -> 1MB alignment (exact FUN_140048a60 parity!) */
    KIRQL irql = QcIommuSpinLockAcquire(&vcm->Lock);
    UINT64 va = 0ULL;
    BOOLEAN ok = vm_alloc(&vcm->VirtMemHead, aligned_len, NULL, 10U, 1, &va);
    QcIommuSpinLockRelease(&vcm->Lock, irql);
    if (!ok) {
        QcIommuFree(bnd);
        return 0ULL;
    }

    bnd->VirtMemHead = vm_init(va, aligned_len);
    if (!bnd->VirtMemHead) {
        irql = QcIommuSpinLockAcquire(&vcm->Lock);
        vm_free(&vcm->VirtMemHead, va);
        QcIommuSpinLockRelease(&vcm->Lock, irql);
        QcIommuFree(bnd);
        return 0ULL;
    }

    if ((Attr & VCM_BOUND_ATTR_PRE_RESERVE_PT) != 0U) {
        NTSTATUS st = QcIommuPtReserveRange(vcm->PageTable, va, aligned_len);
        if (st < 0) {
            vm_deinit(bnd->VirtMemHead);
            irql = QcIommuSpinLockAcquire(&vcm->Lock);
            vm_free(&vcm->VirtMemHead, va);
            QcIommuSpinLockRelease(&vcm->Lock, irql);
            QcIommuFree(bnd);
            return 0ULL;
        }
    }

    bnd->BoundBarker    = QCIOMMU_BOUND_BARKER;
    bnd->Vcm            = vcm;
    bnd->Attr           = Attr;
    bnd->BoundStartAddr = va;
    bnd->BoundLen       = aligned_len;

    if (vcm->ParentCtx) QcIommuAtomicInc(&vcm->ParentCtx->ActiveBoundCount);
    return (UINT64)(uintptr_t)bnd;
}

static UINT64 ApiVcmReserveInBound(UINT64 BoundHandle, UINT64 Len, UINT32 Attr) {
    QCIOMMU_BOUND *bnd = (QCIOMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCIOMMU_BOUND_BARKER) return 0ULL;
    return vcm_reserve_common(bnd->Vcm, bnd, Len, 2U, 0ULL, 0, Attr);
}

static UINT64 ApiVcmReserveAlignedInBound(UINT64 BoundHandle, UINT64 Len, UINT32 AlignPow, UINT32 Attr) {
    QCIOMMU_BOUND *bnd = (QCIOMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCIOMMU_BOUND_BARKER) return 0ULL;
    return vcm_reserve_common(bnd->Vcm, bnd, Len, AlignPow, 0ULL, 0, Attr);
}

/* Exact stock qciommu8480!VcmInternalReserveAtInBound (0x14004af50) & qcdxkm8480 (0x1406fb5a8) ABI: (BoundHandle, Len, Va, Attr) */
static UINT64 ApiVcmReserveAtInBound(UINT64 BoundHandle, UINT64 Len, UINT64 Va, UINT32 Attr) {
    QCIOMMU_BOUND *bnd = (QCIOMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCIOMMU_BOUND_BARKER) return 0ULL;
    return vcm_reserve_common(bnd->Vcm, bnd, Len, 2U, Va, 1, Attr);
}

static NTSTATUS ApiVcmFreeBound(UINT64 BoundHandle) {
    QCIOMMU_BOUND *bnd = (QCIOMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCIOMMU_BOUND_BARKER || !bnd->Vcm) return STATUS_INVALID_PARAMETER;

    QCIOMMU_VCM *vcm = bnd->Vcm;
    KIRQL irql = QcIommuSpinLockAcquire(&vcm->Lock);
    if (bnd->BoundBarker != QCIOMMU_BOUND_BARKER || vm_has_active_reservation(bnd->VirtMemHead)) {
        QcIommuSpinLockRelease(&vcm->Lock, irql);
        return STATUS_UNSUCCESSFUL;
    }
    QCIOMMU_VIRTMEM_BLK *bnd_vm = bnd->VirtMemHead;
    UINT64 start_addr = bnd->BoundStartAddr;
    UINT64 bound_len  = bnd->BoundLen;
    UINT32 bound_attr = bnd->Attr;
    bnd->VirtMemHead  = NULL;
    bnd->BoundBarker  = 0U;
    QcIommuSpinLockRelease(&vcm->Lock, irql);

    if ((bound_attr & VCM_BOUND_ATTR_PRE_RESERVE_PT) != 0U) {
        QcIommuPtUnreserveRange(vcm->PageTable, start_addr, bound_len);
    }
    vm_deinit(bnd_vm);

    irql = QcIommuSpinLockAcquire(&vcm->Lock);
    vm_free(&vcm->VirtMemHead, start_addr);
    QcIommuSpinLockRelease(&vcm->Lock, irql);

    QcIommuFree(bnd);
    if (vcm->ParentCtx) QcIommuAtomicDec(&vcm->ParentCtx->ActiveBoundCount);
    return STATUS_SUCCESS;
}

/* Exact stock qciommu8480!VcmGetBoundStartAddr (0x140059e00) parity: returns 1ULL on error (0x0 is a valid VA!) */
static UINT64 ApiVcmGetBoundStartAddr(UINT64 BoundHandle) {
    QCIOMMU_BOUND *bnd = (QCIOMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCIOMMU_BOUND_BARKER) return 1ULL;
    return bnd->BoundStartAddr;
}

static UINT64 ApiVcmGetBoundSize(UINT64 BoundHandle) {
    QCIOMMU_BOUND *bnd = (QCIOMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCIOMMU_BOUND_BARKER) return 0ULL;
    return bnd->BoundLen;
}

static NTSTATUS ApiVcmBackInBound(UINT64 BoundHandle, UINT64 Va, UINT64 Len, PMDL Mdl, UINT32 Attr) {
    QCIOMMU_BOUND *bnd = (QCIOMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCIOMMU_BOUND_BARKER || !bnd->Vcm || !Mdl) return STATUS_INVALID_PARAMETER;
    if ((bnd->Attr & VCM_BOUND_ATTR_BACK_IN_BOUND) == 0U) return STATUS_INVALID_PARAMETER;

    UINT64 num_pages = mdl_get_page_count(Mdl);
    if (Len == 0ULL || (num_pages << 12) != Len) return STATUS_INVALID_PARAMETER;
    if ((Va + Len) < Va || Va < bnd->BoundStartAddr || Len > bnd->BoundLen ||
        (Va - bnd->BoundStartAddr) > (bnd->BoundLen - Len)) {
        return STATUS_INVALID_PARAMETER;
    }

    UINT32 pt_attr = QcIommuTranslateVcmAttrToPtAttr(Attr);
    return QcIommuPtMapPages(bnd->Vcm->PageTable, Va, mdl_get_pfn_array(Mdl), num_pages, pt_attr);
}

static NTSTATUS ApiVcmUnbackInBound(UINT64 BoundHandle, UINT64 Va, UINT64 Len) {
    QCIOMMU_BOUND *bnd = (QCIOMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCIOMMU_BOUND_BARKER || !bnd->Vcm || Len == 0ULL) return STATUS_INVALID_PARAMETER;
    if ((bnd->Attr & VCM_BOUND_ATTR_BACK_IN_BOUND) == 0U) return STATUS_INVALID_PARAMETER;
    if ((Va + Len) < Va || Va < bnd->BoundStartAddr || Len > bnd->BoundLen ||
        (Va - bnd->BoundStartAddr) > (bnd->BoundLen - Len)) {
        return STATUS_INVALID_PARAMETER;
    }
    return QcIommuPtUnmapRange(bnd->Vcm->PageTable, Va, Len);
}

static NTSTATUS ApiVcmBackFill(UINT64 ResHandle) {
    QCIOMMU_RES *res = (QCIOMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCIOMMU_RES_BARKER || !res->Vcm || !res->Vcm->ParentCtx) {
        return STATUS_UNSUCCESSFUL;
    }
    if (res->BackFilled || res->Status != 1U) return STATUS_SUCCESS;
    UINT64 total_pages = res->Size >> 12;
    if (total_pages <= res->NumberOfBackingPages) return STATUS_SUCCESS;
    if (res->Vcm->ParentCtx->GhostPagePa == 0ULL) return STATUS_UNSUCCESSFUL;

    UINT64 ghost_pfn = res->Vcm->ParentCtx->GhostPagePa >> 12;
    UINT32 pt_attr   = QcIommuTranslateVcmAttrToPtAttr(res->Attr);
    UINT64 fill_va   = res->Addr + (res->NumberOfBackingPages << 12);
    UINT64 fill_cnt  = total_pages - res->NumberOfBackingPages;

    NTSTATUS st = QcIommuPtMapFillPfn(res->Vcm->PageTable, fill_va, ghost_pfn, fill_cnt, pt_attr);
    if (st < 0) return st;
    res->BackFilled = 1;
    return STATUS_SUCCESS;
}

static NTSTATUS ApiVcmBackUnfill(UINT64 ResHandle) {
    QCIOMMU_RES *res = (QCIOMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCIOMMU_RES_BARKER || !res->Vcm) return STATUS_INVALID_PARAMETER;
    if (!res->BackFilled) return STATUS_SUCCESS;

    UINT64 total_pages = res->Size >> 12;
    if (total_pages > res->NumberOfBackingPages) {
        UINT64 va  = res->Addr + (res->NumberOfBackingPages << 12);
        UINT64 len = (total_pages - res->NumberOfBackingPages) << 12;
        QcIommuPtUnmapRange(res->Vcm->PageTable, va, len);
    }
    res->BackFilled = 0;
    return STATUS_SUCCESS;
}

/* Stock qciommu8480!VcmClearFault (0x14004f878 -> 0x140027dd0) passes Domain/ARID handle; accept AVCM handle too */
static NTSTATUS ApiVcmClearFault(UINT64 Handle) {
    if (!Handle) return STATUS_INVALID_PARAMETER;
    UINT32 magic = *(const UINT32 *)(uintptr_t)Handle;
    if (magic == 0x444F4D37U) {
        QcIommuHwClearFault((QCIOMMU_DOMAIN *)(uintptr_t)Handle);
        return STATUS_SUCCESS;
    }
    if (magic == QCIOMMU_AVCM_BARKER) {
        QCIOMMU_AVCM *avcm = (QCIOMMU_AVCM *)(uintptr_t)Handle;
        if (!avcm->Domain) return STATUS_INVALID_PARAMETER;
        QcIommuHwClearFault(avcm->Domain);
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_PARAMETER;
}

static NTSTATUS ApiVcmGetFaultInfo(UINT64 AvcmHandle, PSMMU_FAULT_INFO FaultInfo) {
    QCIOMMU_AVCM *avcm = (QCIOMMU_AVCM *)(uintptr_t)AvcmHandle;
    if (!avcm || avcm->AvcmBarker != QCIOMMU_AVCM_BARKER || !avcm->Domain || !FaultInfo) {
        return STATUS_NOT_SUPPORTED;
    }
    return QcIommuHwReadFaultInfo(avcm->Domain, FaultInfo);
}

static NTSTATUS ApiVcmVirtualToPhysical(UINT64 VcmHandle, UINT64 Va, UINT64 Len, PMDL MdlOut) {
    QCIOMMU_VCM *vcm = (QCIOMMU_VCM *)(uintptr_t)VcmHandle;
    if (!vcm || vcm->VcmBarker != QCIOMMU_VCM_BARKER || !vcm->PageTable || Len == 0ULL || !MdlOut) {
        return STATUS_UNSUCCESSFUL;
    }
    if (Len > (1ULL << 49) || (Va + Len) < Va) {
        return STATUS_UNSUCCESSFUL;
    }
    UINT64 req_pages = (Len + 0xFFFULL) >> 12;
    if (mdl_get_page_count(MdlOut) < req_pages) return STATUS_UNSUCCESSFUL;

    UINT64 *pfns = mdl_get_pfn_array(MdlOut);
    UINT64 base_va = Va & ~0xFFFULL;
    for (UINT64 i = 0; i < req_pages; i++) {
        NTSTATUS st = QcIommuPtLookupPfn(vcm->PageTable, base_va + (i << 12), &pfns[i]);
        if (st < 0) return st;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS ApiVcmPartialBackUnback(UINT64 ResHandle, PSMMU_PARTIAL_MAP_PAGE_LIST PageList) {
    QCIOMMU_RES *res = (QCIOMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCIOMMU_RES_BARKER || !res->Vcm || !PageList || !PageList->pPageMap) {
        return STATUS_INVALID_PARAMETER;
    }
    if ((res->Attr & VCM_RES_ATTR_PARTIAL_MAP) == 0U) return STATUS_INVALID_PARAMETER;

    BOOLEAN any_mapped = 0;
    for (UINT64 i = 0; i < PageList->NumberOfEntries; i++) {
        if ((PageList->pPageMap[i].MapUnmapAttrib.Raw & 1U) != 0U) {
            any_mapped = 1;
            break;
        }
    }

    UINT32 pt_attr = QcIommuTranslateVcmAttrToPtAttr(res->Attr);
    NTSTATUS st = QcIommuPtPartialMapUnmap(res->Vcm->PageTable, res->Addr, res->Size, PageList, pt_attr);
    if (st >= 0 && any_mapped) {
        /* IOMMU-04: Mark reservation backed so VcmUnback/VcmUnreserve always tears down partial PTEs. */
        res->BackFilled = 1;
    }
    return st;
}

/* Exact parity with VcmInternalGetPTBaseAddr (0x140053368, ev_d8944011...): returns 1 on error! */
static UINT64 ApiVcmGetPTBaseAddr(UINT64 AvcmHandle) {
    QCIOMMU_AVCM *avcm = (QCIOMMU_AVCM *)(uintptr_t)AvcmHandle;
    if (!avcm || avcm->AvcmBarker != QCIOMMU_AVCM_BARKER || !avcm->Vcm ||
        avcm->Vcm->PageTableStatus != 0U || !avcm->Vcm->PageTable || !avcm->Vcm->PageTable->RootPage) {
        return 1ULL;
    }
    return avcm->Vcm->PageTable->RootPage->Pa;
}

/* Exact stock qciommu8480!VcmInternalFlushTLB (0x14003a350) parity: takes VcmHandle (0x01020304); also tolerates AvcmHandle */
static NTSTATUS ApiVcmFlushTLB(UINT64 Handle) {
    if (!Handle) return STATUS_INVALID_PARAMETER;
    UINT32 magic = *(const UINT32 *)(uintptr_t)Handle;
    if (magic == QCIOMMU_VCM_BARKER) {
        QCIOMMU_VCM *vcm = (QCIOMMU_VCM *)(uintptr_t)Handle;
        if (vcm->PageTable) {
            QcIommuPtFlushBoundDomains(vcm->PageTable, 0ULL, 0ULL, 0);
        }
        return STATUS_SUCCESS;
    }
    if (magic == QCIOMMU_AVCM_BARKER) {
        QCIOMMU_AVCM *avcm = (QCIOMMU_AVCM *)(uintptr_t)Handle;
        if (!avcm->Domain) return STATUS_INVALID_PARAMETER;
        QcIommuHwFlushDomain(avcm->Domain);
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_PARAMETER;
}

static NTSTATUS ApiVcmPutDomainInPassThrough(PVOID Context, UINT64 AvcmHandle, BOOLEAN EnablePassThrough) {
    (void)Context;
    QCIOMMU_AVCM *avcm = (QCIOMMU_AVCM *)(uintptr_t)AvcmHandle;
    if (!avcm || avcm->AvcmBarker != QCIOMMU_AVCM_BARKER || !avcm->Domain) return STATUS_INVALID_PARAMETER;
    NTSTATUS st = QcIommuPtSetDomainPassThrough(avcm->Domain, EnablePassThrough);
    if (st >= 0) {
        avcm->Status = EnablePassThrough ? 1U : 0U;
    }
    return st;
}

/* ==================== Interface Table Builder (Exact FUN_140009da8 Parity) ==================== */

void QcIommuInitInterfaceTable(PSMMU_DRIVER_INTERFACE_2 Iface, PVOID Context,
                               void (*RefFn)(PVOID), void (*DerefFn)(PVOID),
                               USHORT Size, USHORT Version)
{
    UINT8 *p = (UINT8 *)Iface;
    for (SIZE_T i = 0; i < sizeof(SMMU_DRIVER_INTERFACE_2); i++) p[i] = 0;

    Iface->Interface.Size                 = Size;
    Iface->Interface.Version              = Version;
    Iface->Interface.Context              = Context;
    Iface->Interface.InterfaceReference   = RefFn;
    Iface->Interface.InterfaceDereference = DerefFn;
    Iface->Signature                      = SMMU_INTERFACE_SIGNATURE;

    Iface->SmmuSetState              = ApiSmmuSetState;
    Iface->SmmuGetContextBankConfig  = ApiSmmuGetContextBankConfig;
    Iface->SmmuRegisterIsr           = ApiSmmuRegisterIsr;
    Iface->SmmuUnregisterIsr         = ApiSmmuUnregisterIsr;
    Iface->SmmuTestTranslation       = ApiSmmuTestTranslation;
    Iface->VcmCreate                 = ApiVcmCreate;
    Iface->VcmFree                   = ApiVcmFree;
    Iface->VcmReserve                = ApiVcmReserve;
    Iface->VcmReserveAligned         = ApiVcmReserveAligned;
    Iface->VcmReserveAt              = ApiVcmReserveAt;
    Iface->VcmUnreserve              = ApiVcmUnreserve;
    Iface->VcmSetReservationAttr     = ApiVcmSetReservationAttr;
    Iface->VcmGetReservationAttr     = ApiVcmGetReservationAttr;
    Iface->VcmBack                   = ApiVcmBack;
    Iface->VcmUnback                 = ApiVcmUnback;
    Iface->VcmAssoc                  = ApiVcmAssoc;
    Iface->VcmDeassoc                = ApiVcmDeassoc;
    Iface->VcmActivate               = ApiVcmActivate;
    Iface->VcmDeactivate             = ApiVcmDeactivate;
    Iface->VcmGetDevAddr             = ApiVcmGetDevAddr;
    Iface->VcmGetReservation         = ApiVcmGetReservation;
    Iface->VcmCreateBound            = ApiVcmCreateBound;
    Iface->VcmReserveInBound         = ApiVcmReserveInBound;
    Iface->VcmReserveAlignedInBound  = ApiVcmReserveAlignedInBound;
    Iface->VcmReserveAtInBound       = ApiVcmReserveAtInBound;
    Iface->VcmFreeBound              = ApiVcmFreeBound;
    Iface->VcmGetBoundStartAddr      = ApiVcmGetBoundStartAddr;
    Iface->VcmGetBoundSize           = ApiVcmGetBoundSize;
    Iface->VcmBackFill               = ApiVcmBackFill;
    Iface->VcmBackUnfill             = ApiVcmBackUnfill;
    Iface->VcmClearFault             = ApiVcmClearFault;
    Iface->VcmBackInBound            = ApiVcmBackInBound;
    Iface->VcmUnbackInBound          = ApiVcmUnbackInBound;
    Iface->VcmGetFaultInfo           = ApiVcmGetFaultInfo;
    Iface->VcmVirtualToPhysical      = ApiVcmVirtualToPhysical;
    Iface->VcmPartialBackUnback      = ApiVcmPartialBackUnback;
    Iface->VcmGetPTBaseAddr          = ApiVcmGetPTBaseAddr;
    Iface->VcmBackContiguous         = ApiVcmBackContiguous;
    Iface->SmmuSetPRRCfg             = ApiSmmuSetPRRCfg;
    Iface->SmmuUnsetPRRCfg           = ApiSmmuUnsetPRRCfg;
    Iface->VcmGetSecureFaultInfo     = NULL;
    Iface->IommuGetARIDConfig        = ApiIommuGetARIDConfig;
    Iface->IommuRegisterFaultCallBack = ApiIommuRegisterFaultCallBack;
    Iface->IsMSFTHyperVEnabled       = ApiIsMSFTHyperVEnabled;
    Iface->VcmFlushTLB               = ApiVcmFlushTLB;
    Iface->VcmPutDomainInPassThrough = ApiVcmPutDomainInPassThrough;
    Iface->SmmuSetPowerState         = ApiSmmuSetPowerState;
}
