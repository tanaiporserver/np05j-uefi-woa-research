/*
 * qcsmmu8750_vcm.c — Native VCM, Virtual Memory Allocator, Bounds, Reservations, & 47-Slot 'MMUI' ABI
 *
 * Binary-exact compatibility with Qualcomm V3 (400 B), V4 (408 B), V5 (416 B) 'MMUI' clients
 * across both ATCU ({36079AE4}) and MMU ({9833C712}) device interfaces.
 */
#include "../include/qcsmmu8750_internal.h"

#define QCSMMU_DOMAIN_MAGIC 0x444F4D38U /* 'DOM8' */

/* ==================== MDL Helpers (Kernel vs Host Test) ==================== */

static UINT64 mdl_get_page_count(PMDL Mdl) {
    if (!Mdl) return 0ULL;
#ifdef QCSMMU8750_HOST_TEST
    UINT64 off = ((UINT64)(uintptr_t)Mdl->StartVa + (UINT64)Mdl->ByteOffset) & 0xFFFULL;
    return (off + (UINT64)Mdl->ByteCount + 0xFFFULL) >> 12;
#else
    UINT64 off = ((UINT64)(ULONG_PTR)MmGetMdlVirtualAddress(Mdl)) & 0xFFFULL;
    return (off + (UINT64)MmGetMdlByteCount(Mdl) + 0xFFFULL) >> 12;
#endif
}

static UINT64 *mdl_get_pfn_array(PMDL Mdl) {
#ifdef QCSMMU8750_HOST_TEST
    return (UINT64 *)(void *)(Mdl + 1);
#else
    return (UINT64 *)MmGetMdlPfnArray(Mdl);
#endif
}

/* ==================== Doubly-Linked Virtual Memory Interval Allocator ==================== */

static QCSMMU_VIRTMEM_BLK *vm_init(UINT64 StartAddr, UINT64 Len) {
    if (Len == 0ULL) return NULL;
    QCSMMU_VIRTMEM_BLK *blk = (QCSMMU_VIRTMEM_BLK *)QcSmmuAllocZero(sizeof(QCSMMU_VIRTMEM_BLK));
    if (!blk) return NULL;
    blk->VirtAddr = StartAddr;
    blk->Size     = Len;
    blk->Status   = QCSMMU_VM_FREE;
    return blk;
}

static void vm_deinit(QCSMMU_VIRTMEM_BLK *Head) {
    QCSMMU_VIRTMEM_BLK *cur = Head;
    while (cur) {
        QCSMMU_VIRTMEM_BLK *nxt = cur->Next;
        QcSmmuFree(cur);
        cur = nxt;
    }
}

static BOOLEAN vm_has_active_reservation(const QCSMMU_VIRTMEM_BLK *Head) {
    for (const QCSMMU_VIRTMEM_BLK *cur = Head; cur != NULL; cur = cur->Next) {
        if (cur->Status != QCSMMU_VM_FREE) return 1;
    }
    return 0;
}

static UINT64 vm_align_pow_to_bytes(UINT32 AlignPow) {
    if (AlignPow >= 22U) return 0ULL;
    UINT64 bytes = (1ULL << AlignPow) * 0x400ULL;
    if (bytes < 0x1000ULL) bytes = 0x1000ULL;
    return bytes;
}

static BOOLEAN vm_alloc(QCSMMU_VIRTMEM_BLK **HeadPtr, QCSMMU_VIRTMEM_BLK **HintPtr,
                        UINT64 Size, QCSMMU_RES *Res,
                        UINT32 AlignPow, BOOLEAN IsBound, UINT64 *OutVa)
{
    if (!HeadPtr || !(*HeadPtr) || Size == 0ULL || !OutVa) return 0;
    UINT64 align = vm_align_pow_to_bytes(AlignPow);
    if (align == 0ULL) return 0;

    QCSMMU_VIRTMEM_BLK *start = (HintPtr && *HintPtr) ? *HintPtr : *HeadPtr;
    for (int pass = 0; pass < 2; pass++) {
        if (pass == 1 && start == *HeadPtr) break;
        QCSMMU_VIRTMEM_BLK *cur = (pass == 0) ? start : *HeadPtr;
        QCSMMU_VIRTMEM_BLK *stop = (pass == 0) ? NULL : start;

        for (; cur != NULL && cur != stop; cur = cur->Next) {
            if (cur->Status != QCSMMU_VM_FREE || cur->Size < Size) continue;

            UINT64 aligned = (cur->VirtAddr + align - 1ULL) & ~(align - 1ULL);
            if (aligned < cur->VirtAddr) continue;
            UINT64 prefix = aligned - cur->VirtAddr;
            if (prefix > cur->Size || (cur->Size - prefix) < Size) continue;
            UINT64 suffix = (cur->Size - prefix) - Size;

            QCSMMU_VIRTMEM_BLK *pre = NULL;
            QCSMMU_VIRTMEM_BLK *suf = NULL;
            if (prefix > 0ULL) {
                pre = (QCSMMU_VIRTMEM_BLK *)QcSmmuAllocZero(sizeof(QCSMMU_VIRTMEM_BLK));
                if (!pre) return 0;
            }
            if (suffix > 0ULL) {
                suf = (QCSMMU_VIRTMEM_BLK *)QcSmmuAllocZero(sizeof(QCSMMU_VIRTMEM_BLK));
                if (!suf) {
                    QcSmmuFree(pre);
                    return 0;
                }
            }

            if (pre) {
                pre->VirtAddr = cur->VirtAddr;
                pre->Size     = prefix;
                pre->Status   = QCSMMU_VM_FREE;
                pre->Prev     = cur->Prev;
                pre->Next     = cur;
                if (cur->Prev) cur->Prev->Next = pre;
                else *HeadPtr = pre;
                cur->Prev     = pre;
                cur->VirtAddr = aligned;
                cur->Size    -= prefix;
            }

            if (suf) {
                suf->VirtAddr = cur->VirtAddr + Size;
                suf->Size     = suffix;
                suf->Status   = QCSMMU_VM_FREE;
                suf->Prev     = cur;
                suf->Next     = cur->Next;
                if (cur->Next) cur->Next->Prev = suf;
                cur->Next = suf;
                cur->Size = Size;
            }

            cur->Status  = QCSMMU_VM_RESERVED;
            cur->IsBound = IsBound;
            cur->Res     = Res;
            if (HintPtr) {
                *HintPtr = cur->Next ? cur->Next : *HeadPtr;
            }
            *OutVa = cur->VirtAddr;
            return 1;
        }
    }
    return 0;
}

static BOOLEAN vm_alloc_at(QCSMMU_VIRTMEM_BLK **HeadPtr, QCSMMU_VIRTMEM_BLK **HintPtr,
                           UINT64 ReqVa, UINT64 Size,
                           QCSMMU_RES *Res, UINT64 *OutVa)
{
    if (!HeadPtr || !(*HeadPtr) || Size == 0ULL || !OutVa) return 0;
    UINT64 req_end = ReqVa + Size;
    if (req_end < ReqVa) return 0;

    QCSMMU_VIRTMEM_BLK *cur = (HintPtr && *HintPtr && (*HintPtr)->VirtAddr <= ReqVa)
                            ? *HintPtr : *HeadPtr;
    for (; cur != NULL; cur = cur->Next) {
        if (cur->VirtAddr > ReqVa) break;
        if (cur->Status != QCSMMU_VM_FREE) continue;
        UINT64 blk_end = cur->VirtAddr + cur->Size;
        if (ReqVa < cur->VirtAddr || req_end > blk_end) continue;

        UINT64 prefix = ReqVa - cur->VirtAddr;
        UINT64 suffix = blk_end - req_end;

        QCSMMU_VIRTMEM_BLK *pre = NULL;
        QCSMMU_VIRTMEM_BLK *suf = NULL;
        if (prefix > 0ULL) {
            pre = (QCSMMU_VIRTMEM_BLK *)QcSmmuAllocZero(sizeof(QCSMMU_VIRTMEM_BLK));
            if (!pre) return 0;
        }
        if (suffix > 0ULL) {
            suf = (QCSMMU_VIRTMEM_BLK *)QcSmmuAllocZero(sizeof(QCSMMU_VIRTMEM_BLK));
            if (!suf) {
                QcSmmuFree(pre);
                return 0;
            }
        }

        if (pre) {
            pre->VirtAddr = cur->VirtAddr;
            pre->Size     = prefix;
            pre->Status   = QCSMMU_VM_FREE;
            pre->Prev     = cur->Prev;
            pre->Next     = cur;
            if (cur->Prev) cur->Prev->Next = pre;
            else *HeadPtr = pre;
            cur->Prev     = pre;
            cur->VirtAddr = ReqVa;
            cur->Size    -= prefix;
        }

        if (suf) {
            suf->VirtAddr = req_end;
            suf->Size     = suffix;
            suf->Status   = QCSMMU_VM_FREE;
            suf->Prev     = cur;
            suf->Next     = cur->Next;
            if (cur->Next) cur->Next->Prev = suf;
            cur->Next = suf;
            cur->Size = Size;
        }

        cur->Status  = QCSMMU_VM_RESERVED;
        cur->IsBound = 0;
        cur->Res     = Res;
        if (HintPtr) {
            *HintPtr = cur->Next ? cur->Next : *HeadPtr;
        }
        *OutVa = cur->VirtAddr;
        return 1;
    }
    return 0;
}

static BOOLEAN vm_free(QCSMMU_VIRTMEM_BLK **HeadPtr, QCSMMU_VIRTMEM_BLK **HintPtr, UINT64 Va) {
    if (!HeadPtr || !(*HeadPtr)) return 0;
    for (QCSMMU_VIRTMEM_BLK *cur = *HeadPtr; cur != NULL; cur = cur->Next) {
        if (cur->VirtAddr != Va) continue;
        if (cur->Status == QCSMMU_VM_FREE) return 0;

        cur->Status  = QCSMMU_VM_FREE;
        cur->IsBound = 0;
        cur->Res     = NULL;

        if (cur->Next && cur->Next->Status == QCSMMU_VM_FREE) {
            QCSMMU_VIRTMEM_BLK *nxt = cur->Next;
            if (HintPtr && *HintPtr == nxt) *HintPtr = cur;
            cur->Size += nxt->Size;
            cur->Next  = nxt->Next;
            if (nxt->Next) nxt->Next->Prev = cur;
            QcSmmuFree(nxt);
        }
        if (cur->Prev && cur->Prev->Status == QCSMMU_VM_FREE) {
            QCSMMU_VIRTMEM_BLK *prv = cur->Prev;
            if (HintPtr && *HintPtr == cur) *HintPtr = prv;
            prv->Size += cur->Size;
            prv->Next  = cur->Next;
            if (cur->Next) cur->Next->Prev = prv;
            QcSmmuFree(cur);
        }
        return 1;
    }
    return 0;
}

static QCSMMU_RES *vm_find_res(const QCSMMU_VIRTMEM_BLK *Head, UINT64 DevAddr) {
    for (const QCSMMU_VIRTMEM_BLK *cur = Head; cur != NULL; cur = cur->Next) {
        if (cur->Status != QCSMMU_VM_FREE && cur->Res != NULL &&
            DevAddr >= cur->VirtAddr && DevAddr < (cur->VirtAddr + cur->Size)) {
            return cur->Res;
        }
    }
    return NULL;
}

static void vm_set_status(QCSMMU_VIRTMEM_BLK *Head, UINT64 Va, QCSMMU_VM_BLK_STATUS Status) {
    for (QCSMMU_VIRTMEM_BLK *cur = Head; cur != NULL; cur = cur->Next) {
        if (cur->VirtAddr == Va) {
            cur->Status = Status;
            return;
        }
    }
}

/* ==================== Attribute Validation ==================== */

static BOOLEAN is_valid_vcm_attrib(UINT32 Attr) {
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
    QCSMMU_DEVICE_CTX *ctx = (QCSMMU_DEVICE_CTX *)Context;
    return (ctx != NULL &&
            ctx->BarkerFront == QCSMMU_CONFIG_BARKER_FRONT &&
            ctx->BarkerBack  == QCSMMU_CONFIG_BARKER_BACK);
}

/* ==================== Domain Initialization & Cleanup ==================== */

NTSTATUS QcSmmuInitDomains(QCSMMU_DEVICE_CTX *Ctx) {
    if (!Ctx) return STATUS_INVALID_PARAMETER;

    QcSmmuSpinLockInit(&Ctx->PtPagePool.Lock);
    QcSmmuSpinLockInit(&Ctx->ClientPowerLock);

    UINT32 dcnt = 0U;
    for (UINT32 i = 0; i < SM8750_ARID_PROFILE_COUNT && dcnt < QCSMMU_TOTAL_DOMAIN_SLOTS; i++) {
        QCSMMU_DOMAIN *dom = &Ctx->Domains[dcnt++];
        dom->Magic       = QCSMMU_DOMAIN_MAGIC;
        dom->Profile     = &g_Sm8750AridProfiles[i];
        dom->ParentCtx   = Ctx;
        dom->Status      = SMMU_DOMAIN_DETACHED;
        dom->CbIndex     = -1;
        dom->ReusedXblCb = 0;
        dom->PoFxHeld    = 0;
        for (UINT32 s = 0; s < QCSMMU_DOM_MAX_SMRS; s++) dom->SmrSlots[s] = -1;
        QcSmmuSpinLockInit(&dom->Lock);
    }

    /* Append any firewall-approved Registry Overlay S2CB profiles */
    for (UINT32 i = 0; i < Ctx->RegOverlay.OverlayProfileCount && dcnt < QCSMMU_TOTAL_DOMAIN_SLOTS; i++) {
        QCSMMU_DOMAIN *dom = &Ctx->Domains[dcnt++];
        dom->Magic       = QCSMMU_DOMAIN_MAGIC;
        dom->Profile     = &Ctx->RegOverlay.OverlayProfiles[i];
        dom->ParentCtx   = Ctx;
        dom->Status      = SMMU_DOMAIN_DETACHED;
        dom->CbIndex     = -1;
        dom->ReusedXblCb = 0;
        dom->PoFxHeld    = 0;
        for (UINT32 s = 0; s < QCSMMU_DOM_MAX_SMRS; s++) dom->SmrSlots[s] = -1;
        QcSmmuSpinLockInit(&dom->Lock);
    }
    Ctx->DomainCount = dcnt;

    Ctx->GhostPageVa = QcSmmuAllocPhysPage(&Ctx->GhostPagePa);
    if (!Ctx->GhostPageVa) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    NTSTATUS st = QcSmmuPtAlloc(Ctx, 0ULL, 0x2000000ULL, SMMU_PT_LOW_RANGE, 0, &Ctx->DefaultEmptyPt);
    if (st < 0) {
        QcSmmuFreePhysPage(Ctx->GhostPageVa);
        Ctx->GhostPageVa = NULL;
        Ctx->GhostPagePa = 0ULL;
        return st;
    }
    return STATUS_SUCCESS;
}

void QcSmmuCleanupDomains(QCSMMU_DEVICE_CTX *Ctx) {
    if (!Ctx) return;
    for (UINT32 i = 0; i < Ctx->DomainCount && i < QCSMMU_TOTAL_DOMAIN_SLOTS; i++) {
        QCSMMU_DOMAIN *dom = &Ctx->Domains[i];
        KIRQL irql = QcSmmuSpinLockAcquire(&dom->Lock);
        BOOLEAN attached = dom->AttachedHw ? 1 : 0;
        QcSmmuSpinLockRelease(&dom->Lock, irql);

        if (attached) {
            (void)QcSmmuHwDetach(dom);
        }

        irql = QcSmmuSpinLockAcquire(&dom->Lock);
        dom->LowPt  = NULL;
        dom->HighPt = NULL;
        dom->Status = SMMU_DOMAIN_DETACHED;
        QcSmmuSpinLockRelease(&dom->Lock, irql);
    }

    for (UINT32 c = 0U; c < (UINT32)SMMU_E_CLIENT_ID_MAX; c++) {
        KIRQL p_irql = QcSmmuSpinLockAcquire(&Ctx->ClientPowerLock);
        UINT32 refs = Ctx->ClientPowerRef[c];
        Ctx->ClientPowerRef[c] = 0U;
        QcSmmuSpinLockRelease(&Ctx->ClientPowerLock, p_irql);

        UINT32 comp = (c == (UINT32)SMMU_E_CLIENT_ID_GPU) ? QCSMMU_POFX_COMP_KGSL : QCSMMU_POFX_COMP_APPS;
        while (refs > 0U) {
            QcSmmuPoFxRelease(Ctx, comp);
            refs--;
        }
    }

    if (Ctx->DefaultEmptyPt) {
        QcSmmuPtFree(Ctx->DefaultEmptyPt);
        Ctx->DefaultEmptyPt = NULL;
    }
    if (Ctx->GhostPageVa) {
        QcSmmuFreePhysPage(Ctx->GhostPageVa);
        Ctx->GhostPageVa = NULL;
        Ctx->GhostPagePa = 0ULL;
    }
    QcSmmuPtPoolDrain(Ctx);
}

NTSTATUS QcSmmuSetMdpPassThrough(QCSMMU_DEVICE_CTX *Ctx, BOOLEAN EnablePassThrough) {
    if (!Ctx) return STATUS_INVALID_PARAMETER;
    for (UINT32 i = 0; i < Ctx->DomainCount && i < QCSMMU_TOTAL_DOMAIN_SLOTS; i++) {
        if (Ctx->Domains[i].Profile && Ctx->Domains[i].Profile->AridBase == Ctx->MdpArid) {
            return QcSmmuPtSetDomainPassThrough(&Ctx->Domains[i], EnablePassThrough);
        }
    }
    return STATUS_SUCCESS;
}

/* ==================== All 47 SMMU_DRIVER_INTERFACE_2 Export Functions ==================== */

static NTSTATUS ApiSmmuSetState(PVOID Context, BOOLEAN Enable) {
    (void)Context; (void)Enable;
    return STATUS_NOT_SUPPORTED;
}

static NTSTATUS ApiSmmuSetPowerState(PVOID Context, BOOLEAN On, SMMU_E_CLIENT_ID ClientId) {
    if (!is_valid_ctx(Context) || (UINT32)ClientId >= (UINT32)SMMU_E_CLIENT_ID_MAX) {
        return STATUS_INVALID_PARAMETER;
    }
    QCSMMU_DEVICE_CTX *ctx = (QCSMMU_DEVICE_CTX *)Context;
    UINT32 comp = (ClientId == SMMU_E_CLIENT_ID_GPU) ? QCSMMU_POFX_COMP_KGSL : QCSMMU_POFX_COMP_APPS;
    BOOLEAN do_pofx = 0;

    KIRQL irql = QcSmmuSpinLockAcquire(&ctx->ClientPowerLock);
    if (On) {
        ctx->ClientPowerRef[(UINT32)ClientId]++;
        do_pofx = 1;
    } else if (ctx->ClientPowerRef[(UINT32)ClientId] > 0U) {
        ctx->ClientPowerRef[(UINT32)ClientId]--;
        do_pofx = 1;
    }
    QcSmmuSpinLockRelease(&ctx->ClientPowerLock, irql);

    if (do_pofx) {
        if (On) {
            QcSmmuPoFxAcquire(ctx, comp);
        } else {
            QcSmmuPoFxRelease(ctx, comp);
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS ApiSmmuGetContextBankConfig(PVOID Context, SMMU_E_CLIENT_ID ClientId, PSMMU_CB_INFO_PACK Pack) {
    if (!is_valid_ctx(Context) || (UINT32)ClientId >= (UINT32)SMMU_E_CLIENT_ID_MAX || !Pack) {
        return STATUS_INVALID_PARAMETER;
    }
    QCSMMU_DEVICE_CTX *ctx = (QCSMMU_DEVICE_CTX *)Context;

    UINT8 *p = (UINT8 *)Pack;
    for (SIZE_T i = 0; i < sizeof(SMMU_CB_INFO_PACK); i++) p[i] = 0U;

    for (UINT32 i = 0; i < ctx->DomainCount && i < QCSMMU_TOTAL_DOMAIN_SLOTS; i++) {
        QCSMMU_DOMAIN *dom = &ctx->Domains[i];
        if (!dom->Profile || dom->Profile->ClientId != ClientId) continue;
        if (dom->Profile->Acvm == SMMU_E_ACVM_HLOS &&
            (ctx->EnableMask & dom->Profile->EnableBit) == 0U) {
            continue;
        }
        if (Pack->Count >= SMMU_MAX_CB_PACK_COUNT) break;

        UCHAR cb_idx = 0xFFU;
        if (dom->CbIndex >= 0) {
            cb_idx = (UCHAR)dom->CbIndex;
        } else if (dom->Profile->PreferredCb >= 0) {
            cb_idx = (UCHAR)dom->Profile->PreferredCb;
        } else if (dom->Profile->BindKind == QCSMMU_BIND_APPS_MDP_HANDOFF && ctx->AppsHw.MdpCb >= 0) {
            cb_idx = (UCHAR)ctx->AppsHw.MdpCb;
        }

        SMMU_CB_INFO *ent = &Pack->SmmuCBInfo[Pack->Count];
        ent->CBIndex               = cb_idx;
        ent->SmmuContextBankHandle = (UINT64)(uintptr_t)dom;
        ent->eACVM                 = dom->Profile->Acvm;
        Pack->Count++;
    }
    return (Pack->Count > 0ULL) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

static NTSTATUS ApiSmmuRegisterIsr(PVOID Context, SMMU_E_CLIENT_ID ClientId, PFN_SMMU_ISR_CB Isr, PVOID ClientCtx) {
    if (!is_valid_ctx(Context) || (UINT32)ClientId >= (UINT32)SMMU_E_CLIENT_ID_MAX) {
        return STATUS_INVALID_PARAMETER;
    }
    QCSMMU_DEVICE_CTX *ctx = (QCSMMU_DEVICE_CTX *)Context;
    ctx->IsrCallbacks[(UINT32)ClientId].Callback  = Isr;
    ctx->IsrCallbacks[(UINT32)ClientId].ClientCtx = ClientCtx;
    return STATUS_SUCCESS;
}

static NTSTATUS ApiSmmuUnregisterIsr(PVOID Context, SMMU_E_CLIENT_ID ClientId) {
    if (!is_valid_ctx(Context) || (UINT32)ClientId >= (UINT32)SMMU_E_CLIENT_ID_MAX) {
        return STATUS_INVALID_PARAMETER;
    }
    QCSMMU_DEVICE_CTX *ctx = (QCSMMU_DEVICE_CTX *)Context;
    ctx->IsrCallbacks[(UINT32)ClientId].Callback   = NULL;
    ctx->IsrCallbacks[(UINT32)ClientId].ClientCtx  = NULL;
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
    QCSMMU_DEVICE_CTX *ctx = (QCSMMU_DEVICE_CTX *)Context;
    ctx->FaultCallbacks[(UINT32)ClientId].Callback  = Callback;
    ctx->FaultCallbacks[(UINT32)ClientId].ClientCtx = ClientCtx;
    return STATUS_SUCCESS;
}

static NTSTATUS ApiSmmuTestTranslation(UINT64 Handle, UINT32 Flags, UINT64 Va, UINT64 *PaOut, UINT32 *StatusOut) {
    (void)Flags;
    if (!Handle || !PaOut) return STATUS_INVALID_PARAMETER;

    QCSMMU_PAGETABLE *pt = NULL;
    UINT32 magic = *(const UINT32 *)(uintptr_t)Handle;
    if (magic == QCSMMU_VCM_BARKER) {
        QCSMMU_VCM *vcm = (QCSMMU_VCM *)(uintptr_t)Handle;
        pt = vcm->PageTable;
    } else if (magic == QCSMMU_AVCM_BARKER) {
        QCSMMU_AVCM *avcm = (QCSMMU_AVCM *)(uintptr_t)Handle;
        if (avcm->Vcm && avcm->Vcm->VcmBarker == QCSMMU_VCM_BARKER) {
            pt = avcm->Vcm->PageTable;
        } else if (avcm->Domain && avcm->Domain->Magic == QCSMMU_DOMAIN_MAGIC) {
            pt = ((Va >> 48) != 0ULL && avcm->Domain->HighPt) ? avcm->Domain->HighPt : avcm->Domain->LowPt;
        }
    } else {
        return STATUS_INVALID_PARAMETER;
    }

    if (!pt || pt->Magic != QCSMMU_PT_MAGIC) {
        *PaOut = 0ULL;
        if (StatusOut) *StatusOut = 1U;
        return STATUS_UNSUCCESSFUL;
    }

    UINT64 pfn = 0ULL;
    NTSTATUS st = QcSmmuPtLookupPfn(pt, Va, &pfn);
    if (st >= 0) {
        *PaOut = (pfn << 12) | (Va & 0xFFFULL);
        if (StatusOut) *StatusOut = 0U;
        return STATUS_SUCCESS;
    }
    *PaOut = 0ULL;
    if (StatusOut) *StatusOut = 1U;
    return STATUS_UNSUCCESSFUL;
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
    return 1;
}

static NTSTATUS ApiIommuGetARIDConfig(PVOID Context, SMMU_E_CLIENT_ID ClientId,
                                      PDEVICE_OBJECT Pdo, PSMMU_ARID_INFO_PACK Pack)
{
    if (!is_valid_ctx(Context) || !Pack) return STATUS_INVALID_PARAMETER;
    QCSMMU_DEVICE_CTX *ctx = (QCSMMU_DEVICE_CTX *)Context;

    UINT8 *p = (UINT8 *)Pack;
    for (SIZE_T i = 0; i < sizeof(SMMU_ARID_INFO_PACK); i++) p[i] = 0U;

    for (UINT32 i = 0; i < ctx->DomainCount && i < QCSMMU_TOTAL_DOMAIN_SLOTS; i++) {
        QCSMMU_DOMAIN *dom = &ctx->Domains[i];
        if (!dom->Profile || dom->Profile->ClientId != ClientId) continue;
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

static UINT64 ApiVcmCreate(UINT64 StartAddr, UINT64 Len, UINT32 Attr) {
    QCSMMU_DEVICE_CTX *ctx = g_QcSmmuCtx;
    if (!ctx || !is_valid_vcm_attrib(Attr) || !is_sum_within_49bit(StartAddr, Len)) {
        return 0ULL;
    }

    QCSMMU_VCM *vcm = (QCSMMU_VCM *)QcSmmuAllocZero(sizeof(QCSMMU_VCM));
    if (!vcm) return 0ULL;

    vcm->VirtMemHead = vm_init(StartAddr, Len);
    if (!vcm->VirtMemHead) {
        QcSmmuFree(vcm);
        return 0ULL;
    }

    vcm->VcmBarker       = QCSMMU_VCM_BARKER;
    vcm->AssocStatus     = 0U;
    vcm->PageTableStatus = 1U;
    vcm->PageTable       = NULL;
    vcm->VcmStartAddr    = StartAddr;
    vcm->Len             = Len;
    vcm->Attr            = ctx->EnablePtCaching ? (Attr | VCM_CREATE_ATTR_PT_CACHED) : (Attr & ~VCM_CREATE_ATTR_PT_CACHED);
    vcm->ParentCtx       = ctx;
    QcSmmuSpinLockInit(&vcm->Lock);

    QcSmmuAtomicInc(&ctx->ActiveVcmCount);
    return (UINT64)(uintptr_t)vcm;
}

static NTSTATUS ApiVcmFree(UINT64 VcmHandle) {
    QCSMMU_VCM *vcm = (QCSMMU_VCM *)(uintptr_t)VcmHandle;
    if (!vcm || vcm->VcmBarker != QCSMMU_VCM_BARKER) return STATUS_INVALID_PARAMETER;

    KIRQL irql = QcSmmuSpinLockAcquire(&vcm->Lock);
    if (vcm->VcmBarker != QCSMMU_VCM_BARKER ||
        vcm->AvcmCount > 0U ||
        vm_has_active_reservation(vcm->VirtMemHead)) {
        QcSmmuSpinLockRelease(&vcm->Lock, irql);
        return STATUS_UNSUCCESSFUL;
    }

    QCSMMU_DEVICE_CTX  *ctx = vcm->ParentCtx;
    QCSMMU_PAGETABLE   *pt  = vcm->PageTable;
    QCSMMU_VIRTMEM_BLK *vm  = vcm->VirtMemHead;
    vcm->PageTable   = NULL;
    vcm->VirtMemHead = NULL;
    vcm->FreeHint    = NULL;
    vcm->VcmBarker   = 0U;
    QcSmmuSpinLockRelease(&vcm->Lock, irql);

    if (pt) {
        QcSmmuPtFree(pt);
    }
    vm_deinit(vm);
    QcSmmuFree(vcm);
    if (ctx) QcSmmuAtomicDec(&ctx->ActiveVcmCount);
    return STATUS_SUCCESS;
}

static UINT64 vcm_reserve_common(QCSMMU_VCM *Vcm, QCSMMU_BOUND *Bound,
                                 UINT64 Len, UINT32 AlignPow, UINT64 ReqVa, BOOLEAN FixedVa, UINT32 Attr)
{
    if (!Vcm || Vcm->VcmBarker != QCSMMU_VCM_BARKER) return 0ULL;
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

    QCSMMU_RES *res = (QCSMMU_RES *)QcSmmuAllocZero(sizeof(QCSMMU_RES));
    if (!res) return 0ULL;

    QCSMMU_VIRTMEM_BLK **head_ptr = Bound ? &Bound->VirtMemHead : &Vcm->VirtMemHead;
    QCSMMU_VIRTMEM_BLK **hint_ptr = Bound ? &Bound->FreeHint    : &Vcm->FreeHint;

    KIRQL irql = QcSmmuSpinLockAcquire(&Vcm->Lock);
    UINT64 va = 0ULL;
    BOOLEAN ok = FixedVa ? vm_alloc_at(head_ptr, hint_ptr, ReqVa & ~0xFFFULL, alloc_len, res, &va)
                         : vm_alloc(head_ptr, hint_ptr, alloc_len, res, AlignPow, 0, &va);
    QcSmmuSpinLockRelease(&Vcm->Lock, irql);

    if (!ok) {
        QcSmmuFree(res);
        return 0ULL;
    }

    if (!Bound || (Bound->Attr & VCM_BOUND_ATTR_PRE_RESERVE_PT) == 0U) {
        NTSTATUS st = QcSmmuPtReserveRange(Vcm->PageTable, va, aligned_len);
        if (st < 0) {
            irql = QcSmmuSpinLockAcquire(&Vcm->Lock);
            vm_free(head_ptr, hint_ptr, va);
            QcSmmuSpinLockRelease(&Vcm->Lock, irql);
            QcSmmuFree(res);
            return 0ULL;
        }
    }

    res->ResBarker = QCSMMU_RES_BARKER;
    res->Vcm       = Vcm;
    res->Bound     = Bound;
    res->Addr      = va;
    res->Size      = aligned_len;
    res->AllocSize = alloc_len;
    res->Attr      = Attr;
    res->Status    = 0U;

    if (Vcm->ParentCtx) QcSmmuAtomicInc(&Vcm->ParentCtx->ActiveResCount);
    return (UINT64)(uintptr_t)res;
}

static UINT64 ApiVcmReserve(UINT64 VcmHandle, UINT64 Len, UINT32 Attr) {
    return vcm_reserve_common((QCSMMU_VCM *)(uintptr_t)VcmHandle, NULL, Len, 2U, 0ULL, 0, Attr);
}

static UINT64 ApiVcmReserveAligned(UINT64 VcmHandle, UINT64 Len, UINT32 AlignPow, UINT32 Attr) {
    return vcm_reserve_common((QCSMMU_VCM *)(uintptr_t)VcmHandle, NULL, Len, AlignPow, 0ULL, 0, Attr);
}

static UINT64 ApiVcmReserveAt(UINT64 VcmHandle, UINT64 Len, UINT64 Va, UINT32 Attr) {
    return vcm_reserve_common((QCSMMU_VCM *)(uintptr_t)VcmHandle, NULL, Len, 2U, Va, 1, Attr);
}

static NTSTATUS ApiVcmUnreserve(UINT64 ResHandle) {
    QCSMMU_RES *res = (QCSMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCSMMU_RES_BARKER || !res->Vcm) return STATUS_INVALID_PARAMETER;
    QCSMMU_VCM *vcm = res->Vcm;

    if (res->Status == 1U || res->BackFilled) {
        QcSmmuPtUnmapRange(vcm->PageTable, res->Addr, res->Size);
        res->Status     = 0U;
        res->BackFilled = 0;
    }
    QcSmmuPtUnreserveRange(vcm->PageTable, res->Addr, res->Size);

    QCSMMU_VIRTMEM_BLK **head_ptr = res->Bound ? &res->Bound->VirtMemHead : &vcm->VirtMemHead;
    QCSMMU_VIRTMEM_BLK **hint_ptr = res->Bound ? &res->Bound->FreeHint    : &vcm->FreeHint;
    KIRQL irql = QcSmmuSpinLockAcquire(&vcm->Lock);
    vm_free(head_ptr, hint_ptr, res->Addr);
    QcSmmuSpinLockRelease(&vcm->Lock, irql);

    res->ResBarker = 0U;
    QcSmmuFree(res);
    if (vcm->ParentCtx) QcSmmuAtomicDec(&vcm->ParentCtx->ActiveResCount);
    return STATUS_SUCCESS;
}

static NTSTATUS ApiVcmSetReservationAttr(UINT64 ResHandle, UINT32 Attr) {
    QCSMMU_RES *res = (QCSMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCSMMU_RES_BARKER || !res->Vcm) return STATUS_INVALID_PARAMETER;
    res->Attr = Attr;
    if (res->Status == 1U && res->Vcm->PageTable) {
        UINT32 pt_attr = QcSmmuTranslateVcmAttrToPtAttr(Attr);
        return QcSmmuPtSetAttrRange(res->Vcm->PageTable, res->Addr, res->Size, pt_attr);
    }
    return STATUS_SUCCESS;
}

static UINT32 ApiVcmGetReservationAttr(UINT64 ResHandle) {
    QCSMMU_RES *res = (QCSMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCSMMU_RES_BARKER) return 0U;
    return res->Attr;
}

static NTSTATUS ApiVcmBack(UINT64 ResHandle, PMDL Mdl) {
    QCSMMU_RES *res = (QCSMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCSMMU_RES_BARKER || !res->Vcm || !Mdl) return STATUS_INVALID_PARAMETER;
    if ((res->Attr & VCM_RES_ATTR_PARTIAL_MAP) != 0U) return STATUS_INVALID_PARAMETER;
    if (res->Status == 1U) return STATUS_INVALID_PARAMETER;

    UINT64 num_pages = mdl_get_page_count(Mdl);
    if (num_pages == 0ULL || (num_pages << 12) > res->Size) return STATUS_INVALID_PARAMETER;

    UINT32 pt_attr = QcSmmuTranslateVcmAttrToPtAttr(res->Attr);
    NTSTATUS st = QcSmmuPtMapPages(res->Vcm->PageTable, res->Addr, mdl_get_pfn_array(Mdl), num_pages, pt_attr);
    if (st < 0) return st;

    res->NumberOfBackingPages = num_pages;
    res->Status = 1U;
    KIRQL irql = QcSmmuSpinLockAcquire(&res->Vcm->Lock);
    vm_set_status(res->Bound ? res->Bound->VirtMemHead : res->Vcm->VirtMemHead, res->Addr, QCSMMU_VM_COMMITTED);
    QcSmmuSpinLockRelease(&res->Vcm->Lock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS ApiVcmBackContiguous(UINT64 ResHandle, UINT64 PhysAddr, UINT64 Len) {
    QCSMMU_RES *res = (QCSMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCSMMU_RES_BARKER || !res->Vcm) return STATUS_INVALID_PARAMETER;
    if ((res->Attr & VCM_RES_ATTR_PARTIAL_MAP) != 0U) return STATUS_INVALID_PARAMETER;
    if (res->Status == 1U || Len == 0ULL || Len > res->Size || (Len & 0xFFFULL) != 0ULL || (PhysAddr & 0xFFFULL) != 0ULL) {
        return STATUS_INVALID_PARAMETER;
    }

    UINT32 pt_attr = QcSmmuTranslateVcmAttrToPtAttr(res->Attr);
    NTSTATUS st = QcSmmuPtMapContiguous(res->Vcm->PageTable, res->Addr, PhysAddr, Len, pt_attr);
    if (st < 0) return st;

    res->NumberOfBackingPages = Len >> 12;
    res->Status = 1U;
    KIRQL irql = QcSmmuSpinLockAcquire(&res->Vcm->Lock);
    vm_set_status(res->Bound ? res->Bound->VirtMemHead : res->Vcm->VirtMemHead, res->Addr, QCSMMU_VM_COMMITTED);
    QcSmmuSpinLockRelease(&res->Vcm->Lock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS ApiVcmUnback(UINT64 ResHandle) {
    QCSMMU_RES *res = (QCSMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCSMMU_RES_BARKER || !res->Vcm) return STATUS_INVALID_PARAMETER;
    if (res->Status == 0U && !res->BackFilled) return STATUS_SUCCESS;

    NTSTATUS st = QcSmmuPtUnmapRange(res->Vcm->PageTable, res->Addr, res->Size);
    res->NumberOfBackingPages = 0ULL;
    res->Status     = 0U;
    res->BackFilled = 0;
    KIRQL irql = QcSmmuSpinLockAcquire(&res->Vcm->Lock);
    vm_set_status(res->Bound ? res->Bound->VirtMemHead : res->Vcm->VirtMemHead, res->Addr, QCSMMU_VM_RESERVED);
    QcSmmuSpinLockRelease(&res->Vcm->Lock, irql);
    return st;
}

static UINT64 ApiVcmAssoc(UINT64 VcmHandle, UINT64 DevHandle, UINT32 Attr) {
    QCSMMU_VCM *vcm = (QCSMMU_VCM *)(uintptr_t)VcmHandle;
    QCSMMU_DOMAIN *dom = (QCSMMU_DOMAIN *)(uintptr_t)DevHandle;
    if (!vcm || vcm->VcmBarker != QCSMMU_VCM_BARKER || !dom || dom->Magic != QCSMMU_DOMAIN_MAGIC) {
        return 0ULL;
    }

    if (((UINT32)dom->Profile->Acvm & vcm->Attr) == 0U && dom->Profile->Acvm != SMMU_E_ACVM_HLOS) {
        return 0ULL;
    }

    KIRQL irql = QcSmmuSpinLockAcquire(&vcm->Lock);
    BOOLEAN need_pt = (vcm->PageTableStatus != 0U || !vcm->PageTable) ? 1 : 0;
    QcSmmuSpinLockRelease(&vcm->Lock, irql);

    if (need_pt) {
        SMMU_PAGETABLE_RANGE range = (Attr & VCM_ASSOC_ATTR_HIGH_RANGE) ? SMMU_PT_HIGH_RANGE : SMMU_PT_LOW_RANGE;
        BOOLEAN pt_cached = (vcm->Attr & VCM_CREATE_ATTR_PT_CACHED) ? 1 : 0;
        QCSMMU_PAGETABLE *new_pt = NULL;
        NTSTATUS st = QcSmmuPtAlloc(vcm->ParentCtx, vcm->VcmStartAddr, vcm->Len,
                                    range, pt_cached, &new_pt);
        if (st < 0) return 0ULL;

        QCSMMU_PAGETABLE *drop_pt = NULL;
        irql = QcSmmuSpinLockAcquire(&vcm->Lock);
        if (vcm->PageTableStatus != 0U || !vcm->PageTable) {
            vcm->PageTable       = new_pt;
            vcm->PageTableStatus = 0U;
        } else {
            drop_pt = new_pt;
        }
        QcSmmuSpinLockRelease(&vcm->Lock, irql);
        if (drop_pt) {
            QcSmmuPtFree(drop_pt);
        }
    }

    QCSMMU_AVCM *avcm = (QCSMMU_AVCM *)QcSmmuAllocZero(sizeof(QCSMMU_AVCM));
    if (!avcm) return 0ULL;

    avcm->AvcmBarker = QCSMMU_AVCM_BARKER;
    avcm->Vcm        = vcm;
    avcm->Domain     = dom;
    avcm->Attr       = Attr;
    avcm->Status     = 1U;

    irql = QcSmmuSpinLockAcquire(&vcm->Lock);
    avcm->NextInVcm   = vcm->AvcmListHead;
    vcm->AvcmListHead = avcm;
    vcm->AvcmCount++;
    vcm->AssocStatus  = 1U;
    QcSmmuSpinLockRelease(&vcm->Lock, irql);

    if (vcm->ParentCtx) QcSmmuAtomicInc(&vcm->ParentCtx->ActiveAvcmCount);
    return (UINT64)(uintptr_t)avcm;
}

static NTSTATUS ApiVcmDeassoc(UINT64 AvcmHandle) {
    QCSMMU_AVCM *avcm = (QCSMMU_AVCM *)(uintptr_t)AvcmHandle;
    if (!avcm || avcm->AvcmBarker != QCSMMU_AVCM_BARKER || !avcm->Vcm) return STATUS_INVALID_PARAMETER;
    if (avcm->Status == 0U) return STATUS_UNSUCCESSFUL;

    QCSMMU_VCM *vcm = avcm->Vcm;
    KIRQL irql = QcSmmuSpinLockAcquire(&vcm->Lock);
    QCSMMU_AVCM **pp = &vcm->AvcmListHead;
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
    QcSmmuSpinLockRelease(&vcm->Lock, irql);

    avcm->AvcmBarker = 0U;
    QcSmmuFree(avcm);
    if (vcm->ParentCtx) QcSmmuAtomicDec(&vcm->ParentCtx->ActiveAvcmCount);
    return STATUS_SUCCESS;
}

static NTSTATUS ApiVcmActivate(UINT64 AvcmHandle) {
    QCSMMU_AVCM *avcm = (QCSMMU_AVCM *)(uintptr_t)AvcmHandle;
    if (!avcm || avcm->AvcmBarker != QCSMMU_AVCM_BARKER || !avcm->Vcm || !avcm->Domain) {
        return STATUS_INVALID_PARAMETER;
    }
    if (avcm->Status == 0U) return STATUS_UNSUCCESSFUL;

    NTSTATUS st = QcSmmuPtBindDomain(avcm->Domain, avcm->Vcm->PageTable);
    if (st < 0) return st;
    avcm->Status = 0U;
    return STATUS_SUCCESS;
}

static NTSTATUS ApiVcmDeactivate(UINT64 AvcmHandle) {
    QCSMMU_AVCM *avcm = (QCSMMU_AVCM *)(uintptr_t)AvcmHandle;
    if (!avcm || avcm->AvcmBarker != QCSMMU_AVCM_BARKER || !avcm->Vcm || !avcm->Domain) {
        return STATUS_INVALID_PARAMETER;
    }
    if (avcm->Status != 0U) return STATUS_UNSUCCESSFUL;

    NTSTATUS st = QcSmmuPtUnbindDomain(avcm->Domain, avcm->Vcm->PageTable);
    if (st < 0) return st;
    avcm->Status = 1U;
    return STATUS_SUCCESS;
}

static UINT64 ApiVcmGetDevAddr(UINT64 ResHandle) {
    QCSMMU_RES *res = (QCSMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCSMMU_RES_BARKER) return 1ULL;
    return res->Addr;
}

static UINT64 ApiVcmGetReservation(UINT64 VcmHandle, UINT64 DevAddr) {
    QCSMMU_VCM *vcm = (QCSMMU_VCM *)(uintptr_t)VcmHandle;
    if (!vcm || vcm->VcmBarker != QCSMMU_VCM_BARKER) return 0ULL;
    KIRQL irql = QcSmmuSpinLockAcquire(&vcm->Lock);
    QCSMMU_RES *res = vm_find_res(vcm->VirtMemHead, DevAddr);
    QcSmmuSpinLockRelease(&vcm->Lock, irql);
    return (UINT64)(uintptr_t)res;
}

static UINT64 ApiVcmCreateBound(UINT64 VcmHandle, UINT64 Len, UINT32 Attr) {
    QCSMMU_VCM *vcm = (QCSMMU_VCM *)(uintptr_t)VcmHandle;
    if (!vcm || vcm->VcmBarker != QCSMMU_VCM_BARKER || Len == 0ULL || vcm->AssocStatus != 1U) {
        return 0ULL;
    }
    if ((Attr & VCM_BOUND_ATTR_BACK_IN_BOUND) != 0U && (Attr & VCM_BOUND_ATTR_PRE_RESERVE_PT) == 0U) {
        return 0ULL;
    }

    if (Len > ((1ULL << 49) - 0x1000ULL)) return 0ULL;
    UINT64 aligned_len = (Len + 0xFFFULL) & ~0xFFFULL;
    if (aligned_len == 0ULL || aligned_len < Len) return 0ULL;
    QCSMMU_BOUND *bnd = (QCSMMU_BOUND *)QcSmmuAllocZero(sizeof(QCSMMU_BOUND));
    if (!bnd) return 0ULL;

    KIRQL irql = QcSmmuSpinLockAcquire(&vcm->Lock);
    UINT64 va = 0ULL;
    BOOLEAN ok = vm_alloc(&vcm->VirtMemHead, &vcm->FreeHint, aligned_len, NULL, 10U, 1, &va);
    QcSmmuSpinLockRelease(&vcm->Lock, irql);
    if (!ok) {
        QcSmmuFree(bnd);
        return 0ULL;
    }

    bnd->VirtMemHead = vm_init(va, aligned_len);
    if (!bnd->VirtMemHead) {
        irql = QcSmmuSpinLockAcquire(&vcm->Lock);
        vm_free(&vcm->VirtMemHead, &vcm->FreeHint, va);
        QcSmmuSpinLockRelease(&vcm->Lock, irql);
        QcSmmuFree(bnd);
        return 0ULL;
    }

    if ((Attr & VCM_BOUND_ATTR_PRE_RESERVE_PT) != 0U) {
        NTSTATUS st = QcSmmuPtReserveRange(vcm->PageTable, va, aligned_len);
        if (st < 0) {
            vm_deinit(bnd->VirtMemHead);
            irql = QcSmmuSpinLockAcquire(&vcm->Lock);
            vm_free(&vcm->VirtMemHead, &vcm->FreeHint, va);
            QcSmmuSpinLockRelease(&vcm->Lock, irql);
            QcSmmuFree(bnd);
            return 0ULL;
        }
    }

    bnd->BoundBarker    = QCSMMU_BOUND_BARKER;
    bnd->Vcm            = vcm;
    bnd->Attr           = Attr;
    bnd->BoundStartAddr = va;
    bnd->BoundLen       = aligned_len;

    if (vcm->ParentCtx) QcSmmuAtomicInc(&vcm->ParentCtx->ActiveBoundCount);
    return (UINT64)(uintptr_t)bnd;
}

static UINT64 ApiVcmReserveInBound(UINT64 BoundHandle, UINT64 Len, UINT32 Attr) {
    QCSMMU_BOUND *bnd = (QCSMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCSMMU_BOUND_BARKER) return 0ULL;
    return vcm_reserve_common(bnd->Vcm, bnd, Len, 2U, 0ULL, 0, Attr);
}

static UINT64 ApiVcmReserveAlignedInBound(UINT64 BoundHandle, UINT64 Len, UINT32 AlignPow, UINT32 Attr) {
    QCSMMU_BOUND *bnd = (QCSMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCSMMU_BOUND_BARKER) return 0ULL;
    return vcm_reserve_common(bnd->Vcm, bnd, Len, AlignPow, 0ULL, 0, Attr);
}

static UINT64 ApiVcmReserveAtInBound(UINT64 BoundHandle, UINT64 Len, UINT64 Va, UINT32 Attr) {
    QCSMMU_BOUND *bnd = (QCSMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCSMMU_BOUND_BARKER) return 0ULL;
    return vcm_reserve_common(bnd->Vcm, bnd, Len, 2U, Va, 1, Attr);
}

static NTSTATUS ApiVcmFreeBound(UINT64 BoundHandle) {
    QCSMMU_BOUND *bnd = (QCSMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCSMMU_BOUND_BARKER || !bnd->Vcm) return STATUS_INVALID_PARAMETER;

    QCSMMU_VCM *vcm = bnd->Vcm;
    KIRQL irql = QcSmmuSpinLockAcquire(&vcm->Lock);
    if (bnd->BoundBarker != QCSMMU_BOUND_BARKER || vm_has_active_reservation(bnd->VirtMemHead)) {
        QcSmmuSpinLockRelease(&vcm->Lock, irql);
        return STATUS_UNSUCCESSFUL;
    }
    QCSMMU_VIRTMEM_BLK *bnd_vm = bnd->VirtMemHead;
    UINT64 start_addr = bnd->BoundStartAddr;
    UINT64 bound_len  = bnd->BoundLen;
    UINT32 bound_attr = bnd->Attr;
    bnd->VirtMemHead  = NULL;
    bnd->FreeHint     = NULL;
    bnd->BoundBarker  = 0U;
    QcSmmuSpinLockRelease(&vcm->Lock, irql);

    if ((bound_attr & VCM_BOUND_ATTR_PRE_RESERVE_PT) != 0U) {
        QcSmmuPtUnreserveRange(vcm->PageTable, start_addr, bound_len);
    }
    vm_deinit(bnd_vm);

    irql = QcSmmuSpinLockAcquire(&vcm->Lock);
    vm_free(&vcm->VirtMemHead, &vcm->FreeHint, start_addr);
    QcSmmuSpinLockRelease(&vcm->Lock, irql);

    QcSmmuFree(bnd);
    if (vcm->ParentCtx) QcSmmuAtomicDec(&vcm->ParentCtx->ActiveBoundCount);
    return STATUS_SUCCESS;
}

static UINT64 ApiVcmGetBoundStartAddr(UINT64 BoundHandle) {
    QCSMMU_BOUND *bnd = (QCSMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCSMMU_BOUND_BARKER) return 1ULL;
    return bnd->BoundStartAddr;
}

static UINT64 ApiVcmGetBoundSize(UINT64 BoundHandle) {
    QCSMMU_BOUND *bnd = (QCSMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCSMMU_BOUND_BARKER) return 0ULL;
    return bnd->BoundLen;
}

static NTSTATUS ApiVcmBackInBound(UINT64 BoundHandle, UINT64 Va, UINT64 Len, PMDL Mdl, UINT32 Attr) {
    QCSMMU_BOUND *bnd = (QCSMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCSMMU_BOUND_BARKER || !bnd->Vcm || !Mdl) return STATUS_INVALID_PARAMETER;
    if ((bnd->Attr & VCM_BOUND_ATTR_BACK_IN_BOUND) == 0U) return STATUS_INVALID_PARAMETER;

    UINT64 num_pages = mdl_get_page_count(Mdl);
    if (Len == 0ULL || (num_pages << 12) != Len) return STATUS_INVALID_PARAMETER;
    if ((Va + Len) < Va || Va < bnd->BoundStartAddr || Len > bnd->BoundLen ||
        (Va - bnd->BoundStartAddr) > (bnd->BoundLen - Len)) {
        return STATUS_INVALID_PARAMETER;
    }

    UINT32 pt_attr = QcSmmuTranslateVcmAttrToPtAttr(Attr);
    return QcSmmuPtMapPages(bnd->Vcm->PageTable, Va, mdl_get_pfn_array(Mdl), num_pages, pt_attr);
}

static NTSTATUS ApiVcmUnbackInBound(UINT64 BoundHandle, UINT64 Va, UINT64 Len) {
    QCSMMU_BOUND *bnd = (QCSMMU_BOUND *)(uintptr_t)BoundHandle;
    if (!bnd || bnd->BoundBarker != QCSMMU_BOUND_BARKER || !bnd->Vcm || Len == 0ULL) return STATUS_INVALID_PARAMETER;
    if ((bnd->Attr & VCM_BOUND_ATTR_BACK_IN_BOUND) == 0U) return STATUS_INVALID_PARAMETER;
    if ((Va + Len) < Va || Va < bnd->BoundStartAddr || Len > bnd->BoundLen ||
        (Va - bnd->BoundStartAddr) > (bnd->BoundLen - Len)) {
        return STATUS_INVALID_PARAMETER;
    }
    return QcSmmuPtUnmapRange(bnd->Vcm->PageTable, Va, Len);
}

static NTSTATUS ApiVcmBackFill(UINT64 ResHandle) {
    QCSMMU_RES *res = (QCSMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCSMMU_RES_BARKER || !res->Vcm || !res->Vcm->ParentCtx) {
        return STATUS_UNSUCCESSFUL;
    }
    if (res->BackFilled || res->Status != 1U) return STATUS_SUCCESS;
    UINT64 total_pages = res->Size >> 12;
    if (total_pages <= res->NumberOfBackingPages) return STATUS_SUCCESS;
    if (res->Vcm->ParentCtx->GhostPagePa == 0ULL) return STATUS_UNSUCCESSFUL;

    UINT64 ghost_pfn = res->Vcm->ParentCtx->GhostPagePa >> 12;
    UINT32 pt_attr   = QcSmmuTranslateVcmAttrToPtAttr(res->Attr);
    UINT64 fill_va   = res->Addr + (res->NumberOfBackingPages << 12);
    UINT64 fill_cnt  = total_pages - res->NumberOfBackingPages;

    NTSTATUS st = QcSmmuPtMapFillPfn(res->Vcm->PageTable, fill_va, ghost_pfn, fill_cnt, pt_attr);
    if (st < 0) return st;
    res->BackFilled = 1;
    return STATUS_SUCCESS;
}

static NTSTATUS ApiVcmBackUnfill(UINT64 ResHandle) {
    QCSMMU_RES *res = (QCSMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCSMMU_RES_BARKER || !res->Vcm) return STATUS_INVALID_PARAMETER;
    if (!res->BackFilled) return STATUS_SUCCESS;

    UINT64 total_pages = res->Size >> 12;
    if (total_pages > res->NumberOfBackingPages) {
        UINT64 va  = res->Addr + (res->NumberOfBackingPages << 12);
        UINT64 len = (total_pages - res->NumberOfBackingPages) << 12;
        QcSmmuPtUnmapRange(res->Vcm->PageTable, va, len);
    }
    res->BackFilled = 0;
    return STATUS_SUCCESS;
}

static NTSTATUS ApiVcmClearFault(UINT64 Handle) {
    if (!Handle) return STATUS_INVALID_PARAMETER;
    UINT32 magic = *(const UINT32 *)(uintptr_t)Handle;
    if (magic == QCSMMU_DOMAIN_MAGIC) {
        QcSmmuHwClearFault((QCSMMU_DOMAIN *)(uintptr_t)Handle);
        return STATUS_SUCCESS;
    }
    if (magic == QCSMMU_AVCM_BARKER) {
        QCSMMU_AVCM *avcm = (QCSMMU_AVCM *)(uintptr_t)Handle;
        if (!avcm->Domain) return STATUS_INVALID_PARAMETER;
        QcSmmuHwClearFault(avcm->Domain);
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_PARAMETER;
}

static NTSTATUS ApiVcmGetFaultInfo(UINT64 AvcmHandle, PSMMU_FAULT_INFO FaultInfo) {
    QCSMMU_AVCM *avcm = (QCSMMU_AVCM *)(uintptr_t)AvcmHandle;
    if (!avcm || avcm->AvcmBarker != QCSMMU_AVCM_BARKER || !avcm->Domain || !FaultInfo) {
        return STATUS_NOT_SUPPORTED;
    }
    return QcSmmuHwReadFaultInfo(avcm->Domain, FaultInfo);
}

static NTSTATUS ApiVcmVirtualToPhysical(UINT64 VcmHandle, UINT64 Va, UINT64 Len, PMDL MdlOut) {
    QCSMMU_VCM *vcm = (QCSMMU_VCM *)(uintptr_t)VcmHandle;
    if (!vcm || vcm->VcmBarker != QCSMMU_VCM_BARKER || !vcm->PageTable || Len == 0ULL || !MdlOut) {
        return STATUS_UNSUCCESSFUL;
    }
    if (Len > (1ULL << 49) || (Va + Len) < Va) {
        return STATUS_UNSUCCESSFUL;
    }
    UINT64 req_pages = (Len + 0xFFFULL) >> 12;
    if (mdl_get_page_count(MdlOut) < req_pages) return STATUS_UNSUCCESSFUL;

    UINT64 *pfns = mdl_get_pfn_array(MdlOut);
    UINT64 base_va = Va & ~0xFFFULL;
    return QcSmmuPtLookupPfnRange(vcm->PageTable, base_va, req_pages, pfns);
}

static NTSTATUS ApiVcmPartialBackUnback(UINT64 ResHandle, PSMMU_PARTIAL_MAP_PAGE_LIST PageList) {
    QCSMMU_RES *res = (QCSMMU_RES *)(uintptr_t)ResHandle;
    if (!res || res->ResBarker != QCSMMU_RES_BARKER || !res->Vcm || !PageList || !PageList->pPageMap) {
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

    UINT32 pt_attr = QcSmmuTranslateVcmAttrToPtAttr(res->Attr);
    NTSTATUS st = QcSmmuPtPartialMapUnmap(res->Vcm->PageTable, res->Addr, res->Size, PageList, pt_attr);
    if (st >= 0 && any_mapped) {
        res->BackFilled = 1;
    }
    return st;
}

static UINT64 ApiVcmGetPTBaseAddr(UINT64 AvcmHandle) {
    QCSMMU_AVCM *avcm = (QCSMMU_AVCM *)(uintptr_t)AvcmHandle;
    if (!avcm || avcm->AvcmBarker != QCSMMU_AVCM_BARKER || !avcm->Vcm ||
        avcm->Vcm->PageTableStatus != 0U || !avcm->Vcm->PageTable || !avcm->Vcm->PageTable->RootPage) {
        return 1ULL;
    }
    return avcm->Vcm->PageTable->RootPage->Pa;
}

static NTSTATUS ApiVcmFlushTLB(UINT64 Handle) {
    if (!Handle) return STATUS_INVALID_PARAMETER;
    UINT32 magic = *(const UINT32 *)(uintptr_t)Handle;
    if (magic == QCSMMU_VCM_BARKER) {
        QCSMMU_VCM *vcm = (QCSMMU_VCM *)(uintptr_t)Handle;
        if (vcm->PageTable) {
            QcSmmuPtFlushBoundDomains(vcm->PageTable, 0ULL, 0ULL, 0);
        }
        return STATUS_SUCCESS;
    }
    if (magic == QCSMMU_AVCM_BARKER) {
        QCSMMU_AVCM *avcm = (QCSMMU_AVCM *)(uintptr_t)Handle;
        if (!avcm->Domain) return STATUS_INVALID_PARAMETER;
        QcSmmuHwFlushDomain(avcm->Domain);
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_PARAMETER;
}

static NTSTATUS ApiVcmPutDomainInPassThrough(PVOID Context, UINT64 AvcmHandle, BOOLEAN EnablePassThrough) {
    (void)Context;
    QCSMMU_AVCM *avcm = (QCSMMU_AVCM *)(uintptr_t)AvcmHandle;
    if (!avcm || avcm->AvcmBarker != QCSMMU_AVCM_BARKER || !avcm->Domain) return STATUS_INVALID_PARAMETER;
    NTSTATUS st = QcSmmuPtSetDomainPassThrough(avcm->Domain, EnablePassThrough);
    if (st >= 0) {
        avcm->Status = EnablePassThrough ? 1U : 0U;
    }
    return st;
}

/* ==================== Interface Table Builder ==================== */

void QcSmmuInitInterfaceTable(PSMMU_DRIVER_INTERFACE_2 Iface, PVOID Context,
                              void (*RefFn)(PVOID), void (*DerefFn)(PVOID),
                              USHORT Size, USHORT Version)
{
    UINT8 *p = (UINT8 *)Iface;
    for (SIZE_T i = 0; i < sizeof(SMMU_DRIVER_INTERFACE_2); i++) p[i] = 0U;

    Iface->Interface.Size                 = Size;
    Iface->Interface.Version              = Version;
    Iface->Interface.Context              = Context;
    Iface->Interface.InterfaceReference   = RefFn;
    Iface->Interface.InterfaceDereference = DerefFn;
    Iface->Signature                      = SMMU_INTERFACE_SIGNATURE;

    Iface->SmmuSetState               = ApiSmmuSetState;
    Iface->SmmuGetContextBankConfig   = ApiSmmuGetContextBankConfig;
    Iface->SmmuRegisterIsr            = ApiSmmuRegisterIsr;
    Iface->SmmuUnregisterIsr          = ApiSmmuUnregisterIsr;
    Iface->SmmuTestTranslation        = ApiSmmuTestTranslation;
    Iface->VcmCreate                  = ApiVcmCreate;
    Iface->VcmFree                    = ApiVcmFree;
    Iface->VcmReserve                 = ApiVcmReserve;
    Iface->VcmReserveAligned          = ApiVcmReserveAligned;
    Iface->VcmReserveAt               = ApiVcmReserveAt;
    Iface->VcmUnreserve               = ApiVcmUnreserve;
    Iface->VcmSetReservationAttr      = ApiVcmSetReservationAttr;
    Iface->VcmGetReservationAttr      = ApiVcmGetReservationAttr;
    Iface->VcmBack                    = ApiVcmBack;
    Iface->VcmUnback                  = ApiVcmUnback;
    Iface->VcmAssoc                   = ApiVcmAssoc;
    Iface->VcmDeassoc                 = ApiVcmDeassoc;
    Iface->VcmActivate                = ApiVcmActivate;
    Iface->VcmDeactivate              = ApiVcmDeactivate;
    Iface->VcmGetDevAddr              = ApiVcmGetDevAddr;
    Iface->VcmGetReservation          = ApiVcmGetReservation;
    Iface->VcmCreateBound             = ApiVcmCreateBound;
    Iface->VcmReserveInBound          = ApiVcmReserveInBound;
    Iface->VcmReserveAlignedInBound   = ApiVcmReserveAlignedInBound;
    Iface->VcmReserveAtInBound        = ApiVcmReserveAtInBound;
    Iface->VcmFreeBound               = ApiVcmFreeBound;
    Iface->VcmGetBoundStartAddr       = ApiVcmGetBoundStartAddr;
    Iface->VcmGetBoundSize            = ApiVcmGetBoundSize;
    Iface->VcmBackFill                = ApiVcmBackFill;
    Iface->VcmBackUnfill              = ApiVcmBackUnfill;
    Iface->VcmClearFault              = ApiVcmClearFault;
    Iface->VcmBackInBound             = ApiVcmBackInBound;
    Iface->VcmUnbackInBound           = ApiVcmUnbackInBound;
    Iface->VcmGetFaultInfo            = ApiVcmGetFaultInfo;
    Iface->VcmVirtualToPhysical       = ApiVcmVirtualToPhysical;
    Iface->VcmPartialBackUnback       = ApiVcmPartialBackUnback;
    Iface->VcmGetPTBaseAddr           = ApiVcmGetPTBaseAddr;
    Iface->VcmBackContiguous          = ApiVcmBackContiguous;
    Iface->SmmuSetPRRCfg              = ApiSmmuSetPRRCfg;
    Iface->SmmuUnsetPRRCfg            = ApiSmmuUnsetPRRCfg;
    Iface->VcmGetSecureFaultInfo      = NULL;
    Iface->IommuGetARIDConfig         = ApiIommuGetARIDConfig;
    Iface->IommuRegisterFaultCallBack = ApiIommuRegisterFaultCallBack;
    Iface->IsMSFTHyperVEnabled        = ApiIsMSFTHyperVEnabled;
    Iface->VcmFlushTLB                = ApiVcmFlushTLB;
    Iface->VcmPutDomainInPassThrough  = ApiVcmPutDomainInPassThrough;
    Iface->SmmuSetPowerState          = ApiSmmuSetPowerState;
}
