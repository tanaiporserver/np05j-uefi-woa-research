/*
 * test_qciommu8750_host.c — Comprehensive ASan + UBSan Host Verification Suite for qciommu8750
 *
 * Compiles core/qciommu8750_hw.c, core/qciommu8750_pt.c, core/qciommu8750_vcm.c natively on Linux
 * with a strict Mock ARM MMU-500 hardware simulator that ABORTS immediately on ANY forbidden EL1 write:
 *   - sCR0 (0x00), sCR2 (0x08), sGFSR (0x48), TLBIALLNSNH (0x68), TLBIALLH (0x6C)
 *   - ANY CB_ACTLR (+0x04)
 *   - APPS_SMMU SMR[0..5], S2CR[0..5], SMR[127], S2CR[127]
 *   - APPS_SMMU GR1 CBAR/CBA2R for CB[0..5] or CB[83..111]
 *   - APPS_SMMU CB page for CB[0..1], CB[3..5], CB[83..111] (ONLY MdpCb=CB2 & dynamic CB 6..82!)
 *   - KGSL_SMMU CB[2], SMR[31], or SMR writes with non-HLOS SIDs (SID 2 VMID 0x0A / SID 3 VMID 0x26)
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../include/qciommu8750_internal.h"

/* ==================== Host Platform Primitives ==================== */

QCIOMMU_DEVICE_CTX *g_QcIommuCtx = NULL;
static uint64_t g_MockPhysNextPa = 0x0000000180000000ULL;
static long     g_AllocBalance   = 0;
static long     g_PhysBalance    = 0;

typedef struct _PHYS_TRACK {
    void               *Va;
    uint64_t            Pa;
    struct _PHYS_TRACK *Next;
} PHYS_TRACK;

static PHYS_TRACK *g_PhysList = NULL;

PVOID QcIommuAllocZero(SIZE_T Bytes) {
    void *p = calloc(1, Bytes);
    assert(p != NULL);
    g_AllocBalance++;
    return p;
}

void QcIommuFree(PVOID Ptr) {
    if (Ptr) {
        g_AllocBalance--;
        free(Ptr);
    }
}

PVOID QcIommuAllocPhysPage(UINT64 *OutPa) {
    void *va = aligned_alloc(4096, 4096);
    assert(va != NULL);
    memset(va, 0, 4096);
    uint64_t pa = g_MockPhysNextPa;
    g_MockPhysNextPa += 0x1000ULL;
    if (OutPa) *OutPa = pa;

    PHYS_TRACK *t = (PHYS_TRACK *)calloc(1, sizeof(PHYS_TRACK));
    assert(t != NULL);
    t->Va = va;
    t->Pa = pa;
    t->Next = g_PhysList;
    g_PhysList = t;
    g_PhysBalance++;
    return va;
}

void QcIommuFreePhysPage(PVOID Va) {
    if (!Va) return;
    PHYS_TRACK **pp = &g_PhysList;
    int found = 0;
    while (*pp) {
        if ((*pp)->Va == Va) {
            PHYS_TRACK *t = *pp;
            *pp = t->Next;
            free(t);
            found = 1;
            break;
        }
        pp = &(*pp)->Next;
    }
    assert(found == 1);
    g_PhysBalance--;
    free(Va);
}

void QcIommuCleanCacheLine(PVOID Va, SIZE_T Bytes) { (void)Va; (void)Bytes; }
void QcIommuSpinLockInit(KSPIN_LOCK *Lock) { *Lock = 0; }
KIRQL QcIommuSpinLockAcquire(KSPIN_LOCK *Lock) { assert(*Lock == 0); *Lock = 1; return 0; }
void QcIommuSpinLockRelease(KSPIN_LOCK *Lock, KIRQL OldIrql) { (void)OldIrql; assert(*Lock == 1); *Lock = 0; }
LONG QcIommuAtomicInc(volatile LONG *Val) { return ++(*Val); }
LONG QcIommuAtomicDec(volatile LONG *Val) { return --(*Val); }

/* ==================== Strict Mock ARM MMU-500 Hardware Simulator ==================== */

typedef struct _MOCK_SMMU {
    uint8_t  Regs[SM8750_APPS_SMMU_SPAN];
    uint32_t WriteCount;
    uint32_t Gr0SmrWriteCount;
    uint32_t Gr1WriteCount;
    uint32_t CbSctlrDisableCount;
    uint32_t TlbSyncCount;
    uint32_t TlbIAllCount;
    uint32_t TlbIAsidCount;
    uint32_t TlbIVaCount;
} MOCK_SMMU;

static MOCK_SMMU g_MockApps;
static MOCK_SMMU g_MockKgsl;

static void mock_write_raw32(uint8_t *buf, uint32_t off, uint32_t val) {
    memcpy(buf + off, &val, sizeof(val));
}

static uint32_t mock_read_raw32(const uint8_t *buf, uint32_t off) {
    uint32_t v = 0;
    memcpy(&v, buf + off, sizeof(v));
    return v;
}

static void mock_hw_reset(void) {
    memset(&g_MockApps, 0, sizeof(g_MockApps));
    memset(&g_MockKgsl, 0, sizeof(g_MockKgsl));

    /* APPS_SMMU @ 0x15000000: 112 CBs, 128 SMRs, 4KB page, numpage=128 (cb_space=0x80000), OAS=5 (48b), VMID16=1 */
    mock_write_raw32(g_MockApps.Regs, 0x0020U, 128U);                      /* IDR0: NUMSMRG=128 */
    mock_write_raw32(g_MockApps.Regs, 0x0024U, (6U << 28) | 112U);         /* IDR1: NUMPAGENDXB=6 (128pg), NUMCB=112 */
    mock_write_raw32(g_MockApps.Regs, 0x0028U, (5U << 4) | (1U << 15));    /* IDR2: OAS=5, VMID16S=1 */

    /* Pre-populated XBL/TZ SMRs 0..5 (SMR[2] = XBL DisplayDxe SID 0x0800 mask 0x0002 -> CB 2!) */
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 0U * 4U, 0x80000482U);     /* TZ crypto */
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 0U * 4U, 0x00000000U);
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 1U * 4U, 0x80001000U);     /* ADSP secure */
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 1U * 4U, 0x00000001U);
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 2U * 4U, 0x80020800U);     /* XBL DisplayDxe MdpCb -> CB 2 */
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 2U * 4U, 0x00000002U);
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 3U * 4U, 0x80000060U);     /* UFS bypass */
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 3U * 4U, 0x00010000U);
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 4U * 4U, 0x80000040U);     /* USB0 bypass */
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 4U * 4U, 0x00010000U);
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 5U * 4U, 0x807F1400U);     /* PCIe0 bypass */
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 5U * 4U, 0x00010000U);

    /* GR1 CBAR: CB 0..5 locked (type=1 vmid!=0xFF), CB 6..82 free (type=1 vmid=0xFF), CB 83..111 secure (type=3) */
    for (uint32_t cb = 0; cb < 112U; cb++) {
        uint32_t cbar;
        if (cb < 6U) {
            cbar = (1U << 16) | (cb + 1U);
        } else if (cb <= 82U) {
            cbar = (1U << 16) | 0xFFU;
        } else {
            cbar = (3U << 16) | 0x55U;
        }
        mock_write_raw32(g_MockApps.Regs, 0x1000U + cb * 4U, cbar);
    }
    /* Pre-enable XBL MdpCb (CB 2) SCTLR.M=1 */
    mock_write_raw32(g_MockApps.Regs, 0x80000U + 2U * 0x1000U, 0x0000014DU);

    /* KGSL_SMMU @ 0x03DA0000: 25 CBs, 32 SMRs, 4KB page, numpage=32 (cb_space=0x20000), OAS=5, VMID16=1 */
    mock_write_raw32(g_MockKgsl.Regs, 0x0020U, 32U);
    mock_write_raw32(g_MockKgsl.Regs, 0x0024U, (4U << 28) | 25U);          /* NUMPAGENDXB=4 (32pg), NUMCB=25 */
    mock_write_raw32(g_MockKgsl.Regs, 0x0028U, (5U << 4) | (1U << 15));
    for (uint32_t cb = 0; cb < 25U; cb++) {
        uint32_t cbar = (cb == 2U) ? ((3U << 16) | 0x0AU) : ((1U << 16) | 0xFFU); /* CB 2 TZ CPZ locked */
        mock_write_raw32(g_MockKgsl.Regs, 0x1000U + cb * 4U, cbar);
    }
}

static UINT32 mock_mmio_read32(QCIOMMU_SMMU_TARGET tgt, UINT32 off) {
    MOCK_SMMU *m = (tgt == QCIOMMU_TARGET_APPS_SMMU) ? &g_MockApps : &g_MockKgsl;
    uint32_t span = (tgt == QCIOMMU_TARGET_APPS_SMMU) ? (uint32_t)SM8750_APPS_SMMU_SPAN : (uint32_t)SM8750_KGSL_SMMU_SPAN;
    assert(off + 4U <= span);
    return mock_read_raw32(m->Regs, off);
}

static void mock_mmio_write32(QCIOMMU_SMMU_TARGET tgt, UINT32 off, UINT32 val) {
    MOCK_SMMU *m = (tgt == QCIOMMU_TARGET_APPS_SMMU) ? &g_MockApps : &g_MockKgsl;
    uint32_t span = (tgt == QCIOMMU_TARGET_APPS_SMMU) ? (uint32_t)SM8750_APPS_SMMU_SPAN : (uint32_t)SM8750_KGSL_SMMU_SPAN;
    assert(off + 4U <= span);

    /* HARD EL1 GUNYAH SAFETY ASSERTIONS — ANY VIOLATION ABORTS TEST IMMEDIATELY! */
    if (off == 0x0000U || off == 0x0008U || off == 0x0048U || off == 0x0068U || off == 0x006CU) {
        fprintf(stderr, "FATAL EL1 VIOLATION: forbidden GR0 write target=%d off=0x%x val=0x%x\n", tgt, off, val);
        abort();
    }

    if (tgt == QCIOMMU_TARGET_APPS_SMMU) {
        if (off >= 0x0800U && off < 0x0C00U) {
            uint32_t slot = (off - 0x0800U) / 4U;
            if (slot < 6U || slot >= 127U) {
                fprintf(stderr, "FATAL EL1 VIOLATION: APPS SMR[%u] write!\n", slot);
                abort();
            }
            m->Gr0SmrWriteCount++;
        } else if (off >= 0x0C00U && off < 0x1000U) {
            uint32_t slot = (off - 0x0C00U) / 4U;
            if (slot < 6U || slot >= 127U) {
                fprintf(stderr, "FATAL EL1 VIOLATION: APPS S2CR[%u] write!\n", slot);
                abort();
            }
        } else if (off >= 0x1000U && off < 0x2000U) {
            uint32_t rel = off - 0x1000U;
            uint32_t cb = (rel >= 0x0800U) ? ((rel - 0x0800U) / 4U) : (rel / 4U);
            if (cb < 6U || cb > 82U) {
                fprintf(stderr, "FATAL EL1 VIOLATION: APPS GR1 write on CB %u (outside 6..82)!\n", cb);
                abort();
            }
            m->Gr1WriteCount++;
        } else if (off >= 0x80000U) {
            uint32_t cb  = (off - 0x80000U) / 0x1000U;
            uint32_t reg = (off - 0x80000U) % 0x1000U;
            if (reg == 0x0004U) {
                fprintf(stderr, "FATAL EL1 VIOLATION: APPS CB[%u] ACTLR write!\n", cb);
                abort();
            }
            if (cb != 2U && (cb < 6U || cb > 82U)) {
                fprintf(stderr, "FATAL EL1 VIOLATION: APPS CB[%u] register write (outside MdpCb=2 & 6..82)!\n", cb);
                abort();
            }
            if (reg == 0x0000U && (val & 1U) == 0U) m->CbSctlrDisableCount++;
            if (reg == 0x0610U) m->TlbIAsidCount++;
            if (reg == 0x0618U) m->TlbIAllCount++;
            if (reg == 0x0600U || reg == 0x0608U || reg == 0x0620U || reg == 0x0628U) m->TlbIVaCount++;
            if (reg == 0x07F0U) m->TlbSyncCount++;
        }
    } else {
        if (off >= 0x0800U && off < 0x0880U) {
            uint32_t slot = (off - 0x0800U) / 4U;
            if (slot == 31U) {
                fprintf(stderr, "FATAL EL1 VIOLATION: KGSL SMR[31] write!\n");
                abort();
            }
            if ((val & (1U << 31)) != 0U) {
                uint16_t sid = (uint16_t)(val & 0x7FFFU);
                if (sid == 2U || sid == 3U) {
                    fprintf(stderr, "FATAL EL1 VIOLATION: KGSL non-HLOS SID %u programmed!\n", sid);
                    abort();
                }
            }
            m->Gr0SmrWriteCount++;
        } else if (off >= 0x1000U && off < 0x2000U) {
            uint32_t rel = off - 0x1000U;
            uint32_t cb = (rel >= 0x0800U) ? ((rel - 0x0800U) / 4U) : (rel / 4U);
            if (cb == 2U || cb >= 25U) {
                fprintf(stderr, "FATAL EL1 VIOLATION: KGSL GR1 write on CB %u!\n", cb);
                abort();
            }
            m->Gr1WriteCount++;
        } else if (off >= 0x20000U) {
            uint32_t cb  = (off - 0x20000U) / 0x1000U;
            uint32_t reg = (off - 0x20000U) % 0x1000U;
            if (reg == 0x0004U || cb == 2U || cb >= 25U) {
                fprintf(stderr, "FATAL EL1 VIOLATION: KGSL CB[%u] reg=0x%x write!\n", cb, reg);
                abort();
            }
            if (reg == 0x0000U && (val & 1U) == 0U) m->CbSctlrDisableCount++;
            if (reg == 0x0610U) m->TlbIAsidCount++;
            if (reg == 0x0618U) m->TlbIAllCount++;
            if (reg == 0x0600U || reg == 0x0608U || reg == 0x0620U || reg == 0x0628U) m->TlbIVaCount++;
            if (reg == 0x07F0U) m->TlbSyncCount++;
        }
    }

    m->WriteCount++;
    mock_write_raw32(m->Regs, off, val);
}

static void mock_mmio_write64(QCIOMMU_SMMU_TARGET tgt, UINT32 off, UINT64 val) {
    mock_mmio_write32(tgt, off, (UINT32)(val & 0xFFFFFFFFULL));
    mock_mmio_write32(tgt, off + 4U, (UINT32)(val >> 32));
}

static const QCIOMMU_HOST_MMIO_OPS g_MockOps = {
    mock_mmio_read32,
    mock_mmio_write32,
    mock_mmio_write64
};
const QCIOMMU_HOST_MMIO_OPS *g_QcIommuHostMmio = &g_MockOps;

static void dummy_ref(PVOID c)   { (void)c; }
static void dummy_deref(PVOID c) { (void)c; }

/* Helper to allocate a Host MDL with N PFNs */
static PMDL alloc_host_mdl(uint64_t num_pages, uint64_t base_pfn) {
    size_t sz = sizeof(MDL) + num_pages * sizeof(uint64_t);
    PMDL mdl = (PMDL)calloc(1, sz);
    assert(mdl != NULL);
    mdl->StartVa    = (PVOID)0x10000;
    mdl->ByteOffset = 0;
    mdl->ByteCount  = (ULONG)(num_pages * 4096U);
    uint64_t *pfns  = (uint64_t *)(void *)(mdl + 1);
    for (uint64_t i = 0; i < num_pages; i++) pfns[i] = base_pfn + i;
    return mdl;
}

/* ==================== Test Suites ==================== */

static void test_suite_1_abi_layout(void) {
    SMMU_DRIVER_INTERFACE_2 v3, v4, v5;
    QCIOMMU_DEVICE_CTX dummy;
    memset(&dummy, 0, sizeof(dummy));

    QcIommuInitInterfaceTable(&v3, &dummy, dummy_ref, dummy_deref, SMMU_INTERFACE_V0_SIZE, SMMU_INTERFACE_V0_VERSION);
    QcIommuInitInterfaceTable(&v4, &dummy, dummy_ref, dummy_deref, SMMU_INTERFACE_V1_SIZE, SMMU_INTERFACE_V1_VERSION);
    QcIommuInitInterfaceTable(&v5, &dummy, dummy_ref, dummy_deref, SMMU_INTERFACE_V2_SIZE, SMMU_INTERFACE_V2_VERSION);

    assert(v3.Interface.Size == 0x190 && v3.Interface.Version == 0);
    assert(v4.Interface.Size == 0x198 && v4.Interface.Version == 1);
    assert(v5.Interface.Size == 0x1A0 && v5.Interface.Version == 2);
    assert(v5.Signature == 0x49554D4DU);
    assert(v5.VcmGetSecureFaultInfo == NULL);
    assert(v5.IsMSFTHyperVEnabled() == 1);
    assert(v5.SmmuSetState(&dummy, 1) == STATUS_NOT_SUPPORTED);
    assert(v5.SmmuSetPowerState(&dummy, 1, SMMU_E_CLIENT_ID_GPU) == STATUS_NOT_SUPPORTED);
    assert(v5.SmmuGetContextBankConfig(&dummy, SMMU_E_CLIENT_ID_GPU, NULL) == STATUS_NOT_SUPPORTED);
    assert(v5.SmmuRegisterIsr(&dummy, SMMU_E_CLIENT_ID_GPU, NULL, NULL) == STATUS_NOT_SUPPORTED);
    assert(v5.SmmuTestTranslation(0, 0, 0, NULL, NULL) == STATUS_NOT_SUPPORTED);
    assert(v5.SmmuSetPRRCfg(&dummy, 0) == STATUS_NOT_SUPPORTED);
    assert(v5.SmmuUnsetPRRCfg(&dummy) == STATUS_NOT_SUPPORTED);

    /* Ensure all remaining 46 function pointers are populated */
    assert(v5.VcmCreate && v5.VcmFree && v5.VcmReserve && v5.VcmReserveAligned && v5.VcmReserveAt);
    assert(v5.VcmUnreserve && v5.VcmSetReservationAttr && v5.VcmGetReservationAttr);
    assert(v5.VcmBack && v5.VcmUnback && v5.VcmAssoc && v5.VcmDeassoc);
    assert(v5.VcmActivate && v5.VcmDeactivate && v5.VcmGetDevAddr && v5.VcmGetReservation);
    assert(v5.VcmCreateBound && v5.VcmReserveInBound && v5.VcmReserveAlignedInBound && v5.VcmReserveAtInBound);
    assert(v5.VcmFreeBound && v5.VcmGetBoundStartAddr && v5.VcmGetBoundSize);
    assert(v5.VcmBackFill && v5.VcmBackUnfill && v5.VcmClearFault);
    assert(v5.VcmBackInBound && v5.VcmUnbackInBound && v5.VcmGetFaultInfo);
    assert(v5.VcmVirtualToPhysical && v5.VcmPartialBackUnback && v5.VcmGetPTBaseAddr);
    assert(v5.VcmBackContiguous && v5.IommuGetARIDConfig && v5.IommuRegisterFaultCallBack);
    assert(v5.VcmFlushTLB && v5.VcmPutDomainInPassThrough);

    printf("[PASS] Suite 1: Binary ABI (416 B V5 / 408 B V4 / 400 B V3, 47 slots, 'MMUI')\n");
}

static void test_suite_2_hyp_table_policy(void) {
    assert(SM8750_HYP_TABLE_ROW_COUNT == 177U);

    uint32_t apps_hlos = 0, apps_s1 = 0, apps_mdp = 0, apps_pt = 0, apps_non = 0;
    uint32_t kgsl_hlos = 0, kgsl_non = 0;

    for (uint32_t i = 0; i < SM8750_HYP_TABLE_ROW_COUNT; i++) {
        const SM8750_HYP_SMMU_ROW *r = &g_Sm8750HypSmmuTable[i];
        BOOLEAN allowed = QcIommuIsSidAllowedHlos((QCIOMMU_SMMU_TARGET)r->Target, r->SidBase, r->SmrMask);
        if (r->Target == QCIOMMU_TARGET_APPS_SMMU) {
            if (r->Vmid == SM8750_VMID_HLOS) {
                apps_hlos++;
                if (r->Policy == QCIOMMU_POLICY_APPS_STAGE1_HLOS) {
                    apps_s1++;
                    assert(allowed == 1);
                } else if (r->Policy == QCIOMMU_POLICY_APPS_MDP_HANDOFF) {
                    apps_mdp++;
                    assert(allowed == 1);
                } else {
                    assert(r->Policy == QCIOMMU_POLICY_PASSTHROUGH_NO_TOUCH);
                    apps_pt++;
                    assert(allowed == 0); /* Passthrough rows must NOT be bound by IOMMU! */
                }
            } else {
                apps_non++;
                assert(r->Policy == QCIOMMU_POLICY_NON_HLOS_DENY);
                assert(allowed == 0);
            }
        } else {
            if (r->Vmid == SM8750_VMID_HLOS) {
                kgsl_hlos++;
                assert(r->Policy == QCIOMMU_POLICY_KGSL_STAGE1_HLOS);
                assert(allowed == 1);
            } else {
                kgsl_non++;
                assert(r->Policy == QCIOMMU_POLICY_NON_HLOS_DENY);
                assert(allowed == 0);
            }
        }
    }

    assert(apps_hlos == 100U && apps_s1 == 77U && apps_mdp == 1U && apps_pt == 22U && apps_non == 70U);
    assert(kgsl_hlos == 5U && kgsl_non == 2U);

    /* Explicit critical denials */
    assert(!QcIommuIsSidAllowedHlos(QCIOMMU_TARGET_KGSL_SMMU, 0x0002U, 0x0000U)); /* VMID 0x0A CP_P */
    assert(!QcIommuIsSidAllowedHlos(QCIOMMU_TARGET_KGSL_SMMU, 0x0003U, 0x0000U)); /* VMID 0x26 CP_CAMERA_PICS */
    assert(!QcIommuIsSidAllowedHlos(QCIOMMU_TARGET_APPS_SMMU, 0x0801U, 0x0000U)); /* Display VMID 0x1D/0x0A */
    assert(!QcIommuIsSidAllowedHlos(QCIOMMU_TARGET_APPS_SMMU, 0x0804U, 0x0002U)); /* Display VMID 0x2D */
    assert(!QcIommuIsSidAllowedHlos(QCIOMMU_TARGET_APPS_SMMU, 0x1969U, 0x0000U)); /* Compute VMID 0x0A */
    assert(!QcIommuIsSidAllowedHlos(QCIOMMU_TARGET_APPS_SMMU, 0x1000U, 0x0000U)); /* LPASS VMID 0x06 */
    assert(!QcIommuIsSidAllowedHlos(QCIOMMU_TARGET_APPS_SMMU, 0x1941U, 0x0004U)); /* Video VMID 0x09 */

    /* Pairwise ZERO SMR overlap across all 78 APPS active HLOS rows & 5 KGSL HLOS rows */
    for (uint32_t i = 0; i < SM8750_HYP_TABLE_ROW_COUNT; i++) {
        const SM8750_HYP_SMMU_ROW *a = &g_Sm8750HypSmmuTable[i];
        if (a->Policy != QCIOMMU_POLICY_APPS_STAGE1_HLOS &&
            a->Policy != QCIOMMU_POLICY_APPS_MDP_HANDOFF &&
            a->Policy != QCIOMMU_POLICY_KGSL_STAGE1_HLOS) continue;
        for (uint32_t j = i + 1; j < SM8750_HYP_TABLE_ROW_COUNT; j++) {
            const SM8750_HYP_SMMU_ROW *b = &g_Sm8750HypSmmuTable[j];
            if (b->Target != a->Target) continue;
            if (b->Policy != QCIOMMU_POLICY_APPS_STAGE1_HLOS &&
                b->Policy != QCIOMMU_POLICY_APPS_MDP_HANDOFF &&
                b->Policy != QCIOMMU_POLICY_KGSL_STAGE1_HLOS) continue;
            uint16_t comb = (uint16_t)(~(a->SmrMask | b->SmrMask) & 0x7FFFU);
            assert((a->SidBase & comb) != (b->SidBase & comb));
        }
    }

    /* Every hardware-bound profile in g_Sm8750AridProfiles MUST match an exact VMID 0x03 table row */
    uint32_t hw_sids_checked = 0;
    for (uint32_t i = 0; i < SM8750_ARID_PROFILE_COUNT; i++) {
        const SM8750_ARID_PROFILE *p = &g_Sm8750AridProfiles[i];
        if (p->BindKind == QCIOMMU_BIND_SW_NOOP_NON_HLOS) {
            assert(p->NumSids == 0U);
            continue;
        }
        QCIOMMU_SMMU_TARGET tgt = (p->BindKind == QCIOMMU_BIND_KGSL_HLOS)
                                ? QCIOMMU_TARGET_KGSL_SMMU : QCIOMMU_TARGET_APPS_SMMU;
        assert(p->Acvm == SMMU_E_ACVM_HLOS);
        assert(p->NumSids > 0U && p->NumSids <= 5U);
        for (uint32_t k = 0; k < p->NumSids; k++) {
            assert(QcIommuIsSidAllowedHlos(tgt, p->Sids[k].Sid, p->Sids[k].Mask) == 1);
            hw_sids_checked++;
        }
    }
    assert(hw_sids_checked == 83U); /* 77 APPS S1 + 1 MdpCb + 5 KGSL = 100% coverage of active HLOS rows! */

    /* Verify 112 unique APPS CB GSIVs */
    assert(g_Sm8750AppsCbGsiv[0]   == 0x081U);
    assert(g_Sm8750AppsCbGsiv[2]   == 0x083U);
    assert(g_Sm8750AppsCbGsiv[6]   == 0x087U);
    assert(g_Sm8750AppsCbGsiv[82]  == 0x1BCU);
    assert(g_Sm8750AppsCbGsiv[111] == 0x216U);
    for (uint32_t i = 0; i < 112U; i++) {
        for (uint32_t j = i + 1; j < 112U; j++) {
            assert(g_Sm8750AppsCbGsiv[i] != g_Sm8750AppsCbGsiv[j]);
        }
    }

    printf("[PASS] Suite 2: 177-row hyp.img policy (100+70 APPS, 5+2 KGSL, 83/83 HW SIDs, 0 SMR overlaps, 112 unique GSIVs)\n");
}

static void test_suite_3_pt_encoding(void) {
    /* Verify TranslatePageAttr + QcIommuEncodeL3Pte bit-for-bit against Ghidra */
    struct {
        uint32_t vcm_cache_bit;
        uint32_t expected_idx;
    } cases[] = {
        { VCM_RES_ATTR_CACHE_NC_NC,        2U },
        { VCM_RES_ATTR_CACHE_WB_RWA,       3U },
        { VCM_RES_ATTR_CACHE_OWB_NRWA_IWB, 4U },
        { VCM_RES_ATTR_CACHE_OWB_RWA_INC,  5U },
        { VCM_RES_ATTR_CACHE_OWB_RWA_IWB,  6U },
        { VCM_RES_ATTR_CACHE_OWB_RA_IWB,   7U },
        { VCM_RES_ATTR_CACHE_OWB_RA_INC,   0U },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint32_t vcm_attr = cases[i].vcm_cache_bit | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_USER | VCM_RES_ATTR_PERM_WRITE;
        uint32_t pt_attr  = QcIommuTranslateVcmAttrToPtAttr(vcm_attr);
        uint64_t pte = 0;
        assert(QcIommuEncodeL3Pte(0x0000000812345000ULL, pt_attr, &pte) == STATUS_SUCCESS);
        assert((pte & 3ULL) == 3ULL);                                    /* L3 valid page */
        assert(((pte >> 2) & 7ULL) == cases[i].expected_idx);            /* AttrIndx */
        assert(((pte >> 5) & 1ULL) == 1ULL);                             /* NS = 1 */
        assert(((pte >> 6) & 3ULL) == 1ULL);                             /* AP = 1 (EL0/EL1 RW) */
        assert(((pte >> 8) & 3ULL) == 2ULL);                             /* SH = 0b10 Outer Shareable */
        assert(((pte >> 10) & 1ULL) == 1ULL);                            /* AF = 1 */
        assert(((pte >> 11) & 1ULL) == 1ULL);                            /* nG = 1 */
        assert((pte & 0x0000FFFFFFFFF000ULL) == 0x0000000812345000ULL);  /* PA */
        assert(((pte >> 53) & 1ULL) == 1ULL);                            /* PXN = 1 (!exec && priv) */
        assert(((pte >> 54) & 1ULL) == 1ULL);                            /* UXN = 1 (!exec && user) */
    }

    /* Unsupported cache bit 13 must fail with STATUS_NOT_SUPPORTED */
    uint32_t bad_pt = QcIommuTranslateVcmAttrToPtAttr(VCM_RES_ATTR_CACHE_UNSUPPORTED | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_WRITE);
    uint64_t dummy_pte = 0;
    assert(QcIommuEncodeL3Pte(0x1000ULL, bad_pt, &dummy_pte) == STATUS_NOT_SUPPORTED);

    /* NS=0 + Executable + EL1 RO */
    uint32_t ro_attr = QcIommuTranslateVcmAttrToPtAttr(
        VCM_RES_ATTR_CACHE_NC_NC | VCM_RES_ATTR_SECURE_NS0 | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_READ | VCM_RES_ATTR_PERM_EXEC);
    assert(QcIommuEncodeL3Pte(0x40000000ULL, ro_attr, &dummy_pte) == STATUS_SUCCESS);
    assert(((dummy_pte >> 5) & 1ULL) == 0ULL);  /* NS = 0 */
    assert(((dummy_pte >> 6) & 3ULL) == 2ULL);  /* AP = 2 (EL1 RO) */
    assert(((dummy_pte >> 53) & 1ULL) == 0ULL); /* PXN = 0 */
    assert(((dummy_pte >> 54) & 1ULL) == 0ULL); /* UXN = 0 */

    /* InputSize checks (Low 32b / 48b, High 48b / 39b) */
    assert(QcIommuComputeInputSize(0x0ULL, 0x100000000ULL, SMMU_PT_LOW_RANGE) == 32U);
    assert(QcIommuComputeInputSize(0x0ULL, 0x1000000000000ULL, SMMU_PT_LOW_RANGE) == 48U);
    assert(QcIommuComputeInputSize(0x0001000000000000ULL, 0x0001000000000000ULL, SMMU_PT_HIGH_RANGE) == 48U);
    assert(QcIommuComputeInputSize(0x0001FF8000000000ULL, 0x0000008000000000ULL, SMMU_PT_HIGH_RANGE) == 39U);

    printf("[PASS] Suite 3: ARMv8L L3 PTE encoding, MAIR indices 0..7, AP/PXN/UXN/NS/SH, TxSZ input widths\n");
}

static void test_suite_4_and_5_end_to_end(void) {
    mock_hw_reset();

    QCIOMMU_DEVICE_CTX ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.BarkerFront      = QCIOMMU_CONFIG_BARKER_FRONT;
    ctx.BarkerBack       = QCIOMMU_CONFIG_BARKER_BACK;
    ctx.EnableMask       = QCIOMMU_ENABLE_MASK_DEFAULT;
    ctx.IoCoherentPtw    = 1;
    ctx.EnablePtCaching  = 1;
    ctx.EnableGuardPages = 1;
    ctx.EnableFastResume = 1;
    ctx.MdpArid          = 0x00030000U;

    assert(QcIommuHwInit(&ctx) == STATUS_SUCCESS);
    assert(QcIommuInitDomains(&ctx) == STATUS_SUCCESS);
    g_QcIommuCtx = &ctx;

    SMMU_DRIVER_INTERFACE_2 api;
    QcIommuInitInterfaceTable(&api, &ctx, dummy_ref, dummy_deref, SMMU_INTERFACE_V2_SIZE, SMMU_INTERFACE_V2_VERSION);

    /* ---- A. Display MDP MdpCb handoff + glitch-free fast path + CP_P SW-noop ---- */
    SMMU_ARID_INFO_PACK mdp_pack;
    assert(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_MDP, NULL, &mdp_pack) == STATUS_SUCCESS);
    assert(mdp_pack.Count == 2U);
    assert(mdp_pack.SmmuARIDInfo[0].ARIDBase == 0x00030000U && mdp_pack.SmmuARIDInfo[0].eACVM == SMMU_E_ACVM_HLOS);
    assert(mdp_pack.SmmuARIDInfo[1].ARIDBase == 0x000A0000U && mdp_pack.SmmuARIDInfo[1].eACVM == SMMU_E_ACVM_CP_PIXEL);

    UINT64 mdp_vcm  = api.VcmCreate(0x00100000ULL, 0x3FF00000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    assert(mdp_vcm != 0ULL);
    UINT64 mdp_avcm = api.VcmAssoc(mdp_vcm, mdp_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    assert(mdp_avcm != 0ULL);
    assert(api.VcmActivate(mdp_avcm) == STATUS_SUCCESS);
    assert(ctx.AppsHw.MdpCb == 2);
    assert(g_MockApps.Gr0SmrWriteCount == 0U); /* ZERO GR0 SMR writes for Display! */
    assert(g_MockApps.Gr1WriteCount    == 0U); /* ZERO GR1 CBAR writes for Display! */

    /* Second identical MdpCb reconfigure must hit glitch-free fast path (no SCTLR.M=0) */
    uint32_t sctlr_dis_before = g_MockApps.CbSctlrDisableCount;
    assert(QcIommuSetMdpPassThrough(&ctx, 0) == STATUS_SUCCESS);
    assert(g_MockApps.CbSctlrDisableCount == sctlr_dis_before);

    /* D3Final PassThrough toggle */
    assert(api.VcmPutDomainInPassThrough(&ctx, mdp_avcm, 1) == STATUS_SUCCESS);
    assert((mock_mmio_read32(QCIOMMU_TARGET_APPS_SMMU, 0x80000U + 2U * 0x1000U) & 1U) == 0U);
    assert(api.VcmPutDomainInPassThrough(&ctx, mdp_avcm, 0) == STATUS_SUCCESS);
    assert((mock_mmio_read32(QCIOMMU_TARGET_APPS_SMMU, 0x80000U + 2U * 0x1000U) & 1U) == 1U);

    /* Display CP_P must be 100% SW-only no-op (ZERO HW writes!) */
    uint32_t apps_w_before = g_MockApps.WriteCount;
    UINT64 mdp_cp_vcm  = api.VcmCreate(0x10000000ULL, 0x10000000ULL, VCM_CREATE_ATTR_ACVM_CP_P);
    UINT64 mdp_cp_avcm = api.VcmAssoc(mdp_cp_vcm, mdp_pack.SmmuARIDInfo[1].SmmuARIDHandle, 0U);
    assert(mdp_cp_avcm != 0ULL);
    assert(api.VcmActivate(mdp_cp_avcm) == STATUS_SUCCESS);
    assert(g_MockApps.WriteCount == apps_w_before);
    assert(api.VcmDeactivate(mdp_cp_avcm) == STATUS_SUCCESS);
    assert(api.VcmDeassoc(mdp_cp_avcm) == STATUS_SUCCESS);
    assert(api.VcmFree(mdp_cp_vcm) == STATUS_SUCCESS);

    /* ---- B. GPU KGSL Dual-TTBR (Low VA starting at 0x0 + High VA 0x0001000000000000) + full VCM ops ---- */
    SMMU_ARID_INFO_PACK gpu_pack;
    assert(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_GPU, NULL, &gpu_pack) == STATUS_SUCCESS);
    assert(gpu_pack.Count == 6U);

    /* StartAddr == 0x0 tests our VA=0 allocator fix! */
    UINT64 gpu_lo_vcm  = api.VcmCreate(0x0ULL, 0x0000001000000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 gpu_hi_vcm  = api.VcmCreate(0x0001000000000000ULL, 0x0001000000000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    assert(gpu_lo_vcm != 0ULL && gpu_hi_vcm != 0ULL);

    UINT64 gpu_lo_avcm = api.VcmAssoc(gpu_lo_vcm, gpu_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    UINT64 gpu_hi_avcm = api.VcmAssoc(gpu_hi_vcm, gpu_pack.SmmuARIDInfo[0].SmmuARIDHandle, VCM_ASSOC_ATTR_HIGH_RANGE);
    assert(gpu_lo_avcm != 0ULL && gpu_hi_avcm != 0ULL);
    assert(api.VcmActivate(gpu_lo_avcm) == STATUS_SUCCESS);
    assert(api.VcmActivate(gpu_hi_avcm) == STATUS_SUCCESS);

    /* Verify KGSL CB 0 has BOTH TTBR0 and TTBR1 programmed, EPD0=0, EPD1=0, MAIR0/MAIR1 exact! */
    uint32_t cb0_tcr   = mock_mmio_read32(QCIOMMU_TARGET_KGSL_SMMU, 0x20000U + 0x30U);
    uint32_t cb0_mair0 = mock_mmio_read32(QCIOMMU_TARGET_KGSL_SMMU, 0x20000U + 0x38U);
    uint32_t cb0_mair1 = mock_mmio_read32(QCIOMMU_TARGET_KGSL_SMMU, 0x20000U + 0x3CU);
    uint64_t cb0_ttbr0 = (uint64_t)mock_mmio_read32(QCIOMMU_TARGET_KGSL_SMMU, 0x20000U + 0x20U)
                       | ((uint64_t)mock_mmio_read32(QCIOMMU_TARGET_KGSL_SMMU, 0x20000U + 0x24U) << 32);
    uint64_t cb0_ttbr1 = (uint64_t)mock_mmio_read32(QCIOMMU_TARGET_KGSL_SMMU, 0x20000U + 0x28U)
                       | ((uint64_t)mock_mmio_read32(QCIOMMU_TARGET_KGSL_SMMU, 0x20000U + 0x2CU) << 32);
    assert(((cb0_tcr >> 7) & 1U) == 0U && ((cb0_tcr >> 23) & 1U) == 0U);
    assert(cb0_mair0 == QCIOMMU_ARM64_MAIR0_VALUE && cb0_mair1 == QCIOMMU_ARM64_MAIR1_VALUE);
    assert((cb0_ttbr0 & 0x0000FFFFFFFFFFFFULL) == api.VcmGetPTBaseAddr(gpu_lo_avcm));
    assert((cb0_ttbr1 & 0x0000FFFFFFFFFFFFULL) == api.VcmGetPTBaseAddr(gpu_hi_avcm));
    assert(api.VcmGetPTBaseAddr(0ULL) == 1ULL); /* Exact error return = 1ULL! */

    /* Reserve at VA=0 with GuardPage (+4KB gap), verify second reservation starts at 0x5000! */
    UINT32 rw_attr = VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_USER | VCM_RES_ATTR_PERM_WRITE;
    UINT64 res0 = api.VcmReserve(gpu_lo_vcm, 0x4000ULL, rw_attr | VCM_RES_ATTR_GUARD_PAGE);
    assert(res0 != 0ULL && api.VcmGetDevAddr(res0) == 0x0ULL);
    UINT64 res1 = api.VcmReserve(gpu_lo_vcm, 0x2000ULL, rw_attr);
    assert(res1 != 0ULL && api.VcmGetDevAddr(res1) == 0x5000ULL);
    assert(api.VcmGetReservation(gpu_lo_vcm, 0x5FFFULL) == res1);

    /* ReserveAligned (AlignPow=10 -> 1MB alignment!) */
    UINT64 res_1m = api.VcmReserveAligned(gpu_lo_vcm, 0x4000ULL, 10U, rw_attr);
    assert(res_1m != 0ULL && (api.VcmGetDevAddr(res_1m) & 0xFFFFFULL) == 0ULL);

    /* Back res0 partially (2 pages of 4), then BackFill -> verify remaining 2 pages point to GhostPagePa! */
    PMDL mdl2 = alloc_host_mdl(2, 0x200000ULL);
    assert(api.VcmBack(res0, mdl2) == STATUS_SUCCESS);
    assert(api.VcmBackFill(res0) == STATUS_SUCCESS);
    PMDL mdl_v2p = alloc_host_mdl(4, 0);
    assert(api.VcmVirtualToPhysical(gpu_lo_vcm, 0x0ULL, 0x4000ULL, mdl_v2p) == STATUS_SUCCESS);
    uint64_t *out_pfns = (uint64_t *)(void *)(mdl_v2p + 1);
    assert(out_pfns[0] == 0x200000ULL && out_pfns[1] == 0x200001ULL);
    assert(out_pfns[2] == (ctx.GhostPagePa >> 12) && out_pfns[3] == (ctx.GhostPagePa >> 12));
    assert(api.VcmBackUnfill(res0) == STATUS_SUCCESS);
    assert(api.VcmVirtualToPhysical(gpu_lo_vcm, 0x2000ULL, 0x1000ULL, mdl_v2p) != STATUS_SUCCESS);
    assert(api.VcmUnback(res0) == STATUS_SUCCESS);

    /* BackContiguous on High VCM — exact (VcmHandle, Len, Va, Attr) order! */
    UINT64 hi_res = api.VcmReserveAt(gpu_hi_vcm, 0x4000ULL, 0x0001000000200000ULL, rw_attr);
    assert(hi_res != 0ULL && api.VcmGetDevAddr(hi_res) == 0x0001000000200000ULL);
    assert(api.VcmGetDevAddr(0ULL) == 1ULL);        /* Exact error sentinel = 1ULL! */
    assert(api.VcmGetBoundStartAddr(0ULL) == 1ULL); /* Exact error sentinel = 1ULL! */
    assert(api.VcmBackContiguous(hi_res, 0x0000000210000000ULL, 0x4000ULL) == STATUS_SUCCESS);
    assert(api.VcmVirtualToPhysical(gpu_hi_vcm, 0x0001000000200000ULL, 0x4000ULL, mdl_v2p) == STATUS_SUCCESS);
    assert(out_pfns[0] == 0x210000ULL && out_pfns[3] == 0x210003ULL);

    /* PartialBackUnback (requires bit 11; VcmBack must fail when bit 11 set!) */
    UINT64 part_res = api.VcmReserve(gpu_lo_vcm, 0x8000ULL, rw_attr | VCM_RES_ATTR_PARTIAL_MAP);
    assert(part_res != 0ULL);
    assert(api.VcmBack(part_res, mdl2) == STATUS_INVALID_PARAMETER);
    SMMU_PARTIAL_MAP_PAGE pents[2];
    memset(pents, 0, sizeof(pents));
    pents[0].PageOffset = 1U; pents[0].PhysAddr = 0x333001ULL; pents[0].MapUnmapAttrib.Formatted.Map = 1U;
    pents[1].PageOffset = 5U; pents[1].PhysAddr = 0x333005ULL; pents[1].MapUnmapAttrib.Formatted.Map = 1U;
    SMMU_PARTIAL_MAP_PAGE_LIST plist = { 2ULL, pents };
    assert(api.VcmPartialBackUnback(part_res, &plist) == STATUS_SUCCESS);
    UINT64 pbase = api.VcmGetDevAddr(part_res);
    assert(api.VcmVirtualToPhysical(gpu_lo_vcm, pbase + 0x1000ULL, 0x1000ULL, mdl_v2p) == STATUS_SUCCESS);
    assert(out_pfns[0] == 0x333001ULL);
    assert(api.VcmVirtualToPhysical(gpu_lo_vcm, pbase + 0x5000ULL, 0x1000ULL, mdl_v2p) == STATUS_SUCCESS);
    assert(out_pfns[0] == 0x333005ULL);

    /* Bounds (bit2 requires bit1!) + VcmBackInBound / UnbackInBound + ReserveAtInBound @ VA=0x0 (GraphicsGmuPT ITCM gap!) */
    assert(api.VcmCreateBound(gpu_lo_vcm, 0x200000ULL, VCM_BOUND_ATTR_BACK_IN_BOUND) == 0ULL);
    UINT64 bnd = api.VcmCreateBound(gpu_lo_vcm, 0x200000ULL, VCM_BOUND_ATTR_PRE_RESERVE_PT | VCM_BOUND_ATTR_BACK_IN_BOUND);
    assert(bnd != 0ULL && (api.VcmGetBoundStartAddr(bnd) & 0xFFFFFULL) == 0ULL && api.VcmGetBoundSize(bnd) == 0x200000ULL);
    assert(api.VcmReserveInBound(bnd, 0x4000ULL, rw_attr) == 0ULL); /* BACK_IN_BOUND forbids VcmReserve*InBound */
    UINT64 bva = api.VcmGetBoundStartAddr(bnd) + 0x10000ULL;
    assert(api.VcmBackInBound(bnd, bva, 0x2000ULL, mdl2, rw_attr) == STATUS_SUCCESS);
    assert(api.VcmVirtualToPhysical(gpu_lo_vcm, bva, 0x2000ULL, mdl_v2p) == STATUS_SUCCESS);
    assert(out_pfns[0] == 0x200000ULL && out_pfns[1] == 0x200001ULL);
    assert(api.VcmUnbackInBound(bnd, bva, 0x2000ULL) == STATUS_SUCCESS);

    /* GraphicsGmuPT regression test: VcmCreate(0x0, 0x80000000) -> VcmCreateBound(0x1000000, 0) -> VcmReserveAtInBound(bnd, Len=0x10000, Va=0x0) */
    UINT64 gmu_vcm  = api.VcmCreate(0x0ULL, 0x80000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 gmu_avcm = api.VcmAssoc(gmu_vcm, gpu_pack.SmmuARIDInfo[3].SmmuARIDHandle, 0U);
    assert(gmu_vcm != 0ULL && gmu_avcm != 0ULL);
    UINT64 gmu_bnd  = api.VcmCreateBound(gmu_vcm, 0x1000000ULL, 0U);
    assert(gmu_bnd != 0ULL && api.VcmGetBoundStartAddr(gmu_bnd) == 0x0ULL && api.VcmGetBoundSize(gmu_bnd) == 0x1000000ULL);
    UINT64 itcm_res = api.VcmReserveAtInBound(gmu_bnd, 0x10000ULL, 0x0ULL, rw_attr);
    assert(itcm_res != 0ULL && api.VcmGetDevAddr(itcm_res) == 0x0ULL);
    assert(api.VcmUnreserve(itcm_res) == STATUS_SUCCESS);
    assert(api.VcmFreeBound(gmu_bnd) == STATUS_SUCCESS);
    assert(api.VcmDeassoc(gmu_avcm) == STATUS_SUCCESS);
    assert(api.VcmFree(gmu_vcm) == STATUS_SUCCESS);

    /* Fault info + ClearFault (both Domain & AVCM handles) + FlushTLB (both VCM & AVCM handles) */
    SMMU_FAULT_INFO finfo;
    memset(&finfo, 0, sizeof(finfo));
    assert(api.VcmGetFaultInfo(gpu_lo_avcm, &finfo) == STATUS_SUCCESS);
    assert(finfo.reserved1 == 0ULL && finfo.reserved2 == 0x03030000ULL);
    assert(api.VcmClearFault(gpu_pack.SmmuARIDInfo[0].SmmuARIDHandle) == STATUS_SUCCESS);
    assert(api.VcmClearFault(gpu_lo_avcm) == STATUS_SUCCESS);
    assert(api.VcmFlushTLB(gpu_lo_vcm) == STATUS_SUCCESS);
    assert(api.VcmFlushTLB(gpu_lo_avcm) == STATUS_SUCCESS);

    /* GPU CP_P (S1_GPU_P) must execute ZERO KGSL HW writes! */
    uint32_t kgsl_w_before = g_MockKgsl.WriteCount;
    UINT64 gpu_cp_vcm  = api.VcmCreate(0x10000000ULL, 0x10000000ULL, VCM_CREATE_ATTR_ACVM_CP_P);
    UINT64 gpu_cp_avcm = api.VcmAssoc(gpu_cp_vcm, gpu_pack.SmmuARIDInfo[5].SmmuARIDHandle, 0U);
    assert(gpu_cp_avcm != 0ULL && api.VcmActivate(gpu_cp_avcm) == STATUS_SUCCESS);
    assert(g_MockKgsl.WriteCount == kgsl_w_before);
    assert(api.VcmDeactivate(gpu_cp_avcm) == STATUS_SUCCESS);
    assert(api.VcmDeassoc(gpu_cp_avcm) == STATUS_SUCCESS);
    assert(api.VcmFree(gpu_cp_vcm) == STATUS_SUCCESS);

    /* ---- C. CDSP NPU (all 11 HLOS groups = 44 SMRs + 1 CP_P noop), ADSP FastRPC (6 groups = 13 SMRs),
       LPASS Audio (2 groups = 3 SMRs), Sensors (2 groups = 2 SMRs), Video (2 HW + 6 noop), EVA (1 HW + 2 noop), AV1E (4 noop) ---- */
    SMMU_E_CLIENT_ID clients[] = {
        SMMU_E_CLIENT_ID_NPU,
        SMMU_E_CLIENT_ID_FASTRPC,
        SMMU_E_CLIENT_ID_LPASS_Q6,
        SMMU_E_CLIENT_ID_SENSORS,
        SMMU_E_CLIENT_ID_VIDEO,
        SMMU_E_CLIENT_ID_EVA,
        SMMU_E_CLIENT_ID_AV1E,
    };
    UINT64 tmp_vcms[64], tmp_avcms[64];
    uint32_t tmp_cnt = 0;

    for (size_t c = 0; c < sizeof(clients) / sizeof(clients[0]); c++) {
        SMMU_ARID_INFO_PACK pk;
        assert(api.IommuGetARIDConfig(&ctx, clients[c], NULL, &pk) == STATUS_SUCCESS);
        for (uint64_t k = 0; k < pk.Count; k++) {
            UINT32 acvm_attr = (UINT32)pk.SmmuARIDInfo[k].eACVM;
            /* Use 36-bit VA span (0x10000000 + 0x400000000) to also verify QTB 34-bit same-level clamp on CDSP! */
            UINT64 v = api.VcmCreate(0x10000000ULL, 0x400000000ULL, acvm_attr);
            assert(v != 0ULL);
            UINT64 a = api.VcmAssoc(v, pk.SmmuARIDInfo[k].SmmuARIDHandle, 0U);
            assert(a != 0ULL);
            assert(api.VcmActivate(a) == STATUS_SUCCESS);
            tmp_vcms[tmp_cnt]  = v;
            tmp_avcms[tmp_cnt] = a;
            tmp_cnt++;
        }
    }

    /* Check telemetry stats */
    QCIOMMU8750_STATS stats;
    memset(&stats, 0, sizeof(stats));
    QcIommuHwFillStats(&ctx, &stats);
    assert(stats.DriverVersionPacked == 0x01000006U);
    assert(stats.TableTotalRows == 177U);
    assert(stats.AppsMdpCb == 2);
    /* 44 (NPU) + 13 (ADSP) + 3 (Audio) + 2 (Sensors) + 2 (Video) + 1 (EVA) = 65 APPS dynamic SMRs! */
    assert(stats.AppsSmrBoundCount == 65U);
    assert(stats.NonHlosRejectedHwCount == 0U);
    assert(stats.NonHlosNoopCount >= 14U);

    /* Verify CDSP NPU S1_COMPUTE_1 CB has T0SZ = 64 - 34 = 30 (34-bit QTB) */
    QCIOMMU_DOMAIN *npu_dom = NULL;
    for (uint32_t i = 0; i < SM8750_ARID_PROFILE_COUNT; i++) {
        if (ctx.Domains[i].Profile->AridBase == 0x18030000U) npu_dom = &ctx.Domains[i];
    }
    assert(npu_dom && npu_dom->CbIndex >= 6 && npu_dom->CbIndex <= 82);
    uint32_t npu_tcr = mock_mmio_read32(QCIOMMU_TARGET_APPS_SMMU, 0x80000U + (uint32_t)npu_dom->CbIndex * 0x1000U + 0x30U);
    assert((npu_tcr & 0x3FU) == 30U); /* 64 - 34 = 30! */

    /* ---- D. Full Clean Teardown & Zero-Leak Verification ---- */
    for (uint32_t i = 0; i < tmp_cnt; i++) {
        assert(api.VcmDeactivate(tmp_avcms[i]) == STATUS_SUCCESS);
        assert(api.VcmDeassoc(tmp_avcms[i]) == STATUS_SUCCESS);
        assert(api.VcmFree(tmp_vcms[i]) == STATUS_SUCCESS);
    }

    assert(api.VcmFreeBound(bnd) == STATUS_SUCCESS);
    assert(api.VcmUnreserve(part_res) == STATUS_SUCCESS);
    assert(api.VcmUnreserve(hi_res) == STATUS_SUCCESS);
    assert(api.VcmUnreserve(res_1m) == STATUS_SUCCESS);
    assert(api.VcmUnreserve(res1) == STATUS_SUCCESS);
    assert(api.VcmUnreserve(res0) == STATUS_SUCCESS);
    assert(api.VcmDeactivate(gpu_hi_avcm) == STATUS_SUCCESS);
    assert(api.VcmDeactivate(gpu_lo_avcm) == STATUS_SUCCESS);
    assert(api.VcmDeassoc(gpu_hi_avcm) == STATUS_SUCCESS);
    assert(api.VcmDeassoc(gpu_lo_avcm) == STATUS_SUCCESS);
    assert(api.VcmFree(gpu_hi_vcm) == STATUS_SUCCESS);
    assert(api.VcmFree(gpu_lo_vcm) == STATUS_SUCCESS);

    assert(api.VcmDeactivate(mdp_avcm) == STATUS_SUCCESS);
    assert(api.VcmDeassoc(mdp_avcm) == STATUS_SUCCESS);
    assert(api.VcmFree(mdp_vcm) == STATUS_SUCCESS);

    free(mdl2);
    free(mdl_v2p);

    assert(ctx.ActiveVcmCount   == 0);
    assert(ctx.ActiveAvcmCount  == 0);
    assert(ctx.ActiveResCount   == 0);
    assert(ctx.ActiveBoundCount == 0);
    assert(ctx.ActivePtCount    == 1); /* DefaultEmptyPt */
    assert(ctx.AppsHw.CbUsedMask[0] == 0ULL && ctx.AppsHw.CbUsedMask[1] == 0ULL);
    assert(ctx.KgslHw.CbUsedMask    == 0U && ctx.KgslHw.KgslCb0RefCount == 0U);

    QcIommuCleanupDomains(&ctx);
    QcIommuHwDeinit(&ctx);
    g_QcIommuCtx = NULL;

    assert(ctx.ActivePtCount == 0);
    assert(g_AllocBalance == 0);
    assert(g_PhysBalance  == 0);

    printf("[PASS] Suite 4 & 5: Full Mock MMU-500 EL1 safety + Display/GPU Dual-TTBR/NPU(44 SMR)/ADSP(13 SMR)/Audio/Sensors/Video/EVA/AV1E + 0 leaks\n");
}

static void test_suite_6_v1003_haliommu_preserve(void) {
    mock_hw_reset();

    /* Simulate empty/unvalid SMR[5] (must still be hard-locked as SMR 0..5!) AND a pre-existing
     * UEFI HALIOMMU bypass SMR[6] (PCIE0 SID 0x1400) pointing via S2CR[6] (TYPE=0) to CB 6
     * with SCTLR.M=0 and CBAR=0x000100FF (v1.0.0.3 defense-in-depth regression test). */
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 5U * 4U, 0x00000000U);
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 6U * 4U, 0x807F1400U);
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 6U * 4U, 0x00000006U); /* TYPE=0 -> CB 6 */
    mock_write_raw32(g_MockApps.Regs, 0x80000U + 6U * 0x1000U, 0x00000000U); /* SCTLR.M=0 */

    QCIOMMU_DEVICE_CTX ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.BarkerFront      = QCIOMMU_CONFIG_BARKER_FRONT;
    ctx.BarkerBack       = QCIOMMU_CONFIG_BARKER_BACK;
    ctx.EnableMask       = QCIOMMU_ENABLE_MASK_DEFAULT;
    ctx.IoCoherentPtw    = 1;
    ctx.EnablePtCaching  = 1;
    ctx.EnableGuardPages = 1;
    ctx.EnableFastResume = 1;
    ctx.MdpArid          = 0x00030000U;

    assert(QcIommuHwInit(&ctx) == STATUS_SUCCESS);
    assert(QcIommuInitDomains(&ctx) == STATUS_SUCCESS);
    g_QcIommuCtx = &ctx;

    SMMU_DRIVER_INTERFACE_2 api;
    QcIommuInitInterfaceTable(&api, &ctx, dummy_ref, dummy_deref, SMMU_INTERFACE_V2_SIZE, SMMU_INTERFACE_V2_VERSION);

    SMMU_ARID_INFO_PACK npu_pack;
    assert(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_NPU, NULL, &npu_pack) == STATUS_SUCCESS);
    UINT64 v = api.VcmCreate(0x10000000ULL, 0x10000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 a = api.VcmAssoc(v, npu_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    assert(v != 0ULL && a != 0ULL);
    assert(api.VcmActivate(a) == STATUS_SUCCESS);

    /* SMR 0..5 + SMR 6 must ALL be preserved, and CB 6 must NOT be claimed (must skip to CB 7)! */
    for (uint32_t s = 0; s <= 6U; s++) {
        assert(ctx.AppsHw.SmrPreserved[s] == 1);
    }
    assert((ctx.AppsHw.AllowedCbMask[0] & (1ULL << 6)) == 0ULL);
    QCIOMMU_DOMAIN *dom = (QCIOMMU_DOMAIN *)(uintptr_t)npu_pack.SmmuARIDInfo[0].SmmuARIDHandle;
    assert(dom->CbIndex == 7);
    assert(dom->SmrCount > 0U && dom->SmrSlots[0] >= 7);

    assert(api.VcmDeactivate(a) == STATUS_SUCCESS);
    assert(api.VcmDeassoc(a) == STATUS_SUCCESS);
    assert(api.VcmFree(v) == STATUS_SUCCESS);

    QcIommuCleanupDomains(&ctx);
    QcIommuHwDeinit(&ctx);
    g_QcIommuCtx = NULL;

    assert(g_AllocBalance == 0);
    assert(g_PhysBalance  == 0);
    printf("[PASS] Suite 6: v1.0.0.3 SMR[0..5] hard-lock + S2CR-referenced bypass CB exclusion (CB 6 skipped -> CB 7)\n");
}

static void test_suite_7_v1004_qup1_cca_bypass(void) {
    mock_hw_reset();

    QCIOMMU_DEVICE_CTX ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.BarkerFront      = QCIOMMU_CONFIG_BARKER_FRONT;
    ctx.BarkerBack       = QCIOMMU_CONFIG_BARKER_BACK;
    ctx.EnableMask       = QCIOMMU_ENABLE_MASK_DEFAULT;
    ctx.IoCoherentPtw    = 1;
    ctx.EnablePtCaching  = 1;
    ctx.EnableGuardPages = 1;
    ctx.EnableFastResume = 1;
    ctx.MdpArid          = 0x00030000U;

    assert(QcIommuHwInit(&ctx) == STATUS_SUCCESS);
    assert(QcIommuInitDomains(&ctx) == STATUS_SUCCESS);
    QcIommuHwProvisionStaticBypass(&ctx);

    /* Must allocate 1 CB in 6..82 with exact CCA S1-bypass SCTLR 0x0A9F00C0 and 2 SMRs in 6..126 */
    assert(ctx.AppsHw.Qup1BypassCb >= 6 && ctx.AppsHw.Qup1BypassCb <= 82);
    uint32_t cb = (uint32_t)ctx.AppsHw.Qup1BypassCb;
    assert(mock_mmio_read32(QCIOMMU_TARGET_APPS_SMMU, 0x80000U + cb * 0x1000U) == 0x0A9F00C0U);
    assert((mock_mmio_read32(QCIOMMU_TARGET_APPS_SMMU, 0x1000U + cb * 4U) & 0x0003F0FFU) == ((1U << 16) | (0xFU << 12)));
    assert((mock_mmio_read32(QCIOMMU_TARGET_APPS_SMMU, 0x1800U + cb * 4U) & 1U) == 1U);

    int32_t s0 = ctx.AppsHw.Qup1BypassSmrSlots[0];
    int32_t s1 = ctx.AppsHw.Qup1BypassSmrSlots[1];
    assert(s0 >= 6 && s0 < 127 && s1 >= 6 && s1 < 127 && s0 != s1);
    assert(mock_mmio_read32(QCIOMMU_TARGET_APPS_SMMU, 0x0800U + (uint32_t)s0 * 4U) == 0x800000B6U);
    assert(mock_mmio_read32(QCIOMMU_TARGET_APPS_SMMU, 0x0C00U + (uint32_t)s0 * 4U) == cb);
    assert(mock_mmio_read32(QCIOMMU_TARGET_APPS_SMMU, 0x0800U + (uint32_t)s1 * 4U) == 0x800000A3U);
    assert(mock_mmio_read32(QCIOMMU_TARGET_APPS_SMMU, 0x0C00U + (uint32_t)s1 * 4U) == cb);
    assert(ctx.AppsHw.SmrPreserved[s0] == 1 && ctx.AppsHw.SmrPreserved[s1] == 1);

    /* Idempotency: second call (and reload preserving existing SMRs!) must issue ZERO MMIO writes */
    uint32_t w_before = g_MockApps.WriteCount;
    QcIommuHwProvisionStaticBypass(&ctx);
    assert(g_MockApps.WriteCount == w_before);

    /* Dynamic client (NPU) MUST skip Qup1BypassCb and both QUP1 SMR slots */
    g_QcIommuCtx = &ctx;
    SMMU_DRIVER_INTERFACE_2 api;
    QcIommuInitInterfaceTable(&api, &ctx, dummy_ref, dummy_deref, SMMU_INTERFACE_V2_SIZE, SMMU_INTERFACE_V2_VERSION);
    SMMU_ARID_INFO_PACK npu_pack;
    assert(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_NPU, NULL, &npu_pack) == STATUS_SUCCESS);
    UINT64 v = api.VcmCreate(0x10000000ULL, 0x10000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 a = api.VcmAssoc(v, npu_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    assert(api.VcmActivate(a) == STATUS_SUCCESS);
    QCIOMMU_DOMAIN *dom = (QCIOMMU_DOMAIN *)(uintptr_t)npu_pack.SmmuARIDInfo[0].SmmuARIDHandle;
    assert(dom->CbIndex != (int32_t)cb);
    for (uint32_t k = 0; k < dom->SmrCount; k++) {
        assert(dom->SmrSlots[k] != s0 && dom->SmrSlots[k] != s1);
    }
    assert(api.VcmDeactivate(a) == STATUS_SUCCESS);
    assert(api.VcmDeassoc(a) == STATUS_SUCCESS);
    assert(api.VcmFree(v) == STATUS_SUCCESS);

    QcIommuCleanupDomains(&ctx);
    QcIommuHwDeinit(&ctx);
    g_QcIommuCtx = NULL;

    /* Reload simulation: SMR[s0]/SMR[s1] remained live -> fresh init preserves them & does 0 writes! */
    QCIOMMU_DEVICE_CTX ctx2;
    memset(&ctx2, 0, sizeof(ctx2));
    ctx2.BarkerFront = QCIOMMU_CONFIG_BARKER_FRONT;
    ctx2.BarkerBack  = QCIOMMU_CONFIG_BARKER_BACK;
    ctx2.EnableMask  = QCIOMMU_ENABLE_MASK_DEFAULT;
    assert(QcIommuHwInit(&ctx2) == STATUS_SUCCESS);
    assert(QcIommuInitDomains(&ctx2) == STATUS_SUCCESS);
    w_before = g_MockApps.WriteCount;
    QcIommuHwProvisionStaticBypass(&ctx2);
    assert(g_MockApps.WriteCount == w_before);
    assert((ctx2.AppsHw.AllowedCbMask[0] & (1ULL << cb)) == 0ULL);
    QcIommuCleanupDomains(&ctx2);
    QcIommuHwDeinit(&ctx2);

    assert(g_AllocBalance == 0);
    assert(g_PhysBalance  == 0);
    printf("[PASS] Suite 7: v1.0.0.4 $QUP1 (SID 0x00B6/0x00A3) CCA S1-bypass CB (SCTLR=0x0A9F00C0) + reload idempotency\n");
}

static void test_suite_8_v1005_wave1_regressions(void) {
    /* 1. IOMMU-01: SM8750P NUMSMRG=132 (IDR0=0x4C017E84): SMR[130] preserved CB 10 & prevents SMCF */
    mock_hw_reset();
    mock_write_raw32(g_MockApps.Regs, 0x0020U, 0x4C017E84U);              /* NUMSMRG = 132! */
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 130U * 4U, 0x80001940U);  /* Preserved SMR[130] for Video SID 0x1940 */
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 130U * 4U, 0x0000000AU);  /* TYPE=0 -> CB 10 */
    /* 2. IOMMU-02: Existing FAULT (S2CR.TYPE==2) SMR at slot 12 for 0x00B6 -> MUST reprogram in-place (no duplicate!) */
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 12U * 4U, 0x800000B6U);
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 12U * 4U, (2U << 16));    /* S2CR.TYPE = 2 (FAULT) */

    QCIOMMU_DEVICE_CTX ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.BarkerFront      = QCIOMMU_CONFIG_BARKER_FRONT;
    ctx.BarkerBack       = QCIOMMU_CONFIG_BARKER_BACK;
    ctx.EnableMask       = QCIOMMU_ENABLE_MASK_DEFAULT;
    ctx.IoCoherentPtw    = 1;
    ctx.EnablePtCaching  = 1;
    ctx.EnableGuardPages = 1;
    ctx.EnableFastResume = 1;
    ctx.MdpArid          = 0x00030000U;

    assert(QcIommuHwInit(&ctx) == STATUS_SUCCESS);
    assert(QcIommuInitDomains(&ctx) == STATUS_SUCCESS);
    QcIommuHwProvisionStaticBypass(&ctx);

    assert(ctx.AppsHw.NumSmr == 132U);
    assert(ctx.AppsHw.UsableSmrs == 127U);
    assert(ctx.AppsHw.SmrPreserved[130] == 1);
    assert((ctx.AppsHw.AllowedCbMask[0] & (1ULL << 10)) == 0ULL); /* CB 10 preserved from S2CR[130]! */

    /* Verify 0x00B6 was reprogrammed IN-PLACE at slot 12 (zero duplicate SMR!) */
    assert(ctx.AppsHw.Qup1BypassSmrSlots[0] == 12);
    uint32_t match_b6 = 0;
    for (uint32_t i = 0; i < 132U; i++) {
        uint32_t smr = mock_mmio_read32(QCIOMMU_TARGET_APPS_SMMU, 0x0800U + i * 4U);
        if ((smr & 0x80007FFFU) == 0x800000B6U) match_b6++;
    }
    assert(match_b6 == 1U);
    assert((mock_mmio_read32(QCIOMMU_TARGET_APPS_SMMU, 0x0C00U + 12U * 4U) >> 16) == 0U);

    /* Video SID 0x1940 must fail to bind (SMR[130] preserved -> no SMCF!) */
    g_QcIommuCtx = &ctx;
    SMMU_DRIVER_INTERFACE_2 api;
    QcIommuInitInterfaceTable(&api, &ctx, dummy_ref, dummy_deref, SMMU_INTERFACE_V2_SIZE, SMMU_INTERFACE_V2_VERSION);
    SMMU_ARID_INFO_PACK vid_pack;
    assert(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_VIDEO, NULL, &vid_pack) == STATUS_SUCCESS);
    UINT64 vv = api.VcmCreate(0x10000000ULL, 0x10000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 va = api.VcmAssoc(vv, vid_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    assert(api.VcmActivate(va) == STATUS_INSUFFICIENT_RESOURCES);
    assert(api.VcmDeassoc(va) == STATUS_SUCCESS);
    assert(api.VcmFree(vv) == STATUS_SUCCESS);

    /* 3. IOMMU-04 + IOMMU-07: PartialBackUnback OOB PageOffset rejected + Unback unmaps PTEs + Va+Len overflow rejected */
    SMMU_ARID_INFO_PACK gpu_pack;
    assert(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_GPU, NULL, &gpu_pack) == STATUS_SUCCESS);
    UINT64 gv = api.VcmCreate(0x0ULL, 0x10000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 ga = api.VcmAssoc(gv, gpu_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    assert(api.VcmActivate(ga) == STATUS_SUCCESS);

    UINT32 rw_attr = VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_USER | VCM_RES_ATTR_PERM_WRITE;
    UINT64 pres = api.VcmReserve(gv, 0x4000ULL, rw_attr | VCM_RES_ATTR_PARTIAL_MAP);
    assert(pres != 0ULL);
    UINT64 pbase = api.VcmGetDevAddr(pres);

    /* OOB PageOffset == 4 (>= 0x4000 >> 12) must fail atomically BEFORE mutating entry 0! */
    SMMU_PARTIAL_MAP_PAGE bad_ents[2];
    memset(bad_ents, 0, sizeof(bad_ents));
    bad_ents[0].PageOffset = 0U; bad_ents[0].PhysAddr = 0x444000ULL; bad_ents[0].MapUnmapAttrib.Formatted.Map = 1U;
    bad_ents[1].PageOffset = 4U; bad_ents[1].PhysAddr = 0x444004ULL; bad_ents[1].MapUnmapAttrib.Formatted.Map = 1U;
    SMMU_PARTIAL_MAP_PAGE_LIST bad_list = { 2ULL, bad_ents };
    assert(api.VcmPartialBackUnback(pres, &bad_list) == STATUS_INVALID_PARAMETER);
    PMDL mdl1 = alloc_host_mdl(1, 0);
    assert(api.VcmVirtualToPhysical(gv, pbase, 0x1000ULL, mdl1) != STATUS_SUCCESS);

    /* Valid partial map must set BackFilled=1 so VcmUnback cleanly unmaps PTEs! */
    SMMU_PARTIAL_MAP_PAGE good_ent;
    memset(&good_ent, 0, sizeof(good_ent));
    good_ent.PageOffset = 2U; good_ent.PhysAddr = 0x555002ULL; good_ent.MapUnmapAttrib.Formatted.Map = 1U;
    SMMU_PARTIAL_MAP_PAGE_LIST good_list = { 1ULL, &good_ent };
    assert(api.VcmPartialBackUnback(pres, &good_list) == STATUS_SUCCESS);
    assert(api.VcmVirtualToPhysical(gv, pbase + 0x2000ULL, 0x1000ULL, mdl1) == STATUS_SUCCESS);
    assert(api.VcmUnback(pres) == STATUS_SUCCESS);
    assert(api.VcmVirtualToPhysical(gv, pbase + 0x2000ULL, 0x1000ULL, mdl1) != STATUS_SUCCESS);

    /* IOMMU-07 overflow checks: VcmReserve huge Len & UnbackInBound Va+Len wrap */
    assert(api.VcmReserve(gv, 0xFFFFFFFFFFFFF800ULL, rw_attr) == 0ULL);
    UINT64 bnd = api.VcmCreateBound(gv, 0x200000ULL, VCM_BOUND_ATTR_PRE_RESERVE_PT | VCM_BOUND_ATTR_BACK_IN_BOUND);
    assert(bnd != 0ULL);
    assert(api.VcmUnbackInBound(bnd, api.VcmGetBoundStartAddr(bnd), 0xFFFFFFFFFFFFF000ULL) == STATUS_INVALID_PARAMETER);
    assert(api.VcmFreeBound(bnd) == STATUS_SUCCESS);

    free(mdl1);
    assert(api.VcmUnreserve(pres) == STATUS_SUCCESS);
    assert(api.VcmDeactivate(ga) == STATUS_SUCCESS);
    assert(api.VcmDeassoc(ga) == STATUS_SUCCESS);
    assert(api.VcmFree(gv) == STATUS_SUCCESS);
    QcIommuCleanupDomains(&ctx);
    QcIommuHwDeinit(&ctx);
    g_QcIommuCtx = NULL;

    assert(g_AllocBalance == 0);
    assert(g_PhysBalance  == 0);
    printf("[PASS] Suite 8: v1.0.0.5 Wave 1 regressions (NUMSMRG=132, in-place FAULT SMR, PartialBack OOB+Unback, Va+Len overflow)\n");
}

static uint64_t read_raw_l3_pte(const QCIOMMU_PAGETABLE *pt, uint64_t va) {
    if (!pt || !pt->RootPage) return 0ULL;
    uint64_t mva = (pt->InputSize >= 48U) ? (va & 0x0000FFFFFFFFFFFFULL) : (va & ((1ULL << pt->InputSize) - 1ULL));
    const QCIOMMU_PT_PAGE *cur = pt->RootPage;
    for (uint32_t lvl = pt->TopLevel; lvl < 3U; lvl++) {
        uint32_t shift = 12U + (3U - lvl) * 9U;
        uint32_t idx   = (uint32_t)((mva >> shift) & 0x1FFULL);
        cur = cur->Children[idx];
        if (!cur) return 0ULL;
    }
    uint32_t idx3 = (uint32_t)((mva >> 12) & 0x1FFULL);
    return cur->Va[idx3];
}

static void reset_mock_tlb_counters(MOCK_SMMU *m) {
    m->TlbSyncCount  = 0U;
    m->TlbIAllCount  = 0U;
    m->TlbIAsidCount = 0U;
    m->TlbIVaCount   = 0U;
}

static void test_suite_9_v1006_tier_a2_a3_perf_and_bbm(void) {
    mock_hw_reset();

    QCIOMMU_DEVICE_CTX ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.BarkerFront      = QCIOMMU_CONFIG_BARKER_FRONT;
    ctx.BarkerBack       = QCIOMMU_CONFIG_BARKER_BACK;
    ctx.EnableMask       = QCIOMMU_ENABLE_MASK_DEFAULT;
    ctx.IoCoherentPtw    = 1;
    ctx.EnablePtCaching  = 1;
    ctx.EnableGuardPages = 0; /* exact VA alignment testing */
    ctx.EnableFastResume = 1;
    ctx.MdpArid          = 0x00030000U;

    assert(QcIommuHwInit(&ctx) == STATUS_SUCCESS);
    assert(QcIommuInitDomains(&ctx) == STATUS_SUCCESS);
    g_QcIommuCtx = &ctx;

    SMMU_DRIVER_INTERFACE_2 api;
    QcIommuInitInterfaceTable(&api, &ctx, dummy_ref, dummy_deref, SMMU_INTERFACE_V2_SIZE, SMMU_INTERFACE_V2_VERSION);

    SMMU_ARID_INFO_PACK gpu_pack;
    assert(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_GPU, NULL, &gpu_pack) == STATUS_SUCCESS);

    UINT64 vcm_h  = api.VcmCreate(0x0ULL, 0x0000001000000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 avcm_h = api.VcmAssoc(vcm_h, gpu_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    assert(vcm_h != 0ULL && avcm_h != 0ULL);
    assert(api.VcmActivate(avcm_h) == STATUS_SUCCESS);
    QCIOMMU_VCM *vcm = (QCIOMMU_VCM *)(uintptr_t)vcm_h;
    QCIOMMU_PAGETABLE *pt = vcm->PageTable;
    assert(pt != NULL);

    UINT32 rw_attr = VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_USER | VCM_RES_ATTR_PERM_WRITE;
    UINT32 pt_attr = QcIommuTranslateVcmAttrToPtAttr(rw_attr);

    /* (a) Invalid (0) -> Valid maps MUST skip redundant TLB flushes! */
    reset_mock_tlb_counters(&g_MockKgsl);

    uint64_t pfns_32[32];
    for (uint64_t i = 0; i < 32; i++) pfns_32[i] = 0x200000ULL + i; /* 64K-aligned contiguous! */
    assert(QcIommuPtMapPages(pt, 0x100000ULL, pfns_32, 32ULL, pt_attr) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbSyncCount == 0U && g_MockKgsl.TlbIVaCount == 0U &&
           g_MockKgsl.TlbIAsidCount == 0U && g_MockKgsl.TlbIAllCount == 0U);

    /* (d-1) 64K-aligned VA + 64K-aligned contiguous PFNs -> CONTIG_BIT (bit 52) MUST be set on all 32 PTEs! */
    for (uint64_t i = 0; i < 32; i++) {
        uint64_t pte = read_raw_l3_pte(pt, 0x100000ULL + (i << 12));
        assert((pte & 3ULL) == 3ULL);
        assert((pte & QCIOMMU_PTE_CONTIG_BIT) != 0ULL);
        uint64_t out_pfn = 0ULL;
        assert(QcIommuPtLookupPfn(pt, 0x100000ULL + (i << 12), &out_pfn) == STATUS_SUCCESS);
        assert(out_pfn == 0x200000ULL + i);
    }

    /* (d-2) Non-64K-aligned PFNs -> CONTIG_BIT MUST NOT be set! */
    uint64_t pfns_unaligned[16];
    for (uint64_t i = 0; i < 16; i++) pfns_unaligned[i] = 0x200001ULL + i;
    assert(QcIommuPtMapPages(pt, 0x200000ULL, pfns_unaligned, 16ULL, pt_attr) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbSyncCount == 0U);
    for (uint64_t i = 0; i < 16; i++) {
        uint64_t pte = read_raw_l3_pte(pt, 0x200000ULL + (i << 12));
        assert((pte & 3ULL) == 3ULL && (pte & QCIOMMU_PTE_CONTIG_BIT) == 0ULL);
    }

    /* (d-3) Non-contiguous PFNs -> CONTIG_BIT MUST NOT be set! */
    uint64_t pfns_discontig[16];
    for (uint64_t i = 0; i < 16; i++) pfns_discontig[i] = 0x210000ULL + i;
    pfns_discontig[8] = 0x220008ULL;
    assert(QcIommuPtMapPages(pt, 0x300000ULL, pfns_discontig, 16ULL, pt_attr) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbSyncCount == 0U);
    for (uint64_t i = 0; i < 16; i++) {
        uint64_t pte = read_raw_l3_pte(pt, 0x300000ULL + (i << 12));
        assert((pte & 3ULL) == 3ULL && (pte & QCIOMMU_PTE_CONTIG_BIT) == 0ULL);
    }

    /* (d-4) Mixed unaligned head (12p) + 64K-aligned contiguous middle (16p) + unaligned tail (4p) */
    uint64_t pfns_mixed[32];
    for (uint64_t i = 0; i < 32; i++) pfns_mixed[i] = 0x22FFF4ULL + i; /* pfns_mixed[12] == 0x230000 (64K aligned!) */
    assert(QcIommuPtMapPages(pt, 0x404000ULL, pfns_mixed, 32ULL, pt_attr) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbSyncCount == 0U);
    for (uint64_t i = 0; i < 32; i++) {
        uint64_t pte = read_raw_l3_pte(pt, 0x404000ULL + (i << 12));
        assert((pte & 3ULL) == 3ULL);
        if (i >= 12 && i < 28) assert((pte & QCIOMMU_PTE_CONTIG_BIT) != 0ULL);
        else                   assert((pte & QCIOMMU_PTE_CONTIG_BIT) == 0ULL);
    }

    /* (d-5) MapContiguous: 64K-aligned PA sets CONTIG_BIT; 4K-only PA clears CONTIG_BIT; 0 TLB flush on fresh map */
    assert(QcIommuPtMapContiguous(pt, 0x500000ULL, 0x300000000ULL, 0x20000ULL, pt_attr) == STATUS_SUCCESS);
    assert(QcIommuPtMapContiguous(pt, 0x520000ULL, 0x300001000ULL, 0x20000ULL, pt_attr) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbSyncCount == 0U);
    for (uint64_t i = 0; i < 32; i++) {
        assert((read_raw_l3_pte(pt, 0x500000ULL + (i << 12)) & QCIOMMU_PTE_CONTIG_BIT) != 0ULL);
        assert((read_raw_l3_pte(pt, 0x520000ULL + (i << 12)) & QCIOMMU_PTE_CONTIG_BIT) == 0ULL);
    }

    /* (e-1) Partial unmap of 1 page inside 64K CONTIG group [0x100000..0x10F000]:
     *       MUST clear CONTIG_BIT on all 15 surviving siblings, keep group 2 intact, and flush full 16 pages! */
    reset_mock_tlb_counters(&g_MockKgsl);
    assert(QcIommuPtUnmapRange(pt, 0x105000ULL, 0x1000ULL) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbIVaCount == 16U && g_MockKgsl.TlbSyncCount == 1U &&
           g_MockKgsl.TlbIAsidCount == 0U && g_MockKgsl.TlbIAllCount == 0U);
    for (uint64_t i = 0; i < 16; i++) {
        uint64_t pte = read_raw_l3_pte(pt, 0x100000ULL + (i << 12));
        if (i == 5) {
            assert(pte == 0ULL);
        } else {
            assert((pte & 3ULL) == 3ULL);
            assert((pte & QCIOMMU_PTE_CONTIG_BIT) == 0ULL);
            assert(((pte & 0x0000FFFFFFFFF000ULL) >> 12) == 0x200000ULL + i);
        }
    }
    /* Adjacent 64K CONTIG group [0x110000..0x11F000] MUST remain untouched with CONTIG_BIT=1 */
    for (uint64_t i = 0; i < 16; i++) {
        assert((read_raw_l3_pte(pt, 0x110000ULL + (i << 12)) & QCIOMMU_PTE_CONTIG_BIT) != 0ULL);
    }

    /* (e-2) Partial overwrite inside 64K CONTIG group [0x110000..0x11F000] via MapPages (ARMv8 BBM!) */
    reset_mock_tlb_counters(&g_MockKgsl);
    uint64_t ov_pfns[2] = { 0x444002ULL, 0x444003ULL };
    assert(QcIommuPtMapPages(pt, 0x112000ULL, ov_pfns, 2ULL, pt_attr) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbIVaCount == 16U && g_MockKgsl.TlbSyncCount == 1U &&
           g_MockKgsl.TlbIAsidCount == 0U && g_MockKgsl.TlbIAllCount == 0U);
    for (uint64_t i = 0; i < 16; i++) {
        uint64_t pte = read_raw_l3_pte(pt, 0x110000ULL + (i << 12));
        assert((pte & 3ULL) == 3ULL && (pte & QCIOMMU_PTE_CONTIG_BIT) == 0ULL);
        uint64_t exp = (i == 2) ? 0x444002ULL : (i == 3) ? 0x444003ULL : (0x200010ULL + i);
        assert(((pte & 0x0000FFFFFFFFF000ULL) >> 12) == exp);
    }

    /* (e-3) PartialMapUnmap unmapping 1 page inside 64K CONTIG group [0x500000..0x50F000] */
    reset_mock_tlb_counters(&g_MockKgsl);
    SMMU_PARTIAL_MAP_PAGE punmap;
    memset(&punmap, 0, sizeof(punmap));
    punmap.PageOffset = 3U;
    punmap.MapUnmapAttrib.Formatted.Map = 0U;
    SMMU_PARTIAL_MAP_PAGE_LIST plist = { 1ULL, &punmap };
    assert(QcIommuPtPartialMapUnmap(pt, 0x500000ULL, 0x20000ULL, &plist, pt_attr) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbIVaCount == 16U && g_MockKgsl.TlbSyncCount == 1U &&
           g_MockKgsl.TlbIAsidCount == 0U && g_MockKgsl.TlbIAllCount == 0U);
    for (uint64_t i = 0; i < 16; i++) {
        uint64_t pte = read_raw_l3_pte(pt, 0x500000ULL + (i << 12));
        if (i == 3) assert(pte == 0ULL);
        else        assert((pte & 3ULL) == 3ULL && (pte & QCIOMMU_PTE_CONTIG_BIT) == 0ULL);
    }
    /* Second 64K group [0x510000..0x51F000] still CONTIG_BIT=1 -> full 16-page unmap clears cleanly */
    reset_mock_tlb_counters(&g_MockKgsl);
    assert(QcIommuPtUnmapRange(pt, 0x510000ULL, 0x10000ULL) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbIVaCount == 16U && g_MockKgsl.TlbSyncCount == 1U && g_MockKgsl.TlbIAllCount == 0U);

    /* (b) Threshold verification: <= 256 pages uses TLBIVAAL (NOT TLBIASID/TLBIALL);
     *     > 256 pages uses TLBIASID (NOT TLBIALL)! */
    reset_mock_tlb_counters(&g_MockKgsl);
    assert(QcIommuPtMapContiguous(pt, 0x1000000ULL, 0x400000000ULL, 256ULL << 12, pt_attr) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbSyncCount == 0U); /* Invalid -> Valid skips TLB flush! */
    assert(QcIommuPtUnmapRange(pt, 0x1000000ULL, 256ULL << 12) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbIVaCount == 256U && g_MockKgsl.TlbSyncCount == 1U &&
           g_MockKgsl.TlbIAsidCount == 0U && g_MockKgsl.TlbIAllCount == 0U);

    reset_mock_tlb_counters(&g_MockKgsl);
    assert(QcIommuPtMapContiguous(pt, 0x2000000ULL, 0x410000000ULL, 300ULL << 12, pt_attr) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbSyncCount == 0U);
    assert(QcIommuPtUnmapRange(pt, 0x2000000ULL, 300ULL << 12) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbIVaCount == 0U && g_MockKgsl.TlbIAsidCount >= 1U &&
           g_MockKgsl.TlbSyncCount == 1U && g_MockKgsl.TlbIAllCount == 0U);

    /* PartialMapUnmap: Invalid->Valid skips TLB flush; sparse unmap (offsets 0 & 400) flushes exact 2 VAs! */
    reset_mock_tlb_counters(&g_MockKgsl);
    SMMU_PARTIAL_MAP_PAGE sp_map[2];
    memset(sp_map, 0, sizeof(sp_map));
    sp_map[0].PageOffset = 0U;   sp_map[0].PhysAddr = 0x500000ULL; sp_map[0].MapUnmapAttrib.Formatted.Map = 1U;
    sp_map[1].PageOffset = 400U; sp_map[1].PhysAddr = 0x500400ULL; sp_map[1].MapUnmapAttrib.Formatted.Map = 1U;
    SMMU_PARTIAL_MAP_PAGE_LIST sp_list = { 2ULL, sp_map };
    assert(QcIommuPtPartialMapUnmap(pt, 0x3000000ULL, 512ULL << 12, &sp_list, pt_attr) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbSyncCount == 0U);

    sp_map[0].MapUnmapAttrib.Formatted.Map = 0U;
    sp_map[1].MapUnmapAttrib.Formatted.Map = 0U;
    assert(QcIommuPtPartialMapUnmap(pt, 0x3000000ULL, 512ULL << 12, &sp_list, pt_attr) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbIVaCount == 2U && g_MockKgsl.TlbSyncCount == 1U &&
           g_MockKgsl.TlbIAsidCount == 0U && g_MockKgsl.TlbIAllCount == 0U);

    /* (c) Batched ApiVcmBackFill: 256-page reservation (4 backed + 252 ghost-filled in ONE batch!)
     *     - 0 TLB flushes on fresh BackFill
     *     - ZERO CONTIG_BIT on repeated ghost PFN
     *     - 1 batched TLBIVAAL (252 pages) on BackUnfill, ZERO TLBIALL! */
    UINT64 bf_res = api.VcmReserveAt(vcm_h, 256ULL << 12, 0x4000000ULL, rw_attr);
    assert(bf_res != 0ULL);
    PMDL mdl4 = alloc_host_mdl(4, 0x600000ULL);
    reset_mock_tlb_counters(&g_MockKgsl);
    assert(api.VcmBack(bf_res, mdl4) == STATUS_SUCCESS);
    assert(api.VcmBackFill(bf_res) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbSyncCount == 0U && g_MockKgsl.TlbIAllCount == 0U);

    uint64_t ghost_pfn = ctx.GhostPagePa >> 12;
    for (uint64_t i = 4; i < 256; i++) {
        uint64_t pte = read_raw_l3_pte(pt, 0x4000000ULL + (i << 12));
        assert((pte & 3ULL) == 3ULL);
        assert((pte & QCIOMMU_PTE_CONTIG_BIT) == 0ULL); /* NEVER set bit 52 on Ghost PFN! */
        assert(((pte & 0x0000FFFFFFFFF000ULL) >> 12) == ghost_pfn);
    }

    reset_mock_tlb_counters(&g_MockKgsl);
    assert(api.VcmBackUnfill(bf_res) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbIVaCount == 252U && g_MockKgsl.TlbSyncCount == 1U &&
           g_MockKgsl.TlbIAsidCount == 0U && g_MockKgsl.TlbIAllCount == 0U);

    assert(api.VcmUnreserve(bf_res) == STATUS_SUCCESS);
    free(mdl4);

    /* Verify CB detach path STILL executes full TLBIALL */
    reset_mock_tlb_counters(&g_MockKgsl);
    assert(api.VcmDeactivate(avcm_h) == STATUS_SUCCESS);
    assert(g_MockKgsl.TlbIAllCount >= 1U);

    assert(api.VcmDeassoc(avcm_h) == STATUS_SUCCESS);
    assert(api.VcmFree(vcm_h) == STATUS_SUCCESS);
    QcIommuCleanupDomains(&ctx);
    QcIommuHwDeinit(&ctx);
    g_QcIommuCtx = NULL;

    assert(g_AllocBalance == 0);
    assert(g_PhysBalance  == 0);
    printf("[PASS] Suite 9: v1.0.0.6 Tier A2+A3 (0-flush Invalid->Valid, TLBIVAAL<=256, TLBIASID>256 w/ 0 TLBIALL, batched BackFill, 64KiB CONTIG_BIT + ARMv8 BBM)\n");
}

int main(void) {
    test_suite_1_abi_layout();
    test_suite_2_hyp_table_policy();
    test_suite_3_pt_encoding();
    test_suite_4_and_5_end_to_end();
    test_suite_6_v1003_haliommu_preserve();
    test_suite_7_v1004_qup1_cca_bypass();
    test_suite_8_v1005_wave1_regressions();
    test_suite_9_v1006_tier_a2_a3_perf_and_bbm();
    printf("\n=== ALL qciommu8750 HOST ASan+UBSan TESTS PASSED (0 errors, 0 leaks) ===\n");
    return 0;
}
