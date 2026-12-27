/*
 * test_qcsmmu8750_host.c — Comprehensive GCC ASan + UBSan Host Verification Suite for qcsmmu8750 Phase 1
 *
 * Tests all 5 Phase 1 upgrades + all proven qciommu8750 v1.0.0.6 EL1 safety invariants:
 *   1. Dual Device Interface GUIDs (ATCU + MMU) & Binary ABI Layout (V3=400, V4=408, V5=416, 'MMUI')
 *   2. Immutable 177-row hyp.img VMID 0x03 EL1 Firewall + 112 unique APPS CB GSIVs
 *   3. ARMv8L L3 + 2 MiB L2 Block PTE encoding + MAIR0/MAIR1 + TxSZ
 *   4. End-to-End Mock MMU-500 EL1 safety + KGSL CB0/CB1 adjacency lock + Display/GPU/NPU/ADSP/etc.
 *   5. Upgrade 3: Full Live XBL SMR/CB Auto-Discovery (PopulateXBLEntries) + dynamic pinning + MdpCb/XBL reuse
 *   6. Upgrade 4: OFFI/CTXI/S2CB Registry Overlay strictly under 177-row Firewall (rejects malicious/non-HLOS)
 *   7. Upgrade 2: 2-Component PoFx Runtime PM (F0/F1 transitions, APPS safety locks, KGSL idle/activate)
 *   8. Upgrade 5: True Zero-Flush EnableIOCoherentPTW=1 (dsb ishst) + 4KB/64KB Contig/2MB L2 superpages + BBM split + Range TLBI
 *   9. $QUP1 CCA S1-bypass + reload idempotency + NUMSMRG=132 + in-place FAULT SMR + PartialBack OOB + Va+Len overflow
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../include/qcsmmu8750_internal.h"

static uint64_t g_AssertionsPassed = 0ULL;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "ASSERTION FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        abort(); \
    } \
    g_AssertionsPassed++; \
} while (0)

/* ==================== Host Platform Primitives ==================== */

QCSMMU_DEVICE_CTX *g_QcSmmuCtx      = NULL;
static uint64_t g_MockPhysNextPa    = 0x0000000180000000ULL;
static long     g_AllocBalance      = 0;
static long     g_PhysBalance       = 0;
static uint32_t g_MockCacheFlushes  = 0U;

typedef struct _PHYS_TRACK {
    void               *Va;
    uint64_t            Pa;
    struct _PHYS_TRACK *Next;
} PHYS_TRACK;

static PHYS_TRACK *g_PhysList = NULL;

PVOID QcSmmuAllocZero(SIZE_T Bytes) {
    void *p = calloc(1, Bytes);
    CHECK(p != NULL);
    g_AllocBalance++;
    return p;
}

void QcSmmuFree(PVOID Ptr) {
    if (Ptr) {
        g_AllocBalance--;
        free(Ptr);
    }
}

PVOID QcSmmuAllocPhysPage(UINT64 *OutPa) {
    void *va = aligned_alloc(4096, 4096);
    CHECK(va != NULL);
    memset(va, 0, 4096);
    uint64_t pa = g_MockPhysNextPa;
    g_MockPhysNextPa += 0x1000ULL;
    if (OutPa) *OutPa = pa;

    PHYS_TRACK *t = (PHYS_TRACK *)calloc(1, sizeof(PHYS_TRACK));
    CHECK(t != NULL);
    t->Va   = va;
    t->Pa   = pa;
    t->Next = g_PhysList;
    g_PhysList = t;
    g_PhysBalance++;
    return va;
}

void QcSmmuFreePhysPage(PVOID Va) {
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
    CHECK(found == 1);
    g_PhysBalance--;
    free(Va);
}

void QcSmmuCleanCacheLine(PVOID Va, SIZE_T Bytes) {
    (void)Va; (void)Bytes;
    g_MockCacheFlushes++;
}

void QcSmmuSpinLockInit(KSPIN_LOCK *Lock) { *Lock = 0; }
KIRQL QcSmmuSpinLockAcquire(KSPIN_LOCK *Lock) { CHECK(*Lock == 0); *Lock = 1; return 0; }
void QcSmmuSpinLockRelease(KSPIN_LOCK *Lock, KIRQL OldIrql) { (void)OldIrql; CHECK(*Lock == 1); *Lock = 0; }
LONG QcSmmuAtomicInc(volatile LONG *Val) { return ++(*Val); }
LONG QcSmmuAtomicDec(volatile LONG *Val) { return --(*Val); }

/* ==================== Strict Mock Windows PoFx Framework Simulator (ARM64 ntoskrnl.exe Build 26300) ==================== */

typedef struct _MOCK_POFX_SIM {
    uint32_t KernelRefCount[QCSMMU_POFX_COMP_COUNT]; /* Matches POP_FX_COMPONENT +0x58 RefCount! Starts at 1 on Register, -1 on Start! */
    uint32_t ActivateCalls[QCSMMU_POFX_COMP_COUNT];
    uint32_t IdleCalls[QCSMMU_POFX_COMP_COUNT];
    uint32_t CompleteIdleCondCalls[QCSMMU_POFX_COMP_COUNT];
    uint32_t CompleteIdleStateCalls[QCSMMU_POFX_COMP_COUNT];
    uint32_t CompleteDevPwrNotReqCalls;
    uint32_t ReportDevPwrOnCalls;
    BOOLEAN  Registered;
    BOOLEAN  Started;
    BOOLEAN  CompIdle[QCSMMU_POFX_COMP_COUNT];
    BOOLEAN  DevPowerDropped;
} MOCK_POFX_SIM;

static MOCK_POFX_SIM g_MockPoFx;

static void mock_pofx_reset(void) {
    memset(&g_MockPoFx, 0, sizeof(g_MockPoFx));
}

static void mock_pofx_idle_internal(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component, BOOLEAN FromStart) {
    CHECK(Component < QCSMMU_POFX_COMP_COUNT);
    if (g_MockPoFx.KernelRefCount[Component] == 0U) {
        fprintf(stderr, "FATAL: INTERNAL_POWER_ERROR (0xA0, 0x608) PopFxIdleComponent underflow on Comp %u!\n", Component);
        abort();
    }
    if (!FromStart) {
        g_MockPoFx.IdleCalls[Component]++;
    }
    g_MockPoFx.KernelRefCount[Component]--;
    if (g_MockPoFx.KernelRefCount[Component] == 0U) {
        g_MockPoFx.CompIdle[Component] = 1;
        QcSmmuPoFxOnComponentIdleCondition(Ctx, Component);
        QcSmmuPoFxOnComponentIdleState(Ctx, Component, 1U);
        if (g_MockPoFx.CompIdle[0] && g_MockPoFx.CompIdle[1] && !g_MockPoFx.DevPowerDropped) {
            g_MockPoFx.DevPowerDropped = 1;
            QcSmmuPoFxOnDevicePowerNotRequired(Ctx);
        }
    }
}

/* Faithful emulation of register_pofx_device() + ntoskrnl PoFxRegisterDevice/PoFxStartDevicePowerManagement */
static void mock_pofx_register_and_start(QCSMMU_DEVICE_CTX *Ctx) {
    QcSmmuPoFxInitState(Ctx, Ctx->PowerManaged);
    if (!Ctx->PowerManaged) return;

    /* PoFxRegisterDevice: initializes each POP_FX_COMPONENT.RefCount = 1 (Active F0) */
    g_MockPoFx.Registered = 1;
    g_MockPoFx.Started    = 0;
    for (UINT32 c = 0U; c < QCSMMU_POFX_COMP_COUNT; c++) {
        g_MockPoFx.KernelRefCount[c] = 1U;
        g_MockPoFx.CompIdle[c]       = 0;
    }
    QcSmmuPoFxMarkRegistered(Ctx, (PVOID)(uintptr_t)0xCAFE0001ULL);

    /* Driver acquires AppsSystemSafetyHold BEFORE Start (Comp 0: 1 -> 2) */
    QcSmmuPoFxSetAppsSystemSafetyHold(Ctx, 1);
    CHECK(g_MockPoFx.KernelRefCount[QCSMMU_POFX_COMP_APPS] == 2U);
    CHECK(g_MockPoFx.KernelRefCount[QCSMMU_POFX_COMP_KGSL] == 1U);

    /* PoFxStartDevicePowerManagement (ntoskrnl RVA 0x517098..0x5170c0): idles EVERY component 0..N-1! */
    g_MockPoFx.Started = 1;
    for (UINT32 c = 0U; c < QCSMMU_POFX_COMP_COUNT; c++) {
        mock_pofx_idle_internal(Ctx, c, 1);
    }
    QcSmmuPoFxMarkStarted(Ctx);
}

void QcSmmuPlatformPoFxActivate(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component) {
    CHECK(Component < QCSMMU_POFX_COMP_COUNT);
    CHECK(g_MockPoFx.Registered == 1);
    g_MockPoFx.ActivateCalls[Component]++;
    uint32_t prev = g_MockPoFx.KernelRefCount[Component];
    g_MockPoFx.KernelRefCount[Component] = prev + 1U;
    if (prev == 0U) {
        if (g_MockPoFx.DevPowerDropped) {
            g_MockPoFx.DevPowerDropped = 0;
            QcSmmuPoFxOnDevicePowerRequired(Ctx);
        }
        g_MockPoFx.CompIdle[Component] = 0;
        QcSmmuPoFxOnComponentIdleState(Ctx, Component, 0U);
        QcSmmuPoFxOnComponentActive(Ctx, Component);
    }
}

void QcSmmuPlatformPoFxIdle(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component) {
    mock_pofx_idle_internal(Ctx, Component, 0);
}

void QcSmmuPlatformPoFxCompleteIdleCondition(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component) {
    (void)Ctx;
    CHECK(Component < QCSMMU_POFX_COMP_COUNT);
    g_MockPoFx.CompleteIdleCondCalls[Component]++;
}

void QcSmmuPlatformPoFxCompleteIdleState(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component) {
    (void)Ctx;
    CHECK(Component < QCSMMU_POFX_COMP_COUNT);
    g_MockPoFx.CompleteIdleStateCalls[Component]++;
}

void QcSmmuPlatformPoFxCompleteDevicePowerNotRequired(QCSMMU_DEVICE_CTX *Ctx) {
    (void)Ctx;
    g_MockPoFx.CompleteDevPwrNotReqCalls++;
}

void QcSmmuPlatformPoFxReportDevicePoweredOn(QCSMMU_DEVICE_CTX *Ctx) {
    (void)Ctx;
    g_MockPoFx.ReportDevPwrOnCalls++;
}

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
    mock_pofx_reset();
    g_MockCacheFlushes = 0U;

    /* APPS_SMMU @ 0x15000000: 112 CBs, 132 SMRs (real SM8750P IDR0=0x4C017E84), 4KB page, cb_space=0x80000 */
    mock_write_raw32(g_MockApps.Regs, 0x0020U, 0x4C017E84U);              /* NUMSMRG=132 */
    mock_write_raw32(g_MockApps.Regs, 0x0024U, (6U << 28) | 112U);        /* NUMPAGENDXB=6 (128pg), NUMCB=112 */
    mock_write_raw32(g_MockApps.Regs, 0x0028U, (5U << 4) | (1U << 15));   /* OAS=5, VMID16S=1 */

    /* Pre-populated XBL/TZ SMRs 0..5 (SMR[2] = XBL DisplayDxe SID 0x0800 mask 0x0002 -> CB 2) */
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 0U * 4U, 0x80000482U);    /* TZ crypto */
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 0U * 4U, 0x00000000U);
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 1U * 4U, 0x80001000U);    /* ADSP secure */
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 1U * 4U, 0x00000001U);
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 2U * 4U, 0x80020800U);    /* XBL DisplayDxe MdpCb -> CB 2 */
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 2U * 4U, 0x00000002U);
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 3U * 4U, 0x80000060U);    /* UFS bypass */
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 3U * 4U, 0x00010000U);
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 4U * 4U, 0x80000040U);    /* USB0 bypass */
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 4U * 4U, 0x00010000U);
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 5U * 4U, 0x807F1400U);    /* PCIe0 bypass */
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 5U * 4U, 0x00010000U);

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
    mock_write_raw32(g_MockApps.Regs, 0x80000U + 2U * 0x1000U, 0x0000014DU);

    /* KGSL_SMMU @ 0x03DA0000: 25 CBs, 32 SMRs, 4KB page, cb_space=0x20000 */
    mock_write_raw32(g_MockKgsl.Regs, 0x0020U, 32U);
    mock_write_raw32(g_MockKgsl.Regs, 0x0024U, (4U << 28) | 25U);
    mock_write_raw32(g_MockKgsl.Regs, 0x0028U, (5U << 4) | (1U << 15));
    for (uint32_t cb = 0; cb < 25U; cb++) {
        uint32_t cbar = (cb == 2U) ? ((3U << 16) | 0x0AU) : ((1U << 16) | 0xFFU);
        mock_write_raw32(g_MockKgsl.Regs, 0x1000U + cb * 4U, cbar);
    }
}

static UINT32 mock_mmio_read32(QCSMMU_SMMU_TARGET tgt, UINT32 off) {
    MOCK_SMMU *m = (tgt == QCSMMU_TARGET_APPS_SMMU) ? &g_MockApps : &g_MockKgsl;
    uint32_t span = (tgt == QCSMMU_TARGET_APPS_SMMU) ? (uint32_t)SM8750_APPS_SMMU_SPAN : (uint32_t)SM8750_KGSL_SMMU_SPAN;
    CHECK(off + 4U <= span);
    return mock_read_raw32(m->Regs, off);
}

static void mock_mmio_write32(QCSMMU_SMMU_TARGET tgt, UINT32 off, UINT32 val) {
    MOCK_SMMU *m = (tgt == QCSMMU_TARGET_APPS_SMMU) ? &g_MockApps : &g_MockKgsl;
    uint32_t span = (tgt == QCSMMU_TARGET_APPS_SMMU) ? (uint32_t)SM8750_APPS_SMMU_SPAN : (uint32_t)SM8750_KGSL_SMMU_SPAN;
    CHECK(off + 4U <= span);

    /* HARD EL1 GUNYAH SAFETY ASSERTIONS — ANY VIOLATION ABORTS IMMEDIATELY! */
    if (off == 0x0000U || off == 0x0008U || off == 0x0048U || off == 0x0068U || off == 0x006CU) {
        fprintf(stderr, "FATAL EL1 VIOLATION: forbidden GR0 write target=%d off=0x%x val=0x%x\n", tgt, off, val);
        abort();
    }

    if (tgt == QCSMMU_TARGET_APPS_SMMU) {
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
                fprintf(stderr, "FATAL EL1 VIOLATION: APPS GR1 write on CB %u!\n", cb);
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
                fprintf(stderr, "FATAL EL1 VIOLATION: APPS CB[%u] register write!\n", cb);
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

static void mock_mmio_write64(QCSMMU_SMMU_TARGET tgt, UINT32 off, UINT64 val) {
    mock_mmio_write32(tgt, off, (UINT32)(val & 0xFFFFFFFFULL));
    mock_mmio_write32(tgt, off + 4U, (UINT32)(val >> 32));
}

static const QCSMMU_HOST_MMIO_OPS g_MockOps = {
    mock_mmio_read32,
    mock_mmio_write32,
    mock_mmio_write64
};
const QCSMMU_HOST_MMIO_OPS *g_QcSmmuHostMmio = &g_MockOps;

static void dummy_ref(PVOID c)   { (void)c; }
static void dummy_deref(PVOID c) { (void)c; }

static PMDL alloc_host_mdl(uint64_t num_pages, uint64_t base_pfn) {
    size_t sz = sizeof(MDL) + num_pages * sizeof(uint64_t);
    PMDL mdl = (PMDL)calloc(1, sz);
    CHECK(mdl != NULL);
    mdl->StartVa    = (PVOID)0x10000;
    mdl->ByteOffset = 0;
    mdl->ByteCount  = (ULONG)(num_pages * 4096U);
    uint64_t *pfns  = (uint64_t *)(void *)(mdl + 1);
    for (uint64_t i = 0; i < num_pages; i++) pfns[i] = base_pfn + i;
    return mdl;
}

static void init_default_ctx(QCSMMU_DEVICE_CTX *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->BarkerFront         = QCSMMU_CONFIG_BARKER_FRONT;
    ctx->BarkerBack          = QCSMMU_CONFIG_BARKER_BACK;
    ctx->EnableMask          = QCSMMU_ENABLE_MASK_DEFAULT;
    ctx->IoCoherentPtw       = 1;
    ctx->EnablePtCaching     = 1;
    ctx->EnableGuardPages    = 1;
    ctx->EnableFastResume    = 1;
    ctx->EnableStallOnFault  = 0;
    ctx->DynamicCbAssignment = 1;
    ctx->PowerManaged        = 1;
    ctx->MdpArid             = 0x00030000U;
    QcSmmuRegOverlayInit(&ctx->RegOverlay);
    mock_pofx_register_and_start(ctx);
}

static uint64_t read_raw_l2_desc(const QCSMMU_PAGETABLE *pt, uint64_t va, QCSMMU_PT_PAGE **out_l3_child) {
    if (!pt || !pt->RootPage) return 0ULL;
    uint64_t mva = (pt->InputSize >= 48U) ? (va & 0x0000FFFFFFFFFFFFULL) : (va & ((1ULL << pt->InputSize) - 1ULL));
    const QCSMMU_PT_PAGE *cur = pt->RootPage;
    for (uint32_t lvl = pt->TopLevel; lvl < 2U; lvl++) {
        uint32_t shift = 12U + (3U - lvl) * 9U;
        uint32_t idx   = (uint32_t)((mva >> shift) & 0x1FFULL);
        cur = cur->Children[idx];
        if (!cur) return 0ULL;
    }
    uint32_t idx2 = (uint32_t)((mva >> 21) & 0x1FFULL);
    if (out_l3_child) *out_l3_child = cur->Children[idx2];
    return cur->Va[idx2];
}

static uint64_t read_raw_l3_pte(const QCSMMU_PAGETABLE *pt, uint64_t va) {
    QCSMMU_PT_PAGE *l3 = NULL;
    uint64_t l2d = read_raw_l2_desc(pt, va, &l3);
    if ((l2d & 3ULL) != 3ULL || !l3) return 0ULL;
    uint64_t mva = (pt->InputSize >= 48U) ? (va & 0x0000FFFFFFFFFFFFULL) : (va & ((1ULL << pt->InputSize) - 1ULL));
    uint32_t idx3 = (uint32_t)((mva >> 12) & 0x1FFULL);
    return l3->Va[idx3];
}

static void reset_mock_tlb_counters(MOCK_SMMU *m) {
    m->TlbSyncCount  = 0U;
    m->TlbIAllCount  = 0U;
    m->TlbIAsidCount = 0U;
    m->TlbIVaCount   = 0U;
}

/* ==================== Suite 1: Dual-GUID & Binary ABI ==================== */

static void test_suite_1_dual_guid_and_abi(void) {
    /* Upgrade 1: Exact Dual Device Interface GUIDs */
    CHECK(QCSMMU_GUID_ATCU.Data1 == 0x36079ae4U && QCSMMU_GUID_ATCU.Data2 == 0x78e8U && QCSMMU_GUID_ATCU.Data3 == 0x452dU);
    CHECK(QCSMMU_GUID_MMU.Data1  == 0x9833c712U && QCSMMU_GUID_MMU.Data2  == 0x3292U && QCSMMU_GUID_MMU.Data3  == 0x4ffbU);
    CHECK(QCSMMU_GUID_V3.Data1   == 0xb7ddb2a6U && QCSMMU_GUID_V4.Data1   == 0xfbf4f730U && QCSMMU_GUID_V5.Data1 == 0xc178bd17U);

    /* Exact binary ABI struct sizes (V3=400, V4=408, V5=416) */
    CHECK(SMMU_INTERFACE_V0_SIZE == 400U);
    CHECK(SMMU_INTERFACE_V1_SIZE == 408U);
    CHECK(SMMU_INTERFACE_V2_SIZE == 416U);
    CHECK(sizeof(SMMU_DRIVER_INTERFACE_2) == 416U);
    CHECK(sizeof(SMMU_CB_INFO) == 24U && sizeof(SMMU_CB_INFO_PACK) == 0x248U);
    CHECK(sizeof(SMMU_ARID_INFO) == 24U && sizeof(SMMU_ARID_INFO_PACK) == 0x248U);
    CHECK(sizeof(SMMU_FAULT_INFO) == 0x50U && sizeof(SMMU_PARTIAL_MAP_PAGE) == 24U);

    SMMU_DRIVER_INTERFACE_2 v3, v4, v5;
    QCSMMU_DEVICE_CTX dummy;
    memset(&dummy, 0, sizeof(dummy));

    QcSmmuInitInterfaceTable(&v3, &dummy, dummy_ref, dummy_deref, SMMU_INTERFACE_V0_SIZE, SMMU_INTERFACE_V0_VERSION);
    QcSmmuInitInterfaceTable(&v4, &dummy, dummy_ref, dummy_deref, SMMU_INTERFACE_V1_SIZE, SMMU_INTERFACE_V1_VERSION);
    QcSmmuInitInterfaceTable(&v5, &dummy, dummy_ref, dummy_deref, SMMU_INTERFACE_V2_SIZE, SMMU_INTERFACE_V2_VERSION);

    CHECK(v3.Interface.Size == 400U && v3.Interface.Version == 0U);
    CHECK(v4.Interface.Size == 408U && v4.Interface.Version == 1U);
    CHECK(v5.Interface.Size == 416U && v5.Interface.Version == 2U);
    CHECK(v5.Signature == 0x49554D4DU);
    CHECK(v5.VcmGetSecureFaultInfo == NULL);
    CHECK(v5.IsMSFTHyperVEnabled() == 1);
    CHECK(v5.SmmuSetState(&dummy, 1) == STATUS_NOT_SUPPORTED);
    CHECK(v5.SmmuSetPowerState(&dummy, 1, SMMU_E_CLIENT_ID_GPU) == STATUS_INVALID_PARAMETER);
    CHECK(v5.SmmuGetContextBankConfig(&dummy, SMMU_E_CLIENT_ID_GPU, NULL) == STATUS_INVALID_PARAMETER);
    CHECK(v5.SmmuRegisterIsr(&dummy, SMMU_E_CLIENT_ID_GPU, NULL, NULL) == STATUS_INVALID_PARAMETER);
    CHECK(v5.SmmuTestTranslation(0, 0, 0, NULL, NULL) == STATUS_INVALID_PARAMETER);
    CHECK(v5.SmmuSetPRRCfg(&dummy, 0) == STATUS_NOT_SUPPORTED);
    CHECK(v5.SmmuUnsetPRRCfg(&dummy) == STATUS_NOT_SUPPORTED);
    CHECK(v5.VcmCreate && v5.VcmFree && v5.VcmReserve && v5.VcmReserveAligned && v5.VcmReserveAt);
    CHECK(v5.VcmUnreserve && v5.VcmSetReservationAttr && v5.VcmGetReservationAttr);
    CHECK(v5.VcmBack && v5.VcmUnback && v5.VcmAssoc && v5.VcmDeassoc);
    CHECK(v5.VcmActivate && v5.VcmDeactivate && v5.VcmGetDevAddr && v5.VcmGetReservation);
    CHECK(v5.VcmCreateBound && v5.VcmReserveInBound && v5.VcmReserveAlignedInBound && v5.VcmReserveAtInBound);
    CHECK(v5.VcmFreeBound && v5.VcmGetBoundStartAddr && v5.VcmGetBoundSize);
    CHECK(v5.VcmBackFill && v5.VcmBackUnfill && v5.VcmClearFault);
    CHECK(v5.VcmBackInBound && v5.VcmUnbackInBound && v5.VcmGetFaultInfo);
    CHECK(v5.VcmVirtualToPhysical && v5.VcmPartialBackUnback && v5.VcmGetPTBaseAddr);
    CHECK(v5.VcmBackContiguous && v5.IommuGetARIDConfig && v5.IommuRegisterFaultCallBack);
    CHECK(v5.VcmFlushTLB && v5.VcmPutDomainInPassThrough);

    printf("[PASS] Suite 1: Dual-GUID (ATCU + MMU) & Binary ABI (V3=400B / V4=408B / V5=416B, 47 slots, 'MMUI')\n");
}

/* ==================== Suite 2: Immutable 177-Row hyp.img VMID 0x03 Firewall ==================== */

static void test_suite_2_hyp_firewall_table(void) {
    CHECK(SM8750_HYP_TABLE_ROW_COUNT == 177U);

    uint32_t apps_hlos = 0, apps_s1 = 0, apps_mdp = 0, apps_pt = 0, apps_non = 0;
    uint32_t kgsl_hlos = 0, kgsl_non = 0;

    for (uint32_t i = 0; i < SM8750_HYP_TABLE_ROW_COUNT; i++) {
        const SM8750_HYP_SMMU_ROW *r = &g_Sm8750HypSmmuTable[i];
        BOOLEAN allowed = QcSmmuIsSidAllowedHlos((QCSMMU_SMMU_TARGET)r->Target, r->SidBase, r->SmrMask);
        if (r->Target == QCSMMU_TARGET_APPS_SMMU) {
            if (r->Vmid == SM8750_VMID_HLOS) {
                apps_hlos++;
                if (r->Policy == QCSMMU_POLICY_APPS_STAGE1_HLOS) {
                    apps_s1++;
                    CHECK(allowed == 1);
                } else if (r->Policy == QCSMMU_POLICY_APPS_MDP_HANDOFF) {
                    apps_mdp++;
                    CHECK(allowed == 1);
                } else {
                    CHECK(r->Policy == QCSMMU_POLICY_PASSTHROUGH_NO_TOUCH);
                    apps_pt++;
                    CHECK(allowed == 0);
                }
            } else {
                apps_non++;
                CHECK(r->Policy == QCSMMU_POLICY_NON_HLOS_DENY);
                CHECK(allowed == 0);
            }
        } else {
            if (r->Vmid == SM8750_VMID_HLOS) {
                kgsl_hlos++;
                CHECK(r->Policy == QCSMMU_POLICY_KGSL_STAGE1_HLOS);
                CHECK(allowed == 1);
            } else {
                kgsl_non++;
                CHECK(r->Policy == QCSMMU_POLICY_NON_HLOS_DENY);
                CHECK(allowed == 0);
            }
        }
    }

    CHECK(apps_hlos == 100U && apps_s1 == 77U && apps_mdp == 1U && apps_pt == 22U && apps_non == 70U);
    CHECK(kgsl_hlos == 5U && kgsl_non == 2U);

    /* Explicit critical denials */
    CHECK(!QcSmmuIsSidAllowedHlos(QCSMMU_TARGET_KGSL_SMMU, 0x0002U, 0x0000U));
    CHECK(!QcSmmuIsSidAllowedHlos(QCSMMU_TARGET_KGSL_SMMU, 0x0003U, 0x0000U));
    CHECK(!QcSmmuIsSidAllowedHlos(QCSMMU_TARGET_APPS_SMMU, 0x0801U, 0x0000U));
    CHECK(!QcSmmuIsSidAllowedHlos(QCSMMU_TARGET_APPS_SMMU, 0x0804U, 0x0002U));
    CHECK(!QcSmmuIsSidAllowedHlos(QCSMMU_TARGET_APPS_SMMU, 0x1942U, 0x0000U));
    CHECK(!QcSmmuIsSidAllowedHlos(QCSMMU_TARGET_APPS_SMMU, 0x1969U, 0x0000U));
    CHECK(!QcSmmuIsSidAllowedHlos(QCSMMU_TARGET_APPS_SMMU, 0x0060U, 0x0000U)); /* UFS passthrough */
    CHECK(!QcSmmuIsSidAllowedHlos(QCSMMU_TARGET_APPS_SMMU, 0x1400U, 0x007FU)); /* PCIe0 passthrough */
    CHECK(!QcSmmuIsSidAllowedHlos(QCSMMU_TARGET_APPS_SMMU, 0x00B6U, 0x0000U)); /* QUP1 bypass only */
    CHECK(!QcSmmuIsSidAllowedHlos(QCSMMU_TARGET_APPS_SMMU, 0x00A3U, 0x0000U)); /* QUP1 bypass only */

    /* Pairwise ZERO SMR overlap across all 78 APPS + 5 KGSL active HLOS rows */
    for (uint32_t i = 0; i < SM8750_HYP_TABLE_ROW_COUNT; i++) {
        const SM8750_HYP_SMMU_ROW *a = &g_Sm8750HypSmmuTable[i];
        if (a->Policy != QCSMMU_POLICY_APPS_STAGE1_HLOS &&
            a->Policy != QCSMMU_POLICY_APPS_MDP_HANDOFF &&
            a->Policy != QCSMMU_POLICY_KGSL_STAGE1_HLOS) continue;
        for (uint32_t j = i + 1; j < SM8750_HYP_TABLE_ROW_COUNT; j++) {
            const SM8750_HYP_SMMU_ROW *b = &g_Sm8750HypSmmuTable[j];
            if (b->Target != a->Target) continue;
            if (b->Policy != QCSMMU_POLICY_APPS_STAGE1_HLOS &&
                b->Policy != QCSMMU_POLICY_APPS_MDP_HANDOFF &&
                b->Policy != QCSMMU_POLICY_KGSL_STAGE1_HLOS) continue;
            uint16_t comb = (uint16_t)(~(a->SmrMask | b->SmrMask) & 0x7FFFU);
            CHECK((a->SidBase & comb) != (b->SidBase & comb));
        }
    }

    uint32_t hw_sids_checked = 0;
    for (uint32_t i = 0; i < SM8750_ARID_PROFILE_COUNT; i++) {
        const SM8750_ARID_PROFILE *p = &g_Sm8750AridProfiles[i];
        if (p->BindKind == QCSMMU_BIND_SW_NOOP_NON_HLOS) {
            CHECK(p->NumSids == 0U);
            continue;
        }
        QCSMMU_SMMU_TARGET tgt = (p->BindKind == QCSMMU_BIND_KGSL_HLOS)
                               ? QCSMMU_TARGET_KGSL_SMMU : QCSMMU_TARGET_APPS_SMMU;
        CHECK(p->Acvm == SMMU_E_ACVM_HLOS);
        for (uint32_t k = 0; k < p->NumSids; k++) {
            CHECK(QcSmmuIsSidAllowedHlos(tgt, p->Sids[k].Sid, p->Sids[k].Mask) == 1);
            hw_sids_checked++;
        }
    }
    CHECK(hw_sids_checked == 83U);

    for (uint32_t i = 0; i < 112U; i++) {
        for (uint32_t j = i + 1; j < 112U; j++) {
            CHECK(g_Sm8750AppsCbGsiv[i] != g_Sm8750AppsCbGsiv[j]);
        }
    }

    printf("[PASS] Suite 2: Immutable 177-row hyp.img VMID 0x03 Firewall (83/83 active SIDs, 0 SMR overlaps, 112 GSIVs)\n");
}

/* ==================== Suite 3: ARMv8L L3 & 2 MiB L2 Block Encoding ==================== */

static void test_suite_3_pt_encoding(void) {
    struct { uint32_t bit; uint32_t idx; } cases[] = {
        { VCM_RES_ATTR_CACHE_NC_NC,        2U },
        { VCM_RES_ATTR_CACHE_WB_RWA,       3U },
        { VCM_RES_ATTR_CACHE_OWB_NRWA_IWB, 4U },
        { VCM_RES_ATTR_CACHE_OWB_RWA_INC,  5U },
        { VCM_RES_ATTR_CACHE_OWB_RWA_IWB,  6U },
        { VCM_RES_ATTR_CACHE_OWB_RA_IWB,   7U },
        { VCM_RES_ATTR_CACHE_OWB_RA_INC,   0U },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint32_t vcm_attr = cases[i].bit | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_USER | VCM_RES_ATTR_PERM_WRITE;
        uint32_t pt_attr  = QcSmmuTranslateVcmAttrToPtAttr(vcm_attr);
        uint64_t pte = 0, blk = 0;
        CHECK(QcSmmuEncodeL3Pte(0x0000000812345000ULL, pt_attr, &pte) == STATUS_SUCCESS);
        CHECK((pte & 3ULL) == 3ULL);
        CHECK(((pte >> 2) & 7ULL) == cases[i].idx);
        CHECK(((pte >> 5) & 1ULL) == 1ULL);
        CHECK(((pte >> 6) & 3ULL) == 1ULL);
        CHECK(((pte >> 8) & 3ULL) == 2ULL);
        CHECK(((pte >> 10) & 1ULL) == 1ULL);
        CHECK(((pte >> 11) & 1ULL) == 1ULL);
        CHECK((pte & 0x0000FFFFFFFFF000ULL) == 0x0000000812345000ULL);
        CHECK(((pte >> 53) & 1ULL) == 1ULL && ((pte >> 54) & 1ULL) == 1ULL);

        /* Verify 2 MiB L2 Block preserves ALL lower/upper attributes, bits[1:0]=0b01, RES0[20:12]=0! */
        CHECK(QcSmmuEncodeL2BlockPte(0x0000000812400000ULL, pt_attr, &blk) == STATUS_SUCCESS);
        CHECK((blk & 3ULL) == 1ULL);
        CHECK(((blk >> 2) & 7ULL) == cases[i].idx);
        CHECK(((blk >> 5) & 1ULL) == 1ULL);
        CHECK(((blk >> 6) & 3ULL) == 1ULL);
        CHECK(((blk >> 8) & 3ULL) == 2ULL);
        CHECK(((blk >> 10) & 1ULL) == 1ULL);
        CHECK(((blk >> 11) & 1ULL) == 1ULL);
        CHECK((blk & 0x00000000001FF000ULL) == 0ULL);
        CHECK((blk & 0x0000FFFFFFE00000ULL) == 0x0000000812400000ULL);
        CHECK(((blk >> 53) & 1ULL) == 1ULL && ((blk >> 54) & 1ULL) == 1ULL);
    }

    /* Unaligned PA must be rejected by QcSmmuEncodeL2BlockPte */
    uint64_t bad_blk = 0;
    uint32_t wb_pt = QcSmmuTranslateVcmAttrToPtAttr(VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_WRITE);
    CHECK(QcSmmuEncodeL2BlockPte(0x0000000812401000ULL, wb_pt, &bad_blk) == STATUS_INVALID_PARAMETER);

    uint32_t bad_pt = QcSmmuTranslateVcmAttrToPtAttr(VCM_RES_ATTR_CACHE_UNSUPPORTED | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_WRITE);
    CHECK(QcSmmuEncodeL3Pte(0x1000ULL, bad_pt, &bad_blk) == STATUS_NOT_SUPPORTED);

    CHECK(QcSmmuComputeInputSize(0x0ULL, 0x100000000ULL, SMMU_PT_LOW_RANGE) == 32U);
    CHECK(QcSmmuComputeInputSize(0x0ULL, 0x1000000000000ULL, SMMU_PT_LOW_RANGE) == 48U);
    CHECK(QcSmmuComputeInputSize(0x0001000000000000ULL, 0x0001000000000000ULL, SMMU_PT_HIGH_RANGE) == 48U);
    CHECK(QcSmmuComputeInputSize(0x0001FF8000000000ULL, 0x0000008000000000ULL, SMMU_PT_HIGH_RANGE) == 39U);

    printf("[PASS] Suite 3: ARMv8L L3 & 2 MiB L2 Block PTE encoding (all 7 MAIR indices, attr preservation, TxSZ)\n");
}

/* ==================== Suite 4: Upgrade 3 — Full Live XBL SMR/CB Auto-Discovery ==================== */

static void test_suite_4_xbl_autodiscovery(void) {
    mock_hw_reset();

    /* Inject extra live XBL/UEFI SMRs on BOTH APPS_SMMU and KGSL_SMMU:
     *   - APPS SMR[6]:  UEFI HALIOMMU PCIe0 bypass -> CB 6 (SCTLR.M=0) -> MUST pin CB 6!
     *   - APPS SMR[15]: UEFI pre-assigned HLOS Video SID 0x1940 -> CB 12 -> MUST pin & reuse CB 12!
     *   - APPS SMR[130]: Firmware-locked top SMR (>=127) Video SID 0x1947 -> CB 14 -> MUST pin & block SMCF!
     *   - KGSL SMR[10]: XBL-pinned KGSL SMR -> CB 10 -> MUST pin SMR 10 & CB 10! */
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 6U * 4U,   0x807F1400U);
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 6U * 4U,   0x00000006U);
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 15U * 4U,  0x80001940U);
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 15U * 4U,  0x0000000CU);
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 130U * 4U, 0x80001947U);
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 130U * 4U, 0x0000000EU);

    mock_write_raw32(g_MockKgsl.Regs, 0x0800U + 10U * 4U,  0x80000009U);
    mock_write_raw32(g_MockKgsl.Regs, 0x0C00U + 10U * 4U,  0x0000000AU);

    QCSMMU_DEVICE_CTX ctx;
    init_default_ctx(&ctx);

    CHECK(QcSmmuHwInit(&ctx) == STATUS_SUCCESS);
    QcSmmuPopulateXblEntries(&ctx);
    CHECK(QcSmmuInitDomains(&ctx) == STATUS_SUCCESS);
    QcSmmuPoFxFinishBootInit(&ctx);
    g_QcSmmuCtx = &ctx;

    /* Verify ALL 9 live APPS XBL SMRs (0..5, 6, 15, 130) & 1 KGSL XBL SMR (10) were discovered & pinned! */
    CHECK(ctx.AppsHw.XblGroupCount == 9U);
    CHECK(ctx.KgslHw.XblGroupCount == 1U);
    CHECK(ctx.AppsHw.MdpCb == 2);
    CHECK(ctx.AppsHw.SmrPreserved[6] == 1 && ctx.AppsHw.SmrPreserved[15] == 1 && ctx.AppsHw.SmrPreserved[130] == 1);
    CHECK((ctx.AppsHw.AllowedCbMask[0] & (1ULL << 6))  == 0ULL);
    CHECK((ctx.AppsHw.AllowedCbMask[0] & (1ULL << 12)) == 0ULL);
    CHECK((ctx.AppsHw.AllowedCbMask[0] & (1ULL << 14)) == 0ULL);
    CHECK(ctx.KgslHw.SmrPreserved[10] == 1);
    CHECK((ctx.KgslHw.AllowedCbMask & (1U << 10)) == 0U);

    const QCSMMU_XBL_SID_GROUP *g_mdp = QcSmmuFindXblGroup(&ctx, QCSMMU_TARGET_APPS_SMMU, 0x0800U, 0x0002U);
    CHECK(g_mdp != NULL && g_mdp->SmrIdx == 2U && g_mdp->CbIdx == 2 && g_mdp->Pinned == 1);

    SMMU_DRIVER_INTERFACE_2 api;
    QcSmmuInitInterfaceTable(&api, &ctx, dummy_ref, dummy_deref, SMMU_INTERFACE_V2_SIZE, SMMU_INTERFACE_V2_VERSION);

    /* NPU MUST skip pinned CB 6 (and SMR 6) -> lands on CB 7! */
    SMMU_ARID_INFO_PACK npu_pack;
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_NPU, NULL, &npu_pack) == STATUS_SUCCESS);
    UINT64 nv = api.VcmCreate(0x10000000ULL, 0x10000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 na = api.VcmAssoc(nv, npu_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(na) == STATUS_SUCCESS);
    QCSMMU_DOMAIN *npu_dom = (QCSMMU_DOMAIN *)(uintptr_t)npu_pack.SmmuARIDInfo[0].SmmuARIDHandle;
    CHECK(npu_dom->CbIndex == 7);
    for (uint32_t k = 0; k < npu_dom->SmrCount; k++) {
        CHECK(npu_dom->SmrSlots[k] != 6 && npu_dom->SmrSlots[k] != 15);
    }

    /* Video 0x1940 (SMR 15 -> CB 12) MUST reuse XBL CB 12 with ZERO GR0 SMR/S2CR writes! */
    SMMU_ARID_INFO_PACK vid_pack;
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_VIDEO, NULL, &vid_pack) == STATUS_SUCCESS);
    uint32_t smr_w_before = g_MockApps.Gr0SmrWriteCount;
    UINT64 vv0 = api.VcmCreate(0x10000000ULL, 0x10000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 va0 = api.VcmAssoc(vv0, vid_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(va0) == STATUS_SUCCESS);
    QCSMMU_DOMAIN *v0_dom = (QCSMMU_DOMAIN *)(uintptr_t)vid_pack.SmmuARIDInfo[0].SmmuARIDHandle;
    CHECK(v0_dom->CbIndex == 12 && v0_dom->ReusedXblCb == 1);
    CHECK(g_MockApps.Gr0SmrWriteCount == smr_w_before); /* ZERO GR0 SMR writes! */

    /* Video 0x1947 (SMR 130 >= UsableSmrs -> CB 14) MUST be rejected to prevent SMCF! */
    UINT64 vv1 = api.VcmCreate(0x10000000ULL, 0x10000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 va1 = api.VcmAssoc(vv1, vid_pack.SmmuARIDInfo[2].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(va1) == STATUS_INSUFFICIENT_RESOURCES);

    /* Display MdpCb handoff via PopulateXBLEntries */
    SMMU_ARID_INFO_PACK mdp_pack;
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_MDP, NULL, &mdp_pack) == STATUS_SUCCESS);
    smr_w_before = g_MockApps.Gr0SmrWriteCount;
    UINT64 mv = api.VcmCreate(0x00100000ULL, 0x3FF00000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 ma = api.VcmAssoc(mv, mdp_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(ma) == STATUS_SUCCESS);
    QCSMMU_DOMAIN *mdp_dom = (QCSMMU_DOMAIN *)(uintptr_t)mdp_pack.SmmuARIDInfo[0].SmmuARIDHandle;
    CHECK(mdp_dom->CbIndex == 2 && mdp_dom->ReusedXblCb == 1);
    CHECK(g_MockApps.Gr0SmrWriteCount == smr_w_before);

    /* Teardown */
    CHECK(api.VcmDeactivate(ma) == STATUS_SUCCESS && api.VcmDeassoc(ma) == STATUS_SUCCESS && api.VcmFree(mv) == STATUS_SUCCESS);
    CHECK(api.VcmDeassoc(va1) == STATUS_SUCCESS && api.VcmFree(vv1) == STATUS_SUCCESS);
    CHECK(api.VcmDeactivate(va0) == STATUS_SUCCESS && api.VcmDeassoc(va0) == STATUS_SUCCESS && api.VcmFree(vv0) == STATUS_SUCCESS);
    CHECK(api.VcmDeactivate(na) == STATUS_SUCCESS && api.VcmDeassoc(na) == STATUS_SUCCESS && api.VcmFree(nv) == STATUS_SUCCESS);
    /* Verify SMR[15] remained untouched in hardware after XBL-reused Video detach! */
    CHECK(mock_mmio_read32(QCSMMU_TARGET_APPS_SMMU, 0x0800U + 15U * 4U) == 0x80001940U);

    QcSmmuCleanupDomains(&ctx);
    QcSmmuPoFxTeardown(&ctx);
    QcSmmuHwDeinit(&ctx);
    g_QcSmmuCtx = NULL;
    CHECK(g_AllocBalance == 0 && g_PhysBalance == 0);

    printf("[PASS] Suite 4: Upgrade 3 Full Live PopulateXBLEntries (9 APPS + 1 KGSL XBL groups pinned, MdpCb & XBL CB reuse, 0 SMCF)\n");
}

/* ==================== Suite 5: Upgrade 4 — OFFI/CTXI/S2CB Overlay Under 177-Row Firewall ==================== */

static void test_suite_5_registry_overlay_firewall(void) {
    mock_hw_reset();
    QCSMMU_DEVICE_CTX ctx;
    init_default_ctx(&ctx);
    ctx.EnableMask |= QCSMMU_EN_CRYPTO | QCSMMU_EN_CAMERA;

    /* 1. Valid APPS & KGSL 7-byte OFFI maps */
    const UINT8 offi_apps[7] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0xFF, 0x80 };
    const UINT8 offi_kgsl[7] = { 0x00, 0x01, 0x02, 0x03, 0xFF, 0x06, 0x20 };
    CHECK(QcSmmuRegParseOffi(&ctx, QCSMMU_TARGET_APPS_SMMU, offi_apps, sizeof(offi_apps)) == 1);
    CHECK(QcSmmuRegParseOffi(&ctx, QCSMMU_TARGET_KGSL_SMMU, offi_kgsl, sizeof(offi_kgsl)) == 1);
    CHECK(ctx.RegOverlay.Offi[0].Valid == 1 && ctx.RegOverlay.Offi[0].Cb0Page == 0x80U);
    CHECK(ctx.RegOverlay.Offi[1].Valid == 1 && ctx.RegOverlay.Offi[1].Cb0Page == 0x20U);

    /* Reject malformed/OOB OFFI */
    const UINT8 offi_bad1[6] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0xFF };
    const UINT8 offi_bad2[7] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0xFF, 0xFF };
    const UINT8 offi_bad3[7] = { 0x01, 0x01, 0x02, 0x03, 0x04, 0xFF, 0x80 };
    CHECK(QcSmmuRegParseOffi(&ctx, QCSMMU_TARGET_APPS_SMMU, offi_bad1, sizeof(offi_bad1)) == 0);
    CHECK(QcSmmuRegParseOffi(&ctx, QCSMMU_TARGET_APPS_SMMU, offi_bad2, sizeof(offi_bad2)) == 0);
    CHECK(QcSmmuRegParseOffi(&ctx, QCSMMU_TARGET_APPS_SMMU, offi_bad3, sizeof(offi_bad3)) == 0);

    /* 2. CTXI parsing: valid HLOS CBs vs forbidden CB 0..5 / CB 90 / KGSL CB 2 */
    const UINT8 ctxi_mix[] = {
        0x0C, 0x26, 0x04, /* VALID: Crypto CB 38 HLOS */
        0x00, 0x02, 0x04, /* VALID: MDP CB 2 HLOS */
        0x04, 0x03, 0x04, /* REJECT: Video trying to steal APPS CB 3 (< 6)! */
        0x04, 0x5A, 0x04, /* REJECT: Video trying to steal APPS CB 90 (> 82)! */
        0xFF, 0x10, 0x04, /* REJECT: Invalid ClientId 0xFF */
        0x0C, 0x27, 0x05, /* REJECT: Invalid ACVM 0x05 */
    };
    CHECK(QcSmmuRegParseCtxi(&ctx, QCSMMU_TARGET_APPS_SMMU, ctxi_mix, sizeof(ctxi_mix)) == 2U);

    const UINT8 ctxi_kgsl[] = {
        0x03, 0x00, 0x04, /* VALID: GPU CB0 */
        0x03, 0x01, 0x04, /* VALID: GPU LPAC CB1 */
        0x03, 0x02, 0x04, /* REJECT: GPU trying to claim TZ CPZ CB2! */
        0x04, 0x03, 0x04, /* REJECT: Non-GPU client on KGSL! */
    };
    CHECK(QcSmmuRegParseCtxi(&ctx, QCSMMU_TARGET_KGSL_SMMU, ctxi_kgsl, sizeof(ctxi_kgsl)) == 2U);

    /* 3. MALICIOUS / NON-HLOS S2CB ATTACKS — EVERY SINGLE ONE MUST BE REJECTED BY 177-ROW FIREWALL! */
    const UINT8 s2_kgsl_sid2[5]   = { 0xFF, 0x00, 0x02, 0x00, 0x00 }; /* KGSL SID 2 VMID 0x0A CP_P */
    const UINT8 s2_kgsl_sid3[5]   = { 0xFF, 0x00, 0x03, 0x00, 0x00 }; /* KGSL SID 3 VMID 0x26 */
    const UINT8 s2_kgsl_sid0[5]   = { 0xFF, 0x00, 0x00, 0x00, 0x00 }; /* Valid SID 0, test CB mismatch */
    const UINT8 s2_kgsl_sid1[5]   = { 0xFF, 0x00, 0x01, 0x00, 0x00 }; /* Valid SID 1, test CB mismatch */
    const UINT8 s2_kgsl_sid4[5]   = { 0xFF, 0x00, 0x04, 0x00, 0x00 }; /* Valid SID 4, test CB1 steal */
    const UINT8 s2_disp_0801[5]   = { 0xFF, 0x08, 0x01, 0x00, 0x00 }; /* Display VMID 0x1D/0x0A */
    const UINT8 s2_vid_1942[5]    = { 0xFF, 0x19, 0x42, 0x00, 0x00 }; /* Video VMID 0x0C */
    const UINT8 s2_ufs_0060[5]    = { 0xFF, 0x00, 0x60, 0x00, 0x00 }; /* UFS passthrough */
    const UINT8 s2_pcie_1400[5]   = { 0xFF, 0x14, 0x00, 0x00, 0x7F }; /* PCIe0 passthrough */
    const UINT8 s2_qup1_00b6[5]   = { 0xFF, 0x00, 0xB6, 0x00, 0x00 }; /* QUP1 bypass only */
    const UINT8 s2_unknown[5]     = { 0xFF, 0x12, 0x34, 0x00, 0x00 }; /* Unknown SID */
    const UINT8 s2_bad_mask[5]    = { 0xFF, 0x19, 0x40, 0x00, 0x01 }; /* Wrong mask on Video 0x1940 */
    const UINT8 s2_bad_marker[5]  = { 0xFE, 0x19, 0x40, 0x00, 0x00 }; /* Bad marker */
    const UINT8 s2_valid_1940[5]  = { 0xFF, 0x19, 0x40, 0x00, 0x00 }; /* Valid SID, test non-HLOS ACVM */

    uint32_t rej_before = ctx.RegOverlay.RejectedCount;
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_KGSL_SMMU, 0x03, 0x04, 0x05, s2_kgsl_sid2, 5) == 0);
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_KGSL_SMMU, 0x03, 0x04, 0x06, s2_kgsl_sid3, 5) == 0);
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_KGSL_SMMU, 0x03, 0x04, 0x03, s2_kgsl_sid0, 5) == 0); /* SID0 must be CB0 */
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_KGSL_SMMU, 0x03, 0x04, 0x04, s2_kgsl_sid1, 5) == 0); /* SID1 must be CB1 */
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_KGSL_SMMU, 0x03, 0x04, 0x01, s2_kgsl_sid4, 5) == 0); /* SID4 cannot steal CB1 */
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_APPS_SMMU, 0x00, 0x04, 0x09, s2_disp_0801, 5) == 0);
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_APPS_SMMU, 0x04, 0x04, 0x0A, s2_vid_1942,  5) == 0);
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_APPS_SMMU, 0x13, 0x04, 0x0B, s2_ufs_0060,  5) == 0);
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_APPS_SMMU, 0x0E, 0x04, 0x0C, s2_pcie_1400, 5) == 0);
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_APPS_SMMU, 0x10, 0x04, 0x0D, s2_qup1_00b6, 5) == 0);
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_APPS_SMMU, 0x0C, 0x04, 0x0E, s2_unknown,   5) == 0);
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_APPS_SMMU, 0x04, 0x04, 0x0F, s2_bad_mask,  5) == 0);
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_APPS_SMMU, 0x04, 0x04, 0x10, s2_bad_marker,5) == 0);
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_APPS_SMMU, 0x04, 0x10, 0x11, s2_valid_1940,5) == 0); /* Non-HLOS ACVM */
    CHECK(ctx.RegOverlay.RejectedCount == rej_before + 14U);
    CHECK(ctx.RegOverlay.OverlayProfileCount == 0U);
    CHECK(ctx.NonHlosRejectedHwCount >= 13);

    /* 4. Valid Firewall-Approved S2CB Overlay: combined Crypto (0x0480 + 0x0481) -> ACCEPTED & bound to HW! */
    const UINT8 s2_crypto_both[10] = {
        0xFF, 0x04, 0x80, 0x00, 0x00,
        0xFF, 0x04, 0x81, 0x00, 0x00
    };
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_APPS_SMMU, 0x0C, 0x04, 0x26, s2_crypto_both, sizeof(s2_crypto_both)) == 1);
    CHECK(ctx.RegOverlay.OverlayProfileCount == 1U);
    CHECK(ctx.RegOverlay.OverlayProfiles[0].NumSids == 2U);
    CHECK(ctx.RegOverlay.OverlayProfiles[0].MaxIovaBits == 36U);

    /* Duplicate built-in profile (Video 0x1940) accepted without inflating OverlayProfileCount */
    CHECK(QcSmmuRegApplyS2cb(&ctx, QCSMMU_TARGET_APPS_SMMU, 0x04, 0x04, 0x0A, s2_valid_1940, 5) == 1);
    CHECK(ctx.RegOverlay.OverlayProfileCount == 1U);

    CHECK(QcSmmuHwInit(&ctx) == STATUS_SUCCESS);
    QcSmmuPopulateXblEntries(&ctx);
    CHECK(QcSmmuInitDomains(&ctx) == STATUS_SUCCESS);
    CHECK(ctx.DomainCount == SM8750_ARID_PROFILE_COUNT + 1U);
    CHECK(ctx.AppsHw.CbSpaceOff == 0x80000U && ctx.KgslHw.CbSpaceOff == 0x20000U);
    g_QcSmmuCtx = &ctx;

    SMMU_DRIVER_INTERFACE_2 api;
    QcSmmuInitInterfaceTable(&api, &ctx, dummy_ref, dummy_deref, SMMU_INTERFACE_V2_SIZE, SMMU_INTERFACE_V2_VERSION);
    SMMU_ARID_INFO_PACK cr_pack;
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_ANOC2_NAV_CE, NULL, &cr_pack) == STATUS_SUCCESS);
    CHECK(cr_pack.Count == 4U); /* 3 built-in + 1 firewall-approved overlay! */

    UINT64 cv = api.VcmCreate(0x10000000ULL, 0x10000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 ca = api.VcmAssoc(cv, cr_pack.SmmuARIDInfo[3].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(ca) == STATUS_SUCCESS);
    QCSMMU_DOMAIN *ov_dom = (QCSMMU_DOMAIN *)(uintptr_t)cr_pack.SmmuARIDInfo[3].SmmuARIDHandle;
    CHECK(ov_dom->CbIndex >= 6 && ov_dom->CbIndex <= 82 && ov_dom->SmrCount == 2U);

    CHECK(api.VcmDeactivate(ca) == STATUS_SUCCESS && api.VcmDeassoc(ca) == STATUS_SUCCESS && api.VcmFree(cv) == STATUS_SUCCESS);
    QcSmmuCleanupDomains(&ctx);
    QcSmmuPoFxTeardown(&ctx);
    QcSmmuHwDeinit(&ctx);
    g_QcSmmuCtx = NULL;
    CHECK(g_AllocBalance == 0 && g_PhysBalance == 0);

    printf("[PASS] Suite 5: Upgrade 4 OFFI/CTXI/S2CB Registry Overlay (14/14 malicious/non-HLOS/passthrough rejected, valid overlay bound)\n");
}

/* ==================== Suite 6: Upgrade 2 — 2-Component PoFx Runtime PM + Safety Locks ==================== */

static void test_suite_6_pofx_runtime_pm(void) {
    mock_hw_reset();
    QCSMMU_DEVICE_CTX ctx;
    init_default_ctx(&ctx);

    CHECK(QcSmmuHwInit(&ctx) == STATUS_SUCCESS);
    QcSmmuPopulateXblEntries(&ctx);
    CHECK(QcSmmuInitDomains(&ctx) == STATUS_SUCCESS);
    QcSmmuPoFxFinishBootInit(&ctx);
    g_QcSmmuCtx = &ctx;

    /*
     * After register+Start+FinishBootInit (strict ntoskrnl 0xA0/0x608 contract!):
     *   - APPS_SMMU (Comp 0): F0 Active, Ref=1, KernelRef=1 (pre-activated 1->2, Start dropped 2->1)
     *   - KGSL_SMMU (Comp 1): F1 Idle,   Ref=0, KernelRef=0 (Start dropped 1->0; FinishBootInit MUST NOT idle again!)
     */
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_APPS].CurrentFState == 0U);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_APPS].RefCount == 1U);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_APPS].KernelPoFxRefs == 1U);
    CHECK(g_MockPoFx.KernelRefCount[QCSMMU_POFX_COMP_APPS] == 1U);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].CurrentFState == 1U);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].RefCount == 0U);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].KernelPoFxRefs == 0U);
    CHECK(g_MockPoFx.KernelRefCount[QCSMMU_POFX_COMP_KGSL] == 0U);
    CHECK(g_MockPoFx.IdleCalls[QCSMMU_POFX_COMP_KGSL] == 0U);
    CHECK(g_MockPoFx.CompleteIdleCondCalls[QCSMMU_POFX_COMP_KGSL] == 1U);
    CHECK(g_MockPoFx.CompleteIdleStateCalls[QCSMMU_POFX_COMP_KGSL] == 1U);

    /* Explicit 0xA0/0x608 regression test: stray releases on idle KGSL MUST NEVER call PoFxIdleComponent! */
    QcSmmuPoFxRelease(&ctx, QCSMMU_POFX_COMP_KGSL);
    QcSmmuPoFxRelease(&ctx, QCSMMU_POFX_COMP_KGSL);
    CHECK(g_MockPoFx.IdleCalls[QCSMMU_POFX_COMP_KGSL] == 0U);
    CHECK(g_MockPoFx.KernelRefCount[QCSMMU_POFX_COMP_KGSL] == 0U);

    SMMU_DRIVER_INTERFACE_2 api;
    QcSmmuInitInterfaceTable(&api, &ctx, dummy_ref, dummy_deref, SMMU_INTERFACE_V2_SIZE, SMMU_INTERFACE_V2_VERSION);

    /* Attach KGSL GPU domain -> Comp 1 MUST transition F1 -> F0! */
    SMMU_ARID_INFO_PACK gpu_pack;
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_GPU, NULL, &gpu_pack) == STATUS_SUCCESS);
    UINT64 gv = api.VcmCreate(0x0ULL, 0x10000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 ga = api.VcmAssoc(gv, gpu_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(ga) == STATUS_SUCCESS);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].CurrentFState == 0U);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].RefCount == 1U);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].KernelPoFxRefs == 1U);
    CHECK(g_MockPoFx.KernelRefCount[QCSMMU_POFX_COMP_KGSL] == 1U);
    CHECK(g_MockPoFx.ActivateCalls[QCSMMU_POFX_COMP_KGSL] == 1U);

    /* TLBI flush on active KGSL skips redundant PoFxActivate/PoFxIdle (fast-path)! */
    LONG fp_before = ctx.TlbFlushFastPathCount;
    CHECK(api.VcmFlushTLB(gv) == STATUS_SUCCESS);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].RefCount == 1U && ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].CurrentFState == 0U);
    CHECK(g_MockPoFx.KernelRefCount[QCSMMU_POFX_COMP_KGSL] == 1U);
    CHECK(g_MockPoFx.ActivateCalls[QCSMMU_POFX_COMP_KGSL] == 1U);
    CHECK(g_MockPoFx.IdleCalls[QCSMMU_POFX_COMP_KGSL] == 0U);
    CHECK(ctx.TlbFlushFastPathCount == fp_before + 1);

    /* Detach KGSL -> Comp 1 MUST transition F0 -> F1 cleanly (0 underflow)! */
    CHECK(api.VcmDeactivate(ga) == STATUS_SUCCESS);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].RefCount == 0U);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].KernelPoFxRefs == 0U);
    CHECK(g_MockPoFx.KernelRefCount[QCSMMU_POFX_COMP_KGSL] == 0U);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].CurrentFState == 1U);
    CHECK(g_MockPoFx.IdleCalls[QCSMMU_POFX_COMP_KGSL] == 1U); /* ONLY 1 from VcmDeactivate (0 from TLBI!) */
    CHECK(api.VcmDeassoc(ga) == STATUS_SUCCESS && api.VcmFree(gv) == STATUS_SUCCESS);

    /* APPS Safety Lock verification (pcie_qtb opt-out-halting + Display MdpCb + active APPS VCM) */
    SMMU_ARID_INFO_PACK mdp_pack, npu_pack;
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_MDP, NULL, &mdp_pack) == STATUS_SUCCESS);
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_NPU, NULL, &npu_pack) == STATUS_SUCCESS);

    UINT64 mv = api.VcmCreate(0x00100000ULL, 0x3FF00000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 ma = api.VcmAssoc(mv, mdp_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(ma) == STATUS_SUCCESS);
    CHECK(ctx.PoFx.MdpCbSafetyHold == 1);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_APPS].RefCount == 3U); /* SystemHold + MdpHold + MdpDomainRef */

    UINT64 nv = api.VcmCreate(0x10000000ULL, 0x10000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 na = api.VcmAssoc(nv, npu_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(na) == STATUS_SUCCESS);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_APPS].RefCount == 4U);

    /* Releasing SystemHold while Display MdpCb & NPU are active MUST keep APPS in F0! */
    QcSmmuPoFxSetAppsSystemSafetyHold(&ctx, 0);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_APPS].RefCount == 3U);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_APPS].CurrentFState == 0U);

    /* Detach NPU -> MdpCb STILL holds APPS in F0! */
    CHECK(api.VcmDeactivate(na) == STATUS_SUCCESS && api.VcmDeassoc(na) == STATUS_SUCCESS && api.VcmFree(nv) == STATUS_SUCCESS);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_APPS].RefCount == 2U);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_APPS].CurrentFState == 0U);

    /* Stray over-release MUST be blocked by safety floor! */
    QcSmmuPoFxRelease(&ctx, QCSMMU_POFX_COMP_APPS);
    QcSmmuPoFxRelease(&ctx, QCSMMU_POFX_COMP_APPS);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_APPS].RefCount >= 1U);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_APPS].CurrentFState == 0U);

    /* Detach Display MdpCb -> now ALL APPS holds are 0 -> Comp 0 transitions F0 -> F1 & PoFx drops device power! */
    CHECK(api.VcmDeactivate(ma) == STATUS_SUCCESS && api.VcmDeassoc(ma) == STATUS_SUCCESS && api.VcmFree(mv) == STATUS_SUCCESS);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_APPS].RefCount == 0U);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_APPS].CurrentFState == 1U);
    CHECK(g_MockPoFx.CompleteDevPwrNotReqCalls == 1U);

    /* Re-acquire SystemHold (EvtD0Entry resume) -> PoFx calls DevicePowerRequired -> ReportDevicePoweredOn -> F0! */
    QcSmmuPoFxSetAppsSystemSafetyHold(&ctx, 1);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_APPS].RefCount == 1U);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_APPS].CurrentFState == 0U);
    CHECK(g_MockPoFx.ReportDevPwrOnCalls == 1U);

    QcSmmuCleanupDomains(&ctx);
    QcSmmuPoFxTeardown(&ctx);
    QcSmmuHwDeinit(&ctx);
    g_QcSmmuCtx = NULL;
    CHECK(g_AllocBalance == 0 && g_PhysBalance == 0);

    printf("[PASS] Suite 6: Upgrade 2 PoFx 2-Component Runtime PM (KGSL F1<->F0, APPS pcie_qtb/MdpCb safety locks, DevPwrReq/NotReq)\n");
}

/* ==================== Suite 7: Upgrade 5 — Zero-Flush Coherent PTW + 4KB/64KB/2MB Superpages + BBM ==================== */

static void test_suite_7_zero_flush_2mb_64kb_4kb(void) {
    mock_hw_reset();
    QCSMMU_DEVICE_CTX ctx;
    init_default_ctx(&ctx);
    ctx.EnableGuardPages = 0;

    CHECK(QcSmmuHwInit(&ctx) == STATUS_SUCCESS);
    QcSmmuPopulateXblEntries(&ctx);
    CHECK(QcSmmuInitDomains(&ctx) == STATUS_SUCCESS);
    QcSmmuPoFxFinishBootInit(&ctx);
    g_QcSmmuCtx = &ctx;

    SMMU_DRIVER_INTERFACE_2 api;
    QcSmmuInitInterfaceTable(&api, &ctx, dummy_ref, dummy_deref, SMMU_INTERFACE_V2_SIZE, SMMU_INTERFACE_V2_VERSION);

    SMMU_ARID_INFO_PACK gpu_pack;
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_GPU, NULL, &gpu_pack) == STATUS_SUCCESS);
    UINT64 vcm_h  = api.VcmCreate(0x0ULL, 0x0000001000000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 avcm_h = api.VcmAssoc(vcm_h, gpu_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(avcm_h) == STATUS_SUCCESS);
    QCSMMU_VCM *vcm = (QCSMMU_VCM *)(uintptr_t)vcm_h;
    QCSMMU_PAGETABLE *pt = vcm->PageTable;
    CHECK(pt != NULL && pt->IoCoherentPtw == 1);

    UINT32 rw_attr = VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_USER | VCM_RES_ATTR_PERM_WRITE;
    UINT32 pt_attr = QcSmmuTranslateVcmAttrToPtAttr(rw_attr);

    /* 1. MapContiguous 4 MiB (2MB-aligned VA & PA) -> MUST emit 2 x 2 MiB L2 Blocks, 0 L3 alloc, 0 cache flushes! */
    reset_mock_tlb_counters(&g_MockKgsl);
    g_MockCacheFlushes = 0U;
    CHECK(QcSmmuPtMapContiguous(pt, 0x00800000ULL, 0x0000000200000000ULL, 0x00400000ULL, pt_attr) == STATUS_SUCCESS);
    CHECK(ctx.Superpage2MbMapCount == 2);
    CHECK(g_MockKgsl.TlbSyncCount == 0U);
    CHECK(g_MockCacheFlushes == 0U && ctx.NonCoherentCacheFlushCount == 0);
    CHECK(ctx.CoherentPtwBarrierCount > 0);

    QCSMMU_PT_PAGE *child0 = (QCSMMU_PT_PAGE *)(uintptr_t)1;
    QCSMMU_PT_PAGE *child1 = (QCSMMU_PT_PAGE *)(uintptr_t)1;
    uint64_t d0 = read_raw_l2_desc(pt, 0x00800000ULL, &child0);
    uint64_t d1 = read_raw_l2_desc(pt, 0x00A00000ULL, &child1);
    CHECK((d0 & 3ULL) == 1ULL && child0 == NULL && (d0 & 0x0000FFFFFFE00000ULL) == 0x0000000200000000ULL);
    CHECK((d1 & 3ULL) == 1ULL && child1 == NULL && (d1 & 0x0000FFFFFFE00000ULL) == 0x0000000200200000ULL);

    /* Lookup across start/middle/end of 2 MiB L2 blocks */
    uint64_t pfn = 0ULL;
    CHECK(QcSmmuPtLookupPfn(pt, 0x00800000ULL, &pfn) == STATUS_SUCCESS && pfn == 0x200000ULL);
    CHECK(QcSmmuPtLookupPfn(pt, 0x00855000ULL, &pfn) == STATUS_SUCCESS && pfn == 0x200055ULL);
    CHECK(QcSmmuPtLookupPfn(pt, 0x00BFF000ULL, &pfn) == STATUS_SUCCESS && pfn == 0x2003FFULL);

    /* 2. MapPages 512 contiguous 2MB-aligned PFNs -> MUST emit 1 x 2 MiB L2 Block! */
    uint64_t *pfns_512 = (uint64_t *)calloc(512, sizeof(uint64_t));
    CHECK(pfns_512 != NULL);
    for (uint64_t i = 0; i < 512; i++) pfns_512[i] = 0x240000ULL + i;
    CHECK(QcSmmuPtMapPages(pt, 0x00C00000ULL, pfns_512, 512ULL, pt_attr) == STATUS_SUCCESS);
    free(pfns_512);
    CHECK(ctx.Superpage2MbMapCount == 3);
    QCSMMU_PT_PAGE *child2 = (QCSMMU_PT_PAGE *)(uintptr_t)1;
    uint64_t d2 = read_raw_l2_desc(pt, 0x00C00000ULL, &child2);
    CHECK((d2 & 3ULL) == 1ULL && child2 == NULL);

    /* 3. Partial 4KB unmap inside 2 MiB block [0x00800000..0x009FFFFF] -> ARMv8 BBM Split into 512 L3 entries! */
    reset_mock_tlb_counters(&g_MockKgsl);
    CHECK(QcSmmuPtUnmapRange(pt, 0x00810000ULL, 0x1000ULL) == STATUS_SUCCESS);
    CHECK(ctx.Superpage2MbSplitCount == 1);
    CHECK(g_MockKgsl.TlbIAsidCount >= 1U && g_MockKgsl.TlbIAllCount == 0U);
    CHECK(read_raw_l2_desc(pt, 0x00800000ULL, &child0) != 0ULL && child0 != NULL);
    CHECK(QcSmmuPtLookupPfn(pt, 0x00810000ULL, &pfn) != STATUS_SUCCESS);
    CHECK(QcSmmuPtLookupPfn(pt, 0x0080F000ULL, &pfn) == STATUS_SUCCESS && pfn == 0x20000FULL);
    CHECK(QcSmmuPtLookupPfn(pt, 0x00811000ULL, &pfn) == STATUS_SUCCESS && pfn == 0x200011ULL);
    /* Adjacent 2 MiB block [0x00A00000..0x00BFFFFF] remains intact as a 2 MiB L2 block! */
    CHECK((read_raw_l2_desc(pt, 0x00A00000ULL, &child1) & 3ULL) == 1ULL && child1 == NULL);

    /* 4. Whole 2 MiB L2 block unmap clears L2 directly with zero split! */
    reset_mock_tlb_counters(&g_MockKgsl);
    CHECK(QcSmmuPtUnmapRange(pt, 0x00A00000ULL, 0x00200000ULL) == STATUS_SUCCESS);
    CHECK(ctx.Superpage2MbSplitCount == 1); /* Did NOT split! */
    CHECK(read_raw_l2_desc(pt, 0x00A00000ULL, &child1) == 0ULL && child1 == NULL);
    CHECK(g_MockKgsl.TlbIAsidCount >= 1U && g_MockKgsl.TlbIAllCount == 0U);

    /* 5. 64 KiB Contiguous (bit 52) + partial unmap BBM + range TLBI (<=256 -> TLBIVAAL, >256 -> TLBIASID) */
    reset_mock_tlb_counters(&g_MockKgsl);
    uint64_t pfns_32[32];
    for (uint64_t i = 0; i < 32; i++) pfns_32[i] = 0x300000ULL + i;
    CHECK(QcSmmuPtMapPages(pt, 0x00100000ULL, pfns_32, 32ULL, pt_attr) == STATUS_SUCCESS);
    CHECK(g_MockKgsl.TlbSyncCount == 0U);
    for (uint64_t i = 0; i < 32; i++) {
        CHECK((read_raw_l3_pte(pt, 0x00100000ULL + (i << 12)) & QCSMMU_PTE_CONTIG_BIT) != 0ULL);
    }
    CHECK(QcSmmuPtUnmapRange(pt, 0x00105000ULL, 0x1000ULL) == STATUS_SUCCESS);
    CHECK(g_MockKgsl.TlbIVaCount == 16U && g_MockKgsl.TlbSyncCount == 1U && g_MockKgsl.TlbIAllCount == 0U);
    CHECK(read_raw_l3_pte(pt, 0x00105000ULL) == 0ULL);
    CHECK((read_raw_l3_pte(pt, 0x00104000ULL) & QCSMMU_PTE_CONTIG_BIT) == 0ULL);
    CHECK((read_raw_l3_pte(pt, 0x00110000ULL) & QCSMMU_PTE_CONTIG_BIT) != 0ULL);

    /* Range TLBI threshold: 64 pages -> TLBIVAAL; 65 pages -> TLBIASID, 0 TLBIALL */
    reset_mock_tlb_counters(&g_MockKgsl);
    CHECK(QcSmmuPtMapContiguous(pt, 0x01000000ULL, 0x400000000ULL, 64ULL << 12, pt_attr) == STATUS_SUCCESS);
    CHECK(g_MockKgsl.TlbSyncCount == 0U);
    CHECK(QcSmmuPtUnmapRange(pt, 0x01000000ULL, 64ULL << 12) == STATUS_SUCCESS);
    CHECK(g_MockKgsl.TlbIVaCount == 64U && g_MockKgsl.TlbSyncCount == 1U && g_MockKgsl.TlbIAsidCount == 0U && g_MockKgsl.TlbIAllCount == 0U);

    reset_mock_tlb_counters(&g_MockKgsl);
    CHECK(QcSmmuPtMapContiguous(pt, 0x02000000ULL, 0x410001000ULL, 65ULL << 12, pt_attr) == STATUS_SUCCESS);
    CHECK(g_MockKgsl.TlbSyncCount == 0U);
    CHECK(QcSmmuPtUnmapRange(pt, 0x02000000ULL, 65ULL << 12) == STATUS_SUCCESS);
    CHECK(g_MockKgsl.TlbIVaCount == 0U && g_MockKgsl.TlbIAsidCount >= 1U && g_MockKgsl.TlbSyncCount == 1U && g_MockKgsl.TlbIAllCount == 0U);

    /* Still ZERO dc cvac flushes across ALL EnableIOCoherentPTW=1 operations! */
    CHECK(g_MockCacheFlushes == 0U && ctx.NonCoherentCacheFlushCount == 0);

    /* 6. Contrast test: EnableIOCoherentPTW == 0 MUST invoke QcSmmuCleanCacheLine! */
    ctx.IoCoherentPtw = 0;
    QCSMMU_PAGETABLE *nc_pt = NULL;
    CHECK(QcSmmuPtAlloc(&ctx, 0x0ULL, 0x10000000ULL, SMMU_PT_LOW_RANGE, 0, &nc_pt) == STATUS_SUCCESS);
    CHECK(QcSmmuPtMapContiguous(nc_pt, 0x00200000ULL, 0x500000000ULL, 0x200000ULL, pt_attr) == STATUS_SUCCESS);
    CHECK(g_MockCacheFlushes > 0U && ctx.NonCoherentCacheFlushCount > 0);
    QcSmmuPtFree(nc_pt);

    CHECK(api.VcmDeactivate(avcm_h) == STATUS_SUCCESS);
    CHECK(api.VcmDeassoc(avcm_h) == STATUS_SUCCESS);
    CHECK(api.VcmFree(vcm_h) == STATUS_SUCCESS);
    QcSmmuCleanupDomains(&ctx);
    QcSmmuPoFxTeardown(&ctx);
    QcSmmuHwDeinit(&ctx);
    g_QcSmmuCtx = NULL;
    CHECK(g_AllocBalance == 0 && g_PhysBalance == 0);

    printf("[PASS] Suite 7: Upgrade 5 Zero-Flush EnableIOCoherentPTW=1 (0 dc cvac, dsb ishst) + 2MB/64KB/4KB + BBM split + Range TLBI\n");
}

/* ==================== Suite 8: Full End-to-End + KGSL CB0/CB1 Adjacency Lock + QUP1 CCA Bypass ==================== */

static void test_suite_8_full_e2e_kgsl_lock_qup1(void) {
    mock_hw_reset();
    /* Also inject a FAULT SMR at slot 12 for QUP1 0x00B6 to verify in-place reprogramming! */
    mock_write_raw32(g_MockApps.Regs, 0x0800U + 12U * 4U, 0x800000B6U);
    mock_write_raw32(g_MockApps.Regs, 0x0C00U + 12U * 4U, (2U << 16));

    QCSMMU_DEVICE_CTX ctx;
    init_default_ctx(&ctx);

    CHECK(QcSmmuHwInit(&ctx) == STATUS_SUCCESS);
    QcSmmuPopulateXblEntries(&ctx);
    CHECK(QcSmmuInitDomains(&ctx) == STATUS_SUCCESS);
    QcSmmuHwProvisionStaticBypass(&ctx);
    QcSmmuPoFxFinishBootInit(&ctx);
    g_QcSmmuCtx = &ctx;

    /* Verify QUP1 CCA bypass (SCTLR=0x0A9F00C0, 0x00B6 reprogrammed in-place at slot 12!) */
    CHECK(ctx.AppsHw.Qup1BypassCb >= 6 && ctx.AppsHw.Qup1BypassCb <= 82);
    CHECK(mock_mmio_read32(QCSMMU_TARGET_APPS_SMMU, 0x80000U + (uint32_t)ctx.AppsHw.Qup1BypassCb * 0x1000U) == 0x0A9F00C0U);
    CHECK(ctx.AppsHw.Qup1BypassSmrSlots[0] == 12);

    SMMU_DRIVER_INTERFACE_2 api;
    QcSmmuInitInterfaceTable(&api, &ctx, dummy_ref, dummy_deref, SMMU_INTERFACE_V2_SIZE, SMMU_INTERFACE_V2_VERSION);

    /* KGSL CB0/CB1 Adjacency Lock Stress Test: attach SID 4/5/7 BEFORE SID 0 & SID 1! */
    SMMU_ARID_INFO_PACK gpu_pack;
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_GPU, NULL, &gpu_pack) == STATUS_SUCCESS);
    CHECK(gpu_pack.Count == 6U);

    UINT64 gv[5], ga[5];
    /* Order: ECAT(1), ECP(2), ECP_FW(3), LPAC(4), GPU(0) */
    uint32_t order[5] = { 1U, 2U, 3U, 4U, 0U };
    for (int i = 0; i < 5; i++) {
        uint32_t idx = order[i];
        gv[i] = api.VcmCreate(0x0ULL, 0x0000001000000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
        ga[i] = api.VcmAssoc(gv[i], gpu_pack.SmmuARIDInfo[idx].SmmuARIDHandle, 0U);
        CHECK(api.VcmActivate(ga[i]) == STATUS_SUCCESS);
    }
    QCSMMU_DOMAIN *d_gpu  = (QCSMMU_DOMAIN *)(uintptr_t)gpu_pack.SmmuARIDInfo[0].SmmuARIDHandle;
    QCSMMU_DOMAIN *d_lpac = (QCSMMU_DOMAIN *)(uintptr_t)gpu_pack.SmmuARIDInfo[4].SmmuARIDHandle;
    QCSMMU_DOMAIN *d_ecp  = (QCSMMU_DOMAIN *)(uintptr_t)gpu_pack.SmmuARIDInfo[2].SmmuARIDHandle;
    CHECK(d_gpu->CbIndex  == 0); /* SID 0 strictly pinned to CB0 */
    CHECK(d_lpac->CbIndex == 1); /* SID 1 strictly pinned to CB1 (adjacent to CB0!) */
    CHECK(d_ecp->CbIndex  >= 3 && d_ecp->CbIndex != 2); /* Non-0/1 never steal CB0/CB1/CB2! */

    /* GPU CP_P SW-noop = ZERO KGSL writes */
    uint32_t kw = g_MockKgsl.WriteCount;
    UINT64 gcp_v = api.VcmCreate(0x10000000ULL, 0x10000000ULL, VCM_CREATE_ATTR_ACVM_CP_P);
    UINT64 gcp_a = api.VcmAssoc(gcp_v, gpu_pack.SmmuARIDInfo[5].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(gcp_a) == STATUS_SUCCESS && g_MockKgsl.WriteCount == kw);
    CHECK(api.VcmDeactivate(gcp_a) == STATUS_SUCCESS && api.VcmDeassoc(gcp_a) == STATUS_SUCCESS && api.VcmFree(gcp_v) == STATUS_SUCCESS);

    /* Dual-TTBR + Reservations + BackFill + PartialBack + Bounds + V2P */
    UINT32 rw_attr = VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_USER | VCM_RES_ATTR_PERM_WRITE;
    UINT64 res0 = api.VcmReserve(gv[4], 0x4000ULL, rw_attr | VCM_RES_ATTR_GUARD_PAGE);
    CHECK(res0 != 0ULL && api.VcmGetDevAddr(res0) == 0x0ULL);
    PMDL mdl2 = alloc_host_mdl(2, 0x200000ULL);
    CHECK(api.VcmBack(res0, mdl2) == STATUS_SUCCESS);
    CHECK(api.VcmBackFill(res0) == STATUS_SUCCESS);
    PMDL mdl4 = alloc_host_mdl(4, 0);
    CHECK(api.VcmVirtualToPhysical(gv[4], 0x0ULL, 0x4000ULL, mdl4) == STATUS_SUCCESS);
    uint64_t *pfns = (uint64_t *)(void *)(mdl4 + 1);
    CHECK(pfns[0] == 0x200000ULL && pfns[2] == (ctx.GhostPagePa >> 12));
    CHECK(api.VcmBackUnfill(res0) == STATUS_SUCCESS && api.VcmUnback(res0) == STATUS_SUCCESS && api.VcmUnreserve(res0) == STATUS_SUCCESS);
    free(mdl2);
    free(mdl4);

    /* All remaining APPS subsystems (NPU 44 SMRs + ADSP 13 + Audio 3 + Sensors 2 + Video 2 + EVA 1 + AV1E noop) */
    SMMU_E_CLIENT_ID clients[] = {
        SMMU_E_CLIENT_ID_NPU, SMMU_E_CLIENT_ID_FASTRPC, SMMU_E_CLIENT_ID_LPASS_Q6,
        SMMU_E_CLIENT_ID_SENSORS, SMMU_E_CLIENT_ID_VIDEO, SMMU_E_CLIENT_ID_EVA, SMMU_E_CLIENT_ID_AV1E
    };
    UINT64 tv[64], ta[64];
    uint32_t tcnt = 0;
    for (size_t c = 0; c < sizeof(clients) / sizeof(clients[0]); c++) {
        SMMU_ARID_INFO_PACK pk;
        CHECK(api.IommuGetARIDConfig(&ctx, clients[c], NULL, &pk) == STATUS_SUCCESS);
        for (uint64_t k = 0; k < pk.Count; k++) {
            UINT64 v = api.VcmCreate(0x10000000ULL, 0x400000000ULL, (UINT32)pk.SmmuARIDInfo[k].eACVM);
            UINT64 a = api.VcmAssoc(v, pk.SmmuARIDInfo[k].SmmuARIDHandle, 0U);
            CHECK(v != 0ULL && a != 0ULL && api.VcmActivate(a) == STATUS_SUCCESS);
            tv[tcnt] = v; ta[tcnt] = a; tcnt++;
        }
    }

    QCSMMU8750_STATS st;
    memset(&st, 0, sizeof(st));
    QcSmmuHwFillStats(&ctx, &st);
    CHECK(st.StructVersion == 3U && st.DriverVersionPacked == 0x02010000U);
    CHECK(st.TableTotalRows == 177U && st.AppsMdpCb == 2);
    CHECK(st.AppsSmrBoundCount == 67U); /* 65 dynamic + 2 QUP1 bypass */
    CHECK(st.PoFxAppsFState == 0U && st.PoFxKgslFState == 0U);

    for (uint32_t i = 0; i < tcnt; i++) {
        CHECK(api.VcmDeactivate(ta[i]) == STATUS_SUCCESS && api.VcmDeassoc(ta[i]) == STATUS_SUCCESS && api.VcmFree(tv[i]) == STATUS_SUCCESS);
    }
    for (int i = 0; i < 5; i++) {
        CHECK(api.VcmDeactivate(ga[i]) == STATUS_SUCCESS && api.VcmDeassoc(ga[i]) == STATUS_SUCCESS && api.VcmFree(gv[i]) == STATUS_SUCCESS);
    }
    /* After all 5 KGSL domains detach, KGSL_SMMU MUST return to F1 Idle! */
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].RefCount == 0U && ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].CurrentFState == 1U);

    QcSmmuCleanupDomains(&ctx);
    QcSmmuPoFxTeardown(&ctx);
    QcSmmuHwDeinit(&ctx);
    g_QcSmmuCtx = NULL;
    CHECK(g_AllocBalance == 0 && g_PhysBalance == 0);

    printf("[PASS] Suite 8: Full E2E + KGSL CB0/CB1 adjacency lock + QUP1 CCA bypass (in-place FAULT SMR) + 67 SMRs + 0 leaks\n");
}

/* ==================== Suite 9: P0 UAF Fix + PT Page Pool + L3 Reclaim + Batched V2P + Next-Fit ==================== */

static void test_suite_9_uaf_pool_reclaim_v2p(void) {
    mock_hw_reset();
    QCSMMU_DEVICE_CTX ctx;
    init_default_ctx(&ctx);
    ctx.EnableGuardPages = 0;

    CHECK(QcSmmuHwInit(&ctx) == STATUS_SUCCESS);
    QcSmmuPopulateXblEntries(&ctx);
    CHECK(QcSmmuInitDomains(&ctx) == STATUS_SUCCESS);
    QcSmmuPoFxFinishBootInit(&ctx);
    g_QcSmmuCtx = &ctx;

    SMMU_DRIVER_INTERFACE_2 api;
    QcSmmuInitInterfaceTable(&api, &ctx, dummy_ref, dummy_deref, SMMU_INTERFACE_V2_SIZE, SMMU_INTERFACE_V2_VERSION);

    /* 1. Reproduce 122626-14703-01.dmp D0Exit(MdpPassThrough) UAF: attach MDP -> free PT directly -> SetMdpPassThrough */
    SMMU_ARID_INFO_PACK mdp_pack;
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_MDP, NULL, &mdp_pack) == STATUS_SUCCESS);
    UINT64 mv = api.VcmCreate(0x00100000ULL, 0x3FF00000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 ma = api.VcmAssoc(mv, mdp_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(ma) == STATUS_SUCCESS);
    QCSMMU_VCM *mv_obj = (QCSMMU_VCM *)(uintptr_t)mv;
    QCSMMU_DOMAIN *mdp_dom = (QCSMMU_DOMAIN *)(uintptr_t)mdp_pack.SmmuARIDInfo[0].SmmuARIDHandle;
    CHECK(mdp_dom->LowPt == mv_obj->PageTable);
    /* Also test D3 passthrough toggle while bound, then abrupt QcSmmuPtFree BEFORE Deactivate/D0Exit! */
    QCSMMU_PAGETABLE *abrupt_pt = mv_obj->PageTable;
    mv_obj->PageTable = NULL;
    mv_obj->PageTableStatus = 1U;
    QcSmmuPtFree(abrupt_pt);
    CHECK(mdp_dom->LowPt == NULL && mdp_dom->Status == SMMU_DOMAIN_DETACHED);
    CHECK(QcSmmuSetMdpPassThrough(&ctx, 1) == STATUS_SUCCESS); /* Previously triggered UAF @ +0xb1e8! */
    /* Clean up remaining AVCM/VCM */
    ((QCSMMU_AVCM *)(uintptr_t)ma)->Status = 1U;
    CHECK(api.VcmDeassoc(ma) == STATUS_SUCCESS && api.VcmFree(mv) == STATUS_SUCCESS);

    /* Re-test MdpPassThrough when active (build_domain_hw_cfg(!TranslationEnabled) must not touch LowPt!) */
    mv = api.VcmCreate(0x00100000ULL, 0x3FF00000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    ma = api.VcmAssoc(mv, mdp_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(ma) == STATUS_SUCCESS);
    CHECK(QcSmmuSetMdpPassThrough(&ctx, 1) == STATUS_SUCCESS);
    CHECK(mdp_dom->Status == SMMU_DOMAIN_ATTACHED_IN_PASSTHROUGH);
    CHECK(QcSmmuSetMdpPassThrough(&ctx, 0) == STATUS_SUCCESS);
    CHECK(mdp_dom->Status == SMMU_DOMAIN_ATTACHED);
    CHECK(api.VcmDeactivate(ma) == STATUS_SUCCESS && api.VcmDeassoc(ma) == STATUS_SUCCESS && api.VcmFree(mv) == STATUS_SUCCESS);

    /* 2. 4 KiB PT Page Lookaside Pool (EnablePtCaching=1): recycle pages across VCM lifecycles */
    SMMU_ARID_INFO_PACK gpu_pack;
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_GPU, NULL, &gpu_pack) == STATUS_SUCCESS);
    UINT64 v1 = api.VcmCreate(0x0ULL, 0x40000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 a1 = api.VcmAssoc(v1, gpu_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(a1) == STATUS_SUCCESS);
    UINT64 r_pool = api.VcmReserve(v1, 0x2000ULL, VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_WRITE);
    PMDL mdl_p = alloc_host_mdl(2, 0x100000ULL);
    CHECK(api.VcmBack(r_pool, mdl_p) == STATUS_SUCCESS);
    CHECK(api.VcmUnreserve(r_pool) == STATUS_SUCCESS);
    CHECK(api.VcmDeactivate(a1) == STATUS_SUCCESS && api.VcmDeassoc(a1) == STATUS_SUCCESS && api.VcmFree(v1) == STATUS_SUCCESS);
    QCSMMU8750_STATS st;
    memset(&st, 0, sizeof(st));
    QcSmmuHwFillStats(&ctx, &st);
    CHECK(st.PtPoolCachedPages > 0U && st.PtPoolMissCount > 0U);
    uint32_t hits_before = st.PtPoolHitCount;

    v1 = api.VcmCreate(0x0ULL, 0x40000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    a1 = api.VcmAssoc(v1, gpu_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(a1) == STATUS_SUCCESS);
    r_pool = api.VcmReserve(v1, 0x2000ULL, VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_WRITE);
    CHECK(api.VcmBack(r_pool, mdl_p) == STATUS_SUCCESS);
    QcSmmuHwFillStats(&ctx, &st);
    CHECK(st.PtPoolHitCount > hits_before);
    CHECK(api.VcmUnreserve(r_pool) == STATUS_SUCCESS);

    /* 3. Empty L3 Table Reclamation: CachePts=0 reclaims with non-leaf TLBI; CachePts=1 does NOT reclaim */
    SMMU_ARID_INFO_PACK vid_pack;
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_VIDEO, NULL, &vid_pack) == STATUS_SUCCESS);
    QCSMMU_DOMAIN *vid_dom = (QCSMMU_DOMAIN *)(uintptr_t)vid_pack.SmmuARIDInfo[0].SmmuARIDHandle;
    UINT32 pt_attr = QcSmmuTranslateVcmAttrToPtAttr(VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_WRITE);

    QCSMMU_PAGETABLE *pt_nc = NULL;
    CHECK(QcSmmuPtAlloc(&ctx, 0x0ULL, 0x10000000ULL, SMMU_PT_LOW_RANGE, 0, &pt_nc) == STATUS_SUCCESS);
    CHECK(QcSmmuPtBindDomain(vid_dom, pt_nc) == STATUS_SUCCESS);
    UINT64 pfns4[4] = { 0x300100ULL, 0x300101ULL, 0x300102ULL, 0x300103ULL };
    CHECK(QcSmmuPtMapPages(pt_nc, 0x00010000ULL, pfns4, 4ULL, pt_attr) == STATUS_SUCCESS);
    QCSMMU_PT_PAGE *l3_chk = NULL;
    CHECK((read_raw_l2_desc(pt_nc, 0x00010000ULL, &l3_chk) & 3ULL) == 3ULL && l3_chk != NULL);
    reset_mock_tlb_counters(&g_MockApps);
    LONG rec_before = ctx.L3ReclaimedCount;
    CHECK(QcSmmuPtUnmapRange(pt_nc, 0x00010000ULL, 0x4000ULL) == STATUS_SUCCESS);
    CHECK(ctx.L3ReclaimedCount == rec_before + 1);
    CHECK(g_MockApps.TlbIAsidCount >= 1U); /* Non-leaf TLB flush ran BEFORE freeing L3 */
    CHECK(read_raw_l2_desc(pt_nc, 0x00010000ULL, &l3_chk) == 0ULL && l3_chk == NULL);
    CHECK(QcSmmuPtUnbindDomain(vid_dom, pt_nc) == STATUS_SUCCESS);
    QcSmmuPtFree(pt_nc);

    QCSMMU_PAGETABLE *pt_c = NULL;
    CHECK(QcSmmuPtAlloc(&ctx, 0x0ULL, 0x10000000ULL, SMMU_PT_LOW_RANGE, 1, &pt_c) == STATUS_SUCCESS);
    CHECK(QcSmmuPtMapPages(pt_c, 0x00010000ULL, pfns4, 4ULL, pt_attr) == STATUS_SUCCESS);
    rec_before = ctx.L3ReclaimedCount;
    CHECK(QcSmmuPtUnmapRange(pt_c, 0x00010000ULL, 0x4000ULL) == STATUS_SUCCESS);
    CHECK(ctx.L3ReclaimedCount == rec_before);
    CHECK((read_raw_l2_desc(pt_c, 0x00010000ULL, &l3_chk) & 3ULL) == 3ULL && l3_chk != NULL);
    QcSmmuPtFree(pt_c);

    /* 4. Batched VcmVirtualToPhysical spanning mixed 2 MiB L2 block + 4 KiB L3 pages */
    UINT64 mix_res = api.VcmReserveAligned(v1, (512ULL + 4ULL) << 12, 11U /* 2 MiB */,
                                           VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_WRITE);
    CHECK(mix_res != 0ULL);
    UINT64 mix_va = api.VcmGetDevAddr(mix_res);
    CHECK((mix_va & 0x1FFFFFULL) == 0ULL);
    PMDL mdl_mix = alloc_host_mdl(516, 0x200000ULL);
    uint64_t *mpfns = (uint64_t *)(void *)(mdl_mix + 1);
    for (uint32_t k = 0U; k < 4U; k++) mpfns[512U + k] = 0x350000ULL + k; /* tail non-contiguous 4KB */
    CHECK(api.VcmBack(mix_res, mdl_mix) == STATUS_SUCCESS);

    PMDL mdl_out = alloc_host_mdl(516, 0ULL);
    CHECK(api.VcmVirtualToPhysical(v1, mix_va, 516ULL << 12, mdl_out) == STATUS_SUCCESS);
    uint64_t *opfn = (uint64_t *)(void *)(mdl_out + 1);
    for (uint32_t k = 0U; k < 512U; k++) CHECK(opfn[k] == 0x200000ULL + k);
    for (uint32_t k = 0U; k < 4U; k++)   CHECK(opfn[512U + k] == 0x350000ULL + k);
    CHECK(api.VcmUnreserve(mix_res) == STATUS_SUCCESS);
    CHECK(api.VcmDeactivate(a1) == STATUS_SUCCESS && api.VcmDeassoc(a1) == STATUS_SUCCESS && api.VcmFree(v1) == STATUS_SUCCESS);
    free(mdl_p);
    free(mdl_mix);
    free(mdl_out);

    /* 5. vm_alloc next-fit cursor wrap-around + adjacent coalesce */
    UINT64 vn = api.VcmCreate(0x100000ULL, 0x4000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 an = api.VcmAssoc(vn, gpu_pack.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    UINT64 r1 = api.VcmReserve(vn, 0x1000ULL, VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV);
    UINT64 r2 = api.VcmReserve(vn, 0x1000ULL, VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV);
    UINT64 r3 = api.VcmReserve(vn, 0x1000ULL, VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV);
    UINT64 r4 = api.VcmReserve(vn, 0x1000ULL, VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV);
    CHECK(api.VcmGetDevAddr(r1) == 0x100000ULL && api.VcmGetDevAddr(r2) == 0x101000ULL &&
          api.VcmGetDevAddr(r3) == 0x102000ULL && api.VcmGetDevAddr(r4) == 0x103000ULL);
    CHECK(api.VcmUnreserve(r1) == STATUS_SUCCESS);
    CHECK(api.VcmUnreserve(r2) == STATUS_SUCCESS);
    /* Cursor is at head/after R4; allocate 2 pages -> wraps around and uses coalesced [0x100000..0x102000]! */
    UINT64 r5 = api.VcmReserve(vn, 0x2000ULL, VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV);
    CHECK(r5 != 0ULL && api.VcmGetDevAddr(r5) == 0x100000ULL);
    CHECK(api.VcmUnreserve(r3) == STATUS_SUCCESS);
    CHECK(api.VcmUnreserve(r4) == STATUS_SUCCESS);
    CHECK(api.VcmUnreserve(r5) == STATUS_SUCCESS);
    CHECK(api.VcmDeassoc(an) == STATUS_SUCCESS && api.VcmFree(vn) == STATUS_SUCCESS);

    QcSmmuCleanupDomains(&ctx);
    QcSmmuPoFxTeardown(&ctx);
    QcSmmuHwDeinit(&ctx);
    g_QcSmmuCtx = NULL;
    CHECK(g_AllocBalance == 0 && g_PhysBalance == 0);

    printf("[PASS] Suite 9: D0Exit UAF regression + 4KB PT Page Pool + L3 reclaim + Batched V2P + Next-fit wrap-around\n");
}

/* ==================== Suite 10: Native API Parity (CB/Power/TestTrans/ISR) & FastResume Restore ==================== */

static NTSTATUS dummy_isr_cb(UINT64 ContextBankHandle, PVOID ClientContext) {
    (void)ContextBankHandle; (void)ClientContext;
    return STATUS_SUCCESS;
}

static void test_suite_10_native_api_and_fast_resume(void) {
    mock_hw_reset();
    QCSMMU_DEVICE_CTX ctx;
    init_default_ctx(&ctx);
    ctx.EnableGuardPages = 0;

    CHECK(QcSmmuHwInit(&ctx) == STATUS_SUCCESS);
    QcSmmuPopulateXblEntries(&ctx);
    CHECK(QcSmmuInitDomains(&ctx) == STATUS_SUCCESS);
    QcSmmuHwProvisionStaticBypass(&ctx);
    QcSmmuPoFxFinishBootInit(&ctx);
    g_QcSmmuCtx = &ctx;

    SMMU_DRIVER_INTERFACE_2 api;
    QcSmmuInitInterfaceTable(&api, &ctx, dummy_ref, dummy_deref, SMMU_INTERFACE_V2_SIZE, SMMU_INTERFACE_V2_VERSION);

    /* Attach GPU, MDP, NPU, Video */
    SMMU_ARID_INFO_PACK gpu_pk, mdp_pk, npu_pk, vid_pk;
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_GPU,   NULL, &gpu_pk) == STATUS_SUCCESS);
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_MDP,   NULL, &mdp_pk) == STATUS_SUCCESS);
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_NPU,   NULL, &npu_pk) == STATUS_SUCCESS);
    CHECK(api.IommuGetARIDConfig(&ctx, SMMU_E_CLIENT_ID_VIDEO, NULL, &vid_pk) == STATUS_SUCCESS);

    UINT64 gv = api.VcmCreate(0x0ULL, 0x40000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 ga = api.VcmAssoc(gv, gpu_pk.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(ga) == STATUS_SUCCESS);

    UINT64 mv = api.VcmCreate(0x00100000ULL, 0x3FF00000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 ma = api.VcmAssoc(mv, mdp_pk.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(ma) == STATUS_SUCCESS);

    UINT64 nv = api.VcmCreate(0x10000000ULL, 0x20000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 na = api.VcmAssoc(nv, npu_pk.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(na) == STATUS_SUCCESS);

    UINT64 vv = api.VcmCreate(0x10000000ULL, 0x20000000ULL, VCM_CREATE_ATTR_ACVM_HLOS);
    UINT64 va = api.VcmAssoc(vv, vid_pk.SmmuARIDInfo[0].SmmuARIDHandle, 0U);
    CHECK(api.VcmActivate(va) == STATUS_SUCCESS);

    /* 1. SmmuGetContextBankConfig for GPU, MDP, NPU, Video */
    SMMU_CB_INFO_PACK cbp;
    CHECK(api.SmmuGetContextBankConfig(&ctx, SMMU_E_CLIENT_ID_GPU, &cbp) == STATUS_SUCCESS);
    CHECK(cbp.Count == 6U && cbp.SmmuCBInfo[0].CBIndex == 0U && cbp.SmmuCBInfo[0].SmmuContextBankHandle != 0ULL &&
          cbp.SmmuCBInfo[0].eACVM == SMMU_E_ACVM_HLOS);

    CHECK(api.SmmuGetContextBankConfig(&ctx, SMMU_E_CLIENT_ID_MDP, &cbp) == STATUS_SUCCESS);
    CHECK(cbp.Count == 2U && cbp.SmmuCBInfo[0].CBIndex == 2U && cbp.SmmuCBInfo[0].SmmuContextBankHandle != 0ULL &&
          cbp.SmmuCBInfo[0].eACVM == SMMU_E_ACVM_HLOS && cbp.SmmuCBInfo[1].eACVM == SMMU_E_ACVM_CP_PIXEL);

    CHECK(api.SmmuGetContextBankConfig(&ctx, SMMU_E_CLIENT_ID_NPU, &cbp) == STATUS_SUCCESS);
    CHECK(cbp.Count >= 1U && cbp.SmmuCBInfo[0].CBIndex >= 6U && cbp.SmmuCBInfo[0].CBIndex <= 82U);

    CHECK(api.SmmuGetContextBankConfig(&ctx, SMMU_E_CLIENT_ID_VIDEO, &cbp) == STATUS_SUCCESS);
    CHECK(cbp.Count >= 1U && cbp.SmmuCBInfo[0].CBIndex >= 6U && cbp.SmmuCBInfo[0].CBIndex <= 82U);

    /* 2. SmmuTestTranslation on mapped 2 MiB block, mapped 4 KiB page, and unmapped VA (VCM + AVCM) */
    UINT32 rw = VCM_RES_ATTR_CACHE_WB_RWA | VCM_RES_ATTR_PERM_PRIV | VCM_RES_ATTR_PERM_WRITE;
    UINT64 r2m = api.VcmReserveAligned(gv, 0x200000ULL, 11U, rw);
    UINT64 va2m = api.VcmGetDevAddr(r2m);
    PMDL mdl2m = alloc_host_mdl(512, 0x280000ULL);
    CHECK(api.VcmBack(r2m, mdl2m) == STATUS_SUCCESS);

    UINT64 r4k = api.VcmReserve(gv, 0x2000ULL, rw);
    UINT64 va4k = api.VcmGetDevAddr(r4k);
    PMDL mdl4k = alloc_host_mdl(2, 0x390000ULL);
    CHECK(api.VcmBack(r4k, mdl4k) == STATUS_SUCCESS);

    UINT64 pa_out = 0ULL;
    UINT32 st_out = 99U;
    CHECK(api.SmmuTestTranslation(gv, 0U, va2m + 0x12345ULL, &pa_out, &st_out) == STATUS_SUCCESS);
    CHECK(st_out == 0U && pa_out == (0x280000000ULL + 0x12345ULL));
    CHECK(api.SmmuTestTranslation(ga, 0U, va4k + 0x10ABULL, &pa_out, &st_out) == STATUS_SUCCESS);
    CHECK(st_out == 0U && pa_out == (0x390001000ULL + 0xABULL));
    CHECK(api.SmmuTestTranslation(ga, 0U, va4k + 0x9000ULL, &pa_out, &st_out) == STATUS_UNSUCCESSFUL);
    CHECK(st_out == 1U && pa_out == 0ULL);

    CHECK(api.VcmUnreserve(r4k) == STATUS_SUCCESS);
    CHECK(api.VcmUnreserve(r2m) == STATUS_SUCCESS);
    free(mdl2m);
    free(mdl4k);

    /* 3. SmmuRegisterIsr & SmmuUnregisterIsr */
    int isr_ctx_tag = 42;
    CHECK(api.SmmuRegisterIsr(&ctx, SMMU_E_CLIENT_ID_GPU, dummy_isr_cb, &isr_ctx_tag) == STATUS_SUCCESS);
    CHECK(ctx.IsrCallbacks[SMMU_E_CLIENT_ID_GPU].Callback == dummy_isr_cb &&
          ctx.IsrCallbacks[SMMU_E_CLIENT_ID_GPU].ClientCtx == &isr_ctx_tag);
    CHECK(api.SmmuUnregisterIsr(&ctx, SMMU_E_CLIENT_ID_GPU) == STATUS_SUCCESS);
    CHECK(ctx.IsrCallbacks[SMMU_E_CLIENT_ID_GPU].Callback == NULL &&
          ctx.IsrCallbacks[SMMU_E_CLIENT_ID_GPU].ClientCtx == NULL);

    /* 4. QcSmmuHwRestoreAttachedDomains (EnableFastResume=1): clobber SCTLR/TTBR0 -> verify full restore! */
    QCSMMU_DOMAIN *d_gpu = (QCSMMU_DOMAIN *)(uintptr_t)gpu_pk.SmmuARIDInfo[0].SmmuARIDHandle;
    QCSMMU_DOMAIN *d_mdp = (QCSMMU_DOMAIN *)(uintptr_t)mdp_pk.SmmuARIDInfo[0].SmmuARIDHandle;
    QCSMMU_DOMAIN *d_npu = (QCSMMU_DOMAIN *)(uintptr_t)npu_pk.SmmuARIDInfo[0].SmmuARIDHandle;
    uint32_t gpu_cb_off = 0x20000U + (uint32_t)d_gpu->CbIndex * 0x1000U;
    uint32_t mdp_cb_off = 0x80000U + (uint32_t)d_mdp->CbIndex * 0x1000U;
    uint32_t npu_cb_off = 0x80000U + (uint32_t)d_npu->CbIndex * 0x1000U;
    mock_write_raw32(g_MockKgsl.Regs, gpu_cb_off + 0x00U, 0U);
    mock_write_raw32(g_MockKgsl.Regs, gpu_cb_off + 0x20U, 0U);
    mock_write_raw32(g_MockApps.Regs, mdp_cb_off + 0x00U, 0U);
    mock_write_raw32(g_MockApps.Regs, mdp_cb_off + 0x20U, 0U);
    mock_write_raw32(g_MockApps.Regs, npu_cb_off + 0x00U, 0U);
    mock_write_raw32(g_MockApps.Regs, npu_cb_off + 0x20U, 0U);

    QcSmmuHwRestoreAttachedDomains(&ctx);
    CHECK(ctx.FastResumeRestoreCount >= 3);
    CHECK(mock_read_raw32(g_MockKgsl.Regs, gpu_cb_off + 0x00U) == 0x0000014DU);
    CHECK(mock_read_raw32(g_MockKgsl.Regs, gpu_cb_off + 0x20U) != 0U);
    CHECK(mock_read_raw32(g_MockApps.Regs, mdp_cb_off + 0x00U) == 0x0000014DU);
    CHECK(mock_read_raw32(g_MockApps.Regs, mdp_cb_off + 0x20U) != 0U);
    CHECK(mock_read_raw32(g_MockApps.Regs, npu_cb_off + 0x00U) == 0x0000014DU);
    CHECK(mock_read_raw32(g_MockApps.Regs, npu_cb_off + 0x20U) != 0U);

    /* Detach GPU before SmmuSetPowerState test */
    CHECK(api.VcmDeactivate(ga) == STATUS_SUCCESS && api.VcmDeassoc(ga) == STATUS_SUCCESS && api.VcmFree(gv) == STATUS_SUCCESS);
    CHECK(api.VcmDeactivate(ma) == STATUS_SUCCESS && api.VcmDeassoc(ma) == STATUS_SUCCESS && api.VcmFree(mv) == STATUS_SUCCESS);
    CHECK(api.VcmDeactivate(na) == STATUS_SUCCESS && api.VcmDeassoc(na) == STATUS_SUCCESS && api.VcmFree(nv) == STATUS_SUCCESS);
    CHECK(api.VcmDeactivate(va) == STATUS_SUCCESS && api.VcmDeassoc(va) == STATUS_SUCCESS && api.VcmFree(vv) == STATUS_SUCCESS);

    /* 5. SmmuSetPowerState (KGSL F1->F0->F1 + underflow guard + CleanupDomains leak drain) */
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].CurrentFState == 1U);
    CHECK(api.SmmuSetPowerState(&ctx, 1, SMMU_E_CLIENT_ID_GPU) == STATUS_SUCCESS);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].CurrentFState == 0U && g_MockPoFx.KernelRefCount[QCSMMU_POFX_COMP_KGSL] == 1U);
    CHECK(api.SmmuSetPowerState(&ctx, 0, SMMU_E_CLIENT_ID_GPU) == STATUS_SUCCESS);
    CHECK(ctx.PoFx.Comp[QCSMMU_POFX_COMP_KGSL].CurrentFState == 1U && g_MockPoFx.KernelRefCount[QCSMMU_POFX_COMP_KGSL] == 0U);
    uint32_t idles_chk = g_MockPoFx.IdleCalls[QCSMMU_POFX_COMP_KGSL];
    CHECK(api.SmmuSetPowerState(&ctx, 0, SMMU_E_CLIENT_ID_GPU) == STATUS_SUCCESS); /* Extra off must NOT underflow! */
    CHECK(g_MockPoFx.IdleCalls[QCSMMU_POFX_COMP_KGSL] == idles_chk);

    /* Intentional power vote leak -> QcSmmuCleanupDomains drains it cleanly back to F1 Idle */
    CHECK(api.SmmuSetPowerState(&ctx, 1, SMMU_E_CLIENT_ID_GPU) == STATUS_SUCCESS);
    CHECK(api.SmmuSetPowerState(&ctx, 1, SMMU_E_CLIENT_ID_NPU) == STATUS_SUCCESS);

    QcSmmuCleanupDomains(&ctx);
    CHECK(ctx.ClientPowerRef[SMMU_E_CLIENT_ID_GPU] == 0U && ctx.ClientPowerRef[SMMU_E_CLIENT_ID_NPU] == 0U);
    CHECK(g_MockPoFx.KernelRefCount[QCSMMU_POFX_COMP_KGSL] == 0U);
    QcSmmuPoFxTeardown(&ctx);
    QcSmmuHwDeinit(&ctx);
    g_QcSmmuCtx = NULL;
    CHECK(g_AllocBalance == 0 && g_PhysBalance == 0);

    printf("[PASS] Suite 10: Native APIs (GetCBConfig / SetPowerState / TestTranslation / RegisterIsr) & EnableFastResume Restore\n");
}

int main(void) {
    test_suite_1_dual_guid_and_abi();
    test_suite_2_hyp_firewall_table();
    test_suite_3_pt_encoding();
    test_suite_4_xbl_autodiscovery();
    test_suite_5_registry_overlay_firewall();
    test_suite_6_pofx_runtime_pm();
    test_suite_7_zero_flush_2mb_64kb_4kb();
    test_suite_8_full_e2e_kgsl_lock_qup1();
    test_suite_9_uaf_pool_reclaim_v2p();
    test_suite_10_native_api_and_fast_resume();
    printf("\n=== ALL qcsmmu8750 HOST ASan+UBSan TESTS PASSED (%llu assertions, 0 failures, 0 errors, 0 leaks) ===\n",
           (unsigned long long)g_AssertionsPassed);
    return 0;
}
