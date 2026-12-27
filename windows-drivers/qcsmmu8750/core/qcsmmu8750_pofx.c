/*
 * qcsmmu8750_pofx.c — Upgrade 2: 2-Component PoFx Runtime PM Engine (APPS_SMMU + KGSL_SMMU)
 *
 * Coordinates with SMMC.bin (AeoB TLV, RootCount=3: \_SB.MMU0, \_SB.MMU1, \_SB.SMMU) -> qcpep8750:
 *   - Component 0 (APPS_SMMU @ 0x15000000): F0 Active / F1 Idle
 *       * Strict Safety Locks: holds an active ref whenever AppsSystemSafetyHold is set
 *         (pcie_qtb opt-out-tbu-halting + UFS/USB/QUP1 protection in S0), whenever Display MdpCb
 *         is active, OR whenever any APPS VCM domain is attached!
 *   - Component 1 (KGSL_SMMU @ 0x03DA0000): F0 Active / F1 Idle
 *       * Activates on any KGSL domain attach / map / TLBI / fault op; idles cleanly to F1 when
 *         active refcount drops to 0 (coordinating gpu_cc_cx_gdsc @ 0x03D99080 via SMMC.bin -> qcpep8750!).
 *
 * Windows ntoskrnl.exe PoFx Reference Contract (verified in ARM64 ntoskrnl.exe Build 26300):
 *   - PoFxRegisterDevice initializes each POP_FX_COMPONENT.RefCount to 1 (Active).
 *   - PoFxStartDevicePowerManagement (RVA 0x517098..0x5170c0) loops i=0..ComponentCount-1 and
 *     internally calls PoFxIdleComponent(Handle, i, PO_FX_FLAG_ASYNC_ONLY), dropping EVERY
 *     component's implicit initial ref 1 -> 0!
 *   - Therefore:
 *       1. To keep Comp 0 (APPS_SMMU) continuously Active across boot, we acquire AppsSystemSafetyHold
 *          (calling PoFxActivateComponent(0): 1 -> 2) BEFORE PoFxStartDevicePowerManagement (2 -> 1).
 *       2. Comp 1 (KGSL_SMMU) is NOT pre-activated, so PoFxStartDevicePowerManagement drops it
 *          1 -> 0 cleanly to F1 Idle — we MUST NEVER call an extra PoFxIdleComponent(1) afterward
 *          (which caused INTERNAL_POWER_ERROR 0xA0 / 0x608 in PopFxIdleComponent @ RVA 0x2cb604!).
 *   - Every Acquire/Release mirrors 1-to-1 to kernel PoFxActivateComponent/PoFxIdleComponent with
 *     InFlightActivates/PendingIdles serialization so PoFxIdleComponent can NEVER overtake
 *     PoFxActivateComponent or underflow KernelPoFxRefs under 8-core concurrency.
 *
 * Lock Discipline:
 *   - PoFx.Lock is strictly a LEAF lock: NEVER call PoFx* platform APIs while holding PoFx.Lock!
 *   - Safe at IRQL <= DISPATCH_LEVEL (non-blocking PoFxActivateComponent/PoFxIdleComponent).
 */
#include "../include/qcsmmu8750_internal.h"

static void pofx_commit_activate(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component) {
    QCSMMU_POFX_STATE *pf = &Ctx->PoFx;
    BOOLEAN run_deferred_idle = 0;

    KIRQL irql = QcSmmuSpinLockAcquire(&pf->Lock);
    QCSMMU_POFX_COMP_STATE *cs = &pf->Comp[Component];
    if (cs->InFlightActivates > 0U) {
        cs->InFlightActivates--;
    }
    if (pf->Registered && pf->PowerManaged) {
        if (cs->PendingIdles > 0U) {
            cs->PendingIdles--;
            run_deferred_idle = 1;
        } else {
            cs->KernelPoFxRefs++;
        }
    }
    QcSmmuSpinLockRelease(&pf->Lock, irql);

    if (run_deferred_idle) {
        QcSmmuPlatformPoFxIdle(Ctx, Component);
    }
}

static BOOLEAN pofx_schedule_idle_locked(QCSMMU_POFX_STATE *pf, QCSMMU_POFX_COMP_STATE *cs) {
    if (!pf->Registered || !pf->PowerManaged) {
        return 0;
    }
    if (cs->KernelPoFxRefs > 0U) {
        cs->KernelPoFxRefs--;
        return 1;
    }
    if (cs->InFlightActivates > cs->PendingIdles) {
        /* An Activate is currently executing outside pf->Lock; defer Idle to its completion */
        cs->PendingIdles++;
        return 0;
    }
    /* Hard fail-closed guard: NEVER call PoFxIdleComponent with 0 kernel refs (prevents 0xA0/0x608) */
    return 0;
}

void QcSmmuPoFxInitState(QCSMMU_DEVICE_CTX *Ctx, BOOLEAN PowerManaged) {
    if (!Ctx) return;
    QCSMMU_POFX_STATE *pf = &Ctx->PoFx;
    QcSmmuSpinLockInit(&pf->Lock);
    pf->PoHandle             = NULL;
    pf->Registered           = 0;
    pf->Started              = 0;
    pf->PowerManaged         = PowerManaged ? 1 : 0;
    pf->DevicePowerRequired  = 1;
    pf->AppsSystemSafetyHold = 0;
    pf->MdpCbSafetyHold      = 0;

    /*
     * Driver-owned refs start at 0 before registration/activation.
     * AppsSystemSafetyHold will be explicitly acquired BEFORE PoFxStartDevicePowerManagement
     * so APPS_SMMU stays continuously F0 Active (Ref=1) while KGSL_SMMU idles to F1 (Ref=0)
     * inside PoFxStartDevicePowerManagement itself!
     */
    for (UINT32 c = 0U; c < QCSMMU_POFX_COMP_COUNT; c++) {
        pf->Comp[c].RefCount          = 0U;
        pf->Comp[c].KernelPoFxRefs    = 0U;
        pf->Comp[c].InFlightActivates = 0U;
        pf->Comp[c].PendingIdles      = 0U;
        pf->Comp[c].CurrentFState     = 0U;
        pf->Comp[c].PoFxActive        = 1;
        pf->Comp[c].ActivateCount     = 0U;
        pf->Comp[c].IdleCount         = 0U;
        pf->Comp[c].FStateTransitions = 0U;
    }
}

void QcSmmuPoFxMarkRegistered(QCSMMU_DEVICE_CTX *Ctx, PVOID PoHandle) {
    if (!Ctx || !PoHandle) return;
    QCSMMU_POFX_STATE *pf = &Ctx->PoFx;
    KIRQL irql = QcSmmuSpinLockAcquire(&pf->Lock);
    pf->PoHandle   = PoHandle;
    pf->Registered = 1;
    QcSmmuSpinLockRelease(&pf->Lock, irql);
}

void QcSmmuPoFxMarkStarted(QCSMMU_DEVICE_CTX *Ctx) {
    if (!Ctx) return;
    QCSMMU_POFX_STATE *pf = &Ctx->PoFx;
    KIRQL irql = QcSmmuSpinLockAcquire(&pf->Lock);
    pf->Started = 1;
    QcSmmuSpinLockRelease(&pf->Lock, irql);
}

void QcSmmuPoFxFinishBootInit(QCSMMU_DEVICE_CTX *Ctx) {
    if (!Ctx) return;
    /*
     * Ensure APPS_SMMU holds its S0 safety lock (idempotent if already acquired prior to
     * PoFxStartDevicePowerManagement; also covers PowerManaged=0 / fallback paths).
     * Do NOT call PoFxIdleComponent on KGSL_SMMU here: PoFxStartDevicePowerManagement
     * already dropped KGSL_SMMU's implicit boot ref 1 -> 0!
     */
    QcSmmuPoFxSetAppsSystemSafetyHold(Ctx, 1);
}

void QcSmmuPoFxAcquire(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component) {
    if (!Ctx || Component >= QCSMMU_POFX_COMP_COUNT) return;
    QCSMMU_POFX_STATE *pf = &Ctx->PoFx;

    BOOLEAN need_activate = 0;
    KIRQL irql = QcSmmuSpinLockAcquire(&pf->Lock);
    QCSMMU_POFX_COMP_STATE *cs = &pf->Comp[Component];
    cs->RefCount++;
    cs->ActivateCount++;
    if (pf->Registered && pf->PowerManaged) {
        cs->InFlightActivates++;
        need_activate = 1;
    }
    QcSmmuSpinLockRelease(&pf->Lock, irql);

    if (need_activate) {
        QcSmmuPlatformPoFxActivate(Ctx, Component);
        pofx_commit_activate(Ctx, Component);
    }
}

void QcSmmuPoFxRelease(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component) {
    if (!Ctx || Component >= QCSMMU_POFX_COMP_COUNT) return;
    QCSMMU_POFX_STATE *pf = &Ctx->PoFx;

    BOOLEAN need_idle = 0;
    KIRQL irql = QcSmmuSpinLockAcquire(&pf->Lock);
    QCSMMU_POFX_COMP_STATE *cs = &pf->Comp[Component];
    UINT32 floor = 0U;
    if (Component == QCSMMU_POFX_COMP_APPS) {
        floor = (pf->AppsSystemSafetyHold ? 1U : 0U) + (pf->MdpCbSafetyHold ? 1U : 0U);
    }
    if (cs->RefCount > floor) {
        cs->RefCount--;
        cs->IdleCount++;
        need_idle = pofx_schedule_idle_locked(pf, cs);
    }
    QcSmmuSpinLockRelease(&pf->Lock, irql);

    if (need_idle) {
        QcSmmuPlatformPoFxIdle(Ctx, Component);
    }
}

void QcSmmuPoFxSetAppsSystemSafetyHold(QCSMMU_DEVICE_CTX *Ctx, BOOLEAN Hold) {
    if (!Ctx) return;
    QCSMMU_POFX_STATE *pf = &Ctx->PoFx;
    BOOLEAN want = Hold ? 1 : 0;
    BOOLEAN need_activate = 0;
    BOOLEAN need_idle     = 0;

    KIRQL irql = QcSmmuSpinLockAcquire(&pf->Lock);
    if (pf->AppsSystemSafetyHold != want) {
        QCSMMU_POFX_COMP_STATE *cs = &pf->Comp[QCSMMU_POFX_COMP_APPS];
        pf->AppsSystemSafetyHold = want;
        if (want) {
            cs->RefCount++;
            cs->ActivateCount++;
            if (pf->Registered && pf->PowerManaged) {
                cs->InFlightActivates++;
                need_activate = 1;
            }
        } else {
            UINT32 floor = pf->MdpCbSafetyHold ? 1U : 0U;
            if (cs->RefCount > floor) {
                cs->RefCount--;
                cs->IdleCount++;
                need_idle = pofx_schedule_idle_locked(pf, cs);
            }
        }
    }
    QcSmmuSpinLockRelease(&pf->Lock, irql);

    if (need_activate) {
        QcSmmuPlatformPoFxActivate(Ctx, QCSMMU_POFX_COMP_APPS);
        pofx_commit_activate(Ctx, QCSMMU_POFX_COMP_APPS);
    } else if (need_idle) {
        QcSmmuPlatformPoFxIdle(Ctx, QCSMMU_POFX_COMP_APPS);
    }
}

void QcSmmuPoFxSetMdpSafetyHold(QCSMMU_DEVICE_CTX *Ctx, BOOLEAN Hold) {
    if (!Ctx) return;
    QCSMMU_POFX_STATE *pf = &Ctx->PoFx;
    BOOLEAN want = Hold ? 1 : 0;
    BOOLEAN need_activate = 0;
    BOOLEAN need_idle     = 0;

    KIRQL irql = QcSmmuSpinLockAcquire(&pf->Lock);
    if (pf->MdpCbSafetyHold != want) {
        QCSMMU_POFX_COMP_STATE *cs = &pf->Comp[QCSMMU_POFX_COMP_APPS];
        pf->MdpCbSafetyHold = want;
        if (want) {
            cs->RefCount++;
            cs->ActivateCount++;
            if (pf->Registered && pf->PowerManaged) {
                cs->InFlightActivates++;
                need_activate = 1;
            }
        } else {
            UINT32 floor = pf->AppsSystemSafetyHold ? 1U : 0U;
            if (cs->RefCount > floor) {
                cs->RefCount--;
                cs->IdleCount++;
                need_idle = pofx_schedule_idle_locked(pf, cs);
            }
        }
    }
    QcSmmuSpinLockRelease(&pf->Lock, irql);

    if (need_activate) {
        QcSmmuPlatformPoFxActivate(Ctx, QCSMMU_POFX_COMP_APPS);
        pofx_commit_activate(Ctx, QCSMMU_POFX_COMP_APPS);
    } else if (need_idle) {
        QcSmmuPlatformPoFxIdle(Ctx, QCSMMU_POFX_COMP_APPS);
    }
}

/* ==================== PoFx Framework Callback Handlers ==================== */

void QcSmmuPoFxOnComponentActive(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component) {
    if (!Ctx || Component >= QCSMMU_POFX_COMP_COUNT) return;
    QCSMMU_POFX_STATE *pf = &Ctx->PoFx;
    KIRQL irql = QcSmmuSpinLockAcquire(&pf->Lock);
    pf->Comp[Component].PoFxActive = 1;
    QcSmmuSpinLockRelease(&pf->Lock, irql);
}

void QcSmmuPoFxOnComponentIdleCondition(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component) {
    if (!Ctx || Component >= QCSMMU_POFX_COMP_COUNT) return;
    QCSMMU_POFX_STATE *pf = &Ctx->PoFx;
    BOOLEAN reg = 0;
    KIRQL irql = QcSmmuSpinLockAcquire(&pf->Lock);
    pf->Comp[Component].PoFxActive = 0;
    reg = pf->Registered;
    QcSmmuSpinLockRelease(&pf->Lock, irql);

    if (reg) {
        QcSmmuPlatformPoFxCompleteIdleCondition(Ctx, Component);
    }
}

void QcSmmuPoFxOnComponentIdleState(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component, UINT32 TargetFState) {
    if (!Ctx || Component >= QCSMMU_POFX_COMP_COUNT) return;
    QCSMMU_POFX_STATE *pf = &Ctx->PoFx;
    BOOLEAN reg = 0;
    KIRQL irql = QcSmmuSpinLockAcquire(&pf->Lock);
    if (pf->Comp[Component].CurrentFState != TargetFState) {
        pf->Comp[Component].CurrentFState = TargetFState;
        pf->Comp[Component].FStateTransitions++;
    }
    reg = pf->Registered;
    QcSmmuSpinLockRelease(&pf->Lock, irql);

    if (reg) {
        QcSmmuPlatformPoFxCompleteIdleState(Ctx, Component);
    }
}

void QcSmmuPoFxOnDevicePowerRequired(QCSMMU_DEVICE_CTX *Ctx) {
    if (!Ctx) return;
    QCSMMU_POFX_STATE *pf = &Ctx->PoFx;
    BOOLEAN reg = 0;
    KIRQL irql = QcSmmuSpinLockAcquire(&pf->Lock);
    pf->DevicePowerRequired = 1;
    reg = pf->Registered;
    QcSmmuSpinLockRelease(&pf->Lock, irql);

    if (reg) {
        QcSmmuPlatformPoFxReportDevicePoweredOn(Ctx);
    }
}

void QcSmmuPoFxOnDevicePowerNotRequired(QCSMMU_DEVICE_CTX *Ctx) {
    if (!Ctx) return;
    QCSMMU_POFX_STATE *pf = &Ctx->PoFx;
    BOOLEAN reg = 0;
    KIRQL irql = QcSmmuSpinLockAcquire(&pf->Lock);
    pf->DevicePowerRequired = 0;
    reg = pf->Registered;
    QcSmmuSpinLockRelease(&pf->Lock, irql);

    if (reg) {
        QcSmmuPlatformPoFxCompleteDevicePowerNotRequired(Ctx);
    }
}

void QcSmmuPoFxTeardown(QCSMMU_DEVICE_CTX *Ctx) {
    if (!Ctx) return;
    QCSMMU_POFX_STATE *pf = &Ctx->PoFx;
    KIRQL irql = QcSmmuSpinLockAcquire(&pf->Lock);
    pf->Registered           = 0;
    pf->Started              = 0;
    pf->PoHandle             = NULL;
    pf->AppsSystemSafetyHold = 0;
    pf->MdpCbSafetyHold      = 0;
    for (UINT32 c = 0U; c < QCSMMU_POFX_COMP_COUNT; c++) {
        pf->Comp[c].RefCount          = 0U;
        pf->Comp[c].KernelPoFxRefs    = 0U;
        pf->Comp[c].InFlightActivates = 0U;
        pf->Comp[c].PendingIdles      = 0U;
    }
    QcSmmuSpinLockRelease(&pf->Lock, irql);
}
