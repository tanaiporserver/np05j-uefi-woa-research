/*
 * ClockGdscRefMgr.c — Refcounted GPU_CC/GCC Clock Gate & GX_GDSCR RO Snapshot
 * Guarded against Zone A: GX_CLKCTL (0x03D68000) allows ReadOnly ONLY, NEVER Write.
 */
#include "ClockGdscRefMgr.h"

#define NP05J_CBCR_CLK_ENABLE_BIT   (1U << 0)
#define NP05J_CBCR_CLK_OFF_BIT      (1U << 31)
#define NP05J_GDSCR_PWR_ON_BIT      (1U << 31)
#define NP05J_GDSCR_SW_COLLAPSE    (1U << 0)

int NpClkGdscInit(
    NP05J_CLOCK_GDSC_MGR *Mgr,
    const NP05J_HAL_OPS  *Hal,
    uint32_t              GpuSlumberPepMode) {
    if (Mgr == NULL || Hal == NULL || Hal->Read32 == NULL || Hal->Write32 == NULL) {
        return NP_ERR_INVAL;
    }
    if (!NpXpuCheckMmioRange(NP05J_GPU_CC_CX_GDSC_BASE, NP05J_GPU_CC_CX_GDSC_SIZE, true) ||
        !NpXpuCheckMmioRange(NP05J_GX_CLKCTL_BASE, NP05J_GX_CLKCTL_SIZE, false)) {
        return NP_ERR_GUARD;
    }
    NpPepZeroMem(Mgr, sizeof(*Mgr));
    Mgr->Hal = *Hal;
    Mgr->GpuSlumberPepMode = GpuSlumberPepMode;
    Mgr->GpuRefCount = 1U;
    Mgr->Initialized = true;
    return NP_OK;
}

int NpClkGdscSetGpuActive(NP05J_CLOCK_GDSC_MGR *Mgr, bool Active) {
    uint32_t cbcr, gdscr;

    if (Mgr == NULL || !Mgr->Initialized) {
        return NP_ERR_INVAL;
    }

    if (Active) {
        Mgr->GpuRefCount++;
        if (Mgr->GpuSlumberPepMode == 0U || Mgr->GpuRefCount > 1U) {
            return NP_OK;
        }
        /* Ungate CX GDSC first if Mode >= 2 (RETAIN_FF is bit 11 on GDSCR +0x00, qcpep HAL 0x140229bc0) */
        if (Mgr->GpuSlumberPepMode >= 2U) {
            if (!NpXpuCheckMmioRange(NP05J_GPU_CC_CX_GDSC_BASE, NP05J_GPU_CC_CX_GDSC_SIZE, true)) {
                return NP_ERR_GUARD;
            }
            gdscr = Mgr->Hal.Read32(Mgr->Hal.Ctx, NP05J_GPU_CC_CX_GDSC_BASE, NP05J_GPU_CC_CX_GDSCR_OFF);
            if ((gdscr & NP05J_GPU_CC_CX_RETAIN_FF) == 0U) {
                gdscr |= NP05J_GPU_CC_CX_RETAIN_FF;
                Mgr->Hal.Write32(Mgr->Hal.Ctx, NP05J_GPU_CC_CX_GDSC_BASE, NP05J_GPU_CC_CX_GDSCR_OFF, gdscr);
            }
            gdscr &= ~NP05J_GDSCR_SW_COLLAPSE;
            Mgr->Hal.Write32(Mgr->Hal.Ctx, NP05J_GPU_CC_CX_GDSC_BASE, NP05J_GPU_CC_CX_GDSCR_OFF, gdscr);

            bool ok = false;
            for (uint32_t i = 0U; i < 500U; i++) {
                uint32_t v = Mgr->Hal.Read32(Mgr->Hal.Ctx, NP05J_GPU_CC_CX_GDSC_BASE, NP05J_GPU_CC_CX_GDSCR_OFF);
                Mgr->LiveCxGdscr = v;
                if ((v & NP05J_GDSCR_PWR_ON_BIT) != 0U) {
                    ok = true;
                    break;
                }
                if (Mgr->Hal.Udelay != NULL) {
                    Mgr->Hal.Udelay(Mgr->Hal.Ctx, 2U);
                }
            }
            if (!ok) {
                Mgr->CxGdscTimeouts++;
            } else {
                Mgr->CxGdscUncollapseCount++;
            }
        }

        if (!NpXpuCheckMmioRange(NP05J_GPU_CC_PHYS_BASE, NP05J_GPU_CC_PHYS_SIZE, true)) {
            return NP_ERR_GUARD;
        }
        cbcr = Mgr->Hal.Read32(Mgr->Hal.Ctx, NP05J_GPU_CC_PHYS_BASE, NP05J_GPUCC_GMU_CBCR_OFF);
        cbcr |= NP05J_CBCR_CLK_ENABLE_BIT;
        Mgr->Hal.Write32(Mgr->Hal.Ctx, NP05J_GPU_CC_PHYS_BASE, NP05J_GPUCC_GMU_CBCR_OFF, cbcr);
        {
            bool clk_ok = false;
            for (uint32_t i = 0U; i < 500U; i++) {
                uint32_t v = Mgr->Hal.Read32(Mgr->Hal.Ctx, NP05J_GPU_CC_PHYS_BASE, NP05J_GPUCC_GMU_CBCR_OFF);
                Mgr->LiveGmuCbcr = v;
                if ((v & NP05J_CBCR_CLK_OFF_BIT) == 0U) {
                    clk_ok = true;
                    break;
                }
                if (Mgr->Hal.Udelay != NULL) {
                    Mgr->Hal.Udelay(Mgr->Hal.Ctx, 1U);
                }
            }
            if (!clk_ok) {
                Mgr->ClkPollTimeouts++;
            }
        }
        Mgr->ClkUngateCount++;
    } else {
        if (Mgr->GpuRefCount > 0U) {
            Mgr->GpuRefCount--;
        }
        if (Mgr->GpuSlumberPepMode == 0U || Mgr->GpuRefCount > 0U) {
            return NP_OK;
        }

        /* Snapshot GX_GDSCR (RO-only!) BEFORE gating GPU_CC clocks */
        (void)NpClkGdscRefreshTelemetry(Mgr, true);

        if (!NpXpuCheckMmioRange(NP05J_GPU_CC_PHYS_BASE, NP05J_GPU_CC_PHYS_SIZE, true)) {
            return NP_ERR_GUARD;
        }
        cbcr = Mgr->Hal.Read32(Mgr->Hal.Ctx, NP05J_GPU_CC_PHYS_BASE, NP05J_GPUCC_GMU_CBCR_OFF);
        cbcr &= ~NP05J_CBCR_CLK_ENABLE_BIT;
        Mgr->Hal.Write32(Mgr->Hal.Ctx, NP05J_GPU_CC_PHYS_BASE, NP05J_GPUCC_GMU_CBCR_OFF, cbcr);
        Mgr->LiveGmuCbcr = Mgr->Hal.Read32(Mgr->Hal.Ctx, NP05J_GPU_CC_PHYS_BASE, NP05J_GPUCC_GMU_CBCR_OFF);
        Mgr->ClkGateCount++;

        if (Mgr->GpuSlumberPepMode >= 2U) {
            gdscr = Mgr->Hal.Read32(Mgr->Hal.Ctx, NP05J_GPU_CC_CX_GDSC_BASE, NP05J_GPU_CC_CX_GDSCR_OFF);
            gdscr |= NP05J_GDSCR_SW_COLLAPSE;
            Mgr->Hal.Write32(Mgr->Hal.Ctx, NP05J_GPU_CC_CX_GDSC_BASE, NP05J_GPU_CC_CX_GDSCR_OFF, gdscr);
            Mgr->LiveCxGdscr = Mgr->Hal.Read32(Mgr->Hal.Ctx, NP05J_GPU_CC_CX_GDSC_BASE, NP05J_GPU_CC_CX_GDSCR_OFF);
            Mgr->CxGdscCollapseCount++;
        }
    }

    return NP_OK;
}

int NpClkGdscRefreshTelemetry(NP05J_CLOCK_GDSC_MGR *Mgr, bool GpuIsAwake) {
    if (Mgr == NULL || !Mgr->Initialized) {
        return NP_ERR_INVAL;
    }
    if (NpXpuCheckMmioRange(NP05J_GPU_CC_CX_GDSC_BASE, NP05J_GPU_CC_CX_GDSC_SIZE, false)) {
        Mgr->LiveCxGdscr = Mgr->Hal.Read32(Mgr->Hal.Ctx, NP05J_GPU_CC_CX_GDSC_BASE, NP05J_GPU_CC_CX_GDSCR_OFF);
    }
    if (NpXpuCheckMmioRange(NP05J_GPU_CC_PHYS_BASE, NP05J_GPU_CC_PHYS_SIZE, false)) {
        Mgr->LiveGmuCbcr = Mgr->Hal.Read32(Mgr->Hal.Ctx, NP05J_GPU_CC_PHYS_BASE, NP05J_GPUCC_GMU_CBCR_OFF);
    }
    if (GpuIsAwake && NpXpuCheckMmioRange(NP05J_GX_CLKCTL_BASE, NP05J_GX_CLKCTL_SIZE, false)) {
        Mgr->LiveGxGdscr = Mgr->Hal.Read32(Mgr->Hal.Ctx, NP05J_GX_CLKCTL_BASE, NP05J_GX_GDSCR_OFF);
    }
    return NP_OK;
}

int NpClkGdscSetUar1State(NP05J_CLOCK_GDSC_MGR *Mgr, bool Active, uint32_t BaudHz) {
    if (Mgr == NULL || !Mgr->Initialized) {
        return NP_ERR_INVAL;
    }
    Mgr->Uar1Active = Active ? 1U : 0U;
    if (BaudHz > 0U) {
        Mgr->Uar1BaudHz = BaudHz;
    }
    return NP_OK;
}
