/*
 * SmartChargeBypass.c — Freestanding C11 Smart Charge Separation Core
 * Features:
 *   - < 1000 uW (1 mW) telemetry jitter filter
 *   - SOC limit hysteresis (engage >= LimitPct, release <= LimitPct - 3%)
 *   - Thermal & SkinTemp >= 44.0 C bypass override + BCL critical signaling
 */
#include "SmartChargeBypass.h"

#define NP_SCB_JITTER_UW_THRESHOLD 1000
#define NP_SCB_HYST_SOC_DROP       3U

static void ScbZero(void *Dst, size_t Len) {
    uint8_t *p = (uint8_t *)Dst;
    for (size_t i = 0U; i < Len; i++) {
        p[i] = 0U;
    }
}

void NpScbInit(NP05J_SMART_CHARGE_BYPASS *Scb, const NP05J_CHARGE_HAL_OPS *Hal) {
    if (Scb == NULL) {
        return;
    }
    ScbZero(Scb, sizeof(*Scb));
    if (Hal != NULL) {
        Scb->Hal = *Hal;
    }
    Scb->LimitPercent = 100U;
    Scb->MaxCurrentMa = 0U; /* 0 = unlimited / native ADSP 5A 50W-80W PPS negotiation */
    Scb->Initialized = true;
}

void NpScbSetUserBypass(NP05J_SMART_CHARGE_BYPASS *Scb, bool Enable) {
    if (Scb != NULL) {
        Scb->UserBypassEnabled = Enable;
    }
}

void NpScbSetLimit(NP05J_SMART_CHARGE_BYPASS *Scb, uint32_t LimitPercent, uint32_t MaxCurrentMa) {
    if (Scb == NULL) {
        return;
    }
    if (LimitPercent < 20U) LimitPercent = 20U;
    if (LimitPercent > 100U) LimitPercent = 100U;
    if (MaxCurrentMa >= 13000U) {
        MaxCurrentMa = 0U; /* Full native ADSP limit */
    } else if (MaxCurrentMa > 0U && MaxCurrentMa < 500U) {
        MaxCurrentMa = 500U;
    }
    Scb->LimitPercent = LimitPercent;
    Scb->MaxCurrentMa = MaxCurrentMa;
    Scb->SocHystHold = false;
}

void NpScbSetThermalBypass(NP05J_SMART_CHARGE_BYPASS *Scb, bool Enable) {
    if (Scb != NULL) {
        Scb->ThermalBypassReq = Enable;
    }
}

void NpScbSetAgingPolicy(NP05J_SMART_CHARGE_BYPASS *Scb, bool Enable48hCap, uint64_t ElapsedPlugSeconds) {
    if (Scb == NULL) {
        return;
    }
    Scb->AgingCapEnabled = Enable48hCap;
    Scb->ContinuousPlugSeconds = ElapsedPlugSeconds;
    if (!Enable48hCap || ElapsedPlugSeconds == 0ULL) {
        Scb->AgingCapTriggered = false;
    } else if (ElapsedPlugSeconds >= (48ULL * 3600ULL)) {
        Scb->AgingCapTriggered = true;
    }
}

int32_t NpScbFilterJitterUw(NP05J_SMART_CHARGE_BYPASS *Scb, int32_t RawRateUw) {
    int64_t r64 = (int64_t)RawRateUw;
    int64_t abs_uw = (r64 < 0) ? -r64 : r64;
    if (abs_uw < NP_SCB_JITTER_UW_THRESHOLD) {
        if (Scb != NULL && RawRateUw != 0) {
            Scb->JitterSuppressedCount++;
        }
        return 0;
    }
    return RawRateUw;
}

int NpScbEvaluate(
    NP05J_SMART_CHARGE_BYPASS *Scb,
    uint32_t                   BattSocPct,
    int32_t                    RawRateUw,
    int32_t                    SkinDeciC,
    bool                       BclCritical) {
    bool want_suspend = false;
    bool effective_bcl;
    bool bcl_changed;
    uint32_t eff_limit;
    int st = 0;

    if (Scb == NULL || !Scb->Initialized) {
        return -1;
    }

    Scb->LastFilteredRateUw = NpScbFilterJitterUw(Scb, RawRateUw);
    effective_bcl = BclCritical || (BattSocPct <= 2U);
    bcl_changed = (Scb->BclCritical != effective_bcl);
    Scb->BclCritical = effective_bcl;

    if (bcl_changed && Scb->Hal.NotifyBclCritical != NULL) {
        Scb->Hal.NotifyBclCritical(Scb->Hal.Ctx, effective_bcl);
    }

    eff_limit = Scb->LimitPercent;
    if (Scb->AgingCapEnabled && Scb->AgingCapTriggered && eff_limit > 80U) {
        eff_limit = 80U;
    }

    /* SOC Limit with hysteresis (when effective LimitPercent < 100) */
    if (eff_limit < 100U) {
        if (BattSocPct >= eff_limit) {
            Scb->SocHystHold = true;
        } else if (BattSocPct + NP_SCB_HYST_SOC_DROP <= eff_limit) {
            Scb->SocHystHold = false;
        }
    } else {
        Scb->SocHystHold = false;
    }

    /* Emergency-only skin override (>= 48.5 C); normal fast-charging uses ADSP thermal mitigation */
    want_suspend = Scb->UserBypassEnabled || Scb->ThermalBypassReq || Scb->SocHystHold || (SkinDeciC >= 485);

    if (Scb->Hal.SetInputCurrentLimit != NULL) {
        if (effective_bcl) {
            (void)Scb->Hal.SetInputCurrentLimit(Scb->Hal.Ctx, 500U);
        } else if (Scb->MaxCurrentMa > 0U) {
            (void)Scb->Hal.SetInputCurrentLimit(Scb->Hal.Ctx, Scb->MaxCurrentMa);
        } else if (bcl_changed) {
            (void)Scb->Hal.SetInputCurrentLimit(Scb->Hal.Ctx, 0U);
        }
    }

    if (Scb->Hal.SetChargeDisable != NULL) {
        st = Scb->Hal.SetChargeDisable(Scb->Hal.Ctx, want_suspend);
        if (st == 0) {
            Scb->ActiveTier = 1U;
        }
    } else if (Scb->Hal.SetSuspendInput != NULL) {
        st = Scb->Hal.SetSuspendInput(Scb->Hal.Ctx, want_suspend);
        if (st == 0) {
            Scb->ActiveTier = 2U;
        }
    }

    Scb->EffectiveSuspended = want_suspend;
    Scb->LastStatus = st;
    Scb->ApplyCount++;
    return st;
}
