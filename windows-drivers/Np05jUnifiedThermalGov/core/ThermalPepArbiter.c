/*
 * ThermalPepArbiter.c — Unified SM8750 ("sun") Thermal Cap/Floor Scheduling & Charge Bypass Signal
 */
#include "ThermalPepArbiter.h"
#include "../../Common/Np05jPowerProfile.h"

void NpThermalArbiterInit(NP05J_THERMAL_PEP_ARBITER *Arb) {
    if (Arb == NULL) {
        return;
    }
    NpThermZero(Arb, sizeof(*Arb));
    Arb->Profile = NP05J_PROFILE_BALANCED;
    Arb->IsDcPower = false;
    Arb->LastOut.PerfCapPct = 100U;
    Arb->LastOut.PrimeCapPct = 100U;
    Arb->LastOut.PerfFloorPct = 0U;
    Arb->LastOut.PrimeFloorPct = 0U;
}

void NpThermalArbiterSetProfile(NP05J_THERMAL_PEP_ARBITER *Arb, NP05J_THERM_PROFILE Profile) {
    if (Arb != NULL) {
        if (Arb->Profile != Profile) {
            Arb->Profile = Profile;
            Arb->SkinStage = 0U;
        }
    }
}

void NpThermalArbiterSetPowerSource(NP05J_THERMAL_PEP_ARBITER *Arb, bool IsDcPower) {
    if (Arb != NULL) {
        Arb->IsDcPower = IsDcPower;
    }
}

void NpThermalArbiterEvaluate(
    NP05J_THERMAL_PEP_ARBITER *Arb,
    const NP05J_THERMAL_SAMPLE *Sample,
    bool                        FastChargeActive,
    bool                        DisplayOff,
    NP05J_THERMAL_POLICY_OUT   *OutPolicy) {
    NP05J_THERMAL_POLICY_OUT out;
    NP05J_SUN_PROFILE_BOUNDS bounds;
    int32_t skin;
    uint32_t skinStage;

    if (Arb == NULL || Sample == NULL) {
        return;
    }
    skin = Sample->SkinDeciC;

    /* Pull unified SM8750 ("sun") 4-profile + AC/DC + Display-OFF bounds from shared header.
     * Die-temperature throttling is handled exclusively by ApplyEpssProfile's 6-stage EMA curve
     * (zero duplicate die cliffs); ThermalPepArbiter owns Chassis Skin (2.0 C hysteresis),
     * Display-OFF override, and thermal Charge-Bypass recommendation. */
    Np05jGetSunProfileBounds(
        (uint32_t)Arb->Profile,
        Arb->IsDcPower ? 1U : 0U,
        DisplayOff ? 1U : 0U,
        &bounds);

    out.PerfFloorPct  = bounds.Dom0FloorPct;
    out.PrimeFloorPct = bounds.Dom1FloorPct;
    out.PerfCapPct    = bounds.Dom0CapPct;
    out.PrimeCapPct   = bounds.Dom1CapPct;

    /* Per-profile chassis skin cap (pm8550_skin) with 2.0 C (20 deci-C) hysteresis */
    skinStage = Arb->SkinStage;
    if (skinStage > 3U) {
        skinStage = 3U;
    }
    while (skinStage < 3U && skin >= bounds.SkinThreshDeciC[skinStage]) {
        skinStage++;
    }
    while (skinStage > 0U && skin <= (bounds.SkinThreshDeciC[skinStage - 1U] - 20)) {
        skinStage--;
    }
    Arb->SkinStage = skinStage;

    if (skinStage > 0U) {
        uint32_t skinCap = bounds.SkinCapPct[skinStage - 1U];
        if (out.PerfCapPct  > skinCap) out.PerfCapPct  = skinCap;
        if (out.PrimeCapPct > skinCap) out.PrimeCapPct = skinCap;
    }

    /* Display-OFF / S0ix override (Dom0 <= 20%, Dom1 = 0%, floors = 0%) */
    if (DisplayOff) {
        out.PerfFloorPct  = 0U;
        out.PrimeFloorPct = 0U;
        if (out.PerfCapPct > 20U) out.PerfCapPct = 20U;
        out.PrimeCapPct   = 0U;
    }

    if (out.PerfFloorPct  > out.PerfCapPct)  out.PerfFloorPct  = out.PerfCapPct;
    if (out.PrimeFloorPct > out.PrimeCapPct) out.PrimeFloorPct = out.PrimeCapPct;

    /* Emergency-only hysteretic thermal charge-bypass signal:
     * ADSP qti_battery_charger already runs smooth 13A->1A thermal mitigation across 38-45 C.
     * Only recommend hard 0W bypass on real over-temp. */
    if (!Arb->LastChargeBypass) {
        if (Sample->BattDeciC >= 460 || skin >= 485) {
            Arb->LastChargeBypass = true;
        }
    } else {
        if (Sample->BattDeciC <= 430 && skin <= 450) {
            Arb->LastChargeBypass = false;
        }
    }

    out.ChargeBypassRecommended = Arb->LastChargeBypass;
    out.FastChargeCoolActive = FastChargeActive && (Sample->BattDeciC >= 370);
    out.DisplayCoolActive = DisplayOff;

    Arb->LastOut = out;
    Arb->EvalCount++;
    if (OutPolicy != NULL) {
        *OutPolicy = out;
    }
}
