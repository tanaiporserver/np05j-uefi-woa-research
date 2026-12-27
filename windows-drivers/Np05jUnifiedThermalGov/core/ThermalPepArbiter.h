/*
 * ThermalPepArbiter.h — Computes Perf/Prime Caps & Floors + Thermal Charge-Bypass Signal
 */
#ifndef NP05J_THERMAL_PEP_ARBITER_H
#define NP05J_THERMAL_PEP_ARBITER_H

#include "Np05jThermalTypes.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct _NP05J_THERMAL_POLICY_OUT {
    uint32_t PerfCapPct;
    uint32_t PrimeCapPct;
    uint32_t PerfFloorPct;
    uint32_t PrimeFloorPct;
    bool     ChargeBypassRecommended;
    bool     FastChargeCoolActive;
    bool     DisplayCoolActive;
} NP05J_THERMAL_POLICY_OUT;

typedef struct _NP05J_THERMAL_PEP_ARBITER {
    NP05J_THERM_PROFILE      Profile;
    bool                     IsDcPower;
    bool                     LastChargeBypass;
    uint32_t                 SkinStage;
    uint32_t                 EvalCount;
    NP05J_THERMAL_POLICY_OUT LastOut;
} NP05J_THERMAL_PEP_ARBITER;

void NpThermalArbiterInit(NP05J_THERMAL_PEP_ARBITER *Arb);
void NpThermalArbiterSetProfile(NP05J_THERMAL_PEP_ARBITER *Arb, NP05J_THERM_PROFILE Profile);
void NpThermalArbiterSetPowerSource(NP05J_THERMAL_PEP_ARBITER *Arb, bool IsDcPower);
void NpThermalArbiterEvaluate(
    NP05J_THERMAL_PEP_ARBITER *Arb,
    const NP05J_THERMAL_SAMPLE *Sample,
    bool                        FastChargeActive,
    bool                        DisplayOff,
    NP05J_THERMAL_POLICY_OUT   *OutPolicy);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_THERMAL_PEP_ARBITER_H */
