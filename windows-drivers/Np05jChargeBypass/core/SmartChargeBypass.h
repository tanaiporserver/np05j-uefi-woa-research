/*
 * SmartChargeBypass.h — Standalone C11 Charge Separation, Jitter Filter & BCL Arbiter
 */
#ifndef NP05J_SMART_CHARGE_BYPASS_H
#define NP05J_SMART_CHARGE_BYPASS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct _NP05J_CHARGE_HAL_OPS {
    void *Ctx;
    int (*SetSuspendInput)(void *Ctx, bool SuspendInput);
    int (*SetChargeDisable)(void *Ctx, bool DisableCharging);
    int (*SetInputCurrentLimit)(void *Ctx, uint32_t Ma);
    void (*NotifyBclCritical)(void *Ctx, bool Critical);
} NP05J_CHARGE_HAL_OPS;

typedef struct _NP05J_SMART_CHARGE_BYPASS {
    NP05J_CHARGE_HAL_OPS Hal;
    bool                 Initialized;
    bool                 UserBypassEnabled;
    bool                 ThermalBypassReq;
    bool                 BclCritical;
    bool                 SocHystHold;
    bool                 EffectiveSuspended;
    uint32_t             LimitPercent;
    uint32_t             MaxCurrentMa;
    uint32_t             ActiveTier;
    uint32_t             JitterSuppressedCount;
    uint32_t             ApplyCount;
    int32_t              LastFilteredRateUw;
    int32_t              LastStatus;
    bool                 AgingCapEnabled;
    bool                 AgingCapTriggered;
    uint64_t             ContinuousPlugSeconds;
} NP05J_SMART_CHARGE_BYPASS;

void NpScbInit(NP05J_SMART_CHARGE_BYPASS *Scb, const NP05J_CHARGE_HAL_OPS *Hal);
void NpScbSetUserBypass(NP05J_SMART_CHARGE_BYPASS *Scb, bool Enable);
void NpScbSetLimit(NP05J_SMART_CHARGE_BYPASS *Scb, uint32_t LimitPercent, uint32_t MaxCurrentMa);
void NpScbSetThermalBypass(NP05J_SMART_CHARGE_BYPASS *Scb, bool Enable);
void NpScbSetAgingPolicy(NP05J_SMART_CHARGE_BYPASS *Scb, bool Enable48hCap, uint64_t ElapsedPlugSeconds);
int32_t NpScbFilterJitterUw(NP05J_SMART_CHARGE_BYPASS *Scb, int32_t RawRateUw);
int NpScbEvaluate(
    NP05J_SMART_CHARGE_BYPASS *Scb,
    uint32_t                   BattSocPct,
    int32_t                    RawRateUw,
    int32_t                    SkinDeciC,
    bool                       BclCritical);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_SMART_CHARGE_BYPASS_H */
