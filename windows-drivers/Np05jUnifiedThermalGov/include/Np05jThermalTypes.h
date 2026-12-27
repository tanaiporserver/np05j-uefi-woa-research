/*
 * Np05jThermalTypes.h — Freestanding C11 Types for Np05jUnifiedThermalGov & SmartChargeBypass
 * Note: Uses CMD_DB_SLV_ID_VRM = 4U (verified against Pakala cmd_db.h; 3 is ARC!).
 */
#ifndef NP05J_THERMAL_TYPES_H
#define NP05J_THERMAL_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NP_THERM_OK            0
#define NP_THERM_ERR_INVAL    (-1)
#define NP_THERM_ERR_NOENT    (-2)
#define NP_THERM_ERR_GUARD    (-5)

#define NP_CMD_DB_MAGIC        0x0C0330DBU
#define NP_CMD_DB_HDR_SIZE     144U
#define NP_CMD_DB_ENTRY_SIZE   24U
#define NP_CMD_DB_SLV_ARC      3U
#define NP_CMD_DB_SLV_VRM      4U
#define NP_CMD_DB_SLV_BCM      5U

typedef enum _NP05J_THERM_PROFILE {
    NP05J_PROFILE_ECO      = 0,
    NP05J_PROFILE_BALANCED = 1,
    NP05J_PROFILE_RISE     = 2,
    NP05J_PROFILE_DIABLO   = 3
} NP05J_THERM_PROFILE;

typedef enum _NP05J_FAN_MODE {
    NP05J_FAN_AUTO      = 0,
    NP05J_FAN_LEVEL     = 1,
    NP05J_FAN_DUTY_PCT  = 2
} NP05J_FAN_MODE;

typedef struct _NP05J_THERMAL_SAMPLE {
    int32_t  PerfCpuDeciC;
    int32_t  PrimeCpuDeciC;
    int32_t  GpuDeciC;
    int32_t  SysDeciC;
    int32_t  SkinDeciC;
    int32_t  BattDeciC;
    int32_t  FusedDeciC;
    int32_t  MaxDieDeciC;
    int32_t  SlopeDeciC;
    uint32_t OutliersRejected;
    uint32_t Ldom7CmdDbAddr;
} NP05J_THERMAL_SAMPLE;

typedef struct _NP05J_FAN_HAL_OPS {
    void *Ctx;
    void (*ApplyPwmDuty)(void *Ctx, uint32_t DutyPct);
    uint32_t (*ReadRpm)(void *Ctx);
    void (*PowerRailSet)(void *Ctx, bool Enable);
} NP05J_FAN_HAL_OPS;

static inline void NpThermZero(void *Dst, size_t Len) {
    uint8_t *p = (uint8_t *)Dst;
    for (size_t i = 0U; i < Len; i++) {
        p[i] = 0U;
    }
}

static inline uint16_t NpThermReadLe16(const uint8_t *P) {
    return (uint16_t)((uint16_t)P[0] | ((uint16_t)P[1] << 8));
}

static inline uint32_t NpThermReadLe32(const uint8_t *P) {
    return (uint32_t)P[0] |
           ((uint32_t)P[1] << 8) |
           ((uint32_t)P[2] << 16) |
           ((uint32_t)P[3] << 24);
}

#ifdef __cplusplus
}
#endif

#endif /* NP05J_THERMAL_TYPES_H */
