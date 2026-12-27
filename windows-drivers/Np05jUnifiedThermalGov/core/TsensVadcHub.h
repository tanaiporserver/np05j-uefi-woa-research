/*
 * TsensVadcHub.h — TSENSv2 + SPMI EE0 Thermal Sensor Fusion & VRM (SlvId=4) Lookup
 */
#ifndef NP05J_TSENS_VADC_HUB_H
#define NP05J_TSENS_VADC_HUB_H

#include "Np05jThermalTypes.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct _NP05J_TSENS_HUB {
    bool                 Initialized;
    bool                 HasPrev;
    int32_t              PrevFusedDeciC;
    int32_t              LastValidPerf;
    int32_t              LastValidPrime;
    int32_t              LastValidGpu;
    int32_t              LastValidSys;
    int32_t              LastValidSkin;
    int32_t              LastValidBatt;
    uint8_t              PendingGlitch[6];
    uint32_t             Ldom7CmdDbAddr;
    uint32_t             SampleCount;
    NP05J_THERMAL_SAMPLE Current;
} NP05J_TSENS_HUB;

void NpTsensHubInit(NP05J_TSENS_HUB *Hub);

uint32_t NpTsensResolveVrmCmdDb(
    NP05J_TSENS_HUB *Hub,
    const void      *CmdDbBase,
    uint32_t         CmdDbSize,
    const char      *VrmName);

int NpTsensHubUpdate(
    NP05J_TSENS_HUB *Hub,
    int32_t          RawPerfDeciC,
    int32_t          RawPrimeDeciC,
    int32_t          RawGpuDeciC,
    int32_t          RawSysDeciC,
    int32_t          RawSkinDeciC,
    int32_t          RawBattDeciC);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_TSENS_VADC_HUB_H */
