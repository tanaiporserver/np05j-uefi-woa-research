/*
 * Np05jXpuGuard.h — Zone A EL1 Firewall (MMIO / GPIO / SPMI / SMC Validation)
 */
#ifndef NP05J_XPU_GUARD_H
#define NP05J_XPU_GUARD_H

#include "Np05jPepTypes.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct _NP05J_XPU_GUARD_STATS {
    uint32_t MmIoChecks;
    uint32_t MmIoBlocked;
    uint32_t GpioChecks;
    uint32_t GpioBlocked;
    uint32_t SpmiChecks;
    uint32_t SpmiBlocked;
    uint32_t SmcChecks;
    uint32_t SmcBlocked;
    uint64_t LastBlockedAddr;
} NP05J_XPU_GUARD_STATS;

void NpXpuGuardReset(void);
bool NpXpuCheckMmioRange(uint64_t PhysAddr, uint64_t Size, bool IsWrite);
bool NpXpuCheckGpio(uint32_t GpioPin);
bool NpXpuCheckSpmi(uint8_t Sid, uint16_t RegAddr);
bool NpXpuCheckSmc(uint32_t FunctionId, uint32_t Arg0);
void NpXpuGuardGetStats(NP05J_XPU_GUARD_STATS *OutStats);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_XPU_GUARD_H */
