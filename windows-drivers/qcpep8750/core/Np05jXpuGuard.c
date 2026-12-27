/*
 * Np05jXpuGuard.c — Fail-Closed Zone A Boundary Guard for SM8750 EL1
 */
#include "Np05jXpuGuard.h"

typedef struct _NP05J_MMIO_FORBIDDEN {
    uint64_t Base;
    uint64_t End;   /* exclusive */
    bool     AllowReadOnly;
} NP05J_MMIO_FORBIDDEN;

static const NP05J_MMIO_FORBIDDEN gForbiddenMmio[] = {
    { 0x0C330000ULL, 0x0C350000ULL, false }, /* DSP-owned message RAM */
    { 0x0C3F0000ULL, 0x0C3F1000ULL, true  }, /* RPMh stats RO */
    { 0x15000000ULL, 0x15100000ULL, true  }, /* SMMU_APP (1 MiB RO diagnostic allowed, write strictly forbidden) */
    { 0x15100000ULL, 0x16000000ULL, false }, /* SMMU_APP upper forbidden span */
    { 0x0B200000ULL, 0x0B230000ULL, false }, /* PDC */
    { 0x002F0000ULL, 0x002F5000ULL, false }, /* GCC_RPU_XPU4 */
    { 0x01DC0000ULL, 0x01DD0000ULL, false }, /* CRYPTO0 */
    { 0x01D88000ULL, 0x01D90000ULL, false }, /* UFS_ICE */
    { 0x14680000ULL, 0x146C0000ULL, false }, /* IMEM */
    { 0x16410000ULL, 0x16420000ULL, false }, /* HW_WDT */
    { 0x84A00000ULL, 0x84B00000ULL, false }, /* DSM */
    { 0x819F5000ULL, 0x819F6000ULL, true  }, /* FDT_MAILBOX / KEP5 handoff (RO allowed, write strictly forbidden) */
    { 0x03D68000ULL, 0x03D69000ULL, true  }, /* GX_CLKCTL (RO allowed, write forbidden) */
};

static const uint32_t gTzReservedGpios[] = { 40U, 41U, 42U, 43U, 74U };

static NP05J_XPU_GUARD_STATS gXpuStats;

static inline bool RangesOverlap(uint64_t a0, uint64_t a1, uint64_t b0, uint64_t b1) {
    return (a0 < b1) && (b0 < a1);
}

void NpXpuGuardReset(void) {
    NpPepZeroMem(&gXpuStats, sizeof(gXpuStats));
}

bool NpXpuCheckMmioRange(uint64_t PhysAddr, uint64_t Size, bool IsWrite) {
    uint64_t end;

    gXpuStats.MmIoChecks++;
    if (Size == 0ULL || (PhysAddr + Size) < PhysAddr) {
        gXpuStats.MmIoBlocked++;
        gXpuStats.LastBlockedAddr = PhysAddr;
        return false;
    }
    end = PhysAddr + Size;

    for (size_t i = 0; i < sizeof(gForbiddenMmio) / sizeof(gForbiddenMmio[0]); i++) {
        if (RangesOverlap(PhysAddr, end, gForbiddenMmio[i].Base, gForbiddenMmio[i].End)) {
            if (!gForbiddenMmio[i].AllowReadOnly || IsWrite) {
                gXpuStats.MmIoBlocked++;
                gXpuStats.LastBlockedAddr = PhysAddr;
                return false;
            }
        }
    }

    if (RangesOverlap(PhysAddr, end, SM8750_RPMH_STATS_PA, SM8750_RPMH_STATS_PA + 0x1000ULL) &&
        (PhysAddr < SM8750_RPMH_STATS_PA || end > SM8750_RPMH_STATS_PA + SM8750_RPMH_STATS_SIZE)) {
        gXpuStats.MmIoBlocked++;
        gXpuStats.LastBlockedAddr = PhysAddr;
        return false;
    }

    /* Block all of [0x17800000 .. 0x17A00000) EXCEPT [0x17851000 .. 0x17852000)
     * (0x17848000..0x17850FFF & 0x17852000..0x179D4FFF are TZ XPU-locked 0x80000001 & unmapped in hyp.img) */
    if (RangesOverlap(PhysAddr, end, 0x17800000ULL, 0x17A00000ULL)) {
        if (PhysAddr < SM8750_CPUSS_SLEEP_STATS_HLOS_PA ||
            end > (SM8750_CPUSS_SLEEP_STATS_HLOS_PA + (uint64_t)SM8750_CPUSS_SLEEP_STATS_HLOS_SIZE)) {
            gXpuStats.MmIoBlocked++;
            gXpuStats.LastBlockedAddr = PhysAddr;
            return false;
        }
    }

    return true;
}

bool NpXpuCheckGpio(uint32_t GpioPin) {
    gXpuStats.GpioChecks++;
    for (size_t i = 0; i < sizeof(gTzReservedGpios) / sizeof(gTzReservedGpios[0]); i++) {
        if (GpioPin == gTzReservedGpios[i]) {
            gXpuStats.GpioBlocked++;
            gXpuStats.LastBlockedAddr = (uint64_t)GpioPin;
            return false;
        }
    }
    return true;
}

bool NpXpuCheckSpmi(uint8_t Sid, uint16_t RegAddr) {
    gXpuStats.SpmiChecks++;
    if (Sid == 7U && RegAddr >= 0x4B00U && RegAddr <= 0x4FFFU) {
        gXpuStats.SpmiBlocked++;
        gXpuStats.LastBlockedAddr = (((uint64_t)Sid) << 16) | (uint64_t)RegAddr;
        return false;
    }
    return true;
}

bool NpXpuCheckSmc(uint32_t FunctionId, uint32_t Arg0) {
    gXpuStats.SmcChecks++;
    if (FunctionId == 0x40000002U ||
        FunctionId == 0x02000121U ||
        FunctionId == 0x42000501U ||
        FunctionId == 0x42000502U ||
        FunctionId == 0xC3000922U) {
        gXpuStats.SmcBlocked++;
        gXpuStats.LastBlockedAddr = (uint64_t)FunctionId;
        return false;
    }
    if ((FunctionId == 0x84000002U || FunctionId == 0xC4000002U) &&
        ((Arg0 & (1U << 30)) != 0U)) {
        gXpuStats.SmcBlocked++;
        gXpuStats.LastBlockedAddr = (uint64_t)Arg0;
        return false;
    }
    return true;
}

void NpXpuGuardGetStats(NP05J_XPU_GUARD_STATS *OutStats) {
    if (OutStats != NULL) {
        NpPepCopyMem(OutStats, &gXpuStats, sizeof(gXpuStats));
    }
}
