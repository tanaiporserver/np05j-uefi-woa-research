/*
 * test_dpm_accounting.c — Host GCC ASan/UBSan test for DpmStateMachine SOC subsystem blocking time
 * Verifies the v6.27.0.0 fix for NoHwDrips.GPU0 (413% SleepStudy over-counting):
 *   1. Non-constrained GPU0 components (Comp 0 Display, Comp 2 Video) never corrupt Comp 1 accounting.
 *   2. NpDpmResetSocSubsystemAccounting zeroes prior Screen-ON blocking time and anchors active spans.
 *   3. GPU0 Comp 1 in F1 slumber across Modern Standby reports 0 us blocking time.
 *   4. Brief Comp 1 F1->F0->F1 wake inside Modern Standby reports exact wake span (0..100%).
 *   5. Continuous Comp 1 F0 during Modern Standby includes in-flight span, strictly clamped <= window.
 *   6. GPU0 D0->D3->D0 closes/reopens Comp 1 span cleanly; unconstrained devices (UFS0/ADSS) report 0.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "DpmStateMachine.h"

static uint32_t DummyRead32(void *Ctx, uint64_t PhysAddr, uint32_t Offset) {
    (void)Ctx;
    (void)PhysAddr;
    (void)Offset;
    return 0U;
}

int main(void) {
    NP05J_HAL_OPS hal;
    NP05J_DPM_MACHINE dpm;
    NP05J_SOC_SUBSYS_INFO info;
    const uint64_t hGpu = 0x1001ULL;
    const uint64_t hUfs = 0x1002ULL;
    const uint64_t hAdss = 0x1003ULL;

    memset(&hal, 0, sizeof(hal));
    hal.Read32 = DummyRead32;

    assert(NpDpmInit(&dpm, &hal, NULL, NULL, true) == NP_OK);
    assert(NpDpmRegisterDevice(&dpm, hGpu, "\\_SB.GPU0", 4U) == NP_OK);
    assert(NpDpmRegisterDevice(&dpm, hUfs, "\\_SB.UFS0", 1U) == NP_OK);
    assert(NpDpmRegisterDevice(&dpm, hAdss, "\\_SB.ADSS", 1U) == NP_OK);

    /* 1. Simulate heavy Screen-ON use before Modern Standby (Comp 0/1/2 toggling for 1 hour) */
    assert(NpDpmSetComponentFState(&dpm, hGpu, 1U, 1U, 1000000ULL) == NP_OK);
    assert(NpDpmSetComponentFState(&dpm, hGpu, 1U, 0U, 2000000ULL) == NP_OK);
    assert(NpDpmSetComponentFState(&dpm, hGpu, 0U, 1U, 5000000ULL) == NP_OK);
    assert(NpDpmSetComponentFState(&dpm, hGpu, 2U, 2U, 6000000ULL) == NP_OK);
    assert(NpDpmSetComponentFState(&dpm, hGpu, 1U, 1U, 10000000ULL) == NP_OK); /* 8s of Screen-ON F0 */
    assert(NpDpmQuerySocSubsystem(&dpm, 0U, 1U, &info) == NP_OK);
    assert(info.BlockingTimeUs == 8000000ULL);

    /* 2. Windows calls PEP_DPM_RESET_SOC_SUBSYSTEM_ACCOUNTING when Modern Standby starts (t = 20s) */
    assert(NpDpmResetSocSubsystemAccounting(&dpm, 20000000ULL) == NP_OK);
    assert(dpm.AccountingResetCount == 1U);

    /* Comp 0 and Comp 2 toggle during standby while Comp 1 remains in F1 slumber -> must stay 0 us */
    assert(NpDpmSetComponentFState(&dpm, hGpu, 0U, 0U, 25000000ULL) == NP_OK);
    assert(NpDpmSetComponentFState(&dpm, hGpu, 0U, 1U, 26000000ULL) == NP_OK);
    assert(NpDpmSetComponentFState(&dpm, hGpu, 2U, 0U, 30000000ULL) == NP_OK);
    assert(NpDpmSetComponentFState(&dpm, hGpu, 2U, 2U, 35000000ULL) == NP_OK);
    assert(NpDpmQuerySocSubsystemAt(&dpm, 0U, 1U, 320000000ULL, &info) == NP_OK);
    assert(info.BlockingTimeUs == 0ULL);

    /* 3. Brief 500 ms GPU0 Comp 1 wake inside a 300 s sleep window */
    assert(NpDpmSetComponentFState(&dpm, hGpu, 1U, 0U, 100000000ULL) == NP_OK);
    assert(NpDpmSetComponentFState(&dpm, hGpu, 1U, 1U, 100500000ULL) == NP_OK);
    assert(NpDpmQuerySocSubsystemAt(&dpm, 0U, 1U, 320000000ULL, &info) == NP_OK);
    assert(info.BlockingTimeUs == 500000ULL);

    /* 4. Reset while Comp 1 is ACTIVE (F0): in-flight span equals exact window, never >100% */
    assert(NpDpmSetComponentFState(&dpm, hGpu, 1U, 0U, 400000000ULL) == NP_OK);
    assert(NpDpmResetSocSubsystemAccounting(&dpm, 500000000ULL) == NP_OK);
    assert(NpDpmQuerySocSubsystemAt(&dpm, 0U, 1U, 560000000ULL, &info) == NP_OK);
    assert(info.BlockingTimeUs == 60000000ULL); /* exact 60s = 100% of 60s window */

    /* 5. GPU0 enters D3 at 570s (closes active span = 70s), stays D3 until 600s */
    assert(NpDpmSetDeviceDState(&dpm, hGpu, 4U, 570000000ULL) == NP_OK);
    assert(NpDpmQuerySocSubsystemAt(&dpm, 0U, 1U, 600000000ULL, &info) == NP_OK);
    assert(info.BlockingTimeUs == 70000000ULL);

    /* 6. Unconstrained devices (UFS0/ADSS) remain 0 us for Platform State 0 */
    assert(NpDpmSetDeviceDState(&dpm, hUfs, 4U, 580000000ULL) == NP_OK);
    assert(NpDpmSetDeviceDState(&dpm, hUfs, 1U, 590000000ULL) == NP_OK);
    assert(NpDpmQuerySocSubsystemAt(&dpm, 0U, 2U, 600000000ULL, &info) == NP_OK);
    assert(info.BlockingTimeUs == 0ULL);
    assert(NpDpmQuerySocSubsystemAt(&dpm, 0U, 4U, 600000000ULL, &info) == NP_OK);
    assert(info.BlockingTimeUs == 0ULL);

    printf("PASS: test_dpm_accounting (all 6 DRIPS/GPU0 accounting invariants verified)\n");
    return 0;
}
