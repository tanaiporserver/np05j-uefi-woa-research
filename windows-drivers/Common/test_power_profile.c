/*
 * test_power_profile.c — Host GCC ASan/UBSan Unit Tests for Native SM8750 ("sun") Power Profile Controller
 *
 * Build & run:
 *   gcc -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror \
 *       windows-drivers/Common/test_power_profile.c -o /tmp/test_power_profile && /tmp/test_power_profile
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "Np05jPowerProfile.h"
#include "../Np05jUnifiedThermalGov/core/ThermalPepArbiter.h"

static uint32_t gTestsRun = 0U;
static uint32_t gTestsFailed = 0U;

#define CHECK(cond) do { \
    gTestsRun++; \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        gTestsFailed++; \
    } \
} while (0)

static void test_abi_and_ioctls(void)
{
    CHECK(sizeof(NP05J_POWER_PROFILE_MSG) == 64U);
    CHECK(sizeof(NP05J_PEP_SET_PROFILE_REQ) == 16U);
    CHECK(sizeof(NP05J_PEP_POWER_PROFILE_STATUS) == 96U);
    CHECK(sizeof(NP05J_PEP_KEP5_AEOB_STATS) == 128U);
    CHECK(sizeof(NP05J_GPU_CLAMP_STATS) == 64U);
    CHECK(sizeof(NP05J_KEP5_MAILBOX) == 32U);
    CHECK(IOCTL_NP05J_PEP_SET_POWER_PROFILE == 0x0022220CU);
    CHECK(IOCTL_NP05J_PEP_GET_POWER_PROFILE == 0x00222210U);
    CHECK(IOCTL_NP05J_PEP_GET_KEP5_AEOB == 0x00222214U);
    CHECK(IOCTL_NP05J_GET_GPU_CLAMP_STATS == 0x00222024U);
    CHECK(NP05J_PWR_PROF_ECO == 0);
    CHECK(NP05J_PWR_PROF_BALANCED == 1);
    CHECK(NP05J_PWR_PROF_RISE == 2);
    CHECK(NP05J_PWR_PROF_DIABLO == 3);
    CHECK(NP05J_PWR_SRC_WINSLIDER == 0);
    CHECK(NP05J_PWR_SRC_MANUAL_LOCK == 1);
    CHECK(NP05J_PWR_SRC_GAME_SWITCH == 2);
}

static void test_arbitration_precedence(void)
{
    NP05J_POWER_ARB_INPUT in;
    NP05J_POWER_ARB_OUTPUT out;

    /* 1. WinSlider mapping across all PO_EFFECTIVE_POWER_MODE V2 values (EnergySaver OFF) */
    memset(&in, 0, sizeof(in));
    in.WinEffectiveMode = NP05J_WIN_EPM_BATTERY_SAVER;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.ActiveSource == NP05J_PWR_SRC_WINSLIDER);
    CHECK(out.EffectiveProfile == NP05J_PWR_PROF_ECO);
    CHECK(out.LockIntSteerNoPark == 1U);

    in.WinEffectiveMode = NP05J_WIN_EPM_BETTER_BATTERY;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.EffectiveProfile == NP05J_PWR_PROF_ECO);

    in.WinEffectiveMode = NP05J_WIN_EPM_BALANCED;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.EffectiveProfile == NP05J_PWR_PROF_BALANCED);

    in.WinEffectiveMode = NP05J_WIN_EPM_HIGH_PERF;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.EffectiveProfile == NP05J_PWR_PROF_RISE);

    in.WinEffectiveMode = NP05J_WIN_EPM_MAX_PERF;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.EffectiveProfile == NP05J_PWR_PROF_RISE);

    in.WinEffectiveMode = NP05J_WIN_EPM_GAME_MODE;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.EffectiveProfile == NP05J_PWR_PROF_RISE);

    in.WinEffectiveMode = NP05J_WIN_EPM_MIXED_REALITY;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.EffectiveProfile == NP05J_PWR_PROF_RISE);

    /* 2. EnergySaver ON forces Eco in WinSlider Auto mode even if slider reports HighPerf */
    in.WinEffectiveMode = NP05J_WIN_EPM_HIGH_PERF;
    in.EnergySaverOn = 1U;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.ActiveSource == NP05J_PWR_SRC_WINSLIDER);
    CHECK(out.EffectiveProfile == NP05J_PWR_PROF_ECO);

    /* 3. ManualLock beats WinSlider + EnergySaver */
    in.ManualLockActive = 1U;
    in.ManualProfile = NP05J_PWR_PROF_RISE;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.ActiveSource == NP05J_PWR_SRC_MANUAL_LOCK);
    CHECK(out.EffectiveProfile == NP05J_PWR_PROF_RISE);

    in.ManualProfile = NP05J_PWR_PROF_DIABLO;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.ActiveSource == NP05J_PWR_SRC_MANUAL_LOCK);
    CHECK(out.EffectiveProfile == NP05J_PWR_PROF_DIABLO);

    in.ManualProfile = NP05J_PWR_PROF_ECO;
    in.EnergySaverOn = 0U;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.ActiveSource == NP05J_PWR_SRC_MANUAL_LOCK);
    CHECK(out.EffectiveProfile == NP05J_PWR_PROF_ECO);

    /* 4. Red Game Switch (NUBI0504) beats ManualLock AND WinSlider */
    in.GameSwitchActive = 1U;
    in.GameSwitchProfile = NP05J_PWR_PROF_DIABLO;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.ActiveSource == NP05J_PWR_SRC_GAME_SWITCH);
    CHECK(out.EffectiveProfile == NP05J_PWR_PROF_DIABLO);

    in.GameSwitchProfile = NP05J_PWR_PROF_RISE;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.ActiveSource == NP05J_PWR_SRC_GAME_SWITCH);
    CHECK(out.EffectiveProfile == NP05J_PWR_PROF_RISE);

    /* Releasing GameSwitch falls back to ManualLock, releasing ManualLock falls back to WinSlider */
    in.GameSwitchActive = 0U;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.ActiveSource == NP05J_PWR_SRC_MANUAL_LOCK);
    CHECK(out.EffectiveProfile == NP05J_PWR_PROF_ECO);

    in.ManualLockActive = 0U;
    in.WinEffectiveMode = NP05J_WIN_EPM_BALANCED;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.ActiveSource == NP05J_PWR_SRC_WINSLIDER);
    CHECK(out.EffectiveProfile == NP05J_PWR_PROF_BALANCED);
}

static void test_ac_dc_and_eco_ddr_ceilings(void)
{
    NP05J_SUN_PROFILE_BOUNDS b;
    uint32_t ddr = 0U, shub = 0U;
    uint32_t capMhz = 0U, floorMhz = 0U, appliedMhz = 0U;

    /* Eco AC */
    Np05jGetSunProfileBounds(NP05J_PWR_PROF_ECO, 0U, 0U, &b);
    CHECK(b.Dom0FloorPct == 0U && b.Dom0CapPct == 70U && b.Dom0MaxMhz == 2496U);
    CHECK(b.Dom1FloorPct == 0U && b.Dom1CapPct == 55U && b.Dom1MaxMhz == 2572U);
    CHECK(b.GpuFreqMinPstate == 3U && b.GpuFreqMaxPstate == 8U);
    CHECK(b.GpuBwMinPstate == 4U && b.GpuBwMaxPstate == 10U);
    CHECK(b.Mc0MinMhz == 547U && b.Mc0MaxMhz == 3187U);
    CHECK(b.Sh0MinMhz == 350U && b.Sh0MaxMhz == 806U);
    CHECK(b.SkinThreshDeciC[0] == 410 && b.SkinCapPct[0] == 80U);
    CHECK(b.SkinThreshDeciC[1] == 440 && b.SkinCapPct[1] == 65U);
    CHECK(b.SkinThreshDeciC[2] == 470 && b.SkinCapPct[2] == 50U);

    Np05jClampDdrShubMhz(4761U, 1211U, b.Mc0MinMhz, b.Mc0MaxMhz, b.Sh0MinMhz, b.Sh0MaxMhz, 0U, &ddr, &shub);
    CHECK(ddr == 3187U && shub == 806U);

    appliedMhz = Np05jApplyCpuDomainBoundsMhz(3532U, 384U, 3532U, 100U, b.Dom0CapPct, b.Dom0MaxMhz, b.Dom0FloorPct, 0U, 20U, 0U, 75U, &capMhz, &floorMhz);
    CHECK(appliedMhz == 2496U && capMhz == 2496U && floorMhz == 384U);

    appliedMhz = Np05jApplyCpuDomainBoundsMhz(4320U, 614U, 4320U, 100U, b.Dom1CapPct, b.Dom1MaxMhz, b.Dom1FloorPct, 0U, 0U, 0U, 65U, &capMhz, &floorMhz);
    CHECK(appliedMhz == 2572U && capMhz == 2572U && floorMhz == 614U);

    /* Eco DC */
    Np05jGetSunProfileBounds(NP05J_PWR_PROF_ECO, 1U, 0U, &b);
    CHECK(b.Dom0MaxMhz == 2092U && b.Dom1MaxMhz == 2035U);
    CHECK(b.GpuFreqMinPstate == 4U && b.GpuFreqMaxPstate == 8U);
    CHECK(b.GpuBwMinPstate == 4U && b.GpuBwMaxPstate == 10U);
    CHECK(b.Mc0MinMhz == 547U && b.Mc0MaxMhz == 2736U);
    CHECK(b.Sh0MinMhz == 350U && b.Sh0MaxMhz == 806U);

    Np05jClampDdrShubMhz(4761U, 1211U, b.Mc0MinMhz, b.Mc0MaxMhz, b.Sh0MinMhz, b.Sh0MaxMhz, 0U, &ddr, &shub);
    CHECK(ddr == 2736U && shub == 806U);

    appliedMhz = Np05jApplyCpuDomainBoundsMhz(3532U, 384U, 3532U, 100U, b.Dom0CapPct, b.Dom0MaxMhz, b.Dom0FloorPct, 0U, 20U, 0U, 75U, &capMhz, &floorMhz);
    CHECK(appliedMhz == 2092U);
    appliedMhz = Np05jApplyCpuDomainBoundsMhz(4320U, 614U, 4320U, 100U, b.Dom1CapPct, b.Dom1MaxMhz, b.Dom1FloorPct, 0U, 0U, 0U, 65U, &capMhz, &floorMhz);
    CHECK(appliedMhz == 2035U);

    /* Balanced AC vs DC (Prime 100% AC / 82% 3648M DC) */
    Np05jGetSunProfileBounds(NP05J_PWR_PROF_BALANCED, 0U, 0U, &b);
    CHECK(b.Dom0CapPct == 100U && b.Dom1CapPct == 100U && b.Dom1MaxMhz == 4320U);
    CHECK(b.GpuFreqMinPstate == 0U && b.GpuFreqMaxPstate == 8U);
    CHECK(b.GpuBwMinPstate == 0U && b.GpuBwMaxPstate == 10U);
    CHECK(b.Mc0MinMhz == 547U && b.Mc0MaxMhz == 4761U);
    CHECK(b.Sh0MinMhz == 350U && b.Sh0MaxMhz == 1211U);

    Np05jGetSunProfileBounds(NP05J_PWR_PROF_BALANCED, 1U, 0U, &b);
    CHECK(b.Dom0CapPct == 100U && b.Dom1CapPct == 82U && b.Dom1MaxMhz == 3648U);
    CHECK(b.GpuFreqMinPstate == 0U && b.GpuFreqMaxPstate == 8U);
    appliedMhz = Np05jApplyCpuDomainBoundsMhz(4320U, 614U, 4320U, 100U, b.Dom1CapPct, b.Dom1MaxMhz, b.Dom1FloorPct, 0U, 0U, 0U, 65U, &capMhz, &floorMhz);
    CHECK(appliedMhz == 3648U);

    /* Rise AC vs DC */
    Np05jGetSunProfileBounds(NP05J_PWR_PROF_RISE, 0U, 0U, &b);
    CHECK(b.Dom0FloorPct == 25U && b.Dom1FloorPct == 25U);
    CHECK(b.GpuFreqMinPstate == 0U && b.GpuFreqMaxPstate == 5U);
    CHECK(b.GpuBwMinPstate == 0U && b.GpuBwMaxPstate == 5U);
    CHECK(b.Mc0MinMhz == 2092U && b.Mc0MaxMhz == 4761U);
    CHECK(b.Sh0MinMhz == 600U && b.Sh0MaxMhz == 1211U);
    Np05jClampDdrShubMhz(547U, 350U, b.Mc0MinMhz, b.Mc0MaxMhz, b.Sh0MinMhz, b.Sh0MaxMhz, 0U, &ddr, &shub);
    CHECK(ddr == 2092U && shub == 600U);

    Np05jGetSunProfileBounds(NP05J_PWR_PROF_RISE, 1U, 0U, &b);
    CHECK(b.Dom0FloorPct == 15U && b.Dom1FloorPct == 10U);
    CHECK(b.Mc0MinMhz == 1555U && b.Sh0MinMhz == 533U);
    Np05jClampDdrShubMhz(547U, 350U, b.Mc0MinMhz, b.Mc0MaxMhz, b.Sh0MinMhz, b.Sh0MaxMhz, 0U, &ddr, &shub);
    CHECK(ddr == 1555U && shub == 533U);

    /* Diablo AC & DC */
    Np05jGetSunProfileBounds(NP05J_PWR_PROF_DIABLO, 0U, 0U, &b);
    CHECK(b.Dom0FloorPct == 65U && b.Dom1FloorPct == 65U);
    CHECK(b.GpuFreqMinPstate == 0U && b.GpuFreqMaxPstate == 4U);
    CHECK(b.GpuBwMinPstate == 0U && b.GpuBwMaxPstate == 2U);
    CHECK(b.Mc0MinMhz == 3686U && b.Mc0MaxMhz == 4761U);
    CHECK(b.Sh0MinMhz == 933U && b.Sh0MaxMhz == 1211U);
    Np05jClampDdrShubMhz(1353U, 533U, b.Mc0MinMhz, b.Mc0MaxMhz, b.Sh0MinMhz, b.Sh0MaxMhz, 0U, &ddr, &shub);
    CHECK(ddr == 3686U && shub == 933U);

    /* Thermal throttle safety beats Diablo 65% floor */
    appliedMhz = Np05jApplyCpuDomainBoundsMhz(3532U, 384U, 3532U, 50U, b.Dom0CapPct, b.Dom0MaxMhz, b.Dom0FloorPct, 0U, 20U, 0U, 75U, &capMhz, &floorMhz);
    CHECK(floorMhz <= capMhz && appliedMhz == capMhz);
}

static void test_display_off_and_gunyah_el2_invariants(void)
{
    for (uint32_t prof = 0U; prof < NP05J_PWR_PROF_COUNT; prof++) {
        for (uint32_t dc = 0U; dc <= 1U; dc++) {
            NP05J_POWER_ARB_INPUT in;
            NP05J_POWER_ARB_OUTPUT out;
            NP05J_POWER_PROFILE_MSG msg;
            uint32_t ddr = 0U, shub = 0U, capMhz = 0U, floorMhz = 0U;
            uint32_t fMin = 99U, fMax = 99U, bMin = 99U, bMax = 99U;

            memset(&in, 0, sizeof(in));
            in.ManualLockActive = 1U;
            in.ManualProfile = prof;
            in.GameSwitchActive = (prof == NP05J_PWR_PROF_DIABLO) ? 1U : 0U;
            in.GameSwitchProfile = NP05J_PWR_PROF_DIABLO;
            in.IsDcPower = dc;
            in.DisplayOff = 1U;
            in.LockIntSteerNoPark = 0U; /* Attempt to clear must be ignored! */

            Np05jPowerProfileArbitrate(&in, &out);
            /* Gunyah EL2 invariant MUST stay locked = 1 */
            CHECK(out.LockIntSteerNoPark == 1U);
            /* Display-OFF overrides ALL profiles (including GameSwitch Diablo!) */
            CHECK(out.Bounds.Dom0FloorPct == 0U && out.Bounds.Dom0CapPct <= 20U);
            CHECK(out.Bounds.Dom1FloorPct == 0U && out.Bounds.Dom1CapPct == 0U);
            CHECK(out.Bounds.Mc0MinMhz == 547U && out.Bounds.Mc0MaxMhz == 547U);
            CHECK(out.Bounds.Sh0MinMhz == 350U && out.Bounds.Sh0MaxMhz == 350U);
            CHECK(out.Bounds.GpuFreqMinPstate == 6U && out.Bounds.GpuFreqMaxPstate == 7U);
            CHECK(out.Bounds.GpuBwMinPstate == 8U && out.Bounds.GpuBwMaxPstate == 9U);

            Np05jClampDdrShubMhz(4761U, 1211U, out.Bounds.Mc0MinMhz, out.Bounds.Mc0MaxMhz,
                                 out.Bounds.Sh0MinMhz, out.Bounds.Sh0MaxMhz, 1U, &ddr, &shub);
            CHECK(ddr == 547U && shub == 350U);

            uint32_t dom0Mhz = Np05jApplyCpuDomainBoundsMhz(
                3532U, 384U, 3532U, 100U, 100U, 3532U, 65U, 1U, 20U, 0U, 75U, &capMhz, &floorMhz);
            CHECK(floorMhz == 384U && dom0Mhz == 384U + ((3532U - 384U) * 20U) / 100U);

            uint32_t dom1Mhz = Np05jApplyCpuDomainBoundsMhz(
                4320U, 614U, 4320U, 100U, 100U, 4320U, 65U, 1U, 0U, 0U, 65U, &capMhz, &floorMhz);
            CHECK(floorMhz == 614U && dom1Mhz == 614U);

            Np05jComposeGpuClamps(prof, dc, 1U, 0U, 0U, &fMin, &fMax, &bMin, &bMax);
            CHECK(fMin == 6U && fMax == 7U);
            CHECK(bMin == 8U && bMax == 9U);

            Np05jFillPowerProfileMsg(&out, 42U, NP05J_WIN_EPM_BALANCED, 0U, 1013U, 614U, &msg);
            CHECK(msg.Version == NP05J_POWER_PROFILE_VERSION);
            CHECK(msg.StructSize == 64U);
            CHECK((msg.Flags & NP05J_POWER_FLAG_LOCK_NO_PARK) != 0U);
            CHECK((msg.Flags & NP05J_POWER_FLAG_KEP5_ACTIVE) == 0U);
        }
    }
}

static void test_kep5_mailbox_and_unlock_arbitration(void)
{
    NP05J_KEP5_MAILBOX mbx;
    NP05J_POWER_ARB_INPUT in;
    NP05J_POWER_ARB_OUTPUT out;
    NP05J_POWER_PROFILE_MSG msg;

    /* 1. Valid KEP5 mailbox with GIC pre-mask armed */
    memset(&mbx, 0, sizeof(mbx));
    mbx.Magic       = NP05J_KEP5_MAGIC;
    mbx.Version     = NP05J_KEP5_VERSION;
    mbx.Flags       = NP05J_KEP5_FLAG_GIC_PREMASK_ARMED | NP05J_KEP5_FLAG_OSC_PARKING_ON | NP05J_KEP5_FLAG_GICD_QUIESCED;
    mbx.ShellSz     = 944U;
    mbx.WinloadBase = 0xFFFFF80012345000ULL;
    mbx.XorCheck    = Np05jKep5ComputeXor(&mbx);
    CHECK(Np05jKep5ValidateMailbox(&mbx) == 1U);
    CHECK(Np05jKep5IsGicPremaskArmed(&mbx) == 1U);
    CHECK(Np05jKep5ResolveActive(1U, NP05J_KEP5_OVERRIDE_AUTO) == 1U);
    CHECK(Np05jKep5ResolveActive(1U, NP05J_KEP5_OVERRIDE_FORCE_LOCK) == 0U);
    CHECK(Np05jKep5ResolveActive(0U, NP05J_KEP5_OVERRIDE_FORCE_UNLOCK) == 1U);
    CHECK(Np05jKep5ResolveActive(0U, NP05J_KEP5_OVERRIDE_AUTO) == 0U);

    /* 2. Corrupt XOR / wrong magic / wrong version / missing ARMED flag -> fail-closed */
    mbx.XorCheck ^= 1U;
    CHECK(Np05jKep5ValidateMailbox(&mbx) == 0U);
    CHECK(Np05jKep5IsGicPremaskArmed(&mbx) == 0U);

    mbx.XorCheck = Np05jKep5ComputeXor(&mbx);
    mbx.Magic = 0x3450454BU; /* "KEP4" */
    mbx.XorCheck = Np05jKep5ComputeXor(&mbx);
    CHECK(Np05jKep5ValidateMailbox(&mbx) == 0U);

    mbx.Magic = NP05J_KEP5_MAGIC;
    mbx.Version = 2U;
    mbx.XorCheck = Np05jKep5ComputeXor(&mbx);
    CHECK(Np05jKep5ValidateMailbox(&mbx) == 0U);

    mbx.Version = NP05J_KEP5_VERSION;
    mbx.Flags = NP05J_KEP5_FLAG_OSC_PARKING_ON; /* ARMED bit missing */
    mbx.XorCheck = Np05jKep5ComputeXor(&mbx);
    CHECK(Np05jKep5ValidateMailbox(&mbx) == 1U);
    CHECK(Np05jKep5IsGicPremaskArmed(&mbx) == 0U);

    /* 3. PowerProfile arbitration: fail-closed when Kep5AntiVgicActive==0, unlocked when ==1 */
    memset(&in, 0, sizeof(in));
    in.WinEffectiveMode = NP05J_WIN_EPM_BALANCED;
    in.Kep5AntiVgicActive = 0U;
    in.LockIntSteerNoPark = 0U;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.Kep5AntiVgicActive == 0U);
    CHECK(out.LockIntSteerNoPark == 1U);
    Np05jFillPowerProfileMsg(&out, 1U, in.WinEffectiveMode, 0U, 0U, 0U, &msg);
    CHECK((msg.Flags & NP05J_POWER_FLAG_LOCK_NO_PARK) != 0U);
    CHECK((msg.Flags & NP05J_POWER_FLAG_KEP5_ACTIVE) == 0U);

    in.Kep5AntiVgicActive = 1U;
    in.LockIntSteerNoPark = 0U;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.Kep5AntiVgicActive == 1U);
    CHECK(out.LockIntSteerNoPark == 0U);
    Np05jFillPowerProfileMsg(&out, 2U, in.WinEffectiveMode, 0U, 0U, 0U, &msg);
    CHECK((msg.Flags & NP05J_POWER_FLAG_LOCK_NO_PARK) == 0U);
    CHECK((msg.Flags & NP05J_POWER_FLAG_KEP5_ACTIVE) != 0U);

    /* Force lock overrides Kep5AntiVgicActive */
    in.Kep5AntiVgicActive = 1U;
    in.LockIntSteerNoPark = 1U;
    Np05jPowerProfileArbitrate(&in, &out);
    CHECK(out.Kep5AntiVgicActive == 0U);
    CHECK(out.LockIntSteerNoPark == 1U);
}

static void verify_clamp_plan_exhaustive(uint32_t maxValid)
{
    /* Exhaustively verify EVERY (curMin, curMax) -> (newMin, newMax) transition
     * preserves 0 <= AlgMinClampPstate <= AlgMaxClampPstate <= maxValid at EVERY write step! */
    for (uint32_t curMin = 0U; curMin <= maxValid; curMin++) {
        for (uint32_t curMax = curMin; curMax <= maxValid; curMax++) {
            for (uint32_t newMin = 0U; newMin <= maxValid; newMin++) {
                for (uint32_t newMax = newMin; newMax <= maxValid; newMax++) {
                    NP05J_GPU_CLAMP_WRITE_PLAN plan;
                    uint32_t simMin = curMin;
                    uint32_t simMax = curMax;

                    Np05jPlanGpuClampWrites(curMin, curMax, newMin, newMax, maxValid, &plan);
                    CHECK(plan.Count <= 2U);

                    for (uint32_t k = 0U; k < plan.Count; k++) {
                        if (plan.Ops[k].IsMaxClamp) {
                            simMax = plan.Ops[k].Value;
                        } else {
                            simMin = plan.Ops[k].Value;
                        }
                        /* qcdxkm8480.sys 0x14075d368 / 0x14075d3b0 live invariant */
                        CHECK(simMin <= simMax);
                        CHECK(simMax <= maxValid);
                    }
                    CHECK(simMin == newMin);
                    CHECK(simMax == newMax);
                }
            }
        }
    }

    /* Also verify cold/unknown initial state (0xFFFFFFFF) against EVERY possible hidden stale state */
    for (uint32_t hiddenMin = 0U; hiddenMin <= maxValid; hiddenMin++) {
        for (uint32_t hiddenMax = hiddenMin; hiddenMax <= maxValid; hiddenMax++) {
            for (uint32_t newMin = 0U; newMin <= maxValid; newMin++) {
                for (uint32_t newMax = newMin; newMax <= maxValid; newMax++) {
                    NP05J_GPU_CLAMP_WRITE_PLAN plan;
                    uint32_t simMin = hiddenMin;
                    uint32_t simMax = hiddenMax;

                    Np05jPlanGpuClampWrites(0xFFFFFFFFU, 0xFFFFFFFFU, newMin, newMax, maxValid, &plan);
                    CHECK(plan.Count >= 2U && plan.Count <= 3U);

                    for (uint32_t k = 0U; k < plan.Count; k++) {
                        if (plan.Ops[k].IsMaxClamp) {
                            simMax = plan.Ops[k].Value;
                        } else {
                            simMin = plan.Ops[k].Value;
                        }
                        CHECK(simMin <= simMax);
                        CHECK(simMax <= maxValid);
                    }
                    CHECK(simMin == newMin);
                    CHECK(simMax == newMax);
                }
            }
        }
    }
}

static void test_gpu_clamp_ordering_and_boundaries(void)
{
    NP05J_GPU_CLAMP_WRITE_PLAN plan;
    uint32_t fMin = 0U, fMax = 0U, bMin = 0U, bMax = 0U;

    /* Raising perf: Eco BW [P4..P10] -> Diablo BW [P0..P2]: MUST write Min=0 FIRST, then Max=2 */
    Np05jPlanGpuClampWrites(4U, 10U, 0U, 2U, NP05J_GPU_BW_MAX_VALID_PSTATE, &plan);
    CHECK(plan.Count == 2U);
    CHECK(plan.Ops[0].IsMaxClamp == 0U && plan.Ops[0].Value == 0U);
    CHECK(plan.Ops[1].IsMaxClamp == 1U && plan.Ops[1].Value == 2U);

    /* Lowering perf: Diablo BW [P0..P2] -> Eco BW [P4..P10]: MUST write Max=10 FIRST, then Min=4 */
    Np05jPlanGpuClampWrites(0U, 2U, 4U, 10U, NP05J_GPU_BW_MAX_VALID_PSTATE, &plan);
    CHECK(plan.Count == 2U);
    CHECK(plan.Ops[0].IsMaxClamp == 1U && plan.Ops[0].Value == 10U);
    CHECK(plan.Ops[1].IsMaxClamp == 0U && plan.Ops[1].Value == 4U);

    /* Lowering to Display-OFF: Diablo BW [P0..P2] -> [P9..P10]: MUST write Max=10 FIRST, then Min=9 */
    Np05jPlanGpuClampWrites(0U, 2U, 9U, 10U, NP05J_GPU_BW_MAX_VALID_PSTATE, &plan);
    CHECK(plan.Count == 2U);
    CHECK(plan.Ops[0].IsMaxClamp == 1U && plan.Ops[0].Value == 10U);
    CHECK(plan.Ops[1].IsMaxClamp == 0U && plan.Ops[1].Value == 9U);

    /* Thermal clamping smoothly reaches P7 (222 MHz) and P8 (160 MHz), never forbidden zero-freq P9 (Freq) or P11 (BW) */
    Np05jComposeGpuClamps(NP05J_PWR_PROF_ECO, 1U, 0U, 0U, 7U, &fMin, &fMax, &bMin, &bMax);
    CHECK(fMin == 7U && fMax == 8U);
    Np05jComposeGpuClamps(NP05J_PWR_PROF_ECO, 1U, 0U, 0U, 8U, &fMin, &fMax, &bMin, &bMax);
    CHECK(fMin == 8U && fMax == 8U);
    Np05jComposeGpuClamps(NP05J_PWR_PROF_DIABLO, 0U, 0U, 0U, 9U, &fMin, &fMax, &bMin, &bMax);
    CHECK(fMin == 8U && fMax == 8U);
    CHECK(bMin == 0U && bMax == 2U);

    /* BCL relaxes Diablo floor on both Freq (down to P8=160M) and BW (down to P10=800MB/s) and enforces safe ceilings */
    Np05jComposeGpuClamps(NP05J_PWR_PROF_DIABLO, 1U, 0U, 1U, 0U, &fMin, &fMax, &bMin, &bMax);
    CHECK(fMin == 3U && fMax == 8U);
    CHECK(bMin == 4U && bMax == 10U);

    /* Exhaustive formal proof across all valid Freq [0..8] and BW [0..10] transitions */
    verify_clamp_plan_exhaustive(NP05J_GPU_FREQ_MAX_VALID_PSTATE);
    verify_clamp_plan_exhaustive(NP05J_GPU_BW_MAX_VALID_PSTATE);

    /* Frequency & BW lookup tables match ma_107.bin Option A (P0..P8 active, P9=0 forbidden) */
    CHECK(NP05J_GPU_FREQ_MAX_VALID_PSTATE == 8U);
    CHECK(Np05jGpuFreqPstateToMhz(0U) == 1100U);
    CHECK(Np05jGpuFreqPstateToMhz(1U) == 967U);
    CHECK(Np05jGpuFreqPstateToMhz(2U) == 900U);
    CHECK(Np05jGpuFreqPstateToMhz(3U) == 832U);
    CHECK(Np05jGpuFreqPstateToMhz(4U) == 660U);
    CHECK(Np05jGpuFreqPstateToMhz(5U) == 443U);
    CHECK(Np05jGpuFreqPstateToMhz(6U) == 342U);
    CHECK(Np05jGpuFreqPstateToMhz(7U) == 222U);
    CHECK(Np05jGpuFreqPstateToMhz(8U) == 160U);
    CHECK(Np05jGpuFreqPstateToMhz(9U) == 0U);
    CHECK(Np05jGpuBwPstateToMbs(0U) == 19046U);
    CHECK(Np05jGpuBwPstateToMbs(2U) == 14746U);
    CHECK(Np05jGpuBwPstateToMbs(4U) == 10944U);
    CHECK(Np05jGpuBwPstateToMbs(5U) == 8371U);
    CHECK(Np05jGpuBwPstateToMbs(10U) == 800U);
    CHECK(Np05jGpuBwPstateToMbs(11U) == 0U);
}

static void test_thermal_arbiter_parity(void)
{
    NP05J_THERMAL_PEP_ARBITER arb;
    NP05J_THERMAL_SAMPLE smp;
    NP05J_THERMAL_POLICY_OUT out;

    NpThermalArbiterInit(&arb);
    memset(&smp, 0, sizeof(smp));
    smp.MaxDieDeciC = 500; /* 50 C cool die */
    smp.SkinDeciC   = 350; /* 35 C cool skin */
    smp.BattDeciC   = 320;

    /* Eco: Dom0=0..70%, Dom1=0..55% (no 60% vs 85% drift!) */
    NpThermalArbiterSetProfile(&arb, NP05J_PROFILE_ECO);
    NpThermalArbiterSetPowerSource(&arb, false);
    NpThermalArbiterEvaluate(&arb, &smp, false, false, &out);
    CHECK(out.PerfFloorPct == 0U && out.PerfCapPct == 70U);
    CHECK(out.PrimeFloorPct == 0U && out.PrimeCapPct == 55U);

    /* Eco Skin Cap: 41/44/47 C -> 80/65/50% */
    smp.SkinDeciC = 440;
    NpThermalArbiterEvaluate(&arb, &smp, false, false, &out);
    CHECK(out.PerfCapPct == 65U && out.PrimeCapPct == 55U);
    smp.SkinDeciC = 470;
    NpThermalArbiterEvaluate(&arb, &smp, false, false, &out);
    CHECK(out.PerfCapPct == 50U && out.PrimeCapPct == 50U);

    /* Balanced AC vs DC (Prime 100% AC, 82% DC) + Skin 43/47/50 -> 90/75/60% */
    smp.SkinDeciC = 350;
    NpThermalArbiterSetProfile(&arb, NP05J_PROFILE_BALANCED);
    NpThermalArbiterSetPowerSource(&arb, false);
    NpThermalArbiterEvaluate(&arb, &smp, false, false, &out);
    CHECK(out.PerfCapPct == 100U && out.PrimeCapPct == 100U);
    NpThermalArbiterSetPowerSource(&arb, true);
    NpThermalArbiterEvaluate(&arb, &smp, false, false, &out);
    CHECK(out.PerfCapPct == 100U && out.PrimeCapPct == 82U);
    smp.SkinDeciC = 430;
    NpThermalArbiterSetPowerSource(&arb, false);
    NpThermalArbiterEvaluate(&arb, &smp, false, false, &out);
    CHECK(out.PerfCapPct == 90U && out.PrimeCapPct == 90U);
    smp.SkinDeciC = 500;
    NpThermalArbiterEvaluate(&arb, &smp, false, false, &out);
    CHECK(out.PerfCapPct == 60U && out.PrimeCapPct == 60U);

    /* Rise AC vs DC floors + Skin 45/48/51 -> 92/80/65% */
    smp.SkinDeciC = 350;
    NpThermalArbiterSetProfile(&arb, NP05J_PROFILE_RISE);
    NpThermalArbiterSetPowerSource(&arb, false);
    NpThermalArbiterEvaluate(&arb, &smp, false, false, &out);
    CHECK(out.PerfFloorPct == 25U && out.PrimeFloorPct == 25U && out.PerfCapPct == 100U);
    NpThermalArbiterSetPowerSource(&arb, true);
    NpThermalArbiterEvaluate(&arb, &smp, false, false, &out);
    CHECK(out.PerfFloorPct == 15U && out.PrimeFloorPct == 10U);
    smp.SkinDeciC = 480;
    NpThermalArbiterEvaluate(&arb, &smp, false, false, &out);
    CHECK(out.PerfCapPct == 80U && out.PrimeCapPct == 80U);

    /* Diablo floors 65% + Skin 47/50/52 -> 95/85/70% + Display-OFF override <=20%/0% */
    smp.SkinDeciC = 350;
    NpThermalArbiterSetProfile(&arb, NP05J_PROFILE_DIABLO);
    NpThermalArbiterSetPowerSource(&arb, false);
    NpThermalArbiterEvaluate(&arb, &smp, false, false, &out);
    CHECK(out.PerfFloorPct == 65U && out.PrimeFloorPct == 65U && out.PerfCapPct == 100U);
    smp.SkinDeciC = 520;
    NpThermalArbiterEvaluate(&arb, &smp, false, false, &out);
    CHECK(out.PerfCapPct == 70U && out.PrimeCapPct == 70U);

    NpThermalArbiterEvaluate(&arb, &smp, false, true, &out);
    CHECK(out.PerfFloorPct == 0U && out.PrimeFloorPct == 0U);
    CHECK(out.PerfCapPct == 20U && out.PrimeCapPct == 0U);
}

int main(void)
{
    test_abi_and_ioctls();
    test_arbitration_precedence();
    test_ac_dc_and_eco_ddr_ceilings();
    test_display_off_and_gunyah_el2_invariants();
    test_kep5_mailbox_and_unlock_arbitration();
    test_gpu_clamp_ordering_and_boundaries();
    test_thermal_arbiter_parity();

    printf("[NP05J PowerProfile Unit Tests] assertions=%u failed=%u\n", gTestsRun, gTestsFailed);
    return (gTestsFailed == 0U) ? 0 : 1;
}
