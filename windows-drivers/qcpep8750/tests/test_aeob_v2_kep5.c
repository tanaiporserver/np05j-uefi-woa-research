/*
 * test_aeob_v2_kep5.c — Host GCC ASan/UBSan Verification Suite for:
 *   1. AeobParser v2 (real Qualcomm 'AeoB' TLV: SC8380 618 B + SM8750P 1,403 B + embedded mirror)
 *   2. Malformed / truncated / depth-bomb / mutation-fuzzed AeoB inputs + Legacy "AEOB" & ASCII fallback
 *   3. Virtual refcount-tracked SMMU clock vote engine (0 unverified MMIO writes)
 *   4. Np05jXpuGuard FDT_MAILBOX (0x819F5000..0x819F6000) RO-only allowance
 *   5. KEP5 mailbox XOR/magic/flags validation + PpmIdlePerf fail-closed & asymmetric core parking
 *
 * Build & run:
 *   gcc -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror \
 *       -Iwindows-drivers/qcpep8750/include -Iwindows-drivers/qcpep8750/core -Iwindows-drivers/Common \
 *       windows-drivers/qcpep8750/tests/test_aeob_v2_kep5.c \
 *       windows-drivers/qcpep8750/core/AeobParser.c \
 *       windows-drivers/qcpep8750/core/Np05jXpuGuard.c \
 *       windows-drivers/qcpep8750/core/PpmIdlePerf.c \
 *       -o /tmp/test_aeob_v2_kep5 && /tmp/test_aeob_v2_kep5
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "AeobParser.h"
#include "Np05jXpuGuard.h"
#include "PpmIdlePerf.h"
#include "Np05jPowerProfile.h"

static uint32_t gRun = 0U;
static uint32_t gFail = 0U;

#define CHECK(cond) do { \
    gRun++; \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        gFail++; \
    } \
} while (0)

static uint8_t *load_file(const char *path, uint32_t *outLen) {
    FILE *f = fopen(path, "rb");
    long sz;
    uint8_t *buf;
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    sz = ftell(f);
    if (sz <= 0 || sz > 65536L) { fclose(f); return NULL; }
    rewind(f);
    buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1U, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return NULL; }
    fclose(f);
    *outLen = (uint32_t)sz;
    return buf;
}

static NP05J_AEOB_GRAPH gTestGraph;

static void test_sc8380_ref_smmc(void) {
    const char *refPath =
        "/home/antigravity/.gemini/antigravity-cli/brain/b7ec36df-0644-4693-ade9-0880da452447/scratch/qcsmmu_ref/SMMC.bin";
    uint32_t len = 0U;
    uint8_t *raw = load_file(refPath, &len);
    const NP05J_AEOB_DEVICE *d0, *d1;
    const NP05J_AEOB_FSTATE *fs;
    NP05J_AEOB_TABLE tbl;

    CHECK(raw != NULL);
    if (!raw) return;
    CHECK(len == 618U);
    CHECK(NpAeobParseGraph(&gTestGraph, raw, len) == NP_OK);
    CHECK(gTestGraph.Valid);
    CHECK(gTestGraph.TotalBytes == 618U);
    CHECK(gTestGraph.RootCount == 2U);
    CHECK(gTestGraph.DeviceCount == 2U);

    d0 = NpAeobFindDevice(&gTestGraph, "\\_SB.MMU0");
    d1 = NpAeobFindDevice(&gTestGraph, "\\_SB.MMU1");
    CHECK(d0 != NULL && d1 != NULL);
    CHECK(NpAeobFindDevice(&gTestGraph, "\\_sb.mmu0") == d0); /* case-insensitive */
    CHECK(NpAeobFindDevice(&gTestGraph, "MMU1") == d1);       /* leaf suffix */
    CHECK(NpAeobFindDevice(&gTestGraph, "\\_SB.SMMU") == NULL);

    /* MMU0 Comp 0 F0/F1 */
    fs = NpAeobFindFState(&gTestGraph, "\\_SB.MMU0", 0U, 0U);
    CHECK(fs != NULL && fs->ActionCount == 1U);
    if (fs && fs->ActionCount == 1U) {
        CHECK(fs->Actions[0].Kind == NP05J_AEOB_RES_CLOCK);
        CHECK(strcmp(fs->Actions[0].Name, "gcc_hlos1_vote_mmu_tcu_clk") == 0);
        CHECK(fs->Actions[0].Action == NP05J_AEOB_ACTION_VOTE_ON);
    }
    fs = NpAeobFindFState(&gTestGraph, "\\_SB.MMU0", 0U, 1U);
    CHECK(fs != NULL && fs->ActionCount == 1U);
    if (fs && fs->ActionCount == 1U) {
        CHECK(fs->Actions[0].Kind == NP05J_AEOB_RES_CLOCK);
        CHECK(strcmp(fs->Actions[0].Name, "gcc_hlos1_vote_mmu_tcu_clk") == 0);
        CHECK(fs->Actions[0].Action == NP05J_AEOB_ACTION_VOTE_OFF);
    }

    /* MMU1 Comp 0 F0/F1 (verify strict ON and reverse OFF sequence) */
    fs = NpAeobFindFState(&gTestGraph, "\\_SB.MMU1", 0U, 0U);
    CHECK(fs != NULL && fs->ActionCount == 2U);
    if (fs && fs->ActionCount == 2U) {
        CHECK(fs->Actions[0].Kind == NP05J_AEOB_RES_FOOTSWITCH);
        CHECK(strcmp(fs->Actions[0].Name, "gcc_hlos1_vote_gpu_smmu_gds") == 0);
        CHECK(fs->Actions[0].Action == NP05J_AEOB_ACTION_VOTE_ON);
        CHECK(fs->Actions[1].Kind == NP05J_AEOB_RES_CLOCK);
        CHECK(strcmp(fs->Actions[1].Name, "gcc_hlos1_vote_gpu_smmu_clk") == 0);
        CHECK(fs->Actions[1].Action == NP05J_AEOB_ACTION_VOTE_ON);
    }
    fs = NpAeobFindFState(&gTestGraph, "\\_SB.MMU1", 0U, 1U);
    CHECK(fs != NULL && fs->ActionCount == 2U);
    if (fs && fs->ActionCount == 2U) {
        CHECK(fs->Actions[0].Kind == NP05J_AEOB_RES_CLOCK);
        CHECK(strcmp(fs->Actions[0].Name, "gcc_hlos1_vote_gpu_smmu_clk") == 0);
        CHECK(fs->Actions[0].Action == NP05J_AEOB_ACTION_VOTE_OFF);
        CHECK(fs->Actions[1].Kind == NP05J_AEOB_RES_FOOTSWITCH);
        CHECK(strcmp(fs->Actions[1].Name, "gcc_hlos1_vote_gpu_smmu_gds") == 0);
        CHECK(fs->Actions[1].Action == NP05J_AEOB_ACTION_VOTE_OFF);
    }

    /* Verify NpAeobParseBuffer also accepts real 'AeoB' cleanly without stack bloat */
    CHECK(NpAeobParseBuffer(&tbl, raw, len) == NP_OK);
    CHECK(tbl.Valid && tbl.RuleCount == 2U);
    CHECK(strcmp(tbl.Rules[0].SubsysName, "\\_SB.MMU0") == 0);
    CHECK(strcmp(tbl.Rules[1].SubsysName, "\\_SB.MMU1") == 0);

    free(raw);
}

static void test_sm8750_native_smmc_and_vclk(void) {
    const char *natPath = "/home/antigravity/np05j-woa/out/qcsmmu8750_design/SMMC.bin";
    uint32_t len = 0U, embLen = 0U;
    const uint8_t *embBuf = NULL;
    uint8_t *raw = load_file(natPath, &len);
    const NP05J_AEOB_FSTATE *fs;
    NP05J_AEOB_VCLK_TABLE vclk;
    uint32_t newRef = 99U;

    CHECK(raw != NULL);
    if (!raw) return;
    CHECK(len == 1403U);

    /* Embedded fallback MUST match out/qcsmmu8750_design/SMMC.bin byte-for-byte */
    NpAeobGetDefaultSm8750Smmc(&embBuf, &embLen);
    CHECK(embBuf != NULL && embLen == len);
    if (embBuf && embLen == len) {
        CHECK(memcmp(embBuf, raw, len) == 0);
    }

    CHECK(NpAeobParseGraph(&gTestGraph, raw, len) == NP_OK);
    CHECK(gTestGraph.Valid);
    CHECK(gTestGraph.TotalBytes == 1403U);
    CHECK(gTestGraph.RootCount == 3U);
    CHECK(gTestGraph.DeviceCount == 3U);

    CHECK(NpAeobFindDevice(&gTestGraph, "\\_SB.MMU0") != NULL);
    CHECK(NpAeobFindDevice(&gTestGraph, "\\_SB.MMU1") != NULL);
    CHECK(NpAeobFindDevice(&gTestGraph, "\\_SB.SMMU") != NULL);

    /* \_SB.SMMU Comp 0 (APPS_SMMU) */
    fs = NpAeobFindFState(&gTestGraph, "\\_SB.SMMU", 0U, 0U);
    CHECK(fs != NULL && fs->ActionCount == 1U);
    if (fs && fs->ActionCount == 1U) {
        CHECK(fs->Actions[0].Kind == NP05J_AEOB_RES_CLOCK);
        CHECK(strcmp(fs->Actions[0].Name, "gcc_hlos1_vote_mmu_tcu_clk") == 0);
        CHECK(fs->Actions[0].Action == NP05J_AEOB_ACTION_VOTE_ON);
    }

    /* \_SB.SMMU Comp 1 (KGSL_SMMU): F0 power-on order */
    fs = NpAeobFindFState(&gTestGraph, "\\_SB.SMMU", 1U, 0U);
    CHECK(fs != NULL && fs->ActionCount == 3U);
    if (fs && fs->ActionCount == 3U) {
        CHECK(fs->Actions[0].Kind == NP05J_AEOB_RES_FOOTSWITCH);
        CHECK(strcmp(fs->Actions[0].Name, "gpu_cc_cx_gdsc") == 0);
        CHECK(fs->Actions[0].Action == NP05J_AEOB_ACTION_VOTE_ON);
        CHECK(fs->Actions[1].Kind == NP05J_AEOB_RES_CLOCK);
        CHECK(strcmp(fs->Actions[1].Name, "gpu_cc_hlos1_vote_gpu_smmu_clk") == 0);
        CHECK(fs->Actions[1].Action == NP05J_AEOB_ACTION_VOTE_ON);
        CHECK(fs->Actions[2].Kind == NP05J_AEOB_RES_CLOCK);
        CHECK(strcmp(fs->Actions[2].Name, "gcc_hlos1_vote_gpu_smmu_clk") == 0);
        CHECK(fs->Actions[2].Action == NP05J_AEOB_ACTION_VOTE_ON);
    }

    /* \_SB.SMMU Comp 1 (KGSL_SMMU): F1 reverse power-off order */
    fs = NpAeobFindFState(&gTestGraph, "\\_SB.SMMU", 1U, 1U);
    CHECK(fs != NULL && fs->ActionCount == 3U);
    if (fs && fs->ActionCount == 3U) {
        CHECK(fs->Actions[0].Kind == NP05J_AEOB_RES_CLOCK);
        CHECK(strcmp(fs->Actions[0].Name, "gcc_hlos1_vote_gpu_smmu_clk") == 0);
        CHECK(fs->Actions[0].Action == NP05J_AEOB_ACTION_VOTE_OFF);
        CHECK(fs->Actions[1].Kind == NP05J_AEOB_RES_CLOCK);
        CHECK(strcmp(fs->Actions[1].Name, "gpu_cc_hlos1_vote_gpu_smmu_clk") == 0);
        CHECK(fs->Actions[1].Action == NP05J_AEOB_ACTION_VOTE_OFF);
        CHECK(fs->Actions[2].Kind == NP05J_AEOB_RES_FOOTSWITCH);
        CHECK(strcmp(fs->Actions[2].Name, "gpu_cc_cx_gdsc") == 0);
        CHECK(fs->Actions[2].Action == NP05J_AEOB_ACTION_VOTE_OFF);
    }

    /* Virtual refcount-tracked vote engine (0 unverified MMIO writes) */
    NpAeobVclkInit(&vclk);
    CHECK(NpAeobVclkVote(&vclk, NP05J_AEOB_RES_CLOCK, "gcc_hlos1_vote_mmu_tcu_clk", NP05J_AEOB_ACTION_VOTE_ON, &newRef) == NP_OK);
    CHECK(newRef == 1U);
    CHECK(NpAeobVclkVote(&vclk, NP05J_AEOB_RES_CLOCK, "gcc_hlos1_vote_mmu_tcu_clk", NP05J_AEOB_ACTION_VOTE_ON, &newRef) == NP_OK);
    CHECK(newRef == 2U);
    CHECK(NpAeobVclkVote(&vclk, NP05J_AEOB_RES_CLOCK, "gcc_hlos1_vote_mmu_tcu_clk", NP05J_AEOB_ACTION_VOTE_OFF, &newRef) == NP_OK);
    CHECK(newRef == 1U);
    CHECK(NpAeobVclkVote(&vclk, NP05J_AEOB_RES_CLOCK, "gcc_hlos1_vote_mmu_tcu_clk", NP05J_AEOB_ACTION_VOTE_OFF, &newRef) == NP_OK);
    CHECK(newRef == 0U);
    /* Saturating floor at 0 (no underflow!) */
    CHECK(NpAeobVclkVote(&vclk, NP05J_AEOB_RES_CLOCK, "gcc_hlos1_vote_mmu_tcu_clk", NP05J_AEOB_ACTION_VOTE_OFF, &newRef) == NP_OK);
    CHECK(newRef == 0U);
    CHECK(vclk.TotalOnVotes == 2U && vclk.TotalOffVotes == 3U);
    CHECK(NpAeobVclkFind(&vclk, "gcc_hlos1_vote_mmu_tcu_clk") != NULL);
    CHECK(NpAeobVclkVote(&vclk, NP05J_AEOB_RES_CLOCK, "bad_act", 0U, NULL) == NP_ERR_INVAL);

    free(raw);
}

static void test_aeob_malformed_fuzz_and_legacy(void) {
    const uint8_t *embBuf = NULL;
    uint32_t embLen = 0U;
    uint8_t mut[1403];
    uint8_t depthBomb[12 + 4 * 10 + 12];
    uint32_t rng = 0x13572468U;
    NP05J_AEOB_TABLE tbl;
    NP05J_AEOB_RULE rule;

    NpAeobGetDefaultSm8750Smmc(&embBuf, &embLen);
    CHECK(embBuf != NULL && embLen == sizeof(mut));

    /* 1. Null / zero / every strict truncation prefix 0..embLen-1 MUST fail cleanly */
    CHECK(NpAeobParseGraph(&gTestGraph, NULL, 0U) == NP_ERR_INVAL);
    CHECK(NpAeobParseGraph(&gTestGraph, embBuf, 0U) == NP_ERR_INVAL);
    CHECK(NpAeobParseGraph(&gTestGraph, embBuf, 11U) == NP_ERR_INVAL);
    for (uint32_t t = 12U; t < embLen; t += 7U) {
        CHECK(NpAeobParseGraph(&gTestGraph, embBuf, t) == NP_ERR_INVAL);
        CHECK(!gTestGraph.Valid);
    }

    /* 2. Bad magic, bad root_cnt, bad total_sz */
    memcpy(mut, embBuf, embLen);
    mut[0] = 'X';
    CHECK(NpAeobParseGraph(&gTestGraph, mut, embLen) == NP_ERR_INVAL);

    memcpy(mut, embBuf, embLen);
    mut[8] = 0U; /* root_cnt = 0 */
    CHECK(NpAeobParseGraph(&gTestGraph, mut, embLen) == NP_ERR_INVAL);

    memcpy(mut, embBuf, embLen);
    mut[8] = 4U; /* root_cnt mismatch (actual 3) */
    CHECK(NpAeobParseGraph(&gTestGraph, mut, embLen) == NP_ERR_INVAL);

    /* 3. Unterminated string (corrupt NUL terminator of "DEVICE" at offset 26) */
    memcpy(mut, embBuf, embLen);
    mut[26] = '!';
    CHECK(NpAeobParseGraph(&gTestGraph, mut, embLen) == NP_ERR_INVAL);

    /* 4. Unknown TLV type (0x0002) */
    memcpy(mut, embBuf, embLen);
    mut[16] = 0x02U;
    CHECK(NpAeobParseGraph(&gTestGraph, mut, embLen) == NP_ERR_INVAL);

    /* 5. TLV length overrun (0xFFFF) */
    memcpy(mut, embBuf, embLen);
    mut[14] = 0xFFU;
    mut[15] = 0xFFU;
    CHECK(NpAeobParseGraph(&gTestGraph, mut, embLen) == NP_ERR_INVAL);

    /* 6. Recursion depth bomb (> NP05J_AEOB_MAX_DEPTH == 8 nested PKGs) */
    memset(depthBomb, 0, sizeof(depthBomb));
    depthBomb[0] = 'A'; depthBomb[1] = 'e'; depthBomb[2] = 'o'; depthBomb[3] = 'B';
    uint32_t totalSz = (uint32_t)sizeof(depthBomb);
    depthBomb[4] = (uint8_t)(totalSz & 0xFFU);
    depthBomb[5] = (uint8_t)((totalSz >> 8) & 0xFFU);
    depthBomb[8] = 1U; /* root_cnt = 1 */
    uint32_t off = 12U;
    for (uint32_t d = 0U; d < 10U; d++) {
        uint16_t rem = (uint16_t)(totalSz - (off + 4U));
        depthBomb[off + 0U] = 0x03U; depthBomb[off + 1U] = 0x00U; /* PKG */
        depthBomb[off + 2U] = (uint8_t)(rem & 0xFFU);
        depthBomb[off + 3U] = (uint8_t)((rem >> 8) & 0xFFU);
        off += 4U;
    }
    /* Leaf INT (12 B) at depth 11 */
    depthBomb[off + 0U] = 0x00U; depthBomb[off + 1U] = 0x00U;
    depthBomb[off + 2U] = 0x08U; depthBomb[off + 3U] = 0x00U;
    CHECK(NpAeobParseGraph(&gTestGraph, depthBomb, totalSz) == NP_ERR_INVAL);
    CHECK(!gTestGraph.Valid);

    /* 7. Deterministic byte-mutation fuzzing (500 iterations under ASan/UBSan) */
    for (uint32_t iter = 0U; iter < 500U; iter++) {
        memcpy(mut, embBuf, embLen);
        uint32_t flips = 1U + (iter % 5U);
        for (uint32_t f = 0U; f < flips; f++) {
            rng = rng * 1664525U + 1013904223U;
            uint32_t pos = rng % embLen;
            mut[pos] ^= (uint8_t)((rng >> 16) | 1U);
        }
        /* Must NEVER crash / OOB / UB regardless of return value */
        (void)NpAeobParseGraph(&gTestGraph, mut, embLen);
    }

    /* 8. Legacy "AEOB" (0x424F4541) flat record compatibility */
    {
        uint8_t legacy[8 + 28];
        memset(legacy, 0, sizeof(legacy));
        legacy[0] = 'A'; legacy[1] = 'E'; legacy[2] = 'O'; legacy[3] = 'B';
        legacy[4] = 1U;
        memcpy(legacy + 8, "GPU0", 4U);
        legacy[8 + 16] = 4U;   /* MinDStateForSs1 */
        legacy[8 + 20] = 200U; /* RailFloorMv */
        legacy[8 + 24] = 3U;   /* Flags */
        CHECK(NpAeobParseBuffer(&tbl, legacy, (uint32_t)sizeof(legacy)) == NP_OK);
        CHECK(tbl.Valid && tbl.RuleCount == 1U);
        CHECK(NpAeobFindRule(&tbl, "GPU0", &rule) == NP_OK);
        CHECK(rule.MinDStateForSs1 == 4U && rule.RailFloorMv == 200U && rule.Flags == 3U);
    }

    /* 9. Legacy ASCII fallback compatibility */
    {
        static const char kAscii[] = "GPU0=4,0;UFS0=3,750;PCI0=4,0;";
        CHECK(NpAeobParseBuffer(&tbl, kAscii, (uint32_t)(sizeof(kAscii) - 1U)) == NP_OK);
        CHECK(tbl.Valid && tbl.RuleCount == 3U);
        CHECK(NpAeobFindRule(&tbl, "UFS0", &rule) == NP_OK);
        CHECK(rule.MinDStateForSs1 == 3U && rule.RailFloorMv == 750U);
        CHECK(NpAeobFindRule(&tbl, "NOPE", &rule) == NP_ERR_NOENT);
    }
}

static void test_xpu_guard_fdt_mailbox_and_ppm_kep5(void) {
    NP05J_PEP_CONFIG cfg;
    NP05J_PPM_MANAGER ppm;
    NP05J_PARK_POLICY_CTX ctx;
    uint32_t effMask = 0xFFU;

    /* 1. XPU Guard: FDT_MAILBOX (0x819F5000..0x819F6000) RO allowed, write blocked */
    NpXpuGuardReset();
    CHECK(NpXpuCheckMmioRange(NP05J_FDT_MAILBOX_PA, 0x1000ULL, false) == true);
    CHECK(NpXpuCheckMmioRange(NP05J_FDT_MAILBOX_PA + NP05J_KEP5_MBX_OFFSET, 32ULL, false) == true);
    CHECK(NpXpuCheckMmioRange(NP05J_FDT_MAILBOX_PA, 0x1000ULL, true) == false);
    CHECK(NpXpuCheckMmioRange(NP05J_FDT_MAILBOX_PA + NP05J_KEP5_MBX_OFFSET, 32ULL, true) == false);
    /* Sanity: TZ 0x17850000 still blocked, HLOS 0x17851000 allowed */
    CHECK(NpXpuCheckMmioRange(SM8750_CPUSS_SLEEP_STATS_PA, 0x1000ULL, false) == false);
    CHECK(NpXpuCheckMmioRange(SM8750_CPUSS_SLEEP_STATS_HLOS_PA, 0x1000ULL, false) == true);

    /* 2. PpmIdlePerf Fail-Closed vs KEP5 Unlocked park mask */
    NpPepInitDefaultConfig(&cfg);
    CHECK(NpPpmInit(&ppm, &cfg, 1U) == NP_OK);
    CHECK(ppm.LockIntSteerNoPark == true);
    CHECK(NpPpmSetParkMask(&ppm, 0xFEU, &effMask) == NP_OK && effMask == 0U);

    NpPpmSetKep5LockState(&ppm, true);
    CHECK(ppm.LockIntSteerNoPark == false);
    CHECK(NpPpmSetParkMask(&ppm, 0xFEU, &effMask) == NP_OK && effMask == 0xFEU);

    NpPpmSetKep5LockState(&ppm, false);
    CHECK(ppm.LockIntSteerNoPark == true && ppm.ParkedCpuMask == 0U);

    /* 3. Asymmetric Core Parking matrix */
    /* 3a. Fail-Closed (LockIntSteerNoPark == 1): ALL 8 cores UNPARKED regardless of Eco/BCL/DisplayOff */
    memset(&ctx, 0, sizeof(ctx));
    ctx.LockIntSteerNoPark = 1U;
    ctx.EffectiveProfile   = NP05J_PWR_PROF_ECO;
    ctx.IsDcPower          = 1U;
    ctx.BclCritical        = 1U;
    ctx.DisplayOff         = 1U;
    for (uint32_t c = 0U; c < 8U; c++) {
        CHECK(NpPpmSelectCoreParkPreference(c, (c < 6U) ? 0U : 1U, &ctx) == NP05J_PARK_PREF_UNPARKED);
    }

    /* 3b. KEP5 Active + Balanced AC (v6.14.0.0): CPU0=UNPARKED, CPU1..5=NONE, CPU6..7=PARKED */
    memset(&ctx, 0, sizeof(ctx));
    ctx.LockIntSteerNoPark = 0U;
    ctx.EffectiveProfile   = NP05J_PWR_PROF_BALANCED;
    ctx.IsDcPower          = 0U;
    CHECK(NpPpmSelectCoreParkPreference(0U, 0U, &ctx) == NP05J_PARK_PREF_UNPARKED);
    for (uint32_t c = 1U; c < 6U; c++) {
        CHECK(NpPpmSelectCoreParkPreference(c, 0U, &ctx) == NP05J_PARK_PREF_NONE);
    }
    for (uint32_t c = 6U; c < 8U; c++) {
        CHECK(NpPpmSelectCoreParkPreference(c, 1U, &ctx) == NP05J_PARK_PREF_PARKED);
    }

    /* 3c. KEP5 Active + Balanced DC: CPU0=UNPARKED, CPU1..5=NONE, CPU6..7=PARKED */
    ctx.IsDcPower = 1U;
    CHECK(NpPpmSelectCoreParkPreference(0U, 0U, &ctx) == NP05J_PARK_PREF_UNPARKED);
    for (uint32_t c = 1U; c < 6U; c++) {
        CHECK(NpPpmSelectCoreParkPreference(c, 0U, &ctx) == NP05J_PARK_PREF_NONE);
    }
    for (uint32_t c = 6U; c < 8U; c++) {
        CHECK(NpPpmSelectCoreParkPreference(c, 1U, &ctx) == NP05J_PARK_PREF_PARKED);
    }

    /* 3c2. KEP5 Active + Rise DC / Diablo DC: CPU0=UNPARKED, CPU1..7=NONE */
    ctx.EffectiveProfile = NP05J_PWR_PROF_RISE;
    ctx.IsDcPower        = 1U;
    CHECK(NpPpmSelectCoreParkPreference(0U, 0U, &ctx) == NP05J_PARK_PREF_UNPARKED);
    for (uint32_t c = 1U; c < 8U; c++) {
        CHECK(NpPpmSelectCoreParkPreference(c, (c < 6U) ? 0U : 1U, &ctx) == NP05J_PARK_PREF_NONE);
    }

    /* 3d. KEP5 Active + Eco AC: CPU0=UNPARKED, CPU1..5=NONE, CPU6..7=PARKED */
    ctx.EffectiveProfile = NP05J_PWR_PROF_ECO;
    ctx.IsDcPower = 0U;
    CHECK(NpPpmSelectCoreParkPreference(0U, 0U, &ctx) == NP05J_PARK_PREF_UNPARKED);
    CHECK(NpPpmSelectCoreParkPreference(3U, 0U, &ctx) == NP05J_PARK_PREF_NONE);
    CHECK(NpPpmSelectCoreParkPreference(6U, 1U, &ctx) == NP05J_PARK_PREF_PARKED);
    CHECK(NpPpmSelectCoreParkPreference(7U, 1U, &ctx) == NP05J_PARK_PREF_PARKED);

    /* 3e. KEP5 Active + MaxPerf / GameSpace on AC: ALL 8 cores UNPARKED */
    memset(&ctx, 0, sizeof(ctx));
    ctx.EffectiveProfile = NP05J_PWR_PROF_DIABLO;
    ctx.GameSwitchActive = 1U;
    ctx.IsDcPower        = 0U;
    for (uint32_t c = 0U; c < 8U; c++) {
        CHECK(NpPpmSelectCoreParkPreference(c, (c < 6U) ? 0U : 1U, &ctx) == NP05J_PARK_PREF_UNPARKED);
    }
    ctx.EffectiveProfile = NP05J_PWR_PROF_RISE;
    ctx.GameSwitchActive = 0U;
    for (uint32_t c = 0U; c < 8U; c++) {
        CHECK(NpPpmSelectCoreParkPreference(c, (c < 6U) ? 0U : 1U, &ctx) == NP05J_PARK_PREF_UNPARKED);
    }

    /* 3f. KEP5 Active + Constrained / BCL Critical overrides Diablo AC: CPU0=UNPARKED, CPU1..5=NONE, CPU6..7=PARKED */
    ctx.EffectiveProfile = NP05J_PWR_PROF_DIABLO;
    ctx.GameSwitchActive = 1U;
    ctx.Constrained      = 1U;
    CHECK(NpPpmSelectCoreParkPreference(0U, 0U, &ctx) == NP05J_PARK_PREF_UNPARKED);
    CHECK(NpPpmSelectCoreParkPreference(2U, 0U, &ctx) == NP05J_PARK_PREF_NONE);
    CHECK(NpPpmSelectCoreParkPreference(6U, 1U, &ctx) == NP05J_PARK_PREF_PARKED);
    CHECK(NpPpmSelectCoreParkPreference(7U, 1U, &ctx) == NP05J_PARK_PREF_PARKED);

    ctx.Constrained = 0U;
    ctx.BclCritical = 1U;
    CHECK(NpPpmSelectCoreParkPreference(0U, 0U, &ctx) == NP05J_PARK_PREF_UNPARKED);
    CHECK(NpPpmSelectCoreParkPreference(4U, 0U, &ctx) == NP05J_PARK_PREF_NONE);
    CHECK(NpPpmSelectCoreParkPreference(6U, 1U, &ctx) == NP05J_PARK_PREF_PARKED);
    CHECK(NpPpmSelectCoreParkPreference(7U, 1U, &ctx) == NP05J_PARK_PREF_PARKED);
}

int main(void) {
    test_sc8380_ref_smmc();
    test_sm8750_native_smmc_and_vclk();
    test_aeob_malformed_fuzz_and_legacy();
    test_xpu_guard_fdt_mailbox_and_ppm_kep5();

    printf("[NP05J AeobParser v2 + KEP5 Unit Tests] assertions=%u failed=%u\n", gRun, gFail);
    return (gFail == 0U) ? 0 : 1;
}
