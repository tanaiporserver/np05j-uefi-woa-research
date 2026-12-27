/*
 * test_smem_stats.c — Host ASan+UBSan unit tests for core/SmemStats.h
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../core/SmemStats.h"

#define TEST_SMEM_SIZE (64U * 1024U)

static uint8_t gSmemBuf[TEST_SMEM_SIZE];

static void Wr32(uint32_t off, uint32_t val) {
    assert(off + 4U <= TEST_SMEM_SIZE);
    memcpy(&gSmemBuf[off], &val, 4U);
}

static void Wr64(uint32_t off, uint64_t val) {
    Wr32(off, (uint32_t)(val & 0xFFFFFFFFULL));
    Wr32(off + 4U, (uint32_t)(val >> 32));
}

static uint32_t TestRead32(void *ctx, uint32_t off) {
    const uint8_t *buf = (const uint8_t *)ctx;
    uint32_t val = 0U;
    assert(off + 4U <= TEST_SMEM_SIZE);
    memcpy(&val, &buf[off], 4U);
    return val;
}

static void WriteSleepPayload(uint32_t off, uint32_t tag, uint32_t cnt, uint64_t ent, uint64_t ext, uint64_t acc) {
    Wr32(off + 0U, tag);
    Wr32(off + 4U, cnt);
    Wr64(off + 8U, ent);
    Wr64(off + 16U, ext);
    Wr64(off + 24U, acc);
}

int main(void) {
    memset(gSmemBuf, 0, sizeof(gSmemBuf));

    /* Setup $TOC at TEST_SMEM_SIZE - 0x1000 */
    uint32_t toc = TEST_SMEM_SIZE - 0x1000U;
    Wr32(toc + 0x00U, NP_SMEM_TOC_MAGIC);
    Wr32(toc + 0x04U, 1U);
    Wr32(toc + 0x08U, 3U);

    /* Partition 0: Global (0xFFFE:0xFFFE) at 0x1000, size 0x1000 (stride 0x60!) */
    Wr32(toc + 0x20U + (0U * NP_SMEM_TOC_ENTRY_STRIDE) + 0x00U, 0x1000U);
    Wr32(toc + 0x20U + (0U * NP_SMEM_TOC_ENTRY_STRIDE) + 0x04U, 0x1000U);
    Wr32(toc + 0x20U + (0U * NP_SMEM_TOC_ENTRY_STRIDE) + 0x0CU, (NP_SMEM_GLOBAL_HOST << 16) | NP_SMEM_GLOBAL_HOST);

    /* Partition 1: APPS(0) <-> ADSP(2) at 0x2000, size 0x1000 */
    Wr32(toc + 0x20U + (1U * NP_SMEM_TOC_ENTRY_STRIDE) + 0x00U, 0x2000U);
    Wr32(toc + 0x20U + (1U * NP_SMEM_TOC_ENTRY_STRIDE) + 0x04U, 0x1000U);
    Wr32(toc + 0x20U + (1U * NP_SMEM_TOC_ENTRY_STRIDE) + 0x0CU, (2U << 16) | 0U);

    /* Partition 2: Corrupt OOB partition (must be safely skipped) */
    Wr32(toc + 0x20U + (2U * NP_SMEM_TOC_ENTRY_STRIDE) + 0x00U, 0xFFF0U);
    Wr32(toc + 0x20U + (2U * NP_SMEM_TOC_ENTRY_STRIDE) + 0x04U, 0x2000U);
    Wr32(toc + 0x20U + (2U * NP_SMEM_TOC_ENTRY_STRIDE) + 0x0CU, (5U << 16) | 0U);

    /* Populate Global partition with uncached APSS item 631 */
    uint32_t p0 = 0x1000U;
    Wr32(p0 + 0x00U, NP_SMEM_PRT_MAGIC);
    Wr32(p0 + 0x08U, 0x1000U);
    Wr32(p0 + 0x0CU, 0x20U + 16U + 32U);
    Wr32(p0 + 0x10U, 0x1000U);
    Wr32(p0 + 0x20U + 0U, ((uint32_t)NP_SMEM_ITEM_APSS_SLEEP << 16) | NP_SMEM_PRIVATE_CANARY);
    Wr32(p0 + 0x20U + 4U, 32U);
    Wr32(p0 + 0x20U + 8U, 0U);
    WriteSleepPayload(p0 + 0x20U + 16U, 0x53535041U, 42U, 1000ULL, 2000ULL, 19200ULL * 1234ULL);

    /* Populate APPS<->ADSP partition:
     *  - uncached item 613 (adsp_island) with pad_hdr=8
     *  - cached item 606 (adsp) at the end of the partition */
    uint32_t p1 = 0x2000U;
    Wr32(p1 + 0x00U, NP_SMEM_PRT_MAGIC);
    Wr32(p1 + 0x08U, 0x1000U);
    Wr32(p1 + 0x0CU, 0x20U + 16U + 8U + 40U);
    Wr32(p1 + 0x10U, 0x1000U - 16U - 32U);
    Wr32(p1 + 0x20U + 0U, ((uint32_t)NP_SMEM_ITEM_ADSP_ISLAND << 16) | NP_SMEM_PRIVATE_CANARY);
    Wr32(p1 + 0x20U + 4U, 40U);
    Wr32(p1 + 0x20U + 8U, (8U << 16) | 8U); /* pad_hdr=8, pad_data=8 -> payload=32 */
    WriteSleepPayload(p1 + 0x20U + 16U + 8U, 0x4C534941U, 7U, 10ULL, 20ULL, 19200ULL * 50ULL);

    uint32_t cachedHdr = 0x1000U - 16U;
    Wr32(p1 + cachedHdr + 0U, ((uint32_t)NP_SMEM_ITEM_ADSP_SLEEP << 16) | NP_SMEM_PRIVATE_CANARY);
    Wr32(p1 + cachedHdr + 4U, 32U);
    Wr32(p1 + cachedHdr + 8U, 0U);
    WriteSleepPayload(p1 + cachedHdr - 32U, 0x50534441U, 99U, 500ULL, 900ULL, 19200ULL * 777ULL);

    /* Test 1: APSS (item 631, pid -1) */
    NP_SMEM_SLEEP_RECORD rec;
    uint32_t magic = 0U, cnt = 0U;
    assert(NpSmemReadSubsystemSleep(TestRead32, gSmemBuf, TEST_SMEM_SIZE, -1, NP_SMEM_ITEM_APSS_SLEEP, &rec, &magic, &cnt));
    assert(magic == NP_SMEM_TOC_MAGIC);
    assert(cnt == 3U);
    assert(rec.Found && rec.Count == 42U && rec.AccumulatedMs == 1234U);

    /* Test 2: ADSP cached (item 606, pid 2) */
    assert(NpSmemReadSubsystemSleep(TestRead32, gSmemBuf, TEST_SMEM_SIZE, 2, NP_SMEM_ITEM_ADSP_SLEEP, &rec, NULL, NULL));
    assert(rec.Found && rec.Count == 99U && rec.AccumulatedMs == 777U);

    /* Test 3: ADSP Island uncached with padding (item 613, pid 2) */
    assert(NpSmemReadSubsystemSleep(TestRead32, gSmemBuf, TEST_SMEM_SIZE, 2, NP_SMEM_ITEM_ADSP_ISLAND, &rec, NULL, NULL));
    assert(rec.Found && rec.Count == 7U && rec.AccumulatedMs == 50U);

    /* Test 4: Missing item (CDSP 607, pid 5 — corrupt OOB partition must not crash) */
    assert(!NpSmemReadSubsystemSleep(TestRead32, gSmemBuf, TEST_SMEM_SIZE, 5, NP_SMEM_ITEM_CDSP_SLEEP, &rec, NULL, NULL));
    assert(!rec.Found && rec.Count == 0U);

    /* Test 5: Bad TOC magic */
    Wr32(toc + 0x00U, 0xDEADBEEFU);
    assert(!NpSmemReadSubsystemSleep(TestRead32, gSmemBuf, TEST_SMEM_SIZE, -1, NP_SMEM_ITEM_APSS_SLEEP, &rec, &magic, NULL));
    assert(magic == 0xDEADBEEFU && !rec.Found);

    printf("ALL 5 SMEM STATS UNIT TESTS PASSED!\n");
    return 0;
}
