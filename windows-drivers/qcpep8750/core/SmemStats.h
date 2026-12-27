/*
 * SmemStats.h — Freestanding Qualcomm SMEM v12 ($TOC / $PRT) Subsystem Sleep Stats Reader
 * Target: SM8750P (NP05J) SMEM 0x81D00000 (2 MiB, TOC at +0x1FF000)
 *
 * Verified SMEM items from stock SM8750P vendor_boot qcom_stats.ko subsystems[] table:
 *   - adsp        : item 606 (0x25E), pid  2
 *   - cdsp        : item 607 (0x25F), pid  5
 *   - gpu         : item 609 (0x261), pid  0
 *   - display     : item 610 (0x262), pid  0
 *   - adsp_island : item 613 (0x265), pid  2
 *   - apss        : item 631 (0x277), pid -1 (SMEM_HOST_ANY / Global partition 0xFFFE:0xFFFE)
 *
 * Pure freestanding C11 (shared by KMDF driver and host ASan+UBSan unit tests).
 * Read-only, strictly bounds-checked, zero dynamic allocation.
 */
#ifndef NP05J_SMEM_STATS_H
#define NP05J_SMEM_STATS_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NP_SMEM_TOC_MAGIC          0x434F5424U /* "$TOC" */
#define NP_SMEM_PRT_MAGIC          0x54525024U /* "$PRT" */
#define NP_SMEM_PRIVATE_CANARY     0xA5A5U
#define NP_SMEM_GLOBAL_HOST        0xFFFEU
#define NP_SMEM_HOST_APPS          0U
#define NP_SMEM_TOC_MAX_ENTRIES    42U
#define NP_SMEM_TOC_ENTRY_STRIDE   0x30U /* Verified live on SM8750P $TOC 0x81EFF000: 16 * 0x30 = 0x300 (SIII at +0x320) */
#define NP_SMEM_MAX_WALK_STEPS     1024U
#define NP_SMEM_XO_TICKS_PER_MS    19200ULL

#define NP_SMEM_ITEM_ADSP_SLEEP    606U
#define NP_SMEM_ITEM_CDSP_SLEEP    607U
#define NP_SMEM_ITEM_GPU_SLEEP     609U
#define NP_SMEM_ITEM_DISP_SLEEP    610U
#define NP_SMEM_ITEM_ADSP_ISLAND   613U
#define NP_SMEM_ITEM_APSS_SLEEP    631U

typedef uint32_t (*NP_SMEM_READ32_FN)(void *Ctx, uint32_t ByteOffset);

typedef struct _NP_SMEM_SLEEP_RECORD {
    bool     Found;
    uint32_t StatType;
    uint32_t Count;
    uint64_t LastEnteredAt;
    uint64_t LastExitedAt;
    uint64_t AccumulatedTicks;
    uint32_t AccumulatedMs;
} NP_SMEM_SLEEP_RECORD;

static inline bool NpSmemReadSleepRecordAt(
    NP_SMEM_READ32_FN      Read32,
    void                  *Ctx,
    uint32_t               SmemSize,
    uint32_t               DataOff,
    uint32_t               DataLen,
    NP_SMEM_SLEEP_RECORD  *Out)
{
    if (Out == NULL || DataLen < 32U || DataOff > SmemSize || (SmemSize - DataOff) < 32U || (DataOff & 3U) != 0U) {
        return false;
    }
    uint32_t statType = Read32(Ctx, DataOff + 0U);
    uint32_t count    = Read32(Ctx, DataOff + 4U);
    uint32_t entLo    = Read32(Ctx, DataOff + 8U);
    uint32_t entHi    = Read32(Ctx, DataOff + 12U);
    uint32_t extLo    = Read32(Ctx, DataOff + 16U);
    uint32_t extHi    = Read32(Ctx, DataOff + 20U);
    uint32_t accLo    = Read32(Ctx, DataOff + 24U);
    uint32_t accHi    = Read32(Ctx, DataOff + 28U);
    uint64_t acc      = ((uint64_t)accHi << 32) | (uint64_t)accLo;
    uint64_t accMs    = acc / NP_SMEM_XO_TICKS_PER_MS;

    Out->Found            = true;
    Out->StatType         = statType;
    Out->Count            = count;
    Out->LastEnteredAt    = ((uint64_t)entHi << 32) | (uint64_t)entLo;
    Out->LastExitedAt     = ((uint64_t)extHi << 32) | (uint64_t)extLo;
    Out->AccumulatedTicks = acc;
    Out->AccumulatedMs    = (accMs > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (uint32_t)accMs;
    return true;
}

static inline bool NpSmemScanPartition(
    NP_SMEM_READ32_FN      Read32,
    void                  *Ctx,
    uint32_t               SmemSize,
    uint32_t               PartOff,
    uint32_t               PartSize,
    uint16_t               TargetItem,
    NP_SMEM_SLEEP_RECORD  *Out)
{
    if (PartSize < 64U || PartOff > SmemSize || (SmemSize - PartOff) < PartSize || (PartOff & 3U) != 0U) {
        return false;
    }
    if (Read32(Ctx, PartOff + 0U) != NP_SMEM_PRT_MAGIC) {
        return false;
    }
    uint32_t hdrSize        = Read32(Ctx, PartOff + 8U);
    uint32_t effSize        = (hdrSize >= 64U && hdrSize <= PartSize) ? hdrSize : PartSize;
    uint32_t offFreeUncache = Read32(Ctx, PartOff + 12U);
    uint32_t offFreeCached  = Read32(Ctx, PartOff + 16U);

    if (offFreeUncache > effSize) {
        offFreeUncache = effSize;
    }
    if (offFreeCached > effSize) {
        offFreeCached = effSize;
    }

    /* 1. Forward walk: uncached private entries starting at PartOff + 0x20 */
    uint32_t cur = 0x20U;
    for (uint32_t step = 0U; step < NP_SMEM_MAX_WALK_STEPS && cur + 16U <= offFreeUncache; step++) {
        uint32_t w0      = Read32(Ctx, PartOff + cur + 0U);
        uint16_t canary  = (uint16_t)(w0 & 0xFFFFU);
        uint16_t item    = (uint16_t)(w0 >> 16);
        if (canary != NP_SMEM_PRIVATE_CANARY) {
            break;
        }
        uint32_t esize   = Read32(Ctx, PartOff + cur + 4U);
        uint32_t pads    = Read32(Ctx, PartOff + cur + 8U);
        uint32_t padData = pads & 0xFFFFU;
        uint32_t padHdr  = (pads >> 16) & 0xFFFFU;
        if (padHdr > effSize || esize > effSize || cur + 16U + padHdr > offFreeUncache) {
            break;
        }
        uint32_t dataRel = cur + 16U + padHdr;
        if (esize > offFreeUncache - dataRel) {
            break;
        }
        uint32_t nextCur = dataRel + esize;
        if (nextCur <= cur) {
            break;
        }
        if (item == TargetItem && esize >= padData) {
            uint32_t payloadLen = esize - padData;
            if (NpSmemReadSleepRecordAt(Read32, Ctx, SmemSize, PartOff + dataRel, payloadLen, Out)) {
                return true;
            }
        }
        cur = nextCur;
    }

    /* 2. Backward walk: cached private entries from PartOff + effSize down to offFreeCached */
    uint32_t end = effSize;
    for (uint32_t step = 0U; step < NP_SMEM_MAX_WALK_STEPS && end >= offFreeCached + 16U; step++) {
        uint32_t hdrRel  = end - 16U;
        if (hdrRel < 0x20U || (hdrRel & 3U) != 0U) {
            break;
        }
        uint32_t w0      = Read32(Ctx, PartOff + hdrRel + 0U);
        uint16_t canary  = (uint16_t)(w0 & 0xFFFFU);
        uint16_t item    = (uint16_t)(w0 >> 16);
        if (canary != NP_SMEM_PRIVATE_CANARY) {
            break;
        }
        uint32_t esize   = Read32(Ctx, PartOff + hdrRel + 4U);
        uint32_t pads    = Read32(Ctx, PartOff + hdrRel + 8U);
        uint32_t padData = pads & 0xFFFFU;
        if (esize == 0U || esize > hdrRel || (hdrRel - esize) < offFreeCached) {
            break;
        }
        uint32_t dataRel = hdrRel - esize;
        if (item == TargetItem && esize >= padData) {
            uint32_t payloadLen = esize - padData;
            if (NpSmemReadSleepRecordAt(Read32, Ctx, SmemSize, PartOff + dataRel, payloadLen, Out)) {
                return true;
            }
        }
        end = dataRel;
    }

    return false;
}

static inline bool NpSmemReadSubsystemSleep(
    NP_SMEM_READ32_FN      Read32,
    void                  *Ctx,
    uint32_t               SmemSize,
    int32_t                Pid,
    uint16_t               Item,
    NP_SMEM_SLEEP_RECORD  *Out,
    uint32_t              *OutTocMagic,
    uint32_t              *OutTocCount)
{
    if (Out != NULL) {
        Out->Found            = false;
        Out->StatType         = 0U;
        Out->Count            = 0U;
        Out->LastEnteredAt    = 0ULL;
        Out->LastExitedAt     = 0ULL;
        Out->AccumulatedTicks = 0ULL;
        Out->AccumulatedMs    = 0U;
    }
    if (Read32 == NULL || Out == NULL || SmemSize < 0x2000U) {
        return false;
    }

    uint32_t tocOff = SmemSize - 0x1000U;
    uint32_t magic  = Read32(Ctx, tocOff + 0U);
    uint32_t numEnt = Read32(Ctx, tocOff + 8U);
    if (OutTocMagic != NULL) {
        *OutTocMagic = magic;
    }
    if (OutTocCount != NULL) {
        *OutTocCount = numEnt;
    }
    if (magic != NP_SMEM_TOC_MAGIC || numEnt == 0U) {
        return false;
    }
    if (numEnt > NP_SMEM_TOC_MAX_ENTRIES) {
        numEnt = NP_SMEM_TOC_MAX_ENTRIES;
    }

    /* STRICT XPU SAFETY (SM8750P EL1):
     * NEVER read any SMEM partition that does not include APPS (host 0) or GLOBAL (0xFFFE:0xFFFE)!
     * Non-APPS partitions (e.g. TZ/MPSS/SPSS/ADSP-MPSS) are XPU-locked against APSS and trigger
     * immediate WHEA_UNCORRECTABLE_ERROR (0x124, Param1=0x11 SEA) on the first word read.
     *   Pass 0: exact host-pair partition (APPS(0) <-> Pid, or Global 0xFFFE:0xFFFE for Pid < 0)
     *   Pass 1: Global partition (0xFFFE:0xFFFE) fallback only. */
    for (uint32_t pass = 0U; pass < 2U; pass++) {
        for (uint32_t i = 0U; i < numEnt; i++) {
            uint32_t eOff  = tocOff + 0x20U + (i * NP_SMEM_TOC_ENTRY_STRIDE);
            if (eOff + 0x20U > SmemSize) {
                break;
            }
            uint32_t pOff  = Read32(Ctx, eOff + 0U);
            uint32_t pSize = Read32(Ctx, eOff + 4U);
            uint32_t hosts = Read32(Ctx, eOff + 12U);
            uint16_t h0    = (uint16_t)(hosts & 0xFFFFU);
            uint16_t h1    = (uint16_t)(hosts >> 16);

            if (pSize < 64U || pOff == 0U || pOff >= tocOff || pSize > (tocOff - pOff)) {
                continue;
            }

            bool isGlobal = (h0 == NP_SMEM_GLOBAL_HOST && h1 == NP_SMEM_GLOBAL_HOST);
            bool isExact  = false;
            if (Pid < 0) {
                isExact = isGlobal;
            } else {
                uint16_t target = (uint16_t)Pid;
                isExact = ((h0 == NP_SMEM_HOST_APPS && h1 == target) ||
                           (h0 == target && h1 == NP_SMEM_HOST_APPS));
            }

            if ((pass == 0U && !isExact) ||
                (pass == 1U && !isGlobal)) {
                continue;
            }

            if (NpSmemScanPartition(Read32, Ctx, SmemSize, pOff, pSize, Item, Out)) {
                return true;
            }
        }
    }

    return false;
}

#ifdef __cplusplus
}
#endif

#endif /* NP05J_SMEM_STATS_H */
