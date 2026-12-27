/* NP05J RPMh-v4, using the record layout in vendor_boot qcom_stats.ko.
 * Pure code shared by the KMDF callbacks, host tests and the EL1 QEMU guest. */
#pragma once
#include <stdint.h>
#include <stdbool.h>

#define NP_RPMH_V4_FIRST   0x48U
#define NP_RPMH_V4_STRIDE  0x20U
#define NP_RPMH_V4_COUNT   3U
#define NP_XO_HZ           19200000U
#define NP_CXSD            0x64737863U
#define NP_AOSD            0x64736F61U
#define NP_S0IX_CPUS       8U
/* vendor_boot_5.dts, /cpus/idle-states/cluster-ss3, microseconds to 100 ns */
#define NP_EXIT_100NS      (0x1130U * 10U)
#define NP_MIN_100NS       (0x27a6U * 10U)

typedef uint32_t (*NP_STAT_READ)(void *, uint32_t);
typedef struct {
    uint32_t Count;
    uint64_t Enter, Exit, Accum;
} NP_CX_SAMPLE;

typedef struct {
    uint64_t Ticks, Transitions, Attempts, Empty, Rejected;
} NP_CX_TOTAL;

static inline uint64_t NpTicks100ns(uint64_t ticks)
{
    /* Exactly 10/19.2, including long uptimes. No intermediate overflow. */
    return (ticks / 48U) * 25U + (ticks % 48U) * 25U / 48U;
}

static inline bool NpFindCxsd(NP_STAT_READ read, void *ctx, uint32_t *offset)
{
    uint32_t cx = 0, aos = 0;
    for (uint32_t i = 0; i < NP_RPMH_V4_COUNT; ++i) {
        uint32_t base = NP_RPMH_V4_FIRST + NP_RPMH_V4_STRIDE * i;
        uint32_t tag = read(ctx, base) | 0x20202020U;
        if (tag == NP_CXSD) {
            if (cx) return false;
            cx = base;
        } else if (tag == NP_AOSD) {
            if (aos) return false;
            aos = base;
        }
    }
    if (!cx || !aos) return false;
    *offset = cx;
    return true;
}

static inline bool NpReadCxsd(NP_STAT_READ read, void *ctx, uint32_t base, NP_CX_SAMPLE *s)
{
    if (base < NP_RPMH_V4_FIRST ||
        base >= NP_RPMH_V4_FIRST + NP_RPMH_V4_COUNT * NP_RPMH_V4_STRIDE ||
        (base - NP_RPMH_V4_FIRST) % NP_RPMH_V4_STRIDE) return false;
    /* AOP can update any of the 64-bit fields in parallel. Require two
     * identical complete records, never poll for the next sleep transition. */
    uint32_t prev[8] = {0}, v[8];
    for (uint32_t attempt = 0; attempt < 3; ++attempt) {
        bool same = attempt != 0;
        for (uint32_t i = 0; i < 8; ++i) {
            v[i] = read(ctx, base + 4U * i);
            if (v[i] != prev[i]) same = false;
            prev[i] = v[i];
        }
        if ((v[0] | 0x20202020U) != NP_CXSD) return false;
        if (!same) continue;
        s->Count = v[1];
        s->Enter = v[2] | ((uint64_t)v[3] << 32);
        s->Exit  = v[4] | ((uint64_t)v[5] << 32);
        s->Accum = v[6] | ((uint64_t)v[7] << 32);
        return s->Enter <= s->Exit && s->Accum != UINT64_MAX && s->Exit != UINT64_MAX;
    }
    return false;
}

/* A request or elapsed WFI time is never a substitute for a CXSD delta.
 * Accept one complete hardware event in this window. Ignore a pre-boot
 * baseline, counter discontinuities, multi-event gaps and partial updates. */
static inline bool NpCreditCxsd(NP_CX_TOTAL *total, const NP_CX_SAMPLE *a,
                               const NP_CX_SAMPLE *b, uint64_t elapsed, bool valid)
{
    ++total->Attempts;
    if (valid && a->Count == b->Count && a->Accum == b->Accum &&
        a->Enter == b->Enter && a->Exit == b->Exit) {
        ++total->Empty;
        return true;
    }
    if (!valid || (uint32_t)(b->Count - a->Count) != 1U ||
        b->Accum <= a->Accum || b->Enter < a->Exit || b->Exit <= b->Enter ||
        b->Accum - a->Accum != b->Exit - b->Enter || b->Accum - a->Accum > elapsed ||
        UINT64_MAX - total->Ticks < b->Accum - a->Accum) {
        ++total->Rejected;
        return false;
    }
    total->Ticks += b->Accum - a->Accum;
    ++total->Transitions;
    return true;
}
