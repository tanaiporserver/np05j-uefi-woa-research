/*
 * test_qcsyscache8750.c — Host ASan+UBSan Unit Tests for qcsyscache8750
 *
 * Build & Run:
 *   gcc -std=c11 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror \
 *       test_qcsyscache8750.c -o /tmp/test_qcsyscache8750 && /tmp/test_qcsyscache8750
 */

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "qcsyscache8750.h"

/* Compile-time ABI layout assertions matching qcdxkm8480.sys */
_Static_assert(sizeof(SYSCACHE_SLICE_INFO) == 12U, "SYSCACHE_SLICE_INFO must be 12 bytes");
_Static_assert(sizeof(INTERFACE) == 0x20U, "INTERFACE header must be 0x20 bytes on 64-bit");
_Static_assert(sizeof(SYSCACHE_INTERFACE) == 0x40U, "SYSCACHE_INTERFACE must be 0x40 bytes");
_Static_assert(offsetof(SYSCACHE_INTERFACE, Signature) == 0x20U, "Signature must be at +0x20");
_Static_assert(offsetof(SYSCACHE_INTERFACE, GetSliceInfo) == 0x28U, "GetSliceInfo must be at +0x28");
_Static_assert(offsetof(SYSCACHE_INTERFACE, ActivateSlice) == 0x30U, "ActivateSlice must be at +0x30");
_Static_assert(offsetof(SYSCACHE_INTERFACE, DeactivateSlice) == 0x38U, "DeactivateSlice must be at +0x38");

/* ============================================================================
 * Mock SM8750P LLCC v6 MMIO Simulator
 * ============================================================================ */

typedef struct _MOCK_MMIO_EVENT {
    UINT32 Bank;
    UINT32 Offset;
    UINT32 Value;
    BOOLEAN IsWrite;
} MOCK_MMIO_EVENT;

#define MOCK_MAX_EVENTS 128U

typedef struct _MOCK_LLCC_HW {
    MOCK_MMIO_EVENT Events[MOCK_MAX_EVENTS];
    UINT32          EventCount;
    UINT32          StallCalls;
    UINT32          PendingPolls;   /* Simulated hardware latency in polls */
    UINT32          StatusOr[64];   /* Per-SCID bcast_or TRP_STATUS_n */
    UINT32          StatusAnd[64];  /* Per-SCID bcast_and TRP_STATUS_n */
    UINT32          LastCtrl[64];
    UINT32          ActCtrlBaseOff;
    UINT32          ActCtrlStride;
    BOOLEAN         ForceAndTimeout;
    BOOLEAN         ForceOrTimeout;
} MOCK_LLCC_HW;

static void MockRecordEvent(MOCK_LLCC_HW *Hw, UINT32 Bank, UINT32 Offset, UINT32 Value, BOOLEAN IsWrite)
{
    if (Hw->EventCount < MOCK_MAX_EVENTS) {
        Hw->Events[Hw->EventCount].Bank    = Bank;
        Hw->Events[Hw->EventCount].Offset  = Offset;
        Hw->Events[Hw->EventCount].Value   = Value;
        Hw->Events[Hw->EventCount].IsWrite = IsWrite;
        Hw->EventCount++;
    }
}

static UINT32 MockScidFromOff(const MOCK_LLCC_HW *Hw, UINT32 Offset, UINT32 *RelOff)
{
    assert(Offset >= Hw->ActCtrlBaseOff);
    UINT32 delta = Offset - Hw->ActCtrlBaseOff;
    UINT32 scid = delta / Hw->ActCtrlStride;
    *RelOff = delta % Hw->ActCtrlStride;
    assert(scid < 64U);
    return scid;
}

static UINT32 MockRead32(PVOID Ctx, UINT32 Bank, UINT32 Offset)
{
    MOCK_LLCC_HW *hw = (MOCK_LLCC_HW *)Ctx;
    UINT32 rel = 0U;
    UINT32 scid = MockScidFromOff(hw, Offset, &rel);
    UINT32 val = 0U;

    assert(rel == QCSC_REG_STATUS_REL);

    if (Bank == QCSC_BANK_BCAST_AND) {
        if (hw->ForceAndTimeout) {
            val = 0U;
        } else if (hw->PendingPolls > 0U) {
            hw->PendingPolls--;
            val = 0U;
        } else {
            val = hw->StatusAnd[scid];
        }
    } else if (Bank == QCSC_BANK_BCAST_OR) {
        if (hw->ForceOrTimeout) {
            val = QCSC_STATUS_ACTIVATE_BIT | QCSC_STATUS_DEACTIVATE_BIT;
        } else {
            val = hw->StatusOr[scid];
        }
    } else {
        assert(0 && "Invalid LLCC bank");
    }

    MockRecordEvent(hw, Bank, Offset, val, FALSE);
    return val;
}

static void MockWrite32(PVOID Ctx, UINT32 Bank, UINT32 Offset, UINT32 Value)
{
    MOCK_LLCC_HW *hw = (MOCK_LLCC_HW *)Ctx;
    UINT32 rel = 0U;
    UINT32 scid = MockScidFromOff(hw, Offset, &rel);

    assert(Bank == QCSC_BANK_BCAST_OR);
    MockRecordEvent(hw, Bank, Offset, Value, TRUE);

    if (rel == QCSC_REG_ACT_CTRL_REL) {
        UINT32 prev = hw->LastCtrl[scid];
        hw->LastCtrl[scid] = Value;
        /* Falling edge of ACT_TRIG completes activation/deactivation in hardware */
        if (prev == QCSC_ACT_CTRL_ACTIVATE_TRIG && Value == QCSC_ACT_CTRL_ACTIVATE_CLEAR) {
            hw->StatusOr[scid]  = QCSC_STATUS_ACTIVATE_BIT;    /* DEACTIVATE bit cleared */
            hw->StatusAnd[scid] = QCSC_STATUS_ACT_COMPLETE_BIT;
        } else if (prev == QCSC_ACT_CTRL_DEACTIVATE_TRIG && Value == QCSC_ACT_CTRL_DEACTIVATE_CLEAR) {
            hw->StatusOr[scid]  = QCSC_STATUS_DEACTIVATE_BIT;  /* ACTIVATE bit cleared */
            hw->StatusAnd[scid] = QCSC_STATUS_ACT_COMPLETE_BIT;
        }
    } else if (rel == QCSC_REG_ACT_CLEAR_REL) {
        assert(Value == QCSC_ACT_CLEAR_BIT);
        hw->StatusAnd[scid] &= ~QCSC_STATUS_ACT_COMPLETE_BIT;
    } else {
        assert(0 && "Unexpected MMIO register write (TRP_ATTR/EDAC writes forbidden!)");
    }
}

static void MockStallUs(PVOID Ctx, UINT32 Us)
{
    MOCK_LLCC_HW *hw = (MOCK_LLCC_HW *)Ctx;
    assert(Us >= 1U && Us <= 50U);
    hw->StallCalls += Us;
}

static void TestSliceLookupTable(void)
{
    QCSC_CORE_STATE st;
    SYSCACHE_SLICE_INFO info;
    const struct {
        UINT32 ClientId;
        UINT32 ExpectedScid;
        UINT32 ExpectedCapKb;
    } cases[] = {
        { 7U,    0x09U, 5632U }, /* GPU */
        { 6U,    0x0BU,  512U }, /* GPUHTW */
        { 2U,    0x02U,  512U }, /* VIDSC0 */
        { 0x46U, 0x05U, 6144U }, /* VID/CAM Group */
        { 5U,    0x10U, 7168U }, /* DISPLAY */
        { 13U,   0x12U,  768U }, /* MMUHWT */
        { 4U,    0x11U,    0U }, /* VIDFW */
    };
    const UINT32 unsupported[] = { 0U, 1U, 3U, 8U, 9U, 0x41U, 0x47U, 0xFFFFFFFFU };
    size_t i;

    QcSysCacheCoreInit(&st);

    for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
        memset(&info, 0xCC, sizeof(info));
        info.ClientId = cases[i].ClientId;
        assert(QcSysCacheCoreGetSliceInfoLocked(&st, &info) == STATUS_SUCCESS);
        assert(info.ClientId == cases[i].ClientId);
        assert(info.Scid == cases[i].ExpectedScid);
        assert(info.MaxCapacity == cases[i].ExpectedCapKb);
    }

    for (i = 0U; i < sizeof(unsupported) / sizeof(unsupported[0]); i++) {
        info.ClientId    = unsupported[i];
        info.MaxCapacity = 0xDEADU;
        info.Scid        = 0xBEEFU;
        assert(QcSysCacheCoreGetSliceInfoLocked(&st, &info) == STATUS_NOT_FOUND);
        assert(info.MaxCapacity == 0xDEADU);
        assert(info.Scid == 0xBEEFU);
        assert(QcSysCacheCoreActivateSliceLocked(&st, unsupported[i]) == STATUS_NOT_FOUND);
        assert(QcSysCacheCoreDeactivateSliceLocked(&st, unsupported[i]) == STATUS_NOT_FOUND);
    }

    assert(QcSysCacheCoreGetSliceInfoLocked(NULL, &info) == STATUS_INVALID_PARAMETER);
    assert(QcSysCacheCoreGetSliceInfoLocked(&st, NULL) == STATUS_INVALID_PARAMETER);
    assert(QcSysCacheCoreActivateSliceLocked(NULL, 7U) == STATUS_INVALID_PARAMETER);
    assert(QcSysCacheCoreDeactivateSliceLocked(NULL, 7U) == STATUS_INVALID_PARAMETER);
    printf("[PASS] TestSliceLookupTable (7 valid SM8750P slices + invalid rejection)\n");
}

static void TestPhaseARefcountingAndZeroMmio(void)
{
    QCSC_CORE_STATE st;
    MOCK_LLCC_HW hw;
    QCSYSCACHE8750_STATS stats;

    memset(&hw, 0, sizeof(hw));
    hw.ActCtrlBaseOff = QCSC_DEFAULT_ACT_CTRL_BASE_OFF;
    hw.ActCtrlStride  = QCSC_DEFAULT_ACT_CTRL_STRIDE;

    QcSysCacheCoreInit(&st);
    st.Hal.HalCtx  = &hw;
    st.Hal.Read32  = MockRead32;
    st.Hal.Write32 = MockWrite32;
    st.Hal.StallUs = MockStallUs;
    st.MmioMappedMask = 0x03U; /* Even if mapped, EnableHwActivation == 0 MUST block MMIO */
    assert(st.EnableHwActivation == 0U);

    /* Refcount 0 -> 1 -> 2 -> 1 -> 0 -> 0 (underflow idempotent) on GPU (ClientId 7, Scid 9) */
    assert(QcSysCacheCoreActivateSliceLocked(&st, 7U) == STATUS_SUCCESS);
    assert(st.ActiveSliceMask == (1ULL << 0x09U));
    assert(st.SliceRefCounts[0] == 1U);

    assert(QcSysCacheCoreActivateSliceLocked(&st, 7U) == STATUS_SUCCESS);
    assert(st.SliceRefCounts[0] == 2U);

    assert(QcSysCacheCoreDeactivateSliceLocked(&st, 7U) == STATUS_SUCCESS);
    assert(st.SliceRefCounts[0] == 1U);
    assert(st.ActiveSliceMask == (1ULL << 0x09U));

    assert(QcSysCacheCoreDeactivateSliceLocked(&st, 7U) == STATUS_SUCCESS);
    assert(st.SliceRefCounts[0] == 0U);
    assert(st.ActiveSliceMask == 0ULL);

    /* Extra deactivate on refcount 0 must NOT underflow */
    assert(QcSysCacheCoreDeactivateSliceLocked(&st, 7U) == STATUS_SUCCESS);
    assert(st.SliceRefCounts[0] == 0U);
    assert(st.UnderflowIgnoredCount == 1U);

    /* Strict Phase A invariant: ZERO MMIO events! */
    assert(hw.EventCount == 0U);
    assert(st.HwActivateCount == 0U);
    assert(st.HwDeactivateCount == 0U);

    QcSysCacheCoreFillStatsLocked(&st, &stats);
    assert(stats.Version == QCSYSCACHE8750_STATS_VERSION);
    assert(stats.StructSize == sizeof(QCSYSCACHE8750_STATS));
    assert(stats.EnableHwActivation == 0U);
    assert(stats.ActivateCalls == 2U);
    assert(stats.DeactivateCalls == 3U);
    printf("[PASS] TestPhaseARefcountingAndZeroMmio (0->1->2->1->0 + underflow guard + 0 MMIO)\n");
}

static void TestPhaseBMmioSequenceAndTimeout(void)
{
    QCSC_CORE_STATE st;
    MOCK_LLCC_HW hw;

    memset(&hw, 0, sizeof(hw));
    hw.ActCtrlBaseOff = 0x2000U;
    hw.ActCtrlStride  = 0x1000U;
    hw.PendingPolls   = 2U; /* Exercise polling + KeStallExecutionProcessor path */

    QcSysCacheCoreInit(&st);
    QcSysCacheConfigureParams(&st, 1U, 0x2000U, 0x1000U, 50U, 1U);
    st.MmioMappedMask = 0x03U;
    st.Hal.HalCtx     = &hw;
    st.Hal.Read32     = MockRead32;
    st.Hal.Write32    = MockWrite32;
    st.Hal.StallUs    = MockStallUs;

    /* Activate GPU (ClientId 7 -> Scid 0x09): expected base = 0x2000 + 9*0x1000 = 0xB000 */
    assert(QcSysCacheCoreActivateSliceLocked(&st, 7U) == STATUS_SUCCESS);
    assert(st.ActiveSliceMask == (1ULL << 0x09U));
    assert(st.HwActivateCount == 1U);
    assert(hw.StallCalls == 2U);

    /* Verify exact register sequence:
     *   [0] W bcast_or  0xB000 = 0x03 (ACT_TRIG | ACTIVATE)
     *   [1] W bcast_or  0xB000 = 0x02 (ACTIVATE)
     *   [2] R bcast_and 0xB004 -> 0x00 (pending 1)
     *   [3] R bcast_and 0xB004 -> 0x00 (pending 2)
     *   [4] R bcast_and 0xB004 -> 0x10 (ACT_COMPLETE)
     *   [5] R bcast_or  0xB004 -> 0x01 (DEACTIVATE cleared)
     *   [6] W bcast_or  0xB008 = 0x01 (ACT_CLEAR)
     */
    assert(hw.EventCount == 7U);
    assert(hw.Events[0].IsWrite && hw.Events[0].Bank == QCSC_BANK_BCAST_OR  && hw.Events[0].Offset == 0xB000U && hw.Events[0].Value == 0x03U);
    assert(hw.Events[1].IsWrite && hw.Events[1].Bank == QCSC_BANK_BCAST_OR  && hw.Events[1].Offset == 0xB000U && hw.Events[1].Value == 0x02U);
    assert(!hw.Events[4].IsWrite && hw.Events[4].Bank == QCSC_BANK_BCAST_AND && hw.Events[4].Offset == 0xB004U && (hw.Events[4].Value & 0x10U));
    assert(!hw.Events[5].IsWrite && hw.Events[5].Bank == QCSC_BANK_BCAST_OR  && hw.Events[5].Offset == 0xB004U && (hw.Events[5].Value & 0x02U) == 0U);
    assert(hw.Events[6].IsWrite && hw.Events[6].Bank == QCSC_BANK_BCAST_OR  && hw.Events[6].Offset == 0xB008U && hw.Events[6].Value == 0x01U);

    /* Second ActivateSlice (1 -> 2): MUST NOT emit additional MMIO */
    assert(QcSysCacheCoreActivateSliceLocked(&st, 7U) == STATUS_SUCCESS);
    assert(hw.EventCount == 7U);
    assert(st.HwActivateCount == 1U);

    /* First DeactivateSlice (2 -> 1): MUST NOT emit additional MMIO */
    assert(QcSysCacheCoreDeactivateSliceLocked(&st, 7U) == STATUS_SUCCESS);
    assert(hw.EventCount == 7U);
    assert(st.HwDeactivateCount == 0U);

    /* Second DeactivateSlice (1 -> 0): MUST emit 0x05 -> 0x04 -> polls -> 0x01 */
    hw.EventCount = 0U;
    assert(QcSysCacheCoreDeactivateSliceLocked(&st, 7U) == STATUS_SUCCESS);
    assert(st.ActiveSliceMask == 0ULL);
    assert(st.HwDeactivateCount == 1U);
    assert(hw.EventCount == 5U);
    assert(hw.Events[0].IsWrite && hw.Events[0].Bank == QCSC_BANK_BCAST_OR  && hw.Events[0].Offset == 0xB000U && hw.Events[0].Value == 0x05U);
    assert(hw.Events[1].IsWrite && hw.Events[1].Bank == QCSC_BANK_BCAST_OR  && hw.Events[1].Offset == 0xB000U && hw.Events[1].Value == 0x04U);
    assert(!hw.Events[2].IsWrite && hw.Events[2].Bank == QCSC_BANK_BCAST_AND && hw.Events[2].Offset == 0xB004U && (hw.Events[2].Value & 0x10U));
    assert(!hw.Events[3].IsWrite && hw.Events[3].Bank == QCSC_BANK_BCAST_OR  && hw.Events[3].Offset == 0xB004U && (hw.Events[3].Value & 0x01U) == 0U);
    assert(hw.Events[4].IsWrite && hw.Events[4].Bank == QCSC_BANK_BCAST_OR  && hw.Events[4].Offset == 0xB008U && hw.Events[4].Value == 0x01U);

    /* Timeout test 1: bcast_and ACT_COMPLETE timeout returns STATUS_IO_TIMEOUT safely (no crash!) */
    hw.ForceAndTimeout = TRUE;
    assert(QcSysCacheCoreActivateSliceLocked(&st, 6U) == STATUS_IO_TIMEOUT);
    assert(st.TimeoutCount == 1U);
    assert((st.ActiveSliceMask & (1ULL << 0x0BU)) == 0ULL);

    /* Timeout test 2: bcast_or status timeout returns STATUS_IO_TIMEOUT safely */
    hw.ForceAndTimeout = FALSE;
    hw.ForceOrTimeout  = TRUE;
    assert(QcSysCacheCoreActivateSliceLocked(&st, 6U) == STATUS_IO_TIMEOUT);
    assert(st.TimeoutCount == 2U);
    assert((st.ActiveSliceMask & (1ULL << 0x0BU)) == 0ULL);

    printf("[PASS] TestPhaseBMmioSequenceAndTimeout (0x3->0x2 / 0x5->0x4 + bcast_and/or polls + safe STATUS_IO_TIMEOUT)\n");
}

int main(void)
{
    TestSliceLookupTable();
    TestPhaseARefcountingAndZeroMmio();
    TestPhaseBMmioSequenceAndTimeout();
    printf("[ALL PASS] qcsyscache8750 host ASan+UBSan test suite succeeded!\n");
    return 0;
}
