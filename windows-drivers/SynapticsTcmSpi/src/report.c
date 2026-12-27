/*++
    Copyright (c) Microsoft Corporation. All Rights Reserved.
    Copyright (c) Bingxing Wang. All Rights Reserved.
    Copyright (c) LumiaWoA authors. All Rights Reserved.
    Adapted for nubia REDMAGIC Astra (NP05J) 10-Finger Parallel Mode + ZTE Jitter Filter.

    Module Name:
        report.c

    Abstract:
        Per-device touch contact cache (adapted from WOA-Project/SynapticsTouch
        ReportUpdateLocalObjectCache), official ZTE two-stage tap jitter deadband
        (zte_tpd.ko tpd_touch_press: 3px <= 100ms, 1px > 100ms, 0px in GameMode),
        hardware palm-latch suppression, and atomic 10-finger 64-byte parallel
        Windows 11 HID input reporting.
--*/

#ifndef NP05J_HOST_TEST
#include <internal.h>
#else
#include <string.h>
#include <report.h>
#endif

VOID
ReportResetCache(
    _Inout_ PREPORT_CONTEXT ReportContext
    )
{
    if (ReportContext == NULL) {
        return;
    }
    RtlZeroMemory(&ReportContext->Cache, sizeof(ReportContext->Cache));
    ReportContext->LastActiveCount = 0U;
}

/*
 * Evict lifted slots from DownOrder, apply hardware palm latching, coordinate
 * translation, and ZTE two-stage jitter deadband, and emit a single atomic
 * 10-finger Parallel Mode Windows 11 HID input report.
 *
 * Returns TRUE if OutReport contains contacts (active or lifted) that must be
 * delivered to HIDClass; FALSE if screen is idle with no state transition.
 */
BOOLEAN
ReportBuildParallelTouchReport(
    _Inout_ PREPORT_CONTEXT ReportContext,
    _In_ const DETECTED_OBJECTS *Data,
    _In_ ULONGLONG Now100ns,
    _In_ ULONG EffectiveJitterPx,
    _Out_ PHID_INPUT_REPORT OutReport
    )
{
    OBJECT_CACHE *cache = &ReportContext->Cache;
    UCHAR outIdx = 0U;
    UCHAR activeCount = 0U;

    RtlZeroMemory(OutReport, sizeof(*OutReport));

    /*
     * Phase 1: Evict slots marked dirty (lifted) during the previous HID frame,
     * preserving WOA-Project/SynapticsTouch DownOrder chronological reporting.
     */
    for (INT32 i = 0; i < (INT32)TCM_MAX_FINGERS; i++) {
        UINT32 bit = (1U << i);
        if ((cache->SlotDirty & bit) == 0U) {
            continue;
        }

        if (cache->DownCount > 0) {
            INT32 j;
            for (j = 0; j < cache->DownCount; j++) {
                if (cache->DownOrder[j] == i) {
                    break;
                }
            }
            if (j < cache->DownCount) {
                for (; j < cache->DownCount - 1; j++) {
                    cache->DownOrder[j] = cache->DownOrder[j + 1];
                }
                cache->DownCount--;
            }
        }

        cache->SlotDirty &= ~bit;
        cache->Slot[i].PalmRejected = FALSE;
    }

    /*
     * Phase 2: Ingest newly parsed Synaptics TCM v2 object classifications,
     * apply ZTE palm latching + coordinate mapping + ZTE two-stage jitter hysteresis.
     */
    for (INT32 i = 0; i < (INT32)TCM_MAX_FINGERS; i++) {
        UINT32 bit = (1U << i);
        OBJECT_STATE st = Data->States[i];
        BOOLEAN wasValid = ((cache->SlotValid & bit) != 0U);

        if (st == OBJECT_STATE_PALM_REJECTED) {
            /* Hardware palm detected: latch until full slot lift and cancel with Confidence=0 */
            cache->PalmLatched |= bit;
            ReportContext->PalmRejectCount++;
            if (wasValid) {
                cache->Slot[i].Status       = (UCHAR)OBJECT_STATE_NOT_PRESENT;
                cache->Slot[i].PalmRejected = TRUE;
                cache->SlotDirty           |= bit;
                cache->SlotValid           &= ~bit;
            }
            continue;
        }

        if (st == OBJECT_STATE_NOT_PRESENT) {
            /* Full lift clears palm latch for this slot */
            cache->PalmLatched &= ~bit;
            if (wasValid) {
                cache->Slot[i].Status       = (UCHAR)OBJECT_STATE_NOT_PRESENT;
                cache->Slot[i].PalmRejected = FALSE;
                cache->SlotDirty           |= bit;
                cache->SlotValid           &= ~bit;
            }
            continue;
        }

        /* Finger (or gloved finger / stylus) present, unless latched as palm */
        if ((cache->PalmLatched & bit) != 0U) {
            if (wasValid) {
                cache->Slot[i].Status       = (UCHAR)OBJECT_STATE_NOT_PRESENT;
                cache->Slot[i].PalmRejected = TRUE;
                cache->SlotDirty           |= bit;
                cache->SlotValid           &= ~bit;
            }
            continue;
        }

        /* Translate sensor coordinates -> display coordinates (nearest-integer 64-bit) */
        USHORT sx = (USHORT)((Data->Positions[i].X > 0xFFFFU) ? 0xFFFFU : Data->Positions[i].X);
        USHORT sy = (USHORT)((Data->Positions[i].Y > 0xFFFFU) ? 0xFFFFU : Data->Positions[i].Y);
        TchTranslateToDisplayCoordinates(&sx, &sy, &ReportContext->Props);

        TOUCH_JITTER_STATE *jState = &cache->Jitter[i];

        if (!wasValid) {
            /* New touch down: record anchor & insert into DownOrder */
            if (cache->DownCount < (INT32)TCM_MAX_FINGERS) {
                cache->SlotValid |= bit;
                cache->DownOrder[cache->DownCount++] = i;
            } else {
                continue;
            }
            jState->DownX          = sx;
            jState->DownY          = sy;
            jState->DownTime100ns  = Now100ns;
            jState->JitterUnlocked = (EffectiveJitterPx == 0U) ? TRUE : FALSE;
        } else if (!jState->JitterUnlocked) {
            /*
             * Official ZTE zte_tpd.ko tpd_touch_press (0x68d4..0x6964) + dtbo_35_id0x0.dts:17533-17534
             * (zte,tp_jitter_timer = <0x50> = 80 ms, zte,tp_jitter_check = <0x01> in native 10x
             *  S3930TB0A0 23999x15039 sensor coordinate space):
             *   - First <= 80 ms (tap landing): 3 * EffectiveJitterPx (default 3 units = 0.3 display px!)
             *   - After > 80 ms (hold):         1 * EffectiveJitterPx (default 1 unit  = 0.1 display px!)
             *   - Permanently unlocks on first motion exceeding threshold -> zero drag stickiness!
             */
            ULONGLONG jitterWin = (ReportContext->JitterTimer100ns > 0ULL) ? ReportContext->JitterTimer100ns : 800000ULL;
            ULONGLONG elapsed = (Now100ns >= jState->DownTime100ns) ? (Now100ns - jState->DownTime100ns) : 0ULL;
            ULONG thresh = (elapsed <= jitterWin) ? (3U * EffectiveJitterPx) : EffectiveJitterPx;
            ULONG dx = (sx > jState->DownX) ? (ULONG)(sx - jState->DownX) : (ULONG)(jState->DownX - sx);
            ULONG dy = (sy > jState->DownY) ? (ULONG)(sy - jState->DownY) : (ULONG)(jState->DownY - sy);

            if (dx <= thresh && dy <= thresh) {
                sx = jState->DownX;
                sy = jState->DownY;
            } else {
                jState->JitterUnlocked = TRUE;
            }
        }

        cache->Slot[i].X            = sx;
        cache->Slot[i].Y            = sy;
        cache->Slot[i].Status       = (UCHAR)st;
        cache->Slot[i].PalmRejected = FALSE;
    }

    cache->ScanTime100us = Now100ns / 1000ULL;

    if (cache->DownCount <= 0) {
        ReportContext->LastActiveCount = 0U;
        return FALSE;
    }

    /*
     * Phase 3: Pack ALL active + newly lifted contacts atomically into a single
     * 64-byte Windows 11 Parallel Mode HID report (zero split-report jitter!).
     */
    OutReport->ReportID = REPORTID_FINGER;

    for (INT32 idx = 0; idx < cache->DownCount && outIdx < TCM_MAX_FINGERS; idx++) {
        INT32 slotIdx = cache->DownOrder[idx];
        const OBJECT_INFO *info = &cache->Slot[slotIdx];
        HID_TOUCH_FINGER *dst = &OutReport->TouchReport.Contacts[outIdx];

        dst->ContactID = (UCHAR)slotIdx;
        dst->X         = info->X;
        dst->Y         = info->Y;
        dst->Padding   = 0U;

        if (info->Status != OBJECT_STATE_NOT_PRESENT) {
            /* Active finger: Confidence = 1, TipSwitch = 1 */
            dst->Confidence = 1U;
            dst->TipSwitch  = 1U;
            ReportContext->LastX = info->X;
            ReportContext->LastY = info->Y;
            activeCount++;
        } else {
            /* Lifted finger: Confidence = 0 if palm-cancelled, else 1; TipSwitch = 0 */
            dst->Confidence = info->PalmRejected ? 0U : 1U;
            dst->TipSwitch  = 0U;
        }
        outIdx++;
    }

    OutReport->TouchReport.ScanTime     = (USHORT)(cache->ScanTime100us & 0xFFFFULL);
    OutReport->TouchReport.ContactCount = outIdx;

    ReportContext->LastActiveCount      = activeCount;
    ReportContext->LastValidTouch100ns  = Now100ns;
    return (outIdx > 0U);
}

#ifndef NP05J_HOST_TEST

static
BOOLEAN
ReportContainsLift(
    _In_ const HID_INPUT_REPORT *Report
    )
{
    UCHAR count = Report->TouchReport.ContactCount;
    if (count > TCM_MAX_FINGERS) {
        count = TCM_MAX_FINGERS;
    }
    for (UCHAR i = 0; i < count; i++) {
        if (Report->TouchReport.Contacts[i].TipSwitch == 0U) {
            return TRUE;
        }
    }
    return FALSE;
}

NTSTATUS
ReportObjects(
    _Inout_ PREPORT_CONTEXT ReportContext,
    _In_ const DETECTED_OBJECTS *Data,
    _In_ ULONGLONG Now100ns,
    _In_ ULONG EffectiveJitterPx
    )
{
    HID_INPUT_REPORT hidReport;

    /* Flush any latched lift report BEFORE emitting a new frame so HIDClass never misses TipSwitch=0 */
    if (ReportContext->PendingReportLock != NULL) {
        HID_INPUT_REPORT pendingLift;
        BOOLEAN havePending = FALSE;
        WdfSpinLockAcquire(ReportContext->PendingReportLock);
        if (ReportContext->HasPendingLiftReport) {
            pendingLift = ReportContext->PendingLiftReport;
            ReportContext->HasPendingLiftReport = FALSE;
            havePending = TRUE;
        }
        WdfSpinLockRelease(ReportContext->PendingReportLock);
        if (havePending) {
            NTSTATUS liftSt = TchSendReport(ReportContext->PingPongQueue, &pendingLift);
            if (NT_SUCCESS(liftSt)) {
                ReportContext->TouchFramesSubmitted++;
            } else {
                WdfSpinLockAcquire(ReportContext->PendingReportLock);
                if (!ReportContext->HasPendingLiftReport) {
                    ReportContext->PendingLiftReport = pendingLift;
                    ReportContext->HasPendingLiftReport = TRUE;
                }
                WdfSpinLockRelease(ReportContext->PendingReportLock);
            }
        }
    }

    if (!ReportBuildParallelTouchReport(ReportContext, Data, Now100ns, EffectiveJitterPx, &hidReport)) {
        return STATUS_NO_DATA_DETECTED;
    }

    NTSTATUS status = TchSendReport(ReportContext->PingPongQueue, &hidReport);
    if (NT_SUCCESS(status)) {
        ReportContext->TouchFramesSubmitted++;
    } else {
        ReportContext->HidDropCount++;
        /* Never lose a finger-lift report when PingPongQueue is momentarily empty during fast swipes */
        if (ReportContainsLift(&hidReport) && ReportContext->PendingReportLock != NULL) {
            WdfSpinLockAcquire(ReportContext->PendingReportLock);
            ReportContext->PendingLiftReport    = hidReport;
            ReportContext->HasPendingLiftReport = TRUE;
            WdfSpinLockRelease(ReportContext->PendingReportLock);
        }
    }
    return status;
}

NTSTATUS
ReportReleaseAllContacts(
    _Inout_ PREPORT_CONTEXT ReportContext,
    _In_ ULONGLONG Now100ns
    )
{
    if (ReportContext == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (ReportContext->Cache.SlotValid == 0U && ReportContext->Cache.DownCount == 0) {
        ReportContext->Cache.PalmLatched = 0U;
        return STATUS_NO_DATA_DETECTED;
    }

    DETECTED_OBJECTS empty;
    RtlZeroMemory(&empty, sizeof(empty));
    ReportContext->Cache.PalmLatched = 0U;

    NTSTATUS status = ReportObjects(ReportContext, &empty, Now100ns, 0U);
    /* Clean out any residual dirty slots immediately so cache starts fresh after release */
    ReportResetCache(ReportContext);
    return status;
}

#endif /* !NP05J_HOST_TEST */
