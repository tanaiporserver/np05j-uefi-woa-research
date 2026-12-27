/*++
    Copyright (c) Microsoft Corporation. All Rights Reserved.
    Copyright (c) Bingxing Wang. All Rights Reserved.
    Copyright (c) LumiaWoA authors. All Rights Reserved.
    Adapted for nubia REDMAGIC Astra (NP05J) 10-Finger Parallel TCM v2 + ZTE Jitter Filter.

    Module Name:
        report.h
--*/

#pragma once

#include "hid.h"
#include "resolutions.h"

typedef enum _OBJECT_STATE
{
    OBJECT_STATE_NOT_PRESENT = 0,
    OBJECT_STATE_FINGER_PRESENT_WITH_ACCURATE_POS = 1,
    OBJECT_STATE_FINGER_PRESENT_WITH_INACCURATE_POS = 2,
    OBJECT_STATE_PALM_REJECTED = 3
} OBJECT_STATE;

typedef struct _DETECTED_OBJECT_POSITION
{
    UINT32 X;
    UINT32 Y;
} DETECTED_OBJECT_POSITION;

typedef struct _DETECTED_OBJECTS
{
    OBJECT_STATE             States[TCM_MAX_FINGERS];
    DETECTED_OBJECT_POSITION Positions[TCM_MAX_FINGERS];
} DETECTED_OBJECTS;

typedef struct _OBJECT_INFO
{
    USHORT  X;
    USHORT  Y;
    UCHAR   Status;       /* OBJECT_STATE */
    BOOLEAN PalmRejected; /* Cancel contact with Confidence=0 on lift */
} OBJECT_INFO;

typedef struct _TOUCH_JITTER_STATE
{
    USHORT    DownX;
    USHORT    DownY;
    ULONGLONG DownTime100ns;
    BOOLEAN   JitterUnlocked;
} TOUCH_JITTER_STATE;

typedef struct _OBJECT_CACHE
{
    OBJECT_INFO        Slot[TCM_MAX_FINGERS];
    TOUCH_JITTER_STATE Jitter[TCM_MAX_FINGERS];
    UINT32             SlotValid;      /* Bitmask of currently active fingers */
    UINT32             SlotDirty;      /* Bitmask of slots lifted in previous frame to evict */
    UINT32             PalmLatched;    /* Bitmask of slots latched as palm until full lift */
    INT32              DownOrder[TCM_MAX_FINGERS];
    INT32              DownCount;
    ULONGLONG          ScanTime100us;  /* 100 us monotonic counter */
} OBJECT_CACHE;

typedef struct _REPORT_CONTEXT
{
    OBJECT_CACHE            Cache;
    TOUCH_SCREEN_PROPERTIES Props;
#ifndef NP05J_HOST_TEST
    WDFQUEUE                PingPongQueue;
    WDFSPINLOCK             PendingReportLock;
#endif
    HID_INPUT_REPORT        PendingLiftReport;
    BOOLEAN                 HasPendingLiftReport;
    ULONG                   TouchFramesSubmitted;
    ULONG                   HidDropCount;
    ULONG                   LastX;
    ULONG                   LastY;
    ULONG                   LastActiveCount;
    ULONG                   PalmRejectCount;
    ULONGLONG               LastValidTouch100ns;
    ULONGLONG               JitterTimer100ns; /* dtbo_35 zte,tp_jitter_timer = 0x50 (80 ms = 800000) */
} REPORT_CONTEXT, *PREPORT_CONTEXT;

/* Pure testable state-machine helpers (no globals, per-device context) */
VOID
ReportResetCache(
    _Inout_ PREPORT_CONTEXT ReportContext
    );

BOOLEAN
ReportBuildParallelTouchReport(
    _Inout_ PREPORT_CONTEXT ReportContext,
    _In_ const DETECTED_OBJECTS *Data,
    _In_ ULONGLONG Now100ns,
    _In_ ULONG EffectiveJitterPx,
    _Out_ PHID_INPUT_REPORT OutReport
    );

#ifndef NP05J_HOST_TEST
NTSTATUS
ReportObjects(
    _Inout_ PREPORT_CONTEXT ReportContext,
    _In_ const DETECTED_OBJECTS *Data,
    _In_ ULONGLONG Now100ns,
    _In_ ULONG EffectiveJitterPx
    );

NTSTATUS
ReportReleaseAllContacts(
    _Inout_ PREPORT_CONTEXT ReportContext,
    _In_ ULONGLONG Now100ns
    );
#endif
