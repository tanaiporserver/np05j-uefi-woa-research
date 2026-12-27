/*++
    Copyright (c) Microsoft Corporation. All Rights Reserved.
    Copyright (c) Bingxing Wang. All Rights Reserved.
    Copyright (c) LumiaWoA authors. All Rights Reserved.
    Adapted for nubia REDMAGIC Astra (NP05J) 10-Finger Parallel HID Touch Screen.

    Module Name:
        hid.h

    Abstract:
        HID report descriptors, 64-byte atomic 10-finger parallel input report,
        THQA certification blob, and mshidkmdf IOCTL handler declarations.
--*/

#pragma once

#include "HidCommon.h"
#include "resolutions.h"

#ifndef NP05J_HOST_TEST
#include <hidport.h>
#endif

/* Vendor / Product Identity (Synaptics + NP05J HX8874 panel touch) */
#define NP05J_HID_VENDOR_ID         0x06CBU
#define NP05J_HID_PRODUCT_ID        0x8874U
#define NP05J_HID_VERSION_NUMBER    0x0400U /* v4.0.0.0 WOA-SynapticsTouch + TCM v2 Native */

extern const USHORT gOEMVendorID;
extern const USHORT gOEMProductID;
extern const USHORT gOEMVersionID;
extern const UCHAR  gWinTouchThqaBlob[256];
extern const UCHAR  gReportDescriptor[];
extern const ULONG  gdwcbReportDescriptor;

#ifndef NP05J_HOST_TEST
extern const PWSTR gpwstrManufacturerID;
extern const PWSTR gpwstrProductID;
extern const PWSTR gpwstrSerialNumber;
extern const HID_DESCRIPTOR gHidDescriptor;
#endif

#pragma pack(push, 1)

/* REPORTID_DEVICE_CAPS (0x02) */
typedef struct _PTP_DEVICE_CAPS_FEATURE_REPORT {
    UCHAR ReportID;
    UCHAR MaximumContactPoints;
} PTP_DEVICE_CAPS_FEATURE_REPORT, *PPTP_DEVICE_CAPS_FEATURE_REPORT;

/* REPORTID_THQA (0x03) — 257 bytes (ReportID + 256-byte MS Win11 Touch HQA blob) */
typedef struct _PTP_DEVICE_HQA_CERTIFICATION_REPORT {
    UCHAR ReportID;
    UCHAR CertificationBlob[256];
} PTP_DEVICE_HQA_CERTIFICATION_REPORT, *PPTP_DEVICE_HQA_CERTIFICATION_REPORT;

/* REPORTID_REPORTMODE (0x04) */
typedef struct _PTP_DEVICE_INPUT_MODE_REPORT {
    UCHAR ReportID;
    UCHAR Mode;
    UCHAR DeviceID;
} PTP_DEVICE_INPUT_MODE_REPORT, *PPTP_DEVICE_INPUT_MODE_REPORT;

/* Single finger slot in 10-finger Parallel Mode input report (6 bytes) */
typedef struct _HID_TOUCH_FINGER {
    UCHAR  Confidence : 1;  /* bit 0: Usage 0x47 Confidence (0 = palm reject) */
    UCHAR  TipSwitch  : 1;  /* bit 1: Usage 0x42 Tip Switch (1 = touching) */
    UCHAR  Padding    : 6;  /* bits 2..7: Constant padding */
    UCHAR  ContactID;       /* Usage 0x51 Contact Identifier (0..15) */
    USHORT X;               /* Usage 0x30 X (0 .. DisplayPhysicalWidth - 1) */
    USHORT Y;               /* Usage 0x31 Y (0 .. DisplayPhysicalHeight - 1) */
} HID_TOUCH_FINGER, *PHID_TOUCH_FINGER;

/* Atomic 10-finger parallel touch payload (63 bytes) */
typedef struct _HID_TOUCH_REPORT {
    HID_TOUCH_FINGER Contacts[TCM_MAX_FINGERS];
    USHORT           ScanTime;      /* Usage 0x56 Scan Time in 100 us units */
    UCHAR            ContactCount;  /* Usage 0x54 Contact Count (0..10) */
} HID_TOUCH_REPORT, *PHID_TOUCH_REPORT;

/* Full HID Input Report delivered to HIDClass (exact 64 bytes) */
typedef struct _HID_INPUT_REPORT {
    UCHAR            ReportID;      /* REPORTID_FINGER (0x01) */
    HID_TOUCH_REPORT TouchReport;
} HID_INPUT_REPORT, *PHID_INPUT_REPORT;

#pragma pack(pop)

/* Static compile-time layout assertions */
#ifndef NP05J_HOST_TEST
C_ASSERT(sizeof(HID_TOUCH_FINGER) == 6);
C_ASSERT(sizeof(HID_TOUCH_REPORT) == 63);
C_ASSERT(sizeof(HID_INPUT_REPORT) == 64);
C_ASSERT(sizeof(PTP_DEVICE_CAPS_FEATURE_REPORT) == 2);
C_ASSERT(sizeof(PTP_DEVICE_HQA_CERTIFICATION_REPORT) == 257);
C_ASSERT(sizeof(PTP_DEVICE_INPUT_MODE_REPORT) == 3);
#endif

/* Pure descriptor patching helper (shared with host unit test) */
VOID
TchPatchHidReportDescriptor(
    _Inout_updates_bytes_(DescLen) PUCHAR DescBuf,
    _In_ ULONG DescLen,
    _In_ const TOUCH_SCREEN_PROPERTIES *Props
    );

#ifndef NP05J_HOST_TEST

NTSTATUS
TchSendReport(
    _In_ WDFQUEUE PingPongQueue,
    _In_ const HID_INPUT_REPORT *HidReportFromDriver
    );

NTSTATUS
TchReadReport(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request,
    _Out_ BOOLEAN *Pending
    );

NTSTATUS
TchGetHidDescriptor(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request
    );

NTSTATUS
TchGetReportDescriptor(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request
    );

NTSTATUS
TchGetDeviceAttributes(
    _In_ WDFREQUEST Request
    );

NTSTATUS
TchGetString(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request
    );

NTSTATUS
TchGetFeatureReport(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request
    );

NTSTATUS
TchSetFeatureReport(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request
    );

#endif /* !NP05J_HOST_TEST */
