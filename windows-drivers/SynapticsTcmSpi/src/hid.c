/*++
    Copyright (c) Microsoft Corporation. All Rights Reserved.
    Copyright (c) Bingxing Wang. All Rights Reserved.
    Copyright (c) Roman Masanin. All Rights Reserved.
    Copyright (c) LumiaWoA authors. All Rights Reserved.
    Adapted for nubia REDMAGIC Astra (NP05J) 10-Finger Parallel HID Touch Screen.

    Module Name:
        hid.c

    Abstract:
        HID miniport descriptor generation (dynamic X/Y & 10um physical bounds),
        atomic 10-finger parallel HID input report completion, and HID feature
        reports (Device Caps = 10, fixed 256-byte THQA blob, Report Mode).
--*/

#ifndef NP05J_HOST_TEST
#include <internal.h>
#else
#include <string.h>
#include <hid.h>
#endif

const USHORT gOEMVendorID  = NP05J_HID_VENDOR_ID;
const USHORT gOEMProductID = NP05J_HID_PRODUCT_ID;
const USHORT gOEMVersionID = NP05J_HID_VERSION_NUMBER;

#ifndef NP05J_HOST_TEST
const PWSTR gpwstrManufacturerID = L"Synaptics";
const PWSTR gpwstrProductID      = L"NP05J Synaptics TCM v2 Touch";
const PWSTR gpwstrSerialNumber   = L"SYNA8874";
#endif

/*
 * Standard Microsoft Windows 8/10/11 HID Touch Certification (THQA) blob (256 bytes).
 * Fixes upstream WOA-Project/SynapticsTouch comma-operator bug in TchGetFeatureReport.
 */
const UCHAR gWinTouchThqaBlob[256] = {
    0xFC, 0x28, 0xFE, 0x84, 0x40, 0xCB, 0x9A, 0x87, 0x0D, 0xBE, 0x57, 0x3C, 0xB6, 0x70, 0x09, 0x88,
    0x07, 0x97, 0x2D, 0x2B, 0xE3, 0x38, 0x34, 0xB6, 0x6C, 0xED, 0xB0, 0xF7, 0xE5, 0x9C, 0xF6, 0xC2,
    0x2E, 0x84, 0x1B, 0xE8, 0xB4, 0x51, 0x78, 0x43, 0x1F, 0x28, 0x4B, 0x7C, 0x2D, 0x53, 0xAF, 0xFC,
    0x47, 0x70, 0x1B, 0x59, 0x6F, 0x74, 0x43, 0xC4, 0xF3, 0x47, 0x18, 0x53, 0x1A, 0xA2, 0xA1, 0x71,
    0xC7, 0x95, 0x0E, 0x31, 0x55, 0x21, 0xD3, 0xB5, 0x1E, 0xE9, 0x0C, 0xBA, 0xEC, 0xB8, 0x89, 0x19,
    0x3E, 0xB3, 0xAF, 0x75, 0x81, 0x9D, 0x53, 0xB9, 0x41, 0x57, 0xF4, 0x6D, 0x39, 0x25, 0x29, 0x7C,
    0x87, 0xD9, 0xB4, 0x98, 0x45, 0x7D, 0xA7, 0x26, 0x9C, 0x65, 0x3B, 0x85, 0x68, 0x89, 0xD7, 0x3B,
    0xBD, 0xFF, 0x14, 0x67, 0xF2, 0x2B, 0xF0, 0x2A, 0x41, 0x54, 0xF0, 0xFD, 0x2C, 0x66, 0x7C, 0xF8,
    0xC0, 0x8F, 0x33, 0x13, 0x03, 0xF1, 0xD3, 0xC1, 0x0B, 0x89, 0xD9, 0x1B, 0x62, 0xCD, 0x51, 0xB7,
    0x80, 0xB8, 0xAF, 0x3A, 0x10, 0xC1, 0x8A, 0x5B, 0xE8, 0x8A, 0x56, 0xF0, 0x8C, 0xAA, 0xFA, 0x35,
    0xE9, 0x42, 0xC4, 0xD8, 0x55, 0xC3, 0x38, 0xCC, 0x2B, 0x53, 0x5C, 0x69, 0x52, 0xD5, 0xC8, 0x73,
    0x02, 0x38, 0x7C, 0x73, 0xB6, 0x41, 0xE7, 0xFF, 0x05, 0xD8, 0x2B, 0x79, 0x9A, 0xE2, 0x34, 0x60,
    0x8F, 0xA3, 0x32, 0x1F, 0x09, 0x78, 0x62, 0xBC, 0x80, 0xE3, 0x0F, 0xBD, 0x65, 0x20, 0x08, 0x13,
    0xC1, 0xE2, 0xEE, 0x53, 0x2D, 0x86, 0x7E, 0xA7, 0x5A, 0xC5, 0xD3, 0x7D, 0x98, 0xBE, 0x31, 0x48,
    0x1F, 0xFB, 0xDA, 0xAF, 0xA2, 0xA8, 0x6A, 0x89, 0xD6, 0xBF, 0xF2, 0xD3, 0x32, 0x2A, 0x9A, 0xE4,
    0xCF, 0x17, 0xB7, 0xB8, 0xF4, 0xE1, 0x33, 0x08, 0x24, 0x8B, 0xC4, 0x43, 0xA5, 0xE5, 0x24, 0xC2
};

/*
 * Windows 11 10-Finger Parallel Mode HID Touch Screen Report Descriptor.
 * Logical X/Y max and Physical X/Y max (10 um units: SI cm * 10^-3) are patched
 * dynamically at descriptor fetch time using TOUCH_SCREEN_PROPERTIES.
 */
#define NP05J_FINGER_COLLECTION_DESC \
    USAGE_PAGE, 0x0DU,               /* Usage Page (Digitizer) */ \
    USAGE, 0x22U,                    /* Usage (Finger) */ \
    BEGIN_COLLECTION, 0x02U,         /* Collection (Logical) */ \
        USAGE, 0x47U,                /*   Usage (Confidence) */ \
        USAGE, 0x42U,                /*   Usage (Tip Switch) */ \
        LOGICAL_MINIMUM, 0x00U,      /*   Logical Minimum (0) */ \
        LOGICAL_MAXIMUM, 0x01U,      /*   Logical Maximum (1) */ \
        REPORT_SIZE, 0x01U,          /*   Report Size (1) */ \
        REPORT_COUNT, 0x02U,         /*   Report Count (2) */ \
        INPUT, 0x02U,                /*   Input (Data,Var,Abs) */ \
        REPORT_SIZE, 0x06U,          /*   Report Size (6) padding */ \
        REPORT_COUNT, 0x01U,         /*   Report Count (1) */ \
        INPUT, 0x03U,                /*   Input (Const,Var,Abs) */ \
        USAGE, 0x51U,                /*   Usage (Contact Identifier) */ \
        REPORT_SIZE, 0x08U,          /*   Report Size (8) */ \
        REPORT_COUNT, 0x01U,         /*   Report Count (1) */ \
        LOGICAL_MINIMUM, 0x00U,      /*   Logical Minimum (0) */ \
        LOGICAL_MAXIMUM, 0x0FU,      /*   Logical Maximum (15) */ \
        INPUT, 0x02U,                /*   Input (Data,Var,Abs) */ \
        USAGE_PAGE, 0x01U,           /*   Usage Page (Generic Desktop) */ \
        UNIT_EXPONENT, 0x0DU,        /*   Unit Exponent (-3 -> 10 um in cm) */ \
        UNIT, 0x11U,                 /*   Unit (SI Linear Length: cm) */ \
        REPORT_SIZE, 0x10U,          /*   Report Size (16) */ \
        REPORT_COUNT, 0x01U,         /*   Report Count (1) */ \
        LOGICAL_MINIMUM, 0x00U,      /*   Logical Minimum (0) */ \
        LOGICAL_MAXIMUM_2, X_MASK,   /*   Logical Max X (patched: 2399) */ \
        PHYSICAL_MINIMUM, 0x00U,     /*   Physical Minimum (0) */ \
        PHYSICAL_MAXIMUM_2, X_MASK,  /*   Physical Max X (patched: 19500 = 195.0 mm) */ \
        USAGE, 0x30U,                /*   Usage (X) */ \
        INPUT, 0x02U,                /*   Input (Data,Var,Abs) */ \
        LOGICAL_MAXIMUM_2, Y_MASK,   /*   Logical Max Y (patched: 1503) */ \
        PHYSICAL_MAXIMUM_2, Y_MASK,  /*   Physical Max Y (patched: 12220 = 122.2 mm) */ \
        USAGE, 0x31U,                /*   Usage (Y) */ \
        INPUT, 0x02U,                /*   Input (Data,Var,Abs) */ \
        UNIT_EXPONENT, 0x00U,        /*   Reset Unit Exponent (0) */ \
        UNIT, 0x00U,                 /*   Reset Unit (None) */ \
        PHYSICAL_MINIMUM, 0x00U,     /*   Reset Physical Min (0) */ \
        PHYSICAL_MAXIMUM, 0x00U,     /*   Reset Physical Max (0) */ \
    END_COLLECTION

const UCHAR gReportDescriptor[] = {
    USAGE_PAGE, 0x0DU,               /* Usage Page (Digitizer) */
    USAGE, 0x04U,                    /* Usage (Touch Screen) */
    BEGIN_COLLECTION, 0x01U,         /* Collection (Application) */
        REPORT_ID, REPORTID_FINGER,
        NP05J_FINGER_COLLECTION_DESC, /* Finger 0 */
        NP05J_FINGER_COLLECTION_DESC, /* Finger 1 */
        NP05J_FINGER_COLLECTION_DESC, /* Finger 2 */
        NP05J_FINGER_COLLECTION_DESC, /* Finger 3 */
        NP05J_FINGER_COLLECTION_DESC, /* Finger 4 */
        NP05J_FINGER_COLLECTION_DESC, /* Finger 5 */
        NP05J_FINGER_COLLECTION_DESC, /* Finger 6 */
        NP05J_FINGER_COLLECTION_DESC, /* Finger 7 */
        NP05J_FINGER_COLLECTION_DESC, /* Finger 8 */
        NP05J_FINGER_COLLECTION_DESC, /* Finger 9 */
        USAGE_PAGE, 0x0DU,           /* Usage Page (Digitizer) */
        USAGE, 0x56U,                /* Usage (Scan Time) */
        UNIT_EXPONENT, 0x0CU,        /* Unit Exponent (-4 -> 100 us) */
        UNIT_2, 0x01U, 0x10U,        /* Unit (SI Linear Time: Seconds) */
        LOGICAL_MINIMUM, 0x00U,      /* Logical Minimum (0) */
        LOGICAL_MAXIMUM_3, 0xFFU, 0xFFU, 0x00U, 0x00U, /* Logical Max (65535) */
        PHYSICAL_MINIMUM, 0x00U,     /* Physical Minimum (0) */
        PHYSICAL_MAXIMUM_3, 0xFFU, 0xFFU, 0x00U, 0x00U, /* Physical Max (65535) */
        REPORT_SIZE, 0x10U,          /* Report Size (16) */
        REPORT_COUNT, 0x01U,         /* Report Count (1) */
        INPUT, 0x02U,                /* Input (Data,Var,Abs) */
        UNIT_EXPONENT, 0x00U,        /* Reset Unit Exponent (0) */
        UNIT, 0x00U,                 /* Reset Unit (None) */
        PHYSICAL_MINIMUM, 0x00U,     /* Reset Physical Min (0) */
        PHYSICAL_MAXIMUM, 0x00U,     /* Reset Physical Max (0) */
        USAGE, 0x54U,                /* Usage (Contact Count) */
        LOGICAL_MINIMUM, 0x00U,      /* Logical Minimum (0) */
        LOGICAL_MAXIMUM, TCM_MAX_FINGERS, /* Logical Maximum (10) */
        REPORT_SIZE, 0x08U,          /* Report Size (8) */
        REPORT_COUNT, 0x01U,         /* Report Count (1) */
        INPUT, 0x02U,                /* Input (Data,Var,Abs) */

        /* Feature: Contact Count Maximum (REPORTID_DEVICE_CAPS = 0x02) */
        REPORT_ID, REPORTID_DEVICE_CAPS,
        USAGE, 0x55U,                /* Usage (Contact Count Maximum) */
        LOGICAL_MINIMUM, 0x00U,
        LOGICAL_MAXIMUM, TCM_MAX_FINGERS,
        REPORT_SIZE, 0x08U,
        REPORT_COUNT, 0x01U,
        FEATURE, 0x02U,              /* Feature (Data,Var,Abs) */

        /* Feature: Windows Touch HQA Certification Blob (REPORTID_THQA = 0x03) */
        REPORT_ID, REPORTID_THQA,
        USAGE_PAGE_1, 0x00U, 0xFFU,  /* Usage Page (Vendor Defined 0xFF00) */
        USAGE, 0xC5U,                /* Usage (Device Certification Status) */
        LOGICAL_MINIMUM, 0x00U,
        LOGICAL_MAXIMUM_2, 0xFFU, 0x00U,
        REPORT_SIZE, 0x08U,
        REPORT_COUNT_2, 0x00U, 0x01U, /* Report Count (256) */
        FEATURE, 0x02U,              /* Feature (Data,Var,Abs) */
    END_COLLECTION,

    /* Device Configuration TLC for Report Mode Feature (REPORTID_REPORTMODE = 0x04) */
    USAGE_PAGE, 0x0DU,               /* Usage Page (Digitizer) */
    USAGE, 0x0EU,                    /* Usage (Device Configuration) */
    BEGIN_COLLECTION, 0x01U,         /* Collection (Application) */
        REPORT_ID, REPORTID_REPORTMODE,
        USAGE, 0x22U,                /* Usage (Finger) */
        BEGIN_COLLECTION, 0x02U,     /* Collection (Logical) */
            USAGE, 0x52U,            /*   Usage (Device Mode) */
            USAGE, 0x53U,            /*   Usage (Device Identifier) */
            LOGICAL_MINIMUM, 0x00U,
            LOGICAL_MAXIMUM, 0x0AU,
            REPORT_SIZE, 0x08U,
            REPORT_COUNT, 0x02U,
            FEATURE, 0x02U,          /*   Feature (Data,Var,Abs) */
        END_COLLECTION,
    END_COLLECTION
};

const ULONG gdwcbReportDescriptor = (ULONG)sizeof(gReportDescriptor);

#ifndef NP05J_HOST_TEST
const HID_DESCRIPTOR gHidDescriptor = {
    sizeof(HID_DESCRIPTOR),
    HID_HID_DESCRIPTOR_TYPE,
    HID_REVISION,
    0,
    1,
    {
        HID_REPORT_DESCRIPTOR_TYPE,
        (USHORT)sizeof(gReportDescriptor)
    }
};
#endif

VOID
TchPatchHidReportDescriptor(
    _Inout_updates_bytes_(DescLen) PUCHAR DescBuf,
    _In_ ULONG DescLen,
    _In_ const TOUCH_SCREEN_PROPERTIES *Props
    )
{
    UINT32 logMaxX  = (Props->HidLogicalMaxX > 0U)
        ? Props->HidLogicalMaxX
        : ((Props->DisplayPhysicalWidth > 0U) ? (Props->DisplayPhysicalWidth - 1U) : NP05J_HID_MAX_X);
    UINT32 logMaxY  = (Props->HidLogicalMaxY > 0U)
        ? Props->HidLogicalMaxY
        : ((Props->DisplayPhysicalHeight > 0U) ? (Props->DisplayPhysicalHeight - 1U) : NP05J_HID_MAX_Y);
    UINT32 physMaxX = (Props->DisplayWidth10um > 0U) ? Props->DisplayWidth10um : NP05J_DISPLAY_WIDTH_10UM;
    UINT32 physMaxY = (Props->DisplayHeight10um > 0U) ? Props->DisplayHeight10um : NP05J_DISPLAY_HEIGHT_10UM;

    /* Clamp to positive 16-bit signed HID range (<= 32767) so HID parser treats as positive */
    if (logMaxX  > 0x7FFFU) logMaxX  = 0x7FFFU;
    if (logMaxY  > 0x7FFFU) logMaxY  = 0x7FFFU;
    if (physMaxX > 0x7FFFU) physMaxX = 0x7FFFU;
    if (physMaxY > 0x7FFFU) physMaxY = 0x7FFFU;

    if (DescLen < 3U) {
        return;
    }

    for (ULONG i = 0; i <= DescLen - 3U; i++) {
        if (DescBuf[i] == LOGICAL_MAXIMUM_2) {
            if (DescBuf[i + 1U] == 0xFEU && DescBuf[i + 2U] == 0xFEU) {
                DescBuf[i + 1U] = (UCHAR)(logMaxX & 0xFFU);
                DescBuf[i + 2U] = (UCHAR)((logMaxX >> 8) & 0xFFU);
            } else if (DescBuf[i + 1U] == 0xFDU && DescBuf[i + 2U] == 0xFDU) {
                DescBuf[i + 1U] = (UCHAR)(logMaxY & 0xFFU);
                DescBuf[i + 2U] = (UCHAR)((logMaxY >> 8) & 0xFFU);
            }
        } else if (DescBuf[i] == PHYSICAL_MAXIMUM_2) {
            if (DescBuf[i + 1U] == 0xFEU && DescBuf[i + 2U] == 0xFEU) {
                DescBuf[i + 1U] = (UCHAR)(physMaxX & 0xFFU);
                DescBuf[i + 2U] = (UCHAR)((physMaxX >> 8) & 0xFFU);
            } else if (DescBuf[i + 1U] == 0xFDU && DescBuf[i + 2U] == 0xFDU) {
                DescBuf[i + 1U] = (UCHAR)(physMaxY & 0xFFU);
                DescBuf[i + 2U] = (UCHAR)((physMaxY >> 8) & 0xFFU);
            }
        }
    }
}

#ifndef NP05J_HOST_TEST

NTSTATUS
TchSendReport(
    _In_ WDFQUEUE PingPongQueue,
    _In_ const HID_INPUT_REPORT *HidReportFromDriver
    )
{
    NTSTATUS status;
    WDFREQUEST request = NULL;
    PHID_INPUT_REPORT hidReportBuf = NULL;
    size_t hidReportBufLen = 0;

    if (PingPongQueue == NULL || HidReportFromDriver == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    status = WdfIoQueueRetrieveNextRequest(PingPongQueue, &request);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = WdfRequestRetrieveOutputBuffer(
        request,
        sizeof(HID_INPUT_REPORT),
        (PVOID *)&hidReportBuf,
        &hidReportBufLen);

    if (NT_SUCCESS(status)) {
        if (hidReportBufLen < sizeof(HID_INPUT_REPORT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(hidReportBuf, HidReportFromDriver, sizeof(HID_INPUT_REPORT));
            WdfRequestSetInformation(request, sizeof(HID_INPUT_REPORT));
        }
    }

    WdfRequestComplete(request, status);
    return status;
}

NTSTATUS
TchReadReport(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request,
    _Out_ BOOLEAN *Pending
    )
{
    PDEVICE_EXTENSION devContext = GetDeviceContext(Device);
    NTSTATUS status;

    if (Pending != NULL) {
        *Pending = FALSE;
    }

    /* v4.4.4.0: Immediately replay any latched finger-lift report so fast-swipe release can never stick */
    if (devContext->ReportContext.PendingReportLock != NULL) {
        HID_INPUT_REPORT pendingLift;
        BOOLEAN havePending = FALSE;
        WdfSpinLockAcquire(devContext->ReportContext.PendingReportLock);
        if (devContext->ReportContext.HasPendingLiftReport) {
            pendingLift = devContext->ReportContext.PendingLiftReport;
            devContext->ReportContext.HasPendingLiftReport = FALSE;
            havePending = TRUE;
        }
        WdfSpinLockRelease(devContext->ReportContext.PendingReportLock);

        if (havePending) {
            PHID_INPUT_REPORT hidReportBuf = NULL;
            size_t hidReportBufLen = 0;
            status = WdfRequestRetrieveOutputBuffer(
                Request,
                sizeof(HID_INPUT_REPORT),
                (PVOID *)&hidReportBuf,
                &hidReportBufLen);
            if (NT_SUCCESS(status) && hidReportBufLen >= sizeof(HID_INPUT_REPORT)) {
                RtlCopyMemory(hidReportBuf, &pendingLift, sizeof(HID_INPUT_REPORT));
                WdfRequestSetInformation(Request, sizeof(HID_INPUT_REPORT));
                devContext->ReportContext.TouchFramesSubmitted++;
                return STATUS_SUCCESS;
            }
            /* Re-latch on unexpected small buffer */
            WdfSpinLockAcquire(devContext->ReportContext.PendingReportLock);
            if (!devContext->ReportContext.HasPendingLiftReport) {
                devContext->ReportContext.PendingLiftReport    = pendingLift;
                devContext->ReportContext.HasPendingLiftReport = TRUE;
            }
            WdfSpinLockRelease(devContext->ReportContext.PendingReportLock);
            return NT_SUCCESS(status) ? STATUS_BUFFER_TOO_SMALL : status;
        }
    }

    status = WdfRequestForwardToIoQueue(Request, devContext->ReportContext.PingPongQueue);
    if (!NT_SUCCESS(status)) {
        Trace(TRACE_LEVEL_ERROR, TRACE_HID,
            "Failed to forward HID read request to PingPongQueue - 0x%08lX", status);
        return status;
    }

    if (Pending != NULL) {
        *Pending = TRUE;
    }

    /*
     * Wake the touch worker if an ATTN edge occurred while PingPongQueue was empty
     * or right after D0Entry, without blocking inside HIDClass dispatch.
     */
    if (InterlockedExchange(&devContext->ServiceInterruptsAfterD0Entry, 0) != 0) {
        KeSetEvent(&devContext->Tcm.PollTimerEvent, IO_NO_INCREMENT, FALSE);
    }

    return status;
}

NTSTATUS
TchGetHidDescriptor(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request
    )
{
    WDFMEMORY memory;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(Device);

    status = WdfRequestRetrieveOutputMemory(Request, &memory);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = WdfMemoryCopyFromBuffer(memory, 0, (PVOID)&gHidDescriptor, sizeof(gHidDescriptor));
    if (NT_SUCCESS(status)) {
        WdfRequestSetInformation(Request, sizeof(gHidDescriptor));
    }

    return status;
}

NTSTATUS
TchGetReportDescriptor(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request
    )
{
    PDEVICE_EXTENSION devContext = GetDeviceContext(Device);
    WDFMEMORY memory;
    UCHAR descBuf[sizeof(gReportDescriptor)];
    NTSTATUS status;

    status = WdfRequestRetrieveOutputMemory(Request, &memory);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlCopyMemory(descBuf, gReportDescriptor, sizeof(gReportDescriptor));
    TchPatchHidReportDescriptor(descBuf, (ULONG)sizeof(descBuf), &devContext->ReportContext.Props);

    status = WdfMemoryCopyFromBuffer(memory, 0, descBuf, sizeof(descBuf));
    if (NT_SUCCESS(status)) {
        WdfRequestSetInformation(Request, sizeof(descBuf));
        devContext->Tcm.DiagHidStatus = (ULONG)STATUS_SUCCESS;
    }

    return status;
}

NTSTATUS
TchGetDeviceAttributes(
    _In_ WDFREQUEST Request
    )
{
    PHID_DEVICE_ATTRIBUTES deviceAttributes = NULL;
    NTSTATUS status;

    status = WdfRequestRetrieveOutputBuffer(
        Request,
        sizeof(HID_DEVICE_ATTRIBUTES),
        (PVOID *)&deviceAttributes,
        NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    deviceAttributes->Size          = sizeof(HID_DEVICE_ATTRIBUTES);
    deviceAttributes->VendorID      = gOEMVendorID;
    deviceAttributes->ProductID     = gOEMProductID;
    deviceAttributes->VersionNumber = gOEMVersionID;

    WdfRequestSetInformation(Request, sizeof(HID_DEVICE_ATTRIBUTES));
    return STATUS_SUCCESS;
}

NTSTATUS
TchGetString(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request
    )
{
    PIRP irp = WdfRequestWdmGetIrp(Request);
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(irp);
    PCWSTR strId = NULL;
    size_t lenBytes = 0;

    UNREFERENCED_PARAMETER(Device);

    switch ((ULONG_PTR)irpSp->Parameters.DeviceIoControl.Type3InputBuffer & 0xFFFFU) {
    case HID_STRING_ID_IMANUFACTURER:
        strId = gpwstrManufacturerID;
        break;
    case HID_STRING_ID_IPRODUCT:
        strId = gpwstrProductID;
        break;
    case HID_STRING_ID_ISERIALNUMBER:
        strId = gpwstrSerialNumber;
        break;
    default:
        return STATUS_INVALID_PARAMETER;
    }

    lenBytes = (wcslen(strId) + 1U) * sizeof(WCHAR);
    if (irp->UserBuffer == NULL) {
        return STATUS_INVALID_USER_BUFFER;
    }
    if (irpSp->Parameters.DeviceIoControl.OutputBufferLength < lenBytes) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    RtlCopyMemory(irp->UserBuffer, strId, lenBytes);
    WdfRequestSetInformation(Request, lenBytes);
    return STATUS_SUCCESS;
}

NTSTATUS
TchSetFeatureReport(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request
    )
{
    PDEVICE_EXTENSION devContext = GetDeviceContext(Device);
    WDF_REQUEST_PARAMETERS params;
    PHID_XFER_PACKET featurePacket;
    UCHAR reportId;

    WDF_REQUEST_PARAMETERS_INIT(&params);
    WdfRequestGetParameters(Request, &params);

    if (params.Parameters.DeviceIoControl.InputBufferLength < sizeof(HID_XFER_PACKET)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    featurePacket = (PHID_XFER_PACKET)WdfRequestWdmGetIrp(Request)->UserBuffer;
    if (featurePacket == NULL || featurePacket->reportBuffer == NULL || featurePacket->reportBufferLen == 0) {
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    reportId = (featurePacket->reportId != 0U)
        ? featurePacket->reportId
        : featurePacket->reportBuffer[0];

    switch (reportId) {
    case REPORTID_REPORTMODE:
        if (featurePacket->reportBufferLen < sizeof(PTP_DEVICE_INPUT_MODE_REPORT)) {
            return STATUS_INVALID_BUFFER_SIZE;
        }
        {
            const PTP_DEVICE_INPUT_MODE_REPORT *modeRep =
                (const PTP_DEVICE_INPUT_MODE_REPORT *)featurePacket->reportBuffer;
            if (modeRep->Mode == PTP_COLLECTION_MOUSE) {
                devContext->PtpInputOn = FALSE;
            } else {
                devContext->PtpInputOn = TRUE;
            }
            WdfRequestSetInformation(Request, sizeof(PTP_DEVICE_INPUT_MODE_REPORT));
        }
        return STATUS_SUCCESS;

    default:
        return STATUS_NOT_SUPPORTED;
    }
}

NTSTATUS
TchGetFeatureReport(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request
    )
{
    WDF_REQUEST_PARAMETERS params;
    PHID_XFER_PACKET featurePacket;
    UCHAR reportId;

    UNREFERENCED_PARAMETER(Device);

    WDF_REQUEST_PARAMETERS_INIT(&params);
    WdfRequestGetParameters(Request, &params);

    if (params.Parameters.DeviceIoControl.OutputBufferLength < sizeof(HID_XFER_PACKET)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    featurePacket = (PHID_XFER_PACKET)WdfRequestWdmGetIrp(Request)->UserBuffer;
    if (featurePacket == NULL || featurePacket->reportBuffer == NULL || featurePacket->reportBufferLen == 0) {
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    reportId = (featurePacket->reportId != 0U)
        ? featurePacket->reportId
        : featurePacket->reportBuffer[0];

    switch (reportId) {
    case REPORTID_DEVICE_CAPS:
        if (featurePacket->reportBufferLen < sizeof(PTP_DEVICE_CAPS_FEATURE_REPORT)) {
            return STATUS_INVALID_BUFFER_SIZE;
        }
        {
            PPTP_DEVICE_CAPS_FEATURE_REPORT caps =
                (PPTP_DEVICE_CAPS_FEATURE_REPORT)featurePacket->reportBuffer;
            caps->ReportID             = REPORTID_DEVICE_CAPS;
            caps->MaximumContactPoints = TCM_MAX_FINGERS;
            WdfRequestSetInformation(Request, sizeof(PTP_DEVICE_CAPS_FEATURE_REPORT));
        }
        return STATUS_SUCCESS;

    case REPORTID_THQA:
        if (featurePacket->reportBufferLen < sizeof(PTP_DEVICE_HQA_CERTIFICATION_REPORT)) {
            return STATUS_INVALID_BUFFER_SIZE;
        }
        {
            PPTP_DEVICE_HQA_CERTIFICATION_REPORT cert =
                (PPTP_DEVICE_HQA_CERTIFICATION_REPORT)featurePacket->reportBuffer;
            cert->ReportID = REPORTID_THQA;
            RtlCopyMemory(cert->CertificationBlob, gWinTouchThqaBlob, sizeof(gWinTouchThqaBlob));
            WdfRequestSetInformation(Request, sizeof(PTP_DEVICE_HQA_CERTIFICATION_REPORT));
        }
        return STATUS_SUCCESS;

    case REPORTID_REPORTMODE:
        if (featurePacket->reportBufferLen < sizeof(PTP_DEVICE_INPUT_MODE_REPORT)) {
            return STATUS_INVALID_BUFFER_SIZE;
        }
        {
            PPTP_DEVICE_INPUT_MODE_REPORT modeRep =
                (PPTP_DEVICE_INPUT_MODE_REPORT)featurePacket->reportBuffer;
            modeRep->ReportID = REPORTID_REPORTMODE;
            modeRep->Mode     = PTP_COLLECTION_WINDOWS;
            modeRep->DeviceID = 0;
            WdfRequestSetInformation(Request, sizeof(PTP_DEVICE_INPUT_MODE_REPORT));
        }
        return STATUS_SUCCESS;

    default:
        return STATUS_NOT_SUPPORTED;
    }
}

#endif /* !NP05J_HOST_TEST */
