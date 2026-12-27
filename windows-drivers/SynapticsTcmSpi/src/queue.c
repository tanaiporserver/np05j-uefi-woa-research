/*++
    Copyright (c) Microsoft Corporation. All Rights Reserved.
    Copyright (c) Bingxing Wang. All Rights Reserved.
    Copyright (c) LumiaWoA authors. All Rights Reserved.
    Adapted for nubia REDMAGIC Astra (NP05J) Synaptics TCM v2 HID Miniport.

    Module Name:
        queue.c

    Abstract:
        Top-level WDF internal IOCTL queue dispatcher for mshidkmdf / HIDCLASS.
--*/

#include <internal.h>

VOID
OnInternalDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t     OutputBufferLength,
    _In_ size_t     InputBufferLength,
    _In_ ULONG      IoControlCode
    )
{
    NTSTATUS status;
    WDFDEVICE device;
    BOOLEAN requestPending = FALSE;

    UNREFERENCED_PARAMETER(OutputBufferLength);
    UNREFERENCED_PARAMETER(InputBufferLength);

    device = WdfIoQueueGetDevice(Queue);

    switch (IoControlCode) {
    case IOCTL_HID_GET_DEVICE_DESCRIPTOR:
        status = TchGetHidDescriptor(device, Request);
        break;

    case IOCTL_HID_GET_DEVICE_ATTRIBUTES:
        status = TchGetDeviceAttributes(Request);
        break;

    case IOCTL_HID_GET_REPORT_DESCRIPTOR:
        status = TchGetReportDescriptor(device, Request);
        break;

    case IOCTL_HID_GET_STRING:
        status = TchGetString(device, Request);
        break;

    case IOCTL_HID_READ_REPORT:
        status = TchReadReport(device, Request, &requestPending);
        break;

    case IOCTL_HID_SET_FEATURE:
        status = TchSetFeatureReport(device, Request);
        break;

    case IOCTL_HID_GET_FEATURE:
        status = TchGetFeatureReport(device, Request);
        break;

    case IOCTL_HID_SEND_IDLE_NOTIFICATION_REQUEST:
        status = TchProcessIdleRequest(device, Request, &requestPending);
        break;

    case IOCTL_HID_WRITE_REPORT:
    case IOCTL_HID_ACTIVATE_DEVICE:
    case IOCTL_HID_DEACTIVATE_DEVICE:
    default:
        status = STATUS_NOT_SUPPORTED;
        break;
    }

    if (!requestPending) {
        WdfRequestComplete(Request, status);
    }
}
