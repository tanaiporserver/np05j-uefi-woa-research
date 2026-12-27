/*++
    Copyright (c) Microsoft Corporation. All Rights Reserved.
    Copyright (c) Bingxing Wang. All Rights Reserved.
    Copyright (c) LumiaWoA authors. All Rights Reserved.
    Adapted for nubia REDMAGIC Astra (NP05J, SM8750) Synaptics TCM v2 Native.

    Module Name:
        internal.h

    Abstract:
        Root KMDF driver/device context definitions uniting WOA-Project/SynapticsTouch
        mshidkmdf HID miniport architecture with native Synaptics TCM v2 + ZTE tuning.
--*/

#pragma once

#include <ntddk.h>
#include <wdf.h>
#include <hidport.h>
#include <wdmsec.h>

#include "trace.h"
#include "HidCommon.h"
#include "resolutions.h"
#include "hid.h"
#include "report.h"
#include "tcm/tcm_spi.h"
#include "tcm/tcm_v2.h"
#include "control.h"
#include "idle.h"
#include "queue.h"
#include "device.h"
#include "registry.h"

/* Power Setting Notification GUIDs */
extern const GUID TCM_GUID_ACDC_POWER_SOURCE;
extern const GUID TCM_GUID_CONSOLE_DISPLAY_STATE;

/*
 * Per-device WDF context (WOA-Project/SynapticsTouch layout + native TCM v2 backend)
 */
typedef struct _DEVICE_EXTENSION
{
    /* HID Touch input mode */
    UCHAR                  InputMode;
    BOOLEAN                PtpInputOn;

    /* WDF device & HIDClass queues */
    WDFDEVICE              FxDevice;
    WDFQUEUE               DefaultQueue;
    WDFQUEUE               IdleQueue;

    /* Persistent HIDCLASS idle notification work item & serialization (S3) */
    WDFWORKITEM            IdleWorkItem;
    WDFSPINLOCK            IdleLock;
    WDFREQUEST             PendingIdleRequest;
    ULONG                  PendingIdleSeq;
    ULONG                  IdleWakeSeq;
    volatile LONG          IdleStopping;

    /* Hardware GPIO162 ATTN interrupt (connected strictly on secondary GpioInt / PDC 0x28C) */
    WDFINTERRUPT           InterruptObject;
    BOOLEAN                AttnIrqActive;
    BOOLEAN                IrqConnectedInD0;
    BOOLEAN                IrqDriverDisabled;
    volatile LONG          ServiceInterruptsAfterD0Entry;

    /* Sideband control device (\\.\Np05jTouch) registration & IOCTL rundown */
    EX_RUNDOWN_REF         CtrlRundown;
    BOOLEAN                CtrlRegistered;

    /* Power setting notification handles */
    PVOID                  PoFxPowerSettingCallbackHandle1; /* GUID_ACDC_POWER_SOURCE */
    PVOID                  PoFxPowerSettingCallbackHandle2; /* GUID_CONSOLE_DISPLAY_STATE */

    /* HID Report state & display coordinate properties */
    REPORT_CONTEXT         ReportContext;

    /* Native Synaptics TCM v2 + SM8750 SPI4 + ZTE 10-field tuning controller */
    TCM_CONTROLLER_CONTEXT Tcm;
} DEVICE_EXTENSION, *PDEVICE_EXTENSION;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(DEVICE_EXTENSION, GetDeviceContext)

DRIVER_INITIALIZE              DriverEntry;
EVT_WDF_DRIVER_DEVICE_ADD      OnDeviceAdd;
EVT_WDF_OBJECT_CONTEXT_CLEANUP OnDriverContextCleanup;
