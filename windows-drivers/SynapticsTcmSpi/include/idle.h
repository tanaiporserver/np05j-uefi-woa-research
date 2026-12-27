/*++
    Copyright (c) Microsoft Corporation. All Rights Reserved.
    Copyright (c) Bingxing Wang. All Rights Reserved.
    Copyright (c) LumiaWoA authors. All Rights Reserved.

    Module Name:
        idle.h
--*/

#pragma once

struct _DEVICE_EXTENSION;

NTSTATUS
TchProcessIdleRequest(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request,
    _Out_ BOOLEAN *Pending
    );

EVT_WDF_WORKITEM TchIdleIrpWorkitem;

VOID
TchIdlePrepare(
    _Inout_ struct _DEVICE_EXTENSION *FxDeviceContext
    );

VOID
TchIdleQuiesce(
    _Inout_ struct _DEVICE_EXTENSION *FxDeviceContext
    );

VOID
TchCompleteIdleIrp(
    _In_ struct _DEVICE_EXTENSION *FxDeviceContext
    );
