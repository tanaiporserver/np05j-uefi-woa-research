/*++
    Copyright (c) Microsoft Corporation. All Rights Reserved.
    Copyright (c) Bingxing Wang. All Rights Reserved.
    Copyright (c) LumiaWoA authors. All Rights Reserved.
    Adapted for nubia REDMAGIC Astra (NP05J) Synaptics TCM v2 HID Miniport.

    Module Name:
        idle.c

    Abstract:
        HIDCLASS runtime idle notification IRP handling (IdleQueue).
--*/

#include <internal.h>

VOID
TchIdlePrepare(
    _Inout_ PDEVICE_EXTENSION FxDeviceContext
    )
{
    if (FxDeviceContext == NULL) {
        return;
    }
    if (FxDeviceContext->IdleLock != NULL) {
        WdfSpinLockAcquire(FxDeviceContext->IdleLock);
        InterlockedExchange(&FxDeviceContext->IdleStopping, 0);
        WdfSpinLockRelease(FxDeviceContext->IdleLock);
    } else {
        InterlockedExchange(&FxDeviceContext->IdleStopping, 0);
    }
}

VOID
TchIdleQuiesce(
    _Inout_ PDEVICE_EXTENSION FxDeviceContext
    )
{
    WDFREQUEST orphanReq = NULL;

    if (FxDeviceContext == NULL) {
        return;
    }

    /* Block new IdleWorkItem scheduling and invalidate any in-flight idle cycle (S3) */
    if (FxDeviceContext->IdleLock != NULL) {
        WdfSpinLockAcquire(FxDeviceContext->IdleLock);
        InterlockedExchange(&FxDeviceContext->IdleStopping, 1);
        FxDeviceContext->IdleWakeSeq++;
        WdfSpinLockRelease(FxDeviceContext->IdleLock);
    } else {
        InterlockedExchange(&FxDeviceContext->IdleStopping, 1);
    }

    /* Flush persistent IdleWorkItem BEFORE draining IdleQueue so no workitem outlives OnReleaseHardware */
    if (FxDeviceContext->IdleWorkItem != NULL) {
        WdfWorkItemFlush(FxDeviceContext->IdleWorkItem);
    }

    if (FxDeviceContext->IdleLock != NULL) {
        WdfSpinLockAcquire(FxDeviceContext->IdleLock);
        orphanReq = FxDeviceContext->PendingIdleRequest;
        FxDeviceContext->PendingIdleRequest = NULL;
        WdfSpinLockRelease(FxDeviceContext->IdleLock);
    }
    if (orphanReq != NULL) {
        WdfRequestComplete(orphanReq, STATUS_CANCELLED);
    }

    TchCompleteIdleIrp(FxDeviceContext);
}

NTSTATUS
TchProcessIdleRequest(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request,
    _Out_ BOOLEAN *Pending
    )
{
    PDEVICE_EXTENSION devContext = GetDeviceContext(Device);
    PIRP irp;
    PIO_STACK_LOCATION irpSp;
    PHID_SUBMIT_IDLE_NOTIFICATION_CALLBACK_INFO idleCallbackInfo;

    if (Pending != NULL) {
        *Pending = FALSE;
    }

    irp   = WdfRequestWdmGetIrp(Request);
    irpSp = IoGetCurrentIrpStackLocation(irp);

    if (irpSp->Parameters.DeviceIoControl.InputBufferLength <
        sizeof(HID_SUBMIT_IDLE_NOTIFICATION_CALLBACK_INFO)) {
        return STATUS_INVALID_BUFFER_SIZE;
    }

    idleCallbackInfo = (PHID_SUBMIT_IDLE_NOTIFICATION_CALLBACK_INFO)
        irpSp->Parameters.DeviceIoControl.Type3InputBuffer;
    if (idleCallbackInfo == NULL || idleCallbackInfo->IdleCallback == NULL) {
        return STATUS_NO_CALLBACK_ACTIVE;
    }

    if (devContext->IdleLock == NULL || devContext->IdleWorkItem == NULL) {
        return STATUS_DEVICE_NOT_READY;
    }

    WdfSpinLockAcquire(devContext->IdleLock);
    if (InterlockedCompareExchange(&devContext->IdleStopping, 0, 0) != 0) {
        WdfSpinLockRelease(devContext->IdleLock);
        return STATUS_DEVICE_NOT_READY;
    }
    if (devContext->PendingIdleRequest != NULL) {
        WdfSpinLockRelease(devContext->IdleLock);
        return STATUS_DEVICE_BUSY;
    }
    devContext->PendingIdleRequest = Request;
    devContext->PendingIdleSeq     = devContext->IdleWakeSeq;
    WdfWorkItemEnqueue(devContext->IdleWorkItem);
    WdfSpinLockRelease(devContext->IdleLock);

    if (Pending != NULL) {
        *Pending = TRUE;
    }

    return STATUS_SUCCESS;
}

VOID
TchIdleIrpWorkitem(
    _In_ WDFWORKITEM IdleWorkItem
    )
{
    PDEVICE_EXTENSION devContext = GetDeviceContext(WdfWorkItemGetParentObject(IdleWorkItem));
    WDFREQUEST req = NULL;
    ULONG startSeq = 0U;
    BOOLEAN abortBeforeCb = FALSE;

    if (devContext == NULL || devContext->IdleLock == NULL) {
        return;
    }

    WdfSpinLockAcquire(devContext->IdleLock);
    req = devContext->PendingIdleRequest;
    startSeq = devContext->PendingIdleSeq;
    devContext->PendingIdleRequest = NULL;
    if (InterlockedCompareExchange(&devContext->IdleStopping, 0, 0) != 0 ||
        devContext->IdleWakeSeq != startSeq) {
        abortBeforeCb = TRUE;
    }
    WdfSpinLockRelease(devContext->IdleLock);

    if (req == NULL) {
        return;
    }

    if (abortBeforeCb || WdfRequestIsCanceled(req)) {
        WdfRequestComplete(req, WdfRequestIsCanceled(req) ? STATUS_CANCELLED : STATUS_SUCCESS);
        return;
    }

    /*
     * S3: Extract callback/context and invoke HIDCLASS IdleCallback BEFORE forwarding
     * the request into IdleQueue. Because we still exclusively own `req` (not yet in
     * IdleQueue and not yet completed), `idleCbCtx` is guaranteed valid for the entire
     * callback and cannot race TchCompleteIdleIrp or queue cancellation!
     */
    PHID_SUBMIT_IDLE_NOTIFICATION_CALLBACK_INFO idleCallbackInfo =
        (PHID_SUBMIT_IDLE_NOTIFICATION_CALLBACK_INFO)
            IoGetCurrentIrpStackLocation(WdfRequestWdmGetIrp(req))
                ->Parameters.DeviceIoControl.Type3InputBuffer;
    HID_SEND_IDLE_CALLBACK idleCb = (idleCallbackInfo != NULL) ? idleCallbackInfo->IdleCallback : NULL;
    PVOID idleCbCtx               = (idleCallbackInfo != NULL) ? idleCallbackInfo->IdleContext : NULL;

    if (idleCb != NULL) {
        idleCb(idleCbCtx);
    }

    /* Atomically check wake/stop/cancel against IdleWakeSeq before parking in IdleQueue */
    BOOLEAN completeNow = FALSE;
    NTSTATUS fwdStatus  = STATUS_SUCCESS;

    WdfSpinLockAcquire(devContext->IdleLock);
    if (InterlockedCompareExchange(&devContext->IdleStopping, 0, 0) != 0 ||
        devContext->IdleWakeSeq != startSeq ||
        WdfRequestIsCanceled(req)) {
        completeNow = TRUE;
    } else {
        fwdStatus = WdfRequestForwardToIoQueue(req, devContext->IdleQueue);
    }
    WdfSpinLockRelease(devContext->IdleLock);

    if (completeNow) {
        WdfRequestComplete(req, WdfRequestIsCanceled(req) ? STATUS_CANCELLED : STATUS_SUCCESS);
    } else if (!NT_SUCCESS(fwdStatus)) {
        WdfRequestComplete(req, fwdStatus);
    }
}

VOID
TchCompleteIdleIrp(
    _In_ PDEVICE_EXTENSION FxDeviceContext
    )
{
    WDFREQUEST request = NULL;

    if (FxDeviceContext == NULL || FxDeviceContext->IdleQueue == NULL) {
        return;
    }

    if (FxDeviceContext->IdleLock != NULL) {
        WdfSpinLockAcquire(FxDeviceContext->IdleLock);
        FxDeviceContext->IdleWakeSeq++;
        WdfSpinLockRelease(FxDeviceContext->IdleLock);
    }

    while (NT_SUCCESS(WdfIoQueueRetrieveNextRequest(FxDeviceContext->IdleQueue, &request)) &&
           request != NULL) {
        WdfRequestComplete(request, STATUS_SUCCESS);
        request = NULL;
    }
}
