/*++
    Module Name:
        control.c

    Abstract:
        WDF Control Device (\\.\Np05jTouch) allowing Np05jHwDaemon.exe and
        np05jctl.exe to issue live tuning & telemetry IOCTLs (0x860/0x861/0x862)
        while the PnP FDO runs cleanly under mshidkmdf (HIDClass).
--*/

#include <internal.h>

static KSPIN_LOCK gCtrlLock;
static WDFDEVICE  gActiveTouchDevice  = NULL;
static WDFDEVICE  gTouchControlDevice = NULL;
static LONG       gPnpDeviceCount     = 0;
static volatile LONG gCtrlNameSeq     = 0;

VOID
Np05jTouchControlInitGlobals(
    VOID
    )
{
    KeInitializeSpinLock(&gCtrlLock);
    gActiveTouchDevice  = NULL;
    gTouchControlDevice = NULL;
    gPnpDeviceCount     = 0;
    gCtrlNameSeq        = 0;
}

static
VOID
Np05jTouchCtrlEvtIoDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t     OutputBufferLength,
    _In_ size_t     InputBufferLength,
    _In_ ULONG      IoControlCode
    )
{
    UNREFERENCED_PARAMETER(Queue);

    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t info = 0;
    WDFDEVICE activeDev = NULL;
    PDEVICE_EXTENSION dev = NULL;
    KIRQL oldIrql;

    KeAcquireSpinLock(&gCtrlLock, &oldIrql);
    activeDev = gActiveTouchDevice;
    if (activeDev != NULL) {
        dev = GetDeviceContext(activeDev);
        if (dev != NULL && ExAcquireRundownProtection(&dev->CtrlRundown)) {
            WdfObjectReference(activeDev);
        } else {
            activeDev = NULL;
            dev = NULL;
        }
    }
    KeReleaseSpinLock(&gCtrlLock, oldIrql);

    if (activeDev == NULL || dev == NULL) {
        WdfRequestCompleteWithInformation(Request, STATUS_DEVICE_NOT_READY, 0);
        return;
    }

    PTCM_CONTROLLER_CONTEXT tcm = &dev->Tcm;

    if (IoControlCode == IOCTL_NP05J_TOUCH_SET_CFG && InputBufferLength >= sizeof(NP05J_TOUCH_CFG)) {
        NP05J_TOUCH_CFG *in = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), (PVOID *)&in, NULL);
        if (NT_SUCCESS(status)) {
            if (tcm->CfgLock != NULL) WdfSpinLockAcquire(tcm->CfgLock);
            if (in->ReportRateMode == 1U || in->ReportRateMode == 2U) tcm->Cfg.ReportRateMode = in->ReportRateMode;
            if (in->SensibilityLevel <= 4U)  tcm->Cfg.SensibilityLevel  = in->SensibilityLevel;
            if (in->FollowHandLevel  <= 4U)  tcm->Cfg.FollowHandLevel   = in->FollowHandLevel;
            if (in->StabilityLevel   <= 4U)  tcm->Cfg.StabilityLevel    = in->StabilityLevel;
            tcm->Cfg.EdgeSuppression = in->EdgeSuppression ? 1U : 0U;
            tcm->Cfg.CornerSuppression = (in->CornerSuppression <= 3U) ? in->CornerSuppression : 3U;
            if (in->DisplayRotation   <= 3U) tcm->Cfg.DisplayRotation   = in->DisplayRotation;
            tcm->Cfg.GameMode = in->GameMode ? 1U : 0U;
            if (in->JitterDeadbandPx <= 10U) tcm->Cfg.JitterDeadbandPx  = in->JitterDeadbandPx;
            tcm->Cfg.ConfigGeneration++;
            if (tcm->CfgLock != NULL) WdfSpinLockRelease(tcm->CfgLock);

            TcmControllerTriggerImmediateTuning(tcm);
            status = STATUS_SUCCESS;
        }
    } else if (IoControlCode == IOCTL_NP05J_TOUCH_GET_CFG && OutputBufferLength >= sizeof(NP05J_TOUCH_CFG)) {
        NP05J_TOUCH_CFG *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            if (tcm->CfgLock != NULL) WdfSpinLockAcquire(tcm->CfgLock);
            out->ReportRateMode    = tcm->Cfg.ReportRateMode;
            out->SensibilityLevel  = tcm->Cfg.SensibilityLevel;
            out->FollowHandLevel   = tcm->Cfg.FollowHandLevel;
            out->StabilityLevel    = tcm->Cfg.StabilityLevel;
            out->EdgeSuppression   = tcm->Cfg.EdgeSuppression;
            out->CornerSuppression = tcm->Cfg.CornerSuppression;
            out->DisplayRotation   = tcm->Cfg.DisplayRotation;
            out->GameMode          = tcm->Cfg.GameMode;
            out->JitterDeadbandPx  = tcm->Cfg.JitterDeadbandPx;
            if (tcm->CfgLock != NULL) WdfSpinLockRelease(tcm->CfgLock);

            out->DiagTcmVersion    = tcm->DiagTcmVersion;
            out->DiagTouchFrames   = dev->ReportContext.TouchFramesSubmitted;
            out->DiagZteTuningMask = tcm->DiagZteTuningMask;
            info = sizeof(*out);
            status = STATUS_SUCCESS;
        }
    } else if (IoControlCode == IOCTL_NP05J_TOUCH_GET_STATS && OutputBufferLength >= sizeof(NP05J_TOUCH_STATS)) {
        NP05J_TOUCH_STATS *stats = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*stats), (PVOID *)&stats, NULL);
        if (NT_SUCCESS(status)) {
            stats->DriverVersion    = NP05J_TOUCH_DRIVER_VER_HEX;
            stats->StructSize       = sizeof(NP05J_TOUCH_STATS);
            stats->BusMode          = (ULONG)tcm->Spi.BusMode;
            stats->AttnIrqActive    = tcm->RealIrqHealthy ? 2U : (dev->AttnIrqActive ? 1U : 0U);
            stats->SpiHalfTicks     = tcm->DiagSpiHalfTicks;
            stats->TurnaroundUs     = tcm->DiagTurnaroundUs;
            stats->LastFrameReadUs  = tcm->DiagLastFrameReadUs;
            stats->AvgFrameReadUs   = tcm->DiagAvgFrameReadUs;
            stats->MeasuredHz       = tcm->DiagMeasuredHz;
            stats->PredictedReadLen = tcm->PredictedReadLen;
            stats->CrcRetries       = tcm->DiagCrcRetries;
            stats->EsdResets        = tcm->DiagEsdResets;
            stats->StuckReleases    = tcm->DiagStuckReleases;
            stats->PalmRejects      = dev->ReportContext.PalmRejectCount;
            stats->TouchFrames      = dev->ReportContext.TouchFramesSubmitted;
            stats->IrqHits          = tcm->DiagIrqHits;
            info = sizeof(*stats);
            status = STATUS_SUCCESS;
        }
    } else if (IoControlCode == IOCTL_NP05J_TOUCH_REZERO) {
        TcmControllerTriggerRezero(tcm);
        status = STATUS_SUCCESS;
    }

    ExReleaseRundownProtection(&dev->CtrlRundown);
    WdfObjectDereference(activeDev);
    WdfRequestCompleteWithInformation(Request, status, info);
}

NTSTATUS
Np05jTouchControlRegisterDevice(
    _In_ WDFDRIVER Driver,
    _In_ WDFDEVICE PnpDevice
    )
{
    KIRQL oldIrql;
    BOOLEAN needCreate = FALSE;
    PDEVICE_EXTENSION dev;

    if (Driver == NULL || PnpDevice == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    dev = GetDeviceContext(PnpDevice);
    if (dev == NULL) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    /* Re-arm rundown protection before publishing gActiveTouchDevice (supports PnP rebalance) */
    ExReInitializeRundownProtection(&dev->CtrlRundown);

    KeAcquireSpinLock(&gCtrlLock, &oldIrql);
    if (!dev->CtrlRegistered) {
        /* Hold an explicit WDF object reference while registered so refcount stays >= 1 */
        WdfObjectReference(PnpDevice);
        dev->CtrlRegistered = TRUE;
        gPnpDeviceCount++;
    }
    gActiveTouchDevice = PnpDevice;
    if (gTouchControlDevice == NULL) {
        needCreate = TRUE;
    }
    KeReleaseSpinLock(&gCtrlLock, oldIrql);

    if (!needCreate) {
        return STATUS_SUCCESS;
    }

    PWDFDEVICE_INIT ctrlInit = WdfControlDeviceInitAllocate(Driver, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL);
    if (ctrlInit == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    WCHAR devNameBuf[64];
    LONG seq = InterlockedIncrement(&gCtrlNameSeq);
    static const WCHAR kPrefix[] = L"\\Device\\Np05jTouchCtrl_";
    ULONG pos = (ULONG)(sizeof(kPrefix) / sizeof(WCHAR) - 1U);
    RtlCopyMemory(devNameBuf, kPrefix, pos * sizeof(WCHAR));
    ULONG n = (ULONG)seq;
    WCHAR digits[12];
    ULONG dLen = 0U;
    do {
        digits[dLen++] = (WCHAR)(L'0' + (n % 10U));
        n /= 10U;
    } while (n > 0U && dLen < 11U);
    while (dLen > 0U && pos < 62U) {
        devNameBuf[pos++] = digits[--dLen];
    }
    devNameBuf[pos] = L'\0';

    UNICODE_STRING devName;
    UNICODE_STRING symLink;
    RtlInitUnicodeString(&devName, devNameBuf);
    RtlInitUnicodeString(&symLink, NP05J_TOUCH_SYMLINK);

    NTSTATUS status = WdfDeviceInitAssignName(ctrlInit, &devName);
    if (!NT_SUCCESS(status)) {
        WdfDeviceInitFree(ctrlInit);
        return status;
    }

    WdfDeviceInitSetDeviceType(ctrlInit, FILE_DEVICE_UNKNOWN);
    WdfDeviceInitSetIoType(ctrlInit, WdfDeviceIoBuffered);

    WDFDEVICE ctrlDevice = NULL;
    status = WdfDeviceCreate(&ctrlInit, WDF_NO_OBJECT_ATTRIBUTES, &ctrlDevice);
    if (!NT_SUCCESS(status)) {
        if (ctrlInit != NULL) {
            WdfDeviceInitFree(ctrlInit);
        }
        return status;
    }

    status = WdfDeviceCreateSymbolicLink(ctrlDevice, &symLink);
    if (status == STATUS_OBJECT_NAME_COLLISION) {
        (VOID)IoDeleteSymbolicLink(&symLink);
        status = WdfDeviceCreateSymbolicLink(ctrlDevice, &symLink);
    }
    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(ctrlDevice);
        return status;
    }

    WDF_IO_QUEUE_CONFIG qCfg;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchParallel);
    qCfg.EvtIoDeviceControl = Np05jTouchCtrlEvtIoDeviceControl;
    status = WdfIoQueueCreate(ctrlDevice, &qCfg, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(ctrlDevice);
        return status;
    }

    WdfControlFinishInitializing(ctrlDevice);

    KeAcquireSpinLock(&gCtrlLock, &oldIrql);
    if (gTouchControlDevice == NULL) {
        gTouchControlDevice = ctrlDevice;
        ctrlDevice = NULL;
    }
    KeReleaseSpinLock(&gCtrlLock, oldIrql);

    if (ctrlDevice != NULL) {
        WdfObjectDelete(ctrlDevice);
    }

    return STATUS_SUCCESS;
}

VOID
Np05jTouchControlUnregisterDevice(
    _In_ WDFDEVICE PnpDevice
    )
{
    KIRQL oldIrql;
    WDFDEVICE ctrlToDelete = NULL;
    BOOLEAN wasRegistered = FALSE;
    PDEVICE_EXTENSION dev = (PnpDevice != NULL) ? GetDeviceContext(PnpDevice) : NULL;

    if (dev == NULL) {
        return;
    }

    KeAcquireSpinLock(&gCtrlLock, &oldIrql);
    if (gActiveTouchDevice == PnpDevice) {
        gActiveTouchDevice = NULL;
    }
    if (dev->CtrlRegistered) {
        dev->CtrlRegistered = FALSE;
        wasRegistered = TRUE;
        if (gPnpDeviceCount > 0) {
            gPnpDeviceCount--;
        }
        if (gPnpDeviceCount == 0 && gTouchControlDevice != NULL) {
            ctrlToDelete = gTouchControlDevice;
            gTouchControlDevice = NULL;
        }
    }
    KeReleaseSpinLock(&gCtrlLock, oldIrql);

    if (wasRegistered) {
        /* Drain all in-flight \\.\Np05jTouch IOCTLs before releasing hardware/reference */
        ExWaitForRundownProtectionRelease(&dev->CtrlRundown);
        WdfObjectDereference(PnpDevice);
    }

    if (ctrlToDelete != NULL) {
        UNICODE_STRING symLink;
        RtlInitUnicodeString(&symLink, NP05J_TOUCH_SYMLINK);
        (VOID)IoDeleteSymbolicLink(&symLink);
        WdfObjectDelete(ctrlToDelete);
    }
}
