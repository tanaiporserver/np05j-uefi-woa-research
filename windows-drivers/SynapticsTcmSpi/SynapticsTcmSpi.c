/*++
    Copyright (c) Microsoft Corporation. All Rights Reserved.
    Copyright (c) Bingxing Wang. All Rights Reserved.
    Copyright (c) LumiaWoA authors. All Rights Reserved.
    Adapted for nubia REDMAGIC Astra (NP05J, SM8750) — ACPI\SYNA8874.

    Module Name:
        SynapticsTcmSpi.c (WOA-Project/SynapticsTouch driver.c architecture)

    Abstract:
        KMDF 1.33 native HID miniport (UpperFilters = mshidkmdf) built on the
        WOA-Project/SynapticsTouch foundation, paired with native Synaptics
        TouchComm v2 (TCM v2) over SM8750 SPI4 + official ZTE NP05J 10-field
        tuning (zte_tpd.ko v1.8.4) + WDF Control Device (\\.\Np05jTouch).

    Environment:
        Kernel mode (Windows 11 ARM64)
--*/

#include <internal.h>

#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, DriverEntry)
#pragma alloc_text(PAGE, OnDeviceAdd)
#pragma alloc_text(PAGE, OnDriverContextCleanup)
#endif

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_DRIVER_CONFIG config;
    NTSTATUS status;

    TchRegistryInitPath(RegistryPath);
    Np05jTouchControlInitGlobals();

    WDF_DRIVER_CONFIG_INIT(&config, OnDeviceAdd);
    config.DriverPoolTag = TOUCH_POOL_TAG;

    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.EvtCleanupCallback = OnDriverContextCleanup;

    status = WdfDriverCreate(
        DriverObject,
        RegistryPath,
        &attributes,
        &config,
        WDF_NO_HANDLE);

    if (!NT_SUCCESS(status)) {
        Trace(TRACE_LEVEL_ERROR, TRACE_INIT,
            "WdfDriverCreate failed - 0x%08lX", status);
    }

    return status;
}

NTSTATUS
OnDeviceAdd(
    _In_ WDFDRIVER       Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit
    )
{
    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_PNPPOWER_EVENT_CALLBACKS pnpPowerCallbacks;
    WDF_IO_QUEUE_CONFIG queueConfig;
    WDF_WORKITEM_CONFIG wiCfg;
    PDEVICE_EXTENSION devContext;
    WDFDEVICE fxDevice;
    NTSTATUS status;

    PAGED_CODE();
    UNREFERENCED_PARAMETER(Driver);

    /*
     * Relinquish power policy ownership to HIDCLASS (via mshidkmdf UpperFilter),
     * matching WOA-Project/SynapticsTouch architecture.
     */
    WdfDeviceInitSetPowerPolicyOwnership(DeviceInit, FALSE);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnpPowerCallbacks);
    pnpPowerCallbacks.EvtDeviceD0Entry                      = OnD0Entry;
    pnpPowerCallbacks.EvtDeviceD0EntryPostInterruptsEnabled = OnD0EntryPostInterruptsEnabled;
    pnpPowerCallbacks.EvtDeviceD0ExitPreInterruptsDisabled  = OnD0ExitPreInterruptsDisabled;
    pnpPowerCallbacks.EvtDeviceD0Exit                       = OnD0Exit;
    pnpPowerCallbacks.EvtDevicePrepareHardware              = OnPrepareHardware;
    pnpPowerCallbacks.EvtDeviceReleaseHardware              = OnReleaseHardware;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnpPowerCallbacks);

    /*
     * Create unnamed PnP FDO with DEVICE_EXTENSION context & cleanup callback.
     * Note: WdfInterruptCreate is intentionally deferred to OnPrepareHardware
     * so we bind strictly to the secondary GpioInt (GPIO162 ATTN) and skip
     * QUP1_SE4 SPI controller IRQ (GSIV 389).
     */
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, DEVICE_EXTENSION);
    attributes.EvtCleanupCallback = OnDeviceContextCleanup;

    status = WdfDeviceCreate(&DeviceInit, &attributes, &fxDevice);
    if (!NT_SUCCESS(status)) {
        Trace(TRACE_LEVEL_ERROR, TRACE_INIT,
            "WdfDeviceCreate failed - 0x%08lX", status);
        return status;
    }

    devContext = GetDeviceContext(fxDevice);
    RtlZeroMemory(devContext, sizeof(*devContext));
    devContext->FxDevice    = fxDevice;
    devContext->InputMode   = MODE_MULTI_TOUCH;
    devContext->PtpInputOn  = TRUE;
    devContext->Tcm.DevExt  = devContext;

    /* Initialize ALL KEVENTs & rundown refs immediately in OnDeviceAdd so NO synchronous callback
     * (PoRegisterPowerSettingCallback, HID ReadReport, or Control Device IOCTL)
     * can EVER call KeSetEvent on a zeroed WaitListHead (prevents BSOD 0xA in KeSetEvent!). */
    KeInitializeEvent(&devContext->Tcm.StopEvent, NotificationEvent, FALSE);
    KeInitializeEvent(&devContext->Tcm.PollTimerEvent, SynchronizationEvent, FALSE);
    KeInitializeEvent(&devContext->Tcm.SuspendEvent, NotificationEvent, FALSE);
    KeInitializeEvent(&devContext->Tcm.SuspendedAckEvent, NotificationEvent, FALSE);
    ExInitializeRundownProtection(&devContext->CtrlRundown);

    /* Default parallel queue for HIDCLASS internal IOCTLs (non-power-managed) */
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queueConfig, WdfIoQueueDispatchParallel);
    queueConfig.EvtIoInternalDeviceControl = OnInternalDeviceControl;
    queueConfig.PowerManaged = WdfFalse;

    status = WdfIoQueueCreate(
        fxDevice,
        &queueConfig,
        WDF_NO_OBJECT_ATTRIBUTES,
        &devContext->DefaultQueue);
    if (!NT_SUCCESS(status)) {
        Trace(TRACE_LEVEL_ERROR, TRACE_INIT,
            "Error creating WDF default queue - 0x%08lX", status);
        return status;
    }

    /* Manual PingPongQueue holding pending IOCTL_HID_READ_REPORT requests */
    WDF_IO_QUEUE_CONFIG_INIT(&queueConfig, WdfIoQueueDispatchManual);
    queueConfig.PowerManaged = WdfFalse;

    status = WdfIoQueueCreate(
        fxDevice,
        &queueConfig,
        WDF_NO_OBJECT_ATTRIBUTES,
        &devContext->ReportContext.PingPongQueue);
    if (!NT_SUCCESS(status)) {
        Trace(TRACE_LEVEL_ERROR, TRACE_INIT,
            "Error creating WDF PingPongQueue - 0x%08lX", status);
        return status;
    }

    /* Manual IdleQueue holding HIDCLASS idle notification IRPs */
    WDF_IO_QUEUE_CONFIG_INIT(&queueConfig, WdfIoQueueDispatchManual);
    queueConfig.PowerManaged = WdfFalse;

    status = WdfIoQueueCreate(
        fxDevice,
        &queueConfig,
        WDF_NO_OBJECT_ATTRIBUTES,
        &devContext->IdleQueue);
    if (!NT_SUCCESS(status)) {
        Trace(TRACE_LEVEL_ERROR, TRACE_INIT,
            "Error creating WDF IdleQueue - 0x%08lX", status);
        return status;
    }

    /* Synchronization & off-thread diagnostics workitem */
    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ParentObject = fxDevice;
    status = WdfSpinLockCreate(&attributes, &devContext->Tcm.CfgLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ParentObject = fxDevice;
    status = WdfWaitLockCreate(&attributes, &devContext->Tcm.BusLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ParentObject = fxDevice;
    status = WdfWaitLockCreate(&attributes, &devContext->Tcm.IrqCtlLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ParentObject = fxDevice;
    status = WdfSpinLockCreate(&attributes, &devContext->IdleLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ParentObject = fxDevice;
    status = WdfSpinLockCreate(&attributes, &devContext->ReportContext.PendingReportLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_WORKITEM_CONFIG_INIT(&wiCfg, TchIdleIrpWorkitem);
    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ParentObject = fxDevice;
    status = WdfWorkItemCreate(&wiCfg, &attributes, &devContext->IdleWorkItem);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_WORKITEM_CONFIG_INIT(&wiCfg, TchDiagTelemetryWorkItemFunc);
    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ParentObject = fxDevice;
    (VOID)WdfWorkItemCreate(&wiCfg, &attributes, &devContext->Tcm.DiagWorkItem);

    /* Sideband WDF Control Device (\\.\Np05jTouch) is registered symmetrically in
     * OnPrepareHardware and unregistered in OnReleaseHardware (prevents refcount-0 UAF). */
    return STATUS_SUCCESS;
}

VOID
OnDriverContextCleanup(
    _In_ WDFOBJECT Driver
    )
{
    UNREFERENCED_PARAMETER(Driver);
    PAGED_CODE();
}
