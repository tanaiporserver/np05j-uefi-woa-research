/*++
    Copyright (c) Microsoft Corporation. All Rights Reserved.
    Copyright (c) Bingxing Wang. All Rights Reserved.
    Copyright (c) LumiaWoA authors. All Rights Reserved.
    Adapted for nubia REDMAGIC Astra (NP05J, SM8750) Synaptics TCM v2 + SPI4.

    Module Name:
        device.c

    Abstract:
        WDF PnP / Power lifecycle (OnPrepareHardware, OnReleaseHardware,
        OnD0Entry, OnD0Exit, OnInterruptIsr, OnDeviceContextCleanup).
--*/

#include <internal.h>

BOOLEAN
OnInterruptIsr(
    _In_ WDFINTERRUPT Interrupt,
    _In_ ULONG        MessageID
    )
{
    UNREFERENCED_PARAMETER(MessageID);

    PDEVICE_EXTENSION devContext = GetDeviceContext(WdfInterruptGetDevice(Interrupt));
    if (devContext == NULL) {
        return FALSE;
    }

    /* v4.4.2.0: Boost WDF passive-level interrupt thread ONCE to LOW_REALTIME_PRIORITY (16) */
    if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
        PKTHREAD curThread = KeGetCurrentThread();
        if (KeQueryPriorityThread(curThread) < LOW_REALTIME_PRIORITY) {
            KeSetPriorityThread(curThread, LOW_REALTIME_PRIORITY);
        }
    }

    return TcmControllerServiceAttnBurst(&devContext->Tcm, TRUE);
}

NTSTATUS
OnD0Entry(
    _In_ WDFDEVICE                Device,
    _In_ WDF_POWER_DEVICE_STATE   PreviousState
    )
{
    PDEVICE_EXTENSION devContext = GetDeviceContext(Device);
    BOOLEAN requireReinit = (PreviousState != WdfPowerDeviceD3Final) ? TRUE : FALSE;

    TcmControllerWakeFromStandby(&devContext->Tcm, requireReinit);

    /* Ask TchReadReport to nudge worker on next HID read in case an ATTN landed during D3 */
    InterlockedExchange(&devContext->ServiceInterruptsAfterD0Entry, 1);

    /* Complete any pending HIDCLASS Idle IRP */
    TchCompleteIdleIrp(devContext);

    return STATUS_SUCCESS;
}

NTSTATUS
OnD0EntryPostInterruptsEnabled(
    _In_ WDFDEVICE                Device,
    _In_ WDF_POWER_DEVICE_STATE   PreviousState
    )
{
    PDEVICE_EXTENSION devContext = GetDeviceContext(Device);
    UNREFERENCED_PARAMETER(PreviousState);

    TcmControllerOnInterruptsConnected(&devContext->Tcm);
    return STATUS_SUCCESS;
}

NTSTATUS
OnD0ExitPreInterruptsDisabled(
    _In_ WDFDEVICE                Device,
    _In_ WDF_POWER_DEVICE_STATE   TargetState
    )
{
    PDEVICE_EXTENSION devContext = GetDeviceContext(Device);

    if (TargetState != WdfPowerDeviceD0) {
        TcmControllerOnInterruptsDisconnecting(&devContext->Tcm);
    }
    return STATUS_SUCCESS;
}

NTSTATUS
OnD0Exit(
    _In_ WDFDEVICE                Device,
    _In_ WDF_POWER_DEVICE_STATE   TargetState
    )
{
    PDEVICE_EXTENSION devContext = GetDeviceContext(Device);

    if (TargetState != WdfPowerDeviceD0) {
        BOOLEAN isFinal = (TargetState >= WdfPowerDeviceD3Final) ? TRUE : FALSE;
        if (isFinal) {
            /* Complete/cancel any parked HIDCLASS Idle IRP BEFORE S5 teardown (prevents HIDCLASS S5 hang) */
            TchIdleQuiesce(devContext);
        }
        TcmControllerEnterStandby(&devContext->Tcm, isFinal);
    }

    return STATUS_SUCCESS;
}

NTSTATUS
OnPrepareHardware(
    _In_ WDFDEVICE    FxDevice,
    _In_ WDFCMRESLIST FxResourcesRaw,
    _In_ WDFCMRESLIST FxResourcesTranslated
    )
{
    PDEVICE_EXTENSION devContext = GetDeviceContext(FxDevice);
    PTCM_CONTROLLER_CONTEXT tcm  = &devContext->Tcm;
    ULONG countTrans = WdfCmResourceListGetCount(FxResourcesTranslated);
    ULONG countRaw   = (FxResourcesRaw != NULL) ? WdfCmResourceListGetCount(FxResourcesRaw) : 0U;

    /* 1. Calibrate ARM64 CNTFRQ_EL0 for exact microsecond SPI4 timing */
    TcmSpiCalibrateTimer(&tcm->Spi);
    TchIdlePrepare(devContext);

    /* 2. Load WOA-Project/SynapticsTouch SCREENPROPERTIES + ZTE NP05J tuning */
    TchGetScreenProperties(&devContext->ReportContext.Props);
    ReportResetCache(&devContext->ReportContext);
    (VOID)TchRegistryLoadZteTuning(tcm, TRUE);
    TcmApplyBusTuningLocked(tcm);

    tcm->DiagProbeStage             = 1U;
    tcm->DiagHidStatus              = (ULONG)STATUS_PENDING;
    tcm->SensorMaxX                 = NP05J_PANEL_MAX_X;
    tcm->SensorMaxY                 = NP05J_PANEL_MAX_Y;
    tcm->PredictedReadLen           = 24U;
    tcm->SmallBurstStreak           = 0U;
    tcm->CrcErrorStreak             = 0U;
    tcm->ConsecutiveSpiFails        = 0U;
    tcm->ConsecutiveIdleWhileActive = 0U;
    devContext->AttnIrqActive       = FALSE;

    /* 3. Walk ACPI _CRS resources: map GENI SPI4 / TLMM & connect ONLY secondary GpioInt (GPIO162) */
    for (ULONG i = 0; i < countTrans; i++) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR descTrans = WdfCmResourceListGetDescriptor(FxResourcesTranslated, i);
        PCM_PARTIAL_RESOURCE_DESCRIPTOR descRaw   = (i < countRaw) ? WdfCmResourceListGetDescriptor(FxResourcesRaw, i) : NULL;

        if (descTrans->Type == CmResourceTypeMemory) {
            PHYSICAL_ADDRESS pa = descTrans->u.Memory.Start;
            SIZE_T len = descTrans->u.Memory.Length;
            PVOID mapped = MmMapIoSpaceEx(pa, len, PAGE_READWRITE | PAGE_NOCACHE);
            if (mapped == NULL) {
                continue;
            }
            if (pa.QuadPart == SM8750_QUP1_SE4_GENI_PA || (tcm->Spi.GeniBase == NULL && len >= 0x4000)) {
                tcm->Spi.GeniBase = (PUCHAR)mapped;
                tcm->Spi.GeniLen  = len;
            } else if (pa.QuadPart == SM8750_TLMM_TOUCH_PA ||
                       (tcm->Spi.TlmmTouchBase == NULL && len == SM8750_TLMM_TOUCH_LEN)) {
                tcm->Spi.TlmmTouchBase = (PUCHAR)mapped;
                tcm->Spi.TlmmTouchLen  = len;
            } else {
                MmUnmapIoSpace(mapped, len);
            }
        } else if (descTrans->Type == CmResourceTypeInterrupt && descRaw != NULL) {
            /* NEVER bind QUP1_SE4 SPI controller IRQ (GSIV 389 / 0x185) as touch ATTN! */
            ULONG vecTrans = descTrans->u.Interrupt.Vector;
            ULONG vecRaw   = descRaw->u.Interrupt.Vector;
            if (vecTrans == SM8750_QUP1_SE4_SPI_GSIV || vecRaw == SM8750_QUP1_SE4_SPI_GSIV) {
                continue;
            }

            BOOLEAN isSecGpio = ((descRaw->Flags   & CM_RESOURCE_INTERRUPT_SECONDARY_INTERRUPT) != 0) ||
                                ((descTrans->Flags & CM_RESOURCE_INTERRUPT_SECONDARY_INTERRUPT) != 0);
            BOOLEAN isPdc162  = (vecTrans == SM8750_GPIO162_PDC_GSIV || vecRaw == SM8750_GPIO162_PDC_GSIV);

            if (tcm->Cfg.EnableAttnIrq != 0U && (isSecGpio || isPdc162)) {
                if (devContext->InterruptObject != NULL) {
                    /* Preserve ATTN IRQ flag across PnP resource rebalance */
                    devContext->AttnIrqActive = TRUE;
                } else {
                    WDF_INTERRUPT_CONFIG irqCfg;
                    WDF_INTERRUPT_CONFIG_INIT(&irqCfg, OnInterruptIsr, NULL);
                    irqCfg.PassiveHandling     = TRUE;
                    irqCfg.InterruptRaw        = descRaw;
                    irqCfg.InterruptTranslated = descTrans;

                    NTSTATUS irqSt = WdfInterruptCreate(
                        FxDevice,
                        &irqCfg,
                        WDF_NO_OBJECT_ATTRIBUTES,
                        &devContext->InterruptObject);
                    if (NT_SUCCESS(irqSt)) {
                        devContext->AttnIrqActive = TRUE;
                        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                            "[SynapticsTcmSpi] Connected GPIO162 ATTN IRQ (raw=0x%x trans=0x%x sec=%u pdc=%u)\n",
                            vecRaw, vecTrans, isSecGpio, isPdc162));
                    }
                }
            }
        }
    }

    /* 4. Direct MMIO mappings: QUP1 gpi_dma1 GPII 0 (0x00A10000) + TLMM SPI4 (GPIO48..51) + Reset/ATTN (GPIO161/162) */
    if (tcm->Spi.GpiiBase == NULL) {
        PHYSICAL_ADDRESS gpiiPa;
        gpiiPa.QuadPart = SM8750_QUP1_GPII0_PA;
        tcm->Spi.GpiiBase = (PUCHAR)MmMapIoSpaceEx(gpiiPa, SM8750_QUP1_GPII0_LEN, PAGE_READWRITE | PAGE_NOCACHE);
        if (tcm->Spi.GpiiBase != NULL) {
            tcm->Spi.GpiiLen = SM8750_QUP1_GPII0_LEN;
        }
    }

    if (tcm->Spi.AppsSmmuGr0Base == NULL) {
        PHYSICAL_ADDRESS smmuPa;
        smmuPa.QuadPart = SM8750_APPS_SMMU_GR0_PA;
        tcm->Spi.AppsSmmuGr0Base = (PUCHAR)MmMapIoSpaceEx(smmuPa, SM8750_APPS_SMMU_GR0_LEN, PAGE_READWRITE | PAGE_NOCACHE);
        if (tcm->Spi.AppsSmmuGr0Base != NULL) {
            tcm->Spi.AppsSmmuGr0Len = SM8750_APPS_SMMU_GR0_LEN;
        }
    }

    if (tcm->Spi.TlmmSpiBase == NULL) {
        PHYSICAL_ADDRESS spiPa;
        spiPa.QuadPart = SM8750_TLMM_SPI4_PA;
        tcm->Spi.TlmmSpiBase = (PUCHAR)MmMapIoSpaceEx(spiPa, SM8750_TLMM_SPI4_LEN, PAGE_READWRITE | PAGE_NOCACHE);
        if (tcm->Spi.TlmmSpiBase != NULL) {
            tcm->Spi.TlmmSpiLen = SM8750_TLMM_SPI4_LEN;
        }
    }

    if (tcm->Spi.TlmmTouchBase == NULL) {
        PHYSICAL_ADDRESS tlmmPa;
        tlmmPa.QuadPart = SM8750_TLMM_TOUCH_PA;
        tcm->Spi.TlmmTouchBase = (PUCHAR)MmMapIoSpaceEx(tlmmPa, SM8750_TLMM_TOUCH_LEN, PAGE_READWRITE | PAGE_NOCACHE);
        if (tcm->Spi.TlmmTouchBase != NULL) {
            tcm->Spi.TlmmTouchLen = SM8750_TLMM_TOUCH_LEN;
        }
    }

    /* 5. Start passive-level priority-16 TCM v2 worker BEFORE registering power callbacks */
    NTSTATUS status = TcmControllerStartWorker(tcm);

    /* 6. Register PoRegisterPowerSettingCallback for AC/DC Charger & Console Display State */
    if (NT_SUCCESS(status)) {
        if (devContext->PoFxPowerSettingCallbackHandle1 == NULL) {
            (VOID)PoRegisterPowerSettingCallback(
                WdfDeviceWdmGetDeviceObject(FxDevice),
                &TCM_GUID_ACDC_POWER_SOURCE,
                TchPowerSettingCallback,
                devContext,
                &devContext->PoFxPowerSettingCallbackHandle1);
        }
        if (devContext->PoFxPowerSettingCallbackHandle2 == NULL) {
            (VOID)PoRegisterPowerSettingCallback(
                WdfDeviceWdmGetDeviceObject(FxDevice),
                &TCM_GUID_CONSOLE_DISPLAY_STATE,
                TchPowerSettingCallback,
                devContext,
                &devContext->PoFxPowerSettingCallbackHandle2);
        }
        /* Register sideband \\.\Np05jTouch Control Device while FxDevice refcount > 0 */
        (VOID)Np05jTouchControlRegisterDevice(WdfDeviceGetDriver(FxDevice), FxDevice);
    }

    TchRegistryPublishDiagAsync(tcm);

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[SynapticsTcmSpi] PrepareHardware v4.4.4.0 (Zero-Stick LiftReplay + 16-frame ATTN drain + 10ms/16ms StuckGuard + RT PassiveIRQ + 64b NC GSI) GENI=%p GPII0=%p SMMU=%p SPI=%p TP=%p AttnIrq=%u st=0x%08x\n",
        tcm->Spi.GeniBase, tcm->Spi.GpiiBase, tcm->Spi.AppsSmmuGr0Base, tcm->Spi.TlmmSpiBase, tcm->Spi.TlmmTouchBase, devContext->AttnIrqActive, status));
    return status;
}

NTSTATUS
OnReleaseHardware(
    _In_ WDFDEVICE    FxDevice,
    _In_ WDFCMRESLIST FxResourcesTranslated
    )
{
    PDEVICE_EXTENSION devContext = GetDeviceContext(FxDevice);
    UNREFERENCED_PARAMETER(FxResourcesTranslated);

    /* Unregister \\.\Np05jTouch & drain in-flight IOCTLs BEFORE stopping worker or unmapping MMIO */
    Np05jTouchControlUnregisterDevice(FxDevice);

    if (devContext->PoFxPowerSettingCallbackHandle1 != NULL) {
        (VOID)PoUnregisterPowerSettingCallback(devContext->PoFxPowerSettingCallbackHandle1);
        devContext->PoFxPowerSettingCallbackHandle1 = NULL;
    }
    if (devContext->PoFxPowerSettingCallbackHandle2 != NULL) {
        (VOID)PoUnregisterPowerSettingCallback(devContext->PoFxPowerSettingCallbackHandle2);
        devContext->PoFxPowerSettingCallbackHandle2 = NULL;
    }

    /* WDF owns WDFINTERRUPT; never delete it explicitly (prevents BSOD 0x10D) */
    devContext->AttnIrqActive = FALSE;

    TcmControllerStopWorker(&devContext->Tcm);

    if (devContext->Tcm.DiagWorkItem != NULL) {
        WdfWorkItemFlush(devContext->Tcm.DiagWorkItem);
    }

    /* S3: Stop/flush persistent IdleWorkItem BEFORE draining IdleQueue and unmapping MMIO */
    TchIdleQuiesce(devContext);
    TcmSpiUnmapResources(&devContext->Tcm.Spi);

    return STATUS_SUCCESS;
}

VOID
OnDeviceContextCleanup(
    _In_ WDFOBJECT DeviceObject
    )
{
    Np05jTouchControlUnregisterDevice((WDFDEVICE)DeviceObject);
}
