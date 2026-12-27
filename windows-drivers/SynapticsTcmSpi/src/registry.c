/*++
    Module Name:
        registry.c

    Abstract:
        Official ZTE NP05J vendor tuning registry loader, live ConfigGeneration
        hot-reload, and off-thread WDFWORKITEM diagnostic telemetry publisher
        for HKLM\SYSTEM\CurrentControlSet\Services\SynapticsTcmSpi\Parameters.
--*/

#include <internal.h>

static WCHAR gRegParamsBuf[260];
static UNICODE_STRING gRegParamsPath = { 0, sizeof(gRegParamsBuf), gRegParamsBuf };

VOID
TchRegistryInitPath(
    _In_opt_ PUNICODE_STRING RegistryPath
    )
{
    if (RegistryPath == NULL || RegistryPath->Buffer == NULL) {
        return;
    }

    static const WCHAR kSuffix[] = L"\\Parameters";
    USHORT suffixBytes = (USHORT)(sizeof(kSuffix) - sizeof(WCHAR));
    if ((ULONG)RegistryPath->Length + suffixBytes < sizeof(gRegParamsBuf)) {
        RtlCopyMemory(gRegParamsBuf, RegistryPath->Buffer, RegistryPath->Length);
        RtlCopyMemory((PUCHAR)gRegParamsBuf + RegistryPath->Length, kSuffix, suffixBytes);
        gRegParamsPath.Length = (USHORT)(RegistryPath->Length + suffixBytes);
        gRegParamsPath.MaximumLength = sizeof(gRegParamsBuf);
        gRegParamsBuf[gRegParamsPath.Length / sizeof(WCHAR)] = L'\0';
    }
}

static
VOID
RegWriteDword(
    _In_ HANDLE KeyHandle,
    _In_ PCWSTR ValueName,
    _In_ ULONG Value
    )
{
    UNICODE_STRING vn;
    RtlInitUnicodeString(&vn, ValueName);
    (VOID)ZwSetValueKey(KeyHandle, &vn, 0, REG_DWORD, &Value, sizeof(Value));
}

static
ULONG
RegReadDword(
    _In_ HANDLE KeyHandle,
    _In_ PCWSTR ValueName,
    _In_ ULONG DefaultValue
    )
{
    UNICODE_STRING vn;
    UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
    ULONG resLen = 0;

    RtlInitUnicodeString(&vn, ValueName);
    NTSTATUS st = ZwQueryValueKey(KeyHandle, &vn, KeyValuePartialInformation, buf, sizeof(buf), &resLen);
    if (NT_SUCCESS(st)) {
        PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
        if (info->Type == REG_DWORD && info->DataLength == sizeof(ULONG)) {
            return *(const ULONG *)info->Data;
        }
    }
    return DefaultValue;
}

static
VOID
RegWriteBinary(
    _In_ HANDLE KeyHandle,
    _In_ PCWSTR ValueName,
    _In_reads_bytes_(Len) const VOID *Data,
    _In_ ULONG Len
    )
{
    UNICODE_STRING vn;
    RtlInitUnicodeString(&vn, ValueName);
    (VOID)ZwSetValueKey(KeyHandle, &vn, 0, REG_BINARY, (PVOID)Data, Len);
}

BOOLEAN
TchRegistryLoadZteTuning(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN ForceLoad
    )
{
    /* Seed exact ZTE NP05J vendor defaults (v4.4.3.0 zero-lag responsive profile) */
    TCM_TUNING_CONFIG cfg;
    cfg.ReportRateMode           = 2U;  /* 240 Hz (ZTE DC 0xE6 = 2) */
    cfg.SensibilityLevel         = 4U;  /* 0..4, max responsive Nubia sensitivity (DC 0xFA[3:0]) */
    cfg.FollowHandLevel          = 4U;  /* 0..4, minimal IC smoothing lag (DC 0xFA[7:4]) */
    cfg.StabilityLevel           = 0U;  /* 0..4, zero IC drag-smoothing lag (DC 0xFA[11:8]) */
    cfg.EdgeSuppression          = 0U;  /* 0=No edge dead-zone suppression (DC 0xCA) */
    cfg.CornerSuppression        = 0U;  /* 0=No corner dead-zone suppression (0..3, DC 0xC9) */
    cfg.DisplayRotation          = 1U;  /* Landscape 90 deg (DC 0xC8) */
    cfg.GameMode                 = 1U;  /* 1=REDMAGIC low-latency mode (DC 0xEF & 0xF8) */
    cfg.NoDoze                   = 1U;  /* 1=Disable IC doze while screen ON (DC 0x01) */
    cfg.JitterDeadbandPx         = 0U;  /* 0=Zero software tap deadband lag */
    cfg.JitterTimerMs            = 0U;  /* 0=Zero software tap jitter hold window */
    cfg.TouchAxisMode            = 0U;  /* 0=Auto, 1=Direct, 2=90CW, 3=90CCW, 4=180 */
    cfg.EnableHwOffload          = 1U;  /* 1=QUPv3_1 SE4 + gpi_dma1 GPII 0 HW DMA offload */
    cfg.GsiStrictBarriers        = 0U;  /* 0=Skip redundant poll-loop dsb sy (DMA/DB barriers remain unconditional) */
    cfg.GsiRingCacheMode         = 1U;  /* 1=MmNonCached (MANDATORY _CCA=Zero coherency parity, 64-bit aligned copy) */
    cfg.GsiSpiClockMhz           = 10U; /* dtbo_35 spi-max-frequency = 10 MHz (0x989680) */
    cfg.GpioSpiHalfTicks         = 3U;  /* 3 ticks @ 19.2 MHz (~156 ns half-period fallback) */
    cfg.TurnaroundUs             = 20U; /* 20 us steady-state GET_REPORT turnaround (auto steps up & decays back) */
    cfg.EnableAttnIrq            = 1U;  /* Connect secondary GpioInt GPIO162 / PDC 0x28C */
    cfg.EnableSplitRw            = 0U;  /* 0=Standard 2-CS, 1=Single-CS write_then_read */
    cfg.EnableWakeGestureInSleep = 0U;  /* 0=Lowest-power sleep (no LPWG scan while screen OFF) */
    cfg.ResetOnResume            = 1U;  /* 1=Clean HW reset after D3->D0 resume */
    cfg.TriggerRezero            = 0U;  /* Bump to trigger CMD_REZERO (0x27) baseline re-cal */
    cfg.ConfigGeneration         = 1U;

    if (gRegParamsPath.Length != 0 && KeGetCurrentIrql() == PASSIVE_LEVEL) {
        OBJECT_ATTRIBUTES oa;
        HANDLE hKey = NULL;
        InitializeObjectAttributes(&oa, &gRegParamsPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        if (NT_SUCCESS(ZwOpenKey(&hKey, KEY_QUERY_VALUE, &oa))) {
            cfg.ConfigGeneration = RegReadDword(hKey, L"ConfigGeneration", cfg.ConfigGeneration);

            /* Preserve live IOCTL overrides unless Registry ConfigGeneration bumped */
            ULONG curGen = 0U;
            if (Tcm->CfgLock != NULL) {
                WdfSpinLockAcquire(Tcm->CfgLock);
                curGen = Tcm->Cfg.ConfigGeneration;
                WdfSpinLockRelease(Tcm->CfgLock);
            } else {
                curGen = Tcm->Cfg.ConfigGeneration;
            }
            if (!ForceLoad && cfg.ConfigGeneration == curGen) {
                ZwClose(hKey);
                return FALSE;
            }

            cfg.ReportRateMode           = RegReadDword(hKey, L"ReportRateMode",           cfg.ReportRateMode);
            cfg.SensibilityLevel         = RegReadDword(hKey, L"SensibilityLevel",         cfg.SensibilityLevel);
            cfg.FollowHandLevel          = RegReadDword(hKey, L"FollowHandLevel",          cfg.FollowHandLevel);
            cfg.StabilityLevel           = RegReadDword(hKey, L"StabilityLevel",           cfg.StabilityLevel);
            cfg.EdgeSuppression          = RegReadDword(hKey, L"EdgeSuppressionEnable",    cfg.EdgeSuppression);
            cfg.CornerSuppression        = RegReadDword(hKey, L"CornerSuppressionLevel",   cfg.CornerSuppression);
            cfg.DisplayRotation          = RegReadDword(hKey, L"DisplayRotation",          cfg.DisplayRotation);
            cfg.GameMode                 = RegReadDword(hKey, L"GameMode",                 cfg.GameMode);
            cfg.NoDoze                   = RegReadDword(hKey, L"NoDoze",                   cfg.NoDoze);
            cfg.JitterDeadbandPx         = RegReadDword(hKey, L"JitterDeadbandPx",         cfg.JitterDeadbandPx);
            cfg.JitterTimerMs            = RegReadDword(hKey, L"JitterTimerMs",            cfg.JitterTimerMs);
            cfg.TouchAxisMode            = RegReadDword(hKey, L"TouchAxisMode",            cfg.TouchAxisMode);
            cfg.EnableHwOffload          = RegReadDword(hKey, L"EnableHwOffload",          cfg.EnableHwOffload);
            cfg.GsiStrictBarriers        = RegReadDword(hKey, L"GsiStrictBarriers",        cfg.GsiStrictBarriers);
            cfg.GsiRingCacheMode         = RegReadDword(hKey, L"GsiRingCacheMode",         cfg.GsiRingCacheMode);
            cfg.GsiSpiClockMhz           = RegReadDword(hKey, L"GsiSpiClockMhz",           cfg.GsiSpiClockMhz);
            cfg.GpioSpiHalfTicks         = RegReadDword(hKey, L"GpioSpiHalfTicks",         cfg.GpioSpiHalfTicks);
            cfg.TurnaroundUs             = RegReadDword(hKey, L"TurnaroundUs",             cfg.TurnaroundUs);
            cfg.EnableAttnIrq            = RegReadDword(hKey, L"EnableAttnIrq",            cfg.EnableAttnIrq);
            cfg.EnableSplitRw            = RegReadDword(hKey, L"EnableSplitRw",            cfg.EnableSplitRw);
            cfg.EnableWakeGestureInSleep = RegReadDword(hKey, L"EnableWakeGestureInSleep", cfg.EnableWakeGestureInSleep);
            cfg.ResetOnResume            = RegReadDword(hKey, L"ResetOnResume",            cfg.ResetOnResume);
            cfg.TriggerRezero            = RegReadDword(hKey, L"TriggerRezero",            cfg.TriggerRezero);
            ZwClose(hKey);
        } else if (!ForceLoad) {
            return FALSE;
        }
    } else if (!ForceLoad) {
        return FALSE;
    }

    /* Clamp all values to ZTE NP05J firmware-verified ranges */
    if (cfg.ReportRateMode != 1U && cfg.ReportRateMode != 2U) cfg.ReportRateMode = 2U;
    if (cfg.SensibilityLevel > 4U) cfg.SensibilityLevel = 4U;
    if (cfg.FollowHandLevel  > 4U) cfg.FollowHandLevel  = 4U;
    if (cfg.StabilityLevel   > 4U) cfg.StabilityLevel   = 4U;
    cfg.EdgeSuppression = (cfg.EdgeSuppression != 0U) ? 1U : 0U;
    if (cfg.CornerSuppression > 3U) cfg.CornerSuppression = 3U;
    cfg.DisplayRotation &= 3U;
    cfg.GameMode = (cfg.GameMode != 0U) ? 1U : 0U;
    cfg.NoDoze   = (cfg.NoDoze   != 0U) ? 1U : 0U;
    if (cfg.JitterDeadbandPx > 10U) cfg.JitterDeadbandPx = 10U;
    if (cfg.JitterTimerMs    > 250U) cfg.JitterTimerMs   = 250U;
    if (cfg.TouchAxisMode    > 4U)  cfg.TouchAxisMode    = 0U;
    cfg.EnableHwOffload          = (cfg.EnableHwOffload != 0U) ? 1U : 0U;
    cfg.GsiStrictBarriers        = (cfg.GsiStrictBarriers != 0U) ? 1U : 0U;
    cfg.GsiRingCacheMode         = (cfg.GsiRingCacheMode != 0U) ? 1U : 0U;
    if (cfg.GsiSpiClockMhz   < 1U)  cfg.GsiSpiClockMhz   = 1U;
    if (cfg.GsiSpiClockMhz   > 12U) cfg.GsiSpiClockMhz   = 12U;
    if (cfg.GpioSpiHalfTicks < 1U)  cfg.GpioSpiHalfTicks = 1U;
    if (cfg.GpioSpiHalfTicks > 20U) cfg.GpioSpiHalfTicks = 20U;
    if (cfg.TurnaroundUs     < 20U) cfg.TurnaroundUs     = 20U;
    if (cfg.TurnaroundUs     > 250U) cfg.TurnaroundUs    = 250U;
    cfg.EnableAttnIrq            = (cfg.EnableAttnIrq != 0U) ? 1U : 0U;
    cfg.EnableSplitRw            = (cfg.EnableSplitRw != 0U) ? 1U : 0U;
    cfg.EnableWakeGestureInSleep = (cfg.EnableWakeGestureInSleep != 0U) ? 1U : 0U;
    cfg.ResetOnResume            = (cfg.ResetOnResume != 0U) ? 1U : 0U;

    BOOLEAN changed = FALSE;
    if (Tcm->CfgLock != NULL) {
        WdfSpinLockAcquire(Tcm->CfgLock);
    }

    changed = ForceLoad || (RtlCompareMemory(&Tcm->Cfg, &cfg, sizeof(cfg)) != sizeof(cfg));
    if (changed) {
        /* S8: Only update CfgLock-owned config here; callers apply BusLock-owned Spi/Props via TcmApplyBusTuningLocked */
        Tcm->Cfg = cfg;
        if (cfg.TriggerRezero != 0U && cfg.TriggerRezero != Tcm->LastRezeroTrigger) {
            Tcm->LastRezeroTrigger = cfg.TriggerRezero;
            InterlockedExchange(&Tcm->NeedRezero, 1);
        }
    }

    if (Tcm->CfgLock != NULL) {
        WdfSpinLockRelease(Tcm->CfgLock);
    }

    return changed;
}

VOID
TchRegistryPublishDiagSync(
    _In_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    if (Tcm == NULL || gRegParamsPath.Length == 0 || KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return;
    }

    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;
    InitializeObjectAttributes(&oa, &gRegParamsPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    if (!NT_SUCCESS(ZwCreateKey(&hKey, KEY_SET_VALUE | KEY_CREATE_SUB_KEY, &oa, 0, NULL, REG_OPTION_NON_VOLATILE, NULL))) {
        return;
    }

    PDEVICE_EXTENSION dev = Tcm->DevExt;

    RegWriteDword(hKey, L"DiagDriverVer",            NP05J_TOUCH_DRIVER_VER_HEX);
    RegWriteDword(hKey, L"DiagHidMiniportMode",      1U); /* 1 = Native mshidkmdf (WOA-SynapticsTouch base) */
    RegWriteDword(hKey, L"DiagHidStatus",            Tcm->DiagHidStatus);
    RegWriteDword(hKey, L"DiagVhfStatus",            0U); /* Preserved=0 for Read-Touch-Diag.ps1 compat */
    RegWriteDword(hKey, L"DiagProbeStage",           Tcm->DiagProbeStage);
    RegWriteDword(hKey, L"DiagLastCmdStatus",        Tcm->DiagLastCmdStatus);
    RegWriteDword(hKey, L"DiagFwRev",                Tcm->Spi.DiagFwRev);
    RegWriteDword(hKey, L"DiagIfDisable",            Tcm->Spi.DiagIfDisable);
    RegWriteDword(hKey, L"DiagBusMode",              (ULONG)Tcm->Spi.BusMode);
    RegWriteDword(hKey, L"DiagProto",                (ULONG)Tcm->Proto);
    if (InterlockedCompareExchange(&Tcm->Stopping, 0, 0) == 0) {
        TcmSpiSnapshotGpio162IrqRegs(&Tcm->Spi);
    }

    RegWriteDword(hKey, L"DiagAttnIrqActive",        (dev != NULL && dev->AttnIrqActive) ? 1U : 0U);
    RegWriteDword(hKey, L"DiagRealIrqHealthy",       Tcm->RealIrqHealthy ? 1U : 0U);
    RegWriteDword(hKey, L"DiagRealIsrHits",          Tcm->DiagRealIsrHits);
    RegWriteDword(hKey, L"DiagWorkerAttnHits",       Tcm->DiagWorkerAttnHits);
    RegWriteDword(hKey, L"DiagInitGpio48Cfg",        Tcm->Spi.DiagInitGpio48Cfg);
    RegWriteDword(hKey, L"DiagInitGpio161Cfg",       Tcm->Spi.DiagInitGpio161Cfg);
    RegWriteDword(hKey, L"DiagInitGpio162Cfg",       Tcm->Spi.DiagInitGpio162Cfg);
    RegWriteDword(hKey, L"DiagInitGpio162IntrCfg",   Tcm->Spi.DiagInitGpio162IntrCfg);
    RegWriteDword(hKey, L"DiagLiveGpio162IntrCfg",   Tcm->Spi.DiagLiveGpio162IntrCfg);
    RegWriteDword(hKey, L"DiagLiveGpio162IntrStatus",Tcm->Spi.DiagLiveGpio162IntrStatus);
    RegWriteDword(hKey, L"DiagIrqPinAfterReset",     Tcm->Spi.DiagIrqPinAfterReset);
    RegWriteDword(hKey, L"DiagTcmVersion",           Tcm->DiagTcmVersion);
    RegWriteDword(hKey, L"DiagTcmMode",              Tcm->DiagTcmMode);
    RegWriteDword(hKey, L"DiagTcmFlags",             Tcm->DiagTcmFlags);
    RegWriteDword(hKey, L"DiagSensorMaxX",           Tcm->SensorMaxX);
    RegWriteDword(hKey, L"DiagSensorMaxY",           Tcm->SensorMaxY);
    RegWriteDword(hKey, L"DiagHidLogicalMaxX",       (dev != NULL) ? dev->ReportContext.Props.HidLogicalMaxX : 0U);
    RegWriteDword(hKey, L"DiagHidLogicalMaxY",       (dev != NULL) ? dev->ReportContext.Props.HidLogicalMaxY : 0U);
    RegWriteDword(hKey, L"DiagTouchFrames",          (dev != NULL) ? dev->ReportContext.TouchFramesSubmitted : 0U);
    RegWriteDword(hKey, L"DiagHidDrops",             (dev != NULL) ? dev->ReportContext.HidDropCount : 0U);
    RegWriteDword(hKey, L"DiagIrqHits",              Tcm->DiagIrqHits);
    RegWriteDword(hKey, L"DiagLastX",                (dev != NULL) ? dev->ReportContext.LastX : 0U);
    RegWriteDword(hKey, L"DiagLastY",                (dev != NULL) ? dev->ReportContext.LastY : 0U);
    RegWriteDword(hKey, L"DiagLastActiveCount",      (dev != NULL) ? dev->ReportContext.LastActiveCount : 0U);
    RegWriteDword(hKey, L"DiagZteTuningMask",        Tcm->DiagZteTuningMask);
    RegWriteDword(hKey, L"DiagReadbackReportRate",   Tcm->DiagReadbackReportRate);
    RegWriteDword(hKey, L"DiagReadbackPackedTuning", Tcm->DiagReadbackPackedTuning);
    RegWriteDword(hKey, L"DiagPredictedReadLen",     Tcm->PredictedReadLen);
    RegWriteDword(hKey, L"DiagPalmRejects",          (dev != NULL) ? dev->ReportContext.PalmRejectCount : 0U);
    RegWriteDword(hKey, L"DiagActivePollUs",         Tcm->DiagActivePollUs);
    RegWriteDword(hKey, L"DiagSpiHalfTicks",         Tcm->DiagSpiHalfTicks);
    RegWriteDword(hKey, L"DiagTurnaroundUs",         Tcm->DiagTurnaroundUs);
    RegWriteDword(hKey, L"DiagLastFrameReadUs",      Tcm->DiagLastFrameReadUs);
    RegWriteDword(hKey, L"DiagAvgFrameReadUs",       Tcm->DiagAvgFrameReadUs);
    RegWriteDword(hKey, L"DiagMeasuredHz",           Tcm->DiagMeasuredHz);
    RegWriteDword(hKey, L"DiagCrcRetries",           Tcm->DiagCrcRetries);
    RegWriteDword(hKey, L"DiagEsdResets",            Tcm->DiagEsdResets);
    RegWriteDword(hKey, L"DiagStuckReleases",        Tcm->DiagStuckReleases);
    RegWriteDword(hKey, L"DiagRezeroCount",          Tcm->DiagRezeroCount);
    RegWriteDword(hKey, L"DiagGsiTransfers",         Tcm->Spi.DiagGsiTransfers);
    RegWriteDword(hKey, L"DiagGsiErrors",            Tcm->Spi.DiagGsiErrors);
    RegWriteDword(hKey, L"DiagGsiClockDiv",          Tcm->Spi.DiagGsiClockDiv);
    RegWriteDword(hKey, L"DiagGsiFallbackReason",    Tcm->Spi.DiagGsiFallbackReason);
    RegWriteDword(hKey, L"DiagGsiLastErrReg",        Tcm->Spi.DiagGsiLastErrReg);
    RegWriteDword(hKey, L"DiagGsiProbeXferUs",       Tcm->Spi.DiagGsiProbeXferUs);
    RegWriteDword(hKey, L"DiagGsiChState",           Tcm->Spi.DiagGsiChState);
    RegWriteDword(hKey, L"DiagGsiEvState",           Tcm->Spi.DiagGsiEvState);
    RegWriteDword(hKey, L"DiagGsiStrictBarriers",    Tcm->Spi.GsiStrictBarriers);
    RegWriteDword(hKey, L"DiagGsiRingCacheMode",     Tcm->Spi.GsiRingCacheMode);
    RegWriteBinary(hKey, L"DiagProbeRx",             Tcm->DiagProbeRx, sizeof(Tcm->DiagProbeRx));

    ZwClose(hKey);
}

VOID
TchDiagTelemetryWorkItemFunc(
    _In_ WDFWORKITEM WorkItem
    )
{
    PDEVICE_EXTENSION dev = GetDeviceContext(WdfWorkItemGetParentObject(WorkItem));
    InterlockedExchange(&dev->Tcm.DiagWorkQueued, 0);
    if (InterlockedCompareExchange(&dev->Tcm.Stopping, 0, 0) != 0) {
        return;
    }
    TchRegistryPublishDiagSync(&dev->Tcm);
}

VOID
TchRegistryPublishDiagAsync(
    _In_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    if (Tcm == NULL || InterlockedCompareExchange(&Tcm->Stopping, 0, 0) != 0) {
        return;
    }
    if (Tcm->DiagWorkItem != NULL) {
        if (InterlockedCompareExchange(&Tcm->DiagWorkQueued, 1, 0) == 0) {
            WdfWorkItemEnqueue(Tcm->DiagWorkItem);
        }
        return;
    }
    TchRegistryPublishDiagSync(Tcm);
}
