/* Shared PEP implementation. Include after the private WDF context, SCMI
 * helpers and Qualcomm callback definitions. All state belongs to this PEP. */
#pragma once
static VOID NpApplyStandby(ULONG engaged)
{
    PCALLBACK_OBJECT cb = gModernStandbyCbGlobal;
    LONG prev = InterlockedExchange(&gModernStandbyActive, (LONG)engaged);
    if (engaged != 0U && prev == 0L) {
        InterlockedIncrement(&gStandbyEnterCount);
    } else if (engaged == 0U && prev != 0L) {
        InterlockedIncrement(&gStandbyExitCount);
    }
    gModernStandbyPayload.Version   = 1U;
    gModernStandbyPayload.Reserved0 = 0U;
    gModernStandbyPayload.Reserved1 = 0U;
    InterlockedExchange((volatile LONG *)&gModernStandbyPayload.State, (LONG)engaged);
    /* Request minimum OPP on entry and restore the OS request on wake. */
    if (gDisablePpmForCpc == 0U && InterlockedCompareExchange(&gScmiPepReady, 0, 0) != 0) {
        for (ULONG d = 0U; d < NP05J_SCMI_DOMAINS; d++) {
            NP05J_SCMI_DOMAIN_STATE *ds = &gDom[d];
            if (ds->Ready && ds->SetReg != NULL) {
                ULONG targetMhz;
                if (engaged != 0U) {
                    targetMhz = ds->MinFreqMhz;
                } else {
                    LONG osReq = InterlockedCompareExchange(&ds->OsRequestedMhz, 0, 0);
                    targetMhz = (osReq > 0) ? (ULONG)osReq : ds->NominalFreqMhz;
                }
                Np05jApplyScmiDomainFreqMhz(d, targetMhz);
            }
        }
    }
    if (engaged != (ULONG)(prev != 0L ? 1U : 0U)) {
        Np05jTriggerDdrRescanImmediate();
    }
    /* Restore OS-requested clocks before any subscriber can delay wake. */
    if (cb != NULL && KeGetCurrentIrql() <= DISPATCH_LEVEL) {
        /* Authentic qcpep8480 ABI (0x146969168): Argument1 is a 16-byte QC_PEP_MODERN_STANDBY_PAYLOAD*,
         * NOT a scalar 0/1! Passing NULL/1 crashed qcpmicglink8480+0xDBC8 (ldr w5, [x1, #4]) with 0x7E. */
        ExNotifyCallback(cb, &gModernStandbyPayload, NULL);
    }
    Np05jPublishPldPepLimits();
}

#ifdef NP05J_OLED_STANDBY
/* Never call third-party listeners, SCMI or WDF waits under a callback lock.
 * One passive worker drains the latest request, including a wake racing entry. */
static VOID NpStandbyWorker(WDFWORKITEM Work)
{
    PNP05J_PEP_CONTEXT ctx = GetPepContext(WdfWorkItemGetParentObject(Work));
    KIRQL old;
    for (;;) {
        KeAcquireSpinLock(&ctx->StandbyLock, &old);
        ULONG target = ctx->Oled.Target;
        if (ctx->StandbyStopping || !ctx->StandbyInD0 || ctx->Oled.Applied == target ||
            InterlockedCompareExchange(&gSystemShutdownActive, 0, 0)) {
            ctx->StandbyQueued = FALSE;
            KeReleaseSpinLock(&ctx->StandbyLock, old);
            return;
        }
        KeReleaseSpinLock(&ctx->StandbyLock, old);
        NpApplyStandby(target);
        KeAcquireSpinLock(&ctx->StandbyLock, &old);
        ctx->Oled.Applied = target;
        KeReleaseSpinLock(&ctx->StandbyLock, old);
    }
}

static VOID NpStandbyEvent(PNP05J_PEP_CONTEXT ctx, ULONG code)
{
    KIRQL old;
    KeAcquireSpinLock(&ctx->StandbyLock, &old);
    if (code == NpStandbyReset)
        ctx->StandbyInD0 = TRUE;
    if (!ctx->StandbyStopping) {
        NP05J_OLED_STATS_V1 *st = &ctx->Oled;
        st->LastEvent = code;
        switch (code) {
        case NpAllDisplaysOff: ++st->OffCount; break;
        case NpDisplayOn: ++st->OnCount; break;
        case NpSleepEntry: ++st->SleepCount; break;
        case NpSleepExit: ++st->ExitCount; break;
        case NpWakeIntent: ++st->IntentCount; break;
        }
        st->Target = NpOledUpdate(&st->Phase, code) && st->Subscriptions == 3U;
        if (ctx->StandbyInD0 && st->Target != st->Applied && !ctx->StandbyQueued) {
            ctx->StandbyQueued = TRUE;
            WdfWorkItemEnqueue(ctx->StandbyWork);
        }
    }
    KeReleaseSpinLock(&ctx->StandbyLock, old);
}

static VOID NpStandbyNotify(PVOID Context, ULONG Code)
{
    if (Code == NpAllDisplaysOff || Code == NpDisplayOn ||
        Code == NpSleepEntry || Code == NpSleepExit || Code == NpWakeIntent)
        NpStandbyEvent((PNP05J_PEP_CONTEXT)Context, Code);
}
#endif

static
NTSTATUS
Np05jModernStandbyPowerSettingCb(
    _In_                        LPCGUID SettingGuid,
    _In_reads_bytes_(ValueLength) PVOID Value,
    _In_                        ULONG   ValueLength,
    _Inout_opt_                 PVOID   Context
    )
{
    ULONG value;
    if (SettingGuid == NULL || Value == NULL || ValueLength != sizeof(value) ||
        RtlCompareMemory(SettingGuid, &NP05J_GUID_CONSOLE_DISPLAY_STATE, sizeof(GUID)) != sizeof(GUID))
        return STATUS_SUCCESS;
    RtlCopyMemory(&value, Value, sizeof(value));
    if (value <= 2U) {
#ifdef NP05J_OLED_STANDBY
        if (Context) NpStandbyEvent((PNP05J_PEP_CONTEXT)Context, value);
#else
        UNREFERENCED_PARAMETER(Context);
        NpApplyStandby(value == 0U);
#endif
    }
    return STATUS_SUCCESS;
}

#ifdef NP05J_OLED_STANDBY
static VOID NpStandbySubscribe(WDFDEVICE Device, PNP05J_PEP_CONTEXT Ctx)
{
    KIRQL old;
    ULONG subscriptions = 0;
    /* Unavailable notifications must leave the guest on the active policy. */
    Ctx->StandbyStopping = FALSE;
    Ctx->StandbyInD0 = FALSE;
    Ctx->Oled.Version = 1;
    Ctx->Oled.Size = sizeof(Ctx->Oled);
    if (NT_SUCCESS(WdfFdoQueryForInterface(Device, &NpAcpiStandard2, (PINTERFACE)&Ctx->Acpi,
                                           sizeof(Ctx->Acpi), 1, NULL))) {
        if (Ctx->Acpi.RegisterForDeviceNotifications && Ctx->Acpi.UnregisterForDeviceNotifications &&
            NT_SUCCESS(Ctx->Acpi.RegisterForDeviceNotifications(Ctx->Acpi.Context, NpStandbyNotify, Ctx)))
            subscriptions |= 1U;
    } else {
        RtlZeroMemory(&Ctx->Acpi, sizeof(Ctx->Acpi));
    }
    /* Console display state is only one input in the native OLED profile. */
    if (NT_SUCCESS(PoRegisterPowerSettingCallback(
        NULL,
        &NP05J_GUID_CONSOLE_DISPLAY_STATE,
        Np05jModernStandbyPowerSettingCb,
        Ctx,
        &Ctx->ModernStandbyPowerReg
    )) && Ctx->ModernStandbyPowerReg) {
        subscriptions |= 2U;
    } else {
        Ctx->ModernStandbyPowerReg = NULL;
    }
    /* Registration may call a listener synchronously, before D0 entry. */
    KeAcquireSpinLock(&Ctx->StandbyLock, &old);
    Ctx->Oled.Subscriptions = subscriptions;
    KeReleaseSpinLock(&Ctx->StandbyLock, old);
}

static VOID NpStandbyQuiesce(PNP05J_PEP_CONTEXT ctx)
{
    KIRQL old;
    KeAcquireSpinLock(&ctx->StandbyLock, &old);
    ctx->StandbyInD0 = FALSE;
    KeReleaseSpinLock(&ctx->StandbyLock, old);
    WdfWorkItemFlush(ctx->StandbyWork);
}

static VOID NpStandbyUnsubscribe(PNP05J_PEP_CONTEXT ctx)
{
    KIRQL old;
    KeAcquireSpinLock(&ctx->StandbyLock, &old);
    ctx->StandbyStopping = TRUE;
    ctx->StandbyInD0 = FALSE;
    KeReleaseSpinLock(&ctx->StandbyLock, old);
    if (ctx->Oled.Subscriptions & 1U)
        ctx->Acpi.UnregisterForDeviceNotifications(ctx->Acpi.Context);
    if (ctx->Acpi.InterfaceDereference)
        ctx->Acpi.InterfaceDereference(ctx->Acpi.Context);
    RtlZeroMemory(&ctx->Acpi, sizeof(ctx->Acpi));
    if (ctx->ModernStandbyPowerReg) {
        (VOID)PoUnregisterPowerSettingCallback(ctx->ModernStandbyPowerReg);
        ctx->ModernStandbyPowerReg = NULL;
    }
    WdfWorkItemFlush(ctx->StandbyWork);
    InterlockedExchange(&gModernStandbyActive, 0);
    RtlZeroMemory(&ctx->Oled, sizeof(ctx->Oled));
}

static VOID NpStandbyReadStats(WDFQUEUE Queue, WDFREQUEST Request)
{
    PNP05J_PEP_CONTEXT ctx = GetPepContext(WdfIoQueueGetDevice(Queue));
    PVOID buffer;
    NTSTATUS status = WdfRequestRetrieveOutputBuffer(Request, sizeof(ctx->Oled), &buffer, NULL);
    if (NT_SUCCESS(status)) {
        KIRQL old;
        KeAcquireSpinLock(&ctx->StandbyLock, &old);
        RtlCopyMemory(buffer, &ctx->Oled, sizeof(ctx->Oled));
        KeReleaseSpinLock(&ctx->StandbyLock, old);
    }
    WdfRequestCompleteWithInformation(Request, status, NT_SUCCESS(status) ? sizeof(ctx->Oled) : 0);
}
#endif
