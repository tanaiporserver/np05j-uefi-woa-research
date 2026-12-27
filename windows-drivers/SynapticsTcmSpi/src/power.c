/*++
    Copyright (c) Microsoft Corporation. All Rights Reserved.
    Copyright (c) Bingxing Wang. All Rights Reserved.
    Copyright (c) LumiaWoA authors. All Rights Reserved.
    Adapted for nubia REDMAGIC Astra (NP05J) Synaptics TCM v2 + ZTE Power/Charger Tuning.

    Module Name:
        power.c

    Abstract:
        Power setting notification callbacks:
          - GUID_ACDC_POWER_SOURCE -> TCM_DC_ENABLE_CHARGER_CONNECTED (0x07)
            (Fixes upstream WOA-Project/SynapticsTouch PoAc/PoDc inversion bug!)
          - GUID_CONSOLE_DISPLAY_STATE -> Screen OFF doze/LPWG & Screen ON instant wake
--*/

#include <internal.h>

/* GUID_ACDC_POWER_SOURCE {5D3E9A59-E9D5-4B00-A6BD-FF34FF516548} (0=PoAc, 1=PoDc, 2=PoHot) */
const GUID TCM_GUID_ACDC_POWER_SOURCE =
    { 0x5d3e9a59U, 0xe9d5U, 0x4b00U, { 0xa6U, 0xbdU, 0xffU, 0x34U, 0xffU, 0x51U, 0x65U, 0x48U } };

/* GUID_CONSOLE_DISPLAY_STATE {6FE69556-704A-47A0-8F24-C28D936FDA47} (0=Off, 1=On, 2=Dimmed) */
const GUID TCM_GUID_CONSOLE_DISPLAY_STATE =
    { 0x6fe69556U, 0x704aU, 0x47a0U, { 0x8fU, 0x24U, 0xc2U, 0x8dU, 0x93U, 0x6fU, 0xdaU, 0x47U } };

NTSTATUS
TchPowerSettingCallback(
    _In_ LPCGUID SettingGuid,
    _In_reads_bytes_(ValueLength) PVOID Value,
    _In_ ULONG ValueLength,
    _Inout_opt_ PVOID Context
    )
{
    PDEVICE_EXTENSION devContext = (PDEVICE_EXTENSION)Context;

    if (devContext == NULL || SettingGuid == NULL || Value == NULL || ValueLength < sizeof(ULONG)) {
        return STATUS_SUCCESS;
    }

    if (RtlCompareMemory(SettingGuid, &TCM_GUID_ACDC_POWER_SOURCE, sizeof(GUID)) == sizeof(GUID)) {
        ULONG powerSource = *(const ULONG *)Value;
        /*
         * Windows SYSTEM_POWER_CONDITION:
         *   PoAc  (0) = External AC charger connected -> DC 0x07 = 1 (noise immunity ON)
         *   PoDc  (1) = Battery power                 -> DC 0x07 = 0
         *   PoHot (2) = Short-term battery/UPS        -> DC 0x07 = 0
         */
        BOOLEAN isAcConnected = (powerSource == 0U /* PoAc */) ? TRUE : FALSE;
        TcmControllerNotifyChargerState(&devContext->Tcm, isAcConnected);
    } else if (RtlCompareMemory(SettingGuid, &TCM_GUID_CONSOLE_DISPLAY_STATE, sizeof(GUID)) == sizeof(GUID)) {
        ULONG displayState = *(const ULONG *)Value;
        BOOLEAN isDisplayOff = (displayState == 0U) ? TRUE : FALSE;

        TcmControllerNotifyDisplayState(&devContext->Tcm, isDisplayOff);

        if (!isDisplayOff) {
            /* Ensure any parked HIDCLASS Idle IRP is completed promptly when display turns ON */
            TchCompleteIdleIrp(devContext);
        }
    }

    return STATUS_SUCCESS;
}
