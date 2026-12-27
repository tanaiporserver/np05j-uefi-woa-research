/*++
    Copyright (c) Microsoft Corporation. All Rights Reserved.
    Copyright (c) Bingxing Wang. All Rights Reserved.
    Copyright (c) LumiaWoA authors. All Rights Reserved.

    Module Name:
        device.h
--*/

#pragma once

EVT_WDF_DEVICE_PREPARE_HARDWARE                 OnPrepareHardware;
EVT_WDF_DEVICE_RELEASE_HARDWARE                 OnReleaseHardware;
EVT_WDF_DEVICE_D0_ENTRY                         OnD0Entry;
EVT_WDF_DEVICE_D0_ENTRY_POST_INTERRUPTS_ENABLED OnD0EntryPostInterruptsEnabled;
EVT_WDF_DEVICE_D0_EXIT_PRE_INTERRUPTS_DISABLED  OnD0ExitPreInterruptsDisabled;
EVT_WDF_DEVICE_D0_EXIT                          OnD0Exit;
EVT_WDF_INTERRUPT_ISR                           OnInterruptIsr;
EVT_WDF_OBJECT_CONTEXT_CLEANUP                  OnDeviceContextCleanup;

POWER_SETTING_CALLBACK          TchPowerSettingCallback;
