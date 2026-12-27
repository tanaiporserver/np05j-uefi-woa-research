/*++
    Module Name:
        registry.h

    Abstract:
        Service Parameters registry hot-reload and off-thread WDFWORKITEM
        telemetry publisher (HKLM\SYSTEM\CurrentControlSet\Services\SynapticsTcmSpi\Parameters).
--*/

#pragma once

#include "tcm/tcm_v2.h"

VOID
TchRegistryInitPath(
    _In_opt_ PUNICODE_STRING RegistryPath
    );

BOOLEAN
TchRegistryLoadZteTuning(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN ForceLoad
    );

VOID
TchRegistryPublishDiagSync(
    _In_ PTCM_CONTROLLER_CONTEXT Tcm
    );

VOID
TchRegistryPublishDiagAsync(
    _In_ PTCM_CONTROLLER_CONTEXT Tcm
    );

EVT_WDF_WORKITEM TchDiagTelemetryWorkItemFunc;
