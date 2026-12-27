/*
 * AcpiPowerResourceBridge.h — Bridge ACPI PowerResources / Device Tags to RailDagSequencer
 */
#ifndef NP05J_ACPI_POWER_RESOURCE_BRIDGE_H
#define NP05J_ACPI_POWER_RESOURCE_BRIDGE_H

#include "RailDagSequencer.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct _NP05J_ACPI_PR_BRIDGE {
    NP05J_RAIL_ARBITER *Arb;
    uint32_t            OnTransitions;
    uint32_t            OffTransitions;
    uint32_t            UnmappedCalls;
} NP05J_ACPI_PR_BRIDGE;

int NpAcpiPrInit(NP05J_ACPI_PR_BRIDGE *Bridge, NP05J_RAIL_ARBITER *Arb);

int NpAcpiPrSetResourceState(
    NP05J_ACPI_PR_BRIDGE *Bridge,
    const char           *ResourceName,
    uint32_t              ClientTag,
    bool                  PowerOn);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_ACPI_POWER_RESOURCE_BRIDGE_H */
