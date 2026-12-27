#pragma once
#include "Np05jOledStandby.h"
/* GUID_ACPI_INTERFACE_STANDARD2 from WDK wdmguid.h. */
static const GUID NpAcpiStandard2 =
    { 0xe8695f63, 0x1831, 0x4870, { 0xa8, 0xcf, 0x9c, 0x2f, 0x03, 0xf9, 0xdc, 0xb5 } };
#define NP05J_OLED_STATS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x875, METHOD_BUFFERED, FILE_READ_ACCESS)
typedef struct {
    ULONG Version, Size, Subscriptions, LastEvent;
    NP05J_OLED_PHASE Phase;
    ULONG OffCount, OnCount, SleepCount, ExitCount, IntentCount;
    ULONG Target, Applied;
} NP05J_OLED_STATS_V1;
C_ASSERT(sizeof(NP05J_OLED_STATS_V1) == 60);
C_ASSERT(NP05J_OLED_STATS == 0x002261D4U);
