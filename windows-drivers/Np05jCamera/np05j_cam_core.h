/*
 * np05j_cam_core.h — Shared Configuration & Entry Interface for Np05jCamRear / Np05jCamFront
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#pragma once

#include <ntddk.h>

typedef struct _NP05J_CAM_RAIL_SPEC {
    const char *CmdDbName; /* e.g. "ldom5" */
    UINT32      Mv;        /* voltage in mV */
    UINT32      Mode;      /* PMIC5 LDO mode (7 = NPM) */
    UINT32      DelayUs;   /* settle delay after enable */
} NP05J_CAM_RAIL_SPEC;

typedef struct _NP05J_CAM_CONFIG {
    PCWSTR                    ServiceName;     /* e.g. L"Np05jCamRear" */
    PCWSTR                    BlobPath;        /* e.g. L"\\SystemRoot\\System32\\drivers\\np05j_cam_rear.bin" */
    UINT32                    Role;            /* 0 = Rear, 1 = Front */
    UINT32                    DefaultRotDeg;   /* 0, 90, 180, 270 */

    /* TLMM GPIOs (verified from dtbo_35_id0x0.dts) */
    UINT32                    SdaGpio;
    UINT32                    SclGpio;
    UINT32                    MclkGpio;
    UINT32                    ResetGpio;
    UINT32                    AuxEnGpio;       /* 0xFFFFFFFF if unused */

    /* CAMSS MMIO & Clock offsets */
    UINT64                    CsiphyBase;
    UINT32                    CsiphySize;
    UINT32                    CsidPhySel;
    UINT32                    BistRcgCmd;
    UINT32                    BistBranch;
    UINT32                    TimerRcgCmd;
    UINT32                    TimerBranch;
    UINT32                    CsiphyBranch;

    /* RPMh rails (max 4, enabled in exact order) */
    UINT32                    RailCount;
    NP05J_CAM_RAIL_SPEC       Rails[4];
} NP05J_CAM_CONFIG;

NTSTATUS
Np05jCamInitializeDriver(
    _In_ PDRIVER_OBJECT          DriverObject,
    _In_ PUNICODE_STRING         RegistryPath,
    _In_ const NP05J_CAM_CONFIG *Config
    );
