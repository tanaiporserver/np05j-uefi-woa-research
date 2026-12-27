/*
 * Np05jRpmhArbIoctl.h — Arbitrated Kernel Callback Contract for apps_rsc DRV2 (0x16520000)
 *
 * Owned by qcpep8750.sys (\Callback\Np05jRpmhSubmit) to serialize AMC TCS submissions
 * under gRpmhCoreLock at <= DISPATCH_LEVEL, eliminating cross-driver TCS2 collisions
 * with Np05jUnifiedThermalGov.sys (ldom7 fan rail power-cycle & runtime 0-RPM cutoff).
 */
#pragma once

#ifdef _NTDDK_
#include <ntddk.h>
#else
#include <windows.h>
#endif

#define NP05J_RPMH_SUBMIT_CALLBACK_NAME L"\\Callback\\Np05jRpmhSubmit"
#define NP05J_RPMH_SUBMIT_VERSION       1U

#define NP05J_RPMH_OP_VRM_ENABLE        1U /* Sets VRM ENABLE (+0x04) to Enable (0/1) */
#define NP05J_RPMH_OP_VRM_APPLY         2U /* Sets VOLTAGE/MODE/HEADROOM (+0x00/+0x08/+0x0C) + ENABLE */

typedef struct _NP05J_RPMH_SUBMIT_REQ {
    ULONG         Version;     /* NP05J_RPMH_SUBMIT_VERSION */
    ULONG         Op;          /* NP05J_RPMH_OP_VRM_* */
    ULONG         CmdDbAddr;   /* Base VRM cmd-db address (e.g. FanLdom7Addr) */
    UCHAR         Enable;      /* 0 or 1 */
    UCHAR         Mode;        /* VRM mode (e.g. 7 = NPM) */
    USHORT        VoltageMv;   /* e.g. 3008 */
    USHORT        HeadroomMv;  /* e.g. 150 */
    USHORT        Reserved;
    volatile LONG Handled;     /* Set to 1 by qcpep8750 handler when executed */
    LONG          Status;      /* NTSTATUS result from qcpep8750 RPMh batch submit */
} NP05J_RPMH_SUBMIT_REQ;
