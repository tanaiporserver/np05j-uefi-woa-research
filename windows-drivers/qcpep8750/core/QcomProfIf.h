/*++
    Module Name:
        core/QcomProfIf.h

    Abstract:
        Qualcomm Profiler 3.0 Glymur DeviceInterface ({500F6F98-A276-45E5-9873-EF4480B0F696})
        packed binary IOCTL ABI for qcpep8750.sys (SM8750P NP05J).

        Strictly read-only telemetry bridge derived from Ghidra 12.2 C-decompilation of
        QualcommProfilerWosCpuss.dll (Group 1) and QualcommProfilerWosBwProfHandler.dll (Group 2).
--*/

#pragma once

#include <stdint.h>
#include <stddef.h>

#ifdef NP05J_HOST_TEST
#include <stdbool.h>
#define QCOM_PROF_STATIC_ASSERT(expr) _Static_assert((expr), #expr)
#else
#include <ntddk.h>
#include <wdf.h>
#define QCOM_PROF_STATIC_ASSERT(expr) C_ASSERT(expr)
#endif

/* Glymur / New PEP Device Interface GUID: {500F6F98-A276-45E5-9873-EF4480B0F696} */
#ifndef NP05J_HOST_TEST
extern const GUID GUID_QCPEP_PROFILER_GLYMUR;
#endif

/* IOCTL Codes (METHOD_BUFFERED, FILE_DEVICE=0x8888) */
#define IOCTL_QCPEP_GET_SET_DEVINTERFACE_QUERY_VERSION            0x88886404UL
#define IOCTL_QCPEP_GET_SET_DEVINTERFACE_QUERY_CAPABILITIES       0x88886408UL
#define IOCTL_QCPEP_GET_SET_DEVINTERFACE_QUERY_GROUP_CAPABILITIES 0x8888E40CUL
#define IOCTL_QCPEP_GET_SET_DEVINTERFACE_SEND_COMMAND             0x8888E410UL

/* Profiler Groups */
#define QCPEP_PROF_GROUP_CPUSS          1U
#define QCPEP_PROF_GROUP_MEMORY         2U

/* Bit 0 MUST ALWAYS BE SET (Qualcomm Profiler client tests bit 0 via tbnz w8, #0) */
#define QCPEP_PROF_GROUP_BITMAP         0x0000000000000007ULL /* Bits 0 | 1 (CPUSS) | 2 (Memory) */
#define QCPEP_PROF_G1_CMDS_BITMAP       0x00000000000003B1ULL /* Bits 0, 4, 5, 7, 8, 9 */
#define QCPEP_PROF_G2_CMDS_BITMAP       0x0000000000000623ULL /* Bits 0, 1, 5, 9, 10 */

/* SM8750P (NP05J) Topology Constants */
#define QCPEP_PROF_CLUSTER_COUNT        2U  /* Dom0 Gold (CPU0..5), Dom1 Prime (CPU6..7) */
#define QCPEP_PROF_CORE_COUNT           8U  /* 6 Gold + 2 Prime */
#define QCPEP_PROF_LIMITER_COUNT        1U  /* MUST be 1 (client cluster stride = 0x17 = 5 + 1*0x12) */
#define QCPEP_PROF_RES_MAX_NAME_LEN     16U /* MUST be 16 (client hardcoded 0x10 stride) */

#define QCPEP_PROF_RES_PSTATE_CNT       2U  /* pst0 for cluster 0, cluster 1 */
#define QCPEP_PROF_RES_SSLPM_CNT        1U  /* ss0 */
#define QCPEP_PROF_RES_CLSTATE_CNT      2U  /* cl0 for cluster 0, cluster 1 */
#define QCPEP_PROF_RES_CSTATE_CNT       8U  /* c0 for core 0..7 */
#define QCPEP_PROF_RES_TOTAL_ENTRIES    ((QCPEP_PROF_RES_PSTATE_CNT + QCPEP_PROF_RES_SSLPM_CNT + \
                                          QCPEP_PROF_RES_CLSTATE_CNT + QCPEP_PROF_RES_CSTATE_CNT) * 2U) /* 26 */

#pragma pack(push, 1)

/* 0x88886404: In=0B, Out=8B */
typedef struct _QCPEP_QUERY_VERSION_OUT {
    uint32_t Status;   /* +0x00: 0 = success */
    uint32_t Version;  /* +0x04: 0x00010000 */
} QCPEP_QUERY_VERSION_OUT;

/* 0x88886408: In=0B, Out=12B (0x0C) */
typedef struct _QCPEP_QUERY_CAPABILITIES_OUT {
    uint32_t Status;       /* +0x00: 0 = success */
    uint64_t GroupBitmap;  /* +0x04: MUST include bit 0 (0x7) */
} QCPEP_QUERY_CAPABILITIES_OUT;

/* 0x8888E40C: In=1B */
typedef struct _QCPEP_QUERY_GROUP_CAP_IN {
    uint8_t GroupId;       /* 1 = CPUSS, 2 = Memory */
} QCPEP_QUERY_GROUP_CAP_IN;

/* 0x8888E40C Out for GroupId=1: 113B (0x71) */
typedef struct _QCPEP_GROUP1_CAPABILITIES_OUT {
    uint32_t Status;                  /* +0x00 */
    uint8_t  Reserved0[0x46];         /* +0x04..+0x49 */
    uint64_t SupportedCommandsBitmap; /* +0x4A (unaligned) */
    uint8_t  Reserved1[0x0A];         /* +0x52..+0x5B */
    uint32_t ClusterCount;            /* +0x5C */
    uint32_t CoreCount;               /* +0x60 */
    uint32_t ClusterLimiterCount;     /* +0x64 (MUST be 1) */
    uint32_t Reserved2;               /* +0x68 */
    uint32_t PStateCount;             /* +0x6C */
    uint8_t  TailPad;                 /* +0x70 */
} QCPEP_GROUP1_CAPABILITIES_OUT;

/* 0x8888E40C Out for GroupId=2: 93B (0x5D) */
typedef struct _QCPEP_GROUP2_CAPABILITIES_OUT {
    uint32_t Status;                  /* +0x00 */
    uint8_t  Reserved0[0x46];         /* +0x04..+0x49 */
    uint64_t SupportedCommandsBitmap; /* +0x4A (unaligned) */
    uint8_t  Reserved1[0x0B];         /* +0x52..+0x5C */
} QCPEP_GROUP2_CAPABILITIES_OUT;

/* 0x8888E410 Common Request (In=5B) & Response Header (6B) */
typedef struct _QCPEP_SEND_COMMAND_IN {
    uint8_t  GroupId;     /* +0x00 */
    uint8_t  CommandId;   /* +0x01 */
    uint16_t ParamOrLen;  /* +0x02 */
    uint8_t  Data[1];     /* +0x04 */
} QCPEP_SEND_COMMAND_IN;

typedef struct _QCPEP_SEND_COMMAND_OUT_HDR {
    uint32_t Status;      /* +0x00: 0 = success */
    uint8_t  GroupId;     /* +0x04 */
    uint8_t  CommandId;   /* +0x05 */
} QCPEP_SEND_COMMAND_OUT_HDR;

typedef struct _QCPEP_SEND_COMMAND_EMPTY_OUT {
    QCPEP_SEND_COMMAND_OUT_HDR Hdr; /* +0x00..+0x05 */
    uint8_t TailPad;                /* +0x06 */
} QCPEP_SEND_COMMAND_EMPTY_OUT;

/* Group 1, Cmd 4: PerfState entry (5B each, total = 6 + 2*5 + 1 = 17B) */
typedef struct _QCPEP_CPUSS_PERF_STATE_ENTRY {
    uint8_t  CurrentPState;   /* +0x00 */
    uint32_t CurrentFreqKHz;  /* +0x01 */
} QCPEP_CPUSS_PERF_STATE_ENTRY;

/* Group 1, Cmd 5: LimiterState (23B per cluster, total = 6 + 2*23 + 1 = 53B) */
typedef struct _QCPEP_CPUSS_LIMITER_ENTRY {
    uint8_t  LimiterType;      /* +0x00: 1 = Thermal/BCL */
    uint8_t  Active;           /* +0x01: 0 or 1 */
    uint64_t EnforcedDuration; /* +0x02 */
    uint64_t TotalDuration;    /* +0x0A */
} QCPEP_CPUSS_LIMITER_ENTRY;

typedef struct _QCPEP_CPUSS_CLUSTER_LIMITER {
    uint8_t  LimitingReason;               /* +0x00 */
    uint32_t GuaranteedPerformance;        /* +0x01 (KHz) */
    QCPEP_CPUSS_LIMITER_ENTRY Limiters[1]; /* +0x05 */
} QCPEP_CPUSS_CLUSTER_LIMITER;

/* Group 1, Cmd 7: ResidencyArrayLengths (27B = 0x1B) */
typedef struct _QCPEP_CPUSS_RESIDENCY_LENGTHS_OUT {
    QCPEP_SEND_COMMAND_OUT_HDR Hdr;   /* +0x00..+0x05 */
    uint32_t PStatesArrayLen;         /* +0x06 */
    uint32_t SsLpmStatesArrayLen;     /* +0x0A */
    uint32_t ClStatesArrayLen;        /* +0x0E */
    uint32_t CStatesArrayLen;         /* +0x12 */
    uint32_t MaxNameLength;           /* +0x16 (16) */
    uint8_t  TailPad;                 /* +0x1A */
} QCPEP_CPUSS_RESIDENCY_LENGTHS_OUT;

/* Group 2, Cmd 5: DDR Current Freq (15B = 0x0F) */
typedef struct _QCPEP_MEM_DDR_FREQ_OUT {
    QCPEP_SEND_COMMAND_OUT_HDR Hdr;   /* +0x00..+0x05 */
    uint64_t CurrentDdrFreqMHz;       /* +0x06 */
    uint8_t  TailPad;                 /* +0x0E */
} QCPEP_MEM_DDR_FREQ_OUT;

/* Group 2, Cmd 9: DDR Total Bandwidth (23B = 0x17) */
typedef struct _QCPEP_MEM_DDR_TOTAL_BW_OUT {
    QCPEP_SEND_COMMAND_OUT_HDR Hdr;   /* +0x00..+0x05 */
    uint64_t Timestamp;               /* +0x06 */
    uint64_t TotalDdrBwBytesPerSec;   /* +0x0E */
    uint8_t  TailPad;                 /* +0x16 */
} QCPEP_MEM_DDR_TOTAL_BW_OUT;

/* Group 2, Cmd 10 (0x0A): All DDR Stats (55B = 0x37) */
typedef struct _QCPEP_MEM_DDR_ALL_STATS_OUT {
    QCPEP_SEND_COMMAND_OUT_HDR Hdr;   /* +0x00..+0x05 */
    uint64_t Timestamp;               /* +0x06 */
    uint64_t CurrentDdrFreqMHz;       /* +0x0E */
    uint64_t Subsys0BwBytesPerSec;    /* +0x16 (metric 0x1601) */
    uint64_t Subsys1BwBytesPerSec;    /* +0x1E (metric 0x1600) */
    uint64_t Subsys2BwBytesPerSec;    /* +0x26 (metric 0x1606) */
    uint64_t ActiveOrTotalIndicator;  /* +0x2E (MUST be non-zero!) */
    uint8_t  TailPad;                 /* +0x36 */
} QCPEP_MEM_DDR_ALL_STATS_OUT;

#pragma pack(pop)

/* Exact byte-size and offset assertions matching Ghidra 12.2 RE of Qualcomm Profiler 3.0 */
QCOM_PROF_STATIC_ASSERT(sizeof(QCPEP_QUERY_VERSION_OUT) == 8);
QCOM_PROF_STATIC_ASSERT(sizeof(QCPEP_QUERY_CAPABILITIES_OUT) == 12);
QCOM_PROF_STATIC_ASSERT(offsetof(QCPEP_QUERY_CAPABILITIES_OUT, GroupBitmap) == 0x04);
QCOM_PROF_STATIC_ASSERT(sizeof(QCPEP_QUERY_GROUP_CAP_IN) == 1);
QCOM_PROF_STATIC_ASSERT(sizeof(QCPEP_GROUP1_CAPABILITIES_OUT) == 113);
QCOM_PROF_STATIC_ASSERT(offsetof(QCPEP_GROUP1_CAPABILITIES_OUT, SupportedCommandsBitmap) == 0x4A);
QCOM_PROF_STATIC_ASSERT(offsetof(QCPEP_GROUP1_CAPABILITIES_OUT, ClusterCount) == 0x5C);
QCOM_PROF_STATIC_ASSERT(offsetof(QCPEP_GROUP1_CAPABILITIES_OUT, CoreCount) == 0x60);
QCOM_PROF_STATIC_ASSERT(offsetof(QCPEP_GROUP1_CAPABILITIES_OUT, ClusterLimiterCount) == 0x64);
QCOM_PROF_STATIC_ASSERT(offsetof(QCPEP_GROUP1_CAPABILITIES_OUT, PStateCount) == 0x6C);
QCOM_PROF_STATIC_ASSERT(sizeof(QCPEP_GROUP2_CAPABILITIES_OUT) == 93);
QCOM_PROF_STATIC_ASSERT(offsetof(QCPEP_GROUP2_CAPABILITIES_OUT, SupportedCommandsBitmap) == 0x4A);
QCOM_PROF_STATIC_ASSERT(sizeof(QCPEP_SEND_COMMAND_IN) == 5);
QCOM_PROF_STATIC_ASSERT(sizeof(QCPEP_SEND_COMMAND_OUT_HDR) == 6);
QCOM_PROF_STATIC_ASSERT(sizeof(QCPEP_SEND_COMMAND_EMPTY_OUT) == 7);
QCOM_PROF_STATIC_ASSERT(sizeof(QCPEP_CPUSS_PERF_STATE_ENTRY) == 5);
QCOM_PROF_STATIC_ASSERT(sizeof(QCPEP_CPUSS_LIMITER_ENTRY) == 18);
QCOM_PROF_STATIC_ASSERT(sizeof(QCPEP_CPUSS_CLUSTER_LIMITER) == 23);
QCOM_PROF_STATIC_ASSERT(sizeof(QCPEP_CPUSS_RESIDENCY_LENGTHS_OUT) == 27);
QCOM_PROF_STATIC_ASSERT(sizeof(QCPEP_MEM_DDR_FREQ_OUT) == 15);
QCOM_PROF_STATIC_ASSERT(sizeof(QCPEP_MEM_DDR_TOTAL_BW_OUT) == 23);
QCOM_PROF_STATIC_ASSERT(sizeof(QCPEP_MEM_DDR_ALL_STATS_OUT) == 55);
QCOM_PROF_STATIC_ASSERT(offsetof(QCPEP_MEM_DDR_ALL_STATS_OUT, ActiveOrTotalIndicator) == 0x2E);

/* Read-only live snapshot supplied by qcpep8750.c (ZERO MMIO writes!) */
typedef struct _QCOM_PROF_SNAPSHOT {
    uint64_t Timestamp100ns;
    uint32_t PStateCount;
    uint32_t DomCurMhz[QCPEP_PROF_CLUSTER_COUNT];
    uint8_t  DomCurPState[QCPEP_PROF_CLUSTER_COUNT];
    uint32_t DomCapMhz[QCPEP_PROF_CLUSTER_COUNT];
    uint32_t DomMaxMhz[QCPEP_PROF_CLUSTER_COUNT];
    uint8_t  DomThermalActive[QCPEP_PROF_CLUSTER_COUNT];
    uint8_t  BclActive;
    uint64_t CoreIdleCount[QCPEP_PROF_CORE_COUNT];
    uint64_t PsciC4Count;
    uint64_t SocSleepCount;
    uint64_t PerfSetCount;
    uint32_t ActiveDdrMhz;
    uint32_t ActiveShubMhz;
    uint32_t GpuActive;
    uint32_t VideoActive;
} QCOM_PROF_SNAPSHOT;

typedef void (*PFN_QCOM_PROF_GET_SNAPSHOT)(QCOM_PROF_SNAPSHOT *OutSnap);

/* Pure buffer-level handler (host-testable + called from WDF dispatch) */
int
QcomProfIfHandleIoctlBuffers(
    uint32_t IoControlCode,
    const void *InBuf,
    size_t InLen,
    void *OutBuf,
    size_t OutLen,
    size_t *OutBytesWritten,
    const QCOM_PROF_SNAPSHOT *Snap
    );

#ifndef NP05J_HOST_TEST
BOOLEAN
QcomProfIfIsKnownIoctl(
    _In_ ULONG IoControlCode
    );

VOID
QcomProfIfRegisterSnapshotProvider(
    _In_ PFN_QCOM_PROF_GET_SNAPSHOT Provider
    );

BOOLEAN
QcomProfIfDispatch(
    _In_ WDFREQUEST Request,
    _In_ ULONG IoControlCode,
    _In_ size_t InputBufferLength,
    _In_ size_t OutputBufferLength
    );
#endif
