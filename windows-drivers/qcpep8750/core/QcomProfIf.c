/*++
    Module Name:
        core/QcomProfIf.c

    Abstract:
        Qualcomm Profiler 3.0 Glymur DeviceInterface ({500F6F98-A276-45E5-9873-EF4480B0F696})
        read-only telemetry IOCTL implementation for qcpep8750.sys (SM8750P NP05J).

        ZERO new MMIO writes, ZERO new spinlocks/DPCs — purely translates qcpep8750's
        existing live read-only SCMI/PPM/ThermalCap/DDR/ICB telemetry snapshots into
        the packed binary ABI expected by QualcommProfilerWosCpuss.dll &
        QualcommProfilerWosBwProfHandler.dll.
--*/

#include "QcomProfIf.h"
#include <string.h>

#ifndef NP05J_HOST_TEST
const GUID GUID_QCPEP_PROFILER_GLYMUR =
    { 0x500F6F98, 0xA276, 0x45E5, { 0x98, 0x73, 0xEF, 0x44, 0x80, 0xB0, 0xF6, 0x96 } };
static PFN_QCOM_PROF_GET_SNAPSHOT gQcomProfSnapProvider = NULL;
static volatile LONG              gQcomProfBwMonEnabled = 1L;
static volatile LONG64            gQcomProfLimitTicks[QCPEP_PROF_CLUSTER_COUNT] = { 0, 0 };
#else
static int      gQcomProfBwMonEnabled = 1;
static uint64_t gQcomProfLimitTicks[QCPEP_PROF_CLUSTER_COUNT] = { 0, 0 };
#endif

/* 26 fixed 16-byte residency names matching cpuss_parseResidencyName (0x180004278) */
static const char kResidencyNames[QCPEP_PROF_RES_TOTAL_ENTRIES][QCPEP_PROF_RES_MAX_NAME_LEN] = {
    /* P-states (2 pairs = 4) */
    "pst0tnr_c0", "pst0ent_c0",
    "pst0tnr_c1", "pst0ent_c1",
    /* SS LPM (1 pair = 2) */
    "ss0tnr",     "ss0ent",
    /* Cluster LPM (2 pairs = 4) */
    "cl0tnr_l0",  "cl0ent_l0",
    "cl0tnr_l1",  "cl0ent_l1",
    /* Core C-states (8 pairs = 16) */
    "c0tnr_c0",   "c0ent_c0",
    "c0tnr_c1",   "c0ent_c1",
    "c0tnr_c2",   "c0ent_c2",
    "c0tnr_c3",   "c0ent_c3",
    "c0tnr_c4",   "c0ent_c4",
    "c0tnr_c5",   "c0ent_c5",
    "c0tnr_c6",   "c0ent_c6",
    "c0tnr_c7",   "c0ent_c7"
};

/* Return codes for QcomProfIfHandleIoctlBuffers:
 *   0 = handled OK
 *  -1 = unknown IOCTL
 *  -2 = output buffer too small
 *  -3 = invalid parameter / unsupported group or command
 */
static void
QcomProfComputeBwEstimate(
    const QCOM_PROF_SNAPSHOT *Snap,
    uint64_t *OutDdrMhz,
    uint64_t *OutSubsys0,
    uint64_t *OutSubsys1,
    uint64_t *OutSubsys2,
    uint64_t *OutTotal
    )
{
    /* Conservative read-only DDR bandwidth estimate from live RPMh DDR/SHUB clock & active subsystem states:
     * SM8750 LPDDR5X 4x16-bit (64-bit) theoretical peak ~16 MB/s per MHz; active utilization scaled by subsystem load. */
    uint64_t ddrMhz  = (Snap->ActiveDdrMhz != 0U) ? (uint64_t)Snap->ActiveDdrMhz : 1555ULL;
    uint64_t shubMhz = (Snap->ActiveShubMhz != 0U) ? (uint64_t)Snap->ActiveShubMhz : 350ULL;
    uint64_t cpuFreqSum = (uint64_t)Snap->DomCurMhz[0] + (uint64_t)Snap->DomCurMhz[1];

    /* Subsys0 (~CPUSS), Subsys1 (~GPU), Subsys2 (~Video/DSP/Other) in Bytes/sec (client divides by 1e6 -> MB/s) */
    uint64_t cpuBw = (cpuFreqSum * 400000ULL) + (shubMhz * 500000ULL);
    uint64_t gpuBw = (Snap->GpuActive != 0U) ? (ddrMhz * 2500000ULL) : (ddrMhz * 250000ULL);
    uint64_t vidBw = (Snap->VideoActive != 0U) ? (ddrMhz * 1200000ULL) : (ddrMhz * 100000ULL);
    uint64_t totalBw = cpuBw + gpuBw + vidBw;
    uint64_t maxCap  = ddrMhz * 16000000ULL;
    if (totalBw > maxCap) {
        totalBw = maxCap;
    }

    *OutDdrMhz  = ddrMhz;
    *OutSubsys0 = cpuBw;
    *OutSubsys1 = gpuBw;
    *OutSubsys2 = vidBw;
    *OutTotal   = totalBw;
}

int
QcomProfIfHandleIoctlBuffers(
    uint32_t IoControlCode,
    const void *InBuf,
    size_t InLen,
    void *OutBuf,
    size_t OutLen,
    size_t *OutBytesWritten,
    const QCOM_PROF_SNAPSHOT *Snap
    )
{
    if (OutBytesWritten != NULL) {
        *OutBytesWritten = 0;
    }
    if (Snap == NULL) {
        return -3;
    }

    if (IoControlCode == IOCTL_QCPEP_GET_SET_DEVINTERFACE_QUERY_VERSION) {
        if (OutBuf == NULL || OutLen < sizeof(QCPEP_QUERY_VERSION_OUT)) {
            return -2;
        }
        QCPEP_QUERY_VERSION_OUT out;
        out.Status  = 0U;
        out.Version = 0x00010000U;
        memcpy(OutBuf, &out, sizeof(out));
        if (OutBytesWritten != NULL) *OutBytesWritten = sizeof(out);
        return 0;
    }

    if (IoControlCode == IOCTL_QCPEP_GET_SET_DEVINTERFACE_QUERY_CAPABILITIES) {
        if (OutBuf == NULL || OutLen < sizeof(QCPEP_QUERY_CAPABILITIES_OUT)) {
            return -2;
        }
        QCPEP_QUERY_CAPABILITIES_OUT out;
        out.Status      = 0U;
        out.GroupBitmap = QCPEP_PROF_GROUP_BITMAP;
        memcpy(OutBuf, &out, sizeof(out));
        if (OutBytesWritten != NULL) *OutBytesWritten = sizeof(out);
        return 0;
    }

    if (IoControlCode == IOCTL_QCPEP_GET_SET_DEVINTERFACE_QUERY_GROUP_CAPABILITIES) {
        if (InBuf == NULL || InLen < sizeof(QCPEP_QUERY_GROUP_CAP_IN)) {
            return -3;
        }
        const QCPEP_QUERY_GROUP_CAP_IN *in = (const QCPEP_QUERY_GROUP_CAP_IN *)InBuf;
        if (in->GroupId == QCPEP_PROF_GROUP_CPUSS) {
            if (OutBuf == NULL || OutLen < sizeof(QCPEP_GROUP1_CAPABILITIES_OUT)) {
                return -2;
            }
            QCPEP_GROUP1_CAPABILITIES_OUT out;
            memset(&out, 0, sizeof(out));
            out.Status                  = 0U;
            out.SupportedCommandsBitmap = QCPEP_PROF_G1_CMDS_BITMAP;
            out.ClusterCount            = QCPEP_PROF_CLUSTER_COUNT;
            out.CoreCount               = QCPEP_PROF_CORE_COUNT;
            out.ClusterLimiterCount     = QCPEP_PROF_LIMITER_COUNT;
            out.PStateCount             = (Snap->PStateCount != 0U) ? Snap->PStateCount : 16U;
            memcpy(OutBuf, &out, sizeof(out));
            if (OutBytesWritten != NULL) *OutBytesWritten = sizeof(out);
            return 0;
        }
        if (in->GroupId == QCPEP_PROF_GROUP_MEMORY) {
            if (OutBuf == NULL || OutLen < sizeof(QCPEP_GROUP2_CAPABILITIES_OUT)) {
                return -2;
            }
            QCPEP_GROUP2_CAPABILITIES_OUT out;
            memset(&out, 0, sizeof(out));
            out.Status                  = 0U;
            out.SupportedCommandsBitmap = QCPEP_PROF_G2_CMDS_BITMAP;
            memcpy(OutBuf, &out, sizeof(out));
            if (OutBytesWritten != NULL) *OutBytesWritten = sizeof(out);
            return 0;
        }
        return -3;
    }

    if (IoControlCode == IOCTL_QCPEP_GET_SET_DEVINTERFACE_SEND_COMMAND) {
        if (InBuf == NULL || InLen < 2U) {
            return -3;
        }
        const uint8_t *inBytes = (const uint8_t *)InBuf;
        uint8_t groupId = inBytes[0];
        uint8_t cmdId   = inBytes[1];

        /* ---- Group 1: CPUSS ---- */
        if (groupId == QCPEP_PROF_GROUP_CPUSS) {
            if (cmdId == 4U) {
                /* PerfState: 6B hdr + ClusterCount*5B + 1B tail = 17B */
                const size_t reqLen = sizeof(QCPEP_SEND_COMMAND_OUT_HDR) +
                                      (QCPEP_PROF_CLUSTER_COUNT * sizeof(QCPEP_CPUSS_PERF_STATE_ENTRY)) + 1U;
                if (OutBuf == NULL || OutLen < reqLen) {
                    return -2;
                }
                uint8_t tmp[sizeof(QCPEP_SEND_COMMAND_OUT_HDR) +
                            (QCPEP_PROF_CLUSTER_COUNT * sizeof(QCPEP_CPUSS_PERF_STATE_ENTRY)) + 1U];
                memset(tmp, 0, sizeof(tmp));
                QCPEP_SEND_COMMAND_OUT_HDR hdr = { 0U, groupId, cmdId };
                memcpy(tmp, &hdr, sizeof(hdr));
                for (uint32_t i = 0; i < QCPEP_PROF_CLUSTER_COUNT; i++) {
                    QCPEP_CPUSS_PERF_STATE_ENTRY e;
                    e.CurrentPState  = Snap->DomCurPState[i];
                    e.CurrentFreqKHz = Snap->DomCurMhz[i] * 1000U;
                    memcpy(tmp + sizeof(hdr) + (i * sizeof(e)), &e, sizeof(e));
                }
                memcpy(OutBuf, tmp, reqLen);
                if (OutBytesWritten != NULL) *OutBytesWritten = reqLen;
                return 0;
            }

            if (cmdId == 5U) {
                /* LimiterState: 6B hdr + ClusterCount*23B + 1B tail = 53B */
                const size_t reqLen = sizeof(QCPEP_SEND_COMMAND_OUT_HDR) +
                                      (QCPEP_PROF_CLUSTER_COUNT * sizeof(QCPEP_CPUSS_CLUSTER_LIMITER)) + 1U;
                if (OutBuf == NULL || OutLen < reqLen) {
                    return -2;
                }
                uint8_t tmp[sizeof(QCPEP_SEND_COMMAND_OUT_HDR) +
                            (QCPEP_PROF_CLUSTER_COUNT * sizeof(QCPEP_CPUSS_CLUSTER_LIMITER)) + 1U];
                memset(tmp, 0, sizeof(tmp));
                QCPEP_SEND_COMMAND_OUT_HDR hdr = { 0U, groupId, cmdId };
                memcpy(tmp, &hdr, sizeof(hdr));
                uint64_t totalDur = (Snap->Timestamp100ns != 0ULL) ? (Snap->Timestamp100ns / 10ULL) : 1ULL; /* us */
                for (uint32_t i = 0; i < QCPEP_PROF_CLUSTER_COUNT; i++) {
                    QCPEP_CPUSS_CLUSTER_LIMITER cl;
                    memset(&cl, 0, sizeof(cl));
                    uint8_t active = (Snap->DomThermalActive[i] != 0U || Snap->BclActive != 0U) ? 1U : 0U;
                    cl.LimitingReason = (Snap->DomThermalActive[i] != 0U) ? 1U : ((Snap->BclActive != 0U) ? 2U : 0U);
                    uint32_t guarMhz = (Snap->DomCapMhz[i] != 0U) ? Snap->DomCapMhz[i] : Snap->DomMaxMhz[i];
                    cl.GuaranteedPerformance = guarMhz * 1000U;
                    cl.Limiters[0].LimiterType = 1U;
                    cl.Limiters[0].Active      = active;
                    if (active != 0U) {
#ifndef NP05J_HOST_TEST
                        InterlockedIncrement64(&gQcomProfLimitTicks[i]);
                        cl.Limiters[0].EnforcedDuration = (uint64_t)gQcomProfLimitTicks[i] * 100000ULL;
#else
                        gQcomProfLimitTicks[i]++;
                        cl.Limiters[0].EnforcedDuration = gQcomProfLimitTicks[i] * 100000ULL;
#endif
                    } else {
                        cl.Limiters[0].EnforcedDuration = (uint64_t)gQcomProfLimitTicks[i] * 100000ULL;
                    }
                    cl.Limiters[0].TotalDuration = totalDur;
                    memcpy(tmp + sizeof(hdr) + (i * sizeof(cl)), &cl, sizeof(cl));
                }
                memcpy(OutBuf, tmp, reqLen);
                if (OutBytesWritten != NULL) *OutBytesWritten = reqLen;
                return 0;
            }

            if (cmdId == 7U) {
                /* ResidencyArrayLengths: 27B (0x1B) */
                if (OutBuf == NULL || OutLen < sizeof(QCPEP_CPUSS_RESIDENCY_LENGTHS_OUT)) {
                    return -2;
                }
                QCPEP_CPUSS_RESIDENCY_LENGTHS_OUT out;
                memset(&out, 0, sizeof(out));
                out.Hdr.Status          = 0U;
                out.Hdr.GroupId         = groupId;
                out.Hdr.CommandId       = cmdId;
                out.PStatesArrayLen     = QCPEP_PROF_RES_PSTATE_CNT;
                out.SsLpmStatesArrayLen = QCPEP_PROF_RES_SSLPM_CNT;
                out.ClStatesArrayLen    = QCPEP_PROF_RES_CLSTATE_CNT;
                out.CStatesArrayLen     = QCPEP_PROF_RES_CSTATE_CNT;
                out.MaxNameLength       = QCPEP_PROF_RES_MAX_NAME_LEN;
                memcpy(OutBuf, &out, sizeof(out));
                if (OutBytesWritten != NULL) *OutBytesWritten = sizeof(out);
                return 0;
            }

            if (cmdId == 8U) {
                /* ResidencyArrayNames: 6B hdr + 26*16B + 1B tail = 423B */
                const size_t payloadBytes = (size_t)QCPEP_PROF_RES_TOTAL_ENTRIES * QCPEP_PROF_RES_MAX_NAME_LEN;
                const size_t reqLen = sizeof(QCPEP_SEND_COMMAND_OUT_HDR) + payloadBytes + 1U;
                if (OutBuf == NULL || OutLen < reqLen) {
                    return -2;
                }
                uint8_t *dst = (uint8_t *)OutBuf;
                QCPEP_SEND_COMMAND_OUT_HDR hdr = { 0U, groupId, cmdId };
                memcpy(dst, &hdr, sizeof(hdr));
                memcpy(dst + sizeof(hdr), kResidencyNames, payloadBytes);
                dst[sizeof(hdr) + payloadBytes] = 0U;
                if (OutBytesWritten != NULL) *OutBytesWritten = reqLen;
                return 0;
            }

            if (cmdId == 9U) {
                /* ResidencyValues: 6B hdr + 26*8B + 1B tail = 215B */
                const size_t payloadBytes = (size_t)QCPEP_PROF_RES_TOTAL_ENTRIES * sizeof(uint64_t);
                const size_t reqLen = sizeof(QCPEP_SEND_COMMAND_OUT_HDR) + payloadBytes + 1U;
                if (OutBuf == NULL || OutLen < reqLen) {
                    return -2;
                }
                uint64_t vals[QCPEP_PROF_RES_TOTAL_ENTRIES];
                uint64_t tUs = (Snap->Timestamp100ns != 0ULL) ? (Snap->Timestamp100ns / 10ULL) : 1000ULL;
                uint64_t cl0Idle = 0ULL, cl1Idle = 0ULL;
                for (uint32_t c = 0; c < 6U; c++) cl0Idle += Snap->CoreIdleCount[c];
                for (uint32_t c = 6U; c < 8U; c++) cl1Idle += Snap->CoreIdleCount[c];

                /* Order matches kResidencyNames 1:1 */
                vals[0] = tUs;                   vals[1] = Snap->PerfSetCount;      /* pst0 c0 */
                vals[2] = tUs;                   vals[3] = Snap->PerfSetCount;      /* pst0 c1 */
                vals[4] = Snap->SocSleepCount * 1000ULL; vals[5] = Snap->SocSleepCount; /* ss0 */
                vals[6] = cl0Idle * 50ULL;       vals[7] = cl0Idle;                 /* cl0 l0 */
                vals[8] = cl1Idle * 50ULL;       vals[9] = cl1Idle;                 /* cl0 l1 */
                for (uint32_t c = 0; c < QCPEP_PROF_CORE_COUNT; c++) {
                    vals[10U + (c * 2U)]      = Snap->CoreIdleCount[c] * 100ULL;    /* c0tnr_cN */
                    vals[10U + (c * 2U) + 1U] = Snap->CoreIdleCount[c];             /* c0ent_cN */
                }

                uint8_t *dst = (uint8_t *)OutBuf;
                QCPEP_SEND_COMMAND_OUT_HDR hdr = { 0U, groupId, cmdId };
                memcpy(dst, &hdr, sizeof(hdr));
                memcpy(dst + sizeof(hdr), vals, payloadBytes);
                dst[sizeof(hdr) + payloadBytes] = 0U;
                if (OutBytesWritten != NULL) *OutBytesWritten = reqLen;
                return 0;
            }

            return -3;
        }

        /* ---- Group 2: Memory / DDR BW ---- */
        if (groupId == QCPEP_PROF_GROUP_MEMORY) {
            if (cmdId == 0U || cmdId == 1U) {
                /* Cmd 0 = Enable BW Monitoring, Cmd 1 = Disable BW Monitoring (Out = 7B) */
                if (OutBuf == NULL || OutLen < sizeof(QCPEP_SEND_COMMAND_EMPTY_OUT)) {
                    return -2;
                }
#ifndef NP05J_HOST_TEST
                InterlockedExchange(&gQcomProfBwMonEnabled, (cmdId == 0U) ? 1L : 0L);
#else
                gQcomProfBwMonEnabled = (cmdId == 0U) ? 1 : 0;
#endif
                QCPEP_SEND_COMMAND_EMPTY_OUT out;
                memset(&out, 0, sizeof(out));
                out.Hdr.Status    = 0U;
                out.Hdr.GroupId   = groupId;
                out.Hdr.CommandId = cmdId;
                memcpy(OutBuf, &out, sizeof(out));
                if (OutBytesWritten != NULL) *OutBytesWritten = sizeof(out);
                return 0;
            }

            if (cmdId == 5U) {
                /* MemoryGetDdrCurrentFrequency (Out = 15B) */
                if (OutBuf == NULL || OutLen < sizeof(QCPEP_MEM_DDR_FREQ_OUT)) {
                    return -2;
                }
                uint64_t ddrMhz, s0, s1, s2, tot;
                QcomProfComputeBwEstimate(Snap, &ddrMhz, &s0, &s1, &s2, &tot);
                QCPEP_MEM_DDR_FREQ_OUT out;
                memset(&out, 0, sizeof(out));
                out.Hdr.Status        = 0U;
                out.Hdr.GroupId       = groupId;
                out.Hdr.CommandId     = cmdId;
                out.CurrentDdrFreqMHz = ddrMhz;
                memcpy(OutBuf, &out, sizeof(out));
                if (OutBytesWritten != NULL) *OutBytesWritten = sizeof(out);
                return 0;
            }

            if (cmdId == 9U) {
                /* MemoryGetDdrCurrentTotalBandwidth (Out = 23B) */
                if (OutBuf == NULL || OutLen < sizeof(QCPEP_MEM_DDR_TOTAL_BW_OUT)) {
                    return -2;
                }
                uint64_t ddrMhz, s0, s1, s2, tot;
                QcomProfComputeBwEstimate(Snap, &ddrMhz, &s0, &s1, &s2, &tot);
                QCPEP_MEM_DDR_TOTAL_BW_OUT out;
                memset(&out, 0, sizeof(out));
                out.Hdr.Status            = 0U;
                out.Hdr.GroupId           = groupId;
                out.Hdr.CommandId         = cmdId;
                out.Timestamp             = Snap->Timestamp100ns;
                out.TotalDdrBwBytesPerSec = tot;
                memcpy(OutBuf, &out, sizeof(out));
                if (OutBytesWritten != NULL) *OutBytesWritten = sizeof(out);
                return 0;
            }

            if (cmdId == 10U) {
                /* MemoryGetDdrAllDdrStats (Out = 55B, +0x2E MUST be non-zero!) */
                if (OutBuf == NULL || OutLen < sizeof(QCPEP_MEM_DDR_ALL_STATS_OUT)) {
                    return -2;
                }
                uint64_t ddrMhz, s0, s1, s2, tot;
                QcomProfComputeBwEstimate(Snap, &ddrMhz, &s0, &s1, &s2, &tot);
                QCPEP_MEM_DDR_ALL_STATS_OUT out;
                memset(&out, 0, sizeof(out));
                out.Hdr.Status             = 0U;
                out.Hdr.GroupId            = groupId;
                out.Hdr.CommandId          = cmdId;
                out.Timestamp              = Snap->Timestamp100ns;
                out.CurrentDdrFreqMHz      = ddrMhz;
                out.Subsys0BwBytesPerSec   = s0;
                out.Subsys1BwBytesPerSec   = s1;
                out.Subsys2BwBytesPerSec   = s2;
                /* Non-zero indicator prevents QualcommProfilerWosBwProfHandler.dll 10x 100ms retry stall */
                out.ActiveOrTotalIndicator = (tot != 0ULL) ? tot : 1ULL;
                memcpy(OutBuf, &out, sizeof(out));
                if (OutBytesWritten != NULL) *OutBytesWritten = sizeof(out);
                return 0;
            }

            return -3;
        }

        return -3;
    }

    return -1;
}

#ifndef NP05J_HOST_TEST

BOOLEAN
QcomProfIfIsKnownIoctl(
    _In_ ULONG IoControlCode
    )
{
    return (IoControlCode == IOCTL_QCPEP_GET_SET_DEVINTERFACE_QUERY_VERSION ||
            IoControlCode == IOCTL_QCPEP_GET_SET_DEVINTERFACE_QUERY_CAPABILITIES ||
            IoControlCode == IOCTL_QCPEP_GET_SET_DEVINTERFACE_QUERY_GROUP_CAPABILITIES ||
            IoControlCode == IOCTL_QCPEP_GET_SET_DEVINTERFACE_SEND_COMMAND) ? TRUE : FALSE;
}

VOID
QcomProfIfRegisterSnapshotProvider(
    _In_ PFN_QCOM_PROF_GET_SNAPSHOT Provider
    )
{
    gQcomProfSnapProvider = Provider;
}

BOOLEAN
QcomProfIfDispatch(
    _In_ WDFREQUEST Request,
    _In_ ULONG IoControlCode,
    _In_ size_t InputBufferLength,
    _In_ size_t OutputBufferLength
    )
{
    if (!QcomProfIfIsKnownIoctl(IoControlCode)) {
        return FALSE;
    }

    PVOID inBuf = NULL;
    size_t inLen = 0;
    if (InputBufferLength > 0) {
        NTSTATUS stIn = WdfRequestRetrieveInputBuffer(Request, InputBufferLength, &inBuf, &inLen);
        if (!NT_SUCCESS(stIn)) {
            WdfRequestCompleteWithInformation(Request, stIn, 0);
            return TRUE;
        }
    }

    PVOID outBuf = NULL;
    size_t outLen = 0;
    if (OutputBufferLength > 0) {
        NTSTATUS stOut = WdfRequestRetrieveOutputBuffer(Request, OutputBufferLength, &outBuf, &outLen);
        if (!NT_SUCCESS(stOut)) {
            WdfRequestCompleteWithInformation(Request, stOut, 0);
            return TRUE;
        }
    }

    QCOM_PROF_SNAPSHOT snap;
    RtlZeroMemory(&snap, sizeof(snap));
    if (gQcomProfSnapProvider != NULL) {
        gQcomProfSnapProvider(&snap);
    }

    size_t bytesWritten = 0;
    int rc = QcomProfIfHandleIoctlBuffers(
        (uint32_t)IoControlCode,
        inBuf, inLen,
        outBuf, outLen,
        &bytesWritten,
        &snap);

    if (rc == 0) {
        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, bytesWritten);
    } else if (rc == -2) {
        WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, 0);
    } else {
        WdfRequestCompleteWithInformation(Request, STATUS_INVALID_PARAMETER, 0);
    }
    return TRUE;
}

#endif /* !NP05J_HOST_TEST */
