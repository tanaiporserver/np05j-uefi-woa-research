/* Host unit test for QcomProfIf packed binary ABI (Qualcomm Profiler 3.0 Glymur IOCTLs) */
#define NP05J_HOST_TEST 1
#include "../core/QcomProfIf.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    QCOM_PROF_SNAPSHOT snap;
    memset(&snap, 0, sizeof(snap));
    snap.Timestamp100ns = 1234567890ULL;
    snap.PStateCount = 16;
    snap.DomCurMhz[0] = 2803;
    snap.DomCurMhz[1] = 3532;
    snap.DomCurPState[0] = 3;
    snap.DomCurPState[1] = 2;
    snap.DomCapMhz[0] = 3532;
    snap.DomCapMhz[1] = 4320;
    snap.DomMaxMhz[0] = 3532;
    snap.DomMaxMhz[1] = 4320;
    snap.ActiveDdrMhz = 3196;
    snap.ActiveShubMhz = 700;
    snap.GpuActive = 1;
    for (int i = 0; i < 8; i++) snap.CoreIdleCount[i] = (uint64_t)(1000 + i * 10);
    snap.SocSleepCount = 42;
    snap.PerfSetCount = 999;

    uint8_t buf[512];
    size_t written = 0;

    /* 1. QueryVersion (8B) */
    assert(QcomProfIfHandleIoctlBuffers(IOCTL_QCPEP_GET_SET_DEVINTERFACE_QUERY_VERSION, NULL, 0, buf, 8, &written, &snap) == 0);
    assert(written == 8);
    QCPEP_QUERY_VERSION_OUT ver;
    memcpy(&ver, buf, sizeof(ver));
    assert(ver.Status == 0 && ver.Version == 0x00010000U);

    /* 2. QueryCapabilities (12B, bit 0 MUST be set) */
    assert(QcomProfIfHandleIoctlBuffers(IOCTL_QCPEP_GET_SET_DEVINTERFACE_QUERY_CAPABILITIES, NULL, 0, buf, 12, &written, &snap) == 0);
    assert(written == 12);
    QCPEP_QUERY_CAPABILITIES_OUT caps;
    memcpy(&caps, buf, sizeof(caps));
    assert(caps.Status == 0 && (caps.GroupBitmap & 1ULL) == 1ULL && caps.GroupBitmap == 0x7ULL);

    /* 3. QueryGroupCapabilities Group 1 (113B) */
    QCPEP_QUERY_GROUP_CAP_IN gin = { 1 };
    assert(QcomProfIfHandleIoctlBuffers(IOCTL_QCPEP_GET_SET_DEVINTERFACE_QUERY_GROUP_CAPABILITIES, &gin, 1, buf, 113, &written, &snap) == 0);
    assert(written == 113);
    QCPEP_GROUP1_CAPABILITIES_OUT g1;
    memcpy(&g1, buf, sizeof(g1));
    assert(g1.Status == 0 && (g1.SupportedCommandsBitmap & 1ULL) == 1ULL && g1.ClusterCount == 2 && g1.CoreCount == 8 && g1.ClusterLimiterCount == 1);

    /* 4. QueryGroupCapabilities Group 2 (93B) */
    gin.GroupId = 2;
    assert(QcomProfIfHandleIoctlBuffers(IOCTL_QCPEP_GET_SET_DEVINTERFACE_QUERY_GROUP_CAPABILITIES, &gin, 1, buf, 93, &written, &snap) == 0);
    assert(written == 93);
    QCPEP_GROUP2_CAPABILITIES_OUT g2;
    memcpy(&g2, buf, sizeof(g2));
    assert(g2.Status == 0 && (g2.SupportedCommandsBitmap & 1ULL) == 1ULL && g2.SupportedCommandsBitmap == 0x623ULL);

    /* 5. Group 1 Cmd 4/5/7/8/9 */
    QCPEP_SEND_COMMAND_IN sin = { 1, 4, 0, {0} };
    assert(QcomProfIfHandleIoctlBuffers(IOCTL_QCPEP_GET_SET_DEVINTERFACE_SEND_COMMAND, &sin, 5, buf, 17, &written, &snap) == 0);
    assert(written == 17);
    QCPEP_CPUSS_PERF_STATE_ENTRY p0, p1;
    memcpy(&p0, buf + 6, 5);
    memcpy(&p1, buf + 11, 5);
    assert(p0.CurrentFreqKHz == 2803000U && p1.CurrentFreqKHz == 3532000U);

    sin.CommandId = 5;
    assert(QcomProfIfHandleIoctlBuffers(IOCTL_QCPEP_GET_SET_DEVINTERFACE_SEND_COMMAND, &sin, 5, buf, 53, &written, &snap) == 0);
    assert(written == 53);

    sin.CommandId = 7;
    assert(QcomProfIfHandleIoctlBuffers(IOCTL_QCPEP_GET_SET_DEVINTERFACE_SEND_COMMAND, &sin, 5, buf, 27, &written, &snap) == 0);
    assert(written == 27);
    QCPEP_CPUSS_RESIDENCY_LENGTHS_OUT rl;
    memcpy(&rl, buf, sizeof(rl));
    assert(rl.MaxNameLength == 16 && (rl.PStatesArrayLen + rl.SsLpmStatesArrayLen + rl.ClStatesArrayLen + rl.CStatesArrayLen) * 2 == 26);

    sin.CommandId = 8;
    assert(QcomProfIfHandleIoctlBuffers(IOCTL_QCPEP_GET_SET_DEVINTERFACE_SEND_COMMAND, &sin, 5, buf, 6 + 26 * 16 + 1, &written, &snap) == 0);
    assert(written == 423);
    assert(strcmp((const char *)(buf + 6), "pst0tnr_c0") == 0);
    assert(strcmp((const char *)(buf + 6 + 10 * 16), "c0tnr_c0") == 0);

    sin.CommandId = 9;
    assert(QcomProfIfHandleIoctlBuffers(IOCTL_QCPEP_GET_SET_DEVINTERFACE_SEND_COMMAND, &sin, 5, buf, 6 + 26 * 8 + 1, &written, &snap) == 0);
    assert(written == 215);

    /* 6. Group 2 Cmd 0/1/5/9/10 */
    sin.GroupId = 2;
    sin.CommandId = 0;
    assert(QcomProfIfHandleIoctlBuffers(IOCTL_QCPEP_GET_SET_DEVINTERFACE_SEND_COMMAND, &sin, 5, buf, 7, &written, &snap) == 0 && written == 7);
    sin.CommandId = 5;
    assert(QcomProfIfHandleIoctlBuffers(IOCTL_QCPEP_GET_SET_DEVINTERFACE_SEND_COMMAND, &sin, 5, buf, 15, &written, &snap) == 0 && written == 15);
    sin.CommandId = 9;
    assert(QcomProfIfHandleIoctlBuffers(IOCTL_QCPEP_GET_SET_DEVINTERFACE_SEND_COMMAND, &sin, 5, buf, 23, &written, &snap) == 0 && written == 23);
    sin.CommandId = 10;
    assert(QcomProfIfHandleIoctlBuffers(IOCTL_QCPEP_GET_SET_DEVINTERFACE_SEND_COMMAND, &sin, 5, buf, 55, &written, &snap) == 0 && written == 55);
    QCPEP_MEM_DDR_ALL_STATS_OUT all;
    memcpy(&all, buf, sizeof(all));
    assert(all.CurrentDdrFreqMHz == 3196ULL && all.ActiveOrTotalIndicator != 0ULL);

    printf("[PASS] QcomProfIf host ABI test: all 14 packed IOCTL checks PASSED!\n");
    return 0;
}
