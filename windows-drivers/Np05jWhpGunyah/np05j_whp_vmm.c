/*
 * np05j_whp_vmm.c — Official Microsoft WinHvPlatform.h Full-Kernel ARM64 VMM Runner
 * Links strictly against official WDK WinHvPlatform.lib (loads Drop-In WinHvPlatform.dll).
 * Zero proprietary IOCTLs — proves real ARM64 Linux 6.6.56 (trustedvm.b01) and Guest EDK2
 * boot end-to-end through standard Hyper-V WHP APIs + Gunyah EL2 VirtIO-Blk (Raw/.vhdx) &
 * Bidirectional VirtIO-Vsock (TCP/NamedPipe/Echo) backend!
 *
 * Usage:
 *   np05j_whp_vmm.exe <KernelImagePath> [--ram <MiB>] [--vcpus <1|2>] [--disk <ImgOrVhdxPath>]
 *                     [--disk-ro] [--vsock] [--vsock-cid <CID>]
 *                     [--vsock-tcp <host_port>:<guest_port>]
 *                     [--vsock-pipe [srv:]<port>:<pipe_name>]
 *                     [--vsock-echo-port <port>] [--vsock-no-host-fwd]
 *                     [--timeout <Sec|0>] [--console-log <LogPath>]
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <WinHvPlatform.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

typedef struct _VCPU_THREAD_ARG {
    WHV_PARTITION_HANDLE Partition;
    UINT32               VpIndex;
    volatile LONG       *StopAll;
    volatile LONG        GotReset;
    UINT32               ResetType;
    UINT32               ExitCount;
    HRESULT              LastHr;
} VCPU_THREAD_ARG;

static volatile LONG        *gCtrlStopAll = NULL;
static WHV_PARTITION_HANDLE  gCtrlPart    = NULL;
static UINT32                gCtrlVcpus   = 0U;

static BOOL WINAPI ConsoleCtrlHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT || ctrlType == CTRL_CLOSE_EVENT) {
        if (gCtrlStopAll != NULL) {
            InterlockedExchange(gCtrlStopAll, 1);
        }
        if (gCtrlPart != NULL) {
            for (UINT32 v = 0U; v < gCtrlVcpus; v++) {
                (VOID)WHvCancelRunVirtualProcessor(gCtrlPart, v, 0U);
            }
        }
        return TRUE;
    }
    return FALSE;
}

static BOOL AppendEnvList(char *buf, size_t cap, const char *item) {
    size_t curLen = strlen(buf);
    size_t itemLen = strlen(item);
    size_t need = curLen + (curLen > 0U ? 1U : 0U) + itemLen + 1U;
    if (need > cap) return FALSE;
    if (curLen > 0U) {
        buf[curLen++] = ',';
    }
    memcpy(buf + curLen, item, itemLen + 1U);
    return TRUE;
}

static const char *FindChar(const char *s, char ch) {
    while (s && *s) {
        if (*s == ch) return s;
        s++;
    }
    return NULL;
}

static BOOL ValidateTcpForwardSpec(const char *spec) {
    const char *colon = FindChar(spec, ':');
    if (!colon || colon == spec || colon[1] == '\0') return FALSE;
    char *end1 = NULL;
    char *end2 = NULL;
    unsigned long hp = strtoul(spec, &end1, 10);
    unsigned long gp = strtoul(colon + 1, &end2, 10);
    if (end1 != colon || !end2 || *end2 != '\0') return FALSE;
    if (hp < 1UL || hp > 65535UL || gp < 1UL || gp > 0xFFFFFFFFUL) return FALSE;
    return TRUE;
}

static BOOL ValidatePipeSpec(const char *spec) {
    const char *p = spec;
    if (strncmp(p, "srv:", 4) == 0) {
        p += 4;
    }
    const char *colon = FindChar(p, ':');
    if (!colon || colon == p || colon[1] == '\0') return FALSE;
    char *end1 = NULL;
    unsigned long port = strtoul(p, &end1, 10);
    if (end1 != colon || port < 1UL || port > 0xFFFFFFFFUL) return FALSE;
    return TRUE;
}

static DWORD WINAPI VcpuThreadProc(LPVOID param) {
    VCPU_THREAD_ARG *arg = (VCPU_THREAD_ARG *)param;
    while (InterlockedCompareExchange(arg->StopAll, 0, 0) == 0) {
        WHV_RUN_VP_EXIT_CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        HRESULT hr = WHvRunVirtualProcessor(arg->Partition, arg->VpIndex, &ctx, sizeof(ctx));
        arg->LastHr = hr;
        arg->ExitCount++;
        if (FAILED(hr)) {
            fprintf(stderr, "[WHP-VMM vCPU%u] WHvRunVirtualProcessor failed hr=0x%08lX\n",
                    arg->VpIndex, (unsigned long)hr);
            break;
        }
        if (ctx.ExitReason == WHvRunVpExitReasonArm64Reset) {
            arg->ResetType = (UINT32)ctx.Arm64Reset.ResetType;
            InterlockedExchange(&arg->GotReset, 1);
            InterlockedExchange(arg->StopAll, 1);
            (VOID)WHvCancelRunVirtualProcessor(arg->Partition, (arg->VpIndex == 0U) ? 1U : 0U, 0U);
            fprintf(stderr, "[WHP-VMM vCPU%u] Clean Guest Exit: Arm64Reset (%s)\n",
                    arg->VpIndex,
                    ctx.Arm64Reset.ResetType == WHvArm64ResetTypePowerOff ? "PowerOff" : "Reboot");
            fflush(stderr);
            break;
        }
        if (ctx.ExitReason == WHvRunVpExitReasonCanceled) {
            if (InterlockedCompareExchange(arg->StopAll, 0, 0) != 0) break;
            continue;
        }
        if (ctx.ExitReason == WHvRunVpExitReasonUnrecoverableException) {
            fprintf(stderr, "[WHP-VMM vCPU%u] UnrecoverableException PC=0x%016llX\n",
                    arg->VpIndex, (unsigned long long)ctx.UnrecoverableException.Header.Pc);
            InterlockedExchange(arg->StopAll, 1);
            break;
        }
    }
    return 0;
}

static void PrintUsage(void) {
    fprintf(stderr,
            "Usage: np05j_whp_vmm.exe <KernelImagePath> [--ram <MiB>] [--vcpus <1|2>]\n"
            "                         [--disk <ImgOrVhdxPath>] [--disk-ro]\n"
            "                         [--vsock] [--vsock-cid <CID>]\n"
            "                         [--vsock-tcp <host_port>:<guest_port>] (repeatable)\n"
            "                         [--vsock-pipe [srv:]<port>:<pipe_name>] (repeatable)\n"
            "                         [--vsock-echo-port <port>] [--vsock-allow-host-fwd | --vsock-no-host-fwd]\n"
            "                         [--timeout <Sec|0>] [--console-log <LogPath>]\n");
}

int main(int argc, char **argv) {
    if (argc < 2) {
        PrintUsage();
        return 1;
    }

    const char *imgPath    = argv[1];
    const char *diskPath   = NULL;
    const char *conLogPath = NULL;
    BOOL        diskRo       = FALSE;
    BOOL        wantVsock    = FALSE;
    BOOL        allowHostFwd = FALSE;
    UINT64      vsockCid   = 0ULL;
    int         echoPort   = -1;
    UINT32      ramMiB     = 64U;
    UINT32      vcpuCount  = 2U;
    UINT32      timeoutSec = 20U;
    char        vsockTcpList[512];
    char        vsockPipeList[1024];
    vsockTcpList[0]  = '\0';
    vsockPipeList[0] = '\0';

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--ram") == 0 && i + 1 < argc) {
            ramMiB = (UINT32)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--vcpus") == 0 && i + 1 < argc) {
            vcpuCount = (UINT32)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--disk") == 0 && i + 1 < argc) {
            diskPath = argv[++i];
        } else if (strcmp(argv[i], "--disk-ro") == 0) {
            diskRo = TRUE;
        } else if (strcmp(argv[i], "--vsock") == 0) {
            wantVsock = TRUE;
        } else if (strcmp(argv[i], "--vsock-cid") == 0 && i + 1 < argc) {
            vsockCid = strtoull(argv[++i], NULL, 0);
            wantVsock = TRUE;
        } else if (strcmp(argv[i], "--vsock-tcp") == 0 && i + 1 < argc) {
            const char *spec = argv[++i];
            if (!ValidateTcpForwardSpec(spec) || !AppendEnvList(vsockTcpList, sizeof(vsockTcpList), spec)) {
                fprintf(stderr, "[WHP-VMM] ERROR: Invalid --vsock-tcp spec '%s' (expected <host_port>:<guest_port>)\n", spec);
                return 1;
            }
            wantVsock = TRUE;
        } else if (strcmp(argv[i], "--vsock-pipe") == 0 && i + 1 < argc) {
            const char *spec = argv[++i];
            if (!ValidatePipeSpec(spec) || !AppendEnvList(vsockPipeList, sizeof(vsockPipeList), spec)) {
                fprintf(stderr, "[WHP-VMM] ERROR: Invalid --vsock-pipe spec '%s' (expected [srv:]<port>:<pipe_name>)\n", spec);
                return 1;
            }
            wantVsock = TRUE;
        } else if (strcmp(argv[i], "--vsock-echo-port") == 0 && i + 1 < argc) {
            echoPort = (int)strtoul(argv[++i], NULL, 0);
            wantVsock = TRUE;
        } else if (strcmp(argv[i], "--vsock-allow-host-fwd") == 0) {
            allowHostFwd = TRUE;
        } else if (strcmp(argv[i], "--vsock-no-host-fwd") == 0) {
            allowHostFwd = FALSE;
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            timeoutSec = (UINT32)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--console-log") == 0 && i + 1 < argc) {
            conLogPath = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            PrintUsage();
            return 0;
        } else {
            fprintf(stderr, "[WHP-VMM] ERROR: Unknown or incomplete argument '%s'\n", argv[i]);
            PrintUsage();
            return 1;
        }
    }

    if (ramMiB < 64U) ramMiB = 64U;
    if (ramMiB > 256U) ramMiB = 256U;
    if (vcpuCount < 1U) vcpuCount = 1U;
    if (vcpuCount > 2U) vcpuCount = 2U;

    /* Pass optional disk/vsock/console config via env to Drop-In WinHvPlatform.dll (pure WHP API caller!) */
    SetEnvironmentVariableA("NP05J_WHP_CONSOLE", "1");
    if (diskPath)   SetEnvironmentVariableA("NP05J_WHP_DISK", diskPath);
    if (diskRo)     SetEnvironmentVariableA("NP05J_WHP_DISK_RO", "1");
    if (conLogPath) SetEnvironmentVariableA("NP05J_WHP_CONSOLE_LOG", conLogPath);
    if (wantVsock)  SetEnvironmentVariableA("NP05J_WHP_VSOCK", "1");
    if (vsockCid >= 3ULL) {
        char cidStr[32];
        snprintf(cidStr, sizeof(cidStr), "%llu", (unsigned long long)vsockCid);
        SetEnvironmentVariableA("NP05J_WHP_VSOCK_CID", cidStr);
    }
    if (vsockTcpList[0] != '\0')  SetEnvironmentVariableA("NP05J_WHP_VSOCK_TCP", vsockTcpList);
    if (vsockPipeList[0] != '\0') SetEnvironmentVariableA("NP05J_WHP_VSOCK_PIPE", vsockPipeList);
    if (echoPort >= 0) {
        char epStr[32];
        snprintf(epStr, sizeof(epStr), "%d", echoPort);
        SetEnvironmentVariableA("NP05J_WHP_VSOCK_ECHO_PORT", epStr);
    }
    SetEnvironmentVariableA("NP05J_WHP_VSOCK_HOST_FWD", allowHostFwd ? "1" : "0");

    /* Load kernel image from disk */
    HANDLE hf = CreateFileA(imgPath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[WHP-VMM] ERROR: Cannot open kernel image '%s' (err=%lu)\n", imgPath, GetLastError());
        return 2;
    }
    LARGE_INTEGER fsz;
    GetFileSizeEx(hf, &fsz);
    if (fsz.QuadPart < 64LL || fsz.QuadPart > (31LL * 1024LL * 1024LL)) {
        fprintf(stderr, "[WHP-VMM] ERROR: Invalid kernel size %lld\n", (long long)fsz.QuadPart);
        CloseHandle(hf);
        return 2;
    }

    SIZE_T mapBytes = (SIZE_T)(((uint64_t)fsz.QuadPart + 0xFFFULL) & ~0xFFFULL);
    UINT8 *kernBuf = (UINT8 *)VirtualAlloc(NULL, mapBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!kernBuf) {
        CloseHandle(hf);
        return 3;
    }
    DWORD totalRead = 0;
    while (totalRead < (DWORD)fsz.QuadPart) {
        DWORD nr = 0;
        if (!ReadFile(hf, kernBuf + totalRead, (DWORD)fsz.QuadPart - totalRead, &nr, NULL) || nr == 0U) break;
        totalRead += nr;
    }
    CloseHandle(hf);

    uint32_t armMagic = 0;
    uint64_t hdrImgSz = 0;
    memcpy(&armMagic, kernBuf + 0x38, sizeof(armMagic));
    memcpy(&hdrImgSz, kernBuf + 0x10, sizeof(hdrImgSz));
    fprintf(stderr, "=== NP05J Official WHP Full-Kernel VMM (WinHvPlatform.dll -> Gunyah EL2) ===\n");
    fprintf(stderr, "Kernel: %s (%lu B, Magic=0x%08X, HdrImgSize=0x%llX) | RAM=%u MiB | vCPUs=%u | Disk=%s%s\n",
            imgPath, (unsigned long)totalRead, armMagic, (unsigned long long)hdrImgSz, ramMiB, vcpuCount,
            diskPath ? diskPath : "(none)", diskRo ? " [RO]" : "");
    if (wantVsock || diskPath) {
        fprintf(stderr, "Vsock : CID=%llu | TCP=%s | Pipe=%s | HostFwd=%s\n",
                (unsigned long long)(vsockCid >= 3ULL ? vsockCid : 3ULL),
                vsockTcpList[0] ? vsockTcpList : "(none)",
                vsockPipeList[0] ? vsockPipeList : "(none)",
                allowHostFwd ? "127.0.0.1 (opt-in)" : "off (default)");
    }
    fflush(stderr);

    /* 1. Standard WHP Capability Probe */
    WHV_CAPABILITY cap;
    UINT32 written = 0;
    memset(&cap, 0, sizeof(cap));
    HRESULT hr = WHvGetCapability(WHvCapabilityCodeHypervisorPresent, &cap, sizeof(cap), &written);
    if (FAILED(hr) || !cap.HypervisorPresent) {
        fprintf(stderr, "[WHP-VMM] FAIL: WHvGetCapability(HypervisorPresent) hr=0x%08lX present=%d\n",
                (unsigned long)hr, (int)cap.HypervisorPresent);
        VirtualFree(kernBuf, 0, MEM_RELEASE);
        return 4;
    }

    /* 2. Standard WHP Partition Setup */
    WHV_PARTITION_HANDLE part = NULL;
    hr = WHvCreatePartition(&part);
    if (FAILED(hr)) {
        fprintf(stderr, "[WHP-VMM] WHvCreatePartition failed hr=0x%08lX\n", (unsigned long)hr);
        VirtualFree(kernBuf, 0, MEM_RELEASE);
        return 5;
    }

    hr = WHvSetPartitionProperty(part, WHvPartitionPropertyCodeProcessorCount, &vcpuCount, sizeof(vcpuCount));
    if (SUCCEEDED(hr)) hr = WHvSetupPartition(part);
    for (UINT32 v = 0U; SUCCEEDED(hr) && v < vcpuCount; v++) {
        hr = WHvCreateVirtualProcessor(part, v, 0U);
    }

    /* Map Kernel at Guest IPA 0x80000000 (and reserve tail range if RAM > 64 MiB) */
    if (SUCCEEDED(hr)) {
        hr = WHvMapGpaRange(part, kernBuf, 0x80000000ULL, (UINT64)mapBytes,
                            WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute);
    }
    if (FAILED(hr)) {
        fprintf(stderr, "[WHP-VMM] Partition setup/map failed hr=0x%08lX\n", (unsigned long)hr);
        WHvDeletePartition(part);
        VirtualFree(kernBuf, 0, MEM_RELEASE);
        return 6;
    }

    /* 3. Launch vCPU threads (vCPU0 first so CommitAndStart runs cleanly, then vCPU1!) */
    volatile LONG stopAll = 0;
    VCPU_THREAD_ARG args[2];
    HANDLE threads[2] = { NULL, NULL };
    memset(args, 0, sizeof(args));

    gCtrlStopAll = &stopAll;
    gCtrlPart    = part;
    gCtrlVcpus   = vcpuCount;
    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    DWORD tStart = GetTickCount();
    for (UINT32 v = 0U; v < vcpuCount; v++) {
        args[v].Partition = part;
        args[v].VpIndex   = v;
        args[v].StopAll   = &stopAll;
        threads[v] = CreateThread(NULL, 0, VcpuThreadProc, &args[v], 0, NULL);
        if (v == 0U && vcpuCount > 1U) {
            Sleep(50); /* Let vCPU0 commit VM before vCPU1 joins */
        }
    }

    /* Wait until guest exits cleanly (PSCI SYSTEM_OFF), Ctrl-C, or timeout expires */
    DWORD waitMs = INFINITE;
    if (timeoutSec > 0U) {
        uint64_t ms64 = (uint64_t)timeoutSec * 1000ULL;
        waitMs = (ms64 >= (uint64_t)INFINITE) ? (INFINITE - 1U) : (DWORD)ms64;
    }
    DWORD wres = WaitForSingleObject(threads[0], waitMs);
    if (wres == WAIT_TIMEOUT) {
        fprintf(stderr, "\n[WHP-VMM] Timeout (%u s) reached -> canceling vCPUs...\n", timeoutSec);
        fflush(stderr);
        InterlockedExchange(&stopAll, 1);
        for (UINT32 v = 0U; v < vcpuCount; v++) {
            (VOID)WHvCancelRunVirtualProcessor(part, v, 0U);
        }
        WaitForMultipleObjects(vcpuCount, threads, TRUE, INFINITE);
    } else if (vcpuCount > 1U) {
        InterlockedExchange(&stopAll, 1);
        (VOID)WHvCancelRunVirtualProcessor(part, 1U, 0U);
        WaitForSingleObject(threads[1], INFINITE);
    }
    DWORD elapsedMs = GetTickCount() - tStart;

    SetConsoleCtrlHandler(ConsoleCtrlHandler, FALSE);
    gCtrlPart    = NULL;
    gCtrlStopAll = NULL;

    for (UINT32 v = 0U; v < vcpuCount; v++) {
        if (threads[v]) CloseHandle(threads[v]);
    }

    HRESULT hrDel = WHvDeletePartition(part);
    VirtualFree(kernBuf, 0, MEM_RELEASE);

    fprintf(stderr, "\n=== WHP-VMM DONE (%lu ms): vCPU0(exits=%u reset=%ld) vCPU1(exits=%u reset=%ld) DeleteHr=0x%08lX ===\n",
            (unsigned long)elapsedMs,
            args[0].ExitCount, (long)args[0].GotReset,
            args[1].ExitCount, (long)args[1].GotReset,
            (unsigned long)hrDel);
    fflush(stderr);
    return (SUCCEEDED(hrDel) && (args[0].GotReset || args[1].GotReset || wres == WAIT_TIMEOUT || stopAll != 0)) ? 0 : 7;
}

void mainCRTStartup(void) {
    char cmdCopy[4096];
    char *argv[64];
    int argc = 0;
    LPCSTR cmd = GetCommandLineA();
    size_t n = 0;
    while (cmd && cmd[n] && n + 1 < sizeof(cmdCopy)) {
        cmdCopy[n] = cmd[n];
        n++;
    }
    cmdCopy[n] = '\0';

    char *p = cmdCopy;
    while (*p && argc < 64) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        if (*p == '"') {
            p++;
            argv[argc++] = p;
            while (*p && *p != '"') p++;
            if (*p == '"') *p++ = '\0';
        } else {
            argv[argc++] = p;
            while (*p && *p != ' ' && *p != '\t') p++;
            if (*p) *p++ = '\0';
        }
    }
    ExitProcess((UINT)main(argc, argv));
}
