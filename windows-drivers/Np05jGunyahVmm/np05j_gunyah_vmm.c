/*
 * np05j_gunyah_vmm.c — Native Windows 11 ARM64 CLI for Np05jGunyahVmm.sys (\\.\Np05jGunyahVmm)
 * Usage:
 *   np05j_gunyah_vmm.exe info
 *   np05j_gunyah_vmm.exe stub [wait_ms]
 *   np05j_gunyah_vmm.exe boot <ImagePath> [RamMiB] [RunSec] [DtbPath]
 *   np05j_gunyah_vmm.exe stop
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "Np05jGunyahVmmIoctl.h"

#define ARM64_IMAGE_MAGIC 0x644D5241U

static HANDLE OpenVmmDevice(void) {
    HANDLE h = CreateFileW(
        NP05J_GUNYAH_VMM_DEVICE_WIN32,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        0,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "ERROR: Failed to open \\\\.\\Np05jGunyahVmm (err=%lu)\n", GetLastError());
    }
    return h;
}

static BOOL TryPushUefiGrmhFallback(HANDLE h) {
    HANDLE tok = NULL;
    TOKEN_PRIVILEGES tp;
    LUID luid;
    NP05J_GRMH_HANDOFF grmh;
    DWORD attr = 0, len = 0, br = 0;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
        return FALSE;
    }
    if (LookupPrivilegeValueW(NULL, L"SeSystemEnvironmentPrivilege", &luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
    }
    CloseHandle(tok);

    memset(&grmh, 0, sizeof(grmh));
    len = GetFirmwareEnvironmentVariableExW(
        L"Np05jGunyahEl2Handoff",
        L"{4E503035-4A47-554E-5941-48524D445845}",
        &grmh,
        sizeof(grmh),
        &attr
    );
    if (len != sizeof(grmh)) {
        return FALSE;
    }
    return DeviceIoControl(h, IOCTL_NP05J_GH_SET_HANDOFF, &grmh, sizeof(grmh), NULL, 0, &br, NULL);
}

static BOOL GetInfo(HANDLE h, NP05J_GH_INFO_OUT *out) {
    DWORD br = 0;
    memset(out, 0, sizeof(*out));
    return DeviceIoControl(h, IOCTL_NP05J_GH_GET_INFO, NULL, 0, out, sizeof(*out), &br, NULL);
}

static void PrintInfo(const NP05J_GH_INFO_OUT *i) {
    printf("=== Np05jGunyahVmm v%u.%u.%u ===\n",
           (i->Version >> 16) & 0xFFFFU,
           (i->Version >> 8) & 0xFFU,
           i->Version & 0xFFU);
    printf("GunyahActive=%u HandoffValid=%u LiveApiInfo=0x%016llX Flags0=0x%016llX\n",
           i->GunyahActive, i->HandoffValid, (unsigned long long)i->LiveApiInfo, (unsigned long long)i->LiveFlags0);
    printf("TxCap=0x%016llX RxCap=0x%016llX HostVmid=%u RmSmokeErr=%d\n",
           (unsigned long long)i->TxCapId, (unsigned long long)i->RxCapId, i->HostVmid, (int)i->RmSmokeErr);
    printf("VmState=%u GuestVmid=0x%04X (%u) VcpuCnt=%u ResCnt=%u BootFlags=0x%X\n",
           i->VmState, i->GuestVmid, i->GuestVmid, i->VcpuCount, i->ResourceCount, i->BootFlags);
    printf("GuestRamPa=0x%llX Size=0x%llX MemHandle=0x%08X VdevSharedMask=0x%X PagesLeaked=%u\n",
           (unsigned long long)i->GuestRamPa, (unsigned long long)i->GuestRamSize,
           i->MainMemHandle, i->VdevSharedMask, i->PagesLeaked);
    printf("RPCs: Alloc=%d Lend=%d Share=%d Config=%d Layout=%d Init=%d GetRes=%d ConOpen=%d Start=%d\n",
           i->LastAllocErr, i->LastLendErr, i->LastShareErr, i->LastConfigErr,
           i->LastLayoutErr, i->LastInitErr, i->LastGetResErr, i->LastConsoleOpenErr, i->LastStartErr);
    printf("Teardown: Stop=%d Reset=%d Reclaim=%d Dealloc=%d\n",
           i->LastStopErr, i->LastResetErr, i->LastReclaimErr, i->LastDeallocErr);
    printf("Runtime: VmExited=%u ExitType=%u VmStatus=%u OsStatus=%u RmNotifs=%u\n",
           i->VmExited, i->LastExitType, i->LastVmStatus, i->LastOsStatus, i->RmNotifCount);
    printf("Console: RxTotal=%u Buffered=%u Dropped=%u | VMMIO: Exits=%llu LastAddr=0x%llX LastData=0x%llX\n",
           i->ConsoleRxTotal, i->ConsoleBuffered, i->ConsoleDropped,
           (unsigned long long)i->VmmioExitCount, (unsigned long long)i->LastVmmioAddr, (unsigned long long)i->LastVmmioData);
    for (UINT32 v = 0; v < i->VcpuCount && v < NP05J_GH_MAX_VCPUS; v++) {
        printf("  VCPU[%u]: Cap=0x%016llX Runs=%llu LastErr=%llu LastState=%llu LastData0=0x%llX\n",
               v, (unsigned long long)i->VcpuCapId[v], (unsigned long long)i->VcpuRunCount[v],
               (unsigned long long)i->VcpuLastErr[v], (unsigned long long)i->VcpuLastState[v],
               (unsigned long long)i->VcpuLastData0[v]);
    }
}

static void PrintResources(HANDLE h) {
    NP05J_GH_RESOURCES_OUT res;
    DWORD br = 0;
    memset(&res, 0, sizeof(res));
    if (!DeviceIoControl(h, IOCTL_NP05J_GH_GET_RESOURCES, NULL, 0, &res, sizeof(res), &br, NULL)) {
        return;
    }
    printf("HypResources (%u entries):\n", res.Count);
    for (UINT32 idx = 0; idx < res.Count && idx < NP05J_GH_MAX_RESOURCES; idx++) {
        const NP05J_GH_RESOURCE_DESC *e = &res.Entries[idx];
        UINT64 cap = ((UINT64)e->CapIdHigh << 32) | (UINT64)e->CapIdLow;
        printf("  [%u] Type=%u Partner=%u Hnd=0x%X Label=0x%X Cap=0x%016llX Virq=%u Base=0x%llX Size=0x%llX\n",
               idx, e->ResType, e->PartnerVmid, e->ResourceHandle, e->ResourceLabel,
               (unsigned long long)cap, e->VirqNum, (unsigned long long)e->Base, (unsigned long long)e->Size);
    }
}

static DWORD DrainConsole(HANDLE h) {
    char buf[4096];
    DWORD total = 0, br = 0;
    while (DeviceIoControl(h, IOCTL_NP05J_GH_CONSOLE_READ, NULL, 0, buf, sizeof(buf) - 1, &br, NULL) && br > 0) {
        buf[br] = '\0';
        fwrite(buf, 1, br, stdout);
        fflush(stdout);
        total += br;
    }
    return total;
}

static BOOL WriteGuestBuffer(HANDLE h, UINT64 guestOff, const UINT8 *data, size_t len) {
    const size_t chunkMax = 512U * 1024U;
    UINT8 *pkt = (UINT8 *)malloc(sizeof(NP05J_GH_WRITE_MEM_REQ) + chunkMax);
    if (!pkt) return FALSE;

    size_t pos = 0;
    while (pos < len) {
        size_t chunk = (len - pos > chunkMax) ? chunkMax : (len - pos);
        NP05J_GH_WRITE_MEM_REQ *hdr = (NP05J_GH_WRITE_MEM_REQ *)pkt;
        DWORD br = 0;
        hdr->Offset   = guestOff + pos;
        hdr->Length   = (UINT32)chunk;
        hdr->Reserved = 0U;
        memcpy(pkt + sizeof(*hdr), data + pos, chunk);
        if (!DeviceIoControl(h, IOCTL_NP05J_GH_WRITE_GUEST_MEM, pkt, (DWORD)(sizeof(*hdr) + chunk), NULL, 0, &br, NULL)) {
            fprintf(stderr, "ERROR: WRITE_GUEST_MEM off=0x%llX len=%zu failed (err=%lu)\n",
                    (unsigned long long)(guestOff + pos), chunk, GetLastError());
            free(pkt);
            return FALSE;
        }
        pos += chunk;
    }
    free(pkt);
    return TRUE;
}

static UINT8 *LoadEntireFile(const char *path, size_t *outLen) {
    HANDLE hf = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "ERROR: Cannot open %s (err=%lu)\n", path, GetLastError());
        return NULL;
    }
    LARGE_INTEGER fsz;
    if (!GetFileSizeEx(hf, &fsz) || fsz.QuadPart <= 0 || fsz.QuadPart > (128LL * 1024LL * 1024LL)) {
        CloseHandle(hf);
        fprintf(stderr, "ERROR: Invalid file size %lld for %s\n", (long long)fsz.QuadPart, path);
        return NULL;
    }
    size_t sz = (size_t)fsz.QuadPart;
    UINT8 *buf = (UINT8 *)HeapAlloc(GetProcessHeap(), 0, sz);
    if (!buf) {
        CloseHandle(hf);
        return NULL;
    }
    size_t got = 0;
    while (got < sz) {
        DWORD chunk = (sz - got > 0x01000000U) ? 0x01000000U : (DWORD)(sz - got);
        DWORD br = 0;
        if (!ReadFile(hf, buf + got, chunk, &br, NULL) || br == 0) {
            HeapFree(GetProcessHeap(), 0, buf);
            CloseHandle(hf);
            return NULL;
        }
        got += br;
    }
    CloseHandle(hf);
    *outLen = sz;
    return buf;
}

int main(int argc, char **argv) {
    const char *cmd = (argc >= 2) ? argv[1] : "info";
    HANDLE h = OpenVmmDevice();
    if (h == INVALID_HANDLE_VALUE) {
        return 1;
    }

    NP05J_GH_INFO_OUT info;
    if (!GetInfo(h, &info)) {
        fprintf(stderr, "ERROR: IOCTL_NP05J_GH_GET_INFO failed (err=%lu)\n", GetLastError());
        CloseHandle(h);
        return 2;
    }
    if (!info.HandoffValid) {
        if (TryPushUefiGrmhFallback(h)) {
            GetInfo(h, &info);
        }
    }

    if (strcmp(cmd, "info") == 0) {
        PrintInfo(&info);
        PrintResources(h);
        CloseHandle(h);
        return 0;
    }

    if (strcmp(cmd, "stop") == 0) {
        DWORD br = 0;
        DeviceIoControl(h, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);
        GetInfo(h, &info);
        PrintInfo(&info);
        CloseHandle(h);
        return 0;
    }

    if (strcmp(cmd, "stub") == 0) {
        DWORD waitMs = (argc >= 3) ? (DWORD)strtoul(argv[2], NULL, 0) : 2000U;
        NP05J_GH_PREPARE_REQ preq;
        NP05J_GH_PREPARE_OUT pout;
        DWORD br = 0;

        DeviceIoControl(h, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);

        memset(&preq, 0, sizeof(preq));
        preq.RamSize       = 0x00400000ULL; /* 4 MiB */
        preq.ImageOffset   = 0ULL;
        preq.ImageSize     = 0x00010000ULL;
        preq.DtbOffset     = 0x00010000ULL;
        preq.DtbRegionSize = 0x00010000ULL;
        preq.Flags         = NP05J_GH_BOOT_FLAG_EMBEDDED_DTB |
                             NP05J_GH_BOOT_FLAG_SHARE_VDEVS |
                             NP05J_GH_BOOT_FLAG_OPEN_CONSOLE |
                             NP05J_GH_BOOT_FLAG_START_VCPUS |
                             NP05J_GH_BOOT_FLAG_STUB_PAYLOAD;

        if (!DeviceIoControl(h, IOCTL_NP05J_GH_PREPARE_VM, &preq, sizeof(preq), &pout, sizeof(pout), &br, NULL)) {
            fprintf(stderr, "ERROR: PREPARE_VM failed (err=%lu)\n", GetLastError());
            CloseHandle(h);
            return 3;
        }
        printf("PREPARED stub VM: GuestRamPa=0x%llX Size=0x%llX VdevPa=0x%llX Dtb=%u B\n",
               (unsigned long long)pout.GuestRamPa, (unsigned long long)pout.GuestRamSize,
               (unsigned long long)pout.VdevBasePa, pout.DtbEmbeddedSize);

        if (!DeviceIoControl(h, IOCTL_NP05J_GH_START_VM, NULL, 0, NULL, 0, &br, NULL)) {
            fprintf(stderr, "ERROR: START_VM failed (err=%lu)\n", GetLastError());
            GetInfo(h, &info);
            PrintInfo(&info);
            CloseHandle(h);
            return 4;
        }
        printf("STARTED stub VM! Polling up to %lu ms for Guest EL1 HVC+PSCI_OFF...\n", waitMs);
        PrintResources(h);

        DWORD elapsed = 0;
        while (elapsed < waitMs) {
            DrainConsole(h);
            GetInfo(h, &info);
            if (info.VmExited) {
                printf("GUEST EXITED cleanly at %lu ms (ExitType=%u VmStatus=%u)!\n",
                       elapsed, info.LastExitType, info.LastVmStatus);
                break;
            }
            Sleep(50);
            elapsed += 50;
        }
        DrainConsole(h);
        GetInfo(h, &info);
        printf("--- Pre-Teardown Live State ---\n");
        PrintInfo(&info);

        DeviceIoControl(h, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);
        GetInfo(h, &info);
        printf("--- Post-Teardown State ---\n");
        PrintInfo(&info);
        CloseHandle(h);
        return 0;
    }

    if (strcmp(cmd, "boot") == 0 && argc >= 3) {
        const char *imgPath = argv[2];
        UINT64 ramMiB = (argc >= 4) ? strtoull(argv[3], NULL, 0) : 64ULL;
        DWORD runSec  = (argc >= 5) ? (DWORD)strtoul(argv[4], NULL, 0) : 8U;
        const char *dtbPath = (argc >= 6) ? argv[5] : NULL;

        size_t imgLen = 0;
        UINT8 *imgBuf = LoadEntireFile(imgPath, &imgLen);
        if (!imgBuf) {
            CloseHandle(h);
            return 5;
        }
        if (imgLen < 64U) {
            fprintf(stderr, "ERROR: Kernel image too small\n");
            HeapFree(GetProcessHeap(), 0, imgBuf);
            CloseHandle(h);
            return 5;
        }
        UINT64 textOff = 0, imgHdrSize = 0, imgFlags = 0;
        UINT32 magic = 0;
        memcpy(&textOff, imgBuf + 0x08, 8);
        memcpy(&imgHdrSize, imgBuf + 0x10, 8);
        memcpy(&imgFlags, imgBuf + 0x18, 8);
        memcpy(&magic, imgBuf + 0x38, 4);
        if (magic != ARM64_IMAGE_MAGIC || imgHdrSize == 0ULL) {
            fprintf(stderr, "ERROR: Invalid ARM64 Linux Image magic=0x%08X image_size=0x%llX\n",
                    magic, (unsigned long long)imgHdrSize);
            HeapFree(GetProcessHeap(), 0, imgBuf);
            CloseHandle(h);
            return 5;
        }
        if (imgHdrSize < (UINT64)imgLen) {
            imgHdrSize = ((UINT64)imgLen + 0xFFFFULL) & ~0xFFFFULL;
        }

        UINT64 dtbOff = 0x02000000ULL; /* 32 MiB (Phase-1 trustedvm.mdt PHDR[2]) */
        if ((textOff + imgHdrSize) > dtbOff) {
            dtbOff = ((textOff + imgHdrSize) + 0x1FFFFFULL) & ~0x1FFFFFULL;
        }
        UINT64 ramBytes = ramMiB * 1024ULL * 1024ULL;
        if (ramBytes < (dtbOff + 0x02000000ULL)) {
            ramBytes = ((dtbOff + 0x02000000ULL) + 0x1FFFFFULL) & ~0x1FFFFFULL;
        }

        printf("ARM64 Linux Image: %s (%zu B) text_off=0x%llX image_size=0x%llX flags=0x%llX\n",
               imgPath, imgLen, (unsigned long long)textOff, (unsigned long long)imgHdrSize, (unsigned long long)imgFlags);
        printf("Parcel Plan: RamSize=0x%llX (%llu MiB) DtbOffset=0x%llX RunSec=%lu\n",
               (unsigned long long)ramBytes, (unsigned long long)(ramBytes >> 20), (unsigned long long)dtbOff, runSec);

        DWORD br = 0;
        DeviceIoControl(h, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);

        NP05J_GH_PREPARE_REQ preq;
        NP05J_GH_PREPARE_OUT pout;
        memset(&preq, 0, sizeof(preq));
        preq.RamSize       = ramBytes;
        preq.ImageOffset   = textOff;
        preq.ImageSize     = imgHdrSize;
        preq.DtbOffset     = dtbOff;
        preq.DtbRegionSize = 0x00010000ULL;
        preq.Flags         = (dtbPath ? 0U : NP05J_GH_BOOT_FLAG_EMBEDDED_DTB) |
                             NP05J_GH_BOOT_FLAG_SHARE_VDEVS |
                             NP05J_GH_BOOT_FLAG_OPEN_CONSOLE |
                             NP05J_GH_BOOT_FLAG_START_VCPUS;

        if (!DeviceIoControl(h, IOCTL_NP05J_GH_PREPARE_VM, &preq, sizeof(preq), &pout, sizeof(pout), &br, NULL)) {
            fprintf(stderr, "ERROR: PREPARE_VM failed (err=%lu)\n", GetLastError());
            HeapFree(GetProcessHeap(), 0, imgBuf);
            CloseHandle(h);
            return 6;
        }
        printf("ALLOCATED GuestRamPa=0x%llX (%llu MiB) VdevPa=0x%llX\n",
               (unsigned long long)pout.GuestRamPa, (unsigned long long)(pout.GuestRamSize >> 20),
               (unsigned long long)pout.VdevBasePa);

        if (!WriteGuestBuffer(h, textOff, imgBuf, imgLen)) {
            HeapFree(GetProcessHeap(), 0, imgBuf);
            DeviceIoControl(h, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);
            CloseHandle(h);
            return 7;
        }
        HeapFree(GetProcessHeap(), 0, imgBuf);

        if (dtbPath) {
            size_t dtbLen = 0;
            UINT8 *dtbBuf = LoadEntireFile(dtbPath, &dtbLen);
            if (!dtbBuf || dtbLen > 0x10000U || !WriteGuestBuffer(h, dtbOff, dtbBuf, dtbLen)) {
                if (dtbBuf) HeapFree(GetProcessHeap(), 0, dtbBuf);
                DeviceIoControl(h, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);
                CloseHandle(h);
                return 7;
            }
            HeapFree(GetProcessHeap(), 0, dtbBuf);
            printf("Loaded custom DTB: %s (%zu B)\n", dtbPath, dtbLen);
        }

        if (!DeviceIoControl(h, IOCTL_NP05J_GH_START_VM, NULL, 0, NULL, 0, &br, NULL)) {
            fprintf(stderr, "ERROR: START_VM failed (err=%lu)\n", GetLastError());
            GetInfo(h, &info);
            PrintInfo(&info);
            CloseHandle(h);
            return 8;
        }

        printf("=== LINUX GUEST RUNNING ON GUNYAH EL2 (streaming hvc0 for %lu s) ===\n", runSec);
        PrintResources(h);
        fflush(stdout);

        DWORD elapsed = 0;
        DWORD limitMs = runSec * 1000U;
        while (elapsed < limitMs) {
            DrainConsole(h);
            GetInfo(h, &info);
            if (info.VmExited) {
                printf("\n[VMM] Guest VM exited at %lu ms (ExitType=%u VmStatus=%u)\n",
                       elapsed, info.LastExitType, info.LastVmStatus);
                break;
            }
            Sleep(100);
            elapsed += 100;
        }
        DrainConsole(h);
        printf("\n=== Pre-Teardown Telemetry ===\n");
        GetInfo(h, &info);
        PrintInfo(&info);

        DeviceIoControl(h, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);
        printf("=== Post-Teardown Telemetry ===\n");
        GetInfo(h, &info);
        PrintInfo(&info);
        CloseHandle(h);
        return 0;
    }

    fprintf(stderr, "Usage: np05j_gunyah_vmm.exe [info | stub [wait_ms] | boot <ImagePath> [RamMiB] [RunSec] [DtbPath] | stop]\n");
    CloseHandle(h);
    return 1;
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
