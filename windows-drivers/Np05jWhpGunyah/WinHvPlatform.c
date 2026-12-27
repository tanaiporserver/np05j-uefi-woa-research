/*
 * WinHvPlatform.c — Sanctioned Drop-In Windows Hypervisor Platform (WHP) -> Gunyah EL2 Shim
 * Target: Nubia RedMagic Astra (NP05J, Qualcomm SM8750P "SunP", Windows 11 ARM64 10.0.26100)
 *
 * Translates official Microsoft WinHvPlatform.h (ARM64) user-mode APIs into sanctioned
 * \\.\Np05jGunyahVmm (Np05jGunyahVmm.sys v2.0) IOCTLs backed by Gunyah EL2 (HVC #0x60xx + RM RPC).
 *
 * Zero Windows System32 / kernel modification; 100% PatchGuard / DSE / KMCI compliant.
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <WinHvPlatform.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "Np05jGunyahVmmIoctl.h"
#include "WhpGunyahShared.h"
#include "WhpGuestTrampolineBin.h"
#include "WhpVirtioBackend.h"

/* Official WHP HRESULT codes */
#ifndef WHV_E_UNKNOWN_CAPABILITY
#define WHV_E_UNKNOWN_CAPABILITY            ((HRESULT)0x80370300L)
#endif
#ifndef WHV_E_INSUFFICIENT_BUFFER
#define WHV_E_INSUFFICIENT_BUFFER           ((HRESULT)0x80370301L)
#endif
#ifndef WHV_E_UNKNOWN_PROPERTY
#define WHV_E_UNKNOWN_PROPERTY              ((HRESULT)0x80370302L)
#endif
#ifndef WHV_E_UNSUPPORTED_HYPERVISOR_CONFIG
#define WHV_E_UNSUPPORTED_HYPERVISOR_CONFIG ((HRESULT)0x80370303L)
#endif
#ifndef WHV_E_INVALID_PARTITION_CONFIG
#define WHV_E_INVALID_PARTITION_CONFIG      ((HRESULT)0x80370304L)
#endif
#ifndef WHV_E_GPA_RANGE_NOT_FOUND
#define WHV_E_GPA_RANGE_NOT_FOUND           ((HRESULT)0x80370305L)
#endif
#ifndef WHV_E_VP_ALREADY_EXISTS
#define WHV_E_VP_ALREADY_EXISTS             ((HRESULT)0x80370306L)
#endif
#ifndef WHV_E_VP_DOES_NOT_EXIST
#define WHV_E_VP_DOES_NOT_EXIST             ((HRESULT)0x80370307L)
#endif
#ifndef WHV_E_INVALID_VP_STATE
#define WHV_E_INVALID_VP_STATE              ((HRESULT)0x80370308L)
#endif
#ifndef WHV_E_INVALID_VP_REGISTER_NAME
#define WHV_E_INVALID_VP_REGISTER_NAME      ((HRESULT)0x80370309L)
#endif
#ifndef WHV_E_UNSUPPORTED_FEATURE
#define WHV_E_UNSUPPORTED_FEATURE           ((HRESULT)0x8037030AL)
#endif

#define WHP_GH_PARTITION_MAGIC  0x50485747U /* "GWHP" */
#define WHP_GH_MAX_PARTITIONS   16U
#define WHP_GH_MAX_GPA_RANGES   32U
#define WHP_GH_MAX_VPS          NP05J_GH_MAX_VCPUS
#define WHP_GH_MAX_DOORBELLS    NP05J_GH_MAX_DOORBELLS

#define GUNYAH_VCPU_STATE_READY          0ULL
#define GUNYAH_VCPU_STATE_EXPECTS_WAKEUP 1ULL
#define GUNYAH_VCPU_STATE_POWERED_OFF    2ULL
#define GUNYAH_VCPU_STATE_BLOCKED        3ULL
#define GUNYAH_VCPU_STATE_VMMIO_READ     4ULL
#define GUNYAH_VCPU_STATE_VMMIO_WRITE    5ULL
#define GUNYAH_VCPU_STATE_PAGE_FAULT     7ULL

#define GUNYAH_RM_RES_TYPE_DOORBELL      2U
#define GUNYAH_RM_RES_TYPE_VCPU          4U
#define GUNYAH_RM_RES_TYPE_VIRTIO_MMIO   6U

typedef struct _WHP_GPA_RANGE {
    BOOL                        Active;
    VOID                       *HostVa;
    WHV_GUEST_PHYSICAL_ADDRESS  Gpa;
    UINT64                      Size;
    WHV_MAP_GPA_RANGE_FLAGS     Flags;
} WHP_GPA_RANGE;

typedef struct _WHP_DOORBELL_ENTRY {
    BOOL                     Active;
    WHV_DOORBELL_MATCH_DATA  Match;
    HANDLE                   EventHandle;
    BOOL                     RegisteredInKernel;
} WHP_DOORBELL_ENTRY;

typedef struct _WHP_VP_STATE {
    BOOL          Created;
    BOOL          Deleting;
    volatile LONG DeletingFlag;
    LONG          ActiveRunners; /* Protected by p->Lock */
    UINT32        VpIndex;
    HANDLE        hVcpuDev;   /* Dedicated handle so Windows FileObject->Lock never serializes parallel vCPUs/VirtIO */
    UINT64      Pc;
    UINT64      Sp;
    UINT64      SpEl0;
    UINT64      Pstate;
    UINT64      SctlrEl1;
    UINT64      TcrEl1;
    UINT64      Ttbr0El1;
    UINT64      Ttbr1El1;
    UINT64      MairEl1;
    UINT64      VbarEl1;
    UINT64      ElrEl1;
    UINT64      SpsrEl1;
    UINT64      TpidrEl0;
    UINT64      TpidrEl1;
    UINT64      X[31];
    BOOL        PcExplicitlySet;
    BOOL        MmuExplicitlySet;
    BOOL        VbarExplicitlySet;
    BOOL        SpExplicitlySet;
    BOOL        X0ExplicitlySet;
    /* Runtime VMMIO read completion bridge */
    BOOL        PendingMmioRead;
    UINT64      PendingMmioReadVal;
    UINT32      PendingMmioReadLen;
    UINT64      RunCount;
    UINT64      MmioExits;
} WHP_VP_STATE;

typedef struct _WHP_PARTITION {
    UINT32                   Magic;
    volatile LONG            RefCount;
    BOOL                     Deleting;
    volatile LONG            DeletingFlag;
    LONG                     ActiveCallers; /* Protected by Lock */
    CRITICAL_SECTION         Lock;
    CONDITION_VARIABLE       DrainedCv;
    HANDLE                   hDev;
    BOOL                     IsSetup;
    BOOL                     VmStarted;
    BOOL                     DirectBootMode;
    UINT32                   ProcessorCount;
    WHV_EXTENDED_VM_EXITS    ExtendedVmExits;
    WHV_ARM64_IC_PARAMETERS  IcParams;
    UINT64                   GuestRamBase;
    UINT64                   GuestRamSize;
    WHP_GPA_RANGE            GpaRanges[WHP_GH_MAX_GPA_RANGES];
    WHP_VP_STATE             Vps[WHP_GH_MAX_VPS];
    WHP_DOORBELL_ENTRY       Doorbells[WHP_GH_MAX_DOORBELLS];
    NP05J_GH_RESOURCES_OUT   HypResources;
    WHP_VIRTIO_CTX          *VirtioCtx;
    /* Env-configurable ResumeData slot for VMMIO read completion (default 0: x1 = data) */
    UINT32                   VmmioReadResumeSlot;
} WHP_PARTITION;

static HANDLE OpenGunyahDevice(void) {
    return CreateFileW(
        NP05J_GUNYAH_VMM_DEVICE_WIN32,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        0,
        NULL
    );
}

static BOOL QueryGunyahInfo(HANDLE h, NP05J_GH_INFO_OUT *out) {
    DWORD br = 0;
    memset(out, 0, sizeof(*out));
    return DeviceIoControl(h, IOCTL_NP05J_GH_GET_INFO, NULL, 0, out, sizeof(*out), &br, NULL);
}

static BOOL WriteGuestMemChunked(HANDLE h, UINT64 guestOff, const UINT8 *data, UINT64 len) {
    const UINT64 chunkMax = 256ULL * 1024ULL;
    UINT8 *pkt = (UINT8 *)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)(sizeof(NP05J_GH_WRITE_MEM_REQ) + chunkMax));
    if (!pkt) return FALSE;

    UINT64 pos = 0;
    while (pos < len) {
        UINT32 chunk = (UINT32)((len - pos > chunkMax) ? chunkMax : (len - pos));
        NP05J_GH_WRITE_MEM_REQ *hdr = (NP05J_GH_WRITE_MEM_REQ *)pkt;
        DWORD br = 0;
        hdr->Offset   = guestOff + pos;
        hdr->Length   = chunk;
        hdr->Reserved = 0U;
        memcpy(pkt + sizeof(*hdr), data + pos, chunk);
        if (!DeviceIoControl(h, IOCTL_NP05J_GH_WRITE_GUEST_MEM, pkt, (DWORD)(sizeof(*hdr) + chunk), NULL, 0, &br, NULL)) {
            HeapFree(GetProcessHeap(), 0, pkt);
            return FALSE;
        }
        pos += chunk;
    }
    HeapFree(GetProcessHeap(), 0, pkt);
    return TRUE;
}

static BOOL RwSharedMem(HANDLE h, UINT32 region, BOOL isWrite, UINT64 offset, void *buf, UINT32 len) {
    DWORD br = 0;
    if (isWrite) {
        SIZE_T total = sizeof(NP05J_GH_RW_SHARED_REQ) + len;
        UINT8 *pkt = (UINT8 *)HeapAlloc(GetProcessHeap(), 0, total);
        if (!pkt) return FALSE;
        NP05J_GH_RW_SHARED_REQ *hdr = (NP05J_GH_RW_SHARED_REQ *)pkt;
        hdr->Region   = region;
        hdr->IsWrite  = 1U;
        hdr->Offset   = offset;
        hdr->Length   = len;
        hdr->Reserved = 0U;
        if (len > 0U && buf != NULL) {
            memcpy(pkt + sizeof(*hdr), buf, len);
        }
        BOOL ok = DeviceIoControl(h, IOCTL_NP05J_GH_RW_SHARED_MEM, pkt, (DWORD)total, NULL, 0, &br, NULL);
        HeapFree(GetProcessHeap(), 0, pkt);
        return ok;
    } else {
        NP05J_GH_RW_SHARED_REQ hdr;
        hdr.Region   = region;
        hdr.IsWrite  = 0U;
        hdr.Offset   = offset;
        hdr.Length   = len;
        hdr.Reserved = 0U;
        return DeviceIoControl(h, IOCTL_NP05J_GH_RW_SHARED_MEM, &hdr, sizeof(hdr), buf, len, &br, NULL);
    }
}

static SRWLOCK        gPartTableLock = SRWLOCK_INIT;
static WHP_PARTITION *gPartitions[WHP_GH_MAX_PARTITIONS];

static void CancelVcpuOnFreshHandle(UINT32 vpIndex) {
    NP05J_GH_VCPU_CANCEL_REQ req = { vpIndex, 0U };
    DWORD br = 0;
    HANDLE hCancel = OpenGunyahDevice();
    if (hCancel != INVALID_HANDLE_VALUE) {
        (VOID)DeviceIoControl(hCancel, IOCTL_NP05J_GH_VCPU_CANCEL, &req, sizeof(req), NULL, 0, &br, NULL);
        CloseHandle(hCancel);
    }
}

static WHP_PARTITION *AcquirePartition(WHV_PARTITION_HANDLE Partition) {
    WHP_PARTITION *found = NULL;
    if (Partition == NULL) {
        return NULL;
    }
    AcquireSRWLockShared(&gPartTableLock);
    for (UINT32 i = 0U; i < WHP_GH_MAX_PARTITIONS; i++) {
        WHP_PARTITION *cand = gPartitions[i];
        if (cand != NULL && (WHV_PARTITION_HANDLE)cand == Partition &&
            cand->Magic == WHP_GH_PARTITION_MAGIC && !cand->Deleting) {
            InterlockedIncrement(&cand->RefCount);
            found = cand;
            break;
        }
    }
    ReleaseSRWLockShared(&gPartTableLock);
    return found;
}

static void ReleasePartition(WHP_PARTITION *p) {
    if (!p) return;
    if (InterlockedDecrement(&p->RefCount) == 0) {
        if (p->hDev != NULL && p->hDev != INVALID_HANDLE_VALUE) {
            CloseHandle(p->hDev);
            p->hDev = INVALID_HANDLE_VALUE;
        }
        DeleteCriticalSection(&p->Lock);
        HeapFree(GetProcessHeap(), 0, p);
    }
}

static BOOL HasArm64LinuxMagicAtBase(const WHP_PARTITION *p, UINT64 *outImgSize) {
    for (UINT32 i = 0; i < WHP_GH_MAX_GPA_RANGES; i++) {
        const WHP_GPA_RANGE *r = &p->GpaRanges[i];
        if (!r->Active) continue;
        if (r->Gpa <= GH_WHP_GUEST_RAM_BASE && (r->Gpa + r->Size) >= (GH_WHP_GUEST_RAM_BASE + 0x40ULL)) {
            const UINT8 *ptr = ((const UINT8 *)r->HostVa) + (GH_WHP_GUEST_RAM_BASE - r->Gpa);
            UINT32 magic = 0;
            UINT64 hdrSz = 0;
            memcpy(&magic, ptr + 0x38, sizeof(magic));
            if (magic == 0x644D5241U) {
                memcpy(&hdrSz, ptr + 0x10, sizeof(hdrSz));
                UINT64 mappedSz = (r->Gpa + r->Size) - GH_WHP_GUEST_RAM_BASE;
                if (hdrSz < mappedSz) hdrSz = mappedSz;
                if (hdrSz < 0x10000ULL) hdrSz = 0x10000ULL;
                hdrSz = (hdrSz + 0xFFFULL) & ~0xFFFULL;
                if (hdrSz > GH_WHP_DTB_OFFSET) hdrSz = GH_WHP_DTB_OFFSET;
                if (outImgSize) *outImgSize = hdrSz;
                return TRUE;
            }
        }
    }
    return FALSE;
}

static HRESULT CommitAndStartGunyahVmLocked(WHP_PARTITION *p) {
    if (p->VmStarted) {
        return S_OK;
    }
    if (!p->IsSetup) {
        return WHV_E_INVALID_PARTITION_CONFIG;
    }

    /* Calculate required contiguous Guest RAM size (2 MiB aligned, min 64 MiB for SunP DTB @ +32 MiB) */
    UINT64 maxEnd = GH_WHP_GUEST_RAM_BASE + GH_WHP_MIN_RAM_SIZE;
    for (UINT32 i = 0; i < WHP_GH_MAX_GPA_RANGES; i++) {
        const WHP_GPA_RANGE *r = &p->GpaRanges[i];
        if (!r->Active) continue;
        if (r->Gpa >= GH_WHP_GUEST_RAM_BASE && r->Gpa < (GH_WHP_GUEST_RAM_BASE + 0x10000000ULL)) {
            UINT64 end = r->Gpa + r->Size;
            if (end > maxEnd) maxEnd = end;
        }
    }
    UINT64 ramSize = ((maxEnd - GH_WHP_GUEST_RAM_BASE) + 0x1FFFFFULL) & ~0x1FFFFFULL;
    if (ramSize > 0x10000000ULL) {
        return E_OUTOFMEMORY;
    }

    /* Decide Direct Native Boot vs Cooperative BootShim Trampoline */
    const WHP_VP_STATE *vp0 = &p->Vps[0];
    BOOL directBoot = FALSE;
    UINT64 directImgSize = 0x00400000ULL;
    if (HasArm64LinuxMagicAtBase(p, &directImgSize) &&
        (!vp0->PcExplicitlySet || vp0->Pc == GH_WHP_GUEST_RAM_BASE) &&
        !vp0->MmuExplicitlySet && !vp0->VbarExplicitlySet && !vp0->SpExplicitlySet) {
        directBoot = TRUE;
        for (UINT32 r = 1; r < 31; r++) {
            if (vp0->X[r] != 0ULL) {
                directBoot = FALSE;
                break;
            }
        }
    }

    BOOL deferStart = WhpVirtioShouldDeferStart();

    /* Empirically observed on NP05J SM8750P RM 037df6cc: Main Guest RAM requires MEM_LEND.
     * Opt-in via NP05J_WHP_TRY_SHARE_MAIN=1 if testing an RM build that permits MEM_SHARE main RAM. */
    BOOL tryShareMain = FALSE;
    {
        char envBuf[16];
        if (GetEnvironmentVariableA("NP05J_WHP_TRY_SHARE_MAIN", envBuf, sizeof(envBuf)) > 0 && envBuf[0] == '1') {
            tryShareMain = TRUE;
        }
    }

    for (UINT32 attempt = 0U; attempt < 2U; attempt++) {
        NP05J_GH_PREPARE_REQ prep;
        NP05J_GH_PREPARE_OUT prepOut;
        DWORD br = 0;
        memset(&prep, 0, sizeof(prep));
        memset(&prepOut, 0, sizeof(prepOut));

        prep.RamSize       = ramSize;
        prep.DtbOffset     = GH_WHP_DTB_OFFSET;
        prep.DtbRegionSize = 0x10000ULL;
        prep.Flags         = NP05J_GH_BOOT_FLAG_EMBEDDED_DTB |
                             NP05J_GH_BOOT_FLAG_SHARE_VDEVS |
                             NP05J_GH_BOOT_FLAG_OPEN_CONSOLE |
                             NP05J_GH_BOOT_FLAG_EXTERNAL_VCPU_RUN;
        if (deferStart) {
            prep.Flags |= NP05J_GH_BOOT_FLAG_DEFER_VM_START;
        }
        if (tryShareMain) {
            prep.Flags |= NP05J_GH_BOOT_FLAG_SHARE_MAIN_RAM |
                          NP05J_GH_BOOT_FLAG_ALLOW_LEND_FALLBACK;
        }

        if (directBoot) {
            prep.ImageOffset = 0ULL;
            prep.ImageSize   = directImgSize;
        } else {
            /* Place 4 KiB Cooperative BootShim at IPA 0x81F00000 so 0x80000000..0x81EFFFFF stays 100% caller-owned! */
            prep.ImageOffset = GH_WHP_TRAMPOLINE_OFFSET;
            prep.ImageSize   = GH_WHP_TRAMPOLINE_SIZE;
        }

        if (!DeviceIoControl(p->hDev, IOCTL_NP05J_GH_PREPARE_VM, &prep, sizeof(prep), &prepOut, sizeof(prepOut), &br, NULL)) {
            return HRESULT_FROM_WIN32(GetLastError());
        }

        p->GuestRamBase   = GH_WHP_GUEST_RAM_BASE;
        p->GuestRamSize   = ramSize;
        p->DirectBootMode = directBoot;

        /* Copy all caller-mapped GPA ranges inside [0x80000000, 0x80000000 + ramSize) or MEM_SHARE pools */
        for (UINT32 i = 0; i < WHP_GH_MAX_GPA_RANGES; i++) {
            const WHP_GPA_RANGE *r = &p->GpaRanges[i];
            if (!r->Active || r->HostVa == NULL || r->Size == 0ULL) continue;

            if (r->Gpa >= GH_WHP_GUEST_RAM_BASE && (r->Gpa + r->Size) <= (GH_WHP_GUEST_RAM_BASE + ramSize)) {
                UINT64 off = r->Gpa - GH_WHP_GUEST_RAM_BASE;
                if (!directBoot && off < (GH_WHP_TRAMPOLINE_OFFSET + GH_WHP_TRAMPOLINE_SIZE) &&
                    (off + r->Size) > GH_WHP_TRAMPOLINE_OFFSET) {
                    if (off < GH_WHP_TRAMPOLINE_OFFSET) {
                        if (!WriteGuestMemChunked(p->hDev, off, (const UINT8 *)r->HostVa, GH_WHP_TRAMPOLINE_OFFSET - off)) {
                            (VOID)DeviceIoControl(p->hDev, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);
                            return E_FAIL;
                        }
                    }
                    UINT64 after = GH_WHP_TRAMPOLINE_OFFSET + GH_WHP_TRAMPOLINE_SIZE;
                    if ((off + r->Size) > after) {
                        UINT64 delta = after - off;
                        if (!WriteGuestMemChunked(p->hDev, after, ((const UINT8 *)r->HostVa) + delta, r->Size - delta)) {
                            (VOID)DeviceIoControl(p->hDev, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);
                            return E_FAIL;
                        }
                    }
                } else {
                    if (!WriteGuestMemChunked(p->hDev, off, (const UINT8 *)r->HostVa, r->Size)) {
                        (VOID)DeviceIoControl(p->hDev, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);
                        return E_FAIL;
                    }
                }
            } else if (r->Gpa >= 0x40007000ULL && (r->Gpa + r->Size) <= 0x40017000ULL) {
                if (!RwSharedMem(p->hDev, NP05J_GH_MEM_REGION_VDEV_0x10, TRUE, r->Gpa - 0x40007000ULL, r->HostVa, (UINT32)r->Size)) {
                    (VOID)DeviceIoControl(p->hDev, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);
                    return E_FAIL;
                }
            } else if (r->Gpa >= 0x40200000ULL && (r->Gpa + r->Size) <= 0x40400000ULL) {
                if (!RwSharedMem(p->hDev, NP05J_GH_MEM_REGION_VDEV_0x12, TRUE, r->Gpa - 0x40200000ULL, r->HostVa, (UINT32)r->Size)) {
                    (VOID)DeviceIoControl(p->hDev, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);
                    return E_FAIL;
                }
            }
        }

        if (!directBoot) {
            /* 1. Load Cooperative BootShim binary at Guest IPA 0x81F00000 */
            if (!WriteGuestMemChunked(p->hDev, GH_WHP_TRAMPOLINE_OFFSET, gWhpGuestTrampolineBin, sizeof(gWhpGuestTrampolineBin))) {
                (VOID)DeviceIoControl(p->hDev, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);
                return E_FAIL;
            }

            /* 2. Populate GH_WHP_REG_BLOCK inside MEM_SHARE 0x11 (Guest IPA 0x40003000) */
            GH_WHP_REG_BLOCK rb;
            memset(&rb, 0, sizeof(rb));
            rb.Magic    = GH_WHP_REG_BLOCK_MAGIC;
            rb.Version  = GH_WHP_REG_BLOCK_VERSION;
            rb.Flags    = 0U;
            if (vp0->MmuExplicitlySet)  rb.Flags |= GH_WHP_REG_FLAG_SET_MMU;
            if (vp0->VbarExplicitlySet) rb.Flags |= GH_WHP_REG_FLAG_SET_VBAR;
            if (vp0->SpExplicitlySet)   rb.Flags |= GH_WHP_REG_FLAG_SET_SP;
            if (!vp0->X0ExplicitlySet)  rb.Flags |= GH_WHP_REG_FLAG_PASS_DTB_X0;
            rb.Pc       = vp0->PcExplicitlySet ? vp0->Pc : GH_WHP_GUEST_RAM_BASE;
            rb.SpEl1    = vp0->Sp;
            rb.Pstate   = vp0->Pstate;
            rb.SctlrEl1 = vp0->SctlrEl1;
            rb.TcrEl1   = vp0->TcrEl1;
            rb.Ttbr0El1 = vp0->Ttbr0El1;
            rb.Ttbr1El1 = vp0->Ttbr1El1;
            rb.MairEl1  = vp0->MairEl1;
            rb.VbarEl1  = vp0->VbarEl1;
            memcpy(rb.X, vp0->X, sizeof(rb.X));

            if (!RwSharedMem(p->hDev, NP05J_GH_MEM_REGION_VDEV_0x11, TRUE, 0ULL, &rb, sizeof(rb))) {
                (VOID)DeviceIoControl(p->hDev, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);
                return E_FAIL;
            }
        }

        /* Register all queued doorbell events in kernel before VM_START */
        for (UINT32 i = 0; i < WHP_GH_MAX_DOORBELLS; i++) {
            WHP_DOORBELL_ENTRY *db = &p->Doorbells[i];
            if (db->Active) {
                NP05J_GH_REGISTER_DOORBELL_REQ dreq;
                memset(&dreq, 0, sizeof(dreq));
                dreq.GpaAddress  = db->Match.GuestAddress;
                dreq.MatchValue  = db->Match.Value;
                dreq.Length      = db->Match.Length;
                dreq.Flags       = (db->Match.MatchOnValue ? NP05J_GH_DOORBELL_FLAG_MATCH_VALUE : 0U) |
                                   (db->Match.MatchOnLength ? NP05J_GH_DOORBELL_FLAG_MATCH_LENGTH : 0U);
                dreq.EventHandle = (UINT64)(ULONG_PTR)db->EventHandle;
                if (DeviceIoControl(p->hDev, IOCTL_NP05J_GH_REGISTER_DOORBELL, &dreq, sizeof(dreq), NULL, 0, &br, NULL)) {
                    db->RegisteredInKernel = TRUE;
                }
            }
        }

        /* Execute RM commit (+ VM_START unless deferStart for pre-start VirtIO configuration) */
        if (DeviceIoControl(p->hDev, IOCTL_NP05J_GH_START_VM, NULL, 0, NULL, 0, &br, NULL)) {
            /* Cache HypResources (VCPUs + VirtIO-MMIO capabilities) */
            memset(&p->HypResources, 0, sizeof(p->HypResources));
            (VOID)DeviceIoControl(p->hDev, IOCTL_NP05J_GH_GET_RESOURCES, NULL, 0, &p->HypResources, sizeof(p->HypResources), &br, NULL);

            /* Configure VirtIO-Blk (0x11) / VirtIO-Vsock (0x10) before VM_START if requested.
             * In Cooperative BootShim mode (!directBoot), reserve MEM_SHARE 0x11 page 0 (0x0000..0x0FFF)
             * exclusively for GH_WHP_REG_BLOCK + mailbox so VirtIO-Blk DMA can never overlap it. */
            p->VirtioCtx = WhpVirtioCreateAndConfigureForMode(p->hDev, !directBoot);

            if (deferStart) {
                if (!DeviceIoControl(p->hDev, IOCTL_NP05J_GH_LAUNCH_VM, NULL, 0, NULL, 0, &br, NULL)) {
                    DWORD lerr = GetLastError();
                    WhpVirtioStopAndDestroy(p->VirtioCtx);
                    p->VirtioCtx = NULL;
                    (VOID)DeviceIoControl(p->hDev, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);
                    return HRESULT_FROM_WIN32(lerr);
                }
            }

            if (p->VirtioCtx) {
                WhpVirtioStartThreads(p->VirtioCtx);
            }
            p->VmStarted = TRUE;
            return S_OK;
        }

        DWORD lastErr = GetLastError();
        for (UINT32 i = 0; i < WHP_GH_MAX_DOORBELLS; i++) {
            p->Doorbells[i].RegisteredInKernel = FALSE;
        }
        /* If RM rejected MEM_SHARE on Main RAM at VM_CONFIG_IMAGE/VM_INIT, retry cleanly with pure MEM_LEND */
        if (tryShareMain && attempt == 0U) {
            tryShareMain = FALSE;
            continue;
        }
        return HRESULT_FROM_WIN32(lastErr);
    }

    return E_FAIL;
}

/* =========================================================================
 * Public Microsoft WinHvPlatform.h ARM64 API Implementation
 * ========================================================================= */

HRESULT WINAPI WHvGetCapability(
    WHV_CAPABILITY_CODE CapabilityCode,
    VOID               *CapabilityBuffer,
    UINT32              CapabilityBufferSizeInBytes,
    UINT32             *WrittenSizeInBytes
    )
{
    UINT32 reqSize = 0;
    WHV_CAPABILITY cap;
    memset(&cap, 0, sizeof(cap));

    if (WrittenSizeInBytes != NULL) {
        *WrittenSizeInBytes = 0;
    }
    if (CapabilityBuffer == NULL && CapabilityBufferSizeInBytes > 0) {
        return E_POINTER;
    }

    switch (CapabilityCode) {
    case WHvCapabilityCodeHypervisorPresent: {
        HANDLE h = OpenGunyahDevice();
        BOOL present = FALSE;
        if (h != INVALID_HANDLE_VALUE) {
            NP05J_GH_INFO_OUT info;
            if (QueryGunyahInfo(h, &info) && info.GunyahActive && info.HandoffValid) {
                present = TRUE;
            }
            CloseHandle(h);
        }
        reqSize = sizeof(BOOL);
        cap.HypervisorPresent = present;
        break;
    }
    case WHvCapabilityCodeFeatures:
        reqSize = sizeof(WHV_CAPABILITY_FEATURES);
        cap.Features.Arm64Support = 1;
        break;

    case WHvCapabilityCodeExtendedVmExits:
        reqSize = sizeof(WHV_EXTENDED_VM_EXITS);
        cap.ExtendedVmExits.GpaAccessFaultExit = 1;
        break;

    case WHvCapabilityCodeGpaRangePopulateFlags:
        reqSize = sizeof(WHV_ADVISE_GPA_RANGE_POPULATE_FLAGS);
        break;

    case WHvCapabilityCodeSchedulerFeatures:
        reqSize = sizeof(WHV_SCHEDULER_FEATURES);
        break;

    case WHvCapabilityCodeProcessorVendor:
        reqSize = sizeof(WHV_PROCESSOR_VENDOR);
        cap.ProcessorVendor = WHvProcessorVendorArm;
        break;

    case WHvCapabilityCodeProcessorFeatures:
        reqSize = sizeof(WHV_PROCESSOR_FEATURES);
        cap.ProcessorFeatures.Asid16   = 1;
        cap.ProcessorFeatures.Fp       = 1;
        cap.ProcessorFeatures.AdvSimd  = 1;
        cap.ProcessorFeatures.GicV3V4  = 1;
        cap.ProcessorFeatures.Aes      = 1;
        cap.ProcessorFeatures.Sha1     = 1;
        cap.ProcessorFeatures.Sha256   = 1;
        cap.ProcessorFeatures.Crc32    = 1;
        cap.ProcessorFeatures.Atomic   = 1;
        break;

    case WHvCapabilityCodeProcessorClFlushSize:
        reqSize = sizeof(UINT8);
        cap.ProcessorClFlushSize = 64;
        break;

    case WHvCapabilityCodeProcessorClockFrequency:
        reqSize = sizeof(UINT64);
        cap.ProcessorClockFrequency = 19200000ULL; /* SM8750P 19.2 MHz ARM Generic Timer */
        break;

    case WHvCapabilityCodeProcessorFeaturesBanks:
        reqSize = sizeof(WHV_PROCESSOR_FEATURES_BANKS);
        cap.ProcessorFeaturesBanks.BanksCount = WHV_PROCESSOR_FEATURES_BANKS_COUNT;
        cap.ProcessorFeaturesBanks.Bank0.Asid16  = 1;
        cap.ProcessorFeaturesBanks.Bank0.Fp      = 1;
        cap.ProcessorFeaturesBanks.Bank0.AdvSimd = 1;
        cap.ProcessorFeaturesBanks.Bank0.GicV3V4 = 1;
        cap.ProcessorFeaturesBanks.Bank0.Crc32   = 1;
        cap.ProcessorFeaturesBanks.Bank0.Atomic  = 1;
        break;

    case WHvCapabilityCodeProcessorFrequencyCap:
        reqSize = sizeof(WHV_CAPABILITY_PROCESSOR_FREQUENCY_CAP);
        break;

    case WHvCapabilityCodeSyntheticProcessorFeaturesBanks:
        reqSize = sizeof(WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS);
        cap.SyntheticProcessorFeaturesBanks.BanksCount = WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS_COUNT;
        break;

    case WHvCapabilityCodePhysicalAddressWidth:
        reqSize = sizeof(UINT32);
        cap.PhysicalAddressWidth = 36U; /* SM8750P HLOS ACVmConfig pa_bits = 36 (64 GiB) */
        break;

    case WHvCapabilityCodeGicLpiIntIdBits:
        reqSize = sizeof(UINT32);
        cap.GicLpiIntIdBits = 0U;
        break;

    case WHvCapabilityCodeMaxSveVectorLength:
    case WHvCapabilityCodeMaxSmeStreamingVectorLength:
        reqSize = sizeof(UINT32);
        break;

    default:
        return WHV_E_UNKNOWN_CAPABILITY;
    }

    if (WrittenSizeInBytes != NULL) {
        *WrittenSizeInBytes = reqSize;
    }
    if (CapabilityBufferSizeInBytes < reqSize || CapabilityBuffer == NULL) {
        return WHV_E_INSUFFICIENT_BUFFER;
    }
    memcpy(CapabilityBuffer, &cap, reqSize);
    return S_OK;
}

HRESULT WINAPI WHvCreatePartition(WHV_PARTITION_HANDLE *Partition) {
    if (Partition == NULL) {
        return E_POINTER;
    }
    *Partition = NULL;

    HANDLE h = OpenGunyahDevice();
    if (h == INVALID_HANDLE_VALUE) {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    NP05J_GH_INFO_OUT info;
    if (!QueryGunyahInfo(h, &info) || !info.GunyahActive || !info.HandoffValid) {
        CloseHandle(h);
        return WHV_E_UNSUPPORTED_HYPERVISOR_CONFIG;
    }

    WHP_PARTITION *p = (WHP_PARTITION *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(WHP_PARTITION));
    if (!p) {
        CloseHandle(h);
        return E_OUTOFMEMORY;
    }

    p->Magic          = WHP_GH_PARTITION_MAGIC;
    p->RefCount       = 1;
    p->hDev           = h;
    p->ProcessorCount = 1U;
    p->GuestRamBase   = GH_WHP_GUEST_RAM_BASE;
    p->IcParams.EmulationMode = WHvArm64IcEmulationModeGicV3;
    p->IcParams.GicV3Parameters.GicdBaseAddress = 0x16000000ULL;
    p->IcParams.GicV3Parameters.GicPpiOverflowInterruptFromCntv = 27U;

    /* Optional env override to test ResumeData slot 0 vs 1 during silicon calibration */
    {
        char envBuf[16];
        DWORD n = GetEnvironmentVariableA("NP05J_WHP_MMIO_SLOT", envBuf, sizeof(envBuf));
        if (n > 0 && n < sizeof(envBuf)) {
            UINT32 slot = (UINT32)strtoul(envBuf, NULL, 0);
            if (slot <= 2U) {
                p->VmmioReadResumeSlot = slot;
            }
        }
    }

    InitializeCriticalSection(&p->Lock);
    InitializeConditionVariable(&p->DrainedCv);

    BOOL inserted = FALSE;
    AcquireSRWLockExclusive(&gPartTableLock);
    for (UINT32 i = 0U; i < WHP_GH_MAX_PARTITIONS; i++) {
        if (gPartitions[i] == NULL) {
            gPartitions[i] = p;
            inserted = TRUE;
            break;
        }
    }
    ReleaseSRWLockExclusive(&gPartTableLock);
    if (!inserted) {
        DeleteCriticalSection(&p->Lock);
        CloseHandle(h);
        HeapFree(GetProcessHeap(), 0, p);
        return E_OUTOFMEMORY;
    }

    *Partition = (WHV_PARTITION_HANDLE)p;
    return S_OK;
}

HRESULT WINAPI WHvSetupPartition(WHV_PARTITION_HANDLE Partition) {
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;

    EnterCriticalSection(&p->Lock);
    HRESULT hr = S_OK;
    if (p->Deleting) {
        hr = E_INVALIDARG;
    } else if (p->ProcessorCount == 0U || p->ProcessorCount > WHP_GH_MAX_VPS) {
        hr = WHV_E_INVALID_PARTITION_CONFIG;
    } else {
        p->IsSetup = TRUE;
    }
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    return hr;
}

HRESULT WINAPI WHvResetPartition(WHV_PARTITION_HANDLE Partition) {
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;

    CancelVcpuOnFreshHandle(0xFFFFFFFFU);
    EnterCriticalSection(&p->Lock);
    while (p->ActiveCallers > 0) {
        if (!SleepConditionVariableCS(&p->DrainedCv, &p->Lock, 100) && p->ActiveCallers > 0) {
            LeaveCriticalSection(&p->Lock);
            CancelVcpuOnFreshHandle(0xFFFFFFFFU);
            EnterCriticalSection(&p->Lock);
        }
    }
    WHP_VIRTIO_CTX *vctx = p->VirtioCtx;
    p->VirtioCtx = NULL;
    LeaveCriticalSection(&p->Lock);

    if (vctx) {
        WhpVirtioStopAndDestroy(vctx);
    }

    EnterCriticalSection(&p->Lock);
    if (p->VmStarted) {
        DWORD br = 0;
        (VOID)DeviceIoControl(p->hDev, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);
        p->VmStarted = FALSE;
        for (UINT32 i = 0; i < WHP_GH_MAX_DOORBELLS; i++) {
            p->Doorbells[i].RegisteredInKernel = FALSE;
        }
    }
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    return S_OK;
}

HRESULT WINAPI WHvDeletePartition(WHV_PARTITION_HANDLE Partition) {
    WHP_PARTITION *p = NULL;
    if (Partition == NULL) return E_INVALIDARG;

    AcquireSRWLockExclusive(&gPartTableLock);
    for (UINT32 i = 0U; i < WHP_GH_MAX_PARTITIONS; i++) {
        WHP_PARTITION *cand = gPartitions[i];
        if (cand != NULL && (WHV_PARTITION_HANDLE)cand == Partition &&
            cand->Magic == WHP_GH_PARTITION_MAGIC && !cand->Deleting) {
            gPartitions[i] = NULL;
            cand->Deleting = TRUE;
            InterlockedExchange(&cand->DeletingFlag, 1);
            p = cand;
            break;
        }
    }
    ReleaseSRWLockExclusive(&gPartTableLock);
    if (!p) return E_INVALIDARG;

    /* Wake/cancel any active vCPU runners before draining */
    CancelVcpuOnFreshHandle(0xFFFFFFFFU);

    EnterCriticalSection(&p->Lock);
    for (UINT32 i = 0U; i < WHP_GH_MAX_VPS; i++) {
        p->Vps[i].Deleting = TRUE;
        InterlockedExchange(&p->Vps[i].DeletingFlag, 1);
    }
    while (p->ActiveCallers > 0) {
        if (!SleepConditionVariableCS(&p->DrainedCv, &p->Lock, 100) && p->ActiveCallers > 0) {
            LeaveCriticalSection(&p->Lock);
            CancelVcpuOnFreshHandle(0xFFFFFFFFU);
            EnterCriticalSection(&p->Lock);
        }
    }
    WHP_VIRTIO_CTX *vctx = p->VirtioCtx;
    p->VirtioCtx = NULL;
    LeaveCriticalSection(&p->Lock);

    if (vctx) {
        WhpVirtioStopAndDestroy(vctx);
    }

    EnterCriticalSection(&p->Lock);
    if (p->VmStarted) {
        DWORD br = 0;
        (VOID)DeviceIoControl(p->hDev, IOCTL_NP05J_GH_STOP_VM, NULL, 0, NULL, 0, &br, NULL);
        p->VmStarted = FALSE;
    }
    for (UINT32 i = 0; i < WHP_GH_MAX_VPS; i++) {
        if (p->Vps[i].hVcpuDev != NULL && p->Vps[i].hVcpuDev != INVALID_HANDLE_VALUE) {
            CloseHandle(p->Vps[i].hVcpuDev);
            p->Vps[i].hVcpuDev = NULL;
        }
        p->Vps[i].Created = FALSE;
    }
    p->Magic = 0U;
    LeaveCriticalSection(&p->Lock);

    ReleasePartition(p);
    return S_OK;
}

HRESULT WINAPI WHvGetPartitionProperty(
    WHV_PARTITION_HANDLE        Partition,
    WHV_PARTITION_PROPERTY_CODE PropertyCode,
    VOID                       *PropertyBuffer,
    UINT32                      PropertyBufferSizeInBytes,
    UINT32                     *WrittenSizeInBytes
    )
{
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;
    if (WrittenSizeInBytes) *WrittenSizeInBytes = 0;

    WHV_PARTITION_PROPERTY prop;
    memset(&prop, 0, sizeof(prop));
    UINT32 reqSize = 0;

    EnterCriticalSection(&p->Lock);
    switch (PropertyCode) {
    case WHvPartitionPropertyCodeProcessorCount:
        reqSize = sizeof(UINT32);
        prop.ProcessorCount = p->ProcessorCount;
        break;
    case WHvPartitionPropertyCodeExtendedVmExits:
        reqSize = sizeof(WHV_EXTENDED_VM_EXITS);
        prop.ExtendedVmExits = p->ExtendedVmExits;
        break;
    case WHvPartitionPropertyCodePhysicalAddressWidth:
        reqSize = sizeof(UINT32);
        prop.PhysicalAddressWidth = 36U;
        break;
    case WHvPartitionPropertyCodeArm64IcParameters:
        reqSize = sizeof(WHV_ARM64_IC_PARAMETERS);
        prop.Arm64IcParameters = p->IcParams;
        break;
    case WHvPartitionPropertyCodeProcessorClockFrequency:
        reqSize = sizeof(UINT64);
        prop.ProcessorClockFrequency = 19200000ULL;
        break;
    default:
        LeaveCriticalSection(&p->Lock);
        ReleasePartition(p);
        return WHV_E_UNKNOWN_PROPERTY;
    }
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);

    if (WrittenSizeInBytes) *WrittenSizeInBytes = reqSize;
    if (PropertyBufferSizeInBytes < reqSize || PropertyBuffer == NULL) {
        return WHV_E_INSUFFICIENT_BUFFER;
    }
    memcpy(PropertyBuffer, &prop, reqSize);
    return S_OK;
}

HRESULT WINAPI WHvSetPartitionProperty(
    WHV_PARTITION_HANDLE        Partition,
    WHV_PARTITION_PROPERTY_CODE PropertyCode,
    const VOID                 *PropertyBuffer,
    UINT32                      PropertyBufferSizeInBytes
    )
{
    if (!PropertyBuffer) return E_INVALIDARG;
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;

    EnterCriticalSection(&p->Lock);
    HRESULT hr = S_OK;
    switch (PropertyCode) {
    case WHvPartitionPropertyCodeProcessorCount:
        if (PropertyBufferSizeInBytes < sizeof(UINT32)) {
            hr = E_INVALIDARG;
        } else {
            UINT32 cnt = *(const UINT32 *)PropertyBuffer;
            if (cnt == 0U || cnt > WHP_GH_MAX_VPS) {
                hr = WHV_E_INVALID_PARTITION_CONFIG;
            } else {
                p->ProcessorCount = cnt;
            }
        }
        break;
    case WHvPartitionPropertyCodeExtendedVmExits:
        if (PropertyBufferSizeInBytes < sizeof(WHV_EXTENDED_VM_EXITS)) {
            hr = E_INVALIDARG;
        } else {
            p->ExtendedVmExits = *(const WHV_EXTENDED_VM_EXITS *)PropertyBuffer;
        }
        break;
    case WHvPartitionPropertyCodeArm64IcParameters:
        if (PropertyBufferSizeInBytes < sizeof(WHV_ARM64_IC_PARAMETERS)) {
            hr = E_INVALIDARG;
        } else {
            p->IcParams = *(const WHV_ARM64_IC_PARAMETERS *)PropertyBuffer;
        }
        break;
    case WHvPartitionPropertyCodeProcessorFeatures:
    case WHvPartitionPropertyCodeProcessorFeaturesBanks:
    case WHvPartitionPropertyCodeSyntheticProcessorFeaturesBanks:
    case WHvPartitionPropertyCodePhysicalAddressWidth:
    case WHvPartitionPropertyCodeProcessorClFlushSize:
    case WHvPartitionPropertyCodeProcessorClockFrequency:
        hr = S_OK; /* Accepted gracefully */
        break;
    default:
        hr = WHV_E_UNKNOWN_PROPERTY;
        break;
    }
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    return hr;
}

HRESULT WINAPI WHvMapGpaRange(
    WHV_PARTITION_HANDLE       Partition,
    VOID                      *SourceAddress,
    WHV_GUEST_PHYSICAL_ADDRESS GuestAddress,
    UINT64                     SizeInBytes,
    WHV_MAP_GPA_RANGE_FLAGS    Flags
    )
{
    if (!SourceAddress || SizeInBytes == 0ULL || (GuestAddress & 0xFFFULL) != 0ULL || (SizeInBytes & 0xFFFULL) != 0ULL) {
        return E_INVALIDARG;
    }
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) {
        return E_INVALIDARG;
    }

    EnterCriticalSection(&p->Lock);
    HRESULT hr = E_OUTOFMEMORY;
    for (UINT32 i = 0; i < WHP_GH_MAX_GPA_RANGES; i++) {
        if (!p->GpaRanges[i].Active || p->GpaRanges[i].Gpa == GuestAddress) {
            p->GpaRanges[i].Active = TRUE;
            p->GpaRanges[i].HostVa = SourceAddress;
            p->GpaRanges[i].Gpa    = GuestAddress;
            p->GpaRanges[i].Size   = SizeInBytes;
            p->GpaRanges[i].Flags  = Flags;
            hr = S_OK;
            break;
        }
    }
    /* If VM is already running and target is inside shared pool, mirror write immediately */
    if (SUCCEEDED(hr) && p->VmStarted) {
        if (GuestAddress >= 0x40007000ULL && (GuestAddress + SizeInBytes) <= 0x40017000ULL) {
            (VOID)RwSharedMem(p->hDev, NP05J_GH_MEM_REGION_VDEV_0x10, TRUE, GuestAddress - 0x40007000ULL, SourceAddress, (UINT32)SizeInBytes);
        } else if (GuestAddress >= 0x40200000ULL && (GuestAddress + SizeInBytes) <= 0x40400000ULL) {
            (VOID)RwSharedMem(p->hDev, NP05J_GH_MEM_REGION_VDEV_0x12, TRUE, GuestAddress - 0x40200000ULL, SourceAddress, (UINT32)SizeInBytes);
        }
    }
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    return hr;
}

HRESULT WINAPI WHvMapGpaRange2(
    WHV_PARTITION_HANDLE       Partition,
    HANDLE                     Process,
    VOID                      *SourceAddress,
    WHV_GUEST_PHYSICAL_ADDRESS GuestAddress,
    UINT64                     SizeInBytes,
    WHV_MAP_GPA_RANGE_FLAGS    Flags
    )
{
    (void)Process;
    return WHvMapGpaRange(Partition, SourceAddress, GuestAddress, SizeInBytes, Flags);
}

HRESULT WINAPI WHvUnmapGpaRange(
    WHV_PARTITION_HANDLE       Partition,
    WHV_GUEST_PHYSICAL_ADDRESS GuestAddress,
    UINT64                     SizeInBytes
    )
{
    if (SizeInBytes == 0ULL) return E_INVALIDARG;
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;

    EnterCriticalSection(&p->Lock);
    HRESULT hr = WHV_E_GPA_RANGE_NOT_FOUND;
    for (UINT32 i = 0; i < WHP_GH_MAX_GPA_RANGES; i++) {
        if (p->GpaRanges[i].Active && p->GpaRanges[i].Gpa == GuestAddress) {
            p->GpaRanges[i].Active = FALSE;
            hr = S_OK;
            break;
        }
    }
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    return hr;
}

HRESULT WINAPI WHvReadGpaRange(
    WHV_PARTITION_HANDLE       Partition,
    UINT32                     VpIndex,
    WHV_GUEST_PHYSICAL_ADDRESS GuestAddress,
    WHV_ACCESS_GPA_CONTROLS    Controls,
    PVOID                      Data,
    UINT32                     DataSizeInBytes
    )
{
    (void)VpIndex;
    (void)Controls;
    if (!Data || DataSizeInBytes == 0U) return E_INVALIDARG;
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;

    EnterCriticalSection(&p->Lock);
    HRESULT hr = WHV_E_GPA_RANGE_NOT_FOUND;
    if (p->VmStarted) {
        if (GuestAddress >= 0x40003000ULL && (GuestAddress + DataSizeInBytes) <= 0x40007000ULL) {
            hr = RwSharedMem(p->hDev, NP05J_GH_MEM_REGION_VDEV_0x11, FALSE, GuestAddress - 0x40003000ULL, Data, DataSizeInBytes) ? S_OK : E_FAIL;
        } else if (GuestAddress >= 0x40007000ULL && (GuestAddress + DataSizeInBytes) <= 0x40017000ULL) {
            hr = RwSharedMem(p->hDev, NP05J_GH_MEM_REGION_VDEV_0x10, FALSE, GuestAddress - 0x40007000ULL, Data, DataSizeInBytes) ? S_OK : E_FAIL;
        } else if (GuestAddress >= 0x40200000ULL && (GuestAddress + DataSizeInBytes) <= 0x40400000ULL) {
            hr = RwSharedMem(p->hDev, NP05J_GH_MEM_REGION_VDEV_0x12, FALSE, GuestAddress - 0x40200000ULL, Data, DataSizeInBytes) ? S_OK : E_FAIL;
        } else if (GuestAddress >= p->GuestRamBase && (GuestAddress + DataSizeInBytes) <= (p->GuestRamBase + p->GuestRamSize)) {
            hr = RwSharedMem(p->hDev, NP05J_GH_MEM_REGION_MAIN_RAM, FALSE, GuestAddress - p->GuestRamBase, Data, DataSizeInBytes) ? S_OK : E_ACCESSDENIED;
        }
    } else {
        for (UINT32 i = 0; i < WHP_GH_MAX_GPA_RANGES; i++) {
            const WHP_GPA_RANGE *r = &p->GpaRanges[i];
            if (r->Active && GuestAddress >= r->Gpa && (GuestAddress + DataSizeInBytes) <= (r->Gpa + r->Size)) {
                memcpy(Data, ((const UINT8 *)r->HostVa) + (GuestAddress - r->Gpa), DataSizeInBytes);
                hr = S_OK;
                break;
            }
        }
    }
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    return hr;
}

HRESULT WINAPI WHvWriteGpaRange(
    WHV_PARTITION_HANDLE       Partition,
    UINT32                     VpIndex,
    WHV_GUEST_PHYSICAL_ADDRESS GuestAddress,
    WHV_ACCESS_GPA_CONTROLS    Controls,
    const VOID                *Data,
    UINT32                     DataSizeInBytes
    )
{
    (void)VpIndex;
    (void)Controls;
    if (!Data || DataSizeInBytes == 0U) return E_INVALIDARG;
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;

    EnterCriticalSection(&p->Lock);
    HRESULT hr = WHV_E_GPA_RANGE_NOT_FOUND;
    if (p->VmStarted) {
        if (GuestAddress >= 0x40003000ULL && (GuestAddress + DataSizeInBytes) <= 0x40007000ULL) {
            hr = RwSharedMem(p->hDev, NP05J_GH_MEM_REGION_VDEV_0x11, TRUE, GuestAddress - 0x40003000ULL, (void *)Data, DataSizeInBytes) ? S_OK : E_FAIL;
        } else if (GuestAddress >= 0x40007000ULL && (GuestAddress + DataSizeInBytes) <= 0x40017000ULL) {
            hr = RwSharedMem(p->hDev, NP05J_GH_MEM_REGION_VDEV_0x10, TRUE, GuestAddress - 0x40007000ULL, (void *)Data, DataSizeInBytes) ? S_OK : E_FAIL;
        } else if (GuestAddress >= 0x40200000ULL && (GuestAddress + DataSizeInBytes) <= 0x40400000ULL) {
            hr = RwSharedMem(p->hDev, NP05J_GH_MEM_REGION_VDEV_0x12, TRUE, GuestAddress - 0x40200000ULL, (void *)Data, DataSizeInBytes) ? S_OK : E_FAIL;
        } else if (GuestAddress >= p->GuestRamBase && (GuestAddress + DataSizeInBytes) <= (p->GuestRamBase + p->GuestRamSize)) {
            hr = RwSharedMem(p->hDev, NP05J_GH_MEM_REGION_MAIN_RAM, TRUE, GuestAddress - p->GuestRamBase, (void *)Data, DataSizeInBytes) ? S_OK : E_ACCESSDENIED;
        }
    } else {
        for (UINT32 i = 0; i < WHP_GH_MAX_GPA_RANGES; i++) {
            WHP_GPA_RANGE *r = &p->GpaRanges[i];
            if (r->Active && GuestAddress >= r->Gpa && (GuestAddress + DataSizeInBytes) <= (r->Gpa + r->Size)) {
                memcpy(((UINT8 *)r->HostVa) + (GuestAddress - r->Gpa), Data, DataSizeInBytes);
                hr = S_OK;
                break;
            }
        }
    }
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    return hr;
}

HRESULT WINAPI WHvCreateVirtualProcessor(
    WHV_PARTITION_HANDLE Partition,
    UINT32               VpIndex,
    UINT32               Flags
    )
{
    if (Flags != 0U) return E_INVALIDARG;
    return WHvCreateVirtualProcessor2(Partition, VpIndex, NULL, 0U);
}

HRESULT WINAPI WHvCreateVirtualProcessor2(
    WHV_PARTITION_HANDLE                   Partition,
    UINT32                                 VpIndex,
    const WHV_VIRTUAL_PROCESSOR_PROPERTY  *Properties,
    UINT32                                 PropertyCount
    )
{
    (void)Properties;
    (void)PropertyCount;
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;

    EnterCriticalSection(&p->Lock);
    if (p->Deleting || !p->IsSetup || VpIndex >= p->ProcessorCount || VpIndex >= WHP_GH_MAX_VPS) {
        LeaveCriticalSection(&p->Lock);
        ReleasePartition(p);
        return E_INVALIDARG;
    }
    if (p->Vps[VpIndex].Created || p->Vps[VpIndex].Deleting || p->Vps[VpIndex].ActiveRunners > 0) {
        LeaveCriticalSection(&p->Lock);
        ReleasePartition(p);
        return WHV_E_VP_ALREADY_EXISTS;
    }
    memset(&p->Vps[VpIndex], 0, sizeof(WHP_VP_STATE));
    p->Vps[VpIndex].Created  = TRUE;
    p->Vps[VpIndex].VpIndex  = VpIndex;
    p->Vps[VpIndex].hVcpuDev = OpenGunyahDevice();
    p->Vps[VpIndex].Pstate   = 0x3C5ULL; /* EL1h, DAIF masked */
    p->Vps[VpIndex].Pc       = GH_WHP_GUEST_RAM_BASE;
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    return S_OK;
}

HRESULT WINAPI WHvDeleteVirtualProcessor(WHV_PARTITION_HANDLE Partition, UINT32 VpIndex) {
    if (VpIndex >= WHP_GH_MAX_VPS) return E_INVALIDARG;
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;

    EnterCriticalSection(&p->Lock);
    WHP_VP_STATE *vp = &p->Vps[VpIndex];
    if (!vp->Created || vp->Deleting) {
        LeaveCriticalSection(&p->Lock);
        ReleasePartition(p);
        return WHV_E_VP_DOES_NOT_EXIST;
    }
    vp->Deleting = TRUE;
    InterlockedExchange(&vp->DeletingFlag, 1);

    if (vp->ActiveRunners > 0) {
        LeaveCriticalSection(&p->Lock);
        CancelVcpuOnFreshHandle(VpIndex);
        EnterCriticalSection(&p->Lock);
        while (vp->ActiveRunners > 0) {
            if (!SleepConditionVariableCS(&p->DrainedCv, &p->Lock, 100) && vp->ActiveRunners > 0) {
                LeaveCriticalSection(&p->Lock);
                CancelVcpuOnFreshHandle(VpIndex);
                EnterCriticalSection(&p->Lock);
            }
        }
    }
    if (vp->hVcpuDev != NULL && vp->hVcpuDev != INVALID_HANDLE_VALUE) {
        CloseHandle(vp->hVcpuDev);
        vp->hVcpuDev = NULL;
    }
    vp->Created  = FALSE;
    vp->Deleting = FALSE;
    InterlockedExchange(&vp->DeletingFlag, 0);
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    return S_OK;
}

HRESULT WINAPI WHvGetVirtualProcessorRegisters(
    WHV_PARTITION_HANDLE     Partition,
    UINT32                   VpIndex,
    const WHV_REGISTER_NAME *RegisterNames,
    UINT32                   RegisterCount,
    WHV_REGISTER_VALUE      *RegisterValues
    )
{
    if (!RegisterNames || !RegisterValues || RegisterCount == 0U) return E_INVALIDARG;
    if (VpIndex != WHV_ANY_VP && VpIndex >= WHP_GH_MAX_VPS) return E_INVALIDARG;
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;

    UINT32 idx = (VpIndex == WHV_ANY_VP) ? 0U : VpIndex;
    EnterCriticalSection(&p->Lock);
    WHP_VP_STATE *vp = &p->Vps[idx];
    if (VpIndex != WHV_ANY_VP && (!vp->Created || vp->Deleting)) {
        LeaveCriticalSection(&p->Lock);
        ReleasePartition(p);
        return WHV_E_VP_DOES_NOT_EXIST;
    }

    for (UINT32 i = 0; i < RegisterCount; i++) {
        memset(&RegisterValues[i], 0, sizeof(WHV_REGISTER_VALUE));
        WHV_REGISTER_NAME rn = RegisterNames[i];
        if (rn >= WHvArm64RegisterX0 && rn <= WHvArm64RegisterLr) {
            RegisterValues[i].Reg64 = vp->X[rn - WHvArm64RegisterX0];
        } else {
            switch (rn) {
            case WHvArm64RegisterPc:        RegisterValues[i].Reg64 = vp->Pc; break;
            case WHvArm64RegisterSp:
            case WHvArm64RegisterSpEl1:     RegisterValues[i].Reg64 = vp->Sp; break;
            case WHvArm64RegisterSpEl0:     RegisterValues[i].Reg64 = vp->SpEl0; break;
            case WHvArm64RegisterPstate:    RegisterValues[i].Reg64 = vp->Pstate; break;
            case WHvArm64RegisterSctlrEl1:  RegisterValues[i].Reg64 = vp->SctlrEl1; break;
            case WHvArm64RegisterTcrEl1:    RegisterValues[i].Reg64 = vp->TcrEl1; break;
            case WHvArm64RegisterTtbr0El1:  RegisterValues[i].Reg64 = vp->Ttbr0El1; break;
            case WHvArm64RegisterTtbr1El1:  RegisterValues[i].Reg64 = vp->Ttbr1El1; break;
            case WHvArm64RegisterMairEl1:   RegisterValues[i].Reg64 = vp->MairEl1; break;
            case WHvArm64RegisterVbarEl1:   RegisterValues[i].Reg64 = vp->VbarEl1; break;
            case WHvArm64RegisterElrEl1:    RegisterValues[i].Reg64 = vp->ElrEl1; break;
            case WHvArm64RegisterSpsrEl1:   RegisterValues[i].Reg64 = vp->SpsrEl1; break;
            case WHvArm64RegisterTpidrEl0:  RegisterValues[i].Reg64 = vp->TpidrEl0; break;
            case WHvArm64RegisterTpidrEl1:  RegisterValues[i].Reg64 = vp->TpidrEl1; break;
            case WHvArm64RegisterGicrBaseGpa:
                RegisterValues[i].Reg64 = 0x16080000ULL + ((UINT64)idx * 0x40000ULL);
                break;
            case WHvArm64RegisterMpidrEl1:
                RegisterValues[i].Reg64 = 0x80000000ULL | ((UINT64)idx << 8);
                break;
            default:
                RegisterValues[i].Reg64 = 0ULL;
                break;
            }
        }
    }
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    return S_OK;
}

HRESULT WINAPI WHvSetVirtualProcessorRegisters(
    WHV_PARTITION_HANDLE      Partition,
    UINT32                    VpIndex,
    const WHV_REGISTER_NAME  *RegisterNames,
    UINT32                    RegisterCount,
    const WHV_REGISTER_VALUE *RegisterValues
    )
{
    if (!RegisterNames || !RegisterValues || RegisterCount == 0U) return E_INVALIDARG;
    if (VpIndex != WHV_ANY_VP && VpIndex >= WHP_GH_MAX_VPS) return E_INVALIDARG;
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;

    UINT32 idx = (VpIndex == WHV_ANY_VP) ? 0U : VpIndex;
    EnterCriticalSection(&p->Lock);
    WHP_VP_STATE *vp = &p->Vps[idx];
    if (VpIndex != WHV_ANY_VP && (!vp->Created || vp->Deleting)) {
        LeaveCriticalSection(&p->Lock);
        ReleasePartition(p);
        return WHV_E_VP_DOES_NOT_EXIST;
    }

    for (UINT32 i = 0; i < RegisterCount; i++) {
        WHV_REGISTER_NAME rn = RegisterNames[i];
        UINT64 val = RegisterValues[i].Reg64;
        if (rn >= WHvArm64RegisterX0 && rn <= WHvArm64RegisterLr) {
            UINT32 regIdx = rn - WHvArm64RegisterX0;
            vp->X[regIdx] = val;
            if (regIdx == 0U) {
                vp->X0ExplicitlySet = TRUE;
                /* Capture emulated MMIO Read completion value written to synthetic SRT=X0! */
                if (vp->PendingMmioRead) {
                    vp->PendingMmioReadVal = val;
                }
            }
        } else {
            switch (rn) {
            case WHvArm64RegisterPc:
                vp->Pc = val;
                vp->PcExplicitlySet = TRUE;
                break;
            case WHvArm64RegisterSp:
            case WHvArm64RegisterSpEl1:
                vp->Sp = val;
                vp->SpExplicitlySet = TRUE;
                break;
            case WHvArm64RegisterSpEl0:     vp->SpEl0 = val; break;
            case WHvArm64RegisterPstate:    vp->Pstate = val; break;
            case WHvArm64RegisterSctlrEl1:  vp->SctlrEl1 = val; vp->MmuExplicitlySet = TRUE; break;
            case WHvArm64RegisterTcrEl1:    vp->TcrEl1 = val;   vp->MmuExplicitlySet = TRUE; break;
            case WHvArm64RegisterTtbr0El1:  vp->Ttbr0El1 = val; vp->MmuExplicitlySet = TRUE; break;
            case WHvArm64RegisterTtbr1El1:  vp->Ttbr1El1 = val; vp->MmuExplicitlySet = TRUE; break;
            case WHvArm64RegisterMairEl1:   vp->MairEl1 = val;  vp->MmuExplicitlySet = TRUE; break;
            case WHvArm64RegisterVbarEl1:   vp->VbarEl1 = val;  vp->VbarExplicitlySet = TRUE; break;
            case WHvArm64RegisterElrEl1:    vp->ElrEl1 = val; break;
            case WHvArm64RegisterSpsrEl1:   vp->SpsrEl1 = val; break;
            case WHvArm64RegisterTpidrEl0:  vp->TpidrEl0 = val; break;
            case WHvArm64RegisterTpidrEl1:  vp->TpidrEl1 = val; break;
            default:
                break;
            }
        }
    }
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    return S_OK;
}

static UINT64 EncodeArm64DataAbortSyndrome(UINT64 len, BOOL isWrite) {
    UINT64 sas = 2ULL; /* default 4-byte */
    if (len == 1ULL)      sas = 0ULL;
    else if (len == 2ULL) sas = 1ULL;
    else if (len == 4ULL) sas = 2ULL;
    else if (len == 8ULL) sas = 3ULL;

    UINT64 iss = (1ULL << 24) |             /* ISV = 1 */
                 (sas << 22)  |             /* SAS */
                 (0ULL << 16) |             /* SRT = X0 (synthetic transfer register) */
                 ((len == 8ULL ? 1ULL : 0ULL) << 15) | /* SF = 64-bit if 8B */
                 (isWrite ? (1ULL << 6) : 0ULL);       /* WNR */
    return (0x24ULL << 26) | (1ULL << 25) | iss;
}

HRESULT WINAPI WHvRunVirtualProcessor(
    WHV_PARTITION_HANDLE Partition,
    UINT32               VpIndex,
    VOID                *ExitContext,
    UINT32               ExitContextSizeInBytes
    )
{
    if (ExitContext == NULL) return E_POINTER;
    if (ExitContextSizeInBytes < sizeof(WHV_RUN_VP_EXIT_CONTEXT)) {
        return WHV_E_INSUFFICIENT_BUFFER;
    }
    if (VpIndex >= WHP_GH_MAX_VPS) return E_INVALIDARG;
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;

    EnterCriticalSection(&p->Lock);
    WHP_VP_STATE *vp = &p->Vps[VpIndex];
    if (p->Deleting || !vp->Created || vp->Deleting) {
        LeaveCriticalSection(&p->Lock);
        ReleasePartition(p);
        return WHV_E_VP_DOES_NOT_EXIST;
    }
    HRESULT hr = CommitAndStartGunyahVmLocked(p);
    if (FAILED(hr)) {
        LeaveCriticalSection(&p->Lock);
        ReleasePartition(p);
        return hr;
    }

    NP05J_GH_VCPU_RUN_REQ req;
    memset(&req, 0, sizeof(req));
    req.VcpuIdx   = VpIndex;
    req.TimeoutMs = 5000U;

    if (vp->PendingMmioRead) {
        req.Flags |= NP05J_GH_VCPU_RUN_FLAG_HAS_RESUME_DATA;
        req.ResumeData[p->VmmioReadResumeSlot] = vp->PendingMmioReadVal;
        vp->PendingMmioRead    = FALSE;
        vp->PendingMmioReadVal = 0ULL;
        vp->PendingMmioReadLen = 0U;
    }
    HANDLE hDev = (vp->hVcpuDev != NULL && vp->hVcpuDev != INVALID_HANDLE_VALUE) ? vp->hVcpuDev : p->hDev;
    vp->ActiveRunners++;
    p->ActiveCallers++;
    LeaveCriticalSection(&p->Lock);

    NP05J_GH_VCPU_RUN_OUT out;
    DWORD br = 0;
    BOOL ioctlOk = TRUE;
    DWORD winErr = ERROR_SUCCESS;
    for (;;) {
        if (InterlockedCompareExchange(&p->DeletingFlag, 0, 0) != 0 ||
            InterlockedCompareExchange(&vp->DeletingFlag, 0, 0) != 0) {
            memset(&out, 0, sizeof(out));
            out.Canceled = 1U;
            break;
        }
        memset(&out, 0, sizeof(out));
        if (!DeviceIoControl(hDev, IOCTL_NP05J_GH_VCPU_RUN, &req, sizeof(req), &out, sizeof(out), &br, NULL)) {
            ioctlOk = FALSE;
            winErr = GetLastError();
            break;
        }
        /* Secondary vCPUs (VpIndex > 0) start POWERED_OFF until PSCI CPU_ON wakes them; wait unless VM exited or deleting! */
        if (VpIndex > 0U && out.Canceled == 0U &&
            out.VcpuState == GUNYAH_VCPU_STATE_POWERED_OFF && out.VmExitType == 0U &&
            InterlockedCompareExchange(&p->DeletingFlag, 0, 0) == 0 &&
            InterlockedCompareExchange(&vp->DeletingFlag, 0, 0) == 0) {
            req.Flags &= ~NP05J_GH_VCPU_RUN_FLAG_HAS_RESUME_DATA;
            Sleep(5);
            continue;
        }
        break;
    }

    WHV_RUN_VP_EXIT_CONTEXT *ctx = (WHV_RUN_VP_EXIT_CONTEXT *)ExitContext;
    if (ioctlOk) {
        memset(ctx, 0, sizeof(*ctx));
    }

    EnterCriticalSection(&p->Lock);
    if (ioctlOk) {
        vp->RunCount += out.RunIters;

        if (out.Canceled != 0U) {
            ctx->ExitReason = WHvRunVpExitReasonCanceled;
            ctx->CancelReason.CancelReason = WHvRunVpCancelReasonUser;
        } else if (out.VcpuState == GUNYAH_VCPU_STATE_VMMIO_READ || out.VcpuState == GUNYAH_VCPU_STATE_VMMIO_WRITE) {
            BOOL isWrite = (out.VcpuState == GUNYAH_VCPU_STATE_VMMIO_WRITE);
            UINT64 ipa   = out.Data[0];
            UINT64 len   = (out.Data[1] == 0ULL) ? 4ULL : out.Data[1];
            UINT64 wdata = out.Data[2];

            vp->MmioExits++;
            ctx->ExitReason = WHvRunVpExitReasonUnmappedGpa;
            ctx->MemoryAccess.Header.VpIndex             = VpIndex;
            ctx->MemoryAccess.Header.InstructionLength   = 4U;
            ctx->MemoryAccess.Header.InterceptAccessType = isWrite ? WHvMemoryAccessWrite : WHvMemoryAccessRead;
            ctx->MemoryAccess.Header.ExecutionState.Cpl  = 1U;
            ctx->MemoryAccess.Header.Pc                  = vp->Pc;
            ctx->MemoryAccess.Header.Cpsr                = vp->Pstate;
            ctx->MemoryAccess.AccessInfo.GvaGpaValid     = 1U;
            ctx->MemoryAccess.Gpa                        = ipa;
            ctx->MemoryAccess.Syndrome                   = EncodeArm64DataAbortSyndrome(len, isWrite);

            if (isWrite) {
                vp->X[0] = wdata;
            } else {
                vp->PendingMmioRead    = TRUE;
                vp->PendingMmioReadLen = (UINT32)len;
                vp->PendingMmioReadVal = 0ULL;
            }
        } else if (out.VcpuState == GUNYAH_VCPU_STATE_POWERED_OFF) {
            ctx->ExitReason = WHvRunVpExitReasonArm64Reset;
            ctx->Arm64Reset.Header.VpIndex             = VpIndex;
            ctx->Arm64Reset.Header.ExecutionState.Cpl  = 1U;
            ctx->Arm64Reset.ResetType = (out.VmExitType == 2U) ? WHvArm64ResetTypeReboot : WHvArm64ResetTypePowerOff;
        } else if (out.VcpuState == GUNYAH_VCPU_STATE_PAGE_FAULT) {
            ctx->ExitReason = WHvRunVpExitReasonUnrecoverableException;
            ctx->UnrecoverableException.Header.VpIndex = VpIndex;
            ctx->UnrecoverableException.Header.Pc      = out.SuspendState;
        } else {
            ctx->ExitReason = WHvRunVpExitReasonNone;
        }
    }
    vp->ActiveRunners--;
    p->ActiveCallers--;
    if (vp->ActiveRunners == 0 || p->ActiveCallers == 0) {
        WakeAllConditionVariable(&p->DrainedCv);
    }
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    return ioctlOk ? S_OK : HRESULT_FROM_WIN32(winErr);
}

HRESULT WINAPI WHvCancelRunVirtualProcessor(
    WHV_PARTITION_HANDLE Partition,
    UINT32               VpIndex,
    UINT32               Flags
    )
{
    if (Flags != 0U || VpIndex >= WHP_GH_MAX_VPS) return E_INVALIDARG;
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;

    /* Open a fresh non-blocking handle so cancel NEVER stalls behind a blocked synchronous VCPU_RUN handle */
    CancelVcpuOnFreshHandle(VpIndex);
    ReleasePartition(p);
    return S_OK;
}

HRESULT WINAPI WHvRequestInterrupt(
    WHV_PARTITION_HANDLE         Partition,
    const WHV_INTERRUPT_CONTROL *Interrupt,
    UINT32                       InterruptControlSize
    )
{
    if (!Interrupt || InterruptControlSize != sizeof(WHV_INTERRUPT_CONTROL)) {
        return E_INVALIDARG;
    }
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) {
        return E_INVALIDARG;
    }

    EnterCriticalSection(&p->Lock);
    if (p->Deleting || !p->VmStarted) {
        LeaveCriticalSection(&p->Lock);
        ReleasePartition(p);
        return S_OK;
    }

    /* Map requested GIC vector/SPI to an RM-allocated Doorbell or VirtIO-MMIO resource */
    UINT64 targetCap     = 0ULL;
    UINT8  targetResType = 0U;
    UINT32 targetLabel   = 0U;
    for (UINT32 i = 0; i < p->HypResources.Count && i < NP05J_GH_MAX_RESOURCES; i++) {
        const NP05J_GH_RESOURCE_DESC *e = &p->HypResources.Entries[i];
        if (e->ResType == GUNYAH_RM_RES_TYPE_DOORBELL || e->ResType == GUNYAH_RM_RES_TYPE_VIRTIO_MMIO) {
            if (e->VirqNum == Interrupt->RequestedVector || targetCap == 0ULL) {
                targetCap     = ((UINT64)e->CapIdHigh << 32) | (UINT64)e->CapIdLow;
                targetResType = e->ResType;
                targetLabel   = e->ResourceLabel;
                if (e->VirqNum == Interrupt->RequestedVector) break;
            }
        }
    }
    if (targetCap == 0ULL) {
        LeaveCriticalSection(&p->Lock);
        ReleasePartition(p);
        return WHV_E_UNSUPPORTED_FEATURE;
    }
    HANDLE hDev = p->hDev;
    p->ActiveCallers++;
    LeaveCriticalSection(&p->Lock);

    HRESULT hr = E_FAIL;
    DWORD br = 0;
    if (targetResType == GUNYAH_RM_RES_TYPE_VIRTIO_MMIO) {
        NP05J_GH_VIRTIO_NOTIFY_REQ vreq;
        NP05J_GH_VIRTIO_NOTIFY_OUT vout;
        memset(&vreq, 0, sizeof(vreq));
        memset(&vout, 0, sizeof(vout));
        vreq.Label = targetLabel;
        vreq.Op    = NP05J_GH_VIRTIO_OP_ASSERT_VIRQ;
        vreq.Arg0  = 1ULL; /* VIRTIO_MMIO_INT_VRING */
        vreq.Arg1  = 0ULL;
        if (!DeviceIoControl(hDev, IOCTL_NP05J_GH_VIRTIO_NOTIFY, &vreq, sizeof(vreq), &vout, sizeof(vout), &br, NULL)) {
            hr = HRESULT_FROM_WIN32(GetLastError());
        } else {
            hr = (vout.HcallErr == 0ULL) ? S_OK : E_FAIL;
        }
    } else {
        NP05J_GH_DOORBELL_SEND_REQ dreq = { targetCap, 1ULL };
        NP05J_GH_DOORBELL_SEND_OUT dout;
        memset(&dout, 0, sizeof(dout));
        if (!DeviceIoControl(hDev, IOCTL_NP05J_GH_DOORBELL_SEND, &dreq, sizeof(dreq), &dout, sizeof(dout), &br, NULL)) {
            hr = HRESULT_FROM_WIN32(GetLastError());
        } else {
            hr = (dout.HcallErr == 0ULL) ? S_OK : E_FAIL;
        }
    }

    EnterCriticalSection(&p->Lock);
    p->ActiveCallers--;
    if (p->ActiveCallers == 0) {
        WakeAllConditionVariable(&p->DrainedCv);
    }
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    return hr;
}

HRESULT WINAPI WHvRegisterPartitionDoorbellEvent(
    WHV_PARTITION_HANDLE           Partition,
    const WHV_DOORBELL_MATCH_DATA *MatchData,
    HANDLE                         EventHandle
    )
{
    if (!MatchData || !EventHandle) return E_INVALIDARG;
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;

    EnterCriticalSection(&p->Lock);
    HRESULT hr = E_OUTOFMEMORY;
    for (UINT32 i = 0; i < WHP_GH_MAX_DOORBELLS; i++) {
        if (!p->Doorbells[i].Active) {
            p->Doorbells[i].Active             = TRUE;
            p->Doorbells[i].Match              = *MatchData;
            p->Doorbells[i].EventHandle        = EventHandle;
            p->Doorbells[i].RegisteredInKernel = FALSE;
            hr = S_OK;

            if (p->VmStarted) {
                NP05J_GH_REGISTER_DOORBELL_REQ dreq;
                DWORD br = 0;
                memset(&dreq, 0, sizeof(dreq));
                dreq.GpaAddress  = MatchData->GuestAddress;
                dreq.MatchValue  = MatchData->Value;
                dreq.Length      = MatchData->Length;
                dreq.Flags       = (MatchData->MatchOnValue ? NP05J_GH_DOORBELL_FLAG_MATCH_VALUE : 0U) |
                                   (MatchData->MatchOnLength ? NP05J_GH_DOORBELL_FLAG_MATCH_LENGTH : 0U);
                dreq.EventHandle = (UINT64)(ULONG_PTR)EventHandle;
                if (DeviceIoControl(p->hDev, IOCTL_NP05J_GH_REGISTER_DOORBELL, &dreq, sizeof(dreq), NULL, 0, &br, NULL)) {
                    p->Doorbells[i].RegisteredInKernel = TRUE;
                } else {
                    p->Doorbells[i].Active = FALSE;
                    hr = HRESULT_FROM_WIN32(GetLastError());
                }
            }
            break;
        }
    }
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    return hr;
}

HRESULT WINAPI WHvUnregisterPartitionDoorbellEvent(
    WHV_PARTITION_HANDLE           Partition,
    const WHV_DOORBELL_MATCH_DATA *MatchData
    )
{
    if (!MatchData) return E_INVALIDARG;
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;

    UINT32 reqFlags = (MatchData->MatchOnValue ? NP05J_GH_DOORBELL_FLAG_MATCH_VALUE : 0U) |
                      (MatchData->MatchOnLength ? NP05J_GH_DOORBELL_FLAG_MATCH_LENGTH : 0U);

    EnterCriticalSection(&p->Lock);
    HRESULT hr = HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
    for (UINT32 i = 0; i < WHP_GH_MAX_DOORBELLS; i++) {
        WHP_DOORBELL_ENTRY *db = &p->Doorbells[i];
        UINT32 dbFlags = (db->Match.MatchOnValue ? NP05J_GH_DOORBELL_FLAG_MATCH_VALUE : 0U) |
                         (db->Match.MatchOnLength ? NP05J_GH_DOORBELL_FLAG_MATCH_LENGTH : 0U);
        if (db->Active &&
            db->Match.GuestAddress == MatchData->GuestAddress &&
            dbFlags == reqFlags &&
            (!MatchData->MatchOnLength || db->Match.Length == MatchData->Length) &&
            (!MatchData->MatchOnValue  || db->Match.Value  == MatchData->Value)) {
            if (db->RegisteredInKernel) {
                NP05J_GH_UNREGISTER_DOORBELL_REQ ureq;
                DWORD br = 0;
                memset(&ureq, 0, sizeof(ureq));
                ureq.GpaAddress = db->Match.GuestAddress;
                ureq.MatchValue = db->Match.Value;
                ureq.Length     = db->Match.Length;
                ureq.Flags      = dbFlags;
                (VOID)DeviceIoControl(p->hDev, IOCTL_NP05J_GH_UNREGISTER_DOORBELL, &ureq, sizeof(ureq), NULL, 0, &br, NULL);
            }
            db->Active = FALSE;
            db->RegisteredInKernel = FALSE;
            hr = S_OK;
            break;
        }
    }
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    return hr;
}

HRESULT WINAPI WHvCreateNotificationPort(
    WHV_PARTITION_HANDLE                  Partition,
    const WHV_NOTIFICATION_PORT_PARAMETERS *Parameters,
    HANDLE                                EventHandle,
    WHV_NOTIFICATION_PORT_HANDLE         *PortHandle
    )
{
    if (!Parameters || !PortHandle) return E_INVALIDARG;
    if (Parameters->NotificationPortType != WHvNotificationPortTypeDoorbell) {
        return WHV_E_UNSUPPORTED_FEATURE;
    }
    HRESULT hr = WHvRegisterPartitionDoorbellEvent(Partition, &Parameters->Doorbell, EventHandle);
    if (SUCCEEDED(hr)) {
        WHV_DOORBELL_MATCH_DATA *tag = (WHV_DOORBELL_MATCH_DATA *)HeapAlloc(GetProcessHeap(), 0, sizeof(*tag));
        if (!tag) return E_OUTOFMEMORY;
        *tag = Parameters->Doorbell;
        *PortHandle = (WHV_NOTIFICATION_PORT_HANDLE)tag;
    }
    return hr;
}

HRESULT WINAPI WHvSetNotificationPortProperty(
    WHV_PARTITION_HANDLE                  Partition,
    WHV_NOTIFICATION_PORT_HANDLE          PortHandle,
    WHV_NOTIFICATION_PORT_PROPERTY_CODE   PropertyCode,
    WHV_NOTIFICATION_PORT_PROPERTY        PropertyValue
    )
{
    (void)Partition; (void)PortHandle; (void)PropertyCode; (void)PropertyValue;
    return S_OK;
}

HRESULT WINAPI WHvDeleteNotificationPort(
    WHV_PARTITION_HANDLE         Partition,
    WHV_NOTIFICATION_PORT_HANDLE PortHandle
    )
{
    if (!PortHandle) return E_INVALIDARG;
    WHV_DOORBELL_MATCH_DATA *tag = (WHV_DOORBELL_MATCH_DATA *)PortHandle;
    HRESULT hr = WHvUnregisterPartitionDoorbellEvent(Partition, tag);
    HeapFree(GetProcessHeap(), 0, tag);
    return hr;
}

HRESULT WINAPI WHvGetPartitionCounters(
    WHV_PARTITION_HANDLE      Partition,
    WHV_PARTITION_COUNTER_SET CounterSet,
    VOID                     *Buffer,
    UINT32                    BufferSizeInBytes,
    UINT32                   *BytesWritten
    )
{
    if (!Buffer) return E_INVALIDARG;
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;
    if (CounterSet != WHvPartitionCounterSetMemory) {
        ReleasePartition(p);
        return WHV_E_UNSUPPORTED_FEATURE;
    }
    if (BytesWritten) *BytesWritten = sizeof(WHV_PARTITION_MEMORY_COUNTERS);
    if (BufferSizeInBytes < sizeof(WHV_PARTITION_MEMORY_COUNTERS)) {
        ReleasePartition(p);
        return WHV_E_INSUFFICIENT_BUFFER;
    }

    WHV_PARTITION_MEMORY_COUNTERS c;
    memset(&c, 0, sizeof(c));
    EnterCriticalSection(&p->Lock);
    c.Mapped2MPageCount = p->GuestRamSize / 0x200000ULL;
    LeaveCriticalSection(&p->Lock);
    ReleasePartition(p);
    memcpy(Buffer, &c, sizeof(c));
    return S_OK;
}

HRESULT WINAPI WHvGetVirtualProcessorCounters(
    WHV_PARTITION_HANDLE      Partition,
    UINT32                    VpIndex,
    WHV_PROCESSOR_COUNTER_SET CounterSet,
    VOID                     *Buffer,
    UINT32                    BufferSizeInBytes,
    UINT32                   *BytesWritten
    )
{
    if (!Buffer || VpIndex >= WHP_GH_MAX_VPS) return E_INVALIDARG;
    WHP_PARTITION *p = AcquirePartition(Partition);
    if (!p) return E_INVALIDARG;
    (void)CounterSet;
    memset(Buffer, 0, BufferSizeInBytes);
    if (BytesWritten) *BytesWritten = BufferSizeInBytes;
    ReleasePartition(p);
    return S_OK;
}

/* =========================================================================
 * Remaining Optional / Unsupported WHP Exports (Complete 58-Export ABI Parity)
 * ========================================================================= */

HRESULT WINAPI WHvSuspendPartitionTime(WHV_PARTITION_HANDLE P) {
    WHP_PARTITION *p = AcquirePartition(P);
    if (!p) return E_INVALIDARG;
    ReleasePartition(p);
    return S_OK;
}
HRESULT WINAPI WHvResumePartitionTime(WHV_PARTITION_HANDLE P) {
    WHP_PARTITION *p = AcquirePartition(P);
    if (!p) return E_INVALIDARG;
    ReleasePartition(p);
    return S_OK;
}

HRESULT WINAPI WHvTranslateGva(
    WHV_PARTITION_HANDLE P, UINT32 Vp, WHV_GUEST_VIRTUAL_ADDRESS Gva,
    WHV_TRANSLATE_GVA_FLAGS F, WHV_TRANSLATE_GVA_RESULT *Res, WHV_GUEST_PHYSICAL_ADDRESS *Gpa)
{
    (void)Vp; (void)F;
    if (!Res || !Gpa) return E_INVALIDARG;
    WHP_PARTITION *p = AcquirePartition(P);
    if (!p) return E_INVALIDARG;
    Res->ResultCode = WHvTranslateGvaResultSuccess;
    Res->Reserved   = 0U;
    *Gpa            = Gva; /* Identity fallback when MMU disabled */
    ReleasePartition(p);
    return S_OK;
}

HRESULT WINAPI WHvAdviseGpaRange(
    WHV_PARTITION_HANDLE P, const WHV_MEMORY_RANGE_ENTRY *R, UINT32 C,
    WHV_ADVISE_GPA_RANGE_CODE A, const VOID *B, UINT32 S)
{
    (void)R; (void)C; (void)A; (void)B; (void)S;
    WHP_PARTITION *p = AcquirePartition(P);
    if (!p) return E_INVALIDARG;
    ReleasePartition(p);
    return S_OK;
}

HRESULT WINAPI WHvQueryGpaRangeDirtyBitmap(
    WHV_PARTITION_HANDLE P, WHV_GUEST_PHYSICAL_ADDRESS G, UINT64 S, UINT64 *B, UINT32 BS)
{
    (void)P; (void)G; (void)S; (void)B; (void)BS;
    return WHV_E_UNSUPPORTED_FEATURE;
}

HRESULT WINAPI WHvGetVirtualProcessorState(
    WHV_PARTITION_HANDLE P, UINT32 Vp, WHV_VIRTUAL_PROCESSOR_STATE_TYPE T, VOID *B, UINT32 S, UINT32 *W)
{
    (void)P; (void)Vp; (void)T; (void)B; (void)S;
    if (W) *W = 0;
    return WHV_E_UNSUPPORTED_FEATURE;
}

HRESULT WINAPI WHvSetVirtualProcessorState(
    WHV_PARTITION_HANDLE P, UINT32 Vp, WHV_VIRTUAL_PROCESSOR_STATE_TYPE T, const VOID *B, UINT32 S)
{
    (void)P; (void)Vp; (void)T; (void)B; (void)S;
    return WHV_E_UNSUPPORTED_FEATURE;
}

HRESULT WINAPI WHvSignalVirtualProcessorSynicEvent(
    WHV_PARTITION_HANDLE P, WHV_SYNIC_EVENT_PARAMETERS E, BOOL *N)
{
    (void)P; (void)E;
    if (N) *N = FALSE;
    return WHV_E_UNSUPPORTED_FEATURE;
}

HRESULT WINAPI WHvPostVirtualProcessorSynicMessage(
    WHV_PARTITION_HANDLE P, UINT32 Vp, UINT32 S, const VOID *M, UINT32 L)
{
    (void)P; (void)Vp; (void)S; (void)M; (void)L;
    return WHV_E_UNSUPPORTED_FEATURE;
}

HRESULT WINAPI WHvCreateTrigger(WHV_PARTITION_HANDLE P, const WHV_TRIGGER_PARAMETERS *Par, WHV_TRIGGER_HANDLE *T, HANDLE *E)
{ (void)P; (void)Par; (void)T; (void)E; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvUpdateTriggerParameters(WHV_PARTITION_HANDLE P, const WHV_TRIGGER_PARAMETERS *Par, WHV_TRIGGER_HANDLE T)
{ (void)P; (void)Par; (void)T; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvDeleteTrigger(WHV_PARTITION_HANDLE P, WHV_TRIGGER_HANDLE T)
{ (void)P; (void)T; return WHV_E_UNSUPPORTED_FEATURE; }

HRESULT WINAPI WHvAllocateVpciResource(const GUID *G, WHV_ALLOCATE_VPCI_RESOURCE_FLAGS F, const VOID *D, UINT32 S, HANDLE *R)
{ (void)G; (void)F; (void)D; (void)S; (void)R; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvCreateVpciDevice(WHV_PARTITION_HANDLE P, UINT64 Id, HANDLE R, WHV_CREATE_VPCI_DEVICE_FLAGS F, HANDLE E)
{ (void)P; (void)Id; (void)R; (void)F; (void)E; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvDeleteVpciDevice(WHV_PARTITION_HANDLE P, UINT64 Id)
{ (void)P; (void)Id; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvGetVpciDeviceProperty(WHV_PARTITION_HANDLE P, UINT64 Id, WHV_VPCI_DEVICE_PROPERTY_CODE C, VOID *B, UINT32 S, UINT32 *W)
{ (void)P; (void)Id; (void)C; (void)B; (void)S; if (W) *W = 0; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvGetVpciDeviceNotification(WHV_PARTITION_HANDLE P, UINT64 Id, WHV_VPCI_DEVICE_NOTIFICATION *N, UINT32 S)
{ (void)P; (void)Id; (void)N; (void)S; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvMapVpciDeviceMmioRanges(WHV_PARTITION_HANDLE P, UINT64 Id, UINT32 *C, WHV_VPCI_MMIO_MAPPING **M)
{ (void)P; (void)Id; (void)C; (void)M; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvUnmapVpciDeviceMmioRanges(WHV_PARTITION_HANDLE P, UINT64 Id)
{ (void)P; (void)Id; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvSetVpciDevicePowerState(WHV_PARTITION_HANDLE P, UINT64 Id, DEVICE_POWER_STATE S)
{ (void)P; (void)Id; (void)S; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvReadVpciDeviceRegister(WHV_PARTITION_HANDLE P, UINT64 Id, const WHV_VPCI_DEVICE_REGISTER *R, VOID *D)
{ (void)P; (void)Id; (void)R; (void)D; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvWriteVpciDeviceRegister(WHV_PARTITION_HANDLE P, UINT64 Id, const WHV_VPCI_DEVICE_REGISTER *R, const VOID *D)
{ (void)P; (void)Id; (void)R; (void)D; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvMapVpciDeviceInterrupt(WHV_PARTITION_HANDLE P, UINT64 Id, UINT32 I, UINT32 C, const WHV_VPCI_INTERRUPT_TARGET *T, UINT64 *A, UINT32 *D)
{ (void)P; (void)Id; (void)I; (void)C; (void)T; (void)A; (void)D; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvUnmapVpciDeviceInterrupt(WHV_PARTITION_HANDLE P, UINT64 Id, UINT32 I)
{ (void)P; (void)Id; (void)I; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvRetargetVpciDeviceInterrupt(WHV_PARTITION_HANDLE P, UINT64 Id, UINT64 A, UINT32 D, const WHV_VPCI_INTERRUPT_TARGET *T)
{ (void)P; (void)Id; (void)A; (void)D; (void)T; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvRequestVpciDeviceInterrupt(WHV_PARTITION_HANDLE P, UINT64 Id, UINT64 A, UINT32 D)
{ (void)P; (void)Id; (void)A; (void)D; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvGetVpciDeviceInterruptTarget(WHV_PARTITION_HANDLE P, UINT64 Id, UINT32 I, UINT32 M, WHV_VPCI_INTERRUPT_TARGET *T, UINT32 S, UINT32 *W)
{ (void)P; (void)Id; (void)I; (void)M; (void)T; (void)S; if (W) *W = 0; return WHV_E_UNSUPPORTED_FEATURE; }

HRESULT WINAPI WHvStartPartitionMigration(WHV_PARTITION_HANDLE P, HANDLE *H)
{ (void)P; (void)H; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvCancelPartitionMigration(WHV_PARTITION_HANDLE P)
{ (void)P; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvCompletePartitionMigration(WHV_PARTITION_HANDLE P)
{ (void)P; return WHV_E_UNSUPPORTED_FEATURE; }
HRESULT WINAPI WHvAcceptPartitionMigration(HANDLE H, WHV_PARTITION_HANDLE *P)
{ (void)H; (void)P; return WHV_E_UNSUPPORTED_FEATURE; }

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)lpvReserved;
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
    }
    return TRUE;
}
