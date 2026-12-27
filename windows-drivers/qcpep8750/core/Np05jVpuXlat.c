/*
 * Np05jVpuXlat.c — SM8750 Iris VPU35 (vpu35_4v.mbn) Windows EL1 Kernel Runtime Translator
 *
 * Intercepts qcdxkm8480.sys HFI queue traffic (`VedHfiWQueueTryWrite` & `VedHfiWQueueTryRead`)
 * via fail-closed trampolines in qcdxkm8480.sys v32.0.181.80+ (`DxKmdAto` + `.CRT` HookBlock),
 * providing:
 *   - 100% passthrough for HFI_CMD_INIT (0x01000001) so vpu35_4v.mbn boots cleanly to 0x40000001
 *   - Safe DXVA-HFIv2 packet capture & isolation (zero 0x05000003 / Watchdog / TDR)
 *   - Live Android C2 HFIv2 packet injection (IOCTL_NP05J_VPU_C2_SEND) + MSGQ response capture
 *   - Runtime protocol translator framework (DXVA-HFIv2 <-> SM8750 Android C2 HFIv2)
 *
 * All hook paths are strictly NON-PAGED and IRQL-safe (<= DISPATCH_LEVEL).
 */
#include <ntddk.h>
#include <wdf.h>
#include "Np05jVpuXlat.h"

/* SM8750 Iris VPU35 CPU_CS / CPU_IC doorbell MMIO (verified against Linux iris_vpu_register_defines.h) */
#define SM8750_VPU_CPU_CS_PA            0x0AAA0000ULL
#define SM8750_VPU_CPU_CS_SIZE          0x00001000UL
#define SM8750_VPU_CPU_IC_SOFTINT_OFF   0x0150UL  /* BIT(0) = H2A doorbell */
#define SM8750_VPU_CPU_CS_CTRL_STAT_OFF 0x004CUL

/* HFIv2 packet IDs */
#define HFI_CMD_INIT_ID                 0x01000001UL
#define HFI_CMD_POWER_COLLAPSE_ID       0x01000002UL
#define HFI_CMD_OPEN_ID                 0x01000003UL
#define HFI_CMD_CLOSE_ID                0x01000004UL
#define HFI_CMD_START_ID                0x01000005UL
#define HFI_CMD_STOP_ID                 0x01000006UL
#define HFI_CMD_DRAIN_ID                0x01000007UL
#define HFI_CMD_RESUME_ID               0x01000008UL
#define HFI_CMD_BUFFER_ID               0x01000009UL
#define HFI_CMD_SUBSCRIBE_MODE_ID       0x0100000BUL
#define HFI_CMD_SETTINGS_CHANGE_ID      0x0100000CUL
#define HFI_CMD_PAUSE_ID                0x01000011UL
#define HFI_PROP_IMAGE_VERSION_ID       0x03000001UL

/* SC8480XP DXVA-HFIv2 packet IDs sent by qcdxkm8480.sys */
#define DXVA_HFI_START_ACTIVE_FENCE_V2  0x02000001UL
#define DXVA_HFI_CLOSE_ACTIVE_FENCE_V2  0x02000002UL

/* Naturally 8-byte aligned so InterlockedExchangePointer emits zero alignment warnings */
typedef struct _NP05J_VPU_HOOK_BLOCK {
    ULONG Magic;       /* +0x00: 'NPXL' */
    ULONG Version;     /* +0x04: 1 */
    PVOID OnWriteFn;   /* +0x08 */
    PVOID OnReadFn;    /* +0x10 */
} NP05J_VPU_HOOK_BLOCK, *PNP05J_VPU_HOOK_BLOCK;

#pragma pack(push, 1)
typedef struct _HFI_QUEUE_HDR_MIN {
    ULONG Status;      /* +0x00 */
    ULONG StartAddr;   /* +0x04: IOVA of ring buffer */
    ULONG Type;        /* +0x08 */
    ULONG QSize;       /* +0x0C: ring size in DWORDs */
    ULONG PktSize;     /* +0x10 */
    ULONG PktDropCnt;  /* +0x14 */
    ULONG RxWm;        /* +0x18 */
    ULONG TxWm;        /* +0x1C */
    ULONG RxReq;       /* +0x20 */
    ULONG TxReq;       /* +0x24 */
    ULONG RxIrqStatus; /* +0x28 */
    ULONG TxIrqStatus; /* +0x2C */
    ULONG ReadIdx;     /* +0x30: DWORD offset */
    ULONG WriteIdx;    /* +0x34: DWORD offset */
} HFI_QUEUE_HDR_MIN, *PHFI_QUEUE_HDR_MIN;

typedef struct _HFI_GEN2_HDR {
    ULONG Size;        /* +0x00: total bytes */
    ULONG SessionId;   /* +0x04 */
    ULONG HeaderId;    /* +0x08 */
    ULONG Reserved[4]; /* +0x0C..+0x18 */
    ULONG NumPackets;  /* +0x1C */
} HFI_GEN2_HDR, *PHFI_GEN2_HDR;

typedef struct _HFI_GEN2_PKT {
    ULONG Size;        /* +0x00: packet bytes including this 32B header */
    ULONG Type;        /* +0x04 */
    ULONG Flags;       /* +0x08 */
    ULONG PayloadInfo; /* +0x0C */
    ULONG Port;        /* +0x10 */
    ULONG PacketId;    /* +0x14 */
    ULONG Reserved[2]; /* +0x18..+0x1C */
} HFI_GEN2_PKT, *PHFI_GEN2_PKT;
#pragma pack(pop)

typedef NTSTATUS (*PFN_VED_TRY_WRITE)(
    PVOID    pQueue,
    PVOID    pQueueBufVA,
    PVOID    pPacket,
    PBOOLEAN pOutNeedIntr,
    PVOID    pEngine
);

typedef NTSTATUS (*PFN_VED_TRY_READ)(
    PVOID  pQueue,
    PVOID  pQueueBufVA,
    PVOID  pOutBuf,
    ULONG  MaxSizeDwords,
    PULONG pOutPending,
    PVOID  pEngine
);

/* Static NonPaged state (safe at DISPATCH_LEVEL) */
static KSPIN_LOCK              gXlatLock;
static EX_RUNDOWN_REF          gXlatRundown;
static BOOLEAN                 gXlatInited       = FALSE;
static BOOLEAN                 gNotifyRegistered = FALSE;
static volatile LONG           gXlatArmed        = 0;
static volatile LONG           gXlatMode         = (LONG)NP05J_VPU_MODE_CAPTURE_SAFE;

static PVOID                   gQcdxBase         = NULL;
static PNP05J_VPU_HOOK_BLOCK   gHookBlock        = NULL;
static PVOID                   gCpuCsRw          = NULL;

static PVOID                   gCmdQueue         = NULL;
static PVOID                   gCmdQueueBufVa    = NULL;
static PVOID                   gMsgQueue         = NULL;
static PVOID                   gMsgQueueBufVa    = NULL;
static PVOID                   gEngineVa         = NULL;
static PFN_VED_TRY_WRITE       gOrigWriteFn      = NULL;
static PFN_VED_TRY_READ        gOrigReadFn       = NULL;
static ULONG                   gCmdQStartAddr    = 0;
static ULONG                   gMsgQStartAddr    = 0;

static ULONG                   gTxCount          = 0;
static ULONG                   gRxCount          = 0;
static ULONG                   gInitCount        = 0;
static ULONG                   gInterceptCount   = 0;
static ULONG                   gC2SentCount      = 0;
static ULONG                   gC2RxCount        = 0;
static ULONG                   gLogDropped       = 0;
static ULONG                   gLogSeq           = 0;
static ULONG                   gLastSyncBufIova  = 0;
static ULONG                   gLastFenceId      = 0;
static ULONG                   gDoorbellCount    = 0;
static ULONG                   gLastC2Status     = 0;

/* 64 KB linear capture ring (drained via IOCTL_NP05J_VPU_XLAT_LOG) */
#define NP05J_VPU_LOG_BUF_SIZE  (64UL * 1024UL)
#define NP05J_VPU_MAX_SNAP_LEN  512UL

static UCHAR                   gLogBuf[NP05J_VPU_LOG_BUF_SIZE];
static ULONG                   gLogUsed          = 0;

/* Last C2 RX reply captured safely by VedDPC -> Np05jVpuOnRead (sole MSGQ consumer!) */
static UCHAR                   gC2LastReply[2048];
static ULONG                   gC2LastReplyLen   = 0;

static VOID
Np05jVpuLogAppendLocked(
    _In_ ULONG        Dir,
    _In_ const VOID  *Data,
    _In_ ULONG        TotalLen,
    _In_ ULONG        Flags
    )
{
    ULONG capLen = TotalLen;
    ULONG alignedCap;
    ULONG need;
    NP05J_VPU_LOG_RECORD rec;
    LARGE_INTEGER ts;

    if (Data == NULL || TotalLen == 0U) {
        return;
    }
    if (capLen > NP05J_VPU_MAX_SNAP_LEN) {
        capLen = NP05J_VPU_MAX_SNAP_LEN;
    }
    alignedCap = (capLen + 3UL) & ~3UL;
    need = (ULONG)sizeof(NP05J_VPU_LOG_RECORD) + alignedCap;

    if (gLogUsed + need > NP05J_VPU_LOG_BUF_SIZE) {
        gLogDropped++;
        return;
    }

    KeQuerySystemTimePrecise(&ts);
    rec.Magic          = NP05J_VPU_LOG_REC_MAGIC;
    rec.Dir            = Dir;
    rec.Seq            = ++gLogSeq;
    rec.TotalLen       = TotalLen;
    rec.CapturedLen    = alignedCap;
    rec.Flags          = Flags;
    rec.Timestamp100ns = (ULONGLONG)ts.QuadPart;

    RtlCopyMemory(&gLogBuf[gLogUsed], &rec, sizeof(rec));
    gLogUsed += (ULONG)sizeof(rec);
    RtlCopyMemory(&gLogBuf[gLogUsed], Data, capLen);
    if (alignedCap > capLen) {
        RtlZeroMemory(&gLogBuf[gLogUsed + capLen], alignedCap - capLen);
    }
    gLogUsed += alignedCap;
}

static BOOLEAN
Np05jVpuIsSystemInitPacket(
    _In_ const VOID *Packet,
    _In_ ULONG       PktBytes
    )
{
    const HFI_GEN2_HDR *hdr;
    const HFI_GEN2_PKT *pkt;

    if (Packet == NULL || PktBytes < sizeof(HFI_GEN2_HDR) + sizeof(HFI_GEN2_PKT)) {
        return FALSE;
    }
    hdr = (const HFI_GEN2_HDR *)Packet;
    if (hdr->SessionId != 0U || hdr->NumPackets == 0U) {
        return FALSE;
    }
    pkt = (const HFI_GEN2_PKT *)((const UCHAR *)Packet + sizeof(HFI_GEN2_HDR));
    if (pkt->Type == HFI_CMD_INIT_ID ||
        pkt->Type == HFI_CMD_POWER_COLLAPSE_ID ||
        (pkt->Type >= HFI_PROP_IMAGE_VERSION_ID && pkt->Type <= 0x03000009UL)) {
        return TRUE;
    }
    return FALSE;
}

/*
 * Hook #1: Intercepts VedHfiWQueueTryWrite (0x14009a730) in qcdxkm8480.sys v32.0.181.80.
 * Called via tail-call from DxKmdAto stub_write with OrigWriteFn in x5.
 * Note: pOutWritten is actually BOOLEAN *pNeedIntr (1 = caller should ring doorbell).
 */
static NTSTATUS
Np05jVpuOnWrite(
    _In_      PVOID             pQueue,
    _In_      PVOID             pQueueBufVA,
    _In_      PVOID             pPacket,
    _Out_opt_ PBOOLEAN          pOutNeedIntr,
    _In_      PVOID             pEngine,
    _In_      PFN_VED_TRY_WRITE OrigWriteFn
    )
{
    KIRQL oldIrql;
    ULONG totalLen = 0;
    BOOLEAN isInit = FALSE;
    LONG mode = gXlatMode;
    ULONG logFlags = 0;
    NTSTATUS retStatus;

    if (!ExAcquireRundownProtection(&gXlatRundown)) {
        return OrigWriteFn(pQueue, pQueueBufVA, pPacket, pOutNeedIntr, pEngine);
    }

    if (pPacket != NULL) {
        const HFI_GEN2_HDR *hdr = (const HFI_GEN2_HDR *)pPacket;
        totalLen = hdr->Size;
        if (totalLen > 4096UL) {
            totalLen = 4096UL;
        }
        isInit = Np05jVpuIsSystemInitPacket(pPacket, totalLen);
    }

    KeAcquireSpinLock(&gXlatLock, &oldIrql);
    gTxCount++;
    if (pQueue != NULL) {
        const HFI_QUEUE_HDR_MIN *qh = (const HFI_QUEUE_HDR_MIN *)pQueue;
        gCmdQueue      = pQueue;
        gCmdQueueBufVa = pQueueBufVA;
        gCmdQStartAddr = qh->StartAddr;
    }
    if (pEngine != NULL) {
        gEngineVa = pEngine;
    }
    if (OrigWriteFn != NULL) {
        gOrigWriteFn = OrigWriteFn;
    }

    /* Sniff CloseActiveFence V2 (0x02000002) for fenceId + nSyncBufferEngineAddr */
    if (pPacket != NULL && totalLen >= sizeof(HFI_GEN2_HDR) + sizeof(HFI_GEN2_PKT) + 16UL) {
        const HFI_GEN2_PKT *pkt = (const HFI_GEN2_PKT *)((const UCHAR *)pPacket + sizeof(HFI_GEN2_HDR));
        if (pkt->Type == DXVA_HFI_CLOSE_ACTIVE_FENCE_V2) {
            const ULONG *pl = (const ULONG *)((const UCHAR *)pkt + sizeof(HFI_GEN2_PKT));
            gLastFenceId     = pl[1];
            gLastSyncBufIova = pl[3];
        }
    }

    if (isInit) {
        gInitCount++;
        logFlags |= 4UL;
    } else if (mode != (LONG)NP05J_VPU_MODE_PASSTHROUGH) {
        gInterceptCount++;
        logFlags |= 1UL; /* swallowed */
    }

    Np05jVpuLogAppendLocked(NP05J_VPU_LOG_DIR_TX, pPacket, totalLen, logFlags);
    KeReleaseSpinLock(&gXlatLock, oldIrql);

    /* Always pass HFI_CMD_INIT / system init props straight through so vpu35_4v.mbn boots cleanly */
    if (isInit || mode == (LONG)NP05J_VPU_MODE_PASSTHROUGH) {
        retStatus = OrigWriteFn(pQueue, pQueueBufVA, pPacket, pOutNeedIntr, pEngine);
        ExReleaseRundownProtection(&gXlatRundown);
        return retStatus;
    }

    /*
     * Mode 1 (CAPTURE_SAFE): Safely swallow SC8480XP DXVA-HFIv2 commands so vpu35_4v.mbn
     * never sees invalid 0x02000005 / 0x00011007 / 0x00011008 and stays at CTRL_STATUS=0x40000001.
     * Set *pOutNeedIntr = FALSE (1-byte BOOLEAN!) so caller does NOT ring H2A doorbell.
     */
    if (pOutNeedIntr != NULL) {
        *pOutNeedIntr = FALSE;
    }
    ExReleaseRundownProtection(&gXlatRundown);
    return STATUS_SUCCESS;
}

/*
 * Hook #2: Intercepts VedHfiWQueueTryRead (0x1400996b8) in qcdxkm8480.sys v32.0.181.80.
 * Called via tail-call from DxKmdAto stub_read with OrigReadFn in x6.
 * This is the SOLE consumer of MSGQ (serialized by qcdxkm8480's VedDPC lock).
 */
static NTSTATUS
Np05jVpuOnRead(
    _In_     PVOID            pQueue,
    _In_     PVOID            pQueueBufVA,
    _Out_    PVOID            pOutBuf,
    _In_     ULONG            MaxSizeDwords,
    _Out_    PULONG           pOutPending,
    _In_     PVOID            pEngine,
    _In_     PFN_VED_TRY_READ OrigReadFn
    )
{
    NTSTATUS st;
    KIRQL oldIrql;
    ULONG iter;

    if (!ExAcquireRundownProtection(&gXlatRundown)) {
        return OrigReadFn(pQueue, pQueueBufVA, pOutBuf, MaxSizeDwords, pOutPending, pEngine);
    }

    /* Capture live MSGQ pointers on every call */
    KeAcquireSpinLock(&gXlatLock, &oldIrql);
    if (pQueue != NULL) {
        const HFI_QUEUE_HDR_MIN *qh = (const HFI_QUEUE_HDR_MIN *)pQueue;
        gMsgQueue      = pQueue;
        gMsgQueueBufVa = pQueueBufVA;
        gMsgQStartAddr = qh->StartAddr;
    }
    if (pEngine != NULL) {
        gEngineVa = pEngine;
    }
    if (OrigReadFn != NULL) {
        gOrigReadFn = OrigReadFn;
    }
    KeReleaseSpinLock(&gXlatLock, oldIrql);

    for (iter = 0; iter < 16UL; iter++) {
        st = OrigReadFn(pQueue, pQueueBufVA, pOutBuf, MaxSizeDwords, pOutPending, pEngine);
        if (!NT_SUCCESS(st)) {
            ExReleaseRundownProtection(&gXlatRundown);
            return st;
        }

        ULONG pktBytes = 0;
        BOOLEAN isInit = FALSE;
        BOOLEAN consumeC2 = FALSE;

        if (pOutBuf != NULL) {
            const HFI_GEN2_HDR *hdr = (const HFI_GEN2_HDR *)pOutBuf;
            pktBytes = hdr->Size;
            if (pktBytes > MaxSizeDwords * 4UL) {
                pktBytes = MaxSizeDwords * 4UL;
            }
            isInit = Np05jVpuIsSystemInitPacket(pOutBuf, pktBytes);
            if (!isInit && gXlatMode != (LONG)NP05J_VPU_MODE_PASSTHROUGH) {
                consumeC2 = TRUE;
            }
        }

        KeAcquireSpinLock(&gXlatLock, &oldIrql);
        gRxCount++;
        if (consumeC2) {
            ULONG copySz = (pktBytes > sizeof(gC2LastReply)) ? (ULONG)sizeof(gC2LastReply) : pktBytes;
            if (pOutBuf != NULL && copySz > 0U) {
                RtlCopyMemory(gC2LastReply, pOutBuf, copySz);
                gC2LastReplyLen = copySz;
            }
            gC2RxCount++;
        }
        Np05jVpuLogAppendLocked(
            NP05J_VPU_LOG_DIR_RX,
            pOutBuf,
            pktBytes,
            (isInit ? 4UL : 0UL) | (consumeC2 ? 2UL : 0UL));
        KeReleaseSpinLock(&gXlatLock, oldIrql);

        if (!consumeC2) {
            /* System init reply or passthrough mode -> hand straight to qcdxkm8480.sys */
            ExReleaseRundownProtection(&gXlatRundown);
            return st;
        }
        /* C2 reply was logged & consumed -> loop to drain any remaining MSGQ packets */
    }

    if (pOutPending != NULL) {
        *pOutPending = 0U;
    }
    ExReleaseRundownProtection(&gXlatRundown);
    return STATUS_UNSUCCESSFUL;
}

static BOOLEAN
Np05jWideEndsWithNoCase(
    _In_ PCUNICODE_STRING Str,
    _In_ PCWSTR           Suffix
    )
{
    SIZE_T sLen = 0;
    SIZE_T uLen;
    SIZE_T i;

    if (Str == NULL || Str->Buffer == NULL || Suffix == NULL) {
        return FALSE;
    }
    while (Suffix[sLen] != L'\0') {
        sLen++;
    }
    uLen = Str->Length / sizeof(WCHAR);
    if (uLen < sLen) {
        return FALSE;
    }
    for (i = 0; i < sLen; i++) {
        WCHAR a = Str->Buffer[uLen - sLen + i];
        WCHAR b = Suffix[i];
        if (a >= L'A' && a <= L'Z') a = (WCHAR)(a + (L'a' - L'A'));
        if (b >= L'A' && b <= L'Z') b = (WCHAR)(b + (L'a' - L'A'));
        if (a != b) {
            return FALSE;
        }
    }
    return TRUE;
}

static VOID
Np05jVpuImageLoadNotify(
    _In_opt_ PUNICODE_STRING FullImageName,
    _In_     HANDLE          ProcessId,
    _In_     PIMAGE_INFO     ImageInfo
    )
{
    PNP05J_VPU_HOOK_BLOCK hb;

    UNREFERENCED_PARAMETER(ProcessId);

    if (FullImageName == NULL || ImageInfo == NULL) {
        return;
    }
    if (!ImageInfo->SystemModeImage || ImageInfo->ImageBase == NULL) {
        return;
    }
    if (ImageInfo->ImageSize < (NP05J_VPU_HOOK_BLOCK_RVA + sizeof(NP05J_VPU_HOOK_BLOCK))) {
        return;
    }
    if (!Np05jWideEndsWithNoCase(FullImageName, L"qcdxkm8480.sys")) {
        return;
    }

    hb = (PNP05J_VPU_HOOK_BLOCK)((PUCHAR)ImageInfo->ImageBase + NP05J_VPU_HOOK_BLOCK_RVA);
    if (hb->Magic != NP05J_VPU_HOOK_MAGIC || hb->Version != NP05J_VPU_HOOK_VERSION) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[Np05jVpuXlat] qcdxkm8480.sys @ %p has no NPXL hook block (Magic=0x%08x)\n",
            ImageInfo->ImageBase, hb->Magic));
        return;
    }

    {
        KIRQL oldIrql;
        KeAcquireSpinLock(&gXlatLock, &oldIrql);
        gQcdxBase  = ImageInfo->ImageBase;
        gHookBlock = hb;
        KeReleaseSpinLock(&gXlatLock, oldIrql);
    }
    InterlockedExchangePointer(&hb->OnWriteFn, (PVOID)Np05jVpuOnWrite);
    InterlockedExchangePointer(&hb->OnReadFn,  (PVOID)Np05jVpuOnRead);
    InterlockedExchange(&gXlatArmed, 1);

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[Np05jVpuXlat] ARMED on qcdxkm8480.sys @ %p (HookBlock=%p, Mode=%ld)\n",
        gQcdxBase, hb, gXlatMode));
}

static VOID
Np05jVpuEnsureDoorbellMapped(VOID)
{
    PHYSICAL_ADDRESS pa;
    PVOID va;

    if (gCpuCsRw != NULL || KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return;
    }
    pa.QuadPart = (LONGLONG)SM8750_VPU_CPU_CS_PA;
    va = MmMapIoSpaceEx(pa, SM8750_VPU_CPU_CS_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    if (va != NULL) {
        if (InterlockedCompareExchangePointer(&gCpuCsRw, va, NULL) != NULL) {
            MmUnmapIoSpace(va, SM8750_VPU_CPU_CS_SIZE);
        }
    }
}

VOID
Np05jVpuXlatInit(VOID)
{
    NTSTATUS st;

    if (gXlatInited) {
        return;
    }
    KeInitializeSpinLock(&gXlatLock);
    ExInitializeRundownProtection(&gXlatRundown);
    gXlatInited = TRUE;
    Np05jVpuEnsureDoorbellMapped();

    st = PsSetLoadImageNotifyRoutine(Np05jVpuImageLoadNotify);
    if (NT_SUCCESS(st)) {
        gNotifyRegistered = TRUE;
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[Np05jVpuXlat] Initialized (LoadImageNotify registered, Doorbell=%p, Mode=%ld)\n",
            gCpuCsRw, gXlatMode));
    } else {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[Np05jVpuXlat] PsSetLoadImageNotifyRoutine failed: 0x%08x\n", st));
    }
}

VOID
Np05jVpuXlatUnload(VOID)
{
    PNP05J_VPU_HOOK_BLOCK hb = NULL;
    PVOID cpuCs = NULL;

    if (!gXlatInited) {
        return;
    }
    if (gNotifyRegistered) {
        (VOID)PsRemoveLoadImageNotifyRoutine(Np05jVpuImageLoadNotify);
        gNotifyRegistered = FALSE;
    }

    {
        KIRQL oldIrql;
        KeAcquireSpinLock(&gXlatLock, &oldIrql);
        hb             = gHookBlock;
        gHookBlock     = NULL;
        gQcdxBase      = NULL;
        gCmdQueue      = NULL;
        gCmdQueueBufVa = NULL;
        gMsgQueue      = NULL;
        gMsgQueueBufVa = NULL;
        gEngineVa      = NULL;
        gOrigWriteFn   = NULL;
        gOrigReadFn    = NULL;
        KeReleaseSpinLock(&gXlatLock, oldIrql);
    }

    if (hb != NULL && InterlockedExchange(&gXlatArmed, 0) != 0) {
        InterlockedExchangePointer(&hb->OnWriteFn, NULL);
        InterlockedExchangePointer(&hb->OnReadFn,  NULL);
    } else {
        InterlockedExchange(&gXlatArmed, 0);
    }

    /* Drain all in-flight OnWrite/OnRead hooks and C2_SEND/MSGQ_PEEK IOCTLs before tearing down */
    ExWaitForRundownProtectionRelease(&gXlatRundown);

    cpuCs = InterlockedExchangePointer(&gCpuCsRw, NULL);
    if (cpuCs != NULL) {
        MmUnmapIoSpace(cpuCs, SM8750_VPU_CPU_CS_SIZE);
    }
    gXlatInited = FALSE;
}

BOOLEAN
Np05jVpuXlatHandleIoctl(
    _In_ WDFREQUEST Request,
    _In_ ULONG      IoControlCode,
    _In_ SIZE_T     InputBufferLength,
    _In_ SIZE_T     OutputBufferLength
    )
{
    NTSTATUS st;
    KIRQL oldIrql;

    if (IoControlCode == IOCTL_NP05J_VPU_XLAT_CTL) {
        PNP05J_VPU_XLAT_STATUS outSt = NULL;

        if (InputBufferLength >= sizeof(NP05J_VPU_XLAT_CTL_IN)) {
            PNP05J_VPU_XLAT_CTL_IN inCtl = NULL;
            st = WdfRequestRetrieveInputBuffer(Request, sizeof(*inCtl), (PVOID *)&inCtl, NULL);
            if (NT_SUCCESS(st) && inCtl != NULL) {
                if (inCtl->SetMode <= NP05J_VPU_MODE_C2_TRANSLATE) {
                    InterlockedExchange(&gXlatMode, (LONG)inCtl->SetMode);
                }
                if (inCtl->ClearLog != 0U) {
                    KeAcquireSpinLock(&gXlatLock, &oldIrql);
                    gLogUsed    = 0;
                    gLogDropped = 0;
                    KeReleaseSpinLock(&gXlatLock, oldIrql);
                }
            }
        }

        if (OutputBufferLength < sizeof(NP05J_VPU_XLAT_STATUS)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_VPU_XLAT_STATUS));
            return TRUE;
        }
        st = WdfRequestRetrieveOutputBuffer(Request, sizeof(*outSt), (PVOID *)&outSt, NULL);
        if (!NT_SUCCESS(st) || outSt == NULL) {
            WdfRequestCompleteWithInformation(Request, st, 0);
            return TRUE;
        }

        Np05jVpuEnsureDoorbellMapped();
        RtlZeroMemory(outSt, sizeof(*outSt));
        KeAcquireSpinLock(&gXlatLock, &oldIrql);
        outSt->Magic           = NP05J_VPU_HOOK_MAGIC;
        outSt->Version         = NP05J_VPU_HOOK_VERSION;
        outSt->Armed           = (ULONG)gXlatArmed;
        outSt->Mode            = (ULONG)gXlatMode;
        outSt->QcdxBase        = (ULONGLONG)(ULONG_PTR)gQcdxBase;
        outSt->CmdQueueVa      = (ULONGLONG)(ULONG_PTR)gCmdQueue;
        outSt->CmdQueueBufVa   = (ULONGLONG)(ULONG_PTR)gCmdQueueBufVa;
        outSt->MsgQueueVa      = (ULONGLONG)(ULONG_PTR)gMsgQueue;
        outSt->MsgQueueBufVa   = (ULONGLONG)(ULONG_PTR)gMsgQueueBufVa;
        outSt->EngineVa        = (ULONGLONG)(ULONG_PTR)gEngineVa;
        outSt->CmdQStartAddr   = gCmdQStartAddr;
        outSt->MsgQStartAddr   = gMsgQStartAddr;
        outSt->TxCount         = gTxCount;
        outSt->RxCount         = gRxCount;
        outSt->InitCount       = gInitCount;
        outSt->InterceptCount  = gInterceptCount;
        outSt->C2SentCount     = gC2SentCount;
        outSt->C2RxCount       = gC2RxCount;
        outSt->LogBytesUsed    = gLogUsed;
        outSt->LogDropped      = gLogDropped;
        outSt->LastSyncBufIova = gLastSyncBufIova;
        outSt->LastFenceId     = gLastFenceId;
        outSt->DoorbellMapped  = (gCpuCsRw != NULL) ? 1UL : 0UL;
        outSt->DoorbellCount   = gDoorbellCount;
        outSt->LastC2Status    = gLastC2Status;
        KeReleaseSpinLock(&gXlatLock, oldIrql);

        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(*outSt));
        return TRUE;
    }

    if (IoControlCode == IOCTL_NP05J_VPU_XLAT_LOG) {
        PVOID outBuf = NULL;
        ULONG copyLen = 0;

        if (OutputBufferLength < sizeof(NP05J_VPU_LOG_RECORD)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(NP05J_VPU_LOG_RECORD));
            return TRUE;
        }
        st = WdfRequestRetrieveOutputBuffer(Request, OutputBufferLength, &outBuf, NULL);
        if (!NT_SUCCESS(st) || outBuf == NULL) {
            WdfRequestCompleteWithInformation(Request, st, 0);
            return TRUE;
        }

        KeAcquireSpinLock(&gXlatLock, &oldIrql);
        copyLen = gLogUsed;
        if (copyLen > (ULONG)OutputBufferLength) {
            copyLen = (ULONG)OutputBufferLength;
        }
        if (copyLen > 0U) {
            RtlCopyMemory(outBuf, gLogBuf, copyLen);
            if (copyLen == gLogUsed) {
                gLogUsed = 0;
            } else {
                RtlMoveMemory(gLogBuf, &gLogBuf[copyLen], gLogUsed - copyLen);
                gLogUsed -= copyLen;
            }
        }
        KeReleaseSpinLock(&gXlatLock, oldIrql);

        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, copyLen);
        return TRUE;
    }

    if (IoControlCode == IOCTL_NP05J_VPU_C2_SEND) {
        PNP05J_VPU_C2_SEND_IN inReq = NULL;
        PVOID outBuf = NULL;
        BOOLEAN outNeedIntr = FALSE;
        ULONG outCopied = 0;
        ULONG prevC2Rx = 0;
        PVOID cmdQ, cmdBuf, eng, cpuCs;
        PFN_VED_TRY_WRITE writeFn;

        if (InputBufferLength < sizeof(NP05J_VPU_C2_SEND_IN)) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, 0);
            return TRUE;
        }
        st = WdfRequestRetrieveInputBuffer(Request, InputBufferLength, (PVOID *)&inReq, NULL);
        if (!NT_SUCCESS(st) || inReq == NULL) {
            WdfRequestCompleteWithInformation(Request, st, 0);
            return TRUE;
        }
        if (inReq->PacketBytes < sizeof(HFI_GEN2_HDR) ||
            inReq->PacketBytes > 2048UL ||
            (sizeof(NP05J_VPU_C2_SEND_IN) + inReq->PacketBytes) > InputBufferLength) {
            WdfRequestCompleteWithInformation(Request, STATUS_INVALID_PARAMETER, 0);
            return TRUE;
        }
        {
            const HFI_GEN2_HDR *hdr = (const HFI_GEN2_HDR *)((const UCHAR *)inReq + sizeof(NP05J_VPU_C2_SEND_IN));
            if (hdr->Size < sizeof(HFI_GEN2_HDR) ||
                hdr->Size > inReq->PacketBytes ||
                (hdr->Size & 3UL) != 0UL) {
                WdfRequestCompleteWithInformation(Request, STATUS_INVALID_PARAMETER, 0);
                return TRUE;
            }
        }
        if (inReq->DrainMsgQ != 0U && KeGetCurrentIrql() != PASSIVE_LEVEL) {
            WdfRequestCompleteWithInformation(Request, STATUS_INVALID_DEVICE_STATE, 0);
            return TRUE;
        }
        if (!ExAcquireRundownProtection(&gXlatRundown)) {
            WdfRequestCompleteWithInformation(Request, STATUS_DEVICE_NOT_READY, 0);
            return TRUE;
        }

        KeAcquireSpinLock(&gXlatLock, &oldIrql);
        cmdQ     = gCmdQueue;
        cmdBuf   = gCmdQueueBufVa;
        eng      = gEngineVa;
        writeFn  = gOrigWriteFn;
        prevC2Rx = gC2RxCount;
        KeReleaseSpinLock(&gXlatLock, oldIrql);

        if (cmdQ == NULL || cmdBuf == NULL || eng == NULL || writeFn == NULL ||
            InterlockedCompareExchange(&gXlatArmed, 0, 0) == 0) {
            ExReleaseRundownProtection(&gXlatRundown);
            WdfRequestCompleteWithInformation(Request, STATUS_DEVICE_NOT_READY, 0);
            return TRUE;
        }

        Np05jVpuEnsureDoorbellMapped();
        cpuCs = InterlockedCompareExchangePointer(&gCpuCsRw, NULL, NULL);

        PUCHAR pktPtr = (PUCHAR)inReq + sizeof(NP05J_VPU_C2_SEND_IN);
        st = writeFn(cmdQ, cmdBuf, pktPtr, &outNeedIntr, eng);

        KeAcquireSpinLock(&gXlatLock, &oldIrql);
        gLastC2Status = (ULONG)st;
        if (NT_SUCCESS(st)) {
            gC2SentCount++;
        }
        Np05jVpuLogAppendLocked(NP05J_VPU_LOG_DIR_C2TX, pktPtr, inReq->PacketBytes, 0U);
        KeReleaseSpinLock(&gXlatLock, oldIrql);

        if (NT_SUCCESS(st) && inReq->RingDoorbell != 0U && cpuCs != NULL) {
            /* Exact qcdxkm8480 SM8750 doorbell sequence (0xA0148=1, DMB, 0xA0150=1, DMB) */
            KeMemoryBarrier();
            WRITE_REGISTER_ULONG((PULONG)((PUCHAR)cpuCs + 0x0148UL), 1UL);
            KeMemoryBarrier();
            WRITE_REGISTER_ULONG((PULONG)((PUCHAR)cpuCs + SM8750_VPU_CPU_IC_SOFTINT_OFF), 1UL);
            KeMemoryBarrier();
            InterlockedIncrement((volatile LONG *)&gDoorbellCount);
        }

        /*
         * Wait passively for VIDC_IRQ -> VedDPC -> Np05jVpuOnRead to consume the C2 MSGQ reply.
         * NEVER call VedHfiWQueueTryRead concurrently from PASSIVE_LEVEL!
         */
        if (NT_SUCCESS(st) && inReq->DrainMsgQ != 0U && OutputBufferLength >= sizeof(HFI_GEN2_HDR)) {
            NTSTATUS ost = WdfRequestRetrieveOutputBuffer(Request, OutputBufferLength, &outBuf, NULL);
            if (NT_SUCCESS(ost) && outBuf != NULL) {
                ULONG maxWait = (inReq->WaitMs > 500UL) ? 500UL : inReq->WaitMs;
                ULONG waited = 0;
                while (waited <= maxWait) {
                    BOOLEAN gotReply = FALSE;
                    KeAcquireSpinLock(&gXlatLock, &oldIrql);
                    if (gC2RxCount != prevC2Rx && gC2LastReplyLen > 0U) {
                        outCopied = (gC2LastReplyLen > (ULONG)OutputBufferLength)
                            ? (ULONG)OutputBufferLength
                            : gC2LastReplyLen;
                        RtlCopyMemory(outBuf, gC2LastReply, outCopied);
                        gotReply = TRUE;
                    }
                    KeReleaseSpinLock(&gXlatLock, oldIrql);
                    if (gotReply || waited >= maxWait || KeGetCurrentIrql() != PASSIVE_LEVEL) {
                        break;
                    }
                    LARGE_INTEGER delay;
                    delay.QuadPart = -20000LL; /* 2 ms */
                    KeDelayExecutionThread(KernelMode, FALSE, &delay);
                    waited += 2UL;
                }
            }
        }

        ExReleaseRundownProtection(&gXlatRundown);
        WdfRequestCompleteWithInformation(Request, st, outCopied);
        return TRUE;
    }

    if (IoControlCode == IOCTL_NP05J_VPU_MSGQ_PEEK) {
        /*
         * Read-only race-free snapshot of CMDQ/MSGQ headers + MSGQ ring bytes [0..1023]
         * Output layout (2048 bytes):
         *   +0x000 (56B): CMDQ header copy
         *   +0x038 (56B): MSGQ header copy
         *   +0x070 (56B): DBGQ header copy (gMsgQueue + 0x38)
         *   +0x0A8 (8B):  reserved
         *   +0x0B0 (1024B): MSGQ buffer bytes starting at dword offset 0x0 (or InBuf dword offset)
         *   +0x4B0 (512B):  DBGQ buffer bytes starting at offset 0 (gMsgQueueBufVa + 0x20000)
         */
        PVOID outBuf = NULL;
        PVOID cmdQ, msgQ, msgBuf;
        ULONG msgOffDwords = 0;

        if (OutputBufferLength < 2048UL) {
            WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, 2048UL);
            return TRUE;
        }
        st = WdfRequestRetrieveOutputBuffer(Request, 2048UL, &outBuf, NULL);
        if (!NT_SUCCESS(st) || outBuf == NULL) {
            WdfRequestCompleteWithInformation(Request, st, 0);
            return TRUE;
        }
        if (InputBufferLength >= sizeof(ULONG)) {
            PULONG inOff = NULL;
            if (NT_SUCCESS(WdfRequestRetrieveInputBuffer(Request, sizeof(ULONG), (PVOID *)&inOff, NULL)) && inOff != NULL) {
                msgOffDwords = *inOff;
            }
        }

        if (!ExAcquireRundownProtection(&gXlatRundown)) {
            WdfRequestCompleteWithInformation(Request, STATUS_DEVICE_NOT_READY, 0);
            return TRUE;
        }

        KeAcquireSpinLock(&gXlatLock, &oldIrql);
        cmdQ   = gCmdQueue;
        msgQ   = gMsgQueue;
        msgBuf = gMsgQueueBufVa;
        KeReleaseSpinLock(&gXlatLock, oldIrql);

        if (cmdQ == NULL || msgQ == NULL || msgBuf == NULL ||
            InterlockedCompareExchange(&gXlatArmed, 0, 0) == 0) {
            ExReleaseRundownProtection(&gXlatRundown);
            WdfRequestCompleteWithInformation(Request, STATUS_DEVICE_NOT_READY, 0);
            return TRUE;
        }

        RtlZeroMemory(outBuf, 2048UL);
        RtlCopyMemory((PUCHAR)outBuf + 0x000, cmdQ, 56UL);
        RtlCopyMemory((PUCHAR)outBuf + 0x038, msgQ, 56UL);
        RtlCopyMemory((PUCHAR)outBuf + 0x070, (PUCHAR)msgQ + 0x38, 56UL);
        {
            const HFI_QUEUE_HDR_MIN *msgHdr = (const HFI_QUEUE_HDR_MIN *)msgQ;
            const HFI_QUEUE_HDR_MIN *dbgHdr = (const HFI_QUEUE_HDR_MIN *)((const UCHAR *)msgQ + 0x38);
            ULONG msgQBytes = (msgHdr->QSize <= 0x8000UL) ? (msgHdr->QSize * 4UL) : 0UL;
            if (msgQBytes >= 1024UL &&
                msgOffDwords < 0x7E00UL &&
                (((ULONGLONG)msgOffDwords * 4ULL) + 1024ULL) <= (ULONGLONG)msgQBytes) {
                RtlCopyMemory((PUCHAR)outBuf + 0x0B0, (PUCHAR)msgBuf + (msgOffDwords * 4UL), 1024UL);
            }
            if (msgQBytes == 0x20000UL &&
                dbgHdr->QSize >= 128UL &&
                dbgHdr->StartAddr == (msgHdr->StartAddr + 0x20000UL)) {
                RtlCopyMemory((PUCHAR)outBuf + 0x4B0, (PUCHAR)msgBuf + 0x20000UL, 512UL);
            }
        }

        ExReleaseRundownProtection(&gXlatRundown);
        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, 2048UL);
        return TRUE;
    }

    return FALSE;
}
