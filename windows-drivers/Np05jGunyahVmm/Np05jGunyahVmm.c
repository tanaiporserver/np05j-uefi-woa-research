/*
 * Np05jGunyahVmm.c — Windows 11 ARM64 KMDF 1.33 Gunyah EL2 VMM Driver
 * Target: Nubia RedMagic Astra (NP05J, Qualcomm SM8750P "SunP", TZ.XF.5.29)
 *
 * Implements Phase-1 Gunyah-WSL2 Secondary VM management from Windows EL1:
 *   1. Reads live persistent 128-byte GRMH handoff @ PA 0x819F5F00 (or IOCTL fallback)
 *      to acquire per-boot Gunyah RM MsgQ TX/RX CapIDs.
 *   2. Issues Windows ARM64 KPCR(x18)-safe HVC #0x60xx hypercalls (Np05jGunyahHcall.S).
 *   3. Allocates 2 MiB-aligned < 64 GiB contiguous RAM (HLOS pa_bits = 36) + 3 vdev
 *      MEM_SHARE buffers (0x11 virtio-blk, 0x10 virtio-vsock, 0x12 swiotlb-shm).
 *   4. Executes full RM RPC lifecycle: VM_ALLOCATE -> MEM_LEND -> 3x MEM_SHARE ->
 *      VM_CONFIG_IMAGE(auth=0, DtbSize>=0x10000) -> VM_SET_ADDRESS_LAYOUT -> VM_INIT ->
 *      VM_GET_HYP_RESOURCES -> VM_CONSOLE_OPEN -> VM_START.
 *   5. Spawns dedicated PASSIVE_LEVEL proxy-scheduler kernel threads running
 *      HVC #0x6065 (vcpu_run) + RM RX notification poller streaming hvc0 console
 *      (GH_RM_NOTIF_VM_CONSOLE_CHARS 0x56100080) into a 64 KiB ring buffer.
 *   6. Unconditional leak-proof teardown on IOCTL_STOP / FileClose / D0Exit / Unload:
 *      stop threads -> VM_STOP -> VM_CONSOLE_CLOSE -> VM_RESET -> MEM_RECLAIM (x4) ->
 *      VM_DEALLOCATE -> MmFreeContiguousMemory ONLY if all 4 parcels reclaimed cleanly.
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <ntddk.h>
#include <ntintsafe.h>
#include <wdf.h>
#include <wdmsec.h>

#include "Np05jGunyahVmmIoctl.h"
#include "Np05jSunpWsl2GuestDtb.h"

/* External KPCR(x18)-safe ARM64 HVC64 assembly wrappers (Np05jGunyahHcall.S) */
extern VOID   Np05jGhHcallIdentify(UINT64 Out[4]);
extern UINT64 Np05jGhHcallMsgqSend(UINT64 TxCapId, UINT64 Size, const VOID *Buf, UINT32 SendFlags, UINT64 *NotFull);
extern UINT64 Np05jGhHcallMsgqRecv(UINT64 RxCapId, VOID *Buf, UINT64 MaxSize, UINT64 *RecvSize, UINT64 *NotEmpty);
extern UINT64 Np05jGhHcallDoorbellSend(UINT64 CapId, UINT64 FlagsMask, UINT64 *OldFlags);
extern UINT64 Np05jGhHcallWdogManage(UINT64 WdogCapId, UINT64 Op);
extern UINT64 Np05jGhHcallVcpuRun(UINT64 VcpuCapId, UINT64 R0, UINT64 R1, UINT64 R2, UINT64 OutResp[6]);
extern VOID   Np05jGhCleanDcacheRange(VOID *Addr, UINT64 Size);
extern UINT64 Np05jGhHcallVirtioAssertVirq(UINT64 CapId, UINT64 NotifyStatus, UINT64 NotifyFlags);
extern UINT64 Np05jGhHcallVirtioSetDevFeatures(UINT64 CapId, UINT32 Sel, UINT32 Features);
extern UINT64 Np05jGhHcallVirtioSetQueueNumMax(UINT64 CapId, UINT32 QueueSel, UINT32 QueueNumMax);
extern UINT64 Np05jGhHcallVirtioGetDrvFeatures(UINT64 CapId, UINT32 Sel, UINT64 *OutFeatures);
extern UINT64 Np05jGhHcallVirtioGetQueueInfo(UINT64 CapId, UINT32 QueueSel, UINT64 OutInfo[5]);
extern UINT64 Np05jGhHcallVirtioGetNotification(UINT64 CapId, UINT64 *OutVqs, UINT64 *OutReason);
extern UINT64 Np05jGhHcallVirtioAckReset(UINT64 CapId);
extern UINT64 Np05jGhHcallVirtioUpdateStatus(UINT64 CapId, UINT32 Status);

/* Gunyah EL2 & RM RPC Constants (Observed on NP05J SM8750P TZ.XF.5.29) */
#define NP05J_GRMH_PAGE_PA               0x819F5000ULL
#define NP05J_GRMH_PAGE_OFF              0x00000F00U
#define NP05J_GRMH_MAGIC                 0x484D5247U /* "GRMH" LE */
#define GUNYAH_API_INFO_PAKALA           0x5100000000008001ULL
#define NP05J_HLOS_PA_MIN                0x0000000080000000ULL
#define NP05J_HLOS_PA_36BIT_LIMIT        0x0000001000000000ULL /* 64 GiB */

#define GUNYAH_MSGQ_MAX_SIZE             240U
#define GUNYAH_MSGQ_PUSH_FLAG            1U
#define GUNYAH_ERR_OK                    0ULL
#define GUNYAH_ERR_RETRY                 2ULL
#define GUNYAH_ERR_BUSY                  14ULL
#define GUNYAH_ERR_MSGQ_EMPTY            60ULL
#define GUNYAH_ERR_MSGQ_FULL             61ULL

#define GUNYAH_RM_HDR_V1_W2              0x21U
#define GUNYAH_RM_MSG_CONT               0U
#define GUNYAH_RM_MSG_REQ                1U
#define GUNYAH_RM_MSG_REPLY              2U
#define GUNYAH_RM_MSG_NOTIF              3U
#define GUNYAH_RM_HDR_BYTES              8U
#define GUNYAH_RM_MAX_FRAG_PAYLOAD       (GUNYAH_MSGQ_MAX_SIZE - GUNYAH_RM_HDR_BYTES)
#define GUNYAH_RM_MAX_FRAGS              16U

#define GUNYAH_RM_RPC_MEM_LEND           0x51000012U
#define GUNYAH_RM_RPC_MEM_SHARE          0x51000013U
#define GUNYAH_RM_RPC_MEM_RECLAIM        0x51000015U

#define GUNYAH_RM_RPC_VM_ALLOCATE        0x56000001U
#define GUNYAH_RM_RPC_VM_DEALLOCATE      0x56000002U
#define GUNYAH_RM_RPC_VM_START           0x56000004U
#define GUNYAH_RM_RPC_VM_STOP            0x56000005U
#define GUNYAH_RM_RPC_VM_RESET           0x56000006U
#define GUNYAH_RM_RPC_VM_CONFIG_IMAGE    0x56000009U
#define GUNYAH_RM_RPC_VM_INIT            0x5600000BU
#define GUNYAH_RM_RPC_VM_GET_ID          0x56000010U
#define GUNYAH_RM_RPC_VM_GET_HYP_RES     0x56000020U
#define GUNYAH_RM_RPC_VM_SET_ADDR_LAYOUT 0x56000034U
#define GUNYAH_RM_RPC_VM_CONSOLE_OPEN    0x56000081U
#define GUNYAH_RM_RPC_VM_CONSOLE_CLOSE   0x56000082U
#define GUNYAH_RM_RPC_VM_CONSOLE_WRITE   0x56000083U
#define GUNYAH_RM_RPC_VM_CONSOLE_FLUSH   0x56000084U

#define GUNYAH_RM_NOTIF_VM_EXITED        0x56100001U
#define GUNYAH_RM_NOTIF_VM_STATUS        0x56100008U
#define GUNYAH_RM_NOTIF_VM_CONSOLE_CHARS 0x56100080U

#define GUNYAH_MEM_HANDLE_INVAL          0xFFFFFFFFU
#define GUNYAH_VMID_HLOS                 3U
#define GUNYAH_RM_ACL_RW                 6U
#define GUNYAH_RM_ACL_RWX                7U
#define GUNYAH_RM_RES_TYPE_DOORBELL      2U
#define GUNYAH_RM_RES_TYPE_WDOG          8U
#define GUNYAH_RM_RES_TYPE_VIRTIO_MMIO   6U
#define GUNYAH_RM_RES_TYPE_VCPU          4U
#define GUNYAH_CONSOLE_WRITE_MAX_BYTES   16384U
#define GUNYAH_VCPU_STATE_READY          0ULL
#define GUNYAH_VCPU_STATE_EXPECTS_WAKEUP 1ULL
#define GUNYAH_VCPU_STATE_POWERED_OFF    2ULL
#define GUNYAH_VCPU_STATE_BLOCKED        3ULL
#define GUNYAH_VCPU_STATE_VMMIO_READ     4ULL
#define GUNYAH_VCPU_STATE_VMMIO_WRITE    5ULL
#define GUNYAH_VCPU_STATE_PAGE_FAULT     7ULL

#define GUNYAH_CONSOLE_RING_SIZE         262144U /* 256 KiB */
#define GUNYAH_RM_REASM_BUF_SIZE         (GUNYAH_RM_MAX_FRAGS * GUNYAH_RM_MAX_FRAG_PAYLOAD)
#define GUNYAH_VDEV_POOL_ALLOC_SIZE      0x00600000ULL /* 6 MiB raw for 2 MiB-aligned 4 MiB vdev pool */
#define NP05J_GH_POOL_TAG                'VGpN'

#pragma pack(push, 1)
typedef struct _GH_RM_HDR {
    UINT8   ApiVerHdrWords;
    UINT8   MsgTypeFrags;
    UINT16  SeqNum;
    UINT32  MsgId;
} GH_RM_HDR;

typedef struct _GH_VMID_REQ {
    UINT16  Vmid;
    UINT16  Reserved;
} GH_VMID_REQ;

typedef struct _GH_VM_STOP_REQ {
    UINT16  Vmid;
    UINT8   Flags;
    UINT8   Reserved;
    UINT32  StopReason;
} GH_VM_STOP_REQ;

typedef struct _GH_VM_CONFIG_IMAGE_REQ {
    UINT16  Vmid;
    UINT16  AuthMechanism;
    UINT32  MemHandle;
    UINT64  ImageOffset;
    UINT64  ImageSize;
    UINT64  DtbOffset;
    UINT64  DtbSize;
} GH_VM_CONFIG_IMAGE_REQ;

typedef struct _GH_VM_ADDR_LAYOUT_REQ {
    UINT16  Vmid;
    UINT16  Reserved;
    UINT32  RangeId;
    UINT64  RangeBase;
    UINT64  RangeSize;
} GH_VM_ADDR_LAYOUT_REQ;

typedef struct _GH_MEM_ACL {
    UINT16  Vmid;
    UINT8   Perms;
    UINT8   Reserved;
} GH_MEM_ACL;

typedef struct _GH_MEM_SGL {
    UINT64  IpaBase;
    UINT64  Size;
} GH_MEM_SGL;

typedef struct _GH_MEM_LEND_1ACL_REQ {
    UINT8       MemType;
    UINT8       Reserved0;
    UINT8       Flags;
    UINT8       Reserved1;
    UINT32      Label;
    UINT32      AclCount;
    GH_MEM_ACL  Acl[1];
    UINT16      SglCount;
    UINT16      Reserved2;
    GH_MEM_SGL  Sgl[1];
    UINT16      MemAttrCount;
    UINT16      Reserved3;
} GH_MEM_LEND_1ACL_REQ;

typedef struct _GH_MEM_SHARE_2ACL_REQ {
    UINT8       MemType;
    UINT8       Reserved0;
    UINT8       Flags;
    UINT8       Reserved1;
    UINT32      Label;
    UINT32      AclCount;
    GH_MEM_ACL  Acl[2];
    UINT16      SglCount;
    UINT16      Reserved2;
    GH_MEM_SGL  Sgl[1];
    UINT16      MemAttrCount;
    UINT16      Reserved3;
} GH_MEM_SHARE_2ACL_REQ;

typedef struct _GH_MEM_RECLAIM_REQ {
    UINT32  MemHandle;
    UINT32  Flags;
} GH_MEM_RECLAIM_REQ;

typedef struct _GH_CONSOLE_WRITE_HDR {
    UINT16  Vmid;
    UINT16  NumBytes;
} GH_CONSOLE_WRITE_HDR;

typedef struct _GH_NOTIF_CONSOLE_CHARS {
    UINT16  Vmid;
    UINT16  NumBytes;
} GH_NOTIF_CONSOLE_CHARS;

typedef struct _GH_NOTIF_VM_STATUS {
    UINT16  Vmid;
    UINT16  Reserved;
    UINT8   VmStatus;
    UINT8   OsStatus;
    UINT16  AppStatus;
} GH_NOTIF_VM_STATUS;

typedef struct _GH_NOTIF_VM_EXITED {
    UINT16  Vmid;
    UINT16  ExitType;
    UINT32  ExitReasonSize;
} GH_NOTIF_VM_EXITED;
#pragma pack(pop)

C_ASSERT(sizeof(NP05J_GRMH_HANDOFF) == 128);
C_ASSERT(sizeof(NP05J_GH_RESOURCE_DESC) == 44);
C_ASSERT(sizeof(GH_VM_CONFIG_IMAGE_REQ) == 40);
C_ASSERT(sizeof(GH_VM_ADDR_LAYOUT_REQ) == 24);
C_ASSERT(sizeof(GH_MEM_LEND_1ACL_REQ) == 40);
C_ASSERT(sizeof(GH_MEM_SHARE_2ACL_REQ) == 44);
C_ASSERT(sizeof(GH_MEM_RECLAIM_REQ) == 8);
C_ASSERT(sizeof(GH_VM_STOP_REQ) == 8);

/* Forward declaration for vCPU thread context */
struct _NP05J_GH_DEV_CTX;

typedef struct _NP05J_GH_VCPU_CTX {
    struct _NP05J_GH_DEV_CTX *DevCtx;
    UINT32                    VcpuIdx;
    UINT64                    CapId;
    PETHREAD                  ThreadObj;
    volatile LONG             InUse;
    volatile LONG             CancelRequested;
    KEVENT                    WakeEvent;
} NP05J_GH_VCPU_CTX;

typedef struct _NP05J_GH_DOORBELL_SLOT {
    BOOLEAN                   Active;
    WDFFILEOBJECT             OwnerFileObj;
    UINT64                    GpaAddress;
    UINT64                    MatchValue;
    UINT32                    Length;
    UINT32                    Flags;
    PKEVENT                   EventObj;
    UINT64                    HitCount;
} NP05J_GH_DOORBELL_SLOT;

typedef struct _NP05J_GH_VIRTIO_DEV {
    BOOLEAN                   Active;
    UINT32                    Label;
    UINT32                    VirqNum;
    UINT64                    CapId;
    UINT64                    BasePa;
    UINT64                    Size;
    PVOID                     MappedVa;
} NP05J_GH_VIRTIO_DEV;

typedef struct _NP05J_GH_DEV_CTX {
    WDFDEVICE               Device;
    KMUTEX                  VmLock;         /* Serializes VM lifecycle IOCTLs (PASSIVE_LEVEL) */
    KMUTEX                  RmLock;         /* Serializes RM TX/RX MsgQ HVC calls (PASSIVE_LEVEL) */
    KSPIN_LOCK              ConsoleLock;    /* Protects ConsoleRing */
    KSPIN_LOCK              DoorbellLock;   /* Protects Doorbells[] */

    /* Handoff & EL2 Identify */
    BOOLEAN                 HandoffValid;
    BOOLEAN                 GunyahActive;
    NP05J_GRMH_HANDOFF      Grmh;
    UINT64                  LiveIdentify[4];
    UINT16                  NextSeqNum;
    INT32                   RmSmokeErr;

    /* Active VM memory & state */
    UINT32                  VmState;
    UINT32                  BootFlags;
    UINT16                  GuestVmid;
    BOOLEAN                 ConsoleOpened;
    BOOLEAN                 VmInited;
    BOOLEAN                 VmStarted;
    BOOLEAN                 MainRamIsShared;
    WDFFILEOBJECT           OwnerFileObj;
    volatile LONG           StopRequested;
    volatile LONG           LegacyGbdgEnabled;
    EX_RUNDOWN_REF          ExternalRunnerRundown;
    BOOLEAN                 ExternalRunnerRundownActive;

    /* In-kernel VMMIO write doorbell match table (ioeventfd fast-path) */
    NP05J_GH_DOORBELL_SLOT  Doorbells[NP05J_GH_MAX_DOORBELLS];

    /* Main Guest RAM (contiguous < 64 GiB, 2 MiB aligned) */
    PVOID                   MainRawVa;
    UINT8                  *MainAlignedVa;
    UINT64                  MainAlignedPa;
    UINT64                  MainRamSize;
    UINT64                  ImageOffset;
    UINT64                  ImageSize;
    UINT64                  DtbOffset;
    UINT64                  DtbRegionSize;
    UINT32                  MainMemHandle;

    /* 3x Vdev Shared Pool (0x11 virtio-blk 16 KiB, 0x10 virtio-vsock 64 KiB, 0x12 swiotlb 2 MiB) */
    PVOID                   VdevRawVa;
    UINT8                  *VdevAlignedVa;
    UINT64                  VdevAlignedPa;
    UINT32                  VdevHandles[3];
    UINT32                  VdevSharedMask;

    /* Hyp resources returned by VM_GET_HYP_RESOURCES */
    UINT32                  ResourceCount;
    NP05J_GH_RESOURCE_DESC  Resources[NP05J_GH_MAX_RESOURCES];
    UINT32                  VcpuCount;
    UINT64                  WdogCapId;
    NP05J_GH_VCPU_CTX       Vcpus[NP05J_GH_MAX_VCPUS];
    UINT32                  VirtioDevCount;
    NP05J_GH_VIRTIO_DEV     VirtioDevs[NP05J_GH_MAX_VIRTIO_DEVS];
    PETHREAD                RmPollerThread;

    /* RM RPC telemetry */
    INT32                   LastAllocErr;
    INT32                   LastLendErr;
    INT32                   LastShareErr;
    INT32                   LastConfigErr;
    INT32                   LastLayoutErr;
    INT32                   LastInitErr;
    INT32                   LastGetResErr;
    INT32                   LastConsoleOpenErr;
    INT32                   LastStartErr;
    INT32                   LastStopErr;
    INT32                   LastResetErr;
    INT32                   LastReclaimErr;
    INT32                   LastDeallocErr;

    /* Live execution & notification telemetry */
    volatile LONG           VmExited;
    volatile LONG           LastExitType;
    volatile LONG           LastVmStatus;
    volatile LONG           LastOsStatus;
    volatile LONG           RmNotifCount;
    volatile LONG64         VcpuRunCount[NP05J_GH_MAX_VCPUS];
    volatile LONG64         VcpuLastErr[NP05J_GH_MAX_VCPUS];
    volatile LONG64         VcpuLastState[NP05J_GH_MAX_VCPUS];
    volatile LONG64         VcpuLastData0[NP05J_GH_MAX_VCPUS];
    volatile LONG64         VmmioExitCount;
    volatile LONG64         LastVmmioAddr;
    volatile LONG64         LastVmmioData;
    UINT32                  PagesLeaked;

    /* Console RX ring buffer (64 KiB, pool-allocated so KMDF context stays < 8 KiB) */
    UINT8                  *ConsoleRing;
    UINT32                  ConsoleHead;
    UINT32                  ConsoleTail;
    UINT32                  ConsoleCount;
    UINT32                  ConsoleRxTotal;
    UINT32                  ConsoleDropped;

    /* RM Notification / RPC reassembly scratch (pool-allocated, avoids kernel stack bloat) */
    UINT32                  NotifMsgId;
    UINT32                  NotifExpectCont;
    UINT32                  NotifLen;
    UINT8                  *NotifBuf;       /* guarded by RmLock */
    UINT8                  *RpcAsmBuf;      /* guarded by RmLock */
    UINT8                  *StartRespBuf;   /* guarded by VmLock */
} NP05J_GH_DEV_CTX, *PNP05J_GH_DEV_CTX;

C_ASSERT(sizeof(NP05J_GH_DEV_CTX) < 12288);

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(NP05J_GH_DEV_CTX, Np05jGhGetCtx)

static const UINT32 gVdevLabels[3]  = { 0x11U, 0x10U, 0x12U };
static const UINT64 gVdevOffsets[3] = { 0x000000ULL, 0x010000ULL, 0x200000ULL };
static const UINT64 gVdevSizes[3]   = { 0x004000ULL, 0x010000ULL, 0x200000ULL };

/* Built-in ARM64 EL1 bare-metal test payload:
 *   hvc #0x6000 ; spin 0x100000 ; PSCI_0_2_FN_SYSTEM_OFF (0x84000008) ; smc #0 ; wfi ; b .
 * Proves real Guest EL1 execution under Gunyah EL2 + RM VM_EXITED(SYSTEM_OFF=1) notification! */
static const UINT32 gBuiltInStubInsns[9] = {
    0xD40C0002U, /* hvc  #0x6000 */
    0xD2A00209U, /* mov  x9, #0x100000 */
    0xF1000529U, /* subs x9, x9, #1 */
    0x54FFFFE1U, /* b.ne -4 */
    0xD2800100U, /* mov  x0, #8 */
    0xF2B08000U, /* movk x0, #0x8400, lsl #16 */
    0xD4000003U, /* smc  #0 (PSCI SYSTEM_OFF) */
    0xD503207FU, /* wfi */
    0x14000000U  /* b . */
};

static VOID
SleepMs(UINT32 Ms)
{
    LARGE_INTEGER interval;
    interval.QuadPart = -10000LL * (LONGLONG)Ms;
    (VOID)KeDelayExecutionThread(KernelMode, FALSE, &interval);
}

static BOOLEAN
ValidateGrmh(const NP05J_GRMH_HANDOFF *H)
{
    const UINT32 *words;
    UINT32 acc = 0U;
    UINT32 i;

    if (H == NULL || H->Magic != NP05J_GRMH_MAGIC || H->Version != 1U || H->CurrentEl > 3U) {
        return FALSE;
    }
    words = (const UINT32 *)(const VOID *)H;
    for (i = 0U; i < 31U; i++) {
        acc ^= words[i];
    }
    return (acc == H->Checksum && H->TxCapId != 0ULL && H->RxCapId != 0ULL) ? TRUE : FALSE;
}

static VOID
ConsoleRingPush(PNP05J_GH_DEV_CTX Ctx, const UINT8 *Data, UINT32 Len)
{
    KIRQL oldIrql;
    UINT32 i;

    if (Len == 0U || Data == NULL || Ctx->ConsoleRing == NULL) {
        return;
    }

    KeAcquireSpinLock(&Ctx->ConsoleLock, &oldIrql);
    for (i = 0U; i < Len; i++) {
        Ctx->ConsoleRxTotal++;
        if (Ctx->ConsoleCount < GUNYAH_CONSOLE_RING_SIZE) {
            Ctx->ConsoleRing[Ctx->ConsoleHead] = Data[i];
            Ctx->ConsoleHead = (Ctx->ConsoleHead + 1U) & (GUNYAH_CONSOLE_RING_SIZE - 1U);
            Ctx->ConsoleCount++;
        } else {
            Ctx->ConsoleDropped++;
        }
    }
    KeReleaseSpinLock(&Ctx->ConsoleLock, oldIrql);
}

static UINT32
ConsoleRingPop(PNP05J_GH_DEV_CTX Ctx, UINT8 *OutBuf, UINT32 MaxLen)
{
    KIRQL oldIrql;
    UINT32 copied = 0U;

    if (OutBuf == NULL || MaxLen == 0U || Ctx->ConsoleRing == NULL) {
        return 0U;
    }

    KeAcquireSpinLock(&Ctx->ConsoleLock, &oldIrql);
    while (copied < MaxLen && Ctx->ConsoleCount > 0U) {
        OutBuf[copied++] = Ctx->ConsoleRing[Ctx->ConsoleTail];
        Ctx->ConsoleTail = (Ctx->ConsoleTail + 1U) & (GUNYAH_CONSOLE_RING_SIZE - 1U);
        Ctx->ConsoleCount--;
    }
    KeReleaseSpinLock(&Ctx->ConsoleLock, oldIrql);
    return copied;
}

static VOID
ConsoleRingClear(PNP05J_GH_DEV_CTX Ctx)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&Ctx->ConsoleLock, &oldIrql);
    Ctx->ConsoleHead    = 0U;
    Ctx->ConsoleTail    = 0U;
    Ctx->ConsoleCount   = 0U;
    Ctx->ConsoleRxTotal = 0U;
    Ctx->ConsoleDropped = 0U;
    KeReleaseSpinLock(&Ctx->ConsoleLock, oldIrql);
}

static VOID
DispatchRmNotifLocked(PNP05J_GH_DEV_CTX Ctx, UINT32 MsgId, const UINT8 *Payload, UINT32 Len)
{
    InterlockedIncrement(&Ctx->RmNotifCount);

    if (MsgId == GUNYAH_RM_NOTIF_VM_CONSOLE_CHARS && Len >= sizeof(GH_NOTIF_CONSOLE_CHARS)) {
        GH_NOTIF_CONSOLE_CHARS hdr;
        UINT32 nbytes;
        RtlCopyMemory(&hdr, Payload, sizeof(hdr));
        nbytes = hdr.NumBytes;
        if (nbytes > (Len - sizeof(hdr))) {
            nbytes = Len - sizeof(hdr);
        }
        if (nbytes > 0U) {
            ConsoleRingPush(Ctx, Payload + sizeof(hdr), nbytes);
        }
    } else if (MsgId == GUNYAH_RM_NOTIF_VM_STATUS && Len >= sizeof(GH_NOTIF_VM_STATUS)) {
        GH_NOTIF_VM_STATUS st;
        RtlCopyMemory(&st, Payload, sizeof(st));
        if (Ctx->GuestVmid == 0U || st.Vmid == Ctx->GuestVmid) {
            InterlockedExchange(&Ctx->LastVmStatus, (LONG)st.VmStatus);
            InterlockedExchange(&Ctx->LastOsStatus, (LONG)st.OsStatus);
            if (st.VmStatus == 9U /* EXITED */) {
                InterlockedExchange(&Ctx->VmExited, 1);
            }
        }
    } else if (MsgId == GUNYAH_RM_NOTIF_VM_EXITED && Len >= sizeof(GH_NOTIF_VM_EXITED)) {
        GH_NOTIF_VM_EXITED ex;
        RtlCopyMemory(&ex, Payload, sizeof(ex));
        if (Ctx->GuestVmid == 0U || ex.Vmid == Ctx->GuestVmid) {
            InterlockedExchange(&Ctx->LastExitType, (LONG)ex.ExitType);
            InterlockedExchange(&Ctx->VmExited, 1);
        }
    }
}

static VOID
FeedNotifFrameLocked(PNP05J_GH_DEV_CTX Ctx, const GH_RM_HDR *Hdr, const UINT8 *Chunk, UINT32 ChunkLen)
{
    UINT8 msgType  = Hdr->MsgTypeFrags & 0x3U;
    UINT8 numFrags = (Hdr->MsgTypeFrags >> 2) & 0x3FU;

    if (Ctx->NotifBuf == NULL) {
        return;
    }

    if (msgType == GUNYAH_RM_MSG_NOTIF) {
        Ctx->NotifMsgId      = Hdr->MsgId;
        Ctx->NotifExpectCont = (UINT32)numFrags;
        Ctx->NotifLen        = 0U;
        if (ChunkLen > 0U && ChunkLen <= GUNYAH_RM_REASM_BUF_SIZE) {
            RtlCopyMemory(Ctx->NotifBuf, Chunk, ChunkLen);
            Ctx->NotifLen = ChunkLen;
        }
        if (Ctx->NotifExpectCont == 0U) {
            DispatchRmNotifLocked(Ctx, Ctx->NotifMsgId, Ctx->NotifBuf, Ctx->NotifLen);
            Ctx->NotifMsgId = 0U;
            Ctx->NotifLen   = 0U;
        }
    } else if (msgType == GUNYAH_RM_MSG_CONT && Ctx->NotifExpectCont > 0U && Hdr->MsgId == Ctx->NotifMsgId) {
        if ((Ctx->NotifLen + ChunkLen) <= GUNYAH_RM_REASM_BUF_SIZE && ChunkLen > 0U) {
            RtlCopyMemory(Ctx->NotifBuf + Ctx->NotifLen, Chunk, ChunkLen);
            Ctx->NotifLen += ChunkLen;
        }
        Ctx->NotifExpectCont--;
        if (Ctx->NotifExpectCont == 0U) {
            DispatchRmNotifLocked(Ctx, Ctx->NotifMsgId, Ctx->NotifBuf, Ctx->NotifLen);
            Ctx->NotifMsgId = 0U;
            Ctx->NotifLen   = 0U;
        }
    }
}

static UINT32
DrainRmRxNotifsLocked(PNP05J_GH_DEV_CTX Ctx, UINT32 MaxFrames)
{
    UINT8  rxBuf[GUNYAH_MSGQ_MAX_SIZE];
    UINT32 drained = 0U;
    UINT32 rxMax;

    if (!Ctx->HandoffValid || !Ctx->GunyahActive) {
        return 0U;
    }

    rxMax = Ctx->Grmh.RxMsgSize;
    if (rxMax == 0U || rxMax > GUNYAH_MSGQ_MAX_SIZE) {
        rxMax = GUNYAH_MSGQ_MAX_SIZE;
    }

    while (drained < MaxFrames) {
        UINT64 recvSz   = 0ULL;
        UINT64 notEmpty = 0ULL;
        UINT64 ghErr;

        ghErr = Np05jGhHcallMsgqRecv(Ctx->Grmh.RxCapId, rxBuf, rxMax, &recvSz, &notEmpty);
        if (ghErr != GUNYAH_ERR_OK) {
            break;
        }
        drained++;
        if (recvSz >= GUNYAH_RM_HDR_BYTES) {
            const GH_RM_HDR *hdr = (const GH_RM_HDR *)rxBuf;
            UINT8 msgType = hdr->MsgTypeFrags & 0x3U;
            if (msgType == GUNYAH_RM_MSG_NOTIF || msgType == GUNYAH_RM_MSG_CONT) {
                FeedNotifFrameLocked(Ctx, hdr, rxBuf + GUNYAH_RM_HDR_BYTES, (UINT32)(recvSz - GUNYAH_RM_HDR_BYTES));
            }
        }
        if (notEmpty == 0ULL) {
            break;
        }
    }
    return drained;
}

static NTSTATUS
GunyahRmSendRpc(
    PNP05J_GH_DEV_CTX  Ctx,
    UINT32             MsgId,
    const VOID        *ReqPayload,
    UINT32             ReqPayloadSize,
    INT32             *OutRmErr,
    VOID              *RespPayload,
    UINT32            *RespPayloadSize
    )
{
    UINT8     txBuf[GUNYAH_MSGQ_MAX_SIZE];
    UINT8     rxBuf[GUNYAH_MSGQ_MAX_SIZE];
    UINT8    *asmBuf       = Ctx->RpcAsmBuf;
    GH_RM_HDR *txHdr;
    UINT16    seqNum;
    UINT32    totalTx;
    UINT64    ghErr;
    UINT32    retry;
    UINT32    iter;
    UINT32    asmLen       = 0U;
    UINT32    expectCont   = 0U;
    BOOLEAN   gotReply     = FALSE;
    UINT32    rxMax;
    NTSTATUS  status       = STATUS_SUCCESS;

    if (OutRmErr != NULL) {
        *OutRmErr = -1;
    }
    if (!Ctx->HandoffValid || !Ctx->GunyahActive || asmBuf == NULL) {
        return STATUS_DEVICE_NOT_READY;
    }
    if (ReqPayloadSize > GUNYAH_RM_MAX_FRAG_PAYLOAD) {
        return STATUS_BUFFER_OVERFLOW;
    }
    if (ReqPayloadSize > 0U && ReqPayload == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    (VOID)KeWaitForSingleObject(&Ctx->RmLock, Executive, KernelMode, FALSE, NULL);

    /* Process any queued notifications before issuing RPC */
    (VOID)DrainRmRxNotifsLocked(Ctx, 16U);

    seqNum = Ctx->NextSeqNum++;
    if (Ctx->NextSeqNum == 0U) {
        Ctx->NextSeqNum = 1U;
    }

    RtlZeroMemory(txBuf, sizeof(txBuf));
    txHdr                  = (GH_RM_HDR *)txBuf;
    txHdr->ApiVerHdrWords  = GUNYAH_RM_HDR_V1_W2;
    txHdr->MsgTypeFrags    = GUNYAH_RM_MSG_REQ;
    txHdr->SeqNum          = seqNum;
    txHdr->MsgId           = MsgId;
    if (ReqPayloadSize > 0U) {
        RtlCopyMemory(txBuf + GUNYAH_RM_HDR_BYTES, ReqPayload, ReqPayloadSize);
    }
    totalTx = GUNYAH_RM_HDR_BYTES + ReqPayloadSize;

    ghErr = GUNYAH_ERR_BUSY;
    for (retry = 0U; retry < 100U; retry++) {
        UINT64 notFull = 0ULL;
        ghErr = Np05jGhHcallMsgqSend(Ctx->Grmh.TxCapId, totalTx, txBuf, GUNYAH_MSGQ_PUSH_FLAG, &notFull);
        if (ghErr == GUNYAH_ERR_OK) {
            break;
        }
        if (ghErr != GUNYAH_ERR_MSGQ_FULL && ghErr != GUNYAH_ERR_RETRY && ghErr != GUNYAH_ERR_BUSY) {
            status = STATUS_IO_DEVICE_ERROR;
            goto Done;
        }
        KeStallExecutionProcessor(50U);
    }
    if (ghErr != GUNYAH_ERR_OK) {
        status = STATUS_IO_TIMEOUT;
        goto Done;
    }

    rxMax = Ctx->Grmh.RxMsgSize;
    if (rxMax == 0U || rxMax > GUNYAH_MSGQ_MAX_SIZE) {
        rxMax = GUNYAH_MSGQ_MAX_SIZE;
    }

    /* Poll up to ~2 seconds (fast 50us stalls first, then 1ms sleeps) */
    for (iter = 0U; iter < 2200U; iter++) {
        UINT64           recvSz   = 0ULL;
        UINT64           notEmpty = 0ULL;
        const GH_RM_HDR *rxHdr;
        UINT8            msgType;
        UINT8            numFrags;
        UINT32           chunkLen;

        ghErr = Np05jGhHcallMsgqRecv(Ctx->Grmh.RxCapId, rxBuf, rxMax, &recvSz, &notEmpty);
        if (ghErr == GUNYAH_ERR_MSGQ_EMPTY) {
            if (iter < 200U) {
                KeStallExecutionProcessor(50U);
            } else {
                SleepMs(1U);
            }
            continue;
        }
        if (ghErr != GUNYAH_ERR_OK) {
            status = STATUS_IO_DEVICE_ERROR;
            goto Done;
        }
        if (recvSz < GUNYAH_RM_HDR_BYTES) {
            continue;
        }

        rxHdr    = (const GH_RM_HDR *)rxBuf;
        msgType  = rxHdr->MsgTypeFrags & 0x3U;
        numFrags = (rxHdr->MsgTypeFrags >> 2) & 0x3FU;
        chunkLen = (UINT32)(recvSz - GUNYAH_RM_HDR_BYTES);

        /* Demux interleaved async notifications (e.g. console chars / VM_EXITED) cleanly! */
        if (msgType == GUNYAH_RM_MSG_NOTIF ||
            (msgType == GUNYAH_RM_MSG_CONT && !gotReply && Ctx->NotifExpectCont > 0U)) {
            FeedNotifFrameLocked(Ctx, rxHdr, rxBuf + GUNYAH_RM_HDR_BYTES, chunkLen);
            continue;
        }

        if (rxHdr->SeqNum != seqNum || rxHdr->MsgId != MsgId) {
            continue;
        }

        if (!gotReply) {
            if (msgType != GUNYAH_RM_MSG_REPLY) {
                continue;
            }
            if (numFrags >= GUNYAH_RM_MAX_FRAGS || (asmLen + chunkLen) > GUNYAH_RM_REASM_BUF_SIZE) {
                status = STATUS_BUFFER_OVERFLOW;
                goto Done;
            }
            if (chunkLen > 0U) {
                RtlCopyMemory(asmBuf + asmLen, rxBuf + GUNYAH_RM_HDR_BYTES, chunkLen);
                asmLen += chunkLen;
            }
            gotReply   = TRUE;
            expectCont = (UINT32)numFrags;
            if (expectCont == 0U) {
                break;
            }
        } else {
            if (msgType != GUNYAH_RM_MSG_CONT) {
                status = STATUS_DATA_ERROR;
                goto Done;
            }
            if ((asmLen + chunkLen) > GUNYAH_RM_REASM_BUF_SIZE) {
                status = STATUS_BUFFER_OVERFLOW;
                goto Done;
            }
            if (chunkLen > 0U) {
                RtlCopyMemory(asmBuf + asmLen, rxBuf + GUNYAH_RM_HDR_BYTES, chunkLen);
                asmLen += chunkLen;
            }
            expectCont--;
            if (expectCont == 0U) {
                break;
            }
        }
    }

    if (!gotReply || expectCont != 0U || asmLen < 4U) {
        status = STATUS_IO_TIMEOUT;
        goto Done;
    }

    {
        INT32  rmStatus = -1;
        UINT32 payloadBytes = asmLen - 4U;

        RtlCopyMemory(&rmStatus, asmBuf, sizeof(INT32));
        if (OutRmErr != NULL) {
            *OutRmErr = rmStatus;
        }
        if (RespPayloadSize != NULL) {
            UINT32 cap = *RespPayloadSize;
            *RespPayloadSize = payloadBytes;
            if (RespPayload != NULL) {
                if (cap < payloadBytes) {
                    if (cap > 0U) {
                        RtlCopyMemory(RespPayload, asmBuf + 4U, cap);
                    }
                    status = STATUS_BUFFER_TOO_SMALL;
                    goto Done;
                }
                if (payloadBytes > 0U) {
                    RtlCopyMemory(RespPayload, asmBuf + 4U, payloadBytes);
                }
            }
        }
    }

Done:
    KeReleaseMutex(&Ctx->RmLock, FALSE);
    return status;
}

static UINT32
TryDrainRmRxNotifs(PNP05J_GH_DEV_CTX Ctx, UINT32 MaxFrames)
{
    LARGE_INTEGER zeroTimeout;
    UINT32        drained = 0U;

    zeroTimeout.QuadPart = 0LL;
    if (KeWaitForSingleObject(&Ctx->RmLock, Executive, KernelMode, FALSE, &zeroTimeout) == STATUS_SUCCESS) {
        drained = DrainRmRxNotifsLocked(Ctx, MaxFrames);
        KeReleaseMutex(&Ctx->RmLock, FALSE);
    }
    return drained;
}

static VOID
RmPollerThreadRoutine(PVOID Context)
{
    PNP05J_GH_DEV_CTX ctx = (PNP05J_GH_DEV_CTX)Context;
    UINT32            hotPolls = 60U; /* Brief sub-ms burst window at boot, then 1ms sleep */

    while (InterlockedCompareExchange(&ctx->StopRequested, 0, 0) == 0) {
        UINT32 drained = 0U;
        (VOID)KeWaitForSingleObject(&ctx->RmLock, Executive, KernelMode, FALSE, NULL);
        drained = DrainRmRxNotifsLocked(ctx, 256U);
        KeReleaseMutex(&ctx->RmLock, FALSE);

        if (drained > 0U) {
            hotPolls = 60U;
        } else if (hotPolls > 0U) {
            LARGE_INTEGER yieldNow;
            hotPolls--;
            KeStallExecutionProcessor(50U);
            yieldNow.QuadPart = 0LL;
            (VOID)KeDelayExecutionThread(KernelMode, FALSE, &yieldNow);
        } else {
            SleepMs(1U);
        }
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID
VcpuRunnerThreadRoutine(PVOID Context)
{
    NP05J_GH_VCPU_CTX *vctx = (NP05J_GH_VCPU_CTX *)Context;
    PNP05J_GH_DEV_CTX  ctx  = vctx->DevCtx;
    UINT32             idx  = vctx->VcpuIdx;
    UINT64             cap  = vctx->CapId;
    UINT64             r0   = 0ULL;
    UINT64             r1   = 0ULL;
    UINT64             r2   = 0ULL;
    UINT32             readyBurst = 0U;

    while (InterlockedCompareExchange(&ctx->StopRequested, 0, 0) == 0 &&
           InterlockedCompareExchange(&ctx->VmExited, 0, 0) == 0) {
        UINT64 resp[6];
        UINT64 err;
        UINT64 st;

        RtlZeroMemory(resp, sizeof(resp));
        err = Np05jGhHcallVcpuRun(cap, r0, r1, r2, resp);
        r0 = 0ULL;
        r1 = 0ULL;
        r2 = 0ULL;

        InterlockedIncrement64(&ctx->VcpuRunCount[idx]);
        InterlockedExchange64(&ctx->VcpuLastErr[idx], (LONG64)err);
        InterlockedExchange64(&ctx->VcpuLastState[idx], (LONG64)resp[1]);
        InterlockedExchange64(&ctx->VcpuLastData0[idx], (LONG64)resp[3]);

        /* Drain RM RX MsgQ immediately on VCPU0 exit so 8-slot RM queue never overflows during dmesg burst */
        if (idx == 0U) {
            (VOID)TryDrainRmRxNotifs(ctx, 64U);
        }

        if (err == GUNYAH_ERR_RETRY) {
            readyBurst++;
            if ((readyBurst & 7U) == 0U) {
                SleepMs(1U);
            }
            continue;
        }
        if (err != GUNYAH_ERR_OK) {
            SleepMs(5U);
            continue;
        }

        st = resp[1];
        if (st == GUNYAH_VCPU_STATE_READY) {
            readyBurst++;
            /* Yield periodically so Windows host scheduler & MCP stay silky responsive */
            if ((readyBurst & 15U) == 0U) {
                SleepMs(1U);
            }
        } else if (st == GUNYAH_VCPU_STATE_EXPECTS_WAKEUP || st == GUNYAH_VCPU_STATE_BLOCKED) {
            readyBurst = 0U;
            SleepMs(1U);
        } else if (st == GUNYAH_VCPU_STATE_POWERED_OFF) {
            readyBurst = 0U;
            SleepMs(5U);
        } else if (st == GUNYAH_VCPU_STATE_VMMIO_READ || st == GUNYAH_VCPU_STATE_VMMIO_WRITE) {
            readyBurst = 0U;
            InterlockedIncrement64(&ctx->VmmioExitCount);
            InterlockedExchange64(&ctx->LastVmmioAddr, (LONG64)resp[3]);
            InterlockedExchange64(&ctx->LastVmmioData, (LONG64)resp[5]);
            /* Emulate RAZ/WI for unhandled VMMIO traps (action=0 EMULATE, data=0) */
            r0 = 0ULL;
            r1 = 0ULL;
            r2 = 0ULL;
        } else if (st == GUNYAH_VCPU_STATE_PAGE_FAULT) {
            readyBurst = 0U;
            InterlockedIncrement64(&ctx->VmmioExitCount);
            InterlockedExchange64(&ctx->LastVmmioAddr, (LONG64)resp[2]);
            InterlockedExchange64(&ctx->LastVmmioData, (LONG64)resp[4]);
            SleepMs(5U);
        } else {
            readyBurst = 0U;
            InterlockedExchange64(&ctx->LastVmmioAddr, (LONG64)resp[2]);
            InterlockedExchange64(&ctx->LastVmmioData, (LONG64)resp[4]);
            SleepMs(2U);
        }
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID
ClearAllDoorbells(PNP05J_GH_DEV_CTX Ctx)
{
    PKEVENT toDeref[NP05J_GH_MAX_DOORBELLS];
    UINT32  count = 0U;
    UINT32  i;
    KIRQL   oldIrql;

    KeAcquireSpinLock(&Ctx->DoorbellLock, &oldIrql);
    for (i = 0U; i < NP05J_GH_MAX_DOORBELLS; i++) {
        if (Ctx->Doorbells[i].Active) {
            if (Ctx->Doorbells[i].EventObj != NULL) {
                toDeref[count++] = Ctx->Doorbells[i].EventObj;
            }
            RtlZeroMemory(&Ctx->Doorbells[i], sizeof(Ctx->Doorbells[i]));
        }
    }
    KeReleaseSpinLock(&Ctx->DoorbellLock, oldIrql);

    for (i = 0U; i < count; i++) {
        ObDereferenceObject(toDeref[i]);
    }
}

static VOID
ClearDoorbellsForFile(PNP05J_GH_DEV_CTX Ctx, WDFFILEOBJECT FileObject)
{
    PKEVENT toDeref[NP05J_GH_MAX_DOORBELLS];
    UINT32  count = 0U;
    UINT32  i;
    KIRQL   oldIrql;

    if (FileObject == NULL) {
        return;
    }

    KeAcquireSpinLock(&Ctx->DoorbellLock, &oldIrql);
    for (i = 0U; i < NP05J_GH_MAX_DOORBELLS; i++) {
        if (Ctx->Doorbells[i].Active && Ctx->Doorbells[i].OwnerFileObj == FileObject) {
            if (Ctx->Doorbells[i].EventObj != NULL) {
                toDeref[count++] = Ctx->Doorbells[i].EventObj;
            }
            RtlZeroMemory(&Ctx->Doorbells[i], sizeof(Ctx->Doorbells[i]));
        }
    }
    KeReleaseSpinLock(&Ctx->DoorbellLock, oldIrql);

    for (i = 0U; i < count; i++) {
        ObDereferenceObject(toDeref[i]);
    }
}

static BOOLEAN
TryDispatchDoorbellWrite(PNP05J_GH_DEV_CTX Ctx, UINT64 Gpa, UINT64 Len, UINT64 Val)
{
    KIRQL   oldIrql;
    UINT32  i;
    BOOLEAN matched = FALSE;

    KeAcquireSpinLock(&Ctx->DoorbellLock, &oldIrql);
    for (i = 0U; i < NP05J_GH_MAX_DOORBELLS; i++) {
        NP05J_GH_DOORBELL_SLOT *s = &Ctx->Doorbells[i];
        if (!s->Active || s->GpaAddress != Gpa) {
            continue;
        }
        if ((s->Flags & NP05J_GH_DOORBELL_FLAG_MATCH_LENGTH) != 0U && (UINT64)s->Length != Len) {
            continue;
        }
        if ((s->Flags & NP05J_GH_DOORBELL_FLAG_MATCH_VALUE) != 0U && s->MatchValue != Val) {
            continue;
        }
        if (s->EventObj != NULL) {
            KeSetEvent(s->EventObj, IO_NO_INCREMENT, FALSE);
        }
        s->HitCount++;
        matched = TRUE;
    }
    KeReleaseSpinLock(&Ctx->DoorbellLock, oldIrql);
    return matched;
}

static VOID
UnmapAllVirtioDevsLocked(PNP05J_GH_DEV_CTX Ctx)
{
    UINT32 i;
    for (i = 0U; i < NP05J_GH_MAX_VIRTIO_DEVS; i++) {
        if (Ctx->VirtioDevs[i].MappedVa != NULL && Ctx->VirtioDevs[i].Size > 0ULL) {
            MmUnmapIoSpace(Ctx->VirtioDevs[i].MappedVa, (SIZE_T)Ctx->VirtioDevs[i].Size);
        }
        RtlZeroMemory(&Ctx->VirtioDevs[i], sizeof(Ctx->VirtioDevs[i]));
    }
    Ctx->VirtioDevCount = 0U;
}

static NP05J_GH_VIRTIO_DEV *
FindVirtioDevLocked(PNP05J_GH_DEV_CTX Ctx, UINT32 Label)
{
    UINT32 i;
    for (i = 0U; i < Ctx->VirtioDevCount && i < NP05J_GH_MAX_VIRTIO_DEVS; i++) {
        if (Ctx->VirtioDevs[i].Active && Ctx->VirtioDevs[i].Label == Label) {
            return &Ctx->VirtioDevs[i];
        }
    }
    return NULL;
}

static VOID
StopAndCleanupVmLocked(PNP05J_GH_DEV_CTX Ctx)
{
    UINT32   i;
    UINT8    respBuf[64];
    UINT32   respLen;
    INT32    rmErr;
    NTSTATUS st;
    BOOLEAN  allReclaimed;

    if (Ctx->VmState == NP05J_GH_VM_STATE_IDLE) {
        ClearAllDoorbells(Ctx);
        Ctx->OwnerFileObj = NULL;
        return;
    }
    Ctx->VmState = NP05J_GH_VM_STATE_STOPPING;
    InterlockedExchange(&Ctx->StopRequested, 1);
    InterlockedExchange(&Ctx->LegacyGbdgEnabled, 0);

    /* Wake any external user-mode IOCTL_NP05J_GH_VCPU_RUN callers immediately */
    for (i = 0U; i < NP05J_GH_MAX_VCPUS; i++) {
        InterlockedExchange(&Ctx->Vcpus[i].CancelRequested, 1);
        KeSetEvent(&Ctx->Vcpus[i].WakeEvent, IO_NO_INCREMENT, FALSE);
    }

    /* Issue VM_STOP (FORCE_STOP) first so Gunyah EL2 immediately kicks any vCPU inside HVC #0x6065 */
    if (Ctx->GuestVmid != 0U && Ctx->VmStarted) {
        GH_VM_STOP_REQ stopReq;
        RtlZeroMemory(&stopReq, sizeof(stopReq));
        stopReq.Vmid       = Ctx->GuestVmid;
        stopReq.Flags      = 1U; /* FORCE_STOP */
        stopReq.StopReason = 3U; /* FORCE_STOP */
        respLen            = sizeof(respBuf);
        rmErr              = -1;
        (VOID)GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_VM_STOP, &stopReq, sizeof(stopReq), &rmErr, respBuf, &respLen);
        Ctx->LastStopErr = rmErr;
        Ctx->VmStarted   = FALSE;
        SleepMs(10U);
    }

    /* Drain ALL active external VCPU_RUN callers unconditionally via EX_RUNDOWN_REF before teardown/free! */
    if (Ctx->ExternalRunnerRundownActive) {
        ExWaitForRundownProtectionRelease(&Ctx->ExternalRunnerRundown);
        Ctx->ExternalRunnerRundownActive = FALSE;
    }

    /* 1. Join kernel vCPU runner threads before tearing down VM */
    for (i = 0U; i < NP05J_GH_MAX_VCPUS; i++) {
        if (Ctx->Vcpus[i].ThreadObj != NULL) {
            (VOID)KeWaitForSingleObject(Ctx->Vcpus[i].ThreadObj, Executive, KernelMode, FALSE, NULL);
            ObDereferenceObject(Ctx->Vcpus[i].ThreadObj);
            Ctx->Vcpus[i].ThreadObj = NULL;
        }
    }

    /* Release registered doorbell PKEVENT references */
    ClearAllDoorbells(Ctx);

    /* 2. Join RM RX poller thread */
    if (Ctx->RmPollerThread != NULL) {
        (VOID)KeWaitForSingleObject(Ctx->RmPollerThread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(Ctx->RmPollerThread);
        Ctx->RmPollerThread = NULL;
    }

    /* 4. VM_CONSOLE_CLOSE (if opened) */
    if (Ctx->GuestVmid != 0U && Ctx->ConsoleOpened) {
        GH_VMID_REQ cReq = { Ctx->GuestVmid, 0U };
        respLen = sizeof(respBuf);
        rmErr   = -1;
        (VOID)GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_VM_CONSOLE_CLOSE, &cReq, sizeof(cReq), &rmErr, respBuf, &respLen);
        Ctx->ConsoleOpened = FALSE;
    }

    /* 4b. Unmap all VirtIO-MMIO HLOS register pages (0x70001000/0x70002000) BEFORE VM_RESET! */
    UnmapAllVirtioDevsLocked(Ctx);

    /* 5. VM_RESET (always if configured or inited so VM_DEALLOCATE returns 0) */
    if (Ctx->GuestVmid != 0U && (Ctx->VmInited || Ctx->LastConfigErr == 0)) {
        GH_VMID_REQ rReq = { Ctx->GuestVmid, 0U };
        respLen = sizeof(respBuf);
        rmErr   = -1;
        (VOID)GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_VM_RESET, &rReq, sizeof(rReq), &rmErr, respBuf, &respLen);
        Ctx->LastResetErr = rmErr;
        Ctx->VmInited     = FALSE;
        SleepMs(15U);
    }

    /* 6. MEM_RECLAIM 3x vdevs (reverse order) + main guest RAM */
    Ctx->LastReclaimErr = 0;
    for (i = 3U; i > 0U; i--) {
        UINT32 vi = i - 1U;
        if (Ctx->VdevHandles[vi] != GUNYAH_MEM_HANDLE_INVAL) {
            GH_MEM_RECLAIM_REQ recReq = { Ctx->VdevHandles[vi], 0U };
            respLen = sizeof(respBuf);
            rmErr   = -1;
            st = GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_MEM_RECLAIM, &recReq, sizeof(recReq), &rmErr, respBuf, &respLen);
            if (NT_SUCCESS(st) && rmErr == 0) {
                Ctx->VdevHandles[vi] = GUNYAH_MEM_HANDLE_INVAL;
            } else {
                Ctx->LastReclaimErr = rmErr;
            }
        }
    }

    if (Ctx->MainMemHandle != GUNYAH_MEM_HANDLE_INVAL) {
        GH_MEM_RECLAIM_REQ recReq = { Ctx->MainMemHandle, 0U };
        respLen = sizeof(respBuf);
        rmErr   = -1;
        st = GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_MEM_RECLAIM, &recReq, sizeof(recReq), &rmErr, respBuf, &respLen);
        if (NT_SUCCESS(st) && rmErr == 0) {
            Ctx->MainMemHandle = GUNYAH_MEM_HANDLE_INVAL;
        } else {
            Ctx->LastReclaimErr = rmErr;
        }
    }

    /* 7. VM_DEALLOCATE */
    if (Ctx->GuestVmid != 0U) {
        GH_VMID_REQ dReq = { Ctx->GuestVmid, 0U };
        respLen = sizeof(respBuf);
        rmErr   = -1;
        (VOID)GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_VM_DEALLOCATE, &dReq, sizeof(dReq), &rmErr, respBuf, &respLen);
        Ctx->LastDeallocErr = rmErr;
        Ctx->GuestVmid      = 0U;
    }

    /* Drain any leftover RX notifications */
    (VOID)KeWaitForSingleObject(&Ctx->RmLock, Executive, KernelMode, FALSE, NULL);
    (VOID)DrainRmRxNotifsLocked(Ctx, 32U);
    KeReleaseMutex(&Ctx->RmLock, FALSE);

    /* 8. CRITICAL SAFETY: Free contiguous RAM ONLY if every parcel reclaimed cleanly! */
    allReclaimed = (Ctx->MainMemHandle == GUNYAH_MEM_HANDLE_INVAL);
    if (Ctx->MainRawVa != NULL) {
        if (allReclaimed) {
            MmFreeContiguousMemory(Ctx->MainRawVa);
            Ctx->MainRawVa     = NULL;
            Ctx->MainAlignedVa = NULL;
            Ctx->MainAlignedPa = 0ULL;
            Ctx->MainRamSize   = 0ULL;
        } else {
            Ctx->PagesLeaked++;
        }
    }

    if (Ctx->VdevRawVa != NULL) {
        if (Ctx->VdevHandles[0] == GUNYAH_MEM_HANDLE_INVAL &&
            Ctx->VdevHandles[1] == GUNYAH_MEM_HANDLE_INVAL &&
            Ctx->VdevHandles[2] == GUNYAH_MEM_HANDLE_INVAL) {
            MmFreeContiguousMemory(Ctx->VdevRawVa);
            Ctx->VdevRawVa     = NULL;
            Ctx->VdevAlignedVa = NULL;
            Ctx->VdevAlignedPa = 0ULL;
        } else {
            Ctx->PagesLeaked++;
        }
    }

    Ctx->VdevSharedMask  = 0U;
    Ctx->MainRamIsShared = FALSE;
    Ctx->OwnerFileObj    = NULL;
    Ctx->VmState         = NP05J_GH_VM_STATE_IDLE;
}

static NTSTATUS
HandlePrepareVmLocked(PNP05J_GH_DEV_CTX Ctx, const NP05J_GH_PREPARE_REQ *Req, NP05J_GH_PREPARE_OUT *Out)
{
    PHYSICAL_ADDRESS lowAddr, highAddr, boundary;
    UINT64           ramSz, dtbOff, dtbReg, imgOff, imgSz;
    UINT64           rawPa, alignedPa, delta;
    PVOID            rawVa;
    UINT32           i;

    if (!Ctx->HandoffValid || !Ctx->GunyahActive) {
        return STATUS_DEVICE_NOT_READY;
    }
    if (Ctx->VmState != NP05J_GH_VM_STATE_IDLE) {
        return STATUS_DEVICE_BUSY;
    }

    ramSz  = Req->RamSize;
    imgOff = Req->ImageOffset;
    imgSz  = Req->ImageSize;
    dtbOff = Req->DtbOffset;
    dtbReg = Req->DtbRegionSize;

    if (ramSz < 0x00200000ULL || ramSz > 0x10000000ULL || (ramSz & 0x1FFFFFULL) != 0ULL) {
        return STATUS_INVALID_PARAMETER;
    }
    if (dtbReg < 0x10000ULL) {
        dtbReg = 0x10000ULL;
    }
    {
        UINT64 dtbAligned = 0ULL;
        UINT64 dtbEnd     = 0ULL;
        UINT64 imgEnd     = 0ULL;
        if (dtbReg > ramSz || !NT_SUCCESS(RtlULongLongAdd(dtbReg, 0xFFFULL, &dtbAligned))) {
            return STATUS_INVALID_PARAMETER;
        }
        dtbReg = dtbAligned & ~0xFFFULL;
        if (dtbReg < 0x10000ULL || dtbReg > ramSz) {
            return STATUS_INVALID_PARAMETER;
        }
        if ((Req->Flags & NP05J_GH_BOOT_FLAG_EMBEDDED_DTB) != 0U &&
            dtbReg < (UINT64)NP05J_SUNP_WSL2_GUEST_DTB_SIZE) {
            return STATUS_INVALID_PARAMETER;
        }
        if ((dtbOff & 0xFFFULL) != 0ULL ||
            !NT_SUCCESS(RtlULongLongAdd(dtbOff, dtbReg, &dtbEnd)) ||
            dtbEnd > ramSz) {
            return STATUS_INVALID_PARAMETER;
        }
        if (imgSz == 0ULL ||
            !NT_SUCCESS(RtlULongLongAdd(imgOff, imgSz, &imgEnd)) ||
            imgEnd > dtbOff) {
            return STATUS_INVALID_PARAMETER;
        }
        if ((Req->Flags & NP05J_GH_BOOT_FLAG_STUB_PAYLOAD) != 0U &&
            ((imgOff & 3ULL) != 0ULL || imgSz < sizeof(gBuiltInStubInsns))) {
            return STATUS_INVALID_PARAMETER;
        }
    }

    lowAddr.QuadPart  = (LONGLONG)NP05J_HLOS_PA_MIN;
    highAddr.QuadPart = (LONGLONG)(NP05J_HLOS_PA_36BIT_LIMIT - 1ULL);
    boundary.QuadPart = 0LL;

    rawVa = MmAllocateContiguousMemorySpecifyCache((SIZE_T)(ramSz + 0x200000ULL), lowAddr, highAddr, boundary, MmCached);
    if (rawVa == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    rawPa     = (UINT64)MmGetPhysicalAddress(rawVa).QuadPart;
    alignedPa = (rawPa + 0x1FFFFFULL) & ~0x1FFFFFULL;
    delta     = alignedPa - rawPa;
    if (alignedPa < NP05J_HLOS_PA_MIN || (alignedPa + ramSz) > NP05J_HLOS_PA_36BIT_LIMIT) {
        MmFreeContiguousMemory(rawVa);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    Ctx->MainRawVa     = rawVa;
    Ctx->MainAlignedVa = ((UINT8 *)rawVa) + delta;
    Ctx->MainAlignedPa = alignedPa;
    Ctx->MainRamSize   = ramSz;
    Ctx->ImageOffset   = imgOff;
    Ctx->ImageSize     = imgSz;
    Ctx->DtbOffset     = dtbOff;
    Ctx->DtbRegionSize = dtbReg;
    Ctx->BootFlags     = Req->Flags;
    Ctx->MainMemHandle = GUNYAH_MEM_HANDLE_INVAL;

    RtlZeroMemory(Ctx->MainAlignedVa, (SIZE_T)ramSz);

    if ((Req->Flags & NP05J_GH_BOOT_FLAG_SHARE_VDEVS) != 0U) {
        PVOID vraw = MmAllocateContiguousMemorySpecifyCache((SIZE_T)GUNYAH_VDEV_POOL_ALLOC_SIZE, lowAddr, highAddr, boundary, MmCached);
        if (vraw == NULL) {
            MmFreeContiguousMemory(Ctx->MainRawVa);
            Ctx->MainRawVa     = NULL;
            Ctx->MainAlignedVa = NULL;
            Ctx->MainAlignedPa = 0ULL;
            Ctx->MainRamSize   = 0ULL;
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        rawPa     = (UINT64)MmGetPhysicalAddress(vraw).QuadPart;
        alignedPa = (rawPa + 0x1FFFFFULL) & ~0x1FFFFFULL;
        delta     = alignedPa - rawPa;
        if (alignedPa < NP05J_HLOS_PA_MIN || (alignedPa + 0x00400000ULL) > NP05J_HLOS_PA_36BIT_LIMIT) {
            MmFreeContiguousMemory(vraw);
            MmFreeContiguousMemory(Ctx->MainRawVa);
            Ctx->MainRawVa     = NULL;
            Ctx->MainAlignedVa = NULL;
            Ctx->MainAlignedPa = 0ULL;
            Ctx->MainRamSize   = 0ULL;
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        Ctx->VdevRawVa     = vraw;
        Ctx->VdevAlignedVa = ((UINT8 *)vraw) + delta;
        Ctx->VdevAlignedPa = alignedPa;
        RtlZeroMemory(Ctx->VdevAlignedVa, 0x00400000U);
    }

    for (i = 0U; i < 3U; i++) {
        Ctx->VdevHandles[i] = GUNYAH_MEM_HANDLE_INVAL;
    }
    Ctx->VdevSharedMask = 0U;

    if ((Req->Flags & NP05J_GH_BOOT_FLAG_EMBEDDED_DTB) != 0U) {
        RtlCopyMemory(Ctx->MainAlignedVa + dtbOff, gNp05jSunpWsl2GuestDtb, NP05J_SUNP_WSL2_GUEST_DTB_SIZE);
    }
    if ((Req->Flags & NP05J_GH_BOOT_FLAG_STUB_PAYLOAD) != 0U) {
        RtlCopyMemory(Ctx->MainAlignedVa + imgOff, gBuiltInStubInsns, sizeof(gBuiltInStubInsns));
    }

    /* Reset telemetry for fresh VM */
    Ctx->ResourceCount      = 0U;
    Ctx->VcpuCount          = 0U;
    Ctx->WdogCapId          = 0ULL;
    Ctx->LastAllocErr       = -1;
    Ctx->LastLendErr        = -1;
    Ctx->LastShareErr       = -1;
    Ctx->LastConfigErr      = -1;
    Ctx->LastLayoutErr      = -1;
    Ctx->LastInitErr        = -1;
    Ctx->LastGetResErr      = -1;
    Ctx->LastConsoleOpenErr = -1;
    Ctx->LastStartErr       = -1;
    Ctx->LastStopErr        = -1;
    Ctx->LastResetErr       = -1;
    Ctx->LastReclaimErr     = -1;
    Ctx->LastDeallocErr     = -1;
    InterlockedExchange(&Ctx->VmExited, 0);
    InterlockedExchange(&Ctx->LastExitType, 0);
    InterlockedExchange(&Ctx->LastVmStatus, 0);
    InterlockedExchange(&Ctx->LastOsStatus, 0);
    InterlockedExchange(&Ctx->RmNotifCount, 0);
    InterlockedExchange64(&Ctx->VmmioExitCount, 0);
    InterlockedExchange64(&Ctx->LastVmmioAddr, 0);
    InterlockedExchange64(&Ctx->LastVmmioData, 0);
    for (i = 0U; i < NP05J_GH_MAX_VCPUS; i++) {
        Ctx->Vcpus[i].CapId = 0ULL;
        InterlockedExchange(&Ctx->Vcpus[i].InUse, 0);
        InterlockedExchange(&Ctx->Vcpus[i].CancelRequested, 0);
        KeClearEvent(&Ctx->Vcpus[i].WakeEvent);
        InterlockedExchange64(&Ctx->VcpuRunCount[i], 0);
        InterlockedExchange64(&Ctx->VcpuLastErr[i], 0);
        InterlockedExchange64(&Ctx->VcpuLastState[i], 0);
        InterlockedExchange64(&Ctx->VcpuLastData0[i], 0);
    }
    Ctx->MainRamIsShared = FALSE;
    ClearAllDoorbells(Ctx);
    ConsoleRingClear(Ctx);

    Ctx->VmState = NP05J_GH_VM_STATE_PREPARED;

    if (Out != NULL) {
        RtlZeroMemory(Out, sizeof(*Out));
        Out->GuestRamPa      = Ctx->MainAlignedPa;
        Out->GuestRamSize    = Ctx->MainRamSize;
        Out->VdevBasePa      = Ctx->VdevAlignedPa;
        Out->DtbEmbeddedSize = NP05J_SUNP_WSL2_GUEST_DTB_SIZE;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS
HandleStartVmLocked(PNP05J_GH_DEV_CTX Ctx)
{
    UINT8   *respBuf = Ctx->StartRespBuf;
    UINT32   respLen;
    INT32    rmErr;
    NTSTATUS st;
    UINT32   i;

    if (Ctx->VmState != NP05J_GH_VM_STATE_PREPARED || respBuf == NULL) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    /* Clean D-cache to PoC before transferring pages to Gunyah EL2 */
    Np05jGhCleanDcacheRange(Ctx->MainAlignedVa, Ctx->MainRamSize);
    if (Ctx->VdevAlignedVa != NULL) {
        Np05jGhCleanDcacheRange(Ctx->VdevAlignedVa, 0x00400000ULL);
    }

    /* 1. VM_ALLOCATE(0) */
    {
        GH_VMID_REQ req = { 0U, 0U };
        UINT16 vmid = 0U;
        respLen = GUNYAH_RM_REASM_BUF_SIZE;
        rmErr   = -1;
        st = GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_VM_ALLOCATE, &req, sizeof(req), &rmErr, respBuf, &respLen);
        Ctx->LastAllocErr = rmErr;
        if (!NT_SUCCESS(st) || rmErr != 0 || respLen < 2U) {
            goto Fail;
        }
        RtlCopyMemory(&vmid, respBuf, sizeof(UINT16));
        if (vmid == 0U || vmid == 0xFFFFU) {
            st = STATUS_IO_DEVICE_ERROR;
            goto Fail;
        }
        Ctx->GuestVmid = vmid;
    }

    /* 2. Main Guest RAM parcel: optional MEM_SHARE (HLOS RW + Guest RWX) or standard MEM_LEND */
    Ctx->MainRamIsShared = FALSE;
    if ((Ctx->BootFlags & NP05J_GH_BOOT_FLAG_SHARE_MAIN_RAM) != 0U) {
        GH_MEM_SHARE_2ACL_REQ sreq;
        RtlZeroMemory(&sreq, sizeof(sreq));
        sreq.MemType        = 0U;
        sreq.Label          = 0U;
        sreq.AclCount       = 2U;
        sreq.Acl[0].Vmid    = GUNYAH_VMID_HLOS;
        sreq.Acl[0].Perms   = GUNYAH_RM_ACL_RW;
        sreq.Acl[1].Vmid    = Ctx->GuestVmid;
        sreq.Acl[1].Perms   = GUNYAH_RM_ACL_RWX;
        sreq.SglCount       = 1U;
        sreq.Sgl[0].IpaBase = Ctx->MainAlignedPa;
        sreq.Sgl[0].Size    = Ctx->MainRamSize;
        respLen = GUNYAH_RM_REASM_BUF_SIZE;
        rmErr   = -1;
        st = GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_MEM_SHARE, &sreq, sizeof(sreq), &rmErr, respBuf, &respLen);
        Ctx->LastShareErr = rmErr;
        if (NT_SUCCESS(st) && rmErr == 0 && respLen >= 4U) {
            RtlCopyMemory(&Ctx->MainMemHandle, respBuf, sizeof(UINT32));
            Ctx->LastLendErr     = 0;
            Ctx->MainRamIsShared = TRUE;
            Ctx->VdevSharedMask |= 0x08U; /* Bit 3 = Main Guest RAM is MEM_SHARE (HLOS RW + Guest RWX) */
        } else if ((Ctx->BootFlags & NP05J_GH_BOOT_FLAG_ALLOW_LEND_FALLBACK) == 0U) {
            goto Fail;
        }
    }

    if (Ctx->MainMemHandle == GUNYAH_MEM_HANDLE_INVAL) {
        GH_MEM_LEND_1ACL_REQ lreq;
        RtlZeroMemory(&lreq, sizeof(lreq));
        lreq.MemType        = 0U;
        lreq.Label          = 0U;
        lreq.AclCount       = 1U;
        lreq.Acl[0].Vmid    = Ctx->GuestVmid;
        lreq.Acl[0].Perms   = GUNYAH_RM_ACL_RWX;
        lreq.SglCount       = 1U;
        lreq.Sgl[0].IpaBase = Ctx->MainAlignedPa;
        lreq.Sgl[0].Size    = Ctx->MainRamSize;
        respLen = GUNYAH_RM_REASM_BUF_SIZE;
        rmErr   = -1;
        st = GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_MEM_LEND, &lreq, sizeof(lreq), &rmErr, respBuf, &respLen);
        Ctx->LastLendErr = rmErr;
        if (!NT_SUCCESS(st) || rmErr != 0 || respLen < 4U) {
            goto Fail;
        }
        RtlCopyMemory(&Ctx->MainMemHandle, respBuf, sizeof(UINT32));
    }

    /* 3. Optional 3x MEM_SHARE (0x11 virtio-blk, 0x10 virtio-vsock, 0x12 swiotlb-shm) */
    if ((Ctx->BootFlags & NP05J_GH_BOOT_FLAG_SHARE_VDEVS) != 0U && Ctx->VdevAlignedVa != NULL) {
        if ((Ctx->BootFlags & NP05J_GH_BOOT_FLAG_SHARE_MAIN_RAM) == 0U) {
            Ctx->LastShareErr = 0;
        }
        for (i = 0U; i < 3U; i++) {
            GH_MEM_SHARE_2ACL_REQ sreq;
            RtlZeroMemory(&sreq, sizeof(sreq));
            sreq.MemType        = 0U;
            sreq.Label          = gVdevLabels[i];
            sreq.AclCount       = 2U;
            sreq.Acl[0].Vmid    = GUNYAH_VMID_HLOS;
            sreq.Acl[0].Perms   = GUNYAH_RM_ACL_RW;
            sreq.Acl[1].Vmid    = Ctx->GuestVmid;
            sreq.Acl[1].Perms   = GUNYAH_RM_ACL_RW;
            sreq.SglCount       = 1U;
            sreq.Sgl[0].IpaBase = Ctx->VdevAlignedPa + gVdevOffsets[i];
            sreq.Sgl[0].Size    = gVdevSizes[i];
            respLen = GUNYAH_RM_REASM_BUF_SIZE;
            rmErr   = -1;
            st = GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_MEM_SHARE, &sreq, sizeof(sreq), &rmErr, respBuf, &respLen);
            if (!NT_SUCCESS(st) || rmErr != 0 || respLen < 4U) {
                Ctx->LastShareErr = (rmErr != 0) ? rmErr : -3;
                goto Fail;
            }
            RtlCopyMemory(&Ctx->VdevHandles[i], respBuf, sizeof(UINT32));
            Ctx->VdevSharedMask |= (1U << i);
        }
    }

    /* 4. VM_CONFIG_IMAGE (auth=0 RM_VM_AUTH_NONE, 4K-aligned DtbRegionSize >= 0x10000) */
    {
        GH_VM_CONFIG_IMAGE_REQ creq;
        RtlZeroMemory(&creq, sizeof(creq));
        creq.Vmid          = Ctx->GuestVmid;
        creq.AuthMechanism = 0U;
        creq.MemHandle     = Ctx->MainMemHandle;
        creq.ImageOffset   = Ctx->ImageOffset;
        creq.ImageSize     = Ctx->ImageSize;
        creq.DtbOffset     = Ctx->DtbOffset;
        creq.DtbSize       = Ctx->DtbRegionSize;
        respLen = GUNYAH_RM_REASM_BUF_SIZE;
        rmErr   = -1;
        st = GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_VM_CONFIG_IMAGE, &creq, sizeof(creq), &rmErr, respBuf, &respLen);
        Ctx->LastConfigErr = rmErr;
        if (!NT_SUCCESS(st) || rmErr != 0) {
            goto Fail;
        }
    }

    /* 5. VM_SET_ADDRESS_LAYOUT (RangeId=0 IMAGE, Base=0x80000000, Size=MainRamSize) */
    {
        GH_VM_ADDR_LAYOUT_REQ layReq;
        RtlZeroMemory(&layReq, sizeof(layReq));
        layReq.Vmid      = Ctx->GuestVmid;
        layReq.RangeId   = 0U;
        layReq.RangeBase = 0x80000000ULL;
        layReq.RangeSize = Ctx->MainRamSize;
        respLen = GUNYAH_RM_REASM_BUF_SIZE;
        rmErr   = -1;
        (VOID)GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_VM_SET_ADDR_LAYOUT, &layReq, sizeof(layReq), &rmErr, respBuf, &respLen);
        Ctx->LastLayoutErr = rmErr;
    }

    /* 6. VM_INIT */
    {
        GH_VMID_REQ ireq = { Ctx->GuestVmid, 0U };
        respLen = GUNYAH_RM_REASM_BUF_SIZE;
        rmErr   = -1;
        st = GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_VM_INIT, &ireq, sizeof(ireq), &rmErr, respBuf, &respLen);
        Ctx->LastInitErr = rmErr;
        if (!NT_SUCCESS(st) || rmErr != 0) {
            goto Fail;
        }
        Ctx->VmInited = TRUE;
    }

    /* 7. VM_GET_HYP_RESOURCES */
    {
        GH_VMID_REQ rreq = { Ctx->GuestVmid, 0U };
        respLen = GUNYAH_RM_REASM_BUF_SIZE;
        rmErr   = -1;
        st = GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_VM_GET_HYP_RES, &rreq, sizeof(rreq), &rmErr, respBuf, &respLen);
        Ctx->LastGetResErr = rmErr;
        if (!NT_SUCCESS(st) || rmErr != 0 || respLen < sizeof(UINT32)) {
            goto Fail;
        }
        {
            UINT32 cnt = 0U;
            RtlCopyMemory(&cnt, respBuf, sizeof(UINT32));
            if (cnt > NP05J_GH_MAX_RESOURCES) {
                cnt = NP05J_GH_MAX_RESOURCES;
            }
            Ctx->ResourceCount = 0U;
            Ctx->VcpuCount     = 0U;
            for (i = 0U; i < cnt; i++) {
                UINT32 off = sizeof(UINT32) + (i * sizeof(NP05J_GH_RESOURCE_DESC));
                NP05J_GH_RESOURCE_DESC ent;
                if ((off + sizeof(NP05J_GH_RESOURCE_DESC)) > respLen) {
                    break;
                }
                RtlCopyMemory(&ent, respBuf + off, sizeof(ent));
                Ctx->Resources[Ctx->ResourceCount++] = ent;
                if (ent.ResType == GUNYAH_RM_RES_TYPE_VCPU && Ctx->VcpuCount < NP05J_GH_MAX_VCPUS) {
                    UINT64 cap = ((UINT64)ent.CapIdHigh << 32) | (UINT64)ent.CapIdLow;
                    Ctx->Vcpus[Ctx->VcpuCount].DevCtx    = Ctx;
                    Ctx->Vcpus[Ctx->VcpuCount].VcpuIdx   = Ctx->VcpuCount;
                    Ctx->Vcpus[Ctx->VcpuCount].CapId     = cap;
                    Ctx->Vcpus[Ctx->VcpuCount].ThreadObj = NULL;
                    Ctx->VcpuCount++;
                } else if (ent.ResType == GUNYAH_RM_RES_TYPE_WDOG && Ctx->WdogCapId == 0ULL) {
                    Ctx->WdogCapId = ((UINT64)ent.CapIdHigh << 32) | (UINT64)ent.CapIdLow;
                } else if (ent.ResType == GUNYAH_RM_RES_TYPE_VIRTIO_MMIO &&
                           Ctx->VirtioDevCount < NP05J_GH_MAX_VIRTIO_DEVS &&
                           ent.Base != 0ULL && ent.Size >= 0x1000ULL && ent.Size <= 0x10000ULL) {
                    PHYSICAL_ADDRESS vpa;
                    PVOID            vva;
                    vpa.QuadPart = (LONGLONG)ent.Base;
                    vva = MmMapIoSpaceEx(vpa, (SIZE_T)ent.Size, PAGE_READWRITE | PAGE_NOCACHE);
                    if (vva != NULL) {
                        NP05J_GH_VIRTIO_DEV *vd = &Ctx->VirtioDevs[Ctx->VirtioDevCount++];
                        vd->Active   = TRUE;
                        vd->Label    = ent.ResourceLabel;
                        vd->VirqNum  = ent.VirqNum;
                        vd->CapId    = ((UINT64)ent.CapIdHigh << 32) | (UINT64)ent.CapIdLow;
                        vd->BasePa   = ent.Base;
                        vd->Size     = ent.Size;
                        vd->MappedVa = vva;
                    }
                }
            }
        }
    }

    /* 8. Optional VM_CONSOLE_OPEN (0x56000081) */
    if ((Ctx->BootFlags & NP05J_GH_BOOT_FLAG_OPEN_CONSOLE) != 0U) {
        GH_VMID_REQ creq = { Ctx->GuestVmid, 0U };
        respLen = GUNYAH_RM_REASM_BUF_SIZE;
        rmErr   = -1;
        st = GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_VM_CONSOLE_OPEN, &creq, sizeof(creq), &rmErr, respBuf, &respLen);
        Ctx->LastConsoleOpenErr = rmErr;
        if (NT_SUCCESS(st) && rmErr == 0) {
            Ctx->ConsoleOpened = TRUE;
        }
    }

    /* 9. If DEFER_VM_START is set, pause in INITED state so user can configure VirtIO-MMIO before VM_START */
    if ((Ctx->BootFlags & NP05J_GH_BOOT_FLAG_DEFER_VM_START) != 0U) {
        Ctx->VmState = NP05J_GH_VM_STATE_INITED;
        return STATUS_SUCCESS;
    }

    /* Otherwise immediately launch VM_START + RM poller (+ kernel vCPU threads unless EXTERNAL_VCPU_RUN) */
    InterlockedExchange(&Ctx->StopRequested, 0);
    if ((Ctx->BootFlags & (NP05J_GH_BOOT_FLAG_START_VCPUS | NP05J_GH_BOOT_FLAG_EXTERNAL_VCPU_RUN)) != 0U) {
        GH_VMID_REQ sreq = { Ctx->GuestVmid, 0U };
        HANDLE      hThr = NULL;

        respLen = GUNYAH_RM_REASM_BUF_SIZE;
        rmErr   = -1;
        st = GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_VM_START, &sreq, sizeof(sreq), &rmErr, respBuf, &respLen);
        Ctx->LastStartErr = rmErr;
        if (!NT_SUCCESS(st) || rmErr != 0) {
            goto Fail;
        }
        Ctx->VmStarted = TRUE;
        ExInitializeRundownProtection(&Ctx->ExternalRunnerRundown);
        Ctx->ExternalRunnerRundownActive = TRUE;
        Ctx->VmState   = NP05J_GH_VM_STATE_RUNNING;

        /* Gate legacy "GBDG" shm[0] snooping strictly OFF when EXTERNAL_VCPU_RUN / DEFER_VM_START / WHP active */
        if ((Ctx->BootFlags & (NP05J_GH_BOOT_FLAG_EXTERNAL_VCPU_RUN | NP05J_GH_BOOT_FLAG_DEFER_VM_START)) == 0U &&
            Ctx->VdevAlignedVa != NULL && (Ctx->VdevSharedMask & 1U) != 0U) {
            InterlockedExchange(&Ctx->LegacyGbdgEnabled, 1);
        } else {
            InterlockedExchange(&Ctx->LegacyGbdgEnabled, 0);
        }

        /* Spawn RM RX notification poller thread */
        st = PsCreateSystemThread(&hThr, THREAD_ALL_ACCESS, NULL, NULL, NULL, RmPollerThreadRoutine, Ctx);
        if (!NT_SUCCESS(st)) {
            goto Fail;
        }
        st = ObReferenceObjectByHandle(hThr, THREAD_ALL_ACCESS, *PsThreadType, KernelMode, (PVOID *)&Ctx->RmPollerThread, NULL);
        ZwClose(hThr);
        if (!NT_SUCCESS(st)) {
            Ctx->RmPollerThread = NULL;
            goto Fail;
        }

        /* Spawn kernel proxy-scheduler threads ONLY when NOT in EXTERNAL_VCPU_RUN mode */
        if ((Ctx->BootFlags & NP05J_GH_BOOT_FLAG_EXTERNAL_VCPU_RUN) == 0U) {
            for (i = 0U; i < Ctx->VcpuCount; i++) {
                hThr = NULL;
                st = PsCreateSystemThread(&hThr, THREAD_ALL_ACCESS, NULL, NULL, NULL, VcpuRunnerThreadRoutine, &Ctx->Vcpus[i]);
                if (!NT_SUCCESS(st)) {
                    goto Fail;
                }
                st = ObReferenceObjectByHandle(hThr, THREAD_ALL_ACCESS, *PsThreadType, KernelMode, (PVOID *)&Ctx->Vcpus[i].ThreadObj, NULL);
                ZwClose(hThr);
                if (!NT_SUCCESS(st)) {
                    Ctx->Vcpus[i].ThreadObj = NULL;
                    goto Fail;
                }
            }
        }
    } else {
        ExInitializeRundownProtection(&Ctx->ExternalRunnerRundown);
        Ctx->ExternalRunnerRundownActive = TRUE;
        Ctx->VmState = NP05J_GH_VM_STATE_RUNNING;
        InterlockedExchange(&Ctx->LegacyGbdgEnabled, 0);
    }

    return STATUS_SUCCESS;

Fail:
    StopAndCleanupVmLocked(Ctx);
    return NT_SUCCESS(st) ? STATUS_IO_DEVICE_ERROR : st;
}

static NTSTATUS
HandleLaunchVmLocked(PNP05J_GH_DEV_CTX Ctx)
{
    UINT8   *respBuf = Ctx->StartRespBuf;
    UINT32   respLen;
    INT32    rmErr;
    NTSTATUS st;
    UINT32   i;
    HANDLE   hThr = NULL;

    if (Ctx->VmState != NP05J_GH_VM_STATE_INITED || Ctx->GuestVmid == 0U || respBuf == NULL) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    InterlockedExchange(&Ctx->StopRequested, 0);
    if ((Ctx->BootFlags & (NP05J_GH_BOOT_FLAG_START_VCPUS | NP05J_GH_BOOT_FLAG_EXTERNAL_VCPU_RUN)) != 0U) {
        GH_VMID_REQ sreq = { Ctx->GuestVmid, 0U };
        respLen = GUNYAH_RM_REASM_BUF_SIZE;
        rmErr   = -1;
        st = GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_VM_START, &sreq, sizeof(sreq), &rmErr, respBuf, &respLen);
        Ctx->LastStartErr = rmErr;
        if (!NT_SUCCESS(st) || rmErr != 0) {
            return NT_SUCCESS(st) ? STATUS_IO_DEVICE_ERROR : st;
        }
        Ctx->VmStarted = TRUE;
        ExInitializeRundownProtection(&Ctx->ExternalRunnerRundown);
        Ctx->ExternalRunnerRundownActive = TRUE;
        Ctx->VmState   = NP05J_GH_VM_STATE_RUNNING;
        /* DEFER_VM_START / WHP path: keep legacy "GBDG" snooping strictly OFF */
        InterlockedExchange(&Ctx->LegacyGbdgEnabled, 0);

        st = PsCreateSystemThread(&hThr, THREAD_ALL_ACCESS, NULL, NULL, NULL, RmPollerThreadRoutine, Ctx);
        if (!NT_SUCCESS(st)) {
            StopAndCleanupVmLocked(Ctx);
            return st;
        }
        st = ObReferenceObjectByHandle(hThr, THREAD_ALL_ACCESS, *PsThreadType, KernelMode, (PVOID *)&Ctx->RmPollerThread, NULL);
        ZwClose(hThr);
        if (!NT_SUCCESS(st)) {
            Ctx->RmPollerThread = NULL;
            StopAndCleanupVmLocked(Ctx);
            return st;
        }

        if ((Ctx->BootFlags & NP05J_GH_BOOT_FLAG_EXTERNAL_VCPU_RUN) == 0U) {
            for (i = 0U; i < Ctx->VcpuCount; i++) {
                hThr = NULL;
                st = PsCreateSystemThread(&hThr, THREAD_ALL_ACCESS, NULL, NULL, NULL, VcpuRunnerThreadRoutine, &Ctx->Vcpus[i]);
                if (!NT_SUCCESS(st)) {
                    StopAndCleanupVmLocked(Ctx);
                    return st;
                }
                st = ObReferenceObjectByHandle(hThr, THREAD_ALL_ACCESS, *PsThreadType, KernelMode, (PVOID *)&Ctx->Vcpus[i].ThreadObj, NULL);
                ZwClose(hThr);
                if (!NT_SUCCESS(st)) {
                    Ctx->Vcpus[i].ThreadObj = NULL;
                    StopAndCleanupVmLocked(Ctx);
                    return st;
                }
            }
        }
    } else {
        ExInitializeRundownProtection(&Ctx->ExternalRunnerRundown);
        Ctx->ExternalRunnerRundownActive = TRUE;
        Ctx->VmState = NP05J_GH_VM_STATE_RUNNING;
        InterlockedExchange(&Ctx->LegacyGbdgEnabled, 0);
    }

    return STATUS_SUCCESS;
}

static VOID
FillInfoOut(PNP05J_GH_DEV_CTX Ctx, NP05J_GH_INFO_OUT *Out)
{
    UINT32 i;
    KIRQL  oldIrql;

    RtlZeroMemory(Out, sizeof(*Out));
    Out->Version            = NP05J_GUNYAH_VMM_VERSION;
    Out->StructSize         = sizeof(*Out);
    Out->HandoffValid       = Ctx->HandoffValid ? 1U : 0U;
    Out->GunyahActive       = Ctx->GunyahActive ? 1U : 0U;
    Out->LiveApiInfo        = Ctx->LiveIdentify[0];
    Out->LiveFlags0         = Ctx->LiveIdentify[1];
    Out->TxCapId            = Ctx->Grmh.TxCapId;
    Out->RxCapId            = Ctx->Grmh.RxCapId;
    Out->HostVmid           = Ctx->Grmh.VmId;
    Out->RmSmokeErr         = (UINT32)Ctx->RmSmokeErr;
    Out->VmState            = Ctx->VmState;
    Out->GuestVmid          = Ctx->GuestVmid;
    Out->VcpuCount          = (UINT16)Ctx->VcpuCount;
    Out->ResourceCount      = Ctx->ResourceCount;
    Out->BootFlags          = Ctx->BootFlags;
    Out->GuestRamPa         = Ctx->MainAlignedPa;
    Out->GuestRamSize       = Ctx->MainRamSize;
    Out->MainMemHandle      = Ctx->MainMemHandle;
    Out->VdevSharedMask     = Ctx->VdevSharedMask;
    Out->LastAllocErr       = Ctx->LastAllocErr;
    Out->LastLendErr        = Ctx->LastLendErr;
    Out->LastShareErr       = Ctx->LastShareErr;
    Out->LastConfigErr      = Ctx->LastConfigErr;
    Out->LastLayoutErr      = Ctx->LastLayoutErr;
    Out->LastInitErr        = Ctx->LastInitErr;
    Out->LastGetResErr      = Ctx->LastGetResErr;
    Out->LastConsoleOpenErr = Ctx->LastConsoleOpenErr;
    Out->LastStartErr       = Ctx->LastStartErr;
    Out->LastStopErr        = Ctx->LastStopErr;
    Out->LastResetErr       = Ctx->LastResetErr;
    Out->LastReclaimErr     = Ctx->LastReclaimErr;
    Out->LastDeallocErr     = Ctx->LastDeallocErr;
    Out->VmExited           = (UINT32)InterlockedCompareExchange(&Ctx->VmExited, 0, 0);
    Out->LastExitType       = (UINT32)InterlockedCompareExchange(&Ctx->LastExitType, 0, 0);
    Out->LastVmStatus       = (UINT32)InterlockedCompareExchange(&Ctx->LastVmStatus, 0, 0);
    Out->LastOsStatus       = (UINT32)InterlockedCompareExchange(&Ctx->LastOsStatus, 0, 0);
    Out->RmNotifCount       = (UINT32)InterlockedCompareExchange(&Ctx->RmNotifCount, 0, 0);
    Out->PagesLeaked        = Ctx->PagesLeaked;
    Out->VmmioExitCount     = (UINT64)InterlockedCompareExchange64(&Ctx->VmmioExitCount, 0, 0);
    Out->LastVmmioAddr      = (UINT64)InterlockedCompareExchange64(&Ctx->LastVmmioAddr, 0, 0);
    Out->LastVmmioData      = (UINT64)InterlockedCompareExchange64(&Ctx->LastVmmioData, 0, 0);

    for (i = 0U; i < NP05J_GH_MAX_VCPUS; i++) {
        Out->VcpuCapId[i]     = Ctx->Vcpus[i].CapId;
        Out->VcpuRunCount[i]  = (UINT64)InterlockedCompareExchange64(&Ctx->VcpuRunCount[i], 0, 0);
        Out->VcpuLastErr[i]   = (UINT64)InterlockedCompareExchange64(&Ctx->VcpuLastErr[i], 0, 0);
        Out->VcpuLastState[i] = (UINT64)InterlockedCompareExchange64(&Ctx->VcpuLastState[i], 0, 0);
        Out->VcpuLastData0[i] = (UINT64)InterlockedCompareExchange64(&Ctx->VcpuLastData0[i], 0, 0);
    }

    KeAcquireSpinLock(&Ctx->ConsoleLock, &oldIrql);
    Out->ConsoleRxTotal  = Ctx->ConsoleRxTotal;
    Out->ConsoleBuffered = Ctx->ConsoleCount;
    Out->ConsoleDropped  = Ctx->ConsoleDropped;
    KeReleaseSpinLock(&Ctx->ConsoleLock, oldIrql);
}

static VOID
InitGunyahHandoff(PNP05J_GH_DEV_CTX Ctx)
{
    PHYSICAL_ADDRESS pa;
    PVOID            va;

    RtlZeroMemory(Ctx->LiveIdentify, sizeof(Ctx->LiveIdentify));
    Np05jGhHcallIdentify(Ctx->LiveIdentify);
    Ctx->GunyahActive = (Ctx->LiveIdentify[0] == GUNYAH_API_INFO_PAKALA) ? TRUE : FALSE;

    pa.QuadPart = (LONGLONG)NP05J_GRMH_PAGE_PA;
    va = MmMapIoSpaceEx(pa, PAGE_SIZE, PAGE_READONLY);
    if (va != NULL) {
        NP05J_GRMH_HANDOFF tmp;
        RtlCopyMemory(&tmp, ((const UINT8 *)va) + NP05J_GRMH_PAGE_OFF, sizeof(tmp));
        MmUnmapIoSpace(va, PAGE_SIZE);
        if (ValidateGrmh(&tmp)) {
            Ctx->Grmh         = tmp;
            Ctx->HandoffValid = TRUE;
        }
    }

    if (Ctx->HandoffValid && Ctx->GunyahActive) {
        GH_VMID_REQ req = { 0U, 0U };
        UINT8       resp[64];
        UINT32      rlen = sizeof(resp);
        INT32       rmErr = -1;
        (VOID)GunyahRmSendRpc(Ctx, GUNYAH_RM_RPC_VM_GET_ID, &req, sizeof(req), &rmErr, resp, &rlen);
        Ctx->RmSmokeErr = rmErr;
    }
}

static VOID
Np05jGhEvtIoDeviceControl(
    WDFQUEUE   Queue,
    WDFREQUEST Request,
    SIZE_T     OutputBufferLength,
    SIZE_T     InputBufferLength,
    ULONG      IoControlCode
    )
{
    PNP05J_GH_DEV_CTX ctx  = Np05jGhGetCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS          st   = STATUS_INVALID_DEVICE_REQUEST;
    SIZE_T            info = 0;

    switch (IoControlCode) {
    case IOCTL_NP05J_GH_GET_INFO: {
        NP05J_GH_INFO_OUT *outBuf = NULL;
        if (OutputBufferLength < sizeof(NP05J_GH_INFO_OUT)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_GH_INFO_OUT), (PVOID *)&outBuf, NULL);
        if (NT_SUCCESS(st)) {
            FillInfoOut(ctx, outBuf);
            info = sizeof(NP05J_GH_INFO_OUT);
        }
        break;
    }

    case IOCTL_NP05J_GH_SET_HANDOFF: {
        const NP05J_GRMH_HANDOFF *inBuf = NULL;
        if (InputBufferLength < sizeof(NP05J_GRMH_HANDOFF)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveInputBuffer(Request, sizeof(NP05J_GRMH_HANDOFF), (PVOID *)&inBuf, NULL);
        if (NT_SUCCESS(st)) {
            if (!ValidateGrmh(inBuf)) {
                st = STATUS_INVALID_PARAMETER;
                break;
            }
            (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
            if (ctx->VmState != NP05J_GH_VM_STATE_IDLE) {
                KeReleaseMutex(&ctx->VmLock, FALSE);
                st = STATUS_DEVICE_BUSY;
                break;
            }
            (VOID)KeWaitForSingleObject(&ctx->RmLock, Executive, KernelMode, FALSE, NULL);
            ctx->Grmh         = *inBuf;
            ctx->HandoffValid = TRUE;
            KeReleaseMutex(&ctx->RmLock, FALSE);
            if (ctx->GunyahActive) {
                GH_VMID_REQ req = { 0U, 0U };
                UINT8       resp[64];
                UINT32      rlen = sizeof(resp);
                INT32       rmErr = -1;
                (VOID)GunyahRmSendRpc(ctx, GUNYAH_RM_RPC_VM_GET_ID, &req, sizeof(req), &rmErr, resp, &rlen);
                ctx->RmSmokeErr = rmErr;
            }
            KeReleaseMutex(&ctx->VmLock, FALSE);
        }
        break;
    }

    case IOCTL_NP05J_GH_PREPARE_VM: {
        const NP05J_GH_PREPARE_REQ *inBuf  = NULL;
        NP05J_GH_PREPARE_OUT       *outBuf = NULL;
        if (InputBufferLength < sizeof(NP05J_GH_PREPARE_REQ) || OutputBufferLength < sizeof(NP05J_GH_PREPARE_OUT)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveInputBuffer(Request, sizeof(NP05J_GH_PREPARE_REQ), (PVOID *)&inBuf, NULL);
        if (!NT_SUCCESS(st)) break;
        st = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_GH_PREPARE_OUT), (PVOID *)&outBuf, NULL);
        if (!NT_SUCCESS(st)) break;

        (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
        st = HandlePrepareVmLocked(ctx, inBuf, outBuf);
        if (NT_SUCCESS(st)) {
            ctx->OwnerFileObj = WdfRequestGetFileObject(Request);
        }
        KeReleaseMutex(&ctx->VmLock, FALSE);
        if (NT_SUCCESS(st)) {
            info = sizeof(NP05J_GH_PREPARE_OUT);
        }
        break;
    }

    case IOCTL_NP05J_GH_WRITE_GUEST_MEM: {
        const NP05J_GH_WRITE_MEM_REQ *inBuf = NULL;
        if (InputBufferLength < sizeof(NP05J_GH_WRITE_MEM_REQ)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveInputBuffer(Request, InputBufferLength, (PVOID *)&inBuf, NULL);
        if (!NT_SUCCESS(st)) break;
        if (inBuf->Length > (InputBufferLength - sizeof(NP05J_GH_WRITE_MEM_REQ))) {
            st = STATUS_INVALID_PARAMETER;
            break;
        }

        (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
        if (ctx->VmState != NP05J_GH_VM_STATE_PREPARED || ctx->MainAlignedVa == NULL) {
            st = STATUS_INVALID_DEVICE_STATE;
        } else if ((inBuf->Offset + inBuf->Length) < inBuf->Offset || (inBuf->Offset + inBuf->Length) > ctx->MainRamSize) {
            st = STATUS_INVALID_PARAMETER;
        } else {
            if (inBuf->Length > 0U) {
                RtlCopyMemory(ctx->MainAlignedVa + inBuf->Offset, ((const UINT8 *)inBuf) + sizeof(NP05J_GH_WRITE_MEM_REQ), inBuf->Length);
            }
            st = STATUS_SUCCESS;
        }
        KeReleaseMutex(&ctx->VmLock, FALSE);
        break;
    }

    case IOCTL_NP05J_GH_START_VM: {
        (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
        st = HandleStartVmLocked(ctx);
        KeReleaseMutex(&ctx->VmLock, FALSE);
        break;
    }

    case IOCTL_NP05J_GH_STOP_VM: {
        (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
        StopAndCleanupVmLocked(ctx);
        KeReleaseMutex(&ctx->VmLock, FALSE);
        st = STATUS_SUCCESS;
        break;
    }

    case IOCTL_NP05J_GH_GET_RESOURCES: {
        NP05J_GH_RESOURCES_OUT *outBuf = NULL;
        if (OutputBufferLength < sizeof(NP05J_GH_RESOURCES_OUT)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_GH_RESOURCES_OUT), (PVOID *)&outBuf, NULL);
        if (NT_SUCCESS(st)) {
            (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
            RtlZeroMemory(outBuf, sizeof(*outBuf));
            outBuf->Count = ctx->ResourceCount;
            if (ctx->ResourceCount > 0U) {
                RtlCopyMemory(outBuf->Entries, ctx->Resources, ctx->ResourceCount * sizeof(NP05J_GH_RESOURCE_DESC));
            }
            KeReleaseMutex(&ctx->VmLock, FALSE);
            info = sizeof(NP05J_GH_RESOURCES_OUT);
        }
        break;
    }

    case IOCTL_NP05J_GH_CONSOLE_READ: {
        UINT8 *outBuf = NULL;
        if (OutputBufferLength == 0U) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveOutputBuffer(Request, OutputBufferLength, (PVOID *)&outBuf, NULL);
        if (NT_SUCCESS(st)) {
            /* Legacy "GBDG" early-diag snooping is strictly OFF in EXTERNAL_VCPU_RUN / DEFER_VM_START / WHP mode
             * so MEM_SHARE 0x11 (0x40003000) is NEVER aliased/corrupted, and is always serialized under VmLock. */
            if (InterlockedCompareExchange(&ctx->LegacyGbdgEnabled, 0, 0) != 0) {
                (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
                if (ctx->VmState == NP05J_GH_VM_STATE_RUNNING &&
                    ctx->VdevAlignedVa != NULL &&
                    (ctx->VdevSharedMask & 1U) != 0U &&
                    (ctx->BootFlags & (NP05J_GH_BOOT_FLAG_EXTERNAL_VCPU_RUN | NP05J_GH_BOOT_FLAG_DEFER_VM_START)) == 0U) {
                    volatile UINT32 *shm = (volatile UINT32 *)ctx->VdevAlignedVa;
                    Np05jGhCleanDcacheRange(ctx->VdevAlignedVa, 8U);
                    if (shm[0] == 0x47444247U) { /* "GBDG" guest early-diag buffer */
                        UINT32 dlen = shm[1];
                        if (dlen > 0U && dlen <= 12288U) {
                            Np05jGhCleanDcacheRange(ctx->VdevAlignedVa + 8U, dlen);
                            ConsoleRingPush(ctx, (const UINT8 *)(const VOID *)(shm + 2), dlen);
                        }
                        shm[0] = 0x444F4E45U; /* "DONE" */
                        Np05jGhCleanDcacheRange(ctx->VdevAlignedVa, 4U);
                    }
                }
                KeReleaseMutex(&ctx->VmLock, FALSE);
            }
            UINT32 maxRd = (OutputBufferLength > 65536U) ? 65536U : (UINT32)OutputBufferLength;
            info = ConsoleRingPop(ctx, outBuf, maxRd);
            st   = STATUS_SUCCESS;
        }
        break;
    }

    case IOCTL_NP05J_GH_CONSOLE_WRITE: {
        const UINT8 *inBuf = NULL;
        if (InputBufferLength == 0U) {
            st = STATUS_SUCCESS;
            break;
        }
        if (InputBufferLength > GUNYAH_CONSOLE_WRITE_MAX_BYTES) {
            st = STATUS_INVALID_PARAMETER;
            break;
        }
        st = WdfRequestRetrieveInputBuffer(Request, InputBufferLength, (PVOID *)&inBuf, NULL);
        if (!NT_SUCCESS(st)) break;

        (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
        if (ctx->VmState != NP05J_GH_VM_STATE_RUNNING || !ctx->ConsoleOpened || ctx->GuestVmid == 0U) {
            st = STATUS_INVALID_DEVICE_STATE;
        } else {
            SIZE_T off = 0;
            st = STATUS_SUCCESS;
            while (off < InputBufferLength) {
                UINT8  pkt[232];
                UINT32 chunk = (UINT32)((InputBufferLength - off) > 220U ? 220U : (InputBufferLength - off));
                GH_CONSOLE_WRITE_HDR *wh = (GH_CONSOLE_WRITE_HDR *)pkt;
                INT32  rmErr = -1;
                UINT8  rbuf[16];
                UINT32 rlen = sizeof(rbuf);

                if (WdfRequestIsCanceled(Request) || InterlockedCompareExchange(&ctx->StopRequested, 0, 0) != 0) {
                    st = STATUS_CANCELLED;
                    break;
                }
                wh->Vmid     = ctx->GuestVmid;
                wh->NumBytes = (UINT16)chunk;
                RtlCopyMemory(pkt + sizeof(*wh), inBuf + off, chunk);
                st = GunyahRmSendRpc(ctx, GUNYAH_RM_RPC_VM_CONSOLE_WRITE, pkt, sizeof(*wh) + chunk, &rmErr, rbuf, &rlen);
                if (!NT_SUCCESS(st) || rmErr != 0) {
                    st = STATUS_IO_DEVICE_ERROR;
                    break;
                }
                off += chunk;
            }
            if (NT_SUCCESS(st)) {
                GH_VMID_REQ freq = { ctx->GuestVmid, 0U };
                INT32       rmErr = -1;
                UINT8       rbuf[16];
                UINT32      rlen = sizeof(rbuf);
                (VOID)GunyahRmSendRpc(ctx, GUNYAH_RM_RPC_VM_CONSOLE_FLUSH, &freq, sizeof(freq), &rmErr, rbuf, &rlen);
                info = off;
            }
        }
        KeReleaseMutex(&ctx->VmLock, FALSE);
        break;
    }

    case IOCTL_NP05J_GH_RW_SHARED_MEM: {
        const NP05J_GH_RW_SHARED_REQ *inBuf = NULL;
        UINT8                        *outBuf = NULL;
        UINT8                        *baseVa = NULL;
        UINT64                        regSize = 0ULL;
        UINT32                        region;
        UINT32                        isWrite;
        UINT64                        offset;
        UINT32                        length;

        if (InputBufferLength < sizeof(NP05J_GH_RW_SHARED_REQ)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveInputBuffer(Request, InputBufferLength, (PVOID *)&inBuf, NULL);
        if (!NT_SUCCESS(st)) break;

        /* Copy METHOD_BUFFERED header fields to locals before any output buffer write */
        region  = inBuf->Region;
        isWrite = inBuf->IsWrite;
        offset  = inBuf->Offset;
        length  = inBuf->Length;

        if (isWrite != 0U) {
            if (length > (InputBufferLength - sizeof(NP05J_GH_RW_SHARED_REQ))) {
                st = STATUS_INVALID_PARAMETER;
                break;
            }
        } else {
            if (OutputBufferLength < length) {
                st = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            if (length > 0U) {
                st = WdfRequestRetrieveOutputBuffer(Request, length, (PVOID *)&outBuf, NULL);
                if (!NT_SUCCESS(st)) break;
            }
        }

        (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
        if (ctx->VmState != NP05J_GH_VM_STATE_PREPARED &&
            ctx->VmState != NP05J_GH_VM_STATE_INITED &&
            ctx->VmState != NP05J_GH_VM_STATE_RUNNING) {
            st = STATUS_INVALID_DEVICE_STATE;
        } else {
            if (region <= NP05J_GH_MEM_REGION_VDEV_0x12) {
                if (ctx->VdevAlignedVa != NULL) {
                    baseVa  = ctx->VdevAlignedVa + gVdevOffsets[region];
                    regSize = gVdevSizes[region];
                }
            } else if (region == NP05J_GH_MEM_REGION_MAIN_RAM) {
                /* Safety guardrail: NEVER access MEM_LEND Main RAM from HLOS while VM is RUNNING! */
                if (ctx->MainAlignedVa != NULL &&
                    (ctx->VmState == NP05J_GH_VM_STATE_PREPARED || ctx->MainRamIsShared)) {
                    baseVa  = ctx->MainAlignedVa;
                    regSize = ctx->MainRamSize;
                }
            }

            if (baseVa == NULL) {
                st = STATUS_INVALID_DEVICE_STATE;
            } else if ((offset + length) < offset || (offset + length) > regSize) {
                st = STATUS_INVALID_PARAMETER;
            } else {
                if (length > 0U) {
                    if (isWrite != 0U) {
                        RtlCopyMemory(baseVa + offset,
                                      ((const UINT8 *)inBuf) + sizeof(NP05J_GH_RW_SHARED_REQ),
                                      length);
                        Np05jGhCleanDcacheRange(baseVa + offset, length);
                    } else {
                        /* Clean+Invalidate HLOS D-cache before reading so Non-Cacheable Guest EL1 writes at PoC are visible */
                        Np05jGhCleanDcacheRange(baseVa + offset, length);
                        RtlCopyMemory(outBuf, baseVa + offset, length);
                        info = length;
                    }
                }
                st = STATUS_SUCCESS;
            }
        }
        KeReleaseMutex(&ctx->VmLock, FALSE);
        break;
    }

    case IOCTL_NP05J_GH_VCPU_RUN: {
        const NP05J_GH_VCPU_RUN_REQ *inBuf  = NULL;
        NP05J_GH_VCPU_RUN_OUT       *outBuf = NULL;
        NP05J_GH_VCPU_CTX           *vctx   = NULL;
        UINT32                       vidx;
        UINT32                       reqFlags;
        UINT64                       cap;
        UINT64                       r0 = 0ULL, r1 = 0ULL, r2 = 0ULL;
        UINT64                       startTime, deadline;
        UINT32                       timeoutMs;
        UINT32                       readyBurst = 0U;
        UINT32                       runIters   = 0U;
        UINT32                       dbHits     = 0U;

        if (InputBufferLength < sizeof(NP05J_GH_VCPU_RUN_REQ) ||
            OutputBufferLength < sizeof(NP05J_GH_VCPU_RUN_OUT)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveInputBuffer(Request, sizeof(NP05J_GH_VCPU_RUN_REQ), (PVOID *)&inBuf, NULL);
        if (!NT_SUCCESS(st)) break;
        st = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_GH_VCPU_RUN_OUT), (PVOID *)&outBuf, NULL);
        if (!NT_SUCCESS(st)) break;

        /* Copy ALL METHOD_BUFFERED inputs to locals BEFORE zeroing outBuf (inBuf == outBuf!) */
        vidx      = inBuf->VcpuIdx;
        reqFlags  = inBuf->Flags;
        timeoutMs = (inBuf->TimeoutMs == 0U) ? 5000U : inBuf->TimeoutMs;
        if ((reqFlags & NP05J_GH_VCPU_RUN_FLAG_HAS_RESUME_DATA) != 0U) {
            r0 = inBuf->ResumeData[0];
            r1 = inBuf->ResumeData[1];
            r2 = inBuf->ResumeData[2];
        }

        /* Acquire external-runner EX_RUNDOWN_REF under VmLock, then release VmLock before HVC #0x6065 loop */
        (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
        if (ctx->VmState != NP05J_GH_VM_STATE_RUNNING ||
            !ctx->VmStarted ||
            !ctx->ExternalRunnerRundownActive ||
            (ctx->BootFlags & NP05J_GH_BOOT_FLAG_EXTERNAL_VCPU_RUN) == 0U ||
            vidx >= ctx->VcpuCount ||
            ctx->Vcpus[vidx].CapId == 0ULL) {
            KeReleaseMutex(&ctx->VmLock, FALSE);
            st = STATUS_INVALID_DEVICE_STATE;
            break;
        }
        vctx = &ctx->Vcpus[vidx];
        if (!ExAcquireRundownProtection(&ctx->ExternalRunnerRundown)) {
            KeReleaseMutex(&ctx->VmLock, FALSE);
            st = STATUS_INVALID_DEVICE_STATE;
            break;
        }
        if (InterlockedCompareExchange(&vctx->InUse, 1, 0) != 0) {
            ExReleaseRundownProtection(&ctx->ExternalRunnerRundown);
            KeReleaseMutex(&ctx->VmLock, FALSE);
            st = STATUS_DEVICE_BUSY;
            break;
        }
        cap = vctx->CapId;
        KeReleaseMutex(&ctx->VmLock, FALSE);

        RtlZeroMemory(outBuf, sizeof(*outBuf));

        if (timeoutMs > 60000U) {
            timeoutMs = 60000U;
        }
        startTime = KeQueryInterruptTime();
        deadline  = startTime + ((UINT64)timeoutMs * 10000ULL);

        for (;;) {
            UINT64 resp[6];
            UINT64 err;
            UINT64 vstate;

            if (InterlockedCompareExchange(&ctx->StopRequested, 0, 0) != 0 ||
                InterlockedExchange(&vctx->CancelRequested, 0) != 0 ||
                WdfRequestIsCanceled(Request)) {
                outBuf->Canceled   = 1U;
                outBuf->VmExitType = (UINT32)InterlockedCompareExchange(&ctx->LastExitType, 0, 0);
                break;
            }
            if (InterlockedCompareExchange(&ctx->VmExited, 0, 0) != 0) {
                outBuf->VcpuState  = GUNYAH_VCPU_STATE_POWERED_OFF;
                outBuf->VmExitType = (UINT32)InterlockedCompareExchange(&ctx->LastExitType, 0, 0);
                break;
            }

            RtlZeroMemory(resp, sizeof(resp));
            err = Np05jGhHcallVcpuRun(cap, r0, r1, r2, resp);
            r0 = 0ULL;
            r1 = 0ULL;
            r2 = 0ULL;
            runIters++;

            InterlockedIncrement64(&ctx->VcpuRunCount[vidx]);
            InterlockedExchange64(&ctx->VcpuLastErr[vidx], (LONG64)err);
            InterlockedExchange64(&ctx->VcpuLastState[vidx], (LONG64)resp[1]);
            InterlockedExchange64(&ctx->VcpuLastData0[vidx], (LONG64)resp[3]);

            if (vidx == 0U) {
                (VOID)TryDrainRmRxNotifs(ctx, 64U);
            }

            outBuf->HcallErr     = err;
            outBuf->VcpuState    = resp[1];
            outBuf->SuspendState = resp[2];
            outBuf->Data[0]      = resp[3];
            outBuf->Data[1]      = resp[4];
            outBuf->Data[2]      = resp[5];

            if ((reqFlags & NP05J_GH_VCPU_RUN_FLAG_SINGLE_STEP) != 0U) {
                break;
            }

            if (err == GUNYAH_ERR_RETRY) {
                readyBurst++;
                if ((readyBurst & 7U) == 0U) {
                    SleepMs(1U);
                }
                if (KeQueryInterruptTime() >= deadline) {
                    outBuf->Canceled = 1U;
                    break;
                }
                continue;
            }
            if (err != GUNYAH_ERR_OK) {
                break;
            }

            vstate = resp[1];
            if (vstate == GUNYAH_VCPU_STATE_READY) {
                readyBurst++;
                if ((readyBurst & 15U) == 0U) {
                    SleepMs(1U);
                }
                if (KeQueryInterruptTime() >= deadline) {
                    outBuf->Canceled = 1U;
                    break;
                }
                continue;
            }
            if (vstate == GUNYAH_VCPU_STATE_VMMIO_WRITE) {
                readyBurst = 0U;
                InterlockedIncrement64(&ctx->VmmioExitCount);
                InterlockedExchange64(&ctx->LastVmmioAddr, (LONG64)resp[3]);
                InterlockedExchange64(&ctx->LastVmmioData, (LONG64)resp[5]);
                if (TryDispatchDoorbellWrite(ctx, resp[3], resp[4], resp[5])) {
                    dbHits++;
                    continue; /* Zero-bounce in-kernel doorbell fast path */
                }
                break;
            }
            if (vstate == GUNYAH_VCPU_STATE_VMMIO_READ) {
                readyBurst = 0U;
                InterlockedIncrement64(&ctx->VmmioExitCount);
                InterlockedExchange64(&ctx->LastVmmioAddr, (LONG64)resp[3]);
                break;
            }
            if (vstate == GUNYAH_VCPU_STATE_EXPECTS_WAKEUP || vstate == GUNYAH_VCPU_STATE_BLOCKED) {
                LARGE_INTEGER w1ms;
                readyBurst = 0U;
                if ((reqFlags & NP05J_GH_VCPU_RUN_FLAG_RETURN_ON_WAKEUP) != 0U) {
                    break;
                }
                if (KeQueryInterruptTime() >= deadline) {
                    outBuf->Canceled = 1U;
                    break;
                }
                w1ms.QuadPart = -10000LL; /* 1 ms interruptible wait on WakeEvent */
                (VOID)KeWaitForSingleObject(&vctx->WakeEvent, Executive, KernelMode, FALSE, &w1ms);
                KeClearEvent(&vctx->WakeEvent);
                continue;
            }
            if (vstate == GUNYAH_VCPU_STATE_POWERED_OFF) {
                /* Give RM RX queue 2 ms to deliver VM_EXITED notification if pending */
                if (InterlockedCompareExchange(&ctx->VmExited, 0, 0) == 0) {
                    SleepMs(2U);
                    (VOID)TryDrainRmRxNotifs(ctx, 64U);
                }
                outBuf->VmExitType = (UINT32)InterlockedCompareExchange(&ctx->LastExitType, 0, 0);
                break;
            }
            /* PAGE_FAULT (7) or other synchronous state: return directly to user VMM */
            InterlockedIncrement64(&ctx->VmmioExitCount);
            InterlockedExchange64(&ctx->LastVmmioAddr, (LONG64)resp[2]);
            InterlockedExchange64(&ctx->LastVmmioData, (LONG64)resp[4]);
            break;
        }

        outBuf->DoorbellHits = dbHits;
        outBuf->RunIters     = runIters;

        InterlockedExchange(&vctx->InUse, 0);
        ExReleaseRundownProtection(&ctx->ExternalRunnerRundown);

        info = sizeof(NP05J_GH_VCPU_RUN_OUT);
        st   = STATUS_SUCCESS;
        break;
    }

    case IOCTL_NP05J_GH_VCPU_CANCEL: {
        const NP05J_GH_VCPU_CANCEL_REQ *inBuf = NULL;
        UINT32 i;
        if (InputBufferLength < sizeof(NP05J_GH_VCPU_CANCEL_REQ)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveInputBuffer(Request, sizeof(NP05J_GH_VCPU_CANCEL_REQ), (PVOID *)&inBuf, NULL);
        if (!NT_SUCCESS(st)) break;

        if (inBuf->VcpuIdx == 0xFFFFFFFFU) {
            for (i = 0U; i < NP05J_GH_MAX_VCPUS; i++) {
                InterlockedExchange(&ctx->Vcpus[i].CancelRequested, 1);
                KeSetEvent(&ctx->Vcpus[i].WakeEvent, IO_NO_INCREMENT, FALSE);
            }
            st = STATUS_SUCCESS;
        } else if (inBuf->VcpuIdx < NP05J_GH_MAX_VCPUS) {
            InterlockedExchange(&ctx->Vcpus[inBuf->VcpuIdx].CancelRequested, 1);
            KeSetEvent(&ctx->Vcpus[inBuf->VcpuIdx].WakeEvent, IO_NO_INCREMENT, FALSE);
            st = STATUS_SUCCESS;
        } else {
            st = STATUS_INVALID_PARAMETER;
        }
        break;
    }

    case IOCTL_NP05J_GH_DOORBELL_SEND: {
        const NP05J_GH_DOORBELL_SEND_REQ *inBuf  = NULL;
        NP05J_GH_DOORBELL_SEND_OUT       *outBuf = NULL;
        UINT64                            reqCapId;
        UINT64                            reqMask;
        BOOLEAN                           capAllowed = FALSE;
        UINT32                            i;

        if (InputBufferLength < sizeof(NP05J_GH_DOORBELL_SEND_REQ) ||
            OutputBufferLength < sizeof(NP05J_GH_DOORBELL_SEND_OUT)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveInputBuffer(Request, sizeof(NP05J_GH_DOORBELL_SEND_REQ), (PVOID *)&inBuf, NULL);
        if (!NT_SUCCESS(st)) break;
        st = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_GH_DOORBELL_SEND_OUT), (PVOID *)&outBuf, NULL);
        if (!NT_SUCCESS(st)) break;

        reqCapId = inBuf->CapId;
        reqMask  = inBuf->FlagsMask;

        (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
        if (ctx->VmState == NP05J_GH_VM_STATE_RUNNING && reqCapId != 0ULL) {
            for (i = 0U; i < ctx->ResourceCount && i < NP05J_GH_MAX_RESOURCES; i++) {
                UINT64 c = ((UINT64)ctx->Resources[i].CapIdHigh << 32) | (UINT64)ctx->Resources[i].CapIdLow;
                if (ctx->Resources[i].ResType == GUNYAH_RM_RES_TYPE_DOORBELL && c == reqCapId) {
                    capAllowed = TRUE;
                    break;
                }
            }
        }
        if (!capAllowed) {
            KeReleaseMutex(&ctx->VmLock, FALSE);
            st = STATUS_INVALID_PARAMETER;
            break;
        }
        {
            UINT64 oldFlags = 0ULL;
            UINT64 ghErr    = Np05jGhHcallDoorbellSend(reqCapId, reqMask, &oldFlags);
            KeReleaseMutex(&ctx->VmLock, FALSE);
            outBuf->HcallErr = ghErr;
            outBuf->OldFlags = oldFlags;
            info = sizeof(NP05J_GH_DOORBELL_SEND_OUT);
            st   = STATUS_SUCCESS;
        }
        break;
    }

    case IOCTL_NP05J_GH_REGISTER_DOORBELL: {
        const NP05J_GH_REGISTER_DOORBELL_REQ *inBuf = NULL;
        WDFFILEOBJECT                         reqFileObj = WdfRequestGetFileObject(Request);
        PKEVENT                               evtObj = NULL;
        KPROCESSOR_MODE                       reqMode;
        KIRQL                                 oldIrql;
        UINT32                                i;
        BOOLEAN                               placed = FALSE;
        BOOLEAN                               vmAllowed = FALSE;

        if (InputBufferLength < sizeof(NP05J_GH_REGISTER_DOORBELL_REQ)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveInputBuffer(Request, sizeof(NP05J_GH_REGISTER_DOORBELL_REQ), (PVOID *)&inBuf, NULL);
        if (!NT_SUCCESS(st)) break;
        if (inBuf->EventHandle == 0ULL || reqFileObj == NULL) {
            st = STATUS_INVALID_PARAMETER;
            break;
        }

        reqMode = WdfRequestGetRequestorMode(Request);
        st = ObReferenceObjectByHandle(
            (HANDLE)(ULONG_PTR)inBuf->EventHandle,
            EVENT_MODIFY_STATE,
            *ExEventObjectType,
            reqMode,
            (PVOID *)&evtObj,
            NULL
        );
        if (!NT_SUCCESS(st)) {
            break;
        }

        (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
        if (ctx->VmState != NP05J_GH_VM_STATE_IDLE &&
            ctx->VmState != NP05J_GH_VM_STATE_STOPPING &&
            ctx->OwnerFileObj == reqFileObj) {
            vmAllowed = TRUE;
            KeAcquireSpinLock(&ctx->DoorbellLock, &oldIrql);
            for (i = 0U; i < NP05J_GH_MAX_DOORBELLS; i++) {
                if (!ctx->Doorbells[i].Active) {
                    ctx->Doorbells[i].Active       = TRUE;
                    ctx->Doorbells[i].OwnerFileObj = reqFileObj;
                    ctx->Doorbells[i].GpaAddress   = inBuf->GpaAddress;
                    ctx->Doorbells[i].MatchValue   = inBuf->MatchValue;
                    ctx->Doorbells[i].Length       = inBuf->Length;
                    ctx->Doorbells[i].Flags        = inBuf->Flags;
                    ctx->Doorbells[i].EventObj     = evtObj;
                    ctx->Doorbells[i].HitCount     = 0ULL;
                    placed = TRUE;
                    break;
                }
            }
            KeReleaseSpinLock(&ctx->DoorbellLock, oldIrql);
        }
        KeReleaseMutex(&ctx->VmLock, FALSE);

        if (!vmAllowed) {
            ObDereferenceObject(evtObj);
            st = STATUS_INVALID_DEVICE_STATE;
        } else if (!placed) {
            ObDereferenceObject(evtObj);
            st = STATUS_INSUFFICIENT_RESOURCES;
        } else {
            st = STATUS_SUCCESS;
        }
        break;
    }

    case IOCTL_NP05J_GH_UNREGISTER_DOORBELL: {
        const NP05J_GH_UNREGISTER_DOORBELL_REQ *inBuf = NULL;
        WDFFILEOBJECT                           reqFileObj = WdfRequestGetFileObject(Request);
        PKEVENT                                 toDeref = NULL;
        KIRQL                                   oldIrql;
        UINT32                                  i;

        if (InputBufferLength < sizeof(NP05J_GH_UNREGISTER_DOORBELL_REQ)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveInputBuffer(Request, sizeof(NP05J_GH_UNREGISTER_DOORBELL_REQ), (PVOID *)&inBuf, NULL);
        if (!NT_SUCCESS(st)) break;

        KeAcquireSpinLock(&ctx->DoorbellLock, &oldIrql);
        for (i = 0U; i < NP05J_GH_MAX_DOORBELLS; i++) {
            NP05J_GH_DOORBELL_SLOT *s = &ctx->Doorbells[i];
            if (s->Active &&
                s->OwnerFileObj == reqFileObj &&
                s->GpaAddress == inBuf->GpaAddress &&
                s->Flags == inBuf->Flags &&
                ((s->Flags & NP05J_GH_DOORBELL_FLAG_MATCH_LENGTH) == 0U || s->Length == inBuf->Length) &&
                ((s->Flags & NP05J_GH_DOORBELL_FLAG_MATCH_VALUE) == 0U || s->MatchValue == inBuf->MatchValue)) {
                toDeref = s->EventObj;
                RtlZeroMemory(s, sizeof(*s));
                break;
            }
        }
        KeReleaseSpinLock(&ctx->DoorbellLock, oldIrql);

        if (toDeref != NULL) {
            ObDereferenceObject(toDeref);
            st = STATUS_SUCCESS;
        } else {
            st = STATUS_NOT_FOUND;
        }
        break;
    }

    case IOCTL_NP05J_GH_LAUNCH_VM: {
        (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
        st = HandleLaunchVmLocked(ctx);
        KeReleaseMutex(&ctx->VmLock, FALSE);
        break;
    }

    case IOCTL_NP05J_GH_VIRTIO_RW_REGS: {
        const NP05J_GH_VIRTIO_RW_REGS_REQ *inBuf  = NULL;
        UINT8                             *outBuf = NULL;
        UINT32                             label, isWrite, offset, length;
        NP05J_GH_VIRTIO_DEV               *vd;

        if (InputBufferLength < sizeof(NP05J_GH_VIRTIO_RW_REGS_REQ)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveInputBuffer(Request, InputBufferLength, (PVOID *)&inBuf, NULL);
        if (!NT_SUCCESS(st)) break;

        label   = inBuf->Label;
        isWrite = inBuf->IsWrite;
        offset  = inBuf->Offset;
        length  = inBuf->Length;

        if ((offset & 3U) != 0U || (length & 3U) != 0U || length == 0U) {
            st = STATUS_INVALID_PARAMETER;
            break;
        }
        if (isWrite != 0U) {
            if (length > (InputBufferLength - sizeof(NP05J_GH_VIRTIO_RW_REGS_REQ))) {
                st = STATUS_INVALID_PARAMETER;
                break;
            }
        } else {
            if (OutputBufferLength < length) {
                st = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            st = WdfRequestRetrieveOutputBuffer(Request, length, (PVOID *)&outBuf, NULL);
            if (!NT_SUCCESS(st)) break;
        }

        (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
        vd = FindVirtioDevLocked(ctx, label);
        if (vd == NULL || vd->MappedVa == NULL ||
            (ctx->VmState != NP05J_GH_VM_STATE_INITED && ctx->VmState != NP05J_GH_VM_STATE_RUNNING)) {
            st = STATUS_INVALID_DEVICE_STATE;
        } else if ((UINT64)offset + (UINT64)length > vd->Size) {
            st = STATUS_INVALID_PARAMETER;
        } else {
            UINT32 words = length / 4U;
            UINT32 w;
            volatile ULONG *mmio = (volatile ULONG *)(((UINT8 *)vd->MappedVa) + offset);
            if (isWrite != 0U) {
                const UINT8 *src = ((const UINT8 *)inBuf) + sizeof(NP05J_GH_VIRTIO_RW_REGS_REQ);
                for (w = 0U; w < words; w++) {
                    ULONG val = 0U;
                    RtlCopyMemory(&val, src + (w * 4U), sizeof(ULONG));
                    WRITE_REGISTER_ULONG(&mmio[w], val);
                }
                KeMemoryBarrier();
            } else {
                for (w = 0U; w < words; w++) {
                    ULONG val = READ_REGISTER_ULONG(&mmio[w]);
                    RtlCopyMemory(outBuf + (w * 4U), &val, sizeof(ULONG));
                }
                info = length;
            }
            st = STATUS_SUCCESS;
        }
        KeReleaseMutex(&ctx->VmLock, FALSE);
        break;
    }

    case IOCTL_NP05J_GH_VIRTIO_CONFIGURE: {
        const NP05J_GH_VIRTIO_CONFIG_REQ *inBuf  = NULL;
        NP05J_GH_VIRTIO_CONFIG_OUT       *outBuf = NULL;
        NP05J_GH_VIRTIO_CONFIG_REQ        reqCopy;
        NP05J_GH_VIRTIO_DEV              *vd;
        UINT32                            q;

        if (InputBufferLength < sizeof(NP05J_GH_VIRTIO_CONFIG_REQ) ||
            OutputBufferLength < sizeof(NP05J_GH_VIRTIO_CONFIG_OUT)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveInputBuffer(Request, sizeof(NP05J_GH_VIRTIO_CONFIG_REQ), (PVOID *)&inBuf, NULL);
        if (!NT_SUCCESS(st)) break;
        st = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_GH_VIRTIO_CONFIG_OUT), (PVOID *)&outBuf, NULL);
        if (!NT_SUCCESS(st)) break;

        RtlCopyMemory(&reqCopy, inBuf, sizeof(reqCopy));
        RtlZeroMemory(outBuf, sizeof(*outBuf));

        (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
        vd = FindVirtioDevLocked(ctx, reqCopy.Label);
        if (vd == NULL || vd->CapId == 0ULL ||
            (ctx->VmState != NP05J_GH_VM_STATE_INITED && ctx->VmState != NP05J_GH_VM_STATE_RUNNING)) {
            st = STATUS_INVALID_DEVICE_STATE;
        } else {
            UINT32 nq = (reqCopy.NumQueues > 4U) ? 4U : reqCopy.NumQueues;
            outBuf->FeatLoErr = Np05jGhHcallVirtioSetDevFeatures(vd->CapId, 0U, reqCopy.DevFeaturesLo);
            outBuf->FeatHiErr = Np05jGhHcallVirtioSetDevFeatures(vd->CapId, 1U, reqCopy.DevFeaturesHi);
            for (q = 0U; q < nq; q++) {
                outBuf->QueueMaxErr[q] = Np05jGhHcallVirtioSetQueueNumMax(vd->CapId, q, reqCopy.QueueNumMax[q]);
            }
            if ((reqCopy.Flags & 1U) != 0U) {
                outBuf->AckResetErr = Np05jGhHcallVirtioAckReset(vd->CapId);
            }
            info = sizeof(NP05J_GH_VIRTIO_CONFIG_OUT);
            st   = STATUS_SUCCESS;
        }
        KeReleaseMutex(&ctx->VmLock, FALSE);
        break;
    }

    case IOCTL_NP05J_GH_VIRTIO_POLL: {
        const NP05J_GH_VIRTIO_POLL_REQ *inBuf  = NULL;
        NP05J_GH_VIRTIO_POLL_OUT       *outBuf = NULL;
        UINT32                          label;
        NP05J_GH_VIRTIO_DEV            *vd;

        if (InputBufferLength < sizeof(NP05J_GH_VIRTIO_POLL_REQ) ||
            OutputBufferLength < sizeof(NP05J_GH_VIRTIO_POLL_OUT)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveInputBuffer(Request, sizeof(NP05J_GH_VIRTIO_POLL_REQ), (PVOID *)&inBuf, NULL);
        if (!NT_SUCCESS(st)) break;
        st = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_GH_VIRTIO_POLL_OUT), (PVOID *)&outBuf, NULL);
        if (!NT_SUCCESS(st)) break;

        label = inBuf->Label;
        RtlZeroMemory(outBuf, sizeof(*outBuf));

        (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
        vd = FindVirtioDevLocked(ctx, label);
        if (vd == NULL || vd->CapId == 0ULL ||
            (ctx->VmState != NP05J_GH_VM_STATE_INITED && ctx->VmState != NP05J_GH_VM_STATE_RUNNING)) {
            st = STATUS_INVALID_DEVICE_STATE;
        } else {
            UINT64 vqs = 0ULL, reason = 0ULL;
            outBuf->HcallErr     = Np05jGhHcallVirtioGetNotification(vd->CapId, &vqs, &reason);
            outBuf->VqsBitmap    = vqs;
            outBuf->NotifyReason = reason;
            if (vd->MappedVa != NULL && vd->Size >= 0x80ULL) {
                volatile ULONG *mmio = (volatile ULONG *)vd->MappedVa;
                outBuf->IntAckReg = READ_REGISTER_ULONG(&mmio[0x64U / 4U]);
                outBuf->StatusReg = READ_REGISTER_ULONG(&mmio[0x70U / 4U]);
            }
            info = sizeof(NP05J_GH_VIRTIO_POLL_OUT);
            st   = STATUS_SUCCESS;
        }
        KeReleaseMutex(&ctx->VmLock, FALSE);
        break;
    }

    case IOCTL_NP05J_GH_VIRTIO_GET_QUEUE: {
        const NP05J_GH_VIRTIO_GET_QUEUE_REQ *inBuf  = NULL;
        NP05J_GH_VIRTIO_GET_QUEUE_OUT       *outBuf = NULL;
        UINT32                               label, qsel;
        NP05J_GH_VIRTIO_DEV                 *vd;

        if (InputBufferLength < sizeof(NP05J_GH_VIRTIO_GET_QUEUE_REQ) ||
            OutputBufferLength < sizeof(NP05J_GH_VIRTIO_GET_QUEUE_OUT)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveInputBuffer(Request, sizeof(NP05J_GH_VIRTIO_GET_QUEUE_REQ), (PVOID *)&inBuf, NULL);
        if (!NT_SUCCESS(st)) break;
        st = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_GH_VIRTIO_GET_QUEUE_OUT), (PVOID *)&outBuf, NULL);
        if (!NT_SUCCESS(st)) break;

        label = inBuf->Label;
        qsel  = inBuf->QueueSel;
        RtlZeroMemory(outBuf, sizeof(*outBuf));

        (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
        vd = FindVirtioDevLocked(ctx, label);
        if (vd == NULL || vd->CapId == 0ULL ||
            (ctx->VmState != NP05J_GH_VM_STATE_INITED && ctx->VmState != NP05J_GH_VM_STATE_RUNNING)) {
            st = STATUS_INVALID_DEVICE_STATE;
        } else {
            UINT64 qinfo[5] = { 0, 0, 0, 0, 0 };
            UINT64 f0 = 0ULL, f1 = 0ULL;
            outBuf->HcallErr    = Np05jGhHcallVirtioGetQueueInfo(vd->CapId, qsel, qinfo);
            outBuf->QueueSize   = qinfo[0];
            outBuf->QueueReady  = qinfo[1];
            outBuf->QueueDesc   = qinfo[2];
            outBuf->QueueDriver = qinfo[3];
            outBuf->QueueDevice = qinfo[4];
            (VOID)Np05jGhHcallVirtioGetDrvFeatures(vd->CapId, 0U, &f0);
            (VOID)Np05jGhHcallVirtioGetDrvFeatures(vd->CapId, 1U, &f1);
            outBuf->DrvFeaturesLo = f0;
            outBuf->DrvFeaturesHi = f1;
            info = sizeof(NP05J_GH_VIRTIO_GET_QUEUE_OUT);
            st   = STATUS_SUCCESS;
        }
        KeReleaseMutex(&ctx->VmLock, FALSE);
        break;
    }

    case IOCTL_NP05J_GH_VIRTIO_NOTIFY: {
        const NP05J_GH_VIRTIO_NOTIFY_REQ *inBuf  = NULL;
        NP05J_GH_VIRTIO_NOTIFY_OUT       *outBuf = NULL;
        UINT32                            label, op;
        UINT64                            arg0, arg1;
        NP05J_GH_VIRTIO_DEV              *vd;

        if (InputBufferLength < sizeof(NP05J_GH_VIRTIO_NOTIFY_REQ) ||
            OutputBufferLength < sizeof(NP05J_GH_VIRTIO_NOTIFY_OUT)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = WdfRequestRetrieveInputBuffer(Request, sizeof(NP05J_GH_VIRTIO_NOTIFY_REQ), (PVOID *)&inBuf, NULL);
        if (!NT_SUCCESS(st)) break;
        st = WdfRequestRetrieveOutputBuffer(Request, sizeof(NP05J_GH_VIRTIO_NOTIFY_OUT), (PVOID *)&outBuf, NULL);
        if (!NT_SUCCESS(st)) break;

        label = inBuf->Label;
        op    = inBuf->Op;
        arg0  = inBuf->Arg0;
        arg1  = inBuf->Arg1;
        RtlZeroMemory(outBuf, sizeof(*outBuf));

        (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
        vd = FindVirtioDevLocked(ctx, label);
        if (vd == NULL || vd->CapId == 0ULL ||
            (ctx->VmState != NP05J_GH_VM_STATE_INITED && ctx->VmState != NP05J_GH_VM_STATE_RUNNING)) {
            st = STATUS_INVALID_DEVICE_STATE;
        } else {
            if (op == NP05J_GH_VIRTIO_OP_ASSERT_VIRQ) {
                outBuf->HcallErr = Np05jGhHcallVirtioAssertVirq(vd->CapId, arg0, arg1);
            } else if (op == NP05J_GH_VIRTIO_OP_ACK_RESET) {
                outBuf->HcallErr = Np05jGhHcallVirtioAckReset(vd->CapId);
            } else if (op == NP05J_GH_VIRTIO_OP_UPDATE_STATUS) {
                outBuf->HcallErr = Np05jGhHcallVirtioUpdateStatus(vd->CapId, (UINT32)arg0);
            } else {
                st = STATUS_INVALID_PARAMETER;
                KeReleaseMutex(&ctx->VmLock, FALSE);
                break;
            }
            info = sizeof(NP05J_GH_VIRTIO_NOTIFY_OUT);
            st   = STATUS_SUCCESS;
        }
        KeReleaseMutex(&ctx->VmLock, FALSE);
        break;
    }

    default:
        st = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    WdfRequestCompleteWithInformation(Request, st, info);
}

static NTSTATUS
Np05jGhEvtD0Exit(WDFDEVICE Device, WDF_POWER_DEVICE_STATE TargetState)
{
    PNP05J_GH_DEV_CTX ctx = Np05jGhGetCtx(Device);
    UNREFERENCED_PARAMETER(TargetState);

    (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
    StopAndCleanupVmLocked(ctx);
    KeReleaseMutex(&ctx->VmLock, FALSE);
    return STATUS_SUCCESS;
}

static VOID
Np05jGhEvtFileCleanup(WDFFILEOBJECT FileObject)
{
    WDFDEVICE         device = WdfFileObjectGetDevice(FileObject);
    PNP05J_GH_DEV_CTX ctx    = Np05jGhGetCtx(device);

    ClearDoorbellsForFile(ctx, FileObject);

    (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
    if (ctx->OwnerFileObj == FileObject) {
        if (ctx->VmState != NP05J_GH_VM_STATE_IDLE) {
            StopAndCleanupVmLocked(ctx);
        } else {
            ctx->OwnerFileObj = NULL;
        }
    }
    KeReleaseMutex(&ctx->VmLock, FALSE);
}

static VOID
Np05jGhEvtFileClose(WDFFILEOBJECT FileObject)
{
    WDFDEVICE         device = WdfFileObjectGetDevice(FileObject);
    PNP05J_GH_DEV_CTX ctx    = Np05jGhGetCtx(device);

    ClearDoorbellsForFile(ctx, FileObject);

    (VOID)KeWaitForSingleObject(&ctx->VmLock, Executive, KernelMode, FALSE, NULL);
    if (ctx->OwnerFileObj == FileObject) {
        if (ctx->VmState != NP05J_GH_VM_STATE_IDLE) {
            StopAndCleanupVmLocked(ctx);
        } else {
            ctx->OwnerFileObj = NULL;
        }
    }
    KeReleaseMutex(&ctx->VmLock, FALSE);
}

static VOID
Np05jGhEvtDeviceCleanup(WDFOBJECT DeviceObject)
{
    PNP05J_GH_DEV_CTX ctx = Np05jGhGetCtx((WDFDEVICE)DeviceObject);

    ClearAllDoorbells(ctx);

    if (ctx->ConsoleRing != NULL) {
        ExFreePoolWithTag(ctx->ConsoleRing, NP05J_GH_POOL_TAG);
        ctx->ConsoleRing = NULL;
    }
    if (ctx->NotifBuf != NULL) {
        ExFreePoolWithTag(ctx->NotifBuf, NP05J_GH_POOL_TAG);
        ctx->NotifBuf = NULL;
    }
    if (ctx->RpcAsmBuf != NULL) {
        ExFreePoolWithTag(ctx->RpcAsmBuf, NP05J_GH_POOL_TAG);
        ctx->RpcAsmBuf = NULL;
    }
    if (ctx->StartRespBuf != NULL) {
        ExFreePoolWithTag(ctx->StartRespBuf, NP05J_GH_POOL_TAG);
        ctx->StartRespBuf = NULL;
    }
}

static NTSTATUS
Np05jGhEvtDeviceAdd(WDFDRIVER Driver, PWDFDEVICE_INIT DeviceInit)
{
    NTSTATUS                   status;
    WDF_OBJECT_ATTRIBUTES      attrs;
    WDF_PNPPOWER_EVENT_CALLBACKS pnpCbs;
    WDF_FILEOBJECT_CONFIG      fileCfg;
    WDFDEVICE                  device;
    PNP05J_GH_DEV_CTX          ctx;
    WDF_IO_QUEUE_CONFIG        qCfg;
    WDF_OBJECT_ATTRIBUTES      qAttrs;
    UINT32                     i;
    DECLARE_CONST_UNICODE_STRING(devName, L"\\Device\\Np05jGunyahVmm");
    DECLARE_CONST_UNICODE_STRING(symLink, L"\\DosDevices\\Np05jGunyahVmm");

    UNREFERENCED_PARAMETER(Driver);

    status = WdfDeviceInitAssignName(DeviceInit, &devName);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = WdfDeviceInitAssignSDDLString(DeviceInit, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnpCbs);
    pnpCbs.EvtDeviceD0Exit = Np05jGhEvtD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnpCbs);

    WDF_FILEOBJECT_CONFIG_INIT(&fileCfg, WDF_NO_EVENT_CALLBACK, Np05jGhEvtFileClose, Np05jGhEvtFileCleanup);
    WdfDeviceInitSetFileObjectConfig(DeviceInit, &fileCfg, WDF_NO_OBJECT_ATTRIBUTES);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, NP05J_GH_DEV_CTX);
    attrs.EvtCleanupCallback = Np05jGhEvtDeviceCleanup;
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    ctx = Np05jGhGetCtx(device);
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->Device        = device;
    ctx->NextSeqNum    = 1U;
    ctx->RmSmokeErr    = -1;
    ctx->MainMemHandle = GUNYAH_MEM_HANDLE_INVAL;
    ctx->VdevHandles[0] = GUNYAH_MEM_HANDLE_INVAL;
    ctx->VdevHandles[1] = GUNYAH_MEM_HANDLE_INVAL;
    ctx->VdevHandles[2] = GUNYAH_MEM_HANDLE_INVAL;

    ctx->ConsoleRing  = (UINT8 *)ExAllocatePool2(POOL_FLAG_NON_PAGED, GUNYAH_CONSOLE_RING_SIZE, NP05J_GH_POOL_TAG);
    ctx->NotifBuf     = (UINT8 *)ExAllocatePool2(POOL_FLAG_NON_PAGED, GUNYAH_RM_REASM_BUF_SIZE, NP05J_GH_POOL_TAG);
    ctx->RpcAsmBuf    = (UINT8 *)ExAllocatePool2(POOL_FLAG_NON_PAGED, GUNYAH_RM_REASM_BUF_SIZE, NP05J_GH_POOL_TAG);
    ctx->StartRespBuf = (UINT8 *)ExAllocatePool2(POOL_FLAG_NON_PAGED, GUNYAH_RM_REASM_BUF_SIZE, NP05J_GH_POOL_TAG);
    if (ctx->ConsoleRing == NULL || ctx->NotifBuf == NULL || ctx->RpcAsmBuf == NULL || ctx->StartRespBuf == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    KeInitializeMutex(&ctx->VmLock, 0U);
    KeInitializeMutex(&ctx->RmLock, 0U);
    KeInitializeSpinLock(&ctx->ConsoleLock);
    KeInitializeSpinLock(&ctx->DoorbellLock);
    ExInitializeRundownProtection(&ctx->ExternalRunnerRundown);
    ctx->ExternalRunnerRundownActive = FALSE;
    InterlockedExchange(&ctx->LegacyGbdgEnabled, 0);
    for (i = 0U; i < NP05J_GH_MAX_VCPUS; i++) {
        KeInitializeEvent(&ctx->Vcpus[i].WakeEvent, NotificationEvent, FALSE);
    }

    InitGunyahHandoff(ctx);

    status = WdfDeviceCreateSymbolicLink(device, &symLink);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchParallel);
    qCfg.EvtIoDeviceControl = Np05jGhEvtIoDeviceControl;
    WDF_OBJECT_ATTRIBUTES_INIT(&qAttrs);
    qAttrs.ExecutionLevel = WdfExecutionLevelPassive;

    status = WdfIoQueueCreate(device, &qCfg, &qAttrs, NULL);
    return status;
}

NTSTATUS
DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    WDF_DRIVER_CONFIG cfg;

    WDF_DRIVER_CONFIG_INIT(&cfg, Np05jGhEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
