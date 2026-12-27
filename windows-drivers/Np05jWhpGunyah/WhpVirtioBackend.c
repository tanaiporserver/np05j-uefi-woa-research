/*
 * WhpVirtioBackend.c — Production Windows User-Mode Gunyah VirtIO-Blk (Raw + MS-VHDX) +
 * Bidirectional VirtIO-Vsock (TCP / NamedPipe / Echo Bridge) + hvc0 Console Backend
 * Target: Nubia RedMagic Astra (NP05J, SM8750P, Gunyah EL2 VPAKALAAA, Np05jGunyahVmm.sys v2.1)
 *
 * Implements VirtIO 1.2 Split Virtqueue + VirtIO-MMIO v2 over Gunyah's native EL2 backend:
 *   - Label 0x11 (virtio-blk,   Host Base=0x70001000, Guest=0x40001000, Virq=997)
 *       * Auto-detects MS-VHDX ("vhdxfile" signature @ offset 0) vs raw .img
 *       * Full Fixed & Dynamic VHDX read/write with CRC32C header/region validation,
 *         BAT ChunkRatio + SB-entry interleaving, and dynamic 1 MiB block allocation
 *   - Label 0x10 (virtio-vsock, Host Base=0x70002000, Guest=0x40002000, Virq=998)
 *       * Full VirtIO 1.2 STREAM protocol (Q0 RX, Q1 TX, Q2 Event, 44-byte packed header)
 *       * Credit-based flow control, multi-connection state machine, half-close/full-close
 *       * Host 127.0.0.1:<host_port> TCP listener -> Guest CID=3:<guest_port>
 *       * Guest CID=2:<dst_port> -> Host 127.0.0.1:<dst_port> TCP, Built-in Echo, & Named Pipe
 *   - MEM_SHARE DMA pools (0x11: 16 KiB @ 0x40003000 / dma_base 0x0,
 *                          0x10: 64 KiB @ 0x40007000 / dma_base 0x4000,
 *                          0x12: 2 MiB  @ 0x40200000 / dma_base 0x14000 SWIOTLB)
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#define WIN32_LEAN_AND_MEAN
#define FD_SETSIZE 128
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Np05jGunyahVmmIoctl.h"
#include "WhpGunyahShared.h"
#include "WhpVirtioBackend.h"

/* =========================================================================
 * VirtIO 1.2 & VirtIO-Vsock Constants
 * ========================================================================= */

#define VIRTIO_MMIO_MAGIC_VAL           0x74726976U /* "virt" */
#define VIRTIO_MMIO_VERSION_MODERN      2U
#define VIRTIO_ID_BLOCK                 2U
#define VIRTIO_ID_VSOCK                 19U
#define VIRTIO_VENDOR_QCOM              0x51434F4DU /* "QCOM" */

#define VIRTIO_BLK_F_SEG_MAX            (1U << 2)
#define VIRTIO_BLK_F_RO                 (1U << 5)
#define VIRTIO_BLK_F_BLK_SIZE           (1U << 6)
#define VIRTIO_BLK_F_FLUSH              (1U << 9)
#define VIRTIO_F_VERSION_1_HI           (1U << 0)   /* Bit 32 */
#define VIRTIO_F_ACCESS_PLATFORM_HI     (1U << 1)   /* Bit 33 (MANDATORY on Gunyah EL2) */
#define VIRTIO_GUNYAH_MANDATORY_HI      (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI)

#define VIRTIO_BLK_T_IN                 0U
#define VIRTIO_BLK_T_OUT                1U
#define VIRTIO_BLK_T_FLUSH              4U
#define VIRTIO_BLK_T_GET_ID             8U

#define VIRTIO_BLK_S_OK                 0U
#define VIRTIO_BLK_S_IOERR              1U
#define VIRTIO_BLK_S_UNSUPP             2U

#define VRING_DESC_F_NEXT               1U
#define VRING_DESC_F_WRITE              2U
#define VRING_DESC_F_INDIRECT           4U

#define VIRTIO_VSOCK_TYPE_STREAM        1U

#define VIRTIO_VSOCK_OP_INVALID         0U
#define VIRTIO_VSOCK_OP_REQUEST         1U
#define VIRTIO_VSOCK_OP_RESPONSE        2U
#define VIRTIO_VSOCK_OP_RST             3U
#define VIRTIO_VSOCK_OP_SHUTDOWN        4U
#define VIRTIO_VSOCK_OP_RW              5U
#define VIRTIO_VSOCK_OP_CREDIT_UPDATE   6U
#define VIRTIO_VSOCK_OP_CREDIT_REQUEST  7U

#define VIRTIO_VSOCK_SHUTDOWN_RCV       1U
#define VIRTIO_VSOCK_SHUTDOWN_SEND      2U

#define WHP_MAX_QUEUE_SIZE              128U
#define WHP_IO_SCRATCH_BYTES            (256U * 1024U)
#define WHP_VSOCK_BUF_ALLOC             65536U      /* 64 KiB per direction ring (power of 2) */
#define WHP_VSOCK_MAX_PKT_PAYLOAD       65536U
#define WHP_VSOCK_RST_QUEUE_SIZE        32U
#define WHP_VSOCK_CONNECT_TIMEOUT_MS    10000U
#define WHP_VSOCK_CREDIT_REQ_INTERVAL   200U

/* =========================================================================
 * MS-VHDX v1.0 Constants & GUIDs
 * ========================================================================= */

#define VHDX_FILE_SIG                   0x656C696678646876ULL /* "vhdxfile" LE */
#define VHDX_HDR_SIG                    0x64616568U           /* "head" LE */
#define VHDX_REG_SIG                    0x69676572U           /* "regi" LE */
#define VHDX_META_SIG                   0x617461646174656DULL /* "metadata" LE */

#define VHDX_HDR1_OFFSET                0x10000ULL
#define VHDX_HDR2_OFFSET                0x20000ULL
#define VHDX_HDR_CRC_LEN                4096U
#define VHDX_REG1_OFFSET                0x30000ULL
#define VHDX_REG2_OFFSET                0x40000ULL
#define VHDX_REG_TABLE_LEN              65536U
#define VHDX_META_TABLE_LEN             65536U
#define VHDX_MIN_ALIGN                  0x100000ULL           /* 1 MiB */
#define VHDX_MAX_BLOCK_SIZE             0x10000000ULL         /* 256 MiB */
#define VHDX_MAX_BAT_ENTRIES            (4U * 1024U * 1024U)  /* 32 MiB BAT RAM cap */

#define VHDX_META_FLAG_IS_USER          (1U << 0)
#define VHDX_META_FLAG_IS_VDISK         (1U << 1)
#define VHDX_META_FLAG_IS_REQUIRED      (1U << 2)

#define VHDX_FILE_PARAM_FIXED           (1U << 0) /* LeaveBlocksAllocated */
#define VHDX_FILE_PARAM_HAS_PARENT      (1U << 1) /* Differencing disk */

#define VHDX_BAT_STATE_NOT_PRESENT      0U
#define VHDX_BAT_STATE_UNDEFINED        1U
#define VHDX_BAT_STATE_ZERO             2U
#define VHDX_BAT_STATE_UNMAPPED         3U
#define VHDX_BAT_STATE_FULLY_PRESENT    6U
#define VHDX_BAT_STATE_PARTIAL          7U
#define VHDX_BAT_OFFSET_MASK            0xFFFFFFFFFFF00000ULL

/* MS-VHDX Region GUIDs (Windows mixed-endian binary layout) */
static const uint8_t gVhdxGuidBatRegion[16] = {
    0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42,
    0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08
}; /* {2DC27766-F623-4200-9D64-115E9BFD4A08} */

static const uint8_t gVhdxGuidMetaRegion[16] = {
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B,
    0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E
}; /* {8B7CA206-4790-4B9A-B8FE-575F050F886E} */

/* MS-VHDX Metadata Item GUIDs */
static const uint8_t gVhdxGuidFileParams[16] = {
    0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D,
    0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B
}; /* {CAA16737-FA36-4D43-B3B6-33F0AA44E76B} */

static const uint8_t gVhdxGuidVirtDiskSize[16] = {
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48,
    0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8
}; /* {2FA54224-CD1B-4876-B211-5DBED83BF4B8} */

static const uint8_t gVhdxGuidPage83Data[16] = {
    0xAB, 0x12, 0xCA, 0xBE, 0xE6, 0xB2, 0x23, 0x45,
    0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46
}; /* {BECA12AB-B2E6-4523-93EF-C309E000C746} */

static const uint8_t gVhdxGuidLogSectorSize[16] = {
    0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47,
    0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F
}; /* {8141BF1D-A96F-4709-BA47-F233A8FAAB5F} */

static const uint8_t gVhdxGuidPhysSectorSize[16] = {
    0xC7, 0x48, 0xA3, 0xCD, 0x5D, 0x44, 0x71, 0x44,
    0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56
}; /* {CDA348C7-445D-4471-9CC9-E9885251C556} */

static const uint8_t gVhdxGuidParentLocator[16] = {
    0x2D, 0x5F, 0xD3, 0xA8, 0x0B, 0xB3, 0x4D, 0x45,
    0xAB, 0xF7, 0xD3, 0xD8, 0x48, 0x34, 0xAB, 0x0C
}; /* {A8D35F2D-B30B-454D-ABF7-D3D84834AB0C} */

/* =========================================================================
 * Packed On-Wire / On-Disk Structures
 * ========================================================================= */

#pragma pack(push, 1)
typedef struct _VRING_DESC {
    uint64_t Addr;
    uint32_t Len;
    uint16_t Flags;
    uint16_t Next;
} VRING_DESC;

typedef struct _VRING_USED_ELEM {
    uint32_t Id;
    uint32_t Len;
} VRING_USED_ELEM;

typedef struct _VIRTIO_BLK_REQ_HDR {
    uint32_t Type;
    uint32_t IoPrio;
    uint64_t Sector;
} VIRTIO_BLK_REQ_HDR;

typedef struct _VIRTIO_MMIO_HDR_PAGE {
    uint32_t Magic;             /* +0x000 */
    uint32_t Version;           /* +0x004 */
    uint32_t DeviceId;          /* +0x008 */
    uint32_t VendorId;          /* +0x00C */
} VIRTIO_MMIO_HDR_PAGE;

typedef struct _VIRTIO_BLK_CONFIG {
    uint64_t Capacity;          /* +0x100: 512-byte sectors */
    uint32_t SizeMax;           /* +0x108 */
    uint32_t SegMax;            /* +0x10C */
    uint16_t Cylinders;         /* +0x110 */
    uint8_t  Heads;             /* +0x112 */
    uint8_t  Sectors;           /* +0x113 */
    uint32_t BlkSize;           /* +0x114 */
    uint32_t Reserved[2];       /* +0x118..+0x11F */
} VIRTIO_BLK_CONFIG;

typedef struct _VIRTIO_VSOCK_CONFIG {
    uint64_t GuestCid;          /* +0x100 */
} VIRTIO_VSOCK_CONFIG;

typedef struct _VIRTIO_VSOCK_HDR {
    uint64_t SrcCid;            /* +0x00 */
    uint64_t DstCid;            /* +0x08 */
    uint32_t SrcPort;           /* +0x10 */
    uint32_t DstPort;           /* +0x14 */
    uint32_t Len;               /* +0x18 */
    uint16_t Type;              /* +0x1C */
    uint16_t Op;                /* +0x1E */
    uint32_t Flags;             /* +0x20 */
    uint32_t BufAlloc;          /* +0x24 */
    uint32_t FwdCnt;            /* +0x28 */
} VIRTIO_VSOCK_HDR;

typedef struct _VHDX_HEADER_PREFIX {
    uint32_t Signature;         /* +0x00: "head" */
    uint32_t Checksum;          /* +0x04: CRC32C of 4096 bytes with Checksum=0 */
    uint64_t SequenceNumber;    /* +0x08 */
    uint8_t  FileWriteGuid[16]; /* +0x10 */
    uint8_t  DataWriteGuid[16]; /* +0x20 */
    uint8_t  LogGuid[16];       /* +0x30 */
    uint16_t LogVersion;        /* +0x40 */
    uint16_t Version;           /* +0x42 */
    uint32_t LogLength;         /* +0x44 */
    uint64_t LogOffset;         /* +0x48 */
} VHDX_HEADER_PREFIX;

typedef struct _VHDX_REGION_HDR {
    uint32_t Signature;         /* +0x00: "regi" */
    uint32_t Checksum;          /* +0x04: CRC32C of 65536 bytes with Checksum=0 */
    uint32_t EntryCount;        /* +0x08 */
    uint32_t Reserved;          /* +0x0C */
} VHDX_REGION_HDR;

typedef struct _VHDX_REGION_ENTRY {
    uint8_t  Guid[16];          /* +0x00 */
    uint64_t FileOffset;        /* +0x10 */
    uint32_t Length;            /* +0x18 */
    uint32_t Required;          /* +0x1C */
} VHDX_REGION_ENTRY;

typedef struct _VHDX_META_HDR {
    uint64_t Signature;         /* +0x00: "metadata" */
    uint16_t Reserved;          /* +0x08 */
    uint16_t EntryCount;        /* +0x0A */
    uint8_t  Reserved2[20];     /* +0x0C */
} VHDX_META_HDR;

typedef struct _VHDX_META_ENTRY {
    uint8_t  ItemId[16];        /* +0x00 */
    uint32_t Offset;            /* +0x10 */
    uint32_t Length;            /* +0x14 */
    uint32_t Flags;             /* +0x18 */
    uint32_t Reserved;          /* +0x1C */
} VHDX_META_ENTRY;

typedef struct _VHDX_FILE_PARAMS {
    uint32_t BlockSize;         /* +0x00 */
    uint32_t Flags;             /* +0x04 */
} VHDX_FILE_PARAMS;
#pragma pack(pop)

_Static_assert(sizeof(VRING_DESC)         == 16, "VRING_DESC must be 16 bytes");
_Static_assert(sizeof(VRING_USED_ELEM)    == 8,  "VRING_USED_ELEM must be 8 bytes");
_Static_assert(sizeof(VIRTIO_BLK_REQ_HDR) == 16, "VIRTIO_BLK_REQ_HDR must be 16 bytes");
_Static_assert(sizeof(VIRTIO_VSOCK_HDR)   == 44, "VIRTIO_VSOCK_HDR must be 44 bytes");
_Static_assert(sizeof(VHDX_HEADER_PREFIX) == 80, "VHDX_HEADER_PREFIX must be 80 bytes");
_Static_assert(sizeof(VHDX_REGION_HDR)    == 16, "VHDX_REGION_HDR must be 16 bytes");
_Static_assert(sizeof(VHDX_REGION_ENTRY)  == 32, "VHDX_REGION_ENTRY must be 32 bytes");
_Static_assert(sizeof(VHDX_META_HDR)      == 32, "VHDX_META_HDR must be 32 bytes");
_Static_assert(sizeof(VHDX_META_ENTRY)    == 32, "VHDX_META_ENTRY must be 32 bytes");
_Static_assert(sizeof(VHDX_FILE_PARAMS)   == 8,  "VHDX_FILE_PARAMS must be 8 bytes");

/* =========================================================================
 * Runtime State Structs (Virtqueue, VHDX, Vsock Ring & Connections)
 * ========================================================================= */

typedef struct _WHP_VQ_STATE {
    BOOL     Ready;
    uint32_t Size;
    uint64_t DescAddr;
    uint64_t AvailAddr;
    uint64_t UsedAddr;
    uint16_t LastAvailIdx;
    uint16_t UsedIdx;
} WHP_VQ_STATE;

typedef struct _WHP_VHDX_STATE {
    BOOL      IsVhdx;
    BOOL      IsFixed;
    uint64_t  FileSize;
    uint64_t  VirtualDiskSize;
    uint32_t  BlockSize;
    uint32_t  LogicalSectorSize;
    uint32_t  PhysicalSectorSize;
    uint64_t  ChunkRatio;
    uint64_t  DataBlocksCount;
    uint64_t  BatOffset;
    uint32_t  BatLength;
    uint64_t  BatEntriesCount;
    uint64_t *Bat;
    uint64_t  HeaderSeq;
    uint64_t  DynamicBlocksAllocated;
    uint8_t  *ZeroBlockChunk; /* 16 KiB zero buffer for safe unallocated block init */
} WHP_VHDX_STATE;

typedef struct _WHP_RING_BUF {
    uint8_t  *Data;
    uint32_t  Cap;   /* Must be power of 2 (WHP_VSOCK_BUF_ALLOC) */
    uint32_t  Head;  /* Consumer index */
    uint32_t  Tail;  /* Producer index */
} WHP_RING_BUF;

typedef enum _WHP_VSOCK_CONN_STATE {
    VSOCK_ST_FREE = 0,
    VSOCK_ST_GUEST_CONNECTING = 1, /* Host accepted client -> waiting for guest OP_RESPONSE */
    VSOCK_ST_HOST_CONNECTING  = 2, /* Guest sent OP_REQUEST -> waiting for host TCP connect() */
    VSOCK_ST_ESTABLISHED      = 3
} WHP_VSOCK_CONN_STATE;

typedef enum _WHP_VSOCK_BACKEND_KIND {
    VSOCK_BE_NONE = 0,
    VSOCK_BE_TCP  = 1,
    VSOCK_BE_ECHO = 2,
    VSOCK_BE_PIPE = 3
} WHP_VSOCK_BACKEND_KIND;

typedef struct _WHP_VSOCK_CONN {
    WHP_VSOCK_CONN_STATE   State;
    WHP_VSOCK_BACKEND_KIND Backend;
    uint32_t               HostPort;
    uint32_t               GuestPort;
    SOCKET                 Sock;
    HANDLE                 hPipe;
    BOOL                   PipeIsServer;

    /* Credit flow control (unsigned 32-bit modular arithmetic per VirtIO 1.2) */
    uint32_t               HostBufAlloc;
    uint32_t               HostRxCnt;
    uint32_t               HostFwdCnt;
    uint32_t               LastSentFwdCnt;
    uint32_t               PeerBufAlloc;
    uint32_t               PeerFwdCnt;
    uint32_t               TxCnt;

    /* Control packet flags */
    BOOL                   NeedSendRequest;
    BOOL                   NeedSendResponse;
    BOOL                   NeedSendCreditUpdate;
    BOOL                   NeedSendCreditReq;
    BOOL                   NeedSendShutdown;
    uint32_t               PendingShutdownFlags;
    BOOL                   NeedSendRst;

    /* Half-close / full-close lifecycle tracking */
    uint32_t               GuestShutdownFlags;
    BOOL                   HostShutdownSent;
    BOOL                   HostPeerClosed;
    BOOL                   TcpShutdownSent;
    DWORD                  ConnectStartTick;
    DWORD                  LastCreditReqTick;

    /* Bidirectional 64 KiB stream buffers */
    WHP_RING_BUF           ToHost;  /* Guest -> Host TCP/Pipe/Echo */
    WHP_RING_BUF           ToGuest; /* Host TCP/Pipe/Echo -> Guest */
} WHP_VSOCK_CONN;

typedef struct _WHP_VSOCK_TCP_LISTENER {
    BOOL     Active;
    uint16_t HostPort;
    uint32_t GuestPort;
    SOCKET   ListenSock;
} WHP_VSOCK_TCP_LISTENER;

typedef struct _WHP_VSOCK_PIPE_SERVER {
    BOOL     Active;
    uint32_t GuestPort;
    char     FullPipePath[160];
    HANDLE   hListenPipe;
} WHP_VSOCK_PIPE_SERVER;

typedef struct _WHP_VSOCK_RST_ITEM {
    uint32_t HostPort;
    uint32_t GuestPort;
} WHP_VSOCK_RST_ITEM;

struct _WHP_VIRTIO_CTX {
    HANDLE          hDev;        /* Dedicated handle for VirtIO worker (no FileObject->Lock stall!) */
    BOOL            OwnsDevHandle;
    HANDLE          hConDev;     /* Dedicated handle for Console worker */
    volatile LONG   StopFlag;
    uint64_t        Vdev11MinOffset; /* 0x1000 in BootShim mode (protects GH_WHP_REG_BLOCK), 0 in directBoot */

    /* VirtIO-Blk (Label 0x11) */
    BOOL            BlkEnabled;
    BOOL            BlkReadOnly;
    HANDLE          hDisk;
    uint64_t        DiskBytes;
    uint64_t        DiskSectors;
    uint32_t        DiskBlkSize;
    uint32_t        BlkFeatLo;
    uint32_t        BlkFeatHi;
    WHP_VHDX_STATE  Vhdx;
    WHP_VQ_STATE    BlkVq[2];
    uint64_t        BlkReadOps;
    uint64_t        BlkWriteOps;
    uint64_t        BlkFlushOps;
    uint64_t        BlkBytesRead;
    uint64_t        BlkBytesWritten;
    uint64_t        BlkResets;
    uint64_t        BlkErrors;

    /* VirtIO-Vsock (Label 0x10) */
    BOOL                    VsockEnabled;
    BOOL                    WsaInitialized;
    uint64_t                VsockCid;
    BOOL                    VsockAllowHostFwd;
    uint32_t                VsockEchoPort;
    WHP_VQ_STATE            VsockVq[3]; /* 0=RX, 1=TX, 2=Event */
    WHP_VSOCK_TCP_LISTENER  TcpListeners[WHP_VSOCK_MAX_TCP_FORWARDS];
    uint32_t                TcpListenerCount;
    WHP_VSOCK_PIPE_RULE     PipeClientRules[WHP_VSOCK_MAX_PIPE_RULES];
    uint32_t                PipeClientRuleCount;
    WHP_VSOCK_PIPE_SERVER   PipeServers[WHP_VSOCK_MAX_PIPE_RULES];
    uint32_t                PipeServerCount;
    WHP_VSOCK_CONN          VsockConns[WHP_VSOCK_MAX_CONNS];
    uint32_t                NextEphemeralHostPort;
    uint32_t                VsockRrCursor;
    WHP_VSOCK_RST_ITEM      RstQueue[WHP_VSOCK_RST_QUEUE_SIZE];
    uint32_t                RstHead;
    uint32_t                RstTail;
    uint8_t                *VsockScratch; /* 64 KiB TX/RX scratch */
    uint64_t                VsockResets;
    uint64_t                VsockTxPkts;
    uint64_t                VsockRxPkts;
    uint64_t                VsockTxBytes;
    uint64_t                VsockRxBytes;
    uint64_t                VsockTotalConns;
    uint64_t                VsockErrors;

    /* Console hvc0 streaming */
    BOOL            ConsoleEnabled;
    HANDLE          hConsoleLog;
    uint64_t        ConsoleBytes;

    /* Threads & reusable DMA scratch */
    HANDLE          hVirtioThread;
    HANDLE          hConsoleThread;
    uint8_t        *ScratchIo;
    uint8_t        *ScratchPkt;
    BOOL            Verbose;
};

/* =========================================================================
 * Helpers: CRC-32C (Castagnoli) & Ring Buffer
 * ========================================================================= */

static uint32_t gCrc32cTable[256];
static volatile LONG gCrc32cReady = 0;

static void InitCrc32cTable(void) {
    if (InterlockedCompareExchange(&gCrc32cReady, 0, 0) == 2) return;
    for (uint32_t i = 0U; i < 256U; i++) {
        uint32_t c = i;
        for (int b = 0; b < 8; b++) {
            c = ((c & 1U) != 0U) ? (0x82F63B78U ^ (c >> 1)) : (c >> 1);
        }
        gCrc32cTable[i] = c;
    }
    InterlockedExchange(&gCrc32cReady, 2);
}

static uint32_t ComputeCrc32c(const void *data, size_t len) {
    InitCrc32cTable();
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc = gCrc32cTable[(crc ^ p[i]) & 0xFFU] ^ (crc >> 8);
    }
    return ~crc;
}

static BOOL RingAlloc(WHP_RING_BUF *r, uint32_t cap) {
    r->Data = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, cap);
    if (!r->Data) {
        r->Cap = r->Head = r->Tail = 0U;
        return FALSE;
    }
    r->Cap  = cap;
    r->Head = 0U;
    r->Tail = 0U;
    return TRUE;
}

static void RingDestroy(WHP_RING_BUF *r) {
    if (r->Data) {
        HeapFree(GetProcessHeap(), 0, r->Data);
        r->Data = NULL;
    }
    r->Cap = r->Head = r->Tail = 0U;
}

static uint32_t RingUsed(const WHP_RING_BUF *r) {
    return (uint32_t)(r->Tail - r->Head);
}

static uint32_t RingFree(const WHP_RING_BUF *r) {
    return r->Cap - RingUsed(r);
}

static uint32_t RingPush(WHP_RING_BUF *r, const uint8_t *src, uint32_t len) {
    uint32_t avail = RingFree(r);
    if (len > avail) len = avail;
    if (len == 0U || !r->Data) return 0U;
    uint32_t mask = r->Cap - 1U;
    uint32_t pos = r->Tail & mask;
    uint32_t first = r->Cap - pos;
    if (first > len) first = len;
    memcpy(r->Data + pos, src, first);
    if (len > first) {
        memcpy(r->Data, src + first, len - first);
    }
    r->Tail += len;
    return len;
}

static uint32_t RingPeek(const WHP_RING_BUF *r, uint8_t *dst, uint32_t len) {
    uint32_t used = RingUsed(r);
    if (len > used) len = used;
    if (len == 0U || !r->Data) return 0U;
    uint32_t mask = r->Cap - 1U;
    uint32_t pos = r->Head & mask;
    uint32_t first = r->Cap - pos;
    if (first > len) first = len;
    memcpy(dst, r->Data + pos, first);
    if (len > first) {
        memcpy(dst + first, r->Data, len - first);
    }
    return len;
}

static void RingConsume(WHP_RING_BUF *r, uint32_t len) {
    uint32_t used = RingUsed(r);
    if (len > used) len = used;
    r->Head += len;
}

/* =========================================================================
 * Helpers: Win32 File I/O & MS-VHDX Disk Backend
 * ========================================================================= */

static BOOL FileReadAt(HANDLE h, uint64_t off, void *buf, uint32_t len) {
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)off;
    if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN)) return FALSE;
    uint8_t *dst = (uint8_t *)buf;
    uint32_t got = 0U;
    while (got < len) {
        DWORD nr = 0;
        if (!ReadFile(h, dst + got, len - got, &nr, NULL) || nr == 0U) return FALSE;
        got += nr;
    }
    return TRUE;
}

static BOOL FileWriteAt(HANDLE h, uint64_t off, const void *buf, uint32_t len) {
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)off;
    if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN)) return FALSE;
    const uint8_t *src = (const uint8_t *)buf;
    uint32_t put = 0U;
    while (put < len) {
        DWORD nw = 0;
        if (!WriteFile(h, src + put, len - put, &nw, NULL) || nw == 0U) return FALSE;
        put += nw;
    }
    return TRUE;
}

static BOOL IsAllZeroBytes(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0U) return FALSE;
    }
    return TRUE;
}

static BOOL ValidateVhdxHeaderAt(HANDLE h, uint64_t off, VHDX_HEADER_PREFIX *outHdr) {
    uint8_t *page = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, VHDX_HDR_CRC_LEN);
    if (!page) return FALSE;
    if (!FileReadAt(h, off, page, VHDX_HDR_CRC_LEN)) {
        HeapFree(GetProcessHeap(), 0, page);
        return FALSE;
    }
    VHDX_HEADER_PREFIX hdr;
    memcpy(&hdr, page, sizeof(hdr));
    if (hdr.Signature != VHDX_HDR_SIG || hdr.Version != 1U) {
        HeapFree(GetProcessHeap(), 0, page);
        return FALSE;
    }
    uint32_t storedCrc = hdr.Checksum;
    memset(page + 4, 0, 4);
    uint32_t calcCrc = ComputeCrc32c(page, VHDX_HDR_CRC_LEN);
    HeapFree(GetProcessHeap(), 0, page);
    if (calcCrc != storedCrc) return FALSE;
    *outHdr = hdr;
    return TRUE;
}

static BOOL ValidateVhdxRegionTableAt(
    HANDLE    h,
    uint64_t  off,
    uint64_t  fileSize,
    uint64_t *outBatOff,
    uint32_t *outBatLen,
    uint64_t *outMetaOff,
    uint32_t *outMetaLen
    )
{
    uint8_t *buf = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, VHDX_REG_TABLE_LEN);
    if (!buf) return FALSE;
    if (!FileReadAt(h, off, buf, VHDX_REG_TABLE_LEN)) {
        HeapFree(GetProcessHeap(), 0, buf);
        return FALSE;
    }
    VHDX_REGION_HDR rh;
    memcpy(&rh, buf, sizeof(rh));
    if (rh.Signature != VHDX_REG_SIG || rh.EntryCount > 2047U) {
        HeapFree(GetProcessHeap(), 0, buf);
        return FALSE;
    }
    uint32_t storedCrc = rh.Checksum;
    memset(buf + 4, 0, 4);
    uint32_t calcCrc = ComputeCrc32c(buf, VHDX_REG_TABLE_LEN);
    if (calcCrc != storedCrc) {
        HeapFree(GetProcessHeap(), 0, buf);
        return FALSE;
    }

    BOOL foundBat = FALSE, foundMeta = FALSE;
    uint64_t batOff = 0ULL, metaOff = 0ULL;
    uint32_t batLen = 0U, metaLen = 0U;

    for (uint32_t i = 0U; i < rh.EntryCount; i++) {
        VHDX_REGION_ENTRY re;
        memcpy(&re, buf + sizeof(VHDX_REGION_HDR) + ((size_t)i * sizeof(VHDX_REGION_ENTRY)), sizeof(re));
        if (re.FileOffset < VHDX_MIN_ALIGN || (re.FileOffset & (VHDX_MIN_ALIGN - 1ULL)) != 0ULL ||
            re.Length == 0U || (re.Length & (uint32_t)(VHDX_MIN_ALIGN - 1ULL)) != 0U ||
            re.FileOffset > fileSize || (uint64_t)re.Length > (fileSize - re.FileOffset)) {
            HeapFree(GetProcessHeap(), 0, buf);
            return FALSE;
        }
        if (memcmp(re.Guid, gVhdxGuidBatRegion, 16) == 0) {
            foundBat = TRUE;
            batOff   = re.FileOffset;
            batLen   = re.Length;
        } else if (memcmp(re.Guid, gVhdxGuidMetaRegion, 16) == 0) {
            foundMeta = TRUE;
            metaOff   = re.FileOffset;
            metaLen   = re.Length;
        } else if ((re.Required & 1U) != 0U) {
            /* Fail closed on unknown required VHDX region per MS-VHDX §2.4 */
            HeapFree(GetProcessHeap(), 0, buf);
            return FALSE;
        }
    }

    HeapFree(GetProcessHeap(), 0, buf);
    if (!foundBat || !foundMeta) return FALSE;
    *outBatOff  = batOff;
    *outBatLen  = batLen;
    *outMetaOff = metaOff;
    *outMetaLen = metaLen;
    return TRUE;
}

static void VhdxCleanup(WHP_VHDX_STATE *v) {
    if (v->Bat) {
        HeapFree(GetProcessHeap(), 0, v->Bat);
        v->Bat = NULL;
    }
    if (v->ZeroBlockChunk) {
        HeapFree(GetProcessHeap(), 0, v->ZeroBlockChunk);
        v->ZeroBlockChunk = NULL;
    }
    memset(v, 0, sizeof(*v));
}

static BOOL VhdxTryOpen(WHP_VIRTIO_CTX *ctx, HANDLE hf, uint64_t fileSize, BOOL *outIsVhdx) {
    *outIsVhdx = FALSE;
    if (fileSize < 8ULL) return TRUE;

    uint64_t sig = 0ULL;
    if (!FileReadAt(hf, 0ULL, &sig, sizeof(sig))) return FALSE;
    if (sig != VHDX_FILE_SIG) {
        return TRUE; /* Raw .img disk */
    }

    *outIsVhdx = TRUE;
    if (fileSize < (2ULL * VHDX_MIN_ALIGN)) {
        fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: File too small (%llu B)\n", (unsigned long long)fileSize);
        return FALSE;
    }

    /* 1. Validate Header 1 & Header 2 with CRC-32C and select highest SequenceNumber */
    VHDX_HEADER_PREFIX h1, h2, activeHdr;
    BOOL ok1 = ValidateVhdxHeaderAt(hf, VHDX_HDR1_OFFSET, &h1);
    BOOL ok2 = ValidateVhdxHeaderAt(hf, VHDX_HDR2_OFFSET, &h2);
    if (!ok1 && !ok2) {
        fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: Both VHDX headers failed signature/CRC-32C validation\n");
        return FALSE;
    }
    if (ok1 && ok2) {
        activeHdr = (h1.SequenceNumber >= h2.SequenceNumber) ? h1 : h2;
    } else {
        activeHdr = ok1 ? h1 : h2;
    }
    if (!IsAllZeroBytes(activeHdr.LogGuid, sizeof(activeHdr.LogGuid))) {
        fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: Non-zero LogGuid (dirty un-replayed VHDX log); replay/flush first\n");
        return FALSE;
    }

    /* 2. Validate Region Table 1 (fallback to Region Table 2) */
    uint64_t batOff = 0ULL, metaOff = 0ULL;
    uint32_t batLen = 0U, metaLen = 0U;
    if (!ValidateVhdxRegionTableAt(hf, VHDX_REG1_OFFSET, fileSize, &batOff, &batLen, &metaOff, &metaLen) &&
        !ValidateVhdxRegionTableAt(hf, VHDX_REG2_OFFSET, fileSize, &batOff, &batLen, &metaOff, &metaLen)) {
        fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: Region Table validation failed\n");
        return FALSE;
    }

    /* 3. Parse Metadata Region */
    uint8_t *metaTbl = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, VHDX_META_TABLE_LEN);
    if (!metaTbl) return FALSE;
    if (!FileReadAt(hf, metaOff, metaTbl, VHDX_META_TABLE_LEN)) {
        HeapFree(GetProcessHeap(), 0, metaTbl);
        return FALSE;
    }
    VHDX_META_HDR mh;
    memcpy(&mh, metaTbl, sizeof(mh));
    if (mh.Signature != VHDX_META_SIG || mh.EntryCount > 2047U) {
        fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: Invalid Metadata Table header\n");
        HeapFree(GetProcessHeap(), 0, metaTbl);
        return FALSE;
    }

    BOOL haveParams = FALSE, haveDiskSize = FALSE, haveLogSec = FALSE;
    VHDX_FILE_PARAMS fparams = { 0, 0 };
    uint64_t vdiskSize = 0ULL;
    uint32_t logSec = 512U;
    uint32_t physSec = 512U;

    for (uint32_t i = 0U; i < mh.EntryCount; i++) {
        VHDX_META_ENTRY me;
        memcpy(&me, metaTbl + sizeof(VHDX_META_HDR) + ((size_t)i * sizeof(VHDX_META_ENTRY)), sizeof(me));
        if (me.Length > 0U && (me.Offset > metaLen || me.Length > (metaLen - me.Offset))) {
            fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: Metadata item %u out of bounds\n", i);
            HeapFree(GetProcessHeap(), 0, metaTbl);
            return FALSE;
        }
        if (memcmp(me.ItemId, gVhdxGuidFileParams, 16) == 0) {
            if (me.Length < sizeof(fparams) || !FileReadAt(hf, metaOff + me.Offset, &fparams, sizeof(fparams))) {
                HeapFree(GetProcessHeap(), 0, metaTbl);
                return FALSE;
            }
            haveParams = TRUE;
        } else if (memcmp(me.ItemId, gVhdxGuidVirtDiskSize, 16) == 0) {
            if (me.Length < sizeof(vdiskSize) || !FileReadAt(hf, metaOff + me.Offset, &vdiskSize, sizeof(vdiskSize))) {
                HeapFree(GetProcessHeap(), 0, metaTbl);
                return FALSE;
            }
            haveDiskSize = TRUE;
        } else if (memcmp(me.ItemId, gVhdxGuidLogSectorSize, 16) == 0) {
            if (me.Length < sizeof(logSec) || !FileReadAt(hf, metaOff + me.Offset, &logSec, sizeof(logSec))) {
                HeapFree(GetProcessHeap(), 0, metaTbl);
                return FALSE;
            }
            haveLogSec = TRUE;
        } else if (memcmp(me.ItemId, gVhdxGuidPhysSectorSize, 16) == 0) {
            if (me.Length >= sizeof(physSec)) {
                (VOID)FileReadAt(hf, metaOff + me.Offset, &physSec, sizeof(physSec));
            }
        } else if (memcmp(me.ItemId, gVhdxGuidPage83Data, 16) == 0) {
            /* Standard Virtual Disk ID (Page 83), valid */
        } else if (memcmp(me.ItemId, gVhdxGuidParentLocator, 16) == 0) {
            fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: Differencing VHDX (Parent Locator) is not supported\n");
            HeapFree(GetProcessHeap(), 0, metaTbl);
            return FALSE;
        } else if ((me.Flags & VHDX_META_FLAG_IS_REQUIRED) != 0U) {
            fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: Unknown required metadata item %u\n", i);
            HeapFree(GetProcessHeap(), 0, metaTbl);
            return FALSE;
        }
    }
    HeapFree(GetProcessHeap(), 0, metaTbl);

    if (!haveParams || !haveDiskSize || !haveLogSec) {
        fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: Missing mandatory metadata (params=%d size=%d sec=%d)\n",
                (int)haveParams, (int)haveDiskSize, (int)haveLogSec);
        return FALSE;
    }
    if ((fparams.Flags & VHDX_FILE_PARAM_HAS_PARENT) != 0U) {
        fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: Differencing VHDX (HasParent=1) is not supported\n");
        return FALSE;
    }
    if (fparams.BlockSize < VHDX_MIN_ALIGN || fparams.BlockSize > VHDX_MAX_BLOCK_SIZE ||
        (fparams.BlockSize & (fparams.BlockSize - 1U)) != 0U) {
        fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: Invalid BlockSize=%u\n", fparams.BlockSize);
        return FALSE;
    }
    if (logSec != 512U && logSec != 4096U) {
        fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: Unsupported LogicalSectorSize=%u\n", logSec);
        return FALSE;
    }
    if (vdiskSize == 0ULL || (vdiskSize % (uint64_t)logSec) != 0ULL) {
        fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: Invalid VirtualDiskSize=%llu\n", (unsigned long long)vdiskSize);
        return FALSE;
    }

    /* 4. Compute ChunkRatio & BAT geometry (MS-VHDX §2.5, overflow-safe) */
    uint64_t chunkRatio = ((1ULL << 23) * (uint64_t)logSec) / (uint64_t)fparams.BlockSize;
    if (chunkRatio == 0ULL) return FALSE;
    uint64_t dataBlocks = (vdiskSize / (uint64_t)fparams.BlockSize) +
                          ((vdiskSize % (uint64_t)fparams.BlockSize) != 0ULL ? 1ULL : 0ULL);
    if (dataBlocks == 0ULL) return FALSE;
    uint64_t totalBatEntries = dataBlocks + ((dataBlocks - 1ULL) / chunkRatio);
    if (totalBatEntries == 0ULL || totalBatEntries > VHDX_MAX_BAT_ENTRIES ||
        totalBatEntries > ((uint64_t)batLen / sizeof(uint64_t))) {
        fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: BAT entries (%llu) exceed BAT region (%u B)\n",
                (unsigned long long)totalBatEntries, batLen);
        return FALSE;
    }

    size_t batBytes = (size_t)(totalBatEntries * sizeof(uint64_t));
    uint64_t *bat = (uint64_t *)HeapAlloc(GetProcessHeap(), 0, batBytes);
    uint8_t *zeroChunk = (uint8_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 16384U);
    if (!bat || !zeroChunk) {
        if (bat) HeapFree(GetProcessHeap(), 0, bat);
        if (zeroChunk) HeapFree(GetProcessHeap(), 0, zeroChunk);
        return FALSE;
    }
    if (!FileReadAt(hf, batOff, bat, (uint32_t)batBytes)) {
        HeapFree(GetProcessHeap(), 0, bat);
        HeapFree(GetProcessHeap(), 0, zeroChunk);
        return FALSE;
    }

    /* Validate all payload BAT entries up front (fail closed on corrupt offsets / partial blocks) */
    uint64_t presentCount = 0ULL;
    for (uint64_t pb = 0ULL; pb < dataBlocks; pb++) {
        uint64_t batIdx = pb + (pb / chunkRatio);
        uint64_t ent = bat[batIdx];
        uint32_t st = (uint32_t)(ent & 0x7ULL);
        if (st == VHDX_BAT_STATE_FULLY_PRESENT) {
            uint64_t pOff = ent & VHDX_BAT_OFFSET_MASK;
            if (pOff < VHDX_MIN_ALIGN || pOff > fileSize || (uint64_t)fparams.BlockSize > (fileSize - pOff)) {
                fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: BAT[%llu] present offset 0x%llX out of bounds (file=%llu)\n",
                        (unsigned long long)batIdx, (unsigned long long)pOff, (unsigned long long)fileSize);
                HeapFree(GetProcessHeap(), 0, bat);
                HeapFree(GetProcessHeap(), 0, zeroChunk);
                return FALSE;
            }
            presentCount++;
        } else if (st == VHDX_BAT_STATE_NOT_PRESENT || st == VHDX_BAT_STATE_UNDEFINED ||
                   st == VHDX_BAT_STATE_ZERO || st == VHDX_BAT_STATE_UNMAPPED) {
            /* Reads as zero; allocated on write for Dynamic VHDX */
        } else {
            fprintf(stderr, "[VIRTIO-BLK VHDX] ERROR: Unsupported BAT[%llu] state=%u\n",
                    (unsigned long long)batIdx, st);
            HeapFree(GetProcessHeap(), 0, bat);
            HeapFree(GetProcessHeap(), 0, zeroChunk);
            return FALSE;
        }
    }

    WHP_VHDX_STATE *v = &ctx->Vhdx;
    v->IsVhdx             = TRUE;
    v->IsFixed            = ((fparams.Flags & VHDX_FILE_PARAM_FIXED) != 0U);
    v->FileSize           = fileSize;
    v->VirtualDiskSize    = vdiskSize;
    v->BlockSize          = fparams.BlockSize;
    v->LogicalSectorSize  = logSec;
    v->PhysicalSectorSize = (physSec == 4096U) ? 4096U : 512U;
    v->ChunkRatio         = chunkRatio;
    v->DataBlocksCount    = dataBlocks;
    v->BatOffset          = batOff;
    v->BatLength          = batLen;
    v->BatEntriesCount    = totalBatEntries;
    v->Bat                = bat;
    v->HeaderSeq          = activeHdr.SequenceNumber;
    v->ZeroBlockChunk     = zeroChunk;

    fprintf(stderr,
            "[VIRTIO-BLK VHDX] Opened %s VHDX: VirtualSize=%llu B (%llu MiB) BlockSize=%u KiB "
            "LogSec=%u ChunkRatio=%llu Blocks=%llu/%llu present HeaderSeq=%llu\n",
            v->IsFixed ? "FIXED" : "DYNAMIC",
            (unsigned long long)v->VirtualDiskSize, (unsigned long long)(v->VirtualDiskSize >> 20),
            v->BlockSize >> 10, v->LogicalSectorSize,
            (unsigned long long)v->ChunkRatio, (unsigned long long)presentCount,
            (unsigned long long)v->DataBlocksCount, (unsigned long long)v->HeaderSeq);
    fflush(stderr);
    return TRUE;
}

static BOOL VhdxAllocateAndWriteDynamicBlock(
    WHP_VIRTIO_CTX *ctx,
    uint64_t        batIdx,
    uint32_t        inBlockOff,
    const uint8_t  *data,
    uint32_t        dataLen
    )
{
    WHP_VHDX_STATE *v = &ctx->Vhdx;
    uint64_t newOff = (v->FileSize + (VHDX_MIN_ALIGN - 1ULL)) & ~(VHDX_MIN_ALIGN - 1ULL);
    if (newOff < VHDX_MIN_ALIGN || (newOff >> 20) >= (1ULL << 44)) {
        return FALSE;
    }

    /* 1. Zero-initialize the entire newly allocated payload block safely without touching ScratchIo */
    uint32_t written = 0U;
    while (written < v->BlockSize) {
        if (InterlockedCompareExchange(&ctx->StopFlag, 0, 0) != 0) {
            return FALSE;
        }
        uint32_t chunk = v->BlockSize - written;
        if (chunk > 16384U) chunk = 16384U;
        if (!FileWriteAt(ctx->hDisk, newOff + written, v->ZeroBlockChunk, chunk)) {
            return FALSE;
        }
        written += chunk;
    }
    /* 2. Write payload slice & flush BEFORE publishing the BAT entry (write-ahead crash consistency) */
    if (dataLen > 0U && !FileWriteAt(ctx->hDisk, newOff + inBlockOff, data, dataLen)) {
        return FALSE;
    }
    (VOID)FlushFileBuffers(ctx->hDisk);

    /* 3. Publish 64-bit BAT entry & flush */
    uint64_t newEntry = (newOff & VHDX_BAT_OFFSET_MASK) | (uint64_t)VHDX_BAT_STATE_FULLY_PRESENT;
    if (!FileWriteAt(ctx->hDisk, v->BatOffset + (batIdx * sizeof(uint64_t)), &newEntry, sizeof(newEntry))) {
        return FALSE;
    }
    (VOID)FlushFileBuffers(ctx->hDisk);

    v->Bat[batIdx] = newEntry;
    v->FileSize    = newOff + (uint64_t)v->BlockSize;
    v->DynamicBlocksAllocated++;
    return TRUE;
}

static BOOL DiskReadBytes(WHP_VIRTIO_CTX *ctx, uint64_t guestOff, uint8_t *dst, uint32_t len) {
    if (len == 0U) return TRUE;
    if (guestOff > ctx->DiskBytes || (uint64_t)len > (ctx->DiskBytes - guestOff)) return FALSE;

    if (!ctx->Vhdx.IsVhdx) {
        return FileReadAt(ctx->hDisk, guestOff, dst, len);
    }

    WHP_VHDX_STATE *v = &ctx->Vhdx;
    uint32_t rem = len;
    uint64_t cur = guestOff;
    uint8_t *out = dst;

    while (rem > 0U) {
        uint64_t pbIdx   = cur / (uint64_t)v->BlockSize;
        uint32_t inBlock = (uint32_t)(cur % (uint64_t)v->BlockSize);
        uint32_t chunk   = v->BlockSize - inBlock;
        if (chunk > rem) chunk = rem;

        uint64_t batIdx = pbIdx + (pbIdx / v->ChunkRatio);
        if (batIdx >= v->BatEntriesCount) return FALSE;
        uint64_t ent = v->Bat[batIdx];
        uint32_t st  = (uint32_t)(ent & 0x7ULL);

        if (st == VHDX_BAT_STATE_FULLY_PRESENT) {
            uint64_t pOff = ent & VHDX_BAT_OFFSET_MASK;
            if (pOff < VHDX_MIN_ALIGN || pOff > v->FileSize || (uint64_t)v->BlockSize > (v->FileSize - pOff)) {
                return FALSE;
            }
            if (!FileReadAt(ctx->hDisk, pOff + inBlock, out, chunk)) {
                return FALSE;
            }
        } else if (st == VHDX_BAT_STATE_NOT_PRESENT || st == VHDX_BAT_STATE_UNDEFINED ||
                   st == VHDX_BAT_STATE_ZERO || st == VHDX_BAT_STATE_UNMAPPED) {
            memset(out, 0, chunk);
        } else {
            return FALSE;
        }
        cur += chunk;
        out += chunk;
        rem -= chunk;
    }
    return TRUE;
}

static BOOL DiskWriteBytes(WHP_VIRTIO_CTX *ctx, uint64_t guestOff, const uint8_t *src, uint32_t len) {
    if (len == 0U) return TRUE;
    if (ctx->BlkReadOnly) return FALSE;
    if (guestOff > ctx->DiskBytes || (uint64_t)len > (ctx->DiskBytes - guestOff)) return FALSE;

    if (!ctx->Vhdx.IsVhdx) {
        return FileWriteAt(ctx->hDisk, guestOff, src, len);
    }

    WHP_VHDX_STATE *v = &ctx->Vhdx;
    uint32_t rem = len;
    uint64_t cur = guestOff;
    const uint8_t *in = src;

    while (rem > 0U) {
        uint64_t pbIdx   = cur / (uint64_t)v->BlockSize;
        uint32_t inBlock = (uint32_t)(cur % (uint64_t)v->BlockSize);
        uint32_t chunk   = v->BlockSize - inBlock;
        if (chunk > rem) chunk = rem;

        uint64_t batIdx = pbIdx + (pbIdx / v->ChunkRatio);
        if (batIdx >= v->BatEntriesCount) return FALSE;
        uint64_t ent = v->Bat[batIdx];
        uint32_t st  = (uint32_t)(ent & 0x7ULL);
        uint64_t pOff = 0ULL;

        if (st == VHDX_BAT_STATE_FULLY_PRESENT) {
            pOff = ent & VHDX_BAT_OFFSET_MASK;
            if (pOff < VHDX_MIN_ALIGN || pOff > v->FileSize || (uint64_t)v->BlockSize > (v->FileSize - pOff)) {
                return FALSE;
            }
            if (!FileWriteAt(ctx->hDisk, pOff + inBlock, in, chunk)) {
                return FALSE;
            }
        } else if (st == VHDX_BAT_STATE_NOT_PRESENT || st == VHDX_BAT_STATE_UNDEFINED ||
                   st == VHDX_BAT_STATE_ZERO || st == VHDX_BAT_STATE_UNMAPPED) {
            if (!IsAllZeroBytes(in, chunk)) {
                if (!VhdxAllocateAndWriteDynamicBlock(ctx, batIdx, inBlock, in, chunk)) {
                    return FALSE;
                }
            }
        } else {
            return FALSE;
        }
        cur += chunk;
        in  += chunk;
        rem -= chunk;
    }
    return TRUE;
}

/* =========================================================================
 * Helpers: Shared Memory DMA Translation & Driver IOCTL Wrappers
 * ========================================================================= */

static BOOL TranslateGuestDmaAddr(
    const WHP_VIRTIO_CTX *ctx,
    uint64_t              addr,
    uint32_t              len,
    uint32_t             *outRegion,
    uint64_t             *outOffset
    )
{
    uint64_t vdev11Min = (ctx != NULL) ? ctx->Vdev11MinOffset : 0ULL;
    if ((addr + (uint64_t)len) < addr) return FALSE;
    /* Case 1: Guest IPA directly inside MEM_SHARE pools */
    if (addr >= (0x40003000ULL + vdev11Min) && (addr + len) <= 0x40007000ULL) {
        *outRegion = NP05J_GH_MEM_REGION_VDEV_0x11;
        *outOffset = addr - 0x40003000ULL;
        return TRUE;
    }
    if (addr >= 0x40007000ULL && (addr + len) <= 0x40017000ULL) {
        *outRegion = NP05J_GH_MEM_REGION_VDEV_0x10;
        *outOffset = addr - 0x40007000ULL;
        return TRUE;
    }
    if (addr >= 0x40200000ULL && (addr + len) <= 0x40400000ULL) {
        *outRegion = NP05J_GH_MEM_REGION_VDEV_0x12;
        *outOffset = addr - 0x40200000ULL;
        return TRUE;
    }
    /* Case 2: Gunyah SunP DTB dma_base-relative addresses (0x0 / 0x4000 / 0x14000) */
    if (addr >= vdev11Min && addr < 0x00004000ULL && (addr + len) <= 0x00004000ULL) {
        *outRegion = NP05J_GH_MEM_REGION_VDEV_0x11;
        *outOffset = addr;
        return TRUE;
    }
    if (addr >= 0x00004000ULL && (addr + len) <= 0x00014000ULL) {
        *outRegion = NP05J_GH_MEM_REGION_VDEV_0x10;
        *outOffset = addr - 0x00004000ULL;
        return TRUE;
    }
    if (addr >= 0x00014000ULL && (addr + len) <= 0x00214000ULL) {
        *outRegion = NP05J_GH_MEM_REGION_VDEV_0x12;
        *outOffset = addr - 0x00014000ULL;
        return TRUE;
    }
    return FALSE;
}

static BOOL ReadGuestDma(WHP_VIRTIO_CTX *ctx, uint64_t addr, void *dst, uint32_t len) {
    uint32_t region = 0;
    uint64_t off = 0;
    if (len == 0U) return TRUE;
    if (!TranslateGuestDmaAddr(ctx, addr, len, &region, &off)) {
        if (ctx->Verbose) {
            fprintf(stderr, "[VIRTIO] ReadGuestDma UNMAPPED addr=0x%llX len=%u\n",
                    (unsigned long long)addr, len);
        }
        return FALSE;
    }
    NP05J_GH_RW_SHARED_REQ req;
    DWORD br = 0;
    req.Region   = region;
    req.IsWrite  = 0U;
    req.Offset   = off;
    req.Length   = len;
    req.Reserved = 0U;
    return DeviceIoControl(ctx->hDev, IOCTL_NP05J_GH_RW_SHARED_MEM, &req, sizeof(req), dst, len, &br, NULL);
}

static BOOL WriteGuestDma(WHP_VIRTIO_CTX *ctx, uint64_t addr, const void *src, uint32_t len) {
    uint32_t region = 0;
    uint64_t off = 0;
    if (len == 0U) return TRUE;
    if (len > WHP_IO_SCRATCH_BYTES) return FALSE;
    if (!TranslateGuestDmaAddr(ctx, addr, len, &region, &off)) {
        if (ctx->Verbose) {
            fprintf(stderr, "[VIRTIO] WriteGuestDma UNMAPPED addr=0x%llX len=%u\n",
                    (unsigned long long)addr, len);
        }
        return FALSE;
    }
    NP05J_GH_RW_SHARED_REQ *hdr = (NP05J_GH_RW_SHARED_REQ *)ctx->ScratchPkt;
    DWORD br = 0;
    hdr->Region   = region;
    hdr->IsWrite  = 1U;
    hdr->Offset   = off;
    hdr->Length   = len;
    hdr->Reserved = 0U;
    memcpy(ctx->ScratchPkt + sizeof(*hdr), src, len);
    return DeviceIoControl(ctx->hDev, IOCTL_NP05J_GH_RW_SHARED_MEM,
                           ctx->ScratchPkt, (DWORD)(sizeof(*hdr) + len), NULL, 0, &br, NULL);
}

static BOOL VirtioWriteRegs(HANDLE hDev, uint32_t label, uint32_t offset, const void *data, uint32_t len) {
    uint8_t buf[sizeof(NP05J_GH_VIRTIO_RW_REGS_REQ) + 256];
    if (len > 256U || (len & 3U) != 0U || (offset & 3U) != 0U) return FALSE;
    NP05J_GH_VIRTIO_RW_REGS_REQ *hdr = (NP05J_GH_VIRTIO_RW_REGS_REQ *)buf;
    DWORD br = 0;
    hdr->Label   = label;
    hdr->IsWrite = 1U;
    hdr->Offset  = offset;
    hdr->Length  = len;
    memcpy(buf + sizeof(*hdr), data, len);
    return DeviceIoControl(hDev, IOCTL_NP05J_GH_VIRTIO_RW_REGS, buf, (DWORD)(sizeof(*hdr) + len), NULL, 0, &br, NULL);
}

static BOOL VirtioAssertVirq(HANDLE hDev, uint32_t label, uint64_t status) {
    NP05J_GH_VIRTIO_NOTIFY_REQ req;
    NP05J_GH_VIRTIO_NOTIFY_OUT out;
    DWORD br = 0;
    req.Label = label;
    req.Op    = NP05J_GH_VIRTIO_OP_ASSERT_VIRQ;
    req.Arg0  = status;
    req.Arg1  = 0ULL;
    memset(&out, 0, sizeof(out));
    BOOL ok = DeviceIoControl(hDev, IOCTL_NP05J_GH_VIRTIO_NOTIFY, &req, sizeof(req), &out, sizeof(out), &br, NULL);
    if (!ok || out.HcallErr != 0ULL) {
        fprintf(stderr, "[VIRTIO 0x%X] AssertVirq FAILED ok=%d err=%llu winErr=%lu\n",
                label, (int)ok, (unsigned long long)out.HcallErr, GetLastError());
        fflush(stderr);
        return FALSE;
    }
    return TRUE;
}

/* =========================================================================
 * Shared Split-Virtqueue Descriptor Chain Helpers (Direct & Indirect)
 * ========================================================================= */

static uint32_t CollectDescChain(
    WHP_VIRTIO_CTX *ctx,
    WHP_VQ_STATE   *vq,
    uint16_t        headIdx,
    VRING_DESC     *chain,
    uint32_t        maxDescs
    )
{
    if (!vq || vq->Size == 0U || vq->Size > WHP_MAX_QUEUE_SIZE || maxDescs == 0U) {
        return 0U;
    }
    uint32_t limit = (vq->Size < maxDescs) ? vq->Size : maxDescs;
    uint8_t visited[WHP_MAX_QUEUE_SIZE];
    memset(visited, 0, sizeof(visited));

    uint32_t count = 0U;
    uint16_t cur = headIdx;

    for (;;) {
        VRING_DESC d;
        uint32_t tmpReg = 0U;
        uint64_t tmpOff = 0ULL;

        if (cur >= vq->Size || visited[cur] != 0U || count >= limit) {
            return 0U;
        }
        visited[cur] = 1U;

        if (!ReadGuestDma(ctx, vq->DescAddr + ((uint64_t)cur * sizeof(VRING_DESC)), &d, sizeof(d))) {
            return 0U;
        }
        if ((d.Flags & VRING_DESC_F_INDIRECT) != 0U) {
            /* VirtIO 1.2 §2.7.5.3: indirect descriptor must be sole entry, no NEXT/WRITE flags, valid table size */
            if (count != 0U ||
                (d.Flags & (VRING_DESC_F_NEXT | VRING_DESC_F_WRITE)) != 0U ||
                d.Len == 0U ||
                (d.Len % sizeof(VRING_DESC)) != 0U) {
                return 0U;
            }
            uint32_t nInd = d.Len / sizeof(VRING_DESC);
            if (nInd == 0U || nInd > maxDescs || nInd > WHP_MAX_QUEUE_SIZE ||
                !TranslateGuestDmaAddr(ctx, d.Addr, d.Len, &tmpReg, &tmpOff)) {
                return 0U;
            }
            uint8_t indVisited[WHP_MAX_QUEUE_SIZE];
            memset(indVisited, 0, sizeof(indVisited));
            uint32_t iIdx = 0U;
            for (;;) {
                VRING_DESC id;
                if (iIdx >= nInd || indVisited[iIdx] != 0U || count >= maxDescs) {
                    return 0U;
                }
                indVisited[iIdx] = 1U;
                if (!ReadGuestDma(ctx, d.Addr + ((uint64_t)iIdx * sizeof(VRING_DESC)), &id, sizeof(id))) {
                    return 0U;
                }
                if ((id.Flags & VRING_DESC_F_INDIRECT) != 0U) {
                    return 0U; /* Nested indirect descriptors are illegal */
                }
                if (id.Len > 0U && !TranslateGuestDmaAddr(ctx, id.Addr, id.Len, &tmpReg, &tmpOff)) {
                    return 0U;
                }
                chain[count++] = id;
                if ((id.Flags & VRING_DESC_F_NEXT) == 0U) {
                    return count;
                }
                iIdx = id.Next;
            }
        }
        if (d.Len > 0U && !TranslateGuestDmaAddr(ctx, d.Addr, d.Len, &tmpReg, &tmpOff)) {
            return 0U;
        }
        chain[count++] = d;
        if ((d.Flags & VRING_DESC_F_NEXT) == 0U) {
            return count;
        }
        cur = d.Next;
    }
}

static uint32_t DescChainBytes(const VRING_DESC *chain, uint32_t count, BOOL writable) {
    uint64_t sum = 0ULL;
    for (uint32_t i = 0U; i < count; i++) {
        BOOL isW = ((chain[i].Flags & VRING_DESC_F_WRITE) != 0U);
        if (isW == writable) {
            sum += chain[i].Len;
            if (sum > 0x7FFFFFFFULL) return 0x7FFFFFFFU;
        }
    }
    return (uint32_t)sum;
}

static BOOL ReadFromDescChain(
    WHP_VIRTIO_CTX   *ctx,
    const VRING_DESC *chain,
    uint32_t          count,
    uint32_t          skipBytes,
    uint8_t          *dst,
    uint32_t          len
    )
{
    uint32_t skipped = 0U;
    uint32_t copied  = 0U;
    for (uint32_t i = 0U; i < count && copied < len; i++) {
        if ((chain[i].Flags & VRING_DESC_F_WRITE) != 0U) continue;
        uint32_t dlen = chain[i].Len;
        if (skipBytes > skipped && dlen <= (skipBytes - skipped)) {
            skipped += dlen;
            continue;
        }
        uint32_t localOff = (skipBytes > skipped) ? (skipBytes - skipped) : 0U;
        skipped = skipBytes;
        uint32_t take = dlen - localOff;
        if (take > (len - copied)) take = len - copied;
        if (!ReadGuestDma(ctx, chain[i].Addr + localOff, dst + copied, take)) {
            return FALSE;
        }
        copied += take;
    }
    return (copied == len);
}

static BOOL WriteToDescChain(
    WHP_VIRTIO_CTX   *ctx,
    const VRING_DESC *chain,
    uint32_t          count,
    uint32_t          skipBytes,
    const uint8_t    *src,
    uint32_t          len
    )
{
    uint32_t skipped = 0U;
    uint32_t copied  = 0U;
    for (uint32_t i = 0U; i < count && copied < len; i++) {
        if ((chain[i].Flags & VRING_DESC_F_WRITE) == 0U) continue;
        uint32_t dlen = chain[i].Len;
        if (skipBytes > skipped && dlen <= (skipBytes - skipped)) {
            skipped += dlen;
            continue;
        }
        uint32_t localOff = (skipBytes > skipped) ? (skipBytes - skipped) : 0U;
        skipped = skipBytes;
        uint32_t put = dlen - localOff;
        if (put > (len - copied)) put = len - copied;
        if (!WriteGuestDma(ctx, chain[i].Addr + localOff, src + copied, put)) {
            return FALSE;
        }
        copied += put;
    }
    return (copied == len);
}

static void PushUsedElem(WHP_VIRTIO_CTX *ctx, WHP_VQ_STATE *vq, uint16_t descHead, uint32_t usedLen) {
    uint16_t usedSlot = (uint16_t)(vq->UsedIdx % vq->Size);
    VRING_USED_ELEM ue;
    ue.Id  = descHead;
    ue.Len = usedLen;
    (VOID)WriteGuestDma(ctx, vq->UsedAddr + 4ULL + ((uint64_t)usedSlot * sizeof(ue)), &ue, sizeof(ue));
    vq->UsedIdx++;
    vq->LastAvailIdx++;
    (VOID)WriteGuestDma(ctx, vq->UsedAddr + 2ULL, &vq->UsedIdx, sizeof(vq->UsedIdx));
}

/* =========================================================================
 * Device Configuration & Queue Refresh
 * ========================================================================= */

static BOOL ConfigureBlkDevice(WHP_VIRTIO_CTX *ctx, BOOL ackReset) {
    VIRTIO_MMIO_HDR_PAGE hdr;
    hdr.Magic    = VIRTIO_MMIO_MAGIC_VAL;
    hdr.Version  = VIRTIO_MMIO_VERSION_MODERN;
    hdr.DeviceId = VIRTIO_ID_BLOCK;
    hdr.VendorId = VIRTIO_VENDOR_QCOM;

    VIRTIO_BLK_CONFIG cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.Capacity = ctx->DiskSectors;
    cfg.SizeMax  = 65536U;
    cfg.SegMax   = 16U;
    cfg.BlkSize  = (ctx->DiskBlkSize == 4096U) ? 4096U : 512U;

    BOOL ok1 = VirtioWriteRegs(ctx->hDev, WHP_VIRTIO_LABEL_BLK, 0x000U, &hdr, sizeof(hdr));
    BOOL ok2 = VirtioWriteRegs(ctx->hDev, WHP_VIRTIO_LABEL_BLK, 0x100U, &cfg, sizeof(cfg));

    NP05J_GH_VIRTIO_CONFIG_REQ creq;
    NP05J_GH_VIRTIO_CONFIG_OUT cout;
    DWORD br = 0;
    memset(&creq, 0, sizeof(creq));
    memset(&cout, 0, sizeof(cout));
    creq.Label          = WHP_VIRTIO_LABEL_BLK;
    creq.Flags          = ackReset ? 1U : 0U;
    creq.DevFeaturesLo  = ctx->BlkFeatLo;
    creq.DevFeaturesHi  = ctx->BlkFeatHi;
    creq.NumQueues      = 2U;
    creq.QueueNumMax[0] = 64U;
    creq.QueueNumMax[1] = 64U;

    BOOL ok3 = DeviceIoControl(ctx->hDev, IOCTL_NP05J_GH_VIRTIO_CONFIGURE,
                               &creq, sizeof(creq), &cout, sizeof(cout), &br, NULL);

    fprintf(stderr, "[VIRTIO-BLK 0x11] cfg(ack=%d, %s): regs=%d/%d ioctl=%d featErr=%llu/%llu qMaxErr=%llu/%llu ackErr=%llu sectors=%llu blkSz=%u\n",
            (int)ackReset, ctx->Vhdx.IsVhdx ? (ctx->Vhdx.IsFixed ? "VHDX-FIXED" : "VHDX-DYNAMIC") : "RAW",
            (int)ok1, (int)ok2, (int)ok3,
            (unsigned long long)cout.FeatLoErr, (unsigned long long)cout.FeatHiErr,
            (unsigned long long)cout.QueueMaxErr[0], (unsigned long long)cout.QueueMaxErr[1],
            (unsigned long long)cout.AckResetErr, (unsigned long long)ctx->DiskSectors, cfg.BlkSize);
    fflush(stderr);
    return ok1 && ok2 && ok3;
}

static BOOL ConfigureVsockDevice(WHP_VIRTIO_CTX *ctx, BOOL ackReset) {
    VIRTIO_MMIO_HDR_PAGE hdr;
    hdr.Magic    = VIRTIO_MMIO_MAGIC_VAL;
    hdr.Version  = VIRTIO_MMIO_VERSION_MODERN;
    hdr.DeviceId = VIRTIO_ID_VSOCK;
    hdr.VendorId = VIRTIO_VENDOR_QCOM;

    VIRTIO_VSOCK_CONFIG cfg;
    cfg.GuestCid = ctx->VsockCid;

    BOOL ok1 = VirtioWriteRegs(ctx->hDev, WHP_VIRTIO_LABEL_VSOCK, 0x000U, &hdr, sizeof(hdr));
    BOOL ok2 = VirtioWriteRegs(ctx->hDev, WHP_VIRTIO_LABEL_VSOCK, 0x100U, &cfg, sizeof(cfg));

    NP05J_GH_VIRTIO_CONFIG_REQ creq;
    NP05J_GH_VIRTIO_CONFIG_OUT cout;
    DWORD br = 0;
    memset(&creq, 0, sizeof(creq));
    memset(&cout, 0, sizeof(cout));
    creq.Label          = WHP_VIRTIO_LABEL_VSOCK;
    creq.Flags          = ackReset ? 1U : 0U;
    creq.DevFeaturesLo  = 0U; /* STREAM only (no SEQPACKET bit) */
    creq.DevFeaturesHi  = VIRTIO_GUNYAH_MANDATORY_HI;
    creq.NumQueues      = 3U;
    creq.QueueNumMax[0] = 64U; /* RX */
    creq.QueueNumMax[1] = 64U; /* TX */
    creq.QueueNumMax[2] = 16U; /* Event */

    BOOL ok3 = DeviceIoControl(ctx->hDev, IOCTL_NP05J_GH_VIRTIO_CONFIGURE,
                               &creq, sizeof(creq), &cout, sizeof(cout), &br, NULL);

    fprintf(stderr, "[VIRTIO-VSOCK 0x10] cfg(ack=%d): regs=%d/%d ioctl=%d featErr=%llu/%llu qMaxErr=%llu/%llu/%llu ackErr=%llu cid=%llu\n",
            (int)ackReset, (int)ok1, (int)ok2, (int)ok3,
            (unsigned long long)cout.FeatLoErr, (unsigned long long)cout.FeatHiErr,
            (unsigned long long)cout.QueueMaxErr[0], (unsigned long long)cout.QueueMaxErr[1],
            (unsigned long long)cout.QueueMaxErr[2], (unsigned long long)cout.AckResetErr,
            (unsigned long long)ctx->VsockCid);
    fflush(stderr);
    return ok1 && ok2 && ok3;
}

static BOOL RefreshQueueState(WHP_VIRTIO_CTX *ctx, uint32_t label, uint32_t qsel, WHP_VQ_STATE *vq) {
    NP05J_GH_VIRTIO_GET_QUEUE_REQ req = { label, qsel };
    NP05J_GH_VIRTIO_GET_QUEUE_OUT out;
    DWORD br = 0;
    memset(&out, 0, sizeof(out));
    if (!DeviceIoControl(ctx->hDev, IOCTL_NP05J_GH_VIRTIO_GET_QUEUE, &req, sizeof(req), &out, sizeof(out), &br, NULL)) {
        return FALSE;
    }
    if (out.HcallErr != 0ULL) return FALSE;

    if (out.QueueReady && out.QueueSize > 0ULL && out.QueueSize <= WHP_MAX_QUEUE_SIZE) {
        if (!vq->Ready || vq->DescAddr != out.QueueDesc) {
            vq->LastAvailIdx = 0U;
            vq->UsedIdx      = 0U;
            fprintf(stderr, "[VIRTIO 0x%X Q%u] READY Size=%llu Desc=0x%llX Avail=0x%llX Used=0x%llX DrvFeat=0x%llX_%08llX\n",
                    label, qsel, (unsigned long long)out.QueueSize,
                    (unsigned long long)out.QueueDesc, (unsigned long long)out.QueueDriver,
                    (unsigned long long)out.QueueDevice,
                    (unsigned long long)out.DrvFeaturesHi, (unsigned long long)out.DrvFeaturesLo);
            fflush(stderr);
        }
        vq->Ready     = TRUE;
        vq->Size      = (uint32_t)out.QueueSize;
        vq->DescAddr  = out.QueueDesc;
        vq->AvailAddr = out.QueueDriver;
        vq->UsedAddr  = out.QueueDevice;
        return TRUE;
    }
    return FALSE;
}

/* =========================================================================
 * VirtIO-Blk Request Execution (Raw & MS-VHDX Fixed/Dynamic)
 * ========================================================================= */

static uint32_t ProcessBlkDescriptorChain(WHP_VIRTIO_CTX *ctx, WHP_VQ_STATE *vq, uint16_t headIdx) {
    VRING_DESC chain[64];
    uint32_t count = CollectDescChain(ctx, vq, headIdx, chain, 64U);
    if (count < 2U) {
        ctx->BlkErrors++;
        return 0U;
    }

    VIRTIO_BLK_REQ_HDR reqHdr;
    if ((chain[0].Flags & VRING_DESC_F_WRITE) != 0U ||
        chain[0].Len < sizeof(reqHdr) ||
        !ReadGuestDma(ctx, chain[0].Addr, &reqHdr, sizeof(reqHdr))) {
        ctx->BlkErrors++;
        return 0U;
    }

    VRING_DESC *statusDesc = &chain[count - 1U];
    if ((statusDesc->Flags & VRING_DESC_F_WRITE) == 0U || statusDesc->Len < 1U) {
        ctx->BlkErrors++;
        return 0U;
    }
    uint8_t statusByte = VIRTIO_BLK_S_OK;
    uint32_t totalWrittenToGuest = 0U;

    if (reqHdr.Type == VIRTIO_BLK_T_IN) {
        if (reqHdr.Sector > ctx->DiskSectors || (reqHdr.Sector * 512ULL) > ctx->DiskBytes) {
            statusByte = VIRTIO_BLK_S_IOERR;
        } else {
            uint64_t byteOff = reqHdr.Sector * 512ULL;
            for (uint32_t i = 1U; i + 1U < count; i++) {
                uint32_t dlen = chain[i].Len;
                if ((chain[i].Flags & VRING_DESC_F_WRITE) == 0U) {
                    statusByte = VIRTIO_BLK_S_IOERR;
                    break;
                }
                if (dlen == 0U) continue;
                if (dlen > WHP_IO_SCRATCH_BYTES ||
                    (uint64_t)dlen > (ctx->DiskBytes - byteOff) ||
                    !DiskReadBytes(ctx, byteOff, ctx->ScratchIo, dlen)) {
                    statusByte = VIRTIO_BLK_S_IOERR;
                    break;
                }
                if (!WriteGuestDma(ctx, chain[i].Addr, ctx->ScratchIo, dlen)) {
                    statusByte = VIRTIO_BLK_S_IOERR;
                    break;
                }
                byteOff += dlen;
                totalWrittenToGuest += dlen;
                ctx->BlkBytesRead += dlen;
            }
        }
        ctx->BlkReadOps++;
    } else if (reqHdr.Type == VIRTIO_BLK_T_OUT) {
        if (ctx->BlkReadOnly || reqHdr.Sector > ctx->DiskSectors || (reqHdr.Sector * 512ULL) > ctx->DiskBytes) {
            statusByte = VIRTIO_BLK_S_IOERR;
        } else {
            uint64_t byteOff = reqHdr.Sector * 512ULL;
            for (uint32_t i = 1U; i + 1U < count; i++) {
                uint32_t dlen = chain[i].Len;
                if ((chain[i].Flags & VRING_DESC_F_WRITE) != 0U) {
                    statusByte = VIRTIO_BLK_S_IOERR;
                    break;
                }
                if (dlen == 0U) continue;
                if (dlen > WHP_IO_SCRATCH_BYTES ||
                    (uint64_t)dlen > (ctx->DiskBytes - byteOff) ||
                    !ReadGuestDma(ctx, chain[i].Addr, ctx->ScratchIo, dlen)) {
                    statusByte = VIRTIO_BLK_S_IOERR;
                    break;
                }
                if (!DiskWriteBytes(ctx, byteOff, ctx->ScratchIo, dlen)) {
                    statusByte = VIRTIO_BLK_S_IOERR;
                    break;
                }
                byteOff += dlen;
                ctx->BlkBytesWritten += dlen;
            }
        }
        ctx->BlkWriteOps++;
    } else if (reqHdr.Type == VIRTIO_BLK_T_FLUSH) {
        if (!ctx->BlkReadOnly) {
            (VOID)FlushFileBuffers(ctx->hDisk);
        }
        ctx->BlkFlushOps++;
    } else if (reqHdr.Type == VIRTIO_BLK_T_GET_ID) {
        char idStr[20];
        memset(idStr, 0, sizeof(idStr));
        if (ctx->Vhdx.IsVhdx) {
            memcpy(idStr, "NP05J-GH-VHDX0", 14);
        } else {
            memcpy(idStr, "NP05J-GH-BLK0", 13);
        }
        if (count >= 3U) {
            if ((chain[1].Flags & VRING_DESC_F_WRITE) == 0U) {
                statusByte = VIRTIO_BLK_S_IOERR;
            } else {
                uint32_t cp = (chain[1].Len < sizeof(idStr)) ? chain[1].Len : (uint32_t)sizeof(idStr);
                if (!WriteGuestDma(ctx, chain[1].Addr, idStr, cp)) {
                    statusByte = VIRTIO_BLK_S_IOERR;
                } else {
                    totalWrittenToGuest += cp;
                }
            }
        }
    } else {
        statusByte = VIRTIO_BLK_S_UNSUPP;
    }

    if (!WriteGuestDma(ctx, statusDesc->Addr, &statusByte, 1U)) {
        ctx->BlkErrors++;
    } else {
        totalWrittenToGuest += 1U;
    }
    return totalWrittenToGuest;
}

static BOOL DrainBlkQueue(WHP_VIRTIO_CTX *ctx, uint32_t qsel) {
    if (qsel >= 2U) return FALSE;
    WHP_VQ_STATE *vq = &ctx->BlkVq[qsel];
    if (!vq->Ready) {
        if (!RefreshQueueState(ctx, WHP_VIRTIO_LABEL_BLK, qsel, vq)) {
            return FALSE;
        }
    }

    if (vq->Size == 0U || vq->Size > WHP_MAX_QUEUE_SIZE) return FALSE;

    uint16_t availHdr[2] = { 0, 0 }; /* [0]=flags, [1]=idx */
    if (!ReadGuestDma(ctx, vq->AvailAddr, availHdr, sizeof(availHdr))) {
        return FALSE;
    }
    uint16_t availIdx = availHdr[1];
    uint32_t processed = 0U;
    BOOL didWork = FALSE;

    while (vq->LastAvailIdx != availIdx &&
           processed < vq->Size &&
           InterlockedCompareExchange(&ctx->StopFlag, 0, 0) == 0) {
        uint16_t slot = (uint16_t)(vq->LastAvailIdx % vq->Size);
        uint16_t descHead = 0;
        if (!ReadGuestDma(ctx, vq->AvailAddr + 4ULL + ((uint64_t)slot * sizeof(uint16_t)), &descHead, sizeof(descHead))) {
            break;
        }
        uint32_t usedLen = ProcessBlkDescriptorChain(ctx, vq, descHead);
        PushUsedElem(ctx, vq, descHead, usedLen);
        processed++;
        didWork = TRUE;
    }

    if (didWork) {
        (VOID)VirtioAssertVirq(ctx->hDev, WHP_VIRTIO_LABEL_BLK, 1ULL);
    }
    return didWork;
}

/* =========================================================================
 * Bidirectional VirtIO-Vsock Engine (TCP / NamedPipe / Built-in Echo)
 * ========================================================================= */

static void QueueStatelessRst(WHP_VIRTIO_CTX *ctx, uint32_t hostPort, uint32_t guestPort) {
    uint32_t nextTail = (ctx->RstTail + 1U) % WHP_VSOCK_RST_QUEUE_SIZE;
    if (nextTail == ctx->RstHead) return; /* Queue full, drop safely */
    ctx->RstQueue[ctx->RstTail].HostPort  = hostPort;
    ctx->RstQueue[ctx->RstTail].GuestPort = guestPort;
    ctx->RstTail = nextTail;
}

static WHP_VSOCK_CONN *FindVsockConn(WHP_VIRTIO_CTX *ctx, uint32_t hostPort, uint32_t guestPort) {
    for (uint32_t i = 0U; i < WHP_VSOCK_MAX_CONNS; i++) {
        WHP_VSOCK_CONN *c = &ctx->VsockConns[i];
        if (c->State != VSOCK_ST_FREE && c->HostPort == hostPort && c->GuestPort == guestPort) {
            return c;
        }
    }
    return NULL;
}

static uint32_t AllocEphemeralHostPort(WHP_VIRTIO_CTX *ctx, uint32_t guestPort) {
    for (uint32_t tries = 0U; tries < 20000U; tries++) {
        uint32_t p = ctx->NextEphemeralHostPort++;
        if (ctx->NextEphemeralHostPort >= 65000U || ctx->NextEphemeralHostPort < 40000U) {
            ctx->NextEphemeralHostPort = 40000U;
        }
        if (!FindVsockConn(ctx, p, guestPort)) {
            return p;
        }
    }
    return 0U;
}

static WHP_VSOCK_CONN *AllocVsockConn(
    WHP_VIRTIO_CTX        *ctx,
    WHP_VSOCK_BACKEND_KIND backend,
    uint32_t               hostPort,
    uint32_t               guestPort
    )
{
    for (uint32_t i = 0U; i < WHP_VSOCK_MAX_CONNS; i++) {
        WHP_VSOCK_CONN *c = &ctx->VsockConns[i];
        if (c->State == VSOCK_ST_FREE) {
            memset(c, 0, sizeof(*c));
            c->Sock         = INVALID_SOCKET;
            c->hPipe        = INVALID_HANDLE_VALUE;
            c->Backend      = backend;
            c->HostPort     = hostPort;
            c->GuestPort    = guestPort;
            c->HostBufAlloc = WHP_VSOCK_BUF_ALLOC;
            c->ConnectStartTick = GetTickCount();
            if (!RingAlloc(&c->ToHost, WHP_VSOCK_BUF_ALLOC) ||
                !RingAlloc(&c->ToGuest, WHP_VSOCK_BUF_ALLOC)) {
                RingDestroy(&c->ToHost);
                RingDestroy(&c->ToGuest);
                memset(c, 0, sizeof(*c));
                c->Sock  = INVALID_SOCKET;
                c->hPipe = INVALID_HANDLE_VALUE;
                return NULL;
            }
            ctx->VsockTotalConns++;
            return c;
        }
    }
    return NULL;
}

static void CloseVsockConn(WHP_VSOCK_CONN *c) {
    if (c->State == VSOCK_ST_FREE) return;
    if (c->Sock != INVALID_SOCKET) {
        closesocket(c->Sock);
        c->Sock = INVALID_SOCKET;
    }
    if (c->hPipe != INVALID_HANDLE_VALUE && c->hPipe != NULL) {
        if (c->PipeIsServer) {
            (VOID)DisconnectNamedPipe(c->hPipe);
        }
        CloseHandle(c->hPipe);
        c->hPipe = INVALID_HANDLE_VALUE;
    }
    RingDestroy(&c->ToHost);
    RingDestroy(&c->ToGuest);
    memset(c, 0, sizeof(*c));
    c->Sock  = INVALID_SOCKET;
    c->hPipe = INVALID_HANDLE_VALUE;
    c->State = VSOCK_ST_FREE;
}

static void CloseAllVsockConns(WHP_VIRTIO_CTX *ctx) {
    for (uint32_t i = 0U; i < WHP_VSOCK_MAX_CONNS; i++) {
        CloseVsockConn(&ctx->VsockConns[i]);
    }
    ctx->RstHead = 0U;
    ctx->RstTail = 0U;
}

static BOOL SetSocketNonBlocking(SOCKET s) {
    u_long nb = 1UL;
    if (ioctlsocket(s, FIONBIO, &nb) != 0) return FALSE;
    int one = 1;
    (VOID)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    return TRUE;
}

static void FormatPipePath(char *outBuf, size_t cap, const char *name) {
    if (strncmp(name, "\\\\.\\pipe\\", 9) == 0) {
        snprintf(outBuf, cap, "%s", name);
    } else {
        snprintf(outBuf, cap, "\\\\.\\pipe\\%s", name);
    }
}

static HANDLE CreateNonBlockingPipeServerInstance(const char *fullPipePath) {
    return CreateNamedPipeA(
        fullPipePath,
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT,
        PIPE_UNLIMITED_INSTANCES,
        WHP_VSOCK_BUF_ALLOC,
        WHP_VSOCK_BUF_ALLOC,
        0U,
        NULL
    );
}

static BOOL SetupVsockHostBridges(WHP_VIRTIO_CTX *ctx, const WHP_VIRTIO_CONFIG *cfg) {
    if (!ctx->WsaInitialized) {
        WSADATA wsa;
        memset(&wsa, 0, sizeof(wsa));
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            ctx->WsaInitialized = TRUE;
        } else {
            fprintf(stderr, "[VIRTIO-VSOCK] WARNING: WSAStartup failed (%d); TCP bridge unavailable\n", WSAGetLastError());
        }
    }

    /* 1. Localhost TCP listeners -> Guest VSOCK */
    ctx->TcpListenerCount = 0U;
    if (ctx->WsaInitialized) {
        for (uint32_t i = 0U; i < cfg->TcpForwardCount && i < WHP_VSOCK_MAX_TCP_FORWARDS; i++) {
            const WHP_VSOCK_TCP_FORWARD *f = &cfg->TcpForwards[i];
            if (f->HostPort == 0U || f->GuestPort == 0U) continue;
            SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (ls == INVALID_SOCKET) {
                fprintf(stderr, "[VIRTIO-VSOCK] ERROR: socket() failed for TCP %u->%u (err=%d)\n",
                        f->HostPort, f->GuestPort, WSAGetLastError());
                continue;
            }
            int reuse = 1;
            (VOID)setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse));
            (VOID)SetSocketNonBlocking(ls);

            struct sockaddr_in sin;
            memset(&sin, 0, sizeof(sin));
            sin.sin_family      = AF_INET;
            sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sin.sin_port        = htons(f->HostPort);

            if (bind(ls, (struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(ls, 8) != 0) {
                fprintf(stderr, "[VIRTIO-VSOCK] ERROR: bind/listen 127.0.0.1:%u failed (err=%d)\n",
                        f->HostPort, WSAGetLastError());
                closesocket(ls);
                continue;
            }

            WHP_VSOCK_TCP_LISTENER *tl = &ctx->TcpListeners[ctx->TcpListenerCount++];
            tl->Active     = TRUE;
            tl->HostPort   = f->HostPort;
            tl->GuestPort  = f->GuestPort;
            tl->ListenSock = ls;
            fprintf(stderr, "[VIRTIO-VSOCK] TCP Bridge listening 127.0.0.1:%u -> Guest CID=%llu:%u\n",
                    tl->HostPort, (unsigned long long)ctx->VsockCid, tl->GuestPort);
        }
    }

    /* 2. Windows Named Pipe rules (HostServer -> Guest OR Guest CID=2 -> Host pipe) */
    ctx->PipeClientRuleCount = 0U;
    ctx->PipeServerCount     = 0U;
    for (uint32_t i = 0U; i < cfg->PipeRuleCount && i < WHP_VSOCK_MAX_PIPE_RULES; i++) {
        const WHP_VSOCK_PIPE_RULE *r = &cfg->PipeRules[i];
        if (r->Port == 0U || r->PipeName[0] == '\0') continue;
        if (r->HostServer) {
            WHP_VSOCK_PIPE_SERVER *ps = &ctx->PipeServers[ctx->PipeServerCount];
            FormatPipePath(ps->FullPipePath, sizeof(ps->FullPipePath), r->PipeName);
            ps->hListenPipe = CreateNonBlockingPipeServerInstance(ps->FullPipePath);
            if (ps->hListenPipe == INVALID_HANDLE_VALUE) {
                fprintf(stderr, "[VIRTIO-VSOCK] ERROR: CreateNamedPipe '%s' failed (err=%lu)\n",
                        ps->FullPipePath, GetLastError());
                continue;
            }
            ps->Active    = TRUE;
            ps->GuestPort = r->Port;
            ctx->PipeServerCount++;
            fprintf(stderr, "[VIRTIO-VSOCK] NamedPipe Server '%s' -> Guest CID=%llu:%u\n",
                    ps->FullPipePath, (unsigned long long)ctx->VsockCid, ps->GuestPort);
        } else {
            ctx->PipeClientRules[ctx->PipeClientRuleCount++] = *r;
            fprintf(stderr, "[VIRTIO-VSOCK] NamedPipe Client Rule: Guest CID=2:%u -> '%s'\n",
                    r->Port, r->PipeName);
        }
    }
    fflush(stderr);
    return TRUE;
}

static void TeardownVsockHostBridges(WHP_VIRTIO_CTX *ctx) {
    CloseAllVsockConns(ctx);
    for (uint32_t i = 0U; i < ctx->TcpListenerCount; i++) {
        if (ctx->TcpListeners[i].Active && ctx->TcpListeners[i].ListenSock != INVALID_SOCKET) {
            closesocket(ctx->TcpListeners[i].ListenSock);
            ctx->TcpListeners[i].ListenSock = INVALID_SOCKET;
            ctx->TcpListeners[i].Active     = FALSE;
        }
    }
    ctx->TcpListenerCount = 0U;
    for (uint32_t i = 0U; i < ctx->PipeServerCount; i++) {
        if (ctx->PipeServers[i].Active && ctx->PipeServers[i].hListenPipe != INVALID_HANDLE_VALUE) {
            CloseHandle(ctx->PipeServers[i].hListenPipe);
            ctx->PipeServers[i].hListenPipe = INVALID_HANDLE_VALUE;
            ctx->PipeServers[i].Active      = FALSE;
        }
    }
    ctx->PipeServerCount = 0U;
    if (ctx->WsaInitialized) {
        WSACleanup();
        ctx->WsaInitialized = FALSE;
    }
}

static uint32_t CalcPeerCredit(const WHP_VSOCK_CONN *c) {
    uint32_t inFlight = (uint32_t)(c->TxCnt - c->PeerFwdCnt);
    return (c->PeerBufAlloc > inFlight) ? (c->PeerBufAlloc - inFlight) : 0U;
}

static void HandleGuestRequest(WHP_VIRTIO_CTX *ctx, const VIRTIO_VSOCK_HDR *hdr) {
    uint32_t hostPort  = hdr->DstPort;
    uint32_t guestPort = hdr->SrcPort;

    if (FindVsockConn(ctx, hostPort, guestPort) != NULL) {
        QueueStatelessRst(ctx, hostPort, guestPort);
        return;
    }

    /* Target 1: Built-in loopback echo service on CID=2:<VsockEchoPort> */
    if (ctx->VsockEchoPort != 0U && hostPort == ctx->VsockEchoPort) {
        WHP_VSOCK_CONN *c = AllocVsockConn(ctx, VSOCK_BE_ECHO, hostPort, guestPort);
        if (!c) {
            QueueStatelessRst(ctx, hostPort, guestPort);
            return;
        }
        c->State            = VSOCK_ST_ESTABLISHED;
        c->PeerBufAlloc     = hdr->BufAlloc;
        c->PeerFwdCnt       = hdr->FwdCnt;
        c->NeedSendResponse = TRUE;
        if (ctx->Verbose) {
            fprintf(stderr, "[VIRTIO-VSOCK] Guest CID=%llu:%u -> Host ECHO:%u ACCEPTED\n",
                    (unsigned long long)ctx->VsockCid, guestPort, hostPort);
            fflush(stderr);
        }
        return;
    }

    /* Target 2: Guest CID=2:<hostPort> -> Windows Named Pipe client */
    for (uint32_t i = 0U; i < ctx->PipeClientRuleCount; i++) {
        if (ctx->PipeClientRules[i].Port == hostPort) {
            char fullPath[160];
            FormatPipePath(fullPath, sizeof(fullPath), ctx->PipeClientRules[i].PipeName);
            HANDLE hp = CreateFileA(fullPath, GENERIC_READ | GENERIC_WRITE, 0U, NULL, OPEN_EXISTING, 0U, NULL);
            if (hp == INVALID_HANDLE_VALUE) {
                QueueStatelessRst(ctx, hostPort, guestPort);
                return;
            }
            DWORD mode = PIPE_READMODE_BYTE | PIPE_NOWAIT;
            (VOID)SetNamedPipeHandleState(hp, &mode, NULL, NULL);
            WHP_VSOCK_CONN *c = AllocVsockConn(ctx, VSOCK_BE_PIPE, hostPort, guestPort);
            if (!c) {
                CloseHandle(hp);
                QueueStatelessRst(ctx, hostPort, guestPort);
                return;
            }
            c->hPipe            = hp;
            c->PipeIsServer     = FALSE;
            c->State            = VSOCK_ST_ESTABLISHED;
            c->PeerBufAlloc     = hdr->BufAlloc;
            c->PeerFwdCnt       = hdr->FwdCnt;
            c->NeedSendResponse = TRUE;
            return;
        }
    }

    /* Target 3: Guest CID=2:<hostPort> -> 127.0.0.1:<hostPort> non-blocking TCP connect */
    if (ctx->VsockAllowHostFwd && ctx->WsaInitialized && hostPort >= 1U && hostPort <= 65535U) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) {
            QueueStatelessRst(ctx, hostPort, guestPort);
            return;
        }
        (VOID)SetSocketNonBlocking(s);
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family      = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port        = htons((uint16_t)hostPort);

        int rc = connect(s, (struct sockaddr *)&sin, sizeof(sin));
        int err = (rc == 0) ? 0 : WSAGetLastError();
        if (rc == 0 || err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
            WHP_VSOCK_CONN *c = AllocVsockConn(ctx, VSOCK_BE_TCP, hostPort, guestPort);
            if (!c) {
                closesocket(s);
                QueueStatelessRst(ctx, hostPort, guestPort);
                return;
            }
            c->Sock         = s;
            c->PeerBufAlloc = hdr->BufAlloc;
            c->PeerFwdCnt   = hdr->FwdCnt;
            if (rc == 0) {
                c->State            = VSOCK_ST_ESTABLISHED;
                c->NeedSendResponse = TRUE;
            } else {
                c->State = VSOCK_ST_HOST_CONNECTING;
            }
            return;
        }
        closesocket(s);
    }

    QueueStatelessRst(ctx, hostPort, guestPort);
}

static void HandleVsockTxPacket(WHP_VIRTIO_CTX *ctx, const VIRTIO_VSOCK_HDR *hdr, const uint8_t *payload, uint32_t payloadLen) {
    if (hdr->Type != VIRTIO_VSOCK_TYPE_STREAM) {
        if (hdr->Op != VIRTIO_VSOCK_OP_RST) {
            QueueStatelessRst(ctx, hdr->DstPort, hdr->SrcPort);
        }
        return;
    }
    if (hdr->DstCid != WHP_VSOCK_HOST_CID || hdr->SrcCid != ctx->VsockCid) {
        if (hdr->Op != VIRTIO_VSOCK_OP_RST) {
            QueueStatelessRst(ctx, hdr->DstPort, hdr->SrcPort);
        }
        return;
    }

    uint32_t hostPort  = hdr->DstPort;
    uint32_t guestPort = hdr->SrcPort;

    if (hdr->Op == VIRTIO_VSOCK_OP_REQUEST) {
        HandleGuestRequest(ctx, hdr);
        return;
    }

    WHP_VSOCK_CONN *c = FindVsockConn(ctx, hostPort, guestPort);
    if (!c) {
        if (hdr->Op != VIRTIO_VSOCK_OP_RST) {
            QueueStatelessRst(ctx, hostPort, guestPort);
        }
        return;
    }

    c->PeerBufAlloc = hdr->BufAlloc;
    c->PeerFwdCnt   = hdr->FwdCnt;

    switch (hdr->Op) {
    case VIRTIO_VSOCK_OP_RESPONSE:
        if (c->State == VSOCK_ST_GUEST_CONNECTING) {
            c->State = VSOCK_ST_ESTABLISHED;
            if (ctx->Verbose) {
                fprintf(stderr, "[VIRTIO-VSOCK] Host:%u -> Guest CID=%llu:%u ESTABLISHED (peerBuf=%u)\n",
                        c->HostPort, (unsigned long long)ctx->VsockCid, c->GuestPort, c->PeerBufAlloc);
                fflush(stderr);
            }
        } else {
            c->NeedSendRst = TRUE;
        }
        break;

    case VIRTIO_VSOCK_OP_RW:
        if (c->State != VSOCK_ST_ESTABLISHED) {
            c->NeedSendRst = TRUE;
            break;
        }
        if (payloadLen > 0U) {
            if (payloadLen > RingFree(&c->ToHost)) {
                /* Peer exceeded advertised credit window -> fail closed with RST */
                ctx->VsockErrors++;
                c->NeedSendRst = TRUE;
                break;
            }
            (VOID)RingPush(&c->ToHost, payload, payloadLen);
            c->HostRxCnt     += payloadLen;
            ctx->VsockTxBytes += payloadLen;
        }
        break;

    case VIRTIO_VSOCK_OP_CREDIT_UPDATE:
        /* PeerBufAlloc & PeerFwdCnt already refreshed above */
        break;

    case VIRTIO_VSOCK_OP_CREDIT_REQUEST:
        c->NeedSendCreditUpdate = TRUE;
        break;

    case VIRTIO_VSOCK_OP_SHUTDOWN:
        c->GuestShutdownFlags |= hdr->Flags;
        if ((hdr->Flags & VIRTIO_VSOCK_SHUTDOWN_RCV) != 0U && c->Backend == VSOCK_BE_TCP && c->Sock != INVALID_SOCKET) {
            (VOID)shutdown(c->Sock, SD_RECEIVE);
        }
        if ((c->GuestShutdownFlags & VIRTIO_VSOCK_SHUTDOWN_SEND) != 0U && c->Backend == VSOCK_BE_ECHO) {
            /* Echo stops sending once remaining ToHost bytes have been echoed */
        }
        break;

    case VIRTIO_VSOCK_OP_RST:
        CloseVsockConn(c);
        break;

    default:
        c->NeedSendRst = TRUE;
        break;
    }
}

static BOOL DrainVsockTxQueue(WHP_VIRTIO_CTX *ctx) {
    WHP_VQ_STATE *vq = &ctx->VsockVq[1]; /* Q1 = TX */
    if (!vq->Ready) {
        if (!RefreshQueueState(ctx, WHP_VIRTIO_LABEL_VSOCK, 1U, vq)) return FALSE;
    }
    if (vq->Size == 0U || vq->Size > WHP_MAX_QUEUE_SIZE) return FALSE;
    uint16_t availHdr[2] = { 0, 0 };
    if (!ReadGuestDma(ctx, vq->AvailAddr, availHdr, sizeof(availHdr))) return FALSE;
    uint32_t processed = 0U;
    BOOL didWork = FALSE;

    while (vq->LastAvailIdx != availHdr[1] &&
           processed < vq->Size &&
           InterlockedCompareExchange(&ctx->StopFlag, 0, 0) == 0) {
        uint16_t slot = (uint16_t)(vq->LastAvailIdx % vq->Size);
        uint16_t descHead = 0;
        if (!ReadGuestDma(ctx, vq->AvailAddr + 4ULL + ((uint64_t)slot * sizeof(uint16_t)), &descHead, sizeof(descHead))) {
            break;
        }
        VRING_DESC chain[64];
        uint32_t count = CollectDescChain(ctx, vq, descHead, chain, 64U);
        uint32_t readable = DescChainBytes(chain, count, FALSE);

        if (count > 0U && readable >= sizeof(VIRTIO_VSOCK_HDR)) {
            VIRTIO_VSOCK_HDR hdr;
            if (ReadFromDescChain(ctx, chain, count, 0U, (uint8_t *)&hdr, sizeof(hdr))) {
                uint32_t plen = hdr.Len;
                if (plen <= (readable - sizeof(VIRTIO_VSOCK_HDR)) && plen <= WHP_VSOCK_MAX_PKT_PAYLOAD) {
                    BOOL okPayload = TRUE;
                    if (plen > 0U) {
                        okPayload = ReadFromDescChain(ctx, chain, count, sizeof(VIRTIO_VSOCK_HDR), ctx->VsockScratch, plen);
                    }
                    if (okPayload) {
                        HandleVsockTxPacket(ctx, &hdr, ctx->VsockScratch, plen);
                    } else {
                        ctx->VsockErrors++;
                    }
                } else {
                    ctx->VsockErrors++;
                    if (hdr.Op != VIRTIO_VSOCK_OP_RST) {
                        QueueStatelessRst(ctx, hdr.DstPort, hdr.SrcPort);
                    }
                }
            } else {
                ctx->VsockErrors++;
            }
        } else {
            ctx->VsockErrors++;
        }

        PushUsedElem(ctx, vq, descHead, 0U);
        ctx->VsockTxPkts++;
        processed++;
        didWork = TRUE;
    }

    if (didWork) {
        (VOID)VirtioAssertVirq(ctx->hDev, WHP_VIRTIO_LABEL_VSOCK, 1ULL);
    }
    return didWork;
}

static BOOL TrySendVsockRxPacket(
    WHP_VIRTIO_CTX         *ctx,
    const VIRTIO_VSOCK_HDR *hdr,
    const uint8_t          *payload,
    uint32_t                payloadLen,
    uint32_t               *outMaxCap
    )
{
    WHP_VQ_STATE *vq = &ctx->VsockVq[0]; /* Q0 = RX */
    if (!vq->Ready) return FALSE;

    uint16_t availHdr[2] = { 0, 0 };
    if (!ReadGuestDma(ctx, vq->AvailAddr, availHdr, sizeof(availHdr))) return FALSE;
    if (vq->LastAvailIdx == availHdr[1]) return FALSE;

    uint16_t slot = (uint16_t)(vq->LastAvailIdx % vq->Size);
    uint16_t descHead = 0;
    if (!ReadGuestDma(ctx, vq->AvailAddr + 4ULL + ((uint64_t)slot * sizeof(uint16_t)), &descHead, sizeof(descHead))) {
        return FALSE;
    }

    VRING_DESC chain[64];
    uint32_t count = CollectDescChain(ctx, vq, descHead, chain, 64U);
    uint32_t cap = DescChainBytes(chain, count, TRUE);
    if (outMaxCap) *outMaxCap = cap;

    if (count == 0U || cap < sizeof(VIRTIO_VSOCK_HDR)) {
        /* Consume malformed guest RX buffer with len=0 so queue doesn't stall */
        PushUsedElem(ctx, vq, descHead, 0U);
        ctx->VsockErrors++;
        return FALSE;
    }
    if (payloadLen > (cap - sizeof(VIRTIO_VSOCK_HDR))) {
        /* Caller must clamp payloadLen to (cap - 44) before sending */
        return FALSE;
    }

    if (!WriteToDescChain(ctx, chain, count, 0U, (const uint8_t *)hdr, sizeof(VIRTIO_VSOCK_HDR))) {
        ctx->VsockErrors++;
        return FALSE;
    }
    if (payloadLen > 0U &&
        !WriteToDescChain(ctx, chain, count, sizeof(VIRTIO_VSOCK_HDR), payload, payloadLen)) {
        ctx->VsockErrors++;
        return FALSE;
    }

    PushUsedElem(ctx, vq, descHead, (uint32_t)(sizeof(VIRTIO_VSOCK_HDR) + payloadLen));
    ctx->VsockRxPkts++;
    ctx->VsockRxBytes += payloadLen;
    return TRUE;
}

static BOOL PeekNextRxPayloadCap(WHP_VIRTIO_CTX *ctx, uint32_t *outPayloadCap) {
    WHP_VQ_STATE *vq = &ctx->VsockVq[0];
    if (!vq->Ready) return FALSE;
    uint16_t availHdr[2] = { 0, 0 };
    if (!ReadGuestDma(ctx, vq->AvailAddr, availHdr, sizeof(availHdr))) return FALSE;
    if (vq->LastAvailIdx == availHdr[1]) return FALSE;
    uint16_t slot = (uint16_t)(vq->LastAvailIdx % vq->Size);
    uint16_t descHead = 0;
    if (!ReadGuestDma(ctx, vq->AvailAddr + 4ULL + ((uint64_t)slot * sizeof(uint16_t)), &descHead, sizeof(descHead))) {
        return FALSE;
    }
    VRING_DESC chain[64];
    uint32_t count = CollectDescChain(ctx, vq, descHead, chain, 64U);
    uint32_t cap = DescChainBytes(chain, count, TRUE);
    if (count == 0U || cap < sizeof(VIRTIO_VSOCK_HDR)) {
        PushUsedElem(ctx, vq, descHead, 0U);
        ctx->VsockErrors++;
        return FALSE;
    }
    *outPayloadCap = cap - (uint32_t)sizeof(VIRTIO_VSOCK_HDR);
    return TRUE;
}

static void FillVsockHdr(
    VIRTIO_VSOCK_HDR *hdr,
    uint64_t          guestCid,
    uint32_t          hostPort,
    uint32_t          guestPort,
    uint16_t          op,
    uint32_t          flags,
    uint32_t          len,
    uint32_t          bufAlloc,
    uint32_t          fwdCnt
    )
{
    hdr->SrcCid   = WHP_VSOCK_HOST_CID;
    hdr->DstCid   = guestCid;
    hdr->SrcPort  = hostPort;
    hdr->DstPort  = guestPort;
    hdr->Len      = len;
    hdr->Type     = VIRTIO_VSOCK_TYPE_STREAM;
    hdr->Op       = op;
    hdr->Flags    = flags;
    hdr->BufAlloc = bufAlloc;
    hdr->FwdCnt   = fwdCnt;
}

static BOOL VsockPollHostIo(WHP_VIRTIO_CTX *ctx, uint32_t selectWaitUsec) {
    BOOL activity = FALSE;
    BOOL queuesReady = (ctx->VsockVq[0].Ready && ctx->VsockVq[1].Ready);
    DWORD now = GetTickCount();

    /* 1. Winsock2 non-blocking select() across TCP listeners & active TCP connections */
    if (ctx->WsaInitialized) {
        fd_set rfds, wfds, efds;
        FD_ZERO(&rfds);
        FD_ZERO(&wfds);
        FD_ZERO(&efds);
        uint32_t sockCount = 0U;

        if (queuesReady) {
            for (uint32_t i = 0U; i < ctx->TcpListenerCount; i++) {
                if (ctx->TcpListeners[i].Active && ctx->TcpListeners[i].ListenSock != INVALID_SOCKET) {
                    FD_SET(ctx->TcpListeners[i].ListenSock, &rfds);
                    sockCount++;
                }
            }
        }

        for (uint32_t i = 0U; i < WHP_VSOCK_MAX_CONNS; i++) {
            WHP_VSOCK_CONN *c = &ctx->VsockConns[i];
            if (c->State == VSOCK_ST_FREE || c->Backend != VSOCK_BE_TCP || c->Sock == INVALID_SOCKET) continue;
            if (c->State == VSOCK_ST_HOST_CONNECTING) {
                FD_SET(c->Sock, &wfds);
                FD_SET(c->Sock, &efds);
                sockCount++;
            } else if (c->State == VSOCK_ST_ESTABLISHED) {
                BOOL added = FALSE;
                if (!c->HostPeerClosed &&
                    (c->GuestShutdownFlags & VIRTIO_VSOCK_SHUTDOWN_RCV) == 0U &&
                    RingFree(&c->ToGuest) > 0U) {
                    FD_SET(c->Sock, &rfds);
                    added = TRUE;
                }
                if (RingUsed(&c->ToHost) > 0U && !c->TcpShutdownSent) {
                    FD_SET(c->Sock, &wfds);
                    added = TRUE;
                }
                if (added) sockCount++;
            }
        }

        if (sockCount > 0U) {
            struct timeval tv;
            tv.tv_sec  = (long)(selectWaitUsec / 1000000U);
            tv.tv_usec = (long)(selectWaitUsec % 1000000U);
            int ready = select(0, &rfds, &wfds, &efds, &tv);
            if (ready > 0) {
                /* Accept new localhost TCP clients -> Guest VSOCK */
                if (queuesReady) {
                    for (uint32_t i = 0U; i < ctx->TcpListenerCount; i++) {
                        WHP_VSOCK_TCP_LISTENER *tl = &ctx->TcpListeners[i];
                        if (!tl->Active || tl->ListenSock == INVALID_SOCKET) continue;
                        if (!FD_ISSET(tl->ListenSock, &rfds)) continue;
                        SOCKET cli = accept(tl->ListenSock, NULL, NULL);
                        if (cli == INVALID_SOCKET) continue;
                        (VOID)SetSocketNonBlocking(cli);
                        uint32_t hp = AllocEphemeralHostPort(ctx, tl->GuestPort);
                        WHP_VSOCK_CONN *c = (hp != 0U) ? AllocVsockConn(ctx, VSOCK_BE_TCP, hp, tl->GuestPort) : NULL;
                        if (!c) {
                            closesocket(cli);
                            continue;
                        }
                        c->Sock            = cli;
                        c->State           = VSOCK_ST_GUEST_CONNECTING;
                        c->NeedSendRequest = TRUE;
                        activity = TRUE;
                        if (ctx->Verbose) {
                            fprintf(stderr, "[VIRTIO-VSOCK] Accepted 127.0.0.1:%u -> Guest CID=%llu:%u (hostPort=%u)\n",
                                    tl->HostPort, (unsigned long long)ctx->VsockCid, tl->GuestPort, hp);
                            fflush(stderr);
                        }
                    }
                }

                /* Service active TCP connections */
                for (uint32_t i = 0U; i < WHP_VSOCK_MAX_CONNS; i++) {
                    WHP_VSOCK_CONN *c = &ctx->VsockConns[i];
                    if (c->State == VSOCK_ST_FREE || c->Backend != VSOCK_BE_TCP || c->Sock == INVALID_SOCKET) continue;

                    if (c->State == VSOCK_ST_HOST_CONNECTING) {
                        if (FD_ISSET(c->Sock, &efds)) {
                            closesocket(c->Sock);
                            c->Sock        = INVALID_SOCKET;
                            c->NeedSendRst = TRUE;
                            activity = TRUE;
                        } else if (FD_ISSET(c->Sock, &wfds)) {
                            int soErr = 0;
                            int optLen = (int)sizeof(soErr);
                            if (getsockopt(c->Sock, SOL_SOCKET, SO_ERROR, (char *)&soErr, &optLen) == 0 && soErr == 0) {
                                c->State            = VSOCK_ST_ESTABLISHED;
                                c->NeedSendResponse = TRUE;
                            } else {
                                closesocket(c->Sock);
                                c->Sock        = INVALID_SOCKET;
                                c->NeedSendRst = TRUE;
                            }
                            activity = TRUE;
                        }
                        continue;
                    }

                    if (c->State != VSOCK_ST_ESTABLISHED) continue;

                    /* Flush guest->host bytes to TCP socket */
                    if (RingUsed(&c->ToHost) > 0U && !c->TcpShutdownSent && FD_ISSET(c->Sock, &wfds)) {
                        uint32_t avail = RingUsed(&c->ToHost);
                        if (avail > 16384U) avail = 16384U;
                        (VOID)RingPeek(&c->ToHost, ctx->VsockScratch, avail);
                        int nw = send(c->Sock, (const char *)ctx->VsockScratch, (int)avail, 0);
                        if (nw > 0) {
                            RingConsume(&c->ToHost, (uint32_t)nw);
                            c->HostFwdCnt += (uint32_t)nw;
                            uint32_t delta = (uint32_t)(c->HostFwdCnt - c->LastSentFwdCnt);
                            if (delta >= (c->HostBufAlloc / 4U) || (RingUsed(&c->ToHost) == 0U && delta > 0U)) {
                                c->NeedSendCreditUpdate = TRUE;
                            }
                            activity = TRUE;
                        } else if (nw == SOCKET_ERROR) {
                            int werr = WSAGetLastError();
                            if (werr != WSAEWOULDBLOCK) {
                                c->NeedSendRst = TRUE;
                                activity = TRUE;
                            }
                        }
                    }

                    /* Read host->guest bytes from TCP socket */
                    if (!c->HostPeerClosed &&
                        (c->GuestShutdownFlags & VIRTIO_VSOCK_SHUTDOWN_RCV) == 0U &&
                        RingFree(&c->ToGuest) > 0U && FD_ISSET(c->Sock, &rfds)) {
                        uint32_t space = RingFree(&c->ToGuest);
                        if (space > 16384U) space = 16384U;
                        int nr = recv(c->Sock, (char *)ctx->VsockScratch, (int)space, 0);
                        if (nr > 0) {
                            (VOID)RingPush(&c->ToGuest, ctx->VsockScratch, (uint32_t)nr);
                            activity = TRUE;
                        } else if (nr == 0) {
                            c->HostPeerClosed = TRUE;
                            activity = TRUE;
                        } else {
                            int rerr = WSAGetLastError();
                            if (rerr != WSAEWOULDBLOCK) {
                                c->NeedSendRst = TRUE;
                                activity = TRUE;
                            }
                        }
                    }
                }
            }
        }
    }

    /* 2. Poll Host Named Pipe servers (PIPE_NOWAIT non-blocking accept) */
    if (queuesReady) {
        for (uint32_t i = 0U; i < ctx->PipeServerCount; i++) {
            WHP_VSOCK_PIPE_SERVER *ps = &ctx->PipeServers[i];
            if (!ps->Active || ps->hListenPipe == INVALID_HANDLE_VALUE) continue;
            BOOL connected = ConnectNamedPipe(ps->hListenPipe, NULL);
            DWORD err = connected ? ERROR_SUCCESS : GetLastError();
            if (connected || err == ERROR_PIPE_CONNECTED) {
                HANDLE hClient = ps->hListenPipe;
                ps->hListenPipe = CreateNonBlockingPipeServerInstance(ps->FullPipePath);
                uint32_t hp = AllocEphemeralHostPort(ctx, ps->GuestPort);
                WHP_VSOCK_CONN *c = (hp != 0U) ? AllocVsockConn(ctx, VSOCK_BE_PIPE, hp, ps->GuestPort) : NULL;
                if (!c) {
                    DisconnectNamedPipe(hClient);
                    CloseHandle(hClient);
                } else {
                    c->hPipe           = hClient;
                    c->PipeIsServer    = TRUE;
                    c->State           = VSOCK_ST_GUEST_CONNECTING;
                    c->NeedSendRequest = TRUE;
                    activity = TRUE;
                }
            }
        }
    }

    /* 3. Service Built-in Echo, Named Pipe data, half-close/full-close transitions, & handshake timeouts */
    for (uint32_t i = 0U; i < WHP_VSOCK_MAX_CONNS; i++) {
        WHP_VSOCK_CONN *c = &ctx->VsockConns[i];
        if (c->State == VSOCK_ST_FREE) continue;

        if (c->State == VSOCK_ST_GUEST_CONNECTING || c->State == VSOCK_ST_HOST_CONNECTING) {
            if ((now - c->ConnectStartTick) > WHP_VSOCK_CONNECT_TIMEOUT_MS) {
                c->NeedSendRst = TRUE;
                activity = TRUE;
            }
            continue;
        }

        if (c->Backend == VSOCK_BE_ECHO) {
            uint32_t canMove = RingUsed(&c->ToHost);
            uint32_t space   = RingFree(&c->ToGuest);
            if (canMove > space) canMove = space;
            if (canMove > 16384U) canMove = 16384U;
            if (canMove > 0U) {
                (VOID)RingPeek(&c->ToHost, ctx->VsockScratch, canMove);
                RingConsume(&c->ToHost, canMove);
                (VOID)RingPush(&c->ToGuest, ctx->VsockScratch, canMove);
                c->HostFwdCnt += canMove;
                uint32_t delta = (uint32_t)(c->HostFwdCnt - c->LastSentFwdCnt);
                if (delta >= (c->HostBufAlloc / 4U) || RingUsed(&c->ToHost) == 0U) {
                    c->NeedSendCreditUpdate = TRUE;
                }
                activity = TRUE;
            }
            if ((c->GuestShutdownFlags & VIRTIO_VSOCK_SHUTDOWN_SEND) != 0U && RingUsed(&c->ToHost) == 0U) {
                c->HostPeerClosed = TRUE;
            }
        } else if (c->Backend == VSOCK_BE_PIPE && c->hPipe != INVALID_HANDLE_VALUE) {
            if (RingUsed(&c->ToHost) > 0U) {
                uint32_t avail = RingUsed(&c->ToHost);
                if (avail > 16384U) avail = 16384U;
                (VOID)RingPeek(&c->ToHost, ctx->VsockScratch, avail);
                DWORD nw = 0;
                if (WriteFile(c->hPipe, ctx->VsockScratch, avail, &nw, NULL) && nw > 0U) {
                    RingConsume(&c->ToHost, nw);
                    c->HostFwdCnt += nw;
                    if ((uint32_t)(c->HostFwdCnt - c->LastSentFwdCnt) >= (c->HostBufAlloc / 4U) ||
                        RingUsed(&c->ToHost) == 0U) {
                        c->NeedSendCreditUpdate = TRUE;
                    }
                    activity = TRUE;
                } else {
                    DWORD pe = GetLastError();
                    if (pe == ERROR_BROKEN_PIPE || pe == ERROR_NO_DATA) {
                        if (pe == ERROR_BROKEN_PIPE) c->NeedSendRst = TRUE;
                    }
                }
            }
            if (!c->HostPeerClosed &&
                (c->GuestShutdownFlags & VIRTIO_VSOCK_SHUTDOWN_RCV) == 0U &&
                RingFree(&c->ToGuest) > 0U) {
                DWORD availBytes = 0;
                if (PeekNamedPipe(c->hPipe, NULL, 0, NULL, &availBytes, NULL)) {
                    if (availBytes > 0U) {
                        uint32_t toRead = RingFree(&c->ToGuest);
                        if (toRead > availBytes) toRead = availBytes;
                        if (toRead > 16384U) toRead = 16384U;
                        DWORD nr = 0;
                        if (ReadFile(c->hPipe, ctx->VsockScratch, toRead, &nr, NULL) && nr > 0U) {
                            (VOID)RingPush(&c->ToGuest, ctx->VsockScratch, nr);
                            activity = TRUE;
                        }
                    }
                } else if (GetLastError() == ERROR_BROKEN_PIPE) {
                    c->HostPeerClosed = TRUE;
                    activity = TRUE;
                }
            }
        }

        /* Half-close / full-close state machine */
        if ((c->GuestShutdownFlags & VIRTIO_VSOCK_SHUTDOWN_SEND) != 0U &&
            RingUsed(&c->ToHost) == 0U && !c->TcpShutdownSent) {
            if (c->Backend == VSOCK_BE_TCP && c->Sock != INVALID_SOCKET) {
                (VOID)shutdown(c->Sock, SD_SEND);
            }
            c->TcpShutdownSent = TRUE;
        }
        if (c->HostPeerClosed && RingUsed(&c->ToGuest) == 0U && !c->HostShutdownSent) {
            c->NeedSendShutdown     = TRUE;
            c->PendingShutdownFlags |= VIRTIO_VSOCK_SHUTDOWN_SEND;
            c->HostShutdownSent     = TRUE;
            activity = TRUE;
        }
        if ((c->GuestShutdownFlags == (VIRTIO_VSOCK_SHUTDOWN_RCV | VIRTIO_VSOCK_SHUTDOWN_SEND)) &&
            RingUsed(&c->ToHost) == 0U) {
            c->NeedSendRst = TRUE;
            activity = TRUE;
        } else if (c->HostShutdownSent && !c->NeedSendShutdown &&
                   (c->GuestShutdownFlags & VIRTIO_VSOCK_SHUTDOWN_SEND) != 0U &&
                   RingUsed(&c->ToHost) == 0U && RingUsed(&c->ToGuest) == 0U) {
            c->NeedSendRst = TRUE;
            activity = TRUE;
        }
    }

    return activity;
}

static BOOL PumpVsockRxQueue(WHP_VIRTIO_CTX *ctx) {
    if (!ctx->VsockVq[0].Ready) {
        if (!RefreshQueueState(ctx, WHP_VIRTIO_LABEL_VSOCK, 0U, &ctx->VsockVq[0])) return FALSE;
    }

    BOOL pushedAny = FALSE;
    DWORD now = GetTickCount();

    /* 1. Drain stateless OP_RST replies first */
    while (ctx->RstHead != ctx->RstTail) {
        WHP_VSOCK_RST_ITEM *ri = &ctx->RstQueue[ctx->RstHead];
        VIRTIO_VSOCK_HDR hdr;
        FillVsockHdr(&hdr, ctx->VsockCid, ri->HostPort, ri->GuestPort, VIRTIO_VSOCK_OP_RST, 0U, 0U, 0U, 0U);
        if (!TrySendVsockRxPacket(ctx, &hdr, NULL, 0U, NULL)) {
            break;
        }
        ctx->RstHead = (ctx->RstHead + 1U) % WHP_VSOCK_RST_QUEUE_SIZE;
        pushedAny = TRUE;
    }

    /* 2. Round-robin service across all active connections (batch up to 8 RX packets per VIRQ) */
    uint32_t batchSent = 0U;
    BOOL madeProgress = TRUE;
    while (madeProgress && batchSent < 8U) {
        madeProgress = FALSE;
        for (uint32_t step = 0U; step < WHP_VSOCK_MAX_CONNS && batchSent < 8U; step++) {
            uint32_t idx = (ctx->VsockRrCursor + step) % WHP_VSOCK_MAX_CONNS;
            WHP_VSOCK_CONN *c = &ctx->VsockConns[idx];
            if (c->State == VSOCK_ST_FREE) continue;

            if (c->NeedSendRequest) {
                VIRTIO_VSOCK_HDR hdr;
                FillVsockHdr(&hdr, ctx->VsockCid, c->HostPort, c->GuestPort,
                             VIRTIO_VSOCK_OP_REQUEST, 0U, 0U, c->HostBufAlloc, c->HostFwdCnt);
                if (!TrySendVsockRxPacket(ctx, &hdr, NULL, 0U, NULL)) { batchSent = 8U; break; }
                c->NeedSendRequest = FALSE;
                c->LastSentFwdCnt  = c->HostFwdCnt;
                pushedAny = madeProgress = TRUE;
                batchSent++;
            }

            if (c->NeedSendResponse && batchSent < 8U) {
                VIRTIO_VSOCK_HDR hdr;
                FillVsockHdr(&hdr, ctx->VsockCid, c->HostPort, c->GuestPort,
                             VIRTIO_VSOCK_OP_RESPONSE, 0U, 0U, c->HostBufAlloc, c->HostFwdCnt);
                if (!TrySendVsockRxPacket(ctx, &hdr, NULL, 0U, NULL)) { batchSent = 8U; break; }
                c->NeedSendResponse = FALSE;
                c->LastSentFwdCnt   = c->HostFwdCnt;
                pushedAny = madeProgress = TRUE;
                batchSent++;
            }

            /* Stream host->guest OP_RW first so updated FwdCnt piggybacks automatically */
            if (c->State == VSOCK_ST_ESTABLISHED && !c->NeedSendRst && batchSent < 8U &&
                (c->GuestShutdownFlags & VIRTIO_VSOCK_SHUTDOWN_RCV) == 0U &&
                RingUsed(&c->ToGuest) > 0U) {
                uint32_t peerCred = CalcPeerCredit(c);
                if (peerCred == 0U) {
                    if ((now - c->LastCreditReqTick) >= WHP_VSOCK_CREDIT_REQ_INTERVAL) {
                        VIRTIO_VSOCK_HDR hdr;
                        FillVsockHdr(&hdr, ctx->VsockCid, c->HostPort, c->GuestPort,
                                     VIRTIO_VSOCK_OP_CREDIT_REQUEST, 0U, 0U, c->HostBufAlloc, c->HostFwdCnt);
                        if (TrySendVsockRxPacket(ctx, &hdr, NULL, 0U, NULL)) {
                            c->LastCreditReqTick    = now;
                            c->NeedSendCreditUpdate = FALSE;
                            c->LastSentFwdCnt       = c->HostFwdCnt;
                            pushedAny = madeProgress = TRUE;
                            batchSent++;
                        }
                    }
                } else {
                    uint32_t rxPayloadCap = 0U;
                    if (!PeekNextRxPayloadCap(ctx, &rxPayloadCap)) { batchSent = 8U; break; }
                    if (rxPayloadCap > 0U) {
                        uint32_t chunk = RingUsed(&c->ToGuest);
                        if (chunk > peerCred) chunk = peerCred;
                        if (chunk > rxPayloadCap) chunk = rxPayloadCap;
                        if (chunk > 16384U) chunk = 16384U;

                        (VOID)RingPeek(&c->ToGuest, ctx->VsockScratch, chunk);
                        VIRTIO_VSOCK_HDR hdr;
                        FillVsockHdr(&hdr, ctx->VsockCid, c->HostPort, c->GuestPort,
                                     VIRTIO_VSOCK_OP_RW, 0U, chunk, c->HostBufAlloc, c->HostFwdCnt);
                        if (!TrySendVsockRxPacket(ctx, &hdr, ctx->VsockScratch, chunk, NULL)) { batchSent = 8U; break; }
                        RingConsume(&c->ToGuest, chunk);
                        c->TxCnt                += chunk;
                        c->NeedSendCreditUpdate  = FALSE;
                        c->LastSentFwdCnt        = c->HostFwdCnt;
                        pushedAny = madeProgress = TRUE;
                        batchSent++;
                    }
                }
            }

            if (c->NeedSendCreditUpdate && !c->NeedSendRst && batchSent < 8U) {
                VIRTIO_VSOCK_HDR hdr;
                FillVsockHdr(&hdr, ctx->VsockCid, c->HostPort, c->GuestPort,
                             VIRTIO_VSOCK_OP_CREDIT_UPDATE, 0U, 0U, c->HostBufAlloc, c->HostFwdCnt);
                if (!TrySendVsockRxPacket(ctx, &hdr, NULL, 0U, NULL)) { batchSent = 8U; break; }
                c->NeedSendCreditUpdate = FALSE;
                c->LastSentFwdCnt       = c->HostFwdCnt;
                pushedAny = madeProgress = TRUE;
                batchSent++;
            }

            if (c->NeedSendShutdown && RingUsed(&c->ToGuest) == 0U && !c->NeedSendRst && batchSent < 8U) {
                VIRTIO_VSOCK_HDR hdr;
                FillVsockHdr(&hdr, ctx->VsockCid, c->HostPort, c->GuestPort,
                             VIRTIO_VSOCK_OP_SHUTDOWN, c->PendingShutdownFlags, 0U, c->HostBufAlloc, c->HostFwdCnt);
                if (!TrySendVsockRxPacket(ctx, &hdr, NULL, 0U, NULL)) { batchSent = 8U; break; }
                c->NeedSendShutdown     = FALSE;
                c->PendingShutdownFlags = 0U;
                c->LastSentFwdCnt       = c->HostFwdCnt;
                pushedAny = madeProgress = TRUE;
                batchSent++;
            }

            if (c->NeedSendRst && batchSent < 8U) {
                VIRTIO_VSOCK_HDR hdr;
                FillVsockHdr(&hdr, ctx->VsockCid, c->HostPort, c->GuestPort,
                             VIRTIO_VSOCK_OP_RST, 0U, 0U, 0U, 0U);
                if (!TrySendVsockRxPacket(ctx, &hdr, NULL, 0U, NULL)) { batchSent = 8U; break; }
                CloseVsockConn(c);
                pushedAny = madeProgress = TRUE;
                batchSent++;
            }
        }
        ctx->VsockRrCursor = (ctx->VsockRrCursor + 1U) % WHP_VSOCK_MAX_CONNS;
    }

    if (pushedAny) {
        (VOID)VirtioAssertVirq(ctx->hDev, WHP_VIRTIO_LABEL_VSOCK, 1ULL);
    }
    return pushedAny;
}

/* =========================================================================
 * Background VirtIO Event Poller Thread & hvc0 Console Thread
 * ========================================================================= */

static DWORD WINAPI VirtioWorkerThread(LPVOID param) {
    WHP_VIRTIO_CTX *ctx = (WHP_VIRTIO_CTX *)param;
    uint32_t hotSpins = 200U;

    while (InterlockedCompareExchange(&ctx->StopFlag, 0, 0) == 0) {
        BOOL activity = FALSE;

        if (ctx->BlkEnabled) {
            NP05J_GH_VIRTIO_POLL_REQ preq = { WHP_VIRTIO_LABEL_BLK, 0U };
            NP05J_GH_VIRTIO_POLL_OUT pout;
            DWORD br = 0;
            memset(&pout, 0, sizeof(pout));
            if (DeviceIoControl(ctx->hDev, IOCTL_NP05J_GH_VIRTIO_POLL, &preq, sizeof(preq), &pout, sizeof(pout), &br, NULL) &&
                pout.HcallErr == 0ULL && (pout.NotifyReason != 0ULL || pout.VqsBitmap != 0ULL)) {
                activity = TRUE;
                if ((pout.NotifyReason & NP05J_GH_VIRTIO_NOTIFY_RESET_RQST) != 0ULL) {
                    ctx->BlkResets++;
                    memset(ctx->BlkVq, 0, sizeof(ctx->BlkVq));
                    ConfigureBlkDevice(ctx, TRUE);
                }
                if ((pout.NotifyReason & NP05J_GH_VIRTIO_NOTIFY_DRIVER_OK) != 0ULL) {
                    fprintf(stderr, "[VIRTIO-BLK 0x11] DRIVER_OK (Status=0x%X)\n", pout.StatusReg);
                    fflush(stderr);
                    RefreshQueueState(ctx, WHP_VIRTIO_LABEL_BLK, 0U, &ctx->BlkVq[0]);
                    DrainBlkQueue(ctx, 0U);
                }
                if ((pout.NotifyReason & NP05J_GH_VIRTIO_NOTIFY_NEW_BUFFER) != 0ULL || pout.VqsBitmap != 0ULL) {
                    if (DrainBlkQueue(ctx, 0U)) activity = TRUE;
                    if ((pout.VqsBitmap & 2ULL) != 0ULL && DrainBlkQueue(ctx, 1U)) activity = TRUE;
                }
            } else if (ctx->BlkVq[0].Ready) {
                if (DrainBlkQueue(ctx, 0U)) activity = TRUE;
            }
        }

        if (ctx->VsockEnabled) {
            NP05J_GH_VIRTIO_POLL_REQ preq = { WHP_VIRTIO_LABEL_VSOCK, 0U };
            NP05J_GH_VIRTIO_POLL_OUT pout;
            DWORD br = 0;
            memset(&pout, 0, sizeof(pout));
            if (DeviceIoControl(ctx->hDev, IOCTL_NP05J_GH_VIRTIO_POLL, &preq, sizeof(preq), &pout, sizeof(pout), &br, NULL) &&
                pout.HcallErr == 0ULL && (pout.NotifyReason != 0ULL || pout.VqsBitmap != 0ULL)) {
                activity = TRUE;
                if ((pout.NotifyReason & NP05J_GH_VIRTIO_NOTIFY_RESET_RQST) != 0ULL) {
                    ctx->VsockResets++;
                    CloseAllVsockConns(ctx);
                    memset(ctx->VsockVq, 0, sizeof(ctx->VsockVq));
                    ConfigureVsockDevice(ctx, TRUE);
                }
                if ((pout.NotifyReason & NP05J_GH_VIRTIO_NOTIFY_DRIVER_OK) != 0ULL) {
                    fprintf(stderr, "[VIRTIO-VSOCK 0x10] DRIVER_OK (Status=0x%X, CID=%llu)\n",
                            pout.StatusReg, (unsigned long long)ctx->VsockCid);
                    fflush(stderr);
                    RefreshQueueState(ctx, WHP_VIRTIO_LABEL_VSOCK, 0U, &ctx->VsockVq[0]);
                    RefreshQueueState(ctx, WHP_VIRTIO_LABEL_VSOCK, 1U, &ctx->VsockVq[1]);
                    RefreshQueueState(ctx, WHP_VIRTIO_LABEL_VSOCK, 2U, &ctx->VsockVq[2]);
                }
                if ((pout.NotifyReason & NP05J_GH_VIRTIO_NOTIFY_NEW_BUFFER) != 0ULL || pout.VqsBitmap != 0ULL) {
                    if (!ctx->VsockVq[0].Ready) RefreshQueueState(ctx, WHP_VIRTIO_LABEL_VSOCK, 0U, &ctx->VsockVq[0]);
                    if (!ctx->VsockVq[1].Ready) RefreshQueueState(ctx, WHP_VIRTIO_LABEL_VSOCK, 1U, &ctx->VsockVq[1]);
                    if (DrainVsockTxQueue(ctx)) activity = TRUE;
                }
            } else if (ctx->VsockVq[1].Ready) {
                if (DrainVsockTxQueue(ctx)) activity = TRUE;
            }

            if (ctx->VsockVq[0].Ready || ctx->VsockVq[1].Ready) {
                uint32_t waitUsec = (!activity && hotSpins == 0U && !ctx->BlkEnabled) ? 1000U : 0U;
                if (VsockPollHostIo(ctx, waitUsec)) activity = TRUE;
                if (PumpVsockRxQueue(ctx)) activity = TRUE;
            }
        }

        if (activity) {
            hotSpins = 200U;
        } else if (hotSpins > 0U) {
            hotSpins--;
            SwitchToThread();
        } else {
            Sleep(1);
        }
    }
    return 0;
}

static void DrainConsoleOnce(WHP_VIRTIO_CTX *ctx, uint32_t maxChunks) {
    char buf[4096];
    HANDLE hc = (ctx->hConDev != INVALID_HANDLE_VALUE) ? ctx->hConDev : ctx->hDev;
    for (uint32_t iter = 0U; iter < maxChunks; iter++) {
        DWORD br = 0;
        if (!DeviceIoControl(hc, IOCTL_NP05J_GH_CONSOLE_READ, NULL, 0, buf, sizeof(buf) - 1U, &br, NULL) || br == 0U) {
            break;
        }
        ctx->ConsoleBytes += br;
        if (ctx->ConsoleEnabled) {
            fwrite(buf, 1, br, stdout);
            fflush(stdout);
        }
        if (ctx->hConsoleLog != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            WriteFile(ctx->hConsoleLog, buf, br, &nw, NULL);
        }
    }
}

static DWORD WINAPI ConsoleWorkerThread(LPVOID param) {
    WHP_VIRTIO_CTX *ctx = (WHP_VIRTIO_CTX *)param;
    while (InterlockedCompareExchange(&ctx->StopFlag, 0, 0) == 0) {
        DrainConsoleOnce(ctx, 64U);
        Sleep(1);
    }
    DrainConsoleOnce(ctx, 16U);
    return 0;
}

/* =========================================================================
 * Environment Config Parsing & Public Lifecycle API
 * ========================================================================= */

static void ParseTcpForwardEnv(WHP_VIRTIO_CONFIG *cfg, const char *str) {
    const char *p = str;
    while (*p != '\0' && cfg->TcpForwardCount < WHP_VSOCK_MAX_TCP_FORWARDS) {
        while (*p == ' ' || *p == ',' || *p == ';') p++;
        if (*p == '\0') break;
        char *end1 = NULL;
        unsigned long hp = strtoul(p, &end1, 10);
        if (!end1 || *end1 != ':') {
            while (*p && *p != ',' && *p != ';') p++;
            continue;
        }
        char *end2 = NULL;
        unsigned long gp = strtoul(end1 + 1, &end2, 10);
        if (hp >= 1UL && hp <= 65535UL && gp >= 1UL && gp <= 0xFFFFFFFFUL) {
            WHP_VSOCK_TCP_FORWARD *f = &cfg->TcpForwards[cfg->TcpForwardCount++];
            f->HostPort  = (uint16_t)hp;
            f->Reserved  = 0U;
            f->GuestPort = (uint32_t)gp;
        }
        p = end2 ? end2 : (end1 + 1);
        while (*p && *p != ',' && *p != ';') p++;
    }
}

static void ParsePipeRuleEnv(WHP_VIRTIO_CONFIG *cfg, const char *str) {
    const char *p = str;
    while (*p != '\0' && cfg->PipeRuleCount < WHP_VSOCK_MAX_PIPE_RULES) {
        while (*p == ' ' || *p == ',' || *p == ';') p++;
        if (*p == '\0') break;
        const char *entryEnd = p;
        while (*entryEnd && *entryEnd != ',' && *entryEnd != ';') entryEnd++;

        BOOL hostSrv = FALSE;
        const char *q = p;
        if ((entryEnd - q) > 4 && strncmp(q, "srv:", 4) == 0) {
            hostSrv = TRUE;
            q += 4;
        }
        char *endPort = NULL;
        unsigned long port = strtoul(q, &endPort, 10);
        if (endPort && endPort < entryEnd && *endPort == ':' && port >= 1UL && port <= 0xFFFFFFFFUL) {
            const char *nameStart = endPort + 1;
            size_t nameLen = (size_t)(entryEnd - nameStart);
            if (nameLen > 0U && nameLen < sizeof(cfg->PipeRules[0].PipeName)) {
                WHP_VSOCK_PIPE_RULE *r = &cfg->PipeRules[cfg->PipeRuleCount++];
                r->Port       = (uint32_t)port;
                r->HostServer = hostSrv;
                memcpy(r->PipeName, nameStart, nameLen);
                r->PipeName[nameLen] = '\0';
            }
        }
        p = entryEnd;
    }
}

BOOL WhpVirtioShouldDeferStart(void) {
    char tmp[32];
    if (GetEnvironmentVariableA("NP05J_WHP_DISK", tmp, sizeof(tmp)) > 0) return TRUE;
    if (GetEnvironmentVariableA("NP05J_WHP_VSOCK", tmp, sizeof(tmp)) > 0 && tmp[0] == '1') return TRUE;
    if (GetEnvironmentVariableA("NP05J_WHP_VSOCK_TCP", tmp, sizeof(tmp)) > 0) return TRUE;
    if (GetEnvironmentVariableA("NP05J_WHP_VSOCK_PIPE", tmp, sizeof(tmp)) > 0) return TRUE;
    return FALSE;
}

BOOL WhpVirtioLoadConfigFromEnv(
    WHP_VIRTIO_CONFIG *outCfg,
    char              *diskPathBuf,
    size_t             diskBufCap,
    char              *logPathBuf,
    size_t             logBufCap
    )
{
    if (!outCfg) return FALSE;
    memset(outCfg, 0, sizeof(*outCfg));
    outCfg->VsockGuestCid     = WHP_VSOCK_DEFAULT_GUEST_CID;
    outCfg->VsockAllowHostFwd = FALSE; /* Secure default: opt-in only via NP05J_WHP_VSOCK_HOST_FWD=1 */
    outCfg->VsockEchoPort     = WHP_VSOCK_DEFAULT_ECHO_PORT;
    outCfg->Verbose           = TRUE;

    char envBuf[1024];
    DWORD evLen = 0U;
    BOOL wantDisk = FALSE;
    if (diskPathBuf && diskBufCap > 1U) {
        evLen = GetEnvironmentVariableA("NP05J_WHP_DISK", diskPathBuf, (DWORD)diskBufCap);
        wantDisk = (evLen > 0U && evLen < (DWORD)diskBufCap);
    }
    if (wantDisk) {
        outCfg->DiskPath = diskPathBuf;
        evLen = GetEnvironmentVariableA("NP05J_WHP_DISK_RO", envBuf, sizeof(envBuf));
        if (evLen > 0U && evLen < sizeof(envBuf) && envBuf[0] == '1') {
            outCfg->DiskReadOnly = TRUE;
        }
    }

    evLen = GetEnvironmentVariableA("NP05J_WHP_VSOCK_TCP", envBuf, sizeof(envBuf));
    BOOL wantTcp = (evLen > 0U && evLen < sizeof(envBuf));
    if (wantTcp) {
        ParseTcpForwardEnv(outCfg, envBuf);
    }
    evLen = GetEnvironmentVariableA("NP05J_WHP_VSOCK_PIPE", envBuf, sizeof(envBuf));
    BOOL wantPipe = (evLen > 0U && evLen < sizeof(envBuf));
    if (wantPipe) {
        ParsePipeRuleEnv(outCfg, envBuf);
    }
    evLen = GetEnvironmentVariableA("NP05J_WHP_VSOCK", envBuf, sizeof(envBuf));
    BOOL wantVsockEnv = (evLen > 0U && evLen < sizeof(envBuf) && envBuf[0] == '1');
    outCfg->VsockEnabled = (wantVsockEnv || wantDisk || wantTcp || wantPipe);

    evLen = GetEnvironmentVariableA("NP05J_WHP_VSOCK_CID", envBuf, sizeof(envBuf));
    if (evLen > 0U && evLen < sizeof(envBuf)) {
        uint64_t cid = strtoull(envBuf, NULL, 0);
        if (cid >= 3ULL) outCfg->VsockGuestCid = cid;
    }
    evLen = GetEnvironmentVariableA("NP05J_WHP_VSOCK_HOST_FWD", envBuf, sizeof(envBuf));
    if (evLen > 0U && evLen < sizeof(envBuf)) {
        outCfg->VsockAllowHostFwd = (envBuf[0] == '1') ? TRUE : FALSE;
    }
    evLen = GetEnvironmentVariableA("NP05J_WHP_VSOCK_ECHO_PORT", envBuf, sizeof(envBuf));
    if (evLen > 0U && evLen < sizeof(envBuf)) {
        outCfg->VsockEchoPort = (uint32_t)strtoul(envBuf, NULL, 0);
    }

    evLen = GetEnvironmentVariableA("NP05J_WHP_CONSOLE", envBuf, sizeof(envBuf));
    outCfg->ConsoleEnabled = (evLen > 0U && evLen < sizeof(envBuf) && envBuf[0] == '1');
    if (logPathBuf && logBufCap > 1U) {
        evLen = GetEnvironmentVariableA("NP05J_WHP_CONSOLE_LOG", logPathBuf, (DWORD)logBufCap);
        if (evLen > 0U && evLen < (DWORD)logBufCap) {
            outCfg->ConsoleLogPath = logPathBuf;
        }
    }

    return (outCfg->DiskPath != NULL || outCfg->VsockEnabled || outCfg->ConsoleEnabled || outCfg->ConsoleLogPath != NULL);
}

WHP_VIRTIO_CTX *WhpVirtioCreateAndConfigureEx(HANDLE hDev, const WHP_VIRTIO_CONFIG *cfg) {
    if (!cfg) return NULL;
    if (!cfg->DiskPath && !cfg->VsockEnabled && !cfg->ConsoleEnabled && !cfg->ConsoleLogPath) {
        return NULL;
    }

    WHP_VIRTIO_CTX *ctx = (WHP_VIRTIO_CTX *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(WHP_VIRTIO_CTX));
    if (!ctx) return NULL;

    /* Open dedicated handles so VirtIO & Console NEVER serialize behind vCPU0/vCPU1 FileObject->Lock! */
    ctx->hDev = CreateFileW(NP05J_GUNYAH_VMM_DEVICE_WIN32, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (ctx->hDev != INVALID_HANDLE_VALUE) {
        ctx->OwnsDevHandle = TRUE;
    } else {
        ctx->hDev = hDev; /* fallback (caller-owned; do not close on teardown) */
        ctx->OwnsDevHandle = FALSE;
    }
    ctx->hConDev = CreateFileW(NP05J_GUNYAH_VMM_DEVICE_WIN32, GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    ctx->hDisk                 = INVALID_HANDLE_VALUE;
    ctx->hConsoleLog           = INVALID_HANDLE_VALUE;
    ctx->Vdev11MinOffset       = cfg->ReserveVdev11FirstPage ? GH_WHP_REG_BLOCK_RESERVED_SIZE : 0ULL;
    ctx->Verbose               = cfg->Verbose;
    ctx->NextEphemeralHostPort = 40000U;
    for (uint32_t i = 0U; i < WHP_VSOCK_MAX_CONNS; i++) {
        ctx->VsockConns[i].Sock  = INVALID_SOCKET;
        ctx->VsockConns[i].hPipe = INVALID_HANDLE_VALUE;
    }
    for (uint32_t i = 0U; i < WHP_VSOCK_MAX_TCP_FORWARDS; i++) {
        ctx->TcpListeners[i].ListenSock = INVALID_SOCKET;
    }
    for (uint32_t i = 0U; i < WHP_VSOCK_MAX_PIPE_RULES; i++) {
        ctx->PipeServers[i].hListenPipe = INVALID_HANDLE_VALUE;
    }

    ctx->ScratchIo    = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, WHP_IO_SCRATCH_BYTES);
    ctx->ScratchPkt   = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, sizeof(NP05J_GH_RW_SHARED_REQ) + WHP_IO_SCRATCH_BYTES);
    ctx->VsockScratch = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, WHP_VSOCK_MAX_PKT_PAYLOAD);
    if (!ctx->ScratchIo || !ctx->ScratchPkt || !ctx->VsockScratch) {
        WhpVirtioStopAndDestroy(ctx);
        return NULL;
    }

    if (cfg->DiskPath != NULL) {
        HANDLE hf = INVALID_HANDLE_VALUE;
        if (!cfg->DiskReadOnly) {
            hf = CreateFileA(cfg->DiskPath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                             NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        }
        if (hf == INVALID_HANDLE_VALUE) {
            hf = CreateFileA(cfg->DiskPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                ctx->BlkReadOnly = TRUE;
            }
        }
        if (hf != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER sz;
            sz.QuadPart = 0;
            if (GetFileSizeEx(hf, &sz) && sz.QuadPart >= 512LL) {
                BOOL isVhdx = FALSE;
                if (VhdxTryOpen(ctx, hf, (uint64_t)sz.QuadPart, &isVhdx)) {
                    ctx->hDisk = hf;
                    if (isVhdx) {
                        ctx->DiskBytes   = ctx->Vhdx.VirtualDiskSize;
                        ctx->DiskSectors = ctx->DiskBytes / 512ULL;
                        ctx->DiskBlkSize = ctx->Vhdx.LogicalSectorSize;
                    } else {
                        ctx->DiskBytes   = (uint64_t)sz.QuadPart;
                        ctx->DiskSectors = ctx->DiskBytes / 512ULL;
                        ctx->DiskBlkSize = 512U;
                    }
                    ctx->BlkFeatLo  = VIRTIO_BLK_F_SEG_MAX | VIRTIO_BLK_F_BLK_SIZE | VIRTIO_BLK_F_FLUSH |
                                      (ctx->BlkReadOnly ? VIRTIO_BLK_F_RO : 0U);
                    ctx->BlkFeatHi  = VIRTIO_GUNYAH_MANDATORY_HI;
                    ctx->BlkEnabled = TRUE;
                    ConfigureBlkDevice(ctx, TRUE);
                } else {
                    fprintf(stderr, "[VIRTIO-BLK] ERROR: Rejecting invalid/unsupported VHDX '%s'\n", cfg->DiskPath);
                    CloseHandle(hf);
                }
            } else {
                CloseHandle(hf);
            }
        } else {
            fprintf(stderr, "[VIRTIO-BLK] ERROR: Cannot open disk '%s' (err=%lu)\n", cfg->DiskPath, GetLastError());
        }
    }

    if (cfg->VsockEnabled) {
        ctx->VsockCid          = (cfg->VsockGuestCid >= 3ULL) ? cfg->VsockGuestCid : WHP_VSOCK_DEFAULT_GUEST_CID;
        ctx->VsockAllowHostFwd = cfg->VsockAllowHostFwd;
        ctx->VsockEchoPort     = cfg->VsockEchoPort;
        ctx->VsockEnabled      = TRUE;
        SetupVsockHostBridges(ctx, cfg);
        ConfigureVsockDevice(ctx, TRUE);
    }

    ctx->ConsoleEnabled = cfg->ConsoleEnabled;
    if (cfg->ConsoleLogPath != NULL) {
        ctx->hConsoleLog = CreateFileA(cfg->ConsoleLogPath, GENERIC_WRITE, FILE_SHARE_READ,
                                       NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }

    return ctx;
}

WHP_VIRTIO_CTX *WhpVirtioCreateAndConfigureForMode(HANDLE hDev, BOOL reserveVdev11FirstPage) {
    char diskPath[MAX_PATH];
    char logPath[MAX_PATH];
    WHP_VIRTIO_CONFIG cfg;
    if (!WhpVirtioLoadConfigFromEnv(&cfg, diskPath, sizeof(diskPath), logPath, sizeof(logPath))) {
        return NULL;
    }
    cfg.ReserveVdev11FirstPage = reserveVdev11FirstPage;
    return WhpVirtioCreateAndConfigureEx(hDev, &cfg);
}

WHP_VIRTIO_CTX *WhpVirtioCreateAndConfigure(HANDLE hDev) {
    return WhpVirtioCreateAndConfigureForMode(hDev, FALSE);
}

BOOL WhpVirtioStartThreads(WHP_VIRTIO_CTX *ctx) {
    if (!ctx) return TRUE;
    if (ctx->BlkEnabled || ctx->VsockEnabled) {
        ctx->hVirtioThread = CreateThread(NULL, 0, VirtioWorkerThread, ctx, 0, NULL);
    }
    if (ctx->ConsoleEnabled || ctx->hConsoleLog != INVALID_HANDLE_VALUE) {
        ctx->hConsoleThread = CreateThread(NULL, 0, ConsoleWorkerThread, ctx, 0, NULL);
    }
    return TRUE;
}

void WhpVirtioStopAndDestroy(WHP_VIRTIO_CTX *ctx) {
    if (!ctx) return;
    InterlockedExchange(&ctx->StopFlag, 1);

    if (ctx->hVirtioThread) {
        WaitForSingleObject(ctx->hVirtioThread, INFINITE);
        CloseHandle(ctx->hVirtioThread);
        ctx->hVirtioThread = NULL;
    }
    if (ctx->hConsoleThread) {
        WaitForSingleObject(ctx->hConsoleThread, INFINITE);
        CloseHandle(ctx->hConsoleThread);
        ctx->hConsoleThread = NULL;
    }

    if (ctx->BlkEnabled || ctx->VsockEnabled || ctx->ConsoleBytes > 0ULL) {
        fprintf(stderr,
                "[VIRTIO STATS] BLK(fmt=%s, reads=%llu/%llu B, writes=%llu/%llu B, flushes=%llu, dynAlloc=%llu, resets=%llu, errs=%llu) "
                "VSOCK(resets=%llu, conns=%llu, tx=%llu/%llu B, rx=%llu/%llu B, errs=%llu) CONSOLE(bytes=%llu)\n",
                ctx->Vhdx.IsVhdx ? (ctx->Vhdx.IsFixed ? "vhdx-fixed" : "vhdx-dyn") : "raw",
                (unsigned long long)ctx->BlkReadOps, (unsigned long long)ctx->BlkBytesRead,
                (unsigned long long)ctx->BlkWriteOps, (unsigned long long)ctx->BlkBytesWritten,
                (unsigned long long)ctx->BlkFlushOps, (unsigned long long)ctx->Vhdx.DynamicBlocksAllocated,
                (unsigned long long)ctx->BlkResets, (unsigned long long)ctx->BlkErrors,
                (unsigned long long)ctx->VsockResets, (unsigned long long)ctx->VsockTotalConns,
                (unsigned long long)ctx->VsockTxPkts, (unsigned long long)ctx->VsockTxBytes,
                (unsigned long long)ctx->VsockRxPkts, (unsigned long long)ctx->VsockRxBytes,
                (unsigned long long)ctx->VsockErrors,
                (unsigned long long)ctx->ConsoleBytes);
        fflush(stderr);
    }

    TeardownVsockHostBridges(ctx);
    VhdxCleanup(&ctx->Vhdx);

    if (ctx->hDisk != INVALID_HANDLE_VALUE) {
        if (!ctx->BlkReadOnly) (VOID)FlushFileBuffers(ctx->hDisk);
        CloseHandle(ctx->hDisk);
        ctx->hDisk = INVALID_HANDLE_VALUE;
    }
    if (ctx->hConsoleLog != INVALID_HANDLE_VALUE) {
        CloseHandle(ctx->hConsoleLog);
        ctx->hConsoleLog = INVALID_HANDLE_VALUE;
    }
    if (ctx->hConDev != INVALID_HANDLE_VALUE && ctx->hConDev != NULL) {
        CloseHandle(ctx->hConDev);
        ctx->hConDev = INVALID_HANDLE_VALUE;
    }
    if (ctx->OwnsDevHandle && ctx->hDev != INVALID_HANDLE_VALUE && ctx->hDev != NULL) {
        CloseHandle(ctx->hDev);
        ctx->hDev = INVALID_HANDLE_VALUE;
    }
    if (ctx->ScratchIo)    HeapFree(GetProcessHeap(), 0, ctx->ScratchIo);
    if (ctx->ScratchPkt)   HeapFree(GetProcessHeap(), 0, ctx->ScratchPkt);
    if (ctx->VsockScratch) HeapFree(GetProcessHeap(), 0, ctx->VsockScratch);
    HeapFree(GetProcessHeap(), 0, ctx);
}
