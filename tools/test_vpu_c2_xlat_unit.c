/*
 * test_vpu_c2_xlat_unit.c — Host ASan/UBSan unit tests for tools/vpu_c2_xlat/vpu_c2_xlat.c
 *
 * Build & run:
 *   clang -fsanitize=address,undefined -Wall -Wextra -Werror -DXLAT_HOST_TEST \
 *       tools/test_vpu_c2_xlat_unit.c -o /tmp/test_vpu_xlat && /tmp/test_vpu_xlat
 */
#include <assert.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Include translator directly so we can inspect XLAT_CTX / XLAT_SESSION state */
#include "vpu_c2_xlat/vpu_c2_xlat.c"

/* ============================================================================
 * Host mocks for qcdxkm8480.sys externs
 * ============================================================================ */
#define MOCK_SB_IOVA 0xDF0620C0U
#define MAX_CAP_PKTS 256
#define MAX_CAP_LOGS 256

typedef struct {
    u32 sessId;
    u32 type;
    u32 flags;
    u32 payloadInfo;
    u32 port;
    u32 packetId;
    u32 payloadSize;
    u8  payload[192];
} CAP_PKT;

typedef struct {
    u32 len;
    u8  data[512];
} RX_ITEM;

static CAP_PKT gTxPkts[MAX_CAP_PKTS];
static u32     gTxCount = 0;

static RX_ITEM gRxQueue[64];
static u32     gRxHead = 0;
static u32     gRxTail = 0;

static char    gLogs[MAX_CAP_LOGS][256];
static u32     gLogCount = 0;

static _Alignas(8) u8 gMockEngine[0x7200];
static _Alignas(8) u8 gMockSubEngine[0x1000];
static _Alignas(8) u8 gMockSubEngineEnc[0x1000];
static _Alignas(8) u8 gMockEngineCfg[0x80];
static _Alignas(8) u8 gMockKmdSession[0x8000];
static _Alignas(8) u8 gMockSeqHdrBuf[0x400];

static void mock_bind_seqhdr_session(u32 dxvaSessId, u32 useOneBased, u32 seqIova, u32 seqSz) {
    memset(gMockEngineCfg, 0, sizeof(gMockEngineCfg));
    memset(gMockKmdSession, 0, sizeof(gMockKmdSession));
    memset(gMockSeqHdrBuf, 0, sizeof(gMockSeqHdrBuf));
    *(u32 *)(gMockEngineCfg + 0x58U) = useOneBased ? 1U : 0U;
    *(u8 **)(gMockEngine + 0x67E0U) = gMockEngineCfg;
    u32 idx = useOneBased ? (dxvaSessId - 1U) : dxvaSessId;
    *(u8 **)(gMockEngine + 0x220U + (u64)idx * 0x30U) = gMockKmdSession;
    *(u32 *)(gMockKmdSession + 0x7D84U) = seqSz;
    *(u32 *)(gMockKmdSession + 0x7D8CU) = seqIova;
    *(u8 **)(gMockKmdSession + 0x7D90U) = gMockSeqHdrBuf;
}
static _Alignas(8) u8 gMockSyncTable[64 * 0x30];
static _Alignas(8) u8 gMockSyncTableEnc[64 * 0x30];
static u32            gMockDxkmToken = 0xD7CA1100U;
static u32            gMockDxkmTokenEnc = 0xE7CA1100U;
static u32            gDirectNotifyCalls = 0;
static u32            gDirectNotifyCallsEnc = 0;
static u32            gLastDirectFence = 0;
static u32            gLastDirectFenceEnc = 0;
static u32            gLastDirectRes0 = 0;
static u32            gLastDirectRes1 = 0;
static u32            gLastDirectRes4 = 0;
static u32            gLastDirectRes5 = 0;
static u32            gLastNeedIntr = 0;
static _Alignas(8) u8 gMockSyncBuf[0x1000];

static NTSTATUS mock_DxkmNotifyInterruptFromSubEngine(void *hDxkm, void *pResults80) {
    assert(pResults80 != NULL);
    const u32 *r = (const u32 *)pResults80;
    if (hDxkm == (void *)&gMockDxkmTokenEnc) {
        gDirectNotifyCallsEnc++;
        gLastDirectFenceEnc = r[2];
        return STATUS_SUCCESS;
    }
    assert(hDxkm == (void *)&gMockDxkmToken);
    gDirectNotifyCalls++;
    gLastDirectRes0  = r[0];
    gLastDirectRes1  = r[1];
    gLastDirectFence = r[2];
    gLastDirectRes4  = r[4];
    gLastDirectRes5  = r[5];
    return STATUS_SUCCESS;
}
static _Alignas(8) u8 gMockCmdQueue[0x100];
static _Alignas(8) u8 gMockMsgQueue[0x100];
static _Alignas(8) u8 gMockQueueBufVA[0x100];
static XLAT_CTX       gMockCtxStorage;

#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
#define MOCK_STAGE_IOVA   0xC0000000U
#define MOCK_FGPOOL_IOVA  0xC4000000U
#define MOCK_PIXPOOL_IOVA 0xE0000000U
static _Alignas(16) u8 gMockStageBuf[STAGE_BUF_SIZE];
static _Alignas(8)  u8 gMockVcmVtbl[0x80];
static _Alignas(8)  u8 gMockDomList[0x100];
static _Alignas(8)  u8 gMockPixMdl[0x40];
static u32 gMockVcmAllocCalls = 0;
static u32 gMockVcmReserveCalls = 0;
static u32 gMockVcmFreeCalls = 0;

static u8 mock_KeGetCurrentIrql(void) {
    return 0U;
}

static void *mock_MmMapLockedPagesSpecifyCache(void *Mdl, u8 AccessMode, u32 CacheType,
                                               void *RequestedAddr, u32 BugCheck, u32 Priority) {
    (void)AccessMode; (void)CacheType; (void)RequestedAddr; (void)BugCheck; (void)Priority;
    if (!Mdl) return NULL;
    u8 *m = (u8 *)Mdl;
    *(u16 *)(m + 0x0AU) |= 0x0001U;
    return *(void **)(m + 0x18U);
}

static void *mock_MmAllocatePagesForMdlEx(u64 LowAddr, u64 HighAddr, u64 SkipBytes,
                                          u64 TotalBytes, u32 CacheType, u32 Flags) {
    (void)LowAddr; (void)HighAddr; (void)SkipBytes; (void)CacheType; (void)Flags;
    if (TotalBytes == 0ULL) return NULL;
    memset(gMockPixMdl, 0, sizeof(gMockPixMdl));
    *(u32 *)(gMockPixMdl + 0x28U) = (u32)TotalBytes;
    return gMockPixMdl;
}

static NTSTATUS mock_VedVcmAlloc(void *pEngine, void *pAlloc, u32 nAllocLen, u32 nAlign,
                                 u32 engAddr, u32 bReserveAt, u32 bKmReq) {
    (void)pEngine; (void)nAlign; (void)engAddr; (void)bReserveAt;
    gMockVcmAllocCalls++;
    if (!pAlloc) return STATUS_UNSUCCESSFUL;
    u8 *a = (u8 *)pAlloc;
    if (bKmReq) {
        assert(nAllocLen <= sizeof(gMockStageBuf));
        *(u32 *)(a + 0x0CU) = MOCK_STAGE_IOVA;
        *(u8 **)(a + 0x10U) = gMockStageBuf;
    } else {
        *(u32 *)(a + 0x0CU) = MOCK_FGPOOL_IOVA;
        *(u8 **)(a + 0x10U) = NULL;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS mock_VedVcmFree(void *pEngine, void *pVcmHandle) {
    (void)pEngine; (void)pVcmHandle;
    gMockVcmFreeCalls++;
    return STATUS_SUCCESS;
}

static NTSTATUS mock_VedVcmReserve(void *pEngine, u32 nAllocLen, u32 nAlignLog2, void *pReserved,
                                   void **ppVcmHandle, u32 engineAddr, u32 bReserveAt, u32 bAutoRes,
                                   u32 cbDomainType) {
    (void)pEngine; (void)nAlignLog2; (void)pReserved; (void)engineAddr; (void)bReserveAt; (void)bAutoRes;
    gMockVcmReserveCalls++;
    if (!ppVcmHandle || !*ppVcmHandle || nAllocLen == 0U) return STATUS_UNSUCCESSFUL;
    u8 *a = (u8 *)(*ppVcmHandle);
    *(u32 *)(a + 0x04U) = nAllocLen;
    *(u32 *)(a + 0x0CU) = (cbDomainType == 1U) ? MOCK_PIXPOOL_IOVA : MOCK_FGPOOL_IOVA;
    *(u32 *)(a + 0x5CU) = (cbDomainType == 1U) ? 1U : 0U;
    return STATUS_SUCCESS;
}

static NTSTATUS mock_VedVcmMapMemory(void *pEngine, void *pVcmHandle, void *pMdl) {
    (void)pEngine; (void)pVcmHandle; (void)pMdl;
    return STATUS_SUCCESS;
}

static NTSTATUS mock_VedVcmUnMapMemory(void *pEngine, void *pVcmHandle) {
    (void)pEngine; (void)pVcmHandle;
    return STATUS_SUCCESS;
}
#endif

static void *mock_ExAllocatePool2(u64 Flags, u64 NumberOfBytes, u32 Tag) {
    (void)Flags;
    (void)Tag;
    assert(NumberOfBytes <= sizeof(gMockCtxStorage));
    return &gMockCtxStorage;
}

static void mock_KeInitializeSpinLock(u64 *Lock) {
    *Lock = 0;
}

static u8 mock_KeAcquireSpinLockRaiseToDpc(u64 *Lock) {
    *Lock = 1;
    return 0;
}

static void mock_KeReleaseSpinLock(u64 *Lock, u8 OldIrql) {
    (void)OldIrql;
    *Lock = 0;
}

volatile PFN_ExAllocatePool2             IAT_ExAllocatePool2             = mock_ExAllocatePool2;
volatile PFN_KeInitializeSpinLock        IAT_KeInitializeSpinLock        = mock_KeInitializeSpinLock;
volatile PFN_KeAcquireSpinLockRaiseToDpc IAT_KeAcquireSpinLockRaiseToDpc = mock_KeAcquireSpinLockRaiseToDpc;
volatile PFN_KeReleaseSpinLock           IAT_KeReleaseSpinLock           = mock_KeReleaseSpinLock;
volatile PFN_DbgPrintEx                  IAT_DbgPrintEx                  = NULL;
volatile PFN_KeQueryPerformanceCounter   IAT_KeQueryPerformanceCounter   = NULL;
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
volatile PFN_KeGetCurrentIrql            IAT_KeGetCurrentIrql            = mock_KeGetCurrentIrql;
volatile PFN_MmMapLockedPagesSpecifyCache IAT_MmMapLockedPagesSpecifyCache = mock_MmMapLockedPagesSpecifyCache;
volatile PFN_MmAllocatePagesForMdlEx     IAT_MmAllocatePagesForMdlEx     = mock_MmAllocatePagesForMdlEx;
#endif

volatile XLAT_CRT_SLOT gXlatSlot = { .Magic = 0x3258504EU, .Version = 2U };

void DxkmWppLog(const char *Fmt, u64 A1, u64 A2, u64 A3, u64 A4) {
    if (gLogCount < MAX_CAP_LOGS) {
        /* Format safely without compiler format-nonliteral warning */
        snprintf(gLogs[gLogCount], sizeof(gLogs[gLogCount]),
                 "%s | a1=0x%llx a2=0x%llx a3=0x%llx a4=0x%llx",
                 Fmt, (unsigned long long)A1, (unsigned long long)A2,
                 (unsigned long long)A3, (unsigned long long)A4);
        gLogCount++;
    }
}

NTSTATUS OrigWriteTramp(void *pQueue, void *pQueueBufVA, void *pPacket, u32 *pOutNeedIntr, void *pEngine) {
    (void)pQueue;
    (void)pQueueBufVA;
    (void)pEngine;
    if (pOutNeedIntr) *pOutNeedIntr = 1U;
    const HFI_HDR *hdr = (const HFI_HDR *)pPacket;
    u32 off = (u32)sizeof(HFI_HDR);
    for (u32 i = 0; i < hdr->num_packets && off + sizeof(HFI_PKT) <= hdr->size; i++) {
        const HFI_PKT *pkt = (const HFI_PKT *)((const u8 *)pPacket + off);
        if (pkt->size < sizeof(HFI_PKT) || off + pkt->size > hdr->size) break;
        if (gTxCount < MAX_CAP_PKTS) {
            CAP_PKT *c = &gTxPkts[gTxCount++];
            memset(c, 0, sizeof(*c));
            c->sessId      = hdr->session_id;
            c->type        = pkt->type;
            c->flags       = pkt->flags;
            c->payloadInfo = pkt->payload_info;
            c->port        = pkt->port;
            c->packetId    = pkt->packet_id;
            c->payloadSize = pkt->size - (u32)sizeof(HFI_PKT);
            u32 cp = c->payloadSize < sizeof(c->payload) ? c->payloadSize : (u32)sizeof(c->payload);
            if (cp > 0) memcpy(c->payload, (const u8 *)pkt + sizeof(HFI_PKT), cp);
        }
        off += pkt->size;
    }
    return STATUS_SUCCESS;
}

NTSTATUS OrigReadTramp(void *pQueue, void *pQueueBufVA, void *pOutBuf, u32 MaxDwords, u32 *pOutPending, void *pEngine) {
    (void)pQueue;
    (void)pQueueBufVA;
    (void)pEngine;
    if (gRxHead == gRxTail) {
        if (pOutPending) *pOutPending = 0U;
        return STATUS_UNSUCCESSFUL;
    }
    RX_ITEM *it = &gRxQueue[gRxHead & 63U];
    gRxHead++;
    u32 maxBytes = MaxDwords * 4U;
    u32 cp = it->len < maxBytes ? it->len : maxBytes;
    memcpy(pOutBuf, it->data, cp);
    if (pOutPending) *pOutPending = (gRxHead != gRxTail) ? 1U : 0U;
    return STATUS_SUCCESS;
}

/* ============================================================================
 * Helpers to construct DXVA TX packets & C2 RX packets
 * ============================================================================ */
static void reset_env(void) {
    memset(gTxPkts, 0, sizeof(gTxPkts));
    gTxCount = 0;
    memset(gRxQueue, 0, sizeof(gRxQueue));
    gRxHead = gRxTail = 0;
    memset(gLogs, 0, sizeof(gLogs));
    gLogCount = 0;
    memset(gMockEngine, 0, sizeof(gMockEngine));
    memset(gMockSubEngine, 0, sizeof(gMockSubEngine));
    memset(gMockSubEngineEnc, 0, sizeof(gMockSubEngineEnc));
    memset(gMockSyncTable, 0, sizeof(gMockSyncTable));
    memset(gMockSyncTableEnc, 0, sizeof(gMockSyncTableEnc));
    gDirectNotifyCalls = 0;
    gDirectNotifyCallsEnc = 0;
    gLastDirectFence = 0;
    gLastDirectFenceEnc = 0;
    gLastDirectRes0 = 0;
    gLastDirectRes1 = 0;
    gLastNeedIntr = 0;
    memset(gMockSyncBuf, 0, sizeof(gMockSyncBuf));
    memset(gMockCmdQueue, 0, sizeof(gMockCmdQueue));
    memset(gMockMsgQueue, 0, sizeof(gMockMsgQueue));
    memset(&gMockCtxStorage, 0, sizeof(gMockCtxStorage));

    *(void **)(gMockEngine + 0xF0)  = gMockMsgQueue;
    *(u32 *)(gMockEngine + 0x1C4)   = MOCK_SB_IOVA;
    *(u8 **)(gMockEngine + 0x1C8)   = gMockSyncBuf;

#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
    memset(gMockVcmVtbl, 0, sizeof(gMockVcmVtbl));
    memset(gMockDomList, 0, sizeof(gMockDomList));
    memset(gMockStageBuf, 0, 4096);
    gMockVcmAllocCalls   = 0;
    gMockVcmReserveCalls = 0;
    gMockVcmFreeCalls    = 0;
    *(u32 *)(gMockDomList + 0x00U)                   = 2U; /* CB_1940 (idx 0) + CB_1947 (idx 1) */
    *(u32 *)(gMockDomList + 0x10U + 0x04U)           = 0U; /* dom0Type = 0 (NON_SECURE) */
    *(u32 *)(gMockDomList + 0x10U + 0x48U + 0x04U)   = 1U; /* pxlDomType = 1 (NON_SECURE_PIXEL) */
    *(void **)(gMockEngine + 0xB8U)                  = gMockDomList;
    *(PFN_VedVcmAlloc *)(gMockVcmVtbl + 0x38U)       = mock_VedVcmAlloc;
    *(PFN_VedVcmFree *)(gMockVcmVtbl + 0x48U)        = mock_VedVcmFree;
    *(PFN_VedVcmReserve *)(gMockVcmVtbl + 0x50U)     = mock_VedVcmReserve;
    *(PFN_VedVcmMapMemory *)(gMockVcmVtbl + 0x60U)   = mock_VedVcmMapMemory;
    *(PFN_VedVcmUnMapMemory *)(gMockVcmVtbl + 0x68U) = mock_VedVcmUnMapMemory;
    *(void **)(gMockEngine + 0x6D20U)                = gMockVcmVtbl;
#endif

    memset((void *)&gXlatSlot, 0, sizeof(gXlatSlot));
    gXlatSlot.Magic   = 0x3258504EU;
    gXlatSlot.Version = 2U;

    /* Complete HFI_CMD_INIT handshake so ctx->SysInited == 1 (matches live VPU boot) */
    {
        _Alignas(8) u8 initPkt[sizeof(HFI_HDR) + sizeof(HFI_PKT) + 4U];
        memset(initPkt, 0, sizeof(initPkt));
        HFI_HDR *ih = (HFI_HDR *)initPkt;
        HFI_PKT *ip = (HFI_PKT *)(initPkt + sizeof(HFI_HDR));
        ih->size = (u32)sizeof(initPkt);
        ih->session_id = 0U;
        ih->num_packets = 1U;
        ip->size = (u32)(sizeof(HFI_PKT) + 4U);
        ip->type = HFI_CMD_INIT;
        *(u32 *)(initPkt + sizeof(HFI_HDR) + sizeof(HFI_PKT)) = 2U;
        u32 ni = 0U;
        assert(XlatOnWrite(gMockCmdQueue, gMockQueueBufVA, initPkt, &ni, gMockEngine) == STATUS_SUCCESS);
        ip->flags = 1U; /* SUCCESS */
        RX_ITEM *it = &gRxQueue[gRxTail & 63U];
        it->len = (u32)sizeof(initPkt);
        memcpy(it->data, initPkt, sizeof(initPkt));
        gRxTail++;
        _Alignas(8) u8 rxTmp[256];
        u32 pend = 0U;
        assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxTmp, sizeof(rxTmp) / 4U, &pend, gMockEngine) == STATUS_SUCCESS);
        gTxCount = 0;
        gLogCount = 0;
    }
}

static void clear_tx(void) {
    gTxCount = 0;
}

static void send_dxva_pkt(u32 pktType, const void *pl, u32 plSize) {
    _Alignas(8) u8 buf[2048];
    assert(sizeof(HFI_HDR) + sizeof(HFI_PKT) + plSize <= sizeof(buf));
    memset(buf, 0, sizeof(HFI_HDR) + sizeof(HFI_PKT) + plSize);
    HFI_HDR *h = (HFI_HDR *)buf;
    HFI_PKT *p = (HFI_PKT *)(buf + sizeof(HFI_HDR));
    h->size        = (u32)(sizeof(HFI_HDR) + sizeof(HFI_PKT) + plSize);
    h->session_id  = 1U; /* non-zero so XlatIsSystemInit returns 0 */
    h->num_packets = 1U;
    p->size        = (u32)(sizeof(HFI_PKT) + plSize);
    p->type        = pktType;
    if (pl && plSize > 0) memcpy(buf + sizeof(HFI_HDR) + sizeof(HFI_PKT), pl, plSize);
    u32 needIntr = 0;
    NTSTATUS st = XlatOnWrite(gMockCmdQueue, gMockQueueBufVA, buf, &needIntr, gMockEngine);
    assert(st == STATUS_SUCCESS);
    gLastNeedIntr = needIntr;
}

static void push_c2_rx_hdr(const void *hdrBuf, u32 totalSize) {
    assert(totalSize <= sizeof(gRxQueue[0].data));
    assert((gRxTail - gRxHead) < 64U);
    RX_ITEM *it = &gRxQueue[gRxTail & 63U];
    it->len = totalSize;
    memcpy(it->data, hdrBuf, totalSize);
    gRxTail++;
}

static void push_c2_rx_one(u32 c2SessId, u32 pktType, u32 flags, u32 port, const void *pl, u32 plSize) {
    _Alignas(8) u8 buf[512];
    u32 total = (u32)(sizeof(HFI_HDR) + sizeof(HFI_PKT) + plSize);
    assert(total <= sizeof(buf));
    memset(buf, 0, total);
    HFI_HDR *h = (HFI_HDR *)buf;
    HFI_PKT *p = (HFI_PKT *)(buf + sizeof(HFI_HDR));
    h->size        = total;
    h->session_id  = c2SessId;
    h->num_packets = 1U;
    p->size        = (u32)(sizeof(HFI_PKT) + plSize);
    p->type        = pktType;
    p->flags       = flags;
    p->port        = port;
    if (pl && plSize > 0) memcpy(buf + sizeof(HFI_HDR) + sizeof(HFI_PKT), pl, plSize);
    push_c2_rx_hdr(buf, total);
}

static NTSTATUS drain_rx(u8 *outBuf, u32 outBytes) {
    u32 pending = 0;
    return XlatOnRead(gMockMsgQueue, gMockQueueBufVA, outBuf, outBytes / 4U, &pending, gMockEngine);
}

static void dxva_create_session(u32 dxvaId, u32 codec) {
    u32 pl[2] = { dxvaId, codec };
    send_dxva_pkt(DXVA_CMD_CREATE_SESSION, pl, sizeof(pl));
    /* Complete HFI_CMD_OPEN from Xtensa */
    push_c2_rx_one(0x20000U + dxvaId, HFI_CMD_OPEN, 1U, HFI_PORT_NONE, NULL, 0U);
    _Alignas(8) u8 out[256];
    NTSTATUS st = drain_rx(out, sizeof(out));
    assert(st == STATUS_SUCCESS);
    const HFI_PKT *rp = (const HFI_PKT *)(out + sizeof(HFI_HDR));
    assert(rp->type == DXVA_CMD_CREATE_SESSION);
}

static void dxva_set_dpb(u32 dxvaId, u32 count, u32 bufSize, u32 baseIova) {
    _Alignas(8) u8 pl[0x30 + 32 * 0x18];
    u32 sz = 0x30U + count * 0x18U;
    memset(pl, 0, sz);
    *(u32 *)(pl + 0x08) = dxvaId;
    *(u32 *)(pl + 0x0C) = 2U;
    *(u32 *)(pl + 0x10) = bufSize;
    *(u32 *)(pl + 0x2C) = count;
    for (u32 i = 0; i < count; i++) {
        *(u32 *)(pl + 0x30U + i * 0x18U) = baseIova + i * 0x200000U;
    }
    send_dxva_pkt(DXVA_CMD_SET_BUFFERS_V2, pl, sz);
}

static void dxva_set_single_buf(u32 dxvaId, u32 eBufType, u32 iova, u32 bufSize) {
    _Alignas(8) u8 pl[0x48];
    memset(pl, 0, sizeof(pl));
    *(u32 *)(pl + 0x08) = dxvaId;
    *(u32 *)(pl + 0x0C) = eBufType;
    *(u32 *)(pl + 0x10) = bufSize;
    *(u32 *)(pl + 0x2C) = 1U;
    *(u32 *)(pl + 0x30) = iova;
    send_dxva_pkt(DXVA_CMD_SET_BUFFERS_V2, pl, sizeof(pl));
}

static void dxva_decode_vp9(u32 dxvaId, u32 w, u32 h, u32 bdMinus8, u32 profile,
                            u32 showFrame, u32 dpbIdx, u32 inIova, u32 filledLen) {
    _Alignas(8) u8 pl[0x140];
    memset(pl, 0, sizeof(pl));
    *(u32 *)(pl + 0x08) = dxvaId;
    u8 *pp = pl + 0x0C;
    pp[0x00] = (u8)(dpbIdx & 0x7FU);
    pp[0x01] = (u8)(profile & 3U);
    *(u16 *)(pp + 0x02) = (u16)((showFrame & 1U) << 1);
    *(u32 *)(pp + 0x04) = w;
    *(u32 *)(pp + 0x08) = h;
    pp[0x0C] = (u8)bdMinus8;
    *(u32 *)(pl + 0x12C) = inIova;
    *(u32 *)(pl + 0x130) = (filledLen + 0xFFFU) & ~0xFFFU;
    *(u32 *)(pl + 0x134) = filledLen;
    *(u32 *)(pl + 0x138) = 0U;
    send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, pl, sizeof(pl));
}

static void dxva_decode_h264(u32 dxvaId, u32 w, u32 h, u32 dpbIdx, u32 inIova, u32 filledLen) {
    _Alignas(8) u8 pl[0x120];
    memset(pl, 0, sizeof(pl));
    *(u32 *)(pl + 0x08) = dxvaId;
    DXVA_H264_PP *pp = (DXVA_H264_PP *)(pl + 0x10);
    pp->wFrameWidthInMbsMinus1  = (u16)((w / 16U) - 1U);
    pp->wFrameHeightInMbsMinus1 = (u16)((h / 16U) - 1U);
    pp->CurrPic                 = (u8)(dpbIdx & 0x7FU);
    pp->num_ref_frames          = 4U;
    pp->wBitFields              = (u16)((1U << 4) | (1U << 12) | (1U << 13)); /* 4:2:0, frame_mbs_only, 8x8 */
    pp->entropy_coding_mode_flag = 1U;
    pp->direct_8x8_inference_flag = 1U;
    *(u32 *)(pl + 0x100) = inIova;
    *(u32 *)(pl + 0x104) = (filledLen + 0xFFFU) & ~0xFFFU;
    *(u32 *)(pl + 0x108) = filledLen;
    *(u32 *)(pl + 0x10C) = 0U;
    send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, pl, sizeof(pl));
}

static void dxva_close_fence(u32 fenceId, u32 uniqueSync, u32 syncIova) {
    u32 pl[4] = { 0U, fenceId, uniqueSync, syncIova };
    send_dxva_pkt(DXVA_CMD_CLOSE_FENCE_V2, pl, sizeof(pl));
}

static void push_ipsc(u32 c2SessId, u32 w, u32 h, u32 bd, u32 minOut) {
    _Alignas(8) u8 buf[512];
    memset(buf, 0, sizeof(buf));
    HFI_HDR *hdr = (HFI_HDR *)buf;
    hdr->session_id = c2SessId;
    u32 off = (u32)sizeof(HFI_HDR);
    u32 nPkts = 0;

    /* Helper macro to append property packet */
    #define ADD_U32(t, val) do { \
        HFI_PKT *_p = (HFI_PKT *)(buf + off); \
        _p->size = (u32)(sizeof(HFI_PKT) + 4U); \
        _p->type = (t); \
        _p->port = HFI_PORT_BITSTREAM; \
        *(u32 *)(buf + off + sizeof(HFI_PKT)) = (val); \
        off += _p->size; \
        nPkts++; \
    } while (0)

    ADD_U32(HFI_PROP_BITSTREAM_RESOLUTION, (w << 16) | (h & 0xFFFFU));
    ADD_U32(HFI_PROP_LUMA_CHROMA_BIT_DEPTH, (bd << 16) | bd);
    ADD_U32(HFI_PROP_BUFFER_FW_MIN_OUT_CNT, minOut);
    {
        HFI_PKT *p = (HFI_PKT *)(buf + off);
        p->size = (u32)sizeof(HFI_PKT);
        p->type = HFI_CMD_SETTINGS_CHANGE;
        p->port = HFI_PORT_BITSTREAM;
        off += p->size;
        nPkts++;
    }
    #undef ADD_U32

    hdr->size        = off;
    hdr->num_packets = nPkts;
    push_c2_rx_hdr(buf, off);
}

static void push_buf_done_addr(u32 c2SessId, u32 port, u32 bufType, u32 idx,
                               u64 baseAddr, u32 addrOff, u32 dataSize, u64 ts, u32 flags) {
    HFI_BUF b;
    memset(&b, 0, sizeof(b));
    b.type         = bufType;
    b.index        = idx;
    b.base_address = baseAddr;
    b.addr_offset  = addrOff;
    b.data_size    = dataSize;
    b.timestamp    = ts;
    b.flags        = flags;
    push_c2_rx_one(c2SessId, HFI_CMD_BUFFER, 1U, port, &b, sizeof(b));
}

static void push_buf_done(u32 c2SessId, u32 port, u32 bufType, u32 idx, u32 dataSize, u64 ts, u32 flags) {
    push_buf_done_addr(c2SessId, port, bufType, idx, 0ULL, 0U, dataSize, ts, flags);
}

static const CAP_PKT *find_tx_prop(u32 propType, u32 port) {
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == propType && gTxPkts[i].port == port) return &gTxPkts[i];
    }
    return NULL;
}

static const CAP_PKT *find_tx_buf(u32 bufType, u32 port, u32 *outCount) {
    const CAP_PKT *first = NULL;
    u32 cnt = 0;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_BUFFER && gTxPkts[i].port == port &&
            gTxPkts[i].payloadSize >= sizeof(HFI_BUF)) {
            const HFI_BUF *b = (const HFI_BUF *)gTxPkts[i].payload;
            if (b->type == bufType) {
                if (!first) first = &gTxPkts[i];
                cnt++;
            }
        }
    }
    if (outCount) *outCount = cnt;
    return first;
}

static u32 count_tx_buf_all_ports(u32 bufType) {
    u32 cnt = 0;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_BUFFER && gTxPkts[i].payloadSize >= sizeof(HFI_BUF)) {
            const HFI_BUF *b = (const HFI_BUF *)gTxPkts[i].payload;
            if (b->type == bufType) cnt++;
        }
    }
    return cnt;
}

static int logs_contain(const char *substr) {
    for (u32 i = 0; i < gLogCount; i++) {
        if (strstr(gLogs[i], substr) != NULL) return 1;
    }
    return 0;
}

/* ============================================================================
 * Test 1: VP9 internal buffer mapping & properties
 * ============================================================================ */
static void test_vp9_intbuf_mapping(void) {
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 12U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U,         0xD4000000U, 0x48000U);   /* Persist -> LINE */
    dxva_set_single_buf(1U, 6U,         0xD5000000U, 0x564000U);  /* Scratch1 -> BIN (uncarved) */
    dxva_set_single_buf(1U, 0x2000001U, 0xD6000000U, 0x8E0000U);  /* Bin -> PERSIST */
    dxva_set_single_buf(1U, 0x10U,      0xD7000000U, 0x10000U);   /* Scratch2 -> must NOT emit PARTIAL_DATA */

    clear_tx();
    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 1U, 0U, 0xD8000000U, 0x4000U);

    u32 cnt = 0;
    const CAP_PKT *pPers = find_tx_buf(HFI_BUFFER_PERSIST, HFI_PORT_NONE, &cnt);
    assert(pPers != NULL && cnt == 1U);
    const HFI_BUF *bPers = (const HFI_BUF *)pPers->payload;
    assert(bPers->base_address + bPers->addr_offset == 0xD6000000ULL);
    assert(bPers->buffer_size == 0x8E0000U);

    const CAP_PKT *pBin = find_tx_buf(HFI_BUFFER_BIN, HFI_PORT_BITSTREAM, &cnt);
    assert(pBin != NULL && cnt == 1U);
    const HFI_BUF *bBin = (const HFI_BUF *)pBin->payload;
    assert(bBin->base_address + bBin->addr_offset == 0xD5000000ULL);
    assert(bBin->buffer_size == 0x564000U);

    const CAP_PKT *pLine = find_tx_buf(HFI_BUFFER_LINE, HFI_PORT_BITSTREAM, &cnt);
    assert(pLine != NULL && cnt == 1U);
    const HFI_BUF *bLine = (const HFI_BUF *)pLine->payload;
    assert(bLine->base_address + bLine->addr_offset == 0xD4000000ULL);
    assert(bLine->buffer_size == 0x48000U);

    assert(count_tx_buf_all_ports(HFI_BUFFER_COMV) == 0U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_NON_COMV) == 0U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_PARTIAL_DATA) == 0U);

    u32 codecCfgCnt = 0;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_BUFFER && gTxPkts[i].payloadSize >= sizeof(HFI_BUF)) {
            const HFI_BUF *b = (const HFI_BUF *)gTxPkts[i].payload;
            if (b->flags & HFI_BUF_HOST_FLAG_CODEC_CONFIG) codecCfgCnt++;
        }
    }
    assert(codecCfgCnt == 0U);

    const CAP_PKT *pMinOut = find_tx_prop(HFI_PROP_BUFFER_FW_MIN_OUT_CNT, HFI_PORT_BITSTREAM);
    assert(pMinOut != NULL && pMinOut->payloadSize == 4U);
    assert(*(const u32 *)pMinOut->payload == 4U);

    const CAP_PKT *pLevel = find_tx_prop(HFI_PROP_LEVEL, HFI_PORT_BITSTREAM);
    assert(pLevel != NULL && pLevel->payloadSize == 4U);
    assert(*(const u32 *)pLevel->payload == 11U);

    printf("  [PASS] test_vp9_intbuf_mapping\n");
}

/* ============================================================================
 * Test 2: VP9 altref show_frame==0 fence waits for BS_DONE / NO_OUTPUT
 * ============================================================================ */
static void test_vp9_altref_show0_fence_waits_for_bs_done(void) {
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 12U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x48000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x564000U);
    dxva_set_single_buf(1U, 0x2000001U, 0xD6000000U, 0x8E0000U);

    /* Bring session to running state (State == 4) with an initial shown frame */
    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 1U, 0U, 0xD8000000U, 0x4000U);
    dxva_close_fence(0x1001U, 0x2001U, MOCK_SB_IOVA);
    push_ipsc(0x20001U, 1280U, 720U, 8U, 9U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 0x150000U, 1ULL, 0U);
    _Alignas(8) u8 rxOut[256];
    drain_rx(rxOut, sizeof(rxOut));

    volatile u32 *sb = (volatile u32 *)gMockSyncBuf;
    assert(sb[0] == 0x1001U && sb[2] == 0x2001U);

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];
    assert(s->State == 4U);
    assert(s->FenceHead == s->FenceTail);

    /* Now send altref show_frame==0 on dpbIdx=3 with NO prior shown frame in flight */
    memset(gMockSyncBuf, 0, 16);
    clear_tx();
    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 0U, 3U, 0xD8010000U, 0x2000U);
    u32 altSeq = s->FrameSeq;
    dxva_close_fence(0x2222U, 0x3333U, MOCK_SB_IOVA);

    /* SyncBuffer MUST NOT be written during XlatOnWrite */
    assert(sb[0] == 0U && sb[2] == 0U);

    /* HFI_BUFFER_RAW MUST be queued for dpbIdx=3, setting RawInFlightMask bit 3 */
    u32 rawCnt = 0;
    const CAP_PKT *pRaw = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pRaw != NULL && rawCnt == 1U);
    const HFI_BUF *bRaw = (const HFI_BUF *)pRaw->payload;
    assert(bRaw->index == 3U);
    assert(bRaw->base_address + bRaw->addr_offset == 0xD0000000ULL + 3ULL * 0x200000ULL);
    assert((s->RawInFlightMask & (1U << 3)) != 0U);

    /* Feed HFI_BUFFER_BITSTREAM done: under v125 VP9 Unified DPB (PrivDpbActive=0, OPB_ENABLE=0),
     * VP9 hidden altref uses FENCE_WAIT_BS so BS_DONE completes the fence cleanly while VPU retains
     * RAW[3] in its DPB until later READONLY / RELEASE_DONE! */
    assert(s->PrivDpbActive == 0U);
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 2U, 0U, (u64)altSeq, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(sb[0] == 0x2222U && sb[2] == 0x3333U);
    assert(s->FenceHead == s->FenceTail);
    assert((s->RawInFlightMask & (1U << 3)) != 0U);
    assert(ctx->RawMismatchCount == 0U);

    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 3U, 0U, (u64)altSeq, HFI_BUF_FW_FLAG_READONLY);
    drain_rx(rxOut, sizeof(rxOut));
    assert((s->RawInFlightMask & (1U << 3)) == 0U);
    assert((s->RawReadOnlyMask & (1U << 3)) != 0U);

    /* Also verify standalone HFI_PROP_NO_OUTPUT completes a WAIT_RAW_ZERO / WAIT_BS fence */
    memset(gMockSyncBuf, 0, 16);
    clear_tx();
    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 0U, 4U, 0xD8020000U, 0x2000U);
    dxva_close_fence(0x4444U, 0x5555U, MOCK_SB_IOVA);
    assert(sb[0] == 0U && sb[2] == 0U);
    assert((s->RawInFlightMask & (1U << 4)) != 0U);

    push_c2_rx_one(0x20001U, HFI_PROP_NO_OUTPUT, 0U, HFI_PORT_BITSTREAM, NULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(sb[0] == 0x4444U && sb[2] == 0x5555U);
    assert(s->FenceHead == s->FenceTail);

    printf("  [PASS] test_vp9_altref_show0_fence_waits_for_bs_done\n");
}

/* ============================================================================
 * Test 3: RAW done with PSC_LAST (0x20000000) & NOSHOW (0x40) requeues without popping fence
 * ============================================================================ */
static void test_raw_noshow_and_psc_last_requeues_without_popping_fence(void) {
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 12U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x48000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x564000U);
    dxva_set_single_buf(1U, 0x2000001U, 0xD6000000U, 0x8E0000U);

    /* Bring session to running state with pending WAIT_RAW fence on dpbIdx=2 */
    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 1U, 2U, 0xD8000000U, 0x4000U);
    dxva_close_fence(0x7777U, 0x8888U, MOCK_SB_IOVA);
    push_ipsc(0x20001U, 1280U, 720U, 8U, 9U);
    _Alignas(8) u8 rxOut[512];
    drain_rx(rxOut, sizeof(rxOut));

    volatile u32 *sb = (volatile u32 *)gMockSyncBuf;
    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];
    assert(s->State == 4U);
    assert(sb[0] == 0U && sb[2] == 0U);
    assert((s->RawInFlightMask & (1U << 2)) != 0U);

    /* 1. PSC_LAST (0x20000000) with data_size==0 -> re-queue RAW, do NOT pop fence */
    clear_tx();
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 2U, 0U, 0ULL, 0x20000000U);
    drain_rx(rxOut, sizeof(rxOut));
    u32 rawCnt = 0;
    const CAP_PKT *pRaw = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pRaw != NULL && rawCnt == 1U);
    assert(((const HFI_BUF *)pRaw->payload)->index == 2U);
    assert(sb[0] == 0U && sb[2] == 0U);
    assert(s->FenceHead != s->FenceTail);
    assert((s->RawInFlightMask & (1U << 2)) != 0U);

    /* 2. VP9 altref show=0 (fl=0x10) & NOSHOW (fl=0x40) with data_size==0 ->
     *    do NOT pop WAIT_RAW fence and do NOT re-queue (preserving altref pixels in DPB[idx])! */
    clear_tx();
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 1U, 0U, 0ULL, 0x10U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 1U, 0U, 0ULL, 0x40U);
    drain_rx(rxOut, sizeof(rxOut));
    rawCnt = 0;
    find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(rawCnt == 0U);
    assert(sb[0] == 0U && sb[2] == 0U);
    assert(s->FenceHead != s->FenceTail);
    assert((s->RawInFlightMask & (1U << 2)) != 0U);

    /* 3. Real decoded RAW with data_size > 0 -> pops fence, writes SyncBuffer, clears RawInFlightMask bit 2 */
    clear_tx();
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 2U, 0x150000U, 1ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    rawCnt = 0;
    find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(rawCnt == 0U);
    assert(sb[0] == 0x7777U && sb[2] == 0x8888U);
    assert(s->FenceHead == s->FenceTail);
    assert((s->RawInFlightMask & (1U << 2)) == 0U);

    printf("  [PASS] test_raw_noshow_and_psc_last_requeues_without_popping_fence\n");
}

/* ============================================================================
 * Test 4: DXVA_CMD_SESSION_PROP_V2 (0x00011007) uncompressed format parsing
 * ============================================================================ */
static void test_session_prop_uncompressed_format_parsed(void) {
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 12U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x48000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x564000U);
    dxva_set_single_buf(1U, 0x2000001U, 0xD6000000U, 0x8E0000U);

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];

    /* Send 0x0002 (NV12 linear) */
    _Alignas(8) u8 propPl[0x34];
    memset(propPl, 0, sizeof(propPl));
    *(u32 *)(propPl + 0x08) = 1U;
    *(u32 *)(propPl + 0x20) = 0x1003U;
    *(u32 *)(propPl + 0x24) = 2U;
    *(u32 *)(propPl + 0x28) = 0x0002U;
    send_dxva_pkt(DXVA_CMD_SESSION_PROP_V2, propPl, sizeof(propPl));
    assert(s->DpbFmtCode == 0x0002U);
    assert(logs_contain("C2XLAT FMT:"));

    /* Send 0xC002 (TP10 UBWC) */
    gLogCount = 0;
    *(u32 *)(propPl + 0x28) = 0xC002U;
    send_dxva_pkt(DXVA_CMD_SESSION_PROP_V2, propPl, sizeof(propPl));
    assert(s->DpbFmtCode == 0xC002U);
    assert(logs_contain("C2XLAT FMT:"));

    /* Submit frame & trigger IPSC -> must select HFI_COLOR_FMT_TP10_UBWC (4) even with 8-bit bd */
    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 1U, 0U, 0xD8000000U, 0x4000U);
    clear_tx();
    push_ipsc(0x20001U, 1280U, 720U, 8U, 9U);
    _Alignas(8) u8 rxOut[512];
    drain_rx(rxOut, sizeof(rxOut));

    const CAP_PKT *pFmt = find_tx_prop(HFI_PROP_COLOR_FORMAT, HFI_PORT_RAW);
    assert(pFmt != NULL && pFmt->payloadSize == 4U);
    assert(*(const u32 *)pFmt->payload == HFI_COLOR_FMT_TP10_UBWC);

    /* Session 2 with 0x0002 -> selects HFI_COLOR_FMT_NV12_UBWC (2) */
    dxva_create_session(2U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(2U, 12U, 0x180000U, 0xE0000000U);
    dxva_set_single_buf(2U, 4U, 0xE4000000U, 0x48000U);
    dxva_set_single_buf(2U, 6U, 0xE5000000U, 0x564000U);
    dxva_set_single_buf(2U, 0x2000001U, 0xE6000000U, 0x8E0000U);
    *(u32 *)(propPl + 0x08) = 2U;
    *(u32 *)(propPl + 0x28) = 0x0002U;
    send_dxva_pkt(DXVA_CMD_SESSION_PROP_V2, propPl, sizeof(propPl));
    assert(ctx->Sess[1].DpbFmtCode == 0x0002U);
    dxva_decode_vp9(2U, 1280U, 720U, 0U, 0U, 1U, 0U, 0xE8000000U, 0x4000U);
    clear_tx();
    push_ipsc(0x20002U, 1280U, 720U, 8U, 9U);
    drain_rx(rxOut, sizeof(rxOut));
    pFmt = find_tx_prop(HFI_PROP_COLOR_FORMAT, HFI_PORT_RAW);
    assert(pFmt != NULL && pFmt->payloadSize == 4U);
    assert(*(const u32 *)pFmt->payload == HFI_COLOR_FMT_NV12_UBWC);

    printf("  [PASS] test_session_prop_uncompressed_format_parsed\n");
}

/* ============================================================================
 * Test 5: Dual-session fence attribution
 * ============================================================================ */
static void test_dual_session_fence_attribution(void) {
    reset_env();
    /* Open session 1 (dxvaId=1) and submit a decode frame */
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 12U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x48000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x564000U);
    dxva_set_single_buf(1U, 0x2000001U, 0xD6000000U, 0x8E0000U);
    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 1U, 0U, 0xD8000000U, 0x4000U);

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s1 = &ctx->Sess[0];
    assert(s1->PendingDecodeFrames > 0U);

    /* Open session 2 (dxvaId=2), switching ActiveSessIdx to 1 */
    dxva_create_session(2U, HFI_CODEC_DECODE_VP9);
    XLAT_SESSION *s2 = &ctx->Sess[1];
    assert(ctx->ActiveSessIdx == 1U);

    /* Send CloseActiveFenceV2 carrying session 1's syncIova */
    u32 s1SyncIova = MOCK_SB_IOVA + 0x40U;
    dxva_close_fence(0xA111U, 0xB222U, s1SyncIova);

    /* Decode fence MUST attach to session 1 (NOT session 2) */
    assert((s1->FenceTail - s1->FenceHead) == 1U);
    assert((s2->FenceTail - s2->FenceHead) == 0U);
    assert(s1->FenceId[0] == 0xA111U);
    volatile u32 *sb1 = (volatile u32 *)(gMockSyncBuf + 0x40U);
    assert(sb1[0] == 0U && sb1[2] == 0U);

    /* Complete session 1 IPSC + RAW_DONE -> writes session 1's SyncBuffer! */
    push_ipsc(0x20001U, 1280U, 720U, 8U, 9U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 0x150000U, 1ULL, 0U);
    _Alignas(8) u8 rxOut[256];
    drain_rx(rxOut, sizeof(rxOut));

    assert(sb1[0] == 0xA111U && sb1[2] == 0xB222U);
    assert(s1->FenceHead == s1->FenceTail);

    printf("  [PASS] test_dual_session_fence_attribution\n");
}

/* ============================================================================
 * Test 6: H.264 (AVC) regression test
 * ============================================================================ */
static void test_h264_regression(void) {
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_AVC);
    dxva_set_dpb(1U, 8U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x200000U); /* Persist */
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U); /* Scratch1 -> BIN */
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x400000U); /* Bin -> COMV/LINE */

    clear_tx();
    dxva_decode_h264(1U, 1280U, 720U, 0U, 0xD8000000U, 0x5000U);
    dxva_close_fence(0x1234U, 0x5678U, MOCK_SB_IOVA);

    /* Verify FW_MIN_OUT_CNT == 4 */
    const CAP_PKT *pMinOut = find_tx_prop(HFI_PROP_BUFFER_FW_MIN_OUT_CNT, HFI_PORT_BITSTREAM);
    assert(pMinOut != NULL && *(const u32 *)pMinOut->payload == 4U);

    /* Verify all 5 AVC internal buffers emitted */
    assert(count_tx_buf_all_ports(HFI_BUFFER_PERSIST) == 1U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_BIN) == 1U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_COMV) == 1U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_NON_COMV) == 1U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_LINE) == 1U);

    /* Verify CODEC_CONFIG SPS/PPS emitted */
    u32 cfgFound = 0;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_BUFFER && gTxPkts[i].port == HFI_PORT_BITSTREAM &&
            gTxPkts[i].payloadSize >= sizeof(HFI_BUF)) {
            const HFI_BUF *b = (const HFI_BUF *)gTxPkts[i].payload;
            if (b->type == HFI_BUFFER_BITSTREAM && (b->flags & HFI_BUF_HOST_FLAG_CODEC_CONFIG)) {
                cfgFound++;
                assert(b->data_size > 10U);
            }
        }
    }
    assert(cfgFound == 1U);
    /* Verify Annex-B SPS header in StageBuf (when HEVC/AV1 enabled) or SyncBuffer slot 0 (+0x740) */
    u32 spsFound = 0;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_BUFFER && gTxPkts[i].port == HFI_PORT_BITSTREAM &&
            gTxPkts[i].payloadSize >= sizeof(HFI_BUF)) {
            const HFI_BUF *b = (const HFI_BUF *)gTxPkts[i].payload;
            if (b->type == HFI_BUFFER_BITSTREAM && (b->flags & HFI_BUF_HOST_FLAG_CODEC_CONFIG)) {
                const u8 *p = NULL;
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                if (b->base_address >= MOCK_STAGE_IOVA && b->base_address < (u64)MOCK_STAGE_IOVA + STAGE_BUF_SIZE) {
                    p = gMockStageBuf + (u32)(b->base_address + b->addr_offset - MOCK_STAGE_IOVA);
                }
#endif
                if (!p) p = gMockSyncBuf + 0x740;
                assert(p[0] == 0x00 && p[1] == 0x00 && p[2] == 0x00 && p[3] == 0x01 && p[4] == 0x67);
                spsFound = 1U;
            }
        }
    }
    assert(spsFound == 1U);

    /* IPSC -> OPSC -> RAW_DONE -> SyncBuffer */
    clear_tx();
    push_ipsc(0x20001U, 1280U, 720U, 8U, 6U);
    _Alignas(8) u8 rxOut[256];
    drain_rx(rxOut, sizeof(rxOut));

    const CAP_PKT *pFmt = find_tx_prop(HFI_PROP_COLOR_FORMAT, HFI_PORT_RAW);
    assert(pFmt != NULL && *(const u32 *)pFmt->payload == HFI_COLOR_FMT_NV12_UBWC);
    u32 rawCnt = 0;
    const CAP_PKT *pRaw = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pRaw != NULL && rawCnt == 1U);
    assert(((const HFI_BUF *)pRaw->payload)->index == 0U);

    clear_tx();
    push_c2_rx_one(0x20001U, HFI_CMD_SETTINGS_CHANGE, 0U, HFI_PORT_RAW, NULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    u32 sawResumeRaw = 0;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_RESUME && gTxPkts[i].port == HFI_PORT_RAW) sawResumeRaw = 1;
    }
    assert(sawResumeRaw == 1U);

    volatile u32 *sb = (volatile u32 *)gMockSyncBuf;
    assert(sb[0] == 0U && sb[2] == 0U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 0x150000U, 1ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(sb[0] == 0x1234U && sb[2] == 0x5678U);

    printf("  [PASS] test_h264_regression\n");
}

/* ============================================================================
 * Test 7: Closing / deferred-close session sharing SyncBuffer must NOT steal
 * a newly opened session's control fence (H.264 RECYCLE_1..4 regression fix)
 * ============================================================================ */
static void test_closing_session_does_not_steal_ctrl_fence(void) {
    reset_env();
    /* Session 1 (dxvaId=1) starts decoding a frame using shared MOCK_SB_IOVA */
    dxva_create_session(1U, HFI_CODEC_DECODE_AVC);
    dxva_set_dpb(1U, 8U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x200000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x400000U);
    dxva_decode_h264(1U, 1280U, 720U, 0U, 0xD8000000U, 0x5000U);
    dxva_close_fence(0x1010U, 0x2020U, MOCK_SB_IOVA);

    /* SessionEnd on Session 1 while decode fence is still in flight -> immediate STOP (State=5)
     * so Session 1 never deadlocks on NO_OUTPUT AND still never steals Session 2's control fence! */
    u32 endPl[3] = { 12U, DXVA_CMD_SESSION_END_V2, 1U };
    send_dxva_pkt(DXVA_CMD_SESSION_END_V2, endPl, sizeof(endPl));

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s1 = &ctx->Sess[0];
    assert(s1->InUse == 1U && s1->State == 5U && s1->StopPendingMask == 1U);
    assert(s1->LastSyncBufIova == MOCK_SB_IOVA);

    /* Open Session 2 (dxvaId=2) -> ActiveSessIdx becomes 1 */
    dxva_create_session(2U, HFI_CODEC_DECODE_AVC);
    XLAT_SESSION *s2 = &ctx->Sess[1];
    assert(ctx->ActiveSessIdx == 1U);

    /* Windows sends control CloseActiveFenceV2 with the SAME shared MOCK_SB_IOVA */
    memset(gMockSyncBuf, 0, 16);
    dxva_close_fence(0xC111U, 0xD222U, MOCK_SB_IOVA);

    /* Control fence MUST attach to Session 2 (NOT stolen by Session 1!), and monotonic Node 3 barrier
     * holds 0xC111 behind Session 1's older 0x1010 until Session 1's HFI_CMD_CLOSE cascades BOTH cleanly! */
    volatile u32 *sb = (volatile u32 *)gMockSyncBuf;
    assert((s1->FenceTail - s1->FenceHead) == 1U);
    assert((s2->FenceTail - s2->FenceHead) == 1U);
    assert(s2->FenceId[s2->FenceHead & XLAT_FIFO_MASK] == 0xC111U);
    assert(s2->FenceWaitMode[s2->FenceHead & XLAT_FIFO_MASK] == FENCE_WAIT_CTRL);
    assert(sb[0] == 0U && sb[2] == 0U);

    /* Close Session 1 -> cascades 0x1010 then Session 2's 0xC111 in strict monotonic WDDM order! */
    push_c2_rx_one(0x20001U, HFI_CMD_CLOSE, 1U, HFI_PORT_NONE, NULL, 0U);
    _Alignas(8) u8 rxTmp[256];
    drain_rx(rxTmp, sizeof(rxTmp));
    assert(sb[0] == 0xC111U && sb[2] == 0xD222U);
    assert(s2->FenceHead == s2->FenceTail);
    assert(s1->InUse == 0U);

    /* Now close Session 2 cleanly (State == 5) and send trailing control fence -> XlatWriteSyncDirect */
    u32 endPl2[3] = { 12U, DXVA_CMD_SESSION_END_V2, 2U };
    send_dxva_pkt(DXVA_CMD_SESSION_END_V2, endPl2, sizeof(endPl2));
    assert(s2->State == 5U);
    memset(gMockSyncBuf, 0, 16);
    dxva_close_fence(0xE333U, 0xF444U, MOCK_SB_IOVA);
    assert(sb[0] == 0xE333U && sb[2] == 0xF444U);

    printf("  [PASS] test_closing_session_does_not_steal_ctrl_fence\n");
}

#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
static void mock_vcm_map_input_cb(u32 iova, u8 *data, u32 size, u32 cbIdx, u8 vcmOut[0x70], u8 mdlOut[0x30]) {
    memset(vcmOut, 0, 0x70);
    memset(mdlOut, 0, 0x30);
    *(u32 *)(vcmOut + 0x04U) = size;
    *(u32 *)(vcmOut + 0x0CU) = iova;
    *(u32 *)(vcmOut + 0x5CU) = cbIdx;
    *(u16 *)(mdlOut + 0x0AU) = 0x0000U; /* unmapped -> exercises IAT_MmMapLockedPagesSpecifyCache */
    *(void **)(mdlOut + 0x18U) = data;
    NTSTATUS st = XlatCallVcmMap(gMockEngine, vcmOut, mdlOut);
    assert(st == STATUS_SUCCESS);
}

static void mock_vcm_map_input(u32 iova, u8 *data, u32 size, u8 vcmOut[0x70], u8 mdlOut[0x30]) {
    mock_vcm_map_input_cb(iova, data, size, 0U, vcmOut, mdlOut);
}
#endif

#if XLAT_ENABLE_HEVC
/* ============================================================================
 * Test 8: HEVC buffer carving ([P14]), VPS/SPS/PPS, inline-RPS rewrite, & MAX_NUM_REORDER_FRAMES
 * ============================================================================ */
static void test_hevc_buffers_sps_and_inline_rps_rewrite(void) {
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_HEVC);
    dxva_set_dpb(1U, 12U, 0x180000U, 0xD0000000U);
    /* [P14]: Persist holds PERSIST(0xAE000) + NON_COMV(0xDF000 @ 720p) + LINE */
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x240000U); /* Persist */
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U); /* Scratch1 -> BIN (uncarved) */
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x300000U); /* Bin -> COMV (uncarved) */

    /* Minimal valid Annex-B HEVC IDR slice (NAL type 19 = 0x26 0x01):
     * first_slice=1(1), no_output_of_prior=0(1), pps_id=ue(0)='1'(1), slice_type=ue(2)='011'(3),
     * slice_qp_delta=se(0)='1'(1), byte_align='1'(1) => 0xAE + payload bytes */
    static u8 hevcRaw[64] = {
        0x00, 0x00, 0x00, 0x01, 0x26, 0x01,
        0xAE, 0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    };
    u8 vcmH[0x70], mdlH[0x30];
    mock_vcm_map_input(0xD8000000U, hevcRaw, sizeof(hevcRaw), vcmH, mdlH);

    _Alignas(8) u8 pl[0x120];
    memset(pl, 0, sizeof(pl));
    *(u32 *)(pl + 0x08) = 1U;
    u8 *pp = pl + 0x10;
    *(u16 *)(pp + 0x00) = 160U;    /* 1280 / 8 */
    *(u16 *)(pp + 0x02) = 90U;     /* 720 / 8 */
    *(u16 *)(pp + 0x04) = 0x4001U; /* chroma=4:2:0, 8-bit, log2_max_poc_lsb_minus4=4 */
    pp[0x06] = 0U;                 /* CurrPic = 0 */
    pp[0x07] = 4U;                 /* sps_max_dec_pic_buffering_minus1 */
    pp[0x08] = 0U;                 /* log2_min_luma_cb_minus3 (8) */
    pp[0x09] = 3U;                 /* log2_diff_max_min_luma_cb (64) */
    pp[0x0A] = 0U;                 /* log2_min_tb_minus2 (4) */
    pp[0x0B] = 3U;                 /* log2_diff_max_min_tb (32) */
    pp[0x0C] = 1U;
    pp[0x0D] = 1U;
    pp[0x0E] = 1U;                 /* num_short_term_ref_pic_sets */
    *(u32 *)(pp + 0x20) = 1U;      /* IdrPicFlag=1 */
    memset(pp + 0xDC, 0xFF, 24);   /* empty RefPicSetStCurrBefore/After/Lt */
    *(u32 *)(pl + 0x104) = 0xD8000000U;
    *(u32 *)(pl + 0x108) = 0x1000U;
    *(u32 *)(pl + 0x10C) = 16U;
    *(u32 *)(pl + 0x110) = 0U;

    clear_tx();
    send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, pl, sizeof(pl));
    dxva_close_fence(0x8001U, 0x9001U, MOCK_SB_IOVA);

    /* 1. Verify HEVC [P14] internal buffer layout */
    u32 cnt = 0;
    const CAP_PKT *pPers = find_tx_buf(HFI_BUFFER_PERSIST, HFI_PORT_NONE, &cnt);
    assert(pPers != NULL && cnt == 1U);
    assert(((const HFI_BUF *)pPers->payload)->base_address == 0xD4000000ULL);
    assert(((const HFI_BUF *)pPers->payload)->buffer_size == 0xAE000U);

    const CAP_PKT *pBin = find_tx_buf(HFI_BUFFER_BIN, HFI_PORT_BITSTREAM, &cnt);
    assert(pBin != NULL && cnt == 1U);
    assert(((const HFI_BUF *)pBin->payload)->base_address == 0xD5000000ULL);
    assert(((const HFI_BUF *)pBin->payload)->buffer_size == 0x400000U);

    const CAP_PKT *pComv = find_tx_buf(HFI_BUFFER_COMV, HFI_PORT_BITSTREAM, &cnt);
    assert(pComv != NULL && cnt == 1U);
    /* v134: 720p HEVC (numRef=4 -> comvCnt=8) requires 8*0xE1000+512 = 0x709000 > KMD 0x300000 -> auto-boosted from CB#13 FgPool! */
    assert(((const HFI_BUF *)pComv->payload)->base_address >= MOCK_FGPOOL_IOVA &&
           ((const HFI_BUF *)pComv->payload)->base_address < (u64)MOCK_FGPOOL_IOVA + FG_POOL_SIZE);
    assert(((const HFI_BUF *)pComv->payload)->buffer_size >= 0x709000U);

    const CAP_PKT *pNc = find_tx_buf(HFI_BUFFER_NON_COMV, HFI_PORT_BITSTREAM, &cnt);
    assert(pNc != NULL && cnt == 1U);
    assert(((const HFI_BUF *)pNc->payload)->base_address == 0xD40AE000ULL);
    assert(((const HFI_BUF *)pNc->payload)->buffer_size > 0U);

    const CAP_PKT *pLine = find_tx_buf(HFI_BUFFER_LINE, HFI_PORT_BITSTREAM, &cnt);
    assert(pLine != NULL && cnt == 1U);
    assert(((const HFI_BUF *)pLine->payload)->buffer_size > 0U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_PARTIAL_DATA) == 0U);

    /* 2. Verify COMV_BUFFER_COUNT & MAX_NUM_REORDER_FRAMES subscription on PORT_BITSTREAM */
    const CAP_PKT *pComvCnt = find_tx_prop(HFI_PROP_COMV_BUFFER_COUNT, HFI_PORT_BITSTREAM);
    assert(pComvCnt != NULL && *(const u32 *)pComvCnt->payload >= 1U);

    u32 sawMaxReorderSub = 0;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_SUBSCRIBE_MODE && gTxPkts[i].port == HFI_PORT_BITSTREAM) {
            const u32 *arr = (const u32 *)gTxPkts[i].payload;
            u32 n = gTxPkts[i].payloadSize / 4U;
            for (u32 j = 0; j < n; j++) {
                if (arr[j] == HFI_PROP_MAX_NUM_REORDER_FRAMES) sawMaxReorderSub = 1;
            }
        }
    }
    assert(sawMaxReorderSub == 1U);

    /* 3. Verify synthesized CODEC_CONFIG (VPS 0x40 + SPS 0x42 + PPS 0x44) & staged rewritten bitstream */
    u32 sawCfg = 0, sawFrameFromStage = 0;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_BUFFER && gTxPkts[i].port == HFI_PORT_BITSTREAM &&
            gTxPkts[i].payloadSize >= sizeof(HFI_BUF)) {
            const HFI_BUF *b = (const HFI_BUF *)gTxPkts[i].payload;
            if (b->type == HFI_BUFFER_BITSTREAM && (b->flags & HFI_BUF_HOST_FLAG_CODEC_CONFIG)) {
                sawCfg++;
                assert(b->data_size > 20U);
                assert(b->base_address >= MOCK_STAGE_IOVA &&
                       b->base_address < (u64)MOCK_STAGE_IOVA + STAGE_BUF_SIZE);
                u32 coff = (u32)(b->base_address + b->addr_offset - MOCK_STAGE_IOVA);
                assert(gMockStageBuf[coff] == 0x00 && gMockStageBuf[coff + 1] == 0x00 &&
                       gMockStageBuf[coff + 2] == 0x00 && gMockStageBuf[coff + 3] == 0x01 &&
                       gMockStageBuf[coff + 4] == 0x40); /* HEVC VPS */
            } else if (b->type == HFI_BUFFER_BITSTREAM && b->timestamp == 1ULL) {
                assert(b->base_address + b->addr_offset >= MOCK_STAGE_IOVA &&
                       b->base_address + b->addr_offset < (u64)MOCK_STAGE_IOVA + STAGE_BUF_SIZE);
                u32 off = (u32)(b->base_address + b->addr_offset - MOCK_STAGE_IOVA);
                assert(gMockStageBuf[off] == 0x00 && gMockStageBuf[off + 1] == 0x00 &&
                       gMockStageBuf[off + 2] == 0x00 && gMockStageBuf[off + 3] == 0x01 &&
                       gMockStageBuf[off + 4] == 0x26); /* Rewritten IDR NAL 19 */
                sawFrameFromStage = 1U;
            }
        }
    }
    assert(sawCfg == 1U && sawFrameFromStage == 1U);

    /* 4. IPSC with MAX_NUM_REORDER_FRAMES=2 -> echoes MAX_NUM_REORDER_FRAMES=2 on PORT_RAW & OPB_ENABLE=0 */
    clear_tx();
    {
        _Alignas(8) u8 buf[512];
        memset(buf, 0, sizeof(buf));
        HFI_HDR *hdr = (HFI_HDR *)buf;
        hdr->session_id = 0x20001U;
        u32 off = (u32)sizeof(HFI_HDR);
        u32 nPkts = 0;
        #define ADD_U32(t, val) do { \
            HFI_PKT *_p = (HFI_PKT *)(buf + off); \
            _p->size = (u32)(sizeof(HFI_PKT) + 4U); \
            _p->type = (t); \
            _p->port = HFI_PORT_BITSTREAM; \
            *(u32 *)(buf + off + sizeof(HFI_PKT)) = (val); \
            off += _p->size; nPkts++; \
        } while (0)
        ADD_U32(HFI_PROP_BITSTREAM_RESOLUTION, (1280U << 16) | 720U);
        ADD_U32(HFI_PROP_LUMA_CHROMA_BIT_DEPTH, (8U << 16) | 8U);
        ADD_U32(HFI_PROP_BUFFER_FW_MIN_OUT_CNT, 6U);
        ADD_U32(HFI_PROP_MAX_NUM_REORDER_FRAMES, 2U);
        {
            HFI_PKT *p = (HFI_PKT *)(buf + off);
            p->size = (u32)sizeof(HFI_PKT);
            p->type = HFI_CMD_SETTINGS_CHANGE;
            p->port = HFI_PORT_BITSTREAM;
            off += p->size; nPkts++;
        }
        #undef ADD_U32
        hdr->size = off;
        hdr->num_packets = nPkts;
        push_c2_rx_hdr(buf, off);
    }
    _Alignas(8) u8 rxOut[256];
    drain_rx(rxOut, sizeof(rxOut));

    const CAP_PKT *pReord = find_tx_prop(HFI_PROP_MAX_NUM_REORDER_FRAMES, HFI_PORT_RAW);
    assert(pReord != NULL && *(const u32 *)pReord->payload == 2U);
    /* v136: HEVC defaults to native CB_1947 PixDpbPool Split-DPB (OPB_ENABLE=1 + CB_NON_SEC_PXL DPBs) */
    const CAP_PKT *pOpb = find_tx_prop(HFI_PROP_OPB_ENABLE, HFI_PORT_RAW);
    assert(pOpb != NULL && *(const u32 *)pOpb->payload == 1U);
    u32 dpbCnt = 0U;
    const CAP_PKT *pDpb = find_tx_buf(HFI_BUFFER_DPB, HFI_PORT_RAW, &dpbCnt);
    assert(pDpb != NULL && dpbCnt == 7U); /* minOut=6 + 1 headroom */
    assert(((const HFI_BUF *)pDpb->payload)->flags == HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL);
    assert(((const HFI_BUF *)pDpb->payload)->base_address == (u64)MOCK_PIXPOOL_IOVA);

    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 0x150000U, 1ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    volatile u32 *sb = (volatile u32 *)gMockSyncBuf;
    assert(sb[0] == 0x8001U && sb[2] == 0x9001U);

    /* 5. XlatCallVcmUnmap evicts the IOVA cleanly from MdlMap */
    assert(XlatCallVcmUnmap(gMockEngine, vcmH) == STATUS_SUCCESS);
    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    for (u32 i = 0; i < MAX_MDL_ENTRIES; i++) {
        assert(ctx->MdlMap[i].Iova != 0xD8000000U);
    }

    printf("  [PASS] test_hevc_buffers_sps_and_inline_rps_rewrite\n");
}
#endif

#if XLAT_ENABLE_AV1
static void build_av1_decode_pkt(u8 *pl, u32 plSz, u32 dxvaId, u32 w, u32 h, u32 dpbIdx,
                                 u32 filmGrain, u32 showFrame, u32 inIova, u32 tileBytes) {
    memset(pl, 0, plSz);
    *(u32 *)(pl + 0x08) = dxvaId;
    u8 *pp = pl + 0x0C;
    *(u32 *)(pp + 0x00) = w;
    *(u32 *)(pp + 0x04) = h;
    *(u32 *)(pp + 0x08) = w;
    *(u32 *)(pp + 0x0C) = h;
    pp[0x10] = (u8)(dpbIdx & 0x7FU); /* CurrPicTextureIndex */
    pp[0x12] = 8U;                   /* bit_depth */
    pp[0x14] = 1U;                   /* tiles.cols = 1 */
    pp[0x15] = 1U;                   /* tiles.rows = 1 */
    *(u32 *)(pp + 0x118) = filmGrain ? (1U << 11) : 0U; /* coding flags */
    pp[0x11C] = (u8)((showFrame ? 4U : 0U) | 0U);       /* KEY_FRAME (0) + show_frame (bit 2) */
    memset(pp + 0x124, 0xFF, 8);                        /* RefFrameMapTextureIndex */
    if (filmGrain) {
        *(u32 *)(pp + 0x308) = 1U | (1U << 3); /* apply_grain=1, update_grain=1 */
        *(u16 *)(pp + 0x30C) = 0x1234U;        /* grain_seed */
        pp[0x314] = 2U;                        /* num_y_points */
        pp[0x315] = 16U; pp[0x316] = 20U;
        pp[0x317] = 200U; pp[0x318] = 24U;
    }
    *(u32 *)(pl + 0x39C) = inIova;
    *(u32 *)(pl + 0x3A0) = 0x1000U;
    *(u32 *)(pl + 0x3A4) = tileBytes;
    *(u32 *)(pl + 0x3A8) = 0U;
    *(u32 *)(pl + 0x3BC) = 1U; /* nNumTiles = 1 */
    /* DXVA_Tile_AV1[0] @ pl+0x3C0: DataOffset=0, DataSize=tileBytes, row=0, column=0 */
    *(u32 *)(pl + 0x3C0) = 0U;
    *(u32 *)(pl + 0x3C4) = tileBytes;
}

/* ============================================================================
 * Test 9: AV1 pl+0x39C offsets, eBufType=5 PARTIAL_DATA, OBU synthesis, unified mode
 * ============================================================================ */
static void test_av1_buffers_obu_synth_and_unified_mode(void) {
    reset_env();
    gXlatSlot.Flags = 8U; /* Explicit Unified-DPB mode (disables CB_1947 PixDpbPool Split-DPB) */
    dxva_create_session(1U, HFI_CODEC_DECODE_AV1);
    dxva_set_dpb(1U, 12U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x280000U); /* Persist -> PERSIST(0x1EE000) + LINE */
    dxva_set_single_buf(1U, 5U, 0xD4800000U, 0x40000U);  /* eBufType=5 -> PARTIAL_DATA (IBC) */
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U); /* Scratch1 -> BIN */
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x300000U); /* Bin -> COMV */

    static u8 av1Tile[32] = { 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18 };
    u8 vcmH[0x70], mdlH[0x30];
    mock_vcm_map_input(0xD8000000U, av1Tile, sizeof(av1Tile), vcmH, mdlH);

    _Alignas(8) u8 pl[0x3D0];
    build_av1_decode_pkt(pl, sizeof(pl), 1U, 1280U, 720U, 0U, 0U, 1U, 0xD8000000U, 8U);

    clear_tx();
    send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, pl, sizeof(pl));
    dxva_close_fence(0xA001U, 0xB001U, MOCK_SB_IOVA);

    /* 1. Verify AV1 internal buffer layout */
    u32 cnt = 0;
    const CAP_PKT *pPers = find_tx_buf(HFI_BUFFER_PERSIST, HFI_PORT_NONE, &cnt);
    assert(pPers != NULL && cnt == 1U);
    assert(((const HFI_BUF *)pPers->payload)->buffer_size == 0x1EE000U);

    const CAP_PKT *pLine = find_tx_buf(HFI_BUFFER_LINE, HFI_PORT_BITSTREAM, &cnt);
    assert(pLine != NULL && cnt == 1U);
    /* v134: 720p AV1 requires LINE >= 0xC2000 (> KMD 0x92000) & COMV >= 11*0x52800 (> KMD 0x300000) -> auto-boosted via CB#13 FgPool! */
    assert(((const HFI_BUF *)pLine->payload)->buffer_size >= XlatCalcDecLineSize(HFI_CODEC_DECODE_AV1, 1280U, 720U, 0U));

    const CAP_PKT *pPart = find_tx_buf(HFI_BUFFER_PARTIAL_DATA, HFI_PORT_BITSTREAM, &cnt);
    assert(pPart != NULL && cnt == 1U);
    assert(((const HFI_BUF *)pPart->payload)->base_address == 0xD4800000ULL);
    assert(((const HFI_BUF *)pPart->payload)->buffer_size == 0x40000U);

    assert(count_tx_buf_all_ports(HFI_BUFFER_BIN) == 1U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_COMV) == 1U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_NON_COMV) == 0U);

    /* 2. Verify AV1 properties: PROFILE=0, LEVEL=17, TIER=1, COMV_BUFFER_COUNT >= 11 (exact Iris35 fw min!) */
    assert(*(const u32 *)find_tx_prop(HFI_PROP_PROFILE, HFI_PORT_BITSTREAM)->payload == 0U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_LEVEL, HFI_PORT_BITSTREAM)->payload == 17U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_TIER, HFI_PORT_BITSTREAM)->payload == 1U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_COMV_BUFFER_COUNT, HFI_PORT_BITSTREAM)->payload >= 11U);

    /* 3. Verify synthesized OBU temporal unit in StageBuf (0x12 0x00 + 0x0A SeqHdr) & 0 separate CODEC_CONFIG */
    u32 sawCfg = 0, sawObu = 0;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_BUFFER && gTxPkts[i].port == HFI_PORT_BITSTREAM &&
            gTxPkts[i].payloadSize >= sizeof(HFI_BUF)) {
            const HFI_BUF *b = (const HFI_BUF *)gTxPkts[i].payload;
            if (b->type == HFI_BUFFER_BITSTREAM && (b->flags & HFI_BUF_HOST_FLAG_CODEC_CONFIG)) sawCfg++;
            if (b->type == HFI_BUFFER_BITSTREAM && b->timestamp == 1ULL) {
                assert(b->base_address >= MOCK_STAGE_IOVA &&
                       b->base_address < (u64)MOCK_STAGE_IOVA + STAGE_BUF_SIZE);
                u32 off = (u32)(b->base_address - MOCK_STAGE_IOVA);
                assert(gMockStageBuf[off] == 0x12U && gMockStageBuf[off + 1] == 0x00U); /* OBU_TD */
                assert(gMockStageBuf[off + 2] == 0x0AU);                               /* OBU_SEQ_HDR */
                sawObu = 1U;
            }
        }
    }
    assert(sawCfg == 0U && sawObu == 1U);

    /* 4. v133: 720p AV1 uses default Unified DPB (OPB_ENABLE=0 + UBWC_STRIDE_SCANLINE, 0 CB_1940 DPB mismatch!) */
    clear_tx();
    push_ipsc(0x20001U, 1280U, 720U, 8U, 10U);
    _Alignas(8) u8 rxOut[256];
    drain_rx(rxOut, sizeof(rxOut));

    assert(*(const u32 *)find_tx_prop(HFI_PROP_OPB_ENABLE, HFI_PORT_RAW)->payload == 0U);
    const CAP_PKT *pUbwc = find_tx_prop(HFI_PROP_UBWC_STRIDE_SCANLINE, HFI_PORT_RAW);
    assert(pUbwc != NULL && pUbwc->payloadSize == 16U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_DPB) == 0U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_RAW) == 1U);

    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 0x150000U, 1ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    volatile u32 *sb = (volatile u32 *)gMockSyncBuf;
    assert(sb[0] == 0xA001U && sb[2] == 0xB001U);

    printf("  [PASS] test_av1_buffers_obu_synth_and_unified_mode\n");
}

/* ============================================================================
 * Test 10: AV1 Film Grain Split Mode (OPB_ENABLE=1 + HFI_BUFFER_DPB pool + show=0 skip RAW)
 * ============================================================================ */
static void test_av1_film_grain_split_mode(void) {
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_AV1);
    dxva_set_dpb(1U, 12U, 0x180000U, 0xD0000000U); /* 12 * 0x180000 = 18 MiB <= 96 MiB CB_1947 PixDpbPool */
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x280000U);
    dxva_set_single_buf(1U, 5U, 0xD4800000U, 0x40000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x300000U);

    static u8 av1Tile[32] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    u8 vcmH[0x70], mdlH[0x30];
    mock_vcm_map_input(0xD8000000U, av1Tile, sizeof(av1Tile), vcmH, mdlH);

    _Alignas(8) u8 pl[0x3D0];
    build_av1_decode_pkt(pl, sizeof(pl), 1U, 1280U, 720U, 0U, 1U, 1U, 0xD8000000U, 8U);

    clear_tx();
    send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, pl, sizeof(pl));
    dxva_close_fence(0xF001U, 0xF002U, MOCK_SB_IOVA);

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];
    assert(ctx->PixPoolIova == MOCK_PIXPOOL_IOVA);
    assert(s->PscFilmGrain == 1U);

    /* Push IPSC with FILM_GRAIN_PRESENT=1 and MIN_OUT_CNT=11 */
    clear_tx();
    {
        _Alignas(8) u8 buf[512];
        memset(buf, 0, sizeof(buf));
        HFI_HDR *hdr = (HFI_HDR *)buf;
        hdr->session_id = 0x20001U;
        u32 off = (u32)sizeof(HFI_HDR);
        u32 nPkts = 0;
        #define ADD_U32(t, val) do { \
            HFI_PKT *_p = (HFI_PKT *)(buf + off); \
            _p->size = (u32)(sizeof(HFI_PKT) + 4U); \
            _p->type = (t); \
            _p->port = HFI_PORT_BITSTREAM; \
            *(u32 *)(buf + off + sizeof(HFI_PKT)) = (val); \
            off += _p->size; nPkts++; \
        } while (0)
        ADD_U32(HFI_PROP_BITSTREAM_RESOLUTION, (1280U << 16) | 720U);
        ADD_U32(HFI_PROP_LUMA_CHROMA_BIT_DEPTH, (8U << 16) | 8U);
        ADD_U32(HFI_PROP_BUFFER_FW_MIN_OUT_CNT, 11U);
        ADD_U32(HFI_PROP_AV1_FILM_GRAIN_PRESENT, 1U);
        {
            HFI_PKT *p = (HFI_PKT *)(buf + off);
            p->size = (u32)sizeof(HFI_PKT);
            p->type = HFI_CMD_SETTINGS_CHANGE;
            p->port = HFI_PORT_BITSTREAM;
            off += p->size; nPkts++;
        }
        #undef ADD_U32
        hdr->size = off;
        hdr->num_packets = nPkts;
        push_c2_rx_hdr(buf, off);
    }
    _Alignas(8) u8 rxOut[256];
    drain_rx(rxOut, sizeof(rxOut));

    /* Verify OPB_ENABLE==1 and strict ordering: START(RAW) < 11x HFI_BUFFER_DPB < RESUME(BS) < HFI_BUFFER_RAW */
    assert(*(const u32 *)find_tx_prop(HFI_PROP_OPB_ENABLE, HFI_PORT_RAW)->payload == 1U);
    u32 idxStartRaw = 0xFFFFFFFFU, idxResumeBs = 0xFFFFFFFFU, idxFirstRaw = 0xFFFFFFFFU;
    u32 dpbCnt = 0U;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_START && gTxPkts[i].port == HFI_PORT_RAW) {
            idxStartRaw = i;
        } else if (gTxPkts[i].type == HFI_CMD_RESUME && gTxPkts[i].port == HFI_PORT_BITSTREAM) {
            idxResumeBs = i;
        } else if (gTxPkts[i].type == HFI_CMD_BUFFER && gTxPkts[i].port == HFI_PORT_RAW &&
                   gTxPkts[i].payloadSize >= sizeof(HFI_BUF)) {
            const HFI_BUF *b = (const HFI_BUF *)gTxPkts[i].payload;
            if (b->type == HFI_BUFFER_DPB) {
                assert(idxStartRaw != 0xFFFFFFFFU && idxResumeBs == 0xFFFFFFFFU);
                assert(b->index == dpbCnt);
                assert(b->base_address == (u64)MOCK_PIXPOOL_IOVA + (u64)dpbCnt * 0x180000ULL);
                assert(b->buffer_size == 0x180000U);
                assert(b->flags == HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL);
                dpbCnt++;
            } else if (b->type == HFI_BUFFER_RAW && idxFirstRaw == 0xFFFFFFFFU) {
                idxFirstRaw = i;
            }
        }
    }
    assert(dpbCnt >= 11U);
    assert(idxStartRaw < idxResumeBs && idxResumeBs < idxFirstRaw);
    assert(s->FgSplitActive == 1U && s->FgDpbCount == dpbCnt);

    /* Returning HFI_BUFFER_DPB must NOT pop the WAIT_RAW fence; HFI_BUFFER_RAW done DOES pop it! */
    volatile u32 *sb = (volatile u32 *)gMockSyncBuf;
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_DPB, 0U, 0x150000U, 1ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(sb[0] == 0U && sb[2] == 0U);

    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 0x150000U, 1ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(sb[0] == 0xF001U && sb[2] == 0xF002U);

    /* Non-shown altref frame in FG split mode must NOT queue HFI_BUFFER_RAW and completes on BS_DONE */
    memset(gMockSyncBuf, 0, 16);
    clear_tx();
    build_av1_decode_pkt(pl, sizeof(pl), 1U, 1280U, 720U, 1U, 1U, 0U, 0xD8000000U, 8U);
    send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, pl, sizeof(pl));
    u32 altSeq = s->FrameSeq;
    dxva_close_fence(0xF111U, 0xF222U, MOCK_SB_IOVA);
    assert(count_tx_buf_all_ports(HFI_BUFFER_RAW) == 0U);
    assert(sb[0] == 0U && sb[2] == 0U);

    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 2U, 0U, (u64)altSeq, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(sb[0] == 0xF111U && sb[2] == 0xF222U);

    gXlatSlot.Flags = 0U;
    printf("  [PASS] test_av1_film_grain_split_mode\n");
}
#endif

/* ============================================================================
 * Test 11: SessionEnd + CloseFence teardown ordering (immediate + deferred +
 *          internal/persist buffer return tracking & RELEASE fallback)
 * ============================================================================ */
static void test_close_fence_waits_for_stop_release_and_close(void) {
    /* Part A: Immediate close (no in-flight decode frame) */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 9U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x200000U); /* Persist -> LINE */
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U); /* Scratch1 -> BIN */
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x8E0000U); /* Bin -> PERSIST */

    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 1U, 0U, 0xD8000000U, 0x4000U);
    dxva_close_fence(0x1001U, 0x2001U, MOCK_SB_IOVA);
    push_ipsc(0x20001U, 1280U, 720U, 8U, 9U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 0x150000U, 1ULL, 0U);
    _Alignas(8) u8 rxOut[256];
    drain_rx(rxOut, sizeof(rxOut));

    volatile u32 *sb = (volatile u32 *)gMockSyncBuf;
    assert(sb[0] == 0x1001U && sb[2] == 0x2001U);

    /* Submit SessionEnd + paired CloseActiveFenceV2 -> fence MUST NOT complete yet! */
    memset(gMockSyncBuf, 0, 16);
    clear_tx();
    u32 endPl[3] = { 12U, DXVA_CMD_SESSION_END_V2, 1U };
    send_dxva_pkt(DXVA_CMD_SESSION_END_V2, endPl, sizeof(endPl));
    dxva_close_fence(0xCAFEU, 0xBEEFU, MOCK_SB_IOVA);

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];
    assert(s->State == 5U && s->StopPendingMask == 3U);
    assert(sb[0] == 0U && sb[2] == 0U); /* Held as FENCE_WAIT_CLOSE! */
    assert((s->FenceTail - s->FenceHead) == 1U);
    assert(s->FenceWaitMode[s->FenceHead & 15U] == FENCE_WAIT_CLOSE);

    /* Xtensa returns BIN+LINE during STOP(BITSTREAM) + STOP(BITSTREAM) + STOP(RAW) ACKs */
    clear_tx();
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BIN,  0U, 0U, 0ULL, HFI_BUF_FW_FLAG_RELEASE_DONE);
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_LINE, 0U, 0U, 0ULL, HFI_BUF_FW_FLAG_RELEASE_DONE);
    push_c2_rx_one(0x20001U, HFI_CMD_STOP, 1U, HFI_PORT_BITSTREAM, NULL, 0U);
    push_c2_rx_one(0x20001U, HFI_CMD_STOP, 1U, HFI_PORT_RAW, NULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));

    /* All port-1 intbufs returned -> NO redundant RELEASE sent, HFI_CMD_CLOSE sent, fence STILL held! */
    assert(s->RelSentMask == 0U);
    assert((s->IntBufReturnedMask & 0x12U) == 0x12U);
    assert(sb[0] == 0U && sb[2] == 0U);
    u32 sawCloseTx = 0U;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_CLOSE) sawCloseTx++;
    }
    assert(sawCloseTx == 1U);

    /* Xtensa releases PERSIST and ACKs HFI_CMD_CLOSE -> NOW close fence completes! */
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_PERSIST, 0U, 0U, 0ULL, HFI_BUF_FW_FLAG_RELEASE_DONE);
    push_c2_rx_one(0x20001U, HFI_CMD_CLOSE, 1U, HFI_PORT_NONE, NULL, 0U);
    NTSTATUS st = drain_rx(rxOut, sizeof(rxOut));
    assert(st == STATUS_SUCCESS);
    assert(((const HFI_PKT *)(rxOut + sizeof(HFI_HDR)))->type == DXVA_CMD_SESSION_END_V2);
    assert(sb[0] == 0xCAFEU && sb[2] == 0xBEEFU);
    assert(s->InUse == 0U);

    /* Part B: Deferred close + missing LINE return during STOP -> emits HFI_BUF_HOST_FLAG_RELEASE fallback before CLOSE! */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 9U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x200000U); /* Persist -> LINE */
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U); /* Scratch1 -> BIN */
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x8E0000U); /* Bin -> PERSIST */
    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 1U, 0U, 0xD8000000U, 0x4000U);
    dxva_close_fence(0x3001U, 0x4001U, MOCK_SB_IOVA);
    push_ipsc(0x20001U, 1280U, 720U, 8U, 9U);
    drain_rx(rxOut, sizeof(rxOut));

    /* SessionEnd + CloseFence while frame 1 is still in flight -> immediate STOP (State=5)
     * with BOTH frame 1 fence AND FENCE_WAIT_CLOSE held until RX_CLOSE (no 5s NO_OUTPUT deadlock,
     * and zero CB_1940 DMA-after-unmap!). */
    clear_tx();
    send_dxva_pkt(DXVA_CMD_SESSION_END_V2, endPl, sizeof(endPl));
    dxva_close_fence(0x9999U, 0xAAAAU, MOCK_SB_IOVA);
    ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    s = &ctx->Sess[0];
    assert(s->State == 5U && s->StopPendingMask == 3U && (s->FenceTail - s->FenceHead) == 2U);
    assert(sb[0] == 0U && sb[2] == 0U); /* Held until RX_CLOSE! */

    /* STOP ACKs arrive with BIN returned, but LINE NOT returned -> translator emits RELEASE(LINE) before CLOSE! */
    clear_tx();
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BIN, 0U, 0U, 0ULL, HFI_BUF_FW_FLAG_RELEASE_DONE);
    push_c2_rx_one(0x20001U, HFI_CMD_STOP, 1U, HFI_PORT_BITSTREAM, NULL, 0U);
    push_c2_rx_one(0x20001U, HFI_CMD_STOP, 1U, HFI_PORT_RAW, NULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(s->RelSentMask == 0x10U);
    u32 idxRelLine = 0xFFFFFFFFU, idxClose = 0xFFFFFFFFU;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_BUFFER && gTxPkts[i].payloadSize >= sizeof(HFI_BUF)) {
            const HFI_BUF *b = (const HFI_BUF *)gTxPkts[i].payload;
            if (b->type == HFI_BUFFER_LINE && (b->flags & HFI_BUF_HOST_FLAG_RELEASE)) {
                assert(b->base_address == 0xD4000000ULL && b->buffer_size == 0x200000U);
                idxRelLine = i;
            }
        } else if (gTxPkts[i].type == HFI_CMD_CLOSE) {
            idxClose = i;
        }
    }
    assert(idxRelLine != 0xFFFFFFFFU && idxClose != 0xFFFFFFFFU && idxRelLine < idxClose);
    assert(sb[0] == 0U && sb[2] == 0U); /* Both 0x3001 and 0x9999 STILL held until RX_CLOSE! */

    /* HFI_CMD_CLOSE ACK completes 0x9999 close fence */
    push_c2_rx_one(0x20001U, HFI_CMD_CLOSE, 1U, HFI_PORT_NONE, NULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(sb[0] == 0x9999U && sb[2] == 0xAAAAU);
    assert(s->InUse == 0U);

    printf("  [PASS] test_close_fence_waits_for_stop_release_and_close\n");
}

/* ============================================================================
 * Test 12: HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL (0x2000) separation on RAW vs CB_1940
 * ============================================================================ */
static void test_pixel_cb_flag_separation(void) {
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
    static u8 dummyPix[64];
    u8 vcmPxl[0x70], mdlPxl[0x30];
    u8 vcmNs[0x70],  mdlNs[0x30];
    /* DPB[0] mapped on CB_1947 (CbIdx=1 -> 0x2000), DPB[1] mapped on CB_1940 (CbIdx=0 -> 0x0200) */
    mock_vcm_map_input_cb(0xD0000000U, dummyPix, 0x180000U, 1U, vcmPxl, mdlPxl);
    mock_vcm_map_input_cb(0xD0200000U, dummyPix, 0x180000U, 0U, vcmNs,  mdlNs);
#endif
    dxva_set_dpb(1U, 4U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x200000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x8E0000U);

    clear_tx();
    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 1U, 0U, 0xD8000000U, 0x4000U);
    /* Verify PERSIST/BIN/LINE/BITSTREAM all use CB_NON_SEC (0x0200), NOT 0x2000 */
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_BUFFER && gTxPkts[i].payloadSize >= sizeof(HFI_BUF)) {
            const HFI_BUF *b = (const HFI_BUF *)gTxPkts[i].payload;
            assert((b->flags & HFI_BUF_HOST_FLAGS_CB_NON_SEC) != 0U);
            assert((b->flags & HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL) == 0U);
        }
    }

    /* Trigger IPSC -> queues HFI_BUFFER_RAW[0] (0xD0000000, CbIdx=1) with 0x2000! */
    clear_tx();
    push_ipsc(0x20001U, 1280U, 720U, 8U, 9U);
    _Alignas(8) u8 rxOut[512];
    drain_rx(rxOut, sizeof(rxOut));
    u32 rawCnt = 0U;
    const CAP_PKT *pRaw0 = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pRaw0 != NULL && rawCnt == 1U);
    const HFI_BUF *bRaw0 = (const HFI_BUF *)pRaw0->payload;
    assert((bRaw0->flags & HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL) != 0U);
    assert((bRaw0->flags & HFI_BUF_HOST_FLAGS_CB_NON_SEC) == 0U);

#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
    /* Frame 2 on DPB[1] (0xD0200000, CbIdx=0 -> CB_1940) must dynamically match 0x0200! */
    clear_tx();
    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 1U, 1U, 0xD8000000U, 0x4000U);
    const CAP_PKT *pRaw1 = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pRaw1 != NULL && rawCnt == 1U);
    const HFI_BUF *bRaw1 = (const HFI_BUF *)pRaw1->payload;
    assert((bRaw1->flags & HFI_BUF_HOST_FLAGS_CB_NON_SEC) != 0U);
    assert((bRaw1->flags & HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL) == 0U);
#endif

    printf("  [PASS] test_pixel_cb_flag_separation\n");
}

#if XLAT_ENABLE_AV1
/* ============================================================================
 * Test 13: AV1 HFI_PROP_AV1_DRAP_CONFIG (0x03000189) = 0 emitted on PORT_BITSTREAM
 * ============================================================================ */
static void test_av1_drap_config_zero_emitted(void) {
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_AV1);
    dxva_set_dpb(1U, 12U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x280000U);
    dxva_set_single_buf(1U, 5U, 0xD4800000U, 0x40000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x300000U);

    static u8 av1Tile[32] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    u8 vcmH[0x70], mdlH[0x30];
    mock_vcm_map_input(0xD8000000U, av1Tile, sizeof(av1Tile), vcmH, mdlH);

    _Alignas(8) u8 pl[0x3D0];
    build_av1_decode_pkt(pl, sizeof(pl), 1U, 1280U, 720U, 0U, 0U, 1U, 0xD8000000U, 8U);

    clear_tx();
    send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, pl, sizeof(pl));
    const CAP_PKT *pDrap = find_tx_prop(HFI_PROP_AV1_DRAP_CONFIG, HFI_PORT_BITSTREAM);
    assert(pDrap != NULL && pDrap->payloadSize == 4U);
    assert(*(const u32 *)pDrap->payload == 0U);
    assert(find_tx_prop(HFI_PROP_AV1_DRAP_CONFIG, HFI_PORT_RAW) == NULL);

    printf("  [PASS] test_av1_drap_config_zero_emitted\n");
}
#endif

/* ============================================================================
 * Test 14: HFI_PROP_DEBUG_LOG_LEVEL clamped 0x3F3F -> 0x0003 (and bypass via Flags bit 1)
 * ============================================================================ */
static void test_debug_log_level_clamp_and_flag(void) {
    reset_env();
    _Alignas(8) u8 pkt[sizeof(HFI_HDR) + sizeof(HFI_PKT) + 4U];
    memset(pkt, 0, sizeof(pkt));
    HFI_HDR *h = (HFI_HDR *)pkt;
    HFI_PKT *p = (HFI_PKT *)(pkt + sizeof(HFI_HDR));
    h->size        = (u32)sizeof(pkt);
    h->session_id  = 0U;
    h->num_packets = 1U;
    p->size        = (u32)(sizeof(HFI_PKT) + 4U);
    p->type        = HFI_PROP_DEBUG_LOG_LEVEL;
    p->payload_info = HFI_PAYLOAD_U32;
    *(u32 *)(pkt + sizeof(HFI_HDR) + sizeof(HFI_PKT)) = 0x00003F3FU;

    /* Default (Flags=0): clamped to 0x0018 (HFI_DEBUG_MSG_ERROR|FATAL) */
    clear_tx();
    u32 needIntr = 0;
    assert(XlatOnWrite(gMockCmdQueue, gMockQueueBufVA, pkt, &needIntr, gMockEngine) == STATUS_SUCCESS);
    assert(gTxCount == 1U && gTxPkts[0].type == HFI_PROP_DEBUG_LOG_LEVEL);
    assert(*(const u32 *)gTxPkts[0].payload == 0x00000018U);

    /* Verbose override (Flags bit 1 = 2): preserved as 0x3F3F */
    gXlatSlot.Flags = 2U;
    clear_tx();
    assert(XlatOnWrite(gMockCmdQueue, gMockQueueBufVA, pkt, &needIntr, gMockEngine) == STATUS_SUCCESS);
    assert(gTxCount == 1U && gTxPkts[0].type == HFI_PROP_DEBUG_LOG_LEVEL);
    assert(*(const u32 *)gTxPkts[0].payload == 0x00003F3FU);
    gXlatSlot.Flags = 0U;

    printf("  [PASS] test_debug_log_level_clamp_and_flag\n");
}

/* ============================================================================
 * Test 15: Direct fence completion, drain batch coalescing, zero spurious bell,
 *          and preemption bit-0 fallback to XlatNudgeIrq
 * ============================================================================ */
static void test_direct_fence_completion_batch_and_preempt_fallback(void) {
    reset_env();
    /* Wire Video Decode SubEngine #0 at pEngine+0x70D0 */
    *(void **)(gMockEngine + 0x70D0U)   = gMockSubEngine;
    *(void **)(gMockSubEngine + 0xF10U) = gMockSyncTable;
    *(u32 *)(gMockSubEngine + 0xF2CU)   = 64U;
    *(void **)(gMockSubEngine + 0xF38U) = &gMockDxkmToken;
    *(PFN_DxkmNotifyInterruptFromSubEngine *)(gMockSubEngine + 0xF68U) = mock_DxkmNotifyInterruptFromSubEngine;

    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 12U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x48000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x564000U);
    dxva_set_single_buf(1U, 0x2000001U, 0xD6000000U, 0x8E0000U);

    /* Bring session to State == 4 via frame 1 */
    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 1U, 0U, 0xD8000000U, 0x4000U);
    assert(gLastNeedIntr == 1U);
    dxva_close_fence(0x100U, 4U, MOCK_SB_IOVA);
    assert(gLastNeedIntr == 0U); /* ZERO spurious doorbell on CloseActiveFenceV2! */
    push_ipsc(0x20001U, 1280U, 720U, 8U, 9U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 0x150000U, 1ULL, 0U);
    _Alignas(8) u8 rxOut[256];
    drain_rx(rxOut, sizeof(rxOut));
    assert(gDirectNotifyCalls == 1U && gLastDirectFence == 0x100U);
    assert(gLastDirectRes0 == 1U && gLastDirectRes1 == 1U);
    assert(gMockSyncTable[4U * 0x30U] == 2U);

    /* Submit 2 back-to-back frames (fences 0x101/sync=5 & 0x102/sync=6), preserve upper syncTable bits (0x80) */
    gMockSyncTable[5U * 0x30U] = 0x80U;
    gMockSyncTable[6U * 0x30U] = 0x00U;
    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 1U, 1U, 0xD8010000U, 0x4000U);
    dxva_close_fence(0x101U, 5U, MOCK_SB_IOVA);
    assert(gLastNeedIntr == 0U);
    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 1U, 2U, 0xD8020000U, 0x4000U);
    dxva_close_fence(0x102U, 6U, MOCK_SB_IOVA);
    assert(gLastNeedIntr == 0U);

    /* Drain BOTH RAW_DONE completions in a SINGLE XlatOnRead -> coalesces into 1 DirectNotify(0x102), 0 nudges! */
    clear_tx();
    gDirectNotifyCalls = 0;
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 1U, 0x150000U, 2ULL, 0U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 2U, 0x150000U, 3ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    assert(gDirectNotifyCalls == 1U);
    assert(gLastDirectFence == 0x102U);
    assert(gMockSyncTable[5U * 0x30U] == 0x82U); /* bit 7 preserved, bit 1 set! */
    assert(gMockSyncTable[6U * 0x30U] == 0x02U);
    assert(*(u32 *)(gMockSubEngine + 0xEF4U) == 0x102U);
    assert(*(u32 *)(gMockSubEngine + 0xF20U) == 0x102U);
    assert(*(u32 *)(gMockSubEngine + 0xEF8U) == 6U);
    assert(*(u32 *)(gMockSubEngine + 0xF18U) == 6U);
    volatile u32 *sb = (volatile u32 *)gMockSyncBuf;
    assert(sb[0] == 0x102U && sb[2] == 6U);
    assert(gTxCount == 0U); /* ZERO nudge packets emitted on CMDQ! */
    assert(ctx->NudgeFenceFallbacks == 0U);
    assert(ctx->DirectFenceNotifies == 2U);

    /* Preemption bit 0 set on sync=7 -> triggers native direct DXGK_INTERRUPT_DMA_PREEMPTED (res[0]=4, 0 nudges)! */
    gMockSyncTable[7U * 0x30U] = 0x01U;
    clear_tx();
    gDirectNotifyCalls = 0;
    dxva_close_fence(0x103U, 7U, MOCK_SB_IOVA);

    assert(gDirectNotifyCalls == 1U);
    assert(gLastDirectRes0 == 4U); /* DXGK_INTERRUPT_DMA_PREEMPTED */
    assert(gLastDirectRes4 == 0x103U && gLastDirectRes5 == 0x102U);
    assert((gMockSyncTable[7U * 0x30U] & 2U) == 2U);
    assert(ctx->PreemptNotifies == 1U);
    assert(ctx->NudgeFenceFallbacks == 0U);
    assert(gTxCount == 0U);

    printf("  [PASS] test_direct_fence_completion_batch_and_preempt_fallback\n");
}

#if XLAT_ENABLE_HEVC
/* ============================================================================
 * Test 16: 64-bit SWAR hevc_find_zero_byte & unaligned multi-NAL HEVC rewrite
 * ============================================================================ */
static void test_swar_hevc_rewrite_unaligned_multinal(void) {
    /* Build 2-NAL stream (IDR NAL 19 + filler NAL 38) placed at unaligned offsets +1..+7 */
    u8 rawBuf[128];
    u8 outBuf[256];
    u8 pp[0x100];
    memset(pp, 0, sizeof(pp));
    *(u16 *)(pp + 0x00) = 160U;
    *(u16 *)(pp + 0x02) = 90U;
    *(u16 *)(pp + 0x04) = 0x4001U;
    pp[0x07] = 4U;
    pp[0x08] = 0U;
    pp[0x09] = 3U;
    pp[0x0A] = 0U;
    pp[0x0B] = 3U;
    pp[0x0E] = 1U;
    *(u32 *)(pp + 0x20) = 1U;
    memset(pp + 0xDC, 0xFF, 24);

    static const u8 stream[] = {
        /* 3-byte start code + IDR NAL 19 (0x26 0x01) + payload with non-zero bytes > 8B */
        0x00, 0x00, 0x01, 0x26, 0x01, 0xAE,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
        /* 4-byte start code + AUD/Filler NAL 38 (0x4C 0x01) */
        0x00, 0x00, 0x00, 0x01, 0x4C, 0x01, 0xFF, 0xFF, 0x80
    };
    u32 refLen = 0;
    u8 refOut[256];
    for (u32 mis = 0; mis < 8U; mis++) {
        memset(rawBuf, 0xEE, sizeof(rawBuf));
        memcpy(rawBuf + mis, stream, sizeof(stream));
        memset(outBuf, 0, sizeof(outBuf));
        u32 n = XlatRewriteHevcFrame(pp, rawBuf + mis, (u32)sizeof(stream), outBuf, (u32)sizeof(outBuf));
        assert(n >= (u32)sizeof(stream));
        assert(outBuf[0] == 0x00 && outBuf[1] == 0x00 && outBuf[2] == 0x00 && outBuf[3] == 0x01 && outBuf[4] == 0x26);
        if (mis == 0U) {
            refLen = n;
            memcpy(refOut, outBuf, n);
        } else {
            assert(n == refLen);
            assert(memcmp(outBuf, refOut, n) == 0);
        }
    }
    printf("  [PASS] test_swar_hevc_rewrite_unaligned_multinal\n");
}
#endif

/* ============================================================================
 * Test 17: v122 GPU-1 Universal Split-DPB/OPB (ALL 4 codecs), 64 MiB FgPool,
 *          VP9 is_opb=1 LINE boost, 4K READONLY fallback, & 1-to-1 RAW_MISMATCH
 * ============================================================================ */
static void test_v122_universal_split_dpb_all_4_codecs_and_4k_fallback(void) {
    /* Part A: Default v136 H.264 1080p activates native CB_1947 PixDpbPool Split-DPB (OPB_ENABLE=1 + 10 private DPBs) */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_AVC);
    dxva_set_dpb(1U, 12U, 0x312000U, 0xD0000000U); /* 1080p NV12_UBWC ~3.07 MiB -> 10 slots = 30.7 MiB in 96 MiB PixDpbPool */
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x200000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x600000U);

    dxva_decode_h264(1U, 1920U, 1088U, 2U, 0xD8000000U, 0x5000U);
    dxva_close_fence(0x1101U, 0x2101U, MOCK_SB_IOVA);
    clear_tx();
    push_ipsc(0x20001U, 1920U, 1080U, 8U, 9U);
    _Alignas(8) u8 rxOut[256];
    drain_rx(rxOut, sizeof(rxOut));

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];
    assert(ctx->FgPoolSize == FG_POOL_SIZE && FG_POOL_SIZE == 0x4000000U);
    assert(ctx->PixPoolSize == PIX_POOL_SIZE_HI && PIX_POOL_SIZE_HI == 0x6000000U);
    assert(s->PrivDpbActive == 1U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_OPB_ENABLE, HFI_PORT_RAW)->payload == 1U);
    u32 dpbCnt = 0U;
    const CAP_PKT *pDpb = find_tx_buf(HFI_BUFFER_DPB, HFI_PORT_RAW, &dpbCnt);
    assert(pDpb != NULL && dpbCnt == 10U); /* minOut=9 + 1 headroom */
    assert(((const HFI_BUF *)pDpb->payload)->flags == HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL);
    assert(((const HFI_BUF *)pDpb->payload)->base_address == (u64)MOCK_PIXPOOL_IOVA);

    /* Strict 1-to-1 FenceDpbIdx verification: wrong index (5 != 2) logs RAW_MISMATCH! */
    assert(ctx->RawMismatchCount == 0U);
    gLogCount = 0;
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 5U, 0x200000U, 1ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(ctx->RawMismatchCount == 1U);
    assert(logs_contain("C2XLAT RAW_MISMATCH"));

    /* Matching index (3 == 3) leaves RawMismatchCount unchanged */
    dxva_decode_h264(1U, 1920U, 1088U, 3U, 0xD8010000U, 0x5000U);
    dxva_close_fence(0x1102U, 0x2102U, MOCK_SB_IOVA);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 3U, 0x200000U, 2ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(ctx->RawMismatchCount == 1U);

    /* Part B: Default v136 H.264 with undersized KMD LINE auto-boosts is_opb=1 LINE from 64 MiB CB_1940 FgPool */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_AVC);
    dxva_set_dpb(1U, 12U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x180000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x100000U);
    clear_tx();
    dxva_decode_h264(1U, 1280U, 720U, 0U, 0xD8000000U, 0x4000U);
    u32 lineCnt = 0U;
    const CAP_PKT *pLine = find_tx_buf(HFI_BUFFER_LINE, HFI_PORT_BITSTREAM, &lineCnt);
    assert(pLine != NULL && lineCnt == 1U);
    const HFI_BUF *bLine = (const HFI_BUF *)pLine->payload;
    assert(bLine->buffer_size >= XlatCalcDecLineOpbSize(HFI_CODEC_DECODE_AVC, 1280U, 720U));
    assert(bLine->base_address >= MOCK_FGPOOL_IOVA && bLine->base_address < (u64)MOCK_FGPOOL_IOVA + FG_POOL_SIZE);

    /* Part C: 4K stream exceeding 64 MiB FgPool (9 * 8 MiB = 72 MiB > 64 MiB) falls back cleanly to OPB_ENABLE=0
     * with HFI_BUF_FW_FLAG_READONLY (0x10) tracking! */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 12U, 0x800000U, 0xB0000000U); /* 8 MiB per 4K DPB */
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x100000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x800000U);
    dxva_set_single_buf(1U, 0x2000001U, 0xD6000000U, 0x8E0000U);
    dxva_decode_vp9(1U, 3840U, 2160U, 0U, 0U, 1U, 0U, 0xD8000000U, 0x8000U);
    dxva_close_fence(0x3101U, 0x4101U, MOCK_SB_IOVA);
    clear_tx();
    push_ipsc(0x20001U, 3840U, 2160U, 8U, 9U);
    drain_rx(rxOut, sizeof(rxOut));

    ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    s = &ctx->Sess[0];
    assert(s->PrivDpbActive == 0U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_OPB_ENABLE, HFI_PORT_RAW)->payload == 0U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_DPB) == 0U);

    /* RAW_DONE with HFI_BUF_FW_FLAG_READONLY (0x10) sets RawReadOnlyMask bit 0; RELEASE_DONE clears it! */
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 0x600000U, 1ULL, HFI_BUF_FW_FLAG_READONLY);
    drain_rx(rxOut, sizeof(rxOut));
    assert((s->RawReadOnlyMask & 1U) == 1U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 0U, 1ULL, HFI_BUF_FW_FLAG_RELEASE_DONE);
    drain_rx(rxOut, sizeof(rxOut));
    assert((s->RawReadOnlyMask & 1U) == 0U);

    printf("  [PASS] test_v122_universal_split_dpb_all_4_codecs_and_4k_fallback\n");
}

/* ============================================================================
 * Test 18: v122 GPU-1 VP9 show_frame=0 WC staging + bit-exact superframe
 *          (Profiles 0, 2, 3) -> FENCE_WAIT_RAW under Split-DPB/OPB
 * ============================================================================ */
static void test_v122_vp9_show0_superframe_profiles_0_2_3(void) {
    u8 outBuf[64];
    u32 willShow = 0U;

    /* 1. Profile 0 altref: frame_marker=10(2), prof=00(2), sef=0(1), ft=1(1), sf=0(1), erm=1(1) => byte0=0x85;
     *    intra_only=0(1), refresh_frame_flags=0x04(8) => byte1=0x02, byte2=0x00 (refreshes slot 2!) */
    static const u8 vp9Prof0Alt[8] = { 0x85, 0x02, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE };
    u32 len0 = XlatStageVp9Frame(vp9Prof0Alt, sizeof(vp9Prof0Alt), 1U, outBuf, sizeof(outBuf), &willShow);
    assert(willShow == 1U);
    assert(len0 == sizeof(vp9Prof0Alt) + 1U + 10U);
    assert(memcmp(outBuf, vp9Prof0Alt, sizeof(vp9Prof0Alt)) == 0);        /* Original altref UNTOUCHED! */
    assert(outBuf[8] == 0x8AU);                                           /* prof=0, sef=1, slot=2 */
    assert(outBuf[9] == 0xD9U && outBuf[18] == 0xD9U);                    /* VP9 superframe marker */
    assert(outBuf[10] == 8U && outBuf[14] == 1U);                         /* len1=8, len2=1 */

    /* 2. Profile 2 (10-bit) altref: pLo=0, pHi=1 -> 10 0 1 0 1 0 1 = 0x95; intra_only=0, rf=0x20 (slot 5) -> 0x10 0x00 */
    static const u8 vp9Prof2Alt[8] = { 0x95, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    u32 len2 = XlatStageVp9Frame(vp9Prof2Alt, sizeof(vp9Prof2Alt), 1U, outBuf, sizeof(outBuf), &willShow);
    assert(willShow == 1U);
    assert(len2 == sizeof(vp9Prof2Alt) + 1U + 10U);
    assert(outBuf[8] == 0x9DU);                                           /* prof=2 (0x90) | sef(0x08) | slot=5 */
    assert(outBuf[9] == 0xD9U && outBuf[18] == 0xD9U);

    /* 3. Profile 3 altref: 10 1 1 0(res) 0(sef) 1(ft) 0(sf) = 0xB2; erm=1(1) intra_only=0(1) rf=0x08(slot 3) => 0x82, 0x00 */
    static const u8 vp9Prof3Alt[8] = { 0xB2, 0x82, 0x00, 0x12, 0x34, 0x56, 0x78, 0x9A };
    u32 len3 = XlatStageVp9Frame(vp9Prof3Alt, sizeof(vp9Prof3Alt), 1U, outBuf, sizeof(outBuf), &willShow);
    assert(willShow == 1U);
    assert(len3 == sizeof(vp9Prof3Alt) + 2U + 10U);
    assert(outBuf[8] == 0xE5U && outBuf[9] == 0x80U);                     /* prof=3 (0xE0) | sef(0x04) | slot=3 (01,1) */
    assert(outBuf[10] == 0xD9U && outBuf[19] == 0xD9U && outBuf[15] == 2U);

    /* 4. Full TX/RX integration under Universal Split-DPB/OPB with mapped VP9 altref input -> FENCE_WAIT_RAW! */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 12U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x48000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x564000U);
    dxva_set_single_buf(1U, 0x2000001U, 0xD6000000U, 0x8E0000U);

    static u8 vp9MappedKey[16] = { 0x82, 0x49, 0x83, 0x42, 0x00, 0x00, 0x00, 0x00 };
    static u8 vp9MappedAlt[16] = { 0x85, 0x02, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE };
    u8 vcmK[0x70], mdlK[0x30], vcmA[0x70], mdlA[0x30];
    mock_vcm_map_input(0xD8000000U, vp9MappedKey, sizeof(vp9MappedKey), vcmK, mdlK);
    mock_vcm_map_input(0xD8010000U, vp9MappedAlt, sizeof(vp9MappedAlt), vcmA, mdlA);

    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 1U, 0U, 0xD8000000U, 8U);
    dxva_close_fence(0x5001U, 0x6001U, MOCK_SB_IOVA);
    push_ipsc(0x20001U, 1280U, 720U, 8U, 9U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 0x150000U, 1ULL, 0U);
    _Alignas(8) u8 rxOut[256];
    drain_rx(rxOut, sizeof(rxOut));

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];
    assert(s->PrivDpbActive == 0U);

    /* Submit mapped altref (show=0) -> v125 uses VP9 Unified DPB (OPB_ENABLE=0, PrivDpbActive=0)
     * with forceVp9Show=0 (no synthetic superframe), queues RAW[4], and uses FENCE_WAIT_BS! */
    memset(gMockSyncBuf, 0, 16);
    clear_tx();
    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 0U, 4U, 0xD8010000U, 8U);
    u32 altSeq = s->FrameSeq;
    dxva_close_fence(0x5002U, 0x6002U, MOCK_SB_IOVA);

    assert(s->FenceWaitMode[s->FenceHead & XLAT_FIFO_MASK] == FENCE_WAIT_BS);
    assert(s->FenceDpbIdx[s->FenceHead & XLAT_FIFO_MASK] == 0xFFU);
    u32 bsCnt = 0U, rawCnt = 0U;
    const CAP_PKT *pBs = find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt);
    assert(pBs != NULL && bsCnt == 1U);
    const HFI_BUF *bBs = (const HFI_BUF *)pBs->payload;
    u64 stBase = bBs->base_address;
    u32 stOff  = bBs->addr_offset;
    assert(stBase + stOff >= MOCK_STAGE_IOVA && bBs->data_size == 8U); /* Raw altref untouched (0 double-RAW!) */
    const CAP_PKT *pRaw = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pRaw != NULL && rawCnt == 1U && ((const HFI_BUF *)pRaw->payload)->index == 4U);

    /* BS_DONE with split base_address + addr_offset completes FENCE_WAIT_BS and releases the staging slot! */
    volatile u32 *sb = (volatile u32 *)gMockSyncBuf;
    push_buf_done_addr(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 2U, stBase, stOff, 0U, (u64)altSeq, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(sb[0] == 0x5002U && sb[2] == 0x6002U);
    assert(ctx->RawMismatchCount == 0U);

    /* Later RAW_DONE(idx=4, READONLY) clears RawInFlightMask[4] and tracks RawReadOnlyMask[4] cleanly */
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 4U, 0U, (u64)altSeq, HFI_BUF_FW_FLAG_READONLY);
    drain_rx(rxOut, sizeof(rxOut));
    assert((s->RawInFlightMask & (1U << 4)) == 0U);
    assert((s->RawReadOnlyMask & (1U << 4)) != 0U);
    assert(ctx->RawMismatchCount == 0U);

    printf("  [PASS] test_v122_vp9_show0_superframe_profiles_0_2_3\n");
}

#if XLAT_ENABLE_AV1
/* ============================================================================
 * Test 19: v122 GPU-1 AV1 show_frame=1 forced on INTER/INTRA_ONLY + Virtual DPB
 *          (no refTex wipe on refresh==0, Pass 0 live protection, ResetState, av1RefMisses)
 * ============================================================================ */
static void test_v122_av1_show0_forced_and_virtual_dpb_fixes(void) {
    AV1_XLAT_STATE st;
    memset(&st, 0, sizeof(st));
    XlatAv1ResetState(&st);

    u8 pp[0x390], tileDesc[16], tileData[16], obuOut[2048];
    memset(tileData, 0x5A, sizeof(tileData));
    memset(tileDesc, 0, sizeof(tileDesc));
    *(u32 *)(tileDesc + 0) = 0U;
    *(u32 *)(tileDesc + 4) = 8U;

    /* Helper to initialize a minimal valid AV1 pic params buffer (exact WDK DXVA_PicParams_AV1 offsets) */
    #define INIT_AV1_PP(ft, sf, currTex, refUpd) do { \
        memset(pp, 0, sizeof(pp)); \
        *(u32 *)(pp + 0x00) = 1280U; *(u32 *)(pp + 0x04) = 720U; \
        *(u32 *)(pp + 0x08) = 1280U; *(u32 *)(pp + 0x0C) = 720U; \
        pp[0x10] = (u8)(currTex); pp[0x12] = 8U; pp[0x14] = 1U; pp[0x15] = 1U; \
        *(u32 *)(pp + 0x118) = (refUpd) ? (1U << 26) : 0U; \
        pp[0x11C] = (u8)(((sf) ? 4U : 0U) | ((ft) & 3U)); \
        memset(pp + 0x21C, 0xFF, 8); \
    } while (0)
    #define SET_AV1_REFS(dIdx) do { \
        for (u32 _r = 0U; _r < 7U; _r++) pp[0x120U + _r * 0x24U + 0x21U] = (u8)(dIdx); \
    } while (0)

    /* 1. Shown KEY_FRAME on tex=0 -> populates all 8 virtual slots with tex=0 */
    INIT_AV1_PP(0U, 1U, 0U, 1U);
    u32 n1 = XlatSynthAv1Frame(pp, tileDesc, 1U, 0U, 1U, 1U, &st, tileData, 8U, obuOut, sizeof(obuOut));
    assert(n1 > 0U);
    for (u32 k = 0U; k < 8U; k++) assert(st.refTex[k] == 0U);

    /* 2. Non-shown INTER altref (frameType=1, show=0, currTex=1, refUpdate=1) referencing tex=0,
     *    present in dxvaMap[0..7] -> MUST force show_frame=1 in OBU_FRAME_HEADER & refresh 1 slot to tex=1! */
    INIT_AV1_PP(1U, 0U, 1U, 1U);
    for (u32 k = 0U; k < 8U; k++) pp[0x21C + k] = (k == 7U) ? 1U : 0U;
    SET_AV1_REFS(0U);
    u32 n2 = XlatSynthAv1Frame(pp, tileDesc, 1U, 0U, 0U, 1U, &st, tileData, 8U, obuOut, sizeof(obuOut));
    assert(n2 > 10U);
    /* Locate OBU_FRAME_HEADER (type 3 -> byte0 = 0x1A) right after OBU_TD (0x12 0x00) */
    assert(obuOut[0] == 0x12U && obuOut[1] == 0x00U && obuOut[2] == 0x1AU);
    u32 fhStart = 4U; /* 1-byte LEB128 size < 128 */
    if (obuOut[3] & 0x80U) fhStart++;
    u8 fh0 = obuOut[fhStart];
    /* bits: [7]=show_existing_frame(0), [6:5]=frame_type(01=INTER), [4]=show_frame(MUST BE 1!), [3]=err_res(0)! */
    assert(((fh0 >> 7) & 1U) == 0U);
    assert(((fh0 >> 5) & 3U) == 1U);
    assert(((fh0 >> 4) & 1U) == 1U); /* Forced show_frame=1! */
    assert(((fh0 >> 3) & 1U) == 0U); /* errRes=0 preserved! */
    assert(st.av1RefMisses == 0U);

    /* 3. Non-ref INTER frame (refUpdate == 0 -> refreshFlags == 0, currTex=1) with usePrivateDpb=1:
     *    MUST NOT clear st.refTex[k] == 0xFF! */
    u8 savedTex[8];
    memcpy(savedTex, st.refTex, 8);
    INIT_AV1_PP(1U, 1U, 1U, 0U);
    for (u32 k = 0U; k < 8U; k++) pp[0x21C + k] = 0U;
    SET_AV1_REFS(0U);
    u32 n3 = XlatSynthAv1Frame(pp, tileDesc, 1U, 0U, 0U, 1U, &st, tileData, 8U, obuOut, sizeof(obuOut));
    assert(n3 > 0U);
    assert(memcmp(st.refTex, savedTex, 8) == 0); /* Private DPB slots untouched! */

    /* 4. Pass 0 live-slot protection: currTex=1 is ALREADY in st.refTex[prevSlot1] AND still live in dxvaMap[7],
     *    so Pass 0 MUST NOT blindly overwrite prevSlot1 (Pass 2 picks a duplicate tex=0 slot instead)! */
    u8 prevSlot1 = 0xFFU;
    for (u32 k = 0U; k < 8U; k++) { if (st.refTex[k] == 1U) { prevSlot1 = (u8)k; break; } }
    assert(prevSlot1 < 8U);
    INIT_AV1_PP(1U, 1U, 1U, 1U);
    for (u32 k = 0U; k < 8U; k++) pp[0x21C + k] = (k == 7U) ? 1U : 0U; /* tex 1 is live in dxvaMap! */
    SET_AV1_REFS(7U); /* active ref uses slot 7 (tex 1)! */
    u32 n4 = XlatSynthAv1Frame(pp, tileDesc, 1U, 0U, 0U, 1U, &st, tileData, 8U, obuOut, sizeof(obuOut));
    assert(n4 > 0U);
    assert(st.refTex[prevSlot1] == 1U);
    /* A second slot was chosen (Pass 2 duplicate of tex 0) rather than overwriting prevSlot1 via Pass 0! */
    u32 cntTex1 = 0U;
    for (u32 k = 0U; k < 8U; k++) { if (st.refTex[k] == 1U) cntTex1++; }
    assert(cntTex1 == 2U);

    /* 5. Reference miss telemetry: INTER frame referencing uncached tex=99 increments av1RefMisses */
    INIT_AV1_PP(1U, 1U, 6U, 0U);
    for (u32 k = 0U; k < 8U; k++) pp[0x21C + k] = (k == 0U) ? 99U : 0U;
    SET_AV1_REFS(0U);
    assert(XlatSynthAv1Frame(pp, tileDesc, 1U, 0U, 0U, 1U, &st, tileData, 8U, obuOut, sizeof(obuOut)) > 0U);
    assert(st.av1RefMisses >= 1U);
    u32 missBeforeReset = st.av1RefMisses;

    /* 6. SWITCH_FRAME (frameType=3) calls XlatAv1ResetState (clears stale slots, preserves av1RefMisses!) */
    INIT_AV1_PP(3U, 1U, 2U, 1U);
    for (u32 k = 0U; k < 8U; k++) pp[0x21C + k] = 2U;
    assert(XlatSynthAv1Frame(pp, tileDesc, 1U, 0U, 0U, 1U, &st, tileData, 8U, obuOut, sizeof(obuOut)) > 0U);
    assert(st.av1RefMisses == missBeforeReset);
    for (u32 k = 0U; k < 8U; k++) assert(st.refTex[k] == 2U);

    /* 7. Full XlatOnWrite AV1 INTER show_frame=0 -> forces FENCE_WAIT_RAW & queues HFI_BUFFER_RAW! */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_AV1);
    dxva_set_dpb(1U, 12U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x280000U);
    dxva_set_single_buf(1U, 5U, 0xD4800000U, 0x40000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x300000U);
    u8 vcmH[0x70], mdlH[0x30];
    mock_vcm_map_input(0xD8000000U, tileData, sizeof(tileData), vcmH, mdlH);

    _Alignas(8) u8 pktPl[0x3D0];
    build_av1_decode_pkt(pktPl, sizeof(pktPl), 1U, 1280U, 720U, 0U, 0U, 1U, 0xD8000000U, 8U);
    send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, pktPl, sizeof(pktPl));
    dxva_close_fence(0xA101U, 0xB101U, MOCK_SB_IOVA);
    push_ipsc(0x20001U, 1280U, 720U, 8U, 11U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 0x150000U, 1ULL, 0U);
    _Alignas(8) u8 rxOut[256];
    drain_rx(rxOut, sizeof(rxOut));

    /* Now send AV1 INTER altref (frameType=1, show=0, dpbIdx=3) with missing ref tex=77 */
    clear_tx();
    gLogCount = 0;
    build_av1_decode_pkt(pktPl, sizeof(pktPl), 1U, 1280U, 720U, 3U, 0U, 0U, 0xD8000000U, 8U);
    pktPl[0x0C + 0x11C] = 1U;  /* INTER_FRAME, show_frame=0 */
    pktPl[0x0C + 0x21C] = 77U; /* uncached ref in RefFrameMapTextureIndex[0] -> logs AV1_REF_MISS */
    for (u32 r = 0U; r < 7U; r++) pktPl[0x0C + 0x120U + r * 0x24U + 0x21U] = 0U;
    send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, pktPl, sizeof(pktPl));
    dxva_close_fence(0xA102U, 0xB102U, MOCK_SB_IOVA);

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];
    assert(s->FenceWaitMode[s->FenceHead & XLAT_FIFO_MASK] == FENCE_WAIT_RAW);
    assert(s->FenceDpbIdx[s->FenceHead & XLAT_FIFO_MASK] == 3U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_RAW) == 1U);
    assert(logs_contain("C2XLAT AV1_REF_MISS"));

    #undef SET_AV1_REFS
    #undef INIT_AV1_PP
    printf("  [PASS] test_v122_av1_show0_forced_and_virtual_dpb_fixes\n");
}
#endif

/* ============================================================================
 * Test 20: v122 GPU-1 H.264 1080p frame_cropping_flag=1 (crop_bottom=4)
 * ============================================================================ */
typedef struct {
    const u8 *buf;
    u32 len;
    u32 bitPos;
} TEST_BS_RD;

static u32 test_rd_bits(TEST_BS_RD *r, u32 n) {
    u32 v = 0U;
    for (u32 i = 0U; i < n; i++) {
        u32 by = r->bitPos >> 3;
        u32 b = (by < r->len) ? ((r->buf[by] >> (7U - (r->bitPos & 7U))) & 1U) : 0U;
        r->bitPos++;
        v = (v << 1) | b;
    }
    return v;
}

static u32 test_rd_ue(TEST_BS_RD *r) {
    u32 lz = 0U;
    while (lz < 31U && test_rd_bits(r, 1U) == 0U) lz++;
    u32 rest = lz ? test_rd_bits(r, lz) : 0U;
    return ((1U << lz) - 1U) + rest;
}

static void test_v122_h264_1080p_frame_cropping(void) {
    DXVA_H264_PP pp;
    memset(&pp, 0, sizeof(pp));
    pp.wFrameWidthInMbsMinus1  = (1920U / 16U) - 1U;
    pp.wFrameHeightInMbsMinus1 = (1088U / 16U) - 1U;
    pp.num_ref_frames          = 4U;
    pp.wBitFields              = (u16)((1U << 4) | (1U << 12) | (1U << 13)); /* 4:2:0, frame_mbs_only, 8x8 */
    pp.entropy_coding_mode_flag = 1U;
    pp.direct_8x8_inference_flag = 1U;

    u8 annexb[256];
    u32 len = XlatSynthH264SpsPps(&pp, NULL, 0U, 1920U, 1080U, annexb, sizeof(annexb));
    assert(len > 16U);
    assert(annexb[0] == 0 && annexb[1] == 0 && annexb[2] == 0 && annexb[3] == 1 && annexb[4] == 0x67);

    /* Unescape SPS RBSP up to PPS start code */
    u8 rbsp[128];
    u32 rLen = 0U;
    for (u32 i = 5U; i < len; i++) {
        if (i + 3U < len && annexb[i] == 0 && annexb[i + 1] == 0 && annexb[i + 2] == 0 && annexb[i + 3] == 1) break;
        if (i >= 7U && annexb[i] == 0x03 && annexb[i - 1] == 0 && annexb[i - 2] == 0) continue;
        rbsp[rLen++] = annexb[i];
    }
    TEST_BS_RD rd = { rbsp, rLen, 0U };
    u32 profIdc = test_rd_bits(&rd, 8U);
    (void)test_rd_bits(&rd, 8U); /* constraint flags */
    (void)test_rd_bits(&rd, 8U); /* level_idc */
    assert(test_rd_ue(&rd) == 0U); /* sps_id */
    if (profIdc == 100U) {
        assert(test_rd_ue(&rd) == 1U); /* chroma_format_idc = 4:2:0 */
        assert(test_rd_ue(&rd) == 0U); /* bit_depth_luma_minus8 */
        assert(test_rd_ue(&rd) == 0U); /* bit_depth_chroma_minus8 */
        assert(test_rd_bits(&rd, 1U) == 0U); /* qpprime_y_zero_transform_bypass */
        assert(test_rd_bits(&rd, 1U) == 0U); /* seq_scaling_matrix_present */
    }
    (void)test_rd_ue(&rd); /* log2_max_frame_num_minus4 */
    u32 pocType = test_rd_ue(&rd);
    if (pocType == 0U) (void)test_rd_ue(&rd);
    assert(test_rd_ue(&rd) == 4U);  /* max_num_ref_frames */
    assert(test_rd_bits(&rd, 1U) == 1U); /* gaps_in_frame_num_value_allowed_flag */
    assert(test_rd_ue(&rd) == 119U); /* pic_width_in_mbs_minus1 = 119 */
    assert(test_rd_ue(&rd) == 67U);  /* pic_height_in_map_units_minus1 = 67 (1088) */
    assert(test_rd_bits(&rd, 1U) == 1U); /* frame_mbs_only_flag */
    assert(test_rd_bits(&rd, 1U) == 1U); /* direct_8x8_inference_flag */
    /* Verify frame_cropping_flag == 1 and crop_bottom == (1088-1080)/2 == 4! */
    assert(test_rd_bits(&rd, 1U) == 1U);
    assert(test_rd_ue(&rd) == 0U); /* crop_left */
    assert(test_rd_ue(&rd) == 0U); /* crop_right */
    assert(test_rd_ue(&rd) == 0U); /* crop_top */
    assert(test_rd_ue(&rd) == 4U); /* crop_bottom */

    /* Also verify 1280x720 (mod-16) emits frame_cropping_flag == 0 */
    pp.wFrameWidthInMbsMinus1  = (1280U / 16U) - 1U;
    pp.wFrameHeightInMbsMinus1 = (720U / 16U) - 1U;
    u32 len720 = XlatSynthH264SpsPps(&pp, NULL, 0U, 1280U, 720U, annexb, sizeof(annexb));
    rLen = 0U;
    for (u32 i = 5U; i < len720; i++) {
        if (i + 3U < len720 && annexb[i] == 0 && annexb[i + 1] == 0 && annexb[i + 2] == 0 && annexb[i + 3] == 1) break;
        if (i >= 7U && annexb[i] == 0x03 && annexb[i - 1] == 0 && annexb[i - 2] == 0) continue;
        rbsp[rLen++] = annexb[i];
    }
    rd.buf = rbsp; rd.len = rLen; rd.bitPos = 0U;
    profIdc = test_rd_bits(&rd, 8U); (void)test_rd_bits(&rd, 16U); (void)test_rd_ue(&rd);
    if (profIdc == 100U) { (void)test_rd_ue(&rd); (void)test_rd_ue(&rd); (void)test_rd_ue(&rd); (void)test_rd_bits(&rd, 2U); }
    (void)test_rd_ue(&rd); if (test_rd_ue(&rd) == 0U) (void)test_rd_ue(&rd);
    (void)test_rd_ue(&rd); (void)test_rd_bits(&rd, 1U); (void)test_rd_ue(&rd); (void)test_rd_ue(&rd);
    (void)test_rd_bits(&rd, 2U);
    assert(test_rd_bits(&rd, 1U) == 0U); /* frame_cropping_flag == 0 */

    printf("  [PASS] test_v122_h264_1080p_frame_cropping\n");
}

/* ============================================================================
 * Test 21: v122 GPU-3 H.264 + HEVC Encode Phase 1 & Node 3 / Node 4 Fence Isolation
 * ============================================================================ */
static void send_enc_prop(u32 dxvaId, u32 propId, u32 v0, u32 v1, u32 v2) {
    _Alignas(8) u8 pl[0x34];
    memset(pl, 0, sizeof(pl));
    *(u32 *)(pl + 0x08) = dxvaId;
    *(u32 *)(pl + 0x20) = propId;
    *(u32 *)(pl + 0x24) = v0;
    *(u32 *)(pl + 0x28) = v1;
    *(u32 *)(pl + 0x2C) = v2;
    send_dxva_pkt(DXVA_CMD_SESSION_PROP_V2, pl, sizeof(pl));
}

static void test_v122_encode_h264_hevc_and_node3_node4_fence_isolation(void) {
    reset_env();
    /* Wire BOTH Node 3 (Decode @ +0x70D0) AND Node 4 (Encode @ +0x70D8)! */
    *(void **)(gMockEngine + 0x70D0U)      = gMockSubEngine;
    *(void **)(gMockSubEngine + 0xF10U)    = gMockSyncTable;
    *(u32 *)(gMockSubEngine + 0xF2CU)      = 64U;
    *(void **)(gMockSubEngine + 0xF38U)    = &gMockDxkmToken;
    *(PFN_DxkmNotifyInterruptFromSubEngine *)(gMockSubEngine + 0xF68U) = mock_DxkmNotifyInterruptFromSubEngine;

    *(void **)(gMockEngine + 0x70D8U)      = gMockSubEngineEnc;
    *(void **)(gMockSubEngineEnc + 0xF10U) = gMockSyncTableEnc;
    *(u32 *)(gMockSubEngineEnc + 0xF2CU)   = 64U;
    *(void **)(gMockSubEngineEnc + 0xF38U) = &gMockDxkmTokenEnc;
    *(PFN_DxkmNotifyInterruptFromSubEngine *)(gMockSubEngineEnc + 0xF68U) = mock_DxkmNotifyInterruptFromSubEngine;

    /* 1. Open Session 1 (VP9 Decode on Node 3) & leave 1 decode frame in flight (fence 0x100) */
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 12U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x48000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x564000U);
    dxva_set_single_buf(1U, 0x2000001U, 0xD6000000U, 0x8E0000U);
    dxva_decode_vp9(1U, 1280U, 720U, 0U, 0U, 1U, 0U, 0xD8000000U, 0x4000U);
    dxva_close_fence(0x100U, 1U, MOCK_SB_IOVA);
    push_ipsc(0x20001U, 1280U, 720U, 8U, 9U);
    _Alignas(8) u8 rxOut[512];
    drain_rx(rxOut, sizeof(rxOut));

    /* 2. Open Session 2 (H.264 Encode on Node 4) -> verify CODEC=2, SECURE=0, NO DEC_DEFAULT_HEADER */
    clear_tx();
    dxva_create_session(2U, HFI_CODEC_ENCODE_AVC);
    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *sEnc = &ctx->Sess[1];
    assert(sEnc->IsEncode == 1U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_CODEC, HFI_PORT_NONE)->payload == HFI_CODEC_ENCODE_AVC);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_SECURE, HFI_PORT_NONE)->payload == 0U);
    assert(find_tx_prop(HFI_PROP_DEC_DEFAULT_HEADER, HFI_PORT_BITSTREAM) == NULL);

    /* Provide scratch pool to encoder since Session 1 currently owns FgPool */
    dxva_set_single_buf(2U, 6U, 0xA0000000U, 0x2000000U); /* 32 MiB Scratch1 for Encode internal bufs */
    send_enc_prop(2U, 0x00001001U, 1U, 1920U, 1080U);     /* Input frame size */
    send_enc_prop(2U, 0x00001001U, 2U, 1920U, 1080U);     /* Output frame size */
    send_enc_prop(2U, 0x02000034U, 5U, 0U, 0U);           /* CBR_CFR -> HFI_RC_CBR_CFR (1) */
    send_enc_prop(2U, 0x02004007U, 1U, 0U, 0U);           /* VUI timing ENABLE=1 -> INVERTED DISABLE_VUI=0! */
    send_enc_prop(2U, 0x02004013U, 60U, 0U, 0U);          /* GOP=60, B=0 -> STAGE=1 */
    send_enc_prop(2U, 0x02005001U, 8000000U, 0U, 0U);     /* 8 Mbps */
    send_enc_prop(2U, 0x01003001U, 42U, 0U, 0U);          /* Partition ID -> defensively NOP! */

    /* 3. GetSeqHdr (0x00011009) -> starts encode ports, queues ARP+BIN+COMV+NON_COMV+LINE+DPB, emits props */
    mock_bind_seqhdr_session(2U, 1U, 0xB8000000U, 0x200U);
    clear_tx();
    u32 seqPl[5] = { 20U, DXVA_CMD_ENC_SEQ_HDR_V2, 2U, 0x200U, 0xB8000000U };
    send_dxva_pkt(DXVA_CMD_ENC_SEQ_HDR_V2, seqPl, sizeof(seqPl));

    assert(*(const u32 *)find_tx_prop(HFI_PROP_PIPE, HFI_PORT_NONE)->payload == 4U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_STAGE, HFI_PORT_NONE)->payload == 1U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_DISABLE_VUI_TIMING, HFI_PORT_BITSTREAM)->payload == 0U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_ENC_RING_BIN_BUF, HFI_PORT_BITSTREAM)->payload == 0U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_RATE_CONTROL, HFI_PORT_BITSTREAM)->payload == 1U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_COLOR_FORMAT, HFI_PORT_RAW)->payload == HFI_COLOR_FMT_NV12);

    u32 arpCnt = 0U, binCnt = 0U, comvCnt = 0U, ncCnt = 0U, lineCnt = 0U, dpbCnt = 0U;
    const CAP_PKT *pArp = find_tx_buf(HFI_BUFFER_ARP, HFI_PORT_NONE, &arpCnt);
    assert(pArp != NULL && arpCnt == 1U && ((const HFI_BUF *)pArp->payload)->buffer_size == 204800U);
    assert(find_tx_buf(HFI_BUFFER_BIN, HFI_PORT_BITSTREAM, &binCnt) != NULL && binCnt == 1U);
    assert(find_tx_buf(HFI_BUFFER_COMV, HFI_PORT_BITSTREAM, &comvCnt) != NULL && comvCnt == 1U);
    assert(find_tx_buf(HFI_BUFFER_NON_COMV, HFI_PORT_BITSTREAM, &ncCnt) != NULL && ncCnt == 1U);
    assert(find_tx_buf(HFI_BUFFER_LINE, HFI_PORT_BITSTREAM, &lineCnt) != NULL && lineCnt == 1U);
    assert(find_tx_buf(HFI_BUFFER_DPB, HFI_PORT_BITSTREAM, &dpbCnt) != NULL && dpbCnt >= 2U);

    /* RX CODEC_CONFIG -> synthesized DXVA 0x00011009 (VedSeqHdrDoneCallback) */
    push_buf_done(sEnc->C2SessId, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 0U, 42U, 0ULL, HFI_BUF_FW_FLAG_CODEC_CONFIG);
    assert(drain_rx(rxOut, sizeof(rxOut)) == STATUS_SUCCESS);
    const HFI_PKT *rp = (const HFI_PKT *)(rxOut + sizeof(HFI_HDR));
    const u32 *ipl = (const u32 *)(rxOut + sizeof(HFI_HDR) + sizeof(HFI_PKT));
    assert(rp->type == DXVA_CMD_ENC_SEQ_HDR_V2 && ipl[2] == 2U && ipl[3] == 0U && ipl[4] == 42U);

    /* 4. EncodeFrame (0x00011002) + CloseActiveFenceV2 (fence 0x200 on Node 4) while Decode fence 0x100 is STILL pending! */
    clear_tx();
    _Alignas(8) u8 encPl[0x44];
    memset(encPl, 0, sizeof(encPl));
    *(u32 *)(encPl + 0x08) = 2U;           /* dxvaId */
    *(u32 *)(encPl + 0x0C) = 0x00000001U;  /* PTS hi */
    *(u32 *)(encPl + 0x10) = 0x23456789U;  /* PTS lo */
    *(u32 *)(encPl + 0x14) = 1920U;        /* CropW */
    *(u32 *)(encPl + 0x18) = 1080U;        /* CropH */
    *(u32 *)(encPl + 0x1C) = 0xB9000000U;  /* InputY */
    *(u32 *)(encPl + 0x20) = 0xB9200000U;  /* InputUV */
    *(u32 *)(encPl + 0x30) = 0xBA000000U;  /* OutputIOVA */
    *(u32 *)(encPl + 0x34) = 0x100000U;    /* OutputSize */
    *(u32 *)(encPl + 0x38) = 0x777U;       /* nInputTag */
    *(u32 *)(encPl + 0x3C) = 0U;           /* bEOS */
    send_dxva_pkt(DXVA_CMD_ENCODE_FRAME_V2, encPl, sizeof(encPl));
    dxva_close_fence(0x200U, 2U, MOCK_SB_IOVA + 0x80U);

    /* Feed RX PICTURE_TYPE=IDR(1) + BITSTREAM + RAW in one packet -> synthesized 0x00011002 & Node 4 DirectNotify(0x200)! */
    {
        _Alignas(8) u8 buf[512];
        memset(buf, 0, sizeof(buf));
        HFI_HDR *hdr = (HFI_HDR *)buf;
        hdr->session_id = sEnc->C2SessId;
        hdr->num_packets = 3U;
        u32 off = (u32)sizeof(HFI_HDR);
        HFI_PKT *p0 = (HFI_PKT *)(buf + off);
        p0->size = (u32)(sizeof(HFI_PKT) + 4U);
        p0->type = HFI_PROP_PICTURE_TYPE;
        p0->port = HFI_PORT_BITSTREAM;
        *(u32 *)(buf + off + sizeof(HFI_PKT)) = 1U; /* IDR */
        off += p0->size;

        HFI_PKT *p1 = (HFI_PKT *)(buf + off);
        p1->size = (u32)(sizeof(HFI_PKT) + sizeof(HFI_BUF));
        p1->type = HFI_CMD_BUFFER; p1->flags = 1U; p1->port = HFI_PORT_BITSTREAM;
        HFI_BUF *b1 = (HFI_BUF *)(buf + off + sizeof(HFI_PKT));
        b1->type = HFI_BUFFER_BITSTREAM; b1->index = 0U; b1->base_address = 0xBA000000ULL;
        b1->data_size = 12345U; b1->timestamp = 0x0000000123456789ULL;
        off += p1->size;

        HFI_PKT *p2 = (HFI_PKT *)(buf + off);
        p2->size = (u32)(sizeof(HFI_PKT) + sizeof(HFI_BUF));
        p2->type = HFI_CMD_BUFFER; p2->flags = 1U; p2->port = HFI_PORT_RAW;
        HFI_BUF *b2 = (HFI_BUF *)(buf + off + sizeof(HFI_PKT));
        b2->type = HFI_BUFFER_RAW; b2->index = 0U; b2->base_address = 0xB9000000ULL;
        off += p2->size;
        hdr->size = off;
        push_c2_rx_hdr(buf, off);
    }
    assert(drain_rx(rxOut, sizeof(rxOut)) == STATUS_SUCCESS);
    rp = (const HFI_PKT *)(rxOut + sizeof(HFI_HDR));
    ipl = (const u32 *)(rxOut + sizeof(HFI_HDR) + sizeof(HFI_PKT));
    assert(rp->type == DXVA_CMD_ENCODE_FRAME_V2);
    assert(ipl[2] == 2U && ipl[3] == 0U && ipl[4] == 1U && ipl[5] == 12345U);
    assert(ipl[6] == 0xBA000000U && ipl[10] == 0x1U && ipl[11] == 0x23456789U);
    assert(ipl[12] == 0xB9000000U && ipl[13] == 0xB9200000U && ipl[14] == 0x777U && ipl[15] == 0xBA000000U);

    /* Independent Node 3 vs Node 4 fence isolation! Node 4 notified 0x200 while Node 3 stayed 0! */
    assert(gDirectNotifyCallsEnc == 1U && gLastDirectFenceEnc == 0x200U);
    assert(ctx->MaxFenceNotified[1] == 0x200U);
    assert(gDirectNotifyCalls == 0U && ctx->MaxFenceNotified[0] == 0U);

    /* Now complete Node 3 Decode frame -> Node 3 notifies 0x100 independently! */
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 0x150000U, 1ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(gDirectNotifyCalls == 1U && gLastDirectFence == 0x100U && ctx->MaxFenceNotified[0] == 0x100U);
    assert(ctx->MaxFenceNotified[1] == 0x200U);

    /* 5. Encode Flush (0x00011005) & EOS (0x00011004) with 0 inflight outputs -> instant EncRxQ push + XlatNudgeIrq (Fix E5)! */
    clear_tx();
    u32 flPl[3] = { 12U, DXVA_CMD_ENC_FLUSH_V2, 2U };
    send_dxva_pkt(DXVA_CMD_ENC_FLUSH_V2, flPl, sizeof(flPl));
    assert(gTxCount == 1U && gTxPkts[0].type == HFI_PROP_IMAGE_VERSION);
    assert(drain_rx(rxOut, sizeof(rxOut)) == STATUS_SUCCESS);
    assert(((const HFI_PKT *)(rxOut + sizeof(HFI_HDR)))->type == DXVA_CMD_ENC_FLUSH_DONE_V2);

    clear_tx();
    u32 eosPl[3] = { 12U, DXVA_CMD_ENC_EOS_V2, 2U };
    send_dxva_pkt(DXVA_CMD_ENC_EOS_V2, eosPl, sizeof(eosPl));
    assert(gTxCount == 1U && gTxPkts[0].type == HFI_PROP_IMAGE_VERSION);
    assert(drain_rx(rxOut, sizeof(rxOut)) == STATUS_SUCCESS);
    assert(((const HFI_PKT *)(rxOut + sizeof(HFI_HDR)))->type == DXVA_CMD_ENC_EOS_V2);

    /* 6. HEVC Main10 (10-bit, B=2, crop 1920x1080 -> 1280x720): STAGE=2, VPSS on PORT_RAW, NON_COMV +8192 B HDR10 LUT! */
    reset_env();
    dxva_create_session(3U, HFI_CODEC_ENCODE_HEVC);
    send_enc_prop(3U, 0x00001001U, 1U, 1920U, 1080U);
    send_enc_prop(3U, 0x00001001U, 2U, 1280U, 720U);
    send_enc_prop(3U, 0x00001003U, 1U, 3U, 0U);       /* P010 10-bit */
    send_enc_prop(3U, 0x00001005U, 2U, 10U, 0U);      /* HEVC MAIN_10 */
    send_enc_prop(3U, 0x02004007U, 0U, 0U, 0U);       /* VUI timing ENABLE=0 -> INVERTED DISABLE_VUI=1! */
    send_enc_prop(3U, 0x02004013U, 60U, 2U, 0U);      /* B=2 -> STAGE=2! */
    clear_tx();
    u32 seqPl3[5] = { 20U, DXVA_CMD_ENC_SEQ_HDR_V2, 3U, 0x200U, 0xBC000000U };
    send_dxva_pkt(DXVA_CMD_ENC_SEQ_HDR_V2, seqPl3, sizeof(seqPl3));

    assert(*(const u32 *)find_tx_prop(HFI_PROP_STAGE, HFI_PORT_NONE)->payload == 2U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_COLOR_FORMAT, HFI_PORT_RAW)->payload == HFI_COLOR_FMT_P010);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_DISABLE_VUI_TIMING, HFI_PORT_BITSTREAM)->payload == 1U);
    u32 vpssCnt = 0U;
    assert(find_tx_buf(HFI_BUFFER_VPSS, HFI_PORT_RAW, &vpssCnt) != NULL && vpssCnt == 1U);
    const CAP_PKT *pNcHevc10 = find_tx_buf(HFI_BUFFER_NON_COMV, HFI_PORT_BITSTREAM, &ncCnt);
    assert(pNcHevc10 != NULL && ncCnt == 1U);
    /* 720p base NON_COMV = 0x60000 + 8192 B (0x2000) HDR10_LUT_TBL_SIZE guard = 0x62000! */
    assert(((const HFI_BUF *)pNcHevc10->payload)->buffer_size == 0x62000U);

    printf("  [PASS] test_v122_encode_h264_hevc_and_node3_node4_fence_isolation\n");
}

/* ============================================================================
 * Test 22: v124 VP9 hidden altref FENCE_WAIT_RAW_ZERO (1080p PrivDpb 0-mismatch,
 *          out-of-order safety vs FENCE_WAIT_RAW, native VP9 superframe detection)
 * ============================================================================ */
static void test_v124_vp9_hidden_altref_zero_raw_and_out_of_order_safety(void) {
    /* 1. Native VP9 superframe (marker 0xC9, 2 frames) sets willShow=1 even when forceShow=0 */
    static const u8 nativeSf[16] = {
        0x85, 0x02, 0x00, 0xAA, 0xBB, /* sub[0]: 5B hidden altref */
        0x8A, 0x00, 0x00,             /* sub[1]: 3B visible frame */
        0xC9, 0x05, 0x00, 0x03, 0x00, 0xC9, 0x00, 0x00
    };
    u8 sfOut[64];
    u32 willShow = 0U;
    u32 sfLen = XlatStageVp9Frame(nativeSf, 14U, 0U, sfOut, sizeof(sfOut), &willShow);
    assert(sfLen == 14U && willShow == 1U);

    /* 2. Exact vp9_1080p_120f.mp4 sequence under v125 VP9 Unified DPB (OPB_ENABLE=0):
     *    seq=2 visible (dpb=11), seq=3 hidden altref (dpb=12), seq=4 visible (dpb=13)
     *    Verify out-of-order BS_DONE for seq=3 NEVER steals seq=2's FENCE_WAIT_RAW and
     *    cascades cleanly once seq=2's RAW_DONE arrives! */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 16U, 0x312000U, 0xD0000000U); /* 1080p VP9 Unified DPB (PrivDpbActive=0) */
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x48000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x564000U);
    dxva_set_single_buf(1U, 0x2000001U, 0xD6000000U, 0x8E0000U);

    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, 0U, 0xD8000000U, 0x4000U);
    dxva_close_fence(0x9001U, 0xA001U, MOCK_SB_IOVA);
    push_ipsc(0x20001U, 1920U, 1080U, 8U, 9U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 3153920U, 1ULL, 0U);
    _Alignas(8) u8 rxOut[256];
    drain_rx(rxOut, sizeof(rxOut));

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];
    assert(s->PrivDpbActive == 0U);

    /* Submit seq=2 visible (dpb=11), seq=3 hidden altref (dpb=12), seq=4 visible (dpb=13) */
    memset(gMockSyncBuf, 0, 16);
    clear_tx();
    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, 11U, 0xD8010000U, 0x2000U);
    dxva_close_fence(0x9002U, 0xA002U, MOCK_SB_IOVA);
    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 0U, 12U, 0xD8020000U, 0x1000U);
    dxva_close_fence(0x9003U, 0xA003U, MOCK_SB_IOVA);
    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, 13U, 0xD8030000U, 0x2000U);
    dxva_close_fence(0x9004U, 0xA004U, MOCK_SB_IOVA);

    /* All 3 RAW buffers (11, 12, 13) MUST be queued! */
    assert((s->RawInFlightMask & ((1U << 11) | (1U << 12) | (1U << 13))) == ((1U << 11) | (1U << 12) | (1U << 13)));

    /* Out-of-order BS_DONE for seq=3 arrives BEFORE seq=2's visible RAW:
     * MUST NOT pop seq=2 (0x9002) prematurely! */
    volatile u32 *sb = (volatile u32 *)gMockSyncBuf;
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 3U, 0U, 3ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(sb[0] == 0U && sb[2] == 0U); /* seq=2 still waiting! */
    assert(ctx->RawMismatchCount == 0U);

    /* Now seq=2 visible RAW (idx=11, filled=3153920, ts=2) arrives -> cascades BOTH 0x9002 AND ready 0x9003! */
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 11U, 3153920U, 2ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(sb[0] == 0x9003U && sb[2] == 0xA003U);
    assert(ctx->RawMismatchCount == 0U);

    /* Hidden altref RAW[12] returned with READONLY does not steal seq=4 or mismatch */
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 12U, 0U, 3ULL, HFI_BUF_FW_FLAG_READONLY);
    drain_rx(rxOut, sizeof(rxOut));
    assert(sb[0] == 0x9003U && sb[2] == 0xA003U);
    assert((s->RawReadOnlyMask & (1U << 12)) != 0U);

    /* Finally seq=4 visible RAW (idx=13, filled=3153920, ts=4) arrives -> completes 0x9004 with 0 mismatches! */
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 13U, 3153920U, 4ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(sb[0] == 0x9004U && sb[2] == 0xA004U);
    assert(s->FenceHead == s->FenceTail);
    assert(s->RawInFlightMask == 0U);
    assert(ctx->RawMismatchCount == 0U);

    printf("  [PASS] test_v124_vp9_hidden_altref_zero_raw_and_out_of_order_safety\n");
}

/* ============================================================================
 * Test 23: v124 Master 14-Property Encoder Config Packet & Iris Gen2 Wire Parity
 *          (fixes ALL 6 live VFW_DBG errors observed in vp9_v123_full.etl!)
 * ============================================================================ */
static void send_enc_master_14prop(u32 dxvaId, u32 inW, u32 inH, u32 outW, u32 outH,
                                   u32 bitrate, u32 winProf, u32 winLvl, u32 cabac, u32 fpsQ16) {
    _Alignas(8) u8 pl[0x200];
    memset(pl, 0, sizeof(pl));
    *(u32 *)(pl + 0x08) = dxvaId;
    *(u32 *)(pl + 0x0C) = 14U; /* nNumProperties = 14 ([pEngine+0x5308]) */
    u32 pos = 0x20U;

    #define APPEND_MPROP(pid, psz, init_code) do { \
        *(u32 *)(pl + pos) = (pid); \
        u8 *p = pl + pos + 4U; \
        (void)p; \
        init_code \
        pos += 4U + (psz); \
    } while (0)

    APPEND_MPROP(0x00002001U, 0x10U, { *(u32 *)(p + 0) = 1U; *(u32 *)(p + 4) = fpsQ16; });
    APPEND_MPROP(0x02004001U, 0x18U, { *(u32 *)(p + 0) = bitrate; });
    APPEND_MPROP(0x02004003U, 0x04U, { *(u32 *)(p + 0) = 3U; /* VBR_CFR -> 0 */ });
    APPEND_MPROP(0x0200500BU, 0x18U, { *(u32 *)(p + 0) = 26U; });
    APPEND_MPROP(0x02005003U, 0x10U, { *(u32 *)(p + 0) = 29U; *(u32 *)(p + 4) = 0U; });
    APPEND_MPROP(0x00001005U, 0x10U, { *(u32 *)(p + 0) = winProf; *(u32 *)(p + 4) = winLvl; });
    APPEND_MPROP(0x02004006U, 0x10U, { *(u32 *)(p + 0) = 0U; });
    APPEND_MPROP(0x00001001U, 0x1CU, { *(u32 *)(p + 0) = 1U; *(u32 *)(p + 4) = inW;  *(u32 *)(p + 8) = inH; });
    APPEND_MPROP(0x00001001U, 0x1CU, { *(u32 *)(p + 0) = 2U; *(u32 *)(p + 4) = outW; *(u32 *)(p + 8) = outH; });
    APPEND_MPROP(0x02004004U, 0x40U, { *(u32 *)(p + 0) = 10U; });
    APPEND_MPROP(0x02004008U, 0x10U, { *(u32 *)(p + 0) = 1U; });
    APPEND_MPROP(0x0200400AU, 0x2CU, { *(u32 *)(p + 0) = 0U; });
    APPEND_MPROP(0x02005005U, 0x08U, { *(u32 *)(p + 0) = cabac; });
    APPEND_MPROP(0x03006001U, 0x10U, { *(u32 *)(p + 0) = 0U; });
    #undef APPEND_MPROP

    assert(pos <= sizeof(pl));
    send_dxva_pkt(DXVA_CMD_SESSION_PROP_V2, pl, pos);
}

static void test_v124_encode_master_14prop_and_iris_gen2_wire_parity(void) {
    /* Part A: 1280x720 H.264 Baseline (winProf=1, winLvl=0x1000 bitmask, cabac=1 requested -> forced 0!) */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_ENCODE_AVC);
    send_enc_master_14prop(1U, 1280U, 720U, 1280U, 720U, 2000000U, 1U, 0x1000U, 1U, 30U << 16);

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];
    assert(s->Width == 1280U && s->Height == 720U);
    assert(s->DispW == 1280U && s->DispH == 720U);
    assert(s->EncBitrate == 2000000U && s->EncGopFrames == 30U && s->EncFpsQ16 == (30U << 16));

    /* Submit direct EncodeFrame with 1280x736 NV12 linear input & 1,392,640 B output bitstream */
    clear_tx();
    _Alignas(8) u8 encPl[0x44];
    memset(encPl, 0, sizeof(encPl));
    *(u32 *)(encPl + 0x08) = 1U;
    *(u32 *)(encPl + 0x14) = 1280U;
    *(u32 *)(encPl + 0x18) = 720U;
    *(u32 *)(encPl + 0x1C) = 0xB9000000U;
    *(u32 *)(encPl + 0x20) = 0xB9000000U + (1280U * 736U); /* Exact PackOffset1 = 0xE6000! */
    *(u32 *)(encPl + 0x30) = 0xBA000000U;
    *(u32 *)(encPl + 0x34) = 1392640U; /* 0x154000 */
    send_dxva_pkt(DXVA_CMD_ENCODE_FRAME_V2, encPl, sizeof(encPl));

    /* Verify ALL 6 former VFW_DBG error properties match Iris Gen2 wire spec! */
    const CAP_PKT *pLin = find_tx_prop(HFI_PROP_LINEAR_STRIDE_SCANLINE, HFI_PORT_RAW);
    assert(pLin != NULL && pLin->payloadInfo == HFI_PAYLOAD_64_PACKED && pLin->payloadSize == 8U);
    assert(((const u32 *)pLin->payload)[0] == ((1280U << 16) | 736U));
    assert(((const u32 *)pLin->payload)[1] == ((1280U << 16) | 368U));

    const CAP_PKT *pFps = find_tx_prop(HFI_PROP_FRAME_RATE, HFI_PORT_BITSTREAM);
    assert(pFps != NULL && pFps->payloadInfo == HFI_PAYLOAD_Q16 && *(const u32 *)pFps->payload == (30U << 16));
    assert(find_tx_prop(HFI_PROP_FRAME_RATE, HFI_PORT_RAW) == NULL);

    const CAP_PKT *pRes = find_tx_prop(HFI_PROP_BITSTREAM_RESOLUTION, HFI_PORT_BITSTREAM);
    assert(pRes != NULL && *(const u32 *)pRes->payload == ((1280U << 16) | 720U));

    const CAP_PKT *pProf = find_tx_prop(HFI_PROP_PROFILE, HFI_PORT_BITSTREAM);
    assert(pProf != NULL && *(const u32 *)pProf->payload == 0U); /* Baseline -> 0 */
    const CAP_PKT *pLvl = find_tx_prop(HFI_PROP_LEVEL, HFI_PORT_BITSTREAM);
    assert(pLvl != NULL && *(const u32 *)pLvl->payload == 15U); /* Bitmask 0x1000 -> L5.1 (15) */

    const CAP_PKT *pCab = find_tx_prop(HFI_PROP_CABAC_SESSION, HFI_PORT_BITSTREAM);
    assert(pCab != NULL && pCab->payloadInfo == HFI_PAYLOAD_U32 && *(const u32 *)pCab->payload == 0U);

    const CAP_PKT *pSeq = find_tx_prop(HFI_PROP_SEQ_HEADER_MODE, HFI_PORT_BITSTREAM);
    assert(pSeq != NULL && *(const u32 *)pSeq->payload == 2U); /* JOINED_WITH_1ST_FRAME (non-zero!) */

    /* Verify ZERO HFI_CMD_SUBSCRIBE_MODE on encoder PORT_RAW (no invalid HFI_PROP_NO_OUTPUT!) */
    for (u32 i = 0; i < gTxCount; i++) {
        assert(!(gTxPkts[i].type == HFI_CMD_SUBSCRIBE_MODE && gTxPkts[i].port == HFI_PORT_RAW));
    }

    /* Verify ETB/FTB buffer_size exact & never rounded past allocation */
    u32 bsCnt = 0U, rawCnt = 0U;
    const CAP_PKT *pOut = find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt);
    assert(pOut != NULL && bsCnt == 1U && ((const HFI_BUF *)pOut->payload)->buffer_size == 1392640U);
    const CAP_PKT *pIn = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pIn != NULL && rawCnt == 1U && ((const HFI_BUF *)pIn->payload)->buffer_size == 1413120U);

    /* Part B: 1920x1080 H.264 High (winProf=4, cabac=1) -> 16-aligned 1920x1088 + crop bottom=8 + CABAC=1! */
    reset_env();
    dxva_create_session(2U, HFI_CODEC_ENCODE_AVC);
    send_enc_master_14prop(2U, 1920U, 1080U, 1920U, 1080U, 8000000U, 4U, 0x8000U, 1U, 60U << 16);
    clear_tx();
    u32 seqPl2[5] = { 20U, DXVA_CMD_ENC_SEQ_HDR_V2, 2U, 0x200U, 0xBC000000U };
    send_dxva_pkt(DXVA_CMD_ENC_SEQ_HDR_V2, seqPl2, sizeof(seqPl2));

    pRes = find_tx_prop(HFI_PROP_BITSTREAM_RESOLUTION, HFI_PORT_BITSTREAM);
    assert(pRes != NULL && *(const u32 *)pRes->payload == ((1920U << 16) | 1088U)); /* 1080 -> 1088 (mod 16!) */
    const CAP_PKT *pCrop = find_tx_prop(HFI_PROP_CROP_OFFSETS, HFI_PORT_BITSTREAM);
    assert(pCrop != NULL && ((const u32 *)pCrop->payload)[0] == 0U && ((const u32 *)pCrop->payload)[1] == 8U);
    pCab = find_tx_prop(HFI_PROP_CABAC_SESSION, HFI_PORT_BITSTREAM);
    assert(pCab != NULL && pCab->payloadInfo == HFI_PAYLOAD_U32 && *(const u32 *)pCab->payload == 1U);
    pSeq = find_tx_prop(HFI_PROP_SEQ_HEADER_MODE, HFI_PORT_BITSTREAM);
    assert(pSeq != NULL && *(const u32 *)pSeq->payload == 1U); /* SEPARATE for GetSeqHdr */

    /* Part C: 1280x720 HEVC Main (winProf=1, winLvl=0x80) -> 32-aligned 1280x736 + crop bottom=16 + L5.1 (8)! */
    reset_env();
    dxva_create_session(3U, HFI_CODEC_ENCODE_HEVC);
    send_enc_master_14prop(3U, 1280U, 720U, 1280U, 720U, 4000000U, 1U, 0x80U, 0U, 30U << 16);
    clear_tx();
    u32 seqPl3[5] = { 20U, DXVA_CMD_ENC_SEQ_HDR_V2, 3U, 0x200U, 0xBD000000U };
    send_dxva_pkt(DXVA_CMD_ENC_SEQ_HDR_V2, seqPl3, sizeof(seqPl3));

    pRes = find_tx_prop(HFI_PROP_BITSTREAM_RESOLUTION, HFI_PORT_BITSTREAM);
    assert(pRes != NULL && *(const u32 *)pRes->payload == ((1280U << 16) | 736U)); /* 720 -> 736 (mod 32 for HEVC!) */
    pCrop = find_tx_prop(HFI_PROP_CROP_OFFSETS, HFI_PORT_BITSTREAM);
    assert(pCrop != NULL && ((const u32 *)pCrop->payload)[1] == 16U);
    pProf = find_tx_prop(HFI_PROP_PROFILE, HFI_PORT_BITSTREAM);
    assert(pProf != NULL && *(const u32 *)pProf->payload == 0U);
    pLvl = find_tx_prop(HFI_PROP_LEVEL, HFI_PORT_BITSTREAM);
    assert(pLvl != NULL && *(const u32 *)pLvl->payload == 8U); /* HEVC L5.1 (8) */

    printf("  [PASS] test_v124_encode_master_14prop_and_iris_gen2_wire_parity\n");
}

/* ============================================================================
 * Test 24: v125 Bug 1A — StageInFlight[64] 256B-aligned non-4KB-aligned slots
 *          release cleanly across 100 consecutive frames with ZERO leaks!
 * ============================================================================ */
static void test_v125_stage_inflight_zero_leak_100_frames(void) {
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 16U, 0x312000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x48000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x564000U);
    dxva_set_single_buf(1U, 0x2000001U, 0xD6000000U, 0x8E0000U);

    /* Map 512B VP9 bitstream input so every frame allocates a 768B (0x300) staging slot ->
     * steps through non-4KB-aligned addr_offset values (0x300, 0x600, 0x900, 0xC00, 0xF00, ...)! */
    static u8 vp9Frame[512];
    memset(vp9Frame, 0x42, sizeof(vp9Frame));
    vp9Frame[0] = 0x82U; vp9Frame[1] = 0x49U; vp9Frame[2] = 0x83U; vp9Frame[3] = 0x42U;
    u8 vcmH[0x70], mdlH[0x30];
    mock_vcm_map_input(0xD8000000U, vp9Frame, sizeof(vp9Frame), vcmH, mdlH);

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    _Alignas(8) u8 rxOut[256];
    u32 nonZeroAddrOffCount = 0U;

    for (u32 f = 0U; f < 100U; f++) {
        u32 dpbIdx = f & 15U;
        clear_tx();
        dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, dpbIdx, 0xD8000000U, 512U);
        dxva_close_fence(0xB000U + f, 0xC000U + f, MOCK_SB_IOVA);

        u32 bsCnt = 0U;
        const CAP_PKT *pBs = find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt);
        assert(pBs != NULL && bsCnt == 1U);
        const HFI_BUF *bBs = (const HFI_BUF *)pBs->payload;
        u64 txBase = bBs->base_address;
        u32 txOff  = bBs->addr_offset;
        u32 txIdx  = bBs->index;
        u64 txTs   = bBs->timestamp;
        assert(txBase + txOff >= MOCK_STAGE_IOVA && txBase + txOff < (u64)MOCK_STAGE_IOVA + STAGE_BUF_SIZE);
        assert((txBase & 0xFFFULL) == 0ULL);
        if (txOff != 0U) nonZeroAddrOffCount++;

        if (f == 0U) {
            push_ipsc(0x20001U, 1920U, 1080U, 8U, 9U);
            drain_rx(rxOut, sizeof(rxOut));
        }

        /* Return BS_DONE with the EXACT split (base_address, addr_offset) just like vpu35_4v.mbn! */
        push_buf_done_addr(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, txIdx, txBase, txOff, 0U, txTs, 0U);
        push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, dpbIdx, 3153920U, txTs, 0U);
        drain_rx(rxOut, sizeof(rxOut));
        drain_rx(rxOut, sizeof(rxOut));
    }

    assert(nonZeroAddrOffCount >= 90U); /* Must have exercised split non-4KB offsets extensively */
    assert(ctx->StageBusyDrops == 0U);
    for (u32 i = 0U; i < MAX_STAGE_INFLIGHT; i++) {
        assert(ctx->StageInFlight[i].InUse == 0U);
    }

    /* Defense-in-depth check: interior-range IOVA release when exact offset doesn't match */
    u8 *stVa = NULL;
    u32 stIova = 0U;
    assert(XlatStageAlloc(ctx, 0x20001U, 512U, &stVa, &stIova) == 1U);
    XlatStageReleaseByIova(ctx, stIova + 0x100U);
    for (u32 i = 0U; i < MAX_STAGE_INFLIGHT; i++) {
        assert(ctx->StageInFlight[i].InUse == 0U);
    }

    printf("  [PASS] test_v125_stage_inflight_zero_leak_100_frames (nonZeroOff=%u/100, drops=0)\n",
           nonZeroAddrOffCount);
}

/* ============================================================================
 * Test 25: v125 Bug 1B & 1C — VP9 1080p Unified DPB (OPB_ENABLE=0, seq=13 altref
 *          RAW[12] + BS_DONE/NO_OUTPUT + READONLY/RELEASE_DONE) AND
 *          HFI_PROP_UBWC_STRIDE_SCANLINE emitted for ALL 4 decode codecs!
 * ============================================================================ */
static void test_v125_vp9_unified_dpb_and_ubwc_stride_scanline_all_4_codecs(void) {
    _Alignas(8) u8 rxOut[256];

    /* 1. VP9 1080p Unified DPB + hidden altref seq=13 (RAW[12]) + READONLY/RELEASE_DONE + UBWC_STRIDE_SCANLINE */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 16U, 0x312000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x48000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x564000U);
    dxva_set_single_buf(1U, 0x2000001U, 0xD6000000U, 0x8E0000U);

    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, 0U, 0xD8000000U, 0x4000U);
    dxva_close_fence(0xD001U, 0xE001U, MOCK_SB_IOVA);
    clear_tx();
    push_ipsc(0x20001U, 1920U, 1080U, 8U, 9U);
    drain_rx(rxOut, sizeof(rxOut));

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];
    assert(s->PrivDpbActive == 0U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_OPB_ENABLE, HFI_PORT_RAW)->payload == 0U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_DPB) == 0U);
    const CAP_PKT *pUbwcVp9 = find_tx_prop(HFI_PROP_UBWC_STRIDE_SCANLINE, HFI_PORT_RAW);
    assert(pUbwcVp9 != NULL && pUbwcVp9->payloadInfo == HFI_PAYLOAD_U32_ARRAY && pUbwcVp9->payloadSize == 16U);
    const u32 *uv = (const u32 *)pUbwcVp9->payload;
    assert(uv[0] == ((1920U << 16) | 1088U));
    assert(uv[1] == ((1920U << 16) | 544U));
    assert(uv[2] == ((64U << 16) | 144U));
    assert(uv[3] == ((64U << 16) | 80U));

    /* Advance 12 visible frames so hidden altref is exact seq=13 on dpbIdx=12 */
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 3153920U, 1ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    for (u32 seq = 2U; seq <= 12U; seq++) {
        u32 idx = (seq - 1U) & 15U;
        dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, idx, 0xD8000000U + seq * 0x1000U, 0x2000U);
        dxva_close_fence(0xD000U + seq, 0xE000U + seq, MOCK_SB_IOVA);
        push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, idx, 3153920U, (u64)seq, 0U);
        drain_rx(rxOut, sizeof(rxOut));
    }
    assert(s->FrameSeq == 12U);

    /* seq=13 hidden altref on dpbIdx=12 -> queues RAW[12], completes on BS_DONE(ts=13), tracks READONLY + RELEASE_DONE */
    memset(gMockSyncBuf, 0, 16);
    clear_tx();
    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 0U, 12U, 0xD800D000U, 0x1000U);
    assert(s->FrameSeq == 13U);
    dxva_close_fence(0xD013U, 0xE013U, MOCK_SB_IOVA);
    u32 rawCnt = 0U;
    const CAP_PKT *pRaw12 = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pRaw12 != NULL && rawCnt == 1U && ((const HFI_BUF *)pRaw12->payload)->index == 12U);
    assert((s->RawInFlightMask & (1U << 12)) != 0U);

    volatile u32 *sb = (volatile u32 *)gMockSyncBuf;
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 13U, 0U, 13ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(sb[0] == 0xD013U && sb[2] == 0xE013U);
    assert(s->FenceHead == s->FenceTail);
    assert(ctx->RawMismatchCount == 0U);

    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 12U, 0U, 13ULL, HFI_BUF_FW_FLAG_READONLY);
    drain_rx(rxOut, sizeof(rxOut));
    assert((s->RawReadOnlyMask & (1U << 12)) != 0U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 12U, 0U, 13ULL, HFI_BUF_FW_FLAG_RELEASE_DONE);
    drain_rx(rxOut, sizeof(rxOut));
    assert((s->RawReadOnlyMask & (1U << 12)) == 0U);
    assert(ctx->RawMismatchCount == 0U);

    /* 2. H.264 1080p 8-bit NV12_UBWC -> emits HFI_PROP_UBWC_STRIDE_SCANLINE & v136 CB_1947 Split-DPB (PrivDpbActive=1) */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_AVC);
    dxva_set_dpb(1U, 12U, 0x312000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x200000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x600000U);
    dxva_decode_h264(1U, 1920U, 1088U, 0U, 0xD8000000U, 0x4000U);
    dxva_close_fence(0xF001U, 0xF101U, MOCK_SB_IOVA);
    clear_tx();
    push_ipsc(0x20001U, 1920U, 1080U, 8U, 9U);
    drain_rx(rxOut, sizeof(rxOut));
    ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    s = &ctx->Sess[0];
    assert(s->PrivDpbActive == 1U);
    const CAP_PKT *pUbwcAvc = find_tx_prop(HFI_PROP_UBWC_STRIDE_SCANLINE, HFI_PORT_RAW);
    assert(pUbwcAvc != NULL && pUbwcAvc->payloadInfo == HFI_PAYLOAD_U32_ARRAY && pUbwcAvc->payloadSize == 16U);
    assert(((const u32 *)pUbwcAvc->payload)[0] == ((1920U << 16) | 1088U));

#if XLAT_ENABLE_HEVC
    /* 3. HEVC 1080p 10-bit TP10_UBWC -> emits HFI_PROP_UBWC_STRIDE_SCANLINE with TP10 geometry & v136 CB_1947 Split-DPB */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_HEVC);
    dxva_set_dpb(1U, 12U, 0x400000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x400000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x300000U);
    {
        _Alignas(8) u8 pl[0x120];
        memset(pl, 0, sizeof(pl));
        *(u32 *)(pl + 0x08) = 1U;
        u8 *pp = pl + 0x10;
        *(u16 *)(pp + 0x00) = 240U;    /* 1920 / 8 */
        *(u16 *)(pp + 0x02) = 135U;    /* 1080 / 8 */
        *(u16 *)(pp + 0x04) = 0x40A1U; /* chroma=4:2:0, 10-bit (bdLuma=2, bdChroma=2) */
        pp[0x06] = 0U; pp[0x07] = 4U; pp[0x09] = 3U; pp[0x0B] = 3U;
        pp[0x0C] = 1U; pp[0x0D] = 1U; pp[0x0E] = 1U;
        *(u32 *)(pp + 0x20) = 1U;
        memset(pp + 0xDC, 0xFF, 24);
        *(u32 *)(pl + 0x104) = 0xD8000000U;
        *(u32 *)(pl + 0x108) = 0x1000U;
        *(u32 *)(pl + 0x10C) = 64U;
        send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, pl, sizeof(pl));
        dxva_close_fence(0xF002U, 0xF102U, MOCK_SB_IOVA);
    }
    clear_tx();
    push_ipsc(0x20001U, 1920U, 1080U, 10U, 9U);
    drain_rx(rxOut, sizeof(rxOut));
    ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    s = &ctx->Sess[0];
    assert(s->PrivDpbActive == 1U);
    const CAP_PKT *pUbwcHevc = find_tx_prop(HFI_PROP_UBWC_STRIDE_SCANLINE, HFI_PORT_RAW);
    assert(pUbwcHevc != NULL && pUbwcHevc->payloadInfo == HFI_PAYLOAD_U32_ARRAY && pUbwcHevc->payloadSize == 16U);
    const u32 *uh = (const u32 *)pUbwcHevc->payload;
    assert(uh[0] == ((2560U << 16) | 1088U));
    assert(uh[1] == ((2560U << 16) | 544U));
    assert(uh[2] == ((64U << 16) | 272U));
    assert(uh[3] == ((64U << 16) | 144U));
#endif

#if XLAT_ENABLE_AV1
    /* 4. AV1 1080p 8-bit NV12_UBWC -> emits HFI_PROP_UBWC_STRIDE_SCANLINE & v136 CB_1947 Split-DPB + PARTIAL_DATA CB_PXL! */
    reset_env();
    static u8 dummyPart[64];
    u8 vcmPart[0x70], mdlPart[0x30];
    mock_vcm_map_input_cb(0xD4800000U, dummyPart, 0x40000U, 1U, vcmPart, mdlPart);
    dxva_create_session(1U, HFI_CODEC_DECODE_AV1);
    dxva_set_dpb(1U, 12U, 0x312000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x280000U);
    dxva_set_single_buf(1U, 5U, 0xD4800000U, 0x40000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x300000U);
    clear_tx();
    {
        _Alignas(8) u8 pktPl[0x3D0];
        build_av1_decode_pkt(pktPl, sizeof(pktPl), 1U, 1920U, 1080U, 0U, 0U, 1U, 0xD8000000U, 8U);
        send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, pktPl, sizeof(pktPl));
        dxva_close_fence(0xF003U, 0xF103U, MOCK_SB_IOVA);
    }
    u32 partCnt = 0U;
    const CAP_PKT *pPart = find_tx_buf(HFI_BUFFER_PARTIAL_DATA, HFI_PORT_BITSTREAM, &partCnt);
    assert(pPart != NULL && partCnt == 1U);
    assert((((const HFI_BUF *)pPart->payload)->flags & HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL) != 0U);
    clear_tx();
    push_ipsc(0x20001U, 1920U, 1080U, 8U, 11U);
    drain_rx(rxOut, sizeof(rxOut));
    ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    s = &ctx->Sess[0];
    assert(s->PrivDpbActive == 1U);
    const CAP_PKT *pUbwcAv1 = find_tx_prop(HFI_PROP_UBWC_STRIDE_SCANLINE, HFI_PORT_RAW);
    assert(pUbwcAv1 != NULL && pUbwcAv1->payloadInfo == HFI_PAYLOAD_U32_ARRAY && pUbwcAv1->payloadSize == 16U);
    assert(((const u32 *)pUbwcAv1->payload)[0] == ((1920U << 16) | 1088U));
#endif

    printf("  [PASS] test_v125_vp9_unified_dpb_and_ubwc_stride_scanline_all_4_codecs\n");
}

/* ============================================================================
 * Test 26: v126 Encode Fixes E1 (PICTURE_TYPE pre-scan, zero lag, no stale leak),
 *          E2 (HFI_CMD_DRAIN NON_DISCARDABLE + EncRxQ multi-event FIFO + out-of-order
 *              DRAIN-before-frame + LAST with data_size>0),
 *          E3 (HFI_PROP_QUALITY_MODE 1/2 & HFI_PROP_SEQ_HEADER_MODE 1/4/2)
 * ============================================================================ */
static void push_enc_rx_buf_then_pictype(u32 c2SessId, u32 idx, u32 outIova, u32 dataSz, u64 pts, u32 bufFlags, u32 picType, u32 withDrainAck) {
    _Alignas(8) u8 buf[512];
    memset(buf, 0, sizeof(buf));
    HFI_HDR *hdr = (HFI_HDR *)buf;
    hdr->session_id = c2SessId;
    hdr->num_packets = 1U + (picType ? 1U : 0U) + (withDrainAck ? 1U : 0U);
    u32 off = (u32)sizeof(HFI_HDR);

    /* Deliberately pack HFI_CMD_BUFFER BEFORE HFI_PROP_PICTURE_TYPE (exact live VPU35 order!) */
    HFI_PKT *p0 = (HFI_PKT *)(buf + off);
    p0->size = (u32)(sizeof(HFI_PKT) + sizeof(HFI_BUF));
    p0->type = HFI_CMD_BUFFER;
    p0->flags = 1U;
    p0->port = HFI_PORT_BITSTREAM;
    HFI_BUF *b0 = (HFI_BUF *)(buf + off + sizeof(HFI_PKT));
    b0->type = HFI_BUFFER_BITSTREAM;
    b0->index = idx;
    b0->base_address = (u64)outIova;
    b0->data_size = dataSz;
    b0->timestamp = pts;
    b0->flags = bufFlags;
    off += p0->size;

    if (picType) {
        HFI_PKT *p1 = (HFI_PKT *)(buf + off);
        p1->size = (u32)(sizeof(HFI_PKT) + 4U);
        p1->type = HFI_PROP_PICTURE_TYPE;
        p1->port = HFI_PORT_BITSTREAM;
        *(u32 *)(buf + off + sizeof(HFI_PKT)) = picType;
        off += p1->size;
    }
    if (withDrainAck) {
        HFI_PKT *p2 = (HFI_PKT *)(buf + off);
        p2->size = (u32)sizeof(HFI_PKT);
        p2->type = HFI_CMD_DRAIN;
        p2->flags = 1U;
        p2->port = HFI_PORT_RAW;
        off += p2->size;
    }
    hdr->size = off;
    push_c2_rx_hdr(buf, off);
}

static void submit_enc_frame_simple(u32 dxvaId, u32 inY, u32 outIova, u32 tag, u64 pts) {
    _Alignas(8) u8 encPl[0x44];
    memset(encPl, 0, sizeof(encPl));
    *(u32 *)(encPl + 0x08) = dxvaId;
    *(u32 *)(encPl + 0x0C) = (u32)(pts >> 32);
    *(u32 *)(encPl + 0x10) = (u32)(pts & 0xFFFFFFFFULL);
    *(u32 *)(encPl + 0x14) = 1280U;
    *(u32 *)(encPl + 0x18) = 720U;
    *(u32 *)(encPl + 0x1C) = inY;
    *(u32 *)(encPl + 0x20) = inY + (1280U * 736U);
    *(u32 *)(encPl + 0x30) = outIova;
    *(u32 *)(encPl + 0x34) = 0x100000U;
    *(u32 *)(encPl + 0x38) = tag;
    send_dxva_pkt(DXVA_CMD_ENCODE_FRAME_V2, encPl, sizeof(encPl));
}

static void test_v126_encode_e1_pictype_e2_drain_fifo_e3_enums(void) {
    _Alignas(8) u8 rxOut[512];
    u32 outPending = 0U;

    /* ---- (a) Fix E1: HFI_CMD_BUFFER BEFORE HFI_PROP_PICTURE_TYPE -> 0-frame lag + no stale leak ---- */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_ENCODE_AVC);
    send_enc_master_14prop(1U, 1280U, 720U, 1280U, 720U, 2000000U, 1U, 0x1000U, 0U, 30U << 16);
    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];

    /* Frame 1: HFI_CMD_BUFFER followed by HFI_PROP_PICTURE_TYPE = 0x10 (CRA/keyframe) -> MUST be FrameType=1 */
    submit_enc_frame_simple(1U, 0xB9000000U, 0xBA000000U, 101U, 1000ULL);
    push_enc_rx_buf_then_pictype(s->C2SessId, 0U, 0xBA000000U, 0x1a9U, 1000ULL, 0U, 0x10U, 0U);
    outPending = 99U;
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_SUCCESS);
    const HFI_PKT *rp = (const HFI_PKT *)(rxOut + sizeof(HFI_HDR));
    const u32 *ipl = (const u32 *)(rxOut + sizeof(HFI_HDR) + sizeof(HFI_PKT));
    assert(rp->type == DXVA_CMD_ENCODE_FRAME_V2 && ipl[4] == 1U && ipl[5] == 0x1a9U);
    assert(s->EncLastPicType == 0U); /* Consumed & cleared — zero stale leak! */

    /* Frame 2: HFI_CMD_BUFFER followed by HFI_PROP_PICTURE_TYPE = 0x02 (P) -> MUST be FrameType=2 */
    submit_enc_frame_simple(1U, 0xB9200000U, 0xBA100000U, 102U, 2000ULL);
    push_enc_rx_buf_then_pictype(s->C2SessId, 1U, 0xBA100000U, 0xafU, 2000ULL, 0U, 0x02U, 0U);
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_SUCCESS);
    assert(rp->type == DXVA_CMD_ENCODE_FRAME_V2 && ipl[4] == 2U && ipl[5] == 0xafU);

    /* Frame 2b: HFI_PICTURE_IDR (0x01), HFI_PICTURE_I (0x08), HFI_PICTURE_BLA (0x20) -> 1; B (0x04) -> 4; omitted -> 2 (no stale IDR!) */
    static const u32 kPicIn[5]  = { 0x01U, 0x08U, 0x20U, 0x04U, 0x00U };
    static const u32 kPicExp[5] = { 1U,    1U,    1U,    4U,    2U    };
    for (u32 pi = 0U; pi < 5U; pi++) {
        u32 outA = 0xBA200000U + pi * 0x100000U;
        submit_enc_frame_simple(1U, 0xB9300000U + pi * 0x200000U, outA, 110U + pi, 3000ULL + pi * 1000ULL);
        push_enc_rx_buf_then_pictype(s->C2SessId, (s->FrameSeq - 1U) & ENC_INFLIGHT_MSK, outA, 0x80U, 3000ULL + pi * 1000ULL, 0U, kPicIn[pi], 0U);
        assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_SUCCESS);
        assert(rp->type == DXVA_CMD_ENCODE_FRAME_V2 && ipl[4] == kPicExp[pi]);
    }

    /* ---- (b) Fix E2: DRAIN sent with NON_DISCARDABLE + batched Frame 3 + DRAIN ack -> 2 sequential reads! ---- */
    submit_enc_frame_simple(1U, 0xB9800000U, 0xBA800000U, 103U, 9000ULL);
    clear_tx();
    u32 eosPl[3] = { 12U, DXVA_CMD_ENC_EOS_V2, 1U };
    send_dxva_pkt(DXVA_CMD_ENC_EOS_V2, eosPl, sizeof(eosPl));
    assert(gTxCount == 1U && gTxPkts[0].type == HFI_CMD_DRAIN && gTxPkts[0].port == HFI_PORT_RAW);
    assert((gTxPkts[0].flags & (HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESP_REQUIRED | HFI_HOST_FLAGS_NON_DISCARDABLE))
           == (HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESP_REQUIRED | HFI_HOST_FLAGS_NON_DISCARDABLE));

    /* Batched Frame 3 BITSTREAM (0xaf) + PICTURE_TYPE=P + HFI_CMD_DRAIN ack in single hfi_header */
    push_enc_rx_buf_then_pictype(s->C2SessId, (s->FrameSeq - 1U) & ENC_INFLIGHT_MSK, 0xBA800000U, 0xafU, 9000ULL, 0U, 0x02U, 1U);
    outPending = 0U;
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_SUCCESS);
    assert(rp->type == DXVA_CMD_ENCODE_FRAME_V2 && ipl[4] == 2U && ipl[5] == 0xafU);
    assert(outPending == 1U); /* VedDPC MUST loop immediately for queued EOS! */

    /* Second XlatOnRead immediately delivers EOS (0x11004) from EncRxQ without waiting for another IRQ! */
    outPending = 99U;
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_SUCCESS);
    assert(rp->type == DXVA_CMD_ENC_EOS_V2 && ipl[2] == 1U && ipl[3] == 0U);
    assert(outPending == 0U);
    assert(ctx->EncRxHead == ctx->EncRxTail);

    /* ---- (c) Fix E2: HFI_CMD_DRAIN ack arrives BEFORE Frame 3 completes -> EOS held until Frame 3 returns! ---- */
    submit_enc_frame_simple(1U, 0xB9900000U, 0xBA900000U, 104U, 10000ULL);
    send_dxva_pkt(DXVA_CMD_ENC_EOS_V2, eosPl, sizeof(eosPl));
    push_c2_rx_one(s->C2SessId, HFI_CMD_DRAIN, 1U, HFI_PORT_RAW, NULL, 0U);
    outPending = 99U;
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_UNSUCCESSFUL);
    assert(s->EncDrainAcked == 1U && s->EncEosPending == 1U);

    /* Now Frame 3 completes -> XlatOnRead #1 returns Frame 3 (outPending=1), #2 returns EOS (0x11004)! */
    push_enc_rx_buf_then_pictype(s->C2SessId, (s->FrameSeq - 1U) & ENC_INFLIGHT_MSK, 0xBA900000U, 0xafU, 10000ULL, 0U, 0x02U, 0U);
    outPending = 0U;
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_SUCCESS);
    assert(rp->type == DXVA_CMD_ENCODE_FRAME_V2 && ipl[5] == 0xafU && outPending == 1U);
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_SUCCESS);
    assert(rp->type == DXVA_CMD_ENC_EOS_V2 && outPending == 0U);
    assert(s->EncDrainAcked == 0U && s->EncEosPending == 0U);

    /* ---- (d) Fix E2: HFI_BUF_FW_FLAG_LAST with data_size > 0 -> emits BOTH Frame AND EOS (no dup on trailing DRAIN)! ---- */
    submit_enc_frame_simple(1U, 0xB9A00000U, 0xBAA00000U, 105U, 11000ULL);
    send_dxva_pkt(DXVA_CMD_ENC_EOS_V2, eosPl, sizeof(eosPl));
    push_enc_rx_buf_then_pictype(s->C2SessId, (s->FrameSeq - 1U) & ENC_INFLIGHT_MSK, 0xBAA00000U, 0xafU, 11000ULL, HFI_BUF_FW_FLAG_LAST, 0x02U, 0U);
    outPending = 0U;
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_SUCCESS);
    assert(rp->type == DXVA_CMD_ENCODE_FRAME_V2 && ipl[5] == 0xafU && outPending == 1U);
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_SUCCESS);
    assert(rp->type == DXVA_CMD_ENC_EOS_V2 && outPending == 0U);
    /* Trailing DRAIN ack after LAST already emitted EOS MUST NOT emit a duplicate EOS! */
    push_c2_rx_one(s->C2SessId, HFI_CMD_DRAIN, 1U, HFI_PORT_RAW, NULL, 0U);
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_UNSUCCESSFUL);

    /* ---- (e) Fix E3: HFI_PROP_QUALITY_MODE emits 1/2 & HFI_PROP_SEQ_HEADER_MODE emits 1/4/2 ---- */
    /* Case e1: Default (EncLowPower=0, EncPrependSpsPps=0, direct frame) -> QUALITY=1 (MAX_QUALITY), SEQ_HDR=2 (JOINED) */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_ENCODE_AVC);
    send_enc_master_14prop(1U, 1280U, 720U, 1280U, 720U, 2000000U, 1U, 0x1000U, 0U, 30U << 16);
    clear_tx();
    submit_enc_frame_simple(1U, 0xB9000000U, 0xBA000000U, 201U, 1000ULL);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_QUALITY_MODE, HFI_PORT_BITSTREAM)->payload == 1U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_SEQ_HEADER_MODE, HFI_PORT_BITSTREAM)->payload == 2U);

    /* Case e2: EncLowPower=1 (0x0200500A) + EncPrependSpsPps=1 (0x02004002) -> QUALITY=2 (POWER_SAVE), SEQ_HDR=4 (PREFIX_WITH_SYNC_FRAME) */
    reset_env();
    dxva_create_session(2U, HFI_CODEC_ENCODE_AVC);
    send_enc_master_14prop(2U, 1280U, 720U, 1280U, 720U, 2000000U, 1U, 0x1000U, 0U, 30U << 16);
    send_enc_prop(2U, 0x0200500AU, 1U, 0U, 0U); /* EncLowPower = 1 */
    send_enc_prop(2U, 0x02004002U, 1U, 0U, 0U); /* EncPrependSpsPps = 1 */
    clear_tx();
    submit_enc_frame_simple(2U, 0xB9000000U, 0xBA000000U, 202U, 1000ULL);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_QUALITY_MODE, HFI_PORT_BITSTREAM)->payload == 2U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_SEQ_HEADER_MODE, HFI_PORT_BITSTREAM)->payload == 4U);

    /* Case e3: GetSeqHdr with EncPrependSpsPps=0 -> SEQ_HDR=1 (SEPARATE_FRAME) */
    reset_env();
    dxva_create_session(3U, HFI_CODEC_ENCODE_AVC);
    send_enc_master_14prop(3U, 1280U, 720U, 1280U, 720U, 2000000U, 1U, 0x1000U, 0U, 30U << 16);
    send_enc_prop(3U, 0x02004002U, 0U, 0U, 0U);
    clear_tx();
    u32 seqPl[5] = { 20U, DXVA_CMD_ENC_SEQ_HDR_V2, 3U, 0x200U, 0xBC000000U };
    send_dxva_pkt(DXVA_CMD_ENC_SEQ_HDR_V2, seqPl, sizeof(seqPl));
    assert(*(const u32 *)find_tx_prop(HFI_PROP_SEQ_HEADER_MODE, HFI_PORT_BITSTREAM)->payload == 1U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_QUALITY_MODE, HFI_PORT_BITSTREAM)->payload == 1U);

    printf("  [PASS] test_v126_encode_e1_pictype_e2_drain_fifo_e3_enums\n");
}

/* ============================================================================
 * Test 26: v127 Fix E4 (Master 14-prop & 3-prop nNumProperties at pl+0x1C) +
 *          Fix E5 (Zero-extra-output-buffer EOS completion with & without inflight!)
 * ============================================================================ */
static void test_v127_encode_e4_mprop_off1c_and_e5_zero_extra_out_eos(void) {
    /* (a) Fix E4: Real qcdxkm8480 PAGE:0x7e6024 layout has nNumProperties at pl+0x1C (pl+0x0C == 0!) */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_ENCODE_AVC);

    _Alignas(8) u8 pl[0x200];
    memset(pl, 0, sizeof(pl));
    *(u32 *)(pl + 0x08) = 1U;
    *(u32 *)(pl + 0x0C) = 0U;   /* Real KMD leaves pl+0x0C == 0! */
    *(u32 *)(pl + 0x1C) = 14U;  /* Exact nNumProperties offset from PAGE:0x7e6024! */
    u32 pos = 0x20U;
    #define APPEND_M1C(pid, psz, init_code) do { \
        *(u32 *)(pl + pos) = (pid); \
        u8 *p = pl + pos + 4U; (void)p; \
        init_code \
        pos += 4U + (psz); \
    } while (0)
    APPEND_M1C(0x00002001U, 0x10U, { *(u32 *)(p + 0) = 1U; *(u32 *)(p + 4) = 30U << 16; });
    APPEND_M1C(0x02004001U, 0x18U, { *(u32 *)(p + 0) = 2500000U; });
    APPEND_M1C(0x02004003U, 0x04U, { *(u32 *)(p + 0) = 3U; });
    APPEND_M1C(0x0200500BU, 0x18U, { *(u32 *)(p + 0) = 26U; });
    APPEND_M1C(0x02005003U, 0x10U, { *(u32 *)(p + 0) = 29U; *(u32 *)(p + 4) = 0U; });
    APPEND_M1C(0x00001005U, 0x10U, { *(u32 *)(p + 0) = 2U; *(u32 *)(p + 4) = 0x0100U; });
    APPEND_M1C(0x02004006U, 0x10U, { *(u32 *)(p + 0) = 0U; });
    APPEND_M1C(0x00001001U, 0x1CU, { *(u32 *)(p + 0) = 1U; *(u32 *)(p + 4) = 1280U; *(u32 *)(p + 8) = 720U; });
    APPEND_M1C(0x00001001U, 0x1CU, { *(u32 *)(p + 0) = 2U; *(u32 *)(p + 4) = 1280U; *(u32 *)(p + 8) = 720U; });
    APPEND_M1C(0x02004004U, 0x40U, { *(u32 *)(p + 0) = 10U; });
    APPEND_M1C(0x02004008U, 0x10U, { *(u32 *)(p + 0) = 1U; });
    APPEND_M1C(0x0200400AU, 0x2CU, { *(u32 *)(p + 0) = 0U; });
    APPEND_M1C(0x02005005U, 0x08U, { *(u32 *)(p + 0) = 1U; });
    APPEND_M1C(0x03006001U, 0x10U, { *(u32 *)(p + 0) = 0U; });
    #undef APPEND_M1C
    send_dxva_pkt(DXVA_CMD_SESSION_PROP_V2, pl, pos);

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];
    assert(s->Width == 1280U && s->Height == 720U);
    assert(s->DispW == 1280U && s->DispH == 720U);
    assert(s->EncBitrate == 2500000U && s->EncCabac == 1U && s->EncProfile == 2U);

    /* GetSeqHdr BEFORE Frame 1 MUST start VPU35 at exact 1280x720 (never 1920x1080 fallback!) */
    clear_tx();
    u32 seqPl[5] = { 20U, DXVA_CMD_ENC_SEQ_HDR_V2, 1U, 0x200U, 0xBC000000U };
    send_dxva_pkt(DXVA_CMD_ENC_SEQ_HDR_V2, seqPl, sizeof(seqPl));
    const CAP_PKT *pRawRes = find_tx_prop(HFI_PROP_RAW_RESOLUTION, HFI_PORT_RAW);
    assert(pRawRes != NULL && *(const u32 *)pRawRes->payload == ((1280U << 16) | 720U));
    const CAP_PKT *pOutRes = find_tx_prop(HFI_PROP_BITSTREAM_RESOLUTION, HFI_PORT_BITSTREAM);
    assert(pOutRes != NULL && *(const u32 *)pOutRes->payload == ((1280U << 16) | 720U));

    /* (b) Fix E5a (exact enc_v126_wpp.etl deadlock): Frame 3 in flight -> EOS arrives ->
     *     VPU35 returns Frame 3 WITHOUT FLAG_LAST and WITHOUT HFI_CMD_DRAIN response ->
     *     EOS MUST fire immediately right behind Frame 3! */
    submit_enc_frame_simple(1U, 0xB9100000U, 0xBA100000U, 301U, 33333ULL);
    clear_tx();
    u32 eosPl[3] = { 12U, DXVA_CMD_ENC_EOS_V2, 1U };
    send_dxva_pkt(DXVA_CMD_ENC_EOS_V2, eosPl, sizeof(eosPl));
    assert(s->EncEosPending == 1U && s->EncDrainAcked == 1U);
    assert(gTxCount == 1U && gTxPkts[0].type == HFI_CMD_DRAIN);

    /* VPU35 completes Frame 3 with flags=0 (no LAST, no DRAIN ack!) */
    push_enc_rx_buf_then_pictype(s->C2SessId, (s->FrameSeq - 1U) & ENC_INFLIGHT_MSK, 0xBA100000U, 0xafU, 33333ULL, 0U, 0x02U, 0U);
    _Alignas(8) u8 rxOut[256];
    u32 outPending = 0U;
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_SUCCESS);
    const HFI_PKT *rp = (const HFI_PKT *)(rxOut + sizeof(HFI_HDR));
    const u32 *ipl = (const u32 *)(rxOut + sizeof(HFI_HDR) + sizeof(HFI_PKT));
    assert(rp->type == DXVA_CMD_ENCODE_FRAME_V2 && ipl[5] == 0xafU && outPending == 1U);

    outPending = 99U;
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_SUCCESS);
    assert(rp->type == DXVA_CMD_ENC_EOS_V2 && ipl[2] == 1U && outPending == 0U);
    assert(s->EncEosPending == 0U && s->EncDrainAcked == 0U);

    /* (c) Fix E5b: 0 frames in flight when EOS arrives -> pushes EOS immediately + XlatNudgeIrq! */
    clear_tx();
    u32 prevNudge = ctx->NudgeFenceFallbacks;
    send_dxva_pkt(DXVA_CMD_ENC_EOS_V2, eosPl, sizeof(eosPl));
    assert(ctx->NudgeFenceFallbacks == prevNudge + 1U);
    assert(gTxCount == 1U && gTxPkts[0].type == HFI_PROP_IMAGE_VERSION);
    outPending = 99U;
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_SUCCESS);
    assert(rp->type == DXVA_CMD_ENC_EOS_V2 && ipl[2] == 1U && outPending == 0U);

    /* (d) Fix E4b: 3-property packet ([pEngine+0x52e0]: 0x01003003 + 0x01003002 + 0x00001001) at pl+0x1C */
    reset_env();
    dxva_create_session(2U, HFI_CODEC_ENCODE_HEVC);
    memset(pl, 0, sizeof(pl));
    *(u32 *)(pl + 0x08) = 2U;
    *(u32 *)(pl + 0x1C) = 3U;
    pos = 0x20U;
    *(u32 *)(pl + pos) = 0x01003003U; pos += 4U + 8U;
    *(u32 *)(pl + pos) = 0x01003002U; pos += 4U + 8U;
    *(u32 *)(pl + pos) = 0x00001001U;
    *(u32 *)(pl + pos + 4U) = 1U;
    *(u32 *)(pl + pos + 8U) = 1920U;
    *(u32 *)(pl + pos + 12U) = 1080U;
    pos += 4U + 0x1CU;
    send_dxva_pkt(DXVA_CMD_SESSION_PROP_V2, pl, pos);
    s = &((XLAT_CTX *)gXlatSlot.Ctx)->Sess[0];
    assert(s->Width == 1920U && s->Height == 1080U);

    printf("  [PASS] test_v127_encode_e4_mprop_off1c_and_e5_zero_extra_out_eos\n");
}

/* ============================================================================
 * Test 27: v128 Fix E6 (SeqHdr STAGE_BUF >= FTB min + CODEC_CONFIG copy into
 *          verified pSession+0x7D90 CPU VA + fail-closed mismatch/clamp/cleanup)
 * ============================================================================ */
static void test_v128_encode_e6_seqhdr_stage_copy_and_cleanup(void) {
    /* (a) 1280x720 H.264 GetSeqHdr -> stages >= 1.5 MiB on STAGE_BUF (> 691,200 B VPU35 min!),
     *     copies real SPS+PPS from StageVa+data_offset into pSession+0x7D90, frees StageInFlight! */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_ENCODE_AVC);
    send_enc_master_14prop(1U, 1280U, 720U, 1280U, 720U, 2000000U, 1U, 0x1000U, 0U, 30U << 16);
    mock_bind_seqhdr_session(1U, 1U, 0xBC000000U, 0x200U);

    clear_tx();
    u32 seqPl[5] = { 20U, DXVA_CMD_ENC_SEQ_HDR_V2, 1U, 0x200U, 0xBC000000U };
    send_dxva_pkt(DXVA_CMD_ENC_SEQ_HDR_V2, seqPl, sizeof(seqPl));

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];
    u32 bsCnt = 0U;
    const CAP_PKT *pSeqBuf = find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt);
    assert(pSeqBuf != NULL && bsCnt == 1U);
    const HFI_BUF *hb = (const HFI_BUF *)pSeqBuf->payload;
    assert(hb->base_address >= MOCK_STAGE_IOVA && hb->base_address < MOCK_STAGE_IOVA + STAGE_BUF_SIZE);
    assert(hb->buffer_size >= 0x180000U); /* >= 1.5 MiB > 691,200 B! */
    assert(s->EncSeqHdrStageIova == (u32)hb->base_address);
    assert(s->EncSeqHdrStageVa != NULL);

    /* Simulate VPU35 writing real Annex-B SPS+PPS at data_offset=16 inside StageVa */
    static const u8 kFakeSpsPps[28] = {
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0, 0x1F,
        0xDA, 0x01, 0x40, 0x16, 0xEC, 0x04, 0x40, 0x00,
        0x00, 0x03, 0x00, 0x40, 0x00, 0x00, 0x0F, 0x03,
        0x00, 0x00, 0x00, 0x01
    };
    memcpy(s->EncSeqHdrStageVa + 16U, kFakeSpsPps, sizeof(kFakeSpsPps));

    HFI_BUF rb;
    memset(&rb, 0, sizeof(rb));
    rb.type         = HFI_BUFFER_BITSTREAM;
    rb.index        = 0U;
    rb.base_address = s->EncSeqHdrStageIova;
    rb.buffer_size  = s->EncSeqHdrStageSize;
    rb.data_offset  = 16U;
    rb.data_size    = sizeof(kFakeSpsPps);
    rb.flags        = HFI_BUF_FW_FLAG_CODEC_CONFIG;
    push_c2_rx_one(s->C2SessId, HFI_CMD_BUFFER, 1U, HFI_PORT_BITSTREAM, &rb, sizeof(rb));

    _Alignas(8) u8 rxOut[256];
    u32 outPending = 99U;
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_SUCCESS);
    const HFI_PKT *rp = (const HFI_PKT *)(rxOut + sizeof(HFI_HDR));
    const u32 *ipl = (const u32 *)(rxOut + sizeof(HFI_HDR) + sizeof(HFI_PKT));
    assert(rp->type == DXVA_CMD_ENC_SEQ_HDR_V2 && ipl[2] == 1U && ipl[3] == 0U && ipl[4] == sizeof(kFakeSpsPps));
    assert(memcmp(gMockSeqHdrBuf, kFakeSpsPps, sizeof(kFakeSpsPps)) == 0);
    assert(s->EncSeqHdrStageIova == 0U && s->EncSeqHdrStageVa == NULL);
    /* Verify 0 leaked StageInFlight slots */
    for (u32 i = 0U; i < MAX_STAGE_INFLIGHT; i++) assert(ctx->StageInFlight[i].InUse == 0U);

    /* (b) Clamp >512B + 0-based session indexing ([pEngine+0x67E0]+0x58 == 0) + non-CODEC_CONFIG flag match
     * (explicitly opt HEVC into SEPARATE_FRAME via 0x02004002=0 so Fix E8 default prefix does not bypass E6 test) */
    reset_env();
    dxva_create_session(2U, HFI_CODEC_ENCODE_HEVC);
    send_enc_master_14prop(2U, 3840U, 2160U, 3840U, 2160U, 12000000U, 1U, 0x80U, 0U, 30U << 16);
    send_enc_prop(2U, 0x02004002U, 0U, 0U, 0U);
    mock_bind_seqhdr_session(2U, 0U, 0xBD000000U, 0x200U);
    clear_tx();
    u32 seqPl4k[5] = { 20U, DXVA_CMD_ENC_SEQ_HDR_V2, 2U, 0x200U, 0xBD000000U };
    send_dxva_pkt(DXVA_CMD_ENC_SEQ_HDR_V2, seqPl4k, sizeof(seqPl4k));
    ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    s = &ctx->Sess[0];
    pSeqBuf = find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt);
    assert(pSeqBuf != NULL && ((const HFI_BUF *)pSeqBuf->payload)->buffer_size >= 6266880U); /* 4K > 3840*2176*3/4! */
    memset(s->EncSeqHdrStageVa, 0x5AU, 600U);
    memset(&rb, 0, sizeof(rb));
    rb.type         = HFI_BUFFER_BITSTREAM;
    rb.base_address = s->EncSeqHdrStageIova;
    rb.buffer_size  = s->EncSeqHdrStageSize;
    rb.data_size    = 600U; /* Exceeds 512B KMD buffer -> MUST clamp to 512! */
    rb.flags        = 0U;   /* Missing CODEC_CONFIG flag -> MUST still match EncSeqHdrStageIova! */
    push_c2_rx_one(s->C2SessId, HFI_CMD_BUFFER, 1U, HFI_PORT_BITSTREAM, &rb, sizeof(rb));
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_SUCCESS);
    assert(rp->type == DXVA_CMD_ENC_SEQ_HDR_V2 && ipl[4] == 0x200U);
    assert(gMockSeqHdrBuf[0] == 0x5AU && gMockSeqHdrBuf[0x1FF] == 0x5AU && gMockSeqHdrBuf[0x200] == 0U);
    for (u32 i = 0U; i < MAX_STAGE_INFLIGHT; i++) assert(ctx->StageInFlight[i].InUse == 0U);

    /* (c) Fail-closed when KMD VCM handle IOVA mismatches EncSeqHdrIova (0 wild writes, StageInFlight still freed!) */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_ENCODE_AVC);
    send_enc_master_14prop(1U, 1280U, 720U, 1280U, 720U, 2000000U, 1U, 0x1000U, 0U, 30U << 16);
    mock_bind_seqhdr_session(1U, 1U, 0xDEADBEEFU, 0x200U); /* Wrong IOVA! */
    send_dxva_pkt(DXVA_CMD_ENC_SEQ_HDR_V2, seqPl, sizeof(seqPl));
    ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    s = &ctx->Sess[0];
    memset(s->EncSeqHdrStageVa, 0x77U, 32U);
    memset(&rb, 0, sizeof(rb));
    rb.type         = HFI_BUFFER_BITSTREAM;
    rb.base_address = s->EncSeqHdrStageIova;
    rb.buffer_size  = s->EncSeqHdrStageSize;
    rb.data_size    = 32U;
    rb.flags        = HFI_BUF_FW_FLAG_CODEC_CONFIG;
    push_c2_rx_one(s->C2SessId, HFI_CMD_BUFFER, 1U, HFI_PORT_BITSTREAM, &rb, sizeof(rb));
    assert(XlatOnRead(gMockMsgQueue, gMockQueueBufVA, rxOut, sizeof(rxOut) / 4U, &outPending, gMockEngine) == STATUS_SUCCESS);
    assert(rp->type == DXVA_CMD_ENC_SEQ_HDR_V2 && ipl[4] == 0U);
    assert(gMockSeqHdrBuf[0] == 0U); /* Untouched! */
    for (u32 i = 0U; i < MAX_STAGE_INFLIGHT; i++) assert(ctx->StageInFlight[i].InUse == 0U);

    printf("  [PASS] test_v128_encode_e6_seqhdr_stage_copy_and_cleanup\n");
}

/* ============================================================================
 * Test 28: v129 Fix E7 (PrefixSeqHdr=1 + GetSeqHdr -> HFI_SEQ_HEADER_PREFIX_WITH_SYNC_FRAME=4
 *          with ZERO stolen STAGE_BUF FTB; matching official Qualcomm msm_vidc_platform.c:3521!)
 * ============================================================================ */
static void test_v129_encode_e7_prefix_seqhdr_priority(void) {
    /* (a) H.264 MFT flow: PrefixSeqHdr=1 (0x02004002=1) -> GetSeqHdr (0x00011009) -> Frame 1 */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_ENCODE_AVC);
    send_enc_master_14prop(1U, 1280U, 720U, 1280U, 720U, 2000000U, 1U, 0x1000U, 0U, 30U << 16);
    send_enc_prop(1U, 0x02004002U, 1U, 0U, 0U); /* EncPrependSpsPps = 1 */
    mock_bind_seqhdr_session(1U, 1U, 0xBC000000U, 0x200U);

    clear_tx();
    u32 seqPl[5] = { 20U, DXVA_CMD_ENC_SEQ_HDR_V2, 1U, 0x200U, 0xBC000000U };
    send_dxva_pkt(DXVA_CMD_ENC_SEQ_HDR_V2, seqPl, sizeof(seqPl));

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];
    /* MUST emit HFI_PROP_SEQ_HEADER_MODE = 4 (PREFIX_WITH_SYNC_FRAME), NOT 1! */
    const CAP_PKT *pSeq = find_tx_prop(HFI_PROP_SEQ_HEADER_MODE, HFI_PORT_BITSTREAM);
    assert(pSeq != NULL && *(const u32 *)pSeq->payload == 4U);
    assert(s->EncStarted == 1U && s->EncSeqHdrPending == 0U && s->EncSeqHdrStageIova == 0U);
    /* MUST NOT queue any HFI_BUFFER_BITSTREAM on GetSeqHdr (otherwise FW consumes it for Frame 1 IDR!) */
    u32 bsCnt = 0U;
    assert(find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt) == NULL && bsCnt == 0U);
    for (u32 i = 0U; i < MAX_STAGE_INFLIGHT; i++) assert(ctx->StageInFlight[i].InUse == 0U);

    /* Frame 1 submits its own output bitstream directly to VPU35 */
    clear_tx();
    submit_enc_frame_simple(1U, 0xB9000000U, 0xBA000000U, 501U, 0ULL);
    const CAP_PKT *pBs = find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt);
    assert(pBs != NULL && bsCnt == 1U);
    assert((u32)((const HFI_BUF *)pBs->payload)->base_address == 0xBA000000U);

    /* (b) HEVC MFT flow: PrefixSeqHdr=1 -> GetSeqHdr -> mode 4, 0 STAGE_BUF stolen */
    reset_env();
    dxva_create_session(2U, HFI_CODEC_ENCODE_HEVC);
    send_enc_master_14prop(2U, 1280U, 720U, 1280U, 720U, 4000000U, 1U, 0x80U, 0U, 30U << 16);
    send_enc_prop(2U, 0x02004002U, 1U, 0U, 0U);
    clear_tx();
    u32 seqPlHevc[5] = { 20U, DXVA_CMD_ENC_SEQ_HDR_V2, 2U, 0x200U, 0xBD000000U };
    send_dxva_pkt(DXVA_CMD_ENC_SEQ_HDR_V2, seqPlHevc, sizeof(seqPlHevc));
    pSeq = find_tx_prop(HFI_PROP_SEQ_HEADER_MODE, HFI_PORT_BITSTREAM);
    assert(pSeq != NULL && *(const u32 *)pSeq->payload == 4U);
    assert(find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt) == NULL && bsCnt == 0U);

    printf("  [PASS] test_v129_encode_e7_prefix_seqhdr_priority\n");
}

/* ============================================================================
 * Test 29: v130 Fix E8 (HEVC default PREFIX_WITH_SYNC_FRAME=4 without 0x02004002)
 *          + Fix E9 (0x02004001 packed v0=nLayerId(1), v1=MeanBitRate(4000000))
 * ============================================================================ */
static void test_v130_hevc_e8_default_prefix_and_e9_bitrate(void) {
    reset_env();
    dxva_create_session(3U, HFI_CODEC_ENCODE_HEVC);
    /* Simulate real qcdxkm8480.sys 0x1400ae278..0x1400ae28c: 0x02004001 with v0=1 (nLayerId), v1=4000000 (bitrate) */
    send_enc_prop(3U, 0x02004001U, 1U, 4000000U, 0U);
    send_enc_prop(3U, 0x00001001U, 1U, 1280U, 720U);
    send_enc_prop(3U, 0x00001005U, 1U, 120U, 0U);
    /* NO 0x02004002 sent (matches Windows qcvidencarm64xmfthevc8480.dll!) -> GetSeqHdr must use mode 4! */
    clear_tx();
    u32 seqPl[5] = { 20U, DXVA_CMD_ENC_SEQ_HDR_V2, 3U, 0x200U, 0xBE000000U };
    send_dxva_pkt(DXVA_CMD_ENC_SEQ_HDR_V2, seqPl, sizeof(seqPl));

    const CAP_PKT *pSeq = find_tx_prop(HFI_PROP_SEQ_HEADER_MODE, HFI_PORT_BITSTREAM);
    assert(pSeq != NULL && *(const u32 *)pSeq->payload == 4U);
    const CAP_PKT *pBr = find_tx_prop(HFI_PROP_TOTAL_BITRATE, HFI_PORT_BITSTREAM);
    assert(pBr != NULL && *(const u32 *)pBr->payload == 4000000U);
    u32 bsCnt = 0U;
    assert(find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt) == NULL && bsCnt == 0U);
    printf("  [PASS] test_v130_hevc_e8_default_prefix_and_e9_bitrate\n");
}

/* ============================================================================
 * Test 30: v131 D1 (VedSetPlaneInfo bufType==2 UBWC + Linear DPB stride/scanlines)
 *          + D2 (HFI_PROP_UBWC_MAX_CHANNELS == 8U silicon truth)
 * ============================================================================ */
static void send_dec_plane_info(u32 dxvaId, u32 bufType, u32 numPlanes,
                                u32 stY, u32 hY, u32 stUV, u32 hUV,
                                u32 msY, u32 mhY, u32 msUV, u32 mhUV) {
    _Alignas(8) u8 pl[0x70];
    memset(pl, 0, sizeof(pl));
    *(u32 *)(pl + 0x08) = dxvaId;
    *(u32 *)(pl + 0x20) = 0x00001002U; /* VedSetPlaneInfo */
    *(u32 *)(pl + 0x24) = bufType;
    *(u32 *)(pl + 0x28) = numPlanes;
    *(u32 *)(pl + 0x34) = stY;
    *(u32 *)(pl + 0x38) = hY;
    *(u32 *)(pl + 0x44) = stUV;
    *(u32 *)(pl + 0x48) = hUV;
    *(u32 *)(pl + 0x54) = msY;
    *(u32 *)(pl + 0x58) = mhY;
    *(u32 *)(pl + 0x64) = msUV;
    *(u32 *)(pl + 0x68) = mhUV;
    send_dxva_pkt(DXVA_CMD_SESSION_PROP_V2, pl, sizeof(pl));
}

static void test_v131_d1_d2_ved_set_plane_info_dpb_ubwc_linear_and_max_ch(void) {
    _Alignas(8) u8 rxOut[256];

    /* D2 check: kUbwcSun[0] == 8U (SM8750 msm_vidc_sun.c:2760 + macrotile_mode=1) */
    assert(kUbwcSun[0] == 8U && kUbwcSun[1] == 32U && kUbwcSun[2] == 16U);

    /* D1-a: Custom KMD UBWC 4-plane DPB geometry overrides hardcoded defaults */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_AVC);
    send_dec_plane_info(1U, 2U, 4U, 2048U, 1088U, 2048U, 544U, 64U, 160U, 64U, 80U);
    dxva_set_dpb(1U, 12U, 0x380000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x200000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x600000U);
    dxva_decode_h264(1U, 1920U, 1088U, 0U, 0xD8000000U, 0x4000U);
    dxva_close_fence(0x3101U, 0x4101U, MOCK_SB_IOVA);
    clear_tx();
    push_ipsc(0x20001U, 1920U, 1080U, 8U, 9U);
    drain_rx(rxOut, sizeof(rxOut));

    const CAP_PKT *pUbwc = find_tx_prop(HFI_PROP_UBWC_STRIDE_SCANLINE, HFI_PORT_RAW);
    assert(pUbwc != NULL && pUbwc->payloadSize == 16U);
    const u32 *u = (const u32 *)pUbwc->payload;
    assert(u[0] == ((2048U << 16) | 1088U));
    assert(u[1] == ((2048U << 16) | 544U));
    assert(u[2] == ((64U << 16) | 160U));
    assert(u[3] == ((64U << 16) | 80U));

    /* D1-b: Linear 2-plane NV12 DPB (numPlanes==2) -> HFI_COLOR_FMT_NV12 + LINEAR_STRIDE_SCANLINE */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_AVC);
    send_dec_plane_info(1U, 2U, 2U, 1920U, 1088U, 1920U, 544U, 0U, 0U, 0U, 0U);
    dxva_set_dpb(1U, 12U, 0x310000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x200000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x600000U);
    dxva_decode_h264(1U, 1920U, 1088U, 0U, 0xD8000000U, 0x4000U);
    dxva_close_fence(0x3102U, 0x4102U, MOCK_SB_IOVA);
    clear_tx();
    push_ipsc(0x20001U, 1920U, 1080U, 8U, 9U);
    drain_rx(rxOut, sizeof(rxOut));

    const CAP_PKT *pFmt = find_tx_prop(HFI_PROP_COLOR_FORMAT, HFI_PORT_RAW);
    assert(pFmt != NULL && *(const u32 *)pFmt->payload == HFI_COLOR_FMT_NV12);
    const CAP_PKT *pLin = find_tx_prop(HFI_PROP_LINEAR_STRIDE_SCANLINE, HFI_PORT_RAW);
    assert(pLin != NULL && pLin->payloadSize == 8U);
    assert(((const u32 *)pLin->payload)[0] == ((1920U << 16) | 1088U));
    assert(((const u32 *)pLin->payload)[1] == ((1920U << 16) | 544U));
    assert(find_tx_prop(HFI_PROP_UBWC_STRIDE_SCANLINE, HFI_PORT_RAW) == NULL);

    printf("  [PASS] test_v131_d1_d2_ved_set_plane_info_dpb_ubwc_linear_and_max_ch\n");
}

/* ============================================================================
 * Test 31: v131 D3 — VP9 Atomic DefDecQ Pairing (Zero BS-to-RAW FIFO Shift),
 *          Separated RELEASE_DONE, Live READONLY Protection & Deadlock-Safe RO_DRAIN_REUSE
 * ============================================================================ */
static void test_v131_d3_vp9_atomic_defdecq_no_fifo_shift_and_ro_guard(void) {
    _Alignas(8) u8 rxOut[256];
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 16U, 0x312000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x48000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x564000U);
    dxva_set_single_buf(1U, 0x2000001U, 0xD6000000U, 0x8E0000U);

    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, 0U, 0xD8000000U, 0x4000U);
    dxva_close_fence(0x5001U, 0x6001U, MOCK_SB_IOVA);
    push_ipsc(0x20001U, 1920U, 1080U, 8U, 9U);
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 1U, 0U, 1ULL, 0U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 3153920U, 1ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];
    assert(s->State == 4U && s->PrivDpbActive == 0U);

    /* Submit seq=2 on dpbIdx=5 and seq=3 on dpbIdx=6 (both in flight) */
    clear_tx();
    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, 5U, 0xD8002000U, 0x2000U);
    dxva_close_fence(0x5002U, 0x6002U, MOCK_SB_IOVA);
    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, 6U, 0xD8003000U, 0x2000U);
    dxva_close_fence(0x5003U, 0x6003U, MOCK_SB_IOVA);
    assert((s->RawInFlightMask & ((1U << 5) | (1U << 6))) == ((1U << 5) | (1U << 6)));

    /* Now submit seq=4 ALSO targeting busy dpbIdx=5: MUST defer BOTH BS and RAW atomically (ZERO FIFO shift!) */
    clear_tx();
    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, 5U, 0xD8004000U, 0x2000U);
    dxva_close_fence(0x5004U, 0x6004U, MOCK_SB_IOVA);
    u32 bsCnt = 0U, rawCnt = 0U;
    assert(find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt) == NULL && bsCnt == 0U);
    assert(find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt) == NULL && rawCnt == 0U);
    assert((s->DefDecTail - s->DefDecHead) == 1U);

    /* Return RAW[5] with READONLY while seq=3 (dpbIdx=6) is STILL in flight:
     * seq=4 MUST stay deferred so live READONLY reference RAW[5] is NOT overwritten! */
    clear_tx();
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 2U, 0U, 2ULL, 0U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 5U, 3153920U, 2ULL, HFI_BUF_FW_FLAG_READONLY);
    drain_rx(rxOut, sizeof(rxOut));
    assert((s->RawInFlightMask & (1U << 5)) == 0U);
    assert((s->RawReadOnlyMask & (1U << 5)) != 0U);
    assert((s->DefDecTail - s->DefDecHead) == 1U); /* STILL deferred while seq=3 in flight! */
    assert(find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt) == NULL);

    /* Return RELEASE_DONE for RAW[5]: clears RawReadOnlyMask[5] ONLY, leaves RawInFlightMask[6] intact,
     * does NOT falsely complete seq=3 fence, AND immediately drains paired BS(ts=4)+RAW[5]! */
    clear_tx();
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 5U, 0U, 2ULL, HFI_BUF_FW_FLAG_RELEASE_DONE);
    drain_rx(rxOut, sizeof(rxOut));
    assert((s->RawReadOnlyMask & (1U << 5)) == 0U);
    assert((s->RawInFlightMask & (1U << 6)) != 0U);
    assert((s->RawInFlightMask & (1U << 5)) != 0U); /* seq=4 re-queued RAW[5]! */
    assert(s->DefDecHead == s->DefDecTail);
    const CAP_PKT *pBs4  = find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt);
    const CAP_PKT *pRaw5 = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pBs4 != NULL && bsCnt == 1U && ((const HFI_BUF *)pBs4->payload)->timestamp == 4ULL);
    assert(pRaw5 != NULL && rawCnt == 1U && ((const HFI_BUF *)pRaw5->payload)->index == 5U);
    /* After RELEASE_DONE, slot 5 is no longer in VPU35's RO pool -> MUST NOT carry HOST_FLAG_READONLY! */
    assert((((const HFI_BUF *)pRaw5->payload)->flags & HFI_BUF_HOST_FLAG_READONLY) == 0U);

    /* Complete seq=3 & seq=4, then verify deadlock-safe RO_DRAIN_REUSE even with hidden altref parked in RawInFlightMask[12]! */
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 3U, 0U, 3ULL, 0U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 6U, 3153920U, 3ULL, 0U);
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 4U, 0U, 4ULL, 0U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 5U, 3153920U, 4ULL, HFI_BUF_FW_FLAG_READONLY);
    drain_rx(rxOut, sizeof(rxOut));
    assert((s->RawReadOnlyMask & (1U << 5)) != 0U);

    /* Submit hidden altref seq=5 on dpbIdx=12 and complete via BS_DONE (RAW[12] stays parked in RawInFlightMask) */
    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 0U, 12U, 0xD8005000U, 0x1000U);
    dxva_close_fence(0x5005U, 0x6005U, MOCK_SB_IOVA);
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 5U, 0U, 5ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert((s->RawInFlightMask & (1U << 12)) != 0U);
    assert(s->FenceHead == s->FenceTail);

    /* Reuse READONLY slot 5 while pipeline is 100% drained (only hidden altref parked): MUST NOT deadlock! */
    clear_tx();
    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, 5U, 0xD8006000U, 0x2000U);
    dxva_close_fence(0x5006U, 0x6006U, MOCK_SB_IOVA);
    assert(s->DefDecHead == s->DefDecTail);
    assert((s->RawReadOnlyMask & (1U << 5)) == 0U);
    assert(find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt) != NULL && bsCnt == 1U);
    pRaw5 = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pRaw5 != NULL && rawCnt == 1U);
    /* v135: Re-queuing a READONLY slot MUST carry HFI_BUF_HOST_FLAG_READONLY (0x10)! */
    assert((((const HFI_BUF *)pRaw5->payload)->flags & HFI_BUF_HOST_FLAG_READONLY) == HFI_BUF_HOST_FLAG_READONLY);

    /* v132 D3b regression: Deferred frame whose OWN FENCE_WAIT_RAW is already in Fence[] (and even
     * with a B-frame reorder RAW held on Xtensa) MUST drain immediately once BS_DONE completes! */
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 6U, 0U, 6ULL, 0U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 5U, 3153920U, 6ULL, HFI_BUF_FW_FLAG_READONLY);
    drain_rx(rxOut, sizeof(rxOut));
    assert((s->RawReadOnlyMask & (1U << 5)) != 0U);

    /* Submit seq=7 on dpb=6 (still in flight on Xtensa) */
    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, 6U, 0xD8007000U, 0x2000U);
    dxva_close_fence(0x5007U, 0x6007U, MOCK_SB_IOVA);

    /* Submit seq=8 reusing READONLY dpb=5 while seq=7 is in flight -> deferred into DefDecQ,
     * AND push seq=8's FENCE_WAIT_RAW into Fence[]! */
    clear_tx();
    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, 5U, 0xD8008000U, 0x2000U);
    dxva_close_fence(0x5008U, 0x6008U, MOCK_SB_IOVA);
    assert((s->DefDecTail - s->DefDecHead) == 1U);
    assert(find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt) == NULL);

    /* Complete BS_DONE(7) (even while seq=7's RAW is held for reorder AND seq=8's own fence is in Fence[]):
     * seq=8 MUST immediately drain via RO_DRAIN_REUSE with ZERO self-deadlock! */
    clear_tx();
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 7U, 0U, 7ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(s->DefDecHead == s->DefDecTail);
    assert((s->RawReadOnlyMask & (1U << 5)) == 0U);
    assert(find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt) != NULL && bsCnt == 1U);
    pRaw5 = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pRaw5 != NULL && rawCnt == 1U);
    assert((((const HFI_BUF *)pRaw5->payload)->flags & HFI_BUF_HOST_FLAG_READONLY) == HFI_BUF_HOST_FLAG_READONLY);

    printf("  [PASS] test_v131_d3_vp9_atomic_defdecq_no_fifo_shift_and_ro_guard\n");
}

/* ============================================================================
 * Test 32: v131 D4A — Mid-Stream Dynamic Resolution Change (2nd IPSC when State==4)
 * ============================================================================ */
static void test_v131_d4a_midstream_drc_2nd_ipsc_stop_reconfig_resume(void) {
    _Alignas(8) u8 rxOut[256];
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_AVC);
    dxva_set_dpb(1U, 12U, 0x312000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x200000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x600000U);

    /* Boot to State == 4 at 1280x720 */
    dxva_decode_h264(1U, 1280U, 720U, 0U, 0xD8000000U, 0x4000U);
    dxva_close_fence(0x7001U, 0x8001U, MOCK_SB_IOVA);
    push_ipsc(0x20001U, 1280U, 720U, 8U, 6U);
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 1U, 0U, 1ULL, 0U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 1413120U, 1ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = &ctx->Sess[0];
    assert(s->State == 4U && s->Width == 1280U && s->Height == 720U);

    /* Trigger 2nd IPSC (mid-stream resolution change 1280x720 -> 1920x1080) while State == 4! */
    clear_tx();
    push_ipsc(0x20001U, 1920U, 1080U, 8U, 9U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(s->State == 3U && s->DrcPending == 1U && s->DrcStopSent == 1U);
    u32 sawStopRaw = 0U;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_STOP && gTxPkts[i].port == HFI_PORT_RAW) sawStopRaw++;
    }
    assert(sawStopRaw == 1U);

    /* New 1080p frame arriving during DRC MUST be held cleanly in DefDecQ (zero premature TX!) */
    clear_tx();
    dxva_decode_h264(1U, 1920U, 1088U, 1U, 0xD8010000U, 0x4000U);
    dxva_close_fence(0x7002U, 0x8002U, MOCK_SB_IOVA);
    u32 bsCnt = 0U, rawCnt = 0U;
    assert(find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt) == NULL && bsCnt == 0U);
    assert(find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt) == NULL && rawCnt == 0U);
    assert((s->DefDecTail - s->DefDecHead) == 1U);

    /* Feed HFI_CMD_STOP(HFI_PORT_RAW) ACK -> MUST release old DPBs, update dims to 1920x1080,
     * send START(RAW) + RESUME(DRC), set State=4, and drain the deferred 1080p frame! */
    clear_tx();
    push_c2_rx_one(0x20001U, HFI_CMD_STOP, 1U, HFI_PORT_RAW, NULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(s->State == 4U && s->DrcPending == 0U && s->DrcStopSent == 0U);
    assert(s->Width == 1920U && s->Height == 1080U);
    assert(s->DefDecHead == s->DefDecTail);
    u32 sawStartRaw = 0U, sawResume = 0U, relDpbCnt = 0U;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_START && gTxPkts[i].port == HFI_PORT_RAW) sawStartRaw++;
        if (gTxPkts[i].type == HFI_CMD_RESUME && gTxPkts[i].port == HFI_PORT_BITSTREAM) sawResume++;
        if (gTxPkts[i].type == HFI_CMD_BUFFER && gTxPkts[i].payloadSize >= sizeof(HFI_BUF)) {
            const HFI_BUF *b = (const HFI_BUF *)gTxPkts[i].payload;
            if (b->type == HFI_BUFFER_DPB && (b->flags & HFI_BUF_HOST_FLAG_RELEASE)) relDpbCnt++;
        }
    }
    assert(sawStartRaw == 1U && sawResume == 1U && relDpbCnt == 7U);
    assert(s->PrivDpbActive == 1U && s->PrivDpbCount == 10U);
    assert(find_tx_buf(HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM, &bsCnt) != NULL && bsCnt >= 1U);
    assert(find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt) != NULL && rawCnt == 1U);

    printf("  [PASS] test_v131_d4a_midstream_drc_2nd_ipsc_stop_reconfig_resume\n");
}

/* ============================================================================
 * Test 33: v131 D4B — H.264 Slice pps_id Extraction, Custom DXVA_Qmatrix_H264
 *          Zig-Zag Scaling Lists, and Mid-Stream Live SPS/PPS Re-Emission
 * ============================================================================ */
static void test_v131_d4b_h264_live_sps_pps_reemit_pps_id_and_qmatrix(void) {
    /* 1. Extract real pic_parameter_set_id = 5 from Annex-B IDR slice NAL (type 5):
     *    ue(0)='1', ue(7)='0001000', ue(5)='00110' -> bits: 1 0001000 00110 100 = 0x88 0x34 */
    u8 sliceNal[] = { 0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x34, 0x00, 0x00, 0x03, 0x01 };
    assert(XlatH264ExtractSlicePpsId(sliceNal, (u32)sizeof(sliceNal)) == 5U);

    /* 2. Synthesize SPS + PPS with ppsId=5 & custom non-flat DXVA_Qmatrix_H264 (6x4x4 + 2x8x8) */
    DXVA_H264_PP pp;
    memset(&pp, 0, sizeof(pp));
    pp.wFrameWidthInMbsMinus1  = (1920U / 16U) - 1U;
    pp.wFrameHeightInMbsMinus1 = (1088U / 16U) - 1U;
    pp.num_ref_frames          = 4U;
    pp.wBitFields              = (u16)((1U << 4) | (1U << 12) | (1U << 13)); /* 4:2:0, frame_mbs_only, 8x8 */
    pp.entropy_coding_mode_flag = 1U;
    pp.direct_8x8_inference_flag = 1U;

    u8 qm[224];
    for (u32 i = 0; i < 224U; i++) qm[i] = (u8)(16U + (i % 13U));
    assert(XlatH264QmIsCustom(qm, 1U) == 1U);

    u8 annexb[1024];
    u32 len = XlatSynthH264SpsPps(&pp, qm, 5U, 1920U, 1080U, annexb, sizeof(annexb));
    assert(len > 40U && len < sizeof(annexb));
    assert(annexb[0] == 0 && annexb[1] == 0 && annexb[2] == 0 && annexb[3] == 1 && annexb[4] == 0x67);

    /* Locate PPS NAL (00 00 00 01 68) and verify PPS ue(v) pic_parameter_set_id == 5! */
    u32 ppsOff = 0U;
    for (u32 i = 5U; i + 4U < len; i++) {
        if (annexb[i] == 0 && annexb[i + 1] == 0 && annexb[i + 2] == 0 && annexb[i + 3] == 1 && annexb[i + 4] == 0x68) {
            ppsOff = i + 5U;
            break;
        }
    }
    assert(ppsOff > 50U); /* Custom 8 scaling lists expand SPS well beyond 50 bytes */
    TEST_BS_RD prd = { annexb + ppsOff, len - ppsOff, 0U };
    assert(test_rd_ue(&prd) == 5U); /* pic_parameter_set_id == 5 */
    assert(test_rd_ue(&prd) == 0U); /* seq_parameter_set_id == 0 */

    /* Verify SPS seq_scaling_matrix_present_flag == 1 */
    u8 spsRbsp[768];
    u32 sLen = 0U;
    for (u32 i = 5U; i < ppsOff - 5U; i++) {
        if (i >= 7U && annexb[i] == 0x03 && annexb[i - 1] == 0 && annexb[i - 2] == 0) continue;
        spsRbsp[sLen++] = annexb[i];
    }
    TEST_BS_RD srd = { spsRbsp, sLen, 0U };
    assert(test_rd_bits(&srd, 8U) == 100U); /* High profile */
    (void)test_rd_bits(&srd, 16U);
    assert(test_rd_ue(&srd) == 0U);
    assert(test_rd_ue(&srd) == 1U);
    assert(test_rd_ue(&srd) == 0U);
    assert(test_rd_ue(&srd) == 0U);
    assert(test_rd_bits(&srd, 1U) == 0U);
    assert(test_rd_bits(&srd, 1U) == 1U); /* seq_scaling_matrix_present_flag == 1! */

    /* 3. Live H.264 decode session: identical Frame 2 -> NO re-emit; changed QP + QMatrix Frame 3 -> RE-EMIT! */
    _Alignas(8) u8 rxOut[256];
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_AVC);
    dxva_set_dpb(1U, 12U, 0x312000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x200000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x600000U);

    dxva_decode_h264(1U, 1920U, 1088U, 0U, 0xD8000000U, 0x4000U);
    dxva_close_fence(0x9101U, 0x9201U, MOCK_SB_IOVA);
    push_ipsc(0x20001U, 1920U, 1080U, 8U, 6U);
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 1U, 0U, 1ULL, 0U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 3153920U, 1ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));

    /* Frame 2 with identical SPS/PPS but toggled per-frame RefPicFlag (bit 6) & IntraPicFlag (bit 15) -> 0 CODEC_CONFIG! */
    clear_tx();
    {
        _Alignas(8) u8 pl2[0x130];
        memset(pl2, 0, sizeof(pl2));
        *(u32 *)(pl2 + 0x08) = 1U;
        DXVA_H264_PP *p2 = (DXVA_H264_PP *)(pl2 + 0x10);
        p2->wFrameWidthInMbsMinus1   = (1920U / 16U) - 1U;
        p2->wFrameHeightInMbsMinus1  = (1088U / 16U) - 1U;
        p2->CurrPic                  = 1U;
        p2->num_ref_frames           = 4U;
        p2->wBitFields               = (u16)((1U << 4) | (1U << 6) | (1U << 12) | (1U << 13) | (1U << 15));
        p2->entropy_coding_mode_flag = 1U;
        p2->direct_8x8_inference_flag = 1U;
        *(u32 *)(pl2 + 0x114) = 0xD8004000U;
        *(u32 *)(pl2 + 0x118) = 0x4000U;
        *(u32 *)(pl2 + 0x11C) = 0x2000U;
        send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, pl2, sizeof(pl2));
    }
    dxva_close_fence(0x9102U, 0x9202U, MOCK_SB_IOVA);
    u32 ccCnt = 0U;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_BUFFER && gTxPkts[i].payloadSize >= sizeof(HFI_BUF)) {
            if (((const HFI_BUF *)gTxPkts[i].payload)->flags & HFI_BUF_HOST_FLAG_CODEC_CONFIG) ccCnt++;
        }
    }
    assert(ccCnt == 0U);

    /* Frame 3 with DXVA_Qmatrix_H264 attached at pl+0x130 (*(u32*)(pl+0x0C) == 1) -> MUST emit CODEC_CONFIG! */
    clear_tx();
    _Alignas(8) u8 pl3[0x220];
    memset(pl3, 0, sizeof(pl3));
    *(u32 *)(pl3 + 0x08) = 1U;
    *(u32 *)(pl3 + 0x0C) = 1U; /* hasQMatrix = 1 (VedH264DecodeFrame hfi_ver==1!) */
    DXVA_H264_PP *p3 = (DXVA_H264_PP *)(pl3 + 0x10);
    p3->wFrameWidthInMbsMinus1   = (1920U / 16U) - 1U;
    p3->wFrameHeightInMbsMinus1  = (1088U / 16U) - 1U;
    p3->CurrPic                  = 2U;
    p3->num_ref_frames           = 4U;
    p3->wBitFields               = (u16)((1U << 4) | (1U << 12) | (1U << 13));
    p3->pic_init_qp_minus26      = -4; /* changed QP too */
    p3->entropy_coding_mode_flag = 1U;
    p3->direct_8x8_inference_flag = 1U;
    *(u32 *)(pl3 + 0x114) = 0xD8008000U;
    *(u32 *)(pl3 + 0x118) = 0x4000U;
    *(u32 *)(pl3 + 0x11C) = 0x2000U;
    memcpy(pl3 + 0x130, qm, 224U);
    send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, pl3, sizeof(pl3));
    dxva_close_fence(0x9103U, 0x9203U, MOCK_SB_IOVA);
    ccCnt = 0U;
    for (u32 i = 0; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_BUFFER && gTxPkts[i].payloadSize >= sizeof(HFI_BUF)) {
            if (((const HFI_BUF *)gTxPkts[i].payload)->flags & HFI_BUF_HOST_FLAG_CODEC_CONFIG) ccCnt++;
        }
    }
    assert(ccCnt == 1U);

    printf("  [PASS] test_v131_d4b_h264_live_sps_pps_reemit_pps_id_and_qmatrix\n");
}

static void test_v134_h264_noncomv_line_exact_iris35_and_portrait(void) {
    /* Reproduces WATCHDOG-20261222-2224.dmp: H.264 1080p where KMD BinSize - comvSz = 0x198000 <= 0x200000
     * previously split rem/2 -> NON_COMV = 836,096 B < 921,600 B (pty->size_vpp) -> START error 0x4000005! */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_AVC);
    dxva_set_dpb(1U, 12U, 0x312000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x100000U); /* Persist = 1 MiB (fits 0xC6000 PERSIST only, not NON_COMV) */
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0xBF4000U); /* Scratch1 = BIN */
    /* Bin = 7 * 0x107200 (~0x732000) + 0x198000 = 0x8CA000 (exact tight KMD allocation!) */
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x8CA000U);

    clear_tx();
    dxva_decode_h264(1U, 1920U, 1088U, 0U, 0xD8000000U, 0x4000U);
    dxva_close_fence(0xC101U, 0xD101U, MOCK_SB_IOVA);

    u32 cnt = 0U;
    const CAP_PKT *pNc = find_tx_buf(HFI_BUFFER_NON_COMV, HFI_PORT_BITSTREAM, &cnt);
    assert(pNc != NULL && cnt == 1U);
    const HFI_BUF *bNc = (const HFI_BUF *)pNc->payload;
    assert(bNc->buffer_size >= 0x12A000U); /* >= 1,217,536 B (921,600 vpp + 230,400 bse + 65,536 hwpic)! */

    const CAP_PKT *pLn = find_tx_buf(HFI_BUFFER_LINE, HFI_PORT_BITSTREAM, &cnt);
    assert(pLn != NULL && cnt == 1U);
    const HFI_BUF *bLn = (const HFI_BUF *)pLn->payload;
    assert(bLn->buffer_size >= XlatCalcDecLineSize(HFI_CODEC_DECODE_AVC, 1920U, 1088U, 0U));

    /* Verify NON_COMV and LINE do not overlap */
    assert((bNc->base_address + bNc->buffer_size <= bLn->base_address) ||
           (bLn->base_address + bLn->buffer_size <= bNc->base_address));

    /* Part B: High-Profile 16-ref portrait vertical 1080x1920 H.264 (num_ref_frames=13 -> comvCnt=16) */
    reset_env();
    dxva_create_session(2U, HFI_CODEC_DECODE_AVC);
    dxva_set_dpb(2U, 16U, 0x312000U, 0xD0000000U);
    dxva_set_single_buf(2U, 4U, 0xD4000000U, 0x100000U);
    dxva_set_single_buf(2U, 6U, 0xD5000000U, 0xBF4000U);
    dxva_set_single_buf(2U, 7U, 0xD6000000U, 0x800000U); /* smaller than 16x COMV -> FgPool auto-boost! */

    clear_tx();
    _Alignas(8) u8 plP[0x130];
    memset(plP, 0, sizeof(plP));
    *(u32 *)(plP + 0x08) = 2U;
    DXVA_H264_PP *ppP = (DXVA_H264_PP *)(plP + 0x10);
    ppP->wFrameWidthInMbsMinus1  = (1088U / 16U) - 1U;
    ppP->wFrameHeightInMbsMinus1 = (1920U / 16U) - 1U;
    ppP->CurrPic                 = 0U;
    ppP->num_ref_frames          = 13U;
    ppP->wBitFields              = (u16)((1U << 4) | (1U << 12) | (1U << 13));
    *(u32 *)(plP + 0x100) = 0xD8000000U;
    *(u32 *)(plP + 0x104) = 0x4000U;
    *(u32 *)(plP + 0x108) = 0x2000U;
    send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, plP, sizeof(plP));
    dxva_close_fence(0xC102U, 0xD102U, MOCK_SB_IOVA);

    const CAP_PKT *pCc = find_tx_prop(HFI_PROP_COMV_BUFFER_COUNT, HFI_PORT_BITSTREAM);
    assert(pCc != NULL && *(const u32 *)pCc->payload == 16U);
    const CAP_PKT *pCv = find_tx_buf(HFI_BUFFER_COMV, HFI_PORT_BITSTREAM, &cnt);
    assert(pCv != NULL && cnt == 1U);
    u32 expComv16 = XlatAlignUp(XlatAvcCalcPerComv(1088U, 1920U) * 16U + 512U, 0x1000U);
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
    assert(((const HFI_BUF *)pCv->payload)->buffer_size >= expComv16);
#else
    (void)expComv16;
#endif
    printf("  [PASS] test_v134_h264_noncomv_line_exact_iris35_and_portrait\n");
}

static void test_v134_session_reject_fence_unwind(void) {
    /* Session 1 receives HFI_ERROR_INSUFFICIENT_RESOURCES (0x04000005) -> its pending fence unwinds cleanly
     * without hanging DxgKrnl (0x141 TDR), while concurrent Session 2 completes normally via RAW_DONE! */
    _Alignas(8) u8 rxOut[256];
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_AVC);
    dxva_set_dpb(1U, 8U, 0x180000U, 0xD0000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x200000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x564000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x800000U);
    dxva_decode_h264(1U, 1280U, 720U, 0U, 0xD8000000U, 0x2000U);
    dxva_close_fence(0xC201U, 0xD201U, MOCK_SB_IOVA);

    dxva_create_session(2U, HFI_CODEC_DECODE_AVC);
    dxva_set_dpb(2U, 8U, 0x180000U, 0xE0000000U);
    dxva_set_single_buf(2U, 4U, 0xE4000000U, 0x200000U);
    dxva_set_single_buf(2U, 6U, 0xE5000000U, 0x564000U);
    dxva_set_single_buf(2U, 7U, 0xE6000000U, 0x800000U);
    dxva_decode_h264(2U, 1280U, 720U, 0U, 0xE8000000U, 0x2000U);
    dxva_close_fence(0xC202U, 0xD202U, MOCK_SB_IOVA);

    /* Inject 0x04000005 on Session 1 (0x20001) */
    _Alignas(8) u8 errMsg[64];
    memset(errMsg, 0, sizeof(errMsg));
    HFI_HDR *eh = (HFI_HDR *)errMsg;
    HFI_PKT *ep = (HFI_PKT *)(errMsg + sizeof(HFI_HDR));
    eh->size        = (u32)(sizeof(HFI_HDR) + sizeof(HFI_PKT));
    eh->session_id  = 0x20001U;
    eh->num_packets = 1U;
    ep->size        = (u32)sizeof(HFI_PKT);
    ep->type        = 0x04000005U; /* HFI_ERROR_INSUFFICIENT_RESOURCES */
    ep->flags       = 0x4U;
    ep->port        = HFI_PORT_BITSTREAM;
    push_c2_rx_hdr(errMsg, eh->size);
    drain_rx(rxOut, sizeof(rxOut));

    XLAT_CTX *ctx = XlatGetCtx();
    XLAT_SESSION *s1 = XlatFindSessByDxva(ctx, 1U, 0U);
    XLAT_SESSION *s2 = XlatFindSessByDxva(ctx, 2U, 0U);
    assert(s1 != NULL && s1->FenceHead == s1->FenceTail); /* Session 1 unwound immediately! */
    assert(logs_contain("C2XLAT SESS_ERR_UNWIND"));
    assert(s2 != NULL && s2->FenceHead != s2->FenceTail); /* Session 2 untouched and still pending! */

    /* Session 2 completes cleanly via IPSC + RAW_DONE */
    push_ipsc(0x20002U, 1280U, 720U, 8U, 6U);
    push_buf_done(0x20002U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 1U, 0U, 1ULL, 0U);
    push_buf_done(0x20002U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 1382400U, 1ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(s2->FenceHead == s2->FenceTail);
    assert(*(volatile u32 *)(gMockSyncBuf + 0) == 0xC202U);
    printf("  [PASS] test_v134_session_reject_fence_unwind\n");
}

#if XLAT_ENABLE_AV1
static void test_v134_av1_comv_ge_11_and_multisession_fgpool(void) {
    /* Reproduces exact WATCHDOG-20261222-2245.dmp: AV1 2560x1440 where Windows KMD gives
     * BinSize = 0xB9A000 (9 * 0x14A000 < fw 11 -> HFI_ERROR_FATAL vfw_av1_main.c:1705!).
     * Verifies:
     *   1) Auto-upgrades to comvCnt=14 (0x120C000) in CB#13 FgPool -> HFI_PROP_COMV_BUFFER_COUNT==14!
     *   2) 3 concurrent AV1 1440p sessions all get non-overlapping FgPool slabs (comvCnt=14 each)!
     *   3) 2 concurrent AV1 4K sessions get 12x + step-down 11x (>= fw 11) with zero overlap!
     *   4) RX_CLOSE frees ALL FgPoolBits back to 0 (zero leaks)! */
    _Alignas(8) u8 rxOut[256];
    static u8 av1Tile[32] = { 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18 };
    u8 vcmH[0x70], mdlH[0x30];
    reset_env();
    mock_vcm_map_input(0xD8000000U, av1Tile, sizeof(av1Tile), vcmH, mdlH);

    u64 comvAddr[3] = { 0, 0, 0 };
    u32 comvSz[3]   = { 0, 0, 0 };
    for (u32 si = 0U; si < 3U; si++) {
        u32 dx = si + 1U;
        dxva_create_session(dx, HFI_CODEC_DECODE_AV1);
        dxva_set_dpb(dx, 16U, 0x582000U, 0x25000000U + si * 0x10000000U);
        dxva_set_single_buf(dx, 4U, 0xD4000000U + si * 0x1000000U, 0x57D000U); /* exact KMD Persist */
        dxva_set_single_buf(dx, 5U, 0xD4800000U + si * 0x1000000U, 0x795000U); /* exact KMD Partial */
        dxva_set_single_buf(dx, 6U, 0xD5000000U + si * 0x1000000U, 0x1518000U); /* exact KMD Scratch1 */
        dxva_set_single_buf(dx, 0x2000001U, 0xD6000000U + si * 0x1000000U, 0xB9A000U); /* exact KMD 9x COMV! */

        _Alignas(8) u8 pl[0x3D0];
        build_av1_decode_pkt(pl, sizeof(pl), dx, 2560U, 1440U, 0U, 0U, 1U, 0xD8000000U, 8U);
        clear_tx();
        send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, pl, sizeof(pl));
        dxva_close_fence(0xE100U + si, 0xF100U + si, MOCK_SB_IOVA);

        const CAP_PKT *pCc = find_tx_prop(HFI_PROP_COMV_BUFFER_COUNT, HFI_PORT_BITSTREAM);
        assert(pCc != NULL && *(const u32 *)pCc->payload == 14U);
        u32 cnt = 0U;
        const CAP_PKT *pCv = find_tx_buf(HFI_BUFFER_COMV, HFI_PORT_BITSTREAM, &cnt);
        assert(pCv != NULL && cnt == 1U);
        const HFI_BUF *bCv = (const HFI_BUF *)pCv->payload;
        assert(bCv->base_address >= MOCK_FGPOOL_IOVA && bCv->base_address + bCv->buffer_size <= (u64)MOCK_FGPOOL_IOVA + FG_POOL_SIZE);
        assert(bCv->buffer_size == 14U * 0x14A000U); /* 0x120C000 */
        assert((bCv->flags & HFI_BUF_HOST_FLAGS_CB_NON_SEC) != 0U);
        assert((bCv->flags & HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL) == 0U);
        comvAddr[si] = bCv->base_address;
        comvSz[si]   = bCv->buffer_size;

        /* LINE stays in KMD Persist (0x57D000 - 0x1EE000 = 0x38F000 >= 0x18D000) */
        const CAP_PKT *pLn = find_tx_buf(HFI_BUFFER_LINE, HFI_PORT_BITSTREAM, &cnt);
        assert(pLn != NULL && ((const HFI_BUF *)pLn->payload)->buffer_size == 0x38F000U);
    }
    /* Verify strict non-overlap among all 3 concurrent AV1 1440p COMV slabs */
    for (u32 a = 0U; a < 3U; a++) {
        for (u32 b = a + 1U; b < 3U; b++) {
            assert(comvAddr[a] + comvSz[a] <= comvAddr[b] || comvAddr[b] + comvSz[b] <= comvAddr[a]);
        }
    }

    /* Close all 3 sessions via RX_CLOSE -> verify 100% of FgPoolBits released! */
    XLAT_CTX *ctx = XlatGetCtx();
    for (u32 si = 0U; si < 3U; si++) {
        u32 c2 = 0x20001U + si;
        _Alignas(8) u8 cm[64];
        memset(cm, 0, sizeof(cm));
        HFI_HDR *ch = (HFI_HDR *)cm;
        HFI_PKT *cp = (HFI_PKT *)(cm + sizeof(HFI_HDR));
        ch->size = (u32)(sizeof(HFI_HDR) + sizeof(HFI_PKT));
        ch->session_id = c2;
        ch->num_packets = 1U;
        cp->size = (u32)sizeof(HFI_PKT);
        cp->type = HFI_CMD_CLOSE;
        cp->flags = 1U;
        push_c2_rx_hdr(cm, ch->size);
        assert(drain_rx(rxOut, sizeof(rxOut)) == STATUS_SUCCESS);
    }
    assert((ctx->FgPoolBits[0] | ctx->FgPoolBits[1] | ctx->FgPoolBits[2] | ctx->FgPoolBits[3]) == 0ULL);

    /* Part B: Two concurrent 4K AV1 sessions (3840x2160): 1st gets 12x (32.87 MiB), 2nd steps down cleanly to 11x (30.13 MiB)! */
    u64 a4k[2] = { 0, 0 };
    u32 s4k[2] = { 0, 0 };
    for (u32 si = 0U; si < 2U; si++) {
        u32 dx = 10U + si;
        dxva_create_session(dx, HFI_CODEC_DECODE_AV1);
        dxva_set_dpb(dx, 12U, 0xC00000U, 0x25000000U + si * 0x10000000U);
        dxva_set_single_buf(dx, 4U, 0xD4000000U + si * 0x1000000U, 0x600000U);
        dxva_set_single_buf(dx, 5U, 0xD4800000U + si * 0x1000000U, 0x1000000U);
        dxva_set_single_buf(dx, 6U, 0xD5000000U + si * 0x1000000U, 0x3000000U);
        dxva_set_single_buf(dx, 0x2000001U, 0xD6000000U + si * 0x1000000U, 9U * 0x2BD400U);

        _Alignas(8) u8 pl[0x3D0];
        build_av1_decode_pkt(pl, sizeof(pl), dx, 3840U, 2160U, 0U, 0U, 1U, 0xD8000000U, 8U);
        clear_tx();
        send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, pl, sizeof(pl));
        dxva_close_fence(0xE200U + si, 0xF200U + si, MOCK_SB_IOVA);

        const CAP_PKT *pCc = find_tx_prop(HFI_PROP_COMV_BUFFER_COUNT, HFI_PORT_BITSTREAM);
        assert(pCc != NULL && *(const u32 *)pCc->payload == (si == 0U ? 12U : 11U));
        u32 cnt = 0U;
        const CAP_PKT *pCv = find_tx_buf(HFI_BUFFER_COMV, HFI_PORT_BITSTREAM, &cnt);
        assert(pCv != NULL && cnt == 1U);
        const HFI_BUF *bCv = (const HFI_BUF *)pCv->payload;
        a4k[si] = bCv->base_address;
        s4k[si] = bCv->buffer_size;
        assert(s4k[si] >= 11U * 0x2BD400U);
    }
    assert(a4k[0] + s4k[0] <= a4k[1] || a4k[1] + s4k[1] <= a4k[0]);
    printf("  [PASS] test_v134_av1_comv_ge_11_and_multisession_fgpool\n");
}
#endif

/* ============================================================================
 * Test 38: v135 — Iris35 HFI_BUF_HOST_FLAG_READONLY (0x10) on RO_DRAIN_REUSE,
 *          17-Frame Zero-Reorder VP9 Cycle, DPB IOVA Replacement & PSC_LAST RO
 * ============================================================================ */
static void test_v135_ro_requeue_flag_and_dpb_iova_change(void) {
    _Alignas(8) u8 rxOut[256];
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_VP9);
    dxva_set_dpb(1U, 16U, 0x312000U, 0x25800000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x67400U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0xBF4000U);
    dxva_set_single_buf(1U, 0x2000001U, 0xD6000000U, 0x8E0000U);

    /* seq=1 (dpb=0) -> IPSC -> fresh RAW[0] MUST NOT have HOST_FLAG_READONLY */
    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, 0U, 0xD8000000U, 0x2000U);
    dxva_close_fence(0x9001U, 0xA001U, MOCK_SB_IOVA);
    clear_tx();
    push_ipsc(0x20001U, 1920U, 1080U, 8U, 11U);
    drain_rx(rxOut, sizeof(rxOut));
    u32 rawCnt = 0U;
    const CAP_PKT *pRaw = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pRaw != NULL && rawCnt == 1U);
    assert((((const HFI_BUF *)pRaw->payload)->flags & HFI_BUF_HOST_FLAG_READONLY) == 0U);
    assert((((const HFI_BUF *)pRaw->payload)->flags & HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL) != 0U);
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 1U, 0U, 1ULL, 0U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 3215360U, 1ULL, HFI_BUF_FW_FLAG_READONLY);
    drain_rx(rxOut, sizeof(rxOut));

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = XlatFindSessByDxva(ctx, 1U, 0U);
    assert(s != NULL && (s->RawReadOnlyMask & 1U) == 1U);

    /* seq=2..16 (dpb=1..15, with seq=13 dpb=12 hidden altref): all fresh -> NO HOST_FLAG_READONLY */
    for (u32 seq = 2U; seq <= 16U; seq++) {
        u32 dpb = seq - 1U;
        u32 show = (seq == 13U) ? 0U : 1U;
        clear_tx();
        dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, show, dpb, 0xD8000000U + seq * 0x1000U, 0x1000U);
        dxva_close_fence(0x9000U + seq, 0xA000U + seq, MOCK_SB_IOVA);
        pRaw = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
        assert(pRaw != NULL && rawCnt == 1U);
        const HFI_BUF *hb = (const HFI_BUF *)pRaw->payload;
        assert(hb->index == dpb);
        assert((hb->flags & HFI_BUF_HOST_FLAG_READONLY) == 0U);
        push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, seq, 0U, (u64)seq, 0U);
        push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, dpb, show ? 3215360U : 0U, (u64)seq, HFI_BUF_FW_FLAG_READONLY);
        drain_rx(rxOut, sizeof(rxOut));
    }
    assert(s->RawReadOnlyMask == 0xFFFFU);

    /* seq=17 reusing RO dpb=1: MUST set HFI_BUF_HOST_FLAG_READONLY (0x10) | CB_NON_SEC_PXL (0x2000) == 0x2010! */
    clear_tx();
    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, 1U, 0xD8011000U, 0x1000U);
    dxva_close_fence(0x9011U, 0xA011U, MOCK_SB_IOVA);
    pRaw = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pRaw != NULL && rawCnt == 1U);
    const HFI_BUF *hb17 = (const HFI_BUF *)pRaw->payload;
    assert(hb17->index == 1U);
    assert(hb17->flags == (HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL | HFI_BUF_HOST_FLAG_READONLY));
    assert((s->RawReadOnlyMask & (1U << 1)) == 0U);

    /* seq=17 completes with READONLY again -> RawReadOnlyMask[1] re-armed -> seq=18 reuses dpb=1 with 0x2010 again! */
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 17U, 0U, 17ULL, 0U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 1U, 3215360U, 17ULL, HFI_BUF_FW_FLAG_READONLY);
    drain_rx(rxOut, sizeof(rxOut));
    assert((s->RawReadOnlyMask & (1U << 1)) != 0U);

    clear_tx();
    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, 1U, 0xD8012000U, 0x1000U);
    dxva_close_fence(0x9012U, 0xA012U, MOCK_SB_IOVA);
    pRaw = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pRaw != NULL && rawCnt == 1U);
    assert(((const HFI_BUF *)pRaw->payload)->flags == (HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL | HFI_BUF_HOST_FLAG_READONLY));
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 18U, 0U, 18ULL, 0U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 1U, 3215360U, 18ULL, HFI_BUF_FW_FLAG_READONLY);
    drain_rx(rxOut, sizeof(rxOut));

    /* Repeat identical DPB_SET -> MUST preserve RawReadOnlyMask[2] */
    dxva_set_dpb(1U, 16U, 0x312000U, 0x25800000U);
    assert((s->RawReadOnlyMask & (1U << 2)) != 0U);

    /* Replace DPB pool with brand-new IOVAs -> MUST clear RawReadOnlyMask so new IOVAs NEVER send HOST_FLAG_READONLY! */
    dxva_set_dpb(1U, 16U, 0x312000U, 0x35800000U);
    assert(s->RawReadOnlyMask == 0U);
    clear_tx();
    dxva_decode_vp9(1U, 1920U, 1080U, 0U, 0U, 1U, 2U, 0xD8013000U, 0x1000U);
    dxva_close_fence(0x9013U, 0xA013U, MOCK_SB_IOVA);
    pRaw = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pRaw != NULL && rawCnt == 1U);
    assert((((const HFI_BUF *)pRaw->payload)->flags & HFI_BUF_HOST_FLAG_READONLY) == 0U);

    /* PSC_LAST (0x20000000) + READONLY (0x10) 0-byte re-queue MUST also carry HOST_FLAG_READONLY! */
    clear_tx();
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 2U, 0U, 19ULL, 0x20000000U | HFI_BUF_FW_FLAG_READONLY);
    drain_rx(rxOut, sizeof(rxOut));
    pRaw = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
    assert(pRaw != NULL && rawCnt == 1U);
    assert(((const HFI_BUF *)pRaw->payload)->flags == (HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL | HFI_BUF_HOST_FLAG_READONLY));
    assert((s->RawReadOnlyMask & (1U << 2)) == 0U);

    printf("  [PASS] test_v135_ro_requeue_flag_and_dpb_iova_change\n");
}

#if XLAT_ENABLE_HEVC && XLAT_ENABLE_AV1
/* ============================================================================
 * Test 39: v136 Native CB_1947 PixDpbPool (96 MiB) Split-DPB for HEVC/H.264/AV1,
 *          HEVC 6-surface seq=7 reuse 0-deadlock, multi-session sharing + overflow
 *          fallback to Unified DPB + 0x2010 RO, mid-stream DRC release, & Flags=8 kill-switch
 * ============================================================================ */
static void test_v136_cb1947_pixdpbpool_split_dpb_hevc_and_fallback(void) {
    _Alignas(8) u8 rxOut[256];

    /* Part A: Exact HEVC 1080p B-frame 6-surface reuse at seq=7 (deadlocked v135 under OPB_ENABLE=0!) */
    reset_env();
    dxva_create_session(1U, HFI_CODEC_DECODE_HEVC);
    dxva_set_dpb(1U, 6U, 0x312000U, 0x25800000U); /* Tight 6-surface DXVA pool */
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x400000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x300000U);

    u8 hevcPl[0x120];
    memset(hevcPl, 0, sizeof(hevcPl));
    *(u32 *)(hevcPl + 0x08) = 1U;
    u8 *hpp = hevcPl + 0x10;
    *(u16 *)(hpp + 0x00) = 240U;    /* 1920 / 8 */
    *(u16 *)(hpp + 0x02) = 135U;    /* 1080 / 8 */
    *(u16 *)(hpp + 0x04) = 0x0001U; /* 8-bit 4:2:0 */
    hpp[0x06] = 0U; hpp[0x07] = 4U; hpp[0x09] = 3U; hpp[0x0B] = 3U;
    hpp[0x0C] = 1U; hpp[0x0D] = 1U; hpp[0x0E] = 1U;
    *(u32 *)(hpp + 0x20) = 1U;
    memset(hpp + 0xDC, 0xFF, 24);
    *(u32 *)(hevcPl + 0x104) = 0xD8000000U;
    *(u32 *)(hevcPl + 0x108) = 0x1000U;
    *(u32 *)(hevcPl + 0x10C) = 64U;

    clear_tx();
    send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, hevcPl, sizeof(hevcPl));
    dxva_close_fence(0x7001U, 0x8001U, MOCK_SB_IOVA);

    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s = XlatFindSessByDxva(ctx, 1U, 0U);
    assert(ctx->PixPoolState == 2U && ctx->PixPoolSize == PIX_POOL_SIZE_HI && ctx->PixPoolIova == MOCK_PIXPOOL_IOVA);
    assert(*(u32 *)(ctx->PixPoolVcm + 0x5CU) == 1U);
    u32 lineCnt = 0U;
    const CAP_PKT *pLine = find_tx_buf(HFI_BUFFER_LINE, HFI_PORT_BITSTREAM, &lineCnt);
    assert(pLine != NULL && ((const HFI_BUF *)pLine->payload)->buffer_size >= XlatCalcDecLineOpbSize(HFI_CODEC_DECODE_HEVC, 1920U, 1080U));

    /* IPSC minOut=7 -> allocates 8x 0x312000 CB_1947 HFI_BUFFER_DPB slots (OPB_ENABLE=1)! */
    clear_tx();
    push_ipsc(0x20001U, 1920U, 1080U, 8U, 7U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(s->PrivDpbActive == 1U && s->PrivDpbCount == 8U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_OPB_ENABLE, HFI_PORT_RAW)->payload == 1U);
    u32 dpbCnt = 0U;
    const CAP_PKT *pDpb = find_tx_buf(HFI_BUFFER_DPB, HFI_PORT_RAW, &dpbCnt);
    assert(pDpb != NULL && dpbCnt == 8U);
    assert(((const HFI_BUF *)pDpb->payload)->flags == HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL);
    assert(((const HFI_BUF *)pDpb->payload)->base_address == (u64)MOCK_PIXPOOL_IOVA);
    assert(((const HFI_BUF *)pDpb->payload)->buffer_size == 0x312000U);

    /* Complete seq=1..6 across dpb=0..5, then reuse dpb=0 at seq=7 -> 0 RO stall, 0 mismatch! */
    push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, 1U, 0U, 1ULL, 0U);
    push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, 0U, 0x312000U, 1ULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    for (u32 seq = 2U; seq <= 7U; seq++) {
        u32 dIdx = (seq - 1U) % 6U;
        hpp[0x06] = (u8)dIdx;
        *(u32 *)(hevcPl + 0x104) = 0xD8000000U + seq * 0x1000U;
        clear_tx();
        send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, hevcPl, sizeof(hevcPl));
        dxva_close_fence(0x7000U + seq, 0x8000U + seq, MOCK_SB_IOVA);
        u32 rawCnt = 0U;
        const CAP_PKT *pRaw = find_tx_buf(HFI_BUFFER_RAW, HFI_PORT_RAW, &rawCnt);
        assert(pRaw != NULL && rawCnt == 1U);
        const HFI_BUF *hb = (const HFI_BUF *)pRaw->payload;
        assert(hb->index == dIdx);
        assert((hb->flags & HFI_BUF_HOST_FLAG_READONLY) == 0U);
        push_buf_done(0x20001U, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM, seq, 0U, (u64)seq, 0U);
        push_buf_done(0x20001U, HFI_PORT_RAW, HFI_BUFFER_RAW, dIdx, 0x312000U, (u64)seq, 0U);
        drain_rx(rxOut, sizeof(rxOut));
    }
    assert(ctx->RawMismatchCount == 0U);

    /* Part B: Mid-stream DRC (2nd IPSC) releases old CB_1947 DPBs with 0x2001 (CB_PXL | RELEASE) & reallocates! */
    clear_tx();
    push_ipsc(0x20001U, 1280U, 720U, 8U, 6U);
    drain_rx(rxOut, sizeof(rxOut));
    assert(s->DrcPending == 1U && s->DrcStopSent == 1U);
    clear_tx();
    push_c2_rx_one(0x20001U, HFI_CMD_STOP, 1U, HFI_PORT_RAW, NULL, 0U);
    drain_rx(rxOut, sizeof(rxOut));
    u32 relPxlCnt = 0U, newPxlCnt = 0U;
    for (u32 i = 0U; i < gTxCount; i++) {
        if (gTxPkts[i].type == HFI_CMD_BUFFER && gTxPkts[i].port == HFI_PORT_RAW &&
            gTxPkts[i].payloadSize >= sizeof(HFI_BUF)) {
            const HFI_BUF *b = (const HFI_BUF *)gTxPkts[i].payload;
            if (b->type == HFI_BUFFER_DPB) {
                if (b->flags == (HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL | HFI_BUF_HOST_FLAG_RELEASE)) relPxlCnt++;
                else if (b->flags == HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL) newPxlCnt++;
            }
        }
    }
    assert(relPxlCnt == 8U && newPxlCnt == 7U);
    assert(s->PrivDpbActive == 1U && s->PrivDpbCount == 7U);

    /* Part C: Multi-session 96 MiB PixDpbPool sharing + overflow fallback to Unified DPB + 0x2010 RO */
    reset_env();
    /* Sess 1: AV1 1440p -> 11 * 0x580000 = 60.5 MiB */
    dxva_create_session(1U, HFI_CODEC_DECODE_AV1);
    dxva_set_dpb(1U, 12U, 0x580000U, 0x20000000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x280000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x600000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0xB9A000U);
    _Alignas(8) u8 av1Pl[0x3D0];
    build_av1_decode_pkt(av1Pl, sizeof(av1Pl), 1U, 2560U, 1440U, 0U, 0U, 1U, 0xD8000000U, 8U);
    send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, av1Pl, sizeof(av1Pl));
    dxva_close_fence(0xA101U, 0xB101U, MOCK_SB_IOVA);
    push_ipsc(0x20001U, 2560U, 1440U, 8U, 10U);
    drain_rx(rxOut, sizeof(rxOut));

    /* Sess 2: H.264 1080p -> 10 * 0x312000 = 30.7 MiB (fits alongside Sess 1: 60.5+30.7=91.2 <= 96 MiB!) */
    dxva_create_session(2U, HFI_CODEC_DECODE_AVC);
    dxva_set_dpb(2U, 12U, 0x312000U, 0x30000000U);
    dxva_set_single_buf(2U, 4U, 0xD4100000U, 0x200000U);
    dxva_set_single_buf(2U, 6U, 0xD5100000U, 0x400000U);
    dxva_set_single_buf(2U, 7U, 0xD6100000U, 0x600000U);
    dxva_decode_h264(2U, 1920U, 1088U, 0U, 0xD8100000U, 0x4000U);
    dxva_close_fence(0xA102U, 0xB102U, MOCK_SB_IOVA);
    push_ipsc(0x20002U, 1920U, 1080U, 8U, 9U);
    drain_rx(rxOut, sizeof(rxOut));

    /* Sess 3: 2nd AV1 1440p -> exceeds remaining ~4.8 MiB -> falls back cleanly to Unified DPB (OPB_ENABLE=0)! */
    dxva_create_session(3U, HFI_CODEC_DECODE_AV1);
    dxva_set_dpb(3U, 12U, 0x580000U, 0x40000000U);
    dxva_set_single_buf(3U, 4U, 0xD4200000U, 0x280000U);
    dxva_set_single_buf(3U, 6U, 0xD5200000U, 0x600000U);
    dxva_set_single_buf(3U, 7U, 0xD6200000U, 0xB9A000U);
    build_av1_decode_pkt(av1Pl, sizeof(av1Pl), 3U, 2560U, 1440U, 0U, 0U, 1U, 0xD8200000U, 8U);
    send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, av1Pl, sizeof(av1Pl));
    dxva_close_fence(0xA103U, 0xB103U, MOCK_SB_IOVA);
    clear_tx();
    push_ipsc(0x20003U, 2560U, 1440U, 8U, 10U);
    drain_rx(rxOut, sizeof(rxOut));

    ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    XLAT_SESSION *s1 = XlatFindSessByDxva(ctx, 1U, 0U);
    XLAT_SESSION *s2 = XlatFindSessByDxva(ctx, 2U, 0U);
    XLAT_SESSION *s3 = XlatFindSessByDxva(ctx, 3U, 0U);
    assert(s1->PrivDpbActive == 1U && s1->PrivDpbCount == 11U);
    assert(s2->PrivDpbActive == 1U && s2->PrivDpbCount == 10U);
    assert(s2->PrivDpbBaseIova >= s1->PrivDpbBaseIova + (s1->PixBlkCount << 18U)); /* Non-overlapping slabs! */
    assert(s3->PrivDpbActive == 0U && s3->PixBlkCount == 0U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_OPB_ENABLE, HFI_PORT_RAW)->payload == 0U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_DPB) == 0U);

    /* Part D: Emergency kill-switch gXlatSlot.Flags = 8U forces Unified DPB (OPB_ENABLE=0) on HEVC */
    reset_env();
    gXlatSlot.Flags = 8U;
    dxva_create_session(1U, HFI_CODEC_DECODE_HEVC);
    dxva_set_dpb(1U, 6U, 0x312000U, 0x25800000U);
    dxva_set_single_buf(1U, 4U, 0xD4000000U, 0x400000U);
    dxva_set_single_buf(1U, 6U, 0xD5000000U, 0x400000U);
    dxva_set_single_buf(1U, 7U, 0xD6000000U, 0x300000U);
    hpp[0x06] = 0U;
    *(u32 *)(hevcPl + 0x104) = 0xD8000000U;
    send_dxva_pkt(DXVA_CMD_DECODE_FRAME_V2, hevcPl, sizeof(hevcPl));
    dxva_close_fence(0x7201U, 0x8201U, MOCK_SB_IOVA);
    clear_tx();
    push_ipsc(0x20001U, 1920U, 1080U, 8U, 7U);
    drain_rx(rxOut, sizeof(rxOut));
    ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    s = XlatFindSessByDxva(ctx, 1U, 0U);
    assert(s->PrivDpbActive == 0U);
    assert(*(const u32 *)find_tx_prop(HFI_PROP_OPB_ENABLE, HFI_PORT_RAW)->payload == 0U);
    assert(count_tx_buf_all_ports(HFI_BUFFER_DPB) == 0U);

    printf("  [PASS] test_v136_cb1947_pixdpbpool_split_dpb_hevc_and_fallback\n");
}
#endif

int main(void) {
    printf("Running vpu_c2_xlat host unit tests (HEVC=%d AV1=%d)...\n",
           XLAT_ENABLE_HEVC, XLAT_ENABLE_AV1);
    test_vp9_intbuf_mapping();
    test_vp9_altref_show0_fence_waits_for_bs_done();
    test_raw_noshow_and_psc_last_requeues_without_popping_fence();
    test_session_prop_uncompressed_format_parsed();
    test_dual_session_fence_attribution();
    test_h264_regression();
    test_closing_session_does_not_steal_ctrl_fence();
    test_close_fence_waits_for_stop_release_and_close();
    test_pixel_cb_flag_separation();
    test_debug_log_level_clamp_and_flag();
    test_direct_fence_completion_batch_and_preempt_fallback();
    test_v122_universal_split_dpb_all_4_codecs_and_4k_fallback();
    test_v122_vp9_show0_superframe_profiles_0_2_3();
    test_v122_h264_1080p_frame_cropping();
    test_v122_encode_h264_hevc_and_node3_node4_fence_isolation();
    test_v124_vp9_hidden_altref_zero_raw_and_out_of_order_safety();
    test_v124_encode_master_14prop_and_iris_gen2_wire_parity();
    test_v125_stage_inflight_zero_leak_100_frames();
    test_v125_vp9_unified_dpb_and_ubwc_stride_scanline_all_4_codecs();
    test_v126_encode_e1_pictype_e2_drain_fifo_e3_enums();
    test_v127_encode_e4_mprop_off1c_and_e5_zero_extra_out_eos();
    test_v128_encode_e6_seqhdr_stage_copy_and_cleanup();
    test_v129_encode_e7_prefix_seqhdr_priority();
    test_v130_hevc_e8_default_prefix_and_e9_bitrate();
    test_v131_d1_d2_ved_set_plane_info_dpb_ubwc_linear_and_max_ch();
    test_v131_d3_vp9_atomic_defdecq_no_fifo_shift_and_ro_guard();
    test_v131_d4a_midstream_drc_2nd_ipsc_stop_reconfig_resume();
    test_v131_d4b_h264_live_sps_pps_reemit_pps_id_and_qmatrix();
    test_v134_h264_noncomv_line_exact_iris35_and_portrait();
    test_v134_session_reject_fence_unwind();
    test_v135_ro_requeue_flag_and_dpb_iova_change();
    u32 total = 31U;
#if XLAT_ENABLE_HEVC
    test_hevc_buffers_sps_and_inline_rps_rewrite();
    test_swar_hevc_rewrite_unaligned_multinal();
    total += 2U;
#endif
#if XLAT_ENABLE_AV1
    test_av1_buffers_obu_synth_and_unified_mode();
    test_av1_film_grain_split_mode();
    test_av1_drap_config_zero_emitted();
    test_v122_av1_show0_forced_and_virtual_dpb_fixes();
    test_v134_av1_comv_ge_11_and_multisession_fgpool();
    total += 5U;
#endif
#if XLAT_ENABLE_HEVC && XLAT_ENABLE_AV1
    test_v136_cb1947_pixdpbpool_split_dpb_hevc_and_fallback();
    total += 1U;
#endif
    printf("ALL %u TESTS PASSED!\n", total);
    return 0;
}
