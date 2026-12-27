/*
 * np05j_cam_core.c — Shared Bare-Metal SM8750P CAMSS AVStream NV12 Driver Core for NP05J
 *
 * Adopts proven SM8750P CAMSS invariants (TB522FU-UEFI):
 *   1. cam_cc_titan_top_gdsc (+0x1134C) BEFORE TFE0 GDSC (+0x11004), PLL0/PLL3, RCGs,
 *      and mandatory branches: cpas_vfe1 (0x110C0), cpas_vfe2 (0x11128), qdss_debug_xo (0x11348).
 *   2. Fail-closed: if titan_top GDSC fails to power on, zero unclocked CAMSS MMIO occurs.
 *   3. Csid0Reset strictly BEFORE Vfe0Start.
 *   4. Raw DMA ring allocated MmCached + IoAllocateMdl + MmBuildMdlForNonPagedPool +
 *      KeFlushIoBuffers(RawMdl, TRUE, TRUE) before frame conversion (3-11 ms vs 377 ms uncached).
 *   5. Outputs NV12 ONLY (FOURCC 0x3231564E, single PINNAME_VIDEO_CAPTURE pin — never YUY2).
 *   6. In-driver NV12 rotation (0/90/180/270 deg via RotationDeg DWORD — never FSSensorOrientation).
 *   7. External 'NJCM' v1 sensor & DPHY blob loaded from System32\drivers\np05j_cam_{rear,front}.bin.
 *   8. Safe CCI bit-bang I2C auto-prober logs detected sensor/EEPROM addresses & chip IDs to registry.
 *   9. TestPattern=1 fallback (default only when no blob loaded) validates Windows Camera/FrameServer.
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#include "np05j_cam_hw.h"
#include "np05j_cam_core.h"
#include <windef.h>
#define NOBITMAP
#include <mmreg.h>
#undef NOBITMAP
#include <unknown.h>
#include <ks.h>
#include <ksmedia.h>

#define POOL_TAG_DEV        'vCJN'
#define POOL_TAG_BUF        'bCJN'
#define POOL_TAG_BLB        'lCJN'

#define NP05J_CMD_DB_MAGIC  0x0C0330DBU
#define NP05J_CMD_DB_HDR    144U
#define NP05J_CMD_DB_ENT    24U

#ifndef IsEqualGUID
#define IsEqualGUID(rguid1, rguid2) \
    (RtlCompareMemory((rguid1), (rguid2), sizeof(GUID)) == sizeof(GUID))
#endif

static const GUID g_TypeVideo = {
    STATICGUIDOF(KSDATAFORMAT_TYPE_VIDEO)
};
static const GUID g_SpecVideoInfo = {
    STATICGUIDOF(KSDATAFORMAT_SPECIFIER_VIDEOINFO)
};
static const GUID g_SubtypeNv12 = {
    0x3231564E, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 }
};
static const GUID g_PinCategoryCapture = {
    STATICGUIDOF(PINNAME_VIDEO_CAPTURE)
};
static const GUID g_PinNameVideoCapture = {
    STATICGUIDOF(PINNAME_VIDEO_CAPTURE)
};

typedef struct _NP05J_I2C_BUS {
    UINT32  Sda;
    UINT32  Scl;
    UINT32  OrigSda;
    UINT32  OrigScl;
    BOOLEAN Inited;
} NP05J_I2C_BUS;

typedef struct _NP05J_CAM_DEV {
    const NP05J_CAM_CONFIG *Cfg;
    PKSDEVICE               Device;
    PKSPIN                  ActivePin;
    volatile LONG           Running;
    volatile LONG           StopThread;
    KEVENT                  ThreadStopEvent;
    PKTHREAD                ThreadObj;
    KMUTEX                  StagingLock;
    BOOLEAN                 LockInit;

    volatile UINT8         *Tlmm;
    volatile UINT8         *Phy;
    volatile UINT8         *Csid;
    volatile UINT8         *Vfe;
    NP05J_I2C_BUS           Bus;
    UINT32                  OrigResetCtl;
    UINT32                  OrigMclkCtl;
    UINT32                  OrigAuxCtl;

    PVOID                   RawVa;
    PHYSICAL_ADDRESS        RawPhys;
    PMDL                    RawMdl;
    PVOID                   StagingVa;
    BOOLEAN                 StagingValid;
    BOOLEAN                 HwReady;
    BOOLEAN                 HwStreaming;

    /* Loaded 'NJCM' v1 sensor blob (optional) */
    PUINT8                  BlobData;
    ULONG                   BlobSize;
    BOOLEAN                 BlobLoaded;
    const NP05J_CAM_BLOB_HDR *BlobHdr;
    const NP05J_CAM_DPHY_OP  *BlobDphy;
    const NP05J_CAM_REG_OP   *BlobInit;
    const NP05J_CAM_REG_OP   *BlobOn;
    const NP05J_CAM_REG_OP   *BlobOff;

    /* Runtime policy from Services\<Name>\Parameters */
    ULONG                   RotationDeg;
    ULONG                   TestPattern;

    /* Telemetry & AE */
    UINT32                  DoneSlot;
    UINT32                  FrameSeq;
    UINT32                  FramesDone;
    UINT32                  FramesConverted;
    UINT32                  FramesDelivered;
    UINT32                  FramesDropped;
    UINT32                  LastAvgY;
    UINT32                  LastConvUs;
    UINT32                  Exposure;
    UINT32                  GainA;
    UINT32                  LastSetExpFrame;

    /* Conversion scratch (avoids stack overflow) */
    BOOLEAN                 LutsInit;
    UINT8                   LutR[1024];
    UINT8                   LutG[1024];
    UINT8                   LutB[1024];
    UINT16                  Line0[NP05J_CAM_OUT_W];
    UINT16                  Line1[NP05J_CAM_OUT_W];
    UINT16                  Line2[NP05J_CAM_OUT_W];
    UINT8                   RotScratch[NP05J_CAM_OUT_BYTES];
} NP05J_CAM_DEV;

typedef struct _NP05J_CAM_PIN {
    PKSPIN             Pin;
    NP05J_CAM_DEV     *Dev;
    KS_VIDEOINFOHEADER VideoInfoHeader;
    PIKSREFERENCECLOCK Clock;
    KSSTATE            State;
} NP05J_CAM_PIN;

/* Single driver-global config pointer set in DriverEntry (one driver per .sys image) */
static const NP05J_CAM_CONFIG *g_ActiveCfg = NULL;

/* ---- MMIO & Registry Helpers ---- */
static __inline UINT32 Rd32(_In_ volatile UINT32 *p) { return READ_REGISTER_ULONG((PULONG)p); }
static __inline VOID   Wr32(_In_ volatile UINT32 *p, _In_ UINT32 v) { WRITE_REGISTER_ULONG((PULONG)p, v); }
static __inline UINT32 RdReg(_In_ volatile UINT8 *b, _In_ ULONG off) { return Rd32((volatile UINT32 *)(b + off)); }
static __inline VOID   WrReg(_In_ volatile UINT8 *b, _In_ ULONG off, _In_ UINT32 v) { Wr32((volatile UINT32 *)(b + off), v); }

static __inline volatile UINT32 *PinCtl(_In_ volatile UINT8 *tlmm, _In_ UINT32 pin) {
    return (volatile UINT32 *)(tlmm + (SIZE_T)pin * 0x1000U);
}
static __inline volatile UINT32 *PinIo(_In_ volatile UINT8 *tlmm, _In_ UINT32 pin) {
    return (volatile UINT32 *)(tlmm + (SIZE_T)pin * 0x1000U + 4U);
}
static VOID DlyUs(_In_ ULONG us) { KeStallExecutionProcessor(us); }
static VOID SleepMs(_In_ ULONG ms) {
    LARGE_INTEGER li;
    if (KeGetCurrentIrql() > APC_LEVEL) {
        KeStallExecutionProcessor(ms * 1000U);
        return;
    }
    li.QuadPart = -(LONGLONG)ms * 10000LL;
    KeDelayExecutionThread(KernelMode, FALSE, &li);
}

static VOID CamRegWriteDword(_In_ const NP05J_CAM_CONFIG *Cfg, _In_ PCWSTR Name, _In_ ULONG Val) {
    WCHAR subKey[128];
    SIZE_T i = 0, j = 0;
    const WCHAR *prefix = Cfg->ServiceName;
    const WCHAR *suffix = L"\\Parameters";
    while (prefix && prefix[i] && i < 100U) { subKey[i] = prefix[i]; i++; }
    while (suffix[j] && (i + j) < 126U) { subKey[i + j] = suffix[j]; j++; }
    subKey[i + j] = L'\0';
    (VOID)RtlWriteRegistryValue(RTL_REGISTRY_SERVICES, subKey, Name, REG_DWORD, &Val, sizeof(Val));
}

static ULONG CamRegReadDword(_In_ const NP05J_CAM_CONFIG *Cfg, _In_ PCWSTR Name, _In_ ULONG DefaultVal) {
    WCHAR subKey[128];
    SIZE_T i = 0, j = 0;
    const WCHAR *prefix = Cfg->ServiceName;
    const WCHAR *suffix = L"\\Parameters";
    ULONG outVal = DefaultVal;
    RTL_QUERY_REGISTRY_TABLE q[2];
    while (prefix && prefix[i] && i < 100U) { subKey[i] = prefix[i]; i++; }
    while (suffix[j] && (i + j) < 126U) { subKey[i + j] = suffix[j]; j++; }
    subKey[i + j] = L'\0';
    RtlZeroMemory(q, sizeof(q));
    q[0].Flags         = RTL_QUERY_REGISTRY_DIRECT;
    q[0].Name          = (PWSTR)Name;
    q[0].EntryContext  = &outVal;
    q[0].DefaultType   = REG_DWORD;
    q[0].DefaultData   = &DefaultVal;
    q[0].DefaultLength = sizeof(DefaultVal);
    (VOID)RtlQueryRegistryValues(RTL_REGISTRY_SERVICES, subKey, q, NULL, NULL);
    return outVal;
}

/* ---- TLMM Bit-Bang I2C (strictly guards TZ GPIOs 40..43, 74) ---- */
static VOID I2cInit(_In_ volatile UINT8 *tlmm, _Inout_ NP05J_I2C_BUS *b) {
    UINT32 s, c;
    if (!tlmm || b->Inited) return;
    if (NP05J_IS_TZ_GPIO(b->Sda) || NP05J_IS_TZ_GPIO(b->Scl)) return;
    s = Rd32(PinCtl(tlmm, b->Sda));
    c = Rd32(PinCtl(tlmm, b->Scl));
    b->OrigSda = s;
    b->OrigScl = c;
    b->Inited = TRUE;
    Wr32(PinIo(tlmm, b->Sda), 0U);
    Wr32(PinIo(tlmm, b->Scl), 0U);
    s = (s & ~(0x3FFU | NP05J_TLMM_BIT_OE)) | NP05J_TLMM_FUNC_GPIO | NP05J_TLMM_DRV_2MA | NP05J_TLMM_PULL_UP;
    c = (c & ~(0x3FFU | NP05J_TLMM_BIT_OE)) | NP05J_TLMM_FUNC_GPIO | NP05J_TLMM_DRV_2MA | NP05J_TLMM_PULL_UP;
    Wr32(PinCtl(tlmm, b->Sda), s);
    Wr32(PinCtl(tlmm, b->Scl), c);
    DlyUs(50);
}
static VOID I2cRestore(_In_ volatile UINT8 *tlmm, _Inout_ NP05J_I2C_BUS *b) {
    if (!tlmm || !b->Inited) return;
    Wr32(PinCtl(tlmm, b->Sda), b->OrigSda);
    Wr32(PinCtl(tlmm, b->Scl), b->OrigScl);
    b->Inited = FALSE;
}
static VOID SdaLow(_In_ volatile UINT8 *t, _In_ NP05J_I2C_BUS *b)  { Wr32(PinIo(t, b->Sda), 0U); Wr32(PinCtl(t, b->Sda), Rd32(PinCtl(t, b->Sda)) | NP05J_TLMM_BIT_OE); }
static VOID SdaRel(_In_ volatile UINT8 *t, _In_ NP05J_I2C_BUS *b)  { Wr32(PinCtl(t, b->Sda), Rd32(PinCtl(t, b->Sda)) & ~NP05J_TLMM_BIT_OE); }
static VOID SclLow(_In_ volatile UINT8 *t, _In_ NP05J_I2C_BUS *b)  { Wr32(PinIo(t, b->Scl), 0U); Wr32(PinCtl(t, b->Scl), Rd32(PinCtl(t, b->Scl)) | NP05J_TLMM_BIT_OE); }
static VOID SclRel(_In_ volatile UINT8 *t, _In_ NP05J_I2C_BUS *b)  { Wr32(PinCtl(t, b->Scl), Rd32(PinCtl(t, b->Scl)) & ~NP05J_TLMM_BIT_OE); }
static BOOLEAN SdaIn(_In_ volatile UINT8 *t, _In_ NP05J_I2C_BUS *b){ return (Rd32(PinIo(t, b->Sda)) & NP05J_TLMM_IO_IN) != 0U; }

static VOID I2cStart(_In_ volatile UINT8 *t, _In_ NP05J_I2C_BUS *b) {
    SdaRel(t, b); SclRel(t, b); DlyUs(20); SdaLow(t, b); DlyUs(20); SclLow(t, b); DlyUs(20);
}
static VOID I2cStop(_In_ volatile UINT8 *t, _In_ NP05J_I2C_BUS *b) {
    SdaLow(t, b); DlyUs(20); SclRel(t, b); DlyUs(20); SdaRel(t, b); DlyUs(20);
}
static BOOLEAN I2cWriteByte(_In_ volatile UINT8 *t, _In_ NP05J_I2C_BUS *b, _In_ UINT8 v) {
    BOOLEAN ack;
    for (UINT32 i = 0; i < 8U; i++) {
        if (v & (1U << (7U - i))) SdaRel(t, b); else SdaLow(t, b);
        DlyUs(10); SclRel(t, b); DlyUs(15); SclLow(t, b); DlyUs(10);
    }
    SdaRel(t, b); DlyUs(10); SclRel(t, b); DlyUs(15);
    ack = !SdaIn(t, b);
    DlyUs(10); SclLow(t, b); DlyUs(10);
    return ack;
}
static UINT8 I2cReadByte(_In_ volatile UINT8 *t, _In_ NP05J_I2C_BUS *b, _In_ BOOLEAN ack) {
    UINT8 v = 0;
    SdaRel(t, b);
    for (UINT32 i = 0; i < 8U; i++) {
        DlyUs(10); SclRel(t, b); DlyUs(15);
        v = (UINT8)((v << 1) | (SdaIn(t, b) ? 1U : 0U));
        SclLow(t, b); DlyUs(10);
    }
    if (ack) SdaLow(t, b); else SdaRel(t, b);
    DlyUs(10); SclRel(t, b); DlyUs(15); SclLow(t, b); DlyUs(10); SdaRel(t, b);
    return v;
}
static BOOLEAN I2cPing(_In_ volatile UINT8 *t, _In_ NP05J_I2C_BUS *b, _In_ UINT8 addr7) {
    BOOLEAN ack;
    I2cStart(t, b);
    ack = I2cWriteByte(t, b, (UINT8)(addr7 << 1));
    I2cStop(t, b);
    DlyUs(20);
    return ack;
}
static BOOLEAN I2cWriteReg(_In_ volatile UINT8 *t, _In_ NP05J_I2C_BUS *b, _In_ UINT8 addr7,
                           _In_ UINT16 reg, _In_ UINT8 addrBytes, _In_ UINT16 val, _In_ UINT8 dataBytes) {
    BOOLEAN ok;
    I2cStart(t, b);
    ok = I2cWriteByte(t, b, (UINT8)(addr7 << 1));
    if (ok && addrBytes == 2U) ok = I2cWriteByte(t, b, (UINT8)(reg >> 8));
    if (ok) ok = I2cWriteByte(t, b, (UINT8)(reg & 0xFFU));
    if (ok && dataBytes == 2U) ok = I2cWriteByte(t, b, (UINT8)(val >> 8));
    if (ok) ok = I2cWriteByte(t, b, (UINT8)(val & 0xFFU));
    I2cStop(t, b);
    return ok;
}
static BOOLEAN I2cReadReg(_In_ volatile UINT8 *t, _In_ NP05J_I2C_BUS *b, _In_ UINT8 addr7,
                          _In_ UINT16 reg, _In_ UINT8 addrBytes, _Out_ PUINT16 outVal, _In_ UINT8 dataBytes) {
    BOOLEAN ok;
    UINT8 hi = 0, lo = 0;
    *outVal = 0;
    I2cStart(t, b);
    ok = I2cWriteByte(t, b, (UINT8)(addr7 << 1));
    if (ok && addrBytes == 2U) ok = I2cWriteByte(t, b, (UINT8)(reg >> 8));
    if (ok) ok = I2cWriteByte(t, b, (UINT8)(reg & 0xFFU));
    if (!ok) { I2cStop(t, b); return FALSE; }
    I2cStart(t, b);
    ok = I2cWriteByte(t, b, (UINT8)((addr7 << 1) | 1U));
    if (!ok) { I2cStop(t, b); return FALSE; }
    if (dataBytes == 2U) {
        hi = I2cReadByte(t, b, TRUE);
        lo = I2cReadByte(t, b, FALSE);
        *outVal = (UINT16)(((UINT16)hi << 8) | lo);
    } else {
        lo = I2cReadByte(t, b, FALSE);
        *outVal = lo;
    }
    I2cStop(t, b);
    return TRUE;
}

/* ---- SM8750 CMD_DB + RPMh APPS RSC DRV2 ---- */
static UINT32 FindCmdDbVrmAddr(_In_ volatile UINT8 *db, _In_ const char *name) {
    UINT32 ver = Rd32((volatile UINT32 *)(db + 0U));
    UINT32 magic = Rd32((volatile UINT32 *)(db + 4U));
    UINT8 key[8] = { 0 };
    if (ver != 1U || magic != NP05J_CMD_DB_MAGIC) return 0U;
    for (UINT32 k = 0; k < 8U && name && name[k]; k++) key[k] = (UINT8)name[k];
    for (UINT32 s = 0; s < 8U; s++) {
        volatile UINT8 *sh = db + 8U + s * 16U;
        UINT16 slv = (UINT16)sh[0] | ((UINT16)sh[1] << 8);
        UINT16 hoff = (UINT16)sh[2] | ((UINT16)sh[3] << 8);
        UINT16 cnt = (UINT16)sh[6] | ((UINT16)sh[7] << 8);
        if (slv != 4U /* VRM */ || cnt == 0U) continue;
        UINT32 tableOff = NP05J_CMD_DB_HDR + hoff;
        if (tableOff >= NP05J_CMD_DB_SIZE) continue;
        for (UINT32 j = 0; j < cnt; j++) {
            UINT32 entOff = tableOff + j * NP05J_CMD_DB_ENT;
            if (entOff + NP05J_CMD_DB_ENT > NP05J_CMD_DB_SIZE) break;
            BOOLEAN eq = TRUE;
            for (UINT32 k = 0; k < 8U; k++) {
                if (db[entOff + k] != key[k]) { eq = FALSE; break; }
            }
            if (eq) {
                return (UINT32)db[entOff + 16U] |
                       ((UINT32)db[entOff + 17U] << 8) |
                       ((UINT32)db[entOff + 18U] << 16) |
                       ((UINT32)db[entOff + 19U] << 24);
            }
        }
    }
    return 0U;
}

static VOID RscWrSync(_In_ volatile UINT8 *b, _In_ ULONG off, _In_ UINT32 v) {
    WrReg(b, off, v);
    KeMemoryBarrier();
    (VOID)RdReg(b, off);
}

static ULONG RpmhWrite3(_In_ volatile UINT8 *rsc, _In_ UINT32 baseAddr,
                        _In_ UINT32 o0, _In_ UINT32 d0,
                        _In_ UINT32 o1, _In_ UINT32 d1,
                        _In_ UINT32 o2, _In_ UINT32 d2) {
    ULONG tcs = NP05J_RSC_TCS_OFF;
    ULONG w;
    for (w = 0; w < 10000U; w++) {
        if (RdReg(rsc, tcs + 0x28U) & 1U) break;
        KeStallExecutionProcessor(1);
    }
    if (w == 10000U) return 0xDEAD0001U;
    RscWrSync(rsc, tcs + NP05J_RSC_IRQ_CLR, 1U);
    RscWrSync(rsc, tcs + NP05J_RSC_TCS_CMD_EN, 0x07U);
    RscWrSync(rsc, tcs + 0x20U, 0x07U); /* CMD_WAIT_FOR_CMPL */
    RscWrSync(rsc, tcs + NP05J_RSC_TCS_CMD_MSGID + 0x00U, 0x00010108U);
    RscWrSync(rsc, tcs + NP05J_RSC_TCS_CMD_ADDR  + 0x00U, baseAddr + o0);
    RscWrSync(rsc, tcs + NP05J_RSC_TCS_CMD_DATA  + 0x00U, d0);
    RscWrSync(rsc, tcs + NP05J_RSC_TCS_CMD_MSGID + 0x18U, 0x00010108U);
    RscWrSync(rsc, tcs + NP05J_RSC_TCS_CMD_ADDR  + 0x18U, baseAddr + o1);
    RscWrSync(rsc, tcs + NP05J_RSC_TCS_CMD_DATA  + 0x18U, d1);
    RscWrSync(rsc, tcs + NP05J_RSC_TCS_CMD_MSGID + 0x30U, 0x00010108U);
    RscWrSync(rsc, tcs + NP05J_RSC_TCS_CMD_ADDR  + 0x30U, baseAddr + o2);
    RscWrSync(rsc, tcs + NP05J_RSC_TCS_CMD_DATA  + 0x30U, d2);
    RscWrSync(rsc, tcs + NP05J_RSC_TCS_CONTROL, (1U << 16) | (1U << 24));
    for (w = 0; w < 50000U; w++) {
        if (RdReg(rsc, tcs + 0x28U) & 1U) break;
        KeStallExecutionProcessor(1);
    }
    RscWrSync(rsc, tcs + NP05J_RSC_TCS_CONTROL, 0U);
    RscWrSync(rsc, tcs + NP05J_RSC_IRQ_CLR, 1U);
    return (w < 50000U) ? 0U : 0xDEAD0002U;
}

/* ---- CAMCC / GDSC / PLL / RCG / Branch Helpers ---- */
static BOOLEAN GdscEnable(_In_ volatile UINT8 *b, _In_ UINT32 gdscrOff, _In_ UINT32 cfgOff, _Out_opt_ PUINT32 outPost) {
    UINT32 gdscr = RdReg(b, gdscrOff);
    UINT32 v = (gdscr & ~0x00FFF006U) | 0x0022F000U;
    ULONG i;
    WrReg(b, gdscrOff, v);
    v = RdReg(b, gdscrOff);
    WrReg(b, gdscrOff, (v & ~1U) | 0x800U);
    for (i = 0; i < 200U; i++) {
        if (RdReg(b, cfgOff) & 0x00010000U) break;
        KeStallExecutionProcessor(1000);
    }
    if (outPost) *outPost = RdReg(b, gdscrOff);
    return (i < 200U) ? TRUE : FALSE;
}

static ULONG CamPllEnable(_In_ volatile UINT8 *b, _In_ UINT32 off, _In_ UINT32 l, _In_ UINT32 alpha,
                          _In_ UINT32 uctl, _In_ UINT32 cfg, _In_ UINT32 cfgu, _In_ UINT32 cfgu1) {
    UINT32 mode = RdReg(b, off + 0x00U);
    UINT32 op   = RdReg(b, off + 0x04U);
    ULONG i;
    if ((op & 1U) && (mode & 1U)) return 0U;
    WrReg(b, off + 0x10U, l | 0x00440000U);
    WrReg(b, off + 0x14U, alpha);
    WrReg(b, off + 0x20U, cfg);
    WrReg(b, off + 0x24U, cfgu);
    WrReg(b, off + 0x28U, cfgu1);
    WrReg(b, off + 0x18U, uctl);
    WrReg(b, off + 0x1CU, 2U);
    WrReg(b, off + 0x00U, RdReg(b, off + 0x00U) & ~1U);
    WrReg(b, off + 0x04U, 0U);
    WrReg(b, off + 0x00U, RdReg(b, off + 0x00U) | 4U);
    if (RdReg(b, off + 0x00U) & 0x100U) {
        WrReg(b, off + 0x00U, RdReg(b, off + 0x00U) | 4U);
        WrReg(b, off + 0x04U, 1U);
        for (i = 0; i < 2000U; i++) {
            if (RdReg(b, off + 0x00U) & 0x80000000U) break;
            KeStallExecutionProcessor(1);
        }
        WrReg(b, off + 0x18U, RdReg(b, off + 0x18U) | 7U);
        WrReg(b, off + 0x00U, RdReg(b, off + 0x00U) | 1U);
        WrReg(b, off + 0x00U, RdReg(b, off + 0x00U) & ~1U);
        WrReg(b, off + 0x18U, RdReg(b, off + 0x18U) & ~7U);
        WrReg(b, off + 0x04U, 0U);
    }
    WrReg(b, off + 0x00U, RdReg(b, off + 0x00U) | 4U);
    WrReg(b, off + 0x04U, 1U);
    for (i = 0; i < 2000U; i++) {
        if (RdReg(b, off + 0x00U) & 0x80000000U) break;
        KeStallExecutionProcessor(1);
    }
    WrReg(b, off + 0x18U, RdReg(b, off + 0x18U) | 7U);
    WrReg(b, off + 0x00U, RdReg(b, off + 0x00U) | 1U);
    return i;
}

static BOOLEAN RcgSet(_In_ volatile UINT8 *b, _In_ UINT32 cmd, _In_ UINT32 cfg) {
    UINT32 v = RdReg(b, cmd);
    ULONG i;
    BOOLEAN ok = TRUE;
    WrReg(b, cmd, v | 2U);
    for (i = 0; i < 500U; i++) {
        if (!(RdReg(b, cmd) & 0x80000000U)) break;
        KeStallExecutionProcessor(1);
    }
    if (i == 500U) ok = FALSE;
    v = RdReg(b, cmd + 4U);
    WrReg(b, cmd + 4U, (v & ~0x10371FU) | (cfg & 0x10371FU));
    WrReg(b, cmd, RdReg(b, cmd) | 1U);
    for (i = 0; i < 500U; i++) {
        if (!(RdReg(b, cmd) & 1U)) break;
        KeStallExecutionProcessor(1);
    }
    if (i == 500U) ok = FALSE;
    WrReg(b, cmd, RdReg(b, cmd) & ~2U);
    return ok;
}

static BOOLEAN BranchOn(_In_ volatile UINT8 *b, _In_ UINT32 reg, _In_ BOOLEAN waitHalt) {
    UINT32 v;
    ULONG i;
    WrReg(b, reg, RdReg(b, reg) | 1U);
    if (!waitHalt) return TRUE;
    for (i = 0; i < 1000U; i++) {
        v = RdReg(b, reg);
        if (!(v & 0x80000000U) || (((v >> 28) & 7U) == 2U)) return TRUE;
        KeStallExecutionProcessor(1);
    }
    return FALSE;
}

/* ---- External 'NJCM' v1 Sensor & DPHY Blob Loader ---- */
static VOID LoadCamBlob(_Inout_ NP05J_CAM_DEV *dev) {
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE h = NULL;
    FILE_STANDARD_INFORMATION fsi;
    NTSTATUS st;
    ULONG fsz;
    PUINT8 buf;
    const NP05J_CAM_BLOB_HDR *hdr;
    SIZE_T expect;

    if (dev->BlobLoaded || !dev->Cfg->BlobPath) return;
    RtlInitUnicodeString(&path, dev->Cfg->BlobPath);
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    st = ZwCreateFile(&h, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb, NULL,
                      FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
                      FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0);
    if (!NT_SUCCESS(st) || !h) {
        CamRegWriteDword(dev->Cfg, L"BlobLoaded", 0U);
        return;
    }
    RtlZeroMemory(&fsi, sizeof(fsi));
    st = ZwQueryInformationFile(h, &iosb, &fsi, sizeof(fsi), FileStandardInformation);
    if (!NT_SUCCESS(st) || fsi.EndOfFile.QuadPart < (LONGLONG)sizeof(NP05J_CAM_BLOB_HDR) ||
        fsi.EndOfFile.QuadPart > (LONGLONG)NP05J_CAM_BLOB_MAX_BYTES) {
        ZwClose(h);
        CamRegWriteDword(dev->Cfg, L"BlobLoaded", 0U);
        return;
    }
    fsz = (ULONG)fsi.EndOfFile.QuadPart;
    buf = (PUINT8)ExAllocatePoolZero(NonPagedPoolNx, fsz, POOL_TAG_BLB);
    if (!buf) { ZwClose(h); return; }
    st = ZwReadFile(h, NULL, NULL, NULL, &iosb, buf, fsz, NULL, NULL);
    ZwClose(h);
    if (!NT_SUCCESS(st) || iosb.Information != fsz) {
        ExFreePoolWithTag(buf, POOL_TAG_BLB);
        CamRegWriteDword(dev->Cfg, L"BlobLoaded", 0U);
        return;
    }
    hdr = (const NP05J_CAM_BLOB_HDR *)buf;
    expect = sizeof(NP05J_CAM_BLOB_HDR)
           + (SIZE_T)hdr->DphyCount * sizeof(NP05J_CAM_DPHY_OP)
           + ((SIZE_T)hdr->InitCount + hdr->StreamOnCount + hdr->StreamOffCount) * sizeof(NP05J_CAM_REG_OP);
    if (hdr->Magic != NP05J_CAM_BLOB_MAGIC || hdr->Version != NP05J_CAM_BLOB_VERSION ||
        expect != fsz || hdr->Lanes < 1U || hdr->Lanes > 4U ||
        (hdr->RegAddrBytes != 1U && hdr->RegAddrBytes != 2U) ||
        (hdr->RegDataBytes != 1U && hdr->RegDataBytes != 2U)) {
        ExFreePoolWithTag(buf, POOL_TAG_BLB);
        CamRegWriteDword(dev->Cfg, L"BlobLoaded", 0U);
        return;
    }
    dev->BlobData = buf;
    dev->BlobSize = fsz;
    dev->BlobHdr  = hdr;
    dev->BlobDphy = (const NP05J_CAM_DPHY_OP *)(buf + sizeof(NP05J_CAM_BLOB_HDR));
    dev->BlobInit = (const NP05J_CAM_REG_OP *)((const UINT8 *)dev->BlobDphy + (SIZE_T)hdr->DphyCount * sizeof(NP05J_CAM_DPHY_OP));
    dev->BlobOn   = dev->BlobInit + hdr->InitCount;
    dev->BlobOff  = dev->BlobOn + hdr->StreamOnCount;
    dev->BlobLoaded = TRUE;
    dev->Exposure = (hdr->AeExpMax > 0U) ? (hdr->AeExpMax / 2U) : 0x200U;
    dev->GainA    = (hdr->AeGainMin > 0U) ? hdr->AeGainMin : 0x40U;
    CamRegWriteDword(dev->Cfg, L"BlobLoaded", 1U);
    CamRegWriteDword(dev->Cfg, L"BlobAddr7", hdr->SlaveAddr7);
    CamRegWriteDword(dev->Cfg, L"BlobChipId", hdr->ExpectedChipId);
}

static VOID FreeCamBlob(_Inout_ NP05J_CAM_DEV *dev) {
    if (dev->BlobData) {
        ExFreePoolWithTag(dev->BlobData, POOL_TAG_BLB);
        dev->BlobData = NULL;
    }
    dev->BlobLoaded = FALSE;
    dev->BlobHdr = NULL;
    dev->BlobDphy = NULL;
    dev->BlobInit = NULL;
    dev->BlobOn = NULL;
    dev->BlobOff = NULL;
}

/* ---- CSIPHY / CSID0 / VFE0 Bring-Up (Invariant Order: Csid0Reset BEFORE Vfe0Start!) ---- */
static ULONG Csid0Reset(_In_ volatile UINT8 *csid, _Out_opt_ PUINT32 outTop) {
    ULONG i;
    WrReg(csid, 0x8CU, 0x9U);
    WrReg(csid, 0x88U, 0x9U);
    WrReg(csid, 0xACU, 0x00010000U);
    WrReg(csid, 0xA8U, 0x00010000U);
    WrReg(csid, 0x14U, 1U);
    WrReg(csid, 0x0CU, 0x11U);
    WrReg(csid, 0x10U, 0x05U);
    for (i = 0; i < 500U; i++) {
        if (RdReg(csid, 0x84U) & 1U) break;
        KeStallExecutionProcessor(1000);
    }
    if (outTop) *outTop = RdReg(csid, 0x84U);
    return i;
}

static VOID Csid0Config(_In_ volatile UINT8 *csid, _In_ UINT32 phySel, _In_ UINT32 lanes,
                        _In_ UINT32 laneAssign, _In_ UINT32 dataType) {
    UINT32 laneBits = (lanes > 0U ? (lanes - 1U) : 0U) & 0x3U;
    UINT32 rxCfg0 = ((phySel & 0xFU) << 20) | ((laneAssign & 0xFFFFU) << 4) | laneBits;
    UINT32 rdiCfg0 = 0x0000F160U | ((dataType & 0x3FU) << 16);
    WrReg(csid, 0x400U, rxCfg0);
    WrReg(csid, 0x404U, 1U); /* ECC correction */
    for (UINT32 i = 0; i < 5U; i++) {
        WrReg(csid, 0x114U + i * 0x10U + 4U, (i == 0U) ? 0x00800000U : 0U);
        WrReg(csid, 0x11CU + i * 0x10U, 0xFFFFFFFFU);
    }
    WrReg(csid, 0xA8U, 0x00010000U);
    WrReg(csid, 0xACU, 0xFFFFFFFFU);
    WrReg(csid, 0x88U, 0x00010009U);
    WrReg(csid, 0x8CU, 0xFFFFFFFFU);
    WrReg(csid, 0x14U, 1U);
    WrReg(csid, 0xE00U, rdiCfg0);
    WrReg(csid, 0xE10U, 0x00008000U);
    WrReg(csid, 0xE14U, 9U);
    WrReg(csid, 0xE04U, 0U);
    WrReg(csid, 0xE00U, RdReg(csid, 0xE00U) | 0x80000000U);
    for (UINT32 i = 0; i < 2U; i++) {
        WrReg(csid, 0x1CU, 0x100U);
        WrReg(csid, 0x20U, 1U);
    }
    WrReg(csid, 0x18U, 0x100U);
    WrReg(csid, 0x20U, 1U);
    WrReg(csid, 0xE04U, 1U);
}

static VOID Vfe0Start(_In_ volatile UINT8 *vfe, _In_ UINT32 phys0, _In_ UINT32 phys1, _In_ UINT32 strideBytes, _In_ UINT32 height) {
    const UINT32 wm = 0x2400U;
    UINT32 frameIncr = (((strideBytes + 15U) & ~15U) * height) >> 8;
    WrReg(vfe, 0x808U, 0x07FFFFFFU);
    WrReg(vfe, 0x928U, 0U);
    WrReg(vfe, wm + 0x08U, frameIncr ? frameIncr : 9375U);
    WrReg(vfe, wm + 0x0CU, 0xFFFFU);
    WrReg(vfe, wm + 0x14U, 0xFFFFU);
    WrReg(vfe, wm + 0x18U, 0U);
    WrReg(vfe, wm + 0x38U, 0U);
    WrReg(vfe, wm + 0x3CU, 1U);
    WrReg(vfe, wm + 0x30U, 0U);
    WrReg(vfe, wm + 0x34U, 1U);
    WrReg(vfe, wm + 0x60U, 1U);
    WrReg(vfe, wm + 0x64U, 0xFFFFFFFFU);
    WrReg(vfe, wm + 0x00U, 0x00010001U);
    WrReg(vfe, wm + 0x04U, phys0 >> 8);
    WrReg(vfe, wm + 0x04U, phys1 >> 8);
}

static VOID PhyInitFromBlob(_In_ volatile UINT8 *phy, _In_ const NP05J_CAM_BLOB_HDR *hdr,
                            _In_ const NP05J_CAM_DPHY_OP *ops) {
    UINT32 csiRate = hdr->SettleCsiRateHz ? hdr->SettleCsiRateHz : 330000000U;
    UINT32 settleNs = 85U + (UINT32)((6ULL * 1000000000ULL) / (2ULL * csiRate));
    UINT32 count = (UINT32)(((UINT64)settleNs * 400000000ULL) / 1000000000ULL);
    UINT32 settle = (count > 10U) ? (count - 10U) : 0x19U;
    UINT32 laneMask = 0x80U | ((1U << hdr->Lanes) - 1U);
    WrReg(phy, 0x1000U, 1U);
    KeStallExecutionProcessor(25);
    for (ULONG w = 0; w < 10000U; w++) {
        if (RdReg(phy, 0x1184U) & 0x80U) break;
        KeStallExecutionProcessor(1);
    }
    WrReg(phy, 0x1014U, laneMask);
    WrReg(phy, 0x1084U, 0U);
    WrReg(phy, 0x108CU, 0U);
    KeStallExecutionProcessor(10);
    WrReg(phy, 0x101CU, 0x7AU);
    WrReg(phy, 0x1018U, 1U);
    for (UINT32 i = 0; i < hdr->DphyCount; i++) {
        UINT32 v = ops[i].Val;
        if (ops[i].ParamType == 2U) v = settle;
        else if (ops[i].ParamType == 7U) v = 0U;
        if (ops[i].RegOff < NP05J_REAR_CSIPHY_SIZE) {
            WrReg(phy, ops[i].RegOff, v);
        }
        if (ops[i].DelayUs) KeStallExecutionProcessor(ops[i].DelayUs + 5U);
    }
    for (UINT32 i = 0; i < 11U; i++) WrReg(phy, 0x102CU + 4U * i, 0U);
    WrReg(phy, 0x1000U, 2U);
    KeStallExecutionProcessor(15);
}

static VOID RunSensorRegOps(_In_ NP05J_CAM_DEV *dev, _In_ const NP05J_CAM_REG_OP *ops, _In_ UINT32 count) {
    if (!dev->Tlmm || !dev->BlobHdr || !ops || count == 0U) return;
    UINT8 addr7 = (UINT8)dev->BlobHdr->SlaveAddr7;
    UINT8 defAb = (UINT8)dev->BlobHdr->RegAddrBytes;
    UINT8 defDb = (UINT8)dev->BlobHdr->RegDataBytes;
    for (UINT32 i = 0; i < count; i++) {
        UINT8 ab = (ops[i].Flags & 2U) ? 1U : defAb;
        UINT8 db = (ops[i].Flags & 1U) ? 2U : defDb;
        (VOID)I2cWriteReg(dev->Tlmm, &dev->Bus, addr7, ops[i].Reg, ab, ops[i].Val, db);
        if (ops[i].DelayUs) {
            if (ops[i].DelayUs >= 2000U) SleepMs(ops[i].DelayUs / 1000U);
            else KeStallExecutionProcessor(ops[i].DelayUs);
        }
    }
}

/* ---- Optional SMMU hook (graceful check — NP05J uses qcsmmu8750, NOT Erhai QcomSmmu) ---- */
static NTSTATUS TryRegisterQcomSmmuOptional(_In_ const NP05J_CAM_CONFIG *Cfg) {
    UNICODE_STRING devName;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE h = NULL;
    UINT8 in[0x48] = { 0 }, out[0x30] = { 0 };
    NTSTATUS st;
    RtlInitUnicodeString(&devName, L"\\Device\\QcomSmmu");
    InitializeObjectAttributes(&oa, &devName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    st = ZwCreateFile(&h, 0xC0100000U, &oa, &iosb, NULL, 0,
                      FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN,
                      FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(st)) {
        CamRegWriteDword(Cfg, L"SmmuStatus", (ULONG)st);
        return st;
    }
    in[0] = 0x48; in[4] = 1; in[8] = 1;
    in[12] = 'C'; in[13] = 'A'; in[14] = 'M'; in[15] = (Cfg->Role == 0U) ? 'R' : 'F';
    in[16] = 1;
    in[0x28] = 0x00; in[0x29] = 0x1C; /* $CAMERA S1_IFE SID 0x1C00 */
    st = ZwDeviceIoControlFile(h, NULL, NULL, NULL, &iosb, 0x22A600U, in, sizeof(in), out, sizeof(out));
    ZwClose(h);
    CamRegWriteDword(Cfg, L"SmmuStatus", (ULONG)(NT_SUCCESS(st) ? iosb.Status : st));
    return st;
}

/* ---- Auto-Probe CCI Sensor & EEPROM (for live hardware discovery) ---- */
static VOID AutoProbeSensorBus(_Inout_ NP05J_CAM_DEV *dev) {
    static const UINT8 candAddrs[] = { 0x10U, 0x18U, 0x20U, 0x21U, 0x2DU, 0x34U, 0x36U, 0x3CU, 0x3DU };
    static const UINT16 idRegs16[] = { 0x0000U, 0x0016U, 0x300AU, 0x3107U };
    UINT32 foundAddr = 0U, foundChipId = 0U, eepromMagic = 0U;
    UINT32 scanMask = 0U;

    for (UINT32 i = 0; i < (UINT32)(sizeof(candAddrs) / sizeof(candAddrs[0])); i++) {
        UINT8 a = candAddrs[i];
        if (I2cPing(dev->Tlmm, &dev->Bus, a)) {
            scanMask |= (1U << i);
            if (foundAddr == 0U) foundAddr = a;
            for (UINT32 r = 0; r < 4U; r++) {
                UINT16 v = 0;
                if (I2cReadReg(dev->Tlmm, &dev->Bus, a, idRegs16[r], 2U, &v, 2U) && v != 0U && v != 0xFFFFU) {
                    foundAddr = a;
                    foundChipId = v;
                    break;
                }
            }
            if (foundChipId == 0U) {
                UINT16 v8 = 0;
                if (I2cReadReg(dev->Tlmm, &dev->Bus, a, 0x02U, 1U, &v8, 2U) && v8 != 0U && v8 != 0xFFFFU) {
                    foundAddr = a;
                    foundChipId = v8;
                }
            }
        }
    }
    for (UINT8 ea = 0x50U; ea <= 0x53U; ea++) {
        if (I2cPing(dev->Tlmm, &dev->Bus, ea)) {
            UINT16 ev = 0;
            (VOID)I2cReadReg(dev->Tlmm, &dev->Bus, ea, 0x0000U, 2U, &ev, 2U);
            eepromMagic = ((UINT32)ea << 16) | ev;
            break;
        }
    }
    CamRegWriteDword(dev->Cfg, L"ProbeAckMask", scanMask);
    CamRegWriteDword(dev->Cfg, L"DetectedI2cAddr", foundAddr);
    CamRegWriteDword(dev->Cfg, L"DetectedChipId", foundChipId);
    CamRegWriteDword(dev->Cfg, L"EepromMagic", eepromMagic);
}

/* ---- Full NP05J SM8750P CAMSS Hardware Bring-Up ---- */
static NTSTATUS CamHwBringup(_Inout_ NP05J_CAM_DEV *dev) {
    const NP05J_CAM_CONFIG *cfg = dev->Cfg;
    PHYSICAL_ADDRESS pa;
    volatile UINT8 *db = NULL, *rsc = NULL, *camcc = NULL, *gcc = NULL, *bist = NULL;
    UINT32 railAddrs[4] = { 0 }, s3g = 0, lf1 = 0, lg3 = 0;
    BOOLEAN titanOk = FALSE;
    UINT32 clkErr = 0U;

    CamRegWriteDword(cfg, L"BringupStage", 1U);
    if (NP05J_IS_TZ_GPIO(cfg->SdaGpio) || NP05J_IS_TZ_GPIO(cfg->SclGpio) ||
        NP05J_IS_TZ_GPIO(cfg->MclkGpio) || NP05J_IS_TZ_GPIO(cfg->ResetGpio) ||
        (cfg->AuxEnGpio != 0xFFFFFFFFU && NP05J_IS_TZ_GPIO(cfg->AuxEnGpio))) {
        CamRegWriteDword(cfg, L"LastStatus", (ULONG)STATUS_ACCESS_DENIED);
        return STATUS_ACCESS_DENIED;
    }

    if (!dev->Tlmm) {
        pa.QuadPart = (LONGLONG)NP05J_TLMM_BASE;
        dev->Tlmm = (volatile UINT8 *)MmMapIoSpaceEx(pa, NP05J_TLMM_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
        if (!dev->Tlmm) return STATUS_INSUFFICIENT_RESOURCES;
        dev->OrigResetCtl = Rd32(PinCtl(dev->Tlmm, cfg->ResetGpio));
        dev->OrigMclkCtl  = Rd32(PinCtl(dev->Tlmm, cfg->MclkGpio));
        if (cfg->AuxEnGpio != 0xFFFFFFFFU) {
            dev->OrigAuxCtl = Rd32(PinCtl(dev->Tlmm, cfg->AuxEnGpio));
        }
    }

    /* 1. Resolve RPMh rails via verified SM8750 CMD_DB (0x81C60000) */
    pa.QuadPart = (LONGLONG)NP05J_CMD_DB_BASE;
    db = (volatile UINT8 *)MmMapIoSpaceEx(pa, NP05J_CMD_DB_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    if (db) {
        s3g = FindCmdDbVrmAddr(db, "smpg3");
        lf1 = FindCmdDbVrmAddr(db, "ldof1");
        lg3 = FindCmdDbVrmAddr(db, "ldog3");
        for (UINT32 i = 0; i < cfg->RailCount && i < 4U; i++) {
            if (cfg->Rails[i].CmdDbName) railAddrs[i] = FindCmdDbVrmAddr(db, cfg->Rails[i].CmdDbName);
        }
        MmUnmapIoSpace((PVOID)db, NP05J_CMD_DB_SIZE);
    }

    /* 2. Power S3G + CSIPHY rails + DTBO camera rails in strict order */
    pa.QuadPart = (LONGLONG)NP05J_APPS_RSC_BASE;
    rsc = (volatile UINT8 *)MmMapIoSpaceEx(pa, NP05J_APPS_RSC_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    if (rsc) {
        if (s3g) { (VOID)RpmhWrite3(rsc, s3g, 0x0U, 1904U, 0x8U, 7U, 0x4U, 1U); DlyUs(1000); }
        if (lf1) { (VOID)RpmhWrite3(rsc, lf1, 0x0U,  880U, 0x8U, 7U, 0x4U, 1U); DlyUs(1000); }
        if (lg3) { (VOID)RpmhWrite3(rsc, lg3, 0x0U, 1200U, 0x8U, 7U, 0x4U, 1U); DlyUs(1000); }
        /* Hold reset low while bringing up rails */
        Wr32(PinIo(dev->Tlmm, cfg->ResetGpio), 0U);
        Wr32(PinCtl(dev->Tlmm, cfg->ResetGpio),
             (dev->OrigResetCtl & ~(0x3FFU | NP05J_TLMM_BIT_OE)) | NP05J_TLMM_FUNC_GPIO | NP05J_TLMM_DRV_2MA | NP05J_TLMM_BIT_OE);
        DlyUs(2000);
        if (cfg->AuxEnGpio != 0xFFFFFFFFU) {
            Wr32(PinIo(dev->Tlmm, cfg->AuxEnGpio), NP05J_TLMM_IO_OUT);
            Wr32(PinCtl(dev->Tlmm, cfg->AuxEnGpio),
                 (dev->OrigAuxCtl & ~0x3FFU) | NP05J_TLMM_FUNC_GPIO | NP05J_TLMM_DRV_2MA | NP05J_TLMM_BIT_OE);
            DlyUs(1000);
        }
        for (UINT32 i = 0; i < cfg->RailCount && i < 4U; i++) {
            if (railAddrs[i]) {
                (VOID)RpmhWrite3(rsc, railAddrs[i], 0x0U, cfg->Rails[i].Mv, 0x8U, cfg->Rails[i].Mode, 0x4U, 1U);
                if (cfg->Rails[i].DelayUs) DlyUs(cfg->Rails[i].DelayUs);
            }
        }
        MmUnmapIoSpace((PVOID)rsc, NP05J_APPS_RSC_SIZE);
    }
    CamRegWriteDword(cfg, L"BringupStage", 2U);

    /* 3. Enable titan_top GDSC FIRST — strictly FAIL-CLOSED if it fails to power up! */
    pa.QuadPart = (LONGLONG)NP05J_CAMCC_BASE;
    camcc = (volatile UINT8 *)MmMapIoSpaceEx(pa, NP05J_CAMCC_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    if (!camcc) return STATUS_INSUFFICIENT_RESOURCES;
    {
        UINT32 post = 0;
        titanOk = GdscEnable(camcc, NP05J_CAMCC_TITAN_GDSCR, NP05J_CAMCC_TITAN_CFG, &post);
        CamRegWriteDword(cfg, L"TitanGdscPost", post);
        if (!titanOk) {
            MmUnmapIoSpace((PVOID)camcc, NP05J_CAMCC_SIZE);
            CamRegWriteDword(cfg, L"LastStatus", (ULONG)STATUS_DEVICE_NOT_READY);
            return STATUS_DEVICE_NOT_READY;
        }
    }

    /* 4. Enable GCC camera AHB / HF AXI / XO branches */
    pa.QuadPart = (LONGLONG)NP05J_GCC_BASE;
    gcc = (volatile UINT8 *)MmMapIoSpaceEx(pa, NP05J_GCC_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    if (gcc) {
        WrReg(gcc, NP05J_GCC_CAM_BIST_AHB, RdReg(gcc, NP05J_GCC_CAM_BIST_AHB) | 1U);
        WrReg(gcc, NP05J_GCC_CAM_AHB,      RdReg(gcc, NP05J_GCC_CAM_AHB)      | 1U);
        WrReg(gcc, NP05J_GCC_CAM_XO,       RdReg(gcc, NP05J_GCC_CAM_XO)       | 1U);
        WrReg(gcc, NP05J_GCC_CAM_HF_AXI,   RdReg(gcc, NP05J_GCC_CAM_HF_AXI)   | 1U);
        DlyUs(10);
        MmUnmapIoSpace((PVOID)gcc, NP05J_GCC_SIZE);
    }

    /* 5. CAMBISTMCLKCC PLL0 960 MHz + 24 MHz MCLK2/4 RCG */
    pa.QuadPart = (LONGLONG)NP05J_BIST_BASE;
    bist = (volatile UINT8 *)MmMapIoSpaceEx(pa, NP05J_BIST_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    if (bist) {
        WrReg(bist, NP05J_BIST_SLEEP_BR, RdReg(bist, NP05J_BIST_SLEEP_BR) | 1U);
        WrReg(bist, NP05J_PLL_CONFIG_REG, 0x12000000U);
        WrReg(bist, NP05J_PLL_CONFIG_U_REG, 0x00890263U);
        WrReg(bist, NP05J_PLL_CONFIG_U1_REG, 0x1AF04237U);
        WrReg(bist, NP05J_PLL_L_REG, 0x32U);
        WrReg(bist, NP05J_PLL_OPMODE_REG, 0U);
        WrReg(bist, NP05J_PLL_MODE_REG, (RdReg(bist, NP05J_PLL_MODE_REG) & ~7U) | 6U);
        WrReg(bist, NP05J_PLL_OPMODE_REG, 1U);
        for (ULONG i = 0; i < 2000U; i++) {
            if (RdReg(bist, NP05J_PLL_MODE_REG) & 0x80000000U) break;
            KeStallExecutionProcessor(1);
        }
        WrReg(bist, NP05J_PLL_USER_CTL_REG, RdReg(bist, NP05J_PLL_USER_CTL_REG) | 7U);
        WrReg(bist, NP05J_PLL_MODE_REG, RdReg(bist, NP05J_PLL_MODE_REG) | 1U);

        WrReg(bist, cfg->BistRcgCmd, RdReg(bist, cfg->BistRcgCmd) | 2U);
        for (ULONG i = 0; i < 1000U; i++) {
            if (!(RdReg(bist, cfg->BistRcgCmd) & 0x80000000U)) break;
            KeStallExecutionProcessor(1);
        }
        WrReg(bist, cfg->BistRcgCmd + 0x08U, (RdReg(bist, cfg->BistRcgCmd + 0x08U) & ~0xFFU) | 0x01U);
        WrReg(bist, cfg->BistRcgCmd + 0x0CU, (RdReg(bist, cfg->BistRcgCmd + 0x0CU) & ~0xFFU) | 0xFCU);
        WrReg(bist, cfg->BistRcgCmd + 0x10U, (RdReg(bist, cfg->BistRcgCmd + 0x10U) & ~0xFFU) | 0xFBU);
        WrReg(bist, cfg->BistRcgCmd + 0x04U, (RdReg(bist, cfg->BistRcgCmd + 0x04U) & ~0x10371FU) | 0x2313U);
        WrReg(bist, cfg->BistRcgCmd, RdReg(bist, cfg->BistRcgCmd) | 1U);
        for (ULONG i = 0; i < 1000U; i++) {
            if (!(RdReg(bist, cfg->BistRcgCmd) & 1U)) break;
            KeStallExecutionProcessor(1);
        }
        WrReg(bist, cfg->BistRcgCmd, RdReg(bist, cfg->BistRcgCmd) & ~2U);
        WrReg(bist, cfg->BistBranch, RdReg(bist, cfg->BistBranch) | 1U);
        for (ULONG i = 0; i < 2000U; i++) {
            if (!(RdReg(bist, cfg->BistBranch) & 0x80000000U)) break;
            KeStallExecutionProcessor(1);
        }
        MmUnmapIoSpace((PVOID)bist, NP05J_BIST_SIZE);
    }

    /* Route MCLK GPIO -> function 1, release sensor reset high */
    Wr32(PinCtl(dev->Tlmm, cfg->MclkGpio), (dev->OrigMclkCtl & ~0x1FFU) | (1U << 2));
    DlyUs(6000);
    Wr32(PinIo(dev->Tlmm, cfg->ResetGpio), NP05J_TLMM_IO_OUT);
    DlyUs(10000);

    /* 6. Init CCI bit-bang I2C & auto-probe NP05J camera sensor / EEPROM */
    dev->Bus.Sda = cfg->SdaGpio;
    dev->Bus.Scl = cfg->SclGpio;
    I2cInit(dev->Tlmm, &dev->Bus);
    AutoProbeSensorBus(dev);
    CamRegWriteDword(cfg, L"BringupStage", 3U);

    /* 7. Enable TFE0 GDSC + CAMCC PLL0/PLL3 + RCGs + MANDATORY cpas_vfe1/cpas_vfe2/qdss_debug_xo */
    (VOID)GdscEnable(camcc, NP05J_CAMCC_TFE0_GDSCR, NP05J_CAMCC_TFE0_CFG, NULL);
    (VOID)CamPllEnable(camcc, 0x0000U, 0x3EU, 0x8000U, 0x00008400U, 0x19660387U, 0x098060A0U, 0xB416CB20U);
    (VOID)CamPllEnable(camcc, 0x3000U, 0x25U, 0x8777U, 0x00000400U, 0x19660387U, 0x098060A0U, 0xB416CB20U);
    if (!RcgSet(camcc, 0x10100U, 0x000U))          clkErr |= (1U << 0);
    if (!RcgSet(camcc, 0x100DCU, 0x000U))          clkErr |= (1U << 1);
    if (!RcgSet(camcc, 0x112C0U, 0x105U))          clkErr |= (1U << 2);
    if (!RcgSet(camcc, 0x11068U, 0x108U))          clkErr |= (1U << 3);
    if (!RcgSet(camcc, cfg->TimerRcgCmd, 0x105U))  clkErr |= (1U << 4);
    if (!RcgSet(camcc, 0x11018U, 0x601U))          clkErr |= (1U << 5);
    if (!RcgSet(camcc, 0x112E8U, 0x205U))          clkErr |= (1U << 6);
    if (!RcgSet(camcc, 0x11098U, 0x000U))          clkErr |= (1U << 20); /* tfe1_src */
    if (!RcgSet(camcc, 0x11100U, 0x000U))          clkErr |= (1U << 22); /* tfe2_src */
    if (!RcgSet(camcc, 0x11364U, 0x000U))          clkErr |= (1U << 24); /* xo_src */
    if (!BranchOn(camcc, 0x113ACU, TRUE))          clkErr |= (1U << 8);  /* cam_top_ahb */
    if (!BranchOn(camcc, 0x1139CU, TRUE))          clkErr |= (1U << 9);  /* cam_top_fast_ahb */
    if (!BranchOn(camcc, 0x11360U, TRUE))          clkErr |= (1U << 10); /* core_ahb */
    if (!BranchOn(camcc, 0x112D8U, TRUE))          clkErr |= (1U << 11); /* csid */
    if (!BranchOn(camcc, 0x10020U, TRUE))          clkErr |= (1U << 12); /* csid_csiphy_rx */
    if (!BranchOn(camcc, cfg->CsiphyBranch, TRUE)) clkErr |= (1U << 13); /* csiphy2 / csiphy3 */
    if (!BranchOn(camcc, cfg->TimerBranch, TRUE))  clkErr |= (1U << 14); /* csi2/3 phytimer */
    if (!BranchOn(camcc, 0x11300U, TRUE))          clkErr |= (1U << 15); /* camnoc_rt_axi */
    if (!BranchOn(camcc, 0x11310U, FALSE))         clkErr |= (1U << 16); /* camnoc_nrt_axi */
    if (!BranchOn(camcc, 0x11030U, TRUE))          clkErr |= (1U << 17); /* tfe0_main */
    if (!BranchOn(camcc, 0x11040U, TRUE))          clkErr |= (1U << 18); /* camnoc_rt_tfe0_main */
    if (!BranchOn(camcc, 0x11060U, TRUE))          clkErr |= (1U << 19); /* tfe0_main_fast_ahb */
    if (!BranchOn(camcc, 0x110C0U, TRUE))          clkErr |= (1U << 21); /* MANDATORY: cpas_vfe1 */
    if (!BranchOn(camcc, 0x11128U, TRUE))          clkErr |= (1U << 23); /* MANDATORY: cpas_vfe2 */
    if (!BranchOn(camcc, 0x11348U, TRUE))          clkErr |= (1U << 25); /* MANDATORY: qdss_debug_xo */
    MmUnmapIoSpace((PVOID)camcc, NP05J_CAMCC_SIZE);
    CamRegWriteDword(cfg, L"CamClkErr", clkErr);
    CamRegWriteDword(cfg, L"BringupStage", 4U);

    /* If no sensor blob is loaded yet, stop before CSID/VFE DMA (stay safe + allow TestPattern) */
    if (!dev->BlobLoaded) {
        CamRegWriteDword(cfg, L"LastStatus", (ULONG)(dev->TestPattern ? STATUS_SUCCESS : STATUS_DEVICE_CONFIGURATION_ERROR));
        return dev->TestPattern ? STATUS_SUCCESS : STATUS_DEVICE_CONFIGURATION_ERROR;
    }

    /* 8. Map CSIPHY/CSID0/VFE0 & allocate MmCached 8 MiB raw ring buffer */
    if (!dev->Phy) {
        pa.QuadPart = (LONGLONG)cfg->CsiphyBase;
        dev->Phy = (volatile UINT8 *)MmMapIoSpaceEx(pa, cfg->CsiphySize, PAGE_READWRITE | PAGE_NOCACHE);
    }
    if (!dev->Csid) {
        pa.QuadPart = (LONGLONG)NP05J_CSID0_BASE;
        dev->Csid = (volatile UINT8 *)MmMapIoSpaceEx(pa, NP05J_CSID0_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    }
    if (!dev->Vfe) {
        pa.QuadPart = (LONGLONG)NP05J_VFE0_BASE;
        dev->Vfe = (volatile UINT8 *)MmMapIoSpaceEx(pa, NP05J_VFE0_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    }
    if (!dev->RawVa) {
        PHYSICAL_ADDRESS lo, hi, bnd;
        lo.QuadPart = 0x80000000ULL;
        hi.QuadPart = 0xFFFFFFFFULL;
        bnd.QuadPart = 0ULL;
        dev->RawVa = MmAllocateContiguousMemorySpecifyCache(NP05J_CAM_RAW_TOTAL, lo, hi, bnd, MmCached);
        if (dev->RawVa) {
            dev->RawPhys = MmGetPhysicalAddress(dev->RawVa);
            dev->RawMdl = IoAllocateMdl(dev->RawVa, NP05J_CAM_RAW_TOTAL, FALSE, FALSE, NULL);
            if (dev->RawMdl) MmBuildMdlForNonPagedPool(dev->RawMdl);
        }
    }
    (VOID)TryRegisterQcomSmmuOptional(cfg);

    if (!dev->Phy || !dev->Csid || !dev->Vfe || !dev->RawVa) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* Mandatory SM8750 sequence: Csid0Reset strictly BEFORE Vfe0Start! */
    (VOID)Csid0Reset(dev->Csid, NULL);
    Vfe0Start(dev->Vfe, dev->RawPhys.LowPart, dev->RawPhys.LowPart + NP05J_CAM_RAW_STRIDE,
              dev->BlobHdr->RawStrideBytes, dev->BlobHdr->RawHeight);
    Csid0Config(dev->Csid, cfg->CsidPhySel, dev->BlobHdr->Lanes,
                dev->BlobHdr->LaneAssign, dev->BlobHdr->DataType);
    PhyInitFromBlob(dev->Phy, dev->BlobHdr, dev->BlobDphy);
    RunSensorRegOps(dev, dev->BlobInit, dev->BlobHdr->InitCount);

    dev->HwReady = TRUE;
    dev->DoneSlot = 0U;
    CamRegWriteDword(cfg, L"BringupStage", 40U);
    CamRegWriteDword(cfg, L"LastStatus", 0U);
    return STATUS_SUCCESS;
}

static VOID CamHwStop(_Inout_ NP05J_CAM_DEV *dev) {
    if (dev->HwStreaming && dev->BlobLoaded && dev->BlobHdr) {
        RunSensorRegOps(dev, dev->BlobOff, dev->BlobHdr->StreamOffCount);
        dev->HwStreaming = FALSE;
    }
    SleepMs(30);
    if (dev->Vfe) WrReg(dev->Vfe, 0x2400U, 0U);
    if (dev->Csid) {
        WrReg(dev->Csid, 0xE04U, 0U);
        SleepMs(2);
        WrReg(dev->Csid, 0xACU, 0x00010000U);
    }
    dev->HwReady = FALSE;
}

static VOID CamHwCleanup(_Inout_ NP05J_CAM_DEV *dev) {
    if (dev->HwReady || dev->HwStreaming) CamHwStop(dev);
    if (dev->Phy)  { MmUnmapIoSpace((PVOID)dev->Phy, dev->Cfg->CsiphySize); dev->Phy = NULL; }
    if (dev->Csid) { MmUnmapIoSpace((PVOID)dev->Csid, NP05J_CSID0_SIZE); dev->Csid = NULL; }
    if (dev->Vfe)  { MmUnmapIoSpace((PVOID)dev->Vfe, NP05J_VFE0_SIZE); dev->Vfe = NULL; }
    if (dev->RawMdl) { IoFreeMdl(dev->RawMdl); dev->RawMdl = NULL; }
    if (dev->RawVa)  { MmFreeContiguousMemory(dev->RawVa); dev->RawVa = NULL; }
    if (dev->StagingVa) { ExFreePoolWithTag(dev->StagingVa, POOL_TAG_BUF); dev->StagingVa = NULL; }
    if (dev->Tlmm) {
        I2cRestore(dev->Tlmm, &dev->Bus);
        Wr32(PinCtl(dev->Tlmm, dev->Cfg->ResetGpio), dev->OrigResetCtl);
        Wr32(PinCtl(dev->Tlmm, dev->Cfg->MclkGpio), dev->OrigMclkCtl);
        if (dev->Cfg->AuxEnGpio != 0xFFFFFFFFU) {
            Wr32(PinCtl(dev->Tlmm, dev->Cfg->AuxEnGpio), dev->OrigAuxCtl);
        }
        MmUnmapIoSpace((PVOID)dev->Tlmm, NP05J_TLMM_SIZE);
        dev->Tlmm = NULL;
    }
    FreeCamBlob(dev);
}

/* ---- Color / LUT / RAW10 -> NV12 + In-Driver Rotation (0/90/180/270) ---- */
static __inline UINT8 Clamp8(_In_ INT32 v) {
    return (v < 0) ? 0U : (v > 255 ? 255U : (UINT8)v);
}
static __inline VOID RgbToYuv(_In_ UINT8 R, _In_ UINT8 G, _In_ UINT8 B,
                              _Out_ PUINT8 Y, _Out_ PUINT8 U, _Out_ PUINT8 V) {
    *Y = Clamp8(((66 * R + 129 * G + 25 * B + 128) >> 8) + 16);
    *U = Clamp8(((-38 * R - 74 * G + 112 * B + 128) >> 8) + 128);
    *V = Clamp8(((112 * R - 94 * G - 18 * B + 128) >> 8) + 128);
}
static VOID CamInitLuts(_Inout_ NP05J_CAM_DEV *dev) {
    if (dev->LutsInit) return;
    for (UINT32 i = 0; i < 1024U; i++) {
        INT32 lin = (i > 64U) ? (INT32)(i - 64U) : 0;
        UINT32 r = (UINT32)(lin * 160 / 100);
        UINT32 g = (UINT32)lin;
        UINT32 b = (UINT32)(lin * 135 / 100);
        dev->LutR[i] = Clamp8((INT32)((r * 255U) / 960U));
        dev->LutG[i] = Clamp8((INT32)((g * 255U) / 960U));
        dev->LutB[i] = Clamp8((INT32)((b * 255U) / 960U));
    }
    dev->LutsInit = TRUE;
}

static VOID ApplyRotationNv12(_Inout_ NP05J_CAM_DEV *dev, _Inout_ PUINT8 buf) {
    const UINT32 W = NP05J_CAM_OUT_W;
    const UINT32 H = NP05J_CAM_OUT_H;
    UINT32 rot = dev->RotationDeg % 360U;
    if (rot == 180U) {
        UINT8 *uv = buf + (SIZE_T)W * H;
        for (UINT32 y = 0; y < H / 2U; y++) {
            UINT8 *a = buf + (SIZE_T)y * W;
            UINT8 *b = buf + (SIZE_T)(H - 1U - y) * W;
            for (UINT32 x = 0; x < W; x++) {
                UINT8 t = a[x]; a[x] = b[W - 1U - x]; b[W - 1U - x] = t;
            }
        }
        for (UINT32 y = 0; y < H / 4U; y++) {
            UINT8 *a = uv + (SIZE_T)y * W;
            UINT8 *b = uv + (SIZE_T)(H / 2U - 1U - y) * W;
            for (UINT32 x = 0; x < W; x += 2U) {
                UINT8 u = a[x], v = a[x + 1U];
                a[x] = b[W - 2U - x]; a[x + 1U] = b[W - 1U - x];
                b[W - 2U - x] = u; b[W - 1U - x] = v;
            }
        }
    } else if (rot == 90U || rot == 270U) {
        /* Aspect-preserving pillarboxed 90/270 rotation inside fixed 1600x1200 NV12 surface */
        UINT8 *dst = dev->RotScratch;
        UINT8 *srcUv = buf + (SIZE_T)W * H;
        UINT8 *dstUv = dst + (SIZE_T)W * H;
        UINT32 dstW = 900U; /* 1200 * 3 / 4 */
        UINT32 offX = (W - dstW) / 2U;
        RtlFillMemory(dst, (SIZE_T)W * H, 16U);
        RtlFillMemory(dstUv, (SIZE_T)W * (H / 2U), 128U);
        for (UINT32 y = 0; y < H; y++) {
            UINT32 sx = (rot == 90U) ? ((y * W) / H) : (((H - 1U - y) * W) / H);
            if (sx >= W) sx = W - 1U;
            for (UINT32 x = 0; x < dstW; x++) {
                UINT32 sy = (rot == 90U) ? (((dstW - 1U - x) * H) / dstW) : ((x * H) / dstW);
                if (sy >= H) sy = H - 1U;
                dst[(SIZE_T)y * W + offX + x] = buf[(SIZE_T)sy * W + sx];
            }
        }
        for (UINT32 y = 0; y < H / 2U; y++) {
            UINT32 sx = ((rot == 90U) ? ((y * W) / (H / 2U)) : (((H / 2U - 1U - y) * W) / (H / 2U))) & ~1U;
            if (sx >= W) sx = W - 2U;
            for (UINT32 x = 0; x < dstW; x += 2U) {
                UINT32 sy = (rot == 90U) ? (((dstW - 2U - x) * (H / 2U)) / dstW) : ((x * (H / 2U)) / dstW);
                if (sy >= H / 2U) sy = H / 2U - 1U;
                dstUv[(SIZE_T)y * W + offX + x]      = srcUv[(SIZE_T)sy * W + sx];
                dstUv[(SIZE_T)y * W + offX + x + 1U] = srcUv[(SIZE_T)sy * W + sx + 1U];
            }
        }
        RtlCopyMemory(buf, dst, NP05J_CAM_OUT_BYTES);
    }
}

static VOID RenderTestPatternNv12(_Inout_ NP05J_CAM_DEV *dev, _Out_ PUINT8 dst, _Out_ PUINT32 outAvgY) {
    static const UINT8 bars[8][3] = {
        {235,235,235},{235,235, 16},{ 16,235,235},{ 16,235, 16},
        {235, 16,235},{235, 16, 16},{ 16, 16,235},{ 32, 32, 32}
    };
    const UINT32 W = NP05J_CAM_OUT_W;
    const UINT32 H = NP05J_CAM_OUT_H;
    UINT8 *uv = dst + (SIZE_T)W * H;
    UINT32 anim = (dev->FrameSeq * 16U) % W;
    UINT32 tint = (dev->Cfg->Role == 0U) ? 0U : 2U;
    UINT64 sumY = 0;
    for (UINT32 y = 0; y < H; y++) {
        for (UINT32 x = 0; x < W; x++) {
            UINT32 idx = ((x * 8U) / W + tint) & 7U;
            UINT8 R = bars[idx][0], G = bars[idx][1], B = bars[idx][2];
            if (x >= anim && x < anim + 24U && y >= H / 2U - 60U && y < H / 2U + 60U) {
                R = 255; G = 128; B = 0;
            }
            UINT8 Y, U, V;
            RgbToYuv(R, G, B, &Y, &U, &V);
            dst[(SIZE_T)y * W + x] = Y;
            sumY += Y;
            if ((y & 1U) == 0U && (x & 1U) == 0U) {
                uv[(SIZE_T)(y >> 1) * W + x]      = U;
                uv[(SIZE_T)(y >> 1) * W + x + 1U] = V;
            }
        }
    }
    ApplyRotationNv12(dev, dst);
    *outAvgY = (UINT32)(sumY / ((UINT64)W * H));
}

static VOID UnpackRaw10Row(_In_ const volatile UINT8 *src, _Out_ PUINT16 dst, _In_ UINT32 width) {
    UINT32 x = 0;
    for (UINT32 g = 0; x + 3U < width; g += 5U, x += 4U) {
        UINT8 b0 = src[g], b1 = src[g + 1U], b2 = src[g + 2U], b3 = src[g + 3U], b4 = src[g + 4U];
        dst[x + 0U] = (UINT16)(((UINT16)b0 << 2) | (b4 & 3U));
        dst[x + 1U] = (UINT16)(((UINT16)b1 << 2) | ((b4 >> 2) & 3U));
        dst[x + 2U] = (UINT16)(((UINT16)b2 << 2) | ((b4 >> 4) & 3U));
        dst[x + 3U] = (UINT16)(((UINT16)b3 << 2) | ((b4 >> 6) & 3U));
    }
}

static VOID ConvertRaw10ToNv12(_Inout_ NP05J_CAM_DEV *dev, _In_ const volatile UINT8 *raw,
                               _Out_ PUINT8 dst, _Out_ PUINT32 outAvgY) {
    const UINT32 W = NP05J_CAM_OUT_W;
    const UINT32 H = NP05J_CAM_OUT_H;
    UINT32 stride = (dev->BlobHdr && dev->BlobHdr->RawStrideBytes) ? dev->BlobHdr->RawStrideBytes : 2000U;
    UINT8 *uv = dst + (SIZE_T)W * H;
    UINT64 sumY = 0;
    CamInitLuts(dev);
    for (UINT32 y = 0; y < H; y++) {
        UINT32 sy = (y > 0U) ? (y - 1U) : 0U;
        UINT32 ny = (y + 1U < H) ? (y + 1U) : (H - 1U);
        UnpackRaw10Row(raw + (SIZE_T)sy * stride, dev->Line0, W);
        UnpackRaw10Row(raw + (SIZE_T)y  * stride, dev->Line1, W);
        UnpackRaw10Row(raw + (SIZE_T)ny * stride, dev->Line2, W);
        for (UINT32 x = 0; x < W; x++) {
            UINT32 rawP = dev->Line1[x] & 0x3FFU;
            UINT8 R = dev->LutR[rawP], G = dev->LutG[rawP], B = dev->LutB[rawP];
            UINT8 Y, U, V;
            RgbToYuv(R, G, B, &Y, &U, &V);
            dst[(SIZE_T)y * W + x] = Y;
            sumY += Y;
            if ((y & 1U) == 0U && (x & 1U) == 0U) {
                uv[(SIZE_T)(y >> 1) * W + x]      = U;
                uv[(SIZE_T)(y >> 1) * W + x + 1U] = V;
            }
        }
    }
    ApplyRotationNv12(dev, dst);
    *outAvgY = (UINT32)(sumY / ((UINT64)W * H));
}

/* ---- Capture Worker Thread ---- */
static VOID CamClearStaging(_Inout_ NP05J_CAM_DEV *dev) {
    if (!dev->LockInit) return;
    KeWaitForSingleObject(&dev->StagingLock, Executive, KernelMode, FALSE, NULL);
    dev->StagingValid = FALSE;
    KeReleaseMutex(&dev->StagingLock, FALSE);
}

static VOID CamCaptureThread(_In_ PVOID Context) {
    NP05J_CAM_DEV *dev = (NP05J_CAM_DEV *)Context;
    for (;;) {
        LARGE_INTEGER timeout;
        BOOLEAN hwPath = (dev->HwReady && dev->Csid && dev->Vfe && dev->BlobLoaded);
        timeout.QuadPart = hwPath ? (-5LL * 10000LL) : (-33LL * 10000LL);
        KeWaitForSingleObject(&dev->ThreadStopEvent, Executive, KernelMode, FALSE, &timeout);
        if (dev->StopThread) break;

        if (hwPath) {
            if (RdReg(dev->Csid, 0xA4U) & 0x00010000U) {
                UINT32 done = dev->DoneSlot % NP05J_CAM_RAW_SLOTS;
                UINT32 next = (done + 2U) % NP05J_CAM_RAW_SLOTS;
                UINT32 pa = dev->RawPhys.LowPart + next * NP05J_CAM_RAW_STRIDE;
                UINT32 avg = 0;
                BOOLEAN convert = FALSE;
                WrReg(dev->Csid, 0xACU, 0x00010000U);
                dev->DoneSlot = (done + 1U) % NP05J_CAM_RAW_SLOTS;
                WrReg(dev->Vfe, 0x2404U, pa >> 8);
                WrReg(dev->Csid, 0x1CU, 0x100U);
                WrReg(dev->Csid, 0x20U, 1U);
                WrReg(dev->Csid, 0x18U, 0x100U);
                WrReg(dev->Csid, 0x20U, 1U);
                dev->FramesDone++;
                KeWaitForSingleObject(&dev->StagingLock, Executive, KernelMode, FALSE, NULL);
                if (!dev->StagingValid) convert = TRUE;
                KeReleaseMutex(&dev->StagingLock, FALSE);
                if (convert) {
                    LARGE_INTEGER c0, c1, freq = { 0 };
                    UINT32 convUs = 0;
                    BOOLEAN pub = FALSE;
                    if (dev->RawMdl) KeFlushIoBuffers(dev->RawMdl, TRUE, TRUE);
                    c0 = KeQueryPerformanceCounter(&freq);
                    ConvertRaw10ToNv12(dev, (const volatile UINT8 *)dev->RawVa + (SIZE_T)done * NP05J_CAM_RAW_STRIDE,
                                       (PUINT8)dev->StagingVa, &avg);
                    c1 = KeQueryPerformanceCounter(NULL);
                    if (freq.QuadPart > 0) convUs = (UINT32)(((c1.QuadPart - c0.QuadPart) * 1000000LL) / freq.QuadPart);
                    KeWaitForSingleObject(&dev->StagingLock, Executive, KernelMode, FALSE, NULL);
                    if (!dev->StagingValid) {
                        dev->StagingValid = TRUE;
                        dev->FramesConverted++;
                        dev->LastAvgY = avg;
                        dev->LastConvUs = convUs;
                        dev->FrameSeq++;
                        pub = TRUE;
                    } else {
                        dev->FramesDropped++;
                    }
                    KeReleaseMutex(&dev->StagingLock, FALSE);
                    if (pub && dev->Running && dev->ActivePin) KsPinAttemptProcessing(dev->ActivePin, TRUE);
                } else {
                    dev->FramesDropped++;
                }
            }
        } else if (dev->TestPattern && dev->StagingVa) {
            UINT32 avg = 0;
            BOOLEAN pub = FALSE;
            KeWaitForSingleObject(&dev->StagingLock, Executive, KernelMode, FALSE, NULL);
            if (!dev->StagingValid) {
                RenderTestPatternNv12(dev, (PUINT8)dev->StagingVa, &avg);
                dev->StagingValid = TRUE;
                dev->FramesDone++;
                dev->FramesConverted++;
                dev->LastAvgY = avg;
                dev->FrameSeq++;
                pub = TRUE;
            }
            KeReleaseMutex(&dev->StagingLock, FALSE);
            if (pub && dev->Running && dev->ActivePin) KsPinAttemptProcessing(dev->ActivePin, TRUE);
        }

        if ((dev->FramesConverted % 15U) == 1U) {
            CamRegWriteDword(dev->Cfg, L"CsidBufDone", dev->FramesDone);
            CamRegWriteDword(dev->Cfg, L"FramesDelivered", dev->FramesDelivered);
            CamRegWriteDword(dev->Cfg, L"FramesDropped", dev->FramesDropped);
            CamRegWriteDword(dev->Cfg, L"AvgY", dev->LastAvgY);
            CamRegWriteDword(dev->Cfg, L"ConvUs", dev->LastConvUs);
        }
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static NTSTATUS CamStartThread(_Inout_ NP05J_CAM_DEV *dev) {
    HANDLE h = NULL;
    NTSTATUS st;
    if (dev->ThreadObj) return STATUS_SUCCESS;
    InterlockedExchange(&dev->StopThread, 0);
    KeResetEvent(&dev->ThreadStopEvent);
    st = PsCreateSystemThread(&h, THREAD_ALL_ACCESS, NULL, NULL, NULL, CamCaptureThread, dev);
    if (!NT_SUCCESS(st)) return st;
    st = ObReferenceObjectByHandle(h, THREAD_ALL_ACCESS, *PsThreadType, KernelMode, (PVOID *)&dev->ThreadObj, NULL);
    ZwClose(h);
    if (!NT_SUCCESS(st)) {
        InterlockedExchange(&dev->StopThread, 1);
        KeSetEvent(&dev->ThreadStopEvent, IO_NO_INCREMENT, FALSE);
        dev->ThreadObj = NULL;
    }
    return st;
}
static VOID CamStopThread(_Inout_ NP05J_CAM_DEV *dev) {
    if (!dev->ThreadObj) return;
    InterlockedExchange(&dev->StopThread, 1);
    KeSetEvent(&dev->ThreadStopEvent, IO_NO_INCREMENT, FALSE);
    KeWaitForSingleObject(dev->ThreadObj, Executive, KernelMode, FALSE, NULL);
    ObDereferenceObject(dev->ThreadObj);
    dev->ThreadObj = NULL;
    InterlockedExchange(&dev->StopThread, 0);
}

/* ---- AVStream Descriptors & Callbacks ---- */
static const KSFILTER_DESCRIPTOR g_FilterDescriptor;

static VOID CameraPinCleanup(_In_ PVOID Ctx) {
    NP05J_CAM_PIN *p = (NP05J_CAM_PIN *)Ctx;
    if (!p) return;
    if (p->Clock) { p->Clock->lpVtbl->Release(p->Clock); p->Clock = NULL; }
    ExFreePoolWithTag(p, POOL_TAG_DEV);
}
static VOID CameraDeviceCleanup(_In_ PVOID Ctx) {
    NP05J_CAM_DEV *dev = (NP05J_CAM_DEV *)Ctx;
    if (!dev) return;
    InterlockedExchange(&dev->Running, 0);
    CamStopThread(dev);
    CamHwCleanup(dev);
    ExFreePoolWithTag(dev, POOL_TAG_DEV);
}

static NTSTATUS CameraPinCreate(_In_ PKSPIN Pin, _In_ PIRP Irp) {
    NP05J_CAM_DEV *dev = (NP05J_CAM_DEV *)KsPinGetDevice(Pin)->Context;
    NP05J_CAM_PIN *p;
    NTSTATUS st;
    UNREFERENCED_PARAMETER(Irp);
    if (!dev || !Pin->ConnectionFormat || Pin->ConnectionFormat->FormatSize < sizeof(KS_DATAFORMAT_VIDEOINFOHEADER))
        return STATUS_INVALID_PARAMETER;
    p = (NP05J_CAM_PIN *)ExAllocatePoolZero(NonPagedPoolNx, sizeof(NP05J_CAM_PIN), POOL_TAG_DEV);
    if (!p) return STATUS_INSUFFICIENT_RESOURCES;
    p->Pin = Pin;
    p->Dev = dev;
    p->State = KSSTATE_STOP;
    p->VideoInfoHeader = ((PKS_DATAFORMAT_VIDEOINFOHEADER)Pin->ConnectionFormat)->VideoInfoHeader;
    st = KsAddItemToObjectBag(Pin->Bag, p, CameraPinCleanup);
    if (!NT_SUCCESS(st)) { ExFreePoolWithTag(p, POOL_TAG_DEV); return st; }
    Pin->Context = p;
    st = KsEdit(Pin, &Pin->Descriptor, POOL_TAG_DEV);
    if (!NT_SUCCESS(st)) return st;
    st = KsEdit(Pin, &Pin->Descriptor->AllocatorFraming, POOL_TAG_DEV);
    if (!NT_SUCCESS(st)) return st;
    {
        PKSALLOCATOR_FRAMING_EX fr = (PKSALLOCATOR_FRAMING_EX)Pin->Descriptor->AllocatorFraming;
        fr->FramingItem[0].Frames = 4;
        fr->FramingItem[0].PhysicalRange.MinFrameSize = NP05J_CAM_OUT_BYTES;
        fr->FramingItem[0].PhysicalRange.MaxFrameSize = NP05J_CAM_OUT_BYTES;
        fr->FramingItem[0].FramingRange.Range.MinFrameSize = NP05J_CAM_OUT_BYTES;
        fr->FramingItem[0].FramingRange.Range.MaxFrameSize = NP05J_CAM_OUT_BYTES;
    }
    Pin->StreamHeaderSize = sizeof(KSSTREAM_HEADER) + sizeof(KS_FRAME_INFO);
    return STATUS_SUCCESS;
}

static NTSTATUS CameraFilterCreate(_In_ PKSFILTER Filter, _In_ PIRP Irp) {
    UNREFERENCED_PARAMETER(Filter);
    UNREFERENCED_PARAMETER(Irp);
    return STATUS_SUCCESS;
}

static NTSTATUS CameraPinSetDataFormat(_In_ PKSPIN Pin, _In_opt_ PKSDATAFORMAT OldFormat,
    _In_opt_ PKSMULTIPLE_ITEM OldAttributeList, _In_ const KSDATARANGE *DataRange,
    _In_opt_ const KSATTRIBUTE_LIST *AttributeRange) {
    UNREFERENCED_PARAMETER(OldAttributeList);
    UNREFERENCED_PARAMETER(DataRange);
    UNREFERENCED_PARAMETER(AttributeRange);
    if (!Pin || !Pin->ConnectionFormat || Pin->ConnectionFormat->FormatSize < sizeof(KS_DATAFORMAT_VIDEOINFOHEADER))
        return STATUS_INVALID_PARAMETER;
    if (!IsEqualGUID(&Pin->ConnectionFormat->Specifier, &g_SpecVideoInfo) ||
        !IsEqualGUID(&Pin->ConnectionFormat->MajorFormat, &g_TypeVideo) ||
        !IsEqualGUID(&Pin->ConnectionFormat->SubFormat, &g_SubtypeNv12))
        return STATUS_NO_MATCH;
    {
        PKS_DATAFORMAT_VIDEOINFOHEADER cf = (PKS_DATAFORMAT_VIDEOINFOHEADER)Pin->ConnectionFormat;
        if (cf->VideoInfoHeader.bmiHeader.biWidth != (LONG)NP05J_CAM_OUT_W ||
            cf->VideoInfoHeader.bmiHeader.biHeight != (LONG)NP05J_CAM_OUT_H ||
            cf->VideoInfoHeader.bmiHeader.biBitCount != 12 ||
            cf->VideoInfoHeader.bmiHeader.biCompression != NP05J_CAM_FOURCC_NV12 ||
            cf->VideoInfoHeader.bmiHeader.biSizeImage < NP05J_CAM_OUT_BYTES)
            return STATUS_NO_MATCH;
        if (OldFormat) {
            NP05J_CAM_PIN *p = (NP05J_CAM_PIN *)Pin->Context;
            if (Pin->DeviceState != KSSTATE_STOP || !p) return STATUS_INVALID_DEVICE_STATE;
            RtlCopyMemory(&p->VideoInfoHeader, &cf->VideoInfoHeader, sizeof(KS_VIDEOINFOHEADER));
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS CameraPinSetDeviceState(_In_ PKSPIN Pin, _In_ KSSTATE ToState, _In_ KSSTATE FromState) {
    NP05J_CAM_PIN *p = (NP05J_CAM_PIN *)Pin->Context;
    NP05J_CAM_DEV *dev;
    NTSTATUS st = STATUS_SUCCESS;
    if (!p) return STATUS_INVALID_PARAMETER;
    dev = p->Dev;
    switch (ToState) {
    case KSSTATE_STOP:
        if (FromState != KSSTATE_STOP) {
            InterlockedExchange(&dev->Running, 0);
            CamStopThread(dev);
            if (dev->HwReady) CamHwStop(dev);
            CamClearStaging(dev);
            dev->ActivePin = NULL;
            if (p->Clock) { p->Clock->lpVtbl->Release(p->Clock); p->Clock = NULL; }
        }
        break;
    case KSSTATE_ACQUIRE:
        if (FromState == KSSTATE_STOP) {
            dev->RotationDeg = CamRegReadDword(dev->Cfg, L"RotationDeg", dev->Cfg->DefaultRotDeg);
            dev->TestPattern = CamRegReadDword(dev->Cfg, L"TestPattern", 1U);
            if (!dev->StagingVa) {
                dev->StagingVa = ExAllocatePoolZero(NonPagedPoolNx, NP05J_CAM_OUT_BYTES, POOL_TAG_BUF);
                if (!dev->StagingVa) return STATUS_INSUFFICIENT_RESOURCES;
            }
            LoadCamBlob(dev);
            st = CamHwBringup(dev);
            if (!NT_SUCCESS(st)) {
                if (!dev->TestPattern) return st;
                CamRegWriteDword(dev->Cfg, L"FallbackTestPattern", 1U);
                st = STATUS_SUCCESS;
            }
            CamClearStaging(dev);
            if (!NT_SUCCESS(KsPinGetReferenceClockInterface(Pin, &p->Clock))) p->Clock = NULL;
        }
        break;
    case KSSTATE_PAUSE:
        if (FromState == KSSTATE_RUN) CamClearStaging(dev);
        break;
    case KSSTATE_RUN:
        dev->ActivePin = Pin;
        InterlockedExchange(&dev->Running, 1);
        if (!dev->ThreadObj) {
            st = CamStartThread(dev);
            if (!NT_SUCCESS(st)) {
                InterlockedExchange(&dev->Running, 0);
                dev->ActivePin = NULL;
                return st;
            }
        }
        if (dev->HwReady && dev->BlobLoaded && dev->BlobHdr && !dev->HwStreaming) {
            RunSensorRegOps(dev, dev->BlobOn, dev->BlobHdr->StreamOnCount);
            dev->HwStreaming = TRUE;
        }
        KsPinAttemptProcessing(Pin, TRUE);
        break;
    }
    p->State = ToState;
    return STATUS_SUCCESS;
}

static NTSTATUS CameraPinProcess(_In_ PKSPIN Pin) {
    NP05J_CAM_PIN *p = (NP05J_CAM_PIN *)Pin->Context;
    NP05J_CAM_DEV *dev;
    PKSSTREAM_POINTER leading;
    PKSSTREAM_HEADER sh;
    BOOLEAN have = FALSE;
    UINT32 seq = 0;
    if (!p) return STATUS_SUCCESS;
    dev = p->Dev;
    if (!InterlockedCompareExchange(&dev->Running, 1, 1)) return STATUS_SUCCESS;
    leading = KsPinGetLeadingEdgeStreamPointer(Pin, KSSTREAM_POINTER_STATE_LOCKED);
    if (!leading) return STATUS_SUCCESS;
    sh = leading->StreamHeader;
    if (!sh || !sh->Data) { KsStreamPointerUnlock(leading, FALSE); return STATUS_SUCCESS; }
    if (sh->FrameExtent < NP05J_CAM_OUT_BYTES) {
        KsStreamPointerUnlock(leading, FALSE);
        return STATUS_BUFFER_TOO_SMALL;
    }
    KeWaitForSingleObject(&dev->StagingLock, Executive, KernelMode, FALSE, NULL);
    if (dev->StagingValid) {
        RtlCopyMemory(sh->Data, dev->StagingVa, NP05J_CAM_OUT_BYTES);
        dev->StagingValid = FALSE;
        have = TRUE;
        seq = dev->FrameSeq;
        dev->FramesDelivered++;
    }
    KeReleaseMutex(&dev->StagingLock, FALSE);
    if (!have) { KsStreamPointerUnlock(leading, FALSE); return STATUS_SUCCESS; }
    sh->DataUsed = NP05J_CAM_OUT_BYTES;
    sh->Duration = NP05J_CAM_FRAME_TIME;
    sh->PresentationTime.Numerator = 1;
    sh->PresentationTime.Denominator = 1;
    if (p->Clock) {
        sh->PresentationTime.Time = p->Clock->lpVtbl->GetTime(p->Clock);
        sh->OptionsFlags = KSSTREAM_HEADER_OPTIONSF_TIMEVALID | KSSTREAM_HEADER_OPTIONSF_DURATIONVALID;
    } else {
        sh->PresentationTime.Time = 0;
        sh->OptionsFlags = KSSTREAM_HEADER_OPTIONSF_DURATIONVALID;
    }
    if (sh->Size >= sizeof(KSSTREAM_HEADER) + sizeof(KS_FRAME_INFO)) {
        PKS_FRAME_INFO fi = (PKS_FRAME_INFO)(sh + 1);
        fi->ExtendedHeaderSize = sizeof(KS_FRAME_INFO);
        fi->dwFrameFlags = KS_VIDEO_FLAG_FRAME;
        fi->PictureNumber = (LONGLONG)seq;
        fi->DropCount = (LONGLONG)dev->FramesDropped;
    }
    KsStreamPointerAdvanceOffsetsAndUnlock(leading, 0, NP05J_CAM_OUT_BYTES, TRUE);
    return STATUS_SUCCESS;
}

static NTSTATUS CameraPinIntersect(_In_ PVOID Context, _In_ PIRP Irp, _In_ PKSP_PIN PinInstance,
    _In_ PKSDATARANGE CallerDataRange, _In_ PKSDATARANGE DescriptorDataRange,
    _In_ ULONG BufferSize, _Out_opt_ PVOID Data, _Out_ PULONG DataSize) {
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Irp);
    UNREFERENCED_PARAMETER(PinInstance);
    UNREFERENCED_PARAMETER(DescriptorDataRange);
    if (!CallerDataRange || !DataSize) return STATUS_INVALID_PARAMETER;
    if (!IsEqualGUID(&CallerDataRange->Specifier, &g_SpecVideoInfo) ||
        !IsEqualGUID(&CallerDataRange->MajorFormat, &g_TypeVideo) ||
        !IsEqualGUID(&CallerDataRange->SubFormat, &g_SubtypeNv12))
        return STATUS_NO_MATCH;
    {
        ULONG needed = sizeof(KS_DATAFORMAT_VIDEOINFOHEADER);
        if (BufferSize == 0) { *DataSize = needed; return STATUS_BUFFER_OVERFLOW; }
        if (BufferSize < needed) { *DataSize = needed; return STATUS_BUFFER_TOO_SMALL; }
        if (!Data) return STATUS_INVALID_PARAMETER;
        PKS_DATAFORMAT_VIDEOINFOHEADER out = (PKS_DATAFORMAT_VIDEOINFOHEADER)Data;
        RtlZeroMemory(out, needed);
        out->DataFormat.FormatSize  = needed;
        out->DataFormat.MajorFormat = g_TypeVideo;
        out->DataFormat.SubFormat   = g_SubtypeNv12;
        out->DataFormat.Specifier   = g_SpecVideoInfo;
        out->DataFormat.SampleSize  = NP05J_CAM_OUT_BYTES;
        out->VideoInfoHeader.rcSource.right  = (LONG)NP05J_CAM_OUT_W;
        out->VideoInfoHeader.rcSource.bottom = (LONG)NP05J_CAM_OUT_H;
        out->VideoInfoHeader.dwBitRate       = NP05J_CAM_OUT_BYTES * 8U * NP05J_CAM_FPS;
        out->VideoInfoHeader.AvgTimePerFrame = NP05J_CAM_FRAME_TIME;
        out->VideoInfoHeader.bmiHeader.biSize        = sizeof(KS_BITMAPINFOHEADER);
        out->VideoInfoHeader.bmiHeader.biWidth       = (LONG)NP05J_CAM_OUT_W;
        out->VideoInfoHeader.bmiHeader.biHeight      = (LONG)NP05J_CAM_OUT_H;
        out->VideoInfoHeader.bmiHeader.biPlanes      = 1;
        out->VideoInfoHeader.bmiHeader.biBitCount    = 12;
        out->VideoInfoHeader.bmiHeader.biCompression = NP05J_CAM_FOURCC_NV12;
        out->VideoInfoHeader.bmiHeader.biSizeImage   = NP05J_CAM_OUT_BYTES;
        *DataSize = needed;
        return STATUS_SUCCESS;
    }
}

static NTSTATUS CameraDeviceAdd(_In_ PKSDEVICE Device) {
    NP05J_CAM_DEV *dev;
    NTSTATUS st;
    if (!g_ActiveCfg) return STATUS_INVALID_DEVICE_STATE;
    dev = (NP05J_CAM_DEV *)ExAllocatePoolZero(NonPagedPoolNx, sizeof(NP05J_CAM_DEV), POOL_TAG_DEV);
    if (!dev) return STATUS_INSUFFICIENT_RESOURCES;
    dev->Cfg = g_ActiveCfg;
    dev->Device = Device;
    dev->RotationDeg = g_ActiveCfg->DefaultRotDeg;
    dev->TestPattern = 1U;
    dev->Exposure = 0x200U;
    dev->GainA = 0x40U;
    KeInitializeEvent(&dev->ThreadStopEvent, NotificationEvent, FALSE);
    KeInitializeMutex(&dev->StagingLock, 0);
    dev->LockInit = TRUE;
    KsAcquireDevice(Device);
    st = KsAddItemToObjectBag(Device->Bag, dev, CameraDeviceCleanup);
    KsReleaseDevice(Device);
    if (!NT_SUCCESS(st)) { ExFreePoolWithTag(dev, POOL_TAG_DEV); return st; }
    Device->Context = dev;
    CamRegWriteDword(dev->Cfg, L"BringupStage", 0U);
    CamRegWriteDword(dev->Cfg, L"RotationDeg", dev->RotationDeg);
    return STATUS_SUCCESS;
}

static NTSTATUS CameraDeviceStart(_In_ PKSDEVICE Device, _In_ PIRP Irp,
    _In_opt_ PCM_RESOURCE_LIST TranslatedResourceList, _In_opt_ PCM_RESOURCE_LIST UntranslatedResourceList) {
    NP05J_CAM_DEV *dev = (NP05J_CAM_DEV *)Device->Context;
    NTSTATUS st = STATUS_SUCCESS;
    UNREFERENCED_PARAMETER(Irp);
    UNREFERENCED_PARAMETER(TranslatedResourceList);
    UNREFERENCED_PARAMETER(UntranslatedResourceList);
    if (!dev) return STATUS_DEVICE_CONFIGURATION_ERROR;
    if (!Device->Started) {
        KsAcquireDevice(Device);
        st = KsCreateFilterFactory(Device->FunctionalDeviceObject, &g_FilterDescriptor,
                                   L"GLOBAL", NULL, KSCREATE_ITEM_FREEONSTOP, NULL, NULL, NULL);
        KsReleaseDevice(Device);
        CamRegWriteDword(dev->Cfg, L"FilterFactoryStatus", (ULONG)st);
    }
    return st;
}

static VOID CameraDeviceStop(_In_ PKSDEVICE Device, _In_ PIRP Irp) {
    NP05J_CAM_DEV *dev = (NP05J_CAM_DEV *)Device->Context;
    UNREFERENCED_PARAMETER(Irp);
    if (!dev) return;
    InterlockedExchange(&dev->Running, 0);
    CamStopThread(dev);
    if (dev->HwReady) CamHwStop(dev);
}

static KS_DATARANGE_VIDEO g_DataRange = {
    {
        sizeof(KS_DATARANGE_VIDEO), 0, NP05J_CAM_OUT_BYTES, 0,
        STATICGUIDOF(KSDATAFORMAT_TYPE_VIDEO),
        0x3231564E, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
        STATICGUIDOF(KSDATAFORMAT_SPECIFIER_VIDEOINFO)
    },
    TRUE, FALSE, 0, 0,
    {
        STATICGUIDOF(KSDATAFORMAT_SPECIFIER_VIDEOINFO),
        KS_AnalogVideo_None,
        NP05J_CAM_OUT_W, NP05J_CAM_OUT_H,
        NP05J_CAM_OUT_W, NP05J_CAM_OUT_H,
        NP05J_CAM_OUT_W, NP05J_CAM_OUT_H,
        2, 1, 2, 1,
        NP05J_CAM_OUT_W, NP05J_CAM_OUT_H,
        NP05J_CAM_OUT_W, NP05J_CAM_OUT_H,
        2, 1, 0, 0, 0, 0,
        NP05J_CAM_FRAME_TIME, NP05J_CAM_FRAME_TIME,
        NP05J_CAM_OUT_BYTES * 8U * NP05J_CAM_FPS,
        NP05J_CAM_OUT_BYTES * 8U * NP05J_CAM_FPS
    },
    {
        {0,0,0,0}, {0,0,0,0},
        NP05J_CAM_OUT_BYTES * 8U * NP05J_CAM_FPS, 0, NP05J_CAM_FRAME_TIME,
        sizeof(KS_BITMAPINFOHEADER),
        NP05J_CAM_OUT_W, NP05J_CAM_OUT_H, 1, 12, NP05J_CAM_FOURCC_NV12,
        NP05J_CAM_OUT_BYTES, 0, 0, 0, 0
    }
};

static const KSPIN_INTERFACE g_PinInterfaces[] = {
    { STATICGUIDOF(KSINTERFACESETID_Standard), KSINTERFACE_STANDARD_STREAMING, 0 }
};
static const KSPIN_MEDIUM g_PinMediums[] = {
    { STATICGUIDOF(KSMEDIUMSETID_Standard), KSMEDIUM_TYPE_ANYINSTANCE, 0 }
};
static const PKSDATARANGE g_DataRanges[] = { (PKSDATARANGE)&g_DataRange };

DECLARE_SIMPLE_FRAMING_EX(g_AllocFraming,
    STATICGUIDOF(KSMEMORY_TYPE_KERNEL_NONPAGED),
    KSALLOCATOR_REQUIREMENTF_SYSTEM_MEMORY | KSALLOCATOR_REQUIREMENTF_PREFERENCES_ONLY,
    4, 0, PAGE_SIZE, PAGE_SIZE);

static const KSPIN_DISPATCH g_PinDispatch = {
    CameraPinCreate, NULL, CameraPinProcess, NULL,
    CameraPinSetDataFormat, CameraPinSetDeviceState, NULL, NULL, NULL, NULL
};
static const KSPIN_DESCRIPTOR_EX g_PinDescriptors[] = {
    {
        &g_PinDispatch, NULL,
        {
            SIZEOF_ARRAY(g_PinInterfaces), g_PinInterfaces,
            SIZEOF_ARRAY(g_PinMediums), g_PinMediums,
            SIZEOF_ARRAY(g_DataRanges), g_DataRanges,
            KSPIN_DATAFLOW_OUT, KSPIN_COMMUNICATION_BOTH,
            &g_PinCategoryCapture, &g_PinNameVideoCapture, 0
        },
        KSPIN_FLAG_PROCESS_IN_RUN_STATE_ONLY, 1, 1, &g_AllocFraming, CameraPinIntersect
    }
};
static const GUID g_FilterCategories[] = {
    STATICGUIDOF(KSCATEGORY_VIDEO),
    STATICGUIDOF(KSCATEGORY_CAPTURE),
    STATICGUIDOF(KSCATEGORY_VIDEO_CAMERA)
};
static const KSFILTER_DISPATCH g_FilterDispatch = { CameraFilterCreate, NULL, NULL, NULL };
static const KSFILTER_DESCRIPTOR g_FilterDescriptor = {
    &g_FilterDispatch, NULL, KSFILTER_DESCRIPTOR_VERSION, 0, &KSNAME_Filter,
    DEFINE_KSFILTER_PIN_DESCRIPTORS(g_PinDescriptors),
    DEFINE_KSFILTER_CATEGORIES(g_FilterCategories),
    0, sizeof(KSNODE_DESCRIPTOR), NULL, 0, NULL, NULL
};
static const KSDEVICE_DISPATCH g_DeviceDispatch = {
    CameraDeviceAdd, CameraDeviceStart, NULL, NULL, NULL, CameraDeviceStop,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};
static const KSDEVICE_DESCRIPTOR g_DeviceDescriptor = {
    &g_DeviceDispatch, 0, NULL, KSDEVICE_DESCRIPTOR_VERSION
};

NTSTATUS
Np05jCamInitializeDriver(
    _In_ PDRIVER_OBJECT          DriverObject,
    _In_ PUNICODE_STRING         RegistryPath,
    _In_ const NP05J_CAM_CONFIG *Config
    )
{
    g_ActiveCfg = Config;
    CamRegWriteDword(Config, L"BringupStage", 0U);
    return KsInitializeDriver(DriverObject, RegistryPath, &g_DeviceDescriptor);
}
