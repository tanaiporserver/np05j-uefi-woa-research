/*++
    Module Name:
        tcm/tcm_spi.c

    Abstract:
        SM8750 Tri-Transport SPI4 Hardware Layer:
          1. Primary (HWOffload): QUPv3_1 SE4 (0x00A90000) + gpi_dma1 GPII 0
             (0x00A10000) Hardware GSI DMA Engine up to 10 MHz (zero CPU bit-bang!).
          2. Fallback: Direct TLMM GPIO48..51 (0x0F130000) CNTVCT_EL0 timed SPI4
             Mode 0 with exact 11.5 us CS setup (dtbo spi-cs-setup-ns = 11000 ns),
             dirty-MOSI skip, single dsb oshst/oshld barriers, and auto-gearshift.
          3. Fallback: QUPv3_1 SE4 GENI SPI4 FIFO Engine (0x00A90000) when unlocked.
          4. Control GPIOs: TLMM GPIO161 Reset (20 ms low / 200 ms post) and
             TLMM GPIO162 active-low ATTN with automatic pinmux self-heal.
--*/

#ifndef NP05J_HOST_TEST
#include <internal.h>
#else
#include <string.h>
#include <tcm/tcm_spi.h>
#endif

/* ============================================================================
 * Pure Host-Testable GSI SPI TRE Encoders (Bit-Verified vs spi-msm-geni.ko)
 * ============================================================================ */

VOID
TcmGsiBuildConfig0Tre(
    _In_ UCHAR SpiMode,
    _In_ UCHAR BitsPerWord,
    _In_ UCHAR CsClkDelay,
    _In_ UCHAR InterWordsDelay,
    _In_ UCHAR ClkIdx,
    _In_ USHORT ClkDiv,
    _Out_ PTCM_GSI_TRE OutTre
    )
{
    /*
     * Verified against spi-msm-geni.ko spi_geni_transfer_one (0x2c18..0x2c68):
     *   flags[0]   = loopback (SpiMode bit 5)
     *   flags[5:4] = {CPOL, CPHA} = SpiMode bits [1:0]
     *   d0 = (3 << 24) [8-bit packing=3] | (flags << 8) | ((BitsPerWord - 4) & 0xFF)
     *   d1 = (CsClkDelay << 8) | InterWordsDelay
     *   d2 = ((ClkIdx & 0x7) << 16) | (ClkDiv & 0xFFF)
     *   d3 = 0x00220001 (TRE_TYPE=0x22 CONFIG0, CHAIN=1)
     */
    ULONG flags = (((ULONG)SpiMode >> 5) & 1U) | (((ULONG)SpiMode & 3U) << 4);
    ULONG wordLen = (BitsPerWord >= 4U) ? ((ULONG)(BitsPerWord - 4U) & 0xFFU) : 4U;
    ULONG div = (ClkDiv > 0U) ? ((ULONG)ClkDiv & 0xFFFU) : 1U;

    OutTre->Dword[0] = 0x03000000U | (flags << 8) | wordLen;
    OutTre->Dword[1] = ((ULONG)CsClkDelay << 8) | (ULONG)InterWordsDelay;
    OutTre->Dword[2] = (((ULONG)ClkIdx & 0x7U) << 16) | div;
    OutTre->Dword[3] = 0x00220001U;
}

VOID
TcmGsiBuildGoTre(
    _In_ UCHAR Cmd,
    _In_ UCHAR Cs,
    _In_ ULONG RxLen,
    _In_ UCHAR GoFlags,
    _Out_ PTCM_GSI_TRE OutTre
    )
{
    /*
     * Verified against spi-msm-geni.ko spi_geni_transfer_one (0x2e04..0x2e68):
     *   d0 = (GoFlags << 24) | (Cs << 8) | Cmd (1=TX_ONLY, 2=RX_ONLY, 3=FULL_DUPLEX)
     *   d1 = 0
     *   d2 = RxLen (0 for TX_ONLY)
     *   d3:
     *     TX_ONLY (1):     0x00200001 (TRE_TYPE=0x20 GO, CHAIN=1)
     *     RX_ONLY (2):     0x00200900 (TRE_TYPE=0x20 GO, LINK_RX=1, IEOB=1)
     *     FULL_DUPLEX (3): 0x00200801 (TRE_TYPE=0x20 GO, LINK_RX=1, CHAIN=1)
     */
    ULONG d3 = 0x00200000U;
    ULONG effRxLen = RxLen & 0x00FFFFFFU;

    if (Cmd == SPI_OPCODE_TX_ONLY) {
        effRxLen = 0U;
        d3 |= 0x00000001U; /* CHAIN */
    } else if (Cmd == SPI_OPCODE_RX_ONLY) {
        d3 |= 0x00000900U; /* LINK_RX | IEOB */
    } else {
        d3 |= 0x00000801U; /* LINK_RX | CHAIN */
    }

    OutTre->Dword[0] = ((ULONG)GoFlags << 24) | ((ULONG)Cs << 8) | (ULONG)Cmd;
    OutTre->Dword[1] = 0U;
    OutTre->Dword[2] = effRxLen;
    OutTre->Dword[3] = d3;
}

VOID
TcmGsiBuildDmaTre(
    _In_ ULONGLONG BufPa,
    _In_ ULONG Len,
    _In_ BOOLEAN IsTx,
    _Out_ PTCM_GSI_TRE OutTre
    )
{
    /*
     * Verified against spi-msm-geni.ko spi_geni_transfer_one (0x2f9c..0x2fbc, 0x30ec..0x3110):
     *   TX: d3 = 0x00100200 (TRE_TYPE=0x10 DMA_W_BUFFER, IEOT=1)
     *   RX: d3 = 0x00100000 (TRE_TYPE=0x10 DMA_W_BUFFER, IEOT=0)
     */
    OutTre->Dword[0] = (ULONG)(BufPa & 0xFFFFFFFFULL);
    OutTre->Dword[1] = (ULONG)(BufPa >> 32);
    OutTre->Dword[2] = Len & 0x00FFFFFFU;
    OutTre->Dword[3] = IsTx ? 0x00100200U : 0x00100000U;
}

BOOLEAN
TcmGsiMatchesTxCompletion(
    _In_ UCHAR EvType,
    _In_ UCHAR ChId,
    _In_ UCHAR Code,
    _In_ ULONGLONG EvPtr,
    _In_ ULONGLONG ExpectedTxTrePa
    )
{
    /* S7: Strictly require EOT + matching TX DMA TRE PA so stale RX_ONLY CH0 GO EOB never completes TX_ONLY */
    return (EvType == GSI_EVT_XFER_COMPLETION &&
            ChId == 0U &&
            Code == GSI_TCE_EOT &&
            ExpectedTxTrePa != 0ULL &&
            EvPtr == ExpectedTxTrePa) ? TRUE : FALSE;
}

BOOLEAN
TcmGsiMatchesRxCompletion(
    _In_ UCHAR EvType,
    _In_ UCHAR ChId,
    _In_ UCHAR Code,
    _In_ ULONGLONG EvPtr,
    _In_ ULONGLONG ExpectedRxTrePa
    )
{
    return (EvType == GSI_EVT_XFER_COMPLETION &&
            ChId == 1U &&
            (Code == GSI_TCE_EOT || Code == GSI_TCE_EOB || Code == GSI_TCE_SUCCESS) &&
            ExpectedRxTrePa != 0ULL &&
            EvPtr == ExpectedRxTrePa) ? TRUE : FALSE;
}

BOOLEAN
TcmSmrMatchesSid(
    _In_ ULONG SmrVal,
    _In_ ULONG S2crVal,
    _In_ USHORT Sid
    )
{
    if ((SmrVal & (1U << 31)) == 0U) {
        return FALSE; /* SMR not valid */
    }
    if (((S2crVal >> 16) & 3U) == 2U) {
        return FALSE; /* S2CR TYPE=2 (FAULT) */
    }
    USHORT id   = (USHORT)(SmrVal & 0x7FFFU);
    USHORT mask = (USHORT)((SmrVal >> 16) & 0x7FFFU);
    return ((id & (USHORT)(~mask)) == (Sid & (USHORT)(~mask))) ? TRUE : FALSE;
}

#ifndef NP05J_HOST_TEST

ULONGLONG
TcmQueryTime100nsPrecise(
    VOID
    )
{
    ULONG64 qpc = 0ULL;
    return KeQueryInterruptTimePrecise(&qpc);
}

ULONGLONG
TcmReadCntvctDirect(
    VOID
    )
{
    ULONGLONG val = 0ULL;
    __asm__ __volatile__("mrs %0, cntvct_el0" : "=r"(val));
    return val;
}

static __forceinline
VOID
SpiStallTicksFast(
    _In_ ULONGLONG Ticks
    )
{
    ULONGLONG start = TcmReadCntvctDirect();
    while ((TcmReadCntvctDirect() - start) < Ticks) {
        /* tight spin at CNTVCT_EL0 resolution */
    }
}

VOID
TcmStallCntvctTicks(
    _In_ ULONGLONG Ticks
    )
{
    ULONGLONG start = 0ULL;
    ULONGLONG now = 0ULL;
    __asm__ __volatile__("isb; mrs %0, cntvct_el0" : "=r"(start));
    do {
        __asm__ __volatile__("mrs %0, cntvct_el0" : "=r"(now));
    } while ((now - start) < Ticks);
}

VOID
TcmSleepMs(
    _In_ ULONG Ms
    )
{
    LARGE_INTEGER interval;
    interval.QuadPart = -10000LL * (LONGLONG)Ms;
    KeDelayExecutionThread(KernelMode, FALSE, &interval);
}

/* Explicit ARM64 D-cache maintenance for MmCached DMA buffers (safe with or without SMMU snoop) */
static __forceinline
VOID
Arm64CleanDCache(
    _In_reads_bytes_(Len) const VOID *Ptr,
    _In_ SIZE_T Len
    )
{
    ULONG_PTR addr = ((ULONG_PTR)Ptr) & ~(ULONG_PTR)63U;
    ULONG_PTR end  = ((ULONG_PTR)Ptr) + Len;
    while (addr < end) {
        __asm__ __volatile__("dc cvac, %0" :: "r"(addr) : "memory");
        addr += 64U;
    }
    __asm__ __volatile__("dsb sy" ::: "memory");
}

static __forceinline
VOID
Arm64CleanInvDCache(
    _Inout_updates_bytes_(Len) VOID *Ptr,
    _In_ SIZE_T Len
    )
{
    ULONG_PTR addr = ((ULONG_PTR)Ptr) & ~(ULONG_PTR)63U;
    ULONG_PTR end  = ((ULONG_PTR)Ptr) + Len;
    while (addr < end) {
        __asm__ __volatile__("dc civac, %0" :: "r"(addr) : "memory");
        addr += 64U;
    }
    __asm__ __volatile__("dsb sy" ::: "memory");
}

VOID
TcmSpiCalibrateTimer(
    _Inout_ PTCM_SPI_CONTEXT Spi
    )
{
    ULONGLONG freq = 0ULL;
    __asm__ __volatile__("mrs %0, cntfrq_el0" : "=r"(freq));
    if (freq < 1000000ULL || freq > 1000000000ULL) {
        freq = 19200000ULL;
    }

    Spi->CntFreqHz   = freq;
    Spi->Ticks11p5Us = (freq * 115ULL + 9999999ULL) / 10000000ULL;
    Spi->Ticks1Us    = (freq + 999999ULL) / 1000000ULL;
    Spi->Ticks3Us    = (freq * 3ULL + 999999ULL) / 1000000ULL;
    Spi->Ticks5Us    = (freq * 5ULL + 999999ULL) / 1000000ULL;

    if (Spi->Ticks11p5Us == 0ULL) Spi->Ticks11p5Us = 1ULL;
    if (Spi->Ticks1Us == 0ULL)    Spi->Ticks1Us    = 1ULL;
    if (Spi->Ticks3Us == 0ULL)    Spi->Ticks3Us    = 1ULL;
    if (Spi->Ticks5Us == 0ULL)    Spi->Ticks5Us    = 1ULL;
}

VOID
TcmSpiCaptureInitialPinState(
    _Inout_ PTCM_SPI_CONTEXT Spi
    )
{
    if (Spi->TlmmSpiBase != NULL) {
        Spi->DiagInitGpio48Cfg = READ_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_MISO_CFG));
    }
    if (Spi->TlmmTouchBase != NULL) {
        Spi->DiagInitGpio161Cfg     = READ_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO161_CFG));
        Spi->DiagInitGpio162Cfg     = READ_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_CFG));
        Spi->DiagInitGpio162IntrCfg = READ_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_INTR_CFG));
        Spi->DiagLiveGpio162IntrCfg = Spi->DiagInitGpio162IntrCfg;
        Spi->DiagLiveGpio162IntrStatus = READ_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_INTR_STATUS));
    }
}

VOID
TcmSpiSnapshotGpio162IrqRegs(
    _Inout_ PTCM_SPI_CONTEXT Spi
    )
{
    if (Spi != NULL && Spi->TlmmTouchBase != NULL) {
        Spi->DiagLiveGpio162IntrCfg    = READ_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_INTR_CFG));
        Spi->DiagLiveGpio162IntrStatus = READ_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_INTR_STATUS));
    }
}

BOOLEAN
TcmSpiEnsureGpio162TargetApps(
    _Inout_ PTCM_SPI_CONTEXT Spi
    )
{
    if (Spi == NULL || Spi->TlmmTouchBase == NULL) {
        return FALSE;
    }

    ULONG cfg = READ_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_INTR_CFG));
    Spi->DiagLiveGpio162IntrCfg    = cfg;
    Spi->DiagLiveGpio162IntrStatus = READ_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_INTR_STATUS));

    /*
     * Legacy pre-v5 UEFI fallback ONLY: when older DSDT GIO0.GPIB used SC8480XP mask 0xE0/shift 5,
     * SM8750 INTR_TARGET_PROC[10:8] stayed at reset default 7 (unrouted) after qcgpio enabled bit 0.
     * On UEFI v5 (GIO0.GPIB = 0x0700, 0x08), qcgpio already programs [10:8] = 3 (APPS), so this stays
     * 100% read-only and NEVER writes INTR_CFG or wipes INTR_STATUS (0x0F1A200C) during live IRQ ops.
     */
    if ((cfg & TLMM_INTR_CFG_ENABLE_BIT) != 0U &&
        ((cfg >> 8) & 7U) == 7U) {
        ULONG fixed = (cfg & ~TLMM_INTR_CFG_TARGET_MASK) | TLMM_INTR_CFG_TARGET_APPS;
        WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_INTR_CFG), fixed);
        Spi->DiagLiveGpio162IntrCfg    = READ_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_INTR_CFG));
        Spi->DiagLiveGpio162IntrStatus = READ_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_INTR_STATUS));
        return TRUE;
    }

    return FALSE;
}

/* ============================================================================
 * MMIO Helpers for GENI SE4 (0x00A90000) & gpi_dma1 GPII 0 (0x00A10000)
 * ============================================================================ */

static __forceinline
ULONG
GeniRead(
    _In_ const TCM_SPI_CONTEXT *Spi,
    _In_ ULONG Offset
    )
{
    return READ_REGISTER_ULONG((PULONG)(Spi->GeniBase + Offset));
}

static __forceinline
VOID
GeniWrite(
    _In_ const TCM_SPI_CONTEXT *Spi,
    _In_ ULONG Offset,
    _In_ ULONG Value
    )
{
    WRITE_REGISTER_ULONG((PULONG)(Spi->GeniBase + Offset), Value);
}

static __forceinline
ULONG
GpiiRead(
    _In_ const TCM_SPI_CONTEXT *Spi,
    _In_ ULONG Offset
    )
{
    ULONG val = READ_REGISTER_ULONG((PULONG)(Spi->GpiiBase + Offset));
    if (Spi->GsiStrictBarriers != 0U) {
        __asm__ __volatile__("dsb sy" ::: "memory");
    }
    return val;
}

static __forceinline
VOID
GpiiWrite(
    _In_ const TCM_SPI_CONTEXT *Spi,
    _In_ ULONG Offset,
    _In_ ULONG Value
    )
{
    WRITE_REGISTER_ULONG((PULONG)(Spi->GpiiBase + Offset), Value);
}

/* CRD qcgpi8480 (Ghidra FUN_140009a5c / FUN_14000aa4c): 64-bit MSB->LSB doorbell with full dsb sy barriers */
static __forceinline
VOID
GsiRingDb(
    _In_ const TCM_SPI_CONTEXT *Spi,
    _In_ ULONG Db0Off,
    _In_ ULONG Db1Off,
    _In_ ULONGLONG Pa
    )
{
    __asm__ __volatile__("dsb sy" ::: "memory");
    WRITE_REGISTER_ULONG((PULONG)(Spi->GpiiBase + Db1Off), (ULONG)(Pa >> 32));
    WRITE_REGISTER_ULONG((PULONG)(Spi->GpiiBase + Db0Off), (ULONG)(Pa & 0xFFFFFFFFULL));
    __asm__ __volatile__("dsb sy" ::: "memory");
}

static
VOID
GsiZeroPool(
    _In_ const TCM_SPI_CONTEXT *Spi,
    _Out_writes_bytes_(Len) PVOID Dst,
    _In_ SIZE_T Len
    )
{
    if (Spi->GsiPoolCacheType == MmNonCached) {
        PUCHAR p = (PUCHAR)Dst;
        SIZE_T i = 0;
        if ((((ULONG_PTR)p) & 7U) == 0U) {
            while (i + 8U <= Len) {
                *(volatile ULONGLONG *)(p + i) = 0ULL;
                i += 8U;
            }
            if (i + 4U <= Len) {
                *(volatile ULONG *)(p + i) = 0U;
                i += 4U;
            }
        }
        while (i < Len) {
            *(volatile UCHAR *)(p + i) = 0U;
            i++;
        }
        __asm__ __volatile__("dsb sy" ::: "memory");
    } else {
        RtlZeroMemory(Dst, Len);
        Arm64CleanInvDCache(Dst, Len);
    }
}

static
VOID
GsiCopyToPool(
    _In_ const TCM_SPI_CONTEXT *Spi,
    _Out_writes_bytes_(Len) PVOID Dst,
    _In_reads_bytes_(Len) const VOID *Src,
    _In_ SIZE_T Len
    )
{
    if (Spi->GsiPoolCacheType == MmNonCached) {
        PUCHAR d = (PUCHAR)Dst;
        const UCHAR *s = (const UCHAR *)Src;
        SIZE_T i = 0;
        /* v4.4.2.0: 64-bit/32-bit aligned stores to MmNonCached DMA pool (ARM64 Device-nGnRnE alignment-safe) */
        if ((((ULONG_PTR)d) & 7U) == 0U) {
            while (i + 8U <= Len) {
                ULONGLONG v;
                RtlCopyMemory(&v, s + i, sizeof(v));
                *(volatile ULONGLONG *)(d + i) = v;
                i += 8U;
            }
            if (i + 4U <= Len) {
                ULONG v32;
                RtlCopyMemory(&v32, s + i, sizeof(v32));
                *(volatile ULONG *)(d + i) = v32;
                i += 4U;
            }
        }
        while (i < Len) {
            *(volatile UCHAR *)(d + i) = s[i];
            i++;
        }
        __asm__ __volatile__("dsb sy" ::: "memory");
    } else {
        RtlCopyMemory(Dst, Src, Len);
        Arm64CleanDCache(Dst, Len);
    }
}

static
VOID
GsiCopyFromPool(
    _In_ const TCM_SPI_CONTEXT *Spi,
    _Out_writes_bytes_(Len) PVOID Dst,
    _In_reads_bytes_(Len) const VOID *Src,
    _In_ SIZE_T Len
    )
{
    if (Spi->GsiPoolCacheType == MmNonCached) {
        __asm__ __volatile__("dsb sy" ::: "memory");
        UCHAR *d = (UCHAR *)Dst;
        const UCHAR *s = (const UCHAR *)Src;
        SIZE_T i = 0;
        /* v4.4.2.0: 64-bit/32-bit aligned loads from MmNonCached DMA pool (ARM64 Device-nGnRnE alignment-safe) */
        if ((((ULONG_PTR)s) & 7U) == 0U) {
            while (i + 8U <= Len) {
                ULONGLONG v = *(const volatile ULONGLONG *)(s + i);
                RtlCopyMemory(d + i, &v, sizeof(v));
                i += 8U;
            }
            if (i + 4U <= Len) {
                ULONG v32 = *(const volatile ULONG *)(s + i);
                RtlCopyMemory(d + i, &v32, sizeof(v32));
                i += 4U;
            }
        }
        while (i < Len) {
            d[i] = *(const volatile UCHAR *)(s + i);
            i++;
        }
    } else {
        Arm64CleanInvDCache((PVOID)Src, Len);
        RtlCopyMemory(Dst, Src, Len);
    }
}

static
VOID
GsiFreeDmaPool(
    _Inout_ PTCM_SPI_CONTEXT Spi
    )
{
    if (Spi->GsiPoolVa != NULL) {
        MmFreeContiguousMemorySpecifyCache(Spi->GsiPoolVa, Spi->GsiPoolLen, Spi->GsiPoolCacheType);
        Spi->GsiPoolVa        = NULL;
        Spi->GsiPoolPa        = 0ULL;
        Spi->GsiPoolLen       = 0;
        Spi->GsiPoolCacheType = MmCached;
    }
}

static
BOOLEAN
GsiEnsureDmaPool(
    _Inout_ PTCM_SPI_CONTEXT Spi
    )
{
    MEMORY_CACHING_TYPE desiredCache = (Spi->GsiRingCacheMode != 0U) ? MmNonCached : MmCached;
    if (Spi->GsiPoolVa != NULL) {
        if (Spi->GsiPoolCacheType == desiredCache) {
            return TRUE;
        }
        GsiFreeDmaPool(Spi);
    }

    PHYSICAL_ADDRESS lowAddr, highAddr, boundary;
    lowAddr.QuadPart  = 0x00200000LL; /* Above qup1_gpi_iommu_region 0x0..0x100000 reserved hole */
    highAddr.QuadPart = 0xFFFFFFFFLL; /* Prefer < 4 GB PA first */
    boundary.QuadPart = 0x100000LL;   /* Never cross 1 MB boundary */

    /* Mode 0: MmCached + explicit DCache maintenance; Mode 1: MmNonCached + volatile byte-loop access (ARM64-safe) */
    PVOID va = MmAllocateContiguousMemorySpecifyCache(
        GSI_POOL_TOTAL_BYTES,
        lowAddr,
        highAddr,
        boundary,
        desiredCache);
    if (va == NULL) {
        highAddr.QuadPart = 0x0000000FFFFFFFFFLL; /* Fallback < 64 GB */
        va = MmAllocateContiguousMemorySpecifyCache(
            GSI_POOL_TOTAL_BYTES,
            lowAddr,
            highAddr,
            boundary,
            desiredCache);
    }
    if (va == NULL) {
        return FALSE;
    }

    PHYSICAL_ADDRESS pa = MmGetPhysicalAddress(va);
    if (pa.QuadPart == 0LL || ((pa.QuadPart & 0xFFFLL) != 0LL)) {
        MmFreeContiguousMemorySpecifyCache(va, GSI_POOL_TOTAL_BYTES, desiredCache);
        return FALSE;
    }

    Spi->GsiPoolVa        = (PUCHAR)va;
    Spi->GsiPoolPa        = (ULONGLONG)pa.QuadPart;
    Spi->GsiPoolLen       = GSI_POOL_TOTAL_BYTES;
    Spi->GsiPoolCacheType = desiredCache;
    GsiZeroPool(Spi, va, GSI_POOL_TOTAL_BYTES);
    return TRUE;
}

static
ULONG
GsiGetChState(
    _In_ const TCM_SPI_CONTEXT *Spi,
    _In_ ULONG ChId
    )
{
    ULONG base = (ChId == 0U) ? GSI_CH0_BASE : GSI_CH1_BASE;
    return (GpiiRead(Spi, base + GSI_CH_CNTXT_0) >> 20) & 0x0FU;
}

static
ULONG
GsiGetEvState(
    _In_ const TCM_SPI_CONTEXT *Spi
    )
{
    return (GpiiRead(Spi, GSI_EV0_BASE + GSI_EV_CNTXT_0) >> 20) & 0x0FU;
}

static
BOOLEAN
GsiSendChCmd(
    _Inout_ PTCM_SPI_CONTEXT Spi,
    _In_ ULONG ChId,
    _In_ ULONG Opcode,
    _In_ ULONG ExpectedState
    )
{
    ULONG chBit = (1U << ChId);
    ULONGLONG timeoutTicks = (Spi->CntFreqHz > 0ULL ? Spi->CntFreqHz : 19200000ULL) / 20ULL; /* 50 ms */

    GpiiWrite(Spi, GSI_CNTXT_SRC_GSI_CH_IRQ_CLR, chBit);
    __asm__ __volatile__("dsb sy" ::: "memory");
    GpiiWrite(Spi, GSI_CH_CMD, (Opcode << 24) | (ChId & 0xFFU));
    __asm__ __volatile__("dsb sy" ::: "memory");

    ULONGLONG start = TcmReadCntvctDirect();
    while ((TcmReadCntvctDirect() - start) < timeoutTicks) {
        ULONG st = GsiGetChState(Spi, ChId);
        ULONG src = GpiiRead(Spi, GSI_CNTXT_SRC_GSI_CH_IRQ);
        if (st == ExpectedState || (Opcode == GSI_CMD_DEALLOC && (src & chBit) != 0U)) {
            if ((src & chBit) != 0U) {
                GpiiWrite(Spi, GSI_CNTXT_SRC_GSI_CH_IRQ_CLR, chBit);
            }
            return TRUE;
        }
        if (st == GSI_STATE_ERROR && ExpectedState != GSI_STATE_ERROR) {
            Spi->DiagGsiLastErrReg = GpiiRead(Spi, GSI_ERROR_LOG);
            return FALSE;
        }
        __asm__ __volatile__("yield");
    }

    Spi->DiagGsiLastErrReg = GpiiRead(Spi, GSI_ERROR_LOG);
    return (GsiGetChState(Spi, ChId) == ExpectedState);
}

static
BOOLEAN
GsiSendEvCmd(
    _Inout_ PTCM_SPI_CONTEXT Spi,
    _In_ ULONG Opcode,
    _In_ ULONG ExpectedState
    )
{
    ULONGLONG timeoutTicks = (Spi->CntFreqHz > 0ULL ? Spi->CntFreqHz : 19200000ULL) / 20ULL; /* 50 ms */

    GpiiWrite(Spi, GSI_CNTXT_SRC_EV_CH_IRQ_CLR, 1U);
    __asm__ __volatile__("dsb sy" ::: "memory");
    GpiiWrite(Spi, GSI_EV_CH_CMD, (Opcode << 24));
    __asm__ __volatile__("dsb sy" ::: "memory");

    ULONGLONG start = TcmReadCntvctDirect();
    while ((TcmReadCntvctDirect() - start) < timeoutTicks) {
        ULONG st = GsiGetEvState(Spi);
        ULONG src = GpiiRead(Spi, GSI_CNTXT_SRC_EV_CH_IRQ);
        if (st == ExpectedState || (Opcode == GSI_CMD_DEALLOC && (src & 1U) != 0U)) {
            if ((src & 1U) != 0U) {
                GpiiWrite(Spi, GSI_CNTXT_SRC_EV_CH_IRQ_CLR, 1U);
            }
            return TRUE;
        }
        __asm__ __volatile__("yield");
    }

    Spi->DiagGsiLastErrReg = GpiiRead(Spi, GSI_ERROR_LOG);
    return (GsiGetEvState(Spi) == ExpectedState);
}

static
BOOLEAN
GsiQuiesceExistingState(
    _Inout_ PTCM_SPI_CONTEXT Spi
    )
{
    BOOLEAN ok = TRUE;

    for (ULONG ch = 0U; ch < 2U; ch++) {
        ULONG st = GsiGetChState(Spi, ch);
        if (st == GSI_STATE_STARTED) {
            (VOID)GsiSendChCmd(Spi, ch, GSI_CMD_STOP, GSI_STATE_STOPPED);
            st = GsiGetChState(Spi, ch);
        }
        if (st != GSI_STATE_NOT_ALLOC) {
            (VOID)GsiSendChCmd(Spi, ch, GSI_CMD_RESET, GSI_STATE_ALLOCATED);
            if (!GsiSendChCmd(Spi, ch, GSI_CMD_DEALLOC, GSI_STATE_NOT_ALLOC)) {
                ok = FALSE;
            }
        }
    }

    ULONG evSt = GsiGetEvState(Spi);
    if (evSt != GSI_STATE_NOT_ALLOC) {
        (VOID)GsiSendEvCmd(Spi, GSI_CMD_RESET, GSI_STATE_ALLOCATED);
        if (!GsiSendEvCmd(Spi, GSI_CMD_DEALLOC, GSI_STATE_NOT_ALLOC)) {
            ok = FALSE;
        }
    }

    if (Spi->DiagGsiFallbackReason == 0U) {
        Spi->DiagGsiChState = GsiGetChState(Spi, 0U) | (GsiGetChState(Spi, 1U) << 8);
        Spi->DiagGsiEvState = GsiGetEvState(Spi);
    }
    return ok;
}

static
VOID
GsiConfigureTlmmPins(
    _In_ const TCM_SPI_CONTEXT *Spi
    )
{
    if (Spi->TlmmSpiBase == NULL) {
        return;
    }
    /* Switch GPIO48..51 to FUNC=1 (QUP1_SE4 SPI4, exact Np05jTouchInitDxe.c:139) */
    WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_MISO_CFG), TLMM_CFG_QUP1_SE4_SPI);
    WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_MOSI_CFG), TLMM_CFG_QUP1_SE4_SPI);
    WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_CLK_CFG),  TLMM_CFG_QUP1_SE4_SPI);
    WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_CS_CFG),   TLMM_CFG_QUP1_SE4_SPI);
    (VOID)READ_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_CS_CFG));
}

VOID
TcmSpiGsiTeardown(
    _Inout_ PTCM_SPI_CONTEXT Spi
    )
{
    if (Spi == NULL) {
        return;
    }

    if (Spi->GpiiBase != NULL && (Spi->GsiActive ||
        GsiGetChState(Spi, 0U) != GSI_STATE_NOT_ALLOC ||
        GsiGetChState(Spi, 1U) != GSI_STATE_NOT_ALLOC ||
        GsiGetEvState(Spi) != GSI_STATE_NOT_ALLOC)) {
        (VOID)GsiQuiesceExistingState(Spi);
        GpiiWrite(Spi, GSI_CNTXT_TYPE_IRQ_MSK, 0U);
        GpiiWrite(Spi, GSI_CNTXT_SRC_GSI_CH_IRQ_CLR, 0xFFFFFFFFU);
        GpiiWrite(Spi, GSI_CNTXT_SRC_EV_CH_IRQ_CLR, 0xFFFFFFFFU);
        GpiiWrite(Spi, GSI_CNTXT_SRC_IEOB_IRQ_CLR, 0xFFFFFFFFU);
        GpiiWrite(Spi, GSI_CNTXT_GLOB_IRQ_CLR, 0xFFFFFFFFU);
        GpiiWrite(Spi, GSI_CNTXT_GSI_IRQ_CLR, 0xFFFFFFFFU);
    }

    if (Spi->GeniBase != NULL && Spi->GsiActive) {
        GeniWrite(Spi, SE_GSI_EVENT_EN, 0U);
        GeniWrite(Spi, SE_GENI_DMA_MODE_EN, 0U);
    }

    Spi->GsiActive       = FALSE;
    Spi->GsiCfgDirty     = TRUE;
    Spi->GsiTlmmVerified = FALSE;
    if (Spi->BusMode == SPI_BUS_GENI_GSI_DMA) {
        Spi->BusMode = SPI_BUS_NONE;
    }
}

VOID
TcmSpiGsiSetClock(
    _Inout_ PTCM_SPI_CONTEXT Spi,
    _In_ USHORT ClkDiv,
    _In_ UCHAR CsClkDelay
    )
{
    if (Spi == NULL) {
        return;
    }
    if (ClkDiv == 0U) {
        ClkDiv = 1U;
    }
    Spi->GsiClkDiv       = ClkDiv;
    Spi->GsiCsClkDelay   = CsClkDelay;
    Spi->GsiCfgDirty     = TRUE;
    Spi->DiagGsiClockDiv = ClkDiv;
}

BOOLEAN
TcmSpiIsQup1SmmuReady(
    _Inout_ PTCM_SPI_CONTEXT Spi
    )
{
    /* Strictly 100% READ-ONLY APPS_SMMU GR0 check: NEVER writes any SMMU register! */
    if (Spi == NULL || Spi->AppsSmmuGr0Base == NULL || Spi->AppsSmmuGr0Len < SM8750_APPS_SMMU_GR0_LEN) {
        if (Spi != NULL) {
            Spi->DiagGsiLastErrReg = 0xA0000001U; /* AppsSmmuGr0Base NULL */
        }
        return FALSE;
    }

    ULONG idr0 = READ_REGISTER_ULONG((PULONG)(Spi->AppsSmmuGr0Base + SMMU_GR0_IDR0_OFF));
    ULONG numSmr = idr0 & 0xFFU;
    if (numSmr == 0U || idr0 == 0xFFFFFFFFU) {
        Spi->DiagGsiLastErrReg = 0xA0000002U;
        Spi->DiagGsiChState    = idr0;
        return FALSE;
    }
    /* SM8750P APPS_SMMU IDR0=0x4C017E84 reports NUMSMRG=132; allow up to 160 SMRs within GR0 4 KiB */
    if (numSmr > 160U) {
        numSmr = 160U;
    }
    while (numSmr > 0U && (SMMU_GR0_S2CR_OFF(numSmr - 1U) + 4U) > Spi->AppsSmmuGr0Len) {
        numSmr--;
    }

    ULONG validCnt = 0U;
    ULONG faultSmr = 0U;
    ULONG faultS2cr = 0U;
    BOOLEAN gpiReady = FALSE;
    BOOLEAN seReady  = FALSE;
    for (ULONG i = 0; i < numSmr; i++) {
        ULONG smr = READ_REGISTER_ULONG((PULONG)(Spi->AppsSmmuGr0Base + SMMU_GR0_SMR_OFF(i)));
        if ((smr & (1U << 31)) == 0U) {
            continue;
        }
        validCnt++;
        ULONG s2cr = READ_REGISTER_ULONG((PULONG)(Spi->AppsSmmuGr0Base + SMMU_GR0_S2CR_OFF(i)));
        if (TcmSmrMatchesSid(smr, s2cr, SM8750_QUP1_GPI_SID)) {
            gpiReady = TRUE;
        }
        if (TcmSmrMatchesSid(smr, s2cr, SM8750_QUP1_SE_SID)) {
            seReady = TRUE;
        }
        if (gpiReady && seReady) {
            Spi->DiagGsiLastErrReg = 0U;
            return TRUE;
        }
        USHORT id   = (USHORT)(smr & 0x7FFFU);
        USHORT mask = (USHORT)((smr >> 16) & 0x7FFFU);
        if ((id & (USHORT)(~mask)) == (SM8750_QUP1_GPI_SID & (USHORT)(~mask)) ||
            (id & (USHORT)(~mask)) == (SM8750_QUP1_SE_SID & (USHORT)(~mask))) {
            faultSmr  = smr;
            faultS2cr = s2cr;
        }
    }
    Spi->DiagGsiLastErrReg = 0xA1000000U | ((gpiReady ? 1U : 0U) << 17) | ((seReady ? 1U : 0U) << 16) |
                             ((numSmr & 0xFFU) << 8) | (validCnt & 0xFFU);
    Spi->DiagGsiChState    = (faultSmr != 0U) ? faultSmr : idr0;
    Spi->DiagGsiEvState    = faultS2cr;
    return FALSE;
}

static
BOOLEAN
GeniGsiInit(
    _Inout_ PTCM_SPI_CONTEXT Spi,
    _In_ UCHAR SpiMode
    )
{
    if (Spi->EnableHwOffload == 0U) {
        Spi->DiagGsiFallbackReason = 0x01U;
        return FALSE;
    }
    if (Spi->GeniBase == NULL || Spi->GpiiBase == NULL || Spi->TlmmSpiBase == NULL) {
        Spi->DiagGsiFallbackReason = 0x02U;
        return FALSE;
    }
    /* Fail-closed: NEVER ring GPII 0 doorbell unless APPS_SMMU already maps SID 0x00B6! */
    if (!TcmSpiIsQup1SmmuReady(Spi)) {
        Spi->DiagGsiFallbackReason = 0x0DU;
        return FALSE;
    }

    ULONG fwRev = GeniRead(Spi, GENI_FW_REVISION_RO);
    ULONG ifDis = GeniRead(Spi, GENI_IF_DISABLE_RO);
    Spi->DiagFwRev     = fwRev;
    Spi->DiagIfDisable = ifDis;

    ULONG proto = (fwRev >> GENI_FW_PROTO_SHIFT) & GENI_FW_PROTO_MASK;
    if (fwRev == 0U || fwRev == 0xFFFFFFFFU || proto != GENI_PROTO_SPI) {
        Spi->DiagGsiFallbackReason = 0x03U;
        return FALSE;
    }

    if (!GsiEnsureDmaPool(Spi)) {
        Spi->DiagGsiFallbackReason = 0x04U;
        return FALSE;
    }

    /* 1. Route GPIO48..51 to QUP1_SE4 hardware SPI4 */
    GsiConfigureTlmmPins(Spi);

    /* 2. Put SE4 into GPI DMA mode (exact qcom-geni-se.c:237-245, 323-341 geni_se_select_gpi_mode) */
    GeniWrite(Spi, SE_GSI_EVENT_EN, 0U);
    GeniWrite(Spi, SE_GENI_M_IRQ_CLEAR, 0xFFFFFFFFU);
    GeniWrite(Spi, SE_GENI_S_IRQ_CLEAR, 0xFFFFFFFFU);
    GeniWrite(Spi, SE_DMA_TX_IRQ_CLR, 0xFFFFFFFFU);
    GeniWrite(Spi, SE_DMA_RX_IRQ_CLR, 0xFFFFFFFFU);
    GeniWrite(Spi, SE_IRQ_EN, 0U);
    ULONG mIrqEn = GeniRead(Spi, SE_GENI_M_IRQ_EN);
    mIrqEn &= ~(M_CMD_DONE_EN | M_TX_FIFO_WATERMARK_EN | M_RX_FIFO_WATERMARK_EN | M_RX_FIFO_LAST_EN);
    GeniWrite(Spi, SE_GENI_M_IRQ_EN, mIrqEn);
    GeniWrite(Spi, SE_GENI_DMA_MODE_EN, 1U);
    ULONG gsiEvEn = GeniRead(Spi, SE_GSI_EVENT_EN);
    GeniWrite(Spi, SE_GSI_EVENT_EN, gsiEvEn | 0x0FU);
    (VOID)GeniRead(Spi, SE_GSI_EVENT_EN);

    /* 3. Configure GPII 0 for polled zero-GIC-IRQ operation (GIC SPI 311 stays masked!) */
    GpiiWrite(Spi, GSI_CNTXT_TYPE_IRQ_MSK,       0U);
    GpiiWrite(Spi, GSI_CNTXT_SRC_GSI_CH_IRQ_MSK, 0x03U);
    GpiiWrite(Spi, GSI_CNTXT_SRC_EV_CH_IRQ_MSK,  0x01U);
    GpiiWrite(Spi, GSI_CNTXT_SRC_IEOB_IRQ_MSK,   0x01U);
    GpiiWrite(Spi, GSI_CNTXT_GLOB_IRQ_EN,        0x01U);
    GpiiWrite(Spi, GSI_CNTXT_GSI_IRQ_EN,         0x0FU);
    GpiiWrite(Spi, GSI_CNTXT_MSI_BASE_LSB,       0U);
    GpiiWrite(Spi, GSI_CNTXT_MSI_BASE_MSB,       0U);
    GpiiWrite(Spi, GSI_CNTXT_SCRATCH_0,          0U);
    GpiiWrite(Spi, GSI_CNTXT_SCRATCH_1,          0U);
    GpiiWrite(Spi, GSI_CNTXT_INTSET,             0x01U);
    GpiiWrite(Spi, GSI_ERROR_LOG,                0U);
    GpiiWrite(Spi, GSI_CNTXT_SRC_GSI_CH_IRQ_CLR, 0xFFFFFFFFU);
    GpiiWrite(Spi, GSI_CNTXT_SRC_EV_CH_IRQ_CLR,  0xFFFFFFFFU);
    GpiiWrite(Spi, GSI_CNTXT_SRC_IEOB_IRQ_CLR,   0xFFFFFFFFU);
    GpiiWrite(Spi, GSI_CNTXT_GLOB_IRQ_CLR,       0xFFFFFFFFU);
    GpiiWrite(Spi, GSI_CNTXT_GSI_IRQ_CLR,        0xFFFFFFFFU);
    __asm__ __volatile__("dsb sy" ::: "memory");

    /* 4. Cleanly reset/deallocate any leftover GPII 0 channel state (hot-swap / S0ix safe!) */
    if (!GsiQuiesceExistingState(Spi)) {
        Spi->DiagGsiFallbackReason = 0x05U;
        return FALSE;
    }

    /* Zero rings in DMA pool before hardware reads them */
    GsiZeroPool(Spi, Spi->GsiPoolVa, GSI_POOL_OFF_TX_BUF);

    ULONGLONG evPa = Spi->GsiPoolPa + GSI_POOL_OFF_EV_RING;
    ULONGLONG txPa = Spi->GsiPoolPa + GSI_POOL_OFF_TX_RING;
    ULONGLONG rxPa = Spi->GsiPoolPa + GSI_POOL_OFF_RX_RING;

    /* 5. Allocate & program EV Ring 0 (msm_gpi.ko gpi_alloc_ev_chan) */
    if (!GsiSendEvCmd(Spi, GSI_CMD_ALLOC, GSI_STATE_ALLOCATED)) {
        Spi->DiagGsiFallbackReason = 0x06U;
        goto fail;
    }
    GpiiWrite(Spi, GSI_EV0_BASE + GSI_EV_CNTXT_0,  GSI_EV_CNTXT_0_VAL);
    GpiiWrite(Spi, GSI_EV0_BASE + GSI_EV_CNTXT_1,  GSI_EV_RING_BYTES);
    GpiiWrite(Spi, GSI_EV0_BASE + GSI_EV_CNTXT_2,  (ULONG)(evPa & 0xFFFFFFFFULL));
    GpiiWrite(Spi, GSI_EV0_BASE + GSI_EV_CNTXT_3,  (ULONG)(evPa >> 32));
    GpiiWrite(Spi, GSI_EV0_BASE + GSI_EV_CNTXT_8,  0U);
    GpiiWrite(Spi, GSI_EV0_BASE + GSI_EV_CNTXT_10, 0U);
    GpiiWrite(Spi, GSI_EV0_BASE + GSI_EV_CNTXT_11, 0U);
    GpiiWrite(Spi, GSI_EV0_BASE + GSI_EV_CNTXT_12, 0U);
    GpiiWrite(Spi, GSI_EV0_BASE + GSI_EV_CNTXT_13, 0U);
    /* Arm EV0 doorbell at last slot (127) via 64-bit MSB->LSB GsiRingDb -> 127 free event slots available */
    GsiRingDb(Spi, GSI_EV0_DOORBELL_0, GSI_EV0_DOORBELL_1, evPa + GSI_EV_RING_BYTES - GSI_TRE_SIZE);
    Spi->GsiEvRpIdx = 0U;
    Spi->GsiEvWpIdx = GSI_EV_RING_ELEMS - 1U;

    /* 6. Allocate & program BOTH TX CH 0 and RX CH 1 BEFORE starting either (exact msm_gpi.ko gpi_config!) */
    if (!GsiSendChCmd(Spi, 0U, GSI_CMD_ALLOC, GSI_STATE_ALLOCATED)) {
        Spi->DiagGsiFallbackReason = 0x07U;
        goto fail;
    }
    GpiiWrite(Spi, GSI_CH0_BASE + GSI_CH_CNTXT_0,   GSI_CH_CNTXT_0_TX_VAL);
    GpiiWrite(Spi, GSI_CH0_BASE + GSI_CH_CNTXT_1,   GSI_CH_RING_BYTES);
    GpiiWrite(Spi, GSI_CH0_BASE + GSI_CH_CNTXT_2,   (ULONG)(txPa & 0xFFFFFFFFULL));
    GpiiWrite(Spi, GSI_CH0_BASE + GSI_CH_CNTXT_3,   (ULONG)(txPa >> 32));
    GpiiWrite(Spi, GSI_CH0_DOORBELL_1,              (ULONG)(txPa >> 32));
    GpiiWrite(Spi, GSI_CH0_BASE + GSI_CH_SCRATCH_0, GSI_CH_SCRATCH_0_TX);
    GpiiWrite(Spi, GSI_CH0_BASE + GSI_CH_SCRATCH_1, 0U);
    GpiiWrite(Spi, GSI_CH0_BASE + GSI_CH_SCRATCH_2, 0U);
    GpiiWrite(Spi, GSI_CH0_BASE + GSI_CH_SCRATCH_3, 0U);
    GpiiWrite(Spi, GSI_CH0_BASE + GSI_CH_QOS,       1U);
    __asm__ __volatile__("dsb sy" ::: "memory");

    if (!GsiSendChCmd(Spi, 1U, GSI_CMD_ALLOC, GSI_STATE_ALLOCATED)) {
        Spi->DiagGsiFallbackReason = 0x09U;
        goto fail;
    }
    GpiiWrite(Spi, GSI_CH1_BASE + GSI_CH_CNTXT_0,   GSI_CH_CNTXT_0_RX_VAL);
    GpiiWrite(Spi, GSI_CH1_BASE + GSI_CH_CNTXT_1,   GSI_CH_RING_BYTES);
    GpiiWrite(Spi, GSI_CH1_BASE + GSI_CH_CNTXT_2,   (ULONG)(rxPa & 0xFFFFFFFFULL));
    GpiiWrite(Spi, GSI_CH1_BASE + GSI_CH_CNTXT_3,   (ULONG)(rxPa >> 32));
    GpiiWrite(Spi, GSI_CH1_DOORBELL_1,              (ULONG)(rxPa >> 32));
    GpiiWrite(Spi, GSI_CH1_BASE + GSI_CH_SCRATCH_0, GSI_CH_SCRATCH_0_RX);
    GpiiWrite(Spi, GSI_CH1_BASE + GSI_CH_SCRATCH_1, 0U);
    GpiiWrite(Spi, GSI_CH1_BASE + GSI_CH_SCRATCH_2, 0U);
    GpiiWrite(Spi, GSI_CH1_BASE + GSI_CH_SCRATCH_3, 0U);
    GpiiWrite(Spi, GSI_CH1_BASE + GSI_CH_QOS,       1U);
    __asm__ __volatile__("dsb sy" ::: "memory");

    /* 7. Now start TX CH 0 then RX CH 1 (paired GPI channels both allocated & configured) */
    if (!GsiSendChCmd(Spi, 0U, GSI_CMD_START, GSI_STATE_STARTED)) {
        Spi->DiagGsiFallbackReason = 0x08U;
        goto fail;
    }
    if (!GsiSendChCmd(Spi, 1U, GSI_CMD_START, GSI_STATE_STARTED)) {
        Spi->DiagGsiFallbackReason = 0x0AU;
        goto fail;
    }

    Spi->GsiTxWpIdx      = 0U;
    Spi->GsiRxWpIdx      = 0U;
    Spi->GsiClkIdx       = (UCHAR)(GeniRead(Spi, GENI_CLK_SEL) & 0x07U);
    /* Start at safe 5 MHz probe clock (div=10 @ 50 MHz SE4 clock), cs_clk_delay=55 (11 us) */
    Spi->GsiClkDiv       = 10U;
    Spi->GsiCsClkDelay   = 55U;
    Spi->GsiCfgDirty     = TRUE;
    Spi->GsiTlmmVerified = FALSE;
    Spi->GsiActive       = TRUE;
    Spi->BusMode         = SPI_BUS_GENI_GSI_DMA;
    Spi->SpiMode         = SpiMode;
    Spi->DiagGsiClockDiv = Spi->GsiClkDiv;
    Spi->DiagGsiChState  = GsiGetChState(Spi, 0U) | (GsiGetChState(Spi, 1U) << 8);
    Spi->DiagGsiEvState  = GsiGetEvState(Spi);
    Spi->DiagGsiFallbackReason = 0U;
    return TRUE;

fail:
    Spi->DiagGsiChState = GsiGetChState(Spi, 0U) | (GsiGetChState(Spi, 1U) << 8);
    Spi->DiagGsiEvState = GsiGetEvState(Spi);
    TcmSpiGsiTeardown(Spi);
    return FALSE;
}

static
BOOLEAN
GeniGsiTransfer(
    _Inout_ PTCM_SPI_CONTEXT Spi,
    _In_reads_opt_(Len) const UCHAR *Tx,
    _Out_writes_opt_(Len) PUCHAR Rx,
    _In_ ULONG Len
    )
{
    if (!Spi->GsiActive || Spi->GpiiBase == NULL || Spi->GsiPoolVa == NULL || Len == 0U || Len > 512U) {
        return FALSE;
    }

    /* v4.4.2.0: Cached TLMM CS_CFG check (verify on init/resume/error and every 64 transfers for S0ix auto-heal) */
    if (Spi->TlmmSpiBase != NULL && (!Spi->GsiTlmmVerified || (Spi->DiagGsiTransfers & 0x3FU) == 0U)) {
        ULONG csCfg = READ_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_CS_CFG));
        if ((csCfg & 0x3CU) != 0x04U) {
            GsiConfigureTlmmPins(Spi);
        }
        Spi->GsiTlmmVerified = TRUE;
    }

    BOOLEAN hasTx = (Tx != NULL);
    BOOLEAN hasRx = (Rx != NULL);
    if (!hasTx && !hasRx) {
        return FALSE;
    }

    PTCM_GSI_TRE evRing = (PTCM_GSI_TRE)(Spi->GsiPoolVa + GSI_POOL_OFF_EV_RING);
    PTCM_GSI_TRE txRing = (PTCM_GSI_TRE)(Spi->GsiPoolVa + GSI_POOL_OFF_TX_RING);
    PTCM_GSI_TRE rxRing = (PTCM_GSI_TRE)(Spi->GsiPoolVa + GSI_POOL_OFF_RX_RING);
    PUCHAR txBuf        = Spi->GsiPoolVa + GSI_POOL_OFF_TX_BUF;
    PUCHAR rxBuf        = Spi->GsiPoolVa + GSI_POOL_OFF_RX_BUF;

    ULONGLONG evBasePa  = Spi->GsiPoolPa + GSI_POOL_OFF_EV_RING;
    ULONGLONG txBasePa  = Spi->GsiPoolPa + GSI_POOL_OFF_TX_RING;
    ULONGLONG rxBasePa  = Spi->GsiPoolPa + GSI_POOL_OFF_RX_RING;
    ULONGLONG txBufPa   = Spi->GsiPoolPa + GSI_POOL_OFF_TX_BUF;
    ULONGLONG rxBufPa   = Spi->GsiPoolPa + GSI_POOL_OFF_RX_BUF;
    ULONG evBasePaLo    = (ULONG)(evBasePa & 0xFFFFFFFFULL);

    /* S7: Drain & clear any stale trailing events (e.g. CH0 GO EOB from prior RX_ONLY) before arming TREs */
    {
        ULONG hwRpLo = GpiiRead(Spi, GSI_EV0_BASE + GSI_EV_CNTXT_4);
        ULONG hwIdx  = ((hwRpLo - evBasePaLo) / GSI_TRE_SIZE) & (GSI_EV_RING_ELEMS - 1U);
        if (hwIdx != Spi->GsiEvRpIdx) {
            while (Spi->GsiEvRpIdx != hwIdx) {
                ULONG consumedIdx = Spi->GsiEvRpIdx;
                if (Spi->GsiPoolCacheType != MmNonCached) {
                    Arm64CleanInvDCache(&evRing[consumedIdx], GSI_TRE_SIZE);
                }
                GsiRingDb(Spi, GSI_EV0_DOORBELL_0, GSI_EV0_DOORBELL_1,
                          evBasePa + (ULONGLONG)consumedIdx * GSI_TRE_SIZE);
                Spi->GsiEvRpIdx = (consumedIdx + 1U) & (GSI_EV_RING_ELEMS - 1U);
                Spi->GsiEvWpIdx = consumedIdx;
            }
            GpiiWrite(Spi, GSI_CNTXT_SRC_IEOB_IRQ_CLR, 1U);
        }
        ULONG staleGlob = GpiiRead(Spi, GSI_CNTXT_GLOB_IRQ_STTS);
        if (staleGlob != 0U) {
            GpiiWrite(Spi, GSI_CNTXT_GLOB_IRQ_CLR, staleGlob);
            GpiiWrite(Spi, GSI_ERROR_LOG, 0U);
        }
    }

    if (hasTx) {
        GsiCopyToPool(Spi, txBuf, Tx, Len);
    }
    if (hasRx && Spi->GsiPoolCacheType != MmNonCached) {
        Arm64CleanInvDCache(rxBuf, Len);
    }

    /* Queue TX channel TREs: [CONFIG0 if dirty] + GO + [TX DMA if hasTx] */
    UCHAR cmd = hasTx ? (hasRx ? SPI_OPCODE_FULL_DUPLEX : SPI_OPCODE_TX_ONLY) : SPI_OPCODE_RX_ONLY;
    ULONG txIdx = Spi->GsiTxWpIdx;
    ULONGLONG txDmaTrePa = 0ULL;
    ULONGLONG rxDmaTrePa = 0ULL;
    TCM_GSI_TRE treTmp;

    if (Spi->GsiCfgDirty) {
        TcmGsiBuildConfig0Tre(Spi->SpiMode, 8U, Spi->GsiCsClkDelay, 0U, Spi->GsiClkIdx, Spi->GsiClkDiv, &treTmp);
        GsiCopyToPool(Spi, &txRing[txIdx], &treTmp, sizeof(TCM_GSI_TRE));
        txIdx = (txIdx + 1U) & (GSI_CH_RING_ELEMS - 1U);
        Spi->GsiCfgDirty = FALSE;
    }

    TcmGsiBuildGoTre(cmd, 0U /* CS0 */, hasRx ? Len : 0U, 0U /* single CS frame */, &treTmp);
    GsiCopyToPool(Spi, &txRing[txIdx], &treTmp, sizeof(TCM_GSI_TRE));
    txIdx = (txIdx + 1U) & (GSI_CH_RING_ELEMS - 1U);

    if (hasTx) {
        txDmaTrePa = txBasePa + (ULONGLONG)txIdx * GSI_TRE_SIZE;
        TcmGsiBuildDmaTre(txBufPa, Len, TRUE, &treTmp);
        GsiCopyToPool(Spi, &txRing[txIdx], &treTmp, sizeof(TCM_GSI_TRE));
        txIdx = (txIdx + 1U) & (GSI_CH_RING_ELEMS - 1U);
    }
    Spi->GsiTxWpIdx = txIdx;

    /* Queue RX channel DMA TRE if hasRx */
    ULONG rxIdx = Spi->GsiRxWpIdx;
    if (hasRx) {
        rxDmaTrePa = rxBasePa + (ULONGLONG)rxIdx * GSI_TRE_SIZE;
        TcmGsiBuildDmaTre(rxBufPa, Len, FALSE, &treTmp);
        GsiCopyToPool(Spi, &rxRing[rxIdx], &treTmp, sizeof(TCM_GSI_TRE));
        rxIdx = (rxIdx + 1U) & (GSI_CH_RING_ELEMS - 1U);
        Spi->GsiRxWpIdx = rxIdx;
    }

    /* Ring doorbells via CRD qcgpi8480 64-bit MSB->LSB + dsb sy sequence (TX then RX) */
    GsiRingDb(Spi, GSI_CH0_DOORBELL_0, GSI_CH0_DOORBELL_1, txBasePa + (ULONGLONG)txIdx * GSI_TRE_SIZE);
    if (hasRx) {
        GsiRingDb(Spi, GSI_CH1_DOORBELL_0, GSI_CH1_DOORBELL_1, rxBasePa + (ULONGLONG)rxIdx * GSI_TRE_SIZE);
    }

    /* Poll Event Ring RP (EV_CH_0_CNTXT_4) with ARM64 yield + 15 ms CNTVCT timeout */
    ULONGLONG timeoutTicks = ((Spi->CntFreqHz > 0ULL ? Spi->CntFreqHz : 19200000ULL) * 15ULL) / 1000ULL;
    ULONGLONG startTicks   = TcmReadCntvctDirect();
    BOOLEAN gotTxDone = !hasTx;
    BOOLEAN gotRxDone = !hasRx;
    BOOLEAN hadErr    = FALSE;
    ULONG   lastEvTag = 0U;
    ULONG   pollSpins = 0U;

    while ((TcmReadCntvctDirect() - startTicks) < timeoutTicks) {
        ULONG hwRpLo = GpiiRead(Spi, GSI_EV0_BASE + GSI_EV_CNTXT_4);
        ULONG hwIdx  = ((hwRpLo - evBasePaLo) / GSI_TRE_SIZE) & (GSI_EV_RING_ELEMS - 1U);

        if (hwIdx != Spi->GsiEvRpIdx) {
            while (Spi->GsiEvRpIdx != hwIdx) {
                ULONG consumedIdx = Spi->GsiEvRpIdx;
                TCM_GSI_TRE evCopy;
                GsiCopyFromPool(Spi, &evCopy, &evRing[consumedIdx], sizeof(TCM_GSI_TRE));
                PUCHAR ev = (PUCHAR)&evCopy;

                ULONGLONG evPtr = (ULONGLONG)evCopy.Dword[0] | ((ULONGLONG)evCopy.Dword[1] << 32);
                UCHAR chid   = ev[0x0F];
                UCHAR evType = ev[0x0E];
                UCHAR code   = ev[0x0B];
                ULONG xlen   = (ULONG)ev[0x08] | ((ULONG)ev[0x09] << 8) | ((ULONG)ev[0x0A] << 16);
                lastEvTag    = ((ULONG)evType << 24) | ((ULONG)chid << 16) | ((ULONG)code << 8) | (xlen & 0xFFU);

                if (evType == GSI_EVT_XFER_COMPLETION) {
                    if (code == GSI_TCE_UNEXP_ERR) {
                        hadErr = TRUE;
                        Spi->DiagGsiLastErrReg = lastEvTag;
                    } else if (hasTx && TcmGsiMatchesTxCompletion(evType, chid, code, evPtr, txDmaTrePa)) {
                        gotTxDone = TRUE;
                    } else if (hasRx && TcmGsiMatchesRxCompletion(evType, chid, code, evPtr, rxDmaTrePa)) {
                        gotRxDone = TRUE;
                    }
                    /* Any trailing RX_ONLY CH0 GO EOB or prior-TRE event is safely drained & ignored */
                } else if (evType == GSI_EVT_ERROR) {
                    hadErr = TRUE;
                    Spi->DiagGsiLastErrReg = lastEvTag;
                }

                /* CRD qcgpi8480 EV re-arm order: ring EV doorbell with consumed PA BEFORE advancing local RP/WP */
                GsiRingDb(Spi, GSI_EV0_DOORBELL_0, GSI_EV0_DOORBELL_1,
                          evBasePa + (ULONGLONG)consumedIdx * GSI_TRE_SIZE);
                Spi->GsiEvRpIdx = (consumedIdx + 1U) & (GSI_EV_RING_ELEMS - 1U);
                Spi->GsiEvWpIdx = consumedIdx;
            }

            GpiiWrite(Spi, GSI_CNTXT_SRC_IEOB_IRQ_CLR, 1U);

            if (hadErr || (gotTxDone && gotRxDone)) {
                break;
            }
        } else {
            /* v4.4.2.0: Check error status every 16th spin to cut poll-loop NOC MMIO traffic 3x */
            if ((++pollSpins & 0x0FU) == 0U) {
                ULONG glob = GpiiRead(Spi, GSI_CNTXT_GLOB_IRQ_STTS);
                ULONG gsiIrq = GpiiRead(Spi, GSI_CNTXT_GSI_IRQ_STTS);
                if (glob != 0U || (gsiIrq & 0x0FU) != 0U) {
                    ULONG errLog = GpiiRead(Spi, GSI_ERROR_LOG);
                    Spi->DiagGsiLastErrReg = (errLog != 0U) ? errLog : (0xB0000000U | ((glob & 0xFFU) << 8) | (gsiIrq & 0xFFU));
                    if (glob != 0U) GpiiWrite(Spi, GSI_CNTXT_GLOB_IRQ_CLR, glob);
                    if (gsiIrq != 0U) GpiiWrite(Spi, GSI_CNTXT_GSI_IRQ_CLR, gsiIrq);
                    GpiiWrite(Spi, GSI_ERROR_LOG, 0U);
                    hadErr = TRUE;
                    break;
                }
            }
            __asm__ __volatile__("yield");
        }
    }

    if (hadErr || !gotTxDone || !gotRxDone) {
        Spi->DiagGsiErrors++;
        if (Spi->DiagGsiLastErrReg == 0U) {
            ULONG errLog = GpiiRead(Spi, GSI_ERROR_LOG);
            Spi->DiagGsiLastErrReg = (errLog != 0U)
                ? errLog
                : ((lastEvTag != 0U) ? lastEvTag : (0xDEAD0000U | ((gotTxDone ? 1U : 0U) << 8) | (gotRxDone ? 1U : 0U)));
        }
        ULONG savedErrReg  = Spi->DiagGsiLastErrReg;
        ULONG savedChState = GsiGetChState(Spi, 0U) | (GsiGetChState(Spi, 1U) << 8);
        ULONG savedEvState = GsiGetEvState(Spi);
        UCHAR savedSpiMode = Spi->SpiMode;
        USHORT savedClkDiv = Spi->GsiClkDiv;
        UCHAR savedCsDelay = Spi->GsiCsClkDelay;

        /* S7: Never leave in-flight DMA or desynced rings pointing at shared txBuf/rxBuf on error/timeout.
         * Stop/reset/dealloc GPII0 channels and re-start cleanly (or fall back to FIFO/GPIO SPI). */
        TcmSpiGsiTeardown(Spi);
        if (TcmSpiBusInit(Spi, savedSpiMode) && Spi->BusMode == SPI_BUS_GENI_GSI_DMA) {
            TcmSpiGsiSetClock(Spi, savedClkDiv, savedCsDelay);
        }
        Spi->DiagGsiLastErrReg = savedErrReg;
        Spi->DiagGsiChState    = savedChState;
        Spi->DiagGsiEvState    = savedEvState;
        return FALSE;
    }

    /* Non-blocking post-drain on RX_ONLY to immediately sweep any CH0 GO EOB that landed with CH1 EOT */
    if (!hasTx && hasRx) {
        ULONG hwRpLo = GpiiRead(Spi, GSI_EV0_BASE + GSI_EV_CNTXT_4);
        ULONG hwIdx  = ((hwRpLo - evBasePaLo) / GSI_TRE_SIZE) & (GSI_EV_RING_ELEMS - 1U);
        if (hwIdx != Spi->GsiEvRpIdx) {
            while (Spi->GsiEvRpIdx != hwIdx) {
                ULONG consumedIdx = Spi->GsiEvRpIdx;
                GsiRingDb(Spi, GSI_EV0_DOORBELL_0, GSI_EV0_DOORBELL_1,
                          evBasePa + (ULONGLONG)consumedIdx * GSI_TRE_SIZE);
                Spi->GsiEvRpIdx = (consumedIdx + 1U) & (GSI_EV_RING_ELEMS - 1U);
                Spi->GsiEvWpIdx = consumedIdx;
            }
            GpiiWrite(Spi, GSI_CNTXT_SRC_IEOB_IRQ_CLR, 1U);
        }
    }

    if (hasRx) {
        GsiCopyFromPool(Spi, Rx, rxBuf, Len);
        if (Spi->DiagGsiProbeXferUs == 0U && Len >= 24U && Spi->CntFreqHz > 0ULL) {
            ULONGLONG dt = TcmReadCntvctDirect() - startTicks;
            ULONG us = (ULONG)((dt * 1000000ULL) / Spi->CntFreqHz);
            Spi->DiagGsiProbeXferUs = (us > 0U) ? us : 1U;
        }
    }

    Spi->DiagGsiTransfers++;
    return TRUE;
}

VOID
TcmSpiUnmapResources(
    _Inout_ PTCM_SPI_CONTEXT Spi
    )
{
    TcmSpiGsiTeardown(Spi);
    GsiFreeDmaPool(Spi);

    if (Spi->GpiiBase != NULL) {
        MmUnmapIoSpace(Spi->GpiiBase, Spi->GpiiLen);
        Spi->GpiiBase = NULL;
        Spi->GpiiLen  = 0;
    }
    if (Spi->AppsSmmuGr0Base != NULL) {
        MmUnmapIoSpace(Spi->AppsSmmuGr0Base, Spi->AppsSmmuGr0Len);
        Spi->AppsSmmuGr0Base = NULL;
        Spi->AppsSmmuGr0Len  = 0;
    }
    if (Spi->TlmmSpiBase != NULL) {
        MmUnmapIoSpace(Spi->TlmmSpiBase, Spi->TlmmSpiLen);
        Spi->TlmmSpiBase = NULL;
        Spi->TlmmSpiLen  = 0;
    }
    if (Spi->TlmmTouchBase != NULL) {
        MmUnmapIoSpace(Spi->TlmmTouchBase, Spi->TlmmTouchLen);
        Spi->TlmmTouchBase = NULL;
        Spi->TlmmTouchLen  = 0;
    }
    if (Spi->GeniBase != NULL) {
        MmUnmapIoSpace(Spi->GeniBase, Spi->GeniLen);
        Spi->GeniBase = NULL;
        Spi->GeniLen  = 0;
    }
}

/* ============================================================================
 * Transport 2: QUPv3_1 SE4 GENI SPI4 FIFO Engine (0x00A90000)
 * ============================================================================ */

static
VOID
GeniAbortCurrentCmd(
    _In_ const TCM_SPI_CONTEXT *Spi
    )
{
    GeniWrite(Spi, SE_GENI_M_CMD_CTRL_REG, M_CMD_CANCEL_BIT);
    for (ULONG t = 0; t < 2000; t++) {
        if ((GeniRead(Spi, SE_GENI_M_IRQ_STATUS) & M_CMD_CANCEL_EN) != 0 ||
            (GeniRead(Spi, GENI_STATUS) & GENI_M_CMD_ACTIVE) == 0) {
            break;
        }
        KeStallExecutionProcessor(5);
    }
    if ((GeniRead(Spi, GENI_STATUS) & GENI_M_CMD_ACTIVE) != 0) {
        GeniWrite(Spi, SE_GENI_M_CMD_CTRL_REG, M_CMD_ABORT_BIT);
        for (ULONG t = 0; t < 2000; t++) {
            if ((GeniRead(Spi, SE_GENI_M_IRQ_STATUS) & M_CMD_ABORT_EN) != 0 ||
                (GeniRead(Spi, GENI_STATUS) & GENI_M_CMD_ACTIVE) == 0) {
                break;
            }
            KeStallExecutionProcessor(5);
        }
    }
    GeniWrite(Spi, SE_GENI_M_IRQ_CLEAR, 0xFFFFFFFFU);
}

static
BOOLEAN
GeniFifoInit(
    _Inout_ PTCM_SPI_CONTEXT Spi,
    _In_ UCHAR SpiMode
    )
{
    if (Spi->GeniBase == NULL) {
        return FALSE;
    }

    ULONG fwRev = GeniRead(Spi, GENI_FW_REVISION_RO);
    ULONG ifDis = GeniRead(Spi, GENI_IF_DISABLE_RO);
    Spi->DiagFwRev     = fwRev;
    Spi->DiagIfDisable = ifDis;

    ULONG proto = (fwRev >> GENI_FW_PROTO_SHIFT) & GENI_FW_PROTO_MASK;
    if (fwRev == 0U || fwRev == 0xFFFFFFFFU || proto != GENI_PROTO_SPI) {
        return FALSE;
    }

    /* Stock NP05J devcfg sets mode=GSI(2), allowFifo=0 -> GENI_IF_DISABLE_RO[0]=1 */
    if ((ifDis & GENI_FIFO_IF_DISABLE) != 0U || Spi->ForceGpioSpi) {
        return FALSE;
    }

    if ((GeniRead(Spi, GENI_STATUS) & GENI_M_CMD_ACTIVE) != 0U) {
        GeniAbortCurrentCmd(Spi);
    }

    ULONG hwParam0 = GeniRead(Spi, SE_HW_PARAM_0);
    ULONG depth = (hwParam0 >> 16) & 0x3FU;
    if (depth < 8U || depth > 64U) {
        depth = 16U;
    }
    Spi->TxFifoDepth = depth;

    GeniWrite(Spi, SE_GENI_M_IRQ_EN, 0);
    GeniWrite(Spi, SE_GENI_M_IRQ_CLEAR, 0xFFFFFFFFU);
    GeniWrite(Spi, SE_GENI_DMA_MODE_EN, 0);

    GeniWrite(Spi, SE_GENI_TX_PACKING_CFG0, GENI_PACK_8BIT_1WORD_CFG0);
    GeniWrite(Spi, SE_GENI_TX_PACKING_CFG1, GENI_PACK_8BIT_1WORD_CFG1);
    GeniWrite(Spi, SE_GENI_RX_PACKING_CFG0, GENI_PACK_8BIT_1WORD_CFG0);
    GeniWrite(Spi, SE_GENI_RX_PACKING_CFG1, GENI_PACK_8BIT_1WORD_CFG1);
    GeniWrite(Spi, SE_SPI_WORD_LEN, 8U - 4U);

    GeniWrite(Spi, SE_SPI_LOOPBACK, 0);
    GeniWrite(Spi, SE_SPI_CPOL, (SpiMode & 2U) ? 1U : 0U);
    GeniWrite(Spi, SE_SPI_CPHA, (SpiMode & 1U) ? 1U : 0U);
    GeniWrite(Spi, SE_SPI_DEMUX_SEL, 0);
    GeniWrite(Spi, SE_SPI_DEMUX_OUTPUT_INV, 0);
    GeniWrite(Spi, SE_SPI_TRANS_CFG, 0);
    GeniWrite(Spi, SE_SPI_PRE_POST_CMD_DLY, 0x00000037U); /* 55 cycles (~11 us @ 5 MHz) */
    GeniWrite(Spi, GENI_SER_M_CLK_CFG, (10U << 4) | 1U);

    for (ULONG i = 0; i < 64U; i++) {
        if ((GeniRead(Spi, SE_GENI_RX_FIFO_STATUS) & GENI_FIFO_WC_MSK) == 0U) {
            break;
        }
        (VOID)GeniRead(Spi, SE_GENI_RX_FIFOn);
    }

    Spi->BusMode = SPI_BUS_GENI_FIFO;
    Spi->SpiMode = SpiMode;
    return TRUE;
}

static
BOOLEAN
GeniFifoTransfer(
    _In_ const TCM_SPI_CONTEXT *Spi,
    _In_reads_opt_(Len) const UCHAR *Tx,
    _Out_writes_opt_(Len) PUCHAR Rx,
    _In_ ULONG Len
    )
{
    for (ULONG t = 0; t < 5000U; t++) {
        if ((GeniRead(Spi, GENI_STATUS) & GENI_M_CMD_ACTIVE) == 0U) {
            break;
        }
        KeStallExecutionProcessor(2);
    }
    if ((GeniRead(Spi, GENI_STATUS) & GENI_M_CMD_ACTIVE) != 0U) {
        GeniAbortCurrentCmd(Spi);
    }

    for (ULONG f = 0; f < 256U && (GeniRead(Spi, SE_GENI_RX_FIFO_STATUS) & GENI_FIFO_WC_MSK) != 0U; f++) {
        (VOID)GeniRead(Spi, SE_GENI_RX_FIFOn);
    }

    GeniWrite(Spi, SE_GENI_M_IRQ_CLEAR, 0xFFFFFFFFU);
    GeniWrite(Spi, SE_SPI_TRANS_CFG, 0);

    ULONG opcode;
    if (Tx != NULL && Rx == NULL) {
        opcode = SPI_OPCODE_TX_ONLY;
        GeniWrite(Spi, SE_SPI_TX_TRANS_LEN, Len);
        GeniWrite(Spi, SE_SPI_RX_TRANS_LEN, 0);
    } else {
        opcode = SPI_OPCODE_FULL_DUPLEX;
        GeniWrite(Spi, SE_SPI_TX_TRANS_LEN, Len);
        GeniWrite(Spi, SE_SPI_RX_TRANS_LEN, Len);
    }

    GeniWrite(Spi, SE_GENI_TX_WATERMARK_REG, 1);
    GeniWrite(Spi, SE_GENI_RX_WATERMARK_REG, 1);
    GeniWrite(Spi, SE_GENI_M_CMD0, opcode << GENI_M_CMD_OPCODE_SHIFT);

    ULONG txIdx  = 0;
    ULONG rxIdx  = 0;
    ULONG needRx = (Rx != NULL) ? Len : 0U;
    ULONG needTx = (opcode == SPI_OPCODE_RX_ONLY) ? 0U : Len;
    ULONG loops  = 0;

    while (loops < 50000U) {
        while (txIdx < needTx) {
            ULONG txWc = GeniRead(Spi, SE_GENI_TX_FIFO_STATUS) & GENI_FIFO_WC_MSK;
            if (txWc >= Spi->TxFifoDepth - 1U) {
                break;
            }
            UCHAR b = (Tx != NULL) ? Tx[txIdx] : 0xFFU;
            GeniWrite(Spi, SE_GENI_TX_FIFOn, (ULONG)b);
            txIdx++;
        }

        while (rxIdx < needRx) {
            ULONG rxWc = GeniRead(Spi, SE_GENI_RX_FIFO_STATUS) & GENI_FIFO_WC_MSK;
            if (rxWc == 0U) {
                break;
            }
            Rx[rxIdx] = (UCHAR)(GeniRead(Spi, SE_GENI_RX_FIFOn) & 0xFFU);
            rxIdx++;
        }

        ULONG irq = GeniRead(Spi, SE_GENI_M_IRQ_STATUS);
        if ((irq & M_CMD_DONE_EN) != 0U && txIdx >= needTx && rxIdx >= needRx) {
            GeniWrite(Spi, SE_GENI_M_IRQ_CLEAR, irq);
            return TRUE;
        }

        KeStallExecutionProcessor(1);
        loops++;
    }

    GeniAbortCurrentCmd(Spi);
    return FALSE;
}

/* ============================================================================
 * Transport 3: High-Speed CNTVCT_EL0 Timed TLMM GPIO48..51 SPI4 Engine
 * ============================================================================ */

static
BOOLEAN
GpioSpiInit(
    _Inout_ PTCM_SPI_CONTEXT Spi,
    _In_ UCHAR SpiMode
    )
{
    if (Spi->TlmmSpiBase == NULL) {
        return FALSE;
    }

    if (Spi->GsiActive) {
        TcmSpiGsiTeardown(Spi);
    }

    ULONG cpolOut = (SpiMode & 2U) ? TLMM_IO_HIGH : TLMM_IO_LOW;

    /* Pre-drive idle outputs BEFORE switching FUNC=0 to avoid spurious CS/CLK glitches */
    WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_CS_IO),   TLMM_IO_HIGH);
    WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_CLK_IO),  cpolOut);
    WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_MOSI_IO), TLMM_IO_HIGH);

    WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_MISO_CFG), TLMM_CFG_GPIO_MISO_IN);
    WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_MOSI_CFG), TLMM_CFG_GPIO_OUT_6MA);
    WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_CLK_CFG),  TLMM_CFG_GPIO_OUT_6MA);
    WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_CS_CFG),   TLMM_CFG_GPIO_CS_OUT);
    (VOID)READ_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_CS_CFG));

    KeStallExecutionProcessor(10);

    if (Spi->GpioDelayUs == 0U) {
        Spi->GpioDelayUs = Spi->GpioSlowClock ? 2U : 1U;
    }
    Spi->BusMode = (Spi->GpioDelayUs >= 2U) ? SPI_BUS_TLMM_GPIO_SLOW : SPI_BUS_TLMM_GPIO_FAST;
    Spi->SpiMode = SpiMode;
    return TRUE;
}

static
BOOLEAN
GpioSpiTransfer(
    _Inout_ PTCM_SPI_CONTEXT Spi,
    _In_reads_opt_(Len) const UCHAR *Tx,
    _Out_writes_opt_(Len) PUCHAR Rx,
    _In_ ULONG Len
    )
{
    if (Spi->TlmmSpiBase == NULL || Len == 0U) {
        return FALSE;
    }

    /* Auto-heal GPIO48..51 pinmux if QUP/S0ix touched TLMM */
    ULONG csCfg = READ_REGISTER_ULONG((PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_CS_CFG));
    if ((csCfg & 0x23CU) != 0x200U) {
        (VOID)GpioSpiInit(Spi, Spi->SpiMode);
    }

    PULONG misoIo = (PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_MISO_IO);
    PULONG mosiIo = (PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_MOSI_IO);
    PULONG clkIo  = (PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_CLK_IO);
    PULONG csIo   = (PULONG)(Spi->TlmmSpiBase + TLMM_OFF_SPI_CS_IO);

    BOOLEAN cpha         = ((Spi->SpiMode & 1U) != 0U);
    ULONG clkIdle        = (Spi->SpiMode & 2U) ? TLMM_IO_HIGH : TLMM_IO_LOW;
    ULONG clkActive      = (Spi->SpiMode & 2U) ? TLMM_IO_LOW  : TLMM_IO_HIGH;
    ULONG dlyUs          = (Spi->GpioDelayUs > 0U) ? Spi->GpioDelayUs : 1U;
    BOOLEAN fastClk      = (dlyUs <= 1U && !cpha);
    ULONGLONG halfTks    = (Spi->GpioSpiHalfTicks > 0U) ? (ULONGLONG)Spi->GpioSpiHalfTicks : 3ULL;
    ULONGLONG csSetupTks = (Spi->Ticks11p5Us > 0ULL) ? Spi->Ticks11p5Us : 221ULL;
    ULONGLONG csHoldTks  = (Spi->Ticks1Us > 0ULL) ? Spi->Ticks1Us : 20ULL;
    ULONGLONG csGapTks   = (Spi->Ticks5Us > 0ULL) ? Spi->Ticks5Us : 96ULL;

    /* Drive idle clock polarity, assert CS0 LOW, hold exact 11.5 us setup (dtbo 11000 ns) */
    WRITE_REGISTER_ULONG(clkIo, clkIdle);
    __asm__ __volatile__("dsb oshst" ::: "memory");
    WRITE_REGISTER_ULONG(csIo, TLMM_IO_LOW);
    (VOID)READ_REGISTER_ULONG(csIo);
    if (fastClk) {
        TcmStallCntvctTicks(csSetupTks);
    } else {
        KeStallExecutionProcessor(12);
    }

    ULONG lastMosi = TLMM_IO_HIGH;
    if (fastClk) {
        *(volatile ULONG *)mosiIo = TLMM_IO_HIGH;
        __asm__ __volatile__("dsb oshst" ::: "memory");
    }

    for (ULONG i = 0; i < Len; i++) {
        UCHAR outByte = (Tx != NULL) ? Tx[i] : 0xFFU;
        UCHAR inByte  = 0U;

        if (!cpha && fastClk) {
            /* SPI Mode 0 Fast Path: zero dsb sy + dirty-MOSI skip + CNTVCT half-period */
            for (INT b = 7; b >= 0; b--) {
                ULONG mosiVal = ((outByte >> b) & 1U) ? TLMM_IO_HIGH : TLMM_IO_LOW;
                if (mosiVal != lastMosi) {
                    *(volatile ULONG *)mosiIo = mosiVal;
                    __asm__ __volatile__("dsb oshst" ::: "memory");
                    lastMosi = mosiVal;
                }
                SpiStallTicksFast(halfTks);

                *(volatile ULONG *)clkIo = clkActive;
                __asm__ __volatile__("dsb oshst" ::: "memory");
                SpiStallTicksFast(halfTks);

                __asm__ __volatile__("dsb oshld" ::: "memory");
                ULONG sample = (*(volatile const ULONG *)misoIo) & 1U;
                inByte = (UCHAR)((inByte << 1) | sample);

                *(volatile ULONG *)clkIo = clkIdle;
                __asm__ __volatile__("dsb oshst" ::: "memory");
            }
        } else if (!cpha) {
            /* SPI Mode 0 Safe Probe / Recovery Path */
            for (INT b = 7; b >= 0; b--) {
                ULONG mosiVal = ((outByte >> b) & 1U) ? TLMM_IO_HIGH : TLMM_IO_LOW;
                WRITE_REGISTER_ULONG(mosiIo, mosiVal);
                __asm__ __volatile__("dsb oshst" ::: "memory");
                KeStallExecutionProcessor(dlyUs);

                WRITE_REGISTER_ULONG(clkIo, clkActive);
                __asm__ __volatile__("dsb oshst" ::: "memory");
                KeStallExecutionProcessor(dlyUs);

                ULONG sample = READ_REGISTER_ULONG(misoIo) & 1U;
                inByte = (UCHAR)((inByte << 1) | sample);

                WRITE_REGISTER_ULONG(clkIo, clkIdle);
                __asm__ __volatile__("dsb oshst" ::: "memory");
            }
        } else {
            /* SPI Mode 1 Fallback */
            for (INT b = 7; b >= 0; b--) {
                ULONG mosiVal = ((outByte >> b) & 1U) ? TLMM_IO_HIGH : TLMM_IO_LOW;
                WRITE_REGISTER_ULONG(clkIo, clkActive);
                WRITE_REGISTER_ULONG(mosiIo, mosiVal);
                (VOID)READ_REGISTER_ULONG(mosiIo);
                KeStallExecutionProcessor(dlyUs);

                WRITE_REGISTER_ULONG(clkIo, clkIdle);
                (VOID)READ_REGISTER_ULONG(clkIo);
                KeStallExecutionProcessor(dlyUs);

                ULONG sample = READ_REGISTER_ULONG(misoIo) & 1U;
                inByte = (UCHAR)((inByte << 1) | sample);
            }
        }

        if (Rx != NULL) {
            Rx[i] = inByte;
        }
    }

    if (fastClk) {
        SpiStallTicksFast(csHoldTks);
    } else {
        KeStallExecutionProcessor(2);
    }
    WRITE_REGISTER_ULONG(clkIo, clkIdle);
    WRITE_REGISTER_ULONG(csIo, TLMM_IO_HIGH);
    WRITE_REGISTER_ULONG(mosiIo, TLMM_IO_HIGH);
    (VOID)READ_REGISTER_ULONG(csIo);

    if (fastClk) {
        SpiStallTicksFast(csGapTks);
    } else {
        KeStallExecutionProcessor(5);
    }

    return TRUE;
}

BOOLEAN
TcmSpiBusInit(
    _Inout_ PTCM_SPI_CONTEXT Spi,
    _In_ UCHAR SpiMode
    )
{
    if (!Spi->ForceGpioSpi) {
        if (GeniGsiInit(Spi, SpiMode)) {
            return TRUE;
        }
        if (GeniFifoInit(Spi, SpiMode)) {
            return TRUE;
        }
    }
    return GpioSpiInit(Spi, SpiMode);
}

BOOLEAN
TcmSpiBusTransfer(
    _Inout_ PTCM_SPI_CONTEXT Spi,
    _In_reads_opt_(Len) const UCHAR *Tx,
    _Out_writes_opt_(Len) PUCHAR Rx,
    _In_ ULONG Len
    )
{
    if (Len == 0U || Len > 512U) {
        return FALSE;
    }
    if (Spi->BusMode == SPI_BUS_GENI_GSI_DMA) {
        return GeniGsiTransfer(Spi, Tx, Rx, Len);
    }
    if (Spi->BusMode == SPI_BUS_GENI_FIFO) {
        return GeniFifoTransfer(Spi, Tx, Rx, Len);
    }
    if (Spi->BusMode == SPI_BUS_TLMM_GPIO_FAST || Spi->BusMode == SPI_BUS_TLMM_GPIO_SLOW) {
        return GpioSpiTransfer(Spi, Tx, Rx, Len);
    }
    return FALSE;
}

VOID
TcmHardwareReset(
    _Inout_ PTCM_SPI_CONTEXT Spi
    )
{
    if (Spi->TlmmTouchBase == NULL) {
        return;
    }

    /* Exact dtbo_35_id0x0.dts timing: reset-active-ms = 20, reset-delay-ms = 200 */
    {
        /* Only configure GPIO162 if not already FUNC=0 input (never disturb qcgpio pinmux) */
        ULONG g162Cfg = READ_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_CFG));
        if ((g162Cfg & 0x23CU) != 0U) {
            WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_CFG), TLMM_CFG_IRQ_IN);
        }
    }
    WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO161_IN_OUT), TLMM_IO_LOW);
    WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO161_CFG), TLMM_CFG_RESET_OUT);
    TcmSleepMs(20);
    WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO161_IN_OUT), TLMM_IO_HIGH);
    TcmSleepMs(200);

    Spi->DiagIrqPinAfterReset = READ_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_IN_OUT)) & 1U;
}

BOOLEAN
TcmIsAttnAsserted(
    _In_ PTCM_SPI_CONTEXT Spi
    )
{
    if (Spi->TlmmTouchBase == NULL) {
        return TRUE;
    }
    ULONG cfg = READ_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_CFG));
    if ((cfg & 0x23CU) != 0U) {
        WRITE_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_CFG), TLMM_CFG_IRQ_IN);
        (VOID)READ_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_CFG));
    }
    ULONG val = READ_REGISTER_ULONG((PULONG)(Spi->TlmmTouchBase + TLMM_OFF_GPIO162_IN_OUT));
    return ((val & 1U) == 0U); /* Active-low ATTN */
}

#endif /* !NP05J_HOST_TEST */
