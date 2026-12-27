/*
 * qciommu8750_hw.c — Native SM8750P ARM CoreLink MMU-500 (SMMUv2) Hardware Backend
 *
 * Directly owns:
 *   1. APPS_SMMU @ 0x15000000 (Span 0x100000, 112 CBs, 128 SMRs):
 *      - Strict CB 6..82 dynamic HLOS window (CB 0..5 locked XBL/TZ/MdpCb; CB 83..111 secure/HYP)
 *      - Preserves all pre-existing VALID SMRs (SMR 0..5) and final slot SMR 127
 *      - Display HLOS (SID 0x0800/0x0002): reuses XBL MdpCb (CB 2), read-only GR0/GR1 probe,
 *        ZERO GR0 SMR/S2CR writes, zero mid-scanout SCTLR.M glitch on unchanged tables
 *   2. KGSL_SMMU @ 0x03DA0000 (Span 0x40000, 25 CBs, 32 SMRs):
 *      - Strictly enforces VMID 0x03 SIDs {0, 1, 4, 5, 7}; hard-blocks SID 2 (0x0A) & SID 3 (0x26)
 *      - Shares CB 0 across S1_GPU (SID 0) domains via KgslCb0RefCount
 *
 * Non-negotiable EL1 Gunyah safety invariants:
 *   - NEVER writes SMMU_GR0_sCR0 (0x0000), sCR2 (0x0008), sGFSR (0x0048),
 *     TLBIALLNSNH (0x0068), TLBIALLH (0x006C), or SMMU_CB_ACTLR (+0x004).
 *   - Every hardware SMR bind checks QcIommuIsSidAllowedHlos() against the 177-row table.
 */
#include "../include/qciommu8750_internal.h"

/* Global Register Space 0 offsets (ARM SMMUv2 / MMU-500) */
#define SMMU_GR0_sCR0        0x0000U
#define SMMU_GR0_IDR0        0x0020U
#define SMMU_GR0_IDR1        0x0024U
#define SMMU_GR0_IDR2        0x0028U
#define SMMU_GR0_sGFSR       0x0048U
#define SMMU_GR0_sTLBGSYNC   0x0070U
#define SMMU_GR0_sTLBGSTATUS 0x0074U
#define SMMU_GR0_SMR(n)      (0x0800U + ((n) * 4U))
#define SMMU_GR0_S2CR(n)     (0x0C00U + ((n) * 4U))

/* Global Register Space 1 offsets (relative to base + PageSize) */
#define SMMU_GR1_CBAR(n)     (0x0000U + ((n) * 4U))
#define SMMU_GR1_CBA2R(n)    (0x0800U + ((n) * 4U))
#define SMMU_GR1_CBFRSYNRA(n) (0x0400U + ((n) * 4U))

/* Context Bank register offsets (relative to CbSpaceOff + cb * PageSize) */
#define SMMU_CB_SCTLR        0x0000U
#define SMMU_CB_ACTLR        0x0004U
#define SMMU_CB_TCR2         0x0010U
#define SMMU_CB_TTBR0_LO     0x0020U
#define SMMU_CB_TTBR0_HI     0x0024U
#define SMMU_CB_TTBR1_LO     0x0028U
#define SMMU_CB_TTBR1_HI     0x002CU
#define SMMU_CB_TCR          0x0030U
#define SMMU_CB_MAIR0        0x0038U
#define SMMU_CB_MAIR1        0x003CU
#define SMMU_CB_FSR          0x0058U
#define SMMU_CB_FAR_LO       0x0060U
#define SMMU_CB_FAR_HI       0x0064U
#define SMMU_CB_FSYNR0       0x0068U
#define SMMU_CB_FSYNR1       0x006CU
#define SMMU_CB_PAR_LO       0x0050U
#define SMMU_CB_PAR_HI       0x0054U
#define SMMU_CB_TLBIVA       0x0600U
#define SMMU_CB_TLBIVAA      0x0608U
#define SMMU_CB_TLBIASID     0x0610U
#define SMMU_CB_TLBIALL      0x0618U
#define SMMU_CB_TLBIVAL      0x0620U
#define SMMU_CB_TLBIVAAL     0x0628U
#define SMMU_CB_TLBSYNC      0x07F0U
#define SMMU_CB_TLBSTATUS    0x07F4U

/* M(0) | AFE(2) | AFFD(3) | CFRE(6) | HUPCF(8) — no CFIE(5) fault IRQ storm */
#define SMMU_CB_SCTLR_ENABLE         0x0000014DU
/* Hardware Stage-1 Bypass CB SCTLR (exact Np05jHalIommuCore.h parity for dma-coherent HLOS masters) */
#define SMMU_CB_SCTLR_BYPASS_NON_CCA 0x000000C0U /* M=0 | CFRE(6) | FB(7) */
#define SMMU_CB_SCTLR_BYPASS_CCA     0x0A9F00C0U /* M=0 | SHCFG=ISH | MTCFG=1 | MEMATTR=0xF | CFRE | FB */
#define SM8750_APPS_SMMU_QUP1_GPI_SID 0x00B6U    /* $QUP1 gpi_dma1 @ 0x00A00000 (VMID 0x03, dma-coherent) */
#define SM8750_APPS_SMMU_QUP1_SE_SID  0x00A3U    /* $QUP1 qupv3_1_geni_se (VMID 0x03, dma-coherent) */

/* ==================== Architecture MMIO Primitives ==================== */

#ifdef QCIOMMU8750_HOST_TEST
static __inline void hw_dsb_sy(void) {}
static __inline void hw_dsb_ld(void) {}
static __inline void hw_yield(void) {}

static __inline UINT32 hw_read32(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base, UINT32 off) {
    (void)base;
    return g_QcIommuHostMmio ? g_QcIommuHostMmio->Read32(tgt, off) : 0U;
}
static __inline UINT32 hw_read32_relaxed(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base, UINT32 off) {
    return hw_read32(tgt, base, off);
}
static __inline void hw_write32(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base, UINT32 off, UINT32 val) {
    (void)base;
    if (g_QcIommuHostMmio) g_QcIommuHostMmio->Write32(tgt, off, val);
}
static __inline void hw_write32_relaxed(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base, UINT32 off, UINT32 val) {
    hw_write32(tgt, base, off, val);
}
static __inline void hw_write64_relaxed(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base, UINT32 off, UINT64 val) {
    (void)base;
    if (g_QcIommuHostMmio) g_QcIommuHostMmio->Write64(tgt, off, val);
}
#else
static __inline void hw_dsb_sy(void) {
    __asm__ __volatile__("dsb sy" ::: "memory");
}
static __inline void hw_dsb_ld(void) {
    __asm__ __volatile__("dsb ld" ::: "memory");
}
static __inline void hw_yield(void) {
    __asm__ __volatile__("yield" ::: "memory");
}
static __inline UINT32 hw_read32(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base, UINT32 off) {
    (void)tgt;
    UINT32 v = *(volatile UINT32 *)(base + off);
    hw_dsb_ld();
    return v;
}
static __inline UINT32 hw_read32_relaxed(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base, UINT32 off) {
    (void)tgt;
    return *(volatile const UINT32 *)(base + off);
}
static __inline void hw_write32(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base, UINT32 off, UINT32 val) {
    (void)tgt;
    __asm__ __volatile__("dsb st" ::: "memory");
    *(volatile UINT32 *)(base + off) = val;
}
static __inline void hw_write32_relaxed(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base, UINT32 off, UINT32 val) {
    (void)tgt;
    *(volatile UINT32 *)(base + off) = val;
}
static __inline void hw_write64_relaxed(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base, UINT32 off, UINT64 val) {
    (void)tgt;
    *(volatile UINT64 *)(base + off) = val;
}
#endif

static __inline BOOLEAN mask128_test(const UINT64 m[2], UINT32 bit) {
    if (bit < 64U) return (m[0] & (1ULL << bit)) != 0ULL;
    if (bit < 128U) return (m[1] & (1ULL << (bit - 64U))) != 0ULL;
    return 0;
}
static __inline void mask128_set(UINT64 m[2], UINT32 bit) {
    if (bit < 64U) m[0] |= (1ULL << bit);
    else if (bit < 128U) m[1] |= (1ULL << (bit - 64U));
}
static __inline void mask128_clear(UINT64 m[2], UINT32 bit) {
    if (bit < 64U) m[0] &= ~(1ULL << bit);
    else if (bit < 128U) m[1] &= ~(1ULL << (bit - 64U));
}

/*
 * Safe same-level QTB TxSZ calculation (exact parity with proven np05j_smmu500.c):
 * Never mutates walk-level depth across ARMv8L boundaries (2-level <=30b, 3-level 31..39b, 4-level 40..48b).
 */
static UINT32 hw_compute_txsz(UINT8 req_bits, UINT8 qtb_max_bits, UINT8 default_bits) {
    UINT32 hw_cap = qtb_max_bits;
    if (hw_cap == 0U || hw_cap > 48U) hw_cap = 48U;

    UINT32 bits;
    if (req_bits < 25U) {
        bits = (default_bits >= 25U && default_bits <= 48U) ? (UINT32)default_bits : 32U;
    } else if (req_bits > 48U) {
        bits = 48U;
    } else {
        bits = (UINT32)req_bits;
    }

    if (bits > hw_cap) {
        if (bits <= 39U && hw_cap >= 31U) {
            bits = hw_cap; /* Safe same-level 3-level (L1-start) clamp */
        } else if (bits >= 40U && hw_cap <= 39U) {
            bits = 40U;    /* Preserve 4-level (L0-start) root walk */
        } else {
            bits = hw_cap;
        }
    }
    return 64U - bits;
}

/* ==================== TLB Flush Helpers ==================== */

/* Normal runtime ASID-scoped flush (ZERO TLBIALL shootdowns!) */
static void hw_flush_cb_asid_raw(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base,
                                 UINT32 cb_space_off, UINT32 page_size,
                                 UINT32 cb, BOOLEAN is_shared_asid_cb)
{
    UINT32 cb_off = cb_space_off + cb * page_size;
    UINT32 asid = (tgt == QCIOMMU_TARGET_APPS_SMMU) ? ((cb + 1U) & 0xFFU) : ((cb + 1U) & 0xFFFFU);
    UINT32 live_asid = (hw_read32_relaxed(tgt, base, cb_off + SMMU_CB_TTBR0_HI) >> 16) & 0xFFFFU;

    hw_dsb_sy();
    hw_write32_relaxed(tgt, base, cb_off + SMMU_CB_TLBIASID, asid);
    if (live_asid != asid) {
        hw_write32_relaxed(tgt, base, cb_off + SMMU_CB_TLBIASID, live_asid);
    }
    if (is_shared_asid_cb && live_asid != 0U && asid != 0U) {
        hw_write32_relaxed(tgt, base, cb_off + SMMU_CB_TLBIASID, 0U);
    }
    hw_dsb_sy();
    hw_write32_relaxed(tgt, base, cb_off + SMMU_CB_TLBSYNC, 0U);
    hw_dsb_sy();
    for (UINT32 i = 0; i < 2000U; i++) {
        if ((hw_read32_relaxed(tgt, base, cb_off + SMMU_CB_TLBSTATUS) & 1U) == 0U) break;
        hw_yield();
    }
    hw_dsb_ld();
}

/* Full Context Bank TLBIALL flush — strictly for CB attach / reconfigure / detach / reset paths! */
static void hw_flush_cb_all_raw(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base,
                                UINT32 cb_space_off, UINT32 page_size,
                                UINT32 cb, BOOLEAN is_shared_asid_cb)
{
    UINT32 cb_off = cb_space_off + cb * page_size;
    UINT32 asid = (tgt == QCIOMMU_TARGET_APPS_SMMU) ? ((cb + 1U) & 0xFFU) : ((cb + 1U) & 0xFFFFU);
    UINT32 live_asid = (hw_read32_relaxed(tgt, base, cb_off + SMMU_CB_TTBR0_HI) >> 16) & 0xFFFFU;

    hw_dsb_sy();
    hw_write32_relaxed(tgt, base, cb_off + SMMU_CB_TLBIASID, asid);
    if (live_asid != asid) {
        hw_write32_relaxed(tgt, base, cb_off + SMMU_CB_TLBIASID, live_asid);
    }
    if (is_shared_asid_cb && live_asid != 0U && asid != 0U) {
        hw_write32_relaxed(tgt, base, cb_off + SMMU_CB_TLBIASID, 0U);
    }
    hw_write32_relaxed(tgt, base, cb_off + SMMU_CB_TLBIALL, 0U);
    hw_dsb_sy();
    hw_write32_relaxed(tgt, base, cb_off + SMMU_CB_TLBSYNC, 0U);
    hw_dsb_sy();
    for (UINT32 i = 0; i < 2000U; i++) {
        if ((hw_read32_relaxed(tgt, base, cb_off + SMMU_CB_TLBSTATUS) & 1U) == 0U) break;
        hw_yield();
    }
    hw_dsb_ld();
}

static void hw_flush_cb_va_range_raw(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base,
                                     UINT32 cb_off, UINT16 asid, BOOLEAN all_asid,
                                     BOOLEAN last_level, UINT64 base_va, UINT32 page_count)
{
    UINT32 reg;
    if (all_asid) {
        reg = last_level ? SMMU_CB_TLBIVAAL : SMMU_CB_TLBIVAA;
    } else {
        reg = last_level ? SMMU_CB_TLBIVAL : SMMU_CB_TLBIVA;
    }
    UINT64 bva = base_va & ~0xFFFULL;
    hw_dsb_sy();
    for (UINT32 i = 0; i < page_count; i++) {
        UINT64 val = ((bva + ((UINT64)i << 12)) >> 12) & 0x00000FFFFFFFFFFFULL;
        if (!all_asid) {
            val |= ((UINT64)asid << 48);
        }
        hw_write64_relaxed(tgt, base, cb_off + reg, val);
    }
    hw_dsb_sy();
    hw_write32_relaxed(tgt, base, cb_off + SMMU_CB_TLBSYNC, 0U);
    hw_dsb_sy();
    for (UINT32 i = 0; i < 2000U; i++) {
        if ((hw_read32_relaxed(tgt, base, cb_off + SMMU_CB_TLBSTATUS) & 1U) == 0U) break;
        hw_yield();
    }
    hw_dsb_ld();
}

static void hw_flush_cb_va_list_raw(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base,
                                    UINT32 cb_off, UINT16 asid, BOOLEAN all_asid,
                                    BOOLEAN last_level, UINT32 count, const UINT64 *va_list)
{
    UINT32 reg;
    if (all_asid) {
        reg = last_level ? SMMU_CB_TLBIVAAL : SMMU_CB_TLBIVAA;
    } else {
        reg = last_level ? SMMU_CB_TLBIVAL : SMMU_CB_TLBIVA;
    }
    hw_dsb_sy();
    for (UINT32 i = 0; i < count; i++) {
        UINT64 val = (va_list[i] >> 12) & 0x00000FFFFFFFFFFFULL;
        if (!all_asid) {
            val |= ((UINT64)asid << 48);
        }
        hw_write64_relaxed(tgt, base, cb_off + reg, val);
    }
    hw_dsb_sy();
    hw_write32_relaxed(tgt, base, cb_off + SMMU_CB_TLBSYNC, 0U);
    hw_dsb_sy();
    for (UINT32 i = 0; i < 2000U; i++) {
        if ((hw_read32_relaxed(tgt, base, cb_off + SMMU_CB_TLBSTATUS) & 1U) == 0U) break;
        hw_yield();
    }
    hw_dsb_ld();
}

/* ==================== Read-Only Hardware Probes (ZERO Writes!) ==================== */

static BOOLEAN apps_smmu_probe_locked(QCIOMMU_APPS_HW *hw) {
    if (hw->Initialized) return (BOOLEAN)(hw->Ready != 0);
#ifndef QCIOMMU8750_HOST_TEST
    if (!hw->Base) return 0;
#endif
    hw->Initialized      = 1;
    hw->Ready            = 0;
    hw->MdpCb            = -1;
    hw->AllowedCbMask[0] = 0ULL;
    hw->AllowedCbMask[1] = 0ULL;
    hw->CbUsedMask[0]    = 0ULL;
    hw->CbUsedMask[1]    = 0ULL;
    for (UINT32 s = 0; s < SM8750_APPS_SMMU_MAX_SMR; s++) {
        hw->SmrOwnerCb[s] = -1;
    }

    UINT32 idr0 = hw_read32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_IDR0);
    UINT32 idr1 = hw_read32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_IDR1);
    UINT32 idr2 = hw_read32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_IDR2);

    UINT32 pagesize = (idr1 & (1U << 31)) ? 0x10000U : 0x1000U;
    UINT32 numpage  = 1U << (((idr1 >> 28) & 7U) + 1U);
    UINT32 cb_space = numpage * pagesize;
    UINT32 num_cb   = idr1 & 0xFFU;
    UINT32 num_smr  = idr0 & 0xFFU;
    UINT32 oas      = (idr2 >> 4) & 0xFU;

    if (num_cb == 0U || num_smr == 0U || cb_space == 0U ||
        (cb_space + num_cb * pagesize) > SM8750_APPS_SMMU_SPAN) {
        return 0;
    }
    if (num_cb > SM8750_APPS_SMMU_MAX_CB) num_cb = SM8750_APPS_SMMU_MAX_CB;
    if (num_smr > SM8750_APPS_SMMU_MAX_SMR) num_smr = SM8750_APPS_SMMU_MAX_SMR;
    if (oas == 0U || oas > 5U) oas = 5U;

    hw->PageSize   = pagesize;
    hw->CbSpaceOff = cb_space;
    hw->NumCb      = num_cb;
    hw->NumSmr     = num_smr;
    /* Cap HLOS allocatable SMRs to <= 127 (slots 6..126) so slot 127 and top firmware SMRs (128..131) stay preserved! */
    UINT32 usable_smrs = (num_smr > 1U) ? (num_smr - 1U) : num_smr;
    if (usable_smrs > 127U) usable_smrs = 127U;
    hw->UsableSmrs = usable_smrs;
    hw->Oas        = oas;
    hw->HasVmid16  = ((idr2 & (1U << 15)) != 0U) ? 1 : 0;

    /* Read-only SMR/S2CR scan:
     *   - Unconditionally lock SMR 0..5 + final slot (NumSmr-1) + ALL pre-existing valid SMRs.
     *   - Record EVERY CB referenced by a pre-existing valid SMR->S2CR (TYPE==0) as preserved
     *     (protects UEFI HALIOMMU PCIE0/UFS0/USB0 CBs even if CBAR/SCTLR uses hardware bypass!).
     *   - Locate XBL Display MdpCb (SID 0x0800). */
    UINT64 preserved_cb_mask[2] = { 0ULL, 0ULL };
    for (UINT32 i = 0; i < num_smr; i++) {
        UINT32 smr = hw_read32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_SMR(i));
        hw->SmrPreserved[i] = (i < SM8750_APPS_SMMU_HLOS_CB_MIN || i >= hw->UsableSmrs || (smr & (1U << 31)) != 0U) ? 1 : 0;
        if ((smr & (1U << 31)) == 0U) continue;
        UINT32 s2cr = hw_read32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_S2CR(i));
        UINT32 s2cr_type = (s2cr >> 16) & 3U;
        UINT32 cb = s2cr & 0xFFU;
        if (s2cr_type == 0U && cb < num_cb) {
            mask128_set(preserved_cb_mask, cb);
            UINT16 cur_id   = (UINT16)(smr & 0x7FFFU);
            UINT16 cur_mask = (UINT16)((smr >> 16) & 0x7FFFU);
            if (hw->MdpCb < 0 &&
                (cur_id & ~cur_mask) == (SM8750_APPS_SMMU_MDP_SID & ~cur_mask)) {
                hw->MdpCb = (INT32)cb;
            }
        }
    }

    /* Read-only GR1 CBAR scan STRICTLY restricted to CB 6..82, excluding ALL S2CR-referenced UEFI/XBL CBs */
    UINT32 gr1_off = pagesize;
    UINT32 cb_hi = (num_cb - 1U < SM8750_APPS_SMMU_HLOS_CB_MAX) ? (num_cb - 1U) : SM8750_APPS_SMMU_HLOS_CB_MAX;
    for (UINT32 cb = SM8750_APPS_SMMU_HLOS_CB_MIN; cb <= cb_hi; cb++) {
        if ((INT32)cb == hw->MdpCb || mask128_test(preserved_cb_mask, cb)) continue;
        UINT32 cbar = hw_read32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, gr1_off + SMMU_GR1_CBAR(cb));
        UINT32 type = (cbar >> 16) & 3U;
        UINT32 vmid = cbar & 0xFFU;
        if (type == 0U || type == 2U || (type == 1U && vmid == 0xFFU)) {
            mask128_set(hw->AllowedCbMask, cb);
        }
    }

    hw->Ready = 1;
    return 1;
}

static BOOLEAN kgsl_smmu_probe_locked(QCIOMMU_KGSL_HW *hw) {
    if (hw->Initialized) return (BOOLEAN)(hw->Ready != 0);
#ifndef QCIOMMU8750_HOST_TEST
    if (!hw->Base) return 0;
#endif
    hw->Initialized = 1;
    hw->Ready       = 0;

    UINT32 idr0 = hw_read32(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, SMMU_GR0_IDR0);
    UINT32 idr1 = hw_read32(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, SMMU_GR0_IDR1);
    UINT32 idr2 = hw_read32(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, SMMU_GR0_IDR2);

    UINT32 pagesize = (idr1 & (1U << 31)) ? 0x10000U : 0x1000U;
    UINT32 numpage  = 1U << (((idr1 >> 28) & 7U) + 1U);
    UINT32 cb_space = numpage * pagesize;
    UINT32 num_cb   = idr1 & 0xFFU;
    UINT32 num_smr  = idr0 & 0xFFU;
    UINT32 oas      = (idr2 >> 4) & 0xFU;

    if (num_cb == 0U || num_cb > SM8750_KGSL_SMMU_MAX_CB ||
        num_smr == 0U || num_smr > SM8750_KGSL_SMMU_MAX_SMR ||
        cb_space == 0U || (cb_space + num_cb * pagesize) > SM8750_KGSL_SMMU_SPAN) {
        pagesize = 0x1000U;
        cb_space = 0x20000U;
        num_cb   = 25U;
        num_smr  = 32U;
    }
    if (oas == 0U || oas > 5U) oas = 5U;

    hw->PageSize        = pagesize;
    hw->CbSpaceOff      = cb_space;
    hw->NumCb           = num_cb;
    hw->NumSmr          = num_smr;
    hw->UsableSmrs      = (num_smr > 1U) ? (num_smr - 1U) : num_smr;
    hw->Oas             = oas;
    hw->HasVmid16       = ((idr2 & (1U << 15)) != 0U) ? 1 : 0;
    hw->AllowedCbMask   = 0U;
    hw->CbUsedMask      = 0U;
    hw->KgslCb0RefCount = 0U;

    UINT32 gr1_off = pagesize;
    for (UINT32 cb = 0; cb < num_cb && cb < 32U; cb++) {
        UINT32 cbar = hw_read32(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, gr1_off + SMMU_GR1_CBAR(cb));
        UINT32 type = (cbar >> 16) & 3U;
        UINT32 vmid = cbar & 0xFFU;
        if (type == 0U || type == 2U || (type == 1U && vmid == 0xFFU)) {
            hw->AllowedCbMask |= (1U << cb);
        }
    }
    if (hw->AllowedCbMask == 0U) {
        for (UINT32 cb = 0; cb < num_cb && cb < 32U; cb++) {
            if (cb == 2U) continue; /* Never claim TZ CPZ Secure CB 2 */
            UINT32 cbar = hw_read32(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, gr1_off + SMMU_GR1_CBAR(cb));
            if (((cbar >> 16) & 3U) != 3U) {
                hw->AllowedCbMask |= (1U << cb);
            }
        }
    }

    for (UINT32 s = 0; s < num_smr; s++) {
        UINT32 smr = hw_read32(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, SMMU_GR0_SMR(s));
        hw->SmrPreserved[s] = (s >= hw->UsableSmrs || (smr & (1U << 31)) != 0U) ? 1 : 0;
        hw->SmrOwnerCb[s]   = -1;
        hw->SmrSid[s]       = 0xFFFFU;
    }

    hw->Ready = 1;
    return 1;
}

/* ==================== Context Bank Programming (ZERO CB_ACTLR / sCR0 Writes!) ==================== */

static void program_cb_registers_raw(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base,
                                     UINT32 cb_space_off, UINT32 page_size, UINT32 oas,
                                     UINT32 cb, const QCIOMMU_CB_HW_CONFIG *cfg,
                                     UINT8 qtb_max_bits, BOOLEAN is_mdp_cb)
{
    UINT32 cb_off = cb_space_off + cb * page_size;
    UINT32 asid   = (tgt == QCIOMMU_TARGET_APPS_SMMU) ? ((cb + 1U) & 0xFFU) : ((cb + 1U) & 0xFFFFU);
    UINT32 tcr2   = (oas & 7U) | (1U << 4) | (7U << 15);

    UINT64 ttbr0_pa = cfg->Ttbr0 & 0x0000FFFFFFFFFFFFULL;
    UINT64 ttbr1_pa = cfg->Ttbr1 & 0x0000FFFFFFFFFFFFULL;

    UINT32 epd0 = (ttbr0_pa == 0ULL) ? 1U : 0U;
    UINT32 epd1 = (ttbr1_pa == 0ULL) ? 1U : 0U;
    UINT32 a1   = (epd0 != 0U && epd1 == 0U) ? 1U : 0U;

    UINT32 t0sz, t1sz;
    if (tgt == QCIOMMU_TARGET_APPS_SMMU) {
        UINT8 cap = qtb_max_bits ? qtb_max_bits : 32U;
        t0sz = (epd0 == 0U) ? hw_compute_txsz(cfg->InputSize0, cap, 32U) : 32U;
        t1sz = (epd1 == 0U) ? hw_compute_txsz(cfg->InputSize1, cap, 32U) : 32U;
    } else {
        t0sz = (epd0 == 0U && cfg->InputSize0 >= 25U && cfg->InputSize0 <= 48U) ? (64U - (UINT32)cfg->InputSize0) : 16U;
        t1sz = (epd1 == 0U && cfg->InputSize1 >= 25U && cfg->InputSize1 <= 48U) ? (64U - (UINT32)cfg->InputSize1) : 16U;
    }

    /* 4KB granule (TG0=0, TG1=2), WB-WA Inner-Shareable walks (dma-coherent on SM8750P) */
    UINT32 irgn = cfg->CoherentTableWalks ? 1U : 0U;
    UINT32 orgn = cfg->CoherentTableWalks ? 1U : 0U;
    UINT32 sh   = cfg->CoherentTableWalks ? 3U : 0U;
    UINT32 tcr  = t0sz
                | (epd0 << 7)
                | (irgn << 8)
                | (orgn << 10)
                | (sh   << 12)
                | (0U   << 14)
                | (t1sz << 16)
                | (a1   << 22)
                | (epd1 << 23)
                | (irgn << 24)
                | (orgn << 26)
                | (sh   << 28)
                | (2U   << 30);

    UINT64 ttbr0_reg = ttbr0_pa | ((UINT64)asid << 48);
    UINT64 ttbr1_reg = ttbr1_pa | ((UINT64)asid << 48);
    UINT32 ttbr0_lo  = (UINT32)(ttbr0_reg & 0xFFFFFFFFULL);
    UINT32 ttbr0_hi  = (UINT32)(ttbr0_reg >> 32);
    UINT32 ttbr1_lo  = (UINT32)(ttbr1_reg & 0xFFFFFFFFULL);
    UINT32 ttbr1_hi  = (UINT32)(ttbr1_reg >> 32);
    UINT32 mair0     = cfg->Mair0 ? cfg->Mair0 : QCIOMMU_ARM64_MAIR0_VALUE;
    UINT32 mair1     = cfg->Mair1 ? cfg->Mair1 : QCIOMMU_ARM64_MAIR1_VALUE;
    UINT32 sctlr     = cfg->TranslationEnabled ? SMMU_CB_SCTLR_ENABLE : 0U;

    UINT32 old_sctlr = hw_read32(tgt, base, cb_off + SMMU_CB_SCTLR);
    /* Glitch-free Display MdpCb fast path: never clear SCTLR.M=0 mid-scanout if registers match */
    if (is_mdp_cb && (old_sctlr & 1U) != 0U && cfg->TranslationEnabled) {
        if (hw_read32(tgt, base, cb_off + SMMU_CB_TTBR0_LO) == ttbr0_lo &&
            hw_read32(tgt, base, cb_off + SMMU_CB_TTBR0_HI) == ttbr0_hi &&
            hw_read32(tgt, base, cb_off + SMMU_CB_TTBR1_LO) == ttbr1_lo &&
            hw_read32(tgt, base, cb_off + SMMU_CB_TTBR1_HI) == ttbr1_hi &&
            hw_read32(tgt, base, cb_off + SMMU_CB_TCR)      == tcr      &&
            hw_read32(tgt, base, cb_off + SMMU_CB_TCR2)     == tcr2     &&
            hw_read32(tgt, base, cb_off + SMMU_CB_MAIR0)    == mair0    &&
            hw_read32(tgt, base, cb_off + SMMU_CB_MAIR1)    == mair1) {
            hw_write32(tgt, base, cb_off + SMMU_CB_FSR, 0xFFFFFFFFU);
            hw_flush_cb_all_raw(tgt, base, cb_space_off, page_size, cb, 1);
            if ((old_sctlr & SMMU_CB_SCTLR_ENABLE) != SMMU_CB_SCTLR_ENABLE) {
                hw_write32(tgt, base, cb_off + SMMU_CB_SCTLR, old_sctlr | SMMU_CB_SCTLR_ENABLE);
            }
            hw_dsb_sy();
            return;
        }
    }

    hw_write32(tgt, base, cb_off + SMMU_CB_SCTLR, old_sctlr & ~1U);
    hw_dsb_sy();

    hw_write32(tgt, base, cb_off + SMMU_CB_TCR2,     tcr2);
    hw_write32(tgt, base, cb_off + SMMU_CB_TCR,      tcr);
    hw_write32(tgt, base, cb_off + SMMU_CB_TTBR0_LO, ttbr0_lo);
    hw_write32(tgt, base, cb_off + SMMU_CB_TTBR0_HI, ttbr0_hi);
    hw_write32(tgt, base, cb_off + SMMU_CB_TTBR1_LO, ttbr1_lo);
    hw_write32(tgt, base, cb_off + SMMU_CB_TTBR1_HI, ttbr1_hi);
    hw_write32(tgt, base, cb_off + SMMU_CB_MAIR0,    mair0);
    hw_write32(tgt, base, cb_off + SMMU_CB_MAIR1,    mair1);

    hw_write32(tgt, base, cb_off + SMMU_CB_FSR, 0xFFFFFFFFU);
    hw_flush_cb_all_raw(tgt, base, cb_space_off, page_size, cb, (BOOLEAN)(is_mdp_cb || (tgt == QCIOMMU_TARGET_KGSL_SMMU && cb == 0U)));

    hw_write32(tgt, base, cb_off + SMMU_CB_SCTLR, sctlr);
    hw_dsb_sy();
}

static void program_gr1_and_cb(QCIOMMU_SMMU_TARGET tgt, volatile UINT8 *base,
                               UINT32 cb_space_off, UINT32 page_size, UINT32 oas,
                               BOOLEAN has_vmid16, KSPIN_LOCK *cb_lock,
                               UINT32 cb, const QCIOMMU_CB_HW_CONFIG *cfg,
                               UINT8 qtb_max_bits)
{
    UINT32 gr1_off = page_size;
    UINT32 cb_off  = cb_space_off + cb * page_size;
    UINT32 vmid    = cb + 1U;

    KIRQL irql = QcIommuSpinLockAcquire(cb_lock);

    hw_write32(tgt, base, cb_off + SMMU_CB_SCTLR, 0U);
    hw_dsb_sy();

    /* GR1 CBA2R (VA64=1) + CBAR (S1_TRANS_S2_BYPASS | MEMATTR=0xF | SHCFG=NSH | VMID) RMW */
    UINT32 old_cba2r = hw_read32(tgt, base, gr1_off + SMMU_GR1_CBA2R(cb));
    UINT32 cba2r = (old_cba2r & ~(has_vmid16 ? 0xFFFF0001U : 1U)) | 1U;
    if (has_vmid16) {
        cba2r |= ((vmid & 0xFFFFU) << 16);
    }
    hw_write32(tgt, base, gr1_off + SMMU_GR1_CBA2R(cb), cba2r);

    UINT32 old_cbar = hw_read32(tgt, base, gr1_off + SMMU_GR1_CBAR(cb));
    UINT32 cbar = (old_cbar & ~0x3F3FFU) | (1U << 16) | 0xF300U | (vmid & 0xFFU);
    hw_write32(tgt, base, gr1_off + SMMU_GR1_CBAR(cb), cbar);
    hw_dsb_sy();

    program_cb_registers_raw(tgt, base, cb_space_off, page_size, oas, cb, cfg, qtb_max_bits, 0);

    QcIommuSpinLockRelease(cb_lock, irql);
}

/* ==================== APPS_SMMU (0x15000000) CB 6..82 & SMR 6..126 Allocators ==================== */

static INT32 apps_alloc_hlos_cb_locked(QCIOMMU_APPS_HW *hw) {
    if (!hw->Ready) return -1;
    UINT32 cb_hi = (hw->NumCb - 1U < SM8750_APPS_SMMU_HLOS_CB_MAX) ? (hw->NumCb - 1U) : SM8750_APPS_SMMU_HLOS_CB_MAX;
    for (UINT32 cb = SM8750_APPS_SMMU_HLOS_CB_MIN; cb <= cb_hi; cb++) {
        if ((INT32)cb == hw->MdpCb) continue;
        if (!mask128_test(hw->AllowedCbMask, cb)) continue;
        if (mask128_test(hw->CbUsedMask, cb)) continue;
        UINT32 cb_off = hw->CbSpaceOff + cb * hw->PageSize;
        if ((hw_read32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, cb_off + SMMU_CB_SCTLR) & 1U) != 0U) continue;
        mask128_set(hw->CbUsedMask, cb);
        return (INT32)cb;
    }
    return -1;
}

static INT32 apps_bind_smr_locked(QCIOMMU_DEVICE_CTX *ctx, UINT16 sid, UINT16 mask, UINT32 cb) {
    QCIOMMU_APPS_HW *hw = &ctx->AppsHw;
    if (!hw->Ready || cb < SM8750_APPS_SMMU_HLOS_CB_MIN || cb > SM8750_APPS_SMMU_HLOS_CB_MAX || cb >= hw->NumCb) {
        return -1;
    }
    /* Strict 177-row VMID 0x03 enforcement at the hardware boundary! */
    if (!QcIommuIsSidAllowedHlos(QCIOMMU_TARGET_APPS_SMMU, sid, mask)) {
        QcIommuAtomicInc(&ctx->NonHlosRejectedHwCount);
        return -1;
    }

    INT32 reuse_slot = -1;
    INT32 first_free = -1;
    UINT8 dup_slots[SM8750_APPS_SMMU_MAX_SMR];
    UINT32 dup_count = 0U;
    UINT32 want_smr  = (1U << 31) | (((UINT32)mask & 0x7FFFU) << 16) | ((UINT32)sid & 0x7FFFU);

    /* Pass 1 (READ-ONLY): scan ALL 0..NumSmr-1 (including 128..131!) before ANY MMIO write! */
    for (UINT32 i = 0; i < hw->NumSmr; i++) {
        UINT32 cur = hw_read32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_SMR(i));
        if ((cur & (1U << 31)) != 0U) {
            UINT16 cur_id   = (UINT16)(cur & 0x7FFFU);
            UINT16 cur_mask = (UINT16)((cur >> 16) & 0x7FFFU);
            UINT16 comb     = (UINT16)(~(cur_mask | mask) & 0x7FFFU);
            if ((cur_id & comb) == (sid & comb)) {
                if (hw->SmrPreserved[i] || i >= hw->UsableSmrs) {
                    return -1; /* Preserved TZ/XBL SMR owns this StreamID — never cause SMCF! */
                }
                if (hw->SmrOwnerCb[i] >= 0 && hw->SmrOwnerCb[i] != (INT32)cb) {
                    return -1; /* Owned by another active CB — never steal another domain's SMR! */
                }
                if (reuse_slot < 0) {
                    reuse_slot = (INT32)i;
                } else {
                    dup_slots[dup_count++] = (UINT8)i;
                }
            }
        } else if (i < hw->UsableSmrs && !hw->SmrPreserved[i] && hw->SmrOwnerCb[i] < 0 && first_free < 0) {
            first_free = (INT32)i;
        }
    }

    INT32 slot = (reuse_slot >= 0) ? reuse_slot : first_free;
    if (slot < 0) return -1;

    /* Pass 2 (MUTATE): clear any duplicate SMRs owned by this CB only after full Pass 1 succeeded */
    for (UINT32 d = 0; d < dup_count; d++) {
        UINT32 di = (UINT32)dup_slots[d];
        hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_SMR(di), 0U);
        hw_dsb_sy();
        hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_S2CR(di), (1U << 16));
        hw_dsb_sy();
        hw->SmrOwnerCb[di] = -1;
    }

    if (reuse_slot >= 0 && hw->SmrOwnerCb[reuse_slot] == (INT32)cb &&
        hw_read32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_SMR((UINT32)reuse_slot)) == want_smr) {
        return reuse_slot;
    }

    UINT32 s2cr = (0U << 16) | (cb & 0xFFU);
    hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_SMR((UINT32)slot), 0U);
    hw_dsb_sy();
    hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_S2CR((UINT32)slot), s2cr);
    hw_dsb_sy();
    hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_SMR((UINT32)slot), want_smr);
    hw_dsb_sy();

    hw->SmrOwnerCb[slot] = (INT32)cb;
    return slot;
}

static void apps_unbind_domain_locked(QCIOMMU_APPS_HW *hw, QCIOMMU_DOMAIN *dom) {
    if (!hw->Ready) return;
    for (UINT32 k = 0; k < dom->SmrCount && k < QCIOMMU_DOM_MAX_SMRS; k++) {
        INT32 slot = dom->SmrSlots[k];
        if (slot >= 0 && (UINT32)slot < hw->UsableSmrs && !hw->SmrPreserved[slot] &&
            hw->SmrOwnerCb[slot] == dom->CbIndex) {
            hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_SMR((UINT32)slot), 0U);
            hw_dsb_sy();
            hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_S2CR((UINT32)slot), (1U << 16));
            hw_dsb_sy();
            hw->SmrOwnerCb[slot] = -1;
        }
        dom->SmrSlots[k] = -1;
    }
    dom->SmrCount = 0U;

    INT32 cb = dom->CbIndex;
    if (cb >= (INT32)SM8750_APPS_SMMU_HLOS_CB_MIN && cb <= (INT32)SM8750_APPS_SMMU_HLOS_CB_MAX &&
        (UINT32)cb < hw->NumCb && cb != hw->MdpCb) {
        UINT32 gr1_off = hw->PageSize;
        UINT32 cb_off  = hw->CbSpaceOff + (UINT32)cb * hw->PageSize;
        KIRQL irql = QcIommuSpinLockAcquire(&hw->CbLock[(UINT32)cb]);
        hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, cb_off + SMMU_CB_SCTLR, 0U);
        hw_flush_cb_all_raw(QCIOMMU_TARGET_APPS_SMMU, hw->Base, hw->CbSpaceOff, hw->PageSize, (UINT32)cb, 0);
        UINT32 old_cbar = hw_read32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, gr1_off + SMMU_GR1_CBAR((UINT32)cb));
        hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, gr1_off + SMMU_GR1_CBAR((UINT32)cb), (old_cbar & ~0xFFU) | 0xFFU);
        hw_dsb_sy();
        QcIommuSpinLockRelease(&hw->CbLock[(UINT32)cb], irql);
        mask128_clear(hw->CbUsedMask, (UINT32)cb);
    }
}

/* ==================== KGSL_SMMU (0x03DA0000) CB & SMR Allocators ==================== */

static INT32 kgsl_alloc_cb_locked(QCIOMMU_KGSL_HW *hw, INT32 pref_cb) {
    if (pref_cb >= 0 && (UINT32)pref_cb < hw->NumCb &&
        (hw->AllowedCbMask & (1U << (UINT32)pref_cb)) != 0U &&
        (hw->CbUsedMask & (1U << (UINT32)pref_cb)) == 0U) {
        hw->CbUsedMask |= (1U << (UINT32)pref_cb);
        return pref_cb;
    }
    UINT32 start = (pref_cb == 0) ? 0U : 1U;
    for (UINT32 cb = start; cb < hw->NumCb && cb < 32U; cb++) {
        if ((hw->AllowedCbMask & (1U << cb)) != 0U &&
            (hw->CbUsedMask & (1U << cb)) == 0U) {
            hw->CbUsedMask |= (1U << cb);
            return (INT32)cb;
        }
    }
    return -1;
}

static INT32 kgsl_bind_sid_locked(QCIOMMU_DEVICE_CTX *ctx, UINT16 sid, UINT32 cb) {
    QCIOMMU_KGSL_HW *hw = &ctx->KgslHw;
    if (!hw->Ready || cb >= hw->NumCb) return -1;
    /* Strict 177-row VMID 0x03 enforcement (blocks SID 2 VMID 0x0A & SID 3 VMID 0x26!) */
    if (!QcIommuIsSidAllowedHlos(QCIOMMU_TARGET_KGSL_SMMU, sid, 0U)) {
        QcIommuAtomicInc(&ctx->NonHlosRejectedHwCount);
        return -1;
    }

    INT32 slot = -1;
    INT32 first_free = -1;
    UINT8 dup_slots[SM8750_KGSL_SMMU_MAX_SMR];
    UINT32 dup_count = 0U;

    /* Pass 1 (READ-ONLY): scan ALL 0..NumSmr-1 for preserved/cross-CB conflicts before ANY MMIO write! */
    for (UINT32 i = 0; i < hw->NumSmr; i++) {
        UINT32 smr = hw_read32(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, SMMU_GR0_SMR(i));
        if ((smr & (1U << 31)) != 0U) {
            UINT16 cur_id   = (UINT16)(smr & 0x7FFFU);
            UINT16 cur_mask = (UINT16)((smr >> 16) & 0x7FFFU);
            if ((cur_id & ~cur_mask) == (sid & ~cur_mask)) {
                if (hw->SmrPreserved[i] || i >= hw->UsableSmrs) {
                    return -1;
                }
                if (hw->SmrOwnerCb[i] >= 0 && hw->SmrOwnerCb[i] != (INT32)cb) {
                    return -1; /* Owned by another active CB — never steal! */
                }
                if (slot < 0) {
                    slot = (INT32)i;
                } else {
                    dup_slots[dup_count++] = (UINT8)i;
                }
            }
        } else if (i < hw->UsableSmrs && !hw->SmrPreserved[i] && hw->SmrOwnerCb[i] < 0 && first_free < 0) {
            first_free = (INT32)i;
        }
    }
    if (slot < 0) slot = first_free;
    if (slot < 0) return -1;

    /* Pass 2 (MUTATE): clear any secondary duplicates only after Pass 1 succeeded */
    for (UINT32 d = 0; d < dup_count; d++) {
        UINT32 di = (UINT32)dup_slots[d];
        hw_write32(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, SMMU_GR0_SMR(di), 0U);
        hw_dsb_sy();
        hw_write32(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, SMMU_GR0_S2CR(di), (1U << 16));
        hw_dsb_sy();
        hw->SmrOwnerCb[di] = -1;
        hw->SmrSid[di]     = 0xFFFFU;
    }

    UINT32 s2cr = (0U << 16) | (cb & 0xFFU);
    UINT32 smr  = (1U << 31) | ((UINT32)sid & 0x7FFFU);
    hw_write32(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, SMMU_GR0_SMR((UINT32)slot), 0U);
    hw_dsb_sy();
    hw_write32(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, SMMU_GR0_S2CR((UINT32)slot), s2cr);
    hw_dsb_sy();
    hw_write32(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, SMMU_GR0_SMR((UINT32)slot), smr);
    hw_dsb_sy();

    hw->SmrOwnerCb[slot] = (INT32)cb;
    hw->SmrSid[slot]     = sid;
    return slot;
}

static void kgsl_release_cb_locked(QCIOMMU_KGSL_HW *hw, UINT32 cb, BOOLEAN shared_cb0) {
    if (cb == 0U && shared_cb0) {
        if (hw->KgslCb0RefCount > 0U) hw->KgslCb0RefCount--;
        if (hw->KgslCb0RefCount > 0U) return;
    }
    if (hw->Ready && cb < hw->NumCb) {
        UINT32 gr1_off = hw->PageSize;
        UINT32 cb_off  = hw->CbSpaceOff + cb * hw->PageSize;
        KIRQL irql = QcIommuSpinLockAcquire(&hw->CbLock[cb]);
        hw_write32(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, cb_off + SMMU_CB_SCTLR, 0U);
        hw_flush_cb_all_raw(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, hw->CbSpaceOff, hw->PageSize, cb, (cb == 0U));
        UINT32 old_cbar = hw_read32(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, gr1_off + SMMU_GR1_CBAR(cb));
        hw_write32(QCIOMMU_TARGET_KGSL_SMMU, hw->Base, gr1_off + SMMU_GR1_CBAR(cb), (old_cbar & ~0xFFU) | 0xFFU);
        hw_dsb_sy();
        QcIommuSpinLockRelease(&hw->CbLock[cb], irql);
    }
    if (cb < 32U) {
        hw->CbUsedMask &= ~(1U << cb);
    }
}

/* ==================== Public Hardware Backend Entry Points ==================== */

NTSTATUS QcIommuHwInit(QCIOMMU_DEVICE_CTX *Ctx) {
    if (!Ctx) return STATUS_INVALID_PARAMETER;

    QcIommuSpinLockInit(&Ctx->AppsHw.Lock);
    for (UINT32 i = 0; i < SM8750_APPS_SMMU_MAX_CB; i++) {
        QcIommuSpinLockInit(&Ctx->AppsHw.CbLock[i]);
    }
    QcIommuSpinLockInit(&Ctx->KgslHw.Lock);
    for (UINT32 i = 0; i < SM8750_KGSL_SMMU_MAX_CB; i++) {
        QcIommuSpinLockInit(&Ctx->KgslHw.CbLock[i]);
    }

    Ctx->AppsHw.MdpCb                = -1;
    Ctx->AppsHw.Qup1BypassCb         = -1;
    Ctx->AppsHw.Qup1BypassSmrSlots[0] = -1;
    Ctx->AppsHw.Qup1BypassSmrSlots[1] = -1;
    for (UINT32 i = 0; i < SM8750_APPS_SMMU_MAX_SMR; i++) Ctx->AppsHw.SmrOwnerCb[i] = -1;
    for (UINT32 i = 0; i < SM8750_KGSL_SMMU_MAX_SMR; i++) {
        Ctx->KgslHw.SmrOwnerCb[i] = -1;
        Ctx->KgslHw.SmrSid[i]     = 0xFFFFU;
    }

#ifndef QCIOMMU8750_HOST_TEST
    /* Map MMIO regions at PASSIVE_LEVEL; hardware reads are deferred lazily until first attach! */
    PHYSICAL_ADDRESS kpa;
    kpa.QuadPart = (LONGLONG)SM8750_KGSL_SMMU_PA;
    Ctx->KgslHw.Base = (volatile UINT8 *)MmMapIoSpaceEx(kpa, SM8750_KGSL_SMMU_SPAN, PAGE_READWRITE | PAGE_NOCACHE);
    if (!Ctx->KgslHw.Base) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    PHYSICAL_ADDRESS apa;
    apa.QuadPart = (LONGLONG)SM8750_APPS_SMMU_PA;
    Ctx->AppsHw.Base = (volatile UINT8 *)MmMapIoSpaceEx(apa, SM8750_APPS_SMMU_SPAN, PAGE_READWRITE | PAGE_NOCACHE);
    if (!Ctx->AppsHw.Base) {
        MmUnmapIoSpace((PVOID)Ctx->KgslHw.Base, SM8750_KGSL_SMMU_SPAN);
        Ctx->KgslHw.Base = NULL;
        return STATUS_INSUFFICIENT_RESOURCES;
    }
#endif
    return STATUS_SUCCESS;
}

/*
 * Provision a single shared CCA Hardware Stage-1 Bypass Context Bank (CB 6..82,
 * SCTLR = 0x0A9F00C0, exact Np05jHalIommuCore.c parity) + SMRs (6..126) for
 * $QUP1 VMID 0x03 HLOS DMA masters:
 *   - SID 0x00B6: gpi_dma1 @ 0x00A00000 (GPI1 / SynapticsTcmSpi GPII 0 HWOffload)
 *   - SID 0x00A3: qupv3_1_geni_se
 *
 * Idempotent: skips any SID already matched by a valid non-FAULT SMR, and leaves
 * programmed SMRs intact across driver reload/upgrade so live QUP1 DMA never hits
 * APPS_SMMU sGFSR=2 (USF).
 */
void QcIommuHwProvisionStaticBypass(QCIOMMU_DEVICE_CTX *Ctx) {
    if (!Ctx) return;

    static const UINT16 qup1_sids[2] = {
        SM8750_APPS_SMMU_QUP1_GPI_SID,
        SM8750_APPS_SMMU_QUP1_SE_SID
    };

    KIRQL irql = QcIommuSpinLockAcquire(&Ctx->AppsHw.Lock);
    QCIOMMU_APPS_HW *hw = &Ctx->AppsHw;
    if (!apps_smmu_probe_locked(hw)) {
        QcIommuSpinLockRelease(&Ctx->AppsHw.Lock, irql);
        return;
    }

    BOOLEAN need[2] = { 1, 1 };
    INT32 existing_slot[2] = { -1, -1 };
    for (UINT32 k = 0; k < 2U; k++) {
        UINT16 sid = qup1_sids[k];
        for (UINT32 i = 0; i < hw->NumSmr; i++) {
            UINT32 smr = hw_read32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_SMR(i));
            if ((smr & (1U << 31)) == 0U) continue;
            UINT16 cur_id   = (UINT16)(smr & 0x7FFFU);
            UINT16 cur_mask = (UINT16)((smr >> 16) & 0x7FFFU);
            if ((cur_id & ~cur_mask) == (sid & ~cur_mask)) {
                UINT32 s2cr = hw_read32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_S2CR(i));
                if (((s2cr >> 16) & 3U) != 2U) {
                    need[k] = 0; /* Already bound to a valid non-FAULT context/bypass */
                    existing_slot[k] = -1;
                    break;
                }
                /* Existing FAULT (S2CR.TYPE == 2) SMR matches this SID: NEVER allocate a second
                 * duplicate SMR (triggers sGFSR.SMCF -> TZ 700241)! Reprogram in-place ONLY if
                 * exact-match (cur_mask == 0) in HLOS-writable range 6..UsableSmrs-1 and unique. */
                if (existing_slot[k] < 0 &&
                    i >= SM8750_APPS_SMMU_HLOS_CB_MIN &&
                    i < hw->UsableSmrs &&
                    cur_mask == 0U) {
                    existing_slot[k] = (INT32)i;
                } else {
                    need[k] = 0; /* Protected/masked/multiple matching SMR — abort to prevent SMCF */
                    existing_slot[k] = -1;
                    break;
                }
            }
        }
    }

    if (!need[0] && !need[1]) {
        QcIommuSpinLockRelease(&Ctx->AppsHw.Lock, irql);
        return;
    }

    if (hw->Qup1BypassCb < 0) {
        INT32 cb = apps_alloc_hlos_cb_locked(hw);
        if (cb < 0) {
            QcIommuSpinLockRelease(&Ctx->AppsHw.Lock, irql);
            return;
        }
        hw->Qup1BypassCb = cb;
    }

    UINT32 cb      = (UINT32)hw->Qup1BypassCb;
    UINT32 gr1_off = hw->PageSize;
    UINT32 cb_off  = hw->CbSpaceOff + cb * hw->PageSize;

    KIRQL cb_irql = QcIommuSpinLockAcquire(&hw->CbLock[cb]);
    hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, cb_off + SMMU_CB_SCTLR, SMMU_CB_SCTLR_BYPASS_NON_CCA);
    hw_dsb_sy();

    UINT32 old_cba2r = hw_read32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, gr1_off + SMMU_GR1_CBA2R(cb));
    UINT32 cba2r = (old_cba2r & ~(hw->HasVmid16 ? 0xFFFF0001U : 1U)) | 1U; /* VA64=1, VMID16=0 */
    hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, gr1_off + SMMU_GR1_CBA2R(cb), cba2r);

    UINT32 old_cbar = hw_read32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, gr1_off + SMMU_GR1_CBAR(cb));
    UINT32 cbar = (old_cbar & ~0x0003F0FFU) | (1U << 16) | (0xFU << 12); /* TYPE=1 S1_CTX_S2_BYPASS, MEMATTR=0xF, VMID=0 */
    hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, gr1_off + SMMU_GR1_CBAR(cb), cbar);
    hw_dsb_sy();

    hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, cb_off + SMMU_CB_FSR, 0xFFFFFFFFU);
    hw_flush_cb_all_raw(QCIOMMU_TARGET_APPS_SMMU, hw->Base, hw->CbSpaceOff, hw->PageSize, cb, 0);

    hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, cb_off + SMMU_CB_SCTLR, SMMU_CB_SCTLR_BYPASS_CCA);
    hw_dsb_sy();
    QcIommuSpinLockRelease(&hw->CbLock[cb], cb_irql);

    for (UINT32 k = 0; k < 2U; k++) {
        if (!need[k]) continue;
        INT32 slot = existing_slot[k];
        if (slot < 0) {
            for (UINT32 i = SM8750_APPS_SMMU_HLOS_CB_MIN; i < hw->UsableSmrs; i++) {
                if (hw->SmrPreserved[i] || hw->SmrOwnerCb[i] >= 0) continue;
                UINT32 cur = hw_read32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_SMR(i));
                if ((cur & (1U << 31)) == 0U) {
                    slot = (INT32)i;
                    break;
                }
            }
        }
        if (slot < 0) continue;

        UINT32 s2cr = (0U << 16) | (cb & 0xFFU); /* TYPE=0 Translation Context -> CCA bypass CB */
        UINT32 smr  = (1U << 31) | ((UINT32)qup1_sids[k] & 0x7FFFU);
        hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_SMR((UINT32)slot), 0U);
        hw_dsb_sy();
        hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_S2CR((UINT32)slot), s2cr);
        hw_dsb_sy();
        hw_write32(QCIOMMU_TARGET_APPS_SMMU, hw->Base, SMMU_GR0_SMR((UINT32)slot), smr);
        hw_dsb_sy();

        hw->SmrOwnerCb[slot]      = (INT32)cb;
        hw->SmrPreserved[slot]    = 1;
        hw->Qup1BypassSmrSlots[k] = slot;
    }

    QcIommuSpinLockRelease(&Ctx->AppsHw.Lock, irql);
}

void QcIommuHwDeinit(QCIOMMU_DEVICE_CTX *Ctx) {
    if (!Ctx) return;
#ifndef QCIOMMU8750_HOST_TEST
    KIRQL irql1 = QcIommuSpinLockAcquire(&Ctx->KgslHw.Lock);
    volatile UINT8 *kbase = Ctx->KgslHw.Base;
    Ctx->KgslHw.Ready = 0;
    Ctx->KgslHw.Base  = NULL;
    QcIommuSpinLockRelease(&Ctx->KgslHw.Lock, irql1);
    for (UINT32 i = 0; i < SM8750_KGSL_SMMU_MAX_CB; i++) {
        KIRQL ci = QcIommuSpinLockAcquire(&Ctx->KgslHw.CbLock[i]);
        QcIommuSpinLockRelease(&Ctx->KgslHw.CbLock[i], ci);
    }
    if (kbase) MmUnmapIoSpace((PVOID)kbase, SM8750_KGSL_SMMU_SPAN);

    KIRQL irql2 = QcIommuSpinLockAcquire(&Ctx->AppsHw.Lock);
    volatile UINT8 *abase = Ctx->AppsHw.Base;
    Ctx->AppsHw.Ready = 0;
    Ctx->AppsHw.Base  = NULL;
    QcIommuSpinLockRelease(&Ctx->AppsHw.Lock, irql2);
    for (UINT32 i = 0; i < SM8750_APPS_SMMU_MAX_CB; i++) {
        KIRQL ci = QcIommuSpinLockAcquire(&Ctx->AppsHw.CbLock[i]);
        QcIommuSpinLockRelease(&Ctx->AppsHw.CbLock[i], ci);
    }
    if (abase) MmUnmapIoSpace((PVOID)abase, SM8750_APPS_SMMU_SPAN);
#else
    KIRQL irql1 = QcIommuSpinLockAcquire(&Ctx->KgslHw.Lock);
    Ctx->KgslHw.Ready = 0;
    QcIommuSpinLockRelease(&Ctx->KgslHw.Lock, irql1);
    for (UINT32 i = 0; i < SM8750_KGSL_SMMU_MAX_CB; i++) {
        KIRQL ci = QcIommuSpinLockAcquire(&Ctx->KgslHw.CbLock[i]);
        QcIommuSpinLockRelease(&Ctx->KgslHw.CbLock[i], ci);
    }
    KIRQL irql2 = QcIommuSpinLockAcquire(&Ctx->AppsHw.Lock);
    Ctx->AppsHw.Ready = 0;
    QcIommuSpinLockRelease(&Ctx->AppsHw.Lock, irql2);
    for (UINT32 i = 0; i < SM8750_APPS_SMMU_MAX_CB; i++) {
        KIRQL ci = QcIommuSpinLockAcquire(&Ctx->AppsHw.CbLock[i]);
        QcIommuSpinLockRelease(&Ctx->AppsHw.CbLock[i], ci);
    }
#endif
}

NTSTATUS QcIommuHwAttachAndConfigure(QCIOMMU_DOMAIN *Dom, const QCIOMMU_CB_HW_CONFIG *Cfg) {
    if (!Dom || !Dom->Profile || !Dom->ParentCtx || !Cfg) return STATUS_INVALID_PARAMETER;
    QCIOMMU_DEVICE_CTX *ctx = Dom->ParentCtx;
    const SM8750_ARID_PROFILE *prof = Dom->Profile;

    /* Non-HLOS CP/Secure or absent AV1E: software-only no-op (ZERO hardware writes!) */
    if (prof->BindKind == QCIOMMU_BIND_SW_NOOP_NON_HLOS ||
        (ctx->EnableMask & prof->EnableBit) == 0U) {
        Dom->HwCfg = *Cfg;
        Dom->HwConfigured = 1;
        QcIommuAtomicInc(&ctx->NonHlosNoopCount);
        return STATUS_SUCCESS;
    }

    if (prof->BindKind == QCIOMMU_BIND_APPS_MDP_HANDOFF) {
        KIRQL irql = QcIommuSpinLockAcquire(&ctx->AppsHw.Lock);
        if (!apps_smmu_probe_locked(&ctx->AppsHw) || ctx->AppsHw.MdpCb < 0) {
            QcIommuSpinLockRelease(&ctx->AppsHw.Lock, irql);
            return STATUS_SUCCESS; /* Safe fallback if XBL DisplayDxe CB absent */
        }
        UINT32 cb = (UINT32)ctx->AppsHw.MdpCb;
        Dom->CbIndex      = (INT32)cb;
        Dom->Asid         = (UINT16)((cb + 1U) & 0xFFU);
        Dom->HwCfg        = *Cfg;
        Dom->HwConfigured = 1;
        KIRQL cb_irql = QcIommuSpinLockAcquire(&ctx->AppsHw.CbLock[cb]);
        program_cb_registers_raw(QCIOMMU_TARGET_APPS_SMMU, ctx->AppsHw.Base,
                                 ctx->AppsHw.CbSpaceOff, ctx->AppsHw.PageSize, ctx->AppsHw.Oas,
                                 cb, Cfg, prof->MaxIovaBits, 1);
        QcIommuSpinLockRelease(&ctx->AppsHw.CbLock[cb], cb_irql);
        Dom->AttachedHw = 1;
        QcIommuSpinLockRelease(&ctx->AppsHw.Lock, irql);
        return STATUS_SUCCESS;
    }

    if (prof->BindKind == QCIOMMU_BIND_APPS_HLOS) {
        KIRQL irql = QcIommuSpinLockAcquire(&ctx->AppsHw.Lock);
        if (!apps_smmu_probe_locked(&ctx->AppsHw)) {
            QcIommuSpinLockRelease(&ctx->AppsHw.Lock, irql);
            return STATUS_UNSUCCESSFUL;
        }
        BOOLEAN fresh = (Dom->CbIndex < 0);
        if (fresh) {
            INT32 cb = apps_alloc_hlos_cb_locked(&ctx->AppsHw);
            if (cb < (INT32)SM8750_APPS_SMMU_HLOS_CB_MIN) {
                QcIommuSpinLockRelease(&ctx->AppsHw.Lock, irql);
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            Dom->CbIndex = cb;
        }
        UINT32 cb = (UINT32)Dom->CbIndex;
        Dom->Asid         = (UINT16)((cb + 1U) & 0xFFU);
        Dom->HwCfg        = *Cfg;
        Dom->HwConfigured = 1;

        /* Program GR1 + CB page on fresh alloc; re-program CB page only on dual-TTBR update */
        if (fresh) {
            program_gr1_and_cb(QCIOMMU_TARGET_APPS_SMMU, ctx->AppsHw.Base,
                               ctx->AppsHw.CbSpaceOff, ctx->AppsHw.PageSize, ctx->AppsHw.Oas,
                               ctx->AppsHw.HasVmid16, &ctx->AppsHw.CbLock[cb],
                               cb, Cfg, prof->MaxIovaBits);
        } else {
            KIRQL cbi = QcIommuSpinLockAcquire(&ctx->AppsHw.CbLock[cb]);
            program_cb_registers_raw(QCIOMMU_TARGET_APPS_SMMU, ctx->AppsHw.Base,
                                     ctx->AppsHw.CbSpaceOff, ctx->AppsHw.PageSize, ctx->AppsHw.Oas,
                                     cb, Cfg, prof->MaxIovaBits, 0);
            QcIommuSpinLockRelease(&ctx->AppsHw.CbLock[cb], cbi);
        }

        /* Bind all VMID 0x03 SMRs with atomic rollback on failure */
        if (Dom->SmrCount == 0U) {
            for (UINT32 k = 0; k < prof->NumSids && k < 5U; k++) {
                INT32 slot = apps_bind_smr_locked(ctx, prof->Sids[k].Sid, prof->Sids[k].Mask, cb);
                if (slot < 0 || Dom->SmrCount >= QCIOMMU_DOM_MAX_SMRS) {
                    apps_unbind_domain_locked(&ctx->AppsHw, Dom);
                    Dom->CbIndex    = -1;
                    Dom->Asid       = 0U;
                    Dom->AttachedHw = 0;
                    QcIommuSpinLockRelease(&ctx->AppsHw.Lock, irql);
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
                Dom->SmrSlots[Dom->SmrCount++] = slot;
            }
        }

        Dom->AttachedHw = 1;
        KIRQL cb_irql = QcIommuSpinLockAcquire(&ctx->AppsHw.CbLock[cb]);
        hw_flush_cb_all_raw(QCIOMMU_TARGET_APPS_SMMU, ctx->AppsHw.Base,
                            ctx->AppsHw.CbSpaceOff, ctx->AppsHw.PageSize, cb, 0);
        QcIommuSpinLockRelease(&ctx->AppsHw.CbLock[cb], cb_irql);
        QcIommuSpinLockRelease(&ctx->AppsHw.Lock, irql);
        return STATUS_SUCCESS;
    }

    if (prof->BindKind == QCIOMMU_BIND_KGSL_HLOS) {
        KIRQL irql = QcIommuSpinLockAcquire(&ctx->KgslHw.Lock);
        if (!kgsl_smmu_probe_locked(&ctx->KgslHw)) {
            QcIommuSpinLockRelease(&ctx->KgslHw.Lock, irql);
            return STATUS_UNSUCCESSFUL;
        }
        BOOLEAN fresh_kgsl = (Dom->CbIndex < 0);
        BOOLEAN newly_shared_cb0 = 0;
        if (fresh_kgsl) {
            if (prof->PreferredCb == 0 && (ctx->KgslHw.AllowedCbMask & 1U) != 0U &&
                (ctx->KgslHw.CbUsedMask & 1U) != 0U) {
                Dom->CbIndex       = 0;
                Dom->SharedKgslCb0 = 1;
                ctx->KgslHw.KgslCb0RefCount++;
                newly_shared_cb0   = 1;
            } else {
                INT32 cb = kgsl_alloc_cb_locked(&ctx->KgslHw, (INT32)prof->PreferredCb);
                if (cb < 0) {
                    QcIommuSpinLockRelease(&ctx->KgslHw.Lock, irql);
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
                Dom->CbIndex = cb;
                if (cb == 0) {
                    Dom->SharedKgslCb0 = 1;
                    ctx->KgslHw.KgslCb0RefCount = 1U;
                }
            }
        }
        UINT32 cb = (UINT32)Dom->CbIndex;
        Dom->Asid         = (UINT16)(cb + 1U);
        Dom->HwCfg        = *Cfg;
        Dom->HwConfigured = 1;

        if (!newly_shared_cb0) {
            if (fresh_kgsl) {
                program_gr1_and_cb(QCIOMMU_TARGET_KGSL_SMMU, ctx->KgslHw.Base,
                                   ctx->KgslHw.CbSpaceOff, ctx->KgslHw.PageSize, ctx->KgslHw.Oas,
                                   ctx->KgslHw.HasVmid16, &ctx->KgslHw.CbLock[cb],
                                   cb, Cfg, prof->MaxIovaBits);
            } else {
                KIRQL cbi = QcIommuSpinLockAcquire(&ctx->KgslHw.CbLock[cb]);
                program_cb_registers_raw(QCIOMMU_TARGET_KGSL_SMMU, ctx->KgslHw.Base,
                                         ctx->KgslHw.CbSpaceOff, ctx->KgslHw.PageSize, ctx->KgslHw.Oas,
                                         cb, Cfg, prof->MaxIovaBits, 0);
                QcIommuSpinLockRelease(&ctx->KgslHw.CbLock[cb], cbi);
            }
        }

        if (Dom->SmrCount == 0U) {
            for (UINT32 k = 0; k < prof->NumSids && k < 5U; k++) {
                INT32 slot = kgsl_bind_sid_locked(ctx, prof->Sids[k].Sid, cb);
                if (slot < 0) {
                    /* Roll back bound KGSL SMRs and release CB */
                    for (UINT32 r = 0; r < Dom->SmrCount; r++) {
                        INT32 rs = Dom->SmrSlots[r];
                        if (rs >= 0 && (UINT32)rs < ctx->KgslHw.UsableSmrs &&
                            !ctx->KgslHw.SmrPreserved[rs] &&
                            ctx->KgslHw.SmrOwnerCb[rs] == (INT32)cb) {
                            hw_write32(QCIOMMU_TARGET_KGSL_SMMU, ctx->KgslHw.Base, SMMU_GR0_SMR((UINT32)rs), 0U);
                            hw_dsb_sy();
                            hw_write32(QCIOMMU_TARGET_KGSL_SMMU, ctx->KgslHw.Base, SMMU_GR0_S2CR((UINT32)rs), (1U << 16));
                            hw_dsb_sy();
                            ctx->KgslHw.SmrOwnerCb[rs] = -1;
                            ctx->KgslHw.SmrSid[rs]     = 0xFFFFU;
                        }
                        Dom->SmrSlots[r] = -1;
                    }
                    Dom->SmrCount = 0U;
                    kgsl_release_cb_locked(&ctx->KgslHw, cb, Dom->SharedKgslCb0);
                    Dom->SharedKgslCb0 = 0;
                    Dom->CbIndex       = -1;
                    Dom->Asid          = 0U;
                    Dom->AttachedHw    = 0;
                    QcIommuSpinLockRelease(&ctx->KgslHw.Lock, irql);
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
                Dom->SmrSlots[Dom->SmrCount++] = slot;
            }
        }

        Dom->AttachedHw = 1;
        KIRQL cb_irql = QcIommuSpinLockAcquire(&ctx->KgslHw.CbLock[cb]);
        hw_flush_cb_all_raw(QCIOMMU_TARGET_KGSL_SMMU, ctx->KgslHw.Base,
                            ctx->KgslHw.CbSpaceOff, ctx->KgslHw.PageSize, cb, (cb == 0U));
        QcIommuSpinLockRelease(&ctx->KgslHw.CbLock[cb], cb_irql);
        QcIommuSpinLockRelease(&ctx->KgslHw.Lock, irql);
        return STATUS_SUCCESS;
    }

    return STATUS_SUCCESS;
}

NTSTATUS QcIommuHwReconfigure(QCIOMMU_DOMAIN *Dom, const QCIOMMU_CB_HW_CONFIG *Cfg) {
    if (!Dom || !Dom->Profile || !Dom->ParentCtx || !Cfg) return STATUS_INVALID_PARAMETER;
    INT32 cb_i = Dom->CbIndex;
    if (!Dom->AttachedHw || cb_i < 0) {
        return QcIommuHwAttachAndConfigure(Dom, Cfg);
    }
    QCIOMMU_DEVICE_CTX *ctx = Dom->ParentCtx;
    const SM8750_ARID_PROFILE *prof = Dom->Profile;
    UINT32 cb = (UINT32)cb_i;
    Dom->HwCfg = *Cfg;

    if (prof->BindKind == QCIOMMU_BIND_APPS_MDP_HANDOFF ||
        prof->BindKind == QCIOMMU_BIND_APPS_HLOS) {
        if (cb >= SM8750_APPS_SMMU_MAX_CB) return STATUS_UNSUCCESSFUL;
        BOOLEAN is_mdp = (prof->BindKind == QCIOMMU_BIND_APPS_MDP_HANDOFF) ? 1 : 0;
        KIRQL irql = QcIommuSpinLockAcquire(&ctx->AppsHw.CbLock[cb]);
        volatile UINT8 *base = ctx->AppsHw.Base;
        BOOLEAN ok = (ctx->AppsHw.Ready && cb < ctx->AppsHw.NumCb &&
                      Dom->AttachedHw && Dom->CbIndex == cb_i) ? 1 : 0;
#ifndef QCIOMMU8750_HOST_TEST
        if (!base) ok = 0;
#endif
        if (ok) {
            program_cb_registers_raw(QCIOMMU_TARGET_APPS_SMMU, base,
                                     ctx->AppsHw.CbSpaceOff, ctx->AppsHw.PageSize, ctx->AppsHw.Oas,
                                     cb, Cfg, prof->MaxIovaBits, is_mdp);
        }
        QcIommuSpinLockRelease(&ctx->AppsHw.CbLock[cb], irql);
        return ok ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
    }
    if (prof->BindKind == QCIOMMU_BIND_KGSL_HLOS) {
        if (cb >= SM8750_KGSL_SMMU_MAX_CB) return STATUS_UNSUCCESSFUL;
        KIRQL irql = QcIommuSpinLockAcquire(&ctx->KgslHw.CbLock[cb]);
        volatile UINT8 *base = ctx->KgslHw.Base;
        BOOLEAN ok = (ctx->KgslHw.Ready && cb < ctx->KgslHw.NumCb &&
                      Dom->AttachedHw && Dom->CbIndex == cb_i) ? 1 : 0;
#ifndef QCIOMMU8750_HOST_TEST
        if (!base) ok = 0;
#endif
        if (ok) {
            program_cb_registers_raw(QCIOMMU_TARGET_KGSL_SMMU, base,
                                     ctx->KgslHw.CbSpaceOff, ctx->KgslHw.PageSize, ctx->KgslHw.Oas,
                                     cb, Cfg, prof->MaxIovaBits, 0);
        }
        QcIommuSpinLockRelease(&ctx->KgslHw.CbLock[cb], irql);
        return ok ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
}

NTSTATUS QcIommuHwDetach(QCIOMMU_DOMAIN *Dom) {
    if (!Dom || !Dom->Profile || !Dom->ParentCtx) return STATUS_INVALID_PARAMETER;
    QCIOMMU_DEVICE_CTX *ctx = Dom->ParentCtx;
    const SM8750_ARID_PROFILE *prof = Dom->Profile;

    if (!Dom->AttachedHw || Dom->CbIndex < 0) return STATUS_SUCCESS;

    if (prof->BindKind == QCIOMMU_BIND_APPS_MDP_HANDOFF) {
        /* Never tear down XBL Display MdpCb SMR/S2CR; only flush TLB cleanly */
        QcIommuHwFlushDomain(Dom);
        return STATUS_SUCCESS;
    }

    if (prof->BindKind == QCIOMMU_BIND_APPS_HLOS) {
        KIRQL irql = QcIommuSpinLockAcquire(&ctx->AppsHw.Lock);
        if (!Dom->AttachedHw || Dom->CbIndex < 0) {
            QcIommuSpinLockRelease(&ctx->AppsHw.Lock, irql);
            return STATUS_SUCCESS;
        }
        Dom->AttachedHw = 0;
        apps_unbind_domain_locked(&ctx->AppsHw, Dom);
        Dom->CbIndex = -1;
        Dom->Asid    = 0U;
        QcIommuSpinLockRelease(&ctx->AppsHw.Lock, irql);
        return STATUS_SUCCESS;
    }

    if (prof->BindKind == QCIOMMU_BIND_KGSL_HLOS) {
        KIRQL irql = QcIommuSpinLockAcquire(&ctx->KgslHw.Lock);
        INT32 cb_i = Dom->CbIndex;
        if (!Dom->AttachedHw || cb_i < 0 || (UINT32)cb_i >= SM8750_KGSL_SMMU_MAX_CB) {
            QcIommuSpinLockRelease(&ctx->KgslHw.Lock, irql);
            return STATUS_SUCCESS;
        }
        UINT32 cb = (UINT32)cb_i;
        BOOLEAN last_cb0_user = !(cb == 0U && Dom->SharedKgslCb0 && ctx->KgslHw.KgslCb0RefCount > 1U);
        Dom->AttachedHw = 0;
        if (last_cb0_user && ctx->KgslHw.Ready) {
            for (UINT32 k = 0; k < Dom->SmrCount && k < QCIOMMU_DOM_MAX_SMRS; k++) {
                INT32 s = Dom->SmrSlots[k];
                if (s >= 0 && (UINT32)s < ctx->KgslHw.UsableSmrs &&
                    !ctx->KgslHw.SmrPreserved[s] &&
                    ctx->KgslHw.SmrOwnerCb[s] == cb_i) {
                    hw_write32(QCIOMMU_TARGET_KGSL_SMMU, ctx->KgslHw.Base, SMMU_GR0_SMR((UINT32)s), 0U);
                    hw_dsb_sy();
                    hw_write32(QCIOMMU_TARGET_KGSL_SMMU, ctx->KgslHw.Base, SMMU_GR0_S2CR((UINT32)s), (1U << 16));
                    hw_dsb_sy();
                    ctx->KgslHw.SmrOwnerCb[s] = -1;
                    ctx->KgslHw.SmrSid[s]     = 0xFFFFU;
                }
                Dom->SmrSlots[k] = -1;
            }
        } else {
            for (UINT32 k = 0; k < Dom->SmrCount && k < QCIOMMU_DOM_MAX_SMRS; k++) {
                Dom->SmrSlots[k] = -1;
            }
        }
        Dom->SmrCount = 0U;
        kgsl_release_cb_locked(&ctx->KgslHw, cb, Dom->SharedKgslCb0);
        Dom->SharedKgslCb0 = 0;
        Dom->CbIndex       = -1;
        Dom->Asid          = 0U;
        QcIommuSpinLockRelease(&ctx->KgslHw.Lock, irql);
        return STATUS_SUCCESS;
    }

    return STATUS_SUCCESS;
}

void QcIommuHwFlushDomain(QCIOMMU_DOMAIN *Dom) {
    if (!Dom || !Dom->Profile || !Dom->ParentCtx || !Dom->AttachedHw) return;
    INT32 cb_i = Dom->CbIndex;
    if (cb_i < 0) return;
    QCIOMMU_DEVICE_CTX *ctx = Dom->ParentCtx;
    UINT32 cb = (UINT32)cb_i;

    if (Dom->Profile->BindKind == QCIOMMU_BIND_APPS_MDP_HANDOFF ||
        Dom->Profile->BindKind == QCIOMMU_BIND_APPS_HLOS) {
        if (cb >= SM8750_APPS_SMMU_MAX_CB) return;
        KIRQL irql = QcIommuSpinLockAcquire(&ctx->AppsHw.CbLock[cb]);
        volatile UINT8 *base = ctx->AppsHw.Base;
        BOOLEAN ok = (ctx->AppsHw.Ready && cb < ctx->AppsHw.NumCb &&
                      Dom->AttachedHw && Dom->CbIndex == cb_i) ? 1 : 0;
#ifndef QCIOMMU8750_HOST_TEST
        if (!base) ok = 0;
#endif
        if (ok) {
            hw_flush_cb_asid_raw(QCIOMMU_TARGET_APPS_SMMU, base,
                                 ctx->AppsHw.CbSpaceOff, ctx->AppsHw.PageSize, cb,
                                 (BOOLEAN)(cb_i == ctx->AppsHw.MdpCb));
        }
        QcIommuSpinLockRelease(&ctx->AppsHw.CbLock[cb], irql);
        if (ok) QcIommuAtomicInc(&ctx->TlbFlushCount);
    } else if (Dom->Profile->BindKind == QCIOMMU_BIND_KGSL_HLOS) {
        if (cb >= SM8750_KGSL_SMMU_MAX_CB) return;
        KIRQL irql = QcIommuSpinLockAcquire(&ctx->KgslHw.CbLock[cb]);
        volatile UINT8 *base = ctx->KgslHw.Base;
        BOOLEAN ok = (ctx->KgslHw.Ready && cb < ctx->KgslHw.NumCb &&
                      Dom->AttachedHw && Dom->CbIndex == cb_i) ? 1 : 0;
#ifndef QCIOMMU8750_HOST_TEST
        if (!base) ok = 0;
#endif
        if (ok) {
            hw_flush_cb_asid_raw(QCIOMMU_TARGET_KGSL_SMMU, base,
                                 ctx->KgslHw.CbSpaceOff, ctx->KgslHw.PageSize, cb, (cb == 0U));
        }
        QcIommuSpinLockRelease(&ctx->KgslHw.CbLock[cb], irql);
        if (ok) QcIommuAtomicInc(&ctx->TlbFlushCount);
    }
}

void QcIommuHwFlushDomainVaList(QCIOMMU_DOMAIN *Dom, BOOLEAN LastLevel, UINT32 Count, const UINT64 *VaList) {
    if (!Dom || !Dom->Profile || !Dom->ParentCtx || !Dom->AttachedHw) return;
    if (!VaList || Count == 0U || Count > QCIOMMU_TLB_VA_FLUSH_MAX) {
        QcIommuHwFlushDomain(Dom);
        return;
    }
    INT32 cb_i = Dom->CbIndex;
    if (cb_i < 0) return;
    QCIOMMU_DEVICE_CTX *ctx = Dom->ParentCtx;
    UINT32 cb = (UINT32)cb_i;

    if (Dom->Profile->BindKind == QCIOMMU_BIND_APPS_MDP_HANDOFF ||
        Dom->Profile->BindKind == QCIOMMU_BIND_APPS_HLOS) {
        if (cb >= SM8750_APPS_SMMU_MAX_CB) return;
        KIRQL irql = QcIommuSpinLockAcquire(&ctx->AppsHw.CbLock[cb]);
        volatile UINT8 *base = ctx->AppsHw.Base;
        BOOLEAN ok = (ctx->AppsHw.Ready && cb < ctx->AppsHw.NumCb &&
                      Dom->AttachedHw && Dom->CbIndex == cb_i) ? 1 : 0;
#ifndef QCIOMMU8750_HOST_TEST
        if (!base) ok = 0;
#endif
        if (ok) {
            UINT32 cb_off = ctx->AppsHw.CbSpaceOff + cb * ctx->AppsHw.PageSize;
            UINT16 asid   = Dom->Asid ? Dom->Asid : (UINT16)((cb + 1U) & 0xFFU);
            BOOLEAN all_asid = (cb_i == ctx->AppsHw.MdpCb) ? 1 : 0;
            hw_flush_cb_va_list_raw(QCIOMMU_TARGET_APPS_SMMU, base,
                                    cb_off, asid, all_asid, LastLevel, Count, VaList);
        }
        QcIommuSpinLockRelease(&ctx->AppsHw.CbLock[cb], irql);
        if (ok) QcIommuAtomicInc(&ctx->TlbFlushVaCount);
    } else if (Dom->Profile->BindKind == QCIOMMU_BIND_KGSL_HLOS) {
        if (cb >= SM8750_KGSL_SMMU_MAX_CB) return;
        KIRQL irql = QcIommuSpinLockAcquire(&ctx->KgslHw.CbLock[cb]);
        volatile UINT8 *base = ctx->KgslHw.Base;
        BOOLEAN ok = (ctx->KgslHw.Ready && cb < ctx->KgslHw.NumCb &&
                      Dom->AttachedHw && Dom->CbIndex == cb_i) ? 1 : 0;
#ifndef QCIOMMU8750_HOST_TEST
        if (!base) ok = 0;
#endif
        if (ok) {
            UINT32 cb_off = ctx->KgslHw.CbSpaceOff + cb * ctx->KgslHw.PageSize;
            UINT16 asid   = Dom->Asid ? Dom->Asid : (UINT16)(cb + 1U);
            BOOLEAN all_asid = (cb == 0U) ? 1 : 0;
            hw_flush_cb_va_list_raw(QCIOMMU_TARGET_KGSL_SMMU, base,
                                    cb_off, asid, all_asid, LastLevel, Count, VaList);
        }
        QcIommuSpinLockRelease(&ctx->KgslHw.CbLock[cb], irql);
        if (ok) QcIommuAtomicInc(&ctx->TlbFlushVaCount);
    }
}

void QcIommuHwFlushDomainVaRange(QCIOMMU_DOMAIN *Dom, BOOLEAN LastLevel, UINT64 BaseVa, UINT32 PageCount) {
    if (!Dom || !Dom->Profile || !Dom->ParentCtx || !Dom->AttachedHw) return;
    if (PageCount == 0U || PageCount > QCIOMMU_TLB_VA_FLUSH_MAX) {
        QcIommuHwFlushDomain(Dom);
        return;
    }
    INT32 cb_i = Dom->CbIndex;
    if (cb_i < 0) return;
    QCIOMMU_DEVICE_CTX *ctx = Dom->ParentCtx;
    UINT32 cb = (UINT32)cb_i;

    if (Dom->Profile->BindKind == QCIOMMU_BIND_APPS_MDP_HANDOFF ||
        Dom->Profile->BindKind == QCIOMMU_BIND_APPS_HLOS) {
        if (cb >= SM8750_APPS_SMMU_MAX_CB) return;
        KIRQL irql = QcIommuSpinLockAcquire(&ctx->AppsHw.CbLock[cb]);
        volatile UINT8 *base = ctx->AppsHw.Base;
        BOOLEAN ok = (ctx->AppsHw.Ready && cb < ctx->AppsHw.NumCb &&
                      Dom->AttachedHw && Dom->CbIndex == cb_i) ? 1 : 0;
#ifndef QCIOMMU8750_HOST_TEST
        if (!base) ok = 0;
#endif
        if (ok) {
            UINT32 cb_off = ctx->AppsHw.CbSpaceOff + cb * ctx->AppsHw.PageSize;
            UINT16 asid   = Dom->Asid ? Dom->Asid : (UINT16)((cb + 1U) & 0xFFU);
            BOOLEAN all_asid = (cb_i == ctx->AppsHw.MdpCb) ? 1 : 0;
            hw_flush_cb_va_range_raw(QCIOMMU_TARGET_APPS_SMMU, base,
                                     cb_off, asid, all_asid, LastLevel, BaseVa, PageCount);
        }
        QcIommuSpinLockRelease(&ctx->AppsHw.CbLock[cb], irql);
        if (ok) QcIommuAtomicInc(&ctx->TlbFlushVaCount);
    } else if (Dom->Profile->BindKind == QCIOMMU_BIND_KGSL_HLOS) {
        if (cb >= SM8750_KGSL_SMMU_MAX_CB) return;
        KIRQL irql = QcIommuSpinLockAcquire(&ctx->KgslHw.CbLock[cb]);
        volatile UINT8 *base = ctx->KgslHw.Base;
        BOOLEAN ok = (ctx->KgslHw.Ready && cb < ctx->KgslHw.NumCb &&
                      Dom->AttachedHw && Dom->CbIndex == cb_i) ? 1 : 0;
#ifndef QCIOMMU8750_HOST_TEST
        if (!base) ok = 0;
#endif
        if (ok) {
            UINT32 cb_off = ctx->KgslHw.CbSpaceOff + cb * ctx->KgslHw.PageSize;
            UINT16 asid   = Dom->Asid ? Dom->Asid : (UINT16)(cb + 1U);
            BOOLEAN all_asid = (cb == 0U) ? 1 : 0;
            hw_flush_cb_va_range_raw(QCIOMMU_TARGET_KGSL_SMMU, base,
                                     cb_off, asid, all_asid, LastLevel, BaseVa, PageCount);
        }
        QcIommuSpinLockRelease(&ctx->KgslHw.CbLock[cb], irql);
        if (ok) QcIommuAtomicInc(&ctx->TlbFlushVaCount);
    }
}

void QcIommuHwClearFault(QCIOMMU_DOMAIN *Dom) {
    if (!Dom || !Dom->Profile || !Dom->ParentCtx || !Dom->AttachedHw) return;
    INT32 cb_i = Dom->CbIndex;
    if (cb_i < 0) return;
    QCIOMMU_DEVICE_CTX *ctx = Dom->ParentCtx;
    UINT32 cb = (UINT32)cb_i;
    if (Dom->Profile->BindKind == QCIOMMU_BIND_APPS_MDP_HANDOFF ||
        Dom->Profile->BindKind == QCIOMMU_BIND_APPS_HLOS) {
        if (cb >= SM8750_APPS_SMMU_MAX_CB) return;
        KIRQL irql = QcIommuSpinLockAcquire(&ctx->AppsHw.CbLock[cb]);
        volatile UINT8 *base = ctx->AppsHw.Base;
        BOOLEAN ok = (ctx->AppsHw.Ready && cb < ctx->AppsHw.NumCb &&
                      Dom->AttachedHw && Dom->CbIndex == cb_i) ? 1 : 0;
#ifndef QCIOMMU8750_HOST_TEST
        if (!base) ok = 0;
#endif
        if (ok) {
            UINT32 cb_off = ctx->AppsHw.CbSpaceOff + cb * ctx->AppsHw.PageSize;
            hw_write32(QCIOMMU_TARGET_APPS_SMMU, base, cb_off + SMMU_CB_FSR, 0xFFFFFFFFU);
            hw_dsb_sy();
        }
        QcIommuSpinLockRelease(&ctx->AppsHw.CbLock[cb], irql);
    } else if (Dom->Profile->BindKind == QCIOMMU_BIND_KGSL_HLOS) {
        if (cb >= SM8750_KGSL_SMMU_MAX_CB) return;
        KIRQL irql = QcIommuSpinLockAcquire(&ctx->KgslHw.CbLock[cb]);
        volatile UINT8 *base = ctx->KgslHw.Base;
        BOOLEAN ok = (ctx->KgslHw.Ready && cb < ctx->KgslHw.NumCb &&
                      Dom->AttachedHw && Dom->CbIndex == cb_i) ? 1 : 0;
#ifndef QCIOMMU8750_HOST_TEST
        if (!base) ok = 0;
#endif
        if (ok) {
            UINT32 cb_off = ctx->KgslHw.CbSpaceOff + cb * ctx->KgslHw.PageSize;
            hw_write32(QCIOMMU_TARGET_KGSL_SMMU, base, cb_off + SMMU_CB_FSR, 0xFFFFFFFFU);
            hw_dsb_sy();
        }
        QcIommuSpinLockRelease(&ctx->KgslHw.CbLock[cb], irql);
    }
}

NTSTATUS QcIommuHwReadFaultInfo(QCIOMMU_DOMAIN *Dom, PSMMU_FAULT_INFO OutInfo) {
    if (!Dom || !Dom->Profile || !Dom->ParentCtx || !OutInfo) return STATUS_INVALID_PARAMETER;
    INT32 cb_i = Dom->CbIndex;
    if (!Dom->AttachedHw || cb_i < 0) return STATUS_NOT_SUPPORTED;
    QCIOMMU_DEVICE_CTX *ctx = Dom->ParentCtx;
    UINT32 cb = (UINT32)cb_i;

    QCIOMMU_SMMU_TARGET tgt;
    volatile UINT8 *base = NULL;
    UINT32 cb_off = 0U, gr1_off = 0U;
    KSPIN_LOCK *lock = NULL;
    BOOLEAN ok = 0;

    if (Dom->Profile->BindKind == QCIOMMU_BIND_APPS_MDP_HANDOFF ||
        Dom->Profile->BindKind == QCIOMMU_BIND_APPS_HLOS) {
        if (cb >= SM8750_APPS_SMMU_MAX_CB) return STATUS_NOT_SUPPORTED;
        tgt  = QCIOMMU_TARGET_APPS_SMMU;
        lock = &ctx->AppsHw.CbLock[cb];
        KIRQL irql = QcIommuSpinLockAcquire(lock);
        base = ctx->AppsHw.Base;
        ok = (ctx->AppsHw.Ready && cb < ctx->AppsHw.NumCb &&
              Dom->AttachedHw && Dom->CbIndex == cb_i) ? 1 : 0;
#ifndef QCIOMMU8750_HOST_TEST
        if (!base) ok = 0;
#endif
        if (ok) {
            gr1_off = ctx->AppsHw.PageSize;
            cb_off  = ctx->AppsHw.CbSpaceOff + cb * ctx->AppsHw.PageSize;
            OutInfo->FsrRaw       = hw_read32(tgt, base, cb_off + SMMU_CB_FSR);
            OutInfo->FaultAddrReg = (UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_FAR_LO)
                                  | ((UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_FAR_HI) << 32);
            OutInfo->Cbfrsynra    = hw_read32(tgt, base, gr1_off + SMMU_GR1_CBFRSYNRA(cb));
            OutInfo->fsynr0       = hw_read32(tgt, base, cb_off + SMMU_CB_FSYNR0);
            OutInfo->fsynr1       = hw_read32(tgt, base, cb_off + SMMU_CB_FSYNR1);
            OutInfo->ACTLR        = hw_read32(tgt, base, cb_off + SMMU_CB_ACTLR);
            OutInfo->SCTLR        = hw_read32(tgt, base, cb_off + SMMU_CB_SCTLR);
            OutInfo->ttbr0        = (UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_TTBR0_LO)
                                  | ((UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_TTBR0_HI) << 32);
            OutInfo->ttbr1        = (UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_TTBR1_LO)
                                  | ((UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_TTBR1_HI) << 32);
            OutInfo->PAR          = (UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_PAR_LO)
                                  | ((UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_PAR_HI) << 32);
            OutInfo->reserved1    = (UINT64)cb;
            OutInfo->reserved2    = (UINT64)Dom->Profile->AridBase;
        }
        QcIommuSpinLockRelease(lock, irql);
        return ok ? STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
    } else if (Dom->Profile->BindKind == QCIOMMU_BIND_KGSL_HLOS) {
        if (cb >= SM8750_KGSL_SMMU_MAX_CB) return STATUS_NOT_SUPPORTED;
        tgt  = QCIOMMU_TARGET_KGSL_SMMU;
        lock = &ctx->KgslHw.CbLock[cb];
        KIRQL irql = QcIommuSpinLockAcquire(lock);
        base = ctx->KgslHw.Base;
        ok = (ctx->KgslHw.Ready && cb < ctx->KgslHw.NumCb &&
              Dom->AttachedHw && Dom->CbIndex == cb_i) ? 1 : 0;
#ifndef QCIOMMU8750_HOST_TEST
        if (!base) ok = 0;
#endif
        if (ok) {
            gr1_off = ctx->KgslHw.PageSize;
            cb_off  = ctx->KgslHw.CbSpaceOff + cb * ctx->KgslHw.PageSize;
            OutInfo->FsrRaw       = hw_read32(tgt, base, cb_off + SMMU_CB_FSR);
            OutInfo->FaultAddrReg = (UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_FAR_LO)
                                  | ((UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_FAR_HI) << 32);
            OutInfo->Cbfrsynra    = hw_read32(tgt, base, gr1_off + SMMU_GR1_CBFRSYNRA(cb));
            OutInfo->fsynr0       = hw_read32(tgt, base, cb_off + SMMU_CB_FSYNR0);
            OutInfo->fsynr1       = hw_read32(tgt, base, cb_off + SMMU_CB_FSYNR1);
            OutInfo->ACTLR        = hw_read32(tgt, base, cb_off + SMMU_CB_ACTLR);
            OutInfo->SCTLR        = hw_read32(tgt, base, cb_off + SMMU_CB_SCTLR);
            OutInfo->ttbr0        = (UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_TTBR0_LO)
                                  | ((UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_TTBR0_HI) << 32);
            OutInfo->ttbr1        = (UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_TTBR1_LO)
                                  | ((UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_TTBR1_HI) << 32);
            OutInfo->PAR          = (UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_PAR_LO)
                                  | ((UINT64)hw_read32(tgt, base, cb_off + SMMU_CB_PAR_HI) << 32);
            OutInfo->reserved1    = (UINT64)cb;
            OutInfo->reserved2    = (UINT64)Dom->Profile->AridBase;
        }
        QcIommuSpinLockRelease(lock, irql);
        return ok ? STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
    }

    return STATUS_NOT_SUPPORTED;
}

void QcIommuHwFillStats(QCIOMMU_DEVICE_CTX *Ctx, PQCIOMMU8750_STATS Stats) {
    if (!Ctx || !Stats) return;
    Stats->StructVersion          = 1U;
    Stats->DriverVersionPacked    = 0x01000006U;
    Stats->EnableMask             = Ctx->EnableMask;
    Stats->Flags                  = (Ctx->AppsHw.Ready ? 1U : 0U)
                                  | (Ctx->KgslHw.Ready ? 2U : 0U)
                                  | (Ctx->IoCoherentPtw ? 4U : 0U)
                                  | (Ctx->EnableGuardPages ? 8U : 0U);
    Stats->TableTotalRows         = SM8750_HYP_TABLE_ROW_COUNT;
    Stats->TableAppsHlosRows      = 100U;
    Stats->TableAppsNonHlosRows   = 70U;
    Stats->TableKgslHlosRows      = 5U;
    Stats->TableKgslNonHlosRows   = 2U;
    Stats->AppsMdpCb              = Ctx->AppsHw.MdpCb;
    Stats->AppsNumCb              = Ctx->AppsHw.NumCb;
    Stats->AppsNumSmr             = Ctx->AppsHw.NumSmr;
    Stats->AppsCbUsedLo           = (UINT32)(Ctx->AppsHw.CbUsedMask[0] & 0xFFFFFFFFULL);
    Stats->AppsCbUsedMid          = (UINT32)(Ctx->AppsHw.CbUsedMask[0] >> 32);
    Stats->AppsCbUsedHi           = (UINT32)(Ctx->AppsHw.CbUsedMask[1] & 0xFFFFFFFFULL);

    UINT32 bound_smrs = 0U;
    for (UINT32 i = 0; i < SM8750_APPS_SMMU_MAX_SMR; i++) {
        if (Ctx->AppsHw.SmrOwnerCb[i] >= 0) bound_smrs++;
    }
    Stats->AppsSmrBoundCount      = bound_smrs;
    Stats->KgslNumCb              = Ctx->KgslHw.NumCb;
    Stats->KgslNumSmr             = Ctx->KgslHw.NumSmr;
    Stats->KgslCbUsedMask         = Ctx->KgslHw.CbUsedMask;
    Stats->KgslCb0RefCount        = Ctx->KgslHw.KgslCb0RefCount;
    Stats->ActiveVcmCount         = (UINT32)Ctx->ActiveVcmCount;
    Stats->ActiveAvcmCount        = (UINT32)Ctx->ActiveAvcmCount;
    Stats->ActiveResCount         = (UINT32)Ctx->ActiveResCount;
    Stats->ActiveBoundCount       = (UINT32)Ctx->ActiveBoundCount;
    Stats->ActivePtCount          = (UINT32)Ctx->ActivePtCount;
    Stats->NonHlosNoopCount       = (UINT32)Ctx->NonHlosNoopCount;
    Stats->NonHlosRejectedHwCount = (UINT32)Ctx->NonHlosRejectedHwCount;
    Stats->TlbFlushCount          = (UINT32)Ctx->TlbFlushCount;
    Stats->TlbFlushVaCount        = (UINT32)Ctx->TlbFlushVaCount;
}
