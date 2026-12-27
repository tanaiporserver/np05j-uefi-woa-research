/*
 * qciommu8750_internal.h — Internal Driver, MMU-500 Hardware, ARMv8L PageTable, & VCM Structures
 */
#pragma once

#include "qciommu8750_abi.h"
#include "qciommu8750_sm8750_table.h"

#ifdef QCIOMMU8750_HOST_TEST
typedef int KSPIN_LOCK;
typedef int KIRQL;
typedef struct _QCIOMMU_HOST_MMIO_OPS {
    UINT32 (*Read32)(QCIOMMU_SMMU_TARGET Target, UINT32 Off);
    void   (*Write32)(QCIOMMU_SMMU_TARGET Target, UINT32 Off, UINT32 Val);
    void   (*Write64)(QCIOMMU_SMMU_TARGET Target, UINT32 Off, UINT64 Val);
} QCIOMMU_HOST_MMIO_OPS;
extern const QCIOMMU_HOST_MMIO_OPS *g_QcIommuHostMmio;
#endif

#define QCIOMMU_POOL_TAG         0x30374D49U /* 'IM70' */
#define QCIOMMU_DOM_MAX_SMRS     16U
#define QCIOMMU_MAX_BOUND_CBS    16U
#define QCIOMMU_PT_HASH_BUCKETS  64U
#define QCIOMMU_PTE_CONTIG_BIT   (1ULL << 52) /* ARMv8L 4KB L3 16-entry (64 KiB) Contiguous hint */
#define QCIOMMU_TLB_VA_FLUSH_MAX 256U         /* Per-VA TLBIVAAL/TLBIVAL threshold before TLBIASID */

/* Hardware Context Bank configuration passed from PT/VCM layer to MMU-500 hardware engine */
typedef struct _QCIOMMU_CB_HW_CONFIG {
    UINT64  Ttbr0;
    UINT64  Ttbr1;
    UINT32  Mair0;
    UINT32  Mair1;
    UINT8   InputSize0;
    UINT8   InputSize1;
    BOOLEAN CoherentTableWalks;
    BOOLEAN TranslationEnabled;
} QCIOMMU_CB_HW_CONFIG;

/* Forward declarations */
typedef struct _QCIOMMU_DOMAIN      QCIOMMU_DOMAIN;
typedef struct _QCIOMMU_PAGETABLE   QCIOMMU_PAGETABLE;
typedef struct _QCIOMMU_VCM         QCIOMMU_VCM;
typedef struct _QCIOMMU_AVCM        QCIOMMU_AVCM;
typedef struct _QCIOMMU_BOUND       QCIOMMU_BOUND;
typedef struct _QCIOMMU_RES         QCIOMMU_RES;
typedef struct _QCIOMMU_VIRTMEM_BLK QCIOMMU_VIRTMEM_BLK;
typedef struct _QCIOMMU_DEVICE_CTX  QCIOMMU_DEVICE_CTX;

/* Hardware domain state bound to a single SM8750_ARID_PROFILE */
struct _QCIOMMU_DOMAIN {
    UINT32                      Magic;
    const SM8750_ARID_PROFILE  *Profile;
    QCIOMMU_DEVICE_CTX         *ParentCtx;
    PDEVICE_OBJECT              ClientPdo;

    /* Bound ARMv8L page tables (TTBR0 Low + TTBR1 High) */
    QCIOMMU_PAGETABLE          *LowPt;
    QCIOMMU_PAGETABLE          *HighPt;
    SMMU_DOMAIN_STATUS          Status;

    /* Native SM8750P MMU-500 hardware binding */
    volatile INT32              CbIndex;         /* -1 if unbound or SW-only */
    volatile UINT16             Asid;
    volatile BOOLEAN            AttachedHw;
    BOOLEAN                     SharedKgslCb0;
    BOOLEAN                     HwConfigured;
    UINT32                      SmrCount;
    INT32                       SmrSlots[QCIOMMU_DOM_MAX_SMRS];
    QCIOMMU_CB_HW_CONFIG        HwCfg;

    KSPIN_LOCK                  Lock;
};

/* ARMv8L 4KB Page Table Node (L0/L1/L2/L3 4KB physical page) */
typedef struct _QCIOMMU_PT_PAGE {
    UINT64                  *Va;
    UINT64                   Pa;
    UINT32                   RefCount; /* number of valid entries or reservations */
    struct _QCIOMMU_PT_PAGE *Children[512]; /* shadow child VA pointers for O(1) walk & clean teardown */
} QCIOMMU_PT_PAGE;

/* ARMv8L Multi-Level PageTable Object */
struct _QCIOMMU_PAGETABLE {
    UINT32              Magic;
    UINT64              StartAddr;
    UINT64              Length;
    SMMU_PAGETABLE_RANGE PtRange;       /* SMMU_PT_LOW_RANGE or SMMU_PT_HIGH_RANGE */
    UINT8               InputSize;      /* 25..48 */
    UINT8               TopLevel;       /* 0 (4-lvl), 1 (3-lvl), 2 (2-lvl) */
    UINT8               NumLevels;      /* 4, 3, or 2 */
    BOOLEAN             CachePts;
    BOOLEAN             IoCoherentPtw;
    QCIOMMU_PT_PAGE    *RootPage;

    /* Bound domains for automatic TLB broadcast flush */
    QCIOMMU_DOMAIN     *BoundDomains[QCIOMMU_MAX_BOUND_CBS];
    UINT32              BoundCount;

    KSPIN_LOCK          Lock;
    QCIOMMU_DEVICE_CTX *ParentCtx;
};

/* Doubly-linked Virtual Memory Interval Block (matches qciommu8480 DVIRTMEM) */
typedef enum _QCIOMMU_VM_BLK_STATUS {
    QCIOMMU_VM_FREE      = 0,
    QCIOMMU_VM_RESERVED  = 1,
    QCIOMMU_VM_COMMITTED = 2
} QCIOMMU_VM_BLK_STATUS;

struct _QCIOMMU_VIRTMEM_BLK {
    UINT64                      VirtAddr;
    UINT64                      Size;
    QCIOMMU_VM_BLK_STATUS       Status;
    BOOLEAN                     IsBound;
    QCIOMMU_RES                *Res;
    struct _QCIOMMU_VIRTMEM_BLK *Next;
    struct _QCIOMMU_VIRTMEM_BLK *Prev;
};

/* Virtual Contiguous Memory (matches qciommu8480 DVCMTYPE) */
struct _QCIOMMU_VCM {
    UINT32                VcmBarker;       /* QCIOMMU_VCM_BARKER = 0x01020304 */
    QCIOMMU_VIRTMEM_BLK  *VirtMemHead;
    UINT32                AssocStatus;     /* 0 = deassoc, 1 = assoc */
    UINT32                PageTableStatus; /* 0 = exist, 1 = notexist */
    QCIOMMU_PAGETABLE    *PageTable;
    UINT64                VcmStartAddr;
    UINT64                Len;
    UINT32                Attr;
    QCIOMMU_AVCM         *AvcmListHead;
    UINT32                AvcmCount;
    KSPIN_LOCK            Lock;
    QCIOMMU_DEVICE_CTX   *ParentCtx;
};

/* Associated VCM <-> Domain binding (matches qciommu8480 DAVCMTYPE) */
struct _QCIOMMU_AVCM {
    UINT32               AvcmBarker; /* QCIOMMU_AVCM_BARKER = 0x05060708 */
    QCIOMMU_VCM         *Vcm;
    QCIOMMU_DOMAIN      *Domain;
    UINT32               Attr;       /* bit0: 0=Low/TTBR0, 1=High/TTBR1 */
    UINT32               Status;     /* 0 = active, 1 = inactive */
    struct _QCIOMMU_AVCM *NextInVcm;
};

/* Sub-allocator Bound region inside a VCM (matches qciommu8480 DBOUNDTYPE) */
struct _QCIOMMU_BOUND {
    UINT32               BoundBarker; /* QCIOMMU_BOUND_BARKER = 0x02040608 */
    QCIOMMU_VIRTMEM_BLK *VirtMemHead;
    QCIOMMU_VCM         *Vcm;
    UINT32               Attr;
    UINT64               BoundStartAddr;
    UINT64               BoundLen;
};

/* Reservation inside a VCM or Bound (matches qciommu8480 DRESTYPE) */
struct _QCIOMMU_RES {
    UINT32         ResBarker;            /* QCIOMMU_RES_BARKER = 0x04030201 */
    QCIOMMU_VCM   *Vcm;
    QCIOMMU_BOUND *Bound;
    UINT64         Addr;
    UINT64         Size;                 /* Logical reservation size (excluding guard page) */
    UINT64         AllocSize;            /* Allocated VA block size (Size + optional 4KB guard page) */
    UINT64         NumberOfBackingPages;
    UINT32         Status;               /* 0 = unbacked, 1 = backed */
    BOOLEAN        BackFilled;
    UINT32         Attr;
};

/* APPS_SMMU (0x15000000) hardware state */
typedef struct _QCIOMMU_APPS_HW {
    BOOLEAN              Initialized;
    volatile INT32       Ready;
    KSPIN_LOCK           Lock;
    KSPIN_LOCK           CbLock[SM8750_APPS_SMMU_MAX_CB];
    volatile UINT8 * volatile Base;
    UINT32               PageSize;
    UINT32               CbSpaceOff;
    UINT32               NumCb;
    UINT32               NumSmr;
    UINT32               UsableSmrs; /* Capped <= 127 (never touch TZ-locked slots >= 127; all NumSmr 0..131 scanned RO) */
    UINT32               Oas;
    BOOLEAN              HasVmid16;
    INT32                MdpCb;      /* XBL DisplayDxe CB (CB 2 on NP05J) */
    UINT64               AllowedCbMask[2]; /* strictly subset of CB 6..82! */
    UINT64               CbUsedMask[2];
    BOOLEAN              SmrPreserved[SM8750_APPS_SMMU_MAX_SMR];
    INT32                SmrOwnerCb[SM8750_APPS_SMMU_MAX_SMR];
    INT32                Qup1BypassCb;        /* Dedicated CCA S1-bypass CB (6..82) for $QUP1 0x00B6/0x00A3 */
    INT32                Qup1BypassSmrSlots[2];
} QCIOMMU_APPS_HW;

/* KGSL_SMMU (0x03DA0000) hardware state */
typedef struct _QCIOMMU_KGSL_HW {
    BOOLEAN              Initialized;
    volatile INT32       Ready;
    KSPIN_LOCK           Lock;
    KSPIN_LOCK           CbLock[SM8750_KGSL_SMMU_MAX_CB];
    volatile UINT8 * volatile Base;
    UINT32               PageSize;
    UINT32               CbSpaceOff;
    UINT32               NumCb;
    UINT32               NumSmr;
    UINT32               UsableSmrs;
    UINT32               Oas;
    BOOLEAN              HasVmid16;
    UINT32               AllowedCbMask;
    UINT32               CbUsedMask;
    UINT32               KgslCb0RefCount;
    BOOLEAN              SmrPreserved[SM8750_KGSL_SMMU_MAX_SMR];
    INT32                SmrOwnerCb[SM8750_KGSL_SMMU_MAX_SMR];
    UINT16               SmrSid[SM8750_KGSL_SMMU_MAX_SMR];
} QCIOMMU_KGSL_HW;

/* Per-Client fault callback registration */
typedef struct _QCIOMMU_FAULT_REG {
    PFN_IOMMU_FAULT_CB Callback;
    PVOID              ClientCtx;
} QCIOMMU_FAULT_REG;

/* Master Device Context (matches role of _SMMU_CONFIG + SmmuGlobalDataClass) */
struct _QCIOMMU_DEVICE_CTX {
    UINT32              BarkerFront; /* QCIOMMU_CONFIG_BARKER_FRONT */
    PVOID               WdfDevice;
    UINT32              EnableMask;
    BOOLEAN             IoCoherentPtw;
    BOOLEAN             EnablePtCaching;
    BOOLEAN             EnableGuardPages;
    BOOLEAN             EnableFastResume;
    UINT32              MdpArid;

    QCIOMMU_APPS_HW     AppsHw;
    QCIOMMU_KGSL_HW     KgslHw;

    /* Pre-instantiated domains for all 53 SM8750P ARID profiles */
    QCIOMMU_DOMAIN      Domains[SM8750_ARID_PROFILE_COUNT];
    QCIOMMU_FAULT_REG   FaultCallbacks[SMMU_E_CLIENT_ID_MAX];

    /* Shared zeroed 4KB Ghost Page (for VcmBackFill / VcmBackUnfill) */
    PVOID               GhostPageVa;
    UINT64              GhostPagePa;

    /* Empty default page table (for unbound TTBR0/TTBR1 half) */
    QCIOMMU_PAGETABLE  *DefaultEmptyPt;

    /* Live telemetry counters */
    volatile LONG       ActiveVcmCount;
    volatile LONG       ActiveAvcmCount;
    volatile LONG       ActiveResCount;
    volatile LONG       ActiveBoundCount;
    volatile LONG       ActivePtCount;
    volatile LONG       NonHlosNoopCount;
    volatile LONG       NonHlosRejectedHwCount;
    volatile LONG       TlbFlushCount;
    volatile LONG       TlbFlushVaCount;

    UINT32              BarkerBack; /* QCIOMMU_CONFIG_BARKER_BACK */
};

/* Global singleton pointer (VcmCreate/VcmReserve/etc. take no explicit Context param!) */
extern QCIOMMU_DEVICE_CTX *g_QcIommuCtx;

/* ==================== Cross-Module Function Prototypes ==================== */

/* Platform alloc/lock helpers (implemented differently for KMDF vs Host Test) */
PVOID  QcIommuAllocZero(SIZE_T Bytes);
void   QcIommuFree(PVOID Ptr);
PVOID  QcIommuAllocPhysPage(UINT64 *OutPa);
void   QcIommuFreePhysPage(PVOID Va);
void   QcIommuCleanCacheLine(PVOID Va, SIZE_T Bytes);
void   QcIommuSpinLockInit(KSPIN_LOCK *Lock);
KIRQL  QcIommuSpinLockAcquire(KSPIN_LOCK *Lock);
void   QcIommuSpinLockRelease(KSPIN_LOCK *Lock, KIRQL OldIrql);
LONG   QcIommuAtomicInc(volatile LONG *Val);
LONG   QcIommuAtomicDec(volatile LONG *Val);

/* qciommu8750_hw.c */
NTSTATUS QcIommuHwInit(QCIOMMU_DEVICE_CTX *Ctx);
void     QcIommuHwProvisionStaticBypass(QCIOMMU_DEVICE_CTX *Ctx);
void     QcIommuHwDeinit(QCIOMMU_DEVICE_CTX *Ctx);
NTSTATUS QcIommuHwAttachAndConfigure(QCIOMMU_DOMAIN *Dom, const QCIOMMU_CB_HW_CONFIG *Cfg);
NTSTATUS QcIommuHwReconfigure(QCIOMMU_DOMAIN *Dom, const QCIOMMU_CB_HW_CONFIG *Cfg);
NTSTATUS QcIommuHwDetach(QCIOMMU_DOMAIN *Dom);
void     QcIommuHwFlushDomain(QCIOMMU_DOMAIN *Dom);
void     QcIommuHwFlushDomainVaList(QCIOMMU_DOMAIN *Dom, BOOLEAN LastLevel, UINT32 Count, const UINT64 *VaList);
void     QcIommuHwFlushDomainVaRange(QCIOMMU_DOMAIN *Dom, BOOLEAN LastLevel, UINT64 BaseVa, UINT32 PageCount);
void     QcIommuHwClearFault(QCIOMMU_DOMAIN *Dom);
NTSTATUS QcIommuHwReadFaultInfo(QCIOMMU_DOMAIN *Dom, PSMMU_FAULT_INFO OutInfo);
void     QcIommuHwFillStats(QCIOMMU_DEVICE_CTX *Ctx, PQCIOMMU8750_STATS Stats);

/* qciommu8750_pt.c */
UINT32   QcIommuTranslateVcmAttrToPtAttr(UINT32 VcmAttr);
NTSTATUS QcIommuEncodeL3Pte(UINT64 PhysAddr, UINT32 PtAttr, UINT64 *OutPte);
UINT8    QcIommuComputeInputSize(UINT64 StartAddr, UINT64 Len, SMMU_PAGETABLE_RANGE Range);
NTSTATUS QcIommuPtAlloc(QCIOMMU_DEVICE_CTX *Ctx, UINT64 StartAddr, UINT64 Len,
                        SMMU_PAGETABLE_RANGE Range, BOOLEAN CachePts, QCIOMMU_PAGETABLE **OutPt);
void     QcIommuPtFree(QCIOMMU_PAGETABLE *Pt);
NTSTATUS QcIommuPtReserveRange(QCIOMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size);
void     QcIommuPtUnreserveRange(QCIOMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size);
NTSTATUS QcIommuPtMapPages(QCIOMMU_PAGETABLE *Pt, UINT64 Va, const UINT64 *Pfns, UINT64 NumPages, UINT32 PtAttr);
NTSTATUS QcIommuPtMapContiguous(QCIOMMU_PAGETABLE *Pt, UINT64 Va, UINT64 PhysAddr, UINT64 Size, UINT32 PtAttr);
NTSTATUS QcIommuPtMapFillPfn(QCIOMMU_PAGETABLE *Pt, UINT64 Va, UINT64 SinglePfn, UINT64 NumPages, UINT32 PtAttr);
NTSTATUS QcIommuPtUnmapRange(QCIOMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size);
NTSTATUS QcIommuPtSetAttrRange(QCIOMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size, UINT32 PtAttr);
NTSTATUS QcIommuPtPartialMapUnmap(QCIOMMU_PAGETABLE *Pt, UINT64 BaseVa, UINT64 ResSize,
                                  PSMMU_PARTIAL_MAP_PAGE_LIST List, UINT32 PtAttr);
NTSTATUS QcIommuPtLookupPfn(QCIOMMU_PAGETABLE *Pt, UINT64 Va, UINT64 *OutPfn);
NTSTATUS QcIommuPtBindDomain(QCIOMMU_DOMAIN *Dom, QCIOMMU_PAGETABLE *Pt);
NTSTATUS QcIommuPtUnbindDomain(QCIOMMU_DOMAIN *Dom, QCIOMMU_PAGETABLE *Pt);
NTSTATUS QcIommuPtSetDomainPassThrough(QCIOMMU_DOMAIN *Dom, BOOLEAN EnablePassThrough);
void     QcIommuPtFlushBoundDomains(QCIOMMU_PAGETABLE *Pt, UINT64 BaseVa, UINT64 PageCount, BOOLEAN LastLevel);

/* qciommu8750_vcm.c */
void     QcIommuInitInterfaceTable(PSMMU_DRIVER_INTERFACE_2 Iface, PVOID Context,
                                   void (*RefFn)(PVOID), void (*DerefFn)(PVOID),
                                   USHORT Size, USHORT Version);
NTSTATUS QcIommuInitDomains(QCIOMMU_DEVICE_CTX *Ctx);
void     QcIommuCleanupDomains(QCIOMMU_DEVICE_CTX *Ctx);
NTSTATUS QcIommuSetMdpPassThrough(QCIOMMU_DEVICE_CTX *Ctx, BOOLEAN EnablePassThrough);
