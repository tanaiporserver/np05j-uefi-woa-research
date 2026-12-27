/*
 * qcsmmu8750_internal.h — Internal Driver, MMU-500 Hardware, XBL Auto-Discovery,
 *                         PoFx 2-Component PM, Registry Policy Overlay, ARMv8L PageTable, & VCM Structures
 */
#pragma once

#include "qcsmmu8750_abi.h"
#include "qcsmmu8750_sm8750_table.h"

#ifdef QCSMMU8750_HOST_TEST
typedef int KSPIN_LOCK;
typedef int KIRQL;
typedef struct _QCSMMU_HOST_MMIO_OPS {
    UINT32 (*Read32)(QCSMMU_SMMU_TARGET Target, UINT32 Off);
    void   (*Write32)(QCSMMU_SMMU_TARGET Target, UINT32 Off, UINT32 Val);
    void   (*Write64)(QCSMMU_SMMU_TARGET Target, UINT32 Off, UINT64 Val);
} QCSMMU_HOST_MMIO_OPS;
extern const QCSMMU_HOST_MMIO_OPS *g_QcSmmuHostMmio;
#endif

#define QCSMMU_POOL_TAG             0x30374D53U /* 'SM70' */
#define QCSMMU_PT_MAGIC             0x50543837U /* 'PT87' */
#define QCSMMU_PT_POOL_MAX_PAGES    128U
#define QCSMMU_DOM_MAX_SMRS         16U
#define QCSMMU_MAX_BOUND_CBS        16U
#define QCSMMU_PTE_CONTIG_BIT       (1ULL << 52) /* ARMv8L 4KB L3 16-entry (64 KiB) Contiguous hint */
#define QCSMMU_TLB_VA_FLUSH_MAX     64U          /* Per-VA TLBIVAAL/TLBIVAL threshold before TLBIASID */

/* Upgrade 2: 2-Component PoFx Runtime PM */
#define QCSMMU_POFX_COMP_APPS       0U
#define QCSMMU_POFX_COMP_KGSL       1U
#define QCSMMU_POFX_COMP_COUNT      2U

/* Upgrade 3: Full Live XBL SMR/CB Auto-Discovery */
#define QCSMMU_MAX_XBL_GROUPS       160U

/* Upgrade 4: Registry OFFI/CTXI/S2CB Policy Overlay (strictly under 177-row Firewall) */
#define QCSMMU_OFFI_BYTES           7U
#define QCSMMU_MAX_CTXI_ENTRIES     64U
#define QCSMMU_MAX_OVERLAY_PROFILES 32U
#define QCSMMU_TOTAL_DOMAIN_SLOTS   (SM8750_ARID_PROFILE_COUNT + QCSMMU_MAX_OVERLAY_PROFILES)

/* Hardware Context Bank configuration passed from PT/VCM layer to MMU-500 hardware engine */
typedef struct _QCSMMU_CB_HW_CONFIG {
    UINT64  Ttbr0;
    UINT64  Ttbr1;
    UINT32  Mair0;
    UINT32  Mair1;
    UINT8   InputSize0;
    UINT8   InputSize1;
    BOOLEAN CoherentTableWalks;
    BOOLEAN TranslationEnabled;
} QCSMMU_CB_HW_CONFIG;

/* Upgrade 3: Live XBL/UEFI-discovered SMR/S2CR/CB entry */
typedef struct _QCSMMU_XBL_SID_GROUP {
    QCSMMU_SMMU_TARGET Target;
    UINT16             SmrIdx;
    UINT16             Sid;
    UINT16             Mask;
    UINT8              S2crType; /* 0 = Translation Context, 1 = Bypass, 2 = Fault */
    INT16              CbIdx;    /* Context Bank index when S2crType == 0, else -1 */
    BOOLEAN            Pinned;
} QCSMMU_XBL_SID_GROUP;

/* Upgrade 4: Parsed 7-byte OFFI page offset table */
typedef struct _QCSMMU_OFFI_MAP {
    BOOLEAN Valid;
    UINT8   Gr0Page;
    UINT8   Gr1Page;
    UINT8   Imp0Page;
    UINT8   PmuPage;
    UINT8   SsdPage;
    UINT8   Imp1Page;
    UINT8   Cb0Page;
} QCSMMU_OFFI_MAP;

/* Upgrade 4: Parsed CTXI (ClientId, CbIdx, Acvm) record */
typedef struct _QCSMMU_CTXI_ENTRY {
    UINT8   ClientId;
    UINT8   CbIdx;
    UINT8   Acvm;
    BOOLEAN Valid;
} QCSMMU_CTXI_ENTRY;

/* Upgrade 4: Registry Overlay container (APPS=0, KGSL=1) */
typedef struct _QCSMMU_REG_OVERLAY {
    QCSMMU_OFFI_MAP     Offi[2];
    QCSMMU_CTXI_ENTRY   Ctxi[2][QCSMMU_MAX_CTXI_ENTRIES];
    UINT32              CtxiCount[2];
    SM8750_ARID_PROFILE OverlayProfiles[QCSMMU_MAX_OVERLAY_PROFILES];
    UINT32              OverlayProfileCount;
    UINT32              AcceptedCount;
    UINT32              RejectedCount;
} QCSMMU_REG_OVERLAY;

/* Upgrade 2: Per-Component PoFx Runtime PM State */
typedef struct _QCSMMU_POFX_COMP_STATE {
    UINT32  RefCount;
    UINT32  KernelPoFxRefs;      /* Exact live PoFxActivateComponent refs held in ntoskrnl after Start */
    UINT32  InFlightActivates;   /* Concurrent Activate calls not yet committed to KernelPoFxRefs */
    UINT32  PendingIdles;        /* Deferred Idle calls awaiting an in-flight Activate to finish */
    UINT32  CurrentFState;       /* 0 = F0 Active, 1 = F1 Idle */
    BOOLEAN PoFxActive;          /* TRUE when PoFx Active condition is held */
    UINT32  ActivateCount;
    UINT32  IdleCount;
    UINT32  FStateTransitions;
} QCSMMU_POFX_COMP_STATE;

typedef struct _QCSMMU_POFX_STATE {
    KSPIN_LOCK              Lock;
    PVOID                   PoHandle;            /* POHANDLE in kernel, non-NULL mock handle in host tests */
    BOOLEAN                 Registered;
    BOOLEAN                 Started;             /* TRUE after PoFxStartDevicePowerManagement has run */
    BOOLEAN                 PowerManaged;
    BOOLEAN                 DevicePowerRequired; /* TRUE in D0 */
    BOOLEAN                 AppsSystemSafetyHold;/* TRUE during S0: pcie_qtb opt-out-halting / UFS / QUP1 protection */
    BOOLEAN                 MdpCbSafetyHold;     /* TRUE while Display MdpCb is active */
    QCSMMU_POFX_COMP_STATE  Comp[QCSMMU_POFX_COMP_COUNT];
} QCSMMU_POFX_STATE;

/* Forward declarations */
typedef struct _QCSMMU_DOMAIN      QCSMMU_DOMAIN;
typedef struct _QCSMMU_PAGETABLE   QCSMMU_PAGETABLE;
typedef struct _QCSMMU_VCM         QCSMMU_VCM;
typedef struct _QCSMMU_AVCM        QCSMMU_AVCM;
typedef struct _QCSMMU_BOUND       QCSMMU_BOUND;
typedef struct _QCSMMU_RES         QCSMMU_RES;
typedef struct _QCSMMU_VIRTMEM_BLK QCSMMU_VIRTMEM_BLK;
typedef struct _QCSMMU_DEVICE_CTX  QCSMMU_DEVICE_CTX;

/* Hardware domain state bound to a single SM8750_ARID_PROFILE */
struct _QCSMMU_DOMAIN {
    UINT32                      Magic;
    const SM8750_ARID_PROFILE  *Profile;
    QCSMMU_DEVICE_CTX          *ParentCtx;
    PDEVICE_OBJECT              ClientPdo;

    /* Bound ARMv8L page tables (TTBR0 Low + TTBR1 High) */
    QCSMMU_PAGETABLE           *LowPt;
    QCSMMU_PAGETABLE           *HighPt;
    SMMU_DOMAIN_STATUS          Status;

    /* Native SM8750P MMU-500 hardware binding */
    volatile INT32              CbIndex;         /* -1 if unbound or SW-only */
    volatile UINT16             Asid;
    volatile BOOLEAN            AttachedHw;
    BOOLEAN                     SharedKgslCb0;
    BOOLEAN                     ReusedXblCb;     /* TRUE when reusing XBL/UEFI-pinned CB (e.g. MdpCb) */
    BOOLEAN                     PoFxHeld;        /* TRUE while domain holds a PoFx component ref */
    BOOLEAN                     HwConfigured;
    UINT32                      SmrCount;
    INT32                       SmrSlots[QCSMMU_DOM_MAX_SMRS];
    QCSMMU_CB_HW_CONFIG         HwCfg;

    KSPIN_LOCK                  Lock;
};

/* ARMv8L 4KB Page Table Node (L0/L1/L2/L3 4KB physical page) */
typedef struct _QCSMMU_PT_PAGE {
    UINT64                  *Va;
    UINT64                   Pa;
    UINT32                   RefCount;
    struct _QCSMMU_PT_PAGE  *Children[512];
} QCSMMU_PT_PAGE;

/* ARMv8L Multi-Level PageTable Object (4KB / 64KB Contiguous / 2MB L2 Superpages) */
struct _QCSMMU_PAGETABLE {
    UINT32               Magic;
    UINT64               StartAddr;
    UINT64               Length;
    SMMU_PAGETABLE_RANGE PtRange;
    UINT8                InputSize;      /* 25..48 */
    UINT8                TopLevel;       /* 0 (4-lvl), 1 (3-lvl), 2 (2-lvl) */
    UINT8                NumLevels;      /* 4, 3, or 2 */
    BOOLEAN              CachePts;
    BOOLEAN              IoCoherentPtw;
    QCSMMU_PT_PAGE      *RootPage;

    QCSMMU_DOMAIN       *BoundDomains[QCSMMU_MAX_BOUND_CBS];
    UINT32               BoundCount;

    KSPIN_LOCK           Lock;
    QCSMMU_DEVICE_CTX   *ParentCtx;
};

/* Doubly-linked Virtual Memory Interval Block */
typedef enum _QCSMMU_VM_BLK_STATUS {
    QCSMMU_VM_FREE      = 0,
    QCSMMU_VM_RESERVED  = 1,
    QCSMMU_VM_COMMITTED = 2
} QCSMMU_VM_BLK_STATUS;

struct _QCSMMU_VIRTMEM_BLK {
    UINT64                      VirtAddr;
    UINT64                      Size;
    QCSMMU_VM_BLK_STATUS        Status;
    BOOLEAN                     IsBound;
    QCSMMU_RES                 *Res;
    struct _QCSMMU_VIRTMEM_BLK *Next;
    struct _QCSMMU_VIRTMEM_BLK *Prev;
};

struct _QCSMMU_VCM {
    UINT32               VcmBarker;       /* QCSMMU_VCM_BARKER */
    QCSMMU_VIRTMEM_BLK  *VirtMemHead;
    QCSMMU_VIRTMEM_BLK  *FreeHint;        /* Next-fit VA cursor */
    UINT32               AssocStatus;     /* 0 = deassoc, 1 = assoc */
    UINT32               PageTableStatus; /* 0 = exist, 1 = notexist */
    QCSMMU_PAGETABLE    *PageTable;
    UINT64               VcmStartAddr;
    UINT64               Len;
    UINT32               Attr;
    QCSMMU_AVCM         *AvcmListHead;
    UINT32               AvcmCount;
    KSPIN_LOCK           Lock;
    QCSMMU_DEVICE_CTX   *ParentCtx;
};

struct _QCSMMU_AVCM {
    UINT32               AvcmBarker; /* QCSMMU_AVCM_BARKER */
    QCSMMU_VCM          *Vcm;
    QCSMMU_DOMAIN       *Domain;
    UINT32               Attr;       /* bit0: 0=Low/TTBR0, 1=High/TTBR1 */
    UINT32               Status;     /* 0 = active, 1 = inactive */
    struct _QCSMMU_AVCM *NextInVcm;
};

struct _QCSMMU_BOUND {
    UINT32               BoundBarker; /* QCSMMU_BOUND_BARKER */
    QCSMMU_VIRTMEM_BLK  *VirtMemHead;
    QCSMMU_VIRTMEM_BLK  *FreeHint;    /* Next-fit VA cursor */
    QCSMMU_VCM          *Vcm;
    UINT32               Attr;
    UINT64               BoundStartAddr;
    UINT64               BoundLen;
};

struct _QCSMMU_RES {
    UINT32         ResBarker;            /* QCSMMU_RES_BARKER */
    QCSMMU_VCM    *Vcm;
    QCSMMU_BOUND  *Bound;
    UINT64         Addr;
    UINT64         Size;
    UINT64         AllocSize;
    UINT64         NumberOfBackingPages;
    UINT32         Status;               /* 0 = unbacked, 1 = backed */
    BOOLEAN        BackFilled;
    UINT32         Attr;
};

/* APPS_SMMU (0x15000000) hardware state */
typedef struct _QCSMMU_APPS_HW {
    BOOLEAN               Initialized;
    volatile INT32        Ready;
    KSPIN_LOCK            Lock;
    KSPIN_LOCK            CbLock[SM8750_APPS_SMMU_MAX_CB];
    volatile UINT8 * volatile Base;
    UINT32                PageSize;
    UINT32                Gr1Off;
    UINT32                CbSpaceOff;
    UINT32                NumCb;
    UINT32                NumSmr;
    UINT32                UsableSmrs; /* Capped <= 127 (slots 6..126; 0..5 & >=127 preserved) */
    UINT32                Oas;
    BOOLEAN               HasVmid16;
    INT32                 MdpCb;      /* Discovered via PopulateXBLEntries (CB 2 on NP05J) */
    UINT64                AllowedCbMask[2]; /* Strictly subset of CB 6..82 minus XBL-pinned CBs */
    UINT64                CbUsedMask[2];
    UINT64                XblPinnedCbMask[2];
    BOOLEAN               SmrPreserved[SM8750_APPS_SMMU_MAX_SMR];
    INT32                 SmrOwnerCb[SM8750_APPS_SMMU_MAX_SMR];
    INT32                 Qup1BypassCb;
    INT32                 Qup1BypassSmrSlots[2];
    QCSMMU_XBL_SID_GROUP  XblGroups[QCSMMU_MAX_XBL_GROUPS];
    UINT32                XblGroupCount;
} QCSMMU_APPS_HW;

/* KGSL_SMMU (0x03DA0000) hardware state */
typedef struct _QCSMMU_KGSL_HW {
    BOOLEAN               Initialized;
    volatile INT32        Ready;
    KSPIN_LOCK            Lock;
    KSPIN_LOCK            CbLock[SM8750_KGSL_SMMU_MAX_CB];
    volatile UINT8 * volatile Base;
    UINT32                PageSize;
    UINT32                Gr1Off;
    UINT32                CbSpaceOff;
    UINT32                NumCb;
    UINT32                NumSmr;
    UINT32                UsableSmrs;
    UINT32                Oas;
    BOOLEAN               HasVmid16;
    UINT32                AllowedCbMask;
    UINT32                CbUsedMask;
    UINT32                XblPinnedCbMask;
    UINT32                KgslCb0RefCount;
    BOOLEAN               SmrPreserved[SM8750_KGSL_SMMU_MAX_SMR];
    INT32                 SmrOwnerCb[SM8750_KGSL_SMMU_MAX_SMR];
    UINT16                SmrSid[SM8750_KGSL_SMMU_MAX_SMR];
    QCSMMU_XBL_SID_GROUP  XblGroups[SM8750_KGSL_SMMU_MAX_SMR];
    UINT32                XblGroupCount;
} QCSMMU_KGSL_HW;

typedef struct _QCSMMU_FAULT_REG {
    PFN_IOMMU_FAULT_CB Callback;
    PVOID              ClientCtx;
} QCSMMU_FAULT_REG;

typedef struct _QCSMMU_ISR_REG {
    PFN_SMMU_ISR_CB Callback;
    PVOID           ClientCtx;
} QCSMMU_ISR_REG;

typedef struct _QCSMMU_PT_PAGE_POOL {
    KSPIN_LOCK Lock;
    UINT32     Count;
    PVOID      Va[QCSMMU_PT_POOL_MAX_PAGES];
    UINT64     Pa[QCSMMU_PT_POOL_MAX_PAGES];
} QCSMMU_PT_PAGE_POOL;

/* Master Device Context */
struct _QCSMMU_DEVICE_CTX {
    UINT32              BarkerFront; /* QCSMMU_CONFIG_BARKER_FRONT */
    PVOID               WdfDevice;
    UINT32              EnableMask;
    BOOLEAN             IoCoherentPtw;
    BOOLEAN             EnablePtCaching;
    BOOLEAN             EnableGuardPages;
    BOOLEAN             EnableFastResume;
    BOOLEAN             EnableStallOnFault; /* Forced 0 (HUPCF=1, CFCFG=0) */
    BOOLEAN             DynamicCbAssignment;
    BOOLEAN             PowerManaged;
    UINT32              MdpArid;

    QCSMMU_REG_OVERLAY  RegOverlay;
    QCSMMU_POFX_STATE   PoFx;
    QCSMMU_APPS_HW      AppsHw;
    QCSMMU_KGSL_HW      KgslHw;

    /* Domains for 53 built-in profiles + up to 32 firewall-approved Registry Overlay profiles */
    QCSMMU_DOMAIN       Domains[QCSMMU_TOTAL_DOMAIN_SLOTS];
    UINT32              DomainCount;
    QCSMMU_FAULT_REG    FaultCallbacks[SMMU_E_CLIENT_ID_MAX];
    QCSMMU_ISR_REG      IsrCallbacks[SMMU_E_CLIENT_ID_MAX];

    /* Client PoFx power vote refcounts for SmmuSetPowerState */
    KSPIN_LOCK          ClientPowerLock;
    UINT32              ClientPowerRef[SMMU_E_CLIENT_ID_MAX];

    /* Lookaside pool of zeroed 4KB physical PT pages (when EnablePtCaching=1) */
    QCSMMU_PT_PAGE_POOL PtPagePool;

    /* Shared zeroed 4KB Ghost Page (for VcmBackFill / VcmBackUnfill) */
    PVOID               GhostPageVa;
    UINT64              GhostPagePa;

    /* Empty default page table */
    QCSMMU_PAGETABLE   *DefaultEmptyPt;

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
    volatile LONG       Superpage2MbMapCount;
    volatile LONG       Superpage2MbSplitCount;
    volatile LONG       CoherentPtwBarrierCount;
    volatile LONG       NonCoherentCacheFlushCount;
    volatile LONG       PtPoolHitCount;
    volatile LONG       PtPoolMissCount;
    volatile LONG       L3ReclaimedCount;
    volatile LONG       TlbFlushFastPathCount;
    volatile LONG       FastResumeRestoreCount;

    UINT32              BarkerBack; /* QCSMMU_CONFIG_BARKER_BACK */
};

extern QCSMMU_DEVICE_CTX *g_QcSmmuCtx;

/* ==================== Platform Primitives (KMDF vs Host Test) ==================== */

PVOID  QcSmmuAllocZero(SIZE_T Bytes);
void   QcSmmuFree(PVOID Ptr);
PVOID  QcSmmuAllocPhysPage(UINT64 *OutPa);
void   QcSmmuFreePhysPage(PVOID Va);
void   QcSmmuCleanCacheLine(PVOID Va, SIZE_T Bytes);
void   QcSmmuSpinLockInit(KSPIN_LOCK *Lock);
KIRQL  QcSmmuSpinLockAcquire(KSPIN_LOCK *Lock);
void   QcSmmuSpinLockRelease(KSPIN_LOCK *Lock, KIRQL OldIrql);
LONG   QcSmmuAtomicInc(volatile LONG *Val);
LONG   QcSmmuAtomicDec(volatile LONG *Val);

/* Platform PoFx Dispatch Hooks (implemented via real PoFx* in qcsmmu8750.c, mockable in host tests) */
void   QcSmmuPlatformPoFxActivate(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component);
void   QcSmmuPlatformPoFxIdle(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component);
void   QcSmmuPlatformPoFxCompleteIdleCondition(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component);
void   QcSmmuPlatformPoFxCompleteIdleState(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component);
void   QcSmmuPlatformPoFxCompleteDevicePowerNotRequired(QCSMMU_DEVICE_CTX *Ctx);
void   QcSmmuPlatformPoFxReportDevicePoweredOn(QCSMMU_DEVICE_CTX *Ctx);

/* ==================== Cross-Module Function Prototypes ==================== */

/* core/qcsmmu8750_pofx.c */
void     QcSmmuPoFxInitState(QCSMMU_DEVICE_CTX *Ctx, BOOLEAN PowerManaged);
void     QcSmmuPoFxMarkRegistered(QCSMMU_DEVICE_CTX *Ctx, PVOID PoHandle);
void     QcSmmuPoFxMarkStarted(QCSMMU_DEVICE_CTX *Ctx);
void     QcSmmuPoFxFinishBootInit(QCSMMU_DEVICE_CTX *Ctx);
void     QcSmmuPoFxAcquire(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component);
void     QcSmmuPoFxRelease(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component);
void     QcSmmuPoFxSetAppsSystemSafetyHold(QCSMMU_DEVICE_CTX *Ctx, BOOLEAN Hold);
void     QcSmmuPoFxSetMdpSafetyHold(QCSMMU_DEVICE_CTX *Ctx, BOOLEAN Hold);
void     QcSmmuPoFxOnComponentActive(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component);
void     QcSmmuPoFxOnComponentIdleCondition(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component);
void     QcSmmuPoFxOnComponentIdleState(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component, UINT32 TargetFState);
void     QcSmmuPoFxOnDevicePowerRequired(QCSMMU_DEVICE_CTX *Ctx);
void     QcSmmuPoFxOnDevicePowerNotRequired(QCSMMU_DEVICE_CTX *Ctx);
void     QcSmmuPoFxTeardown(QCSMMU_DEVICE_CTX *Ctx);

/* core/qcsmmu8750_reg.c */
void     QcSmmuRegOverlayInit(QCSMMU_REG_OVERLAY *Ov);
BOOLEAN  QcSmmuRegParseOffi(QCSMMU_DEVICE_CTX *Ctx, QCSMMU_SMMU_TARGET Target,
                            const UINT8 *Buf, SIZE_T Len);
UINT32   QcSmmuRegParseCtxi(QCSMMU_DEVICE_CTX *Ctx, QCSMMU_SMMU_TARGET Target,
                            const UINT8 *Buf, SIZE_T Len);
BOOLEAN  QcSmmuRegApplyS2cb(QCSMMU_DEVICE_CTX *Ctx, QCSMMU_SMMU_TARGET Target,
                            UINT8 ClientId, UINT8 Acvm, UINT8 CbIdx,
                            const UINT8 *Buf, SIZE_T Len);

/* core/qcsmmu8750_hw.c */
NTSTATUS QcSmmuHwInit(QCSMMU_DEVICE_CTX *Ctx);
void     QcSmmuPopulateXblEntries(QCSMMU_DEVICE_CTX *Ctx);
const QCSMMU_XBL_SID_GROUP *QcSmmuFindXblGroup(const QCSMMU_DEVICE_CTX *Ctx,
                                              QCSMMU_SMMU_TARGET Target,
                                              UINT16 Sid, UINT16 Mask);
void     QcSmmuHwProvisionStaticBypass(QCSMMU_DEVICE_CTX *Ctx);
void     QcSmmuHwDeinit(QCSMMU_DEVICE_CTX *Ctx);
NTSTATUS QcSmmuHwAttachAndConfigure(QCSMMU_DOMAIN *Dom, const QCSMMU_CB_HW_CONFIG *Cfg);
NTSTATUS QcSmmuHwReconfigure(QCSMMU_DOMAIN *Dom, const QCSMMU_CB_HW_CONFIG *Cfg);
NTSTATUS QcSmmuHwDetach(QCSMMU_DOMAIN *Dom);
void     QcSmmuHwFlushDomain(QCSMMU_DOMAIN *Dom);
void     QcSmmuHwFlushDomainVaList(QCSMMU_DOMAIN *Dom, BOOLEAN LastLevel, UINT32 Count, const UINT64 *VaList);
void     QcSmmuHwFlushDomainVaRange(QCSMMU_DOMAIN *Dom, BOOLEAN LastLevel, UINT64 BaseVa, UINT32 PageCount);
void     QcSmmuHwClearFault(QCSMMU_DOMAIN *Dom);
NTSTATUS QcSmmuHwReadFaultInfo(QCSMMU_DOMAIN *Dom, PSMMU_FAULT_INFO OutInfo);
void     QcSmmuHwRestoreAttachedDomains(QCSMMU_DEVICE_CTX *Ctx);
void     QcSmmuHwFillStats(QCSMMU_DEVICE_CTX *Ctx, PQCSMMU8750_STATS Stats);

/* core/qcsmmu8750_pt.c */
UINT32   QcSmmuTranslateVcmAttrToPtAttr(UINT32 VcmAttr);
NTSTATUS QcSmmuEncodeL3Pte(UINT64 PhysAddr, UINT32 PtAttr, UINT64 *OutPte);
NTSTATUS QcSmmuEncodeL2BlockPte(UINT64 PhysAddr, UINT32 PtAttr, UINT64 *OutPte);
UINT8    QcSmmuComputeInputSize(UINT64 StartAddr, UINT64 Len, SMMU_PAGETABLE_RANGE Range);
NTSTATUS QcSmmuPtAlloc(QCSMMU_DEVICE_CTX *Ctx, UINT64 StartAddr, UINT64 Len,
                       SMMU_PAGETABLE_RANGE Range, BOOLEAN CachePts, QCSMMU_PAGETABLE **OutPt);
void     QcSmmuPtFree(QCSMMU_PAGETABLE *Pt);
void     QcSmmuPtPoolDrain(QCSMMU_DEVICE_CTX *Ctx);
NTSTATUS QcSmmuPtReserveRange(QCSMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size);
void     QcSmmuPtUnreserveRange(QCSMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size);
NTSTATUS QcSmmuPtMapPages(QCSMMU_PAGETABLE *Pt, UINT64 Va, const UINT64 *Pfns, UINT64 NumPages, UINT32 PtAttr);
NTSTATUS QcSmmuPtMapContiguous(QCSMMU_PAGETABLE *Pt, UINT64 Va, UINT64 PhysAddr, UINT64 Size, UINT32 PtAttr);
NTSTATUS QcSmmuPtMapFillPfn(QCSMMU_PAGETABLE *Pt, UINT64 Va, UINT64 SinglePfn, UINT64 NumPages, UINT32 PtAttr);
NTSTATUS QcSmmuPtUnmapRange(QCSMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size);
NTSTATUS QcSmmuPtSetAttrRange(QCSMMU_PAGETABLE *Pt, UINT64 Va, UINT64 Size, UINT32 PtAttr);
NTSTATUS QcSmmuPtPartialMapUnmap(QCSMMU_PAGETABLE *Pt, UINT64 BaseVa, UINT64 ResSize,
                                 PSMMU_PARTIAL_MAP_PAGE_LIST List, UINT32 PtAttr);
NTSTATUS QcSmmuPtLookupPfn(QCSMMU_PAGETABLE *Pt, UINT64 Va, UINT64 *OutPfn);
NTSTATUS QcSmmuPtLookupPfnRange(QCSMMU_PAGETABLE *Pt, UINT64 BaseVa, UINT64 NumPages, UINT64 *OutPfns);
NTSTATUS QcSmmuPtBindDomain(QCSMMU_DOMAIN *Dom, QCSMMU_PAGETABLE *Pt);
NTSTATUS QcSmmuPtUnbindDomain(QCSMMU_DOMAIN *Dom, QCSMMU_PAGETABLE *Pt);
NTSTATUS QcSmmuPtSetDomainPassThrough(QCSMMU_DOMAIN *Dom, BOOLEAN EnablePassThrough);
void     QcSmmuPtFlushBoundDomains(QCSMMU_PAGETABLE *Pt, UINT64 BaseVa, UINT64 PageCount, BOOLEAN LastLevel);

/* core/qcsmmu8750_vcm.c */
void     QcSmmuInitInterfaceTable(PSMMU_DRIVER_INTERFACE_2 Iface, PVOID Context,
                                  void (*RefFn)(PVOID), void (*DerefFn)(PVOID),
                                  USHORT Size, USHORT Version);
NTSTATUS QcSmmuInitDomains(QCSMMU_DEVICE_CTX *Ctx);
void     QcSmmuCleanupDomains(QCSMMU_DEVICE_CTX *Ctx);
NTSTATUS QcSmmuSetMdpPassThrough(QCSMMU_DEVICE_CTX *Ctx, BOOLEAN EnablePassThrough);
