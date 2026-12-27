/*
 * qcsmmu8750_abi.h — Native SM8750P (NP05J) Qualcomm SMMU / VCM Binary-Exact ABI
 *
 * Phase 1 (Zero-UEFI Drop-In) Dual-GUID + Dual-HWID ABI:
 *   - Device Interface Arrival GUIDs (BOTH published simultaneously in EvtDeviceAdd):
 *       QCSMMU_GUID_ATCU = {36079AE4-78E8-452D-AF50-0CFF78B2F1CA} (SC8480XP / qcdxkm / qcadsprpc / qcnspmcdm)
 *       QCSMMU_GUID_MMU  = {9833C712-3292-4FFB-B0F4-2BD20E1F7F66} (SC8380 / SM8750 native qcsmmu clients)
 *   - QueryInterface (IRP_MN_QUERY_INTERFACE) 'MMUI' (0x49554D4D):
 *       V3 (Version 0, Size 0x190 = 400 B): {b7ddb2a6-7c10-4129-81cc-4bc52b48ed95}
 *       V4 (Version 1, Size 0x198 = 408 B): {fbf4f730-5d06-4b12-a3e3-83bd94ed1a45}
 *       V5 (Version 2, Size 0x1A0 = 416 B): {c178bd17-15dc-4145-a907-61327ec6284d}
 */
#pragma once

#ifdef QCSMMU8750_HOST_TEST
#include <stdint.h>
#include <stddef.h>
typedef int8_t   INT8;
typedef int16_t  INT16;
typedef int32_t  NTSTATUS, INT32, LONG;
typedef int64_t  LONGLONG, INT64;
typedef uint8_t  UCHAR, BOOLEAN, UINT8;
typedef uint16_t USHORT, UINT16;
typedef uint32_t ULONG, UINT32, UINT;
typedef uint64_t ULONG64, ULONGLONG, UINT64, SIZE_T, ULONG_PTR;
typedef void    *PVOID, *HANDLE;
#ifndef TRUE
#define TRUE  1
#define FALSE 0
#endif
typedef struct _GUID {
    UINT32 Data1;
    UINT16 Data2;
    UINT16 Data3;
    UINT8  Data4[8];
} GUID;
typedef struct _INTERFACE {
    USHORT Size;
    USHORT Version;
    PVOID  Context;
    void (*InterfaceReference)(PVOID Context);
    void (*InterfaceDereference)(PVOID Context);
} INTERFACE, *PINTERFACE;
typedef struct _DEVICE_OBJECT DEVICE_OBJECT, *PDEVICE_OBJECT;
typedef struct _MDL {
    struct _MDL *Next;
    int16_t      Size;
    int16_t      MdlFlags;
    PVOID        Process;
    PVOID        MappedSystemVa;
    PVOID        StartVa;
    ULONG        ByteCount;
    ULONG        ByteOffset;
} MDL, *PMDL;
#ifndef C_ASSERT
#define C_ASSERT(e) _Static_assert(e, #e)
#endif
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS                ((NTSTATUS)0x00000000L)
#define STATUS_UNSUCCESSFUL           ((NTSTATUS)0xC0000001L)
#define STATUS_NOT_IMPLEMENTED        ((NTSTATUS)0xC0000002L)
#define STATUS_INVALID_PARAMETER      ((NTSTATUS)0xC000000DL)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009AL)
#define STATUS_NOT_SUPPORTED          ((NTSTATUS)0xC00000BBL)
#endif
#else
#include <ntddk.h>
#include <wdf.h>
#include <stddef.h>
#include <stdint.h>
#ifndef offsetof
#define offsetof(type, member) FIELD_OFFSET(type, member)
#endif
#endif

/* ==================== Interface Signature & Sizes ==================== */

#define SMMU_INTERFACE_SIGNATURE    0x49554D4DU /* 'MMUI' */
#define SMMU_INTERFACE_V0_VERSION   0U
#define SMMU_INTERFACE_V0_SIZE      0x190U      /* 400 bytes -> V3 GUID */
#define SMMU_INTERFACE_V1_VERSION   1U
#define SMMU_INTERFACE_V1_SIZE      0x198U      /* 408 bytes -> V4 GUID */
#define SMMU_INTERFACE_V2_VERSION   2U
#define SMMU_INTERFACE_V2_SIZE      0x1A0U      /* 416 bytes -> V5 GUID */

#define SMMU_MAX_ARID_PACK_COUNT    24U         /* 8 + 24 * 24 = 0x248 */
#define SMMU_MAX_CB_PACK_COUNT      24U

/* ==================== Dual Device Interface & QueryInterface GUIDs ==================== */

/* {36079AE4-78E8-452D-AF50-0CFF78B2F1CA} — ATCU Device Interface Discovery GUID */
static const GUID QCSMMU_GUID_ATCU = {
    0x36079ae4U, 0x78e8U, 0x452dU, { 0xaf, 0x50, 0x0c, 0xff, 0x78, 0xb2, 0xf1, 0xca }
};

/* {9833C712-3292-4FFB-B0F4-2BD20E1F7F66} — Native MMU Device Interface Discovery GUID */
static const GUID QCSMMU_GUID_MMU = {
    0x9833c712U, 0x3292U, 0x4ffbU, { 0xb0, 0xf4, 0x2b, 0xd2, 0x0e, 0x1f, 0x7f, 0x66 }
};

/* {b7ddb2a6-7c10-4129-81cc-4bc52b48ed95} — QueryInterface V0 (Size 400 B, Version 0) */
static const GUID QCSMMU_GUID_V3 = {
    0xb7ddb2a6U, 0x7c10U, 0x4129U, { 0x81, 0xcc, 0x4b, 0xc5, 0x2b, 0x48, 0xed, 0x95 }
};

/* {fbf4f730-5d06-4b12-a3e3-83bd94ed1a45} — QueryInterface V1 (Size 408 B, Version 1) */
static const GUID QCSMMU_GUID_V4 = {
    0xfbf4f730U, 0x5d06U, 0x4b12U, { 0xa3, 0xe3, 0x83, 0xbd, 0x94, 0xed, 0x1a, 0x45 }
};

/* {c178bd17-15dc-4145-a907-61327ec6284d} — QueryInterface V2 (Size 416 B, Version 2) */
static const GUID QCSMMU_GUID_V5 = {
    0xc178bd17U, 0x15dcU, 0x4145U, { 0xa9, 0x07, 0x61, 0x32, 0x7e, 0xc6, 0x28, 0x4d }
};

/* ==================== Enumerations ==================== */

typedef enum _SMMU_E_ACVM {
    SMMU_E_ACVM_HLOS         = 4,
    SMMU_E_ACVM_CP_BITSTREAM = 8,
    SMMU_E_ACVM_CP_PIXEL     = 16,
    SMMU_E_ACVM_CP_NP        = 64,
    SMMU_E_ACVM_CP_LAST      = 65,
    SMMU_E_ACVM_MAX          = 255
} SMMU_E_ACVM;

typedef enum _SMMU_E_CLIENT_ID {
    SMMU_E_CLIENT_ID_MDP            = 0,
    SMMU_E_CLIENT_ID_VFE            = 1,
    SMMU_E_CLIENT_ID_JPEG           = 2,
    SMMU_E_CLIENT_ID_GPU            = 3,
    SMMU_E_CLIENT_ID_VIDEO          = 4,
    SMMU_E_CLIENT_ID_CPP            = 5,
    SMMU_E_CLIENT_ID_ROTATOR        = 6,
    SMMU_E_CLIENT_ID_LPASS_Q6       = 7,
    SMMU_E_CLIENT_ID_ANOC0_PC1E_RC0 = 8,
    SMMU_E_CLIENT_ID_ANOC0_PC1E_RC1 = 9,
    SMMU_E_CLIENT_ID_ANOC0_PC1E_RC2 = 10,
    SMMU_E_CLIENT_ID_ANOC2_IPA      = 11,
    SMMU_E_CLIENT_ID_ANOC2_NAV_CE   = 12, /* CRYPTO (0x0C) */
    SMMU_E_CLIENT_ID_ANOC2_ADRASTEA = 13,
    SMMU_E_CLIENT_ID_ANOC1_PC1E_RC0 = 14,
    SMMU_E_CLIENT_ID_CDSP           = 15,
    SMMU_E_CLIENT_ID_AGNOC1_QUP1    = 16,
    SMMU_E_CLIENT_ID_AGNOC1_WLAN    = 17,
    SMMU_E_CLIENT_ID_AGNOC2_QUP2    = 18,
    SMMU_E_CLIENT_ID_QUP            = 19,
    SMMU_E_CLIENT_ID_QSPI           = 20,
    SMMU_E_CLIENT_ID_EMAC           = 21,
    SMMU_E_CLIENT_ID_SENSORS        = 22,
    SMMU_E_CLIENT_ID_FASTRPC        = 23,
    SMMU_E_CLIENT_ID_NPU            = 24,
    SMMU_E_CLIENT_ID_QDSS           = 25,
    SMMU_E_CLIENT_ID_EVA            = 26,
    SMMU_E_CLIENT_ID_AV1E           = 27,
    SMMU_E_CLIENT_ID_SOCCP          = 28, /* SM8750P extension (0x1C) */
    SMMU_E_CLIENT_ID_MAX            = 32
} SMMU_E_CLIENT_ID;

typedef enum _SMMU_PAGETABLE_RANGE {
    SMMU_PT_AUTO_DETECT_RANGE = 0,
    SMMU_PT_LOW_RANGE         = 1,
    SMMU_PT_HIGH_RANGE        = 2
} SMMU_PAGETABLE_RANGE;

typedef enum _SMMU_DOMAIN_STATUS {
    SMMU_DOMAIN_DETACHED                = 0,
    SMMU_DOMAIN_ATTACHED                = 1,
    SMMU_DOMAIN_ATTACHED_IN_PASSTHROUGH = 2
} SMMU_DOMAIN_STATUS;

typedef enum _FAULT_INFO_ARM64_TYPE {
    IommuUnsupportedUpstreamTransaction = 0,
    IommuAddressSizeFault               = 1,
    IommuTlbMatchConflict               = 2,
    IommuExternalFault                  = 3,
    IommuPermissionFault                = 4,
    IommuAccessFlagFault                = 5,
    IommuTranslationFault               = 6,
    IommuMaxFaultType                   = 7
} FAULT_INFO_ARM64_TYPE;

/* ==================== Binary-Exact Public Data Structs ==================== */

typedef struct _SMMU_CB_INFO {
    UCHAR       CBIndex;               /* +0x00 */
    UCHAR       Reserved0[7];
    UINT64      SmmuContextBankHandle; /* +0x08 */
    SMMU_E_ACVM eACVM;                 /* +0x10 */
    UINT32      Reserved1;
} SMMU_CB_INFO, *PSMMU_CB_INFO;
C_ASSERT(sizeof(SMMU_CB_INFO) == 0x18);
C_ASSERT(offsetof(SMMU_CB_INFO, SmmuContextBankHandle) == 0x08);
C_ASSERT(offsetof(SMMU_CB_INFO, eACVM) == 0x10);

typedef struct _SMMU_CB_INFO_PACK {
    UINT64       Count;                              /* +0x00 */
    SMMU_CB_INFO SmmuCBInfo[SMMU_MAX_CB_PACK_COUNT]; /* +0x08 */
} SMMU_CB_INFO_PACK, *PSMMU_CB_INFO_PACK;
C_ASSERT(sizeof(SMMU_CB_INFO_PACK) == 0x248);

typedef struct _SMMU_ARID_INFO {
    UINT32      ARIDBase;       /* +0x00 */
    UINT32      Reserved0;
    UINT64      SmmuARIDHandle; /* +0x08 */
    SMMU_E_ACVM eACVM;          /* +0x10 */
    UINT32      Reserved1;
} SMMU_ARID_INFO, *PSMMU_ARID_INFO;
C_ASSERT(sizeof(SMMU_ARID_INFO) == 0x18);
C_ASSERT(offsetof(SMMU_ARID_INFO, SmmuARIDHandle) == 0x08);
C_ASSERT(offsetof(SMMU_ARID_INFO, eACVM) == 0x10);

typedef struct _SMMU_ARID_INFO_PACK {
    UINT64         Count;                                  /* +0x00 */
    SMMU_ARID_INFO SmmuARIDInfo[SMMU_MAX_ARID_PACK_COUNT]; /* +0x08 */
} SMMU_ARID_INFO_PACK, *PSMMU_ARID_INFO_PACK;
C_ASSERT(sizeof(SMMU_ARID_INFO_PACK) == 0x248);

typedef struct _SMMU_FAULT_INFO {
    UINT32 FsrRaw;       /* +0x00 */
    UINT32 Reserved0;
    UINT64 FaultAddrReg; /* +0x08 */
    UINT32 Cbfrsynra;    /* +0x10 */
    UINT32 fsynr0;       /* +0x14 */
    UINT32 fsynr1;       /* +0x18 */
    UINT32 ACTLR;        /* +0x1C */
    UINT32 SCTLR;        /* +0x20 */
    UINT32 Reserved1;
    UINT64 ttbr0;        /* +0x28 */
    UINT64 ttbr1;        /* +0x30 */
    UINT64 PAR;          /* +0x38 */
    UINT64 reserved1;    /* +0x40 */
    UINT64 reserved2;    /* +0x48 */
} SMMU_FAULT_INFO, *PSMMU_FAULT_INFO;
C_ASSERT(sizeof(SMMU_FAULT_INFO) == 0x50);
C_ASSERT(offsetof(SMMU_FAULT_INFO, ttbr0) == 0x28);
C_ASSERT(offsetof(SMMU_FAULT_INFO, reserved2) == 0x48);

typedef struct _FAULT_INFO_ARM64_FLAGS {
    UINT32 WriteNotRead       : 1;
    UINT32 InstructionNotData : 1;
    UINT32 Privileged         : 1;
    UINT32 FaultAddressValid  : 1;
    UINT32 Reserved           : 28;
} FAULT_INFO_ARM64_FLAGS;
C_ASSERT(sizeof(FAULT_INFO_ARM64_FLAGS) == 4);

typedef struct _IOMMU_FAULT_INFO {
    PVOID                  DomainHandle;         /* +0x00 */
    PVOID                  FaultAddress;         /* +0x08 */
    PDEVICE_OBJECT         PhysicalDeviceObject; /* +0x10 */
    ULONG                  InputMappingId;       /* +0x18 */
    FAULT_INFO_ARM64_FLAGS Flags;                /* +0x1C */
    FAULT_INFO_ARM64_TYPE  Type;                 /* +0x20 */
    UINT32                 Reserved;
} IOMMU_FAULT_INFO, *PIOMMU_FAULT_INFO;
C_ASSERT(offsetof(IOMMU_FAULT_INFO, InputMappingId) == 0x18);
C_ASSERT(offsetof(IOMMU_FAULT_INFO, Flags) == 0x1C);
C_ASSERT(offsetof(IOMMU_FAULT_INFO, Type) == 0x20);

typedef union _SMMU_PARTIAL_MAP_UNMAP_ATTRIB_TYPE {
    struct {
        UINT32 Map   : 1;
        UINT32 ResvI : 15;
        UINT32 ResvE : 16;
    } Formatted;
    UINT32 Raw;
} SMMU_PARTIAL_MAP_UNMAP_ATTRIB_TYPE;

typedef struct _SMMU_PARTIAL_MAP_PAGE {
    UINT32                             PageOffset;     /* +0x00 */
    UINT32                             Reserved0;
    UINT64                             PhysAddr;       /* +0x08 (PFN!) */
    SMMU_PARTIAL_MAP_UNMAP_ATTRIB_TYPE MapUnmapAttrib; /* +0x10 */
    UINT32                             Reserved1;
} SMMU_PARTIAL_MAP_PAGE, *PSMMU_PARTIAL_MAP_PAGE;
C_ASSERT(sizeof(SMMU_PARTIAL_MAP_PAGE) == 0x18);
C_ASSERT(offsetof(SMMU_PARTIAL_MAP_PAGE, PhysAddr) == 0x08);
C_ASSERT(offsetof(SMMU_PARTIAL_MAP_PAGE, MapUnmapAttrib) == 0x10);

typedef struct _SMMU_PARTIAL_MAP_PAGE_LIST {
    UINT64                 NumberOfEntries; /* +0x00 */
    PSMMU_PARTIAL_MAP_PAGE pPageMap;        /* +0x08 */
} SMMU_PARTIAL_MAP_PAGE_LIST, *PSMMU_PARTIAL_MAP_PAGE_LIST;
C_ASSERT(sizeof(SMMU_PARTIAL_MAP_PAGE_LIST) == 0x10);

/* ==================== Callback Typedefs ==================== */

typedef NTSTATUS (*PFN_SMMU_ISR_CB)(UINT64 ContextBankHandle, PVOID ClientContext);
typedef NTSTATUS (*PFN_IOMMU_FAULT_CB)(UINT64 AridHandle, PVOID ClientContext, PIOMMU_FAULT_INFO FaultInfo);

/* ==================== Binary-Exact SMMU_DRIVER_INTERFACE_2 (416 B = 0x1A0) ==================== */

typedef struct _SMMU_DRIVER_INTERFACE_2 {
    INTERFACE Interface;  /* +0x00..0x1F (32 bytes) */
    UINT32    Signature;  /* +0x20 ('MMUI' = 0x49554D4D) */
    UINT32    Reserved0;  /* +0x24 */

    /* +0x28 */ NTSTATUS (*SmmuSetState)(PVOID Context, BOOLEAN Enable);
    /* +0x30 */ NTSTATUS (*SmmuGetContextBankConfig)(PVOID Context, SMMU_E_CLIENT_ID ClientId, PSMMU_CB_INFO_PACK Pack);
    /* +0x38 */ NTSTATUS (*SmmuRegisterIsr)(PVOID Context, SMMU_E_CLIENT_ID ClientId, PFN_SMMU_ISR_CB Isr, PVOID ClientCtx);
    /* +0x40 */ NTSTATUS (*SmmuUnregisterIsr)(PVOID Context, SMMU_E_CLIENT_ID ClientId);
    /* +0x48 */ NTSTATUS (*SmmuTestTranslation)(UINT64 Handle, UINT32 Flags, UINT64 Va, UINT64 *PaOut, UINT32 *StatusOut);
    /* +0x50 */ UINT64   (*VcmCreate)(UINT64 StartAddr, UINT64 Len, UINT32 Attr);
    /* +0x58 */ NTSTATUS (*VcmFree)(UINT64 VcmHandle);
    /* +0x60 */ UINT64   (*VcmReserve)(UINT64 VcmHandle, UINT64 Len, UINT32 Attr);
    /* +0x68 */ UINT64   (*VcmReserveAligned)(UINT64 VcmHandle, UINT64 Len, UINT32 AlignPow, UINT32 Attr);
    /* +0x70 */ UINT64   (*VcmReserveAt)(UINT64 VcmHandle, UINT64 Len, UINT64 Va, UINT32 Attr);
    /* +0x78 */ NTSTATUS (*VcmUnreserve)(UINT64 ResHandle);
    /* +0x80 */ NTSTATUS (*VcmSetReservationAttr)(UINT64 ResHandle, UINT32 Attr);
    /* +0x88 */ UINT32   (*VcmGetReservationAttr)(UINT64 ResHandle);
    /* +0x90 */ NTSTATUS (*VcmBack)(UINT64 ResHandle, PMDL Mdl);
    /* +0x98 */ NTSTATUS (*VcmUnback)(UINT64 ResHandle);
    /* +0xA0 */ UINT64   (*VcmAssoc)(UINT64 VcmHandle, UINT64 DevHandle, UINT32 Attr);
    /* +0xA8 */ NTSTATUS (*VcmDeassoc)(UINT64 AvcmHandle);
    /* +0xB0 */ NTSTATUS (*VcmActivate)(UINT64 AvcmHandle);
    /* +0xB8 */ NTSTATUS (*VcmDeactivate)(UINT64 AvcmHandle);
    /* +0xC0 */ UINT64   (*VcmGetDevAddr)(UINT64 ResHandle);
    /* +0xC8 */ UINT64   (*VcmGetReservation)(UINT64 VcmHandle, UINT64 DevAddr);
    /* +0xD0 */ UINT64   (*VcmCreateBound)(UINT64 VcmHandle, UINT64 Len, UINT32 Attr);
    /* +0xD8 */ UINT64   (*VcmReserveInBound)(UINT64 BoundHandle, UINT64 Len, UINT32 Attr);
    /* +0xE0 */ UINT64   (*VcmReserveAlignedInBound)(UINT64 BoundHandle, UINT64 Len, UINT32 AlignPow, UINT32 Attr);
    /* +0xE8 */ UINT64   (*VcmReserveAtInBound)(UINT64 BoundHandle, UINT64 Len, UINT64 Va, UINT32 Attr);
    /* +0xF0 */ NTSTATUS (*VcmFreeBound)(UINT64 BoundHandle);
    /* +0xF8 */ UINT64   (*VcmGetBoundStartAddr)(UINT64 BoundHandle);
    /* +0x100 */ UINT64  (*VcmGetBoundSize)(UINT64 BoundHandle);
    /* +0x108 */ NTSTATUS (*VcmBackFill)(UINT64 ResHandle);
    /* +0x110 */ NTSTATUS (*VcmBackUnfill)(UINT64 ResHandle);
    /* +0x118 */ NTSTATUS (*VcmClearFault)(UINT64 Handle);
    /* +0x120 */ NTSTATUS (*VcmBackInBound)(UINT64 BoundHandle, UINT64 Va, UINT64 Len, PMDL Mdl, UINT32 Attr);
    /* +0x128 */ NTSTATUS (*VcmUnbackInBound)(UINT64 BoundHandle, UINT64 Va, UINT64 Len);
    /* +0x130 */ NTSTATUS (*VcmGetFaultInfo)(UINT64 AvcmHandle, PSMMU_FAULT_INFO FaultInfo);
    /* +0x138 */ NTSTATUS (*VcmVirtualToPhysical)(UINT64 VcmHandle, UINT64 Va, UINT64 Len, PMDL MdlOut);
    /* +0x140 */ NTSTATUS (*VcmPartialBackUnback)(UINT64 ResHandle, PSMMU_PARTIAL_MAP_PAGE_LIST PageList);
    /* +0x148 */ UINT64   (*VcmGetPTBaseAddr)(UINT64 AvcmHandle);
    /* +0x150 */ NTSTATUS (*VcmBackContiguous)(UINT64 ResHandle, UINT64 PhysAddr, UINT64 Len);
    /* +0x158 */ NTSTATUS (*SmmuSetPRRCfg)(PVOID Context, UINT64 Value);
    /* +0x160 */ NTSTATUS (*SmmuUnsetPRRCfg)(PVOID Context);
    /* +0x168 */ PVOID    VcmGetSecureFaultInfo; /* NULL */
    /* +0x170 */ NTSTATUS (*IommuGetARIDConfig)(PVOID Context, SMMU_E_CLIENT_ID ClientId, PDEVICE_OBJECT Pdo, PSMMU_ARID_INFO_PACK Pack);
    /* +0x178 */ NTSTATUS (*IommuRegisterFaultCallBack)(PVOID Context, SMMU_E_CLIENT_ID ClientId, PFN_IOMMU_FAULT_CB Callback, PVOID ClientCtx);
    /* +0x180 */ BOOLEAN  (*IsMSFTHyperVEnabled)(void);
    /* +0x188 */ NTSTATUS (*VcmFlushTLB)(UINT64 VcmHandle);
    /* --- End of V0 / GUID_V3 (0x190 = 400 bytes) --- */
    /* +0x190 */ NTSTATUS (*VcmPutDomainInPassThrough)(PVOID Context, UINT64 AvcmHandle, BOOLEAN EnablePassThrough);
    /* --- End of V1 / GUID_V4 (0x198 = 408 bytes) --- */
    /* +0x198 */ NTSTATUS (*SmmuSetPowerState)(PVOID Context, BOOLEAN On, SMMU_E_CLIENT_ID ClientId);
    /* --- End of V2 / GUID_V5 (0x1A0 = 416 bytes) --- */
} SMMU_DRIVER_INTERFACE_2, *PSMMU_DRIVER_INTERFACE_2;

C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, Signature)                  == 0x020);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, SmmuSetState)               == 0x028);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, VcmCreate)                  == 0x050);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, VcmBack)                    == 0x090);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, VcmAssoc)                   == 0x0A0);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, VcmActivate)                == 0x0B0);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, VcmCreateBound)             == 0x0D0);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, VcmBackInBound)             == 0x120);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, VcmPartialBackUnback)       == 0x140);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, VcmGetPTBaseAddr)           == 0x148);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, VcmBackContiguous)          == 0x150);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, VcmGetSecureFaultInfo)      == 0x168);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, IommuGetARIDConfig)         == 0x170);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, IommuRegisterFaultCallBack) == 0x178);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, IsMSFTHyperVEnabled)        == 0x180);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, VcmFlushTLB)                == 0x188);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, VcmPutDomainInPassThrough)  == 0x190);
C_ASSERT(offsetof(SMMU_DRIVER_INTERFACE_2, SmmuSetPowerState)          == 0x198);
C_ASSERT(sizeof(SMMU_DRIVER_INTERFACE_2)                               == 0x1A0);

/* ==================== VCM / PageTable Attribute Bits ==================== */

#define VCM_CREATE_ATTR_PT_CACHED       (1U << 0)
#define VCM_CREATE_ATTR_ACVM_HLOS       (1U << 2) /* 0x04 */
#define VCM_CREATE_ATTR_ACVM_CP_B       (1U << 3) /* 0x08 */
#define VCM_CREATE_ATTR_ACVM_CP_P       (1U << 4) /* 0x10 */
#define VCM_CREATE_ATTR_ACVM_CP_NP      (1U << 6) /* 0x40 */

#define VCM_ASSOC_ATTR_HIGH_RANGE       (1U << 0) /* 0 = TTBR0 Low, 1 = TTBR1 High */

#define VCM_BOUND_ATTR_PRE_RESERVE_PT   (1U << 1)
#define VCM_BOUND_ATTR_BACK_IN_BOUND    (1U << 2)

#define VCM_RES_ATTR_CACHE_NC_NC        (1U << 0)  /* -> MAIR idx 2 (0x44) */
#define VCM_RES_ATTR_SECURE_NS0         (1U << 4)  /* -> PTE.NS = 0 */
#define VCM_RES_ATTR_PERM_PRIV          (1U << 5)
#define VCM_RES_ATTR_PERM_USER          (1U << 6)
#define VCM_RES_ATTR_PERM_EXEC          (1U << 7)
#define VCM_RES_ATTR_PERM_WRITE         (1U << 8)
#define VCM_RES_ATTR_PERM_READ          (1U << 9)
#define VCM_RES_ATTR_GUARD_PAGE         (1U << 10)
#define VCM_RES_ATTR_PARTIAL_MAP        (1U << 11)
#define VCM_RES_ATTR_CACHE_UNSUPPORTED  (1U << 13)
#define VCM_RES_ATTR_CACHE_WB_RWA       (1U << 14) /* -> MAIR idx 3 (0x77) */
#define VCM_RES_ATTR_CACHE_OWB_RWA_INC  (1U << 16) /* -> MAIR idx 5 (0xF4) */
#define VCM_RES_ATTR_CACHE_OWB_RWA_IWB  (1U << 17) /* -> MAIR idx 6 (0xFF) */
#define VCM_RES_ATTR_CACHE_OWB_RA_IWB   (1U << 18) /* -> MAIR idx 7 (0xEF) */
#define VCM_RES_ATTR_CACHE_OWB_RA_INC   (1U << 19) /* -> MAIR idx 0 (0xE4) */
#define VCM_RES_ATTR_CACHE_OWB_NRWA_IWB (1U << 20) /* -> MAIR idx 4 (0xCF) */

/* Exact Qualcomm MAIR0 / MAIR1 values */
#define QCSMMU_ARM64_MAIR0_VALUE        0x774400E4U
#define QCSMMU_ARM64_MAIR1_VALUE        0xEFFFF4CFU

/* Internal barker magic values */
#define QCSMMU_CONFIG_BARKER_FRONT      0x1A2B3C4DU
#define QCSMMU_CONFIG_BARKER_BACK       0xA1B2C3D4U
#define QCSMMU_VCM_BARKER               0x01020304U
#define QCSMMU_RES_BARKER               0x04030201U
#define QCSMMU_BOUND_BARKER             0x02040608U
#define QCSMMU_AVCM_BARKER              0x05060708U

/* ==================== Diagnostic IOCTLs (\\.\QcSmmu8750, Admin/System SDDL) ==================== */

#define FILE_DEVICE_QCSMMU8750          0x8751U
#define IOCTL_QCSMMU8750_GET_STATS      ((FILE_DEVICE_QCSMMU8750 << 16) | (0x0001U << 14) | (0x800U << 2) | 0U)
#define IOCTL_QCSMMU8750_GET_TABLE      ((FILE_DEVICE_QCSMMU8750 << 16) | (0x0001U << 14) | (0x801U << 2) | 0U)

typedef struct _QCSMMU8750_STATS {
    UINT32 StructVersion;               /* 3 */
    UINT32 DriverVersionPacked;         /* 0x02010000 = 2.1.0.0 */
    UINT32 EnableMask;
    UINT32 Flags;                       /* bit0=AppsReady, bit1=KgslReady, bit2=IoCoherentPtw, bit3=GuardPages,
                                           bit4=PoFxRegistered, bit5=DynamicCbAssign, bit6=StallOnFault */
    UINT32 TableTotalRows;              /* 177 */
    UINT32 TableAppsHlosRows;           /* 100 */
    UINT32 TableAppsNonHlosRows;        /* 70 */
    UINT32 TableKgslHlosRows;           /* 5 */
    UINT32 TableKgslNonHlosRows;        /* 2 */
    INT32  AppsMdpCb;
    UINT32 AppsNumCb;
    UINT32 AppsNumSmr;
    UINT32 AppsCbUsedLo;
    UINT32 AppsCbUsedMid;
    UINT32 AppsCbUsedHi;
    UINT32 AppsSmrBoundCount;
    UINT32 KgslNumCb;
    UINT32 KgslNumSmr;
    UINT32 KgslCbUsedMask;
    UINT32 KgslCb0RefCount;
    UINT32 ActiveVcmCount;
    UINT32 ActiveAvcmCount;
    UINT32 ActiveResCount;
    UINT32 ActiveBoundCount;
    UINT32 ActivePtCount;
    UINT32 NonHlosNoopCount;
    UINT32 NonHlosRejectedHwCount;
    UINT32 TlbFlushCount;
    UINT32 TlbFlushVaCount;
    /* Phase 1 Upgrade Telemetry */
    UINT32 XblAppsGroupCount;           /* Live XBL-discovered APPS SMR groups */
    UINT32 XblKgslGroupCount;           /* Live XBL-discovered KGSL SMR groups */
    UINT32 RegOverlayAcceptedCount;     /* Firewall-approved CTXI/S2CB/OFFI records */
    UINT32 RegOverlayRejectedCount;     /* Rejected invalid/non-HLOS Registry entries */
    UINT32 PoFxAppsFState;              /* 0 = F0 Active, 1 = F1 Idle */
    UINT32 PoFxKgslFState;              /* 0 = F0 Active, 1 = F1 Idle */
    UINT32 PoFxAppsRefCount;
    UINT32 PoFxKgslRefCount;
    UINT32 PoFxAppsTransitions;
    UINT32 PoFxKgslTransitions;
    UINT32 Superpage2MbMapCount;        /* 2 MiB L2 block superpage mappings */
    UINT32 Superpage2MbSplitCount;      /* 2 MiB L2 block BBM splits */
    UINT32 CoherentPtwBarrierCount;     /* dsb ishst fast-path count (IoCoherentPtw=1) */
    UINT32 NonCoherentCacheFlushCount;  /* dc cvac count (IoCoherentPtw=0) */
    /* v2.1.0.0 Optimization Telemetry */
    UINT32 PtPoolCachedPages;           /* Free 4KB PT pages cached in lookaside pool */
    UINT32 PtPoolHitCount;              /* 4KB PT allocations satisfied from lookaside pool */
    UINT32 PtPoolMissCount;             /* 4KB PT allocations hitting physical allocator */
    UINT32 L3ReclaimedCount;            /* Empty L3 page tables reclaimed on unmap */
    UINT32 TlbFlushFastPathCount;       /* TLB flushes skipping PoFx acquire/release on attached domains */
    UINT32 FastResumeRestoreCount;      /* Attached HLOS domains restored on EnableFastResume D0 entry */
} QCSMMU8750_STATS, *PQCSMMU8750_STATS;
