/*
 * qcspmi8750.h — Native SM8750P SPMI PMIC Arbiter v7 ABI, IOCTLs & Portable Core
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P EL1, Windows 11 ARM64)
 *         ACPI\VEN_QCOM&DEV_0F0B&SUBSYS_NUBI8750 / ACPI\QCOM0F0B
 *
 * Compiles cleanly under both WDK 10.0.28000.0 KMDF 1.33 (_KERNEL_MODE) and
 * POSIX host unit tests (GCC ASan + UBSan).
 */

#pragma once

#ifdef _KERNEL_MODE
#include <ntddk.h>
#include <wdf.h>
#else
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#ifndef _WINDOWS_HOST_SHIM_TYPES
#define _WINDOWS_HOST_SHIM_TYPES
typedef uint8_t  UCHAR;
typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef uint64_t ULONGLONG;
typedef int32_t  LONG;
typedef uint8_t  BOOLEAN;
typedef int32_t  NTSTATUS;
typedef void*    PVOID;
typedef size_t   SIZE_T;
typedef ULONG*   PULONG;
typedef UCHAR*   PUCHAR;
typedef USHORT*  PUSHORT;
#define _In_
#define _Out_
#define _Out_opt_
#define _Inout_
#define _In_reads_(x)
#define _Out_writes_(x)
#ifndef TRUE
#define TRUE  1
#define FALSE 0
#endif
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS            ((NTSTATUS)0x00000000L)
#define STATUS_UNSUCCESSFUL       ((NTSTATUS)0xC0000001L)
#define STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000DL)
#define STATUS_ACCESS_DENIED      ((NTSTATUS)0xC0000022L)
#define STATUS_DEVICE_NOT_READY   ((NTSTATUS)0xC00000A3L)
#define STATUS_IO_TIMEOUT         ((NTSTATUS)0xC00000B5L)
#define STATUS_IO_DEVICE_ERROR    ((NTSTATUS)0xC0000185L)
#define NT_SUCCESS(Status)        (((NTSTATUS)(Status)) >= 0)
#endif
#endif /* _WINDOWS_HOST_SHIM_TYPES */
#ifndef _NP05J_HOST_EXTRA_SHIM_TYPES
#define _NP05J_HOST_EXTRA_SHIM_TYPES
typedef int64_t  LONGLONG;
typedef LONG*    PLONG;
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED      ((NTSTATUS)0xC00000BBL)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL   ((NTSTATUS)0xC0000023L)
#endif
#ifndef STATUS_NOT_FOUND
#define STATUS_NOT_FOUND          ((NTSTATUS)0xC0000225L)
#endif
#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((ULONG)(DeviceType) << 16) | ((ULONG)(Access) << 14) | ((ULONG)(Function) << 2) | (ULONG)(Method))
#endif
#ifndef FILE_DEVICE_UNKNOWN
#define FILE_DEVICE_UNKNOWN       0x00000022U
#endif
#ifndef METHOD_BUFFERED
#define METHOD_BUFFERED           0U
#endif
#ifndef FILE_ANY_ACCESS
#define FILE_ANY_ACCESS           0U
#endif
#ifndef FILE_READ_ACCESS
#define FILE_READ_ACCESS          1U
#endif
#ifndef FILE_WRITE_ACCESS
#define FILE_WRITE_ACCESS         2U
#endif
#ifndef RTL_NUMBER_OF
#define RTL_NUMBER_OF(a)          (sizeof(a) / sizeof((a)[0]))
#endif
#ifndef C_ASSERT
#define C_ASSERT(e)               _Static_assert((e), #e)
#endif
#endif /* _NP05J_HOST_EXTRA_SHIM_TYPES */
#endif /* _KERNEL_MODE */

/* ============================================================================
 * 1. SM8750P SPMI PMIC Arbiter v7 Physical Sub-Regions (Zero _CRS Overlap)
 * ============================================================================ */

#define QCSPMI8750_APID_MAP_PA      0x0C402000ULL /* 4 KiB: core + 0x2000 (1024 x 4B) */
#define QCSPMI8750_APID_MAP_LEN     0x00001000U
#define QCSPMI8750_CNFG_PA          0x0C42D000ULL /* 8 KiB: cnfg owner table @ +0x000 */
#define QCSPMI8750_CNFG_LEN         0x00002000U
#define QCSPMI8750_OBSRVR_PA        0x0C440000ULL /* 32 KiB: EE0 observer (1024 x 0x20) */
#define QCSPMI8750_OBSRVR_LEN       0x00008000U
#define QCSPMI8750_CHNLS_PA         0x0C500000ULL /* 4 MiB: channels (1024 x 0x1000) */
#define QCSPMI8750_CHNLS_LEN        0x00400000U

#define QCSPMI8750_MAX_APIDS        1024U
#define QCSPMI8750_MAX_XFER_LEN     256U
#define QCSPMI8750_EE_APSS          0U            /* HLOS / APSS Execution Environment */

#define QCSPMI8750_MAP_BIT_APIDMAP  (1U << 0)
#define QCSPMI8750_MAP_BIT_CNFG     (1U << 1)
#define QCSPMI8750_MAP_BIT_OBSRVR   (1U << 2)
#define QCSPMI8750_MAP_BIT_CHNLS    (1U << 3)
#define QCSPMI8750_MAP_MASK_ALL     0x0FU

/* ============================================================================
 * 2. Symbolic Link, Device Interface & QueryInterface ABI (SOC-2 Parity)
 * ============================================================================ */

#define QCSPMI8750_SYMLINK          L"\\DosDevices\\QcSpmi8750"

/* Device Interface: {A44DA282-4B15-4271-82C3-A69A08119097} */
#define QCSPMI8750_DEVIF_GUID_INIT \
    { 0xa44da282U, 0x4b15U, 0x4271U, { 0x82, 0xc3, 0xa6, 0x9a, 0x08, 0x11, 0x90, 0x97 } }

/* QueryInterface:   {72C96E71-EB2D-48E3-99AC-9894A59F9C4C} */
#define QCSPMI8750_QI_GUID_INIT \
    { 0x72c96e71U, 0xeb2dU, 0x48e3U, { 0x99, 0xac, 0x98, 0x94, 0xa5, 0x9f, 0x9c, 0x4c } }

#ifdef _KERNEL_MODE
typedef NTSTATUS (*PFN_QCSPMI8750_READ)(
    _In_  PVOID  Context,
    _In_  UCHAR  Sid,
    _In_  USHORT RegAddr16,
    _Out_writes_(Length) PUCHAR Buffer,
    _In_  ULONG  Length,
    _Out_opt_ PULONG BytesRead
    );

typedef NTSTATUS (*PFN_QCSPMI8750_WRITE)(
    _In_ PVOID        Context,
    _In_ UCHAR        Sid,
    _In_ USHORT       RegAddr16,
    _In_reads_(Length) const UCHAR *Buffer,
    _In_ ULONG        Length
    );

typedef NTSTATUS (*PFN_QCSPMI8750_QUERY_OWNER)(
    _In_  PVOID   Context,
    _In_  UCHAR   Sid,
    _In_  USHORT  PeriphAddr,
    _Out_ PLONG   OutApid,
    _Out_ PULONG  OutOwnerEe
    );

typedef struct _QCSPMI8750_BUS_INTERFACE {
    INTERFACE                   InterfaceHeader;
    PFN_QCSPMI8750_READ         Read;
    PFN_QCSPMI8750_WRITE        Write;
    PFN_QCSPMI8750_QUERY_OWNER  QueryOwner;
} QCSPMI8750_BUS_INTERFACE, *PQCSPMI8750_BUS_INTERFACE;
#endif /* _KERNEL_MODE */

/* ============================================================================
 * 3. IOCTLs & Structures (SOC-2 0x85b524xx + Native 0x891 Info/Owner Probe)
 * ============================================================================ */

#define IOCTL_QCSPMI_READ           0x85b5240cU
#define IOCTL_QCSPMI_WRITE          0x85b52410U
#define IOCTL_QCSPMI_EXT_READ       0x85b52414U
#define IOCTL_QCSPMI_EXT_WRITE      0x85b52418U
#define IOCTL_QCSPMI8750_QUERY_INFO CTL_CODE(FILE_DEVICE_UNKNOWN, 0x891, METHOD_BUFFERED, FILE_READ_ACCESS)

C_ASSERT(IOCTL_QCSPMI8750_QUERY_INFO == 0x00226244U);

#define QCSPMI8750_INFO_VERSION     1U

typedef struct _QCSPMI_XFER_HDR {
    ULONG SidBusFlags; /* bits[3:0]=SID (0..15), bits[7:4]=BusId, bits[31:8]=Flags */
    ULONG RegAddr16;   /* 16-bit SPMI peripheral + register address (0x0000..0xFFFF) */
    ULONG Length;      /* Byte count (1..256, within single 256-byte peripheral) */
} QCSPMI_XFER_HDR, *PQCSPMI_XFER_HDR;
C_ASSERT(sizeof(QCSPMI_XFER_HDR) == 12);

typedef struct _QCSPMI8750_OWNER_QUERY {
    UCHAR  Sid;        /* 4-bit SPMI Slave ID (0..15) */
    UCHAR  Reserved;
    USHORT PeriphAddr; /* 16-bit peripheral base address (high byte = PPID[7:0]) */
} QCSPMI8750_OWNER_QUERY, *PQCSPMI8750_OWNER_QUERY;
C_ASSERT(sizeof(QCSPMI8750_OWNER_QUERY) == 4);

typedef struct _QCSPMI8750_INFO {
    ULONG  Version;           /* +0x00: QCSPMI8750_INFO_VERSION (1) */
    ULONG  StructSize;        /* +0x04: sizeof(QCSPMI8750_INFO) == 64 */
    ULONG  MappedMask;        /* +0x08: bit0=ApidMap, b1=Cnfg, b2=Obsrvr, b3=Chnls */
    ULONG  TotalValidApids;   /* +0x0C: count of non-zero APID map entries */
    ULONG  Ee0ApidCount;      /* +0x10: count of APIDs owned by APSS (EE0) */
    ULONG  ReadCount;         /* +0x14: successful SPMI read transactions */
    ULONG  WriteCount;        /* +0x18: successful EE0 SPMI write transactions */
    ULONG  BlockedWriteCount; /* +0x1C: writes rejected with STATUS_ACCESS_DENIED (OwnerEE != 0) */
    ULONG  ErrorCount;        /* +0x20: transport/validation error count */
    ULONG  QueryValid;        /* +0x24: 1 if an OWNER_QUERY input was evaluated */
    UCHAR  QuerySid;          /* +0x28: queried SID */
    UCHAR  Reserved0;         /* +0x29: padding */
    USHORT QueryPeriphAddr;   /* +0x2A: queried 16-bit peripheral address */
    LONG   QueryApid;         /* +0x2C: resolved APID (-1 if unmapped) */
    ULONG  QueryOwnerEe;      /* +0x30: Owner EE (0..7, or 0xFFFFFFFF if unmapped) */
    ULONG  QueryIsEe0;        /* +0x34: 1 if QueryApid >= 0 && QueryOwnerEe == 0 */
    ULONG  QueryRawApidEntry; /* +0x38: raw 32-bit ApidMap[QueryApid] entry */
    ULONG  Reserved1;         /* +0x3C: reserved (0) */
} QCSPMI8750_INFO, *PQCSPMI8750_INFO;
C_ASSERT(sizeof(QCSPMI8750_INFO) == 64);

/* ============================================================================
 * 4. Portable Pure-C SPMI v7 Decode, Policy & Validation Helpers (Host-Tested)
 * ============================================================================ */

static __inline UCHAR QcSpmiExtractSid(_In_ ULONG SidBusFlags)
{
    return (UCHAR)(SidBusFlags & 0x0FU);
}

/* Encode 12-bit PPID = (SID[3:0] << 8) | PeriphAddr[15:8] */
static __inline ULONG QcSpmiEncodePpid(_In_ UCHAR Sid, _In_ USHORT PeriphAddr)
{
    return (((ULONG)Sid & 0x0FU) << 8) | (((ULONG)PeriphAddr >> 8) & 0xFFU);
}

/* Decode raw SPMI PMIC Arbiter v7 APID_MAP word:
 *   bits[19:16] = 4-bit Slave ID (SID)
 *   bits[15:8]  = 8-bit Peripheral ID (PPID high byte)
 *   bits[19:8]  = 12-bit combined PPID
 */
static __inline ULONG QcSpmiDecodeApidMapEntry(
    _In_      ULONG  RawEntry,
    _Out_opt_ PUCHAR OutSid,
    _Out_opt_ PUCHAR OutPeriphId
    )
{
    UCHAR sid = (UCHAR)((RawEntry >> 16) & 0x0FU);
    UCHAR pid = (UCHAR)((RawEntry >> 8) & 0xFFU);
    if (OutSid != NULL) {
        *OutSid = sid;
    }
    if (OutPeriphId != NULL) {
        *OutPeriphId = pid;
    }
    return ((RawEntry >> 8) & 0xFFFU);
}

/* Strict EE0 Write Interlock: ONLY APSS (EE0) is permitted to write SPMI channels */
static __inline NTSTATUS QcSpmiEnforceEe0WritePolicy(
    _In_    ULONG  OwnerEe,
    _Inout_ PULONG BlockedWriteCount
    )
{
    if (OwnerEe != QCSPMI8750_EE_APSS) {
        if (BlockedWriteCount != NULL) {
            (*BlockedWriteCount)++;
        }
        return STATUS_ACCESS_DENIED;
    }
    return STATUS_SUCCESS;
}

/* Validate SPMI IOCTL transfer bounds (prevents integer overflow & cross-peripheral spillover) */
static __inline NTSTATUS QcSpmiValidateXferBounds(
    _In_ ULONG   SidBusFlags,
    _In_ ULONG   RegAddr16,
    _In_ ULONG   Length,
    _In_ BOOLEAN IsWrite,
    _In_ SIZE_T  InputBufferLength,
    _In_ SIZE_T  OutputBufferLength
    )
{
    ULONG regOff;
    (void)SidBusFlags;

    if (RegAddr16 > 0xFFFFU) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Length == 0U || Length > QCSPMI8750_MAX_XFER_LEN) {
        return STATUS_INVALID_PARAMETER;
    }
    regOff = RegAddr16 & 0xFFU;
    if ((regOff + Length) > 0x100U) {
        /* Reject transfers that would spill into an adjacent peripheral (different APID/EE!) */
        return STATUS_INVALID_PARAMETER;
    }
    if (InputBufferLength < sizeof(QCSPMI_XFER_HDR)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (IsWrite) {
        if ((InputBufferLength - sizeof(QCSPMI_XFER_HDR)) < (SIZE_T)Length) {
            return STATUS_BUFFER_TOO_SMALL;
        }
    } else {
        if (OutputBufferLength < (SIZE_T)Length) {
            return STATUS_BUFFER_TOO_SMALL;
        }
    }
    return STATUS_SUCCESS;
}

/* Portable table-driven APID resolver matching SpmiV7FindApid (prefers EE0 when duplicated) */
static __inline LONG QcSpmiFindApidInTables(
    _In_reads_(Count) const ULONG *ApidMap,
    _In_reads_(Count) const ULONG *OwnerTable,
    _In_ ULONG  Count,
    _In_ UCHAR  Sid,
    _In_ USHORT PeriphAddr
    )
{
    ULONG targetPpid;
    ULONG maxEntries;
    LONG  firstMatch = -1;

    if (ApidMap == NULL || Count == 0U) {
        return -1;
    }
    targetPpid = QcSpmiEncodePpid(Sid, PeriphAddr);
    maxEntries = (Count > QCSPMI8750_MAX_APIDS) ? QCSPMI8750_MAX_APIDS : Count;

    for (ULONG apid = 0U; apid < maxEntries; apid++) {
        ULONG raw = ApidMap[apid];
        if (raw == 0U) {
            continue;
        }
        if (QcSpmiDecodeApidMapEntry(raw, NULL, NULL) == targetPpid) {
            if (OwnerTable != NULL && (OwnerTable[apid] & 0x7U) == QCSPMI8750_EE_APSS) {
                return (LONG)apid;
            }
            if (firstMatch < 0) {
                firstMatch = (LONG)apid;
            }
        }
    }
    return firstMatch;
}
