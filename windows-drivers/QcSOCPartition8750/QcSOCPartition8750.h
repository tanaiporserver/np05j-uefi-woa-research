/*
 * QcSOCPartition8750.h — Safe Read-Only Virtual QcSOCPartition ABI, Path Sanitizer & Core Engine
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P "Sun"/"Pakala", EL1 Gunyah)
 *         ACPI\VEN_QCOM&DEV_0FFD&SUBSYS_NUBI8750 / ACPI\QCOM0FFD
 *
 * STRICT SAFETY INVARIANT:
 *   - NEVER opens \Device\Harddisk* or issues ANY raw disk/GPT/partition read or write.
 *   - ZERO conflict with SanPolicy = 3 Android UFS EDL protection.
 *   - Virtual read-only backing store: \SystemRoot\System32\drivers\np05j_dpp\
 *   - ALL write/format/delete/raw-GPT IOCTLs strictly return STATUS_ACCESS_DENIED.
 *
 * Evidence Basis (Observed in staged QcSOCPartition8480.sys):
 *   - Symbolic Link:       \DosDevices\QcSOCPartitionDevice (0x53ca8 -> utf16le@0x66598)
 *   - DeviceInterface:     {5F797E8F-E6A4-41F0-B5A8-560A4D0BBC20}
 *   - IOCTL dispatch pool: 0x5e50c..0x5e544 (0xECAF2B46..5E, 0xECAF32B2..CE)
 *   - Output envelope:     0x14-byte header {IoctlCode, Status, RequiredSize, Reserved, DataSize}
 *                          followed by payload at +0x14 (observed 0x3665c, 0x38bc4, 0x58308, 0x5e230).
 *   - Input item name:     UTF-16LE at in+0x58 (observed 0x38a8c, 0x57f38, 0x396b8).
 *   - QueryProp (0x32C6):  PropId at in+0x118 (0x58+0xC0): 1=flags, 2=size, 3=offset, 4=index (0x38abc).
 *   - QueryStats (0x32CA): StatId at in+0x11C (0x58+0xC4): 1..14 -> 4-byte UINT32 (0x38fe4).
 *   - EnumItems (0x32CE):  0xF4-byte RWFS item records (ItemName@0x00, TypeName@0x62, Flags@0xC4,
 *                          Size@0xC8, Valid@0xCC, Offset@0xD0) (0x39718..0x39894).
 *   - ReadHeader (0x32B2): 0x88-byte 'RWFS' (0x53465752) header (0x360b4..0x36694).
 *
 * Compiles cleanly under both Windows KMDF 1.33 (_KERNEL_MODE) and POSIX host unit tests.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef _KERNEL_MODE
#include <ntddk.h>
#define QCSP_INLINE static __inline
#else
#ifndef _QCSP_HOST_NT_SHIM
#define _QCSP_HOST_NT_SHIM
typedef uint8_t  UCHAR;
typedef uint16_t USHORT;
typedef uint16_t WCHAR;
typedef uint32_t UINT32;
typedef uint32_t ULONG;
typedef int32_t  INT32;
typedef uint64_t UINT64;
typedef uint64_t ULONGLONG;
typedef int32_t  NTSTATUS;
typedef uint8_t  BOOLEAN;
typedef void    *PVOID;

#ifndef TRUE
#define TRUE  1U
#define FALSE 0U
#endif

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS                  ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER        ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_INVALID_DEVICE_REQUEST
#define STATUS_INVALID_DEVICE_REQUEST   ((NTSTATUS)0xC0000010L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED            ((NTSTATUS)0xC0000022L)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL         ((NTSTATUS)0xC0000023L)
#endif
#ifndef STATUS_OBJECT_NAME_INVALID
#define STATUS_OBJECT_NAME_INVALID      ((NTSTATUS)0xC0000033L)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND    ((NTSTATUS)0xC0000034L)
#endif
#ifndef STATUS_OBJECT_PATH_NOT_FOUND
#define STATUS_OBJECT_PATH_NOT_FOUND    ((NTSTATUS)0xC000003AL)
#endif
#ifndef STATUS_INSUFFICIENT_RESOURCES
#define STATUS_INSUFFICIENT_RESOURCES   ((NTSTATUS)0xC000009AL)
#endif

#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#define FILE_DEVICE_UNKNOWN 0x00000022U
#define METHOD_BUFFERED     0U
#define FILE_READ_ACCESS    0x0001U
#endif
#endif /* _QCSP_HOST_NT_SHIM */
#define QCSP_INLINE static inline
#endif /* _KERNEL_MODE */

/* ============================================================================
 * 1. Device Names, Limits & IOCTL Codes
 * ============================================================================ */

#define QCSOCPART8750_SYMLINK               L"\\DosDevices\\QcSOCPartitionDevice"
#define QCSOCPART8750_DPP_DIR_NT            L"\\SystemRoot\\System32\\drivers\\np05j_dpp"
#define QCSOCPART8750_DPP_DIR_PREFIX        L"\\SystemRoot\\System32\\drivers\\np05j_dpp\\"

#define QCSOCPART_MAX_NAME_CHARS            128U
#define QCSOCPART_MAX_READ_BYTES            (1024U * 1024U) /* 1 MiB safety cap */
#define QCSOCPART_MAX_ENUM_ITEMS            64U

#define QCSOCPART_IN_NAME_OFFSET            0x58U
#define QCSOCPART_IN_NAME_FIELD_BYTES       0xC0U           /* 96 WCHARs before PropId */
#define QCSOCPART_IN_PROP_ID_OFFSET         0x118U          /* 0x58 + 0xC0 */
#define QCSOCPART_IN_STAT_ID_OFFSET         0x11CU          /* 0x58 + 0xC4 */

/* Raw GPT / Partition IOCTLs (Observed 0x5e510..0x5e528 + prompt range 0x2B3E..5A): ALL DENIED */
#define IOCTL_QCSOCPART_RAW_GPT_MIN         0xECAF2B3EU
#define IOCTL_QCSOCPART_RAW_GPT_MAX         0xECAF2B5EU

/* RWFS / DPP IOCTLs (Observed 0x5e50c, 0x5e52c..0x5e544) */
#define IOCTL_QCSOCPART_RWFS_READ_HEADER    0xECAF32B2U     /* 0xCAC: Read RWFS header (RO) */
#define IOCTL_QCSOCPART_RWFS_FORMAT         0xECAF32B6U     /* 0xCAD: Format (DENIED) */
#define IOCTL_QCSOCPART_RWFS_WRITE_ITEM     0xECAF32BAU     /* 0xCAE: Write DPP item (DENIED) */
#define IOCTL_QCSOCPART_RWFS_DELETE_ITEM    0xECAF32BEU     /* 0xCAF: Delete DPP item (DENIED) */
#define IOCTL_QCSOCPART_RWFS_READ_ITEM      0xECAF32C2U     /* 0xCB0: Read DPP item (RO) */
#define IOCTL_QCSOCPART_RWFS_QUERY_PROP     0xECAF32C6U     /* 0xCB1: Query DPP item prop (RO) */
#define IOCTL_QCSOCPART_RWFS_QUERY_STATS    0xECAF32CAU     /* 0xCB2: Query RWFS stats (RO) */
#define IOCTL_QCSOCPART_RWFS_ENUM_ITEMS     0xECAF32CEU     /* 0xCB3: Enumerate DPP items (RO) */

/* Read-Only Diagnostic IOCTL */
#define IOCTL_QCSOCPART8750_GET_STATS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x895U, METHOD_BUFFERED, FILE_READ_ACCESS)

#define QCSOCPART_RWFS_MAGIC                0x53465752U     /* 'RWFS' */
#define QCSOCPART_RWFS_VERSION              1U
#define QCSOCPART_RWFS_BLOCK_SIZE           0x1000U
#define QCSOCPART_RWFS_HEADER_SIZE          0x88U           /* 136 bytes (Observed 0x360b4) */
#define QCSOCPART_RWFS_ITEM_SIZE            0xF4U           /* 244 bytes (Observed 0x39720) */
#define QCSOCPART_RWFS_VIRTUAL_CAPACITY     0x00100000U     /* 1 MiB virtual RO */
#define QCSOCPART_RWFS_FLAG_READONLY        0x00000001U

#define QCSOCPART_PROP_FLAGS                1U
#define QCSOCPART_PROP_SIZE                 2U
#define QCSOCPART_PROP_OFFSET               3U
#define QCSOCPART_PROP_INDEX                4U

#define QCSOCPART8750_STATS_VERSION         1U

/* ============================================================================
 * 2. Wire Structures (Exact Observed Layouts)
 * ============================================================================ */

typedef struct _QCSOCPART_OUT_HDR {
    UINT32 IoctlCode;    /* +0x00 */
    INT32  Status;       /* +0x04 */
    UINT32 RequiredSize; /* +0x08 */
    UINT32 Reserved;     /* +0x0C */
    UINT32 DataSize;     /* +0x10: IN capacity (or 0=avail), OUT written bytes */
} QCSOCPART_OUT_HDR, *PQCSOCPART_OUT_HDR;

typedef struct _QCSOCPART_RWFS_HEADER {
    UINT32 Magic;             /* +0x00: 'RWFS' (0x53465752) */
    UINT32 Version;           /* +0x04: 1 */
    UINT32 HeaderSize;        /* +0x08: 0x88 */
    UINT32 Flags;             /* +0x0C: QCSOCPART_RWFS_FLAG_READONLY */
    UINT32 Reserved10;        /* +0x10: 0 */
    UINT32 BlockSize;         /* +0x14: 0x1000 (non-zero; divisor at 0x582b4) */
    UINT32 Reserved18;        /* +0x18: 0 */
    UINT32 TotalHeaderBytes;  /* +0x1C: 0x88 (checked at 0x36600) */
    UINT32 MaxCapacityBytes;  /* +0x20: 0x00100000 */
    UINT32 Reserved24[8];     /* +0x24..+0x43 */
    UINT32 SubHeaderFlags;    /* +0x44: QCSOCPART_RWFS_FLAG_READONLY */
    UINT32 SubHeaderVersion;  /* +0x48: 1 */
    UINT32 ItemTableOffset;   /* +0x4C: 0x88 (SubHeader + 0x08) */
    UINT32 ItemEntrySize;     /* +0x50: 0xF4 */
    UINT32 MaxItems;          /* +0x54: 64 (SubHeader + 0x10) */
    UINT32 DataAreaOffset;    /* +0x58: 0x1000 (SubHeader + 0x14) */
    UINT32 DataAreaSize;      /* +0x5C: 0x00100000 (SubHeader + 0x18) */
    UINT32 Reserved60[10];    /* +0x60..+0x87 */
} QCSOCPART_RWFS_HEADER, *PQCSOCPART_RWFS_HEADER;

typedef struct _QCSOCPART_RWFS_ITEM {
    uint16_t ItemName[49];    /* +0x00..+0x61: 98 bytes, UTF-16LE null-terminated */
    uint16_t TypeName[49];    /* +0x62..+0xC3: 98 bytes, UTF-16LE subdir/type */
    UINT32   Flags;           /* +0xC4: QCSOCPART_RWFS_FLAG_READONLY */
    UINT32   Size;            /* +0xC8: File size in bytes */
    UINT32   Valid;           /* +0xCC: 1 = active/valid */
    UINT32   Offset;          /* +0xD0: Virtual offset */
    UCHAR    Reserved[32];    /* +0xD4..+0xF3: 0 */
} QCSOCPART_RWFS_ITEM, *PQCSOCPART_RWFS_ITEM;

typedef struct _QCSOCPART8750_STATS {
    UINT32 Version;
    UINT32 StructSize;
    UINT32 ReadOnlyEnforced;
    UINT32 BackingDirExists;
    UINT32 ReadCount;
    UINT32 QueryPropCount;
    UINT32 EnumCount;
    UINT32 HeaderReadCount;
    UINT32 QueryStatsCount;
    UINT32 NotFoundCount;
    UINT32 PathRejectedCount;
    UINT32 BlockedWriteCount;
    UINT32 UnknownIoctlCount;
} QCSOCPART8750_STATS, *PQCSOCPART8750_STATS;

/* ============================================================================
 * 3. Pure-C Path Sanitizer (Rejects Traversal, Drive Letters, ADS, Control/Overflow)
 * ============================================================================ */

typedef struct _QCSOCPART_SANITIZED_PATH {
    uint16_t Nested[QCSOCPART_MAX_NAME_CHARS + 1U]; /* Safe relative path with '\' */
    uint16_t Flat[QCSOCPART_MAX_NAME_CHARS + 1U];   /* Flattened fallback ('\' -> '_') */
    UINT32   CharLen;
    BOOLEAN  HasSubdir;
} QCSOCPART_SANITIZED_PATH;

QCSP_INLINE void QcSocPartZeroMem(void *Dst, size_t Len)
{
    UCHAR *p = (UCHAR *)Dst;
    size_t i;
    for (i = 0U; i < Len; i++) {
        p[i] = 0U;
    }
}

QCSP_INLINE BOOLEAN QcSocPartIsSafeChar(uint16_t Ch)
{
    /* Strictly printable ASCII excluding Windows/NT path/wildcard/ADS metacharacters */
    if (Ch < 0x20U || Ch >= 0x7FU) {
        return FALSE;
    }
    if (Ch == (uint16_t)':' || Ch == (uint16_t)'*' || Ch == (uint16_t)'?' ||
        Ch == (uint16_t)'"' || Ch == (uint16_t)'<' || Ch == (uint16_t)'>' ||
        Ch == (uint16_t)'|') {
        return FALSE;
    }
    return TRUE;
}

/*
 * Sanitize an explicit-length UTF-16LE relative path (no embedded NULs permitted!).
 * Rejects:
 *   - Empty string or length > 128 chars
 *   - Leading or trailing '\' or '/'
 *   - Consecutive separators ('\\' / '//')
 *   - Any '..' substring or '.' / '..' path component
 *   - Any ':' (drive letters like C:\ or NTFS Alternate Data Streams)
 *   - Any NUL, control char (< 0x20 or >= 0x7F), or wildcard (* ? " < > |)
 *   - Segment ending with '.' or ' ' (Windows NTFS trailing strip bypass)
 */
QCSP_INLINE BOOLEAN QcSocPartSanitizeNameLen(
    const uint16_t           *Raw,
    size_t                    RawChars,
    QCSOCPART_SANITIZED_PATH *Out
)
{
    size_t i;
    size_t segLen = 0U;
    uint16_t prev = 0U;

    if (Raw == NULL || Out == NULL) {
        return FALSE;
    }
    QcSocPartZeroMem(Out, sizeof(*Out));

    if (RawChars == 0U || RawChars > QCSOCPART_MAX_NAME_CHARS) {
        return FALSE;
    }

    for (i = 0U; i < RawChars; i++) {
        uint16_t ch = Raw[i];

        if (ch == 0U) {
            return FALSE; /* Embedded NUL rejected */
        }
        if (ch == (uint16_t)'/') {
            ch = (uint16_t)'\\';
        }
        if (ch == (uint16_t)'\\') {
            if (i == 0U || i + 1U == RawChars || segLen == 0U) {
                return FALSE; /* Leading, trailing, or empty segment */
            }
            if (prev == (uint16_t)'.' || prev == (uint16_t)' ') {
                return FALSE; /* Trailing dot/space in segment */
            }
            Out->Nested[i] = (uint16_t)'\\';
            Out->Flat[i]   = (uint16_t)'_';
            Out->HasSubdir = TRUE;
            segLen = 0U;
            prev = ch;
            continue;
        }

        if (!QcSocPartIsSafeChar(ch)) {
            return FALSE;
        }
        if (ch == (uint16_t)'.' && prev == (uint16_t)'.') {
            return FALSE; /* Reject any ".." anywhere */
        }
        if (ch == (uint16_t)'.' && segLen == 0U) {
            /* Reject leading dot segment (blocks "." and ".." and hidden dotfiles) */
            if (i + 1U == RawChars || Raw[i + 1U] == (uint16_t)'\\' || Raw[i + 1U] == (uint16_t)'/' ||
                Raw[i + 1U] == (uint16_t)'.') {
                return FALSE;
            }
        }

        Out->Nested[i] = ch;
        Out->Flat[i]   = ch;
        segLen++;
        prev = ch;
    }

    if (segLen == 0U || prev == (uint16_t)'.' || prev == (uint16_t)' ') {
        return FALSE;
    }

    Out->Nested[RawChars] = 0U;
    Out->Flat[RawChars]   = 0U;
    Out->CharLen          = (UINT32)RawChars;
    return TRUE;
}

/*
 * Safely extract a null-terminated UTF-16LE string from an IOCTL input buffer at in+0x58.
 * Clamps safely to min(availWchars, QCSOCPART_MAX_NAME_CHARS + 1) and requires a NUL
 * terminator within the max length bound so non-terminated or oversized strings fail closed.
 */
QCSP_INLINE BOOLEAN QcSocPartExtractNameFromIoctl(
    const UCHAR              *InBuf,
    size_t                    InLen,
    QCSOCPART_SANITIZED_PATH *Out
)
{
    size_t availBytes;
    size_t availChars;
    size_t scanLimit;
    size_t len = 0U;
    BOOLEAN foundNul = FALSE;
    uint16_t localBuf[QCSOCPART_MAX_NAME_CHARS];

    if (InBuf == NULL || Out == NULL || InLen <= QCSOCPART_IN_NAME_OFFSET) {
        return FALSE;
    }

    availBytes = InLen - QCSOCPART_IN_NAME_OFFSET;
    availChars = availBytes / sizeof(uint16_t);
    if (availChars == 0U) {
        return FALSE;
    }

    scanLimit = (availChars < (QCSOCPART_MAX_NAME_CHARS + 1U))
                    ? availChars
                    : (QCSOCPART_MAX_NAME_CHARS + 1U);

    for (len = 0U; len < scanLimit; len++) {
        size_t byteOff = QCSOCPART_IN_NAME_OFFSET + (len * 2U);
        uint16_t ch = (uint16_t)((uint16_t)InBuf[byteOff] | ((uint16_t)InBuf[byteOff + 1U] << 8));
        if (ch == 0U) {
            foundNul = TRUE;
            break;
        }
        if (len >= QCSOCPART_MAX_NAME_CHARS) {
            return FALSE; /* Exceeds 128 chars */
        }
        localBuf[len] = ch;
    }

    if (!foundNul || len == 0U) {
        return FALSE;
    }

    return QcSocPartSanitizeNameLen(localBuf, len, Out);
}

QCSP_INLINE BOOLEAN QcSocPartIsBlockedWriteOrRawGptIoctl(UINT32 IoControlCode)
{
    if (IoControlCode >= IOCTL_QCSOCPART_RAW_GPT_MIN &&
        IoControlCode <= IOCTL_QCSOCPART_RAW_GPT_MAX) {
        return TRUE;
    }
    /* Block ALL 0xECAF2xxx raw partition control codes defensively */
    if ((IoControlCode & 0xFFFFF000U) == 0xECAF2000U) {
        return TRUE;
    }
    if (IoControlCode == IOCTL_QCSOCPART_RWFS_FORMAT ||
        IoControlCode == IOCTL_QCSOCPART_RWFS_WRITE_ITEM ||
        IoControlCode == IOCTL_QCSOCPART_RWFS_DELETE_ITEM) {
        return TRUE;
    }
    return FALSE;
}

/* ============================================================================
 * 4. Pluggable Read-Only Virtual Store Interface & Pure-C IOCTL Engine
 * ============================================================================ */

typedef NTSTATUS (*PFN_QCSP_VFS_QUERY_SIZE)(
    PVOID                           VfsCtx,
    const QCSOCPART_SANITIZED_PATH *Path,
    UINT32                         *OutSizeBytes
);

typedef NTSTATUS (*PFN_QCSP_VFS_READ_FILE)(
    PVOID                           VfsCtx,
    const QCSOCPART_SANITIZED_PATH *Path,
    UCHAR                          *OutBuf,
    UINT32                          OutBufCap,
    UINT32                         *OutBytesRead,
    UINT32                         *OutFileSize
);

typedef NTSTATUS (*PFN_QCSP_VFS_ENUM_FILES)(
    PVOID                  VfsCtx,
    const uint16_t        *Prefix,       /* NULL or empty means enumerate all */
    QCSOCPART_RWFS_ITEM   *OutItems,
    UINT32                 MaxItems,
    UINT32                *OutTotalMatched,
    UINT32                *OutTotalBytes
);

typedef struct _QCSOCPART_VFS_OPS {
    PVOID                   VfsCtx;
    PFN_QCSP_VFS_QUERY_SIZE QuerySize;
    PFN_QCSP_VFS_READ_FILE  ReadFile;
    PFN_QCSP_VFS_ENUM_FILES EnumFiles;
} QCSOCPART_VFS_OPS;

typedef struct _QCSOCPART_CORE_STATE {
    UINT32            BackingDirExists;
    UINT32            ReadCount;
    UINT32            QueryPropCount;
    UINT32            EnumCount;
    UINT32            HeaderReadCount;
    UINT32            QueryStatsCount;
    UINT32            NotFoundCount;
    UINT32            PathRejectedCount;
    UINT32            BlockedWriteCount;
    UINT32            UnknownIoctlCount;
    QCSOCPART_VFS_OPS Vfs;
} QCSOCPART_CORE_STATE;

QCSP_INLINE void QcSocPartCoreInit(QCSOCPART_CORE_STATE *State)
{
    if (State == NULL) {
        return;
    }
    QcSocPartZeroMem(State, sizeof(*State));
}

QCSP_INLINE UINT32 QcSocPartReadLe32(const UCHAR *Buf, size_t Offset)
{
    return ((UINT32)Buf[Offset + 0U]) |
           ((UINT32)Buf[Offset + 1U] << 8) |
           ((UINT32)Buf[Offset + 2U] << 16) |
           ((UINT32)Buf[Offset + 3U] << 24);
}

QCSP_INLINE void QcSocPartWriteLe32(UCHAR *Buf, size_t Offset, UINT32 Val)
{
    Buf[Offset + 0U] = (UCHAR)(Val & 0xFFU);
    Buf[Offset + 1U] = (UCHAR)((Val >> 8) & 0xFFU);
    Buf[Offset + 2U] = (UCHAR)((Val >> 16) & 0xFFU);
    Buf[Offset + 3U] = (UCHAR)((Val >> 24) & 0xFFU);
}

QCSP_INLINE void QcSocPartBuildSyntheticRwfsHeader(QCSOCPART_RWFS_HEADER *Hdr)
{
    QcSocPartZeroMem(Hdr, sizeof(*Hdr));
    Hdr->Magic            = QCSOCPART_RWFS_MAGIC;
    Hdr->Version          = QCSOCPART_RWFS_VERSION;
    Hdr->HeaderSize       = QCSOCPART_RWFS_HEADER_SIZE;
    Hdr->Flags            = QCSOCPART_RWFS_FLAG_READONLY;
    Hdr->BlockSize        = QCSOCPART_RWFS_BLOCK_SIZE;
    Hdr->TotalHeaderBytes = QCSOCPART_RWFS_HEADER_SIZE;
    Hdr->MaxCapacityBytes = QCSOCPART_RWFS_VIRTUAL_CAPACITY;
    Hdr->SubHeaderFlags   = QCSOCPART_RWFS_FLAG_READONLY;
    Hdr->SubHeaderVersion = QCSOCPART_RWFS_VERSION;
    Hdr->ItemTableOffset  = QCSOCPART_RWFS_HEADER_SIZE;
    Hdr->ItemEntrySize    = QCSOCPART_RWFS_ITEM_SIZE;
    Hdr->MaxItems         = QCSOCPART_MAX_ENUM_ITEMS;
    Hdr->DataAreaOffset   = QCSOCPART_RWFS_BLOCK_SIZE;
    Hdr->DataAreaSize     = QCSOCPART_RWFS_VIRTUAL_CAPACITY;
}

QCSP_INLINE void QcSocPartFillDiagStats(
    const QCSOCPART_CORE_STATE *State,
    QCSOCPART8750_STATS        *Out
)
{
    QcSocPartZeroMem(Out, sizeof(*Out));
    Out->Version           = QCSOCPART8750_STATS_VERSION;
    Out->StructSize        = (UINT32)sizeof(QCSOCPART8750_STATS);
    Out->ReadOnlyEnforced  = 1U;
    Out->BackingDirExists  = State->BackingDirExists;
    Out->ReadCount         = State->ReadCount;
    Out->QueryPropCount    = State->QueryPropCount;
    Out->EnumCount         = State->EnumCount;
    Out->HeaderReadCount   = State->HeaderReadCount;
    Out->QueryStatsCount   = State->QueryStatsCount;
    Out->NotFoundCount     = State->NotFoundCount;
    Out->PathRejectedCount = State->PathRejectedCount;
    Out->BlockedWriteCount = State->BlockedWriteCount;
    Out->UnknownIoctlCount = State->UnknownIoctlCount;
}

QCSP_INLINE NTSTATUS QcSocPartCoreDispatchIoctl(
    QCSOCPART_CORE_STATE *State,
    UINT32                IoControlCode,
    const UCHAR          *InBuf,
    size_t                InLen,
    UCHAR                *OutBuf,
    size_t                OutLen,
    size_t               *OutInfoBytes
)
{
    QCSOCPART_OUT_HDR *outHdr = NULL;
    UINT32 availPayload = 0U;
    UINT32 capPayload = 0U;
    UCHAR *payloadPtr = NULL;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;

    if (OutInfoBytes != NULL) {
        *OutInfoBytes = 0U;
    }
    if (State == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    /* 1. Diagnostic Read-Only Stats IOCTL */
    if (IoControlCode == IOCTL_QCSOCPART8750_GET_STATS) {
        if (OutBuf == NULL || OutLen < sizeof(QCSOCPART8750_STATS)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        QcSocPartFillDiagStats(State, (QCSOCPART8750_STATS *)OutBuf);
        if (OutInfoBytes != NULL) {
            *OutInfoBytes = sizeof(QCSOCPART8750_STATS);
        }
        return STATUS_SUCCESS;
    }

    /* 2. STRICT WRITE / FORMAT / DELETE / RAW-GPT DENIAL (checked FIRST!) */
    if (QcSocPartIsBlockedWriteOrRawGptIoctl(IoControlCode)) {
        State->BlockedWriteCount++;
        if (OutBuf != NULL && OutLen >= sizeof(QCSOCPART_OUT_HDR)) {
            outHdr = (QCSOCPART_OUT_HDR *)OutBuf;
            outHdr->IoctlCode    = IoControlCode;
            outHdr->Status       = (INT32)STATUS_ACCESS_DENIED;
            outHdr->RequiredSize = 0U;
            outHdr->Reserved     = 0U;
            outHdr->DataSize     = 0U;
            if (OutInfoBytes != NULL) {
                *OutInfoBytes = sizeof(QCSOCPART_OUT_HDR);
            }
        }
        return STATUS_ACCESS_DENIED;
    }

    /* All supported 0xECAF32xx read-only IOCTLs require at least the 0x14-byte output header */
    if (IoControlCode != IOCTL_QCSOCPART_RWFS_READ_HEADER &&
        IoControlCode != IOCTL_QCSOCPART_RWFS_READ_ITEM &&
        IoControlCode != IOCTL_QCSOCPART_RWFS_QUERY_PROP &&
        IoControlCode != IOCTL_QCSOCPART_RWFS_QUERY_STATS &&
        IoControlCode != IOCTL_QCSOCPART_RWFS_ENUM_ITEMS) {
        State->UnknownIoctlCount++;
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    if (OutBuf == NULL || OutLen < sizeof(QCSOCPART_OUT_HDR)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    outHdr       = (QCSOCPART_OUT_HDR *)OutBuf;
    availPayload = (UINT32)((OutLen - sizeof(QCSOCPART_OUT_HDR)) > QCSOCPART_MAX_READ_BYTES
                                ? QCSOCPART_MAX_READ_BYTES
                                : (OutLen - sizeof(QCSOCPART_OUT_HDR)));
    capPayload   = (outHdr->IoctlCode == IoControlCode &&
                    outHdr->DataSize != 0U &&
                    outHdr->DataSize < availPayload)
                       ? outHdr->DataSize
                       : availPayload;
    payloadPtr   = OutBuf + sizeof(QCSOCPART_OUT_HDR);

    outHdr->IoctlCode    = IoControlCode;
    outHdr->RequiredSize = 0U;
    outHdr->Reserved     = 0U;

    switch (IoControlCode) {
    case IOCTL_QCSOCPART_RWFS_READ_HEADER:
    {
        State->HeaderReadCount++;
        if (capPayload < sizeof(QCSOCPART_RWFS_HEADER)) {
            outHdr->RequiredSize = (UINT32)sizeof(QCSOCPART_RWFS_HEADER);
            outHdr->DataSize     = 0U;
            status               = STATUS_BUFFER_TOO_SMALL;
        } else {
            QCSOCPART_RWFS_HEADER hdr;
            size_t i;
            QcSocPartBuildSyntheticRwfsHeader(&hdr);
            for (i = 0U; i < sizeof(hdr); i++) {
                payloadPtr[i] = ((const UCHAR *)&hdr)[i];
            }
            outHdr->DataSize = (UINT32)sizeof(hdr);
            status           = STATUS_SUCCESS;
        }
        break;
    }

    case IOCTL_QCSOCPART_RWFS_READ_ITEM:
    {
        QCSOCPART_SANITIZED_PATH path;
        UINT32 bytesRead = 0U;
        UINT32 fileSize = 0U;

        State->ReadCount++;
        if (!QcSocPartExtractNameFromIoctl(InBuf, InLen, &path)) {
            State->PathRejectedCount++;
            outHdr->DataSize = 0U;
            status           = STATUS_OBJECT_NAME_INVALID;
            break;
        }
        if (State->Vfs.ReadFile == NULL) {
            State->NotFoundCount++;
            outHdr->DataSize = 0U;
            status           = STATUS_OBJECT_NAME_NOT_FOUND;
            break;
        }
        status = State->Vfs.ReadFile(
            State->Vfs.VfsCtx, &path, payloadPtr, capPayload, &bytesRead, &fileSize);
        if (status == STATUS_OBJECT_NAME_NOT_FOUND || status == STATUS_OBJECT_PATH_NOT_FOUND) {
            State->NotFoundCount++;
            outHdr->DataSize = 0U;
            status           = STATUS_OBJECT_NAME_NOT_FOUND;
        } else if (status == STATUS_BUFFER_TOO_SMALL) {
            outHdr->RequiredSize = fileSize;
            outHdr->DataSize     = 0U;
        } else if (NT_SUCCESS(status)) {
            outHdr->DataSize = bytesRead;
        } else {
            outHdr->DataSize = 0U;
        }
        break;
    }

    case IOCTL_QCSOCPART_RWFS_QUERY_PROP:
    {
        QCSOCPART_SANITIZED_PATH path;
        UINT32 propId = 0U;
        UINT32 fileSize = 0U;
        UINT32 propVal = 0U;

        State->QueryPropCount++;
        if (InBuf == NULL || InLen < (QCSOCPART_IN_PROP_ID_OFFSET + sizeof(UINT32))) {
            outHdr->DataSize = 0U;
            status           = STATUS_INVALID_PARAMETER;
            break;
        }
        if (!QcSocPartExtractNameFromIoctl(InBuf, InLen, &path)) {
            State->PathRejectedCount++;
            outHdr->DataSize = 0U;
            status           = STATUS_OBJECT_NAME_INVALID;
            break;
        }
        propId = QcSocPartReadLe32(InBuf, QCSOCPART_IN_PROP_ID_OFFSET);
        if (propId < QCSOCPART_PROP_FLAGS || propId > QCSOCPART_PROP_INDEX) {
            outHdr->DataSize = 0U;
            status           = STATUS_INVALID_PARAMETER;
            break;
        }
        if (State->Vfs.QuerySize == NULL) {
            State->NotFoundCount++;
            outHdr->DataSize = 0U;
            status           = STATUS_OBJECT_NAME_NOT_FOUND;
            break;
        }
        status = State->Vfs.QuerySize(State->Vfs.VfsCtx, &path, &fileSize);
        if (!NT_SUCCESS(status)) {
            if (status == STATUS_OBJECT_NAME_NOT_FOUND || status == STATUS_OBJECT_PATH_NOT_FOUND) {
                State->NotFoundCount++;
                status = STATUS_OBJECT_NAME_NOT_FOUND;
            }
            outHdr->DataSize = 0U;
            break;
        }
        if (capPayload < sizeof(UINT32)) {
            outHdr->RequiredSize = (UINT32)sizeof(UINT32);
            outHdr->DataSize     = 0U;
            status               = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (propId == QCSOCPART_PROP_FLAGS) {
            propVal = QCSOCPART_RWFS_FLAG_READONLY;
        } else if (propId == QCSOCPART_PROP_SIZE) {
            propVal = fileSize;
        } else {
            propVal = 0U;
        }
        QcSocPartWriteLe32(payloadPtr, 0U, propVal);
        outHdr->DataSize = (UINT32)sizeof(UINT32);
        status           = STATUS_SUCCESS;
        break;
    }

    case IOCTL_QCSOCPART_RWFS_QUERY_STATS:
    {
        UINT32 statId = 10U; /* Default: valid item count */
        UINT32 itemCount = 0U;
        UINT32 totalBytes = 0U;
        UINT32 statVal = 0U;

        State->QueryStatsCount++;
        if (InBuf != NULL && InLen >= (QCSOCPART_IN_STAT_ID_OFFSET + sizeof(UINT32))) {
            statId = QcSocPartReadLe32(InBuf, QCSOCPART_IN_STAT_ID_OFFSET);
            if (statId == 0U || statId > 14U) {
                outHdr->DataSize = 0U;
                status           = STATUS_INVALID_PARAMETER;
                break;
            }
        }
        if (capPayload < sizeof(UINT32)) {
            outHdr->RequiredSize = (UINT32)sizeof(UINT32);
            outHdr->DataSize     = 0U;
            status               = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (State->Vfs.EnumFiles != NULL) {
            (void)State->Vfs.EnumFiles(State->Vfs.VfsCtx, NULL, NULL, 0U, &itemCount, &totalBytes);
        }
        switch (statId) {
        case 1U:  statVal = QCSOCPART_RWFS_MAGIC; break;
        case 2U:  statVal = QCSOCPART_RWFS_VERSION; break;
        case 3U:  statVal = QCSOCPART_RWFS_HEADER_SIZE; break;
        case 4U:  statVal = 0U; break;
        case 5U:  statVal = QCSOCPART_RWFS_BLOCK_SIZE; break;
        case 6U:  statVal = QCSOCPART_RWFS_BLOCK_SIZE; break;
        case 7U:  statVal = QCSOCPART_RWFS_VIRTUAL_CAPACITY; break;
        case 8U:  statVal = QCSOCPART_RWFS_FLAG_READONLY; break;
        case 9U:  statVal = QCSOCPART_MAX_ENUM_ITEMS; break;
        case 10U: statVal = itemCount; break;
        case 11U: statVal = 0U; break; /* Deleted/invalid items */
        case 12U: statVal = 0U; break; /* Free reclaimable bytes (RO) */
        case 13U: statVal = 0U; break; /* Free writable capacity (RO = 0) */
        case 14U: statVal = totalBytes; break;
        default:  statVal = itemCount; break;
        }
        QcSocPartWriteLe32(payloadPtr, 0U, statVal);
        outHdr->DataSize = (UINT32)sizeof(UINT32);
        status           = STATUS_SUCCESS;
        break;
    }

    case IOCTL_QCSOCPART_RWFS_ENUM_ITEMS:
    {
        const uint16_t *prefixPtr = NULL;
        QCSOCPART_SANITIZED_PATH prefixPath;
        UINT32 maxItems = capPayload / (UINT32)sizeof(QCSOCPART_RWFS_ITEM);
        UINT32 totalMatched = 0U;
        UINT32 totalBytes = 0U;

        State->EnumCount++;

        /* Empty prefix or "." means enumerate all items (Observed QcSOCPartition8480.sys 0x39750) */
        if (InBuf != NULL && InLen >= (QCSOCPART_IN_NAME_OFFSET + sizeof(uint16_t))) {
            uint16_t c0 = (uint16_t)((uint16_t)InBuf[QCSOCPART_IN_NAME_OFFSET] |
                                     ((uint16_t)InBuf[QCSOCPART_IN_NAME_OFFSET + 1U] << 8));
            uint16_t c1 = (InLen >= QCSOCPART_IN_NAME_OFFSET + 4U)
                              ? (uint16_t)((uint16_t)InBuf[QCSOCPART_IN_NAME_OFFSET + 2U] |
                                           ((uint16_t)InBuf[QCSOCPART_IN_NAME_OFFSET + 3U] << 8))
                              : 0U;
            if (c0 != 0U && !(c0 == (uint16_t)'.' && c1 == 0U)) {
                if (!QcSocPartExtractNameFromIoctl(InBuf, InLen, &prefixPath)) {
                    State->PathRejectedCount++;
                    outHdr->DataSize = 0U;
                    status           = STATUS_OBJECT_NAME_INVALID;
                    break;
                }
                prefixPtr = prefixPath.Nested;
            }
        }

        if (State->Vfs.EnumFiles == NULL) {
            outHdr->DataSize = 0U;
            status           = STATUS_SUCCESS;
            break;
        }

        status = State->Vfs.EnumFiles(
            State->Vfs.VfsCtx,
            prefixPtr,
            (maxItems > 0U) ? (QCSOCPART_RWFS_ITEM *)payloadPtr : NULL,
            maxItems,
            &totalMatched,
            &totalBytes);

        if (!NT_SUCCESS(status)) {
            outHdr->DataSize = 0U;
            break;
        }

        if (totalMatched > maxItems) {
            outHdr->RequiredSize = totalMatched * (UINT32)sizeof(QCSOCPART_RWFS_ITEM);
            outHdr->DataSize     = 0U;
            status               = STATUS_BUFFER_TOO_SMALL;
        } else {
            outHdr->DataSize = totalMatched * (UINT32)sizeof(QCSOCPART_RWFS_ITEM);
            status           = STATUS_SUCCESS;
        }
        break;
    }

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    outHdr->Status = (INT32)status;
    if (OutInfoBytes != NULL) {
        *OutInfoBytes = sizeof(QCSOCPART_OUT_HDR) + (NT_SUCCESS(status) ? outHdr->DataSize : 0U);
    }
    return status;
}
