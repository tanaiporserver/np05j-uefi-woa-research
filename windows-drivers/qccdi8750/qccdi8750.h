/*
 * qccdi8750.h — Native SM8750P EL1-Safe Crash Dump Injector ABI & Core State Machine
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P "Sun"/"Pakala", EL1 Gunyah)
 *         ACPI\VEN_QCOM&DEV_0F2F&SUBSYS_NUBI8750 / ACPI\QCOM0F2F (DSDT.asl CDI0)
 *
 * Evidence Basis (Tier 1 RE):
 *   - Observed DSDT.asl (lines 3565-3576):
 *       Device(CDI0): _HID="QCOM0F2F", _SUB="NUBI8750", _UID=0, _CRS=none (0 MMIO, 0 IRQ).
 *   - Observed stock qccdi8480.sys (v10.0004, SHA-256 8C7B7814...BAF7C) & Kailua qccdi8550.sys:
 *       DeviceInterface (qccdiCreate RVA 0x456E0): {6EA2C81E-AC5E-4583-8767-37D4DBFBD6AB}
 *       DeviceInterface (INF AddInterface):        {9B8EC8B5-7F1B-4971-A38D-51901FECE0B5}
 *       DMF CrashDump IOCTLs (.data RVA 0x40260, handler RVA 0x5B030):
 *         0x0022A000 (fn 0x800 WRITE), 0x0022A004 (fn 0x801 WRITE), 0x0022A008 (fn 0x802 WRITE),
 *         0x00226010 (fn 0x804 READ),  0x00226014 (fn 0x805 READ),  0x00226018 (fn 0x806 READ),
 *         0x0022CB00 (fn 0x2C0 ANY, DMF BranchTrack).
 *       Zero WdfDeviceAddQueryInterface calls; zero consumers wait on CDI interfaces.
 *       BugCheck callbacks registered: KbCallbackSecondaryDumpData (2), KbCallbackTriageDumpData (7).
 *       Stock hazard #1: SurpriseRemoval (RVA 0x04E60) forces KeBugCheckEx(0x14E, 'qcdi', ...).
 *       Stock hazard #2: Reading XPU-locked CDSP/ADSP carveout RAM via qcrpen8480 causes WHEA 0x124.
 *   - Observed SM8750P DTS (vendor_boot_5.dts) & MemoryMapLib.c:
 *       TCSR_TCSR_BOOT_MISC_DETECT = 0x01FC0000 + 0x19000 = 0x01FD9000 (qcom,dload-mode -> TZ SCM ONLY!)
 *       qcom,msm-imem@14680000 (0x1000 B, NoHob in MemoryMapLib.c:91):
 *         +0x010 mem_dump_table (8B), +0x01C dload_type (4B), +0x65C restart_reason (4B),
 *         +0x6B0 boot_stats (0x20B), +0x720 TZ_LOG (XPU/TZ-sensitive, NEVER read!)
 *       IMEM_Cookie_Base = 0x146AA000 (0x16000 B, AddDev in MemoryMapLib.c:92)
 *       HW WDT = 0x16410000 (Gunyah-disabled in MemoryMapLib.c:126)
 *
 * Safety Invariants (Fail-Closed EL1):
 *   - ZERO smc/hvc instructions.
 *   - ZERO writes to TZ/XPU-locked TCSR/dload/SDI/WDT registers (EnableHwDloadCookie = 0 default).
 *   - ZERO unverified MMIO mappings (EnableImemReadOnly = 0 default; requires validated ACPI _CRS).
 *   - ZERO surprise-removal or rogue-IOCTL bugchecks (EnableInjectCrash = 0 default).
 *   - Safe KbCallbackSecondaryDumpData + KbCallbackTriageDumpData on static non-paged memory,
 *     idempotently deregistered in ReleaseHardware, SurpriseRemoval, and DriverUnload (zero BSOD 0xCE).
 *
 * Compiles cleanly under both Windows KMDF 1.33 (_KERNEL_MODE) and POSIX C11 host unit tests.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef _KERNEL_MODE
#include <ntddk.h>
#define QCCDI_INLINE static __inline
#else
#ifndef _QCCDI_HOST_NT_SHIM
#define _QCCDI_HOST_NT_SHIM
typedef uint8_t   UCHAR;
typedef uint16_t  USHORT;
typedef uint32_t  UINT32;
typedef uint32_t  ULONG;
typedef uint64_t  UINT64;
typedef uint64_t  ULONGLONG;
typedef int32_t   NTSTATUS;
typedef uint8_t   BOOLEAN;
typedef void     *PVOID;
typedef uintptr_t ULONG_PTR;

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

#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#define FILE_DEVICE_UNKNOWN 0x00000022U
#define METHOD_BUFFERED     0U
#define FILE_ANY_ACCESS     0x0000U
#define FILE_READ_ACCESS    0x0001U
#define FILE_WRITE_ACCESS   0x0002U
#endif

typedef struct _GUID {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
} GUID;
#endif /* _QCCDI_HOST_NT_SHIM */
#define QCCDI_INLINE static inline
#endif /* _KERNEL_MODE */

/* ============================================================================
 * 1. Driver Version, Identity & Hardware PA Constants (SM8750P Verified)
 * ============================================================================ */

#define QCCDI8750_VER_MAJOR                 700U
#define QCCDI8750_VER_MINOR                 1U
#define QCCDI8750_VER_BUILD                 0U
#define QCCDI8750_VER_REVISION              1U

#define QCCDI8750_SYMLINK                   L"\\DosDevices\\QcCdi8750"
#define QCCDI8750_DIAG_VERSION              1U
#define QCCDI8750_BLOB_MAGIC                0x37384443U /* 'CD87' */
#define QCCDI8750_BLOB_FORMAT_VERSION       1U
#define QCCDI8750_BLOB_SIZE                 512U
#define QCCDI8750_RING_CAPACITY             256U
#define QCCDI8750_INJECT_MAGIC              0x49444351U /* 'QCDI' */
#define QCCDI8750_MANUAL_BUGCHECK_CODE      0x000000E2U /* MANUALLY_INITIATED_CRASH */

/* Observed SM8750P IMEM & XPU/TZ PA boundaries (vendor_boot_5.dts + MemoryMapLib.c) */
#define SM8750_IMEM_BASE_PA                 0x14680000ULL
#define SM8750_IMEM_SAFE_RO_END_PA          0x14680700ULL /* Strictly below TZ_LOG @ 0x14680720 */
#define SM8750_IMEM_COOKIE_BASE_PA          0x146AA000ULL
#define SM8750_IMEM_COOKIE_END_PA           0x146C0000ULL
#define SM8750_IMEM_MAX_SAFE_MAP_SIZE       0x00016000U

#define SM8750_IMEM_OFF_MEM_DUMP_TABLE      0x010U        /* 8 bytes */
#define SM8750_IMEM_OFF_DLOAD_TYPE          0x01CU        /* 4 bytes */
#define SM8750_IMEM_OFF_RESTART_REASON      0x65CU        /* 4 bytes */
#define SM8750_IMEM_OFF_BOOT_STATS          0x6B0U        /* 4 bytes (first dword) */

/* Forbidden XPU / TZ / Gunyah-excluded PA windows */
#define SM8750_TCSR_BOOT_MISC_PA            0x01FD9000ULL /* qcom,dload-mode (TZ SCM only) */
#define SM8750_TCSR_BOOT_MISC_END           0x01FDA000ULL
#define SM8750_LEGACY_TCSR_DLOAD_PA         0x0193D000ULL /* Invalid legacy SDM845/SM8250 */
#define SM8750_LEGACY_TCSR_DLOAD_END        0x01941000ULL
#define SM8750_AOP_MSGRAM_XPU_PA            0x0C330000ULL /* XPU-protected AOP CDSP/ADSP MSGRAM */
#define SM8750_AOP_MSGRAM_XPU_END           0x0C350000ULL
#define SM8750_IMEM_TZ_LOG_PA               0x14680700ULL /* TZ_LOG @ 0x14680720..0x14683720 */
#define SM8750_IMEM_TZ_LOG_END              0x14684000ULL
#define SM8750_HW_WDT_EXCLUDED_PA           0x16410000ULL /* Gunyah-disabled HW WDT */
#define SM8750_HW_WDT_EXCLUDED_END          0x16411000ULL
#define SM8750_SLEEP_STATS_XPU_PA           0x17850000ULL /* XPU-protected cpuss-sleep-stats */
#define SM8750_SLEEP_STATS_XPU_END          0x17854000ULL
#define SM8750_GUNYAH_NOMAP_PA              0x80000000ULL /* Gunyah HYP/RM NOMAP */
#define SM8750_GUNYAH_NOMAP_END             0x81960000ULL
#define SM8750_PIL_MPSS_XPU_PA              0x8BA00000ULL /* XPU-locked PIL_MPSS carveout */
#define SM8750_PIL_MPSS_XPU_END             0x9B080000ULL
#define SM8750_TZ_MERGED_PA                 0xD8000000ULL /* TZ_Merged carveout */
#define SM8750_TZ_MERGED_END                0xD8600000ULL

/* DeviceInterface mask bits */
#define QCCDI_DEVIF_LEGACY_6EA2C81E         0x00000001U
#define QCCDI_DEVIF_INF_9B8EC8B5            0x00000002U
#define QCCDI_DEVIF_SYMLINK_QCCDI8750       0x00000004U

/* ACPI resource status bitflags */
#define QCCDI_ACPI_RES_NONE                 0x00000000U /* Expected for DSDT CDI0 */
#define QCCDI_ACPI_RES_MEM_PRESENT          0x00000001U
#define QCCDI_ACPI_RES_IMEM_RO_VERIFIED     0x00000002U
#define QCCDI_ACPI_RES_UNSAFE_PA_REJECTED   0x00000004U
#define QCCDI_ACPI_RES_RO_SKIPPED_BY_POLICY 0x00000008U

/* Inject crash flags */
#define QCCDI_INJECT_FLAG_DRY_RUN           0x00000001U

/* ============================================================================
 * 2. IOCTL Codes (Native Diagnostic + Fail-Closed Guard + Observed DMF Parity)
 * ============================================================================ */

/* Native SM8750P diagnostic snapshot (0x00226280) */
#define IOCTL_QCCDI8750_GET_DIAG \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x8A0U, METHOD_BUFFERED, FILE_READ_ACCESS)

/* Fail-closed crash injection test trigger (0x0022A284) */
#define IOCTL_QCCDI8750_INJECT_CRASH \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x8A1U, METHOD_BUFFERED, FILE_WRITE_ACCESS)

/* Observed qccdi8480.sys / qccdi8550.sys DMF_CrashDump & DMF_BranchTrack IOCTLs */
#define IOCTL_QCCDI_DMF_DATA_SOURCE_CREATE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800U, METHOD_BUFFERED, FILE_WRITE_ACCESS) /* 0x0022A000 */
#define IOCTL_QCCDI_DMF_DATA_SOURCE_DESTROY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801U, METHOD_BUFFERED, FILE_WRITE_ACCESS) /* 0x0022A004 */
#define IOCTL_QCCDI_DMF_DATA_SOURCE_WRITE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802U, METHOD_BUFFERED, FILE_WRITE_ACCESS) /* 0x0022A008 */
#define IOCTL_QCCDI_DMF_DATA_SOURCE_READ \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804U, METHOD_BUFFERED, FILE_READ_ACCESS)  /* 0x00226010 */
#define IOCTL_QCCDI_DMF_DATA_SOURCE_CAPTURE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805U, METHOD_BUFFERED, FILE_READ_ACCESS)  /* 0x00226014 */
#define IOCTL_QCCDI_DMF_DATA_SOURCE_CAPTURE_SECONDARY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806U, METHOD_BUFFERED, FILE_READ_ACCESS)  /* 0x00226018 */
#define IOCTL_QCCDI_DMF_BRANCHTRACK_QUERY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x2C0U, METHOD_BUFFERED, (FILE_READ_ACCESS | FILE_WRITE_ACCESS)) /* 0x0022CB00 */

#define QCCDI_DMF_CREATE_MIN_BYTES          0x18U
#define QCCDI_DMF_CAPTURE_MIN_BYTES         0x18U

/* ============================================================================
 * 3. Public ABI Structs
 * ============================================================================ */

typedef struct _QCCDI8750_DIAG_INFO {
    UINT32 Version;
    UINT32 StructSize;
    UINT32 DriverVersionMajor;
    UINT32 DriverVersionMinor;
    UINT32 DriverVersionBuild;
    UINT32 DriverVersionRevision;

    /* Fail-closed policy switches */
    UINT32 EnableHwDloadCookie;      /* 0 default (fail-closed, ZERO TCSR/dload writes) */
    UINT32 EnableImemReadOnly;       /* 0 default (requires validated ACPI _CRS) */
    UINT32 EnableInjectCrash;        /* 0 default (fail-closed against rogue bugchecks) */
    UINT32 EnableBugCheckCallback;   /* 1 default (safe non-paged secondary + triage) */

    /* ACPI & IMEM read-only status */
    UINT32 AcpiResourceStatus;
    UINT32 ImemSnapshotValid;
    UINT64 ImemMappedPa;
    UINT32 ImemMappedSize;
    UINT32 ImemDloadType;            /* IMEM +0x01C if safely mapped read-only */
    UINT64 ImemMemDumpTable;         /* IMEM +0x010 if safely mapped read-only */
    UINT32 ImemRestartReason;        /* IMEM +0x65C if safely mapped read-only */
    UINT32 ImemBootStats0;           /* IMEM +0x6B0 if safely mapped read-only */

    /* BugCheck callback & interface state */
    UINT32 BugCheckSecondaryRegistered;
    UINT32 BugCheckTriageRegistered;
    UINT32 BugCheckSecondaryInvocations;
    UINT32 BugCheckTriageInvocations;
    UINT32 DeviceInterfaceMask;
    UINT32 SecondaryDumpHeaderMagic;
    UINT32 SecondaryDumpSize;
    UINT32 Reserved0;
    UINT64 BootTimestamp100ns;

    /* Telemetry counters */
    UINT32 IoctlDiagCount;
    UINT32 IoctlDmfSafeAckCount;
    UINT32 IoctlInjectBlockedCount;
    UINT32 IoctlInjectAllowedCount;
    UINT32 IoctlUnknownCount;
    UINT32 DataSourceCount;
    UINT32 DataSourceWrites;
    UINT32 DataSourceReads;
    UINT32 RingUsedBytes;
    UINT32 Reserved1;
} QCCDI8750_DIAG_INFO, *PQCCDI8750_DIAG_INFO;

typedef struct _QCCDI8750_INJECT_REQUEST {
    UINT32 Magic;            /* Must equal QCCDI8750_INJECT_MAGIC ('QCDI') */
    UINT32 Flags;            /* Bit 0: QCCDI_INJECT_FLAG_DRY_RUN */
    UINT32 BugCheckCode;     /* Must equal 0xE2 (MANUALLY_INITIATED_CRASH) when armed */
    UINT32 Reserved;
    UINT64 Parameter1;
    UINT64 Parameter2;
    UINT64 Parameter3;
    UINT64 Parameter4;
} QCCDI8750_INJECT_REQUEST, *PQCCDI8750_INJECT_REQUEST;

typedef struct _QCCDI8750_INJECT_RESPONSE {
    UINT32 Magic;            /* Echoes QCCDI8750_INJECT_MAGIC */
    UINT32 Blocked;          /* 1 = fail-closed blocked or dry-run; 0 = armed */
    UINT32 DryRun;           /* 1 = dry-run no-op ack */
    UINT32 ReasonCode;       /* 0=armed, 1=policy_disabled, 2=dry_run, 3=invalid_code */
} QCCDI8750_INJECT_RESPONSE, *PQCCDI8750_INJECT_RESPONSE;

#define QCCDI_INJECT_REASON_ARMED           0U
#define QCCDI_INJECT_REASON_POLICY_DISABLED 1U
#define QCCDI_INJECT_REASON_DRY_RUN         2U
#define QCCDI_INJECT_REASON_INVALID_CODE    3U

/*
 * Fixed 512-byte Non-Paged Secondary Crash Dump Context Blob.
 * Written into Windows memory.dmp / minidump during KbCallbackSecondaryDumpData
 * and exposed to KbCallbackTriageDumpData (zero MMIO, zero locks at HIGH_LEVEL).
 */
typedef struct _QCCDI8750_SECONDARY_DUMP_BLOB {
    UINT32 Magic;                    /* +0x000: 'CD87' (0x37384443) */
    UINT32 FormatVersion;            /* +0x004: 1 */
    UINT32 BlobSize;                 /* +0x008: 512 */
    UINT32 Checksum;                 /* +0x00C: FNV-1a 32-bit over bytes [0x10..0x200) */
    UINT32 DriverVersionMajor;       /* +0x010: 700 */
    UINT32 DriverVersionMinor;       /* +0x014: 1 */
    UINT32 DriverVersionBuild;       /* +0x018: 0 */
    UINT32 DriverVersionRevision;    /* +0x01C: 0 */
    char   PlatformTag[32];          /* +0x020: "NP05J-SM8750P-EL1" */
    UINT64 BootTimestamp100ns;       /* +0x040 */
    UINT32 AcpiResourceStatus;       /* +0x048 */
    UINT32 PolicyFlags;              /* +0x04C: bit0=HwDload, bit1=ImemRO, bit2=Inject, bit3=BcCb */
    UINT64 ImemMappedPa;             /* +0x050 */
    UINT32 ImemMappedSize;           /* +0x058 */
    UINT32 ImemSnapshotValid;        /* +0x05C */
    UINT64 ImemMemDumpTable;         /* +0x060 */
    UINT32 ImemDloadType;            /* +0x068 */
    UINT32 ImemRestartReason;        /* +0x06C */
    UINT32 ImemBootStats0;           /* +0x070 */
    UINT32 LastBugCheckCode;         /* +0x074 */
    UINT64 LastBugCheckParams[4];    /* +0x078..+0x097 */
    UINT32 SecondaryInvocations;     /* +0x098 */
    UINT32 TriageInvocations;        /* +0x09C */
    UINT32 DataSourceCount;          /* +0x0A0 */
    UINT32 RingUsedBytes;            /* +0x0A4 */
    UINT32 IoctlDiagCount;           /* +0x0A8 */
    UINT32 IoctlDmfSafeAckCount;     /* +0x0AC */
    UINT32 IoctlInjectBlockedCount;  /* +0x0B0 */
    UINT32 ReservedPad[19];          /* +0x0B4..+0x0FF (padded to 0x100) */
    UCHAR  RingTail[QCCDI8750_RING_CAPACITY]; /* +0x100..+0x1FF (256 bytes) */
} QCCDI8750_SECONDARY_DUMP_BLOB, *PQCCDI8750_SECONDARY_DUMP_BLOB;

/* Dedicated SM8750P Secondary Dump GUID: {7001C875-8750-4CD1-9E05-4E5030354A01} */
static const GUID GUID_QCCDI8750_SECONDARY_DUMP = {
    0x7001c875U, 0x8750U, 0x4cd1U,
    { 0x9eU, 0x05U, 0x4eU, 0x50U, 0x30U, 0x35U, 0x4aU, 0x01U }
};

/* ============================================================================
 * 4. Pure-C Core State Machine (Host-Testable under ASan/UBSan)
 * ============================================================================ */

typedef struct _QCCDI_CORE_STATE {
    UINT32 EnableHwDloadCookie;
    UINT32 EnableImemReadOnly;
    UINT32 EnableInjectCrash;
    UINT32 EnableBugCheckCallback;

    UINT32 AcpiResourceStatus;
    UINT32 ImemSnapshotValid;
    UINT64 ImemMappedPa;
    UINT32 ImemMappedSize;
    UINT64 ImemMemDumpTable;
    UINT32 ImemDloadType;
    UINT32 ImemRestartReason;
    UINT32 ImemBootStats0;

    UINT32 BugCheckSecondaryRegistered;
    UINT32 BugCheckTriageRegistered;
    UINT32 BugCheckSecondaryInvocations;
    UINT32 BugCheckTriageInvocations;
    UINT32 DeviceInterfaceMask;
    UINT64 BootTimestamp100ns;

    UINT32 IoctlDiagCount;
    UINT32 IoctlDmfSafeAckCount;
    UINT32 IoctlInjectBlockedCount;
    UINT32 IoctlInjectAllowedCount;
    UINT32 IoctlUnknownCount;
    UINT32 DataSourceCount;
    UINT32 DataSourceWrites;
    UINT32 DataSourceReads;

    UINT32 RingUsedBytes;
    UCHAR  RingBuf[QCCDI8750_RING_CAPACITY];
} QCCDI_CORE_STATE, *PQCCDI_CORE_STATE;

typedef struct _QCCDI_IOCTL_DISPATCH_RESULT {
    NTSTATUS Status;
    size_t   BytesWritten;
    BOOLEAN  ShouldTriggerBugCheck;
    UINT32   BugCheckCode;
    UINT64   BugCheckParam1;
    UINT64   BugCheckParam2;
    UINT64   BugCheckParam3;
    UINT64   BugCheckParam4;
} QCCDI_IOCTL_DISPATCH_RESULT, *PQCCDI_IOCTL_DISPATCH_RESULT;

typedef struct _QCCDI_SECONDARY_CB_ARGS {
    PVOID  InBuffer;
    UINT32 InBufferLength;
    UINT32 MaximumAllowed;
    GUID   Guid;
    PVOID  OutBuffer;
    UINT32 OutBufferLength;
} QCCDI_SECONDARY_CB_ARGS, *PQCCDI_SECONDARY_CB_ARGS;

QCCDI_INLINE BOOLEAN QcCdiRangesOverlap(UINT64 aStart, UINT64 aEnd, UINT64 bStart, UINT64 bEnd)
{
    return (aStart < bEnd && bStart < aEnd) ? TRUE : FALSE;
}

QCCDI_INLINE BOOLEAN QcCdiIsPaXpuForbidden(UINT64 pa, UINT32 len)
{
    UINT64 end;
    if (len == 0U) {
        return TRUE;
    }
    if (pa > (UINT64_MAX - (UINT64)len)) {
        return TRUE; /* Integer overflow -> fail-closed */
    }
    end = pa + (UINT64)len;

    if (QcCdiRangesOverlap(pa, end, SM8750_TCSR_BOOT_MISC_PA, SM8750_TCSR_BOOT_MISC_END) ||
        QcCdiRangesOverlap(pa, end, SM8750_LEGACY_TCSR_DLOAD_PA, SM8750_LEGACY_TCSR_DLOAD_END) ||
        QcCdiRangesOverlap(pa, end, SM8750_AOP_MSGRAM_XPU_PA, SM8750_AOP_MSGRAM_XPU_END) ||
        QcCdiRangesOverlap(pa, end, SM8750_IMEM_TZ_LOG_PA, SM8750_IMEM_TZ_LOG_END) ||
        QcCdiRangesOverlap(pa, end, SM8750_HW_WDT_EXCLUDED_PA, SM8750_HW_WDT_EXCLUDED_END) ||
        QcCdiRangesOverlap(pa, end, SM8750_SLEEP_STATS_XPU_PA, SM8750_SLEEP_STATS_XPU_END) ||
        QcCdiRangesOverlap(pa, end, SM8750_GUNYAH_NOMAP_PA, SM8750_GUNYAH_NOMAP_END) ||
        QcCdiRangesOverlap(pa, end, SM8750_PIL_MPSS_XPU_PA, SM8750_PIL_MPSS_XPU_END) ||
        QcCdiRangesOverlap(pa, end, SM8750_TZ_MERGED_PA, SM8750_TZ_MERGED_END)) {
        return TRUE;
    }
    return FALSE;
}

QCCDI_INLINE BOOLEAN QcCdiIsPaEl1SafeImemReadOnly(UINT64 pa, UINT32 len)
{
    UINT64 end;
    if (len == 0U || len > SM8750_IMEM_MAX_SAFE_MAP_SIZE || (pa & 3ULL) != 0ULL) {
        return FALSE;
    }
    if (QcCdiIsPaXpuForbidden(pa, len)) {
        return FALSE;
    }
    end = pa + (UINT64)len;

    /* Allow strictly verified EL1-safe IMEM head [0x14680000, 0x14680700)
     * or MemoryMapLib AddDev IMEM_Cookie_Base [0x146AA000, 0x146C0000). */
    if (pa >= SM8750_IMEM_BASE_PA && end <= SM8750_IMEM_SAFE_RO_END_PA) {
        return TRUE;
    }
    if (pa >= SM8750_IMEM_COOKIE_BASE_PA && end <= SM8750_IMEM_COOKIE_END_PA) {
        return TRUE;
    }
    return FALSE;
}

QCCDI_INLINE UINT32 QcCdiFnv1a32(const UCHAR *data, size_t len)
{
    UINT32 hash = 0x811C9DC5U;
    size_t i;
    for (i = 0U; i < len; i++) {
        hash ^= (UINT32)data[i];
        hash *= 0x01000193U;
    }
    return hash;
}

QCCDI_INLINE void QcCdiCoreInit(PQCCDI_CORE_STATE core)
{
    if (core == NULL) {
        return;
    }
    memset(core, 0, sizeof(*core));
    /* Fail-closed defaults: ZERO hardware writes, ZERO unverified MMIO, ZERO rogue bugchecks */
    core->EnableHwDloadCookie    = 0U;
    core->EnableImemReadOnly     = 0U;
    core->EnableInjectCrash      = 0U;
    core->EnableBugCheckCallback = 1U;
    core->AcpiResourceStatus     = QCCDI_ACPI_RES_NONE;
}

QCCDI_INLINE void QcCdiCoreConfigureParams(
    PQCCDI_CORE_STATE core,
    UINT32            enableHwDloadCookie,
    UINT32            enableImemReadOnly,
    UINT32            enableInjectCrash,
    UINT32            enableBugCheckCallback
)
{
    if (core == NULL) {
        return;
    }
    /* Note: EnableHwDloadCookie is ALWAYS forced to 0 on SM8750P EL1 because
     * TCSR_TCSR_BOOT_MISC_DETECT (0x01FD9000) is TZ/SCM-protected on production silicon. */
    (void)enableHwDloadCookie;
    core->EnableHwDloadCookie    = 0U;
    core->EnableImemReadOnly     = (enableImemReadOnly != 0U) ? 1U : 0U;
    core->EnableInjectCrash      = (enableInjectCrash != 0U) ? 1U : 0U;
    core->EnableBugCheckCallback = (enableBugCheckCallback != 0U) ? 1U : 0U;
}

/*
 * Evaluate an ACPI _CRS memory resource for read-only IMEM snapshot eligibility.
 * Returns TRUE ONLY when EnableImemReadOnly == 1 AND the PA/size is strictly
 * within an EL1-safe IMEM window (never TZ_LOG, never TCSR, never WDT).
 */
QCCDI_INLINE BOOLEAN QcCdiCoreEvaluateAcpiMemResource(
    PQCCDI_CORE_STATE core,
    UINT64            pa,
    UINT32            len
)
{
    if (core == NULL) {
        return FALSE;
    }
    core->AcpiResourceStatus |= QCCDI_ACPI_RES_MEM_PRESENT;

    if (!QcCdiIsPaEl1SafeImemReadOnly(pa, len)) {
        core->AcpiResourceStatus |= QCCDI_ACPI_RES_UNSAFE_PA_REJECTED;
        return FALSE;
    }
    if (core->EnableImemReadOnly == 0U) {
        core->AcpiResourceStatus |= QCCDI_ACPI_RES_RO_SKIPPED_BY_POLICY;
        return FALSE;
    }

    core->AcpiResourceStatus |= QCCDI_ACPI_RES_IMEM_RO_VERIFIED;
    core->ImemMappedPa        = pa;
    core->ImemMappedSize      = len;
    return TRUE;
}

QCCDI_INLINE void QcCdiCoreSetImemSnapshot(
    PQCCDI_CORE_STATE core,
    UINT64            memDumpTable,
    UINT32            dloadType,
    UINT32            restartReason,
    UINT32            bootStats0
)
{
    if (core == NULL) {
        return;
    }
    core->ImemMemDumpTable  = memDumpTable;
    core->ImemDloadType     = dloadType;
    core->ImemRestartReason = restartReason;
    core->ImemBootStats0    = bootStats0;
    core->ImemSnapshotValid = 1U;
}

QCCDI_INLINE void QcCdiCoreFormatSecondaryDumpBlob(
    const QCCDI_CORE_STATE        *core,
    PQCCDI8750_SECONDARY_DUMP_BLOB blob
)
{
    static const char kPlatformTag[] = "NP05J-SM8750P-EL1";
    UINT32 prevBcCode = 0U;
    UINT64 prevParams[4] = { 0ULL, 0ULL, 0ULL, 0ULL };
    UINT32 prevSecInv = 0U;
    UINT32 prevTriInv = 0U;

    if (core == NULL || blob == NULL) {
        return;
    }

    /* Preserve any prior bugcheck metadata if already initialized */
    if (blob->Magic == QCCDI8750_BLOB_MAGIC && blob->BlobSize == QCCDI8750_BLOB_SIZE) {
        prevBcCode    = blob->LastBugCheckCode;
        prevParams[0] = blob->LastBugCheckParams[0];
        prevParams[1] = blob->LastBugCheckParams[1];
        prevParams[2] = blob->LastBugCheckParams[2];
        prevParams[3] = blob->LastBugCheckParams[3];
        prevSecInv    = blob->SecondaryInvocations;
        prevTriInv    = blob->TriageInvocations;
    }

    memset(blob, 0, sizeof(*blob));
    blob->Magic                 = QCCDI8750_BLOB_MAGIC;
    blob->FormatVersion         = QCCDI8750_BLOB_FORMAT_VERSION;
    blob->BlobSize              = QCCDI8750_BLOB_SIZE;
    blob->DriverVersionMajor    = QCCDI8750_VER_MAJOR;
    blob->DriverVersionMinor    = QCCDI8750_VER_MINOR;
    blob->DriverVersionBuild    = QCCDI8750_VER_BUILD;
    blob->DriverVersionRevision = QCCDI8750_VER_REVISION;
    memcpy(blob->PlatformTag, kPlatformTag, sizeof(kPlatformTag));

    blob->BootTimestamp100ns    = core->BootTimestamp100ns;
    blob->AcpiResourceStatus    = core->AcpiResourceStatus;
    blob->PolicyFlags           =
        ((core->EnableHwDloadCookie    != 0U) ? 0x01U : 0U) |
        ((core->EnableImemReadOnly     != 0U) ? 0x02U : 0U) |
        ((core->EnableInjectCrash      != 0U) ? 0x04U : 0U) |
        ((core->EnableBugCheckCallback != 0U) ? 0x08U : 0U);

    blob->ImemMappedPa          = core->ImemMappedPa;
    blob->ImemMappedSize        = core->ImemMappedSize;
    blob->ImemSnapshotValid     = core->ImemSnapshotValid;
    blob->ImemMemDumpTable      = core->ImemMemDumpTable;
    blob->ImemDloadType         = core->ImemDloadType;
    blob->ImemRestartReason     = core->ImemRestartReason;
    blob->ImemBootStats0        = core->ImemBootStats0;

    blob->LastBugCheckCode      = prevBcCode;
    blob->LastBugCheckParams[0] = prevParams[0];
    blob->LastBugCheckParams[1] = prevParams[1];
    blob->LastBugCheckParams[2] = prevParams[2];
    blob->LastBugCheckParams[3] = prevParams[3];
    blob->SecondaryInvocations  = (prevSecInv > core->BugCheckSecondaryInvocations)
                                    ? prevSecInv : core->BugCheckSecondaryInvocations;
    blob->TriageInvocations     = (prevTriInv > core->BugCheckTriageInvocations)
                                    ? prevTriInv : core->BugCheckTriageInvocations;

    blob->DataSourceCount         = core->DataSourceCount;
    blob->RingUsedBytes           = (core->RingUsedBytes <= QCCDI8750_RING_CAPACITY)
                                      ? core->RingUsedBytes : QCCDI8750_RING_CAPACITY;
    blob->IoctlDiagCount          = core->IoctlDiagCount;
    blob->IoctlDmfSafeAckCount    = core->IoctlDmfSafeAckCount;
    blob->IoctlInjectBlockedCount = core->IoctlInjectBlockedCount;

    if (blob->RingUsedBytes > 0U) {
        memcpy(blob->RingTail, core->RingBuf, blob->RingUsedBytes);
    }

    blob->Checksum = QcCdiFnv1a32(
        ((const UCHAR *)blob) + 0x10U,
        sizeof(*blob) - 0x10U
    );
}

/*
 * HIGH_LEVEL-safe Secondary Dump Callback logic (zero locks, zero heap, zero MMIO).
 * Supports standard Windows two-pass KbCallbackSecondaryDumpData protocol:
 *   Pass 1 (OutBuffer == NULL): advertise required OutBufferLength (if <= MaximumAllowed).
 *   Pass 2 (OutBuffer != NULL): write GUID + OutBuffer + OutBufferLength.
 */
QCCDI_INLINE BOOLEAN QcCdiCoreHandleSecondaryBugCheck(
    PQCCDI8750_SECONDARY_DUMP_BLOB blob,
    PQCCDI_SECONDARY_CB_ARGS       args
)
{
    const UINT32 blobSize = (UINT32)sizeof(*blob);

    if (blob == NULL || args == NULL) {
        return FALSE;
    }
    if (blob->Magic != QCCDI8750_BLOB_MAGIC || blob->BlobSize != blobSize) {
        args->OutBufferLength = 0U;
        return FALSE;
    }
    if (args->MaximumAllowed < blobSize) {
        args->OutBufferLength = 0U;
        return FALSE;
    }

    args->Guid = GUID_QCCDI8750_SECONDARY_DUMP;

    if (args->OutBuffer == NULL) {
        /* Sizing pass */
        args->OutBufferLength = blobSize;
        return TRUE;
    }

    /* Data write pass */
    blob->SecondaryInvocations++;
    blob->Checksum = QcCdiFnv1a32(
        ((const UCHAR *)blob) + 0x10U,
        sizeof(*blob) - 0x10U
    );

    if (args->InBuffer != NULL && args->InBufferLength >= blobSize) {
        memcpy(args->InBuffer, blob, blobSize);
        args->OutBuffer = args->InBuffer;
    } else {
        args->OutBuffer = (PVOID)blob;
    }
    args->OutBufferLength = blobSize;
    return TRUE;
}

/*
 * HIGH_LEVEL-safe Triage Dump Callback logic (zero locks, zero heap, zero MMIO).
 */
QCCDI_INLINE BOOLEAN QcCdiCoreHandleTriageBugCheck(
    PQCCDI8750_SECONDARY_DUMP_BLOB blob,
    BOOLEAN                        bugCheckActive,
    UINT32                         bugCheckCode,
    UINT64                         p1,
    UINT64                         p2,
    UINT64                         p3,
    UINT64                         p4
)
{
    if (blob == NULL || blob->Magic != QCCDI8750_BLOB_MAGIC) {
        return FALSE;
    }
    if (!bugCheckActive) {
        return FALSE;
    }

    blob->TriageInvocations++;
    blob->LastBugCheckCode      = bugCheckCode;
    blob->LastBugCheckParams[0] = p1;
    blob->LastBugCheckParams[1] = p2;
    blob->LastBugCheckParams[2] = p3;
    blob->LastBugCheckParams[3] = p4;
    blob->Checksum = QcCdiFnv1a32(
        ((const UCHAR *)blob) + 0x10U,
        sizeof(*blob) - 0x10U
    );
    return TRUE;
}

QCCDI_INLINE void QcCdiCoreFillDiag(
    const QCCDI_CORE_STATE              *core,
    const QCCDI8750_SECONDARY_DUMP_BLOB *blob,
    PQCCDI8750_DIAG_INFO                 out
)
{
    if (core == NULL || out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->Version                      = QCCDI8750_DIAG_VERSION;
    out->StructSize                   = (UINT32)sizeof(*out);
    out->DriverVersionMajor           = QCCDI8750_VER_MAJOR;
    out->DriverVersionMinor           = QCCDI8750_VER_MINOR;
    out->DriverVersionBuild           = QCCDI8750_VER_BUILD;
    out->DriverVersionRevision        = QCCDI8750_VER_REVISION;
    out->EnableHwDloadCookie          = core->EnableHwDloadCookie;
    out->EnableImemReadOnly           = core->EnableImemReadOnly;
    out->EnableInjectCrash            = core->EnableInjectCrash;
    out->EnableBugCheckCallback       = core->EnableBugCheckCallback;
    out->AcpiResourceStatus           = core->AcpiResourceStatus;
    out->ImemSnapshotValid            = core->ImemSnapshotValid;
    out->ImemMappedPa                 = core->ImemMappedPa;
    out->ImemMappedSize               = core->ImemMappedSize;
    out->ImemMemDumpTable             = core->ImemMemDumpTable;
    out->ImemDloadType                = core->ImemDloadType;
    out->ImemRestartReason            = core->ImemRestartReason;
    out->ImemBootStats0               = core->ImemBootStats0;
    out->BugCheckSecondaryRegistered  = core->BugCheckSecondaryRegistered;
    out->BugCheckTriageRegistered     = core->BugCheckTriageRegistered;
    out->BugCheckSecondaryInvocations = (blob != NULL) ? blob->SecondaryInvocations
                                                       : core->BugCheckSecondaryInvocations;
    out->BugCheckTriageInvocations    = (blob != NULL) ? blob->TriageInvocations
                                                       : core->BugCheckTriageInvocations;
    out->DeviceInterfaceMask          = core->DeviceInterfaceMask;
    out->SecondaryDumpHeaderMagic     = QCCDI8750_BLOB_MAGIC;
    out->SecondaryDumpSize            = QCCDI8750_BLOB_SIZE;
    out->BootTimestamp100ns           = core->BootTimestamp100ns;
    out->IoctlDiagCount               = core->IoctlDiagCount;
    out->IoctlDmfSafeAckCount         = core->IoctlDmfSafeAckCount;
    out->IoctlInjectBlockedCount      = core->IoctlInjectBlockedCount;
    out->IoctlInjectAllowedCount      = core->IoctlInjectAllowedCount;
    out->IoctlUnknownCount            = core->IoctlUnknownCount;
    out->DataSourceCount              = core->DataSourceCount;
    out->DataSourceWrites             = core->DataSourceWrites;
    out->DataSourceReads              = core->DataSourceReads;
    out->RingUsedBytes                = core->RingUsedBytes;
}

QCCDI_INLINE void QcCdiCoreDispatchIoctl(
    PQCCDI_CORE_STATE              core,
    PQCCDI8750_SECONDARY_DUMP_BLOB blob,
    ULONG                          ioControlCode,
    const void                    *inBuf,
    size_t                         inLen,
    void                          *outBuf,
    size_t                         outLen,
    PQCCDI_IOCTL_DISPATCH_RESULT   res
)
{
    if (res == NULL) {
        return;
    }
    memset(res, 0, sizeof(*res));
    res->Status = STATUS_INVALID_DEVICE_REQUEST;

    if (core == NULL) {
        res->Status = STATUS_INVALID_PARAMETER;
        return;
    }

    switch (ioControlCode) {
    case IOCTL_QCCDI8750_GET_DIAG: {
        if (outBuf == NULL || outLen < sizeof(QCCDI8750_DIAG_INFO)) {
            res->Status = STATUS_BUFFER_TOO_SMALL;
            return;
        }
        core->IoctlDiagCount++;
        if (blob != NULL) {
            QcCdiCoreFormatSecondaryDumpBlob(core, blob);
        }
        QcCdiCoreFillDiag(core, blob, (PQCCDI8750_DIAG_INFO)outBuf);
        res->BytesWritten = sizeof(QCCDI8750_DIAG_INFO);
        res->Status       = STATUS_SUCCESS;
        return;
    }

    case IOCTL_QCCDI8750_INJECT_CRASH: {
        QCCDI8750_INJECT_REQUEST req;
        QCCDI8750_INJECT_RESPONSE resp;

        if (inBuf == NULL || inLen < sizeof(req)) {
            core->IoctlInjectBlockedCount++;
            res->Status = STATUS_BUFFER_TOO_SMALL;
            return;
        }
        memcpy(&req, inBuf, sizeof(req));
        memset(&resp, 0, sizeof(resp));
        resp.Magic = QCCDI8750_INJECT_MAGIC;

        if (req.Magic != QCCDI8750_INJECT_MAGIC) {
            core->IoctlInjectBlockedCount++;
            res->Status = STATUS_INVALID_PARAMETER;
            return;
        }

        if ((req.Flags & QCCDI_INJECT_FLAG_DRY_RUN) != 0U) {
            core->IoctlInjectBlockedCount++;
            resp.Blocked    = 1U;
            resp.DryRun     = 1U;
            resp.ReasonCode = QCCDI_INJECT_REASON_DRY_RUN;
            if (outBuf != NULL && outLen >= sizeof(resp)) {
                memcpy(outBuf, &resp, sizeof(resp));
                res->BytesWritten = sizeof(resp);
            }
            res->Status = STATUS_SUCCESS;
            return;
        }

        if (core->EnableInjectCrash == 0U) {
            /* Fail-closed default: rogue calls NEVER bugcheck the tablet! */
            core->IoctlInjectBlockedCount++;
            resp.Blocked    = 1U;
            resp.DryRun     = 0U;
            resp.ReasonCode = QCCDI_INJECT_REASON_POLICY_DISABLED;
            if (outBuf != NULL && outLen >= sizeof(resp)) {
                memcpy(outBuf, &resp, sizeof(resp));
                res->BytesWritten = sizeof(resp);
            }
            res->Status = STATUS_ACCESS_DENIED;
            return;
        }

        if (req.BugCheckCode != QCCDI8750_MANUAL_BUGCHECK_CODE) {
            /* Even when opted in, restrict strictly to MANUALLY_INITIATED_CRASH (0xE2) */
            core->IoctlInjectBlockedCount++;
            resp.Blocked    = 1U;
            resp.DryRun     = 0U;
            resp.ReasonCode = QCCDI_INJECT_REASON_INVALID_CODE;
            if (outBuf != NULL && outLen >= sizeof(resp)) {
                memcpy(outBuf, &resp, sizeof(resp));
                res->BytesWritten = sizeof(resp);
            }
            res->Status = STATUS_INVALID_PARAMETER;
            return;
        }

        core->IoctlInjectAllowedCount++;
        resp.Blocked    = 0U;
        resp.DryRun     = 0U;
        resp.ReasonCode = QCCDI_INJECT_REASON_ARMED;
        if (outBuf != NULL && outLen >= sizeof(resp)) {
            memcpy(outBuf, &resp, sizeof(resp));
            res->BytesWritten = sizeof(resp);
        }
        res->ShouldTriggerBugCheck = TRUE;
        res->BugCheckCode          = req.BugCheckCode;
        res->BugCheckParam1        = req.Parameter1;
        res->BugCheckParam2        = req.Parameter2;
        res->BugCheckParam3        = req.Parameter3;
        res->BugCheckParam4        = req.Parameter4;
        res->Status                = STATUS_SUCCESS;
        return;
    }

    case IOCTL_QCCDI_DMF_DATA_SOURCE_CREATE: {
        if (inLen > 0U && inBuf == NULL) {
            res->Status = STATUS_INVALID_PARAMETER;
            return;
        }
        if (inLen < QCCDI_DMF_CREATE_MIN_BYTES) {
            res->Status = STATUS_BUFFER_TOO_SMALL;
            return;
        }
        core->IoctlDmfSafeAckCount++;
        if (core->DataSourceCount < 64U) {
            core->DataSourceCount++;
        }
        if (blob != NULL) {
            QcCdiCoreFormatSecondaryDumpBlob(core, blob);
        }
        res->Status = STATUS_SUCCESS;
        return;
    }

    case IOCTL_QCCDI_DMF_DATA_SOURCE_DESTROY: {
        core->IoctlDmfSafeAckCount++;
        if (core->DataSourceCount > 0U) {
            core->DataSourceCount--;
        }
        if (core->DataSourceCount == 0U) {
            core->RingUsedBytes = 0U;
            memset(core->RingBuf, 0, sizeof(core->RingBuf));
        }
        if (blob != NULL) {
            QcCdiCoreFormatSecondaryDumpBlob(core, blob);
        }
        res->Status = STATUS_SUCCESS;
        return;
    }

    case IOCTL_QCCDI_DMF_DATA_SOURCE_WRITE: {
        size_t toCopy;
        if (inLen > 0U && inBuf == NULL) {
            res->Status = STATUS_INVALID_PARAMETER;
            return;
        }
        core->IoctlDmfSafeAckCount++;
        core->DataSourceWrites++;
        toCopy = (inLen > QCCDI8750_RING_CAPACITY) ? QCCDI8750_RING_CAPACITY : inLen;
        if (toCopy > 0U) {
            /* Keep the tail bytes if caller writes larger than 256 B */
            const UCHAR *src = ((const UCHAR *)inBuf) + (inLen - toCopy);
            memcpy(core->RingBuf, src, toCopy);
            core->RingUsedBytes = (UINT32)toCopy;
        } else {
            core->RingUsedBytes = 0U;
        }
        if (blob != NULL) {
            QcCdiCoreFormatSecondaryDumpBlob(core, blob);
        }
        res->Status = STATUS_SUCCESS;
        return;
    }

    case IOCTL_QCCDI_DMF_DATA_SOURCE_READ: {
        size_t toCopy;
        if (outLen > 0U && outBuf == NULL) {
            res->Status = STATUS_INVALID_PARAMETER;
            return;
        }
        core->IoctlDmfSafeAckCount++;
        core->DataSourceReads++;
        toCopy = (core->RingUsedBytes < outLen) ? (size_t)core->RingUsedBytes : outLen;
        if (toCopy > 0U) {
            memcpy(outBuf, core->RingBuf, toCopy);
        }
        res->BytesWritten = toCopy;
        res->Status       = STATUS_SUCCESS;
        return;
    }

    case IOCTL_QCCDI_DMF_DATA_SOURCE_CAPTURE: {
        /* Observed DMF CrashDump Capture checks inLen >= 0x18 & outLen >= 0x18.
         * Safe read-only no-op ack: never triggers WER live dump disk I/O or XPU reads. */
        if (inLen < QCCDI_DMF_CAPTURE_MIN_BYTES || outLen < QCCDI_DMF_CAPTURE_MIN_BYTES) {
            res->Status = STATUS_BUFFER_TOO_SMALL;
            return;
        }
        if (inBuf == NULL || outBuf == NULL) {
            res->Status = STATUS_INVALID_PARAMETER;
            return;
        }
        core->IoctlDmfSafeAckCount++;
        memset(outBuf, 0, QCCDI_DMF_CAPTURE_MIN_BYTES);
        res->BytesWritten = QCCDI_DMF_CAPTURE_MIN_BYTES;
        res->Status       = STATUS_SUCCESS;
        return;
    }

    case IOCTL_QCCDI_DMF_DATA_SOURCE_CAPTURE_SECONDARY: {
        size_t toCopy;
        if (outBuf == NULL || outLen == 0U) {
            res->Status = STATUS_BUFFER_TOO_SMALL;
            return;
        }
        core->IoctlDmfSafeAckCount++;
        if (blob != NULL) {
            QcCdiCoreFormatSecondaryDumpBlob(core, blob);
            toCopy = (sizeof(*blob) < outLen) ? sizeof(*blob) : outLen;
            memcpy(outBuf, blob, toCopy);
            res->BytesWritten = toCopy;
        } else {
            res->BytesWritten = 0U;
        }
        res->Status = STATUS_SUCCESS;
        return;
    }

    case IOCTL_QCCDI_DMF_BRANCHTRACK_QUERY: {
        core->IoctlDmfSafeAckCount++;
        if (outBuf != NULL && outLen > 0U) {
            size_t clearLen = (outLen > 64U) ? 64U : outLen;
            memset(outBuf, 0, clearLen);
            res->BytesWritten = clearLen;
        }
        res->Status = STATUS_SUCCESS;
        return;
    }

    default:
        core->IoctlUnknownCount++;
        res->Status = STATUS_INVALID_DEVICE_REQUEST;
        return;
    }
}
