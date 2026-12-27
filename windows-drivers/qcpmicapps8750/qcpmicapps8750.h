/*
 * qcpmicapps8750.h — Native SM8750P PMIC Apps Read-Only Telemetry ABI & Decoders
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P EL1, Windows 11 ARM64)
 *         ACPI\VEN_QCOM&DEV_0F2C&SUBSYS_NUBI8750 / ACPI\QCOM0F2C
 *
 * Strictly Read-Only Telemetry:
 *   - PMK8550 PON_PBS  (SID 0, 0x0800): PON_REASON1 (+0x08), WARM_RESET_REASON1 (+0x0A),
 *                                       POFF_REASON1 (+0x0C), FAULT_REASON1 (+0x0E)
 *   - PMK8550 PON_HLOS (SID 0, 0x1300): INT_RT_STS (+0x10; b7=KPDPWR_N, b6=RESIN_N)
 *   - PMK8550 RTC      (SID 0, 0x6100): CTRL (+0x46), RDATA0..3 (+0x48..+0x4B -> 32-bit LE seconds)
 *   - UEFI NVRAM variable L"RTCInfo" under QCOM_TOKEN_SPACE_GUID (read-only query!)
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
 * 1. Interfaces, Symbolic Link, UEFI NVRAM GUID & IOCTL
 * ============================================================================ */

#define QCPMICAPPS8750_SYMLINK            L"\\DosDevices\\QCOMPMICAPPS"

/* Device Interface: {CA95CEB1-A382-4F06-B65E-0A90115609A5} */
#define QCPMICAPPS8750_DEVIF_GUID_INIT \
    { 0xca95ceb1U, 0xa382U, 0x4f06U, { 0xb6, 0x5e, 0x0a, 0x90, 0x11, 0x56, 0x09, 0xa5 } }

/* QCOM_TOKEN_SPACE_GUID: {882F8C2B-9646-435F-8DE5-F208FF80C1BD} */
#define QCOM_TOKEN_SPACE_GUID_INIT \
    { 0x882f8c2bU, 0x9646U, 0x435fU, { 0x8d, 0xe5, 0xf2, 0x08, 0xff, 0x80, 0xc1, 0xbd } }

#define QCPMICAPPS_UEFI_VAR_RTCINFO       L"RTCInfo"

#define IOCTL_QCPMICAPPS8750_GET_INFO     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x896, METHOD_BUFFERED, FILE_READ_ACCESS)

C_ASSERT(IOCTL_QCPMICAPPS8750_GET_INFO == 0x00226258U);

/* ============================================================================
 * 2. PMK8550 SPMI Peripherals & Register Map (dtbo_35 + rtc-pm8xxx.c)
 * ============================================================================ */

#define QCPMICAPPS_PMK8550_SID            0U
#define QCPMICAPPS_PON_PBS_ADDR           0x0800U
#define QCPMICAPPS_PON_HLOS_ADDR          0x1300U
#define QCPMICAPPS_RTC_ADDR               0x6100U

#define QCPMICAPPS_REG_PERPH_TYPE         0x04U
#define QCPMICAPPS_REG_PERPH_SUBTYPE      0x05U

/* PON_PBS (0x0800) read-only status registers */
#define PON_PBS_REG_PON_REASON1           0x08U
#define PON_PBS_REG_WARM_RESET_REASON1    0x0AU
#define PON_PBS_REG_POFF_REASON1          0x0CU
#define PON_PBS_REG_FAULT_REASON1         0x0EU

/* PON_HLOS (0x1300) Gen3 real-time key status */
#define PON_HLOS_REG_INT_RT_STS           0x10U
#define PON_HLOS_RT_KPDPWR_N_BIT          0x80U
#define PON_HLOS_RT_RESIN_N_BIT           0x40U

/* PMK8550 RTC (0x6100, qcom,pmk8350-rtc: pmk8350_regs .ctrl=0x6146, .read=0x6148) */
#define PMK8550_RTC_REG_CTRL              0x46U
#define PMK8550_RTC_CTRL_EN_BIT           0x80U
#define PMK8550_RTC_REG_RDATA0            0x48U
#define PMK8550_RTC_REG_RDATA1            0x49U
#define PMK8550_RTC_REG_RDATA2            0x4AU
#define PMK8550_RTC_REG_RDATA3            0x4BU

#define QCPMICAPPS_VALID_PON_PBS          (1U << 0)
#define QCPMICAPPS_VALID_PON_HLOS         (1U << 1)
#define QCPMICAPPS_VALID_RTC              (1U << 2)
#define QCPMICAPPS_VALID_RTCINFO_NV       (1U << 3)

/* ============================================================================
 * 3. IOCTL Output Structure
 * ============================================================================ */

#define QCPMICAPPS8750_INFO_VERSION       1U
#define QCPMICAPPS_RTCINFO_RAW_BYTES      32U

typedef struct _QCPMICAPPS8750_INFO {
    ULONG Version;           /* +0x00: QCPMICAPPS8750_INFO_VERSION (1) */
    ULONG StructSize;        /* +0x04: sizeof(QCPMICAPPS8750_INFO) == 104 */
    ULONG MappedMask;        /* +0x08: b0=ApidMap, b1=Cnfg, b2=Obsrvr (Chnls NEVER mapped!) */
    ULONG ValidMask;         /* +0x0C: b0=PonPbs, b1=PonHlos, b2=Rtc, b3=RtcInfoNv */
    LONG  PonPbsApid;        /* +0x10: PON_PBS (0x0800) APID (-1 if absent) */
    ULONG PonPbsOwnerEe;     /* +0x14: PON_PBS Owner EE */
    UCHAR PonReason1;        /* +0x18: PON_PBS +0x08 PON_REASON1 */
    UCHAR WarmResetReason1;  /* +0x19: PON_PBS +0x0A WARM_RESET_REASON1 */
    UCHAR PoffReason1;       /* +0x1A: PON_PBS +0x0C POFF_REASON1 */
    UCHAR FaultReason1;      /* +0x1B: PON_PBS +0x0E FAULT_REASON1 */
    UCHAR PonPbsType;        /* +0x1C: PON_PBS +0x04 PERPH_TYPE */
    UCHAR PonPbsSubtype;     /* +0x1D: PON_PBS +0x05 PERPH_SUBTYPE */
    UCHAR PonHlosType;       /* +0x1E: PON_HLOS +0x04 PERPH_TYPE */
    UCHAR PonHlosSubtype;    /* +0x1F: PON_HLOS +0x05 PERPH_SUBTYPE */
    LONG  PonHlosApid;       /* +0x20: PON_HLOS (0x1300) APID */
    ULONG PonHlosOwnerEe;    /* +0x24: PON_HLOS Owner EE */
    UCHAR PonHlosRtSts;      /* +0x28: PON_HLOS +0x10 RT_STS */
    UCHAR RtcType;           /* +0x29: RTC +0x04 PERPH_TYPE */
    UCHAR RtcCtrl;           /* +0x2A: RTC +0x46 CTRL */
    UCHAR Reserved0;         /* +0x2B: padding */
    LONG  RtcApid;           /* +0x2C: RTC (0x6100) APID */
    ULONG RtcOwnerEe;        /* +0x30: RTC Owner EE */
    ULONG RtcSeconds;        /* +0x34: Live 32-bit LE PMK8550 RTC seconds (RDATA0..3) */
    ULONG RtcInfoNvStatus;   /* +0x38: NTSTATUS from ExGetFirmwareEnvironmentVariable */
    ULONG RtcInfoNvLen;      /* +0x3C: UEFI RTCInfo variable byte length */
    ULONG RtcInfoNvAttrs;    /* +0x40: UEFI RTCInfo variable attributes */
    ULONG RtcInfoOffsetSec;  /* +0x44: LE32(RtcInfoRaw[0..3]) if RtcInfoNvLen >= 4 */
    UCHAR RtcInfoRaw[QCPMICAPPS_RTCINFO_RAW_BYTES]; /* +0x48..+0x67: raw RTCInfo bytes */
} QCPMICAPPS8750_INFO, *PQCPMICAPPS8750_INFO;
C_ASSERT(sizeof(QCPMICAPPS8750_INFO) == 104);

/* ============================================================================
 * 4. Portable Pure-C PON & RTC Assembly Helpers (Host-Tested)
 * ============================================================================ */

/* Assemble 32-bit little-endian RTC seconds from PMK8550 RDATA0..3 bytes */
static __inline ULONG QcPmicAppsAssembleRtcLe32(_In_reads_(4) const UCHAR Rdata[4])
{
    return ((ULONG)Rdata[0]) |
           ((ULONG)Rdata[1] << 8) |
           ((ULONG)Rdata[2] << 16) |
           ((ULONG)Rdata[3] << 24);
}

/* Pack PON_PBS reason bytes [PON, WARM_RESET, POFF, FAULT] into canonical diagnostic word */
static __inline ULONG QcPmicAppsPackPonReasons(
    _In_ UCHAR PonReason1,
    _In_ UCHAR WarmResetReason1,
    _In_ UCHAR PoffReason1,
    _In_ UCHAR FaultReason1
    )
{
    return ((ULONG)PonReason1) |
           ((ULONG)WarmResetReason1 << 8) |
           ((ULONG)PoffReason1 << 16) |
           ((ULONG)FaultReason1 << 24);
}

/* Decode PON_HLOS Gen3 RT_STS into active key bits (b0=KPDPWR_N, b1=RESIN_N) */
static __inline ULONG QcPmicAppsDecodeHlosKeys(_In_ UCHAR RtSts)
{
    ULONG mask = 0U;
    if ((RtSts & PON_HLOS_RT_KPDPWR_N_BIT) != 0U) {
        mask |= (1U << 0);
    }
    if ((RtSts & PON_HLOS_RT_RESIN_N_BIT) != 0U) {
        mask |= (1U << 1);
    }
    return mask;
}
