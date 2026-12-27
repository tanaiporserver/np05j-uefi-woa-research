/*
 * qcpmicgpio8750.h — Native SM8750P PMIC GPIO Driver ABI, Allowlist & Core Guard
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P EL1, Windows 11 ARM64)
 *         ACPI\VEN_QCOM&DEV_0F2D&SUBSYS_NUBI8750 / ACPI\QCOM0F2D
 *
 * Strict EE0 Allowlist:
 *   Reads ANY PMIC GPIO status safely via EE0 SPMI Observer, but writes ONLY
 *   allowlisted EE0-verified NP05J pins AND double-checks SpmiV7IsApidOwnedByEe0:
 *     - PM8550  (SID 1) GPIO6  (0x8D00) — Volume Up key
 *     - PM8550  (SID 1) GPIO9  (0x9000) — Active Cooling Fan PWM
 *     - PM8550  (SID 1) GPIO11 (0x9200) — PM8550 GPIO11
 *     - PMK8550 (SID 0) GPIO3  (0xBA00) — 32 kHz sleep clock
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
 * 1. Interfaces, Symbolic Link & IOCTLs
 * ============================================================================ */

#define QCPMICGPIO8750_SYMLINK            L"\\DosDevices\\QcPmicGpio8750"

/* Device Interface: {720101D6-8233-4892-A82C-FDCFCD2B4A9A} */
#define QCPMICGPIO8750_DEVIF_GUID_INIT \
    { 0x720101d6U, 0x8233U, 0x4892U, { 0xa8, 0x2c, 0xfd, 0xcf, 0xcd, 0x2b, 0x4a, 0x9a } }

#define IOCTL_QCPMICGPIO8750_QUERY_PIN    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x893, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_QCPMICGPIO8750_WRITE_PIN    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x894, METHOD_BUFFERED, FILE_WRITE_ACCESS)

C_ASSERT(IOCTL_QCPMICGPIO8750_QUERY_PIN == 0x0022624CU);
C_ASSERT(IOCTL_QCPMICGPIO8750_WRITE_PIN == 0x0022A250U);

/* ============================================================================
 * 2. PMIC GPIO Register Offsets & Allowlisted NP05J EE0 Pins
 * ============================================================================ */

#define PMIC_GPIO_PERPH_TYPE_VALUE        0x10U
#define PMIC_GPIO_REG_PERPH_TYPE          0x04U
#define PMIC_GPIO_REG_PERPH_SUBTYPE       0x05U
#define PMIC_GPIO_REG_STATUS1             0x08U
#define PMIC_GPIO_REG_MODE_CTL            0x40U
#define PMIC_GPIO_REG_DIG_VIN_CTL         0x41U
#define PMIC_GPIO_REG_DIG_PULL_CTL        0x42U
#define PMIC_GPIO_REG_DIG_OUT_SRC_CTL     0x44U
#define PMIC_GPIO_REG_EN_CTL              0x46U

#define QCPMICGPIO_SID_PMK8550            0U
#define QCPMICGPIO_SID_PM8550             1U

#define QCPMICGPIO_PM8550_GPIO6_ADDR      0x8D00U
#define QCPMICGPIO_PM8550_GPIO9_ADDR      0x9000U
#define QCPMICGPIO_PM8550_GPIO11_ADDR     0x9200U
#define QCPMICGPIO_PMK8550_GPIO3_ADDR     0xBA00U

typedef struct _QCPMICGPIO_ALLOW_ENTRY {
    UCHAR       Sid;
    UCHAR       GpioNum;
    USHORT      PeriphAddr;
    const char *Name;
} QCPMICGPIO_ALLOW_ENTRY;

static const QCPMICGPIO_ALLOW_ENTRY gQcPmicGpioAllowlist[4] = {
    { QCPMICGPIO_SID_PM8550,  6U,  QCPMICGPIO_PM8550_GPIO6_ADDR,  "pm8550_gpio6_volup" },
    { QCPMICGPIO_SID_PM8550,  9U,  QCPMICGPIO_PM8550_GPIO9_ADDR,  "pm8550_gpio9_fan"   },
    { QCPMICGPIO_SID_PM8550,  11U, QCPMICGPIO_PM8550_GPIO11_ADDR, "pm8550_gpio11"      },
    { QCPMICGPIO_SID_PMK8550, 3U,  QCPMICGPIO_PMK8550_GPIO3_ADDR, "pmk8550_gpio3_clk"  },
};

/* ============================================================================
 * 3. IOCTL Structures
 * ============================================================================ */

#define QCPMICGPIO8750_STATUS_VERSION     1U

typedef struct _QCPMICGPIO8750_PIN_REQ {
    UCHAR  Sid;        /* 4-bit SPMI Slave ID (0..15) */
    UCHAR  Reserved;
    USHORT PeriphAddr; /* 256-byte aligned peripheral base (e.g. 0x8D00) */
} QCPMICGPIO8750_PIN_REQ, *PQCPMICGPIO8750_PIN_REQ;
C_ASSERT(sizeof(QCPMICGPIO8750_PIN_REQ) == 4);

typedef struct _QCPMICGPIO8750_WRITE_REQ {
    UCHAR  Sid;        /* 4-bit SPMI Slave ID */
    UCHAR  RegOff;     /* Writable control register (0x40, 0x41, 0x42, 0x44, 0x46) */
    USHORT PeriphAddr; /* 256-byte aligned peripheral base */
    UCHAR  Value;      /* Byte value to write */
    UCHAR  Mask;       /* 0 or 0xFF = full byte write; else RMW (cur & ~Mask) | (Value & Mask) */
    USHORT Flags;      /* Reserved (0) */
} QCPMICGPIO8750_WRITE_REQ, *PQCPMICGPIO8750_WRITE_REQ;
C_ASSERT(sizeof(QCPMICGPIO8750_WRITE_REQ) == 8);

typedef struct _QCPMICGPIO8750_PIN_STATUS {
    ULONG  Version;           /* +0x00: QCPMICGPIO8750_STATUS_VERSION (1) */
    ULONG  StructSize;        /* +0x04: sizeof(QCPMICGPIO8750_PIN_STATUS) == 48 */
    UCHAR  Sid;               /* +0x08: queried SID */
    UCHAR  PerphType;         /* +0x09: +0x04 PERPH_TYPE (0x10 = GPIO) */
    USHORT PeriphAddr;        /* +0x0A: queried peripheral base */
    LONG   Apid;              /* +0x0C: resolved APID (-1 if absent) */
    ULONG  OwnerEe;           /* +0x10: SPMI v7 Owner EE (0 = APSS/EE0) */
    ULONG  WriteAllowed;      /* +0x14: 1 iff allowlisted AND OwnerEe == 0 */
    UCHAR  Status1;           /* +0x18: +0x08 STATUS1 */
    UCHAR  ModeCtl;           /* +0x19: +0x40 MODE_CTL */
    UCHAR  DigOutSrcCtl;      /* +0x1A: +0x44 DIG_OUT_SRC_CTL */
    UCHAR  EnCtl;             /* +0x1B: +0x46 EN_CTL */
    UCHAR  DigVinCtl;         /* +0x1C: +0x41 DIG_VIN_CTL */
    UCHAR  DigPullCtl;        /* +0x1D: +0x42 DIG_PULL_CTL */
    UCHAR  PerphSubtype;      /* +0x1E: +0x05 PERPH_SUBTYPE */
    UCHAR  Reserved0;         /* +0x1F: padding */
    ULONG  ReadCount;         /* +0x20: successful query count */
    ULONG  WriteCount;        /* +0x24: successful write count */
    ULONG  BlockedWriteCount; /* +0x28: blocked write count (allowlist or EE0) */
    ULONG  MappedMask;        /* +0x2C: SPMI v7 mapped regions bitmask */
} QCPMICGPIO8750_PIN_STATUS, *PQCPMICGPIO8750_PIN_STATUS;
C_ASSERT(sizeof(QCPMICGPIO8750_PIN_STATUS) == 48);

/* ============================================================================
 * 4. Portable Pure-C Allowlist & EE0 Double-Guard Helpers (Host-Tested)
 * ============================================================================ */

static __inline BOOLEAN QcPmicGpioIsPinAllowlisted(_In_ UCHAR Sid, _In_ USHORT PeriphAddr)
{
    if ((PeriphAddr & 0x00FFU) != 0U) {
        return FALSE;
    }
    for (ULONG i = 0U; i < (ULONG)RTL_NUMBER_OF(gQcPmicGpioAllowlist); i++) {
        if (gQcPmicGpioAllowlist[i].Sid == Sid &&
            gQcPmicGpioAllowlist[i].PeriphAddr == PeriphAddr) {
            return TRUE;
        }
    }
    return FALSE;
}

static __inline BOOLEAN QcPmicGpioIsWritableReg(_In_ UCHAR RegOff)
{
    switch (RegOff) {
    case PMIC_GPIO_REG_MODE_CTL:
    case PMIC_GPIO_REG_DIG_VIN_CTL:
    case PMIC_GPIO_REG_DIG_PULL_CTL:
    case PMIC_GPIO_REG_DIG_OUT_SRC_CTL:
    case PMIC_GPIO_REG_EN_CTL:
        return TRUE;
    default:
        return FALSE;
    }
}

/* Double-guard: pin MUST be in static allowlist AND hardware OwnerEE MUST be EE0 (0) */
static __inline NTSTATUS QcPmicGpioCheckWriteGuard(
    _In_ UCHAR  Sid,
    _In_ USHORT PeriphAddr,
    _In_ UCHAR  RegOff,
    _In_ ULONG  OwnerEe
    )
{
    if (!QcPmicGpioIsWritableReg(RegOff)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!QcPmicGpioIsPinAllowlisted(Sid, PeriphAddr)) {
        return STATUS_ACCESS_DENIED;
    }
    if (OwnerEe != 0U) {
        return STATUS_ACCESS_DENIED;
    }
    return STATUS_SUCCESS;
}

static __inline UCHAR QcPmicGpioApplyMask(_In_ UCHAR CurrentVal, _In_ UCHAR NewVal, _In_ UCHAR Mask)
{
    if (Mask == 0U || Mask == 0xFFU) {
        return NewVal;
    }
    return (UCHAR)((CurrentVal & (UCHAR)(~Mask)) | (NewVal & Mask));
}
