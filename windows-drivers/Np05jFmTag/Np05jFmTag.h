/*
 * Np05jFmTag.h — FM19511 / FMTag NFC/RF Tag Controller Protocol & IOCTL Definitions
 * Target: Nubia RedMagic Pad 3 Pro / Astra (NP05J, SM8750P)
 *         DSDT Device (TAG0) — ACPI\NUBI0509 / _CID FMTAG57 @ I2C8 0x57
 *
 * Reverse-engineered verbatim from stock fmtag.ko (drivers/nfc/fm19511/fm19511.c)
 * & dtbo35 fragment@92. Compiles under Windows KMDF (_KERNEL_MODE) and POSIX host tests.
 */

#pragma once

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <stdint.h>
#include <stdbool.h>
#ifndef _WINDOWS_HOST_SHIM_TYPES
#define _WINDOWS_HOST_SHIM_TYPES
typedef uint8_t  UCHAR;
typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef uint64_t ULONGLONG;
typedef uint8_t  BOOLEAN;
#ifndef TRUE
#define TRUE  1
#define FALSE 0
#endif
#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#define FILE_DEVICE_UNKNOWN 0x00000022U
#define METHOD_BUFFERED     0U
#define FILE_ANY_ACCESS     0U
#endif
#endif
#endif

/* ============================================================================
 * 1. Hardware Topology & Stock Limits (fmtag.ko + dtbo35 + DSDT TAG0)
 * ============================================================================ */

#define FMTAG_I2C_ADDR              0x57U
#define FMTAG_GENI_I2C8_PA          0x009A0000ULL
#define FMTAG_GENI_I2C8_SIZE        0x4000U
#define FMTAG_RESET_GPIO            81U             /* TLMM GPIO 81 (0x51) */
#define FMTAG_IRQ_GPIO              108U            /* TLMM GPIO 108 (0x6C) */
#define FMTAG_TLMM_RESET_PA         0x0F151000ULL   /* 0x0F100000 + 81 * 0x1000 */

#define FMTAG_MAX_READ_LEN          101U            /* 0x65: fmtag_dev_read limit */
#define FMTAG_MAX_WRITE_LEN         260U            /* 0x104: fmtag_dev_write limit */

/* Exact reset pulse timing from fmtag_dev_ioctl (0x40046731 @ 0xbd8..0xc14) */
#define FMTAG_RESET_PRE_HIGH_US     200U            /* __const_udelay(0xd1b78) */
#define FMTAG_RESET_LOW_MS          5U              /* msleep(5) */
#define FMTAG_RESET_POST_HIGH_MS    20U             /* msleep(20) */

/* ============================================================================
 * 2. Pure Protocol Bounds Helpers (Verified by Host Unit Tests)
 * ============================================================================ */

static __inline ULONG FmTagClampReadLen(ULONG Requested)
{
    return (Requested > FMTAG_MAX_READ_LEN) ? FMTAG_MAX_READ_LEN : Requested;
}

static __inline BOOLEAN FmTagValidateWriteLen(ULONG Len)
{
    return (Len >= 1U && Len <= FMTAG_MAX_WRITE_LEN) ? TRUE : FALSE;
}

static __inline BOOLEAN FmTagValidateXfer(ULONG TxLen, ULONG RxLen)
{
    if (TxLen == 0U && RxLen == 0U) return FALSE;
    if (TxLen > FMTAG_MAX_WRITE_LEN) return FALSE;
    if (RxLen > FMTAG_MAX_READ_LEN) return FALSE;
    return TRUE;
}

/* ============================================================================
 * 3. Windows Driver IOCTL Contract (\\.\Np05jFmTag)
 * ============================================================================ */

#define NP05J_FMTAG_SYMLINK             L"\\DosDevices\\Np05jFmTag"

#define IOCTL_NP05J_FMTAG_GET_STATUS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x878, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_FMTAG_RESET         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x879, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_FMTAG_SET_RESET_PIN CTL_CODE(FILE_DEVICE_UNKNOWN, 0x87A, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_FMTAG_I2C_XFER      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x87B, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _NP05J_FMTAG_STATUS {
    ULONG   ChipReady;
    ULONG   UsingSpb;
    ULONG   ResetPinHigh;
    ULONG   IrqPending;
    ULONG   IrqCount;
    ULONG   LastProbeStatus;
    ULONG   DirectClockReady;
} NP05J_FMTAG_STATUS;

typedef struct _NP05J_FMTAG_I2C_XFER {
    ULONG   TxLen;
    ULONG   RxLen;
    UCHAR   TxBuf[FMTAG_MAX_WRITE_LEN];
    UCHAR   RxBuf[FMTAG_MAX_READ_LEN];
    UCHAR   Pad[3];
} NP05J_FMTAG_I2C_XFER;
