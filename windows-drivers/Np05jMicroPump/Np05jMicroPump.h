/*
 * Np05jMicroPump.h — AW86320 / BOS1921 Piezo Micro-Pump Protocol & IOCTL Definitions
 * Target: Nubia RedMagic Pad 3 Pro / Astra (NP05J, SM8750P)
 *         DSDT Device (BOS0) — ACPI\NUBI0508 / _CID BOS1921 @ I2C8 0x44
 *
 * Reverse-engineered verbatim from stock zte_pump.ko (awinic,aw86320) & dtbo35 fragment@92.
 * Compiles under both Windows KMDF (_KERNEL_MODE) and POSIX host unit tests.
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
 * 1. Hardware Topology & Registers (zte_pump.ko + dtbo35 + DSDT BOS0)
 * ============================================================================ */

#define AW86320_I2C_ADDR            0x44U
#define AW86320_GENI_I2C8_PA        0x009A0000ULL
#define AW86320_GENI_I2C8_SIZE      0x4000U
#define AW86320_RESET_GPIO          60U             /* TLMM GPIO 60 (0x3C) */
#define AW86320_IRQ_GPIO            57U             /* TLMM GPIO 57 (0x39) */
#define AW86320_TLMM_RESET_PA       0x0F13C000ULL   /* 0x0F100000 + 60 * 0x1000 */

#define AW86320_CHIP_ID             0x6027U
#define AW86320_SOFT_RESET_VAL      0xAAAAU

#define AW86320_REG_CHIPID_RST      0x00U
#define AW86320_REG_SYSCTRL         0x01U
#define AW86320_REG_INT_STATUS      0x04U
#define AW86320_REG_INT_MASK        0x05U
#define AW86320_REG_CFG_12          0x12U
#define AW86320_REG_STATUS          0x14U
#define AW86320_REG_PLAY_STOP       0x1BU
#define AW86320_REG_ATSIN0_AMP      0x23U
#define AW86320_REG_ATSIN0_FREQ     0x24U
#define AW86320_REG_ATSIN0_DUR      0x25U
#define AW86320_REG_CFG_36          0x36U
#define AW86320_REG_CFG_40          0x40U
#define AW86320_REG_CFG_42          0x42U
#define AW86320_REG_CFG_46          0x46U
#define AW86320_REG_CFG_47          0x47U
#define AW86320_REG_CFG_48          0x48U
#define AW86320_REG_CFG_4A          0x4AU
#define AW86320_REG_CFG_4B          0x4BU

/* REG 0x04 / REG 0x05 IRQ Bits (zte_pump.ko irq_handle @ 0x1584..0x1744) */
#define AW86320_IRQ_BST_OVPC        (1U << 9)       /* 0x0200: Boost over-voltage */
#define AW86320_IRQ_BST_SCPC        (1U << 8)       /* 0x0100: Boost short-circuit */
#define AW86320_IRQ_OTPC            (1U << 7)       /* 0x0080: Over-temperature */
#define AW86320_IRQ_UVLOC           (1U << 6)       /* 0x0040: Under-voltage lockout */
#define AW86320_IRQ_OCC             (1U << 5)       /* 0x0020: Over-current */
#define AW86320_IRQ_DONEC           (1U << 4)       /* 0x0010: Waveform playback done */
#define AW86320_IRQ_CMD_ERRC        (1U << 3)       /* 0x0008: Command error */
#define AW86320_IRQ_ALL_MASK        0x03F8U
#define AW86320_IRQ_FAULT_MASK      0x03E8U         /* All except DONEC */

/* ATSIN0 Parameters & Limits (zte_pump.ko aw86320_play_atsin0 & speed_store) */
#define AW86320_MAX_SPEED           90U             /* 0x5A */
#define AW86320_SPEED_LOW           30U
#define AW86320_SPEED_MID           60U
#define AW86320_SPEED_HIGH          80U
#define AW86320_DEFAULT_SPEED       80U

#define AW86320_MAX_FREQ_HZ         500U            /* 0x1F4 */
#define AW86320_DEFAULT_FREQ_HZ     450U            /* 0x1C2 */

#define AW86320_MAX_DUR_DIRECT      0x3FEU          /* 1022 */
#define AW86320_DUR_BASE_MASK       0x2800U
#define AW86320_DUR_CLAMP_REG       0x2BFFU
#define AW86320_DEFAULT_DURATION    1023U           /* 0x3FF -> clamped to 0x2BFF */

#define AW86320_STOP_VAL            0x0E0EU
#define AW86320_STATUS_ACTIVE_MASK  0x0F00U

#define AW86320_AMP_SCALE_MUL       0x0035FF94ULL   /* zte_pump.ko @ 0x90..0xE8 */
#define AW86320_DIV10_MAGIC         0xCCCCCCCDULL

typedef struct _AW86320_REG_PAIR {
    UCHAR  Reg;
    USHORT Val;
} AW86320_REG_PAIR;

/* Exact 10-entry probe init table from zte_pump.ko aw_i2c_probe (0xf44..0xfe0) */
static const AW86320_REG_PAIR Aw86320InitTable[10] = {
    { AW86320_REG_CHIPID_RST, AW86320_SOFT_RESET_VAL }, /* 0x00 = 0xAAAA */
    { AW86320_REG_CFG_40,     0x7D7DU },
    { AW86320_REG_CFG_12,     0x1108U },
    { AW86320_REG_CFG_36,     0x2825U },
    { AW86320_REG_CFG_42,     0x1800U },
    { AW86320_REG_CFG_46,     0x103AU },
    { AW86320_REG_CFG_47,     0x13E5U },
    { AW86320_REG_CFG_48,     0x869CU },
    { AW86320_REG_CFG_4A,     0x0805U },
    { AW86320_REG_CFG_4B,     0x8000U },
};

/* ============================================================================
 * 2. Pure Protocol & Wire-Encoding Helpers (Verified by Host Unit Tests)
 * ============================================================================ */

static __inline BOOLEAN Aw86320ValidateAtsin0(USHORT Duration, USHORT Speed, USHORT FreqHz)
{
    if (Speed > AW86320_MAX_SPEED) return FALSE;
    if (Duration == 0U) return FALSE;
    if (FreqHz > AW86320_MAX_FREQ_HZ) return FALSE;
    return TRUE;
}

static __inline USHORT Aw86320EncodeAmp(USHORT Speed)
{
    ULONGLONG scaled;
    if (Speed > AW86320_MAX_SPEED) {
        Speed = AW86320_MAX_SPEED;
    }
    scaled = (ULONGLONG)Speed * AW86320_AMP_SCALE_MUL;
    return (USHORT)((scaled * AW86320_DIV10_MAGIC) >> 45);
}

static __inline USHORT Aw86320EncodeDurReg(USHORT Duration)
{
    if (Duration > AW86320_MAX_DUR_DIRECT) {
        return AW86320_DUR_CLAMP_REG;
    }
    return (USHORT)(AW86320_DUR_BASE_MASK | Duration);
}

static __inline USHORT Aw86320EncodeFreqReg(USHORT FreqHz, UCHAR Phase, UCHAR Polor)
{
    if (FreqHz > AW86320_MAX_FREQ_HZ) {
        FreqHz = AW86320_MAX_FREQ_HZ;
    }
    return (USHORT)((FreqHz & 0x0FFFU) |
                    (((USHORT)(Phase & 0x03U)) << 12) |
                    (((USHORT)(Polor & 0x03U)) << 14));
}

static __inline void Aw86320PackRegWriteBe(UCHAR Reg, USHORT Val, UCHAR Out3[3])
{
    Out3[0] = Reg;
    Out3[1] = (UCHAR)(Val >> 8);
    Out3[2] = (UCHAR)(Val & 0xFFU);
}

static __inline USHORT Aw86320UnpackReg16Be(const UCHAR In2[2])
{
    return (USHORT)(((USHORT)In2[0] << 8) | In2[1]);
}

/* ============================================================================
 * 3. Windows Driver IOCTL Contract (\\.\Np05jMicroPump)
 * ============================================================================ */

#define NP05J_PUMP_SYMLINK              L"\\DosDevices\\Np05jMicroPump"

#define IOCTL_NP05J_PUMP_GET_STATUS     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x870, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_PUMP_PLAY_ATSIN0    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x871, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_PUMP_STOP           CTL_CODE(FILE_DEVICE_UNKNOWN, 0x872, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_PUMP_REG_READ       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x873, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_PUMP_REG_WRITE      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x874, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define NP05J_PUMP_FLAG_CLK_READY       0x0001U

typedef struct _NP05J_PUMP_STATUS {
    ULONG   ChipReady;
    ULONG   UsingSpb;
    ULONG   Playing;
    USHORT  ChipId;
    USHORT  LastIrqStatus;
    USHORT  LastSpeed;
    USHORT  LastFreqHz;
    USHORT  LastDuration;
    USHORT  Flags;
    ULONG   IrqCount;
    ULONG   FaultCount;
    ULONG   LastProbeStatus;
} NP05J_PUMP_STATUS;

typedef struct _NP05J_PUMP_PLAY_REQ {
    USHORT  Duration;
    USHORT  Speed;
    USHORT  FreqHz;
    UCHAR   Phase;
    UCHAR   Polor;
} NP05J_PUMP_PLAY_REQ;

typedef struct _NP05J_PUMP_REG_IO {
    UCHAR   Reg;
    UCHAR   Reserved;
    USHORT  Value;
} NP05J_PUMP_REG_IO;
