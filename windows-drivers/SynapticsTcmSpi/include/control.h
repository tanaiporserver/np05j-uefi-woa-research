/*++
    Module Name:
        control.h

    Abstract:
        WDF Control Device (\\.\Np05jTouch) preserving 100% IOCTL ABI
        compatibility with Np05jHwDaemon.exe and np05jctl.exe while the PnP FDO
        runs cleanly as a native mshidkmdf HID miniport.
--*/

#pragma once

#define NP05J_TOUCH_CTRL_DEVNAME    L"\\Device\\Np05jTouchCtrl"
#define NP05J_TOUCH_SYMLINK         L"\\DosDevices\\Np05jTouch"

#define IOCTL_NP05J_TOUCH_SET_CFG   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x860, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_TOUCH_GET_CFG   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x861, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_TOUCH_GET_STATS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x862, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_TOUCH_REZERO    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x863, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define NP05J_TOUCH_DRIVER_VER_HEX  0x04040400U /* v4.4.4.0: Zero-stick fast-swipe lift replay + 16-frame ATTN drain + 10ms/16ms stuck guard */

/* 48-byte ABI strictly preserved for Np05jHwDaemon / np05jctl compatibility */
typedef struct _NP05J_TOUCH_CFG
{
    ULONG ReportRateMode;      /* 1=180Hz, 2=240Hz */
    ULONG SensibilityLevel;    /* 0..4 */
    ULONG FollowHandLevel;     /* 0..4 */
    ULONG StabilityLevel;      /* 0..4 */
    ULONG EdgeSuppression;     /* 0..1 */
    ULONG CornerSuppression;   /* 0..3 */
    ULONG DisplayRotation;     /* 0=0deg, 1=90deg, 2=180deg, 3=270deg (DC 0xC8) */
    ULONG GameMode;            /* 0..1 */
    ULONG JitterDeadbandPx;    /* 0..10 */
    ULONG DiagTcmVersion;
    ULONG DiagTouchFrames;
    ULONG DiagZteTuningMask;
} NP05J_TOUCH_CFG, *PNP05J_TOUCH_CFG;

/* 64-byte live telemetry stats structure */
typedef struct _NP05J_TOUCH_STATS
{
    ULONG DriverVersion;       /* 0x00040000 */
    ULONG StructSize;          /* sizeof(NP05J_TOUCH_STATS) */
    ULONG BusMode;             /* SPI_BUS_TRANSPORT */
    ULONG AttnIrqActive;       /* 1 if GpioInt/PDC IRQ active, 0 if phase-locked poll */
    ULONG SpiHalfTicks;        /* Live CNTVCT half-period ticks */
    ULONG TurnaroundUs;        /* Live steady-state GET_REPORT turnaround us */
    ULONG LastFrameReadUs;     /* Last GET_REPORT wire duration us */
    ULONG AvgFrameReadUs;      /* EMA GET_REPORT wire duration us */
    ULONG MeasuredHz;          /* Measured ATTN scan rate Hz */
    ULONG PredictedReadLen;    /* Current adaptive burst size (24..72/128 B) */
    ULONG CrcRetries;          /* Total CRC/BUSY/RETRY retries */
    ULONG EsdResets;           /* Spontaneous IDENTIFY reconfigurations */
    ULONG StuckReleases;       /* Safety releases triggered */
    ULONG PalmRejects;         /* Hardware-classified palms rejected */
    ULONG TouchFrames;         /* Total submitted HID frames */
    ULONG IrqHits;             /* Total ATTN assertions serviced */
} NP05J_TOUCH_STATS, *PNP05J_TOUCH_STATS;

#ifndef NP05J_HOST_TEST
C_ASSERT(sizeof(NP05J_TOUCH_CFG) == 48);
C_ASSERT(sizeof(NP05J_TOUCH_STATS) == 64);

VOID
Np05jTouchControlInitGlobals(
    VOID
    );

NTSTATUS
Np05jTouchControlRegisterDevice(
    _In_ WDFDRIVER Driver,
    _In_ WDFDEVICE PnpDevice
    );

VOID
Np05jTouchControlUnregisterDevice(
    _In_ WDFDEVICE PnpDevice
    );
#endif
