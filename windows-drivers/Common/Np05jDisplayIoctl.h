/*
 * Np05jDisplayIoctl.h — Shared User/Kernel Contract for NP05J Path B Display Engine
 *
 * Consumers:
 *   - Np05jDisplayCtrl.sys (KMDF 1.33, ACPI\NUBI0505, \\.\Np05jDisplayCtrl)
 *   - Np05jIddDisplay.dll  (UMDF 2.35 + IddCx 1.11, ACPI\NUBI0506 / ROOT\Np05jIddDisplay)
 *   - Np05jHwDaemon.exe & np05jctl.exe (REDMAGIC Control Center & CLI)
 */
#pragma once

#define NP05J_DISP_DEVICE_SYMLINK   L"\\DosDevices\\Np05jDisplayCtrl"
#define NP05J_DISP_WIN32_PATH       L"\\\\.\\Np05jDisplayCtrl"

/* Verified NP05J HX8874 9.06" Dual-DSI OLED Geometry & Display_Reserved Triple-Buffer */
#define NP05J_DISP_WIDTH            2400U
#define NP05J_DISP_HEIGHT           1504U
#define NP05J_DISP_PITCH            (2400U * 4U)      /* 9600 bytes/line (BGRA8 or ABGR10) */
#define NP05J_DISP_FRAME_BYTES      (2400U * 1504U * 4U) /* 14,438,400 B (~13.77 MiB) */
#define NP05J_DISP_SLOT_STRIDE      0x00DD0000U       /* 14,483,456 B (64 KiB aligned) */
#define NP05J_DISP_FB_PA_BASE       0xFC800000ULL     /* Display_Reserved physical base */
#define NP05J_DISP_FB_REGION_SIZE   0x02B00000U       /* 43 MiB (fits 3 full 4-Bpp buffers!) */
#define NP05J_DISP_NUM_SLOTS        3U

/* HX8874 12/13-bit DBV Brightness Ranges (verified dtbo_35_id0x0.dts) */
#define NP05J_DBV_MIN               0x0019U           /* Min visible OLED nit level */
#define NP05J_DBV_NORMAL_MAX        0x0FFFU           /* 100% SDR normal max (~650 nits) */
#define NP05J_DBV_HBM_MAX           0x1B20U           /* Full-screen HBM (~1050 nits) */
#define NP05J_DBV_LOCAL_HBM         0x1FFFU           /* Peak HDR / Local HBM (~1600 nits) */

/* Pixel formats (both 4 bytes/pixel — zero stride/buffer size change!) */
#define NP05J_PIXFMT_BGRA8888       0U                /* SDR 8-bpc B8G8R8A8 */
#define NP05J_PIXFMT_ABGR2101010    1U                /* HDR10 10-bpc R10G10B10A2 */

/* IOCTLs (Function codes 0x850..0x857) */
#define IOCTL_NP05J_DISP_GET_INFO       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x850, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_DISP_FLIP           CTL_CODE(FILE_DEVICE_UNKNOWN, 0x851, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_DISP_SET_BRIGHTNESS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x852, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_DISP_SET_REFRESH    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x853, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_DISP_SET_PIXEL_FMT  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x854, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_DISP_SET_POWER      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x855, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_DISP_MAP_FB         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x856, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_DISP_UNMAP_FB       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x857, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_DISP_BLIT_FLIP      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x858, METHOD_IN_DIRECT, FILE_ANY_ACCESS)

typedef struct _NP05J_DISP_INFO {
    ULONG  Width;
    ULONG  Height;
    ULONG  Pitch;
    ULONG  NumSlots;
    ULONG  SlotStride;
    ULONG  CurrentSlot;
    ULONG  CurrentHz;
    ULONG  CurrentDbv;
    ULONG  DimEnabled;
    ULONG  PixelFormat;        /* 0=BGRA8888, 1=ABGR2101010 */
    ULONG  PanelPowerOn;
    ULONG  ActiveSsppMask;     /* Bitmask of discovered UEFI SSPPs (0..9) */
    ULONG  ActiveCtlIndex;     /* Discovered DPU CTL index (0..5) */
    ULONG  MdpBaseOffset;      /* 0x0000 or 0x1000 relative to 0x0AE00000 */
    ULONG  TeIrqCount;
    ULONG  FlipCount;
    ULONG  DsiCmdCount;
    ULONG  HbmEnabled;
} NP05J_DISP_INFO;

typedef struct _NP05J_DISP_FLIP_REQ {
    ULONG  SlotIndex;          /* 0, 1, or 2 */
    ULONG  WaitTe;             /* 1 = wait for VSYNC/TE before flip */
} NP05J_DISP_FLIP_REQ;

typedef struct _NP05J_DISP_BRIGHTNESS_REQ {
    ULONG  Dbv;                /* 0..0x1FFF (clamped to 0x1B20 unless LocalHbm=1) */
    ULONG  DimEnable;          /* 0=instant, 1=smooth OLED dimming (0x9C E7) */
    ULONG  AllowHbm;           /* 1=allow 0x1000..0x1B20 HBM, 2=allow 0x1FFF Local HBM */
} NP05J_DISP_BRIGHTNESS_REQ;

typedef struct _NP05J_DISP_REFRESH_REQ {
    ULONG  RefreshHz;          /* 60, 90, 120, 144, or 165 */
} NP05J_DISP_REFRESH_REQ;

typedef struct _NP05J_DISP_PIXFMT_REQ {
    ULONG  PixelFormat;        /* NP05J_PIXFMT_BGRA8888 or NP05J_PIXFMT_ABGR2101010 */
} NP05J_DISP_PIXFMT_REQ;

typedef struct _NP05J_DISP_POWER_REQ {
    ULONG  PowerOn;            /* 1=DCS 11+29 Display ON, 0=DCS 28+10 Display OFF */
} NP05J_DISP_POWER_REQ;

typedef struct _NP05J_DISP_MAP_FB_OUT {
    ULONGLONG UserVa;          /* Write-combined VA mapped into caller process */
    ULONG     TotalBytes;      /* 3 * NP05J_DISP_SLOT_STRIDE */
    ULONG     SlotStride;      /* NP05J_DISP_SLOT_STRIDE */
} NP05J_DISP_MAP_FB_OUT;

typedef struct _NP05J_DISP_BLIT_META {
    ULONG  SlotIndex;          /* 0, 1, or 2 */
    ULONG  SrcPitch;           /* Source row pitch in bytes */
    ULONG  SrcWidth;
    ULONG  SrcHeight;
    ULONG  WaitTe;
    ULONG  PixelFormat;
} NP05J_DISP_BLIT_META;
