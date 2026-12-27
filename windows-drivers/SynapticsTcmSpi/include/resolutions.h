/*++
    Copyright (c) Microsoft Corporation. All Rights Reserved.
    Copyright (c) LumiaWoA authors. All Rights Reserved.
    Adapted for nubia REDMAGIC Astra (NP05J, SM8750, 9.06" 2400x1504 OLED).

    Module Name:
        resolutions.h

    Abstract:
        Platform-specific resolution & physical dimension translation between
        Synaptics TCM v2 sensor coordinates and NP05J display coordinates.
--*/

#pragma once

#define TOUCH_SCREEN_PROPERTIES_REG_KEY L"\\Registry\\Machine\\System\\TOUCH\\SCREENPROPERTIES"

/* Verified NP05J 9.06" 16:10 OLED (himax,hx8874-9p06 Dual-DSI): 2400x1504, 195.0 x 122.2 mm */
#define NP05J_DISPLAY_WIDTH             2400U
#define NP05J_DISPLAY_HEIGHT            1504U
#define NP05J_PANEL_MAX_X               (NP05J_DISPLAY_WIDTH - 1U)   /* 2399 */
#define NP05J_PANEL_MAX_Y               (NP05J_DISPLAY_HEIGHT - 1U)  /* 1503 */
#define NP05J_DISPLAY_WIDTH_10UM        19500U                       /* 195.00 mm (10 um units) */
#define NP05J_DISPLAY_HEIGHT_10UM       12220U                       /* 122.20 mm (10 um units) */

/*
 * Native Synaptics S3930TB0A0 10x sub-pixel logical HID bounds
 * (verified from zte_tpd.ko syna_dev_set_up_input_device @ 0xb1e4:
 *  portrait 0..15039 x 0..23999 -> rotated landscape 0..23999 x 0..15039,
 *  both <= 0x7FFF positive 16-bit HID LOGICAL_MAXIMUM_2 -> 8.1 um precision!)
 */
#define NP05J_HID_SUBPIXEL_SCALE        10U
#define NP05J_HID_MAX_X                 ((NP05J_DISPLAY_WIDTH * NP05J_HID_SUBPIXEL_SCALE) - 1U)   /* 23999 */
#define NP05J_HID_MAX_Y                 ((NP05J_DISPLAY_HEIGHT * NP05J_HID_SUBPIXEL_SCALE) - 1U)  /* 15039 */

/* TouchAxisMode values (matching NP05J ZTE tuning registry & Read-Touch-Diag.ps1) */
#define TOUCH_AXIS_MODE_AUTO            0U  /* Auto from sensor AppInfo max_x vs max_y */
#define TOUCH_AXIS_MODE_DIRECT          1U  /* Direct 1:1 native landscape */
#define TOUCH_AXIS_MODE_ROT90_CW        2U  /* Portrait -> Landscape 90 deg CW */
#define TOUCH_AXIS_MODE_ROT90_CCW       3U  /* Portrait -> Landscape 90 deg CCW */
#define TOUCH_AXIS_MODE_ROT180          4U  /* Inverted 180 deg landscape */

typedef struct _TOUCH_SCREEN_PROPERTIES
{
    UINT32 TouchSwapAxes;
    UINT32 TouchInvertXAxis;
    UINT32 TouchInvertYAxis;
    UINT32 TouchPhysicalWidth;          /* Sensor max X (updated from TCM AppInfo: 15039) */
    UINT32 TouchPhysicalHeight;         /* Sensor max Y (updated from TCM AppInfo: 23999) */
    UINT32 TouchPhysicalButtonHeight;
    UINT32 TouchPillarBoxWidthLeft;
    UINT32 TouchPillarBoxWidthRight;
    UINT32 TouchLetterBoxHeightTop;
    UINT32 TouchLetterBoxHeightBottom;
    UINT32 DisplayPhysicalWidth;        /* Display pixels X (default 2400) */
    UINT32 DisplayPhysicalHeight;       /* Display pixels Y (default 1504) */
    UINT32 DisplayViewableWidth;
    UINT32 DisplayViewableHeight;
    UINT32 DisplayPillarBoxWidthLeft;
    UINT32 DisplayPillarBoxWidthRight;
    UINT32 DisplayLetterBoxHeightTop;
    UINT32 DisplayLetterBoxHeightBottom;
    UINT32 DisplayHeight10um;           /* 12220 = 122.20 mm */
    UINT32 DisplayWidth10um;            /* 19500 = 195.00 mm */
    UINT32 HidLogicalMaxX;              /* HID Logical Max X (default 23999 = 10x sub-pixel) */
    UINT32 HidLogicalMaxY;              /* HID Logical Max Y (default 15039 = 10x sub-pixel) */
    UINT32 TouchAxisMode;               /* 0=Auto, 1=Direct, 2=90CW, 3=90CCW, 4=180 */
    UINT32 HasRegistryAxisOverride;     /* 1 if SCREENPROPERTIES explicitly set Swap/Invert */
} TOUCH_SCREEN_PROPERTIES, *PTOUCH_SCREEN_PROPERTIES;

VOID
TchInitDefaultScreenProperties(
    _Out_ PTOUCH_SCREEN_PROPERTIES Props
    );

#ifndef NP05J_HOST_TEST
VOID
TchGetScreenProperties(
    _Out_ PTOUCH_SCREEN_PROPERTIES Props
    );
#endif

VOID
TchUpdateSensorBounds(
    _Inout_ PTOUCH_SCREEN_PROPERTIES Props,
    _In_ UINT32 SensorMaxX,
    _In_ UINT32 SensorMaxY
    );

VOID
TchTranslateToDisplayCoordinates(
    _Inout_ PUSHORT PX,
    _Inout_ PUSHORT PY,
    _In_ const TOUCH_SCREEN_PROPERTIES *Props
    );
