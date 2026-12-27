/*++
    Copyright (c) Microsoft Corporation. All Rights Reserved.
    Copyright (c) Bingxing Wang. All Rights Reserved.
    Copyright (c) LumiaWoA authors. All Rights Reserved.
    Adapted for nubia REDMAGIC Astra (NP05J, 9.06" 2400x1504 OLED).

    Module Name:
        resolutions.c

    Abstract:
        Platform-specific screen properties loader (HKLM\SYSTEM\TOUCH\SCREENPROPERTIES)
        and nearest-integer 64-bit sensor-to-display coordinate translation.
--*/

#ifndef NP05J_HOST_TEST
#include <internal.h>
#else
#include <string.h>
#include <resolutions.h>
#endif

VOID
TchInitDefaultScreenProperties(
    _Out_ PTOUCH_SCREEN_PROPERTIES Props
    )
{
    RtlZeroMemory(Props, sizeof(*Props));
    Props->TouchSwapAxes            = 0U;
    Props->TouchInvertXAxis         = 0U;
    Props->TouchInvertYAxis         = 0U;
    Props->TouchPhysicalWidth       = NP05J_HID_MAX_X;
    Props->TouchPhysicalHeight      = NP05J_HID_MAX_Y;
    Props->DisplayPhysicalWidth     = NP05J_DISPLAY_WIDTH;
    Props->DisplayPhysicalHeight    = NP05J_DISPLAY_HEIGHT;
    Props->DisplayViewableWidth     = NP05J_DISPLAY_WIDTH;
    Props->DisplayViewableHeight    = NP05J_DISPLAY_HEIGHT;
    Props->DisplayWidth10um         = NP05J_DISPLAY_WIDTH_10UM;
    Props->DisplayHeight10um        = NP05J_DISPLAY_HEIGHT_10UM;
    Props->HidLogicalMaxX           = NP05J_HID_MAX_X;
    Props->HidLogicalMaxY           = NP05J_HID_MAX_Y;
    Props->TouchAxisMode            = TOUCH_AXIS_MODE_AUTO;
    Props->HasRegistryAxisOverride  = 0U;
}

VOID
TchUpdateSensorBounds(
    _Inout_ PTOUCH_SCREEN_PROPERTIES Props,
    _In_ UINT32 SensorMaxX,
    _In_ UINT32 SensorMaxY
    )
{
    if (Props == NULL) {
        return;
    }
    if (SensorMaxX > 100U && SensorMaxY > 100U) {
        Props->TouchPhysicalWidth  = SensorMaxX;
        Props->TouchPhysicalHeight = SensorMaxY;
    }
}

#ifndef NP05J_HOST_TEST

static
BOOLEAN
ScreenPropReadDword(
    _In_ HANDLE KeyHandle,
    _In_ PCWSTR ValueName,
    _Inout_ PUINT32 InOutVal
    )
{
    UNICODE_STRING vn;
    UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
    ULONG resLen = 0;

    RtlInitUnicodeString(&vn, ValueName);
    NTSTATUS st = ZwQueryValueKey(KeyHandle, &vn, KeyValuePartialInformation, buf, sizeof(buf), &resLen);
    if (NT_SUCCESS(st)) {
        PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
        if (info->Type == REG_DWORD && info->DataLength == sizeof(ULONG)) {
            *InOutVal = *(const UINT32 *)info->Data;
            return TRUE;
        }
    }
    return FALSE;
}

VOID
TchGetScreenProperties(
    _Out_ PTOUCH_SCREEN_PROPERTIES Props
    )
{
    TchInitDefaultScreenProperties(Props);

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return;
    }

    UNICODE_STRING keyPath;
    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;
    RtlInitUnicodeString(&keyPath, TOUCH_SCREEN_PROPERTIES_REG_KEY);
    InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    if (NT_SUCCESS(ZwOpenKey(&hKey, KEY_QUERY_VALUE, &oa))) {
        BOOLEAN anyAxis = FALSE;
        anyAxis |= ScreenPropReadDword(hKey, L"TouchSwapAxes",               &Props->TouchSwapAxes);
        anyAxis |= ScreenPropReadDword(hKey, L"TouchInvertXAxis",            &Props->TouchInvertXAxis);
        anyAxis |= ScreenPropReadDword(hKey, L"TouchInvertYAxis",            &Props->TouchInvertYAxis);
        if (anyAxis) {
            Props->HasRegistryAxisOverride = 1U;
        }

        (VOID)ScreenPropReadDword(hKey, L"TouchPhysicalWidth",           &Props->TouchPhysicalWidth);
        (VOID)ScreenPropReadDword(hKey, L"TouchPhysicalHeight",          &Props->TouchPhysicalHeight);
        (VOID)ScreenPropReadDword(hKey, L"TouchPhysicalButtonHeight",    &Props->TouchPhysicalButtonHeight);
        (VOID)ScreenPropReadDword(hKey, L"TouchPillarBoxWidthLeft",      &Props->TouchPillarBoxWidthLeft);
        (VOID)ScreenPropReadDword(hKey, L"TouchPillarBoxWidthRight",     &Props->TouchPillarBoxWidthRight);
        (VOID)ScreenPropReadDword(hKey, L"TouchLetterBoxHeightTop",      &Props->TouchLetterBoxHeightTop);
        (VOID)ScreenPropReadDword(hKey, L"TouchLetterBoxHeightBottom",   &Props->TouchLetterBoxHeightBottom);
        (VOID)ScreenPropReadDword(hKey, L"DisplayPhysicalWidth",         &Props->DisplayPhysicalWidth);
        (VOID)ScreenPropReadDword(hKey, L"DisplayPhysicalHeight",        &Props->DisplayPhysicalHeight);
        (VOID)ScreenPropReadDword(hKey, L"DisplayViewableWidth",         &Props->DisplayViewableWidth);
        (VOID)ScreenPropReadDword(hKey, L"DisplayViewableHeight",        &Props->DisplayViewableHeight);
        (VOID)ScreenPropReadDword(hKey, L"DisplayPillarBoxWidthLeft",    &Props->DisplayPillarBoxWidthLeft);
        (VOID)ScreenPropReadDword(hKey, L"DisplayPillarBoxWidthRight",   &Props->DisplayPillarBoxWidthRight);
        (VOID)ScreenPropReadDword(hKey, L"DisplayLetterBoxHeightTop",    &Props->DisplayLetterBoxHeightTop);
        (VOID)ScreenPropReadDword(hKey, L"DisplayLetterBoxHeightBottom", &Props->DisplayLetterBoxHeightBottom);
        (VOID)ScreenPropReadDword(hKey, L"DisplayWidth10um",             &Props->DisplayWidth10um);
        (VOID)ScreenPropReadDword(hKey, L"DisplayHeight10um",            &Props->DisplayHeight10um);
        (VOID)ScreenPropReadDword(hKey, L"HidLogicalMaxX",               &Props->HidLogicalMaxX);
        (VOID)ScreenPropReadDword(hKey, L"HidLogicalMaxY",               &Props->HidLogicalMaxY);
        ZwClose(hKey);
    }

    if (Props->DisplayPhysicalWidth == 0U)  Props->DisplayPhysicalWidth  = NP05J_DISPLAY_WIDTH;
    if (Props->DisplayPhysicalHeight == 0U) Props->DisplayPhysicalHeight = NP05J_DISPLAY_HEIGHT;
    if (Props->DisplayWidth10um == 0U)      Props->DisplayWidth10um      = NP05J_DISPLAY_WIDTH_10UM;
    if (Props->DisplayHeight10um == 0U)     Props->DisplayHeight10um     = NP05J_DISPLAY_HEIGHT_10UM;
    if (Props->HidLogicalMaxX == 0U)        Props->HidLogicalMaxX        = NP05J_HID_MAX_X;
    if (Props->HidLogicalMaxY == 0U)        Props->HidLogicalMaxY        = NP05J_HID_MAX_Y;
    if (Props->HidLogicalMaxX > 0x7FFFU)    Props->HidLogicalMaxX        = 0x7FFFU;
    if (Props->HidLogicalMaxY > 0x7FFFU)    Props->HidLogicalMaxY        = 0x7FFFU;
    if (Props->TouchPhysicalWidth == 0U)    Props->TouchPhysicalWidth    = Props->HidLogicalMaxX;
    if (Props->TouchPhysicalHeight == 0U)   Props->TouchPhysicalHeight   = Props->HidLogicalMaxY;
}

#endif /* !NP05J_HOST_TEST */

VOID
TchTranslateToDisplayCoordinates(
    _Inout_ PUSHORT PX,
    _Inout_ PUSHORT PY,
    _In_ const TOUCH_SCREEN_PROPERTIES *Props
    )
{
    ULONGLONG dispMaxX = (Props->HidLogicalMaxX > 0U)
        ? (ULONGLONG)Props->HidLogicalMaxX
        : ((Props->DisplayPhysicalWidth > 0U) ? (ULONGLONG)(Props->DisplayPhysicalWidth - 1U) : (ULONGLONG)NP05J_HID_MAX_X);
    ULONGLONG dispMaxY = (Props->HidLogicalMaxY > 0U)
        ? (ULONGLONG)Props->HidLogicalMaxY
        : ((Props->DisplayPhysicalHeight > 0U) ? (ULONGLONG)(Props->DisplayPhysicalHeight - 1U) : (ULONGLONG)NP05J_HID_MAX_Y);
    ULONGLONG maxX     = (Props->TouchPhysicalWidth > 0U) ? (ULONGLONG)Props->TouchPhysicalWidth : dispMaxX;
    ULONGLONG maxY     = (Props->TouchPhysicalHeight > 0U) ? (ULONGLONG)Props->TouchPhysicalHeight : dispMaxY;
    ULONGLONG rx       = (ULONGLONG)(*PX);
    ULONGLONG ry       = (ULONGLONG)(*PY);
    ULONGLONG sx, sy;

    if (rx > maxX) rx = maxX;
    if (ry > maxY) ry = maxY;

    if (Props->HasRegistryAxisOverride != 0U && Props->TouchAxisMode == TOUCH_AXIS_MODE_AUTO) {
        /* Honor explicit WOA-Project/SynapticsTouch SCREENPROPERTIES Swap/Invert overrides */
        ULONGLONG effMaxX = maxX;
        ULONGLONG effMaxY = maxY;

        if (Props->TouchSwapAxes != 0U) {
            ULONGLONG tmp = rx;
            rx = ry;
            ry = tmp;
            effMaxX = maxY;
            effMaxY = maxX;
        }
        if (Props->TouchInvertXAxis != 0U) {
            rx = effMaxX - rx;
        }
        if (Props->TouchInvertYAxis != 0U) {
            ry = effMaxY - ry;
        }
        if (effMaxY > Props->TouchPhysicalButtonHeight) {
            effMaxY -= Props->TouchPhysicalButtonHeight;
            if (ry > effMaxY) ry = effMaxY;
        }
        sx = (effMaxX > 0ULL) ? (((rx * dispMaxX) + (effMaxX >> 1)) / effMaxX) : 0ULL;
        sy = (effMaxY > 0ULL) ? (((ry * dispMaxY) + (effMaxY >> 1)) / effMaxY) : 0ULL;
    } else {
        /*
         * NP05J TouchAxisMode (nearest-integer rounding, zero -0.5 px truncation bias):
         *   Auto: if sensor reports portrait bounds (maxX < maxY), rotate 90 deg CCW
         *         to native 2400x1504 landscape; otherwise Direct 1:1.
         */
        UINT32 mode = Props->TouchAxisMode;
        if (mode == TOUCH_AXIS_MODE_AUTO) {
            mode = (maxX < maxY) ? TOUCH_AXIS_MODE_ROT90_CCW : TOUCH_AXIS_MODE_DIRECT;
        }

        switch (mode) {
        case TOUCH_AXIS_MODE_ROT90_CW:
            sx = (((maxY - ry) * dispMaxX) + (maxY >> 1)) / maxY;
            sy = ((rx * dispMaxY) + (maxX >> 1)) / maxX;
            break;

        case TOUCH_AXIS_MODE_ROT90_CCW:
            sx = ((ry * dispMaxX) + (maxY >> 1)) / maxY;
            sy = (((maxX - rx) * dispMaxY) + (maxX >> 1)) / maxX;
            break;

        case TOUCH_AXIS_MODE_ROT180:
            sx = (((maxX - rx) * dispMaxX) + (maxX >> 1)) / maxX;
            sy = (((maxY - ry) * dispMaxY) + (maxY >> 1)) / maxY;
            break;

        case TOUCH_AXIS_MODE_DIRECT:
        default:
            sx = ((rx * dispMaxX) + (maxX >> 1)) / maxX;
            sy = ((ry * dispMaxY) + (maxY >> 1)) / maxY;
            break;
        }
    }

    /* Optional display pillarbox / letterbox clipping (WOA-Project/SynapticsTouch) */
    if (Props->DisplayPillarBoxWidthLeft > 0U || Props->DisplayPillarBoxWidthRight > 0U) {
        sx = (sx <= Props->DisplayPillarBoxWidthLeft) ? 0ULL : (sx - Props->DisplayPillarBoxWidthLeft);
        if (sx + Props->DisplayPillarBoxWidthRight >= dispMaxX) {
            sx = dispMaxX;
        } else {
            sx += Props->DisplayPillarBoxWidthRight;
        }
    }
    if (Props->DisplayLetterBoxHeightTop > 0U || Props->DisplayLetterBoxHeightBottom > 0U) {
        sy = (sy <= Props->DisplayLetterBoxHeightTop) ? 0ULL : (sy - Props->DisplayLetterBoxHeightTop);
        if (sy + Props->DisplayLetterBoxHeightBottom >= dispMaxY) {
            sy = dispMaxY;
        } else {
            sy += Props->DisplayLetterBoxHeightBottom;
        }
    }

    if (sx > dispMaxX) sx = dispMaxX;
    if (sy > dispMaxY) sy = dispMaxY;

    *PX = (USHORT)sx;
    *PY = (USHORT)sy;
}
