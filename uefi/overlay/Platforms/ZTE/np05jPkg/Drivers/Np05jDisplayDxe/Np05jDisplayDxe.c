/** @file
  Np05jDisplayDxe.c — Open-Source Native SM8750 (MDSS 11.0.0) Dual-DSI OLED
  Display DXE for nubia REDMAGIC Astra (NP05J).

  Replaces the 376 KB 19-patch retail binary DisplayDxe.patched.efi with a
  compact (~25-35 KB) C implementation that:
    - Adopts ABL's live Dual-DSI HX8874 2400x1504 Continuous-Splash pipeline
      in <2 ms without resetting MDP_CTL_0, DSI0/1 PHYs, DISP_CC clocks, or
      APPS SMMU SIDs 0x800/0x801/0x802/0x804.
    - Installs full standard + Qualcomm UEFI Display protocol compatibility:
        * EFI_DEVICE_PATH_PROTOCOL
        * EFI_GRAPHICS_OUTPUT_PROTOCOL (64-bit fast Blt + dirty-row cache clean)
        * EFI_EDID_ACTIVE_PROTOCOL & EFI_EDID_DISCOVERED_PROTOCOL (HQZ0501)
        * EFI_DISPLAY_POWER_PROTOCOL (DBV-only Zero-Nit, ZERO DCS 0x28/0x29!)
        * EFI_QCOM_DISPLAY_PWR_CTRL_PROTOCOL (DBV-only brightness & power)
        * EFI_QCOM_DISPLAY_UTILS_PROTOCOL (Variable store & panel config info)
    - Quiesces all MDSS/MDP/INTF_0..8/TEAR_1..2/DSI_0..1/GICD SPI 83 IRQs at
      ExitBootServices() (UEFI Spec §7.4 safe) for clean Gunyah EL2 -> Windows
      qcdxkm8480.sys v32.0.181.56 handoff.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/MemoryMapHelperLib.h>
#include <Library/PcdLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/DevicePath.h>
#include <Protocol/DiskIo.h>
#include <Protocol/EdidActive.h>
#include <Protocol/EdidDiscovered.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/EFIDisplayPwr.h>
#include <Protocol/EFIDisplayUtils.h>
#include <Protocol/ResetNotification.h>

#include "Np05jDisplayHw.h"
#include "Np05jDisplayEdid.h"

#pragma pack(1)
typedef struct {
  VENDOR_DEVICE_PATH       DisplayDevicePath;
  EFI_DEVICE_PATH_PROTOCOL EndDevicePath;
} NP05J_DISPLAY_DEVICE_PATH;
#pragma pack()

NP05J_DISPLAY_CONTEXT gNp05jDispCtx;

STATIC EFI_HANDLE mDisplayHandle               = NULL;
STATIC EFI_EVENT  mBeforeExitBootServicesEvent = NULL;
STATIC EFI_EVENT  mExitBootServicesEvent       = NULL;
STATIC EFI_EVENT  mResetNotifyEvent            = NULL;
STATIC VOID      *mResetNotifyReg              = NULL;
STATIC BOOLEAN    mDisplayAtRuntime            = FALSE;
STATIC EFI_GUID   mDisplayPwrCtrlGuid     = NP05J_DISPLAY_PWR_CTRL_PROTOCOL_GUID;
STATIC EFI_GUID   mDisplayVarVendorGuid   = {
  0x4138022F, 0x06C7, 0x4F79, { 0x9C, 0x94, 0x7E, 0x33, 0xB5, 0x11, 0xA4, 0xE7 }
};

STATIC EFI_GRAPHICS_OUTPUT_MODE_INFORMATION mGopModeInfo;
STATIC EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE    mGopMode;
STATIC UINT8                                mEdidBuffer[NP05J_HX8874_EDID_SIZE];

STATIC EFI_EDID_ACTIVE_PROTOCOL mEdidActiveProtocol = {
  NP05J_HX8874_EDID_SIZE,
  mEdidBuffer
};

STATIC EFI_EDID_DISCOVERED_PROTOCOL mEdidDiscoveredProtocol = {
  NP05J_HX8874_EDID_SIZE,
  mEdidBuffer
};

STATIC NP05J_DISPLAY_DEVICE_PATH mDisplayDevicePath = {
  {
    {
      HARDWARE_DEVICE_PATH,
      HW_VENDOR_DP,
      {
        (UINT8)(sizeof (VENDOR_DEVICE_PATH)),
        (UINT8)(sizeof (VENDOR_DEVICE_PATH) >> 8)
      }
    },
    EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID
  },
  {
    END_DEVICE_PATH_TYPE,
    END_ENTIRE_DEVICE_PATH_SUBTYPE,
    { (UINT8)sizeof (EFI_DEVICE_PATH_PROTOCOL), 0 }
  }
};

/* =========================================================================
 * 1. EFI_GRAPHICS_OUTPUT_PROTOCOL
 * ========================================================================= */
STATIC
EFI_STATUS
EFIAPI
Np05jDisplayGopQueryMode (
  IN  EFI_GRAPHICS_OUTPUT_PROTOCOL         *This,
  IN  UINT32                                ModeNumber,
  OUT UINTN                                *SizeOfInfo,
  OUT EFI_GRAPHICS_OUTPUT_MODE_INFORMATION **Info
  )
{
  EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *OutInfo;

  if ((This == NULL) || (SizeOfInfo == NULL) || (Info == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  if (ModeNumber >= mGopMode.MaxMode) {
    return EFI_INVALID_PARAMETER;
  }

  OutInfo = AllocateCopyPool (sizeof (EFI_GRAPHICS_OUTPUT_MODE_INFORMATION), &mGopModeInfo);
  if (OutInfo == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  *SizeOfInfo = sizeof (EFI_GRAPHICS_OUTPUT_MODE_INFORMATION);
  *Info       = OutInfo;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
Np05jDisplayGopSetMode (
  IN EFI_GRAPHICS_OUTPUT_PROTOCOL *This,
  IN UINT32                        ModeNumber
  )
{
  if ((This == NULL) || (ModeNumber >= mGopMode.MaxMode)) {
    return EFI_INVALID_PARAMETER;
  }

  /* Preserve live ABL Dual-DSI scanout (do not disturb MDP_CTL_0); clear FB cleanly on SetMode */
  mGopMode.Mode = ModeNumber;
  Np05jDisplayBlankFbBlack ();
  return EFI_SUCCESS;
}

STATIC EFI_GRAPHICS_OUTPUT_PROTOCOL mGopProtocol = {
  Np05jDisplayGopQueryMode,
  Np05jDisplayGopSetMode,
  Np05jDisplayGopBlt,
  &mGopMode
};

/* =========================================================================
 * 2. EFI_DISPLAY_POWER_PROTOCOL & EFI_QCOM_DISPLAY_PWR_CTRL_PROTOCOL
 *    DBV-Only Zero-Nit Control (NEVER emits DCS 0x28 / 0x29 / 0x10!)
 * ========================================================================= */
STATIC
EFI_STATUS
Np05jSetPanelPowerDbvOnly (
  IN BOOLEAN PowerOn
  )
{
  UINT16     TargetDbv;
  EFI_STATUS Status;

  if (!PowerOn) {
    if (gNp05jDispCtx.CurrentDbv != 0U) {
      gNp05jDispCtx.SavedDbv = gNp05jDispCtx.CurrentDbv;
    }
    TargetDbv = 0U;
    Np05jDisplayBlankFbBlack ();
  } else {
    TargetDbv = (gNp05jDispCtx.SavedDbv != 0U) ? gNp05jDispCtx.SavedDbv : NP05J_HX8874_DBV_DEFAULT;
  }

  Status = Np05jDisplaySendHx8874DbvOnly (TargetDbv);
  if (!EFI_ERROR (Status)) {
    gNp05jDispCtx.CurrentDbv = TargetDbv;
  }
  gNp05jDispCtx.PowerOn = PowerOn;

  /* Always return EFI_SUCCESS if framebuffer blank succeeded so callers never stall */
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
Np05jDisplayPowerSetState (
  IN EFI_DISPLAY_POWER_PROTOCOL *This,
  IN EFI_DISPLAY_POWER_STATE     PowerState
  )
{
  if (This == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  if (PowerState == EfiDisplayPowerStateOff) {
    return Np05jSetPanelPowerDbvOnly (FALSE);
  }
  if (PowerState == EfiDisplayPowerStateOn) {
    return Np05jSetPanelPowerDbvOnly (TRUE);
  }
  return EFI_INVALID_PARAMETER;
}

STATIC
EFI_STATUS
EFIAPI
Np05jDisplayPowerGetState (
  IN  EFI_DISPLAY_POWER_PROTOCOL *This,
  OUT EFI_DISPLAY_POWER_STATE    *PowerState
  )
{
  if ((This == NULL) || (PowerState == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  *PowerState = gNp05jDispCtx.PowerOn ? EfiDisplayPowerStateOn : EfiDisplayPowerStateOff;
  return EFI_SUCCESS;
}

STATIC EFI_DISPLAY_POWER_PROTOCOL mDisplayPowerProtocol = {
  EFI_DISPLAY_POWER_PROTOCOL_REVISION,
  Np05jDisplayPowerSetState,
  Np05jDisplayPowerGetState
};

STATIC
EFI_STATUS
EFIAPI
Np05jDisplayPwrCtrlSetPower (
  IN NP05J_DISPLAY_TYPE           DisplayType,
  IN NP05J_DISPLAY_PWR_CTRL_STATE DisplayState
  )
{
  if ((DisplayType >= Np05jDisplayTypeMax) || (DisplayState >= Np05jDisplayPwrCtrlMax)) {
    return EFI_INVALID_PARAMETER;
  }
  if ((DisplayType == Np05jDisplayTypePrimary) ||
      (DisplayType == Np05jDisplayTypeAll) ||
      (DisplayType == Np05jDisplayTypeInternalAll))
  {
    return Np05jSetPanelPowerDbvOnly (DisplayState == Np05jDisplayPwrCtrlOn);
  }
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
Np05jDisplayPwrCtrlGetPower (
  IN  NP05J_DISPLAY_TYPE           DisplayType,
  OUT NP05J_DISPLAY_PWR_CTRL_STATE *DisplayState
  )
{
  if ((DisplayType >= Np05jDisplayTypeMax) || (DisplayState == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  *DisplayState = gNp05jDispCtx.PowerOn ? Np05jDisplayPwrCtrlOn : Np05jDisplayPwrCtrlOff;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
Np05jDisplayPwrCtrlSetBrightness (
  IN NP05J_DISPLAY_TYPE DisplayType,
  IN UINT32             BrightnessLevel
  )
{
  UINT16     Dbv;
  EFI_STATUS Status;

  if ((DisplayType >= Np05jDisplayTypeMax) || (BrightnessLevel > 100U)) {
    return EFI_INVALID_PARAMETER;
  }

  if ((DisplayType != Np05jDisplayTypePrimary) &&
      (DisplayType != Np05jDisplayTypeAll) &&
      (DisplayType != Np05jDisplayTypeInternalAll))
  {
    return EFI_SUCCESS;
  }

  Dbv = Np05jDisplayPctToDbv (BrightnessLevel);
  gNp05jDispCtx.BrightnessPct = BrightnessLevel;
  if (Dbv != 0U) {
    gNp05jDispCtx.SavedDbv = Dbv;
  }

  Status = Np05jDisplaySendHx8874DbvOnly (Dbv);
  if (!EFI_ERROR (Status)) {
    gNp05jDispCtx.CurrentDbv = Dbv;
    gNp05jDispCtx.PowerOn    = (Dbv != 0U);
  }
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
Np05jDisplayPwrCtrlGetBrightness (
  IN  NP05J_DISPLAY_TYPE DisplayType,
  OUT UINT32             *BrightnessLevel
  )
{
  if ((DisplayType >= Np05jDisplayTypeMax) || (BrightnessLevel == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  *BrightnessLevel = gNp05jDispCtx.BrightnessPct;
  return EFI_SUCCESS;
}

STATIC NP05J_QCOM_DISPLAY_PWR_CTRL_PROTOCOL mDisplayPwrCtrlProtocol = {
  NP05J_DISPLAY_PWR_CTRL_REVISION,
  Np05jDisplayPwrCtrlSetPower,
  Np05jDisplayPwrCtrlGetPower,
  Np05jDisplayPwrCtrlSetBrightness,
  Np05jDisplayPwrCtrlGetBrightness
};

/* =========================================================================
 * 3. EFI_QCOM_DISPLAY_UTILS_PROTOCOL
 * ========================================================================= */
STATIC CONST CHAR8 mSupportedPanelName[] = "HX8874_9p06_cmd_mode_panel_with_DSC";

STATIC
EFI_STATUS
EFIAPI
Np05jDisplayUtilsSetProperty (
  IN EFI_DISPLAY_UTILS_PROPERTY_TYPE Type,
  IN VOID                           *Data,
  IN UINT32                          DataSize
  )
{
  (VOID)Type;
  (VOID)Data;
  (VOID)DataSize;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
Np05jDisplayUtilsGetProperty (
  IN     EFI_DISPLAY_UTILS_PROPERTY_TYPE Type,
  OUT    VOID                           *Data,
  IN OUT UINT32                         *DataSize
  )
{
  UINT32 NeedSize;

  if (DataSize == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  if (Type == EFI_DISPLAY_UTILS_SUPPORTED_PANELS) {
    NeedSize = (UINT32)sizeof (mSupportedPanelName);
    if ((Data == NULL) || (*DataSize < NeedSize)) {
      *DataSize = NeedSize;
      return EFI_BUFFER_TOO_SMALL;
    }
    CopyMem (Data, mSupportedPanelName, NeedSize);
    *DataSize = NeedSize;
    return EFI_SUCCESS;
  }

  return EFI_UNSUPPORTED;
}

STATIC
EFI_STATUS
EFIAPI
Np05jDisplayUtilsRenderLogo (
  IN EFI_DISPLAY_UTILS_RENDERLOGO_CONFIG *RenderLogoConfig
  )
{
  if (RenderLogoConfig == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  if ((RenderLogoConfig->uFlags & DISPLAY_UTILS_RENDERLOGO_CLEARSCREEN) != 0U) {
    Np05jDisplayBlankFbBlack ();
  }
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
Np05jDisplayUtilsSetMode (
  IN UINT32 DisplayId,
  IN UINT32 ModeNum,
  IN UINT32 Flags
  )
{
  (VOID)Flags;
  if (DisplayId != 0U) {
    return EFI_UNSUPPORTED;
  }
  return Np05jDisplayGopSetMode (&mGopProtocol, ModeNum);
}

STATIC
EFI_STATUS
EFIAPI
Np05jDisplayUtilsSetVariable (
  IN CHAR16 *VariableName,
  IN UINT8  *VariableValue,
  IN UINTN   DataSize,
  IN UINTN   Flags
  )
{
  UINT32 Attrs;

  (VOID)Flags;
  if ((VariableName == NULL) || ((DataSize > 0U) && (VariableValue == NULL))) {
    return EFI_INVALID_PARAMETER;
  }
  if ((gRT == NULL) || (gRT->SetVariable == NULL)) {
    return EFI_NOT_READY;
  }

  Attrs = EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;
  return gRT->SetVariable (VariableName, &mDisplayVarVendorGuid, Attrs, DataSize, VariableValue);
}

STATIC
EFI_STATUS
EFIAPI
Np05jDisplayUtilsGetVariable (
  IN     CHAR16 *VariableName,
  OUT    UINT8  *VariableValue,
  IN OUT UINTN  *DataSize,
  IN     UINTN   Flags
  )
{
  (VOID)Flags;
  if ((VariableName == NULL) || (DataSize == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  if ((gRT == NULL) || (gRT->GetVariable == NULL)) {
    return EFI_NOT_READY;
  }

  return gRT->GetVariable (VariableName, &mDisplayVarVendorGuid, NULL, DataSize, VariableValue);
}

STATIC EfiQcomDisplayUtilsProtocol mDisplayUtilsProtocol = {
  DISPLAY_UTILS_REVISION,
  Np05jDisplayUtilsSetProperty,
  Np05jDisplayUtilsGetProperty,
  Np05jDisplayUtilsRenderLogo,
  Np05jDisplayUtilsSetMode,
  Np05jDisplayUtilsSetVariable,
  Np05jDisplayUtilsGetVariable
};

/* =========================================================================
 * 4. Boot-Time ResetNotification (Glymur DisplayDxe parity, HX8874 DBV-only)
 *    & ExitBootServices() Clean Handoff
 * ========================================================================= */
STATIC
VOID
EFIAPI
Np05jDisplayOnResetNotify (
  IN EFI_RESET_TYPE  ResetType,
  IN EFI_STATUS      ResetStatus,
  IN UINTN           DataSize,
  IN VOID           *ResetData OPTIONAL
  )
{
  (VOID)ResetType;
  (VOID)ResetStatus;
  (VOID)DataSize;
  (VOID)ResetData;

  /* Boot-time only (unregistered at BeforeExitBootServices): blank OLED via
   * DBV-only DCS 0x51=0 (ZERO DCS 0x28/0x29/0x10, ZERO GPIO98, ZERO MDP_CTL_0)
   * and quiesce MDSS/DSI/SPI-83 IRQs before PSCI reset/shutdown. */
  if (!mDisplayAtRuntime) {
    (VOID)Np05jDisplaySendHx8874DbvOnly (0U);
    Np05jDisplayQuiesceIrqsForEbs ();
  }
}

STATIC
VOID
EFIAPI
Np05jDisplayOnResetNotifyAvail (
  IN EFI_EVENT Event,
  IN VOID     *Context
  )
{
  EFI_RESET_NOTIFICATION_PROTOCOL *ResetNotify = NULL;

  (VOID)Event;
  (VOID)Context;

  if (mDisplayAtRuntime) {
    return;
  }

  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiResetNotificationProtocolGuid, NULL, (VOID **)&ResetNotify)) &&
      ResetNotify != NULL && ResetNotify->RegisterResetNotify != NULL)
  {
    (VOID)ResetNotify->RegisterResetNotify (ResetNotify, Np05jDisplayOnResetNotify);
  }
}

STATIC
VOID
Np05jDisplayRegisterResetNotify (
  VOID
  )
{
  EFI_RESET_NOTIFICATION_PROTOCOL *ResetNotify = NULL;
  EFI_STATUS                       Status;

  Status = gBS->LocateProtocol (&gEfiResetNotificationProtocolGuid, NULL, (VOID **)&ResetNotify);
  if (!EFI_ERROR (Status) && ResetNotify != NULL && ResetNotify->RegisterResetNotify != NULL) {
    (VOID)ResetNotify->RegisterResetNotify (ResetNotify, Np05jDisplayOnResetNotify);
    return;
  }

  Status = gBS->CreateEvent (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  Np05jDisplayOnResetNotifyAvail,
                  NULL,
                  &mResetNotifyEvent
                  );
  if (!EFI_ERROR (Status) && mResetNotifyEvent != NULL) {
    (VOID)gBS->RegisterProtocolNotify (
                 &gEfiResetNotificationProtocolGuid,
                 mResetNotifyEvent,
                 &mResetNotifyReg
                 );
  }
}

STATIC
VOID
EFIAPI
Np05jDisplayOnBeforeExitBootServices (
  IN EFI_EVENT Event,
  IN VOID     *Context
  )
{
  EFI_RESET_NOTIFICATION_PROTOCOL *ResetNotify = NULL;

  (VOID)Event;
  (VOID)Context;

  mDisplayAtRuntime = TRUE;
  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiResetNotificationProtocolGuid, NULL, (VOID **)&ResetNotify)) &&
      ResetNotify != NULL && ResetNotify->UnregisterResetNotify != NULL)
  {
    (VOID)ResetNotify->UnregisterResetNotify (ResetNotify, Np05jDisplayOnResetNotify);
  }
  if (mResetNotifyEvent != NULL) {
    (VOID)gBS->CloseEvent (mResetNotifyEvent);
    mResetNotifyEvent = NULL;
  }
}

STATIC
VOID
EFIAPI
Np05jDisplayOnExitBootServices (
  IN EFI_EVENT Event,
  IN VOID     *Context
  )
{
  (VOID)Event;
  (VOID)Context;

  /* UEFI Spec §7.4 safe (MMIO-only, zero BootServices calls): quiesce
   * MDSS/MDP/INTF_0..8/TEAR_1..2/DSI_0..1 & GICD SPI 83 without disturbing
   * continuous-splash scanout or ABL Display SMMU SIDs. */
  mDisplayAtRuntime = TRUE;
  Np05jDisplayQuiesceIrqsForEbs ();
}

/* =========================================================================
 * 5. Driver Entry Point
 * ========================================================================= */
STATIC
VOID
Np05jDisplayResolveFrameBuffer (
  OUT EFI_PHYSICAL_ADDRESS *BaseAddr,
  OUT UINTN                *RegionSize
  )
{
  EFI_MEMORY_REGION_DESCRIPTOR FbRegion;

  ZeroMem (&FbRegion, sizeof (FbRegion));
  if (!EFI_ERROR (LocateMemoryRegionByName ("Display_Reserved", &FbRegion)) &&
      (FbRegion.Address != 0ULL) && (FbRegion.Length != 0ULL))
  {
    *BaseAddr   = FbRegion.Address;
    *RegionSize = (UINTN)FbRegion.Length;
    return;
  }

  ZeroMem (&FbRegion, sizeof (FbRegion));
  if (!EFI_ERROR (LocateMemoryRegionByName ("Display Reserved", &FbRegion)) &&
      (FbRegion.Address != 0ULL) && (FbRegion.Length != 0ULL))
  {
    *BaseAddr   = FbRegion.Address;
    *RegionSize = (UINTN)FbRegion.Length;
    return;
  }

  *BaseAddr   = NP05J_DISP_FB_FALLBACK_BASE;
  *RegionSize = (UINTN)NP05J_DISP_FB_FALLBACK_SIZE;
}

EFI_STATUS
EFIAPI
Np05jDisplayDxeInitialize (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE *SystemTable
  )
{
  EFI_STATUS           Status;
  EFI_PHYSICAL_ADDRESS FbBase;
  UINTN                FbRegionSize;
  UINT32               Width;
  UINT32               Height;
  UINTN                ActiveFbBytes;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  ZeroMem (&gNp05jDispCtx, sizeof (gNp05jDispCtx));

  /* 1. Locate Display_Reserved (0xFC800000) & panel geometry (2400x1504 BGRA32) */
  Np05jDisplayResolveFrameBuffer (&FbBase, &FbRegionSize);

  Width  = FixedPcdGet32 (PcdFrameBufferWidth);
  Height = FixedPcdGet32 (PcdFrameBufferHeight);
  if ((Width < 640U) || (Height < 480U)) {
    Width  = NP05J_DISP_DEFAULT_WIDTH;
    Height = NP05J_DISP_DEFAULT_HEIGHT;
  }

  ActiveFbBytes = (UINTN)Width * (UINTN)Height * NP05J_DISP_BYTES_PER_PIXEL;
  if (ActiveFbBytes > FbRegionSize) {
    DEBUG ((DEBUG_ERROR, "[Np05jDisplayDxe] Active FB %lu > Display_Reserved %lu!\n",
      (UINT64)ActiveFbBytes, (UINT64)FbRegionSize));
    return EFI_OUT_OF_RESOURCES;
  }

  gNp05jDispCtx.FrameBufferBase   = FbBase;
  gNp05jDispCtx.FrameBufferSize   = ActiveFbBytes;
  gNp05jDispCtx.Width             = Width;
  gNp05jDispCtx.Height            = Height;
  gNp05jDispCtx.PixelsPerScanLine = Width;
  gNp05jDispCtx.StrideBytes       = Width * NP05J_DISP_BYTES_PER_PIXEL;
  gNp05jDispCtx.PowerOn           = TRUE;
  gNp05jDispCtx.BrightnessPct     = 50U;
  gNp05jDispCtx.CurrentDbv        = NP05J_HX8874_DBV_DEFAULT;
  gNp05jDispCtx.SavedDbv          = NP05J_HX8874_DBV_DEFAULT;

  /* 2. Read-only fail-closed inspection of live ABL SM8750 MDSS 11.0.0 state */
  Np05jDisplayInspectLiveMdss (&gNp05jDispCtx.MdssClocked, &gNp05jDispCtx.AutoRefreshActive);

  /* 3. Populate GOP ModeInfo & VESA EDID 1.4 (HQZ0501) */
  ZeroMem (&mGopModeInfo, sizeof (mGopModeInfo));
  mGopModeInfo.Version              = 0U;
  mGopModeInfo.HorizontalResolution = Width;
  mGopModeInfo.VerticalResolution   = Height;
  mGopModeInfo.PixelFormat          = PixelBlueGreenRedReserved8BitPerColor;
  mGopModeInfo.PixelsPerScanLine    = Width;

  ZeroMem (&mGopMode, sizeof (mGopMode));
  mGopMode.MaxMode         = 1U;
  mGopMode.Mode            = 0U;
  mGopMode.Info            = &mGopModeInfo;
  mGopMode.SizeOfInfo      = sizeof (EFI_GRAPHICS_OUTPUT_MODE_INFORMATION);
  mGopMode.FrameBufferBase = FbBase;
  mGopMode.FrameBufferSize = ActiveFbBytes;

  CopyMem (mEdidBuffer, mNp05jHx8874Edid, sizeof (mEdidBuffer));

  /* 4. Install full UEFI + Qualcomm Display Protocol suite on one handle */
  Status = gBS->InstallMultipleProtocolInterfaces (
                  &mDisplayHandle,
                  &gEfiDevicePathProtocolGuid,
                  &mDisplayDevicePath,
                  &gEfiGraphicsOutputProtocolGuid,
                  &mGopProtocol,
                  &gEfiEdidActiveProtocolGuid,
                  &mEdidActiveProtocol,
                  &gEfiEdidDiscoveredProtocolGuid,
                  &mEdidDiscoveredProtocol,
                  &gEfiDisplayPowerStateProtocolGuid,
                  &mDisplayPowerProtocol,
                  &mDisplayPwrCtrlGuid,
                  &mDisplayPwrCtrlProtocol,
                  &gQcomDisplayUtilsProtocolGuid,
                  &mDisplayUtilsProtocol,
                  NULL
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[Np05jDisplayDxe] InstallMultipleProtocolInterfaces failed: %r\n", Status));
    return Status;
  }

  /* 5. Register BeforeExitBootServices (ResetNotify unregister) & ExitBootServices (MMIO IRQ handoff) */
  (VOID)gBS->CreateEventEx (
               EVT_NOTIFY_SIGNAL,
               TPL_CALLBACK,
               Np05jDisplayOnBeforeExitBootServices,
               NULL,
               &gEfiEventBeforeExitBootServicesGuid,
               &mBeforeExitBootServicesEvent
               );

  Status = gBS->CreateEventEx (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  Np05jDisplayOnExitBootServices,
                  NULL,
                  &gEfiEventExitBootServicesGuid,
                  &mExitBootServicesEvent
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_WARN, "[Np05jDisplayDxe] ExitBootServices event registration failed: %r\n", Status));
  }

  Np05jDisplayRegisterResetNotify ();

  DEBUG ((
    DEBUG_WARN,
    "[Np05jDisplayDxe] Ready: %ux%u BGRA32 @ 0x%08lx (%u KiB) MDSS=%d AutoRefresh=%d (DBV-only Zero-Nit, 0 patches)\n",
    Width,
    Height,
    (UINT64)FbBase,
    (UINT32)(ActiveFbBytes / 1024U),
    gNp05jDispCtx.MdssClocked,
    gNp05jDispCtx.AutoRefreshActive
    ));

  return EFI_SUCCESS;
}
