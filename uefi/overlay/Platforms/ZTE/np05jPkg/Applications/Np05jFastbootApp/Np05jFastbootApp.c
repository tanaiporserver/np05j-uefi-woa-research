/** @file
  Np05jFastbootApp.c — Mu Boot Menu Application Entry Point for NP05J UEFI Fastboot Mode
  (USB 2.0 High-Speed 480 Mbps).

  Invoked either directly from the Mu Boot Manager Menu ("Fastboot Mode (USB High-Speed)")
  or via Hold Volume Down (SCAN_DOWN) during boot.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/DebugLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Protocol/Fastboot.h>

EFI_STATUS
EFIAPI
Np05jFastbootAppEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE *SystemTable
  )
{
  EFI_STATUS                  Status;
  SILICIUM_FASTBOOT_PROTOCOL *Fastboot;

  Status = gBS->LocateProtocol (&gSiliciumFastbootProtocolGuid, NULL, (VOID **)&Fastboot);
  if (EFI_ERROR (Status) || Fastboot == NULL || Fastboot->StartFastboot == NULL) {
    Print (L"[Np05jFastbootApp] ERROR: SILICIUM_FASTBOOT_PROTOCOL not available (%r)\n", Status);
    gBS->Stall (3000000);
    return Status;
  }

  /* Enter USB 2.0 High-Speed (480 Mbps) Android Fastboot Protocol session */
  return Fastboot->StartFastboot (Fastboot, TRUE);
}
