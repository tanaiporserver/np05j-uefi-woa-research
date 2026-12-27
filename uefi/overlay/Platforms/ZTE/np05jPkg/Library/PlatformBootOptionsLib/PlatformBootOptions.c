/** @file
  PlatformBootOptions.c — Registers NP05J platform entries in the Mu Boot Manager Menu:
    - "Fastboot Mode (USB High-Speed)" -> Np05jFastbootApp (4E503035-4A46-4241-5050-464153544254)

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PlatformBootOptionsLib.h>

STATIC EFI_GUID mNp05jFastbootAppGuid = {
  0x4E503035, 0x4A46, 0x4241, { 0x50, 0x50, 0x46, 0x41, 0x53, 0x54, 0x42, 0x54 }
};

VOID
GetPlatformBootOptions (
  OUT EFI_PLATFORM_BOOT_OPTION **BootOption,
  OUT UINT8                     *BootOptionCount
  )
{
  EFI_PLATFORM_BOOT_OPTION *Options;

  if (BootOption == NULL || BootOptionCount == NULL) {
    return;
  }

  Options = AllocateZeroPool (sizeof (EFI_PLATFORM_BOOT_OPTION));
  if (Options == NULL) {
    *BootOption      = NULL;
    *BootOptionCount = 0;
    return;
  }

  /* LOAD_OPTION_HIDDEN keeps it visible inside Mu Boot Menu without hijacking automatic OS boot */
  Options[0].AppName       = L"Fastboot Mode (USB High-Speed)";
  Options[0].AppGuid       = &mNp05jFastbootAppGuid;
  Options[0].LoadAttribute = LOAD_OPTION_HIDDEN;

  *BootOption      = Options;
  *BootOptionCount = 1;
}
