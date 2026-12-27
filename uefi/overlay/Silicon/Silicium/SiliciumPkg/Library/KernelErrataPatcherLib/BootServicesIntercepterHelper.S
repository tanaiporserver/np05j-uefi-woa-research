/**
  Based on https://github.com/SamuelTulach/rainbow

  Copyright (c) 2021 Samuel Tulach
  Copyright (c) 2022-2023 DuoWoA authors
  Copyright (c) 2026 Project Silicium

  SPDX-License-Identifier: MIT
**/

#include <AsmMacroLib.h>

//
// Wrapper around gBS->ExitBootServices for hooking into winload.efi
// without hooking gBS->AllocatePages.
//
// EFI_STATUS
// EFIAPI
// ExitBootServicesWrapper (
//   IN EFI_HANDLE ImageHandle,
//   IN UINTN      MapKey
//   );
//
ASM_FUNC(ExitBootServicesWrapper)
  // x30 (LR) holds the return address inside the ExitBootServices caller (winload.efi).
  mov   x2, x30

  // Tail-call C handler with (ImageHandle, MapKey, ReturnAddress), preserving x30.
  b     ASM_PFX(KernelErrataPatcherExitBootServices)
