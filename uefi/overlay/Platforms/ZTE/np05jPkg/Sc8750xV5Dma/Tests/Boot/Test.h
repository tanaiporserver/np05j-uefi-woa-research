// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef SC8_BOOT_TEST
#define SC8_BOOT_TEST
#include <PiDxe.h>
#include <Guid/DxeServices.h>
#include <Guid/EventGroup.h>
#include <Guid/Fdt.h>
#include <Protocol/AcpiSystemDescriptionTable.h>
#include <Protocol/AcpiTable.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/SimpleFileSystem.h>
#include <Library/PrintLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include "Sc8Acpi.h"
#include "Sc8Pil.h"
#include "Sc8CmdDb.h"
#include "Sc8Bus.h"

VOID Log (CONST CHAR8 *Format, ...);
extern UINTN gChecks;
extern UINTN gMode;
extern SC8_VIEW gView;
extern UINTN gSetCalls;
extern UINTN gActionCalls;
extern UINTN gChipCalls;
extern EFI_GUID gQcomGuid;
extern EFI_GUID gChipGuid;
extern EFI_GUID gDbGuid;
extern EFI_GUID gPilGuid;
EFI_STATUS Fixtures (VOID);
EFI_STATUS ApplyMask (VOID);
EFI_STATUS TestApis (SC8_PLATFORM *P);
EFI_STATUS TestAdverse (SC8_PLATFORM *P);
EFI_STATUS PublicTest (SC8_PLATFORM *P, SC8_TABLE_DATA *T);

#define CHECK(C) do { ++gChecks; if (!(C)) { Log ("FAIL %a:%u %a", __func__, __LINE__, #C); return EFI_ABORTED; } } while (0)
#define OK(C) do { EFI_STATUS TestResult = (C); ++gChecks; if (TestResult != EFI_SUCCESS) { Log ("FAIL %a:%u %r %a", __func__, __LINE__, TestResult, #C); return TestResult; } } while (0)
#define GET(G, P) OK (ScLocate (&(G), (VOID **)&(P)))

#endif
