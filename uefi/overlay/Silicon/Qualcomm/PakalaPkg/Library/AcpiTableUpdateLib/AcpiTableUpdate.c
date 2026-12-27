/** @file
  PakalaPkg AcpiTableUpdateLib — EL1-Safe SM8750 ("Sun"/"Pakala") DSDT Global Patcher.

  Patches Qualcomm DSDT platform globals before booting Windows:
    - SOSI (QWORD): Live physical address of SMEM Item 137 (SocInfo) via EFI_SMEM_PROTOCOL.
                    Required within DSDT[0..0x1000] by qcdxkm8480.sys GetChipInfo (0x14010c5f0)
                    to map SocInfo and resolve Adreno 830 FamilyId = 0xA8!
    - SOID / SIDV / SVMJ / SVMI / SDFE / SIDM / SIDS / SOSN via EFI_CHIPINFO_PROTOCOL (non-fatal).
    - PLST via EFI_PLATFORMINFO_PROTOCOL (non-fatal).

  Strictly EL1-safe: performs ZERO hardcoded Waipio/legacy MMIO reads and keeps SMEM/ChipInfo/
  PlatformInfo independent so SOSI is ALWAYS updated even if another protocol returns an error.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/AslUpdateLib.h>
#include <Library/AcpiTableUpdateLib.h>
#include <Library/UefiBootServicesTableLib.h>

#include <Protocol/EFIChipInfo.h>
#include <Protocol/EFIPlatformInfo.h>
#include <Protocol/EFISmem.h>

#define SMEM_HW_SW_BUILD_ID  137

VOID
UpdateAcpiTables (
  VOID
  )
{
  EFI_STATUS                   Status;
  EFI_ACPI_DESCRIPTION_HEADER *DsdtTable    = NULL;
  UINTN                        DsdtHandle   = 0;
  EFI_SMEM_PROTOCOL           *SmemProto    = NULL;
  EFI_CHIPINFO_PROTOCOL       *ChipProto    = NULL;
  EFI_PLATFORMINFO_PROTOCOL   *PlatProto    = NULL;
  BOOLEAN                      AnyUpdated   = FALSE;

  Status = LocateTableBySignature (
             EFI_ACPI_3_0_DIFFERENTIATED_SYSTEM_DESCRIPTION_TABLE_SIGNATURE,
             &DsdtTable,
             &DsdtHandle
             );
  if (EFI_ERROR (Status) || DsdtTable == NULL) {
    DEBUG ((DEBUG_ERROR, "[PakalaAcpiUpdate] Failed to locate DSDT: %r\n", Status));
    return;
  }

  /* 1. Critical for qcdxkm8480.sys: live SMEM Item 137 (SocInfo) physical address -> SOSI (8B) */
  Status = gBS->LocateProtocol (&gEfiSMEMProtocolGuid, NULL, (VOID **)&SmemProto);
  if (!EFI_ERROR (Status) && SmemProto != NULL && SmemProto->GetFunc != NULL) {
    UINT32  SmemSize = 0;
    VOID   *SocInfoPtr = NULL;
    Status = SmemProto->GetFunc (SMEM_HW_SW_BUILD_ID, &SmemSize, &SocInfoPtr);
    if (!EFI_ERROR (Status) && SocInfoPtr != NULL) {
      UINT64 SosiAddr = (UINT64)(UINTN)SocInfoPtr;
      UINT32 *Hdr = (UINT32 *)(UINTN)SosiAddr;
      DEBUG ((
        DEBUG_WARN,
        "[PakalaAcpiUpdate] SMEM137 SOSI=0x%016lx Size=0x%x Fmt=0x%x SocId=0x%x Ver=0x%x Fam=0x%x Extra=0x%x BaseSz=0x%x\n",
        SosiAddr,
        SmemSize,
        (SmemSize >= 0x10U) ? Hdr[0] : 0U,
        (SmemSize >= 0x10U) ? Hdr[1] : 0U,
        (SmemSize >= 0x10U) ? Hdr[2] : 0U,
        (SmemSize >= 0x70U) ? Hdr[0x6C / 4] : 0U,
        (SmemSize >= 0xA0U) ? Hdr[0x9C / 4] : 0U,
        (SmemSize >= 0xE4U) ? Hdr[0xE0 / 4] : 0U
        ));
      Status = AslUpdateName (DsdtTable, SIGNATURE_32 ('S', 'O', 'S', 'I'), &SosiAddr, sizeof (SosiAddr));
      DEBUG ((DEBUG_WARN, "[PakalaAcpiUpdate] AslUpdateName(SOSI=0x%016lx) -> %r\n", SosiAddr, Status));
      if (!EFI_ERROR (Status)) {
        AnyUpdated = TRUE;
      }
    } else {
      DEBUG ((DEBUG_ERROR, "[PakalaAcpiUpdate] SMEM GetFunc(137) failed: %r (ptr=%p)\n", Status, SocInfoPtr));
    }
  } else {
    DEBUG ((DEBUG_ERROR, "[PakalaAcpiUpdate] Failed to locate EFI_SMEM_PROTOCOL: %r\n", Status));
  }

  /* 2. ChipInfo globals (independent, non-fatal) */
  Status = gBS->LocateProtocol (&gEfiChipInfoProtocolGuid, NULL, (VOID **)&ChipProto);
  if (!EFI_ERROR (Status) && ChipProto != NULL) {
    EFIChipInfoVersionType      Sidv  = 0;
    EFIChipInfoIdType           Soid  = 0;
    EFIChipInfoFamilyType       Sdfe  = 0;
    EFIChipInfoModemType        Sidm  = 0;
    EFIChipInfoSerialNumType    Sosn1 = 0;
    EFIChipInfoQFPROMChipIdType Sosn2 = 0;
    CHAR8                       Sids[EFICHIPINFO_MAX_ID_LENGTH];

    ZeroMem (Sids, sizeof (Sids));

    if (ChipProto->GetChipVersion != NULL && !EFI_ERROR (ChipProto->GetChipVersion (ChipProto, &Sidv))) {
      UINT32 Sidv32 = (UINT32)Sidv;
      UINT16 Svmj   = (UINT16)((Sidv32 >> 16) & 0xFFFFU);
      UINT16 Svmi   = (UINT16)(Sidv32 & 0xFFFFU);
      if (!EFI_ERROR (AslUpdateName (DsdtTable, SIGNATURE_32 ('S', 'I', 'D', 'V'), &Sidv32, sizeof (Sidv32)))) { AnyUpdated = TRUE; }
      if (!EFI_ERROR (AslUpdateName (DsdtTable, SIGNATURE_32 ('S', 'V', 'M', 'J'), &Svmj, sizeof (Svmj)))) { AnyUpdated = TRUE; }
      if (!EFI_ERROR (AslUpdateName (DsdtTable, SIGNATURE_32 ('S', 'V', 'M', 'I'), &Svmi, sizeof (Svmi)))) { AnyUpdated = TRUE; }
    }
    if (ChipProto->GetChipId != NULL && !EFI_ERROR (ChipProto->GetChipId (ChipProto, &Soid))) {
      UINT32 Soid32 = (UINT32)Soid;
      if (!EFI_ERROR (AslUpdateName (DsdtTable, SIGNATURE_32 ('S', 'O', 'I', 'D'), &Soid32, sizeof (Soid32)))) { AnyUpdated = TRUE; }
    }
    if (ChipProto->GetChipFamily != NULL && !EFI_ERROR (ChipProto->GetChipFamily (ChipProto, &Sdfe))) {
      UINT16 Sdfe16 = (UINT16)Sdfe;
      if (!EFI_ERROR (AslUpdateName (DsdtTable, SIGNATURE_32 ('S', 'D', 'F', 'E'), &Sdfe16, sizeof (Sdfe16)))) { AnyUpdated = TRUE; }
    }
    if (ChipProto->GetModemSupport != NULL && !EFI_ERROR (ChipProto->GetModemSupport (ChipProto, &Sidm))) {
      UINT16 Sidm16 = (UINT16)Sidm;
      if (!EFI_ERROR (AslUpdateName (DsdtTable, SIGNATURE_32 ('S', 'I', 'D', 'M'), &Sidm16, sizeof (Sidm16)))) { AnyUpdated = TRUE; }
    }
    /* NOTE: NEVER call AslUpdateName() on variable-length AML_STRING_PREFIX ('SIDS')!
     * Shortening a NUL-terminated AML string in-place leaves trailing ASCII bytes
     * (e.g. '0'=0x30) after the new NUL terminator, causing AE_AML_NO_OPERAND in
     * Windows acpi.sys and 0x7B INACCESSIBLE_BOOT_DEVICE! All integer globals above
     * and below are fixed-width binary AML objects (2B/4B/8B) and 100% safe. */
    if (ChipProto->GetChipIdString != NULL) {
      (VOID)ChipProto->GetChipIdString (ChipProto, Sids, sizeof (Sids));
    }
    if (ChipProto->GetSerialNumber != NULL && ChipProto->GetQFPROMChipId != NULL &&
        !EFI_ERROR (ChipProto->GetSerialNumber (ChipProto, &Sosn1)) &&
        !EFI_ERROR (ChipProto->GetQFPROMChipId (ChipProto, &Sosn2))) {
      UINT64 Sosn = ((UINT64)Sosn2 << 32) | (UINT64)Sosn1;
      if (!EFI_ERROR (AslUpdateName (DsdtTable, SIGNATURE_32 ('S', 'O', 'S', 'N'), &Sosn, sizeof (Sosn)))) { AnyUpdated = TRUE; }
    }

    DEBUG ((DEBUG_WARN, "[PakalaAcpiUpdate] ChipInfo SOID=0x%x SIDV=0x%x SDFE=0x%x SIDS='%a'\n",
      (UINT32)Soid, (UINT32)Sidv, (UINT32)Sdfe, Sids));
  } else {
    DEBUG ((DEBUG_WARN, "[PakalaAcpiUpdate] EFI_CHIPINFO_PROTOCOL unavailable (%r)\n", Status));
  }

  /* 3. PlatformInfo subtype -> PLST (independent, non-fatal) */
  Status = gBS->LocateProtocol (&gEfiPlatformInfoProtocolGuid, NULL, (VOID **)&PlatProto);
  if (!EFI_ERROR (Status) && PlatProto != NULL && PlatProto->GetPlatformInfo != NULL) {
    EFI_PLATFORMINFO_PLATFORM_INFO_TYPE PlatInfo;
    ZeroMem (&PlatInfo, sizeof (PlatInfo));
    if (!EFI_ERROR (PlatProto->GetPlatformInfo (PlatProto, &PlatInfo))) {
      UINT32 Plst = PlatInfo.subtype;
      if (!EFI_ERROR (AslUpdateName (DsdtTable, SIGNATURE_32 ('P', 'L', 'S', 'T'), &Plst, sizeof (Plst)))) { AnyUpdated = TRUE; }
    }
  }

  /* 4. Reinstall patched DSDT (updates checksum + FADT pointers) */
  if (AnyUpdated) {
    Status = ReinstallTable (DsdtTable, &DsdtHandle);
    DEBUG ((DEBUG_WARN, "[PakalaAcpiUpdate] ReinstallTable(DSDT) -> %r\n", Status));
  } else {
    DEBUG ((DEBUG_ERROR, "[PakalaAcpiUpdate] No DSDT globals updated!\n"));
    FreePool (DsdtTable);
  }
}
