// SPDX-License-Identifier: BSD-2-Clause-Patent
// S108 ports its first 16 chip-part mask mappings, not donor feature policy.
// No NVRAM write, PCD override, QTV slots or synthetic valid bits.
#include "Sc8Acpi.h"

typedef struct _SC8_CHIP_INFO SC8_CHIP_INFO;
struct _SC8_CHIP_INFO {
  UINT64 Revision;
  VOID *Version, *RawVersion;
  EFI_STATUS (EFIAPI *ChipId)(SC8_CHIP_INFO *, UINT32 *);
  VOID *Unused[11];
  EFI_STATUS (EFIAPI *Defect)(SC8_CHIP_INFO *, UINT32, UINT32 *);
};
STATIC_ASSERT (OFFSET_OF (SC8_CHIP_INFO, Defect) == 0x78, "V025 part query");
STATIC EFI_GUID mChipGuid = { 0xb0760469,0x970c,0x487a,{0xa4,0xb5,0x28,0xdb,0x7b,0x45,0xce,0xf1} };
STATIC SC8_WIN_INFO mInfo;

STATIC EFI_STATUS
ReadParts (VOID)
{
  SC8_CHIP_INFO *Chip;
  EFI_STATUS S, Last = EFI_SUCCESS;
  UINT32 I, Mask;
  S = ScLocate (&mChipGuid, (VOID **)&Chip);
  if (S != EFI_SUCCESS) { return S; }
  mInfo.ChipRevision = (UINT32)Chip->Revision;
  if (Chip->Revision != 0x10007 || !Chip->ChipId || !Chip->Defect) {
    return EFI_INCOMPATIBLE_VERSION;
  }
  S = Chip->ChipId (Chip, &mInfo.ChipId);
  if (S != EFI_SUCCESS || mInfo.ChipId != 639) { return EFI_UNSUPPORTED; }

  // S108 +0x34c8 indexes 16 DWORD masks at +0x69f8 with (Part - 1).
  // V025 +0x1878 implements the matching 1-based GetDefectivePart contract.
  for (I = 0; I < 16; ++I) {
    Mask = MAX_UINT32;
    S = Chip->Defect (Chip, I + 1, &Mask);
    if (S != EFI_SUCCESS || Mask > 1) {
      Last = S == EFI_SUCCESS ? EFI_COMPROMISED_DATA : S;
      continue;
    }
    mInfo.Valid |= 1U << I;
    if (Mask) { mInfo.Mask |= 1U << I; }
  }
  return Last;
}

STATIC EFI_STATUS EFIAPI
NoOverride (SC8_WIN_ACPI *This, UINT32 Part, BOOLEAN Disable)
{
  return EFI_WRITE_PROTECTED;
}

STATIC EFI_STATUS EFIAPI
GetParts (SC8_WIN_ACPI *This, UINT32 *Result)
{
  if (!Result || !This || This != mInfo.Published) { return EFI_INVALID_PARAMETER; }
  if (mInfo.ProbeStatus != EFI_SUCCESS || mInfo.Valid != 0xffff) { return EFI_NOT_READY; }
  *Result = mInfo.Mask;
  return EFI_SUCCESS;
}

// The matching BSP revision defines two methods. Do not advertise S108's
// revision 0x10004, which also includes three platform-specific QTV getters.
STATIC SC8_WIN_ACPI mWin = { 0x10002, NoOverride, GetParts };

STATIC EFI_STATUS EFIAPI
Collect (CONST SC8_VIEW *View, SC8_TABLE_DATA *Table)
{
  SC8_RECORD *R = &Table->Record[SC8_WIN];
  UINT32 Dpbm;
  UINTN DpbmPos = 0;
  R->NativeRevision = mInfo.ChipRevision;
  R->Value[0] = mInfo.ChipId;
  R->Value[1] = mInfo.Valid;
  R->Value[2] = mInfo.Mask;
  R->Value[3] = ScStatus (mInfo.ProbeStatus);
  R->Value[4] = ScStatus (mInfo.PublishStatus);
  R->Value[5] = MAX_UINT32;
  if (mInfo.ChipId == 639) {
    R->Flags |= SC8_NATIVE_ABI | SC8_FROM_BOARD;
    if (mInfo.Valid) { R->Flags |= SC8_NATIVE_READ; }
  }
  if (ScFindDpbm (View, &DpbmPos)) {
    Dpbm = ReadUnaligned32 ((CONST UINT32 *)(View->Dsdt + DpbmPos + 6));
    R->Value[5] = Dpbm;
    if (mInfo.Valid == 0xffff && Dpbm == mInfo.Mask) { R->Flags |= SC8_AML_MATCH; }
  }
  if (mInfo.Valid != 0xffff) {
    R->Flags |= SC8_PARTIAL;
    return mInfo.ProbeStatus;
  }
  if (mInfo.PublishStatus != EFI_SUCCESS) { return mInfo.PublishStatus; }
  if (!(R->Flags & SC8_AML_MATCH)) { R->Flags |= SC8_CONFLICT; return EFI_NO_MAPPING; }
  return EFI_SUCCESS;
}

EFI_STATUS EFIAPI
ScWinAcpiUpdateEntry (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System)
{
  VOID *Existing;
  EFI_STATUS S;
  S = ScLocate (&gNpScWinAcpiUpdateProtocolGuid, &Existing);
  if (S != EFI_NOT_FOUND) { return S == EFI_SUCCESS ? EFI_ALREADY_STARTED : S; }
  mInfo.Base.Revision = SC8_REVISION;
  mInfo.Base.Source = 108;
  mInfo.Base.Collect = Collect;
  mInfo.ProbeStatus = ReadParts ();
  mInfo.PublishStatus = EFI_NOT_READY;
  if (mInfo.ProbeStatus == EFI_SUCCESS && mInfo.Valid == 0xffff) {
    S = ScLocate (&gEfiWinAcpiUpdateProtocolGuid, &Existing);
    if (S == EFI_NOT_FOUND) {
      mInfo.Published = &mWin;
      mInfo.PublishStatus = EFI_SUCCESS;
      S = gBS->InstallMultipleProtocolInterfaces (
             &Image, &gNpScWinAcpiUpdateProtocolGuid, &mInfo,
             &gEfiWinAcpiUpdateProtocolGuid, &mWin, NULL);
      if (S == EFI_SUCCESS) { return S; }
      mInfo.Published = NULL;
      mInfo.PublishStatus = S;
    } else {
      mInfo.PublishStatus = S == EFI_SUCCESS ? EFI_ALREADY_STARTED : S;
    }
  }
  // Preserve the diagnostic provider even when the board mask is incomplete.
  return ScInstall (Image, &gNpScWinAcpiUpdateProtocolGuid, &mInfo);
}
