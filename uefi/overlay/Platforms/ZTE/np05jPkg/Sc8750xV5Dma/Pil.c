// SPDX-License-Identifier: BSD-2-Clause-Patent
// S072 config selection adapted for NP05J. V078 remains responsible for the
// existing signed-image path. Never reload a subsystem already owned by V098.
#include "Sc8Pil.h"

STATIC EFI_GUID mPilGuid = { 0x1f4f1da3, 0x4d8d, 0x4894, { 0xba,0x2a,0x13,0xd3,0x20,0x7f,0x97,0x39 } };
typedef struct {
  CHAR16 *Name;
  CHAR16 *Path;
  UINT32 Id;
  UINT32 Start;
  UINT32 Size;
  UINT8 Type;
  UINT8 Proxy;
} PIL_TARGET;

// V098 native caller, confirmed independently against XB01 for ADSP/CDSP.
// The DTB proxy for ADSP and the image proxy for CDSP really are null here.
STATIC CONST PIL_TARGET mTargets[SC8_PIL_COUNT] = {
  { L"FULL_ADSP_DTB", L"\\image\\adsp_dtb",  0x24, 0x9ed80000, 0x80000,   2, SC8_NO_PROXY },
  { L"FULL_ADSP",     L"\\image\\adsp",      0x01, 0x9ee00000, 0x3a80000, 2, 5 },
  { L"FULL_CDSP_DTB", L"\\image\\cdsp_dtb",  0x25, 0x9eb00000, 0x80000,   2, 1 },
  { L"FULL_CDSP",     L"\\image\\cdsp",      0x12, 0x9d200000, 0x1900000, 2, SC8_NO_PROXY },
  { L"FULL_SOCCP",    L"\\image\\soccp.mbn", 0x33, 0x9ec00000, 0x180000,  3, SC8_NO_PROXY }
};

STATIC BOOLEAN
EqualName (CONST CHAR16 *Field, CONST CHAR16 *Text)
{
  UINTN N;
  for (N = 0; N < 32; ++N) {
    CHAR16 A = Field[N], B = Text[N];
    if (A >= L'a' && A <= L'z') { A -= 32; }
    if (B >= L'a' && B <= L'z') { B -= 32; }
    if (A != B) { return FALSE; }
    if (!A) { return TRUE; }
  }
  return FALSE;
}

STATIC UINT32
SlotOf (CONST CHAR16 *Text)
{
  if (EqualName (Text, L"modem_a")) { return SC8_SLOT_A; }
  if (EqualName (Text, L"modem_b")) { return SC8_SLOT_B; }
  return 0;
}

STATIC EFI_STATUS
CheckTarget (CONST PIL_TARGET *T, CONST SC8_PIL_CFG *C)
{
  SC8_PIL_PROXY *Api;
  SC8_NATIVE_PROXY *Proxy;
  EFI_GUID Id;
  EFI_STATUS S;
  if (C->Version != 5 || C->Type != T->Type || C->Subsystem != T->Id ||
      C->Start != T->Start || C->Size != T->Size ||
      !EqualName (C->Name, T->Name) || !EqualName (C->Path, T->Path)) {
    return EFI_COMPROMISED_DATA;
  }
  if (T->Proxy == SC8_NO_PROXY) {
    return IsZeroGuid (&C->Proxy) ? EFI_SUCCESS : EFI_INCOMPATIBLE_VERSION;
  }
  S = ScLocate (&gNpScPilProxyProtocolGuid, (VOID **)&Api);
  if (S != EFI_SUCCESS) { return S; }
  if (Api->Base.Revision != SC8_REVISION || Api->Base.Source != 71 || !Api->Resolve) {
    return EFI_INCOMPATIBLE_VERSION;
  }
  S = Api->Resolve (T->Proxy, &Id, &Proxy);
  if (S != EFI_SUCCESS) { return S; }
  return CompareGuid (&Id, &C->Proxy) ? EFI_SUCCESS : EFI_INCOMPATIBLE_VERSION;
}

STATIC EFI_STATUS
BindSlot (SC8_PIL_CFG *Cfg, UINT32 Slot, BOOLEAN Live)
{
  CONST CHAR16 *Label;
  UINT32 Found = SlotOf (Cfg->Partition);
  // A supplied label or GUID is authoritative. Never redirect a foreign config.
  if ((Found && Found != Slot) || (!Found && (Live || Cfg->Partition[0])) ||
      !IsZeroGuid (&Cfg->Root) || !IsZeroGuid (&Cfg->Guid)) {
    return EFI_NO_MAPPING;
  }
  if (Live) {
    return EFI_SUCCESS;
  }
  if ((Cfg->Backup[0] && SlotOf (Cfg->Backup) != (3U - Slot)) ||
      !IsZeroGuid (&Cfg->BackupRoot) || !IsZeroGuid (&Cfg->BackupGuid)) {
    return EFI_NO_MAPPING;
  }
  Label = Slot == SC8_SLOT_A ? L"modem_a" : L"modem_b";
  CopyMem (Cfg->Partition, Label, sizeof (L"modem_a"));
  Label = Slot == SC8_SLOT_A ? L"modem_b" : L"modem_a";
  CopyMem (Cfg->Backup, Label, sizeof (L"modem_a"));
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
SelectPair (UINT32 ImageId, UINT32 Slot, BOOLEAN AllowConfig, SC8_PIL_PAIR *Pair)
{
  SC8_NATIVE_PIL *Pil;
  SC8_PIL_PAIR Trial;
  CONST PIL_TARGET *Target;
  EFI_STATUS S;
  UINTN I;
  if (!Pair || Slot > SC8_SLOT_B || (ImageId != 1 && ImageId != 0x12)) {
    return EFI_INVALID_PARAMETER;
  }
  ZeroMem (Pair, sizeof (*Pair));
  ZeroMem (&Trial, sizeof (Trial));
  S = ScLocate (&mPilGuid, (VOID **)&Pil);
  if (S != EFI_SUCCESS) { return S; }
  if (!ScVector (Pil, 0x10005, 6)) { return EFI_INCOMPATIBLE_VERSION; }
  Target = &mTargets[ImageId == 1 ? 0 : 2];
  for (I = 0; I < 2; ++I) {
    SC8_PIL_CFG *C = &Trial.Item[I];
    S = Pil->Loaded (Target[I].Id, C);
    if (S == EFI_SUCCESS) {
      Trial.Loaded |= 1U << I;
    } else if (S == EFI_NOT_FOUND && AllowConfig) {
      // +0x30 consults the native table and then its legacy CFG fallback.
      // A missing entry may be returned as nonzero PIL status 5 (not EFI_ERROR).
      ZeroMem (C, sizeof (*C));
      S = Pil->ByName (Target[I].Name, C);
      if (S != EFI_SUCCESS) { return EFI_ERROR (S) ? S : EFI_NOT_FOUND; }
      Trial.ByName |= 1U << I;
    } else {
      return EFI_ERROR (S) ? S : EFI_DEVICE_ERROR;
    }
    S = CheckTarget (&Target[I], C);
    if (S != EFI_SUCCESS) { return S; }
    if (!Slot) { Slot = SlotOf (C->Partition); }
  }
  if (!Slot) { return EFI_NOT_READY; }
  for (I = 0; I < 2; ++I) {
    S = BindSlot (&Trial.Item[I], Slot, (BOOLEAN)((Trial.Loaded & (1U << I)) != 0));
    if (S != EFI_SUCCESS) { return S; }
  }
  Trial.Slot = Slot;
  CopyMem (Pair, &Trial, sizeof (*Pair));
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
Collect (CONST SC8_VIEW *View, SC8_TABLE_DATA *Table)
{
  SC8_RECORD *R = &Table->Record[SC8_PIL];
  SC8_NATIVE_PIL *Pil;
  SC8_PIL_CFG C;
  EFI_STATUS S;
  UINTN I;
  S = ScLocate (&mPilGuid, (VOID **)&Pil);
  if (S != EFI_SUCCESS) { return S; }
  R->NativeRevision = (UINT32)Pil->Revision;
  if (!ScVector (Pil, 0x10005, 6)) { return EFI_INCOMPATIBLE_VERSION; }
  R->Flags |= SC8_NATIVE_ABI;
  // Automatic collection is restricted to the read-only context API.
  for (I = 0; I < SC8_PIL_COUNT; ++I) {
    ZeroMem (&C, sizeof (C));
    S = Pil->Loaded (mTargets[I].Id, &C);
    if (S == EFI_SUCCESS) {
      R->Flags |= SC8_NATIVE_READ;
      R->Value[0] |= 1U << I;
      S = CheckTarget (&mTargets[I], &C);
      if (S == EFI_SUCCESS) {
        R->Value[1] |= 1U << I;
        R->Value[2] |= SlotOf (C.Partition) << (I * 2);
      } else {
        R->Flags |= SC8_CONFLICT;
      }
    }
    R->Value[4 + I] = ScStatus (S);
  }
  for (I = 0; I < 2; ++I) {
    UINT32 A = (R->Value[2] >> (4 * I)) & 3;
    UINT32 B = (R->Value[2] >> (4 * I + 2)) & 3;
    if (A && A == B) { R->Value[3] |= 1U << I; }
    if (A && B && A != B) { R->Flags |= SC8_CONFLICT; }
  }
  if (R->Value[1] != 0x1f || R->Value[3] != 3) { R->Flags |= SC8_PARTIAL; }
  if (R->Flags & SC8_CONFLICT) { return EFI_NO_MAPPING; }
  return R->Value[3] == 3 ? EFI_SUCCESS : EFI_NOT_READY;
}

STATIC SC8_PIL_API mApi = { { SC8_REVISION, 72, Collect }, SelectPair };

EFI_STATUS EFIAPI
ScPilEntry (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System)
{
  return ScInstall (Image, &gNpScPilProtocolGuid, &mApi);
}
