// SPDX-License-Identifier: BSD-2-Clause-Patent
// S107 on Mu: keep V088 as the ACPI publisher and V093 as the AML owner.
// Register the overlapping S108 DPBM service against V093's *working copy*.
// Publish the board snapshot using the standard ACPI Table protocol.
#include "Sc8Acpi.h"
#include <Guid/EventGroup.h>
#include <Protocol/AcpiTable.h>
#include <Protocol/AcpiSystemDescriptionTable.h>

STATIC EFI_GUID mQcomGuid = { 0x570800be,0x5485,0x4e42,{0x98,0x6a,0x8a,0x4f,0xc4,0xfd,0xc8,0xd4} };
STATIC SC8_PLATFORM mPlatform;
STATIC EFI_EVENT mEnd, mReady, mAfterGroup;
STATIC UINT32 mPhase;
STATIC EFI_STATUS mRegistration = EFI_NOT_READY;
STATIC EFI_STATUS mSetStatus = EFI_NOT_READY;
STATIC UINT32 mBefore = MAX_UINT32, mAfter = MAX_UINT32, mSetCalls, mSeen;
STATIC BOOLEAN mBusy, mInstalled, mEndSeen;

STATIC EFI_STATUS
GetBoardMask (UINT32 *Mask)
{
  SC8_WIN_ACPI *Win;
  SC8_WIN_INFO *Info;
  EFI_STATUS S = ScLocate (&gNpScWinAcpiUpdateProtocolGuid, (VOID **)&Info);
  if (S != EFI_SUCCESS) { return S; }
  if (Info->Base.Revision != SC8_REVISION || Info->Base.Source != 108 ||
      Info->ChipId != 639 || Info->Valid != 0xffff || !Info->Published) {
    return EFI_NOT_READY;
  }
  S = ScLocate (&gEfiWinAcpiUpdateProtocolGuid, (VOID **)&Win);
  if (S != EFI_SUCCESS) { return S; }
  if (Win != Info->Published || Win->Revision != 0x10002 || !Win->Get) {
    return EFI_INCOMPATIBLE_VERSION;
  }
  S = Win->Get (Win, Mask);
  if (S == EFI_SUCCESS && ((*Mask & ~0xffffU) != 0 || *Mask != Info->Mask)) {
    return EFI_COMPROMISED_DATA;
  }
  return S;
}

STATIC EFI_STATUS EFIAPI
ObserveDpbm (VOID *Buffer, UINTN Size, BOOLEAN Prefix)
{
  UINT32 Data;
  if (!IsDpbm (Buffer, Size)) { return EFI_UNSUPPORTED; }
  Data = ReadUnaligned32 ((CONST UINT32 *)((UINT8 *)Buffer + 6));
  if (Prefix) { mBefore = Data; mSeen |= BIT0; }
  else { mAfter = Data; mSeen |= BIT1; }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
UpdateDpbm (VOID **Buffer, UINTN Size)
{
  UINT32 Existing, Mask;
  EFI_STATUS S;
  ++mSetCalls;
  if (!Buffer || !IsDpbm (*Buffer, Size)) {
    mSetStatus = EFI_UNSUPPORTED;
    return mSetStatus;
  }
  Existing = ReadUnaligned32 ((CONST UINT32 *)((UINT8 *)*Buffer + 6));
  S = GetBoardMask (&Mask);
  if (S == EFI_SUCCESS && Existing != 0 && Existing != MAX_UINT32 && Existing != Mask) {
    S = EFI_ALREADY_STARTED;  // Another board policy already owns this field.
  }
  if (S == EFI_SUCCESS) {
    WriteUnaligned32 ((UINT32 *)((UINT8 *)*Buffer + 6), Mask);
  }
  mSetStatus = S;
  return S;
}

STATIC EFI_STATUS
RegisterDpbm (VOID)
{
  SC8_QCOM_ACPI *Acpi;
  UINT32 Mask;
  STATIC CHAR8 Name[] = "DPBM";
  EFI_STATUS S = GetBoardMask (&Mask);
  if (S != EFI_SUCCESS) { return S; }
  S = ScLocate (&mQcomGuid, (VOID **)&Acpi);
  if (S != EFI_SUCCESS) { return S; }
  if (!ScVector (Acpi, 0x10004, 7)) { return EFI_INCOMPATIBLE_VERSION; }
  return Acpi->RegisterAml (Acpi, Name, 3, ObserveDpbm, UpdateDpbm);
}

STATIC EFI_STATUS
Enumerate (SC8_VIEW *V, BOOLEAN *Occupied)
{
  STATIC CONST UINT32 Names[] = {
    SIGNATURE_32('D','B','G','2'), SIGNATURE_32('F','A','C','P'),
    SIGNATURE_32('G','T','D','T'), SIGNATURE_32('I','O','R','T'),
    SIGNATURE_32('A','P','I','C'), SIGNATURE_32('M','C','F','G'),
    SIGNATURE_32('P','P','T','T'), SIGNATURE_32('D','S','D','T')
  };
  EFI_ACPI_SDT_PROTOCOL *Sdt;
  EFI_ACPI_SDT_HEADER *Hdr;
  EFI_ACPI_TABLE_VERSION Ver;
  UINTN Key, I, N;
  EFI_STATUS S;
  *Occupied = FALSE;
  ZeroMem (V, sizeof (*V));
  S = ScLocate (&gEfiAcpiSdtProtocolGuid, (VOID **)&Sdt);
  if (S != EFI_SUCCESS) { return S; }
  if (!Sdt->GetAcpiTable) { return EFI_UNSUPPORTED; }
  for (I = 0; I < 256; ++I) {
    Hdr = NULL;
    S = Sdt->GetAcpiTable (I, &Hdr, &Ver, &Key);
    if (S == EFI_NOT_FOUND) { return EFI_SUCCESS; }
    if (S != EFI_SUCCESS || !Hdr) { return EFI_DEVICE_ERROR; }
    ++V->TableCount;
    if (Hdr->Signature == SC8_TABLE) { *Occupied = TRUE; }
    for (N = 0; N < ARRAY_SIZE (Names); ++N) {
      if (Hdr->Signature != Names[N]) { continue; }
      if ((V->TableMask & (1U << N)) != 0) { return EFI_NO_MAPPING; }
      V->TableMask |= 1U << N;
      if (Hdr->Length >= sizeof (*Hdr) && Hdr->Length <= 0x100000 &&
          CalculateSum8 ((CONST UINT8 *)Hdr, Hdr->Length) == 0) {
        V->ChecksumMask |= 1U << N;
        if (N == 7 && Hdr->Length >= sizeof (*Hdr) && Hdr->Length <= 0x100000 &&
            CompareMem (Hdr->OemTableId, "NP05J875", 8) == 0) {
          V->Dsdt = (CONST UINT8 *)Hdr;
          V->Length = Hdr->Length;
        }
      }
    }
  }
  return EFI_OUT_OF_RESOURCES;
}

STATIC EFI_STATUS
Summarize (CONST SC8_VIEW *View, SC8_RECORD *R)
{
  SC8_QCOM_ACPI *Acpi;
  UINTN Pre = 0, Post = 0, Count = 0, DpbmPos = 0;
  EFI_STATUS S;
  R->Flags |= SC8_SOURCE_RAN;
  R->Value[0] = View->TableMask;
  R->Value[1] = View->ChecksumMask;
  R->Value[2] = ScStatus (mRegistration);
  R->Value[3] = ScStatus (mSetStatus);
  R->Value[4] = mBefore;
  R->Value[5] = mAfter;
  R->Value[6] = mSeen;
  R->Value[7] = mSetCalls;
  R->Value[11] = mEndSeen;
  if (View->Dsdt && View->TableMask == 0xff && View->ChecksumMask == 0xff) {
    R->Flags |= SC8_AML_MATCH;
  }
  S = ScLocate (&mQcomGuid, (VOID **)&Acpi);
  if (S != EFI_SUCCESS) { return S; }
  R->NativeRevision = (UINT32)Acpi->Revision;
  if (!ScVector (Acpi, 0x10004, 7)) { return EFI_INCOMPATIBLE_VERSION; }
  R->Flags |= SC8_NATIVE_ABI;
  S = Acpi->GetSize (Acpi, &Pre, &Post, &Count);
  if (S != EFI_SUCCESS) { return S; }
  R->Flags |= SC8_NATIVE_READ;
  R->Value[8] = (UINT32)Pre;
  R->Value[9] = (UINT32)Post;
  R->Value[10] = (UINT32)Count;
  if (Count != View->TableCount || !(R->Flags & SC8_AML_MATCH)) {
    R->Flags |= SC8_PARTIAL;
    return EFI_NO_MAPPING;
  }
  if (mRegistration != EFI_SUCCESS) { R->Flags |= SC8_DEFERRED; }
  else if (mSetStatus != EFI_SUCCESS || mSeen != 3 || !View->Dsdt ||
           !ScFindDpbm (View, &DpbmPos) ||
           mAfter != ReadUnaligned32 ((CONST UINT32 *)(View->Dsdt + DpbmPos + 6))) {
    R->Flags |= SC8_CONFLICT;
    return EFI_NOT_READY;
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS
BuildSnapshot (SC8_TABLE_DATA *T, UINT32 Phase, BOOLEAN *Occupied)
{
  STATIC EFI_GUID *CONST Providers[SC8_ACPI] = {
    &gNpScCmdDbProtocolGuid, &gNpScPilProxyProtocolGuid, &gNpScPilProtocolGuid,
    &gNpScGpiProtocolGuid, &gNpScI2cProtocolGuid, &gNpScSpiProtocolGuid,
    &gNpScWinAcpiUpdateProtocolGuid
  };
  STATIC CONST UINT32 Sources[SC8_COUNT] = { 36, 71, 72, 73, 74, 144, 108, 107 };
  UINTN I;
  EFI_STATUS S;
  SC8_VIEW View;
  SC8_RECORD *R;
  SC8_PROVIDER *Provider;
  if (!T) { return EFI_INVALID_PARAMETER; }
  ZeroMem (T, sizeof (*T));
  S = Enumerate (&View, Occupied);
  if (S != EFI_SUCCESS) { return S; }
  T->Header.Signature = SC8_TABLE;
  T->Header.Length = sizeof (*T);
  T->Header.Revision = 1;
  CopyMem (&T->Header.OemId, "NUBIA ", 6);
  CopyMem (&T->Header.OemTableId, "NP05JSC8", 8);
  T->Header.OemRevision = 1;
  T->Header.CreatorId = SIGNATURE_32 ('M','U','S','8');
  T->Header.CreatorRevision = SC8_REVISION;
  T->Schema = SC8_REVISION;
  T->Phase = Phase;
  T->OriginalTables = (UINT32)View.TableCount;
  for (I = 0; I < SC8_KEYS; ++I) { T->Resource[I].Status = ScStatus (EFI_NOT_READY); }
  for (I = 0; I < SC8_COUNT; ++I) {
    R = &T->Record[I];
    R->Source = Sources[I];
    if (I == SC8_ACPI) {
      S = Summarize (&View, R);
    } else {
      S = ScLocate (Providers[I], (VOID **)&Provider);
      if (S == EFI_SUCCESS) {
        if (Provider->Revision != SC8_REVISION || Provider->Source != Sources[I] || !Provider->Collect) {
          S = EFI_INCOMPATIBLE_VERSION;
        } else {
          R->Flags = SC8_SOURCE_RAN;
          S = Provider->Collect (&View, T);
        }
      }
    }
    R->Status = ScStatus (S);
    if (R->Flags & SC8_SOURCE_RAN) { T->Started |= 1U << I; }
    if (S == EFI_SUCCESS) { T->Succeeded |= 1U << I; }
    if (R->Flags & SC8_NATIVE_ABI) { T->Native |= 1U << I; }
    if (R->Flags & SC8_AML_MATCH) { T->Aml |= 1U << I; }
  }
  T->Header.Checksum = CalculateCheckSum8 ((CONST UINT8 *)T, sizeof (*T));
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
Snapshot (SC8_TABLE_DATA *Buffer)
{
  BOOLEAN Occupied;
  if (mBusy) { return EFI_NOT_READY; }
  return BuildSnapshot (Buffer, 3, &Occupied);
}

STATIC EFI_STATUS
PublishOnce (UINT32 Phase)
{
  SC8_TABLE_DATA T;
  EFI_ACPI_TABLE_PROTOCOL *At;
  EFI_STATUS S;
  BOOLEAN Occupied;
  if (mInstalled) { return EFI_ALREADY_STARTED; }
  if (mBusy) { return EFI_NOT_READY; }
  mBusy = TRUE;
  S = ScLocate (&gEfiAcpiTableProtocolGuid, (VOID **)&At);
  if (S == EFI_SUCCESS && !At->InstallAcpiTable) { S = EFI_UNSUPPORTED; }
  if (S == EFI_SUCCESS) {
    S = BuildSnapshot (&T, Phase, &Occupied);
    if (S == EFI_SUCCESS && Occupied) { S = EFI_ALREADY_STARTED; }
    if (S == EFI_SUCCESS) {
      S = At->InstallAcpiTable (At, &T, sizeof (T), &mPlatform.TableKey);
      mInstalled = (BOOLEAN)(S == EFI_SUCCESS);
    }
  }
  mPlatform.LastPublish = S;
  mBusy = FALSE;
  return S;
}

STATIC EFI_STATUS EFIAPI
Publish (VOID)
{
  return PublishOnce (3);
}

STATIC VOID EFIAPI
AfterGroup (EFI_EVENT Event, VOID *Context)
{
  PublishOnce (mPhase);
}

STATIC VOID
Schedule (UINT32 Phase)
{
  EFI_STATUS S;
  if (mInstalled || mBusy) { return; }
  mPhase = Phase;
  // EDK II inserts newer group listeners at the head. The V093 ReadyToBoot
  // callback may therefore still be pending. Queue a non-group callback at
  // the same TPL, behind all currently queued group listeners.
  S = gBS->SignalEvent (mAfterGroup);
  if (S != EFI_SUCCESS) { mPlatform.LastPublish = S; }
}

STATIC VOID EFIAPI
OnEnd (EFI_EVENT Event, VOID *Context)
{
  mEndSeen = TRUE;
  if (!mReady) { Schedule (1); }
}

STATIC VOID EFIAPI
OnReady (EFI_EVENT Event, VOID *Context)
{
  Schedule (2);
}

EFI_STATUS EFIAPI
ScAcpiPlatformEntry (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System)
{
  EFI_STATUS S, Other;
  mPlatform.Revision = SC8_REVISION;
  mPlatform.Snapshot = Snapshot;
  mPlatform.Publish = Publish;
  mPlatform.LastPublish = EFI_NOT_READY;
  S = gBS->CreateEvent (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, AfterGroup, NULL, &mAfterGroup);
  if (S != EFI_SUCCESS) { return S; }
  S = gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnReady, NULL,
                          &gEfiEventReadyToBootGuid, &mReady);
  if (S != EFI_SUCCESS) { mReady = NULL; }
  Other = gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnEnd, NULL,
                              &gEfiEndOfDxeEventGroupGuid, &mEnd);
  if (Other != EFI_SUCCESS) { mEnd = NULL; }
  if (!mReady && !mEnd) {
    gBS->CloseEvent (mAfterGroup);
    return EFI_OUT_OF_RESOURCES;
  }
  S = ScInstall (Image, &gNpScAcpiPlatformProtocolGuid, &mPlatform);
  if (S != EFI_SUCCESS) {
    gBS->CloseEvent (mAfterGroup);
    if (mReady) { gBS->CloseEvent (mReady); }
    if (mEnd) { gBS->CloseEvent (mEnd); }
    return S;
  }
  // Register last. V093 owns these callback addresses for the rest of DXE.
  mRegistration = RegisterDpbm ();
  return EFI_SUCCESS;
}
