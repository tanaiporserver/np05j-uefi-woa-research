// SPDX-License-Identifier: BSD-2-Clause-Patent
// Intended only for the disposable -machine virt instance in run_qemu.py.
// It dispatches the built 8-driver FV using the guest's own DXE core.
#include "Test.h"
#include <Guid/Acpi.h>

UINTN gChecks, gMode;
SC8_VIEW gView;
STATIC EFI_DXE_SERVICES *mDxe;
STATIC EFI_FILE_PROTOCOL *mRoot;
STATIC EFI_ACPI_SDT_PROTOCOL *mSdt;
STATIC EFI_ACPI_TABLE_PROTOCOL *mAcpi;
STATIC EFI_ACPI_SDT_HEADER *mTables[9];
STATIC UINTN mCount;
STATIC SC8_TABLE_DATA mOem;
STATIC BOOLEAN mMockSdt, mMockAcpi;

VOID Log (CONST CHAR8 *Format, ...)
{
  CHAR8 Ascii[384];
  CHAR16 Wide[384];
  VA_LIST Args;
  VA_START (Args, Format);
  AsciiVSPrint (Ascii, sizeof (Ascii), Format, Args);
  VA_END (Args);
  AsciiStrToUnicodeStrS (Ascii, Wide, ARRAY_SIZE (Wide));
  gST->ConOut->OutputString (gST->ConOut, L"SC8: ");
  gST->ConOut->OutputString (gST->ConOut, Wide);
  gST->ConOut->OutputString (gST->ConOut, L"\r\n");
}

STATIC VOID *
Config (EFI_GUID *Id)
{
  UINTN I;
  for (I = 0; I < gST->NumberOfTableEntries; ++I) {
    if (CompareGuid (&gST->ConfigurationTable[I].VendorGuid, Id)) {
      return gST->ConfigurationTable[I].VendorTable;
    }
  }
  return NULL;
}

STATIC BOOLEAN
QemuVirt (VOID)
{
  CONST UINT8 *Dt = Config (&gFdtTableGuid);
  UINTN Len, I;
  STATIC CONST CHAR8 Tag[] = "linux,dummy-virt";
  if (!Dt || ReadUnaligned32 ((CONST UINT32 *)Dt) != 0xedfe0dd0U) { return FALSE; }
  Len = SwapBytes32 (ReadUnaligned32 ((CONST UINT32 *)(Dt + 4)));
  if (Len > 0x400000) { return FALSE; }
  for (I = 0; I + sizeof (Tag) <= Len; ++I) {
    if (!CompareMem (Dt + I, Tag, sizeof (Tag))) { return TRUE; }
  }
  return FALSE;
}

STATIC EFI_STATUS
ReadFixture (CONST CHAR16 *Name, UINT8 **Ptr, UINTN *Bytes)
{
  EFI_FILE_PROTOCOL *F;
  OK (mRoot->Open (mRoot, &F, (CHAR16 *)Name, EFI_FILE_MODE_READ, 0));
  *Ptr = AllocatePages (64);
  CHECK (*Ptr);
  *Bytes = EFI_PAGES_TO_SIZE (64);
  OK (F->Read (F, Bytes, *Ptr));
  OK (F->Close (F));
  CHECK (*Bytes > 0 && *Bytes < EFI_PAGES_TO_SIZE (64));
  return EFI_SUCCESS;
}

STATIC EFI_STATUS
SaveBuffer (CHAR16 *Name, CONST VOID *T, UINTN Size)
{
  EFI_FILE_PROTOCOL *F;
  UINTN Bytes = Size;
  OK (mRoot->Open (mRoot, &F, Name,
                   EFI_FILE_MODE_READ|EFI_FILE_MODE_WRITE|EFI_FILE_MODE_CREATE, 0));
  OK (F->Write (F, &Bytes, (VOID *)T));
  CHECK (Bytes == Size);
  OK (F->Flush (F));
  OK (F->Close (F));
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
MockGet (UINTN Index, EFI_ACPI_SDT_HEADER **Table, EFI_ACPI_TABLE_VERSION *V, UINTN *Key)
{
  if (Index >= mCount) { return EFI_NOT_FOUND; }
  *Table = mTables[Index];
  *V = 0x7;
  *Key = Index + 1;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
MockInstall (EFI_ACPI_TABLE_PROTOCOL *This, VOID *Buffer, UINTN Size, UINTN *Key)
{
  if (mCount != 8 || Size != sizeof (mOem) || CalculateSum8 (Buffer, Size) != 0 ||
      ((SC8_TABLE_DATA *)Buffer)->Header.Signature != SC8_TABLE) {
    return EFI_INVALID_PARAMETER;
  }
  CopyMem (&mOem, Buffer, sizeof (mOem));
  *Key = 9;
  if (mMockSdt) { mTables[mCount++] = (EFI_ACPI_SDT_HEADER *)&mOem; }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS
InstallTables (VOID)
{
  STATIC EFI_ACPI_SDT_PROTOCOL Sdt;
  STATIC EFI_ACPI_TABLE_PROTOCOL At;
  EFI_HANDLE H = NULL;
  EFI_ACPI_SDT_HEADER *Hdr;
  UINT8 *Raw;
  UINTN N, I, Off = 0, K;
  EFI_ACPI_TABLE_VERSION V;
  EFI_STATUS S;
  OK (ReadFixture (L"\\TABLES.BIN", &Raw, &N));
  CHECK (N > 32 && CompareMem (Raw, "SC8TEST", 7) == 0);
  gMode = Raw[7];
  Off = 8;
  for (I = 0; I < 8; ++I) {
    CHECK (Off + sizeof (*Hdr) < N);
    Hdr = (EFI_ACPI_SDT_HEADER *)(Raw + Off);
    CHECK (Hdr->Length >= sizeof (*Hdr) && Hdr->Length <= N - Off);
    CHECK (!CalculateSum8 (Raw + Off, Hdr->Length));
    mTables[I] = Hdr;
    Off += Hdr->Length;
  }
  CHECK (Off == N && mTables[7]->Signature == SIGNATURE_32 ('D','S','D','T') &&
         mTables[7]->Length == 25952);
  mCount = 8;
  gView.Dsdt = (CONST UINT8 *)mTables[7];
  gView.Length = mTables[7]->Length;
  if (gMode >= 8) {
    UINT8 *Native;
    EFI_HANDLE FV;
    VOID *Provider;
    OK (ReadFixture (L"\\V5ACPI.FV", &Native, &N));
    CHECK (N > 72 && N == ReadUnaligned64 ((UINT64 *)(Native + 32)));
    if (gMode >= 10) { OK (Fixtures ()); }
    Log ("v5 ACPI V093 V087 V088 V090 bytes=%u mode=%u", N, gMode);
    OK (mDxe->ProcessFirmwareVolume (Native, N, &FV));
    OK (mDxe->Dispatch ());
    GET (gQcomGuid, Provider);
    GET (gEfiAcpiSdtProtocolGuid, mSdt);
    GET (gEfiAcpiTableProtocolGuid, mAcpi);
    for (I = 0; I < 8; ++I) {
      OK (mSdt->GetAcpiTable (I, &Hdr, &V, &K));
      CHECK (Hdr->Length == mTables[I]->Length &&
             Hdr->Signature == mTables[I]->Signature && CalculateSum8 ((UINT8 *)Hdr, Hdr->Length) == 0);
      if (I == 7) { gView.Dsdt = (CONST UINT8 *)Hdr; }
    }
    CHECK (mSdt->GetAcpiTable (8, &Hdr, &V, &K) == EFI_NOT_FOUND);
    Log ("real v5 table path confirmed, count=8");
    return EFI_SUCCESS;
  }
  S = ScLocate (&gEfiAcpiSdtProtocolGuid, (VOID **)&mSdt);
  if (S == EFI_NOT_FOUND) {
    mMockSdt = TRUE;
    Sdt.GetAcpiTable = MockGet;
    mSdt = &Sdt;
    OK (gBS->InstallProtocolInterface (&H, &gEfiAcpiSdtProtocolGuid, EFI_NATIVE_INTERFACE, &Sdt));
  } else { OK (S); }
  S = ScLocate (&gEfiAcpiTableProtocolGuid, (VOID **)&mAcpi);
  if (S == EFI_NOT_FOUND) {
    mMockAcpi = TRUE;
    At.InstallAcpiTable = MockInstall;
    mAcpi = &At;
    OK (gBS->InstallProtocolInterface (&H, &gEfiAcpiTableProtocolGuid, EFI_NATIVE_INTERFACE, &At));
  } else { OK (S); }
  Log ("mode=%u mockSDT=%u mockTable=%u", gMode, mMockSdt, mMockAcpi);
  if (!mMockSdt) {
    CHECK (!mMockAcpi && mSdt->GetAcpiTable (0, &Hdr, &V, &K) == EFI_NOT_FOUND);
    for (I = 0; I < 8; ++I) {
      Hdr = mTables[I];
      OK (mAcpi->InstallAcpiTable (mAcpi, Hdr, Hdr->Length, &K));
    }
    for (I = 0; I < 8; ++I) {
      OK (mSdt->GetAcpiTable (I, &Hdr, &V, &K));
      if (Hdr->Signature == SIGNATURE_32 ('D','S','D','T')) {
        gView.Dsdt = (CONST UINT8 *)Hdr;
      }
    }
  }
  return EFI_SUCCESS;
}

STATIC VOID EFIAPI Noop (EFI_EVENT E, VOID *C) { }

STATIC EFI_STATUS
Pulse (EFI_GUID *Group)
{
  EFI_EVENT E;
  OK (gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, Noop, NULL, Group, &E));
  OK (gBS->SignalEvent (E));
  OK (gBS->CloseEvent (E));
  return EFI_SUCCESS;
}

// Verify the firmware handoff directly, independently of GetAcpiTable.
STATIC EFI_STATUS
CheckXsdt (SC8_TABLE_DATA *T)
{
  CONST UINT8 *R = Config (&gEfiAcpiTableGuid);
  CONST UINT8 *X, *P;
  UINTN N, Size, Entries = 0, Oem = 0, Iort = 0, Fadt = 0;
  CHECK (R && !CompareMem (R, "RSD PTR ", 8) && R[15] >= 2);
  CHECK (ReadUnaligned32 ((CONST UINT32 *)(R+20)) == 36 && !CalculateSum8 (R, 20) && !CalculateSum8 (R, 36));
  X = (CONST UINT8 *)(UINTN)ReadUnaligned64 ((CONST UINT64 *)(R+24));
  CHECK (X && !CompareMem (X, "XSDT", 4));
  Size = ReadUnaligned32 ((CONST UINT32 *)(X+4));
  CHECK (Size >= 36 && Size <= 2048 && (Size - 36) % 8 == 0 && !CalculateSum8 (X, Size));
  for (N = 36; N < Size; N += 8) {
    UINTN Length;
    P = (CONST UINT8 *)(UINTN)ReadUnaligned64 ((CONST UINT64 *)(X+N));
    CHECK (P);
    Length = ReadUnaligned32 ((CONST UINT32 *)(P+4));
    CHECK (Length >= 36 && Length <= 0x100000 && !CalculateSum8 (P, Length));
    if (!CompareMem (P, "OEM8", 4)) {
      CHECK (T && Length == sizeof (*T) && !CompareMem (P, T, Length));
      ++Oem;
    } else if (!CompareMem (P, "IORT", 4)) {
      CHECK (Length == mTables[3]->Length && !CompareMem (P, mTables[3], Length));
      ++Iort;
    } else if (!CompareMem (P, "FACP", 4)) {
      CONST UINT8 *Dsdt;
      CHECK (Length >= 148);
      Dsdt = (CONST UINT8 *)(UINTN)ReadUnaligned64 ((CONST UINT64 *)(P+140));
      CHECK (Dsdt && !CompareMem (Dsdt, gView.Dsdt, gView.Length));
      ++Fadt;
    }
    ++Entries;
  }
  Log ("v5 XSDT entries=%u OEM8=%u IORT=%u FADT->DSDT=%u", Entries, Oem, Iort, Fadt);
  CHECK (Entries == (T ? 8U : 7U) && Oem == (T ? 1U : 0U) && Iort == 1 && Fadt == 1);
  OK (SaveBuffer (L"\\DSDT.AML", gView.Dsdt, gView.Length));
  return EFI_SUCCESS;
}

STATIC EFI_STATUS
Test (EFI_HANDLE Image)
{
  EFI_STATUS S;
  EFI_LOADED_IMAGE_PROTOCOL *Loaded;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs;
  SC8_PLATFORM *Api;
  VOID *Other;
  UINT8 *Fv;
  EFI_HANDLE Volume = NULL;
  UINTN Len, I, K, Found = 0;
  EFI_ACPI_TABLE_VERSION V;
  EFI_ACPI_SDT_HEADER *Hdr;
  SC8_TABLE_DATA *Snapshot = NULL;
  mDxe = Config (&gEfiDxeServicesTableGuid);
  CHECK (mDxe);
  CHECK (ScLocate (&gNpScAcpiPlatformProtocolGuid, &Other) == EFI_NOT_FOUND);
  CHECK (ScLocate (&gQcomGuid, &Other) == EFI_NOT_FOUND);
  CHECK (ScLocate (&gChipGuid, &Other) == EFI_NOT_FOUND);
  OK (gBS->HandleProtocol (Image, &gEfiLoadedImageProtocolGuid, (VOID **)&Loaded));
  OK (gBS->HandleProtocol (Loaded->DeviceHandle, &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs));
  OK (Fs->OpenVolume (Fs, &mRoot));
  OK (InstallTables ());
  if (gMode == 11) {
    // The isolated original ACPI stack is the control for the combined volume.
    CHECK (ScLocate (&gNpScAcpiPlatformProtocolGuid, &Other) == EFI_NOT_FOUND);
    CHECK (ScLocate (&gNpScWinAcpiUpdateProtocolGuid, &Other) == EFI_NOT_FOUND);
    OK (Pulse (&gEfiEndOfDxeEventGroupGuid));
    OK (Pulse (&gEfiEventReadyToBootGuid));
    OK (Pulse (&gEfiEventReadyToBootGuid));
    OK (mSdt->GetAcpiTable (7, &Hdr, &V, &K));
    CHECK (Hdr->Signature == SIGNATURE_32 ('D','S','D','T') && Hdr->Length == gView.Length);
    CHECK (!CalculateSum8 ((UINT8 *)Hdr, Hdr->Length));
    gView.Dsdt = (CONST UINT8 *)Hdr;
    CHECK (mSdt->GetAcpiTable (8, &Hdr, &V, &K) == EFI_NOT_FOUND);
    OK (CheckXsdt (NULL));
    OK (mRoot->Close (mRoot));
    return EFI_SUCCESS;
  }
  if (gMode < 10) {
    OK (ReadFixture (L"\\SC8.FV", &Fv, &Len));
    CHECK (Len > 72 && Len == ReadUnaligned64 ((UINT64 *)(Fv + 32)));
    OK (Fixtures ());
    Log ("ProcessFirmwareVolume bytes=%u", Len);
    OK (mDxe->ProcessFirmwareVolume (Fv, Len, &Volume));
    CHECK (Volume);
    S = mDxe->Dispatch ();
    Log ("DXE Dispatch %r", S);
    CHECK (S == EFI_SUCCESS || S == EFI_NOT_FOUND);
  }
  GET (gNpScAcpiPlatformProtocolGuid, Api);
  CHECK (Api->Revision == SC8_REVISION && Api->LastPublish == EFI_NOT_READY);
  OK (TestApis (Api));
  OK (ApplyMask ());
  Log ("signalling EndOfDxe / ReadyToBoot");
  OK (Pulse (&gEfiEndOfDxeEventGroupGuid));
  CHECK (Api->LastPublish == EFI_NOT_READY);
  OK (Pulse (&gEfiEventReadyToBootGuid));
  OK (Api->LastPublish);
  CHECK (Api->Publish () == EFI_ALREADY_STARTED);
  OK (Pulse (&gEfiEventReadyToBootGuid));
  for (I = 0; I < 64; ++I) {
    S = mSdt->GetAcpiTable (I, &Hdr, &V, &K);
    if (S == EFI_NOT_FOUND) { break; }
    OK (S);
    if (Hdr->Signature == SIGNATURE_32 ('D','S','D','T') && gMode >= 8) {
      CHECK (Hdr->Length == gView.Length && !CalculateSum8 ((UINT8 *)Hdr, Hdr->Length));
      gView.Dsdt = (CONST UINT8 *)Hdr;
      Log ("v5 post-callback DPBM=%x GPOK=%x", ReadUnaligned32 ((UINT32 *)(gView.Dsdt+0xc4)),
           gView.Dsdt[0x5b99]);
    }
    if (Hdr->Signature == SC8_TABLE) {
      CHECK (Hdr->Length == sizeof (*Snapshot) && K == Api->TableKey);
      Snapshot = (SC8_TABLE_DATA *)Hdr;
      ++Found;
    }
  }
  if (mMockSdt && !mMockAcpi) {
    // The QEMU table protocol owns the live table. The fixture only sees the
    // NP05J SDT feed. Both tests below must still independently see the result.
    Log ("QEMU firmware exposes ACPI Table without an SDT consumer");
  }
  CHECK (Found == 1 && Snapshot);
  CHECK (CalculateSum8 ((UINT8 *)Snapshot, sizeof (*Snapshot)) == 0);
  if (gMode >= 8) { OK (CheckXsdt (Snapshot)); }
  OK (SaveBuffer (L"\\OEM8.BIN", Snapshot, sizeof (*Snapshot)));
  OK (PublicTest (Api, Snapshot));
  OK (TestAdverse (Api));
  CHECK (gActionCalls == 0);
  OK (mRoot->Close (mRoot));
  return EFI_SUCCESS;
}

EFI_STATUS EFIAPI
UefiMain (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System)
{
  EFI_STATUS S;
  if (!QemuVirt ()) {
    Log ("not a QEMU virt DT, refusing the fixture");
    return EFI_UNSUPPORTED;
  }
  S = Test (Image);
  Log ("%a checks=%u mode=%u status=%r", S == EFI_SUCCESS ? "PASS" : "FAIL", gChecks, gMode, S);
  gRT->ResetSystem (EfiResetShutdown, S, 0, NULL);
  return S;
}
