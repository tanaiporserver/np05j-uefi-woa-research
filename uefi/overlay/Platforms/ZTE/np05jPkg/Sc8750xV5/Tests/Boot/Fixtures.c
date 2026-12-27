// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "Test.h"
EFI_GUID gQcomGuid = { 0x570800be,0x5485,0x4e42,{0x98,0x6a,0x8a,0x4f,0xc4,0xfd,0xc8,0xd4} };
EFI_GUID gChipGuid = { 0xb0760469,0x970c,0x487a,{0xa4,0xb5,0x28,0xdb,0x7b,0x45,0xce,0xf1} };
EFI_GUID gDbGuid = { 0x1c34f691,0xd33d,0x4e14,{0xb8,0xf8,0x32,0xc6,0xc0,0x29,0xe9,0x5b} };
EFI_GUID gPilGuid = { 0x1f4f1da3,0x4d8d,0x4894,{0xba,0x2a,0x13,0xd3,0x20,0x7f,0x97,0x39} };
UINTN gSetCalls, gActionCalls, gChipCalls;

// Modes 0 none, 1 all, 2 no firmware GPI, 3 partial silicon data,
// 4 another AML owner, 5 existing Win service, 6 wrong chip, 7 missing clock,
// 8 native v5 ACPI chain, 9 same native chain with partial ChipInfo data.
STATIC EFI_GUID mBusGuids[4] = {
  {0x241afae6,0x885f,0x4f6c,{0xa7,0xea,0xc2,0x8e,0xab,0x79,0xc3,0xe5}},
  {0x569ea0de,0xb557,0x4043,{0x84,0xcf,0x01,0x10,0x3f,0xe5,0x16,0xe5}},
  {0xb27ae8b1,0x3e10,0x4d07,{0xab,0x5c,0xeb,0x9a,0x6d,0xc6,0xfa,0x8f}},
  {0x4c7ffd28,0x6a06,0x4425,{0x9e,0xe2,0x67,0x6e,0xbc,0x08,0x96,0x83}}
};
STATIC EFI_GUID mProxyIds[8] = {
  {0x45e14c04,0xd134,0x4ee4,{0xac,0x13,0x70,0x98,0xf0,0xa9,0xf2,0x61}},
  {0x973f30f9,0xb696,0x4252,{0xa8,0x40,0xf4,0xeb,0x99,0xfd,0x13,0x0f}},
  {0x61513695,0xe0c6,0x4f07,{0xbf,0x41,0xa5,0x1a,0x77,0x70,0x64,0x0e}},
  {0x476571ca,0x9239,0x4daf,{0xbf,0x65,0xd3,0x26,0xec,0xa4,0x3a,0xeb}},
  {0x1caaeca0,0x978b,0x4472,{0x8b,0x36,0x1a,0xcd,0x7f,0x06,0xb7,0x13}},
  {0x36fe27e1,0x33e9,0x45ad,{0x98,0xda,0xc8,0x84,0x38,0xca,0x88,0x16}},
  {0x7860b2df,0x3a7b,0x45ce,{0xaf,0xe4,0x14,0x71,0x01,0x2c,0xfc,0x08}},
  {0xb2dcfc34,0xb2a0,0x4bb7,{0xbd,0xb0,0x31,0xdb,0x01,0xe3,0xcc,0x2a}}
};

STATIC EFI_STATUS EFIAPI
Unexpected (VOID)
{
  ++gActionCalls;
  return EFI_ABORTED;
}

STATIC EFI_STATUS
Install (EFI_GUID *G, VOID *Api)
{
  STATIC EFI_HANDLE H;
  return gBS->InstallProtocolInterface (&H, G, EFI_NATIVE_INTERFACE, Api);
}

STATIC UINTN mChip[25], mClock[5], mGpi[9], mSpi[4], mPil[7], mI2c[6];
STATIC UINTN mProxy[8][2], mQcom[8], mOther[3];
STATIC SC8_GET_AML mGet;
STATIC SC8_SET_AML mSet;
STATIC UINTN mReg, mLookups;
STATIC UINT32 mChipMask = 0x8025;
STATIC BOOLEAN mNeedCallback;

STATIC EFI_STATUS EFIAPI
GetChip (VOID *This, UINT32 *Chip)
{
  CHECK (This == mChip && Chip);
  *Chip = gMode == 6 ? 0xdead : 639;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
GetPart (VOID *This, UINT32 Part, UINT32 *Mask)
{
  CHECK (This == mChip && Mask && Part && Part <= 16);
  ++gChipCalls;
  if ((gMode == 3 || gMode == 9 || gMode == 12) && Part == 3) { return EFI_NOT_FOUND; }
  *Mask = (mChipMask >> (Part-1)) & 1;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
GetId (VOID *This, CONST CHAR8 *Name, UINTN *Id)
{
  UINTN I;
  STATIC CONST CHAR8 *CONST Expected[] = {
    "gcc_qupv3_wrap_1_m_ahb_clk", "gcc_qupv3_wrap_1_s_ahb_clk",
    "gcc_qupv3_wrap1_core_clk", "gcc_qupv3_wrap1_core_2x_clk",
    "gcc_qupv3_wrap_2_m_ahb_clk", "gcc_qupv3_wrap_2_s_ahb_clk",
    "gcc_qupv3_wrap2_core_clk", "gcc_qupv3_wrap2_core_2x_clk"
  };
  CHECK (This == mClock && Name && Id);
  ++mLookups;
  for (I = 0; I < 8; ++I) {
    if (AsciiStrCmp (Name, Expected[I]) == 0) {
      if (I == 3 && gMode == 7) { return EFI_NOT_FOUND; }
      *Id = I + 0x10000;
      return EFI_SUCCESS;
    }
  }
  return EFI_NOT_FOUND;
}

STATIC EFI_STATUS EFIAPI
IsEnabled (VOID *This, UINTN Id, BOOLEAN *Active)
{
  CHECK (This == mClock && Id >= 0x10000 && Id < 0x10008 && Active);
  *Active = (BOOLEAN)(Id != 0x10005);
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
RegisterAml (VOID *This, CHAR8 *Name, UINT32 Mode, SC8_GET_AML Get, SC8_SET_AML Set)
{
  CHECK (This == mQcom && Name && Mode == 3 && Get && Set && !AsciiStrCmp (Name, "DPBM"));
  CHECK (!mGet && !mSet);
  mGet = Get;
  mSet = Set;
  ++mReg;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
GetSize (VOID *This, UINTN *A, UINTN *B, UINTN *Count)
{
  EFI_ACPI_SDT_PROTOCOL *Sdt;
  EFI_ACPI_SDT_HEADER *T;
  EFI_ACPI_TABLE_VERSION Ver;
  UINTN Key, N, Len = 0;
  CHECK (This == mQcom && A && B && Count);
  GET (gEfiAcpiSdtProtocolGuid, Sdt);
  for (N = 0; N < 32; ++N) {
    if (Sdt->GetAcpiTable (N, &T, &Ver, &Key) != EFI_SUCCESS) { break; }
    Len += T->Length;
  }
  *A = *B = Len;
  *Count = N;
  return EFI_SUCCESS;
}

STATIC UINTN mCase, mByName, mLive;
STATIC UINT32 mIds[] = {0x24, 1, 0x25, 0x12, 0x33};
STATIC CHAR16 *mNames[] = {L"FULL_ADSP_DTB", L"FULL_ADSP", L"FULL_CDSP_DTB",
                            L"FULL_CDSP", L"FULL_SOCCP"};
STATIC CHAR16 *mPaths[] = {L"\\image\\adsp_dtb", L"\\image\\adsp", L"\\image\\cdsp_dtb",
                            L"\\image\\cdsp", L"\\image\\soccp.mbn"};

STATIC EFI_STATUS
Config (UINTN I, SC8_PIL_CFG *C, BOOLEAN Live)
{
  STATIC CONST UINT32 Start[] = {0x9ed80000,0x9ee00000,0x9eb00000,0x9d200000,0x9ec00000};
  STATIC CONST UINT32 Size[] = {0x80000,0x3a80000,0x80000,0x1900000,0x180000};
  CHECK (I < 5 && C);
  ZeroMem (C, sizeof (*C));
  C->Version = 5;
  C->Type = I == 4 ? 3 : 2;
  C->Subsystem = mIds[I];
  C->Info = (BOOLEAN)(I == 1 || I == 3);
  C->NonFatal = TRUE;
  C->Override = (BOOLEAN)(I != 4);
  C->Start = Start[I];
  C->Size = Size[I];
  OK (StrCpyS (C->Name, 32, mNames[I]));
  OK (StrCpyS (C->Path, 32, mPaths[I]));
  if (Live) {
    BOOLEAN B = (BOOLEAN)(mCase == 1 || (mCase == 2 && I == 1));
    OK (StrCpyS (C->Partition, 32, B ? L"modem_b" : L"modem_a"));
    OK (StrCpyS (C->Backup, 32, B ? L"modem_a" : L"modem_b"));
  }
  if (I == 1) { CopyMem (&C->Proxy, &mProxyIds[5], sizeof (EFI_GUID)); }
  if (I == 2) { CopyMem (&C->Proxy, &mProxyIds[1], sizeof (EFI_GUID)); }
  if (I == 0 && mCase == 3) { C->Start = 0x8d800000; }
  if (I == 1 && mCase == 4) { ZeroMem (&C->Proxy, sizeof (EFI_GUID)); }
  if (mCase == 8) { C->Version = 6; }
  if (mCase == 9) { C->Guid.Data1 = 1; }
  if (mCase == 10) { SetMem (C->Partition, sizeof (C->Partition), 'A'); }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
Loaded (UINT32 Id, SC8_PIL_CFG *Cfg)
{
  UINTN I;
  ++mLive;
  if (mCase == 5 || mCase == 6 || (mCase == 7 && Id == 1)) { return EFI_NOT_FOUND; }
  if (mCase == 11) { return EFI_DEVICE_ERROR; }
  for (I = 0; I < 5; ++I) {
    if (mIds[I] == Id) { return Config (I, Cfg, TRUE); }
  }
  return EFI_NOT_FOUND;
}

STATIC EFI_STATUS EFIAPI
ByName (CHAR16 *Name, SC8_PIL_CFG *Cfg)
{
  UINTN I;
  ++mByName;
  if (mCase == 6) { return 5; }
  for (I = 0; I < 5; ++I) {
    if (!StrCmp (Name, mNames[I])) { return Config (I, Cfg, FALSE); }
  }
  return EFI_NOT_FOUND;
}

// These values exercise all 8 query shapes, not a copy of a live CMD DB.
STATIC UINTN mDbFault, mDbCalls, mTransfers, mTransferFault;
STATIC UINT32 mEntries[SC8_KEYS][2] = {
  {0x30000,32}, {0x30010,32}, {0x30080,32}, {0x30050,32}, {0x300e0,32},
  {0x50000,8}, {0x50004,8}, {0x50028,8}, {0x5002c,8}, {0x50040,8}, {0x50044,8},
  {0x50048,8}, {0x44200,4}, {0x30084,0}, {0,2}, {0x30070,32}
};
STATIC CHAR8 *mKeys[] = {
  "cx.lvl","mx.lvl","mmcx.lvl","gfx.lvl","xo.lvl","MC0","SH0","MM0","MM1",
  "QUP0","QUP1","QUP2","vrm.mmcx","mmcx.tmr","mmcx.mol","ddr.lvl"
};

STATIC UINTN
Key (CONST CHAR8 *Name)
{
  UINTN I;
  for (I = 0; I < SC8_KEYS; ++I) {
    if (!AsciiStrCmp (Name, mKeys[I])) { break; }
  }
  return I;
}

STATIC EFI_STATUS EFIAPI
Query (SC8_NATIVE_DB *D, SC8_DB_INPUT *In, SC8_DB_OUTPUT *Out, UINT8 *Aux, UINT32 *Err)
{
  UINTN I = Key (In->Id);
  ++mDbCalls;
  if (I == SC8_KEYS) { *Err = 3; return EFI_SUCCESS; }
  CHECK (!In->Type && !In->Hint && Out->Length >= mEntries[I][1]);
  CopyMem (Out->Id, In->Id, sizeof (In->Id));
  Out->Address = mEntries[I][0];
  Out->Version = I == 12 ? 0x100 : 0x1000;
  Out->Priority[0] = 0x12345678;
  Out->Priority[1] = 0xa5a55a5a;
  if (mEntries[I][1]) {
    Out->Length = mEntries[I][1];
    SetMem (Aux, Out->Length, (UINT8)(I+1));
  }
  if (mDbFault == 1) { Out->Length = 129; }
  *Err = mDbFault == 2 ? 1 : 0;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI Addr (SC8_NATIVE_DB *D, CONST CHAR8 *Name, UINT32 *Out)
{
  UINTN I = Key (Name);
  ++mDbCalls;
  CHECK (I < SC8_KEYS);
  *Out = mEntries[I][0] + (mDbFault == 3);
  return EFI_SUCCESS;
}
STATIC EFI_STATUS EFIAPI PrA (SC8_NATIVE_DB *D, UINT32 A, UINT8 Driver, UINT32 *Out)
{
  ++mDbCalls;
  CHECK (Driver < 32);
  *Out = ((0x12345678U >> Driver) & 1) | (((0xa5a55a5aU >> Driver) & 1) << 1);
  return EFI_SUCCESS;
}
STATIC EFI_STATUS EFIAPI PrN (SC8_NATIVE_DB *D, CONST CHAR8 *Name, UINT8 Driver, UINT32 *Out)
{
  EFI_STATUS S = PrA (D, 0, Driver, Out);
  if (mDbFault == 4) { *Out ^= 1; }
  return S;
}
STATIC EFI_STATUS EFIAPI Version (SC8_NATIVE_DB *D, CONST CHAR8 *Name, UINT16 *Out)
{
  ++mDbCalls;
  *Out = Key (Name) == 12 ? 0x100 : 0x1000;
  return EFI_SUCCESS;
}
STATIC EFI_STATUS EFIAPI Length (SC8_NATIVE_DB *D, CONST CHAR8 *Name, UINT32 *Out)
{
  UINTN I = Key (Name);
  ++mDbCalls;
  CHECK (I < SC8_KEYS);
  *Out = mDbFault == 5 ? MAX_UINT32 : mEntries[I][1];
  return EFI_SUCCESS;
}
STATIC EFI_STATUS EFIAPI AuxData (SC8_NATIVE_DB *D, CONST CHAR8 *Name, UINT8 *Len,
                                  UINT8 *Aux, UINT32 *Err)
{
  UINTN I = Key (Name);
  ++mDbCalls;
  CHECK (I < SC8_KEYS && *Len >= mEntries[I][1]);
  if (mEntries[I][1]) {
    *Len = (UINT8)mEntries[I][1];
    SetMem (Aux, *Len, (UINT8)(I+1+(mDbFault == 6)));
  }
  *Err = 0;
  return EFI_SUCCESS;
}
STATIC EFI_STATUS EFIAPI Slave (SC8_NATIVE_DB *D, CONST CHAR8 *Name, UINT32 *Out)
{
  UINTN I = Key (Name);
  ++mDbCalls;
  CHECK (I < SC8_KEYS);
  *Out = (mEntries[I][0] >> 16) & 15;
  return EFI_SUCCESS;
}
STATIC SC8_NATIVE_DB mDb = {0x10000, Query, Addr, PrA, PrN, Version, Length, AuxData, Slave};

STATIC UINT32 EFIAPI
I2cTransfer (VOID *H, SC8_I2C_SLAVE *S, SC8_I2C_DESCRIPTOR *D, UINT16 Count,
             SC8_I2C_CB Cb, VOID *C, UINT32 Delay, UINT32 *Done)
{
  ++mTransfers;
  if (H != &mI2c || S->Address != 14 || S->FrequencyKhz != 400 ||
      (Count != 1 && Count != 2) || Cb || C || Delay != 0 || !Done ||
      D[0].Flags != (Count == 1 ? 7U : 5U) || (Count == 2 && D[1].Flags != 11U)) {
    ++gActionCalls;
    return 2;
  }
  *Done = D[0].Length + (Count == 2 ? D[1].Length : 0) - (mTransferFault == 2);
  return mTransferFault == 1 ? 1 : 0;
}

STATIC VOID
Init (UINTN *A, UINTN Rev, UINTN Count)
{
  UINTN I;
  A[0] = Rev;
  for (I = 1; I <= Count; ++I) { A[I] = (UINTN)Unexpected; }
}

EFI_STATUS Fixtures (VOID)
{
  UINTN I;
  if (!gMode) { return EFI_SUCCESS; }
  mNeedCallback = (BOOLEAN)(gMode != 3 && gMode != 5 && gMode != 6 && gMode != 9 && gMode != 12);
  Init (mChip, 0x10007, 24);
  if (gMode >= 8) {
    // Other optional ChipInfo accessors are intentionally absent in the guest.
    mChip[1] = mChip[6] = mChip[7] = mChip[9] = mChip[13] = 0;
  }
  mChip[3] = (UINTN)GetChip;
  mChip[15] = (UINTN)GetPart;
  OK (Install (&gChipGuid, mChip));
  Init (mQcom, 0x10004, 7);
  mQcom[2] = (UINTN)GetSize;
  mQcom[4] = (UINTN)RegisterAml;
  if (gMode < 8) { OK (Install (&gQcomGuid, mQcom)); }
  if (gMode == 5) {
    Init (mOther, 0x10002, 2);
    OK (Install (&gEfiWinAcpiUpdateProtocolGuid, mOther));
  }
  Init (mClock, 0x1000b, 4);
  mClock[1] = (UINTN)GetId;
  mClock[4] = (UINTN)IsEnabled;
  OK (Install (&mBusGuids[0], mClock));
  Init (mGpi, 0x10002, 8);
  if (gMode != 2 && gMode < 10) { OK (Install (&mBusGuids[1], mGpi)); }
  Init (mI2c, 0x10000, 5);
  mI2c[4] = (UINTN)I2cTransfer;
  OK (Install (&mBusGuids[2], mI2c));
  Init (mSpi, 0x10000, 3);
  OK (Install (&mBusGuids[3], mSpi));
  OK (Install (&gDbGuid, &mDb));
  for (I = 0; I < 8; ++I) {
    Init (mProxy[I], 0x10000, 1);
    OK (Install (&mProxyIds[I], &mProxy[I]));
  }
  Init (mPil, 0x10005, 6);
  mPil[5] = (UINTN)Loaded;
  mPil[6] = (UINTN)ByName;
  OK (Install (&gPilGuid, mPil));
  return EFI_SUCCESS;
}

EFI_STATUS ApplyMask (VOID)
{
  UINT8 *Dsdt = (UINT8 *)gView.Dsdt;
  VOID *Aml = Dsdt + 0xbe;
  CHECK (IsDpbm (Aml, 10));
  if (gMode >= 8) { return EFI_SUCCESS; } // Let the real V093 dispatch both phases.
  CHECK (mReg == (UINTN)mNeedCallback);
  if (!gMode) { return EFI_SUCCESS; }
  Dsdt[0x5b99] = 15;
  WriteUnaligned32 ((UINT32 *)(Dsdt + 0xc4), gMode == 4 ? 0x40000000 : 0);
  if (mNeedCallback) {
    OK (mGet (Aml, 10, TRUE));
    CHECK (mSet (&Aml, 10) == (gMode == 4 ? EFI_ALREADY_STARTED : EFI_SUCCESS));
    CHECK (Aml == Dsdt + 0xbe);
    OK (mGet (Aml, 10, FALSE));
    ++gSetCalls;
  }
  CHECK (ReadUnaligned32 ((UINT32 *)(Dsdt + 0xc4)) ==
         (gMode == 4 ? 0x40000000U : (mNeedCallback ? mChipMask : 0)));
  Dsdt[9] = 0;
  Dsdt[9] = CalculateCheckSum8 (Dsdt, gView.Length);
  return EFI_SUCCESS;
}

EFI_STATUS PublicTest (SC8_PLATFORM *P, SC8_TABLE_DATA *T)
{
  UINTN I;
  SC8_RECORD *A = &T->Record[SC8_ACPI], *W = &T->Record[SC8_WIN], *G = &T->Record[SC8_GPI];
  STATIC CONST UINT32 Sources[] = {36,71,72,73,74,144,108,107};
  Log ("started=%02x successful=%02x ABI=%02x AML=%02x", T->Started, T->Succeeded, T->Native, T->Aml);
  Log ("snapshot GPI1=%x GPI2=%x GPST=%x GPOK=%x DPBM=%x -> %x at=%x",
       G->Value[1], G->Value[2], G->Value[3], G->Value[4], A->Value[4], A->Value[5], W->Value[5]);
  CHECK (T->Started == 255 && T->Schema == SC8_REVISION && T->Phase == 2 && T->OriginalTables == 8);
  CHECK (A->Value[0] == 255 && A->Value[1] == 255 && A->Value[11]);
  CHECK (G->Value[1] == 0x1e && G->Value[2] == 0x1e && G->Value[4] == (gMode >= 8 ? 0U : (gMode ? 15U : 255U)));
  CHECK (T->Record[SC8_I2C].Value[1] == 0x7fff && T->Record[SC8_I2C].Value[4] == 15);
  CHECK (T->Record[SC8_SPI].Value[2] == 0xa90000 && T->Record[SC8_SPI].Value[3] == 389 &&
         T->Record[SC8_SPI].Value[4] == 162 && T->Record[SC8_SPI].Value[5] == 0);
  for (I = 0; I < 8; ++I) {
    SC8_RECORD *R = &T->Record[I];
    Log ("S%03u status=%08x flags=%02x first=%x second=%x", R->Source, R->Status, R->Flags,
         R->Value[0], R->Value[1]);
    CHECK (R->Source == Sources[I] && (R->Flags & SC8_SOURCE_RAN));
    CHECK ((!R->Status) == !!(T->Succeeded & (1U<<I)));
  }
  if (!gMode) {
    CHECK (!T->Succeeded && !T->Native && T->Aml == 0xb8);
    return EFI_SUCCESS;
  }
  CHECK (gChipCalls == (gMode == 6 ? 0 : 16));
  CHECK (mLookups == 8 && G->Value[6] == (gMode == 7 ? 247U : 255U) &&
         G->Value[7] == G->Value[6] && G->Value[8] == (G->Value[6] & 0xdf));
  CHECK (G->Value[3] == (gMode >= 8 ? 0U : 3U) &&
         T->Record[SC8_I2C].Value[2] == (gMode >= 8 ? 28U : 31U) &&
         T->Record[SC8_I2C].Value[3] == 28);
  CHECK (T->Record[SC8_CMD].Value[0] == 0xffff && T->Record[SC8_CMD].Value[3] == BIT14);
  for (I = 0; I < SC8_KEYS; ++I) {
    CHECK (T->Resource[I].Address == mEntries[I][0] && T->Resource[I].Length == mEntries[I][1] &&
           !T->Resource[I].Status);
  }
  CHECK (T->Record[SC8_PROXY].Value[0] == 255);
  CHECK (T->Record[SC8_PIL].Value[0] == 31 && T->Record[SC8_PIL].Value[1] == 31 &&
         T->Record[SC8_PIL].Value[2] == 0x155 && T->Record[SC8_PIL].Value[3] == 3);
  CHECK (A->Value[10] == 8 && A->Value[7] == (gMode >= 8 && mNeedCallback ? 1 : gSetCalls) && A->Value[6] == (mNeedCallback ? 3U : 0U));
  if (gMode == 4) {
    CHECK (T->Succeeded == 0x3f && (A->Flags & SC8_CONFLICT) && (W->Flags & SC8_CONFLICT));
  } else if (!mNeedCallback) {
    CHECK (T->Succeeded == (gMode == 12 ? 0xb7U : 0xbfU) && (A->Flags & SC8_DEFERRED));
    CHECK (W->Value[1] == (gMode == 6 ? 0U : ((gMode == 3 || gMode == 9 || gMode == 12) ? 0xfffbU : 0xffffU)));
  } else {
    CHECK (T->Succeeded == ((gMode == 2 || gMode >= 10) ? 0xf7U : 0xffU) && T->Aml == 0xf8);
    CHECK (A->Value[4] == 0 && A->Value[5] == mChipMask &&
           W->Value[2] == mChipMask && W->Value[5] == mChipMask);
  }
  CHECK (mTransfers == 0 && mDbCalls == 8 * SC8_KEYS && mLive == 5 && mByName == 0);
  return EFI_SUCCESS;
}

EFI_STATUS TestApis (SC8_PLATFORM *P)
{
  SC8_WIN_INFO *Info;
  SC8_WIN_ACPI *Win;
  UINT32 Mask;
  GET (gNpScWinAcpiUpdateProtocolGuid, Info);
  CHECK (P->Snapshot (NULL) == EFI_INVALID_PARAMETER);
  if (mNeedCallback) {
    GET (gEfiWinAcpiUpdateProtocolGuid, Win);
    CHECK (Win == Info->Published && Win->Revision == 0x10002);
    CHECK (Win->Set (Win, 1, TRUE) == EFI_WRITE_PROTECTED);
    CHECK (Win->Get (Win, NULL) == EFI_INVALID_PARAMETER);
    OK (Win->Get (Win, &Mask));
    CHECK (Mask == mChipMask);
  } else if (gMode == 5) {
    GET (gEfiWinAcpiUpdateProtocolGuid, Win);
    CHECK ((VOID *)Win == mOther && !Info->Published && Info->PublishStatus == EFI_ALREADY_STARTED);
  } else {
    CHECK (ScLocate (&gEfiWinAcpiUpdateProtocolGuid, (VOID **)&Win) == EFI_NOT_FOUND);
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS
CheckDb (VOID)
{
  SC8_CMD_DB *Db;
  SC8_RESOURCE R;
  UINTN KeyNo, J, Before;
  UINT8 A[36];
  GET (gNpScCmdDbProtocolGuid, Db);
  CHECK (Db->Read && Db->Base.Source == 36);
  for (KeyNo = 0; KeyNo < SC8_KEYS; ++KeyNo) {
    UINT32 Len = mEntries[KeyNo][1];
    for (J = 0; J < 32; ++J) {
      SetMem (A, sizeof (A), 0x77);
      OK (Db->Read (mKeys[KeyNo], (UINT8)J, &R, A, sizeof (A)));
      CHECK (R.Length == Len && R.Address == mEntries[KeyNo][0]);
      CHECK (R.Priority == (((0x12345678U >> J) & 1) | (((0xa5a55a5aU >> J) & 1) << 1)));
      CHECK (A[Len] == 0x77 && (!Len || A[Len - 1] == KeyNo + 1));
    }
    if (Len) {
      A[0] = 0xd1;
      CHECK (Db->Read (mKeys[KeyNo], 0, &R, A, Len - 1) == EFI_BUFFER_TOO_SMALL);
      CHECK (A[0] == 0xd1 && R.Length == Len);
    }
  }
  Before = mDbCalls;
  CHECK (Db->Read ("", 0, &R, NULL, 0) == EFI_INVALID_PARAMETER);
  CHECK (Db->Read ("123456789", 0, &R, NULL, 0) == EFI_INVALID_PARAMETER);
  CHECK (Db->Read ("cx.lvl", 32, &R, NULL, 0) == EFI_INVALID_PARAMETER);
  CHECK (Db->Read ("cx.lvl", 1, &R, NULL, 2) == EFI_INVALID_PARAMETER);
  CHECK (mDbCalls == Before);
  CHECK (Db->Read ("none", 0, &R, NULL, 0) == EFI_NOT_FOUND && R.Status == ScStatus (EFI_NOT_FOUND));
  for (mDbFault = 1; mDbFault <= 6; ++mDbFault) {
    EFI_STATUS Expected = (mDbFault == 2 || mDbFault == 3) ? EFI_DEVICE_ERROR : EFI_COMPROMISED_DATA;
    CHECK (Db->Read ("mmcx.lvl", 0, &R, NULL, 0) == Expected);
    CHECK (R.Status == ScStatus (Expected));
  }
  mDbFault = 0;
  mDb.Revision = 0;
  CHECK (Db->Read ("cx.lvl", 0, &R, A, sizeof (A)) == EFI_INCOMPATIBLE_VERSION);
  mDb.Revision = 0x10000;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS
CheckPil (VOID)
{
  SC8_PIL_API *Api;
  SC8_PIL_PROXY *Proxies;
  SC8_NATIVE_PROXY *Proxy;
  EFI_GUID Id;
  SC8_PIL_PAIR Pair;
  UINTN I, Before;
  GET (gNpScPilProtocolGuid, Api);
  GET (gNpScPilProxyProtocolGuid, Proxies);
  for (I = 0; I < 8; ++I) {
    OK (Proxies->Resolve (I, &Id, &Proxy));
    CHECK (CompareGuid (&Id, &mProxyIds[I]) && (VOID *)Proxy == mProxy[I]);
    mProxy[I][0] = 0x20000;
    CHECK (Proxies->Resolve (I, &Id, &Proxy) == EFI_INCOMPATIBLE_VERSION && !Proxy);
    mProxy[I][0] = 0x10000;
  }
  CHECK (Proxies->Resolve (8, &Id, &Proxy) == EFI_INVALID_PARAMETER);
  CHECK (Api->SelectPair (1, 3, FALSE, &Pair) == EFI_INVALID_PARAMETER);
  CHECK (Api->SelectPair (0x24, 0, FALSE, &Pair) == EFI_INVALID_PARAMETER);
  for (mCase = 0; mCase < 2; ++mCase) {
    for (I = 0; I < 2; ++I) {
      OK (Api->SelectPair (I ? 0x12 : 1, 0, FALSE, &Pair));
      CHECK (Pair.Loaded == 3 && !Pair.ByName && Pair.Slot == mCase + 1);
      CHECK (Pair.Item[0].Subsystem == (I ? 0x25U : 0x24U));
      CHECK (Api->SelectPair (I ? 0x12 : 1, 2 - (UINT32)mCase, FALSE, &Pair) == EFI_NO_MAPPING);
      CHECK (!Pair.Loaded && !Pair.Slot && !Pair.Item[0].Start);
    }
  }
  mCase = 2;
  CHECK (Api->SelectPair (1, 0, FALSE, &Pair) == EFI_NO_MAPPING);
  mCase = 3;
  CHECK (Api->SelectPair (1, 0, FALSE, &Pair) == EFI_COMPROMISED_DATA);
  mCase = 4;
  CHECK (Api->SelectPair (1, 0, FALSE, &Pair) == EFI_INCOMPATIBLE_VERSION);
  mCase = 5;
  CHECK (Api->SelectPair (1, 0, FALSE, &Pair) == EFI_NOT_FOUND && !mByName);
  CHECK (Api->SelectPair (1, 0, TRUE, &Pair) == EFI_NOT_READY);
  OK (Api->SelectPair (1, 2, TRUE, &Pair));
  CHECK (Pair.ByName == 3 && !Pair.Loaded && Pair.Slot == 2 &&
         !StrCmp (Pair.Item[0].Partition, L"modem_b") && !StrCmp (Pair.Item[1].Backup, L"modem_a"));
  mCase = 6;
  CHECK (Api->SelectPair (1, 2, TRUE, &Pair) == EFI_NOT_FOUND);
  mCase = 7;
  OK (Api->SelectPair (1, 0, TRUE, &Pair));
  CHECK (Pair.ByName == 2 && Pair.Loaded == 1 && Pair.Slot == 1);
  mCase = 8;
  CHECK (Api->SelectPair (1, 0, FALSE, &Pair) == EFI_COMPROMISED_DATA);
  mCase = 9;
  CHECK (Api->SelectPair (1, 0, FALSE, &Pair) == EFI_NO_MAPPING);
  mCase = 10;
  CHECK (Api->SelectPair (1, 1, FALSE, &Pair) == EFI_NO_MAPPING);
  mCase = 11;
  Before = mByName;
  CHECK (Api->SelectPair (1, 2, TRUE, &Pair) == EFI_DEVICE_ERROR && mByName == Before);
  mCase = 0;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS
CheckBus (VOID)
{
  SC8_I2C_API *I2c;
  SC8_GPI_API *Gpi;
  SC8_SPI_API *Spi;
  SC8_NATIVE_SPI *Sio;
  SC8_NATIVE_GPI *Gio;
  SC8_NATIVE_I2C *Iio;
  SC8_ROUTE Route;
  SC8_VIEW Short = gView;
  SC8_I2C_SLAVE SlaveCfg = {400, 14, 0, 500, 0, 0};
  UINT8 Buffer[18];
  SC8_I2C_DESCRIPTOR Old[2], New[2];
  UINT16 Width, Len, Count;
  UINT32 Done, Status, I, J;
  STATIC CONST UINT32 Uids[] = {5,12,3,4,8};
  STATIC CONST UINT32 Rates[] = {100,400,1000};
  STATIC CONST UINT32 Bases[] = {0xa94000,0xa8c000,0x98c000,0x990000,0x9a0000};
  GET (gNpScI2cProtocolGuid, I2c);
  GET (gNpScSpiProtocolGuid, Spi);
  GET (gNpScGpiProtocolGuid, Gpi);
  Short.Length = 42;
  CHECK (I2c->Resolve (&Short, 12, 400, &Route) == EFI_NO_MAPPING);
  CHECK (Spi->Resolve (&Short, &Route) == EFI_NO_MAPPING);
  CHECK (Gpi->Resolve (&Short, 1, 1, &Route) == EFI_NO_MAPPING);
  CHECK (I2c->Resolve (&gView, 14, 400, &Route) == EFI_NOT_FOUND);
  CHECK (I2c->Resolve (&gView, 12, 401, &Route) == EFI_UNSUPPORTED);
  CHECK (I2c->Resolve (NULL, 12, 400, &Route) == EFI_INVALID_PARAMETER);
  CHECK (Gpi->Resolve (&gView, 0, 1, &Route) == EFI_INVALID_PARAMETER);
  CHECK (Gpi->Resolve (&gView, 1, 5, &Route) == EFI_INVALID_PARAMETER);
  for (I = 1; I <= 2; ++I) {
    for (J = 1; J <= 4; ++J) {
      OK (Gpi->Resolve (&gView, I, J, &Route));
      CHECK (Route.Irq == (I == 1 ? 311U : 620U) + J && Route.Enabled == !!(gMode && gMode < 8));
      CHECK (Route.Base == (I == 1 ? 0xa04000U : 0x804000U) && Route.Length == 0x58000);
    }
  }
  OK (Spi->Resolve (&gView, &Route));
  CHECK (Route.Base == 0xa90000 && !Route.Enabled && Route.Engine == 4);
  CHECK (Spi->Bind (&gView, 4, &Sio) == EFI_ACCESS_DENIED && !Sio);
  CHECK (Spi->Bind (&gView, 3, &Sio) == EFI_NOT_FOUND && !Sio);
  for (I = 0; I < ARRAY_SIZE (Uids); ++I) {
    for (J = 0; J < ARRAY_SIZE (Rates); ++J) {
      OK (I2c->Resolve (&gView, Uids[I], Rates[J], &Route));
      CHECK (Route.Base == Bases[I] && Route.Enabled == !!(I > 1 || (gMode && gMode < 8)));
      CHECK (Route.Timing[1] == 19200 && Route.Timing[2] == Rates[J]);
    }
  }
  if (!gMode) { return EFI_SUCCESS; }
  OK (Spi->Native (&Sio));
  OK (I2c->Native (&Iio));
  CHECK ((VOID *)Sio == mSpi && (VOID *)Iio == mI2c);
  CHECK (Gpi->Native (&Gio) == ((gMode == 2 || gMode >= 10) ? EFI_NOT_FOUND : EFI_SUCCESS));
  if (gMode != 2 && gMode < 10) {
    mGpi[8] = 0;
    CHECK (Gpi->Native (&Gio) == EFI_INCOMPATIBLE_VERSION && !Gio);
    mGpi[8] = (UINTN)Unexpected;
  }
  mSpi[0]++;
  CHECK (Spi->Native (&Sio) == EFI_INCOMPATIBLE_VERSION && !Sio);
  mSpi[0]--;
  mI2c[5] = 0;
  CHECK (I2c->Native (&Iio) == EFI_INCOMPATIBLE_VERSION && !Iio);
  mI2c[5] = (UINTN)Unexpected;
  ZeroMem (Old, sizeof (Old));
  SetMem (Buffer, sizeof (Buffer), 0x6e);
  Old[0].Buffer = Buffer;
  for (Width = 1; Width <= 2; ++Width) {
    for (Len = 1; Len <= 16; ++Len) {
      for (Count = 1; Count <= 2; ++Count) {
        Old[0].Flags = Count == 1 ? 14 : 12;
        Old[0].Length = Count == 1 ? Width + Len : Width;
        Old[1].Buffer = Buffer + Width;
        Old[1].Flags = 11;
        Old[1].Length = Len;
        OK (I2c->Convert (Old, Count, Width, New, 2));
        CHECK (New[0].Flags == (Count == 1 ? 7U : 5U) && New[0].Length == Old[0].Length);
        CHECK (Old[0].Flags == (Count == 1 ? 14U : 12U) && New[0].Buffer == Buffer);
        CHECK (Count == 1 || (New[1].Flags == 11 && New[1].Buffer == Buffer+Width));
        OK (I2c->Transfer (&mI2c, &SlaveCfg, Old, Count, Width, &Done, &Status));
        CHECK (Status == 0 && Done == (UINT32)Width + Len);
      }
    }
  }
  CHECK (mTransfers == 64);
  CHECK (I2c->Convert (Old, 2, 2, New, 1) == EFI_BUFFER_TOO_SMALL);
  Old[1].Command = 1;
  CHECK (I2c->Convert (Old, 2, 2, New, 2) == EFI_INVALID_PARAMETER);
  Old[1].Command = 0;
  Old[0].Flags = 5;
  CHECK (I2c->Transfer (&mI2c, &SlaveCfg, Old, 2, 2, &Done, &Status) == EFI_UNSUPPORTED);
  Old[0].Flags = 12;
  SlaveCfg.Mode = 1;
  CHECK (I2c->Transfer (&mI2c, &SlaveCfg, Old, 2, 2, &Done, &Status) == EFI_UNSUPPORTED);
  SlaveCfg.Mode = 0;
  CHECK (mTransfers == 64 && Done == 0 && Status == MAX_UINT32);
  mTransferFault = 1;
  CHECK (I2c->Transfer (&mI2c, &SlaveCfg, Old, 2, 2, &Done, &Status) == EFI_DEVICE_ERROR && Status == 1);
  mTransferFault = 2;
  CHECK (I2c->Transfer (&mI2c, &SlaveCfg, Old, 2, 2, &Done, &Status) == EFI_BAD_BUFFER_SIZE && Done == 17);
  mTransferFault = 0;
  CHECK (mTransfers == 66);
  return EFI_SUCCESS;
}

EFI_STATUS TestAdverse (SC8_PLATFORM *P)
{
  SC8_TABLE_DATA Table;
  UINT8 Bytes[12];
  VOID *A = &Bytes[1];
  OK (CheckBus ());
  if (gMode) {
    OK (CheckDb ());
    OK (CheckPil ());
  }
  if (mSet) {
    SetMem (Bytes, sizeof (Bytes), 0xda);
    CHECK (mSet (&A, 10) == EFI_UNSUPPORTED && mGet (A, 10, TRUE) == EFI_UNSUPPORTED);
    CopyMem (A, "\010DPBM\014", 6);
    CHECK (mSet (&A, 9) == EFI_UNSUPPORTED && mSet (&A, 11) == EFI_UNSUPPORTED);
    CHECK (mSet (&A, 10) == EFI_ALREADY_STARTED);
    CHECK (ReadUnaligned32 ((UINT32 *)(Bytes + 7)) == 0xdadadada);
    WriteUnaligned32 ((UINT32 *)(Bytes + 7), MAX_UINT32);
    OK (mSet (&A, 10));
    CHECK (ReadUnaligned32 ((UINT32 *)(Bytes + 7)) == mChipMask);
    CHECK (Bytes[0] == 0xda && Bytes[11] == 0xda);
  }
  OK (P->Snapshot (&Table));
  CHECK (Table.Phase == 3 && Table.Started == 255 && !CalculateSum8 ((UINT8 *)&Table, sizeof (Table)));
  return EFI_SUCCESS;
}
