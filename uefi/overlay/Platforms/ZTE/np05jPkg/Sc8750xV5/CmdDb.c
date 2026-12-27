// SPDX-License-Identifier: BSD-2-Clause-Patent
// S036 API behavior, V039 as the sole board reader. Neither target nor donor
// scratch registers are dereferenced by this module.
#include "Sc8CmdDb.h"

STATIC EFI_GUID mDbGuid = { 0x1c34f691, 0xd33d, 0x4e14, { 0xb8,0xf8,0x32,0xc6,0xc0,0x29,0xe9,0x5b } };
STATIC CONST CHAR8 *CONST mKeys[SC8_KEYS] = {
  "cx.lvl", "mx.lvl", "mmcx.lvl", "gfx.lvl", "xo.lvl", "MC0",
  "SH0", "MM0", "MM1", "QUP0", "QUP1", "QUP2",
  "vrm.mmcx", "mmcx.tmr", "mmcx.mol", "ddr.lvl"
};

STATIC EFI_STATUS
QueryChecked (SC8_NATIVE_DB *Db, CONST CHAR8 *Key, UINT8 Driver,
              SC8_RESOURCE *R, UINT8 *Aux, UINTN Capacity)
{
  SC8_DB_INPUT Q;
  SC8_DB_OUTPUT A;
  UINT8 Copy[128], Direct[128], Size;
  UINT32 Err, P, ById, ByAddr, Address, Length, Slave;
  UINT16 Version;
  UINTN N;
  EFI_STATUS Status;

  if (!Key || !R || Driver >= 32 || (!Aux && Capacity != 0)) {
    return EFI_INVALID_PARAMETER;
  }
  for (N = 0; N < 9 && Key[N] != 0; ++N) { }
  if (N == 0 || N > 8) {
    return EFI_INVALID_PARAMETER;
  }
  ZeroMem (R, sizeof (*R));
  ZeroMem (&Q, sizeof (Q));
  ZeroMem (&A, sizeof (A));
  CopyMem (Q.Id, Key, N);
  CopyMem (R->Key, Key, N);
  Err = MAX_UINT32;
  SetMem (Direct, sizeof (Direct), 0x55);
  SetMem (Copy, sizeof (Copy), 0xaa);
  A.Length = sizeof (Direct);
  Status = Db->Query (Db, &Q, &A, Direct, &Err);
  if (Status != EFI_SUCCESS) {
    return Status;
  }
  if (Err != 0) {
    return Err == 3 ? EFI_NOT_FOUND : EFI_DEVICE_ERROR;
  }
  if (A.Length > sizeof (Direct) || CompareMem (A.Id, Q.Id, sizeof (Q.Id)) != 0) {
    return EFI_COMPROMISED_DATA;
  }

  Address = Length = ById = ByAddr = Slave = MAX_UINT32;
  Version = MAX_UINT16;
  Err = MAX_UINT32;
  Size = (UINT8)sizeof (Copy);
  if (Db->Address (Db, Key, &Address) != EFI_SUCCESS || Address != A.Address ||
      Db->PriorityByAddress (Db, Address, Driver, &ByAddr) != EFI_SUCCESS ||
      Db->PriorityById (Db, Key, Driver, &ById) != EFI_SUCCESS ||
      Db->Version (Db, Key, &Version) != EFI_SUCCESS ||
      Db->Length (Db, Key, &Length) != EFI_SUCCESS ||
      Db->Aux (Db, Key, &Size, Copy, &Err) != EFI_SUCCESS ||
      Db->Slave (Db, Key, &Slave) != EFI_SUCCESS) {
    return EFI_DEVICE_ERROR;
  }
  P = ((A.Priority[0] >> Driver) & 1U) | (((A.Priority[1] >> Driver) & 1U) << 1);
  // Both S036 and V039 leave the IN OUT capacity unchanged on a zero-byte entry.
  // Zero is valid for data-only .mol records. Never use it to issue a vote.
  if ((!Address && (!Length || N < 5 || CompareMem (Q.Id + N - 4, ".mol", 4))) ||
      Length > sizeof (Direct) || ById != P || ByAddr != P || Version != A.Version ||
      (Length ? (Length != A.Length) : (A.Length != 0 && A.Length != sizeof (Direct))) ||
      Err != 0 || Slave != ((Address >> 16) & 0xfU) ||
      (Length ? (Size != Length) : (Size != 0 && Size != sizeof (Copy))) ||
      CompareMem (Copy, Direct, Length) != 0) {
    return EFI_COMPROMISED_DATA;
  }
  R->Address = Address;
  R->Priority = P;
  R->Length = (UINT8)Length;
  R->Version = Version;
  R->Slave = (UINT8)Slave;
  if (Length && Aux) {
    if (Capacity < Length) {
      return EFI_BUFFER_TOO_SMALL;
    }
    CopyMem (Aux, Copy, Length);
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
ReadResource (CONST CHAR8 *Key, UINT8 Driver, SC8_RESOURCE *Result, UINT8 *Aux, UINTN Capacity)
{
  SC8_NATIVE_DB *Db;
  EFI_STATUS Status;
  if (!Result || Driver > 31 || !Key || (!Aux && Capacity)) {
    return EFI_INVALID_PARAMETER;
  }
  ZeroMem (Result, sizeof (*Result));
  Status = ScLocate (&mDbGuid, (VOID **)&Db);
  if (Status == EFI_SUCCESS) {
    Status = ScVector (Db, 0x10000, 8) ?
             QueryChecked (Db, Key, Driver, Result, Aux, Capacity) : EFI_INCOMPATIBLE_VERSION;
  }
  Result->Status = ScStatus (Status);
  return Status;
}

STATIC EFI_STATUS EFIAPI
Collect (CONST SC8_VIEW *View, SC8_TABLE_DATA *Table)
{
  SC8_NATIVE_DB *Db;
  SC8_RECORD *R = &Table->Record[SC8_CMD];
  UINTN I;
  EFI_STATUS S, Last = EFI_SUCCESS;
  S = ScLocate (&mDbGuid, (VOID **)&Db);
  if (S != EFI_SUCCESS) {
    return S;
  }
  R->NativeRevision = (UINT32)Db->Revision;
  if (!ScVector (Db, 0x10000, 8)) {
    return EFI_INCOMPATIBLE_VERSION;
  }
  R->Flags |= SC8_NATIVE_ABI;
  for (I = 0; I < SC8_KEYS; ++I) {
    S = QueryChecked (Db, mKeys[I], 0, &Table->Resource[I], NULL, 0);
    Table->Resource[I].Status = ScStatus (S);
    if (S == EFI_SUCCESS) {
      R->Flags |= SC8_NATIVE_READ;
      R->Value[0] |= 1U << I;
      R->Value[1]++;
      if (!Table->Resource[I].Address) { R->Value[3] |= 1U << I; }
    } else {
      R->Value[2] |= 1U << I;
      R->Flags |= SC8_PARTIAL;
      Last = S;
    }
  }
  return Last;
}

STATIC SC8_CMD_DB mApi = { { SC8_REVISION, 36, Collect }, ReadResource };

EFI_STATUS EFIAPI
ScCmdDbEntry (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System)
{
  return ScInstall (Image, &gNpScCmdDbProtocolGuid, &mApi);
}
