// SPDX-License-Identifier: BSD-2-Clause-Patent
// S074 5-slot interface plus actual NP05J controller and timing contracts.
// ACPI UID, SE, and firmware i2c_instance are different namespaces.
#include "Sc8Bus.h"

STATIC EFI_GUID mI2cGuid = { 0xb27ae8b1,0x3e10,0x4d07,{0xab,0x5c,0xeb,0x9a,0x6d,0xc6,0xfa,0x8f} };
typedef struct {
  CONST CHAR8 *Name;
  UINT32 Uid, Base, Irq, Engine;
  BOOLEAN Hub;
} I2C_PORT;
STATIC CONST I2C_PORT mPorts[] = {
  { "I2C5", 5,  0xa94000, 390, 5, FALSE },
  { "I2CS", 12, 0xa8c000, 388, 3, FALSE },
  { "I2C3", 3,  0x98c000, 499, 3, TRUE },
  { "I2C4", 4,  0x990000, 500, 4, TRUE },
  { "I2C8", 8,  0x9a0000, 504, 8, TRUE }
};

STATIC EFI_STATUS EFIAPI
Native (SC8_NATIVE_I2C **Io)
{
  EFI_STATUS S;
  if (!Io) { return EFI_INVALID_PARAMETER; }
  S = ScLocate (&mI2cGuid, (VOID **)Io);
  if (S == EFI_SUCCESS && !ScVector (*Io, 0x10000, 5)) {
    *Io = NULL;
    return EFI_INCOMPATIBLE_VERSION;
  }
  return S;
}

// Decode the fixed Package(4) of Package(7) DSDT clock rows. The last row
// must be a terminator. Recognize only the clock plans validated on this board.
STATIC EFI_STATUS
Timing (CONST SC8_VIEW *V, UINTN Pos, UINT32 Khz, UINT32 *Out)
{
  CONST UINT8 *P, *End, *Next;
  UINTN I, J;
  UINT32 X;
  BOOLEAN Found = FALSE;
  STATIC CONST UINT32 Expected[4][7] = {
    { 0, 19200, 100,  7, 26, 10, 11 },
    { 0, 19200, 400,  2, 24,  5, 12 },
    { 0, 19200, 1000, 1, 18,  3,  9 },
    { 0, 0, 0, 0, 0, 0, 0 }
  };
  if (!ScBytes (V, Pos, "\010CLKD\022\101\004\004", 9) || V->Length - Pos < 71) {
    return EFI_UNSUPPORTED;
  }
  P = V->Dsdt + Pos + 9;
  End = V->Dsdt + Pos + 71;
  for (I = 0; I < 4; ++I) {
    if (End - P < 3 || P[0] != 0x12 || P[2] != 7 ||
        P[1] < 9 || P[1] > End - P - 1) { return EFI_COMPROMISED_DATA; }
    Next = P + 1 + P[1];
    P += 3;
    for (J = 0; J < 7; ++J) {
      if (P >= Next) { return EFI_COMPROMISED_DATA; }
      X = *P++;
      if (X == 0x0a && P < Next) {
        X = *P++;
      } else if (X == 0x0b && Next - P >= 2) {
        X = ReadUnaligned16 ((CONST UINT16 *)P);
        P += 2;
      } else if (X > 1) {
        return EFI_COMPROMISED_DATA;
      }
      if (X != Expected[I][J]) { return EFI_NO_MAPPING; }
    }
    if (P != Next) { return EFI_COMPROMISED_DATA; }
    if (Khz && Khz == Expected[I][2]) {
      CopyMem (Out, Expected[I], sizeof (Expected[I]));
      Found = TRUE;
    }
  }
  return (Found && P == End) ? EFI_SUCCESS : EFI_UNSUPPORTED;
}

STATIC EFI_STATUS EFIAPI
Resolve (CONST SC8_VIEW *V, UINT32 Uid, UINT32 Khz, SC8_ROUTE *Out)
{
  CONST I2C_PORT *Port = NULL;
  SC8_GPI_API *Gpi;
  SC8_ROUTE GpiRoute, Candidate;
  EFI_STATUS S;
  UINTN I, NameAt, DevEnd, CrsAt;
  if (!V || !Out || !Khz) { return EFI_INVALID_PARAMETER; }
  ZeroMem (Out, sizeof (*Out));
  ZeroMem (&Candidate, sizeof (Candidate));
  for (I = 0; I < ARRAY_SIZE (mPorts); ++I) {
    if (mPorts[I].Uid == Uid) { Port = &mPorts[I]; break; }
  }
  if (!Port) { return EFI_NOT_FOUND; }
  if (!ScFindDevice (V, Port->Name, "QCOM0F10", &NameAt, &DevEnd) ||
      !ScBytes (V, NameAt + 19, "\010_UID\012", 6) ||
      NameAt + 25 >= DevEnd || V->Dsdt[NameAt + 25] != Uid ||
      !ScFindCrsRegion (V, NameAt, DevEnd, Port->Base, 0x4000, Port->Irq, 1, 23, &CrsAt) ||
      CrsAt + 23 + 71 > DevEnd) {
    return EFI_NO_MAPPING;
  }
  S = Timing (V, CrsAt + 23, Khz, Candidate.Timing);
  if (S != EFI_SUCCESS) { return S; }
  if (Port->Hub) {
    if (CrsAt < NameAt + 17 || !ScBytes (V, CrsAt - 17, "_STA\000\244\012\017", 8)) { return EFI_NO_MAPPING; }
    Candidate.Enabled = TRUE;
  } else {
    if (CrsAt < NameAt + 25 || !ScBytes (V, CrsAt - 25, "GPI1\024\013_STA\000\244GPST", 16)) {
      return EFI_NO_MAPPING;
    }
    S = ScLocate (&gNpScGpiProtocolGuid, (VOID **)&Gpi);
    if (S != EFI_SUCCESS) { return S; }
    if (Gpi->Base.Revision != SC8_REVISION || Gpi->Base.Source != 73 || !Gpi->Resolve) {
      return EFI_INCOMPATIBLE_VERSION;
    }
    // Query wrapper status. Slot 1 is not assigned to this SE by this query.
    S = Gpi->Resolve (V, 1, 1, &GpiRoute);
    if (S != EFI_SUCCESS) { return S; }
    Candidate.Enabled = GpiRoute.Enabled;
    Candidate.Wrapper = 1;
  }
  Candidate.Base = Port->Base;
  Candidate.Length = 0x4000;
  Candidate.Irq = Port->Irq;
  Candidate.Uid = Uid;
  Candidate.Engine = Port->Engine;
  Candidate.Hub = Port->Hub;
  CopyMem (Out, &Candidate, sizeof (*Out));
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
Convert (CONST SC8_I2C_DESCRIPTOR *In, UINT16 Count, UINT16 Width,
         SC8_I2C_DESCRIPTOR *Out, UINT16 Capacity)
{
  SC8_I2C_DESCRIPTOR Tmp[2];
  UINTN I;
  if (!In || !Out || (Count != 1 && Count != 2) || (Width != 1 && Width != 2)) {
    return EFI_INVALID_PARAMETER;
  }
  if (Capacity < Count) { return EFI_BUFFER_TOO_SMALL; }
  ZeroMem (Tmp, sizeof (Tmp));
  for (I = 0; I < Count; ++I) {
    if (!In[I].Buffer || !In[I].Length || In[I].Command) { return EFI_INVALID_PARAMETER; }
    Tmp[I].Buffer = In[I].Buffer;
    Tmp[I].Length = In[I].Length;
  }
  if (Count == 1) {
    if (In[0].Flags != 0x0e || In[0].Length <= Width || In[0].Length - Width > 16) {
      return EFI_UNSUPPORTED;
    }
    Tmp[0].Flags = 0x07;
  } else {
    if (In[0].Flags != 0x0c || In[0].Length != Width ||
        In[1].Flags != 0x0b || In[1].Length > 16) {
      return EFI_UNSUPPORTED;
    }
    Tmp[0].Flags = 0x05;
    Tmp[1].Flags = 0x0b;
  }
  CopyMem (Out, Tmp, Count * sizeof (*Tmp));
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
Transfer (VOID *Handle, SC8_I2C_SLAVE *Slave, CONST SC8_I2C_DESCRIPTOR *In,
          UINT16 Count, UINT16 Width, UINT32 *Done, UINT32 *BusStatus)
{
  SC8_I2C_DESCRIPTOR D[2];
  SC8_NATIVE_I2C *Io;
  UINT32 Expected;
  EFI_STATUS S;
  if (!Handle || !Slave || !Done || !BusStatus || Done == BusStatus) { return EFI_INVALID_PARAMETER; }
  *Done = 0;
  *BusStatus = MAX_UINT32;
  // Standard 7-bit I2C only. Do not reinterpret I3C or vendor command cycles.
  if (Slave->Mode || Slave->Address < 8 || Slave->Address > 0x77 ||
      (Slave->FrequencyKhz != 100 && Slave->FrequencyKhz != 400 && Slave->FrequencyKhz != 1000) ||
      Slave->Config1 || Slave->Config2) { return EFI_UNSUPPORTED; }
  S = Convert (In, Count, Width, D, 2);
  if (S != EFI_SUCCESS) { return S; }
  S = Native (&Io);
  if (S != EFI_SUCCESS) { return S; }
  Expected = D[0].Length + (Count == 2 ? D[1].Length : 0U);
  *BusStatus = Io->Transfer (Handle, Slave, D, Count, NULL, NULL, 0, Done);
  if (*BusStatus != 0) { return EFI_DEVICE_ERROR; }
  return *Done == Expected ? EFI_SUCCESS : EFI_BAD_BUFFER_SIZE;
}

STATIC EFI_STATUS EFIAPI
Dma (CONST SC8_VIEW *View, UINT32 Uid, CONST SC8_I2C_SLAVE *Slave,
     CONST SC8_I2C_DESCRIPTOR *In, UINT16 Count, UINT16 Width, SC_DMA_RESULT *Result)
{
  SC8_ROUTE Route;
  SC8_I2C_DESCRIPTOR D[2];
  SC_DMA_REQUEST Q;
  EFI_STATUS S;
  if (!Result) { return EFI_INVALID_PARAMETER; }
  ZeroMem (Result, sizeof (*Result));
  Result->Stage = DmaValidate;
  if (!Slave || Slave->Mode || Slave->Config1 || Slave->Config2 || Slave->StretchUs ||
      (Uid != 5 && Uid != 12)) { return EFI_UNSUPPORTED; }
  S = Resolve (View, Uid, Slave->FrequencyKhz, &Route);
  if (S != EFI_SUCCESS) { return S; }
  if (Route.Hub || Route.Wrapper != 1) { return EFI_UNSUPPORTED; }
  S = Convert (In, Count, Width, D, 2);
  if (S != EFI_SUCCESS) { return S; }
  ZeroMem (&Q, sizeof (Q));
  Q.Operation = SC_DMA_I2C;
  Q.Port = Uid;
  Q.Address = Slave->Address;
  Q.Frequency = Slave->FrequencyKhz;
  Q.Tx = D[0].Buffer;
  Q.TxLength = D[0].Length;
  if (Count == 2) { Q.Rx = D[1].Buffer; Q.RxLength = D[1].Length; }
  // Do not replay the operation through V029 when a DMA request fails.
  return ScDmaRequest (View, &Q, Result);
}

// Verify both encodings on this boot, without touching any controller.
STATIC UINT32
ConversionCheck (VOID)
{
  UINT8 Data[18];
  UINT32 Bits = 0;
  UINT16 Width;
  SC8_I2C_DESCRIPTOR Src[2], Dst[2];
  ZeroMem (Data, sizeof (Data));
  ZeroMem (Src, sizeof (Src));
  Src[0].Buffer = Data;
  for (Width = 1; Width <= 2; ++Width) {
    Src[0].Length = Width;
    Src[0].Flags = 0x0c;
    Src[1].Buffer = Data + Width;
    Src[1].Length = 16;
    Src[1].Flags = 0x0b;
    if (Convert (Src, 2, Width, Dst, 2) == EFI_SUCCESS && Dst[0].Flags == 5 &&
        Dst[1].Flags == 11 && Dst[0].Buffer == Data && Dst[1].Buffer == Data + Width) {
      Bits |= 1U << (Width - 1);
    }
    Src[0].Length = Width + 1;
    Src[0].Flags = 0x0e;
    if (Convert (Src, 1, Width, Dst, 2) == EFI_SUCCESS && Dst[0].Flags == 7 &&
        Dst[0].Length == Width + 1U) { Bits |= 1U << (Width + 1); }
  }
  return Bits;
}

STATIC EFI_STATUS EFIAPI
Collect (CONST SC8_VIEW *View, SC8_TABLE_DATA *Table)
{
  SC8_RECORD *R = &Table->Record[SC8_I2C];
  SC8_NATIVE_I2C *Io;
  SC8_ROUTE Route;
  EFI_STATUS S = Native (&Io), T;
  UINTN I, J;
  STATIC CONST UINT32 Rates[] = { 100, 400, 1000 };
  R->Value[0] = ScStatus (S);
  R->Value[4] = ConversionCheck ();
  if (R->Value[4] != 15) { return EFI_DEVICE_ERROR; }
  R->Flags |= SC8_DEFERRED;
  if (S == EFI_SUCCESS) {
    R->NativeRevision = (UINT32)Io->Revision;
    R->Flags |= SC8_NATIVE_ABI;
  }
  for (I = 0; I < ARRAY_SIZE (mPorts); ++I) {
    for (J = 0; J < ARRAY_SIZE (Rates); ++J) {
      T = Resolve (View, mPorts[I].Uid, Rates[J], &Route);
      if (T != EFI_SUCCESS) { R->Value[I + 5] = ScStatus (T); break; }
      R->Value[1] |= 1U << (I * 3 + J);
      if (Route.Enabled) { R->Value[2] |= 1U << I; }
      if (Route.Hub) { R->Value[3] |= 1U << I; }
    }
  }
  if (R->Value[1] != 0x7fffU) { return EFI_NO_MAPPING; }
  R->Flags |= SC8_AML_MATCH;
  if (Table->Phase == 2 && Table->Record[SC8_GPI].Value[9] == SC_DMA_MARK) {
    // This is the shared transport probe, not an I2C device ACK.
    R->Value[10] = Table->Record[SC8_GPI].Value[10];
    R->Value[11] = Table->Record[SC8_GPI].Status;
  }
  return S;
}

STATIC SC8_I2C_API mApi = { { SC8_REVISION, 74, Collect }, Resolve, Native, Convert, Transfer, Dma };

EFI_STATUS EFIAPI
ScI2cEntry (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System)
{
  return ScInstall (Image, &gNpScI2cProtocolGuid, &mApi);
}
