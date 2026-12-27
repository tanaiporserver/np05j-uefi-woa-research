// SPDX-License-Identifier: BSD-2-Clause-Patent
// S144's trailing eight pointer-sized values have no verified SPI prototypes.
// Only the V059 open/transfer/close interface is exposed to firmware clients.
#include "Sc8Bus.h"
STATIC EFI_GUID mSpiGuid = { 0x4c7ffd28,0x6a06,0x4425,{0x9e,0xe2,0x67,0x6e,0xbc,0x08,0x96,0x83} };

STATIC EFI_STATUS EFIAPI
Native (SC8_NATIVE_SPI **Io)
{
  EFI_STATUS S;
  if (!Io) { return EFI_INVALID_PARAMETER; }
  S = ScLocate (&mSpiGuid, (VOID **)Io);
  if (S == EFI_SUCCESS && !ScVector (*Io, 0x10000, 3)) {
    *Io = NULL;
    return EFI_INCOMPATIBLE_VERSION;
  }
  return S;
}

STATIC EFI_STATUS EFIAPI
Resolve (CONST SC8_VIEW *V, SC8_ROUTE *Route)
{
  UINTN SpiName, SpiEnd, TpName, TpEnd, TpCrs;
  if (!V || !Route) { return EFI_INVALID_PARAMETER; }
  ZeroMem (Route, sizeof (*Route));
  if (!ScFindDevice (V, "SPI4", "QCOM0F0E", &SpiName, &SpiEnd) ||
      SpiName + 35 > SpiEnd ||
      !ScBytes (V, SpiName + 19, "\010_UID\012\004\024\010_STA\000\244\000", 16) ||
      !ScFindDevice (V, "TP00", "SYNA8874", &TpName, &TpEnd) ||
      !ScFindCrsRegion (V, TpName, TpEnd, 0xa90000, 0x4000, 389, 1, 58, &TpCrs) ||
      TpCrs < TpName + 17 || TpCrs + 58 > TpEnd ||
      !ScBytes (V, TpCrs - 17, "_STA\000\244\012\017", 8) ||
      !ScBytes (V, TpCrs + 21, "\214\040\000", 3) ||
      !ScBytes (V, TpCrs + 44, "\242\000\\_SB.GIO0\000", 12)) {
    return EFI_NO_MAPPING;
  }
  Route->Base = 0xa90000;
  Route->Length = 0x4000;
  Route->Irq = 389;
  Route->Wrapper = 1;
  Route->Engine = 4;
  Route->Uid = 4;
  Route->Enabled = FALSE;  // TP00 owns this region. SPI4._STA is Zero.
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
Prepare (CONST SC8_SPI_DEVICE *Device, SC8_SPI_PLAN *Plan)
{
  if (!Plan || !Device) { return EFI_INVALID_PARAMETER; }
  ZeroMem (Plan, sizeof (*Plan));
  if (!Device->MaxHz || Device->MinHz > Device->MaxHz || Device->ClockPolarity > 1 ||
      Device->ShiftMode > 1 || Device->CsPolarity > 1 || Device->CsMode > 1 ||
      Device->SlaveNumber > 3 || Device->Bits < 4 || Device->Bits > 32 ||
      Device->Loopback > 1) { return EFI_INVALID_PARAMETER; }
  // The two constructors drop these fields, or narrow them to one byte.
  // Refuse settings that cannot be represented by this common subset.
  if (Device->ClockMode || Device->CoreMode != 1 || Device->DeassertNs > 255 ||
      Device->HighSpeed || Device->MinHz) { return EFI_UNSUPPORTED; }
  Plan->Mode = (Device->ClockPolarity << 1) | Device->ShiftMode;
  Plan->CsPolarity = Device->CsPolarity;
  Plan->Bits = (UINT8)Device->Bits;
  Plan->Slave = (UINT8)Device->SlaveNumber;
  Plan->Hertz = Device->MaxHz;
  Plan->Deassert = (UINT8)Device->DeassertNs;
  Plan->Loopback = (UINT8)Device->Loopback;
  Plan->KeepCs = (UINT8)Device->CsMode;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
Bind (CONST SC8_VIEW *View, UINT32 Uid, SC8_NATIVE_SPI **Io)
{
  SC8_ROUTE Route;
  EFI_STATUS S;
  if (!Io) { return EFI_INVALID_PARAMETER; }
  *Io = NULL;
  if (Uid != 4) { return EFI_NOT_FOUND; }
  S = Resolve (View, &Route);
  if (S != EFI_SUCCESS) { return S; }
  if (!Route.Enabled) { return EFI_ACCESS_DENIED; }
  return Native (Io);
}

STATIC EFI_STATUS EFIAPI
Dma (CONST SC8_VIEW *View, UINT32 Instance, CONST SC8_SPI_DEVICE *Device,
     CONST UINT8 *Tx, UINT32 TxBytes, UINT8 *Rx, UINT32 RxBytes, SC_DMA_RESULT *Result)
{
  SC_DMA_REQUEST Q;
  SC8_SPI_PLAN Plan;
  SC8_ROUTE Touch;
  EFI_STATUS S;
  if (!Result) { return EFI_INVALID_PARAMETER; }
  ZeroMem (Result, sizeof (*Result));
  Result->Stage = DmaValidate;
  S = Resolve (View, &Touch);
  if (S != EFI_SUCCESS) { return S; }
  if (Instance != SC_DMA_SPI_INSTANCE) { return EFI_ACCESS_DENIED; }
  S = Prepare (Device, &Plan);
  if (S != EFI_SUCCESS) { return S; }
  if (Plan.Bits != 8 || Plan.KeepCs || Plan.Deassert || Plan.CsPolarity) {
    return EFI_UNSUPPORTED;
  }
  ZeroMem (&Q, sizeof (Q));
  Q.Operation = SC_DMA_SPI;
  Q.Port = Instance;
  Q.Address = Plan.Slave;
  Q.Mode = Plan.Mode;
  Q.Loopback = Plan.Loopback;
  Q.Frequency = Plan.Hertz;
  Q.Tx = Tx;
  Q.TxLength = TxBytes;
  Q.Rx = Rx;
  Q.RxLength = RxBytes;
  return ScDmaRequest (View, &Q, Result);
}

STATIC VOID
Probe (CONST SC8_VIEW *View, SC8_RECORD *R)
{
  STATIC BOOLEAN Attempted;
  STATIC SC_DMA_RESULT Last;
  STATIC EFI_STATUS Status;
  SC_DMA_REQUEST Q;
  UINT8 Tx[32], Rx[32];
  UINT32 I;
  if (!Attempted) {
    Attempted = TRUE;
    ZeroMem (&Q, sizeof (Q));
    for (I = 0; I < sizeof (Tx); ++I) { Tx[I] = (UINT8)(0x5dU + I * 0x3bU); }
    Q.Operation = SC_DMA_SPI_TEST;
    Q.Port = SC_DMA_SPI_INSTANCE;
    Q.Frequency = 1000000U;
    Q.Loopback = 1;
    Q.Tx = Tx; Q.TxLength = sizeof (Tx);
    Q.Rx = Rx; Q.RxLength = sizeof (Rx);
    Status = ScDmaRequest (View, &Q, &Last);
  }
  R->Value[8] = ScStatus (Status);
  R->Value[9] = ScDmaPack (&Last);
  R->Value[10] = Last.Detail;
  R->Value[11] = (Last.RxDone << 16) | Last.TxDone;
  if (Status == EFI_SUCCESS && (Last.Flags & DM_LOOP_OK)) {
    R->Flags &= ~SC8_DEFERRED;
    R->Flags |= SC8_FROM_BOARD;
  } else { R->Flags |= SC8_PARTIAL; }
}

STATIC UINT32
CheckModes (VOID)
{
  UINT32 M, Bits = 0;
  SC8_SPI_DEVICE D;
  SC8_SPI_PLAN P;
  ZeroMem (&D, sizeof (D));
  D.CoreMode = 1;
  D.Bits = 8;
  D.MaxHz = 1000000;
  for (M = 0; M < 16; ++M) {
    D.ClockPolarity = (M >> 1) & 1;
    D.ShiftMode = M & 1;
    D.SlaveNumber = M >> 2;
    if (Prepare (&D, &P) == EFI_SUCCESS && P.Mode == (M & 3) && P.Slave == D.SlaveNumber &&
        P.Bits == 8 && P.Hertz == D.MaxHz) { Bits |= 1U << M; }
  }
  return Bits;
}

STATIC EFI_STATUS EFIAPI
Collect (CONST SC8_VIEW *View, SC8_TABLE_DATA *Table)
{
  SC8_RECORD *R = &Table->Record[SC8_SPI];
  SC8_ROUTE Route;
  SC8_NATIVE_SPI *Io;
  EFI_STATUS NativeStatus = Native (&Io);
  EFI_STATUS S = Resolve (View, &Route);
  R->Value[0] = ScStatus (NativeStatus);
  R->Flags |= SC8_DEFERRED;
  if (NativeStatus == EFI_SUCCESS) {
    R->NativeRevision = (UINT32)Io->Revision;
    R->Flags |= SC8_NATIVE_ABI;
    R->Value[1] = 3;
  }
  if (S != EFI_SUCCESS) {
    R->Flags |= SC8_CONFLICT;
    return S;
  }
  R->Flags |= SC8_AML_MATCH;
  R->Value[2] = Route.Base;
  R->Value[3] = Route.Irq;
  R->Value[4] = 162;
  R->Value[5] = Route.Enabled;
  R->Value[6] = CheckModes ();
  S = Bind (View, Route.Uid, &Io);
  R->Value[7] = ScStatus (S);
  if (R->Value[6] != 0xffff || S != EFI_ACCESS_DENIED || Io) {
    R->Flags |= SC8_CONFLICT;
    return EFI_DEVICE_ERROR;
  }
  if (Table->Phase == 2 && Table->Record[SC8_GPI].Value[9] == SC_DMA_MARK) {
    Probe (View, R);
  }
  return NativeStatus;
}

STATIC SC8_SPI_API mApi = { { SC8_REVISION, 144, Collect }, Resolve, Native, Prepare, Bind, Dma };

EFI_STATUS EFIAPI
ScSpiEntry (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System)
{
  return ScInstall (Image, &gNpScSpiProtocolGuid, &mApi);
}
