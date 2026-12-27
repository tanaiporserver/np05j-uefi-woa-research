// SPDX-License-Identifier: BSD-2-Clause-Patent
// NP05J-specific polling GPI service for SC8. Native v5 providers retain
// their GUIDs and their FIFO callers. No interrupt registration or runtime DMA.
#include "Sc8DmaInternal.h"
#include <Guid/EventGroup.h>

STATIC EFI_GUID mChip = { 0xb0760469,0x970c,0x487a,{0xa4,0xb5,0x28,0xdb,0x7b,0x45,0xce,0xf1} };
STATIC EFI_GUID mClock = { 0x241afae6,0x885f,0x4f6c,{0xa7,0xea,0xc2,0x8e,0xab,0x79,0xc3,0xe5} };
typedef struct _DM_CHIP DM_CHIP;
struct _DM_CHIP {
  UINT64 Revision;
  VOID *Version, *Raw;
  EFI_STATUS (EFIAPI *Id)(DM_CHIP *, UINT32 *);
};
STATIC SC8_GPI_API *mRoutes;
STATIC EFI_EVENT mExit;
STATIC BOOLEAN mInUse, mClosed, mQuarantined;
STATIC CONST CHAR8 *CONST mNames[2][4] = {
  { "gcc_qupv3_wrap1_core_clk", "gcc_qupv3_wrap1_core_2x_clk",
    "gcc_qupv3_wrap_1_m_ahb_clk", "gcc_qupv3_wrap_1_s_ahb_clk" },
  { "gcc_qupv3_wrap2_core_clk", "gcc_qupv3_wrap2_core_2x_clk",
    "gcc_qupv3_wrap_2_m_ahb_clk", "gcc_qupv3_wrap_2_s_ahb_clk" }
};

STATIC BOOLEAN
BoardPeripheral (CONST SC8_VIEW *V, CONST SC_DMA_REQUEST *Q)
{
  // Both AML GenericSerialBus consumers specify 7-bit mode and 400 kHz.
  STATIC CONST UINT8 Prefix[] = {
    0x8e,0x19,0,2,0,1,2,0,0,1,6,0,0x80,0x1a,6,0
  };
  CONST CHAR8 *Target = Q->Port == 5 ? "\\_SB.I2C5" : "\\_SB.I2CS";
  UINTN Cursor = 0, At = 0;
  if (!V || !V->Dsdt || V->Length < 28) {
    return FALSE;
  }
  while (ScFindBytes (V, Cursor, V->Length, Prefix, sizeof (Prefix), &At)) {
    if (At + 28 <= V->Length &&
        ReadUnaligned16 ((CONST UINT16 *)(V->Dsdt + At + 16)) == Q->Address &&
        ScBytes (V, At + 18, Target, 10)) {
      return TRUE;
    }
    Cursor = At + 1;
  }
  return FALSE;
}

STATIC EFI_STATUS
Validate (DM_CONTEXT *C, CONST SC8_VIEW *V)
{
  SC_DMA_REQUEST *Q = &C->Q;
  SC8_NATIVE_GPI *Existing;
  SC8_ROUTE Route;
  DM_CHIP *Chip;
  EFI_STATUS S;
  UINT32 Id = 0;
  C->R->Stage = DmaValidate;
  if (!V || !V->Dsdt || V->Length < sizeof (EFI_ACPI_DESCRIPTION_HEADER) ||
      V->Length > 0x100000 || !(V->ChecksumMask & BIT7) ||
      !ScBytes (V, 0, "DSDT", 4) || !ScBytes (V, 16, "NP05J875", 8) ||
      CalculateSum8 (V->Dsdt, V->Length) != 0) { return EFI_NO_MAPPING; }
  if ((Q->TxLength != 0) != (Q->Tx != NULL) || (Q->RxLength != 0) != (Q->Rx != NULL) ||
      Q->TxLength > SC_DMA_MAX || Q->RxLength > SC_DMA_MAX) { return EFI_BAD_BUFFER_SIZE; }
  switch (Q->Operation) {
    case SC_DMA_I2C_TEST:
      if (Q->TxLength || Q->RxLength || Q->Address || Q->Mode || Q->Loopback ||
          Q->Frequency || Q->Port != 12) { return EFI_INVALID_PARAMETER; }
      C->Protocol = DM_I2C;
      break;
    case SC_DMA_SPI_TEST:
      if (!Q->Loopback || Q->TxLength != 32 || Q->RxLength != 32 ||
          Q->Address || Q->Mode || Q->Frequency != 1000000U) { return EFI_INVALID_PARAMETER; }
      // fall through
    case SC_DMA_SPI:
      if (Q->Port != SC_DMA_SPI_INSTANCE || Q->Mode > 3 || Q->Loopback > 1 ||
          Q->Address > 3 || Q->Frequency < 600000U || Q->Frequency > 10000000U ||
          !(Q->TxLength | Q->RxLength) ||
          ((Q->Loopback || (Q->TxLength && Q->RxLength)) && Q->TxLength != Q->RxLength)) {
        return EFI_UNSUPPORTED;
      }
      C->Protocol = DM_SPI;
      break;
    case SC_DMA_I2C:
      if (Q->Mode || Q->Loopback || !Q->TxLength ||
          (Q->Frequency != 100 && Q->Frequency != 400) ||
          (Q->RxLength ? (Q->TxLength > 2 || Q->RxLength > 16) :
                         (Q->TxLength < 2 || Q->TxLength > 18)) ||
          !((Q->Port == 12 && Q->Address == 0x0e) || (Q->Port == 5 && Q->Address == 0x1c))) {
        return EFI_UNSUPPORTED;
      }
      if (!BoardPeripheral (V, Q)) { return EFI_NO_MAPPING; }
      C->Protocol = DM_I2C;
      break;
    default:
      return EFI_UNSUPPORTED;
  }
  C->Wrapper = C->Protocol == DM_I2C ? 1U : 2U;
  C->Engine = C->Protocol == DM_SPI ? 2U : Q->Port == 12 ? 3U : 5U;
  C->Serial = (C->Wrapper == 1 ? 0xa80000U : 0x880000U) + 0x4000U * C->Engine;
  S = mRoutes->Resolve (V, C->Wrapper, 1, &Route);
  if (S != EFI_SUCCESS) { return S; }
  C->Gsi = Route.Base;
  C->R->Stage = DmaChip;
  S = ScLocate (&mChip, (VOID **)&Chip);
  if (S != EFI_SUCCESS) { return S; }
  if (Chip->Revision != 0x10007 || !Chip->Id || Chip->Id (Chip, &Id) != EFI_SUCCESS ||
      Id != 639) { return EFI_UNSUPPORTED; }
  C->R->Stage = DmaProvider;
  S = mRoutes->Native (&Existing);
  if (S != EFI_NOT_FOUND) { return S == EFI_SUCCESS ? EFI_ALREADY_STARTED : S; }
  return DmFindHal (C);
}

EFI_STATUS
DmClockVote (DM_CONTEXT *C, CONST CHAR8 *Name)
{
  UINTN Id = 0, I;
  BOOLEAN Enabled = FALSE, On = FALSE;
  EFI_STATUS S;
  if (C->VoteCount >= ARRAY_SIZE (C->Votes)) { return EFI_OUT_OF_RESOURCES; }
  S = C->Clock->GetId (C->Clock, Name, &Id);
  if (S != EFI_SUCCESS || (Id & 0xff0000U) != 0x10000U) { return EFI_NOT_FOUND; }
  for (I = 0; I < C->VoteCount; ++I) {
    if (C->Votes[I] == Id) { return EFI_NO_MAPPING; }
  }
  // V047 counts nested references through the shared EFI handle. Use the
  // pre-existing enable when present, and release exactly our own votes.
  if (C->Clock->Enabled (C->Clock, Id, &Enabled) != EFI_SUCCESS) {
    return EFI_NOT_READY;
  }
  if (!Enabled) {
    S = C->Clock->Enable (C->Clock, Id);
    if (S != EFI_SUCCESS) { return S; }
    C->OwnedVotes |= 1U << C->VoteCount;
  }
  C->Votes[C->VoteCount++] = Id;
  Enabled = FALSE;
  if (C->Clock->Enabled (C->Clock, Id, &Enabled) != EFI_SUCCESS || !Enabled) {
    return EFI_NOT_READY;
  }
  for (I = 0; I < 20; ++I) {
    On = FALSE;
    S = C->Clock->On (C->Clock, Id, &On);
    if (S != EFI_SUCCESS) { return S; }
    if (On) { return EFI_SUCCESS; }
    gBS->Stall (5);
  }
  return EFI_NOT_READY;
}

STATIC EFI_STATUS
Execute (DM_CONTEXT *C, CONST SC8_VIEW *V)
{
  UINT32 I;
  EFI_STATUS S;
  S = Validate (C, V);
  if (S != EFI_SUCCESS) { return S; }
  C->R->Stage = DmaClock;
  S = ScLocate (&mClock, (VOID **)&C->Clock);
  if (S != EFI_SUCCESS) { return S; }
  if (!ScVector (C->Clock, 0x1000b, 7)) { return EFI_INCOMPATIBLE_VERSION; }
  for (I = 0; I < 4; ++I) {
    S = DmClockVote (C, mNames[C->Wrapper - 1][I]);
    if (S != EFI_SUCCESS) { C->R->Detail = I + 1; return S; }
  }
  C->R->Flags |= DM_CLOCKS;
  S = DmSelect (C);
  if (S != EFI_SUCCESS) { return S; }
  S = DmCheckStream (C);
  if (S != EFI_SUCCESS) { return S; }
  S = DmOpenSerial (C);
  if (S != EFI_SUCCESS) {
    // The automatic SPI check may fall back only before touching the SE.
    // A NOP still checks DMA fetch/event and must not be reported as loopback.
    if (C->Q.Operation != SC_DMA_SPI_TEST || C->SerialSaved || C->Handle ||
        C->RateChanged) { return S; }
    C->R->Flags |= DM_NOP;
    C->Q.TxLength = C->Q.RxLength = 0;
  }
  S = DmSelect (C);
  if (S != EFI_SUCCESS) { return S; }
  S = DmMap (C);
  if (S != EFI_SUCCESS) { return S; }
  return DmSubmit (C);
}

STATIC EFI_STATUS EFIAPI
Run (CONST SC8_VIEW *View, CONST SC_DMA_REQUEST *Request, SC_DMA_RESULT *Result)
{
  DM_CONTEXT C;
  EFI_TPL Old;
  EFI_STATUS S;
  UINT8 Receive[SC_DMA_MAX];
  if (!Result || !Request) { return EFI_INVALID_PARAMETER; }
  ZeroMem (&C, sizeof (C));
  C.Q = *Request;
  ZeroMem (Result, sizeof (*Result));
  C.R = Result;
  Result->Stage = DmaBusy;
  Old = gBS->RaiseTPL (TPL_NOTIFY);
  if (Old > TPL_CALLBACK || mInUse || mClosed || mQuarantined) {
    gBS->RestoreTPL (Old);
    return EFI_NOT_READY;
  }
  mInUse = TRUE;
  gBS->RestoreTPL (Old);
  S = Execute (&C, View);
  DmRelease (&C);
  if (S == EFI_SUCCESS && !C.Tainted) {
    Result->Stage = DmaCheck;
    if ((Result->Flags & (DM_TX_EVENT | DM_RELEASED)) != (DM_TX_EVENT | DM_RELEASED) ||
        (C.Q.RxLength && !(Result->Flags & DM_RX_EVENT))) {
      S = EFI_PROTOCOL_ERROR;
    } else if (C.Q.RxLength) {
      InvalidateDataCacheRange (DmPage (&C, DM_RX_BYTES), SC_DMA_MAX);
      DmBarrier ();
      CopyMem (Receive, DmPage (&C, DM_RX_BYTES), C.Q.RxLength);
      if (C.Q.Loopback) {
        if (CompareMem (Receive, C.Q.Tx, C.Q.RxLength)) { S = EFI_CRC_ERROR; }
        // Report a match only after all GENI status and teardown checks.
      }
    }
  }
  DmUnmap (&C);
  if (DmCloseSerial (&C) != EFI_SUCCESS && S == EFI_SUCCESS) { S = EFI_DEVICE_ERROR; }
  while (C.VoteCount) {
    --C.VoteCount;
    if ((C.OwnedVotes & (1U << C.VoteCount)) &&
        C.Clock->Disable (C.Clock, C.Votes[C.VoteCount]) != EFI_SUCCESS) {
      DmCleanupFault (&C, DmaRestore, 0x100U + C.VoteCount);
    }
  }
  if (C.Tainted) {
    mQuarantined = TRUE;
    S = EFI_DEVICE_ERROR;
  } else {
    if (Result->Flags & DM_CLOCKS) { Result->Flags |= DM_CLEAN; }
    if (S == EFI_SUCCESS) {
      Result->Stage = DmaDone;
      if (C.Q.Loopback && C.Q.RxLength) { Result->Flags |= DM_LOOP_OK; }
      if (C.Q.Operation == SC_DMA_SPI_TEST && (Result->Flags & DM_NOP)) {
        Result->Detail = (C.SkipReason << 16) | (Result->SerialRevision & 0xffffU);
      }
      if (C.Q.RxLength) { CopyMem (C.Q.Rx, Receive, C.Q.RxLength); }
    }
  }
  ZeroMem (Receive, sizeof (Receive));
  Old = gBS->RaiseTPL (TPL_NOTIFY);
  mInUse = FALSE;
  gBS->RestoreTPL (Old);
  return S;
}

STATIC SC_DMA_PROTOCOL mDma = { SC_DMA_REVISION, sizeof (SC_DMA_PROTOCOL), Run };

STATIC VOID EFIAPI
CloseDma (EFI_EVENT Event, VOID *Context)
{
  mClosed = TRUE;
}

EFI_STATUS
DmInstall (EFI_HANDLE Image, SC8_GPI_API *Gpi)
{
  EFI_STATUS S;
  VOID *Other;
  if (ScLocate (&gNpScGpiProtocolGuid, &Other) != EFI_NOT_FOUND ||
      ScLocate (&gNpScDmaProtocolGuid, &Other) != EFI_NOT_FOUND) { return EFI_ALREADY_STARTED; }
  mRoutes = Gpi;
  S = gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, CloseDma, NULL,
                          &gEfiEventExitBootServicesGuid, &mExit);
  if (S != EFI_SUCCESS) { return S; }
  S = gBS->InstallMultipleProtocolInterfaces (&Image, &gNpScGpiProtocolGuid, Gpi,
                                               &gNpScDmaProtocolGuid, &mDma, NULL);
  if (S != EFI_SUCCESS) { gBS->CloseEvent (mExit); }
  return S;
}
