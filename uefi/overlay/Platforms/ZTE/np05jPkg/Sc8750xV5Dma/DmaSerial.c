// SPDX-License-Identifier: BSD-2-Clause-Patent
// GENI lease and GPI descriptor construction for the NP05J profile.
#include "Sc8DmaInternal.h"

#define SE_READ(C, R)      MmioRead32 ((C)->Serial + (R))
#define SE_WRITE(C, R, V)  MmioWrite32 ((C)->Serial + (R), (V))
#define TRE_CHAIN          BIT0
#define TRE_IEOB           BIT8
#define TRE_IEOT           BIT9
#define TRE_LINK           BIT11
#define TRE_NOP            0x00010000U
#define TRE_CONFIG         0x00220000U
#define TRE_GO             0x00200000U
#define TRE_DATA           0x00100000U
#define FIFO_IRQS          (BIT0 | BIT26 | BIT27 | BIT30)
#define COMMAND_ERRORS     (BIT1 | BIT2 | BIT3 | BIT4 | BIT5 | BIT24 | BIT25)
#define MASTER_ERRORS      (COMMAND_ERRORS | BIT17 | BIT28 | BIT29)
#define DMA_ERRORS         (BIT2 | BIT14 | BIT15)
#define I2C_GP_ERRORS      (BIT9 | BIT10 | BIT11 | BIT12 | BIT13 | BIT14)
#define TX_RX_PACK         (BIT24 | BIT25)

// GENI clock, byte granularity, packing, transfer lengths and counters.
// Keep the protocol-specific writable fields separate. Their assignments
// differ between SE programs even when the register offsets overlap.
#define DM_SHARED_CONFIG  0x48, 0x4c, 0x7c, 0x254, 0x260, 0x264, 0x26c, 0x270, \
                          0x274, 0x278, 0x284, 0x288, 0x2c0
STATIC CONST UINT16 mI2cConfig[] = { DM_SHARED_CONFIG, 0x234 };
STATIC CONST UINT16 mSpiConfig[] = {
  DM_SHARED_CONFIG, 0x224, 0x22c, 0x230, 0x24c, 0x250, 0x25c, 0x268, 0x27c
};
STATIC_ASSERT (ARRAY_SIZE (mI2cConfig) <= ARRAY_SIZE (((DM_CONTEXT *)0)->SavedSerial) &&
               ARRAY_SIZE (mSpiConfig) <= ARRAY_SIZE (((DM_CONTEXT *)0)->SavedSerial),
               "GENI save area");

STATIC BOOLEAN
SerialIdle (DM_CONTEXT *C)
{
  return (BOOLEAN)(!(SE_READ (C, 0x40) & (BIT0 | BIT12)) &&
                   !SE_READ (C, 0x800) && !SE_READ (C, 0x804) &&
                   !SE_READ (C, 0x610) && !SE_READ (C, 0x640) &&
                   !SE_READ (C, 0xc40) && !SE_READ (C, 0xd40));
}

STATIC EFI_STATUS
Acquire (DM_CONTEXT *C)
{
  // An explicit bus request uses the board provider for the SE, firmware,
  // pinctrl and power. Neither V029 nor V059 is used for data movement.
  EFI_STATUS S;
  UINT32 Rc;
  if (C->Protocol == DM_SPI) {
    SC8_SPI_API *Api;
    SC8_NATIVE_SPI *Io;
    S = ScLocate (&gNpScSpiProtocolGuid, (VOID **)&Api);
    if (S != EFI_SUCCESS) { return S; }
    if (Api->Base.Revision != SC8_REVISION || Api->Base.Source != 144 || !Api->Native) {
      return EFI_INCOMPATIBLE_VERSION;
    }
    S = Api->Native (&Io);
    if (S != EFI_SUCCESS) { return S; }
    C->Close = Io->Close;
    Rc = Io->Open (SC_DMA_SPI_INSTANCE, &C->Handle);
  } else {
    SC8_I2C_API *Api;
    SC8_NATIVE_I2C *Io;
    S = ScLocate (&gNpScI2cProtocolGuid, (VOID **)&Api);
    if (S != EFI_SUCCESS) { return S; }
    if (Api->Base.Revision != SC8_REVISION || Api->Base.Source != 74 || !Api->Native) {
      return EFI_INCOMPATIBLE_VERSION;
    }
    S = Api->Native (&Io);
    if (S != EFI_SUCCESS) { return S; }
    C->Close = Io->Close;
    Rc = Io->Open (C->Engine == 3 ? 14U : 16U, &C->Handle);
  }
  if (Rc || !C->Handle) {
    C->R->Detail = Rc ? Rc : MAX_UINT32;
    C->Handle = NULL;
    return EFI_DEVICE_ERROR;
  }
  return EFI_SUCCESS;
}

EFI_STATUS
DmOpenSerial (DM_CONTEXT *C)
{
  EFI_STATUS S;
  UINT32 I, Hz = 0;
  BOOLEAN Automatic = (BOOLEAN)(C->Q.Operation == SC_DMA_SPI_TEST);
  CONST CHAR8 *Name;
  if (C->Q.Operation == SC_DMA_I2C_TEST) {
    C->R->Flags |= DM_NOP;
    return EFI_SUCCESS;
  }
  C->R->Stage = DmaSerial;
  Name = C->Protocol == DM_SPI ? "gcc_qupv3_wrap2_s2_clk" :
         C->Engine == 3 ? "gcc_qupv3_wrap1_s3_clk" : "gcc_qupv3_wrap1_s5_clk";
  if (!C->Q.Loopback) {
    S = DmNativeRoute (C, Name);
    if (S != EFI_SUCCESS) { return S; }
  }
  C->SkipReason = 1;
  S = DmClockVote (C, Name);
  if (S != EFI_SUCCESS) { return S; }
  C->R->SerialRevision = SE_READ (C, 0x68);
  // Never allow native Open to reconfigure an active SE or borrow a GSI
  // channel already in use. Internal loopback never invokes pin control.
  C->SkipReason = !SerialIdle (C) ? 2U :
                  (SE_READ (C, 0xe18) || (SE_READ (C, 0x258) & 1)) ? 3U : 0U;
  if (C->SkipReason) {
    C->R->Detail = C->R->SerialRevision;
    return EFI_NOT_READY;
  }
  if (!C->Q.Loopback) {
    BOOLEAN On = FALSE;
    UINT32 Active = (C->R->SerialRevision >> 8) & 0xffU;
    // The native firmware loader accepts the uninitialized 0xe/0xf mask.
    // Reject a conflicting owner before the native driver allocates a handle.
    if (Active != C->Protocol && (Active & 0xeU) != 0xeU) {
      C->R->Detail = C->R->SerialRevision;
      return EFI_NOT_READY;
    }
    S = Acquire (C);
    if (S != EFI_SUCCESS) { return S; }
    if (C->Clock->On (C->Clock, C->Votes[4], &On) != EFI_SUCCESS || !On) {
      return EFI_NOT_READY;
    }
    C->R->SerialRevision = SE_READ (C, 0x68);
  }
  if (((C->R->SerialRevision >> 8) & 0xffU) != C->Protocol) { C->SkipReason = 4; }
  else if (!(SE_READ (C, 0xe20) & 1)) { C->SkipReason = 5; }
  else if (!SerialIdle (C) || SE_READ (C, 0xe18) || (SE_READ (C, 0x258) & 1)) {
    C->SkipReason = 6;
  }
  if (C->SkipReason) {
    C->R->Detail = C->R->SerialRevision;
    return Automatic ? EFI_UNSUPPORTED : EFI_NOT_READY;
  }
  C->SkipReason = 7;
  S = C->Clock->GetHz (C->Clock, C->Votes[4], &C->OldHz);
  if (S != EFI_SUCCESS || !C->OldHz) { return EFI_NOT_READY; }
  if (C->OldHz != DM_CLOCK_HZ && C->Protocol == DM_I2C) {
    C->RateChanged = TRUE;
    S = C->Clock->SetHz (C->Clock, C->Votes[4], DM_CLOCK_HZ, 3, &Hz);
    if (S != EFI_SUCCESS || Hz != DM_CLOCK_HZ) { return EFI_UNSUPPORTED; }
  }
  if (C->Protocol == DM_SPI) {
    UINT32 Div = 1 + (C->OldHz - 1) / C->Q.Frequency;
    if (Div > 0xfff || C->OldHz / Div < 500000) {
      C->SkipReason = 8;
      return EFI_UNSUPPORTED;
    }
  }
  // No pinctrl or native open on the automatic internal loopback path.
  // GENI must have been prepared as an idle SPI SE already.
  C->SkipReason = 0;
  C->SavedMaster = SE_READ (C, 0x614);
  C->SavedMode = SE_READ (C, 0x258);
  C->SavedIrq = SE_READ (C, 0xe1c);
  C->SavedEvents = SE_READ (C, 0xe18);
  C->SavedOutput = SE_READ (C, 0x24);
  C->Config = C->Protocol == DM_SPI ? mSpiConfig : mI2cConfig;
  C->ConfigCount = C->Protocol == DM_SPI ? ARRAY_SIZE (mSpiConfig) : ARRAY_SIZE (mI2cConfig);
  for (I = 0; I < C->ConfigCount; ++I) {
    C->SavedSerial[I] = SE_READ (C, C->Config[I]);
  }
  C->SerialSaved = TRUE;
  SE_WRITE (C, 0xe1c, 0);
  SE_WRITE (C, 0x614, C->SavedMaster & ~FIFO_IRQS);
  if (C->Q.Loopback) {
    SE_WRITE (C, 0x24, 0);
    DmBarrier ();
    if (SE_READ (C, 0x24)) { return EFI_DEVICE_ERROR; }
  }
  SE_WRITE (C, 0x258, 1);
  SE_WRITE (C, 0xe18, 15);
  DmBarrier ();
  if ((SE_READ (C, 0x614) & FIFO_IRQS) || SE_READ (C, 0xe1c) || SE_READ (C, 0xe18) != 15 || SE_READ (C, 0x258) != 1) {
    return EFI_DEVICE_ERROR;
  }
  return EFI_SUCCESS;
}

EFI_STATUS
DmCloseSerial (DM_CONTEXT *C)
{
  UINT32 I, Rc, Hz = 0;
  EFI_STATUS S = EFI_SUCCESS;
  if (C->SerialSaved) {
    SE_WRITE (C, 0xe18, 0);
    DmBarrier ();
    for (I = 0; I < 200 && (SE_READ (C, 0x40) & (BIT0 | BIT12)); ++I) { gBS->Stall (5); }
    if (SE_READ (C, 0x40) & (BIT0 | BIT12)) {
      DmCleanupFault (C, DmaRestore, SE_READ (C, 0x40));
    } else {
      // At entry all four status registers were clear. Only acknowledge
      // observed bits from this lease, before unmasking the native IRQ.
      UINT32 Tx = SE_READ (C, 0xc40), Rx = SE_READ (C, 0xd40);
      UINT32 M = SE_READ (C, 0x610), Sub = SE_READ (C, 0x640);
      // GENI can report bus errors independently of the GPI completion.
      // GP[0..5] is at 9..14 in GENI and 5..10 in the DMA IRQ mirrors.
      // This covers I2C NACK, protocol error and lost arbitration. Preserve
      // the first failing register until after the caller has read Result.
      UINT32 Gp = C->Protocol == DM_I2C ? I2C_GP_ERRORS : 0U;
      UINT32 DmaMask = DMA_ERRORS | (Gp >> 4);
      if ((M & (MASTER_ERRORS | Gp)) || (Sub & (COMMAND_ERRORS | Gp)) ||
          ((Tx | Rx) & DmaMask)) {
        S = EFI_DEVICE_ERROR;
        if (C->R->Stage == DmaCheck) {
          if (M & (MASTER_ERRORS | Gp)) { C->R->Detail = M; }
          else if (Sub & (COMMAND_ERRORS | Gp)) { C->R->Detail = 0x50000000U | Sub; }
          else if (Tx & DmaMask) { C->R->Detail = 0xc0000000U | Tx; }
          else { C->R->Detail = 0xd0000000U | Rx; }
        }
      }
      if (Tx) { SE_WRITE (C, 0xc44, Tx); }
      if (Rx) { SE_WRITE (C, 0xd44, Rx); }
      if (Sub) { SE_WRITE (C, 0x648, Sub); }
      if (M) { SE_WRITE (C, 0x618, M); }
      DmBarrier ();
      for (I = 0; I < C->ConfigCount; ++I) {
        UINT16 Offset = C->Config[I];
        if (SE_READ (C, Offset) != C->SavedSerial[I]) {
          SE_WRITE (C, Offset, C->SavedSerial[I]);
          if (SE_READ (C, Offset) != C->SavedSerial[I]) {
            DmCleanupFault (C, DmaRestore, 0x53000000U | Offset);
          }
        }
      }
      SE_WRITE (C, 0x258, C->SavedMode);
      SE_WRITE (C, 0xe18, C->SavedEvents);
      SE_WRITE (C, 0x614, C->SavedMaster);
      DmBarrier ();
      if (!SerialIdle (C) || SE_READ (C, 0x614) != C->SavedMaster) {
        DmCleanupFault (C, DmaRestore, 3);
      }
      if (!C->Tainted) {
        if (C->Q.Loopback) { SE_WRITE (C, 0x24, C->SavedOutput); }
        SE_WRITE (C, 0xe1c, C->SavedIrq);
      }
      DmBarrier ();
      if (SE_READ (C, 0x258) != C->SavedMode || SE_READ (C, 0xe18) != C->SavedEvents ||
          SE_READ (C, 0xe1c) != C->SavedIrq || SE_READ (C, 0x24) != C->SavedOutput) {
        DmCleanupFault (C, DmaRestore, 1);
      }
    }
  }
  if (C->RateChanged &&
      (C->Clock->SetHz (C->Clock, C->Votes[4], C->OldHz, 3, &Hz) != EFI_SUCCESS ||
       Hz != C->OldHz)) { DmCleanupFault (C, DmaRestore, 2); }
  if (C->Handle) {
    Rc = C->Close (C->Handle);
    if (Rc) { DmCleanupFault (C, DmaRestore, Rc); }
    C->Handle = NULL;
  }
  return S;
}

VOID
DmBuild (DM_CONTEXT *C)
{
  DM_ELEMENT *T = (DM_ELEMENT *)DmPage (C, DM_TX_RING);
  DM_ELEMENT *R = (DM_ELEMENT *)DmPage (C, DM_RX_RING);
  SC_DMA_REQUEST *Q = &C->Q;
  UINT32 Op;
  if (C->R->Flags & DM_NOP) {
    T[0].Control = TRE_NOP | TRE_IEOB;
    C->ExpectTx = 1;
    return;
  }
  if (C->Protocol == DM_I2C) {
    // Validated Pakala/v5 CLKD rows are cycle, high, low, with source 19.2 MHz.
    T[0].Low = TX_RX_PACK | (Q->Frequency == 100 ? 0x1a0a0bU : 0x18050cU);
    T[0].High = 1;  // S074 CONFIG0 noise rejection for standard and fast I2C
    T[0].Size = Q->Frequency == 100 ? 7U : 2U;
  } else {
    // GENI word size is bits minus four. This DMA profile uses packed bytes.
    T[0].Low = TX_RX_PACK | 4U | (Q->Loopback << 8) | (Q->Mode << 12);
    T[0].Size = 1U + (C->OldHz - 1U) / Q->Frequency;
  }
  T[0].Control = TRE_CONFIG | TRE_CHAIN;
  Op = Q->TxLength ? (Q->RxLength ? 3U : 1U) : 2U;
  T[1].Low = (Q->Address << 8) | Op;
  T[1].Size = Q->RxLength;
  T[1].Control = TRE_GO | (Q->TxLength ? TRE_CHAIN : TRE_IEOB) |
                 (Q->RxLength ? TRE_LINK : 0U);
  C->ExpectTx = 2;
  if (Q->TxLength) {
    CopyMem (DmPage (C, DM_TX_BYTES), Q->Tx, Q->TxLength);
    T[2].Low = DM_IOVA + DM_TX_BYTES;
    T[2].Size = Q->TxLength;
    T[2].Control = TRE_DATA | TRE_IEOT;
    C->ExpectTx = 3;
  }
  if (Q->RxLength) {
    R[0].Low = DM_IOVA + DM_RX_BYTES;
    R[0].Size = Q->RxLength;
    R[0].Control = TRE_DATA | TRE_IEOT;
    C->ExpectRx = 1;
  }
}
