// SPDX-License-Identifier: BSD-2-Clause-Patent
// NP05J GPII, one synchronous submission per allocation. The GSI base from
// Pakala and v5 AML is wrapper + 0x4000. EE0 starts a further 0xc000 in.
// Slot 0 is static. Use only the APPS slots in V00's mask (1..4).
#include "Sc8DmaInternal.h"

#define TX             0
#define RX             1
#define ER             2
#define ALLOC          0
#define START          1
#define STOP           2
#define RESET          9
#define DEALLOC        10
#define CTX(Ch)        ((Ch) == ER ? 0x1000U : (Ch) * 0x80U)
#define DB(Ch)         ((Ch) == ER ? 0x2100U : 0x2000U + (Ch) * 8U)
#define REG(C, Off)    ((C)->Ee + (Off))
#define RD(C, Off)     MmioRead32 (REG (C, Off))
#define WR(C, Off, V)  MmioWrite32 (REG (C, Off), (V))
#define COMMAND_US     3000U
#define POLL_US        5U
#define EVENT_US       12000U
#define TXN_COMPLETE   0x22U
#define EOT            2U
#define EOB            4U
#define ST_DISABLED    0
#define ST_ALLOC       1
#define ST_RUNNING     2
#define ST_STOPPED     3
#define ST_STOPPING    4
#define ST_ERROR       15

// Poll raw source and ring state with the GIC-facing interrupt type masked.
// Restore the interrupt interface on handoff. No ISR or shared GIC changes.
STATIC CONST UINT16 mIrq[] = {
  0x3088, 0x3098, 0x309c, 0x30b8, 0x3108, 0x3120, 0x3180,
  0x3188, 0x318c, 0x3190, 0x3400, 0x3404
};
STATIC_ASSERT (ARRAY_SIZE (mIrq) == 12, "interrupt state");

STATIC UINT32
State (DM_CONTEXT *C, UINT32 Channel)
{
  return (RD (C, CTX (Channel)) >> 20) & 15U;
}

STATIC BOOLEAN
Idle (DM_CONTEXT *C)
{
  return (BOOLEAN)(State (C, TX) == 0 && State (C, RX) == 0 && State (C, ER) == 0 &&
                   !(RD (C, 0x3090) & 3) && !(RD (C, 0x3094) & 1) &&
                   !(RD (C, 0x30b0) & 1) && !(RD (C, 0x3100) & 15) &&
                   !(RD (C, 0x3118) & 31) && RD (C, 0x3200) == 0);
}

EFI_STATUS
DmSelect (DM_CONTEXT *C)
{
  UINT32 Slot, Found = 0, Value;
  C->R->Stage = DmaReady;
  for (Slot = 1; Slot <= 4; ++Slot) {
    C->Ee = C->Gsi + 0xc000 + Slot * 0x4000;
    Value = RD (C, 0x3000);
    if (Value == 0) { continue; }
    if (Value != 1) { C->R->Detail = Value; return EFI_DEVICE_ERROR; }
    C->R->Flags |= DM_GSI_READY;
    // All these interfaces share one SID. An active neighbour also forbids
    // creating a private translated domain, even if slot 1 itself is idle.
    if (!Idle (C)) {
      C->R->Stage = DmaBusy;
      C->R->Detail = (Slot << 24) | (State (C, ER) << 16) |
                     (State (C, RX) << 8) | State (C, TX);
      return EFI_ACCESS_DENIED;
    }
    if (!Found) { Found = Slot; }
  }
  if (!Found) { return EFI_NOT_READY; }
  C->R->Slot = Found;
  C->Ee = C->Gsi + 0xc000 + Found * 0x4000;
  C->R->Flags |= DM_IDLE;
  return EFI_SUCCESS;
}

STATIC BOOLEAN
Fault (DM_CONTEXT *C)
{
  UINT32 G = RD (C, 0x3100) & 1;
  UINT32 I = RD (C, 0x3118) & 31;
  UINT32 Error = RD (C, 0x3200);
  if (!(G | I | Error)) { return FALSE; }
  C->R->Detail = Error ? Error : (G << 24) | (I << 16);
  if (G) { WR (C, 0x3110, G); }
  if (I) { WR (C, 0x3128, I); }
  if (Error) { WR (C, 0x3210, MAX_UINT32); }
  DmBarrier ();
  return TRUE;
}

STATIC EFI_STATUS
Command (DM_CONTEXT *C, UINT32 Channel, UINT32 Op, UINT32 Target)
{
  UINT32 Left, S, Mask, Src, Clear, Arg, Last = 0;
  BOOLEAN Event = (BOOLEAN)(Channel == ER);
  Src = Event ? 0x3094 : 0x3090;
  Clear = Event ? 0x30a4 : 0x30a0;
  Mask = Event ? 1U : 1U << Channel;
  Arg = (Op << 24) | (Event ? 0U : Channel);
  if (C->Pending) { return EFI_NOT_READY; }
  if (RD (C, Src) & Mask) { WR (C, Clear, Mask); DmBarrier (); }
  C->Pending = BIT31 | (Channel << 16) | (Op << 8) | Target;
  WR (C, Event ? 0x3010 : 0x3008, Arg);
  DmBarrier ();
  for (Left = COMMAND_US; Left; Left -= POLL_US) {
    S = State (C, Channel);
    Last = RD (C, Src);
    if (S == Target && (Last & Mask)) {
      WR (C, Clear, Mask);
      DmBarrier ();
      C->Pending = 0;
      if (Op == ALLOC) { C->Allocated |= 1U << Channel; }
      if (Op == DEALLOC) { C->Allocated &= ~(1U << Channel); }
      return Fault (C) ? EFI_DEVICE_ERROR : EFI_SUCCESS;
    }
    if (Fault (C)) { return EFI_DEVICE_ERROR; }
    gBS->Stall (POLL_US);
  }
  C->R->Detail = (Channel << 24) | (Op << 16) | ((Last & 255) << 8) | State (C, Channel);
  return EFI_TIMEOUT;
}

STATIC VOID
Doorbell (DM_CONTEXT *C, UINT32 Channel, UINT32 Next)
{
  DmBarrier ();
  WR (C, DB (Channel) + 4, 0);
  WR (C, DB (Channel), Next);
  DmBarrier ();
}

STATIC EFI_STATUS
SetupRing (DM_CONTEXT *C, UINT32 Channel)
{
  UINT32 B = CTX (Channel), P, Len, V, I;
  BOOLEAN Event = (BOOLEAN)(Channel == ER);
  EFI_STATUS S;
  if (State (C, Channel) != ST_DISABLED) { return EFI_ACCESS_DENIED; }
  S = Command (C, Channel, ALLOC, ST_ALLOC);
  if (S != EFI_SUCCESS) { return S; }
  P = DM_IOVA + (Event ? DM_EVENTS : (Channel == TX ? DM_TX_RING : DM_RX_RING));
  Len = (Event ? DM_EVENTS_N : DM_ELEMS) * sizeof (DM_ELEMENT);
  V = (16U << 24) | 2U | (Event ? BIT16 : (Channel == TX ? BIT3 : 0));
  // The state nibble belongs to hardware. Keep it intact in the RMW.
  WR (C, B, (RD (C, B) & 0xf00000U) | V);
  WR (C, B + 4, Len);
  WR (C, B + 8, P);
  WR (C, B + 12, 0);
  WR (C, DB (Channel) + 4, 0);
  if (Event) {
    for (I = 0x20; I <= 0x34; I += 4) { WR (C, B + I, 0); }
    Doorbell (C, ER, P + Len - sizeof (DM_ELEMENT));
    C->R->Flags |= DM_ER_ALLOC;
  } else {
    WR (C, B + 0x5c, 1);
    WR (C, B + 0x60, ((Channel ^ 1U) << 16) | (C->Protocol << 4) | C->Engine);
    for (I = 0x64; I <= 0x6c; I += 4) { WR (C, B + I, 0); }
  }
  DmBarrier ();
  if (RD (C, B + 8) != P || RD (C, B + 12) != 0 ||
      (RD (C, B + 4) & 0xffffU) != Len || State (C, Channel) != ST_ALLOC) {
    C->R->Detail = RD (C, B);
    return EFI_DEVICE_ERROR;
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS
Post (DM_CONTEXT *C, UINT32 Channel, UINT32 Count)
{
  UINT32 P = DM_IOVA + (Channel == TX ? DM_TX_RING : DM_RX_RING);
  UINT32 B = CTX (Channel);
  if (!Count || Count >= DM_ELEMS) { return EFI_BAD_BUFFER_SIZE; }
  // N077 requires state == RUNNING. S073 accepts STOPPED as well.
  if (State (C, Channel) != ST_RUNNING || State (C, ER) != ST_ALLOC ||
      RD (C, B + 0x18) != P || RD (C, B + 0x1c) ||
      RD (C, B + 0x10) != P || RD (C, B + 0x14)) {
    C->R->Detail = (Channel << 28) | (State (C, Channel) << 24) |
                   (RD (C, B + 0x18) & 0xffffffU);
    return EFI_NOT_READY;
  }
  Doorbell (C, Channel, P + Count * sizeof (DM_ELEMENT));
  C->R->Flags |= Channel == TX ? DM_TX_POSTED : DM_RX_POSTED;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS
Accept (DM_CONTEXT *C, CONST DM_ELEMENT *E)
{
  UINT32 Type = (E->Control >> 16) & 0xffU;
  UINT32 Ch = E->Control >> 24;
  UINT32 Code = E->Size >> 24;
  UINT32 Bytes = E->Size & 0xffffffU;
  UINT32 Expected, Want, Flag, Ring;
  C->R->LastCode = Code;
  C->R->Detail = (Code << 24) | (Type << 16) | (E->Control & 0xffffU);
  if (Type != TXN_COMPLETE || Ch > RX || (E->Control & 0xffffU)) {
    return EFI_DEVICE_ERROR;
  }
  Flag = Ch == TX ? DM_TX_EVENT : DM_RX_EVENT;
  Ring = Ch == TX ? DM_TX_RING : DM_RX_RING;
  Expected = Ch == TX ? C->ExpectTx : C->ExpectRx;
  Want = Ch == TX ? C->Q.TxLength : C->Q.RxLength;
  if (!Expected || (C->R->Flags & Flag) || E->High ||
      E->Low != DM_IOVA + Ring + (Expected - 1) * sizeof (DM_ELEMENT)) {
    return EFI_PROTOCOL_ERROR;
  }
  if (Want ? Code != EOT : Code != EOB) { return EFI_DEVICE_ERROR; }
  if (Bytes != Want) { C->R->Detail = E->Size; return EFI_BAD_BUFFER_SIZE; }
  if (Ch == TX) { C->R->TxDone = Bytes; } else { C->R->RxDone = Bytes; }
  C->R->Flags |= Flag;
  return EFI_SUCCESS;
}

STATIC BOOLEAN
Consumed (DM_CONTEXT *C, UINT32 Channel, UINT32 Count)
{
  UINT32 At = DM_IOVA + (Channel == TX ? DM_TX_RING : DM_RX_RING) + Count * sizeof (DM_ELEMENT);
  UINT32 B = CTX (Channel);
  return (BOOLEAN)(State (C, Channel) == ST_RUNNING &&
                   RD (C, B + 16) == At && RD (C, B + 20) == 0 &&
                   RD (C, B + 24) == At && RD (C, B + 28) == 0);
}

STATIC EFI_STATUS
Wait (DM_CONTEXT *C)
{
  UINT32 Start = DM_IOVA + DM_EVENTS, Rp, Left, Offset;
  UINT32 Need = DM_TX_EVENT | (C->ExpectRx ? DM_RX_EVENT : 0U);
  DM_ELEMENT E;
  EFI_STATUS S;
  // One allocation contains at most two completions. A moving producer can
  // never extend this bounded poll. Payload transfer lengths are bounded too.
  C->R->Stage = DmaWait;
  for (Left = EVENT_US; Left; Left -= POLL_US) {
    if (Fault (C)) { return EFI_DEVICE_ERROR; }
    if (State (C, TX) == ST_ERROR || State (C, RX) == ST_ERROR ||
        State (C, ER) != ST_ALLOC) { return EFI_DEVICE_ERROR; }
    Rp = RD (C, CTX (ER) + 16);
    if (RD (C, CTX (ER) + 20) != 0 || Rp < Start ||
        Rp >= Start + DM_EVENTS_N * sizeof (E) || (Rp & 15U)) {
      C->R->Detail = Rp;
      return EFI_PROTOCOL_ERROR;
    }
    Offset = C->EventIndex * sizeof (E);
    if (Rp != Start + Offset) {
      C->R->Stage = DmaEventData;
      if (C->EventIndex >= 2) { return EFI_PROTOCOL_ERROR; }
      DmBarrier ();
      // Only hardware writes the event area. It shares no cache lines with
      // either descriptor queue or any CPU-writable transaction state.
      InvalidateDataCacheRange (DmPage (C, DM_EVENTS), DM_EVENTS_N * sizeof (E));
      DmBarrier ();
      CopyMem (&E, DmPage (C, DM_EVENTS + Offset), sizeof (E));
      S = Accept (C, &E);
      if (S != EFI_SUCCESS) { return S; }
      ++C->EventIndex;
      Doorbell (C, ER, Start + Offset);
      WR (C, 0x30c0, 1);
      C->R->Stage = DmaWait;
    } else if ((C->R->Flags & Need) == Need && Consumed (C, TX, C->ExpectTx) &&
               (!C->ExpectRx || Consumed (C, RX, C->ExpectRx))) {
      DmBarrier ();
      if (Fault (C)) { return EFI_DEVICE_ERROR; }
      if (C->ExpectRx) {
        InvalidateDataCacheRange (DmPage (C, DM_RX_BYTES), SC_DMA_MAX);
        DmBarrier ();
      }
      return EFI_SUCCESS;
    }
    gBS->Stall (POLL_US);
  }
  C->R->Detail = (State (C, TX) << 24) | (State (C, RX) << 16) |
                 (State (C, ER) << 8) | C->EventIndex;
  return EFI_TIMEOUT;
}

EFI_STATUS
DmSubmit (DM_CONTEXT *C)
{
  EFI_STATUS S;
  UINT32 I;
  DmBuild (C);
  WriteBackInvalidateDataCacheRange (DmPage (C, 0), EFI_PAGE_SIZE);
  DmBarrier ();
  C->R->Stage = DmaBusy;
  if (RD (C, 0x3000) != 1 || !Idle (C)) { return EFI_ACCESS_DENIED; }
  for (I = 0; I < ARRAY_SIZE (mIrq); ++I) { C->IrqSave[I] = RD (C, mIrq[I]); }
  C->Saved = TRUE;
  WR (C, 0x3088, 0);
  WR (C, 0x3098, 3);
  WR (C, 0x309c, 1);
  WR (C, 0x30b8, 1);
  WR (C, 0x3108, 1);
  WR (C, 0x3120, 31);
  WR (C, 0x3180, 1);
  for (I = 7; I < ARRAY_SIZE (mIrq); ++I) { WR (C, mIrq[I], 0); }
  DmBarrier ();
  C->R->Stage = DmaEvent;
  S = SetupRing (C, ER);
  if (S != EFI_SUCCESS) { return S; }
  C->R->Stage = DmaTxAlloc;
  S = SetupRing (C, TX);
  if (S != EFI_SUCCESS) { return S; }
  C->R->Stage = DmaRxAlloc;
  S = SetupRing (C, RX);
  if (S != EFI_SUCCESS) { return S; }
  C->R->Stage = DmaTxStart;
  S = Command (C, TX, START, ST_RUNNING);
  if (S != EFI_SUCCESS) { return S; }
  C->R->Stage = DmaRxStart;
  S = Command (C, RX, START, ST_RUNNING);
  if (S != EFI_SUCCESS) { return S; }
  C->R->Flags |= DM_RUNNING;
  C->R->Stage = DmaPost;
  // Arm the receive buffer before any linked GO can execute.
  if (C->ExpectRx) {
    S = Post (C, RX, C->ExpectRx);
    if (S != EFI_SUCCESS) { return S; }
  }
  S = Post (C, TX, C->ExpectTx);
  return S == EFI_SUCCESS ? Wait (C) : S;
}

STATIC BOOLEAN
DrainLateCommand (DM_CONTEXT *C)
{
  UINT32 Ch, Op, Target, Mask, I;
  if (!C->Pending) { return TRUE; }
  Ch = (C->Pending >> 16) & 3;
  Op = (C->Pending >> 8) & 255;
  Target = C->Pending & 255;
  Mask = Ch == RX ? 2U : 1U;
  for (I = 0; I < 200; ++I) {
    if (State (C, Ch) == Target && (RD (C, Ch == ER ? 0x3094 : 0x3090) & Mask)) {
      WR (C, Ch == ER ? 0x30a4 : 0x30a0, Mask);
      if (Op == ALLOC) { C->Allocated |= 1U << Ch; }
      if (Op == DEALLOC) { C->Allocated &= ~(1U << Ch); }
      C->Pending = 0;
      return TRUE;
    }
    gBS->Stall (POLL_US);
  }
  return FALSE;
}

STATIC BOOLEAN
Retire (DM_CONTEXT *C, UINT32 Ch)
{
  UINT32 S;
  if (!(C->Allocated & (1U << Ch))) { return TRUE; }
  S = State (C, Ch);
  if (Ch != ER) {
    // N077 accepts STOP on an error and permits RESET only after STOPPED.
    // Never use the S073-only reset of a running or unretired channel.
    if (S == ST_RUNNING || S == ST_ERROR) {
      if (Command (C, Ch, STOP, ST_STOPPED) != EFI_SUCCESS) { return FALSE; }
      S = State (C, Ch);
    }
    if (S == ST_STOPPED) {
      if (Command (C, Ch, RESET, ST_ALLOC) != EFI_SUCCESS) { return FALSE; }
    }
  }
  if (State (C, Ch) != ST_ALLOC) { return FALSE; }
  return (BOOLEAN)(Command (C, Ch, DEALLOC, ST_DISABLED) == EFI_SUCCESS);
}

VOID
DmRelease (DM_CONTEXT *C)
{
  UINT32 I;
  if (!C->Saved) { return; }
  // Never reset somebody else's channel, or overlap an outstanding command.
  if (!DrainLateCommand (C) || !Retire (C, TX) || !Retire (C, RX) || !Retire (C, ER)) {
    DmCleanupFault (C, DmaStop, C->Pending ? C->Pending : C->Allocated);
    return;
  }
  if (RD (C, 0x30b0) & 1) { WR (C, 0x30c0, 1); }
  DmBarrier ();
  if (Fault (C) || !Idle (C)) { DmCleanupFault (C, DmaStop, C->R->Detail); return; }
  for (I = ARRAY_SIZE (mIrq); I; --I) { WR (C, mIrq[I - 1], C->IrqSave[I - 1]); }
  DmBarrier ();
  C->Saved = FALSE;
  C->R->Flags |= DM_RELEASED;
}
