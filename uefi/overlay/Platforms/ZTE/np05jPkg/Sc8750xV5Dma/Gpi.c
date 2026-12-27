// SPDX-License-Identifier: BSD-2-Clause-Patent
// S073/N077 service discovery and the private NP05J GPI polling provider.
#include "Sc8DmaInternal.h"
STATIC BOOLEAN mProbed;
STATIC EFI_STATUS mProbeStatus;
STATIC SC_DMA_RESULT mProbe;
STATIC EFI_GUID mGpiGuid = { 0x569ea0de,0xb557,0x4043,{0x84,0xcf,0x01,0x10,0x3f,0xe5,0x16,0xe5} };
STATIC EFI_GUID mClockGuid = { 0x241afae6,0x885f,0x4f6c,{0xa7,0xea,0xc2,0x8e,0xab,0x79,0xc3,0xe5} };

typedef struct _SC8_CLOCK SC8_CLOCK;
struct _SC8_CLOCK {
  UINT64 Revision;
  EFI_STATUS (EFIAPI *GetId)(SC8_CLOCK *, CONST CHAR8 *, UINTN *);
  VOID *Enable, *Disable;
  EFI_STATUS (EFIAPI *IsEnabled)(SC8_CLOCK *, UINTN, BOOLEAN *);
};

STATIC EFI_STATUS EFIAPI
Native (SC8_NATIVE_GPI **Io)
{
  EFI_STATUS S;
  if (!Io) { return EFI_INVALID_PARAMETER; }
  S = ScLocate (&mGpiGuid, (VOID **)Io);
  if (S == EFI_SUCCESS && !ScVector (*Io, 0x10002, 8)) {
    *Io = NULL;
    return EFI_INCOMPATIBLE_VERSION;
  }
  return S;
}

STATIC BOOLEAN
FindGpok (CONST SC8_VIEW *View, UINTN *OutValPos)
{
  STATIC CONST UINT8 Gpst[] = {
    0x14,0x14,'G','P','S','T',0,0xa0,0x0b,0x93,'G','P','O','K',0x0a,15,
    0xa4,0x0a,15,0xa4,0
  };
  UINTN Cursor = 0, Hit;
  if (!View || !View->Dsdt || !OutValPos) {
    return FALSE;
  }
  while (ScFindBytes (View, Cursor, View->Length, "\010GPOK\012", 6, &Hit)) {
    if (Hit + 7 <= View->Length && ScBytes (View, Hit + 7, Gpst, sizeof (Gpst))) {
      *OutValPos = Hit + 6;
      return TRUE;
    }
    Cursor = Hit + 1;
  }
  return FALSE;
}

STATIC EFI_STATUS EFIAPI
Resolve (CONST SC8_VIEW *View, UINT32 Wrapper, UINT32 Slot, SC8_ROUTE *Out)
{
  UINT32 Base, First;
  UINTN Name, DevEnd, Reg, GpokValPos;
  if (!View || !Out || (Wrapper != 1 && Wrapper != 2) || Slot < 1 || Slot > 4) {
    return EFI_INVALID_PARAMETER;
  }
  ZeroMem (Out, sizeof (*Out));
  Base = Wrapper == 1 ? 0xa04000 : 0x804000;
  First = Wrapper == 1 ? 312 : 621;
  if (!ScFindDevice (View, Wrapper == 1 ? "GPI1" : "GPI2", "QCOM0F88", &Name, &DevEnd) ||
      !ScFindCrsRegion (View, Name, DevEnd, Base, 0x58000, First, 4, 50, &Reg) ||
      !ScBytes (View, Name + 19, Wrapper == 1 ? "\010_UID\001" : "\010_UID\012\002",
                Wrapper == 1 ? 6 : 7) ||
      Reg < Name + 19 ||
      !ScBytes (View, Reg - 19, "_STA\000\244GPST", 10) ||
      !FindGpok (View, &GpokValPos)) {
    return EFI_NO_MAPPING;
  }
  Out->Base = Base;
  Out->Length = 0x58000;
  Out->Irq = First + Slot - 1;
  Out->Wrapper = Wrapper;
  Out->Engine = Slot;
  Out->Uid = Wrapper;
  Out->Enabled = (BOOLEAN)(View->Dsdt[GpokValPos] == 0x0f);
  return EFI_SUCCESS;
}

STATIC VOID
ClockState (SC8_RECORD *R)
{
  STATIC CONST CHAR8 *CONST Names[] = {
    "gcc_qupv3_wrap_1_m_ahb_clk", "gcc_qupv3_wrap_1_s_ahb_clk",
    "gcc_qupv3_wrap1_core_clk", "gcc_qupv3_wrap1_core_2x_clk",
    "gcc_qupv3_wrap_2_m_ahb_clk", "gcc_qupv3_wrap_2_s_ahb_clk",
    "gcc_qupv3_wrap2_core_clk", "gcc_qupv3_wrap2_core_2x_clk"
  };
  SC8_CLOCK *Clock;
  UINTN I, Id;
  BOOLEAN Enabled;
  EFI_STATUS S = ScLocate (&mClockGuid, (VOID **)&Clock);
  if (S == EFI_SUCCESS && !ScVector (Clock, 0x1000b, 4)) { S = EFI_INCOMPATIBLE_VERSION; }
  R->Value[5] = ScStatus (S);
  if (S != EFI_SUCCESS) { return; }
  for (I = 0; I < ARRAY_SIZE (Names); ++I) {
    Id = 0;
    // V047 can return success without filling the output in its inactive path.
    // Its IsEnabled dispatch also requires the clock type tag at bits 16..23.
    if (Clock->GetId (Clock, Names[I], &Id) == EFI_SUCCESS && (Id & 0xff0000) == 0x10000) {
      R->Value[6] |= 1U << I;
      Enabled = FALSE;
      if (Clock->IsEnabled (Clock, Id, &Enabled) == EFI_SUCCESS) {
        R->Value[7] |= 1U << I;
        if (Enabled) { R->Value[8] |= 1U << I; }
      }
    }
  }
}

STATIC EFI_STATUS EFIAPI
Collect (CONST SC8_VIEW *View, SC8_TABLE_DATA *Table)
{
  SC8_RECORD *R = &Table->Record[SC8_GPI];
  SC8_ROUTE Route;
  SC8_NATIVE_GPI *Io;
  UINT32 W, Slot;
  UINTN GpokValPos = 0;
  EFI_STATUS S = Native (&Io);
  R->Value[0] = ScStatus (S);
  if (S == EFI_SUCCESS) {
    R->NativeRevision = (UINT32)Io->Revision;
    R->Flags |= SC8_NATIVE_ABI;
  } else if (S != EFI_NOT_FOUND) {
    R->Flags |= SC8_CONFLICT;
  }
  R->Flags |= SC8_DEFERRED;
  for (W = 1; W <= 2; ++W) {
    for (Slot = 1; Slot <= 4; ++Slot) {
      if (Resolve (View, W, Slot, &Route) == EFI_SUCCESS) {
        R->Value[W] |= 1U << Slot;
        if (Route.Enabled) { R->Value[3] |= 1U << (W - 1); }
      }
    }
  }
  ClockState (R);
  if (R->Value[7]) { R->Flags |= SC8_NATIVE_READ; }
  if (R->Value[1] != 0x1e || R->Value[2] != 0x1e || !FindGpok (View, &GpokValPos)) { return EFI_NO_MAPPING; }
  R->Flags |= SC8_AML_MATCH;
  R->Value[4] = View->Dsdt[GpokValPos];
  if (R->Value[7] != 255) { R->Flags |= SC8_PARTIAL; }
  R->Value[9] = SC_DMA_MARK;
  if (S == EFI_NOT_FOUND && Table->Phase == 2) {
    if (!mProbed) {
      SC_DMA_REQUEST Q;
      ZeroMem (&Q, sizeof (Q));
      Q.Operation = SC_DMA_I2C_TEST;
      Q.Port = 12;
      mProbed = TRUE;
      mProbeStatus = ScDmaRequest (View, &Q, &mProbe);
    }
    R->Value[10] = ScDmaPack (&mProbe);
    R->Value[11] = mProbe.Detail;
    if (mProbeStatus == EFI_SUCCESS) {
      R->Flags &= ~SC8_DEFERRED;
      R->Flags |= SC8_FROM_BOARD;
    } else { R->Flags |= SC8_PARTIAL; }
    return mProbeStatus;
  }
  return S;
}

STATIC SC8_GPI_API mApi = { { SC8_REVISION, 73, Collect }, Resolve, Native };

EFI_STATUS EFIAPI
ScGpiEntry (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System)
{
  return DmInstall (Image, &mApi);
}
