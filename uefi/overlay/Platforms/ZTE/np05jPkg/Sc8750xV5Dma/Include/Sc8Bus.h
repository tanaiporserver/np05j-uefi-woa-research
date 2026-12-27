// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef NP05J_SC8_BUS_H
#define NP05J_SC8_BUS_H
#include "Sc8.h"
#include "Sc8Dma.h"

typedef struct {
  UINT64 Revision;
  EFI_STATUS (EFIAPI *Register)(VOID *);
  EFI_STATUS (EFIAPI *Save)(VOID *, VOID *);
  EFI_STATUS (EFIAPI *Status)(VOID *, UINT32, VOID *);
  EFI_STATUS (EFIAPI *Poll)(VOID *);
  EFI_STATUS (EFIAPI *Command)(VOID *, UINT32, UINT32, UINT32, VOID *);
  EFI_STATUS (EFIAPI *Transfer)(VOID *);
  EFI_STATUS (EFIAPI *Deregister)(VOID *);
  EFI_STATUS (EFIAPI *Active)(VOID *, BOOLEAN);
} SC8_NATIVE_GPI;
STATIC_ASSERT (OFFSET_OF (SC8_NATIVE_GPI, Active) == 0x40, "GPI v1.2");

typedef struct {
  UINT32 FrequencyKhz, Address, Mode, StretchUs, Config1, Config2;
} SC8_I2C_SLAVE;
typedef struct {
  UINT8 *Buffer;
  UINT32 Length, Flags, Command;
} SC8_I2C_DESCRIPTOR;
typedef VOID (EFIAPI *SC8_I2C_CB)(UINT32 Status, UINT32 Done, VOID *Context);
typedef UINT32 (EFIAPI *SC8_I2C_RW)(VOID *, SC8_I2C_SLAVE *, UINT16, UINT16, UINT8 *,
                                   UINT16, UINT32 *, UINT32);
typedef struct {
  UINT64 Revision;
  UINT32 (EFIAPI *Open)(UINT32 Instance, VOID **Handle);
  SC8_I2C_RW Read;
  SC8_I2C_RW Write;
  UINT32 (EFIAPI *Transfer)(VOID *, SC8_I2C_SLAVE *, SC8_I2C_DESCRIPTOR *, UINT16,
                            SC8_I2C_CB, VOID *, UINT32, UINT32 *);
  UINT32 (EFIAPI *Close)(VOID *);
} SC8_NATIVE_I2C;
STATIC_ASSERT (sizeof (SC8_I2C_DESCRIPTOR) == 24 && sizeof (SC8_I2C_SLAVE) == 24, "I2C buffers");
STATIC_ASSERT (OFFSET_OF (SC8_NATIVE_I2C, Close) == 0x28, "I2C v1.0");

// SpiDeviceInfoType on ARM64, with the three bytes of padding made explicit.
typedef struct {
  UINT32 ClockMode, ClockPolarity, ShiftMode, DeassertNs, MinHz, MaxHz;
  UINT32 CsPolarity, CsMode;
  BOOLEAN HighSpeed;
  UINT8 Reserved[3];
  UINT32 SlaveNumber, CoreMode, Bits, Loopback;
} SC8_SPI_DEVICE;
STATIC_ASSERT (sizeof (SC8_SPI_DEVICE) == 52 && OFFSET_OF (SC8_SPI_DEVICE, Bits) == 44, "SPI config");

// The common private wire configuration constructed by S144 and V059, plus
// the descriptor's keep-CS bit. No pointers to queue or hardware state.
typedef struct {
  UINT32 Mode, CsPolarity, ByteOrder;
  UINT8 Bits, Slave, Pad[2];
  UINT32 Hertz;
  UINT8 Reserved, Deassert, Reserved2, Loopback;
  UINT8 KeepCs;
} SC8_SPI_PLAN;
STATIC_ASSERT (OFFSET_OF (SC8_SPI_PLAN, KeepCs) == 24, "SPI plan");

typedef struct {
  UINT64 Revision;
  UINT32 (EFIAPI *Open)(UINT32 Instance, VOID **Handle);
  UINT32 (EFIAPI *Transfer)(VOID *, SC8_SPI_DEVICE *, CONST UINT8 *, UINT32, UINT8 *, UINT32);
  UINT32 (EFIAPI *Close)(VOID *);
} SC8_NATIVE_SPI;
STATIC_ASSERT (sizeof (SC8_NATIVE_SPI) == 0x20, "Only three SPI operations are typed");

typedef struct {
  UINT32 Base;
  UINT32 Length;
  UINT32 Irq;
  UINT32 Wrapper;
  UINT32 Engine;
  UINT32 Uid;
  BOOLEAN Enabled;
  BOOLEAN Hub;
  UINT32 Timing[7];
} SC8_ROUTE;

typedef struct {
  SC8_PROVIDER Base;
  EFI_STATUS (EFIAPI *Resolve)(CONST SC8_VIEW *View, UINT32 Wrapper, UINT32 Slot, SC8_ROUTE *Out);
  EFI_STATUS (EFIAPI *Native)(SC8_NATIVE_GPI **Io);
} SC8_GPI_API;

// Convert only the proven offset cycles from S074. Buffers stay with the caller.
typedef EFI_STATUS (EFIAPI *SC8_CONVERT_I2C)(
  CONST SC8_I2C_DESCRIPTOR *In, UINT16 Count, UINT16 Width,
  SC8_I2C_DESCRIPTOR *Out, UINT16 Capacity);

typedef struct {
  SC8_PROVIDER Base;
  EFI_STATUS (EFIAPI *Resolve)(CONST SC8_VIEW *View, UINT32 Uid, UINT32 Khz, SC8_ROUTE *Out);
  EFI_STATUS (EFIAPI *Native)(SC8_NATIVE_I2C **Io);
  SC8_CONVERT_I2C Convert;
  // Optional synchronous call on an already opened, caller-owned V029 handle.
  EFI_STATUS (EFIAPI *Transfer)(VOID *Handle, SC8_I2C_SLAVE *Slave,
                               CONST SC8_I2C_DESCRIPTOR *In, UINT16 Count, UINT16 Width,
                               UINT32 *Done, UINT32 *BusStatus);
  // DMA profile extension. Check gNpScDmaProtocolGuid before using the tail.
  EFI_STATUS (EFIAPI *Dma)(CONST SC8_VIEW *View, UINT32 Uid, CONST SC8_I2C_SLAVE *Slave,
                           CONST SC8_I2C_DESCRIPTOR *In, UINT16 Count, UINT16 Width,
                           SC_DMA_RESULT *Result);
} SC8_I2C_API;

typedef struct {
  SC8_PROVIDER Base;
  EFI_STATUS (EFIAPI *Resolve)(CONST SC8_VIEW *View, SC8_ROUTE *Out);
  EFI_STATUS (EFIAPI *Native)(SC8_NATIVE_SPI **Io);
  EFI_STATUS (EFIAPI *Prepare)(CONST SC8_SPI_DEVICE *Device, SC8_SPI_PLAN *Plan);
  EFI_STATUS (EFIAPI *Bind)(CONST SC8_VIEW *View, UINT32 Uid, SC8_NATIVE_SPI **Io);
  EFI_STATUS (EFIAPI *Dma)(CONST SC8_VIEW *View, UINT32 Instance, CONST SC8_SPI_DEVICE *Device,
                           CONST UINT8 *Tx, UINT32 TxBytes, UINT8 *Rx, UINT32 RxBytes,
                           SC_DMA_RESULT *Result);
} SC8_SPI_API;

// Read only the observed, narrow NP05J AML encodings. An unknown encoding is
// unsupported. Searches are strictly bounded by DSDT length and Device PkgLength.
STATIC inline BOOLEAN
ScDeviceSpan (CONST SC8_VIEW *V, UINTN NameAt, CONST CHAR8 *Name, CONST CHAR8 *Hid,
              UINTN *OutEnd)
{
  UINTN P, Size;
  if (NameAt < 4 || !ScBytes (V, NameAt, Name, 4) ||
      !ScBytes (V, NameAt + 4, "\010_HID\015", 6) ||
      !ScBytes (V, NameAt + 10, Hid, 9)) { return FALSE; }
  if (ScBytes (V, NameAt - 4, "\133\202", 2)) {
    P = NameAt - 2;
    if ((V->Dsdt[P] & 0xf0U) != 0x40U) { return FALSE; }
    Size = (V->Dsdt[P] & 15U) + ((UINTN)V->Dsdt[P + 1] << 4);
  } else if (ScBytes (V, NameAt - 3, "\133\202", 2)) {
    P = NameAt - 1;
    Size = V->Dsdt[P];
    if (Size >= 64) { return FALSE; }
  } else {
    return FALSE;
  }
  if (P + Size > V->Length || NameAt + 19 > P + Size) {
    return FALSE;
  }
  if (OutEnd) {
    *OutEnd = P + Size;
  }
  return TRUE;
}

STATIC inline BOOLEAN
ScDevice (CONST SC8_VIEW *V, UINTN NameAt, CONST CHAR8 *Name, CONST CHAR8 *Hid,
          UINTN RequiredEnd)
{
  UINTN End;
  return (BOOLEAN)(ScDeviceSpan (V, NameAt, Name, Hid, &End) && RequiredEnd <= End);
}

STATIC inline BOOLEAN
ScFindDevice (CONST SC8_VIEW *V, CONST CHAR8 *Name, CONST CHAR8 *Hid,
              UINTN *OutNameAt, UINTN *OutEnd)
{
  UINTN Cursor = 4, Hit, End, MatchAt = 0, MatchEnd = 0;
  BOOLEAN Found = FALSE;
  if (!V || !V->Dsdt || !Name || !Hid || !OutNameAt || !OutEnd || V->Length < 23) {
    return FALSE;
  }
  while (ScFindBytes (V, Cursor, V->Length, Name, 4, &Hit)) {
    if (ScDeviceSpan (V, Hit, Name, Hid, &End)) {
      if (Found) {
        return FALSE;
      }
      Found = TRUE;
      MatchAt = Hit;
      MatchEnd = End;
    }
    Cursor = Hit + 1;
  }
  if (!Found) {
    return FALSE;
  }
  *OutNameAt = MatchAt;
  *OutEnd = MatchEnd;
  return TRUE;
}

STATIC inline BOOLEAN
ScRegion (CONST SC8_VIEW *V, UINTN Off, UINT32 Base, UINT32 Length, UINT32 First,
          UINTN Irqs, UINTN ResourceBytes)
{
  UINTN I;
  CONST UINT8 *P;
  if (Off < 9 || Off > V->Length || ResourceBytes > V->Length - Off ||
      Irqs > 4 || ResourceBytes < 14 + 9 * Irqs || ResourceBytes > 60 ||
      !ScBytes (V, Off - 9, "\010_CRS\021", 6) ||
      !ScBytes (V, Off, "\206\011\000\001", 4)) { return FALSE; }
  P = V->Dsdt + Off;
  if (P[-3] != ResourceBytes + 3 || P[-2] != 0x0a || P[-1] != ResourceBytes ||
      ReadUnaligned32 ((CONST UINT32 *)(P + 4)) != Base ||
      ReadUnaligned32 ((CONST UINT32 *)(P + 8)) != Length ||
      P[ResourceBytes - 2] != 0x79 || P[ResourceBytes - 1] != 0) { return FALSE; }
  for (I = 0; I < Irqs; ++I) {
    UINTN Pos = Off + 12 + 9 * I;
    if (!ScBytes (V, Pos, "\211\006\000\001\001", 5) ||
        ReadUnaligned32 ((CONST UINT32 *)(V->Dsdt + Pos + 5)) != First + I) {
      return FALSE;
    }
  }
  return TRUE;
}

STATIC inline BOOLEAN
ScFindCrsRegion (CONST SC8_VIEW *V, UINTN Start, UINTN End, UINT32 Base, UINT32 Length,
                 UINT32 First, UINTN Irqs, UINTN ResourceBytes, UINTN *OutOff)
{
  UINTN Cursor = Start, Hit, Off;
  if (!V || !V->Dsdt || !OutOff || End > V->Length || Start > End) {
    return FALSE;
  }
  while (ScFindBytes (V, Cursor, End, "\010_CRS\021", 6, &Hit)) {
    Off = Hit + 9;
    if (Off <= End && ResourceBytes <= End - Off &&
        ScRegion (V, Off, Base, Length, First, Irqs, ResourceBytes)) {
      *OutOff = Off;
      return TRUE;
    }
    Cursor = Hit + 1;
  }
  return FALSE;
}
#endif
