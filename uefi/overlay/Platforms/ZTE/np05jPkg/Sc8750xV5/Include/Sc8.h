// SPDX-License-Identifier: BSD-2-Clause-Patent
// Boot Services protocols only. OEM8 reports resource IDs and MMIO bases,
// never executable or live Boot Services pointers.
#ifndef NP05J_SC8_H
#define NP05J_SC8_H
#include <Uefi.h>
#include <IndustryStandard/Acpi.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>

#define SC8_REVISION  0x00010000U
#define SC8_TABLE     SIGNATURE_32('O','E','M','8')
#define SC8_COUNT     8
#define SC8_KEYS      16
#define SC8_CMD       0
#define SC8_PROXY     1
#define SC8_PIL       2
#define SC8_GPI       3
#define SC8_I2C       4
#define SC8_SPI       5
#define SC8_WIN       6
#define SC8_ACPI      7

// Per-record flags: discovery of a service is distinct from testing its behavior.
#define SC8_SOURCE_RAN   BIT0
#define SC8_NATIVE_ABI   BIT1
#define SC8_NATIVE_READ  BIT2
#define SC8_AML_MATCH    BIT3
#define SC8_DEFERRED     BIT4
#define SC8_PARTIAL      BIT5
#define SC8_CONFLICT     BIT6
#define SC8_FROM_BOARD   BIT7

typedef struct {
  UINT32 Source;
  UINT32 Status;   // EFI status, with the error bit moved to bit 31
  UINT32 Flags;
  UINT32 NativeRevision;
  UINT32 Value[12];
} SC8_RECORD;

typedef struct {
  CHAR8  Key[8];   // ASCII, zero-padded
  UINT32 Address;
  UINT16 Version;
  UINT8  Slave;
  UINT8  Length;
  UINT32 Priority;
  UINT32 Status;
} SC8_RESOURCE;

typedef struct {
  EFI_ACPI_DESCRIPTION_HEADER Header;
  UINT32 Schema;
  UINT32 Phase;       // 1 EndOfDxe, 2 ReadyToBoot, 3 explicit EFI snapshot
  UINT32 Started;
  UINT32 Succeeded;
  UINT32 Native;
  UINT32 Aml;
  UINT32 OriginalTables;
  SC8_RECORD   Record[SC8_COUNT];
  SC8_RESOURCE Resource[SC8_KEYS];
} SC8_TABLE_DATA;
STATIC_ASSERT (sizeof (SC8_TABLE_DATA) == 960, "OEM8 v1 size");
STATIC_ASSERT (OFFSET_OF (SC8_TABLE_DATA, Record) == 64, "OEM8 v1 record offset");

typedef struct {
  CONST UINT8 *Dsdt;
  UINTN       Length;
  UINT32      TableMask;
  UINT32      ChecksumMask;
  UINTN       TableCount;
} SC8_VIEW;

typedef EFI_STATUS (EFIAPI *SC8_COLLECT)(CONST SC8_VIEW *View, SC8_TABLE_DATA *Table);

typedef struct {
  UINT32 Revision;
  UINT32 Source;
  SC8_COLLECT Collect;
} SC8_PROVIDER;

typedef struct {
  UINT32 Revision;
  EFI_STATUS (EFIAPI *Snapshot)(SC8_TABLE_DATA *Buffer);
  EFI_STATUS (EFIAPI *Publish)(VOID);
  EFI_STATUS LastPublish;
  UINTN      TableKey;
} SC8_PLATFORM;

extern EFI_GUID gNpScCmdDbProtocolGuid;
extern EFI_GUID gNpScPilProxyProtocolGuid;
extern EFI_GUID gNpScPilProtocolGuid;
extern EFI_GUID gNpScGpiProtocolGuid;
extern EFI_GUID gNpScI2cProtocolGuid;
extern EFI_GUID gNpScSpiProtocolGuid;
extern EFI_GUID gNpScWinAcpiUpdateProtocolGuid;
extern EFI_GUID gNpScAcpiPlatformProtocolGuid;
extern EFI_GUID gEfiWinAcpiUpdateProtocolGuid;

STATIC inline UINT32
ScStatus (EFI_STATUS Status)
{
  return (EFI_ERROR (Status) ? BIT31 : 0) | ((UINT32)Status & 0x7fffffffU);
}

STATIC inline EFI_STATUS
ScLocate (EFI_GUID *Guid, VOID **Api)
{
  EFI_STATUS Status;
  *Api = NULL;
  Status = gBS->LocateProtocol (Guid, NULL, Api);
  if (Status != EFI_SUCCESS) {
    *Api = NULL;
    return Status;
  }
  return (*Api != NULL) ? EFI_SUCCESS : EFI_NOT_FOUND;
}

STATIC inline EFI_STATUS
ScInstall (EFI_HANDLE ImageHandle, EFI_GUID *Guid, VOID *Api)
{
  EFI_STATUS Status;
  VOID *Existing;
  Status = ScLocate (Guid, &Existing);
  if (Status != EFI_NOT_FOUND) {
    return (Status == EFI_SUCCESS) ? EFI_ALREADY_STARTED : Status;
  }
  return gBS->InstallProtocolInterface (&ImageHandle, Guid, EFI_NATIVE_INTERFACE, Api);
}

STATIC inline BOOLEAN
ScBytes (CONST SC8_VIEW *V, UINTN Offset, CONST VOID *Bytes, UINTN Length)
{
  if (V->Dsdt == NULL || Offset > V->Length || Length > V->Length - Offset) {
    return FALSE;
  }
  return (BOOLEAN)(CompareMem (V->Dsdt + Offset, Bytes, Length) == 0);
}

STATIC inline BOOLEAN
ScFindBytes (CONST SC8_VIEW *V, UINTN Start, UINTN End, CONST VOID *Bytes, UINTN Length,
             UINTN *Found)
{
  UINTN Pos, Limit;
  if (V == NULL || V->Dsdt == NULL || Bytes == NULL || Found == NULL ||
      Length == 0 || End > V->Length || Start > End || Length > End - Start) {
    return FALSE;
  }
  Limit = End - Length;
  for (Pos = Start; Pos <= Limit; ++Pos) {
    if (CompareMem (V->Dsdt + Pos, Bytes, Length) == 0) {
      *Found = Pos;
      return TRUE;
    }
  }
  return FALSE;
}

// Restrict direct access to pointer vectors whose revision and slot count are
// specified by the matching target BSP. No call is made through an untyped slot.
STATIC inline BOOLEAN
ScVector (CONST VOID *Api, UINT64 Revision, UINTN Slots)
{
  UINTN I;
  UINT64 Rev;
  UINTN Address;
  if (Api == NULL) {
    return FALSE;
  }
  CopyMem (&Rev, Api, sizeof (Rev));
  if (Rev != Revision) {
    return FALSE;
  }
  for (I = 0; I < Slots; ++I) {
    CopyMem (&Address, (CONST UINT8 *)Api + 8 + I * sizeof (UINTN), sizeof (Address));
    if (Address == 0 || (Address & 3) != 0) {
      return FALSE;
    }
  }
  return TRUE;
}
#endif
