// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef NP05J_SC8_CMD_DB_H
#define NP05J_SC8_CMD_DB_H
#include "Sc8.h"

typedef struct {
  CHAR8 Id[9];
  UINT32 Address;
  UINT32 Type;
  UINT32 Hint;
} SC8_DB_INPUT;

typedef struct {
  CHAR8 Id[9];
  UINT32 Address;
  UINT32 Priority[2];
  UINT32 Length;
  UINT16 Version;
} SC8_DB_OUTPUT;

typedef struct _SC8_NATIVE_DB SC8_NATIVE_DB;
struct _SC8_NATIVE_DB {
  UINT64 Revision;
  EFI_STATUS (EFIAPI *Query)(SC8_NATIVE_DB *, SC8_DB_INPUT *, SC8_DB_OUTPUT *, UINT8 *, UINT32 *);
  EFI_STATUS (EFIAPI *Address)(SC8_NATIVE_DB *, CONST CHAR8 *, UINT32 *);
  EFI_STATUS (EFIAPI *PriorityByAddress)(SC8_NATIVE_DB *, UINT32, UINT8, UINT32 *);
  EFI_STATUS (EFIAPI *PriorityById)(SC8_NATIVE_DB *, CONST CHAR8 *, UINT8, UINT32 *);
  EFI_STATUS (EFIAPI *Version)(SC8_NATIVE_DB *, CONST CHAR8 *, UINT16 *);
  EFI_STATUS (EFIAPI *Length)(SC8_NATIVE_DB *, CONST CHAR8 *, UINT32 *);
  EFI_STATUS (EFIAPI *Aux)(SC8_NATIVE_DB *, CONST CHAR8 *, UINT8 *, UINT8 *, UINT32 *);
  EFI_STATUS (EFIAPI *Slave)(SC8_NATIVE_DB *, CONST CHAR8 *, UINT32 *);
};
STATIC_ASSERT (sizeof (SC8_DB_INPUT) == 24 && sizeof (SC8_DB_OUTPUT) == 32, "CMD DB ABI");
STATIC_ASSERT (OFFSET_OF (SC8_NATIVE_DB, Slave) == 0x40, "CMD DB last slot");

typedef struct {
  SC8_PROVIDER Base;
  EFI_STATUS (EFIAPI *Read)(CONST CHAR8 *Key, UINT8 Driver, SC8_RESOURCE *Result,
                            UINT8 *Aux, UINTN Capacity);
} SC8_CMD_DB;
#endif
