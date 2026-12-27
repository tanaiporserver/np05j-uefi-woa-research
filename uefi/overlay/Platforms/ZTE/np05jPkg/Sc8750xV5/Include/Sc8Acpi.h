// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef NP05J_SC8_ACPI_H
#define NP05J_SC8_ACPI_H
#include "Sc8.h"

typedef struct _SC8_WIN_ACPI SC8_WIN_ACPI;
struct _SC8_WIN_ACPI {
  UINT64 Revision;
  EFI_STATUS (EFIAPI *Set)(SC8_WIN_ACPI *, UINT32 Part, BOOLEAN Disable);
  EFI_STATUS (EFIAPI *Get)(SC8_WIN_ACPI *, UINT32 *Mask);
};

typedef struct {
  SC8_PROVIDER   Base;
  SC8_WIN_ACPI   *Published;
  EFI_STATUS     ProbeStatus;
  EFI_STATUS     PublishStatus;
  UINT32         ChipId;
  UINT32         Mask;
  UINT32         Valid;
  UINT32         ChipRevision;
} SC8_WIN_INFO;

typedef EFI_STATUS (EFIAPI *SC8_GET_AML)(VOID *Buffer, UINTN Size, BOOLEAN Prefix);
typedef EFI_STATUS (EFIAPI *SC8_SET_AML)(VOID **Buffer, UINTN Size);

typedef struct _SC8_QCOM_ACPI SC8_QCOM_ACPI;
struct _SC8_QCOM_ACPI {
  UINT64 Revision;
  VOID *GetTable;
  EFI_STATUS (EFIAPI *GetSize)(SC8_QCOM_ACPI *, UINTN *Before, UINTN *After, UINTN *Count);
  VOID *RegisterTable;
  EFI_STATUS (EFIAPI *RegisterAml)(SC8_QCOM_ACPI *, CHAR8 *Name, UINT32 Mode,
                                   SC8_GET_AML Get, SC8_SET_AML Set);
  VOID *RegisterDevices, *RegisterTableEx, *RegisterAmlEx;
};
STATIC_ASSERT (OFFSET_OF (SC8_QCOM_ACPI, RegisterAml) == 0x20, "V093 +0x20");
STATIC_ASSERT (OFFSET_OF (SC8_WIN_ACPI, Get) == 0x10, "S108 getter");

STATIC inline BOOLEAN
IsDpbm (CONST VOID *Aml, UINTN Length)
{
  return (BOOLEAN)(Aml && Length == 10 && CompareMem (Aml, "\010DPBM\014", 6) == 0);
}

STATIC inline BOOLEAN
ScFindDpbm (CONST SC8_VIEW *V, UINTN *OutPos)
{
  UINTN Pos, Dup;
  if (!V || !V->Dsdt || !OutPos || V->Length < 10) {
    return FALSE;
  }
  if (!ScFindBytes (V, 0, V->Length, "\010DPBM\014", 6, &Pos)) {
    return FALSE;
  }
  if (Pos > V->Length - 10 || !IsDpbm (V->Dsdt + Pos, 10)) {
    return FALSE;
  }
  if (ScFindBytes (V, Pos + 10, V->Length, "\010DPBM\014", 6, &Dup)) {
    return FALSE;
  }
  *OutPos = Pos;
  return TRUE;
}
#endif
