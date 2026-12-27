/** @file
  Np05jAcpiPlatformCore.h — Portable AML Variable & DSDT Table Patch Core.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef __NP05J_ACPI_PLATFORM_CORE_H__
#define __NP05J_ACPI_PLATFORM_CORE_H__

#ifdef NP05J_HOST_TEST
  #include <stddef.h>
  #include <stdint.h>
#else
  #include <Base.h>
  typedef UINT8  uint8_t;
  typedef UINT16 uint16_t;
  typedef UINT32 uint32_t;
  typedef UINT64 uint64_t;
  typedef INT32  int32_t;
  typedef UINTN  size_t;
#endif

#define NP05J_ACPI_NAME_SEG_LEN        4U
#define NP05J_ACPI_AML_HDR_SIZE        6U
#define NP05J_ACPI_SCRATCH_MIN_SIZE    24U
#define NP05J_ACPI_MAX_TABLE_CBS       32U
#define NP05J_ACPI_MAX_AML_CBS         64U
#define NP05J_ACPI_MAX_STA_PATCHES     64U
#define NP05J_ACPI_MAX_DEV_NAME        64U

#define NP05J_ACPI_GETMODE_PREFIX      0x1U
#define NP05J_ACPI_GETMODE_POSTFIX     0x2U
#define NP05J_ACPI_GETMODE_BOTH        0x3U

typedef enum {
  NP05J_AML_VAL_UNKNOWN = 0,
  NP05J_AML_VAL_ZERO,
  NP05J_AML_VAL_ONE,
  NP05J_AML_VAL_BYTE,
  NP05J_AML_VAL_WORD,
  NP05J_AML_VAL_DWORD,
  NP05J_AML_VAL_QWORD,
  NP05J_AML_VAL_STRING,
  NP05J_AML_VAL_BUFFER
} NP05J_AML_VAL_KIND;

typedef struct {
  size_t             ObjOffset;   /* Offset of 0x08 NameOp */
  size_t             ObjSize;     /* Total bytes including 0x08 + Name4 + DataObj */
  size_t             PayloadSize; /* Bytes of DataObj payload (excluding prefix) */
  uint8_t            PrefixOp;    /* Byte at ObjOffset + 5 */
  NP05J_AML_VAL_KIND Kind;
} NP05J_AML_VAR_LOC;

typedef int (*NP05J_AML_SET_CB)(
  void   **Buffer,
  size_t   BufferSize,
  void    *Context
  );

typedef int (*NP05J_AML_GET_CB)(
  const void *Buffer,
  size_t      BufferSize,
  int         IsPrefix,
  void       *Context
  );

void
Np05jAcpiUpdateChecksum (
  uint8_t *Table,
  size_t   TableLen
  );

int
Np05jAcpiFindNameOp (
  const uint8_t     *Aml,
  size_t             AmlLen,
  const char         Name4[NP05J_ACPI_NAME_SEG_LEN],
  NP05J_AML_VAR_LOC *OutLoc
  );

int
Np05jAcpiSetIntegerVarIfChangedNoChecksum (
  uint8_t    *Table,
  size_t      TableLen,
  const char  Name4[NP05J_ACPI_NAME_SEG_LEN],
  uint64_t    Value,
  int        *OutChanged
  );

int
Np05jAcpiSetIntegerVarNoChecksum (
  uint8_t    *Table,
  size_t      TableLen,
  const char  Name4[NP05J_ACPI_NAME_SEG_LEN],
  uint64_t    Value
  );

int
Np05jAcpiSetIntegerVar (
  uint8_t    *Table,
  size_t      TableLen,
  const char  Name4[NP05J_ACPI_NAME_SEG_LEN],
  uint64_t    Value
  );

int
Np05jAcpiInvokeAmlVarCallbacks (
  uint8_t          *Table,
  size_t            TableLen,
  const char        Name4[NP05J_ACPI_NAME_SEG_LEN],
  uint32_t          GetMode,
  NP05J_AML_GET_CB  GetCb,
  NP05J_AML_SET_CB  SetCb,
  void             *Context
  );

int
Np05jAcpiPatchDeviceSta (
  uint8_t    *Table,
  size_t      TableLen,
  const char *DeviceName,
  uint8_t     StaStatus
  );

#endif /* __NP05J_ACPI_PLATFORM_CORE_H__ */
