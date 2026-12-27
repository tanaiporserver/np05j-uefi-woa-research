/** @file
  Np05jQcomAcpiPlatform.h — Clean ABI-exact NP05J declaration of
  EFI_QCOM_ACPIPLATFORM_PROTOCOL (Revision 4 / 0x10004).

  Matches Qualcomm BOOT.MXF.2.5.1 QcomPkg/Include/Protocol/EFIAcpiPlatform.h.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef __NP05J_QCOM_ACPIPLATFORM_H__
#define __NP05J_QCOM_ACPIPLATFORM_H__

#include <Uefi.h>

#define EFI_QCOM_ACPIPLATFORM_PROTOCOL_GUID \
  { 0x570800BE, 0x5485, 0x4E42, { 0x98, 0x6A, 0x8A, 0x4F, 0xC4, 0xFD, 0xC8, 0xD4 } }

extern EFI_GUID gQcomAcpiPlatformProtocolGuid;

#define EFI_ACPIPLATFORM_REVISION_4  0x0000000000010004ULL
#define ACPIPLATFORM_REVISION        EFI_ACPIPLATFORM_REVISION_4

#define ACPI_TABLE_SIGNATURE_ALL     0x0U
#define AML_NAMESTRING_LENGTH        4U
#define AML_NULL_CHAR                0x00U
#define AML_NAMESPACE_HEADER_SIZE    (2U + AML_NAMESTRING_LENGTH)
#define ACPI_MAX_DEVICE_NAME_SIZE    64U
#define ACPI_MAX_DSDT_DEVICES        64U

typedef enum {
  GETMODE_PREFIX  = 0x1,
  GETMODE_POSTFIX = 0x2,
  GETMODE_BOTH    = 0x3
} GETMODE;

typedef struct {
  VOID   *Table;
  UINTN   TableSize;
  UINT32  Signature;
} AcpiTableEntry;

typedef struct {
  VOID   *AmlVariable;
  UINTN   AmlVariableSize;
  CHAR8   AmlVariableName[AML_NAMESTRING_LENGTH];
  UINTN   TableOffset;
} AmlVariableEntry;

typedef struct _EFI_QCOM_ACPIPLATFORM_PROTOCOL EFI_QCOM_ACPIPLATFORM_PROTOCOL;

typedef
EFI_STATUS
(EFIAPI *ACPITableGetCallbackPtr)(
  IN VOID    *AcpiTable,
  IN UINTN    AcpiTableSize,
  IN BOOLEAN  IsPrefix
  );

typedef
EFI_STATUS
(EFIAPI *ACPIGetTableCallbackEx)(
  IN VOID    *AcpiTable,
  IN UINTN    AcpiTableSize,
  IN BOOLEAN  IsPrefix,
  IN VOID    *CallbackContext OPTIONAL
  );

typedef
EFI_STATUS
(EFIAPI *ACPITableSetCallbackPtr)(
  IN OUT VOID  **AcpiTable,
  IN OUT UINTN  *AcpiTableSize
  );

typedef
EFI_STATUS
(EFIAPI *ACPISetTableCallbackEx)(
  IN OUT VOID  **AcpiTable,
  IN OUT UINTN  *AcpiTableSize,
  IN     VOID   *CallbackContext OPTIONAL
  );

typedef
EFI_STATUS
(EFIAPI *AMLVariableGetCallbackPtr)(
  IN VOID    *AmlVariableBuffer,
  IN UINTN    AmlVariableBufferSize,
  IN BOOLEAN  IsPrefix
  );

typedef
EFI_STATUS
(EFIAPI *AMLGetVariableCallbackEx)(
  IN VOID    *AmlVariableBuffer,
  IN UINTN    AmlVariableBufferSize,
  IN BOOLEAN  IsPrefix,
  IN VOID    *CallbackContext OPTIONAL
  );

typedef
EFI_STATUS
(EFIAPI *AMLVariableSetCallbackPtr)(
  IN OUT VOID  **AmlVariableBuffer,
  IN     UINTN   AmlVariableBufferSize
  );

typedef
EFI_STATUS
(EFIAPI *AMLSetVariableCallbackEx)(
  IN OUT VOID  **AmlVariableBuffer,
  IN     UINTN   AmlVariableBufferSize,
  IN     VOID   *CallbackContext OPTIONAL
  );

typedef
EFI_STATUS
(EFIAPI *EFI_ACPI_PLATFORM_REGISTER)(
  IN EFI_QCOM_ACPIPLATFORM_PROTOCOL *This,
  IN UINT32                          TableSignature,
  IN GETMODE                         GetMode,
  IN ACPITableGetCallbackPtr         GetTableCallback,
  IN ACPITableSetCallbackPtr         SetTableCallback
  );

typedef
EFI_STATUS
(EFIAPI *EFI_ACPI_PLATFORM_REGISTER_EX)(
  IN EFI_QCOM_ACPIPLATFORM_PROTOCOL *This,
  IN UINT32                          TableSignature,
  IN GETMODE                         GetMode,
  IN ACPIGetTableCallbackEx          GetTableCallbackEx,
  IN ACPISetTableCallbackEx          SetTableCallbackEx,
  IN VOID                           *CallbackContext OPTIONAL
  );

typedef
EFI_STATUS
(EFIAPI *EFI_ACPI_AML_VARIABLE_REGISTER)(
  IN EFI_QCOM_ACPIPLATFORM_PROTOCOL *This,
  IN CHAR8                           VariableName[AML_NAMESTRING_LENGTH],
  IN GETMODE                         GetMode,
  IN AMLVariableGetCallbackPtr       GetAmlVariableCallback,
  IN AMLVariableSetCallbackPtr       SetAmlVariableCallback
  );

typedef
EFI_STATUS
(EFIAPI *EFI_ACPI_AML_VARIABLE_REGISTER_EX)(
  IN EFI_QCOM_ACPIPLATFORM_PROTOCOL *This,
  IN CHAR8                           VariableName[AML_NAMESTRING_LENGTH],
  IN GETMODE                         GetMode,
  IN AMLGetVariableCallbackEx        GetAmlVariableCallbackEx,
  IN AMLSetVariableCallbackEx        SetAmlVariableCallbackEx,
  IN VOID                           *CallbackContext OPTIONAL
  );

typedef
EFI_STATUS
(EFIAPI *EFI_ACPI_REGISTER_DEVICES_FOR_DSDT_STA_PATCH)(
  IN EFI_QCOM_ACPIPLATFORM_PROTOCOL *This,
  IN CHAR8                          *DeviceNameList[ACPI_MAX_DEVICE_NAME_SIZE],
  IN UINT32                         *DeviceNameLengthList,
  IN UINT8                          *STAStatusList,
  IN UINT32                          NumDevices
  );

typedef
EFI_STATUS
(EFIAPI *EFI_ACPIPLATFORM_PROTOCOL_GET_ACPI_TABLE)(
  IN  EFI_QCOM_ACPIPLATFORM_PROTOCOL *This,
  OUT VOID                           *AcpiTable,
  OUT UINTN                          *AcpiTableSize,
  IN  BOOLEAN                         IsPreFix
  );

typedef
EFI_STATUS
(EFIAPI *EFI_ACPIPLATFORM_PROTOCOL_GET_ACPI_TABLE_SIZE)(
  IN  EFI_QCOM_ACPIPLATFORM_PROTOCOL *This,
  OUT UINTN                          *PreFixUpAcpiTableSize,
  OUT UINTN                          *PostFixUpAcpiTableSize,
  OUT UINTN                          *TotalNumOfAcpiTables
  );

struct _EFI_QCOM_ACPIPLATFORM_PROTOCOL {
  UINT64                                       Revision;
  EFI_ACPIPLATFORM_PROTOCOL_GET_ACPI_TABLE     GetAcpiTable;
  EFI_ACPIPLATFORM_PROTOCOL_GET_ACPI_TABLE_SIZE GetAcpiTableSize;
  EFI_ACPI_PLATFORM_REGISTER                   AcpiTableRegister;
  EFI_ACPI_AML_VARIABLE_REGISTER               AmlVariableRegister;
  EFI_ACPI_REGISTER_DEVICES_FOR_DSDT_STA_PATCH AmlRegisterDevicesForDsdtStaPatch;
  EFI_ACPI_PLATFORM_REGISTER_EX                AcpiTableRegisterEx;
  EFI_ACPI_AML_VARIABLE_REGISTER_EX            AmlVariableRegisterEx;
};

#endif /* __NP05J_QCOM_ACPIPLATFORM_H__ */
