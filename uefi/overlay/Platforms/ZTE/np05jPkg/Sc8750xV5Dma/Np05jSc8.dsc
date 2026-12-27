## @file
#  Build only the new drivers. The exact v5 base provides the other components.
#  SPDX-License-Identifier: BSD-2-Clause-Patent
##
[Defines]
  PLATFORM_NAME             = Np05jSc8
  PLATFORM_GUID             = 1A50CDBF-8A24-52F3-9D68-CB59CCD347A8
  PLATFORM_VERSION          = 1.0
  DSC_SPECIFICATION         = 0x0001001B
  OUTPUT_DIRECTORY          = Build/Np05jSc8
  SUPPORTED_ARCHITECTURES   = AARCH64
  BUILD_TARGETS             = RELEASE|DEBUG
  SKUID_IDENTIFIER          = DEFAULT
  FLASH_DEFINITION          = np05jPkg/Sc8750xV5Dma/Np05jSc8.fdf
  DEFINE CUSTOM_STACK_CHECK_LIB = STATIC

!include MdePkg/MdeLibs.dsc.inc

[LibraryClasses]
  CacheMaintenanceLib|MdePkg/Library/BaseCacheMaintenanceLib/BaseCacheMaintenanceLib.inf
  IoLib|MdePkg/Library/BaseIoLibIntrinsic/BaseIoLibIntrinsic.inf
  BaseLib|MdePkg/Library/BaseLib/BaseLib.inf
  BaseMemoryLib|MdePkg/Library/BaseMemoryLib/BaseMemoryLib.inf
  CompilerIntrinsicsLib|MdePkg/Library/CompilerIntrinsicsLib/CompilerIntrinsicsLib.inf
  DebugLib|MdePkg/Library/BaseDebugLibNull/BaseDebugLibNull.inf
  DevicePathLib|MdePkg/Library/UefiDevicePathLib/UefiDevicePathLib.inf
  MemoryAllocationLib|MdePkg/Library/UefiMemoryAllocationLib/UefiMemoryAllocationLib.inf
  PcdLib|MdePkg/Library/BasePcdLibNull/BasePcdLibNull.inf
  PrintLib|MdePkg/Library/BasePrintLib/BasePrintLib.inf
  UefiBootServicesTableLib|MdePkg/Library/UefiBootServicesTableLib/UefiBootServicesTableLib.inf
  UefiRuntimeServicesTableLib|MdePkg/Library/UefiRuntimeServicesTableLib/UefiRuntimeServicesTableLib.inf
  UefiDriverEntryPoint|MdePkg/Library/UefiDriverEntryPoint/UefiDriverEntryPoint.inf
  UefiApplicationEntryPoint|MdePkg/Library/UefiApplicationEntryPoint/UefiApplicationEntryPoint.inf

[BuildOptions]
  *_CLANGPDB_AARCH64_DLINK_FLAGS = /timestamp:0

[Components]
  np05jPkg/Sc8750xV5Dma/Np05jScCmdDbDxe.inf
  np05jPkg/Sc8750xV5Dma/Np05jScPilProxyDxe.inf
  np05jPkg/Sc8750xV5Dma/Np05jScPilDxe.inf
  np05jPkg/Sc8750xV5Dma/Np05jScGpiDxe.inf
  np05jPkg/Sc8750xV5Dma/Np05jScI2cDxe.inf
  np05jPkg/Sc8750xV5Dma/Np05jScSpiDxe.inf
  np05jPkg/Sc8750xV5Dma/Np05jScWinAcpiUpdateDxe.inf
  np05jPkg/Sc8750xV5Dma/Np05jScAcpiPlatformDxe.inf
