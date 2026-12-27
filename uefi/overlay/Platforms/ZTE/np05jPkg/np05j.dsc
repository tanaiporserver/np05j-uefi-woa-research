##
#  nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 "Sun"/"Pakala")
#  Mu-Silicium Platform DSC — Native Patched DisplayDxe (ZERO SimpleFbDxe)
#
#  SPDX-License-Identifier: BSD-2-Clause-Patent
##

[Defines]
  PLATFORM_NAME                  = np05j
  PLATFORM_GUID                  = 8B4E2C91-5F1A-4D73-9E02-6C1A8D3F8750
  PLATFORM_VERSION               = 1.0
  DSC_SPECIFICATION              = 0x00010005
  OUTPUT_DIRECTORY               = Build/np05jPkg
  SUPPORTED_ARCHITECTURES        = AARCH64
  BUILD_TARGETS                  = RELEASE|DEBUG
  SKUID_IDENTIFIER               = DEFAULT
  FLASH_DEFINITION               = np05jPkg/np05j.fdf
  USE_CUSTOM_DISPLAY_DRIVER      = 1
  ENABLE_FFU                     = 0
  CUSTOM_SIPOLICY_FILE           = np05jPkg/Resources/SecureBoot/Np05jSiPolicy.p7b

  #
  # 0 = SM8750-AB (4.32 GHz Oryon Gen 2 — NP05J)
  #
  SOC_TYPE                       = 0

!include PakalaPkg/PakalaPkg.dsc.inc
!include np05jPkg/Include/SecureBoot-Keys.inc

[BuildOptions]
  # Keep the OS runtime reset path free of boot-only logging callbacks.
  *_CLANGPDB_AARCH64_CC_FLAGS = -DNP05J_RUNTIME_RESET=1 -DENABLE_FFU=$(ENABLE_FFU)

[PcdsFeatureFlag]
  # ARM64 Modern Standby (S0ix) platform — no ACPI S3 resume path for FPDT
  gEfiMdeModulePkgTokenSpaceGuid.PcdFirmwarePerformanceDataTableS3Support|FALSE

[PcdsFixedAtBuild]
!if $(TARGET) == RELEASE
  # Avoid TPL_HIGH_LEVEL AsciiBSPrint formatting into BaseSerialPortLibNull on Qualcomm DXE status codes
  gEfiMdeModulePkgTokenSpaceGuid.PcdStatusCodeUseSerial|FALSE
!endif
!if $(ENABLE_SECUREBOOT) == 1
  # Authenticated Secure Boot variables (PK/KEK/db/dbx + Windows Update DBX headroom)
  gEfiMdeModulePkgTokenSpaceGuid.PcdMaxVariableSize|0x10000
  gEfiMdeModulePkgTokenSpaceGuid.PcdMaxAuthVariableSize|0x10000
  gEfiMdeModulePkgTokenSpaceGuid.PcdVariableStoreSize|0x40000
!endif
  #
  # DDR Memory
  #
  gArmTokenSpaceGuid.PcdSystemMemoryBase|0x80000000

  #
  # UEFI Stack (verified from NP05J xbl_cfg_1.dts)
  #
  gArmPlatformTokenSpaceGuid.PcdCPUCoresStackBase|0xA760D000
  gArmPlatformTokenSpaceGuid.PcdCPUCorePrimaryStackSize|0x40000

  #
  # SMBIOS
  #
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemManufacturer|"nubia"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemModel|"REDMAGIC Astra"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemRetailModel|"NP05J"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemRetailSku|"REDMAGIC_Astra_NP05J"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemBoardModel|"NP05J (SM8750)"

  #
  # Native Dual-DSI Panel Geometry (himax,hx8874-9p06: 2400x1504)
  #
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferWidth|2400
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferHeight|1504
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferColorDepth|32

  #
  # Platform PEI & Boot Optimization
  #
  gQcomPkgTokenSpaceGuid.PcdPlatformType|"LA"
  gEfiMdePkgTokenSpaceGuid.PcdPlatformBootTimeOut|0
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferDelay|0

[LibraryClasses]
  #
  # Memory Libraries
  #
  MemoryMapLib|np05jPkg/Library/MemoryMapLib/MemoryMapLib.inf

  #
  # Graphics Libraries
  #
  DisplayDeviceStateLib|MsGraphicsPkg/Library/DisplayDeviceStateLibNull/DisplayDeviceStateLibNull.inf

  #
  # QCOM & Boot Menu Libraries
  #
  ConfigurationMapLib|np05jPkg/Library/ConfigurationMapLib/ConfigurationMapLib.inf
  PlatformBootOptionsLib|np05jPkg/Library/PlatformBootOptionsLib/PlatformBootOptionsLib.inf
  Np05jSmcLib|np05jPkg/Library/Np05jSmcLib/Np05jSmcLib.inf
  LockBoxLib|MdeModulePkg/Library/LockBoxNullLib/LockBoxNullLib.inf
  AcpiTableUpdateLib|SiliciumNullPkg/Library/AcpiTableUpdateLibNull/AcpiTableUpdateLibNull.inf
!if $(ENABLE_SECUREBOOT) == 1
  CryptoIndicatorRegistrationLib|SecurityPkg/Library/CryptoIndicatorRegistrationLib/CryptoIndicatorRegistrationLibNull.inf
  EcitEncodingLib|SecurityPkg/Library/EcitEncodingLib/EcitEncodingLib.inf
  AuthenticodeLib|SecurityPkg/Library/BaseAuthenticodeLib/BaseAuthenticodeLib.inf
  ImageSecureBootVerificationResultTableLib|SecurityPkg/Library/ImageSecureBootVerificationResultTableLib/ImageSecureBootVerificationResultTableLib.inf
!endif

[Components]
  #
  # Scoped -O2 optimization in RELEASE for hot boot-path modules (FVMAIN_COMPACT has >2 MiB free)
  # Preserves SiliciumPkg.dsc.inc NULL library bindings on Sec.inf and BdsDxe.inf.
  #
  MdeModulePkg/Library/LzmaCustomDecompressLib/LzmaCustomDecompressLib.inf {
    <BuildOptions>
      RELEASE_CLANGPDB_AARCH64_CC_FLAGS = -O2
  }
  SiliciumPkg/Sec/Sec.inf {
    <LibraryClasses>
      NULL|MdeModulePkg/Library/LzmaCustomDecompressLib/LzmaCustomDecompressLib.inf
    <BuildOptions>
      RELEASE_CLANGPDB_AARCH64_CC_FLAGS = -O2
  }
  MdeModulePkg/Core/Dxe/DxeMain.inf {
    <BuildOptions>
      RELEASE_CLANGPDB_AARCH64_CC_FLAGS = -O2
  }
  FatPkg/EnhancedFatDxe/Fat.inf {
    <BuildOptions>
      RELEASE_CLANGPDB_AARCH64_CC_FLAGS = -O2
  }
  MdeModulePkg/Universal/BdsDxe/BdsDxe.inf {
    <LibraryClasses>
      NULL|SiliciumPkg/Library/KernelErrataPatcherLib/KernelErrataPatcherLib.inf
    <BuildOptions>
      RELEASE_CLANGPDB_AARCH64_CC_FLAGS = -O2
  }

  #
  # ACPI Tables (Pakala fixed tables + NP05J Staged DSDT) + EDK2 FPDT (0 SMC, 0 EL2)
  #
  np05j/AcpiTables.inf
  MdeModulePkg/Universal/Acpi/FirmwarePerformanceDataTableDxe/FirmwarePerformanceDxe.inf

  #
  # Custom NP05J Platform DXE Drivers & Mu Boot Menu Applications
  #
  np05jPkg/Drivers/Np05jHalIommuDxe/Np05jHalIommuDxe.inf
  np05jPkg/Drivers/Np05jDisplayDxe/Np05jDisplayDxe.inf {
    <BuildOptions>
      RELEASE_CLANGPDB_AARCH64_CC_FLAGS = -O2
  }
  np05jPkg/Drivers/Np05jAcpiPlatformDxe/Np05jAcpiPlatformDxe.inf
  np05jPkg/Drivers/Np05jPmicGlinkDxe/Np05jPmicGlinkDxe.inf
  np05jPkg/Drivers/Np05jNvPersistDxe/Np05jNvPersistDxe.inf
  np05jPkg/Drivers/Np05jRngDxe/Np05jRngDxe.inf
  np05jPkg/Drivers/Np05jCpuPerfDxe/Np05jCpuPerfDxe.inf
  np05jPkg/Drivers/Np05jFanInitDxe/Np05jFanInitDxe.inf
  np05jPkg/Drivers/GunyahRmDxe/GunyahRmDxe.inf
  np05jPkg/Drivers/Np05jUsbCTypeCDxe/Np05jUsbCTypeCDxe.inf
  np05jPkg/Drivers/Np05jFastbootDxe/Np05jFastbootDxe.inf
  np05jPkg/Drivers/Np05jPcie0Dxe/Np05jPcie0Dxe.inf
  np05jPkg/Drivers/Np05jGpuPrepDxe/Np05jGpuPrepDxe.inf
  np05jPkg/Drivers/Np05jTouchInitDxe/Np05jTouchInitDxe.inf
  np05jPkg/Drivers/Np05jCrashDumpDxe/Np05jCrashDumpDxe.inf
  np05jPkg/Applications/Np05jFastbootApp/Np05jFastbootApp.inf
