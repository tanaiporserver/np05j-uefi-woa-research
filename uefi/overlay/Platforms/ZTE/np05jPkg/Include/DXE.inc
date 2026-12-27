  INF MdeModulePkg/Core/Dxe/DxeMain.inf
  INF MdeModulePkg/Universal/PCD/Dxe/Pcd.inf

  INF Binaries/np05j/QcomPkg/Drivers/EnvDxe/EnvDxeEnhanced.inf

  INF MdeModulePkg/Universal/ReportStatusCodeRouter/RuntimeDxe/ReportStatusCodeRouterRuntimeDxe.inf
  INF MdeModulePkg/Universal/StatusCodeHandler/RuntimeDxe/StatusCodeHandlerRuntimeDxe.inf
  INF ArmPkg/Drivers/CpuDxe/CpuDxe.inf
  INF MdeModulePkg/Core/RuntimeDxe/RuntimeDxe.inf
  INF MdeModulePkg/Universal/SecurityStubDxe/SecurityStubDxe.inf

  INF Binaries/np05j/QcomPkg/Drivers/ShmBridgeDxe/ShmBridgeDxeLA.inf
  INF Binaries/np05j/QcomPkg/Drivers/TzDxe/ScmDxeCompat.inf
  INF Binaries/np05j/QcomPkg/Drivers/TzDxe/TzDxeLA.inf

  INF MdeModulePkg/Universal/WatchdogTimerDxe/WatchdogTimer.inf
  INF MdeModulePkg/Universal/CapsuleRuntimeDxe/CapsuleRuntimeDxe.inf
  INF MdeModulePkg/Universal/Variable/RuntimeDxe/VariableRuntimeDxe.inf
  INF EmbeddedPkg/EmbeddedMonotonicCounter/EmbeddedMonotonicCounter.inf
  INF MdeModulePkg/Universal/ResetSystemRuntimeDxe/ResetSystemRuntimeDxe.inf
  INF EmbeddedPkg/RealTimeClockRuntimeDxe/RealTimeClockRuntimeDxe.inf
  INF EmbeddedPkg/MetronomeDxe/MetronomeDxe.inf
  INF MdeModulePkg/Universal/HiiDatabaseDxe/HiiDatabaseDxe.inf
  INF ArmPkg/Drivers/ArmGicDxe/ArmGicDxe.inf
  INF ArmPkg/Drivers/TimerDxe/TimerDxe.inf

  INF Binaries/np05j/QcomPkg/Drivers/ChipInfoDxe/ChipInfoDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/PlatformInfoDxe/PlatformInfoDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/DALSYSDxe/DALSYSDxe.inf
  # Replaced by open-source Np05jHalIommuDxe (Mode B S1-Identity) in np05j.fdf
  # INF Binaries/np05j/QcomPkg/Drivers/HALIOMMUDxe/HALIOMMUDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/HWIODxe/HWIODxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/I2CDxe/I2CDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/TLMMDxe/TLMMDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/QupDxe/QupDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/PmicDxe/PmicDxeLa.inf

  INF MdeModulePkg/Universal/DevicePathDxe/DevicePathDxe.inf

  INF Binaries/np05j/MdeModulePkg/Universal/Disk/DiskIoDxe/DiskIoDxe.inf
  INF Binaries/np05j/MdeModulePkg/Universal/Disk/PartitionDxe/PartitionDxe.inf

  INF FatPkg/EnhancedFatDxe/Fat.inf
  INF MdeModulePkg/Universal/Disk/UnicodeCollation/EnglishDxe/EnglishDxe.inf

  INF Binaries/np05j/QcomPkg/Drivers/UFSDxe/UFSDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/CmdDbDxe/CmdDbDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/PwrUtilsDxe/PwrUtilsDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/RpmhDxe/RpmhDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/NpaDxe/NpaDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/ULogDxe/ULogDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/MailboxDxe/MailboxDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/QcomScmiDxe/QcomScmiDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/VcsDxe/VcsDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/ClockDxe/ClockDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/SPMIDxe/SPMIDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/ICBDxe/ICBDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/SmemDxe/SmemDxe.inf
  INF MdeModulePkg/Universal/BdsDxe/BdsDxe.inf

  INF Binaries/np05j/QcomPkg/Drivers/RscDxe/RscDxe.inf

  INF EmbeddedPkg/SimpleTextInOutSerial/SimpleTextInOutSerial.inf
  INF MdeModulePkg/Universal/PrintDxe/PrintDxe.inf
  INF MdeModulePkg/Universal/Console/ConPlatformDxe/ConPlatformDxe.inf
  INF MdeModulePkg/Universal/Console/ConSplitterDxe/ConSplitterDxe.inf
  INF MdeModulePkg/Universal/Console/GraphicsConsoleDxe/GraphicsConsoleDxe.inf

  INF Binaries/np05j/QcomPkg/Drivers/CPRDxe/CPRDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/SPIDxe/SPIDxe.inf
  # Disabled on NP05J EL1 (Handoff v4): featenabler_a QSEECOM TA fails without Android TA storage -> SMC 0x42001401 spam
  # INF Binaries/np05j/QcomPkg/Drivers/FeatureEnablerDxe/FeatureEnablerDxe.inf

  # Open-Source Native SM8750 MDSS 11.0.0 Dual-DSI OLED DisplayDxe (replaces 376 KB 19-patch DisplayDxe.patched.efi; ZERO SimpleFbDxe!)
  # INF Binaries/np05j/QcomPkg/Drivers/DisplayDxe/DisplayDxe.inf
  INF np05jPkg/Drivers/Np05jDisplayDxe/Np05jDisplayDxe.inf

  INF Binaries/np05j/QcomPkg/Drivers/ButtonsDxe/ButtonsDxe.inf
  # Disabled (v35): ChargerEx/I2CHaptic/QcomChargerLA superseded by Windows Np05jChargeBypass/Haptics/ADSP PMIC -> frees ~220 KB in FVMAIN
  # INF Binaries/np05j/QcomPkg/Drivers/ChargerExDxe/ChargerExDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/IPCCDxe/IPCCDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/GLinkDxe/GLinkDxe.inf
  # Disabled (WP-2D): retail stub (mov x0, xzr; ret) — frees ~7.1 KB LZMA in FVMAIN for MTP8750 00187 DXEs
  # INF Binaries/np05j/QcomPkg/Drivers/NubiaBoardDxe/NubiaBoardDxe.inf
  # INF Binaries/np05j/QcomPkg/Drivers/I2CHapticDxe/I2CHapticDxe.inf
  # INF Binaries/np05j/QcomPkg/Drivers/QcomChargerDxe/QcomChargerDxeLA.inf
  INF Binaries/np05j/QcomPkg/Drivers/UsbPwrCtrlDxe/UsbPwrCtrlDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/TsensDxe/TsensDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/DDRInfoDxe/DDRInfoDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/UsbfnDwc3Dxe/UsbfnDwc3Dxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/XhciPciEmulationDxe/XhciPciEmulationDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/XhciDxe/XhciDxe.inf

  INF MdeModulePkg/Bus/Usb/UsbBusDxe/UsbBusDxe.inf
  INF MdeModulePkg/Bus/Usb/UsbKbDxe/UsbKbDxe.inf
  INF MdeModulePkg/Bus/Usb/UsbMassStorageDxe/UsbMassStorageDxe.inf

  INF Binaries/np05j/QcomPkg/Drivers/UsbDeviceDxe/UsbDeviceDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/UsbMsdDxe/UsbMsdDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/UsbConfigDxe/UsbConfigDxe.inf
  # Disabled on NP05J EL1: UsbInitDxe registers an ExitBootServices callback (0x5028) that tears down USB PHYs, conflicting with UsbConfigDxe.patched.efi
  # INF Binaries/np05j/QcomPkg/Drivers/UsbInitDxe/UsbInitDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/UCDxe/UCDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/RNGDxe/RngDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/PILDxe/PILDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/PILProxyDxe/PILProxyDxe.inf
  # Disabled on NP05J EL1: spss1p.mdt is test-signed (SECTOOLS SECP384R1 TEST ROOT01 -> TZ PAS 0xE 0x30001f)
  # INF Binaries/np05j/QcomPkg/Drivers/SPSSDxe/SPSSDxe.inf
