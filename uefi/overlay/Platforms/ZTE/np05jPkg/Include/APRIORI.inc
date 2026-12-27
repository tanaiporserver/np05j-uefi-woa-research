APRIORI DXE {
  INF MdeModulePkg/Core/Dxe/DxeMain.inf
  INF MdeModulePkg/Universal/PCD/Dxe/Pcd.inf
  INF QcomPkg/Drivers/IortDtDxe/IortDtDxe.inf

  INF Binaries/np05j/QcomPkg/Drivers/EnvDxe/EnvDxeEnhanced.inf

  INF MdeModulePkg/Universal/ReportStatusCodeRouter/RuntimeDxe/ReportStatusCodeRouterRuntimeDxe.inf
  INF MdeModulePkg/Universal/StatusCodeHandler/RuntimeDxe/StatusCodeHandlerRuntimeDxe.inf
  INF MdeModulePkg/Core/RuntimeDxe/RuntimeDxe.inf
  INF ArmPkg/Drivers/CpuDxe/CpuDxe.inf
  INF ArmPkg/Drivers/ArmGicDxe/ArmGicDxe.inf
  INF EmbeddedPkg/MetronomeDxe/MetronomeDxe.inf
  INF ArmPkg/Drivers/TimerDxe/TimerDxe.inf

  INF Binaries/np05j/QcomPkg/Drivers/SmemDxe/SmemDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/DALSYSDxe/DALSYSDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/HWIODxe/HWIODxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/ChipInfoDxe/ChipInfoDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/PlatformInfoDxe/PlatformInfoDxe.inf
  INF np05jPkg/Drivers/Np05jHalIommuDxe/Np05jHalIommuDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/ULogDxe/ULogDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/IPCCDxe/IPCCDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/CmdDbDxe/CmdDbDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/PwrUtilsDxe/PwrUtilsDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/NpaDxe/NpaDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/RpmhDxe/RpmhDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/ShmBridgeDxe/ShmBridgeDxeLA.inf
  INF Binaries/np05j/QcomPkg/Drivers/TzDxe/ScmDxeCompat.inf
  INF Binaries/np05j/QcomPkg/Drivers/MailboxDxe/MailboxDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/QcomScmiDxe/QcomScmiDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/VcsDxe/VcsDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/ClockDxe/ClockDxe.inf
  # Dispatch Np05jRngDxe (ARM TRNG 0xC4000053, fails closed to RngDxe fallback) + VariableRuntimeDxe
  # (RAM-backed) + Np05jCpuPerfDxe immediately after ClockDxe so Oryon Gen 2 BSP Nominal OPP is
  # unlocked before PmicDxeLa/UFSDxe/Fat/TzDxeLA (and RNG stays before VariableRuntimeDxe)
  INF np05jPkg/Drivers/Np05jRngDxe/Np05jRngDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/RNGDxe/RngDxe.inf
  INF MdeModulePkg/Universal/Variable/RuntimeDxe/VariableRuntimeDxe.inf
  INF np05jPkg/Drivers/Np05jCpuPerfDxe/Np05jCpuPerfDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/ICBDxe/ICBDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/TLMMDxe/TLMMDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/QupDxe/QupDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/I2CDxe/I2CDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/SPMIDxe/SPMIDxe.inf

  INF MdeModulePkg/Universal/ResetSystemRuntimeDxe/ResetSystemRuntimeDxe.inf

  INF Binaries/np05j/QcomPkg/Drivers/PmicDxe/PmicDxeLa.inf
  INF Binaries/np05j/MdeModulePkg/Universal/Disk/DiskIoDxe/DiskIoDxe.inf
  INF Binaries/np05j/MdeModulePkg/Universal/Disk/PartitionDxe/PartitionDxe.inf

  INF MdeModulePkg/Universal/Disk/UnicodeCollation/EnglishDxe/EnglishDxe.inf

  INF np05jPkg/Drivers/Np05jAcpiPlatformDxe/Np05jAcpiPlatformDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/UFSDxe/UFSDxe.inf

  INF FatPkg/EnhancedFatDxe/Fat.inf

  INF Binaries/np05j/QcomPkg/Drivers/TzDxe/TzDxeLA.inf
  # RngDxe, VariableRuntimeDxe, and Np05jCpuPerfDxe moved immediately after ClockDxe above

  INF Binaries/np05j/QcomPkg/Drivers/DDRInfoDxe/DDRInfoDxe.inf
  # Disabled (WP-2D): retail stub (mov x0, xzr; ret) — frees ~7.1 KB LZMA in FVMAIN for MTP8750 00187 DXEs
  # INF Binaries/np05j/QcomPkg/Drivers/NubiaBoardDxe/NubiaBoardDxe.inf
  # Phase 2 DEPEX-driven (DtbExtn + DalSys): TsensDxe graduated out of APRIORI
  # Disabled on NP05J EL1 (Handoff v4): featenabler_a QSEECOM TA fails without Android TA storage -> SMC 0x42001401 spam
  # INF Binaries/np05j/QcomPkg/Drivers/FeatureEnablerDxe/FeatureEnablerDxe.inf
  # Open-Source Native SM8750 MDSS 11.0.0 Dual-DSI OLED DisplayDxe + CPRDxe (dispatched early; ZERO SimpleFbDxe)
  # INF Binaries/np05j/QcomPkg/Drivers/DisplayDxe/DisplayDxe.inf
  INF np05jPkg/Drivers/Np05jDisplayDxe/Np05jDisplayDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/CPRDxe/CPRDxe.inf
  # Phase 2 DEPEX-driven (DtbExtn + ChipInfo/Scm/Ipcc/GLINK): PILProxyDxe, PILDxe, GLinkDxe, Np05jPmicGlinkDxe graduated out of APRIORI
  # Disabled on NP05J EL1: spss1p.mdt is test-signed (SECTOOLS SECP384R1 TEST ROOT01 -> TZ PAS 0xE 0x30001f)
  # INF Binaries/np05j/QcomPkg/Drivers/SPSSDxe/SPSSDxe.inf

  INF MdeModulePkg/Universal/WatchdogTimerDxe/WatchdogTimer.inf
  INF MdeModulePkg/Universal/SecurityStubDxe/SecurityStubDxe.inf
  INF EmbeddedPkg/EmbeddedMonotonicCounter/EmbeddedMonotonicCounter.inf
  INF EmbeddedPkg/RealTimeClockRuntimeDxe/RealTimeClockRuntimeDxe.inf
  INF MdeModulePkg/Universal/PrintDxe/PrintDxe.inf
  INF MdeModulePkg/Universal/DevicePathDxe/DevicePathDxe.inf
  INF MdeModulePkg/Universal/CapsuleRuntimeDxe/CapsuleRuntimeDxe.inf
  INF MdeModulePkg/Universal/HiiDatabaseDxe/HiiDatabaseDxe.inf
  INF MdeModulePkg/Universal/BdsDxe/BdsDxe.inf

  # Phase 2 DEPEX-driven (DtbExtn + Clock/TLMM/Timer): SPIDxe graduated out of APRIORI
  INF Binaries/np05j/QcomPkg/Drivers/UsbPwrCtrlDxe/UsbPwrCtrlDxe.inf
  # INF Binaries/np05j/QcomPkg/Drivers/QcomChargerDxe/QcomChargerDxeLA.inf
  # INF Binaries/np05j/QcomPkg/Drivers/ChargerExDxe/ChargerExDxe.inf
  # Phase 2 DEPEX-driven (DtbExtn + Arch/SMEM/HalIommu/I2C/UsbPwrCtrl/SPMI/AcpiSdt): UsbfnDwc3Dxe, UsbDeviceDxe, UsbConfigDxe, ButtonsDxe, UCDxe graduated out of APRIORI
  INF Binaries/np05j/QcomPkg/Drivers/XhciPciEmulationDxe/XhciPciEmulationDxe.inf
  INF Binaries/np05j/QcomPkg/Drivers/XhciDxe/XhciDxe.inf

  INF MdeModulePkg/Bus/Usb/UsbBusDxe/UsbBusDxe.inf
  INF MdeModulePkg/Bus/Usb/UsbKbDxe/UsbKbDxe.inf
  INF MdeModulePkg/Bus/Usb/UsbMassStorageDxe/UsbMassStorageDxe.inf

  INF Binaries/np05j/QcomPkg/Drivers/UsbMsdDxe/UsbMsdDxe.inf
  # RngDxe moved before VariableRuntimeDxe for Secure Boot AuthVariableLib entropy

  INF EmbeddedPkg/SimpleTextInOutSerial/SimpleTextInOutSerial.inf
  INF MdeModulePkg/Universal/Console/ConPlatformDxe/ConPlatformDxe.inf
  INF MdeModulePkg/Universal/Console/ConSplitterDxe/ConSplitterDxe.inf
  INF MdeModulePkg/Universal/Console/GraphicsConsoleDxe/GraphicsConsoleDxe.inf

  INF Binaries/np05j/QcomPkg/Drivers/RscDxe/RscDxe.inf
  # INF Binaries/np05j/QcomPkg/Drivers/I2CHapticDxe/I2CHapticDxe.inf

  # Custom NP05J Platform DXE Drivers
  # GunyahRmDxe stays in APRIORI DXE per NP05J Gunyah EL2 invariant (copies NFDT before DEPEX consumers)
  INF np05jPkg/Drivers/GunyahRmDxe/GunyahRmDxe.inf
  # Phase 2 DEPEX-driven: Np05jNvPersistDxe, Np05jFanInitDxe, Np05jUsbCTypeCDxe, Np05jTouchInitDxe, Np05jPcie0Dxe, Np05jGpuPrepDxe graduated out of APRIORI
}
