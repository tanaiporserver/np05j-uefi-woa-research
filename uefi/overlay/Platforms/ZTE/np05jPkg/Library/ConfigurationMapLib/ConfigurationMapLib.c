#include <Library/ConfigurationMapLib.h>

/*
 * ConfigurationMapLib for nubia REDMAGIC Astra (NP05J, SM8750)
 * Derived from NP05J xbl_cfg_1.dts with critical patched-DisplayDxe adjustment:
 *   EnableDisplayThread = 0x0 (required for patched native DisplayDxe stability on EL1).
 */
STATIC
EFI_CONFIGURATION_ENTRY_DESCRIPTOR
gConfigurationDescriptor[] = {
  {"EnableShell", 0x1},
  {"SecPagePoolCount", 0x1800},
//  {"EnableSecurityHoleForSplashPartition", 0x1},
  {"SharedIMEMBaseAddr", 0x14680000},
  {"DloadCookieAddr", 0x1FD9000},
  {"DloadCookieValue", 0x0}, /* Clear TCSR_BOOT_MISC_DETECT cookie (non-zero triggers ZTE RAMDUMP on reset) */
  {"SkipDBISetup", 0x0},
  {"PilSubsysDbgCookieAddr", 0x146806DC},
  {"PilSubsysDbgCookieVal", 0x53444247},
  {"NumCpus", 0x8},
  {"NumActiveCores", 0x8},
  {"MaxLogFileSize", 0x400000},
  {"UefiMemUseThreshold", 0xE1},
  {"USBHS1_Config", 0x0},
  {"UsbFnIoRevNum", 0x10001},
  {"PwrBtnShutdownFlag", 0x0},
  {"Sdc1GpioConfigOn", 0x1E92},
  {"Sdc2GpioConfigOn", 0x1E92},
  {"Sdc1GpioConfigOff", 0xA00},
  {"Sdc2GpioConfigOff", 0xA00},
  {"EnableSDHCSwitch", 0x1},
  {"EnableUfsIOC", 0x1},
  {"UfsSmmuConfigForOtherBootDev", 0x1},
  {"SecurityFlag", 0xC4},
  {"EnableLogFsSyncInRetail", 0x0},
  {"DetectRetailUserAttentionHotkey", 0x0},
  {"DetectRetailUserAttentionHotkeyCode", 0x17},
  {"ShmBridgememSize", 0xA00000},
  {"MaxCoreCount", 0x8},
  {"EnableMultiThreading", 0x0},
  {"EnableSecondaryUFSforHLOS", 0},
  {"LoadAutoImageInPILFlag", 0x1},
  {"EarlyInitCoreCnt", 0x2},
  {"IsFunctionalCoreCountToOverrideFlag", 0x0},
  {"EnableUefiSecAppDebugLogDump", 0x0},
  {"AllowNonPersistentVarsInRetail", 0x1},
  {"EnableDisplayThread", 0x0},
  {"EnableDisplayImageFv", 0x0},
  {"DDRInfoNotifyFlag", 0x0},
  {"EnableMultiCoreFvDecompression", 0x1},
  {"EnableVariablePolicyEngine", 0x0},
  {"EnableACPIFallback", 0x0},
  {"DRAM_CLK_PERIOD_ADDR", 0x240BA050}
};

VOID
GetConfigurationMap (
  OUT EFI_CONFIGURATION_ENTRY_DESCRIPTOR **ConfigurationDescriptor,
  OUT UINT8                               *ConfigurationDescriptorCount)
{
  *ConfigurationDescriptor      = gConfigurationDescriptor;
  *ConfigurationDescriptorCount = ARRAY_SIZE (gConfigurationDescriptor);
}
