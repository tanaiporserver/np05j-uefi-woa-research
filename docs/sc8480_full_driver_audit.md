# Complete Official HP SC8480XP (`sp171771.exe`) Deep Driver & Binary Audit

- **Driver Folders**: 127
- **Total INFs**: 131
- **Total `.sys` Kernel Binaries**: 74
- **Drivers containing raw ARM64 `SMC`**: 3 -> [('QcTrEE8480', 'QcTrEE8480.sys', 3), ('qcpep.wd8480_Fixabsd_WHQL', 'qcpep8480.sys', 2), ('qcscm8480', 'qcscm8480.sys', 3)]
- **Drivers containing raw ARM64 `HVC`**: 0 -> []

| # | Driver Folder | Class | Primary HWID(s) | `.sys` Binaries | SMC/HVC | Key Frameworks / Keywords |
|---|---|---|---|---|---|---|
| 1 | `BIOS_Update` | Firmware | — | *(UMD/Ext/FW)* | 0/0 | — |
| 2 | `ETD44.2.2.1_WHQL` | Mouse | `ACPI\AUI0204`, `ACPI\IBM0057` (+93) | `ETD.sys` (668K), `ETDHCF.sys` (30K), `ElanHidConsumerControlDriver.sys` (41K), `PTPFilter.sys` (85K) | 0/0 | wdfldr.sys, cesta |
| 3 | `HP_OBU_Camera_MEP_Ext_3.0.7.0_WHQL` | Extension | `USB\VID_04F2&PID_B809&MI_00`, `USB\VID_04F2&PID_B873&MI_00` (+2) | *(UMD/Ext/FW)* | 0/0 | — |
| 4 | `HalExtQCWdogTimer8480_WHQL` | Computer | `ACPI\QCOM0F04` | *(UMD/Ext/FW)* | 0/0 | — |
| 5 | `MEP_Extension_QC8480_v3.0.7.0_WHQL` | Extension | `ACPI\QCOMFFF0` | *(UMD/Ext/FW)* | 0/0 | — |
| 6 | `MEP_QC8480_Audio_v3.0.7.0_WHQL` | AudioProcessingObject | `SWC\MEP_AUD&VEN_MSFT_VOICEFOCUS_V3` | *(UMD/Ext/FW)* | 0/0 | — |
| 7 | `MEP_QC8480_Camera_v3.0.7.0_WHQL` | SoftwareComponent | `SWC\MEP_CAM&VEN_MSFT_DEV_0FF0` | *(UMD/Ext/FW)* | 0/0 | — |
| 8 | `QCDiagBridge8480_WHQL` | System | `ACPI\QCOM0FFC`, `ACPI\VEN_QCOM&DEV_0FFC&SUBSYS_AGN00000` (+6) | `QCDiagBridge8480.sys` (375K) | 0/0 | wdfldr.sys |
| 9 | `QCListenSM8480_4500_WHQL` | Extension | `AUCD\VEN_QCOM&DEV_0FCD&SUBSYS_8F03103C`, `AUCD\VEN_QCOM&DEV_0FCD&SUBSYS_8F46103C&REV_01` (+11) | *(UMD/Ext/FW)* | 0/0 | — |
| 10 | `QCListenSM_swc8480_WHQL` | SoftwareComponent | `SWC\VEN_QCOM&DEV_QCLISTENSOUNDMODEL&PLAT_8480` | *(UMD/Ext/FW)* | 0/0 | — |
| 11 | `QCListenSM_swc_Ext8480_WHQL` | Extension | `SWC\VEN_QCOM&DEV_QCLISTENSOUNDMODEL&PLAT_8480` | *(UMD/Ext/FW)* | 0/0 | — |
| 12 | `QcMptfDevice8480_WHQL` | Thermal | `ACPI\VEN_QCOM&DEV_104B&SUBSYS_CDPS8480&REV_0001`, `ACPI\VEN_QCOM&DEV_104B&SUBSYS_CDPS8480&REV_0002` (+16) | *(UMD/Ext/FW)* | 0/0 | — |
| 13 | `QcPmicApps8480` | System | `ACPI\QCOM0F2C`, `ACPI\VEN_QCOM&DEV_0F2C` | `QcPmicApps8480.sys` (287K) | 0/0 | wdfldr.sys |
| 14 | `QcPmicGlink8480_WHQL` | System | `ACPI\QCOM0F8E` | `qcpmicglink8480.sys` (266K) | 0/0 | wdfldr.sys, glink, pmicglink, smem |
| 15 | `QcSkExt8480_WHQL` | System | `ACPI\QCOM0FA5` | *(UMD/Ext/FW)* | 0/0 | — |
| 16 | `QcSocPartition8480_WHQL` | SYSTEM | `ACPI\QCOM0FFD` | `QcSOCPartition8480.sys` (425K) | 0/0 | wdfldr.sys |
| 17 | `QcSocServiceKMDF8480_WHQL` | SYSTEM | `ACPI\QCOM103B` | `QcSocServiceKMDF8480.sys` (206K) | 0/0 | wdfldr.sys |
| 18 | `QcTftpKmdf8480_WHQL` | SYSTEM | `ACPI\QCOM0FFE` | `QcTftpKmdf8480.sys` (288K) | 0/0 | wdfldr.sys, adsp, cdsp |
| 19 | `QcTrEE8480` | SYSTEM | `ACPI\QCOM103E` | `QcTrEE8480.sys` (529K) | **SMC:3 HVC:0** | wdfldr.sys, cesta, smem |
| 20 | `QcTreeExtOem8480_WHQL` | Extension | `ACPI\VEN_QCOM&DEV_103E&SUBSYS_CDPS8480`, `ACPI\VEN_QCOM&DEV_103E&SUBSYS_CRD08480` (+3) | *(UMD/Ext/FW)* | 0/0 | — |
| 21 | `QcTreeExtQcom8480_hpkey_WHQL` | Extension | `ACPI\VEN_QCOM&DEV_103E&SUBSYS_CDPS8480`, `ACPI\VEN_QCOM&DEV_103E&SUBSYS_CRD08480` (+3) | *(UMD/Ext/FW)* | 0/0 | — |
| 22 | `QcUrsExt_WHQL` | Extension | `ACPI\QCOMFFE1` | *(UMD/Ext/FW)* | 0/0 | — |
| 23 | `QcUsb4Bus8480_WHQL` | System | `ACPI\QCOM0C6D` | `QcUsb4Bus8480.sys` (348K) | 0/0 | wdfldr.sys |
| 24 | `QcUsb4Filter8480_WHQL` | Extension | `USB4\QCOM0GD10001` | `QcUsb4Filter8480.sys` (679K) | 0/0 | wdfldr.sys |
| 25 | `QcUsbCUcsi8480_FixPD_WHQL` | USBDevice | `ACPI\QCOM0F9D` | `qcusbcucsi8480.sys` (325K) | 0/0 | wdfldr.sys, glymur, ucsi |
| 26 | `QcUsbFnSsFilter8480_WHQL` | USBDevice | — | `QcUsbFnSsFilter8480.sys` (383K) | 0/0 | wdfldr.sys |
| 27 | `QcXhciFilter8480_WHQL` | Extension | `ACPI\QCOM0F9A`, `ACPI\QCOM0FEE` (+1) | `QcXhciFilter8480.sys` (571K) | 0/0 | wdfldr.sys |
| 28 | `VoiceAssistantDriver8480_WHQL` | System | `ACPI\QCOM104A` | *(UMD/Ext/FW)* | 0/0 | — |
| 29 | `ppte.wd8480` | SoftwareComponent | `ACPI\QCOM1042` | *(UMD/Ext/FW)* | 0/0 | — |
| 30 | `qSarMgr8480_WHQL` | SYSTEM | `ACPI\QCOM0FFF` | *(UMD/Ext/FW)* | 0/0 | — |
| 31 | `qcAlwaysOnSensing` | Sensor | `ACPI\QCOM0FEC` | *(UMD/Ext/FW)* | 0/0 | — |
| 32 | `qcDCF8480_WHQL` | System | `ACPI\QCOM0FF7` | *(UMD/Ext/FW)* | 0/0 | — |
| 33 | `qcHumanPresenceSensor8480_WHQL` | Sensor | `ACPI\QCOM0FF8` | *(UMD/Ext/FW)* | 0/0 | — |
| 34 | `qcOobWindowsService8480_WHQL` | SYSTEM | `ACPI\QCOM1049` | *(UMD/Ext/FW)* | 0/0 | — |
| 35 | `qcRng8480` | SYSTEM | `ACPI\QCOM0F85` | `qcRng8480.sys` (60K) | 0/0 | wdfldr.sys |
| 36 | `qcSSGServicesUMD8480_WHQL` | System | `ACPI\QCOM1004` | *(UMD/Ext/FW)* | 0/0 | — |
| 37 | `qcSenD8480_WHQL` | System | `ACPI\QCOM1047` | *(UMD/Ext/FW)* | 0/0 | — |
| 38 | `qcSensors8480_WHQL` | Sensor | `ACPI\QCOM1006`, `ACPI\QCOM1048` | *(UMD/Ext/FW)* | 0/0 | — |
| 39 | `qcSensorsConfigCrd8480_nosensor_WHQL` | Extension | `ACPI\VEN_QCOM&DEV_0693&SUBSYS_CRD08480`, `ACPI\VEN_QCOM&DEV_0694&SUBSYS_CRD08480` (+4) | *(UMD/Ext/FW)* | 0/0 | — |
| 40 | `qcSubsysThermalMgr8480_WHQL` | SYSTEM | `ACPI\QCOM1005`, `ACPI\QCOMFFDF` | `qcSubsysThermalMgr8480.sys` (306K) | 0/0 | wdfldr.sys |
| 41 | `qc_cpu_audio_processing_ext_ep8480_WHQL` | Extension | `ACPI\QCOM1044` | *(UMD/Ext/FW)* | 0/0 | — |
| 42 | `qcabd8480_WHQL` | System | `ACPI\QCOM1045` | `qcabd8480.sys` (51K) | 0/0 | wdfldr.sys |
| 43 | `qcacsp_crd8480_fixvoice_WHQL` | Extension | `ADSP\VEN_QCOM&DEV_0F22&SUBSYS_8F46103C&REV_01`, `ADSP\VEN_QCOM&DEV_0F22&SUBSYS_8F46103C&REV_02` (+6) | *(UMD/Ext/FW)* | 0/0 | — |
| 44 | `qcadc8480` | System | `ACPI\QCOM0F11` | `qcadc8480.sys` (305K) | 0/0 | wdfldr.sys |
| 45 | `qcadc_ext8480` | Extension | `ACPI\QCOM0F11` | *(UMD/Ext/FW)* | 0/0 | — |
| 46 | `qcadcm8480_NoSound_WHQL` | SYSTEM | `ADCM\MEMORYINFORMATION`, `ADCM\SMMU` (+2) | `qcadcm8480.sys` (815K) | 0/0 | portcls.sys, wdfldr.sys, adsp, cdsp, cesta, glink |
| 47 | `qcadsprpc8480_WHQL` | SYSTEM | `ACPI\QCOM0F5C` | `qcadsprpc8480.sys` (600K) | 0/0 | wdfldr.sys, adsp, cdsp, glink, lpass, pdc |
| 48 | `qcadsprpcd8480_WHQL` | SYSTEM | `ACPI\QCOM0F82` | `qcadsprpcd8480.sys` (125K) | 0/0 | wdfldr.sys, adsp, cdsp |
| 49 | `qcadx8480_WHQL` | MEDIA | `ADCM\QCOM0FF4` | `qcadx8480.sys` (128K) | 0/0 | wdfldr.sys, glymur |
| 50 | `qcadx_ext8480_WHQL` | Extension | `ADCM\QCOM0FF4` | *(UMD/Ext/FW)* | 0/0 | — |
| 51 | `qcascd8480_headsemic_WHQL` | System | `ADCM\QCOM0FF6` | `QCASCD8480.sys` (505K) | 0/0 | wdfldr.sys, lpass |
| 52 | `qcascd_ext_crd8480_4500_WHQL` | Extension | `ADCM\VEN_QCOM&DEV_0FF6&SUBSYS_8F03103C`, `ADCM\VEN_QCOM&DEV_0FF6&SUBSYS_8F46103C&REV_01` (+8) | *(UMD/Ext/FW)* | 0/0 | — |
| 53 | `qcasd8480_4500_WHQL` | MEDIA | `AUCD\QCOM0FCD` | `qcasd8480.sys` (749K) | 0/0 | wdfldr.sys, adsp, cdsp, cesta |
| 54 | `qcasd_CRD_HWoffload_WHQL` | Extension | `AUCD\VEN_QCOM&DEV_0FCD&SUBSYS_8F03103C`, `AUCD\VEN_QCOM&DEV_0FCD&SUBSYS_8F46103C&REV_01` (+8) | *(UMD/Ext/FW)* | 0/0 | — |
| 55 | `qcasd_apo8480_4500_WHQL` | AudioProcessingObject | `SWC\VEN_QCOM&DEV_ASDAPO_8480` | *(UMD/Ext/FW)* | 0/0 | — |
| 56 | `qcaucd8480_WHQL` | Media | `ADCM\QCOM0FB7`, `AUCD\BUSINFO` (+1) | `qcaucd8480.sys` (783K) | 0/0 | wdfldr.sys, lpass, wsa884 |
| 57 | `qcaucd_ext_crd8480_4500R_WHQL` | Extension | `ADCM\VEN_QCOM&DEV_0FB7&SUBSYS_8F03103C`, `ADCM\VEN_QCOM&DEV_0FB7&SUBSYS_8F46103C&REV_01` (+22) | *(UMD/Ext/FW)* | 0/0 | — |
| 58 | `qcaxu8480_4500_WHQL` | Extension | `ROOT\SDCAVCODEC`, `SOUNDWIRE\SDCA_06&MAN_0217&FUNC_0711&TYPE_04&VER_01&ADR_01&LID_00&UID_00&SUBSYS` (+2) | `qcaxu8480.sys` (310K) | 0/0 | wdfldr.sys |
| 59 | `qcbattminiclass8480` | Battery | `ACPI\QCOM0F2A` | `qcbattminiclass8480.sys` (225K) | 0/0 | battc.sys, wdfldr.sys |
| 60 | `qcbcryptcipherkm8480` | SYSTEM | `ACPI\QCOM1032` | `qcbcryptcipherkm8480.sys` (354K) | 0/0 | wdfldr.sys, smem |
| 61 | `qcbluetooth8480_WHQL` | Bluetooth | `ACPI\VEN_QCOM&DEV_0F6B&SUBSYS_CDPS8480`, `ACPI\VEN_QCOM&DEV_0F6B&SUBSYS_CRD08480` (+3) | `qcbluetooth8480.sys` (665K) | 0/0 | wdfldr.sys, cesta, glink, lpass, smem |
| 62 | `qcbluetooth_nvm_ext8480_WHQL` | Extension | `ACPI\VEN_QCOM&DEV_0F6B&SUBSYS_CLS08480`, `ACPI\VEN_QCOM&DEV_0F6B&SUBSYS_MTP08480` (+1) | *(UMD/Ext/FW)* | 0/0 | — |
| 63 | `qcbluetooth_swiftpair_ext8480_WHQL` | Extension | `ACPI\VEN_QCOM&DEV_0F6B&SUBSYS_CLS08480`, `ACPI\VEN_QCOM&DEV_0F6B&SUBSYS_MTP08480` (+1) | *(UMD/Ext/FW)* | 0/0 | — |
| 64 | `qcbtacx_transportdriver8480_WHQL` | Bluetooth | `ACPI\QCOM0FEA` | `qcbtacx_transportdriver8480.sys` (69K) | 0/0 | wdfldr.sys |
| 65 | `qcbtaddvscregistry8480_WHQL` | Bluetooth | — | *(UMD/Ext/FW)* | 0/0 | — |
| 66 | `qccdi8480_WHQL` | SYSTEM | `ACPI\QCOM0F2F` | `qccdi8480.sys` (409K) | 0/0 | wdfldr.sys, smem |
| 67 | `qcconnectionsecurity8480_WHQL` | System | `ACPI\QCOM0FA1` | *(UMD/Ext/FW)* | 0/0 | — |
| 68 | `qcdiagcsi8480` | SYSTEM | `ACPI\QCOM0F12` | `qcdiagcsi8480.sys` (88K) | 0/0 | wdfldr.sys |
| 69 | `qcdiagrouter8480_WHQL` | SYSTEM | `ACPI\QCOM0F13` | `qcdiagrouter8480.sys` (229K) | 0/0 | wdfldr.sys |
| 70 | `qcdpps8480` | SoftwareComponent | `ACPI\VEN_QCOM&DEV_0F36`, `ACPI\VEN_QCOM&DEV_0FF5` (+2) | *(UMD/Ext/FW)* | 0/0 | — |
| 71 | `qcdx8480` | Display | `ACPI\VEN_QCOM&DEV_0F36`, `ACPI\VEN_QCOM&DEV_0F36&REV_0001` (+34) | `qcdxkm8480.sys` (5984K) | 0/0 | wdfldr.sys, adreno8, cdsp, cesta, glink, glymur |
| 72 | `qcdxext_crd8480_WHQL` | Extension | `ACPI\VEN_QCOM&DEV_0F36&SUBSYS_8F03103C`, `ACPI\VEN_QCOM&DEV_0F36&SUBSYS_8F46103C` (+6) | *(UMD/Ext/FW)* | 0/0 | — |
| 73 | `qcdxext_qcdpps8480` | Extension | `ACPI\VEN_QCOM&DEV_0F36`, `ACPI\VEN_QCOM&DEV_0FF5` (+2) | *(UMD/Ext/FW)* | 0/0 | — |
| 74 | `qceva8480` | System | `ACPI\QCOM0FD7` | `qceva8480.sys` (224K) | 0/0 | wdfldr.sys, iommu, rpmh, smem, smmu |
| 75 | `qceva_ext8480` | Extension | `ACPI\VEN_QCOM&DEV_0FD7&SUBSYS_CDP08480`, `ACPI\VEN_QCOM&DEV_0FD7&SUBSYS_CDPS8480` (+6) | *(UMD/Ext/FW)* | 0/0 | — |
| 76 | `qcfgbcl8480_WHQL` | System | `ACPI\QCOM0F77`, `ACPI\VEN_QCOM&DEV_0F77` | `Qcfgbcl8480.sys` (210K) | 0/0 | wdfldr.sys |
| 77 | `qcfgbclext8480_WHQL` | Extension | `ACPI\VEN_QCOM&DEV_0F77&SUBSYS_CRD08480`, `ACPI\VEN_QCOM&DEV_0F77&SUBSYS_IDP08480` | *(UMD/Ext/FW)* | 0/0 | — |
| 78 | `qcflunceai_apo_effectpack8480_4500_WHQL` | AudioProcessingObject | `SWC\VEN_QCOM&DEV_FLUENCEAPO_8480` | *(UMD/Ext/FW)* | 0/0 | — |
| 79 | `qcglink8480_WHQL` | System | `ACPI\QCOM0F84` | `qcglink8480.sys` (176K) | 0/0 | portcls.sys, wdfldr.sys, cdsp, glink, ipcc, lpass |
| 80 | `qcgpi8480_WHQL` | System | `ACPI\QCOM0F88` | `qcgpi8480.sys` (82K) | 0/0 | wdfldr.sys, smem |
| 81 | `qcgpio8480_WHQL` | System | `ACPI\QCOM0F0C` | `qcgpio.sys` (79K) | 0/0 | wdfldr.sys |
| 82 | `qchwnled8480_WHQL` | HIDClass | `ACPI\QCOM0F68` | `qchwnled8480.sys` (174K) | 0/0 | wdfldr.sys |
| 83 | `qci2c8480_WHQL` | System | `ACPI\QCOM0F10` | `qci2c8480.sys` (95K) | 0/0 | wdfldr.sys |
| 84 | `qcice8480_WHQL` | System | `ACPI\QCOM103D` | `qcice8480.sys` (285K) | 0/0 | wdfldr.sys, smem |
| 85 | `qciommu8480_WHQL` | System | `ACPI\QCOM0FF9` | `qciommu8480.sys` (653K) | 0/0 | wdfldr.sys, iommu, smem, smmu |
| 86 | `qciommuext8480_WHQL` | Extension | `ACPI\QCOM0FF9` | *(UMD/Ext/FW)* | 0/0 | — |
| 87 | `qcipcc8480_WHQL` | System | `ACPI\QCOM1046` | `qcipcc8480.sys` (54K) | 0/0 | wdfldr.sys, ipcc |
| 88 | `qcipcrouter8480_WHQL` | SYSTEM | `ACPI\QCOM0F0D` | `qcipcrouter8480.sys` (95K) | 0/0 | wdfldr.sys, glink |
| 89 | `qckmbam8480_WHQL` | System | `ACPI\QCOM0F0A` | `qckmbam8480.sys` (52K) | 0/0 | wdfldr.sys, smem |
| 90 | `qcnspmcdm8480` | ComputeAccelerator | `ACPI\VEN_QCOM&DEV_0FF0`, `ACPI\VEN_QCOM&DEV_0FF0&REV_0030` (+58) | `qcnspmcdm8480.sys` (1181K) | 0/0 | wdfldr.sys, adsp, cdsp, cesta, glink, iommu |
| 91 | `qcpdsr8480_WHQL` | SYSTEM | `ACPI\QCOM0FFA` | `qcpdsr8480.sys` (299K) | 0/0 | wdfldr.sys, adsp, cdsp, spss |
| 92 | `qcpep.wd8480_Fixabsd_WHQL` | System | `ACPI\QCOM0F17`, `ACPI\QCOM0F37` (+288) | `qcpep8480.sys` (108279K) | **SMC:2 HVC:0** | wdfldr.sys, adsp, cdsp, cesta, geni, glink |
| 93 | `qcpep.wd_ext8480_EEnoiseR_WHQL` | Extension | `ACPI\QCOM0F17`, `ACPI\QCOM0FD8` (+10) | *(UMD/Ext/FW)* | 0/0 | — |
| 94 | `qcpil8480_WHQL` | System | `ACPI\QCOM0FFB` | `qcpil8480.sys` (476K) | 0/0 | wdfldr.sys, adsp, cdsp, smem, spss |
| 95 | `qcpilEXT8480_WHQL` | Extension | `ACPI\VEN_QCOM&DEV_0FFB&SUBSYS_CDPS8480`, `ACPI\VEN_QCOM&DEV_0FFB&SUBSYS_CRD08480` (+1) | *(UMD/Ext/FW)* | 0/0 | — |
| 96 | `qcpilfilterext8480_WHQL` | Extension | `ACPI\QCOM0FFB` | `QCPILFilter8480.sys` (46K) | 0/0 | wdfldr.sys |
| 97 | `qcpmic8480_WHQL` | System | `ACPI\QCOM0F2B`, `ACPI\QCOM0FC6` | `qcpmic8480.sys` (335K) | 0/0 | wdfldr.sys |
| 98 | `qcpmicext8480_WHQL` | Extension | `ACPI\VEN_QCOM&DEV_0FC6&SUBSYS_CRD07280`, `ACPI\VEN_QCOM&DEV_0FC6&SUBSYS_IDP07280` | *(UMD/Ext/FW)* | 0/0 | — |
| 99 | `qcpmicgpio8480_WHQL` | System | `ACPI\QCOM0F2D` | `qcpmicgpio8480.sys` (238K) | 0/0 | wdfldr.sys |
| 100 | `qcppx8480` | System | `ACPI\QCOM0F96`, `PCI\PARAMETERS` | `qcppx8480.sys` (141K) | 0/0 | wdfldr.sys, qcpep |
| 101 | `qcqdss8480_WHQL` | System | `ACPI\QCOM0F56`, `ACPI\VEN_QCOM&DEV_0F56&REV_0001` (+4) | `qcqdss8480.sys` (952K) | 0/0 | wdfldr.sys, adsp, cdsp, lpass, smem, spss |
| 102 | `qcqstfconfig8480` | System | `ACPI\QCOM1043` | *(UMD/Ext/FW)* | 0/0 | — |
| 103 | `qcrdbg8480_WHQL` | SYSTEM | `ACPI\QCOM1040` | `qcrdbg8480.sys` (273K) | 0/0 | wdfldr.sys, adsp, cdsp, smem |
| 104 | `qcrpen8480_WHQL` | System | `ACPI\QCOM1000` | `qcrpen8480.sys` (293K) | 0/0 | wdfldr.sys |
| 105 | `qcsbod8480` | System | `ACPI\QCOM103C` | `qcsbod8480.sys` (73K) | 0/0 | wdfldr.sys |
| 106 | `qcscm8480` | SYSTEM | `ACPI\QCOM1001` | `qcscm8480.sys` (381K) | **SMC:3 HVC:0** | wdfldr.sys, qcscm, smem, smmu |
| 107 | `qcsecapp_WHQL` | SYSTEM | `ACPI\QCOM0FCC` | `qcsecapp.sys` (324K) | 0/0 | wdfldr.sys, smem |
| 108 | `qcshutdownsvc8480_WHQL` | SYSTEM | `ACPI\QCOM1003` | *(UMD/Ext/FW)* | 0/0 | — |
| 109 | `qcslimbus8480_WHQL` | SYSTEM | `ADSP\QCOM0F0F` | `qcslimbus8480.sys` (456K) | 0/0 | wdfldr.sys, lpass, smem |
| 110 | `qcsp8480` | System | `ACPI\QCOM0F87` | `qcsp.sys` (477K) | 0/0 | wdfldr.sys, glink, smem, smmu, spss |
| 111 | `qcspi8480_WHQL` | System | `ACPI\QCOM0F0E` | `qcspi8480.sys` (165K) | 0/0 | wdfldr.sys, smem |
| 112 | `qcspmi8480_WHQL` | SYSTEM | `ACPI\QCOM0F0B` | `qcspmi8480.sys` (66K) | 0/0 | wdfldr.sys |
| 113 | `qcsubsys8480` | SYSTEM | `ACPI\QCOM0F1B`, `ACPI\QCOM0F20` (+4) | `qcsubsys8480.sys` (1323K) | 0/0 | wdfldr.sys, adsp, cdsp, smem, spss |
| 114 | `qcsubsys_ext_adsp8480_4500R_HDCP_WHQL` | Extension | `ACPI\VEN_QCOM&DEV_0F1B&SUBSYS_8F03103C`, `ACPI\VEN_QCOM&DEV_0F1B&SUBSYS_8F46103C&REV_0001` (+105) | *(UMD/Ext/FW)* | 0/0 | — |
| 115 | `qcsubsys_ext_cdsp8480` | Extension | `ACPI\VEN_QCOM&DEV_0FA6&SUBSYS_CDPS8480`, `ACPI\VEN_QCOM&DEV_0FA6&SUBSYS_CRD08480` (+4) | *(UMD/Ext/FW)* | 0/0 | — |
| 116 | `qcsubsys_ext_oob8480_WHQL` | Extension | `ACPI\VEN_QCOM&DEV_0FFA&SUBSYS_CDPS8480`, `ACPI\VEN_QCOM&DEV_0FFA&SUBSYS_CRD08480` (+7) | *(UMD/Ext/FW)* | 0/0 | — |
| 117 | `qcsubsys_ext_soccp8480` | Extension | `ACPI\VEN_QCOM&DEV_0FFA&SUBSYS_CDPS8480`, `ACPI\VEN_QCOM&DEV_0FFA&SUBSYS_CRD08480` (+7) | *(UMD/Ext/FW)* | 0/0 | — |
| 118 | `qcsubsys_ext_spss8480` | Extension | `ACPI\VEN_QCOM&DEV_0F8D&SUBSYS_CDPS8480`, `ACPI\VEN_QCOM&DEV_0F8D&SUBSYS_CRD08480` (+4) | *(UMD/Ext/FW)* | 0/0 | — |
| 119 | `qcsyscache8480_WHQL` | System | `ACPI\QCOM0F83` | `qcsyscache8480.sys` (257K) | 0/0 | wdfldr.sys |
| 120 | `qcuart8480` | System | `ACPI\QCOM0F16` | `qcuart8480.sys` (122K) | 0/0 | wdfldr.sys, cesta, smem, tlmm |
| 121 | `qcwlancol8480_Enable_WHQL` | Net | `PCI\VEN_17CB&DEV_1112&SUBSYS_111017CB&REV_01`, `PCI\VEN_17CB&DEV_1112&SUBSYS_8EF3103C` (+6) | `qcwlancol8480.sys` (3904K), `qcwlancol8480_1.sys` (3904K) | 0/0 | ndis.sys, wdfldr.sys, cesta, lpass, pdc, smem |
| 122 | `qcwlancol_ext8480` | Extension | `ACPI\VEN_QCOM&DEV_0FC7&SUBSYS_CDP08480`, `ACPI\VEN_QCOM&DEV_0FC7&SUBSYS_CDPS8480` (+6) | *(UMD/Ext/FW)* | 0/0 | — |
| 123 | `qcwlanhmt8480_Enable_WHQL` | Net | `PCI\VEN_17CB&DEV_1107`, `PCI\VEN_17CB&DEV_1107&SUBSYS_141400AB` (+30) | `qcwlanhmt8480.sys` (3912K) | 0/0 | ndis.sys, wdfldr.sys, cesta, glink, lpass, pdc |
| 124 | `qcwlanhmt_ext8480` | Extension | `ACPI\VEN_QCOM&DEV_0FC7&SUBSYS_CDP08480`, `ACPI\VEN_QCOM&DEV_0FC7&SUBSYS_CDPS8480` (+6) | *(UMD/Ext/FW)* | 0/0 | — |
| 125 | `qcwwanpowerdown_WHQL` | System | `ACPI\QCOM0FCA` | `qcwwanpowerdown.sys` (46K) | 0/0 | wdfldr.sys |
| 126 | `qsarconfig8480_WHQL` | Extension | `ACPI\VEN_QCOM&DEV_0FFF&SUBSYS_CRD08480`, `ACPI\VEN_QCOM&DEV_0FFF&SUBSYS_IDP08480` (+1) | *(UMD/Ext/FW)* | 0/0 | — |
| 127 | `ufnserialcomposite_WHQL` | Ports | — | `ufnserialclass.sys` (113K) | 0/0 | wdfldr.sys, cesta |
