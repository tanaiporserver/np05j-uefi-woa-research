#!/usr/bin/env python3
r"""
build_allfix_perfopt_v3.py — Builds the lightweight fast-upgrade zip
out/release/NP05J_AllFix_Code43_PerfOpt_v3.0.zip containing:
  - Immediate Adreno 830 Code 43 fix (np05j_smmu500.sys v10.26 with SMMU_CB_TLBIALL +
    TLBIASID + Sensors 0x10C3/0x10D6 + CDSP SID 0x0C2E, zero Display 0x0804 SMR write, qcdx8480 v32.0.181.49,
    Preemption=0x10 / GmemPreemptPoolSize=6, strictly descending 1100 MHz GMU_FREQ_CONTROL)
  - All Wave 1-3 upgraded custom + ported SC8480XP drivers (43 driver packages)
  - PatchBundle v2.0.0 + Pack 18 fixes: qcadsprpc v10.5 (ARPC\RHM=0), Qcfgbcl v10.1 (0x9F Purge),
    qcRng v20.2, qcbcryptcipherkm v20.2, 8x WDF Idle=0, SwiftPair, QCComposite, WLAN, ListenSM,
    qcpep8750 v6.0, UnifiedThermalGov v6.0, Touch v3.7, RgbLed v2.21, Haptics v3.1, Buttons v2.11, Amp v2.3.2.0
  - Np05jHwDaemon v2.12 + np05jctl v2.13 + AudioStudioDSP v1.1.0 + 6 MHC2 ColorProfiles (PERF-08)
  - Modern Standby S0ix Sleep (PBUTTONACTION=1) + 1.5s Hold-to-SlideToShutDown + BootShell Guard
  - Both Live Windows (INSTALL_ALLFIX_V3_LIVE.cmd) AND Pure-CMD USB Mass Storage / WinPE
    Offline (INSTALL_ALLFIX_V3_OFFLINE_MASS_STORAGE.cmd) updaters!
"""
from __future__ import annotations

import hashlib
import os
import shutil
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
STAGING = ROOT / "out" / "np05j_driver_staging"
CERT_DIR = ROOT / "out" / "testsign_certs"
COLOR_DIR = ROOT / "out" / "color_profiles"
CC_SRC = ROOT / "windows-drivers" / "Np05jControlCenter"
AUDIO_DSP_ZIP = ROOT / "out" / "release" / "NP05J_Audio_Studio_DSP_v1.0.zip"
WORK = ROOT / "out" / "build_allfix_perfopt_v3"
OUT_ZIP = ROOT / "out" / "release" / "NP05J_AllFix_Code43_PerfOpt_v3.0.zip"

# (zip_folder_name, staging_rel_path, inf_filename)
UPGRADE_PKGS: list[tuple[str, str, str]] = [
    # Wave 1 — Code 43 Fix + GPU + SMMU + Display/Color
    ("qciommu8480",            "Stage5_GpuAdreno830Full/qciommu8480",                                    "qciommu8480.inf"),
    ("qciommuext8480",         "Stage5_GpuAdreno830Full/qciommuext8480_WHQL",                            "qciommuext8480.inf"),
    ("qcdx8480",               "Stage5_GpuAdreno830Full/qcdx8480",                                       "qcdx8480.inf"),
    ("qcdxext_crd8480",        "Stage5_GpuAdreno830Full/qcdxext_crd8480",                                "qcdxext_crd8480.inf"),
    ("qcdxext_qcdpps8480",     "Stage5_GpuAdreno830Full/qcdxext_qcdpps8480",                             "qcdxext_qcdpps8480.inf"),
    # Wave 2 — All Custom NP05J Drivers (Native Cutover v6.0.0.0)
    ("qcpep8750",              "Stage1_Np05jNativePep/qcpep8750",                                        "qcpep8750.inf"),
    ("SynapticsTcmSpi",        "Stage2_CoreBusGpioUsbCThermal/SynapticsTcmSpi",                          "SynapticsTcmSpi.inf"),
    ("Np05jUnifiedThermalGov", "Stage2_CoreBusGpioUsbCThermal/Np05jUnifiedThermalGov",                   "Np05jUnifiedThermalGov.inf"),
    ("Np05jRgbLed",            "Stage2_CoreBusGpioUsbCThermal/Np05jRgbLed",                              "Np05jRgbLed.inf"),
    ("Np05jHaptics",           "Stage2_CoreBusGpioUsbCThermal/Np05jHaptics",                             "Np05jHaptics.inf"),
    ("Np05jButtonsHall",       "Stage2_CoreBusGpioUsbCThermal/Np05jButtonsHall",                         "Np05jButtonsHall.inf"),
    ("Np05jAudioAmp",          "Stage4_SubsysPilAudioPower/Np05jAudioAmp",                               "Np05jAudioAmp.inf"),
    ("Np05jChargeBypass",      "Stage4_SubsysPilAudioPower/Np05jChargeBypass",                           "Np05jChargeBypass.inf"),
    ("Np05jDisplayCtrl",       "Stage5_GpuAdreno830Full/Np05jDisplayCtrl",                               "Np05jDisplayCtrl.inf"),
    ("Np05jIddDisplay",        "Stage5_GpuAdreno830Full/Np05jIddDisplay",                                "Np05jIddDisplay.inf"),
    ("Np05jMicroPump",         "Stage2_CoreBusGpioUsbCThermal/Np05jMicroPump",                           "Np05jMicroPump.inf"),
    ("Np05jFmTag",             "Stage2_CoreBusGpioUsbCThermal/Np05jFmTag",                               "Np05jFmTag.inf"),
    ("Np05jQcom1044Base",      "Stage4_SubsysPilAudioPower/Np05jQcom1044Base",                           "Np05jQcom1044Base.inf"),
    # Wave 3 — All Upgraded Ported SC8480XP Vendor Drivers + PatchBundle v2.0.0
    ("QcPmicGlink8480",        "Stage4_SubsysPilAudioPower/QcPmicGlink8480_WHQL",                        "qcpmicglink8480.inf"),
    ("qcbattminiclass8480",    "Stage4_SubsysPilAudioPower/qcbattminiclass8480",                         "qcbattminiclass8480.inf"),
    ("qcfgbcl8480",            "Stage4_SubsysPilAudioPower/qcfgbcl8480_WHQL",                            "qcfgbcl8480.inf"),
    ("qcadcm8480",             "Stage4_SubsysPilAudioPower/qcadcm8480_NoSound_WHQL",                     "qcadcm8480.inf"),
    ("qcasd8480",              "Stage4_SubsysPilAudioPower/qcasd8480_4500_WHQL",                         "qcasd8480.inf"),
    ("qcaucd8480",             "Stage4_SubsysPilAudioPower/qcaucd8480_WHQL",                             "qcaucd8480.inf"),
    ("qcascd8480",             "Stage4_SubsysPilAudioPower/qcascd8480_headsemic_WHQL",                   "qcascd8480.inf"),
    ("QCListenSM8480",         "Stage4_SubsysPilAudioPower/QCListenSM8480_4500_WHQL",                    "QCListenSM8480.inf"),
    ("qcwlancol8480",          "Stage3_WlanBtPcie/qcwlancol8480_Enable_WHQL",                            "qcwlancol8480.inf"),
    ("qcbluetooth8480",        "Stage3_WlanBtPcie/qcbluetooth8480_WHQL",                                 "qcbluetooth8480.inf"),
    ("qcbluetooth_swiftpair_ext8480", "Stage3_WlanBtPcie/qcbluetooth_swiftpair_ext8480_WHQL",            "qcbluetooth_swiftpair_ext8480.inf"),
    ("qcabd8480",              "Stage2_CoreBusGpioUsbCThermal/qcabd8480_WHQL",                           "qcabd8480.inf"),
    ("QcSocServiceKMDF8480",   "Stage2_CoreBusGpioUsbCThermal/QcSocServiceKMDF8480_WHQL",                "QcSocServiceKMDF8480.inf"),
    ("qcsubsys8480",           "Stage4_SubsysPilAudioPower/qcsubsys8480",                                "qcsubsys8480.inf"),
    ("qcsubsys_ext_adsp8480",  "Stage4_SubsysPilAudioPower/qcsubsys_ext_adsp8480_4500R_HDCP_WHQL",       "qcsubsys_ext_adsp8480.inf"),
    ("qcsubsys_ext_cdsp8480",  "Stage4_SubsysPilAudioPower/qcsubsys_ext_cdsp8480",                       "qcsubsys_ext_cdsp8480.inf"),
    ("qcsubsys_ext_soccp8480", "Stage4_SubsysPilAudioPower/qcsubsys_ext_soccp8480",                      "qcsubsys_ext_soccp8480.inf"),
    ("qcsubsys_ext_spss8480",  "Stage4_SubsysPilAudioPower/qcsubsys_ext_spss8480",                       "qcsubsys_ext_spss8480.inf"),
    ("qcadsprpc8480",          "Stage4_SubsysPilAudioPower/qcadsprpc8480_WHQL",                          "qcadsprpc8480.inf"),
    ("qcnspmcdm8480",          "Stage4_SubsysPilAudioPower/qcnspmcdm8480",                               "qcnspmcdm8480.inf"),
    ("qcipcc8480",             "Stage2_CoreBusGpioUsbCThermal/qcipcc8480_WHQL",                          "qcipcc8480.inf"),
    ("qcipcrouter8480",        "Stage2_CoreBusGpioUsbCThermal/qcipcrouter8480_WHQL",                     "qcipcrouter8480.inf"),
    ("qcrpen8480",             "Stage2_CoreBusGpioUsbCThermal/qcrpen8480_WHQL",                          "qcrpen8480.inf"),
    ("qccdi8480",              "Stage2_CoreBusGpioUsbCThermal/qccdi8480_WHQL",                           "qccdi8480.inf"),
    ("qcRng8480",              "Stage2_CoreBusGpioUsbCThermal/qcRng8480",                                "qcRng8480.inf"),
    ("qcbcryptcipherkm8480",   "Stage2_CoreBusGpioUsbCThermal/qcbcryptcipherkm8480",                     "qcbcryptcipherkm8480.inf"),
    ("qcSubsysThermalMgr8480", "Stage2_CoreBusGpioUsbCThermal/qcSubsysThermalMgr8480_WHQL",              "qcSubsysThermalMgr8480.inf"),
    ("ufnserialcomposite",     "Stage2_CoreBusGpioUsbCThermal/ufnserialcomposite_WHQL",                  "ufnserialcomposite.inf"),
    ("qcSensors8480",          "Stage4_SubsysPilAudioPower/qcSensors8480_WHQL",                          "qcSensors8480.inf"),
    ("qcSensorsConfigCrd8480", "Stage4_SubsysPilAudioPower/qcSensorsConfigCrd8480_nosensor_WHQL",        "qcSensorsConfigCrd8480.inf"),
]

LIVE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J (SM8750) AllFix Code 43 + PerfOpt v3.0 - Live Windows Fast Upgrade

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
pushd "%~dp0"

echo ============================================================================
echo  REDMAGIC Astra (NP05J / SM8750) AllFix Code 43 + PerfOpt v3.0 - Live Upgrade
echo   * Adreno 830 CODE 43 FIX: np05j_smmu500 v10.26 (TLBIALL+Sensors+Disp+CDSP) + GPU 32.0.181.49
echo     (Preemption=0x10, GmemPreemptPoolSize=6, 3x GMU SM8750 MMIOs, 1100 MHz)
echo   * Fast Shutdown 0x9F Fix: PMIC v20.11 + BattMini v10.2 + FgBcl v10.1
echo     ^(PowerManaged=False + WdfIoQueuePurgeSynchronously^) + Np05jUnifiedThermalGov v6.0
echo   * All 13 Custom Drivers: qcpep8750 v6.0, Touch v3.7, ThermalGov v6.0, Rgb v2.21,
echo     Haptics v3.1, Buttons v2.11, Amp v2.4.0.0, Bypass v3.0, Disp v1.5, IDD v1.0.9,
echo     MicroPump v1.1 ^(BOS0^), FmTag v1.1 ^(TAG0^), Qcom1044Base v1.0 ^(AUDP^)
echo   * Vendor Fixes: PMIC v20.11, BattMini v10.2, ADCM v0.14, WLAN v40.18 ^(5GHz Stable^), BT v30.10,
echo     NPU v11021, SocSvc v10.3, IPCRouter v10.3, FastRPC v10.5, Subsys v70.13
echo   * Tools: Np05jHwDaemon v2.12, np05jctl v2.14, AudioDspApo v1.1.0, MHC2 ICC ^(PERF-08^)
echo ============================================================================
echo.

echo [1/6] Importing NP05J Certs + Enforcing EL1/Tablet/Perf/FastShutdown/S0ix Guards...
certutil -addstore -f ROOT ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_leaf.crt" >nul
bcdedit /set {current} testsigning on >nul 2>&1
bcdedit /set {current} nointegritychecks on >nul 2>&1
bcdedit /set {current} hypervisorlaunchtype off >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\partmgr\Parameters" /v SanPolicy /t REG_DWORD /d 3 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /v EnableVirtualizationBasedSecurity /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /v RequirePlatformSecurityFeatures /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v Enabled /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v LsaCfgFlags /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" /v HiberbootEnabled /t REG_DWORD /d 0 /f >nul 2>&1
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v CsEnabled /f >nul 2>&1
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v PlatformAoAcOverride /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabled /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control" /v WaitToKillServiceTimeout /t REG_SZ /d "2000" /f >nul 2>&1
reg add "HKU\.DEFAULT\Control Panel\Desktop" /v AutoEndTasks /t REG_SZ /d "1" /f >nul 2>&1
reg add "HKU\.DEFAULT\Control Panel\Desktop" /v HungAppTimeout /t REG_SZ /d "2000" /f >nul 2>&1
reg add "HKU\.DEFAULT\Control Panel\Desktop" /v WaitToKillAppTimeout /t REG_SZ /d "2000" /f >nul 2>&1
reg add "HKCU\Control Panel\Desktop" /v AutoEndTasks /t REG_SZ /d "1" /f >nul 2>&1
reg add "HKCU\Control Panel\Desktop" /v HungAppTimeout /t REG_SZ /d "2000" /f >nul 2>&1
reg add "HKCU\Control Panel\Desktop" /v WaitToKillAppTimeout /t REG_SZ /d "2000" /f >nul 2>&1
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" /v ExcludeWUDriversInQualityUpdate /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoUpdate /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\PriorityControl" /v ConvertibleSlateMode /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AutoRotation" /v Enable /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AutoRotation" /v SlateEnable /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel" /v GlobalTimerResolutionRequests /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\MemoryManager" /v SystemPartitionCommitLimitPercentage /t REG_DWORD /d 75 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\CrashControl" /v AutoReboot /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\CrashControl" /v DisplayParameters /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\Dwm" /v OverlayTestMode /t REG_DWORD /d 5 /f >nul 2>&1
for %%S in (QCASCD qcslimbus_8480 vmbus vpci hvsocket hvservice hvcrash PlutonQc QcTrEE QcTrEE_i) do (
    reg query "HKLM\SYSTEM\CurrentControlSet\Services\%%S" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\%%S" /v Start /t REG_DWORD /d 4 /f >nul 2>&1
    )
)

echo [2/6] Deploying np05j_smmu500.sys v10.26 (TLBIALL+Sensors+Disp+CDSP) + Upgrading All 48 Drivers...
pnputil /disable-device "ACPI\NUBI0506\0" >nul 2>&1
pnputil /disable-device "ACPI\NUBI0505\0" >nul 2>&1
sc config Np05jDisplayCtrl start= disabled >nul 2>&1
if exist "%SystemRoot%\System32\drivers\np05j_smmu500.sys" (
    takeown /F "%SystemRoot%\System32\drivers\np05j_smmu500.sys" /A >nul 2>&1
    icacls "%SystemRoot%\System32\drivers\np05j_smmu500.sys" /grant *S-1-5-32-544:F >nul 2>&1
)
copy /Y ".\drivers\qciommu8480\np05j_smmu500.sys" "%SystemRoot%\System32\drivers\np05j_smmu500.sys" >nul 2>&1
if errorlevel 1 (
    del /F /Q "%SystemRoot%\System32\drivers\np05j_smmu500.sys.old" >nul 2>&1
    move /Y "%SystemRoot%\System32\drivers\np05j_smmu500.sys" "%SystemRoot%\System32\drivers\np05j_smmu500.sys.old" >nul 2>&1
    copy /Y ".\drivers\qciommu8480\np05j_smmu500.sys" "%SystemRoot%\System32\drivers\np05j_smmu500.sys" >nul 2>&1
)
for %%I in (
    ".\drivers\qciommu8480\qciommu8480.inf"
    ".\drivers\qciommuext8480\qciommuext8480.inf"
    ".\drivers\qcdx8480\qcdx8480.inf"
    ".\drivers\qcdxext_crd8480\qcdxext_crd8480.inf"
    ".\drivers\qcdxext_qcdpps8480\qcdxext_qcdpps8480.inf"
    ".\drivers\qcpep8750\qcpep8750.inf"
    ".\drivers\SynapticsTcmSpi\SynapticsTcmSpi.inf"
    ".\drivers\Np05jUnifiedThermalGov\Np05jUnifiedThermalGov.inf"
    ".\drivers\Np05jRgbLed\Np05jRgbLed.inf"
    ".\drivers\Np05jHaptics\Np05jHaptics.inf"
    ".\drivers\Np05jButtonsHall\Np05jButtonsHall.inf"
    ".\drivers\Np05jAudioAmp\Np05jAudioAmp.inf"
    ".\drivers\Np05jChargeBypass\Np05jChargeBypass.inf"
    ".\drivers\Np05jDisplayCtrl\Np05jDisplayCtrl.inf"
    ".\drivers\Np05jIddDisplay\Np05jIddDisplay.inf"
    ".\drivers\Np05jMicroPump\Np05jMicroPump.inf"
    ".\drivers\Np05jFmTag\Np05jFmTag.inf"
    ".\drivers\Np05jQcom1044Base\Np05jQcom1044Base.inf"
    ".\drivers\QcPmicGlink8480\qcpmicglink8480.inf"
    ".\drivers\qcbattminiclass8480\qcbattminiclass8480.inf"
    ".\drivers\qcfgbcl8480\qcfgbcl8480.inf"
    ".\drivers\qcadcm8480\qcadcm8480.inf"
    ".\drivers\qcasd8480\qcasd8480.inf"
    ".\drivers\qcaucd8480\qcaucd8480.inf"
    ".\drivers\qcascd8480\qcascd8480.inf"
    ".\drivers\QCListenSM8480\QCListenSM8480.inf"
    ".\drivers\qcwlancol8480\qcwlancol8480.inf"
    ".\drivers\qcbluetooth8480\qcbluetooth8480.inf"
    ".\drivers\qcbluetooth_swiftpair_ext8480\qcbluetooth_swiftpair_ext8480.inf"
    ".\drivers\qcabd8480\qcabd8480.inf"
    ".\drivers\QcSocServiceKMDF8480\QcSocServiceKMDF8480.inf"
    ".\drivers\qcsubsys8480\qcsubsys8480.inf"
    ".\drivers\qcsubsys_ext_adsp8480\qcsubsys_ext_adsp8480.inf"
    ".\drivers\qcsubsys_ext_cdsp8480\qcsubsys_ext_cdsp8480.inf"
    ".\drivers\qcsubsys_ext_soccp8480\qcsubsys_ext_soccp8480.inf"
    ".\drivers\qcsubsys_ext_spss8480\qcsubsys_ext_spss8480.inf"
    ".\drivers\qcadsprpc8480\qcadsprpc8480.inf"
    ".\drivers\qcnspmcdm8480\qcnspmcdm8480.inf"
    ".\drivers\qcipcc8480\qcipcc8480.inf"
    ".\drivers\qcipcrouter8480\qcipcrouter8480.inf"
    ".\drivers\qcrpen8480\qcrpen8480.inf"
    ".\drivers\qccdi8480\qccdi8480.inf"
    ".\drivers\qcRng8480\qcRng8480.inf"
    ".\drivers\qcbcryptcipherkm8480\qcbcryptcipherkm8480.inf"
    ".\drivers\qcSubsysThermalMgr8480\qcSubsysThermalMgr8480.inf"
    ".\drivers\ufnserialcomposite\ufnserialcomposite.inf"
    ".\drivers\qcSensors8480\qcSensors8480.inf"
    ".\drivers\qcSensorsConfigCrd8480\qcSensorsConfigCrd8480.inf"
) do (
    echo   [INF] %%~nxI
    pnputil /add-driver %%I /install >nul 2>&1
)
pnputil /disable-device "ACPI\NUBI0506\0" >nul 2>&1
pnputil /disable-device "ACPI\NUBI0505\0" >nul 2>&1
sc config Np05jDisplayCtrl start= disabled >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jDisplayCtrl" /v Start /t REG_DWORD /d 4 /f >nul 2>&1

echo [3/6] Locking Service ImagePaths + PMIC v20.11 + BattMini v10.2 + Native PEP/ThermalGov Cutover...
for %%G in (qcpmicglink8480_v20_11.sys qcpmicglink8480_v20_10.sys qcpmicglink8480_v20_9.sys) do (
    if exist "%SystemRoot%\System32\drivers\%%G" (
        takeown /F "%SystemRoot%\System32\drivers\%%G" /A >nul 2>&1
        icacls "%SystemRoot%\System32\drivers\%%G" /grant *S-1-5-32-544:F >nul 2>&1
    )
)
copy /Y ".\drivers\QcPmicGlink8480\qcpmicglink8480.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_11.sys" >nul 2>&1
if errorlevel 1 (
    del /F /Q "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_11.sys.old" >nul 2>&1
    move /Y "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_11.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_11.sys.old" >nul 2>&1
    copy /Y ".\drivers\QcPmicGlink8480\qcpmicglink8480.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_11.sys" >nul 2>&1
)
for %%G in (qcpmicglink8480_v20_10.sys qcpmicglink8480_v20_9.sys) do (
    if exist "%SystemRoot%\System32\drivers\%%G" (
        copy /Y ".\drivers\QcPmicGlink8480\qcpmicglink8480.sys" "%SystemRoot%\System32\drivers\%%G" >nul 2>&1
    )
)
sc query qcpmicglink_8480 >nul 2>&1 && (
    reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpmicglink_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\qcpmicglink8480_v20_11.sys" /f >nul 2>&1
    reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpmicglink_8480" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcbattminiclass8480.inf_*") do (
    fc /b "%%F\qcbattminiclass8480.sys" ".\drivers\qcbattminiclass8480\qcbattminiclass8480.sys" >nul 2>&1
    if not errorlevel 1 reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcbattminiclass_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcbattminiclass8480.sys" /f >nul 2>&1
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcpep8750.inf_*") do (
    fc /b "%%F\qcpep8750.sys" ".\drivers\qcpep8750\qcpep8750.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcpep8750.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750" /v Start /t REG_DWORD /d 0 /f >nul 2>&1
    )
)
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v RailArbiterDryRun /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableCoordS0ix /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableDynamicDdrRpmh /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v GpuSlumberPepMode /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableAossQmp /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnablePsciC4Retention /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v LockIntSteerNoPark /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableGpuIcbScaling /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableAmuFeedback /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableCpussSleepStats /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableSleepGpioPark /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v StandbyDdrFloorEnable /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v StandbyPerfCapPct /t REG_DWORD /d 20 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v StandbyPrimeCapPct /t REG_DWORD /d 0 /f >nul 2>&1
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05junifiedthermalgov.inf_*") do (
    fc /b "%%F\Np05jUnifiedThermalGov.sys" ".\drivers\Np05jUnifiedThermalGov\Np05jUnifiedThermalGov.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUnifiedThermalGov" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jUnifiedThermalGov.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUnifiedThermalGov" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jchargebypass.inf_*") do (
    fc /b "%%F\Np05jChargeBypass.sys" ".\drivers\Np05jChargeBypass\Np05jChargeBypass.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jChargeBypass" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jChargeBypass.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jChargeBypass" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for %%S in (Np05jStubPep Np05jThermalPerf) do (
    reg query "HKLM\SYSTEM\CurrentControlSet\Services\%%S" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\%%S" /v Start /t REG_DWORD /d 4 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jrgbled.inf_*") do (
    fc /b "%%F\Np05jRgbLed.sys" ".\drivers\Np05jRgbLed\Np05jRgbLed.sys" >nul 2>&1
    if not errorlevel 1 reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jRgbLed" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jRgbLed.sys" /f >nul 2>&1
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jbuttonshall.inf_*") do (
    fc /b "%%F\Np05jButtonsHall.sys" ".\drivers\Np05jButtonsHall\Np05jButtonsHall.sys" >nul 2>&1
    if not errorlevel 1 reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jButtonsHall.sys" /f >nul 2>&1
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qciommu8480.inf_*") do (
    fc /b "%%F\qciommu8480.sys" ".\drivers\qciommu8480\qciommu8480.sys" >nul 2>&1
    if not errorlevel 1 reg add "HKLM\SYSTEM\CurrentControlSet\Services\qciommu_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qciommu8480.sys" /f >nul 2>&1
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcdx8480.inf_*") do (
    fc /b "%%F\qcdxkm8480.sys" ".\drivers\qcdx8480\qcdxkm8480.sys" >nul 2>&1
    if not errorlevel 1 reg add "HKLM\SYSTEM\CurrentControlSet\Services\QCDX" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcdxkm8480.sys" /f >nul 2>&1
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcsubsys8480.inf_*") do (
    fc /b "%%F\qcsubsys8480.sys" ".\drivers\qcsubsys8480\qcsubsys8480.sys" >nul 2>&1
    if not errorlevel 1 reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcsubsys_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcsubsys8480.sys" /f >nul 2>&1
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcadcm8480.inf_*") do (
    fc /b "%%F\qcadcm8480.sys" ".\drivers\qcadcm8480\qcadcm8480.sys" >nul 2>&1
    if not errorlevel 1 reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcadcm" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcadcm8480.sys" /f >nul 2>&1
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcipcc8480.inf_*") do (
    fc /b "%%F\qcipcc8480.sys" ".\drivers\qcipcc8480\qcipcc8480.sys" >nul 2>&1
    if not errorlevel 1 reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcipcc_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcipcc8480.sys" /f >nul 2>&1
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcadsprpc8480.inf_*") do (
    fc /b "%%F\qcadsprpc8480.sys" ".\drivers\qcadsprpc8480\qcadsprpc8480.sys" >nul 2>&1
    if not errorlevel 1 reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcadsprpc_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcadsprpc8480.sys" /f >nul 2>&1
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcnspmcdm8480.inf_*") do (
    fc /b "%%F\qcnspmcdm8480.sys" ".\drivers\qcnspmcdm8480\qcnspmcdm8480.sys" >nul 2>&1
    if not errorlevel 1 reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcnspmcdm" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcnspmcdm8480.sys" /f >nul 2>&1
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcsocservicekmdf8480.inf_*") do (
    fc /b "%%F\QcSocServiceKMDF8480.sys" ".\drivers\QcSocServiceKMDF8480\QcSocServiceKMDF8480.sys" >nul 2>&1
    if not errorlevel 1 reg add "HKLM\SYSTEM\CurrentControlSet\Services\QcSocServiceKMDF" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\QcSocServiceKMDF8480.sys" /f >nul 2>&1
)

echo [4/6] Overwriting GPU Class Keys (Preemption=0x10, Pool=6 Code 43 Fix) + WLAN/BT/NPU/WDF/Sensors...
reg add "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" /v TdrDelay /t REG_DWORD /d 5 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" /v TdrDdiDelay /t REG_DWORD /d 10 /f >nul 2>&1
reg delete "HKLM\SOFTWARE\QCOM\Drivers\DxKMD" /v Np05jErrTrace /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\nspmcdm" /v Start /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\nspmcdm\{E141B051-393C-4272-AE3D-F37D49546D61}" /v Enabled /t REG_DWORD /d 0 /f >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -EA SilentlyContinue | ForEach-Object { $p=$_.PSPath; $pr=Get-ItemProperty -Path $p -EA SilentlyContinue; if ($pr.AcpiBaseFile -or ($pr.MatchingDeviceId -like '*0f36*') -or ($pr.DriverDesc -like '*Adreno*') -or (Test-Path (Join-Path $p 'Miniport\GRAPHICS\A8x'))) { Remove-ItemProperty -Path $p -Name 'GmuFwFile' -EA SilentlyContinue; $a=Join-Path $p 'Miniport\GRAPHICS\A8x'; $d=Join-Path $p 'Miniport\GRAPHICS\DCVS'; $dp=Join-Path $p 'Miniport\DISPLAY'; foreach ($rk in @($a,$d,$dp)) { if (-not (Test-Path $rk)) { New-Item -Path $rk -Force | Out-Null } }; @{'SleepMode'=0;'DisableICG'=0;'DisableGmuACD'=1;'DisableGmuClx'=1;'DisableGmuPclxIff'=1;'DisableBcl'=1;'PwrBdgtMode'=0;'DisableCPCrashDump'=1;'ConcurrentResolveUnresolveEnabled'=1;'DisableGpuPerfMode'=1;'Preemption'=0x10;'DisableGmemPreemptPool'=0;'GmemPreemptPoolSize'=6;'disablePreemptionTelemetry'=1}.GetEnumerator() | ForEach-Object { Set-ItemProperty -Path $a -Name $_.Key -Value $_.Value -Type DWord }; @{'IncreaseFilterBw'=655360;'DecreaseFilterBw'=65536;'TargetBusyPct'=48;'SampleRate'=120;'GpuResetValue'=342000000;'BusResetValue'=3000}.GetEnumerator() | ForEach-Object { Set-ItemProperty -Path $d -Name $_.Key -Value $_.Value -Type DWord }; Set-ItemProperty -Path $dp -Name 'PreventPowerCollapse' -Value 1 -Type DWord } };" ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}' -EA SilentlyContinue | ForEach-Object { $wp=$_.PSPath; $m=(Get-ItemProperty -Path $wp -Name 'MatchingDeviceId' -EA SilentlyContinue).MatchingDeviceId; if ($m -like '*17cb*110e*') { @{'PCIEPolicy'=1;'ASPMValue'=0x48;'enableTsoOffload'=1;'enableRscOffload'=1;'RxBufferBudget'=0x1000;'dpBudget'=0x800;'NbufPoolCnt'=0x400;'dataTputPrint'=0;'dataPathPrintLevel'=0;'AcpiBandEdgeEnable'=0;'TxBfeeEnable'=1;'IdlePowerSave'=0;'ProtocolPowerSave'=0;'LowPowerListenEnable'=0;'psQpower'=0;'gEnableModulatedDTIM'=0;'gOlEnableDynamicDTIM'=0;'uapsdEnabledBE'=0;'uapsdEnabledBK'=0;'uapsdEnabledVI'=0;'uapsdEnabledVO'=0;'wmmacEnable'=0;'RejectLegacySecBeAp'=0;'DisableDynamicSMPS'=1;'smPowerSaveState'=0;'chainMask5G'=0x33;'MloMode'=0;'MloT2LMNegSupported'=0;'EnableMCS1213'=0;'supportMode160'=0;'bmissFirstBcnt'=24;'bmissFinalBcnt'=24;'keepAliveMethod'=1;'keepAliveInterval'=15;'ftEnable'=0;'roamDFSEnable'=0;'enableRssiRoaming'=0;'roamPrefer5GHz'=1;'EnableBtCoexConfig'=1}.GetEnumerator() | ForEach-Object { Set-ItemProperty -Path $wp -Name $_.Key -Value $_.Value -Type DWord }; Set-ItemProperty -Path $wp -Name '*RSS' -Value '1' -Type String; Set-ItemProperty -Path $wp -Name '*NumRSSQueues' -Value '4' -Type String; Set-ItemProperty -Path $wp -Name '*RSSProfile' -Value '4' -Type String; Set-ItemProperty -Path $wp -Name '*RssBaseProcNumber' -Value '2' -Type String; Set-ItemProperty -Path $wp -Name 'roamPolicy' -Value '1' -Type String; Set-ItemProperty -Path $wp -Name 'StaPreferredBand' -Value '3' -Type String; Set-ItemProperty -Path $wp -Name 'StaWirelessMode' -Value '13' -Type String } };" ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}' -EA SilentlyContinue | ForEach-Object { $m=(Get-ItemProperty -Path $_.PSPath -Name 'MatchingDeviceId' -EA SilentlyContinue).MatchingDeviceId; if ($m -like '*0f6b*') { $bp=Join-Path $_.PSPath 'Parameters'; if (-not (Test-Path $bp)) { New-Item -Path $bp -Force | Out-Null }; @{'DebugFlags'=0;'DebugLevel'=0;'HciDumpRawDataForEventsNotDecoded'=0;'AclDumpRawData'=0}.GetEnumerator() | ForEach-Object { Set-ItemProperty -Path $bp -Name $_.Key -Value $_.Value -Type DWord } } };" ^
  "$svcs=@('qcpmicglink_8480','qcABD_8480','qcGLINK_8480','qcipcc_8480','QCIPC_ROUTER_8480','qcrpen_8480','qcSubsysThermalMgr_8480','qcbattminiclass_8480','qcadcm','qcasd','qcaucd','QCASCD','qcsubsys_8480','qci2c_8480','Np05jAudioAmp'); foreach ($er in @('ACPI','ADSS','ADSP','ADCM','AUCD')) { Get-ChildItem ('HKLM:\SYSTEM\CurrentControlSet\Enum\'+$er) -EA SilentlyContinue | ForEach-Object { Get-ChildItem $_.PSPath -EA SilentlyContinue | ForEach-Object { $svc=(Get-ItemProperty -Path $_.PSPath -Name 'Service' -EA SilentlyContinue).Service; if ($svc -in $svcs) { $wdf=Join-Path $_.PSPath 'Device Parameters\WDF'; if (-not (Test-Path $wdf)) { New-Item -Path $wdf -Force | Out-Null }; Set-ItemProperty -Path $wdf -Name 'IdleInWorkingState' -Value 0 -Type DWord }; if ($er -eq 'ACPI') { $sm=Join-Path $_.PSPath 'Device Parameters\NSPM\SMMU'; $cn=Join-Path $_.PSPath 'Device Parameters\NSPM\CNTRL'; if (Test-Path $sm) { Set-ItemProperty -Path $sm -Name 'FastRPCCDSPCbIndex' -Value ([byte[]](0x0B,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E)) -Type Binary; Set-ItemProperty -Path $sm -Name 'FastRPCADSPCbIndex' -Value ([byte[]](0x06,0x20,0x21,0x22,0x23,0x24,0x25)) -Type Binary; Set-ItemProperty -Path $sm -Name 'FastRPCSMMUVABits' -Value ([byte[]](0x0B,0x20)) -Type Binary; Set-ItemProperty -Path $sm -Name 'FastRPCCDSPBounds' -Value ([byte[]](0x0B,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7F,0xFF,0xF0,0x00,0x00,0x00,0x00,0x00,0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7F,0xFF,0xF0,0x00)) -Type Binary }; if (Test-Path $cn) { Set-ItemProperty -Path $cn -Name 'DSPQueueMaxBatch' -Value 16 -Type DWord; Set-ItemProperty -Path $cn -Name 'EnableIOCacheCoherency' -Value 9 -Type DWord } } } } };" ^
  "$ipRoots=@('HKLM:\SYSTEM\CurrentControlSet\Services\QCIPC_ROUTER_8480\Parameters') + @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0F0D' -EA SilentlyContinue | ForEach-Object { Join-Path $_.PSPath 'Device Parameters\Parameters' }); foreach ($ipRoot in $ipRoots) { if (Test-Path $ipRoot) { foreach ($ti in @('0','1')) { $tk=Join-Path $ipRoot $ti; if (Test-Path $tk) { Remove-Item (Join-Path $tk '4') -Recurse -Force -EA SilentlyContinue; Set-ItemProperty -Path $tk -Name 'MaxIntents' -Value 4 -Type DWord -EA SilentlyContinue; $t3=Join-Path $tk '3'; if (-not (Test-Path $t3)) { New-Item -Path $t3 -Force | Out-Null }; Set-ItemProperty -Path $t3 -Name 'Size' -Value 0x4400 -Type DWord -EA SilentlyContinue; Set-ItemProperty -Path $t3 -Name 'Count' -Value 2 -Type DWord -EA SilentlyContinue } } } };" ^
  "$k='HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\INFO'; if (Test-Path $k) { Set-ItemProperty -Path $k -Name 'FastRPCEnabledDSPInfo' -Value ([byte[]](0x01)) -Type Binary }; $rhm='HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\RHM'; if (Test-Path $rhm) { foreach ($rn in @('RemoteHeapBaseAddress','RemoteHeapSize','DynamicLoadingBaseAddress','DynamicLoadingSize')) { Set-ItemProperty -Path $rhm -Name $rn -Value 0 -Type DWord -EA SilentlyContinue } };" ^
  "foreach ($sn in @('SensorService','SensorDataService','SensrSvc')) { $sp='HKLM:\SYSTEM\CurrentControlSet\Services\'+$sn; if (Test-Path $sp) { Set-ItemProperty -Path $sp -Name 'Start' -Value 3 -Type DWord -EA SilentlyContinue } }; $ar='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AutoRotation'; if (-not (Test-Path $ar)) { New-Item -Path $ar -Force | Out-Null }; Set-ItemProperty -Path $ar -Name 'Enable' -Value 1 -Type DWord; Set-ItemProperty -Path $ar -Name 'SlateEnable' -Value 1 -Type DWord; Set-ItemProperty -Path $ar -Name 'SensorPresent' -Value 1 -Type DWord;" ^
  "$src='.\drivers\qcSensorsConfigCrd8480'; if (Test-Path $src) { & pnputil /disable-device 'ACPI\QCOM0693\0' 2>&1 | Out-Null; & pnputil /disable-device 'ACPI\QCOM1047\0' 2>&1 | Out-Null; Start-Sleep -Seconds 1; $dd=\"$env:SystemRoot\System32\Drivers\DriverData\Qualcomm\fastRPC\"; $leg=\"$env:SystemRoot\System32\DriverData\Qualcomm\fastRPC\"; $cd=\"$env:SystemDrive\DriverData\Qualcomm\fastRPC\"; $cfg=\"$dd\vendor\etc\sensors\config\"; $pers=\"$dd\persist\sensors\registry\registry\"; $soc=\"$dd\sys\devices\soc0\"; $cdCfg=\"$cd\vendor\etc\sensors\config\"; $cdPers=\"$cd\persist\sensors\registry\registry\"; $cdSoc=\"$cd\sys\devices\soc0\"; $rcfg=\"$env:SystemDrive\vendor\etc\sensors\config\"; $rsoc=\"$env:SystemDrive\sys\devices\soc0\"; foreach ($ap in @($dd,$leg,$cd,\"$env:SystemDrive\vendor\etc\sensors\",$rsoc)) { if (Test-Path -LiteralPath $ap) { & icacls $ap /remove:d '*S-1-5-19' /remove:d '*S-1-5-32-545' /T /Q 2>&1 | Out-Null } }; foreach ($pr in @(\"$dd\persist\sensors\registry\",\"$leg\persist\sensors\registry\",\"$cd\persist\sensors\registry\")) { $prClean=$pr.TrimEnd('\'); if (Test-Path -LiteralPath $prClean) { & takeown /F $prClean /R /A /D Y 2>&1 | Out-Null; & icacls $prClean /grant '*S-1-5-32-544:(OI)(CI)F' /T /Q 2>&1 | Out-Null; Remove-Item -LiteralPath $prClean -Recurse -Force -EA SilentlyContinue } }; New-Item -ItemType Directory -Force -Path $cfg,$pers,$soc,$cdCfg,$cdPers,$cdSoc,$rcfg,$rsoc | Out-Null; foreach ($cf in @($cfg,\"$leg\vendor\etc\sensors\config\",$cdCfg,$rcfg)) { Remove-Item (Join-Path $cf '8480_*.json') -Force -EA SilentlyContinue }; Copy-Item (Join-Path $src 'sns_reg_config') \"$dd\vendor\etc\sensors\sns_reg_config\" -Force -EA SilentlyContinue; Copy-Item (Join-Path $src 'sns_reg_config') \"$cd\vendor\etc\sensors\sns_reg_config\" -Force -EA SilentlyContinue; Copy-Item (Join-Path $src 'sns_reg_config') \"$env:SystemDrive\vendor\etc\sensors\sns_reg_config\" -Force -EA SilentlyContinue; Copy-Item (Join-Path $src 'json.lst') (Join-Path $cfg 'json.lst') -Force -EA SilentlyContinue; Copy-Item (Join-Path $src 'json.lst') (Join-Path $cdCfg 'json.lst') -Force -EA SilentlyContinue; Copy-Item (Join-Path $src 'json.lst') (Join-Path $rcfg 'json.lst') -Force -EA SilentlyContinue; Get-ChildItem $src -Filter '*.json' | ForEach-Object { Copy-Item $_.FullName (Join-Path $cfg $_.Name) -Force; Copy-Item $_.FullName (Join-Path $cdCfg $_.Name) -Force; Copy-Item $_.FullName (Join-Path $rcfg $_.Name) -Force }; foreach ($sf in @('hw_platform','platform_subtype','platform_subtype_id','platform_version','soc_id','revision')) { $sp=Join-Path $src $sf; if (Test-Path $sp) { Copy-Item $sp (Join-Path $soc $sf) -Force; Copy-Item $sp (Join-Path $cdSoc $sf) -Force; Copy-Item $sp (Join-Path $rsoc $sf) -Force } }; foreach ($rw in @($dd,$cd)) { & icacls $rw /grant '*S-1-5-19:(OI)(CI)F' /grant '*S-1-5-18:(OI)(CI)F' /grant '*S-1-5-32-544:(OI)(CI)F' /grant '*S-1-5-32-545:(OI)(CI)RX' /T /Q 2>&1 | Out-Null }; foreach ($ro in @(\"$env:SystemDrive\vendor\etc\sensors\",$rsoc)) { & icacls $ro /grant '*S-1-5-19:(OI)(CI)RX' /grant '*S-1-5-18:(OI)(CI)F' /grant '*S-1-5-32-544:(OI)(CI)F' /grant '*S-1-5-32-545:(OI)(CI)RX' /T /Q 2>&1 | Out-Null }; & pnputil /enable-device 'ACPI\QCOM1047\0' 2>&1 | Out-Null; & pnputil /enable-device 'ACPI\QCOM0693\0' 2>&1 | Out-Null }"

echo [5/6] Upgrading Np05jHwDaemon v2.12, np05jctl v2.14, AudioStudioDSP v1.1.0, MHC2 ICC, S0ix Sleep + Power Plans...
if exist "%SystemRoot%\Temp\np05j_mic_disable.flag" del /F /Q "%SystemRoot%\Temp\np05j_mic_disable.flag" >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters" /v PowerButtonEnable /t REG_DWORD /d 1 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters" /v HallLidSleepEnable /t REG_DWORD /d 1 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters" /v PowerLongPressMs /t REG_DWORD /d 1500 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters" /v WakeEscalateEnable /t REG_DWORD /d 1 /f >nul
sc stop Np05jHwDaemon >nul 2>&1
taskkill /F /IM Np05jHwDaemon.exe >nul 2>&1
timeout /t 1 /nobreak >nul
mkdir "%ProgramFiles%\NP05J" >nul 2>&1
mkdir "%ProgramData%\NP05J" >nul 2>&1
copy /Y ".\ControlCenter\Np05jHwDaemon.exe" "%ProgramFiles%\NP05J\Np05jHwDaemon.exe" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%ProgramFiles%\NP05J\np05jctl.exe" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%ProgramData%\NP05J\np05jctl.exe" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%SystemRoot%\System32\np05jctl.exe" >nul
copy /Y ".\ControlCenter\*.ps1" "%ProgramData%\NP05J\" >nul 2>&1
if exist ".\BootShell\Np05jIntSteerBoot.exe" (
    mkdir "%ProgramData%\NP05J\BootShell" >nul 2>&1
    copy /Y ".\BootShell\*" "%ProgramData%\NP05J\BootShell\" >nul 2>&1
    copy /Y ".\BootShell\Np05jIntSteerBoot.exe" "%SystemRoot%\System32\Np05jIntSteerBoot.exe" >nul 2>&1
    if exist "%SystemRoot%\System32\Np05jIntSteerBoot.exe" (
        reg add "HKLM\SYSTEM\CurrentControlSet\Control\NP05J\IntSteerBoot" /v SteeringMode /t REG_DWORD /d 4 /f >nul 2>&1
        powershell -NoProfile -ExecutionPolicy Bypass -Command "$k='HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'; $v=@((Get-ItemProperty -Path $k -Name BootExecute -EA SilentlyContinue).BootExecute | Where-Object { $_ -and $_.Trim() -ne '' }); if ($v -notcontains 'autocheck autochk *') { $v=@('autocheck autochk *')+$v }; if ($v -notcontains 'Np05jIntSteerBoot') { $v+='Np05jIntSteerBoot' }; Set-ItemProperty -Path $k -Name BootExecute -Type MultiString -Value ([string[]]$v)" >nul 2>&1
    )
)
sc query Np05jHwDaemon >nul 2>&1 && (
    sc config Np05jHwDaemon binPath= "\"%ProgramFiles%\NP05J\Np05jHwDaemon.exe\"" type= own obj= LocalSystem start= auto DisplayName= "REDMAGIC Astra (NP05J) Hardware Daemon" >nul 2>&1
) || (
    sc create Np05jHwDaemon binPath= "\"%ProgramFiles%\NP05J\Np05jHwDaemon.exe\"" type= own obj= LocalSystem start= auto DisplayName= "REDMAGIC Astra (NP05J) Hardware Daemon" >nul 2>&1
)
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon" /v DelayedAutostart /t REG_DWORD /d 0 /f >nul
set "DP=HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters"
reg add "%DP%" /v GpuPowerTier /t REG_DWORD /d 1 /f >nul
reg add "%DP%" /v GpuDcvsPreset /t REG_DWORD /d 1 /f >nul
reg add "%DP%" /v GpuPolicyCustom /t REG_DWORD /d 0 /f >nul
reg add "%DP%" /v GpuAutoRollback /t REG_DWORD /d 1 /f >nul
reg add "%DP%" /v CoolPowerSettingsEnable /t REG_DWORD /d 1 /f >nul
reg add "%DP%" /v PowerLongSlideToShutdown /t REG_DWORD /d 1 /f >nul
reg add "%DP%" /v EnforceSleepButtons /t REG_DWORD /d 1 /f >nul
mkdir "%ProgramData%\NP05J\AudioStudioDSP" >nul 2>&1
copy /Y ".\AudioStudioDSP\*" "%ProgramData%\NP05J\AudioStudioDSP\" >nul 2>&1
copy /Y ".\ColorProfiles\*.icm" "%SystemRoot%\System32\spool\drivers\color\" >nul 2>&1
if exist ".\ColorProfiles\Apply-RedMagicDisplayAndTabletTuning.ps1" (
    powershell -NoProfile -ExecutionPolicy Bypass -File ".\ColorProfiles\Apply-RedMagicDisplayAndTabletTuning.ps1"
)
for %%S in (SCHEME_CURRENT 381b4222-f694-41f0-9685-ff5bb260df2e 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c a1841308-3541-4fab-bc81-f71556f20b4a) do (
    powercfg /setacvalueindex %%S 4f971e89-eebd-4455-a8de-9e59040e7347 7648efa3-dd9c-4e3e-b566-50f929386280 1 >nul 2>&1
    powercfg /setdcvalueindex %%S 4f971e89-eebd-4455-a8de-9e59040e7347 7648efa3-dd9c-4e3e-b566-50f929386280 1 >nul 2>&1
    powercfg /setacvalueindex %%S 4f971e89-eebd-4455-a8de-9e59040e7347 96996bc0-ad50-47ec-923b-6f41874dd9eb 1 >nul 2>&1
    powercfg /setdcvalueindex %%S 4f971e89-eebd-4455-a8de-9e59040e7347 96996bc0-ad50-47ec-923b-6f41874dd9eb 1 >nul 2>&1
    powercfg /setacvalueindex %%S 4f971e89-eebd-4455-a8de-9e59040e7347 5ca83367-6e45-459f-a27b-476b1d01c936 1 >nul 2>&1
    powercfg /setdcvalueindex %%S 4f971e89-eebd-4455-a8de-9e59040e7347 5ca83367-6e45-459f-a27b-476b1d01c936 1 >nul 2>&1
    powercfg /setacvalueindex %%S 238c9fa8-0aad-41ed-83f4-97be242c8f20 9d7815a6-7ee4-497e-8888-515a05f02364 0 >nul 2>&1
    powercfg /setdcvalueindex %%S 238c9fa8-0aad-41ed-83f4-97be242c8f20 9d7815a6-7ee4-497e-8888-515a05f02364 0 >nul 2>&1
    powercfg /setacvalueindex %%S 238c9fa8-0aad-41ed-83f4-97be242c8f20 f15576e8-98b7-4186-b944-eafa664402d9 1 >nul 2>&1
    powercfg /setdcvalueindex %%S 238c9fa8-0aad-41ed-83f4-97be242c8f20 f15576e8-98b7-4186-b944-eafa664402d9 0 >nul 2>&1
)
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$P='54533251-82be-4824-96c1-47b60b740d00'; $E='501a4d13-42af-4429-9fd1-a8218c268e20'; $U='2a737441-1930-4402-8d77-b2bebba308a3'; $I='48672f38-7a9a-4bb2-8bf8-3d85be19de4e';" ^
  "$BAL='381b4222-f694-41f0-9685-ff5bb260df2e'; $HIP='8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'; $SAV='a1841308-3541-4fab-bc81-f71556f20b4a';" ^
  "@(@($P,'5d76a2ca-e8c0-402f-a133-2158492d58ad',0,0),@($P,'7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5',4,4),@($P,'93b8b6dc-0698-4d1c-9ee4-0644e900c85d',5,4),@($P,'bae08b81-2d5e-4688-ad6a-13243356654b',5,4),@($P,'893dee8e-2bef-41e0-89c6-b55d0929964c',5,5),@($P,'893dee8e-2bef-41e0-89c6-b55d0929964d',5,5),@($P,'bc5038f7-23e0-4960-96da-33abaf5935ec',100,100),@($P,'bc5038f7-23e0-4960-96da-33abaf5935ed',100,90),@($P,'0cc5b647-c1df-4637-891a-dec35c318583',100,100),@($P,'0cc5b647-c1df-4637-891a-dec35c318584',100,100),@($P,'be337238-0d82-4146-a960-4f3749d470c7',4,3),@($P,'fddc842b-8364-4edc-94cf-c17f60de1c80',20,15),@($E,'ee12f906-d277-404b-b6da-e5fa1a576df5',0,0),@($U,'48e6b7a6-50f5-4782-a5d4-53bb8f07e226',0,0),@($I,'2bfc24f9-5ea2-4801-8213-3dbae01aa39d',4,4),@($I,'73cde64d-d720-4bb2-a860-c755afe77ef2',100,100)) | ForEach-Object { powercfg /setacvalueindex $BAL $_[0] $_[1] $_[2]; powercfg /setdcvalueindex $BAL $_[0] $_[1] $_[3] };" ^
  "@(@($P,'5d76a2ca-e8c0-402f-a133-2158492d58ad',0,0),@($P,'7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5',4,4),@($P,'93b8b6dc-0698-4d1c-9ee4-0644e900c85d',2,2),@($P,'bae08b81-2d5e-4688-ad6a-13243356654b',2,2),@($P,'893dee8e-2bef-41e0-89c6-b55d0929964c',5,5),@($P,'893dee8e-2bef-41e0-89c6-b55d0929964d',5,5),@($P,'bc5038f7-23e0-4960-96da-33abaf5935ec',100,100),@($P,'bc5038f7-23e0-4960-96da-33abaf5935ed',100,100),@($P,'0cc5b647-c1df-4637-891a-dec35c318583',100,100),@($P,'0cc5b647-c1df-4637-891a-dec35c318584',100,100),@($P,'be337238-0d82-4146-a960-4f3749d470c7',2,2),@($P,'fddc842b-8364-4edc-94cf-c17f60de1c80',30,25),@($E,'ee12f906-d277-404b-b6da-e5fa1a576df5',0,0),@($U,'48e6b7a6-50f5-4782-a5d4-53bb8f07e226',0,0),@($I,'2bfc24f9-5ea2-4801-8213-3dbae01aa39d',4,4),@($I,'73cde64d-d720-4bb2-a860-c755afe77ef2',100,100)) | ForEach-Object { powercfg /setacvalueindex $HIP $_[0] $_[1] $_[2]; powercfg /setdcvalueindex $HIP $_[0] $_[1] $_[3] };" ^
  "@(@($P,'5d76a2ca-e8c0-402f-a133-2158492d58ad',0,0),@($P,'7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5',4,4),@($P,'93b8b6dc-0698-4d1c-9ee4-0644e900c85d',4,4),@($P,'bae08b81-2d5e-4688-ad6a-13243356654b',3,3),@($P,'893dee8e-2bef-41e0-89c6-b55d0929964c',5,5),@($P,'893dee8e-2bef-41e0-89c6-b55d0929964d',5,5),@($P,'bc5038f7-23e0-4960-96da-33abaf5935ec',85,70),@($P,'bc5038f7-23e0-4960-96da-33abaf5935ed',80,65),@($P,'0cc5b647-c1df-4637-891a-dec35c318583',100,100),@($P,'0cc5b647-c1df-4637-891a-dec35c318584',100,100),@($P,'be337238-0d82-4146-a960-4f3749d470c7',3,3),@($P,'fddc842b-8364-4edc-94cf-c17f60de1c80',15,10),@($E,'ee12f906-d277-404b-b6da-e5fa1a576df5',0,0),@($U,'48e6b7a6-50f5-4782-a5d4-53bb8f07e226',0,0),@($I,'2bfc24f9-5ea2-4801-8213-3dbae01aa39d',4,4),@($I,'73cde64d-d720-4bb2-a860-c755afe77ef2',100,100)) | ForEach-Object { powercfg /setacvalueindex $SAV $_[0] $_[1] $_[2]; powercfg /setdcvalueindex $SAV $_[0] $_[1] $_[3] };" ^
  "powercfg /setactive SCHEME_CURRENT"
sc start Np05jHwDaemon >nul 2>&1

echo [6/6] Done!
echo ============================================================================
echo  [DONE] NP05J AllFix Code 43 + PerfOpt v3.0 installed!
echo  Reboot ONCE with boot-np05j-s5-opt-v19.img ^(S0ix Sleep + Hold-SlideToShutDown^)
echo ============================================================================
pause
"""

OFFLINE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J (SM8750) AllFix Code 43 + PerfOpt v3.0 - Offline USB Mass Storage Upgrade

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Please right-click and select Run as Administrator!
    pause
    exit /b 1
)
pushd "%~dp0"

set "DrivePath=%~1"
if not defined DrivePath (
    for %%L in (D E F G H I J K L M N O P Q R S T U V W X Y Z) do (
        if /I not "%%L:"=="%SystemDrive%" (
            if exist "%%L:\Windows\System32\config\SYSTEM" (
                if exist "%%L:\Windows\System32\drivers\np05j_smmu500.sys" (
                    set "DrivePath=%%L:"
                ) else if not defined DrivePath (
                    set "DrivePath=%%L:"
                )
            )
        )
    )
)
if not defined DrivePath (
    set /p "DrivePath=Enter NP05J Windows drive letter (e.g. G:): "
)
set "DrivePath=%DrivePath:~0,1%:"
if /I "%DrivePath%"=="%SystemDrive%" (
    echo [ERROR] Refusing to modify host %SystemDrive%!
    pause
    exit /b 1
)
if not exist "%DrivePath%\Windows\System32\config\SYSTEM" (
    echo [ERROR] Offline SYSTEM hive not found on %DrivePath%!
    pause
    exit /b 1
)

echo ============================================================================
echo  REDMAGIC Astra ^(NP05J / SM8750^) AllFix Code 43 + PerfOpt v3.0 on %DrivePath%
echo  CODE 43 FIX: SMMU v10.26 ^(TLBIALL+Sensors+Disp+CDSP^) + GPU 32.0.181.49 ^(Preempt=0x10, Pool=6^)
echo  qcpep8750 v6.0 + ThermalGov v6.0 + Bypass v3.0 + Touch v3.7 + Audio/Mic v2.4 ^(ADCM v0.14+Amp v2.4.0.0+Subsys v70.13^)
echo ============================================================================
echo.

echo [1/4] Syncing SMMU v10.26, PMIC v20.11, ControlCenter v2.12/v2.14, Sensors, MHC2 ICC...
for %%F in (
    "%DrivePath%\Windows\System32\drivers\np05j_smmu500.sys"
    "%DrivePath%\Windows\System32\drivers\qcpmicglink8480_v20_10.sys"
    "%DrivePath%\Windows\System32\drivers\qcpmicglink8480_v20_9.sys"
) do (
    if exist %%F (
        takeown /F %%F /A >nul 2>&1
        icacls %%F /grant *S-1-5-32-544:F >nul 2>&1
    )
)
copy /Y ".\drivers\qciommu8480\np05j_smmu500.sys" "%DrivePath%\Windows\System32\drivers\np05j_smmu500.sys" >nul
copy /Y ".\drivers\QcPmicGlink8480\qcpmicglink8480.sys" "%DrivePath%\Windows\System32\drivers\qcpmicglink8480_v20_11.sys" >nul
for %%G in (qcpmicglink8480_v20_10.sys qcpmicglink8480_v20_9.sys) do (
    if exist "%DrivePath%\Windows\System32\drivers\%%G" (
        copy /Y ".\drivers\QcPmicGlink8480\qcpmicglink8480.sys" "%DrivePath%\Windows\System32\drivers\%%G" >nul
    )
)
if exist "%DrivePath%\Windows\Temp\np05j_mic_disable.flag" del /F /Q "%DrivePath%\Windows\Temp\np05j_mic_disable.flag" >nul 2>&1
mkdir "%DrivePath%\Program Files\NP05J" >nul 2>&1
mkdir "%DrivePath%\ProgramData\NP05J\AudioStudioDSP" >nul 2>&1
copy /Y ".\ControlCenter\Np05jHwDaemon.exe" "%DrivePath%\Program Files\NP05J\Np05jHwDaemon.exe" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%DrivePath%\Program Files\NP05J\np05jctl.exe" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%DrivePath%\Windows\System32\np05jctl.exe" >nul
copy /Y ".\ControlCenter\*.ps1" "%DrivePath%\ProgramData\NP05J\" >nul 2>&1
if exist ".\BootShell\Np05jIntSteerBoot.exe" (
    mkdir "%DrivePath%\ProgramData\NP05J\BootShell" >nul 2>&1
    copy /Y ".\BootShell\*" "%DrivePath%\ProgramData\NP05J\BootShell\" >nul 2>&1
    copy /Y ".\BootShell\Np05jIntSteerBoot.exe" "%DrivePath%\Windows\System32\Np05jIntSteerBoot.exe" >nul 2>&1
)
copy /Y ".\AudioStudioDSP\*" "%DrivePath%\ProgramData\NP05J\AudioStudioDSP\" >nul
mkdir "%DrivePath%\Windows\System32\spool\drivers\color" >nul 2>&1
copy /Y ".\ColorProfiles\*.icm" "%DrivePath%\Windows\System32\spool\drivers\color\" >nul
if exist ".\drivers\qcSensorsConfigCrd8480\sns_reg_config" (
    for %%R in (
        "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC"
        "%DrivePath%\Windows\System32\DriverData\Qualcomm\fastRPC"
        "%DrivePath%\DriverData\Qualcomm\fastRPC"
        "%DrivePath%\vendor\etc\sensors"
        "%DrivePath%\sys\devices\soc0"
    ) do (
        if exist %%R icacls %%R /remove:d "*S-1-5-19" /remove:d "*S-1-5-32-545" /T /Q >nul 2>&1
    )
    for %%P in (
        "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\persist\sensors\registry"
        "%DrivePath%\Windows\System32\DriverData\Qualcomm\fastRPC\persist\sensors\registry"
        "%DrivePath%\DriverData\Qualcomm\fastRPC\persist\sensors\registry"
    ) do (
        if exist %%P takeown /F %%P /R /A /D Y >nul 2>&1
        if exist %%P icacls %%P /grant "*S-1-5-32-544:(OI)(CI)F" /T /Q >nul 2>&1
        if exist %%P rd /S /Q %%P >nul 2>&1
    )
    mkdir "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config" >nul 2>&1
    mkdir "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\persist\sensors\registry\registry" >nul 2>&1
    mkdir "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\sys\devices\soc0" >nul 2>&1
    mkdir "%DrivePath%\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config" >nul 2>&1
    mkdir "%DrivePath%\DriverData\Qualcomm\fastRPC\persist\sensors\registry\registry" >nul 2>&1
    mkdir "%DrivePath%\DriverData\Qualcomm\fastRPC\sys\devices\soc0" >nul 2>&1
    mkdir "%DrivePath%\vendor\etc\sensors\config" >nul 2>&1
    mkdir "%DrivePath%\sys\devices\soc0" >nul 2>&1
    del /F /Q "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config\8480_*.json" >nul 2>&1
    del /F /Q "%DrivePath%\Windows\System32\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config\8480_*.json" >nul 2>&1
    del /F /Q "%DrivePath%\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config\8480_*.json" >nul 2>&1
    del /F /Q "%DrivePath%\vendor\etc\sensors\config\8480_*.json" >nul 2>&1
    copy /Y ".\drivers\qcSensorsConfigCrd8480\sns_reg_config" "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\sns_reg_config" >nul 2>&1
    copy /Y ".\drivers\qcSensorsConfigCrd8480\json.lst" "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config\json.lst" >nul 2>&1
    copy /Y ".\drivers\qcSensorsConfigCrd8480\*.json" "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config\" >nul 2>&1
    copy /Y ".\drivers\qcSensorsConfigCrd8480\sns_reg_config" "%DrivePath%\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\sns_reg_config" >nul 2>&1
    copy /Y ".\drivers\qcSensorsConfigCrd8480\json.lst" "%DrivePath%\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config\json.lst" >nul 2>&1
    copy /Y ".\drivers\qcSensorsConfigCrd8480\*.json" "%DrivePath%\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config\" >nul 2>&1
    copy /Y ".\drivers\qcSensorsConfigCrd8480\sns_reg_config" "%DrivePath%\vendor\etc\sensors\sns_reg_config" >nul 2>&1
    copy /Y ".\drivers\qcSensorsConfigCrd8480\json.lst" "%DrivePath%\vendor\etc\sensors\config\json.lst" >nul 2>&1
    copy /Y ".\drivers\qcSensorsConfigCrd8480\*.json" "%DrivePath%\vendor\etc\sensors\config\" >nul 2>&1
    for %%S in (hw_platform platform_subtype platform_subtype_id platform_version soc_id revision) do (
        if exist ".\drivers\qcSensorsConfigCrd8480\%%S" (
            copy /Y ".\drivers\qcSensorsConfigCrd8480\%%S" "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\sys\devices\soc0\%%S" >nul 2>&1
            copy /Y ".\drivers\qcSensorsConfigCrd8480\%%S" "%DrivePath%\DriverData\Qualcomm\fastRPC\sys\devices\soc0\%%S" >nul 2>&1
            copy /Y ".\drivers\qcSensorsConfigCrd8480\%%S" "%DrivePath%\sys\devices\soc0\%%S" >nul 2>&1
        )
    )
    icacls "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC" /grant "*S-1-5-19:(OI)(CI)F" /grant "*S-1-5-18:(OI)(CI)F" /grant "*S-1-5-32-544:(OI)(CI)F" /grant "*S-1-5-32-545:(OI)(CI)RX" /T /Q >nul 2>&1
    icacls "%DrivePath%\DriverData\Qualcomm\fastRPC" /grant "*S-1-5-19:(OI)(CI)F" /grant "*S-1-5-18:(OI)(CI)F" /grant "*S-1-5-32-544:(OI)(CI)F" /grant "*S-1-5-32-545:(OI)(CI)RX" /T /Q >nul 2>&1
    icacls "%DrivePath%\vendor\etc\sensors" /grant "*S-1-5-19:(OI)(CI)RX" /grant "*S-1-5-18:(OI)(CI)F" /grant "*S-1-5-32-544:(OI)(CI)F" /grant "*S-1-5-32-545:(OI)(CI)RX" /T /Q >nul 2>&1
    icacls "%DrivePath%\sys\devices\soc0" /grant "*S-1-5-19:(OI)(CI)RX" /grant "*S-1-5-18:(OI)(CI)F" /grant "*S-1-5-32-544:(OI)(CI)F" /grant "*S-1-5-32-545:(OI)(CI)RX" /T /Q >nul 2>&1
)

echo [2/4] Injecting All 48 Wave 1-3 Driver Packages via DISM...
dism.exe /Image:%DrivePath%\ /Add-Driver /Driver:.\drivers /Recurse /ForceUnsigned >nul

echo [3/4] Applying ControlSet001 + ControlSet002 ImagePath Locks + Code 43 GPU Fix (Preempt=0x10, Pool=6)...
set "NEW_PEP="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcpep8750.inf_*") do (
    fc /b "%%F\qcpep8750.sys" ".\drivers\qcpep8750\qcpep8750.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_PEP=%%~nxF"
)
set "NEW_THERM="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05junifiedthermalgov.inf_*") do (
    fc /b "%%F\Np05jUnifiedThermalGov.sys" ".\drivers\Np05jUnifiedThermalGov\Np05jUnifiedThermalGov.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_THERM=%%~nxF"
)
set "NEW_CHG="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jchargebypass.inf_*") do (
    fc /b "%%F\Np05jChargeBypass.sys" ".\drivers\Np05jChargeBypass\Np05jChargeBypass.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_CHG=%%~nxF"
)
set "NEW_BATT="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcbattminiclass8480.inf_*") do (
    fc /b "%%F\qcbattminiclass8480.sys" ".\drivers\qcbattminiclass8480\qcbattminiclass8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_BATT=%%~nxF"
)
set "NEW_RGB="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jrgbled.inf_*") do (
    fc /b "%%F\Np05jRgbLed.sys" ".\drivers\Np05jRgbLed\Np05jRgbLed.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_RGB=%%~nxF"
)
set "NEW_BTN="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jbuttonshall.inf_*") do (
    fc /b "%%F\Np05jButtonsHall.sys" ".\drivers\Np05jButtonsHall\Np05jButtonsHall.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_BTN=%%~nxF"
)
set "NEW_IOMMU="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qciommu8480.inf_*") do (
    fc /b "%%F\qciommu8480.sys" ".\drivers\qciommu8480\qciommu8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_IOMMU=%%~nxF"
)
set "NEW_QCDX="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcdx8480.inf_*") do (
    fc /b "%%F\qcdxkm8480.sys" ".\drivers\qcdx8480\qcdxkm8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_QCDX=%%~nxF"
)
set "NEW_SUBSYS="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcsubsys8480.inf_*") do (
    fc /b "%%F\qcsubsys8480.sys" ".\drivers\qcsubsys8480\qcsubsys8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_SUBSYS=%%~nxF"
)
set "NEW_ADCM="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcadcm8480.inf_*") do (
    fc /b "%%F\qcadcm8480.sys" ".\drivers\qcadcm8480\qcadcm8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_ADCM=%%~nxF"
)
set "NEW_IPCC="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcipcc8480.inf_*") do (
    fc /b "%%F\qcipcc8480.sys" ".\drivers\qcipcc8480\qcipcc8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_IPCC=%%~nxF"
)
set "NEW_ADSPRPC="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcadsprpc8480.inf_*") do (
    fc /b "%%F\qcadsprpc8480.sys" ".\drivers\qcadsprpc8480\qcadsprpc8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_ADSPRPC=%%~nxF"
)
set "NEW_NSPM="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcnspmcdm8480.inf_*") do (
    fc /b "%%F\qcnspmcdm8480.sys" ".\drivers\qcnspmcdm8480\qcnspmcdm8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_NSPM=%%~nxF"
)
set "NEW_SOCSVC="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcsocservicekmdf8480.inf_*") do (
    fc /b "%%F\QcSocServiceKMDF8480.sys" ".\drivers\QcSocServiceKMDF8480\QcSocServiceKMDF8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_SOCSVC=%%~nxF"
)
set "NEW_SENSCFG="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcsensorsconfigcrd8480.inf_*") do (
    fc /b "%%F\sns_reg_config" ".\drivers\qcSensorsConfigCrd8480\sns_reg_config" >nul 2>&1
    if not errorlevel 1 (
        fc /b "%%F\json.lst" ".\drivers\qcSensorsConfigCrd8480\json.lst" >nul 2>&1
        if not errorlevel 1 set "NEW_SENSCFG=%%~nxF"
    )
)

reg unload HKLM\NP05J_V3 >nul 2>&1
reg load HKLM\NP05J_V3 "%DrivePath%\Windows\System32\config\SYSTEM" >nul
for %%C in (ControlSet001 ControlSet002) do (
    if defined NEW_PEP (
        reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_PEP%\qcpep8750.sys" /f >nul
        reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750" /v Start /t REG_DWORD /d 0 /f >nul
    )
    reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750\Parameters" /v RailArbiterDryRun /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750\Parameters" /v EnableCoordS0ix /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750\Parameters" /v EnableDynamicDdrRpmh /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750\Parameters" /v GpuSlumberPepMode /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750\Parameters" /v EnableAossQmp /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750\Parameters" /v EnablePsciC4Retention /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750\Parameters" /v LockIntSteerNoPark /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750\Parameters" /v EnableGpuIcbScaling /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750\Parameters" /v EnableAmuFeedback /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750\Parameters" /v EnableCpussSleepStats /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750\Parameters" /v EnableSleepGpioPark /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750\Parameters" /v StandbyDdrFloorEnable /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750\Parameters" /v StandbyPerfCapPct /t REG_DWORD /d 20 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\qcpep8750\Parameters" /v StandbyPrimeCapPct /t REG_DWORD /d 0 /f >nul
    if defined NEW_THERM (
        reg add "HKLM\NP05J_V3\%%C\Services\Np05jUnifiedThermalGov" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_THERM%\Np05jUnifiedThermalGov.sys" /f >nul
        reg add "HKLM\NP05J_V3\%%C\Services\Np05jUnifiedThermalGov" /v Start /t REG_DWORD /d 3 /f >nul
    )
    if defined NEW_CHG (
        reg add "HKLM\NP05J_V3\%%C\Services\Np05jChargeBypass" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_CHG%\Np05jChargeBypass.sys" /f >nul
        reg add "HKLM\NP05J_V3\%%C\Services\Np05jChargeBypass" /v Start /t REG_DWORD /d 3 /f >nul
    )
    if defined NEW_BATT reg add "HKLM\NP05J_V3\%%C\Services\qcbattminiclass_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_BATT%\qcbattminiclass8480.sys" /f >nul
    if defined NEW_RGB reg add "HKLM\NP05J_V3\%%C\Services\Np05jRgbLed" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_RGB%\Np05jRgbLed.sys" /f >nul
    if defined NEW_BTN reg add "HKLM\NP05J_V3\%%C\Services\Np05jButtonsHall" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_BTN%\Np05jButtonsHall.sys" /f >nul
    if defined NEW_IOMMU reg add "HKLM\NP05J_V3\%%C\Services\qciommu_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_IOMMU%\qciommu8480.sys" /f >nul
    if defined NEW_QCDX reg add "HKLM\NP05J_V3\%%C\Services\QCDX" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_QCDX%\qcdxkm8480.sys" /f >nul
    if defined NEW_SUBSYS reg add "HKLM\NP05J_V3\%%C\Services\qcsubsys_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_SUBSYS%\qcsubsys8480.sys" /f >nul
    if defined NEW_ADCM reg add "HKLM\NP05J_V3\%%C\Services\qcadcm" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_ADCM%\qcadcm8480.sys" /f >nul
    if defined NEW_IPCC reg add "HKLM\NP05J_V3\%%C\Services\qcipcc_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_IPCC%\qcipcc8480.sys" /f >nul
    if defined NEW_ADSPRPC reg add "HKLM\NP05J_V3\%%C\Services\qcadsprpc_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_ADSPRPC%\qcadsprpc8480.sys" /f >nul
    if defined NEW_NSPM reg add "HKLM\NP05J_V3\%%C\Services\qcnspmcdm" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_NSPM%\qcnspmcdm8480.sys" /f >nul
    if defined NEW_SOCSVC reg add "HKLM\NP05J_V3\%%C\Services\QcSocServiceKMDF" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_SOCSVC%\QcSocServiceKMDF8480.sys" /f >nul
    reg query "HKLM\NP05J_V3\%%C\Services\qcpmicglink_8480" >nul 2>&1 && (
        reg add "HKLM\NP05J_V3\%%C\Services\qcpmicglink_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\qcpmicglink8480_v20_11.sys" /f >nul
        reg add "HKLM\NP05J_V3\%%C\Services\qcpmicglink_8480" /v Start /t REG_DWORD /d 3 /f >nul
    )
    reg add "HKLM\NP05J_V3\%%C\Control" /v WaitToKillServiceTimeout /t REG_SZ /d "2000" /f >nul
    for %%S in (Np05jStubPep Np05jThermalPerf QCASCD qcslimbus_8480 Np05jDisplayCtrl vmbus vpci hvsocket hvservice hvcrash PlutonQc QcTrEE QcTrEE_i) do (
        reg query "HKLM\NP05J_V3\%%C\Services\%%S" >nul 2>&1 && (
            reg add "HKLM\NP05J_V3\%%C\Services\%%S" /v Start /t REG_DWORD /d 4 /f >nul
        )
    )
    reg delete "HKLM\NP05J_V3\%%C\Control\Power" /v CsEnabled /f >nul 2>&1
    reg delete "HKLM\NP05J_V3\%%C\Control\Power" /v PlatformAoAcOverride /f >nul 2>&1
    reg add "HKLM\NP05J_V3\%%C\Control\Power" /v HibernateEnabled /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jHwDaemon" /v Type /t REG_DWORD /d 16 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jHwDaemon" /v Start /t REG_DWORD /d 2 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jHwDaemon" /v DelayedAutostart /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jHwDaemon" /v ErrorControl /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jHwDaemon" /v ImagePath /t REG_EXPAND_SZ /d "\"%%ProgramFiles%%\NP05J\Np05jHwDaemon.exe\"" /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jHwDaemon" /v ObjectName /t REG_SZ /d "LocalSystem" /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jHwDaemon" /v DisplayName /t REG_SZ /d "REDMAGIC Astra (NP05J) Hardware Daemon" /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jHwDaemon\Parameters" /v GpuPowerTier /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jHwDaemon\Parameters" /v GpuDcvsPreset /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jHwDaemon\Parameters" /v GpuPolicyCustom /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jHwDaemon\Parameters" /v CoolPowerSettingsEnable /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jHwDaemon\Parameters" /v PowerLongSlideToShutdown /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jHwDaemon\Parameters" /v EnforceSleepButtons /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jButtonsHall\Parameters" /v PowerButtonEnable /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jButtonsHall\Parameters" /v HallLidSleepEnable /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jButtonsHall\Parameters" /v PowerLongPressMs /t REG_DWORD /d 1500 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Services\Np05jButtonsHall\Parameters" /v WakeEscalateEnable /t REG_DWORD /d 1 /f >nul
    for %%G in (381b4222-f694-41f0-9685-ff5bb260df2e 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c a1841308-3541-4fab-bc81-f71556f20b4a) do (
        reg add "HKLM\NP05J_V3\%%C\Control\Power\User\PowerSchemes\%%G\54533251-82be-4824-96c1-47b60b740d00\0cc5b647-c1df-4637-891a-dec35c318583" /v ACSettingIndex /t REG_DWORD /d 100 /f >nul
        reg add "HKLM\NP05J_V3\%%C\Control\Power\User\PowerSchemes\%%G\54533251-82be-4824-96c1-47b60b740d00\0cc5b647-c1df-4637-891a-dec35c318583" /v DCSettingIndex /t REG_DWORD /d 100 /f >nul
        reg add "HKLM\NP05J_V3\%%C\Control\Power\User\PowerSchemes\%%G\54533251-82be-4824-96c1-47b60b740d00\0cc5b647-c1df-4637-891a-dec35c318584" /v ACSettingIndex /t REG_DWORD /d 100 /f >nul
        reg add "HKLM\NP05J_V3\%%C\Control\Power\User\PowerSchemes\%%G\54533251-82be-4824-96c1-47b60b740d00\0cc5b647-c1df-4637-891a-dec35c318584" /v DCSettingIndex /t REG_DWORD /d 100 /f >nul
        reg add "HKLM\NP05J_V3\%%C\Control\Power\User\PowerSchemes\%%G\48672f38-7a9a-4bb2-8bf8-3d85be19de4e\2bfc24f9-5ea2-4801-8213-3dbae01aa39d" /v ACSettingIndex /t REG_DWORD /d 4 /f >nul
        reg add "HKLM\NP05J_V3\%%C\Control\Power\User\PowerSchemes\%%G\48672f38-7a9a-4bb2-8bf8-3d85be19de4e\2bfc24f9-5ea2-4801-8213-3dbae01aa39d" /v DCSettingIndex /t REG_DWORD /d 4 /f >nul
        reg add "HKLM\NP05J_V3\%%C\Control\Power\User\PowerSchemes\%%G\48672f38-7a9a-4bb2-8bf8-3d85be19de4e\73cde64d-d720-4bb2-a860-c755afe77ef2" /v ACSettingIndex /t REG_DWORD /d 100 /f >nul
        reg add "HKLM\NP05J_V3\%%C\Control\Power\User\PowerSchemes\%%G\48672f38-7a9a-4bb2-8bf8-3d85be19de4e\73cde64d-d720-4bb2-a860-c755afe77ef2" /v DCSettingIndex /t REG_DWORD /d 100 /f >nul
        for %%B in (7648efa3-dd9c-4e3e-b566-50f929386280 96996bc0-ad50-47ec-923b-6f41874dd9eb 5ca83367-6e45-459f-a27b-476b1d01c936) do (
            reg add "HKLM\NP05J_V3\%%C\Control\Power\User\PowerSchemes\%%G\4f971e89-eebd-4455-a8de-9e59040e7347\%%B" /v ACSettingIndex /t REG_DWORD /d 1 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Control\Power\User\PowerSchemes\%%G\4f971e89-eebd-4455-a8de-9e59040e7347\%%B" /v DCSettingIndex /t REG_DWORD /d 1 /f >nul
        )
        reg add "HKLM\NP05J_V3\%%C\Control\Power\User\PowerSchemes\%%G\238c9fa8-0aad-41ed-83f4-97be242c8f20\9d7815a6-7ee4-497e-8888-515a05f02364" /v ACSettingIndex /t REG_DWORD /d 0 /f >nul
        reg add "HKLM\NP05J_V3\%%C\Control\Power\User\PowerSchemes\%%G\238c9fa8-0aad-41ed-83f4-97be242c8f20\9d7815a6-7ee4-497e-8888-515a05f02364" /v DCSettingIndex /t REG_DWORD /d 0 /f >nul
    )
    reg add "HKLM\NP05J_V3\%%C\Control\NP05J\IntSteerBoot" /v SteeringMode /t REG_DWORD /d 4 /f >nul
    if exist "%DrivePath%\Windows\System32\Np05jIntSteerBoot.exe" (
        reg query "HKLM\NP05J_V3\%%C\Control\Session Manager" /v BootExecute 2>nul | find /I "Np05jIntSteerBoot" >nul || call :AppendBootExec "HKLM\NP05J_V3\%%C\Control\Session Manager"
    )
    reg add "HKLM\NP05J_V3\%%C\Control\WMI\Autologger\nspmcdm" /v Start /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_V3\%%C\Control\WMI\Autologger\nspmcdm\{E141B051-393C-4272-AE3D-F37D49546D61}" /v Enabled /t REG_DWORD /d 0 /f >nul
    reg query "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\INFO" >nul 2>&1 && (
        reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\INFO" /v FastRPCEnabledDSPInfo /t REG_BINARY /d 01 /f >nul
        if defined NEW_ADSPRPC reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\INFO" /v LibRPCDLLPathInfo /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_ADSPRPC%" /f >nul
    )
    reg query "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\RHM" >nul 2>&1 && (
        reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\RHM" /v RemoteHeapBaseAddress /t REG_DWORD /d 0 /f >nul
        reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\RHM" /v RemoteHeapSize /t REG_DWORD /d 0 /f >nul
        reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\RHM" /v DynamicLoadingBaseAddress /t REG_DWORD /d 0 /f >nul
        reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\RHM" /v DynamicLoadingSize /t REG_DWORD /d 0 /f >nul
    )
    reg query "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\CNTRL" >nul 2>&1 && (
        reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\CNTRL" /v EnableIOCacheCoherency /t REG_DWORD /d 1 /f >nul
    )
    for %%S in (SensorService SensorDataService SensrSvc) do (
        reg query "HKLM\NP05J_V3\%%C\Services\%%S" >nul 2>&1 && reg add "HKLM\NP05J_V3\%%C\Services\%%S" /v Start /t REG_DWORD /d 3 /f >nul
    )
    reg query "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0693\0" >nul 2>&1 && (
        reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0693\0" /v ConfigFlags /t REG_DWORD /d 0 /f >nul
        reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0693\0\Device Parameters" /v HW_ID /t REG_DWORD /d 0 /f >nul
        reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0693\0\Device Parameters" /v RIGID_BODY /t REG_DWORD /d 0 /f >nul
        reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0693\0\Device Parameters" /v REGISTERED_SENSORS /t REG_MULTI_SZ /d "rotv\0gyro_cal\0mag_cal\0gravity\0accel\0gyro\0mag\0ambient_light\0proximity\0game_rv\0color" /f >nul
    )
    reg query "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM1047\0" >nul 2>&1 && reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM1047\0" /v ConfigFlags /t REG_DWORD /d 0 /f >nul
    reg query "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM1048\0" >nul 2>&1 && (
        reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM1048\0" /v ConfigFlags /t REG_DWORD /d 0 /f >nul
        reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM1048\0\Device Parameters" /v NOTIFIER_SENSORS /t REG_MULTI_SZ /d "device_orient" /f >nul
    )
    if defined NEW_SENSCFG (
        reg query "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC" >nul 2>&1 && (
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings" /v PathMappingKeyName /t REG_SZ /d "Default" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\bbf3cae24853c58fb06f03b1ce0bed5e1795d58a59dae3054defa3f7e7b5bb6f" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\sns_reg_config" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\bbf3cae24853c58fb06f03b1ce0bed5e1795d58a59dae3054defa3f7e7b5bb6f" /v Remote /t REG_SZ /d "\vendor\etc\sensors\sns_reg_config" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\1b690b3713fa3c372c073f2edea5d971cdd5492d59e3edbaac82d81c7b969d25" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\json.lst" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\1b690b3713fa3c372c073f2edea5d971cdd5492d59e3edbaac82d81c7b969d25" /v Remote /t REG_SZ /d "\vendor\etc\sensors\config\json.lst" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\e43d866af7adc302302410808e211f956e6cb41a7483fa1a67f21bcd7264f17e" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\e43d866af7adc302302410808e211f956e6cb41a7483fa1a67f21bcd7264f17e" /v Remote /t REG_SZ /d "\vendor\etc\sensors\config" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\ffaee78c94a2a70f9f84c8510369ed2c2743021bb9df14bf5aff9a5c2b337efb" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\ffaee78c94a2a70f9f84c8510369ed2c2743021bb9df14bf5aff9a5c2b337efb" /v Remote /t REG_SZ /d "\sys\devices\soc0" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\a3303f30cb6f353f5025ea6e40cc2ef7d4654c3c0e505fe5a04cc4b688cde003" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\soc_id" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\a3303f30cb6f353f5025ea6e40cc2ef7d4654c3c0e505fe5a04cc4b688cde003" /v Remote /t REG_SZ /d "\sys\devices\soc0\soc_id" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\2b214ddf3326016519afcb268f63623b80b91a65265277668e4d020d87dd9078" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\revision" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\2b214ddf3326016519afcb268f63623b80b91a65265277668e4d020d87dd9078" /v Remote /t REG_SZ /d "\sys\devices\soc0\revision" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\8f88be320664d18a70520d01269c4fc73ed74028721e60e41a1fe9c61fe490c6" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\platform_version" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\8f88be320664d18a70520d01269c4fc73ed74028721e60e41a1fe9c61fe490c6" /v Remote /t REG_SZ /d "\sys\devices\soc0\platform_version" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\a0124b002549cc2d59b3f54a22331eaa0a73255237842030cf5ca5f39ccb6358" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\platform_subtype_id" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\a0124b002549cc2d59b3f54a22331eaa0a73255237842030cf5ca5f39ccb6358" /v Remote /t REG_SZ /d "\sys\devices\soc0\platform_subtype_id" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\790f252e03915bac9c490effa92c253c1f6f37096ec20f530548cbcc18f57893" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\platform_subtype" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\790f252e03915bac9c490effa92c253c1f6f37096ec20f530548cbcc18f57893" /v Remote /t REG_SZ /d "\sys\devices\soc0\platform_subtype" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\1b86e9f30e6b65ca6648586f67860094e10e6b666781c87ef8c5be32262bde01" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\hw_platform" /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\1b86e9f30e6b65ca6648586f67860094e10e6b666781c87ef8c5be32262bde01" /v Remote /t REG_SZ /d "\sys\devices\soc0\hw_platform" /f >nul
        )
    )
    for /f "delims=" %%K in ('reg query "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}" 2^>nul ^| findstr /I /R "\\[0-9][0-9][0-9][0-9]$"') do for %%G in (%%~nxK) do (
        reg query "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%%G" /v AcpiBaseFile >nul 2>&1 && (
            reg delete "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%%G" /v GmuFwFile /f >nul 2>&1
            reg add "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%%G\Miniport\GRAPHICS\A8x" /v SleepMode /t REG_DWORD /d 0 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%%G\Miniport\GRAPHICS\A8x" /v DisableICG /t REG_DWORD /d 0 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%%G\Miniport\GRAPHICS\A8x" /v DisableGpuPerfMode /t REG_DWORD /d 1 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%%G\Miniport\GRAPHICS\A8x" /v Preemption /t REG_DWORD /d 16 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%%G\Miniport\GRAPHICS\A8x" /v DisableGmemPreemptPool /t REG_DWORD /d 0 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%%G\Miniport\GRAPHICS\A8x" /v GmemPreemptPoolSize /t REG_DWORD /d 6 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%%G\Miniport\GRAPHICS\DCVS" /v IncreaseFilterBw /t REG_DWORD /d 655360 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%%G\Miniport\GRAPHICS\DCVS" /v DecreaseFilterBw /t REG_DWORD /d 65536 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%%G\Miniport\GRAPHICS\DCVS" /v TargetBusyPct /t REG_DWORD /d 48 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%%G\Miniport\GRAPHICS\DCVS" /v SampleRate /t REG_DWORD /d 120 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%%G\Miniport\GRAPHICS\DCVS" /v GpuResetValue /t REG_DWORD /d 342000000 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%%G\Miniport\GRAPHICS\DCVS" /v BusResetValue /t REG_DWORD /d 3000 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%%G\Miniport\DISPLAY" /v PreventPowerCollapse /t REG_DWORD /d 1 /f >nul
        )
    )
    for /f "delims=" %%K in ('reg query "HKLM\NP05J_V3\%%C\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}" 2^>nul') do (
        reg query "%%K" /v MatchingDeviceId 2>nul | findstr /I "110e" >nul 2>&1
        if not errorlevel 1 (
            reg add "%%K" /v PCIEPolicy /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v ASPMValue /t REG_DWORD /d 72 /f >nul
            reg add "%%K" /v *RSS /t REG_SZ /d "1" /f >nul
            reg add "%%K" /v *NumRSSQueues /t REG_SZ /d "4" /f >nul
            reg add "%%K" /v *RSSProfile /t REG_SZ /d "4" /f >nul
            reg add "%%K" /v *RssBaseProcNumber /t REG_SZ /d "2" /f >nul
            reg add "%%K" /v enableTsoOffload /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v enableRscOffload /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v RxBufferBudget /t REG_DWORD /d 4096 /f >nul
            reg add "%%K" /v dpBudget /t REG_DWORD /d 2048 /f >nul
            reg add "%%K" /v NbufPoolCnt /t REG_DWORD /d 1024 /f >nul
            reg add "%%K" /v dataTputPrint /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v dataPathPrintLevel /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v AcpiBandEdgeEnable /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v TxBfeeEnable /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v IdlePowerSave /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v ProtocolPowerSave /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v LowPowerListenEnable /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v psQpower /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v gEnableModulatedDTIM /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v gOlEnableDynamicDTIM /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v uapsdEnabledBE /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v uapsdEnabledBK /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v uapsdEnabledVI /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v uapsdEnabledVO /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v wmmacEnable /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v RejectLegacySecBeAp /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v DisableDynamicSMPS /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v smPowerSaveState /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v chainMask5G /t REG_DWORD /d 51 /f >nul
            reg add "%%K" /v MloMode /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v MloT2LMNegSupported /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v EnableMCS1213 /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v supportMode160 /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v bmissFirstBcnt /t REG_DWORD /d 24 /f >nul
            reg add "%%K" /v bmissFinalBcnt /t REG_DWORD /d 24 /f >nul
            reg add "%%K" /v keepAliveMethod /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v keepAliveInterval /t REG_DWORD /d 15 /f >nul
            reg add "%%K" /v ftEnable /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v roamDFSEnable /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v enableRssiRoaming /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v roamPrefer5GHz /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v EnableBtCoexConfig /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v roamPolicy /t REG_SZ /d "1" /f >nul
            reg add "%%K" /v StaPreferredBand /t REG_SZ /d "3" /f >nul
            reg add "%%K" /v StaWirelessMode /t REG_SZ /d "13" /f >nul
        )
    )
    for %%R in (ACPI ADSS ADSP ADCM AUCD) do (
        for /f "delims=" %%A in ('reg query "HKLM\NP05J_V3\%%C\Enum\%%R" 2^>nul') do (
            for /f "delims=" %%I in ('reg query "%%A" 2^>nul') do (
                for %%S in (qcpmicglink_8480 qcABD_8480 qcGLINK_8480 qcipcc_8480 QCIPC_ROUTER_8480 qcrpen_8480 qcSubsysThermalMgr_8480 qcbattminiclass_8480 qcadcm qcasd qcaucd QCASCD qcsubsys_8480 qci2c_8480 Np05jAudioAmp) do (
                    reg query "%%I" /v Service 2>nul | findstr /I /C:"%%S" >nul 2>&1 && (
                        reg add "%%I\Device Parameters\WDF" /v IdleInWorkingState /t REG_DWORD /d 0 /f >nul
                    )
                )
            )
        )
    )
    for /f "delims=" %%A in ('reg query "HKLM\NP05J_V3\%%C\Enum\ACPI" 2^>nul') do (
        for /f "delims=" %%I in ('reg query "%%A" 2^>nul') do (
            reg query "%%I\Device Parameters\NSPM\SMMU" >nul 2>&1 && (
                reg add "%%I\Device Parameters\NSPM\SMMU" /v FastRPCCDSPCbIndex /t REG_BINARY /d 0b1415161718191a1b1c1d1e /f >nul
                reg add "%%I\Device Parameters\NSPM\SMMU" /v FastRPCADSPCbIndex /t REG_BINARY /d 06202122232425 /f >nul
                reg add "%%I\Device Parameters\NSPM\SMMU" /v FastRPCSMMUVABits /t REG_BINARY /d 0b20 /f >nul
                reg add "%%I\Device Parameters\NSPM\SMMU" /v FastRPCCDSPBounds /t REG_BINARY /d 0b020000000000000000000000007ffff0000000000080000000000000007ffff000 /f >nul
            )
            reg query "%%I\Device Parameters\NSPM\CNTRL" >nul 2>&1 && (
                reg add "%%I\Device Parameters\NSPM\CNTRL" /v DSPQueueMaxBatch /t REG_DWORD /d 16 /f >nul
                reg add "%%I\Device Parameters\NSPM\CNTRL" /v EnableIOCacheCoherency /t REG_DWORD /d 9 /f >nul
            )
        )
    )
    for %%T in (0 1) do (
        reg delete "HKLM\NP05J_V3\%%C\Services\QCIPC_ROUTER_8480\Parameters\%%T\4" /f >nul 2>&1
        reg query "HKLM\NP05J_V3\%%C\Services\QCIPC_ROUTER_8480\Parameters\%%T" >nul 2>&1 && (
            reg add "HKLM\NP05J_V3\%%C\Services\QCIPC_ROUTER_8480\Parameters\%%T" /v MaxIntents /t REG_DWORD /d 4 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Services\QCIPC_ROUTER_8480\Parameters\%%T\3" /v Size /t REG_DWORD /d 17408 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Services\QCIPC_ROUTER_8480\Parameters\%%T\3" /v Count /t REG_DWORD /d 2 /f >nul
        )
        reg delete "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F0D\0\Device Parameters\Parameters\%%T\4" /f >nul 2>&1
        reg query "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F0D\0\Device Parameters\Parameters\%%T" >nul 2>&1 && (
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F0D\0\Device Parameters\Parameters\%%T" /v MaxIntents /t REG_DWORD /d 4 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F0D\0\Device Parameters\Parameters\%%T\3" /v Size /t REG_DWORD /d 17408 /f >nul
            reg add "HKLM\NP05J_V3\%%C\Enum\ACPI\QCOM0F0D\0\Device Parameters\Parameters\%%T\3" /v Count /t REG_DWORD /d 2 /f >nul
        )
    )
    for /f "delims=" %%K in ('reg query "HKLM\NP05J_V3\%%C\Control\Class\{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}" 2^>nul') do (
        reg query "%%K" /v MatchingDeviceId 2>nul | findstr /I "0f6b" >nul 2>&1
        if not errorlevel 1 (
            reg add "%%K\Parameters" /v DebugFlags /t REG_DWORD /d 0 /f >nul
            reg add "%%K\Parameters" /v DebugLevel /t REG_DWORD /d 0 /f >nul
            reg add "%%K\Parameters" /v HciDumpRawDataForEventsNotDecoded /t REG_DWORD /d 0 /f >nul
            reg add "%%K\Parameters" /v AclDumpRawData /t REG_DWORD /d 0 /f >nul
        )
    )
)
reg unload HKLM\NP05J_V3 >nul
reg load HKLM\NP05J_SW "%DrivePath%\Windows\System32\config\SOFTWARE" >nul 2>&1
if not errorlevel 1 (
    reg add "HKLM\NP05J_SW\Microsoft\Windows\CurrentVersion\AutoRotation" /v Enable /t REG_DWORD /d 1 /f >nul 2>&1
    reg add "HKLM\NP05J_SW\Microsoft\Windows\CurrentVersion\AutoRotation" /v SlateEnable /t REG_DWORD /d 1 /f >nul 2>&1
    reg add "HKLM\NP05J_SW\Microsoft\Windows\CurrentVersion\AutoRotation" /v SensorPresent /t REG_DWORD /d 1 /f >nul 2>&1
    reg unload HKLM\NP05J_SW >nul 2>&1
)

echo [4/4] Done!
echo ============================================================================
echo  [DONE] AllFix Code 43 + PerfOpt v3.0 + BootShell Guard complete on %DrivePath%!
echo  Safely eject USB Mass Storage and boot: fastboot boot boot-np05j-s5-opt-v19.img
echo ============================================================================
pause
exit /b 0

:AppendBootExec
setlocal EnableDelayedExpansion
set "BE_KEY=%~1"
set "CUR_BE="
for /f "tokens=2,*" %%A in ('reg query "%BE_KEY%" /v BootExecute 2^>nul ^| findstr /I "REG_MULTI_SZ"') do set "CUR_BE=%%B"
if not defined CUR_BE set "CUR_BE=autocheck autochk *"
:TrimBootExecLoop
if "!CUR_BE:~-2!"=="\0" (
    set "CUR_BE=!CUR_BE:~0,-2!"
    goto :TrimBootExecLoop
)
if not defined CUR_BE set "CUR_BE=autocheck autochk *"
reg add "%BE_KEY%" /v BootExecute /t REG_MULTI_SZ /d "!CUR_BE!\0Np05jIntSteerBoot" /f >nul
if errorlevel 1 reg add "%BE_KEY%" /v BootExecute /t REG_MULTI_SZ /d "autocheck autochk *\0Np05jIntSteerBoot" /f >nul
endlocal
exit /b 0
"""


def main() -> None:
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)

    # 1. Certs
    certs_dst = WORK / "certs"
    certs_dst.mkdir()
    for fn in ("np05j_testsign.crt", "np05j_leaf.crt"):
        shutil.copy2(CERT_DIR / fn, certs_dst / fn)

    # 2. All 48 upgraded driver packages
    drv_root = WORK / "drivers"
    drv_root.mkdir()
    for name, rel, inf_name in UPGRADE_PKGS:
        src = STAGING / rel
        assert src.is_dir(), f"Missing staged package: {src}"
        dst = drv_root / name
        dst.mkdir(parents=True)
        for rt, _, files in os.walk(src):
            for fn in sorted(files):
                sf = Path(rt) / fn
                if sf.suffix.lower() in (".c", ".cpp", ".h", ".s", ".obj", ".pdb", ".lib", ".exp", ".def"):
                    continue
                of = dst / sf.relative_to(src)
                of.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(sf, of)
        assert (dst / inf_name).is_file(), f"Missing {inf_name} in {dst}"

    # 3. ControlCenter EXEs + Touch / WiFi 5GHz Diagnostic Scripts + BootShell Guard
    cc_dst = WORK / "ControlCenter"
    cc_dst.mkdir()
    for cc_file in (
        "Np05jHwDaemon.exe",
        "np05jctl.exe",
        "Read-Touch-Diag.ps1",
        "Apply_NP05J_WiFi5GHz_Fix.ps1",
        "Diagnose_NP05J_WiFi5GHz.ps1",
        "Apply_NP05J_Power_Thermal_SleepWake.ps1",
        "Diagnose_NP05J_Power_Thermal_Sleep.ps1",
        "Apply_NP05J_Restart_Fix.ps1",
        "Diagnose_NP05J_Restart_Hang.ps1",
    ):
        shutil.copy2(CC_SRC / cc_file, cc_dst / cc_file)

    bs_src = CC_SRC / "BootShell"
    bs_dst = WORK / "BootShell"
    bs_dst.mkdir()
    for bs_file in (
        "Np05jIntSteerBoot.exe",
        "Np05jBootShell.efi",
        "startup.nsh",
        "BootShell_NP05J_IntSteering.ps1",
        "Install_BootShell_Auto.cmd",
        "NP05J_IntSteering_Lock.reg",
        "NP05J_IntSteering_Zero.reg",
        "patch_windows_system_hive_intsteering.py",
    ):
        sf = bs_src / bs_file
        assert sf.is_file(), f"Missing BootShell file: {sf}"
        shutil.copy2(sf, bs_dst / bs_file)

    # 4. AudioStudioDSP v1.1.0
    dsp_dst = WORK / "AudioStudioDSP"
    dsp_dst.mkdir()
    with zipfile.ZipFile(AUDIO_DSP_ZIP) as zf:
        assert zf.testzip() is None
        zf.extractall(dsp_dst)

    # 5. ColorProfiles (6 MHC2 .icm + Apply script)
    col_dst = WORK / "ColorProfiles"
    col_dst.mkdir()
    for icm in sorted(COLOR_DIR.glob("*.icm")):
        shutil.copy2(icm, col_dst / icm.name)
    apply_ps1 = STAGING / "Stage5_GpuAdreno830Full/ColorProfiles/Apply-RedMagicDisplayAndTabletTuning.ps1"
    assert apply_ps1.is_file()
    shutil.copy2(apply_ps1, col_dst / apply_ps1.name)

    # 6. Top-level CRLF CMD updaters
    (WORK / "INSTALL_ALLFIX_V3_LIVE.cmd").write_bytes(
        LIVE_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii")
    )
    (WORK / "INSTALL_ALLFIX_V3_OFFLINE_MASS_STORAGE.cmd").write_bytes(
        OFFLINE_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii")
    )

    # 7. Package into zip atomically
    tmp_zip = OUT_ZIP.with_suffix(".zip.tmp")
    if tmp_zip.exists():
        tmp_zip.unlink()
    with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for rt, _, files in os.walk(WORK):
            for fn in sorted(files):
                fp = Path(rt) / fn
                zf.write(fp, fp.relative_to(WORK).as_posix())
    with zipfile.ZipFile(tmp_zip, "r") as zf:
        assert zf.testzip() is None
        n_members = len(zf.namelist())
    tmp_zip.replace(OUT_ZIP)

    sz = OUT_ZIP.stat().st_size
    sha = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    print(f"[PASS] Built {OUT_ZIP.name}: {sz:,} B ({sz / 1048576:.2f} MiB), {n_members} members")
    print(f"       SHA256: {sha}")


if __name__ == "__main__":
    main()
