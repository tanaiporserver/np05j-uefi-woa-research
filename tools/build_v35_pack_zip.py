#!/usr/bin/env python3
"""
build_v35_pack_zip.py — Builds the NP05J Phase 2 (v35) Offline Performance, Power & Quality Pack:
  out/release/NP05J_v35_Phase2_PerfPower_Pack.zip
"""
from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
STG = ROOT / "out/np05j_driver_staging"
WIN_DRV = ROOT / "windows-drivers"
CC_DIR = WIN_DRV / "Np05jControlCenter"
CERTS = ROOT / "out/testsign_certs"
OUT_ZIP = ROOT / "out/release/NP05J_v35_Phase2_PerfPower_Pack.zip"

INSTALL_LIVE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J SM8750 v35 Phase 2 Performance, Power & Quality Pack - Live Installer

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Please right-click and select "Run as administrator"!
    pause
    exit /b 1
)
pushd "%~dp0"

echo ============================================================================
echo  NP05J (SM8750) v35 Phase 2 Performance, Power ^& Quality Pack - Live Setup
echo   * UEFI v35: NPU CDSP Smem94Valid==0 fix (CDSS/NSP0), TZC0/1 _CRT=3932,
echo               DWC3 U1/U2 quirk, PCIe0 Gen3 verify (L1SS off), -225KB FVMAIN
echo   * GPU v32.0.181.54 + qcdxext_crd8480: P5 443MHz ACD + GpuResetValue=342MHz
echo               + OLED wake gray-screen fix ([P8a] DCS 0x51 00 00 + [P8d2] BL reset)
echo   * qcpep8750 v6.5.0.0 + Np05jUnifiedThermalGov v6.3.0.0 (Shutdown NO PS_HOLD)
echo   * Np05jChargeBypass v3.3.0.0 + qcpmicglink8480 v685.13804.20.12 (0x80092048)
echo   * Np05jRgbLed v2.24.0.0 (0x9F fix) + SynapticsTcmSpi v3.9 + AudioAmp v2.5
echo   * WLAN qcwlancol8480 v40.19: 5 GHz WHAL_HWSCH anti-crash 6-key Peach tuning
echo   * Note: optional_rollback\Np05jStubPep is NOT auto-installed.
echo ============================================================================
echo.

echo [1/6] Installing NP05J Test-Signing Certificates...
certutil -addstore -f Root ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_leaf.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_testsign.crt" >nul

echo [2/6] Installing 9 Active Phase 2 v35 Drivers...
pnputil /add-driver ".\drivers\qcpep8750\qcpep8750.inf" /install
pnputil /add-driver ".\drivers\Np05jUnifiedThermalGov\Np05jUnifiedThermalGov.inf" /install
pnputil /add-driver ".\drivers\Np05jChargeBypass\Np05jChargeBypass.inf" /install
pnputil /add-driver ".\drivers\QcPmicGlink8480_WHQL\qcpmicglink8480.inf" /install
pnputil /add-driver ".\drivers\Np05jRgbLed\Np05jRgbLed.inf" /install
pnputil /add-driver ".\drivers\SynapticsTcmSpi\SynapticsTcmSpi.inf" /install
pnputil /add-driver ".\drivers\Np05jAudioAmp\Np05jAudioAmp.inf" /install
pnputil /add-driver ".\drivers\qcdxext_crd8480\qcdxext_crd8480.inf" /install
pnputil /add-driver ".\drivers\qcwlancol8480\qcwlancol8480.inf" /install

echo [3/6] Locking qcpmicglink8480_v20_12.sys ^& DriverStore ImagePath Slots...
if exist ".\drivers\QcPmicGlink8480_WHQL\qcpmicglink8480.sys" (
    for %%G in (qcpmicglink8480_v20_12.sys qcpmicglink8480_v20_11.sys qcpmicglink8480_v20_10.sys qcpmicglink8480_v20_9.sys) do (
        if exist "%SystemRoot%\System32\drivers\%%G" (
            takeown /F "%SystemRoot%\System32\drivers\%%G" /A >nul 2>&1
            icacls "%SystemRoot%\System32\drivers\%%G" /grant *S-1-5-32-544:F >nul 2>&1
        )
    )
    copy /Y ".\drivers\QcPmicGlink8480_WHQL\qcpmicglink8480.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_12.sys" >nul 2>&1
    if errorlevel 1 (
        del /F /Q "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_12.sys.old" >nul 2>&1
        move /Y "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_12.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_12.sys.old" >nul 2>&1
        copy /Y ".\drivers\QcPmicGlink8480_WHQL\qcpmicglink8480.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_12.sys" >nul 2>&1
    )
    for %%G in (qcpmicglink8480_v20_11.sys qcpmicglink8480_v20_10.sys qcpmicglink8480_v20_9.sys) do (
        if exist "%SystemRoot%\System32\drivers\%%G" (
            copy /Y ".\drivers\QcPmicGlink8480_WHQL\qcpmicglink8480.sys" "%SystemRoot%\System32\drivers\%%G" >nul 2>&1
        )
    )
    sc query qcpmicglink_8480 >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpmicglink_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\qcpmicglink8480_v20_12.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpmicglink_8480" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)

for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcpep8750.inf_*") do (
    fc /b "%%F\qcpep8750.sys" ".\drivers\qcpep8750\qcpep8750.sys" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcpep8750.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750" /v Start /t REG_DWORD /d 0 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05junifiedthermalgov.inf_*") do (
    fc /b "%%F\Np05jUnifiedThermalGov.sys" ".\drivers\Np05jUnifiedThermalGov\Np05jUnifiedThermalGov.sys" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUnifiedThermalGov" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jUnifiedThermalGov.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUnifiedThermalGov" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jchargebypass.inf_*") do (
    fc /b "%%F\Np05jChargeBypass.sys" ".\drivers\Np05jChargeBypass\Np05jChargeBypass.sys" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jChargeBypass" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jChargeBypass.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jChargeBypass" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jrgbled.inf_*") do (
    fc /b "%%F\Np05jRgbLed.sys" ".\drivers\Np05jRgbLed\Np05jRgbLed.sys" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jRgbLed" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jRgbLed.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jRgbLed" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\synapticstcmspi.inf_*") do (
    fc /b "%%F\SynapticsTcmSpi.sys" ".\drivers\SynapticsTcmSpi\SynapticsTcmSpi.sys" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\SynapticsTcmSpi" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\SynapticsTcmSpi.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\SynapticsTcmSpi" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jaudioamp.inf_*") do (
    fc /b "%%F\Np05jAudioAmp.sys" ".\drivers\Np05jAudioAmp\Np05jAudioAmp.sys" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jAudioAmp" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jAudioAmp.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jAudioAmp" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)

echo [4/6] Updating GPU v32.0.181.54 (qcdx8480_delta), WLAN 5GHz Regs ^& DisplayConfig Cache...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -EA SilentlyContinue | ForEach-Object { $pr=Get-ItemProperty $_.PSPath -EA SilentlyContinue; if ($pr.AcpiBaseFile -or ($pr.MatchingDeviceId -like '*0f36*') -or ($pr.DriverDesc -like '*Adreno*')) { $d=Join-Path $_.PSPath 'Miniport\GRAPHICS\DCVS'; if (-not (Test-Path $d)) { New-Item -Path $d -Force | Out-Null }; Set-ItemProperty -Path $d -Name 'GpuResetValue' -Value 342000000 -Type DWord } };" ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}' -EA SilentlyContinue | ForEach-Object { $wp=$_.PSPath; $m=(Get-ItemProperty $wp -Name 'MatchingDeviceId' -EA SilentlyContinue).MatchingDeviceId; if ($m -like '*17cb*110e*') { @{'dualMacFeatureDisable'=1;'EnableTWT'=0;'BroadcastTWT'=0;'DisableStaRoamScan'=1;'GreenTxEnable'=0;'DisableSocRetention'=1}.GetEnumerator() | ForEach-Object { Set-ItemProperty -Path $wp -Name $_.Key -Value $_.Value -Type DWord } } };" ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\Configuration' -EA SilentlyContinue | Where-Object { $_.PSChildName -like 'HQZ05011*' } | Remove-Item -Recurse -Force -EA SilentlyContinue" >nul 2>&1

set "QCDX_BASE="
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcdx8480.inf_*") do (
    if exist "%%F\qcdxkm8480.sys" if exist "%%F\qcdx12arm64xum.dll" set "QCDX_BASE=%%~fF"
)
if defined QCDX_BASE (
    set "QCDX_MRG=%TEMP%\np05j_v35_qcdx_merge"
    if exist "%TEMP%\np05j_v35_qcdx_merge" rmdir /S /Q "%TEMP%\np05j_v35_qcdx_merge" >nul 2>&1
    mkdir "%TEMP%\np05j_v35_qcdx_merge" >nul 2>&1
    xcopy /E /I /Y "%QCDX_BASE%\*" "%TEMP%\np05j_v35_qcdx_merge\" >nul
    copy /Y ".\qcdx8480_delta\qcdxkm8480.sys" "%TEMP%\np05j_v35_qcdx_merge\qcdxkm8480.sys" >nul
    copy /Y ".\qcdx8480_delta\qcdxkmbase8480_ma_107.bin" "%TEMP%\np05j_v35_qcdx_merge\qcdxkmbase8480_ma_107.bin" >nul
    copy /Y ".\qcdx8480_delta\qcdx8480.inf" "%TEMP%\np05j_v35_qcdx_merge\qcdx8480.inf" >nul
    copy /Y ".\qcdx8480_delta\qcdx8480.cat" "%TEMP%\np05j_v35_qcdx_merge\qcdx8480.cat" >nul
    pnputil /add-driver "%TEMP%\np05j_v35_qcdx_merge\qcdx8480.inf" /install
    rmdir /S /Q "%TEMP%\np05j_v35_qcdx_merge" >nul 2>&1
    for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcdx8480.inf_*") do (
        fc /b "%%F\qcdxkm8480.sys" ".\qcdx8480_delta\qcdxkm8480.sys" >nul 2>&1 && (
            reg add "HKLM\SYSTEM\CurrentControlSet\Services\QCDX" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcdxkm8480.sys" /f >nul 2>&1
            reg add "HKLM\SYSTEM\CurrentControlSet\Services\QCDX" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
        )
    )
) else (
    echo   [NOTE] Existing qcdx8480 base package ^(with qcdx12arm64xum.dll^) not found in DriverStore; skipping qcdx8480_delta merge.
    echo          Install full GPU package via NP05J-Drivers-All-Desktop.7z if needed ^(GpuResetValue=342000000 applied in registry^).
)

echo [5/6] Deploying Native ControlCenter (np05jctl.exe, Np05jHwDaemon.exe, Power PS1)...
if not exist "C:\NP05J_Tools" mkdir "C:\NP05J_Tools" >nul 2>&1
if not exist "%ProgramFiles%\NP05J" mkdir "%ProgramFiles%\NP05J" >nul 2>&1
if not exist "%ProgramData%\NP05J" mkdir "%ProgramData%\NP05J" >nul 2>&1
copy /Y ".\ControlCenter\*" "C:\NP05J_Tools\" >nul 2>&1
copy /Y ".\ControlCenter\np05jctl.exe" "%ProgramFiles%\NP05J\np05jctl.exe" >nul 2>&1
copy /Y ".\ControlCenter\np05jctl.exe" "%ProgramData%\NP05J\np05jctl.exe" >nul 2>&1
copy /Y ".\ControlCenter\np05jctl.exe" "%SystemRoot%\System32\np05jctl.exe" >nul 2>&1
copy /Y ".\ControlCenter\Apply_NP05J_Power_Thermal_SleepWake.ps1" "%ProgramData%\NP05J\Apply_NP05J_Power_Thermal_SleepWake.ps1" >nul 2>&1
if exist ".\ControlCenter\Np05jHwDaemon.exe" (
    sc stop Np05jHwDaemon >nul 2>&1
    taskkill /F /IM Np05jHwDaemon.exe >nul 2>&1
    copy /Y ".\ControlCenter\Np05jHwDaemon.exe" "%ProgramFiles%\NP05J\Np05jHwDaemon.exe" >nul 2>&1
    sc query Np05jHwDaemon >nul 2>&1 && (
        sc config Np05jHwDaemon binPath= "\"%ProgramFiles%\NP05J\Np05jHwDaemon.exe\"" type= own obj= LocalSystem start= auto DisplayName= "REDMAGIC Astra (NP05J) Hardware Daemon" >nul 2>&1
    ) || (
        sc create Np05jHwDaemon binPath= "\"%ProgramFiles%\NP05J\Np05jHwDaemon.exe\"" type= own obj= LocalSystem start= auto DisplayName= "REDMAGIC Astra (NP05J) Hardware Daemon" >nul 2>&1
    )
    reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon" /v DelayedAutostart /t REG_DWORD /d 0 /f >nul 2>&1
    sc start Np05jHwDaemon >nul 2>&1
)

echo [6/6] Enforcing Gunyah Anti-VGIC NoPark / IntSteer Policy...
powercfg /setacvalueindex SCHEME_CURRENT SUB_PROCESSOR CPMINCORES 100 >nul 2>&1
powercfg /setdcvalueindex SCHEME_CURRENT SUB_PROCESSOR CPMINCORES 100 >nul 2>&1
powercfg /setacvalueindex SCHEME_CURRENT SUB_INTSTEER MODE 0 >nul 2>&1
powercfg /setdcvalueindex SCHEME_CURRENT SUB_INTSTEER MODE 0 >nul 2>&1
powercfg /setactive SCHEME_CURRENT >nul 2>&1

echo.
echo ============================================================================
echo  [DONE] v35 Phase 2 Performance, Power ^& Quality Pack Installed!
echo  Test RAM-only boot BEFORE any flash:
echo      fastboot boot uefi\boot-np05j-s5-opt-v35.img
echo  Live diagnostics after reboot:
echo      np05jctl audio diag
echo ============================================================================
pause
exit /b 0
"""

INSTALL_OFFLINE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J SM8750 v35 Phase 2 Performance, Power & Quality Pack - Offline Installer

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Please right-click and select "Run as administrator"!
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
    echo [ERROR] Refusing to modify active host %SystemDrive%!
    pause
    exit /b 1
)
if not exist "%DrivePath%\Windows\System32\config\SYSTEM" (
    echo [ERROR] Offline SYSTEM hive not found on %DrivePath%!
    pause
    exit /b 1
)

echo ============================================================================
echo  NP05J (SM8750) v35 Phase 2 Offline Installer on %DrivePath%
echo  Injecting: qcpep8750 v6.5.0.0, Np05jUnifiedThermalGov v6.3.0.0,
echo             Np05jChargeBypass v3.3.0.0, qcpmicglink8480 v685.13804.20.12,
echo             Np05jRgbLed v2.24.0.0, SynapticsTcmSpi v3.9.0.0, Np05jAudioAmp v2.5,
echo             qcdxext_crd8480 v32.0.181.54, qcwlancol8480 v685.13804.40.19
echo  Skipping : optional_rollback\Np05jStubPep
echo ============================================================================
echo.

echo [1/4] Injecting 9 Active Phase 2 v35 Drivers via DISM...
for %%D in (qcpep8750 Np05jUnifiedThermalGov Np05jChargeBypass QcPmicGlink8480_WHQL Np05jRgbLed SynapticsTcmSpi Np05jAudioAmp qcdxext_crd8480 qcwlancol8480) do (
    dism.exe /Image:%DrivePath%\ /Add-Driver /Driver:.\drivers\%%D /ForceUnsigned
    if errorlevel 1 goto :dism_fail
)

echo [2/4] Checking Offline qcdx8480 Base Package (with qcdx12arm64xum.dll) for v32.0.181.54 Merge...
set "QCDX_BASE="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcdx8480.inf_*") do (
    if exist "%%F\qcdxkm8480.sys" if exist "%%F\qcdx12arm64xum.dll" set "QCDX_BASE=%%~fF"
)
if defined QCDX_BASE (
    if exist "%TEMP%\np05j_v35_qcdx_offline" rmdir /S /Q "%TEMP%\np05j_v35_qcdx_offline" >nul 2>&1
    mkdir "%TEMP%\np05j_v35_qcdx_offline" >nul 2>&1
    xcopy /E /I /Y "%QCDX_BASE%\*" "%TEMP%\np05j_v35_qcdx_offline\" >nul
    copy /Y ".\qcdx8480_delta\qcdxkm8480.sys" "%TEMP%\np05j_v35_qcdx_offline\qcdxkm8480.sys" >nul
    copy /Y ".\qcdx8480_delta\qcdxkmbase8480_ma_107.bin" "%TEMP%\np05j_v35_qcdx_offline\qcdxkmbase8480_ma_107.bin" >nul
    copy /Y ".\qcdx8480_delta\qcdx8480.inf" "%TEMP%\np05j_v35_qcdx_offline\qcdx8480.inf" >nul
    copy /Y ".\qcdx8480_delta\qcdx8480.cat" "%TEMP%\np05j_v35_qcdx_offline\qcdx8480.cat" >nul
    dism.exe /Image:%DrivePath%\ /Add-Driver /Driver:%TEMP%\np05j_v35_qcdx_offline /ForceUnsigned
    rmdir /S /Q "%TEMP%\np05j_v35_qcdx_offline" >nul 2>&1
) else (
    echo   [NOTE] Offline qcdx8480 base package ^(with qcdx12arm64xum.dll^) not found; skipping qcdx8480_delta DISM merge.
)

echo [3/4] Updating qcpmicglink8480_v20_12.sys, Offline Registry ImagePaths, GPU DCVS, WLAN ^& DisplayConfig...
for %%G in (qcpmicglink8480_v20_12.sys qcpmicglink8480_v20_11.sys qcpmicglink8480_v20_10.sys qcpmicglink8480_v20_9.sys) do (
    if exist "%DrivePath%\Windows\System32\drivers\%%G" (
        takeown /F "%DrivePath%\Windows\System32\drivers\%%G" /A >nul 2>&1
        icacls "%DrivePath%\Windows\System32\drivers\%%G" /grant *S-1-5-32-544:F >nul 2>&1
    )
)
copy /Y ".\drivers\QcPmicGlink8480_WHQL\qcpmicglink8480.sys" "%DrivePath%\Windows\System32\drivers\qcpmicglink8480_v20_12.sys" >nul
for %%G in (qcpmicglink8480_v20_11.sys qcpmicglink8480_v20_10.sys qcpmicglink8480_v20_9.sys) do (
    if exist "%DrivePath%\Windows\System32\drivers\%%G" (
        copy /Y ".\drivers\QcPmicGlink8480_WHQL\qcpmicglink8480.sys" "%DrivePath%\Windows\System32\drivers\%%G" >nul 2>&1
    )
)

set "NEW_QCDX="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcdx8480.inf_*") do (
    fc /b "%%F\qcdxkm8480.sys" ".\qcdx8480_delta\qcdxkm8480.sys" >nul 2>&1 && set "NEW_QCDX=%%~nxF"
)
set "NEW_PEP="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcpep8750.inf_*") do (
    fc /b "%%F\qcpep8750.sys" ".\drivers\qcpep8750\qcpep8750.sys" >nul 2>&1 && set "NEW_PEP=%%~nxF"
)
set "NEW_THERM="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05junifiedthermalgov.inf_*") do (
    fc /b "%%F\Np05jUnifiedThermalGov.sys" ".\drivers\Np05jUnifiedThermalGov\Np05jUnifiedThermalGov.sys" >nul 2>&1 && set "NEW_THERM=%%~nxF"
)
set "NEW_BYPASS="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jchargebypass.inf_*") do (
    fc /b "%%F\Np05jChargeBypass.sys" ".\drivers\Np05jChargeBypass\Np05jChargeBypass.sys" >nul 2>&1 && set "NEW_BYPASS=%%~nxF"
)
set "NEW_RGB="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jrgbled.inf_*") do (
    fc /b "%%F\Np05jRgbLed.sys" ".\drivers\Np05jRgbLed\Np05jRgbLed.sys" >nul 2>&1 && set "NEW_RGB=%%~nxF"
)
set "NEW_TOUCH="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\synapticstcmspi.inf_*") do (
    fc /b "%%F\SynapticsTcmSpi.sys" ".\drivers\SynapticsTcmSpi\SynapticsTcmSpi.sys" >nul 2>&1 && set "NEW_TOUCH=%%~nxF"
)
set "NEW_AMP="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jaudioamp.inf_*") do (
    fc /b "%%F\Np05jAudioAmp.sys" ".\drivers\Np05jAudioAmp\Np05jAudioAmp.sys" >nul 2>&1 && set "NEW_AMP=%%~nxF"
)

reg unload HKLM\NP05J_V35_SYS >nul 2>&1
reg load HKLM\NP05J_V35_SYS "%DrivePath%\Windows\System32\config\SYSTEM" >nul
if not errorlevel 1 (
    for %%C in (ControlSet001 ControlSet002) do (
        reg query "HKLM\NP05J_V35_SYS\%%C" >nul 2>&1 && (
            if exist "%DrivePath%\Windows\System32\drivers\qcpmicglink8480_v20_12.sys" (
                reg query "HKLM\NP05J_V35_SYS\%%C\Services\qcpmicglink_8480" >nul 2>&1 && (
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\qcpmicglink_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\qcpmicglink8480_v20_12.sys" /f >nul
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\qcpmicglink_8480" /v Start /t REG_DWORD /d 3 /f >nul
                )
            )
            if defined NEW_QCDX (
                reg query "HKLM\NP05J_V35_SYS\%%C\Services\QCDX" >nul 2>&1 && (
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\QCDX" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_QCDX%\qcdxkm8480.sys" /f >nul
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\QCDX" /v Start /t REG_DWORD /d 3 /f >nul
                )
            )
            if defined NEW_PEP (
                reg query "HKLM\NP05J_V35_SYS\%%C\Services\qcpep8750" >nul 2>&1 && (
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\qcpep8750" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_PEP%\qcpep8750.sys" /f >nul
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\qcpep8750" /v Start /t REG_DWORD /d 0 /f >nul
                )
            )
            if defined NEW_THERM (
                reg query "HKLM\NP05J_V35_SYS\%%C\Services\Np05jUnifiedThermalGov" >nul 2>&1 && (
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\Np05jUnifiedThermalGov" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_THERM%\Np05jUnifiedThermalGov.sys" /f >nul
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\Np05jUnifiedThermalGov" /v Start /t REG_DWORD /d 3 /f >nul
                )
            )
            if defined NEW_BYPASS (
                reg query "HKLM\NP05J_V35_SYS\%%C\Services\Np05jChargeBypass" >nul 2>&1 && (
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\Np05jChargeBypass" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_BYPASS%\Np05jChargeBypass.sys" /f >nul
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\Np05jChargeBypass" /v Start /t REG_DWORD /d 3 /f >nul
                )
            )
            if defined NEW_RGB (
                reg query "HKLM\NP05J_V35_SYS\%%C\Services\Np05jRgbLed" >nul 2>&1 && (
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\Np05jRgbLed" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_RGB%\Np05jRgbLed.sys" /f >nul
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\Np05jRgbLed" /v Start /t REG_DWORD /d 3 /f >nul
                )
            )
            if defined NEW_TOUCH (
                reg query "HKLM\NP05J_V35_SYS\%%C\Services\SynapticsTcmSpi" >nul 2>&1 && (
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\SynapticsTcmSpi" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_TOUCH%\SynapticsTcmSpi.sys" /f >nul
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\SynapticsTcmSpi" /v Start /t REG_DWORD /d 3 /f >nul
                )
            )
            if defined NEW_AMP (
                reg query "HKLM\NP05J_V35_SYS\%%C\Services\Np05jAudioAmp" >nul 2>&1 && (
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\Np05jAudioAmp" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_AMP%\Np05jAudioAmp.sys" /f >nul
                    reg add "HKLM\NP05J_V35_SYS\%%C\Services\Np05jAudioAmp" /v Start /t REG_DWORD /d 3 /f >nul
                )
            )
            for /f "delims=" %%K in ('reg query "HKLM\NP05J_V35_SYS\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}" 2^>nul') do (
                set "IS_ADRENO="
                reg query "%%K" /v AcpiBaseFile >nul 2>&1 && set "IS_ADRENO=1"
                reg query "%%K" /v MatchingDeviceId 2>nul | findstr /I "0F36" >nul 2>&1 && set "IS_ADRENO=1"
                if defined IS_ADRENO (
                    reg add "%%K\Miniport\GRAPHICS\DCVS" /v GpuResetValue /t REG_DWORD /d 342000000 /f >nul
                )
            )
            for /f "delims=" %%K in ('reg query "HKLM\NP05J_V35_SYS\%%C\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}" 2^>nul') do (
                reg query "%%K" /v MatchingDeviceId 2>nul | findstr /I "110e" >nul 2>&1 && (
                    reg add "%%K" /v dualMacFeatureDisable /t REG_DWORD /d 1 /f >nul
                    reg add "%%K" /v EnableTWT /t REG_DWORD /d 0 /f >nul
                    reg add "%%K" /v BroadcastTWT /t REG_DWORD /d 0 /f >nul
                    reg add "%%K" /v DisableStaRoamScan /t REG_DWORD /d 1 /f >nul
                    reg add "%%K" /v GreenTxEnable /t REG_DWORD /d 0 /f >nul
                    reg add "%%K" /v DisableSocRetention /t REG_DWORD /d 1 /f >nul
                )
            )
            for /f "delims=" %%K in ('reg query "HKLM\NP05J_V35_SYS\%%C\Control\GraphicsDrivers\Configuration" 2^>nul ^| findstr /I "HQZ05011"') do (
                reg delete "%%K" /f >nul 2>&1
            )
        )
    )
    reg unload HKLM\NP05J_V35_SYS >nul
) else (
    echo   [WARN] Could not load %DrivePath%\Windows\System32\config\SYSTEM for offline ImagePath/DCVS update.
)

echo [4/4] Copying ControlCenter Tools ^& Test-Signing Certificates...
if not exist "%DrivePath%\NP05J_Tools" mkdir "%DrivePath%\NP05J_Tools" >nul 2>&1
if not exist "%DrivePath%\NP05J_Certs" mkdir "%DrivePath%\NP05J_Certs" >nul 2>&1
if not exist "%DrivePath%\Program Files\NP05J" mkdir "%DrivePath%\Program Files\NP05J" >nul 2>&1
if not exist "%DrivePath%\ProgramData\NP05J" mkdir "%DrivePath%\ProgramData\NP05J" >nul 2>&1
copy /Y ".\ControlCenter\*" "%DrivePath%\NP05J_Tools\" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%DrivePath%\Program Files\NP05J\np05jctl.exe" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%DrivePath%\ProgramData\NP05J\np05jctl.exe" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%DrivePath%\Windows\System32\np05jctl.exe" >nul
copy /Y ".\ControlCenter\Np05jHwDaemon.exe" "%DrivePath%\Program Files\NP05J\Np05jHwDaemon.exe" >nul
copy /Y ".\ControlCenter\Apply_NP05J_Power_Thermal_SleepWake.ps1" "%DrivePath%\ProgramData\NP05J\Apply_NP05J_Power_Thermal_SleepWake.ps1" >nul
copy /Y ".\certs\np05j_testsign.crt" "%DrivePath%\NP05J_Certs\np05j_testsign.crt" >nul
copy /Y ".\certs\np05j_leaf.crt" "%DrivePath%\NP05J_Certs\np05j_leaf.crt" >nul

echo.
echo ============================================================================
echo  [DONE] Offline v35 Phase 2 Injection Complete on %DrivePath%!
echo  Test RAM-only UEFI boot first:
echo      fastboot boot uefi\boot-np05j-s5-opt-v35.img
echo ============================================================================
pause
exit /b 0

:dism_fail
echo [ERROR] DISM driver injection failed! Check %SystemRoot%\Logs\DISM\dism.log
pause
exit /b 1
"""

README_TXT = """NP05J (REDMAGIC Astra, Qualcomm SM8750P / Pakala) — v35 Phase 2 (Offline Perf, Power & Quality Pack)
====================================================================================================

1. Phase 2 Improvements Included (with v34 5-Mode 60..165Hz & Live-Tablet RCA Fixes):
   - NPU (UEFI Np05jUsbCTypeCDxe.c):
       * CdspLinkValid() no longer blocks on Diag->Smem94Valid == 0U (pre-OS SMEM item 94 "$SMP" + GLINK FIFO 480 ready suffices while checking Wdog BIT4 == 0) -> reveals ACPI\\QCOM0FA6 (CDSS) & ACPI\\QCOM0FF0 (NSP0) without 1500ms timeout.
   - GPU / OLED Standby (P1-7 + v32.0.181.54):
       * qcdxkm8480.sys v32.0.181.54 + qcdxext_crd8480 v32.0.181.54 (qcdx8480_delta):
         [P8a v54] sends DCS 0x51 00 00 before DCS 0x28 00 on panel sleep; [P8d2 v54] resets dsBacklight state via 0x14012e780(w26, 1, x24) on wake while keeping ZERO MDP pipe wipes and ZERO KeClearEvent + cleans stale HQZ05011* DisplayConfig cache.
       * qcdxkmbase8480_ma_107.bin P5 (443 MHz) ACD = 0xC02E5FFD (validates alongside P6=342 MHz).
       * qcdx8480.inf / Np05jGpuPolicy.h / Apply_NP05J_Power_Thermal_SleepWake.ps1 synced to GpuResetValue = 342000000 (342 MHz P6 active floor).
   - Thermal / Power / Charge / RPMh (P1-8, P1-9, P2-9):
       * qcpep8750 v6.5.0.0: gates MPM_PS_HOLD (0x0C264000) = 0 strictly on PowerActionShutdownReset (PSCI_SYSTEM_OFF only on Shutdown so PMK8550 Gen3 doesn't hard-reset), plus hosts \\Callback\\Np05jRpmhSubmit arbiter + DDR/SHUB pair 3686<->933 MHz.
       * Np05jUnifiedThermalGov v6.3.0.0: real Battery Charger skin temp (0x2A) + PMIC/SMB temps, BATT_SCREEN_ON (0x25), BCL socd<=2% listener, 0-RPM ldom7 cutoff + stall cycle, PidFanController removed.
       * Np05jChargeBypass v3.3.0.0: uses \\DosDevices\\Global\\QCOMBATTMGR + IOCTL 0x80092048, ScbHalSetIclMa, 12B 0x80092044, BATT_SCREEN_ON 0x25, 48h aging policy, BC_SHUTDOWN_NOTIFY 0x47.
       * qcpmicglink8480 v685.13804.20.12: Tier 2 START/END_THR (0x19/0x1A), 12B 0x80092044, 0x80092048 Raw BC.
   - HMI, WLAN & Audio Bus (P1-12, P2-5 + Live Wi-Fi RCA):
       * Np05jRgbLed v2.24.0.0: PowerManaged=WdfFalse + InD3 SPB skip + 100ms bounded D0Exit lock (eliminates 0x9F_3_POWER_DOWN_IMAGE_Np05jRgbLed.sys during shutdown), plus register delta cache, GPIO173 LOW, 29B breathing, 10 Hz throttle.
       * qcwlancol8480 v685.13804.40.19: sets dualMacFeatureDisable=1, EnableTWT=0, BroadcastTWT=0, DisableStaRoamScan=1, GreenTxEnable=0, DisableSocRetention=1 in Peach_7900.reg (eliminates 5 GHz Q6 WHAL_HWSCH assert line#4690).
       * SynapticsTcmSpi v3.9.0.0: ResetOnResume=1 + TCM_GUID_ACDC_POWER_SOURCE -> DC 0x07 charger mode.
       * Np05jAudioAmp v2.5.0.0 + np05jctl.exe: NP05J_TFA_DIAG_V2 (164B), OTDS/OCDS fault watchdog, MTP Re25.
   - Connectivity & UEFI Boot (P1-10, P1-11, P1-14):
       * DSDT TZC0/TZC1 _CRT=3932 (120C), _HOT=3832 (110C).
       * Np05jUsbCTypeCDxe: DWC3 DCTL U1/U2 quirk + GUSB3PIPECTL0.BIT25 in Host & Device modes.
       * Np05jPcie0Dxe: Gen3 LNKCTL2 verify/retrain, L1SS disabled, opt-in Np05jPcie0AspmL1 ASPM L1-only, Diag v7.
       * GunyahRmDxe: smoke RPCs gated to DEBUG builds only (RX queue drain unconditional).
       * DXE trim: removed ChargerExDxe/I2CHapticDxe/QcomChargerDxeLA (~225 KB FVMAIN saved); kept UsbDeviceDxe/UsbMsdDxe.
       * Np05jFanInitDxe: DEBUG-only read-only PMK8550 PON SDAM (0x7400/0x7500) diagnostic log.

2. Usage (CRITICAL — test RAM-only UEFI boot first; never flash LUN0..5 directly):
   - Extract zip on Windows or offline technician PC.
   - Run INSTALL_LIVE.cmd (in live Windows) OR INSTALL_OFFLINE.cmd (from WinPE / USB MSC).
   - Boot UEFI v35 RAM-only:
       fastboot boot uefi\\boot-np05j-s5-opt-v35.img
     (Or boot-np05j-s5-opt-v35-debug.img for UART logs.)

3. Optional Connectivity ASPM L1 Opt-In & Diagnostics:
   - WLAN ASPM L1 (opt-in):
       powershell -ExecutionPolicy Bypass -File C:\\NP05J_Tools\\Apply_NP05J_Power_Thermal_SleepWake.ps1 -EnableWlanAspmL1
   - PCIe0 ASPM L1 (opt-in, UEFI NV): set Np05jPcie0AspmL1 = 1 via UEFI Shell / variable tool and reboot.
   - Verify TFA9874 Audio Amp v2 diagnostics & MTP Re25:
       np05jctl audio diag
"""


def main() -> None:
    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    tmp_zip = OUT_ZIP.with_suffix(".zip.tmp")
    if tmp_zip.exists():
        tmp_zip.unlink()

    with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("INSTALL_LIVE.cmd", INSTALL_LIVE_CMD.replace("\r\n", "\n").replace("\n", "\r\n"))
        zf.writestr("INSTALL_OFFLINE.cmd", INSTALL_OFFLINE_CMD.replace("\r\n", "\n").replace("\n", "\r\n"))
        zf.writestr("README_v35.txt", README_TXT.replace("\r\n", "\n").replace("\n", "\r\n"))

        for img_name in ("boot-np05j-s5-opt-v35.img", "boot-np05j-s5-opt-v35-debug.img"):
            p = ROOT / "out/release" / img_name
            assert p.is_file(), f"Missing {p}"
            zf.write(p, f"uefi/{img_name}")

        for crt_name in ("np05j_testsign.crt", "np05j_leaf.crt"):
            p = CERTS / crt_name
            assert p.is_file(), f"Missing {p}"
            zf.write(p, f"certs/{crt_name}")

        active_pkgs = [
            ("qcpep8750",             STG / "Stage1_Np05jNativePep/qcpep8750"),
            ("Np05jUnifiedThermalGov", STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUnifiedThermalGov"),
            ("Np05jChargeBypass",     STG / "Stage4_SubsysPilAudioPower/Np05jChargeBypass"),
            ("QcPmicGlink8480_WHQL",  STG / "Stage4_SubsysPilAudioPower/QcPmicGlink8480_WHQL"),
            ("Np05jRgbLed",           STG / "Stage2_CoreBusGpioUsbCThermal/Np05jRgbLed"),
            ("SynapticsTcmSpi",       STG / "Stage2_CoreBusGpioUsbCThermal/SynapticsTcmSpi"),
            ("Np05jAudioAmp",         STG / "Stage4_SubsysPilAudioPower/Np05jAudioAmp"),
            ("qcdxext_crd8480",       STG / "Stage5_GpuAdreno830Full/qcdxext_crd8480"),
            ("qcwlancol8480",         STG / "Stage3_WlanBtPcie/qcwlancol8480_Enable_WHQL"),
        ]
        for dst_name, src_dir in active_pkgs:
            assert src_dir.is_dir(), f"Missing {src_dir}"
            for f in sorted(src_dir.rglob("*")):
                if f.is_file():
                    zf.write(f, f"drivers/{dst_name}/{f.relative_to(src_dir).as_posix()}")

        qcdx_dir = STG / "Stage5_GpuAdreno830Full/qcdx8480"
        for qfn in ("qcdxkm8480.sys", "qcdxkmbase8480_ma_107.bin", "qcdx8480.inf", "qcdx8480.cat"):
            p = qcdx_dir / qfn
            assert p.is_file(), f"Missing {p}"
            zf.write(p, f"qcdx8480_delta/{qfn}")

        for cfn in ("np05jctl.exe", "Np05jHwDaemon.exe", "Apply_NP05J_Power_Thermal_SleepWake.ps1"):
            p = CC_DIR / cfn
            assert p.is_file(), f"Missing {p}"
            zf.write(p, f"ControlCenter/{cfn}")

        stub_dir = WIN_DRV / "Np05jStubPep"
        for sfn in ("Np05jStubPep.sys", "Np05jStubPep.inf", "Np05jStubPep.cat"):
            p = stub_dir / sfn
            assert p.is_file(), f"Missing {p}"
            zf.write(p, f"optional_rollback/Np05jStubPep/{sfn}")

    with zipfile.ZipFile(tmp_zip, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"Corrupt member: {bad}"
        names = zf.namelist()

    tmp_zip.replace(OUT_ZIP)
    sz = OUT_ZIP.stat().st_size
    sha = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    print(f"[PASS] Built {OUT_ZIP.name}: {sz:,} B ({sz/1048576:.2f} MiB), {len(names)} files, SHA256={sha}")


if __name__ == "__main__":
    main()
