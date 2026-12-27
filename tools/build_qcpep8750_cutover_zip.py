#!/usr/bin/env python3
r"""
build_qcpep8750_cutover_zip.py — Builds the standalone Cutover & Rollback bundle:
  out/release/NP05J_NativePep_QcPep8750_Cutover_v6.0.zip

Contains:
  - drivers/qcpep8750/             (v6.0.0.0 Native 12-core SM8750 PEP replacing Np05jStubPep)
  - drivers/Np05jUnifiedThermalGov/(v6.0.0.0 Native Unified Thermal Governor replacing Np05jThermalPerf)
  - drivers/Np05jChargeBypass/     (v3.0.0.0 SmartChargeBypass with jitter filter + hysteresis)
  - ControlCenter/                 (np05jctl.exe v2.13 + Np05jHwDaemon.exe v2.12 + Power/Thermal/Restart .ps1)
  - rollback/Np05jStubPep/         (v5.2.0.0 signed fallback, strictly excluded from .\drivers\)
  - rollback/Np05jThermalPerf/     (v5.3.0.0 signed fallback, strictly excluded from .\drivers\)
  - INSTALL_LIVE.cmd               (Live Windows 11 ARM64 cutover + safe RailArbiterDryRun=1 defaults)
  - INSTALL_OFFLINE.cmd            (Pure-CMD WinPE / Mass Storage offline cutover, ZERO PowerShell)
  - ROLLBACK_TO_STUBPEP.cmd        (1-click rollback to Np05jStubPep v5.2.0.0 + Np05jThermalPerf v5.3.0.0)
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
STAGING = ROOT / "out" / "np05j_driver_staging"
RB_DIR = ROOT / "out" / "rollback_v5_backup"
CC_DIR = ROOT / "windows-drivers" / "Np05jControlCenter"
CERT_DIR = ROOT / "out" / "testsign_certs"
WORK = ROOT / "out" / "build_qcpep8750_cutover"
OUT_ZIP = ROOT / "out" / "release" / "NP05J_NativePep_QcPep8750_Cutover_v6.0.zip"

INSTALL_LIVE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J SM8750 Native PEP Cutover v6.0 ^(qcpep8750 + UnifiedThermalGov + ChargeBypass v3.0^)

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
pushd "%~dp0"

echo ============================================================================
echo  NP05J ^(SM8750^) Native PEP Cutover v6.0.1.0 - Live Windows Installer
echo   * qcpep8750 v6.0.1.0 ^(12-core Native PEP + XPU 0x17850000 Fix + AMU/SocStats=0 safe defaults^)
echo   * Np05jUnifiedThermalGov v6.0.0.0 ^(TSENS/VADC Hub + PID Fan + Arbiter 0x807^)
echo   * Np05jChargeBypass v3.0.0.0 ^(SmartChargeBypass ^<1000uW Filter + Hysteresis^)
echo   * ControlCenter: np05jctl v2.13 + Np05jHwDaemon v2.12 ^(DelayedAutostart=0^)
echo   * Disables legacy Np05jStubPep ^& Np05jThermalPerf services cleanly
echo   * Paired UEFI Boot Image: boot-np05j-s5-opt-v19.img
echo ============================================================================
echo.

echo [1/6] Importing NP05J Test-Signing Certificates...
certutil -addstore -f ROOT ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_leaf.crt" >nul
bcdedit /set {current} testsigning on >nul 2>&1
bcdedit /set {current} nointegritychecks on >nul 2>&1
bcdedit /set {current} hypervisorlaunchtype off >nul 2>&1

echo [2/6] Preserving Modern Standby ^(S0ix^) ^& Gunyah Anti-vGIC Core Guards...
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v CsEnabled /f >nul 2>&1
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v PlatformAoAcOverride /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabled /t REG_DWORD /d 0 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" /v HiberbootEnabled /t REG_DWORD /d 0 /f >nul
powercfg /hibernate off >nul 2>&1
for %%S in (SCHEME_CURRENT 381b4222-f694-41f0-9685-ff5bb260df2e 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c a1841308-3541-4fab-bc81-f71556f20b4a) do (
    for %%B in (7648efa3-dd9c-4e3e-b566-50f929386280 96996bc0-ad50-47ec-923b-6f41874dd9eb 5ca83367-6e45-459f-a27b-476b1d01c936) do (
        powercfg /setacvalueindex %%S 4f971e89-eebd-4455-a8de-9e59040e7347 %%B 1 >nul 2>&1
        powercfg /setdcvalueindex %%S 4f971e89-eebd-4455-a8de-9e59040e7347 %%B 1 >nul 2>&1
    )
    powercfg /setacvalueindex %%S 54533251-82be-4824-96c1-47b60b740d00 0cc5b647-c1df-4637-891a-dec35c318583 100 >nul 2>&1
    powercfg /setdcvalueindex %%S 54533251-82be-4824-96c1-47b60b740d00 0cc5b647-c1df-4637-891a-dec35c318583 100 >nul 2>&1
    powercfg /setacvalueindex %%S 54533251-82be-4824-96c1-47b60b740d00 0cc5b647-c1df-4637-891a-dec35c318584 100 >nul 2>&1
    powercfg /setdcvalueindex %%S 54533251-82be-4824-96c1-47b60b740d00 0cc5b647-c1df-4637-891a-dec35c318584 100 >nul 2>&1
    powercfg /setacvalueindex %%S 48672f38-7a9a-4bb2-8bf8-3d85be19de4e 2bfc24f9-5ea2-4801-8213-3dbae01aa39d 4 >nul 2>&1
    powercfg /setdcvalueindex %%S 48672f38-7a9a-4bb2-8bf8-3d85be19de4e 2bfc24f9-5ea2-4801-8213-3dbae01aa39d 4 >nul 2>&1
    powercfg /setacvalueindex %%S 48672f38-7a9a-4bb2-8bf8-3d85be19de4e 73cde64d-d720-4bb2-a860-c755afe77ef2 100 >nul 2>&1
    powercfg /setdcvalueindex %%S 48672f38-7a9a-4bb2-8bf8-3d85be19de4e 73cde64d-d720-4bb2-a860-c755afe77ef2 100 >nul 2>&1
)
powercfg /setactive SCHEME_CURRENT >nul 2>&1

echo [3/6] Installing qcpep8750 + Np05jUnifiedThermalGov + Np05jChargeBypass v3.0...
pnputil /add-driver ".\drivers\qcpep8750\qcpep8750.inf" /install
pnputil /add-driver ".\drivers\Np05jUnifiedThermalGov\Np05jUnifiedThermalGov.inf" /install
pnputil /add-driver ".\drivers\Np05jChargeBypass\Np05jChargeBypass.inf" /install

echo [4/6] Locking ImagePaths, Safe Cutover Defaults ^& Disabling Legacy Services...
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

echo [5/6] Upgrading np05jctl v2.13 + Np05jHwDaemon v2.12 + Control Center Scripts...
sc stop Np05jHwDaemon >nul 2>&1
taskkill /F /IM Np05jHwDaemon.exe >nul 2>&1
timeout /t 1 /nobreak >nul
mkdir "%ProgramFiles%\NP05J" >nul 2>&1
mkdir "%ProgramData%\NP05J" >nul 2>&1
copy /Y ".\ControlCenter\np05jctl.exe" "%ProgramFiles%\NP05J\np05jctl.exe" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%ProgramData%\NP05J\np05jctl.exe" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%SystemRoot%\System32\np05jctl.exe" >nul
copy /Y ".\ControlCenter\Np05jHwDaemon.exe" "%ProgramFiles%\NP05J\Np05jHwDaemon.exe" >nul
copy /Y ".\ControlCenter\*.ps1" "%ProgramData%\NP05J\" >nul 2>&1
sc query Np05jHwDaemon >nul 2>&1 && (
    sc config Np05jHwDaemon binPath= "\"%ProgramFiles%\NP05J\Np05jHwDaemon.exe\"" type= own obj= LocalSystem start= auto DisplayName= "REDMAGIC Astra (NP05J) Hardware Daemon" >nul
) || (
    sc create Np05jHwDaemon binPath= "\"%ProgramFiles%\NP05J\Np05jHwDaemon.exe\"" type= own obj= LocalSystem start= auto DisplayName= "REDMAGIC Astra (NP05J) Hardware Daemon" >nul
)
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon" /v DelayedAutostart /t REG_DWORD /d 0 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v PowerLongSlideToShutdown /t REG_DWORD /d 1 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v EnforceSleepButtons /t REG_DWORD /d 1 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v CoolPowerSettingsEnable /t REG_DWORD /d 1 /f >nul
sc start Np05jHwDaemon >nul 2>&1

echo [6/6] Cutover Staged!
echo ============================================================================
echo  [DONE] qcpep8750 v6.0.0.0 + Np05jUnifiedThermalGov v6.0.0.0 + ChargeBypass v3.0.0.0
echo  1. Reboot ONCE with paired UEFI image: fastboot boot boot-np05j-s5-opt-v19.img
echo  2. After reboot, run: np05jctl status
echo  3. Once verified in DryRun=1, progressively enable live features via:
echo       np05jctl phase7 dryrun 0
echo       np05jctl phase7 ddr 1
echo       np05jctl phase7 s0ix 1
echo  4. If anything regresses, run ROLLBACK_TO_STUBPEP.cmd ^(Administrator^).
echo ============================================================================
pause
exit /b 0
"""

INSTALL_OFFLINE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J SM8750 Native PEP Cutover v6.0 - Offline USB Mass Storage Installer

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
echo  NP05J ^(SM8750^) Native PEP Cutover v6.0.0.0 on %DrivePath% ^(Pure-CMD Offline^)
echo   * Injects ONLY .\drivers\ ^(qcpep8750 + UnifiedThermalGov + ChargeBypass v3.0^)
echo   * Never injects .\rollback\ into offline DriverStore
echo   * Upgrades ControlCenter to np05jctl v2.13 + Np05jHwDaemon v2.12
echo ============================================================================
echo.

echo [1/4] Injecting Native Cutover Drivers via DISM...
dism.exe /Image:%DrivePath%\ /Add-Driver /Driver:.\drivers /Recurse /ForceUnsigned
if errorlevel 1 (
    echo [WARN] DISM reported non-zero status; continuing to verify staged files...
)

echo [2/4] Updating Control Center Binaries ^(v2.13 / v2.12^) on %DrivePath%...
mkdir "%DrivePath%\Program Files\NP05J" >nul 2>&1
mkdir "%DrivePath%\ProgramData\NP05J" >nul 2>&1
copy /Y ".\ControlCenter\np05jctl.exe" "%DrivePath%\Program Files\NP05J\np05jctl.exe" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%DrivePath%\ProgramData\NP05J\np05jctl.exe" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%DrivePath%\Windows\System32\np05jctl.exe" >nul
copy /Y ".\ControlCenter\Np05jHwDaemon.exe" "%DrivePath%\Program Files\NP05J\Np05jHwDaemon.exe" >nul
copy /Y ".\ControlCenter\*.ps1" "%DrivePath%\ProgramData\NP05J\" >nul 2>&1

echo [3/4] Locking ImagePaths, Safe Cutover Defaults ^& Disabling Legacy Services...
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

reg unload HKLM\NP05J_CUT >nul 2>&1
reg load HKLM\NP05J_CUT "%DrivePath%\Windows\System32\config\SYSTEM" >nul
if errorlevel 1 (
    echo [ERROR] Failed to load offline SYSTEM hive on %DrivePath%!
    pause
    exit /b 1
)
for %%C in (ControlSet001 ControlSet002) do (
    if defined NEW_PEP (
        reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_PEP%\qcpep8750.sys" /f >nul
        reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750" /v Start /t REG_DWORD /d 0 /f >nul
    )
    reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750\Parameters" /v RailArbiterDryRun /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750\Parameters" /v EnableCoordS0ix /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750\Parameters" /v EnableDynamicDdrRpmh /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750\Parameters" /v GpuSlumberPepMode /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750\Parameters" /v EnableAossQmp /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750\Parameters" /v EnablePsciC4Retention /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750\Parameters" /v LockIntSteerNoPark /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750\Parameters" /v EnableGpuIcbScaling /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750\Parameters" /v EnableAmuFeedback /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750\Parameters" /v EnableCpussSleepStats /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750\Parameters" /v EnableSleepGpioPark /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750\Parameters" /v StandbyDdrFloorEnable /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750\Parameters" /v StandbyPerfCapPct /t REG_DWORD /d 20 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\qcpep8750\Parameters" /v StandbyPrimeCapPct /t REG_DWORD /d 0 /f >nul
    if defined NEW_THERM (
        reg add "HKLM\NP05J_CUT\%%C\Services\Np05jUnifiedThermalGov" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_THERM%\Np05jUnifiedThermalGov.sys" /f >nul
        reg add "HKLM\NP05J_CUT\%%C\Services\Np05jUnifiedThermalGov" /v Start /t REG_DWORD /d 3 /f >nul
    )
    if defined NEW_CHG (
        reg add "HKLM\NP05J_CUT\%%C\Services\Np05jChargeBypass" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_CHG%\Np05jChargeBypass.sys" /f >nul
        reg add "HKLM\NP05J_CUT\%%C\Services\Np05jChargeBypass" /v Start /t REG_DWORD /d 3 /f >nul
    )
    for %%S in (Np05jStubPep Np05jThermalPerf) do (
        reg query "HKLM\NP05J_CUT\%%C\Services\%%S" >nul 2>&1 && (
            reg add "HKLM\NP05J_CUT\%%C\Services\%%S" /v Start /t REG_DWORD /d 4 /f >nul
        )
    )
    reg add "HKLM\NP05J_CUT\%%C\Services\Np05jHwDaemon" /v Type /t REG_DWORD /d 16 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\Np05jHwDaemon" /v Start /t REG_DWORD /d 2 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\Np05jHwDaemon" /v DelayedAutostart /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\Np05jHwDaemon" /v ErrorControl /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\Np05jHwDaemon" /v ImagePath /t REG_EXPAND_SZ /d "\"%%ProgramFiles%%\NP05J\Np05jHwDaemon.exe\"" /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\Np05jHwDaemon\Parameters" /v PowerLongSlideToShutdown /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\Np05jHwDaemon\Parameters" /v EnforceSleepButtons /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_CUT\%%C\Services\Np05jHwDaemon\Parameters" /v CoolPowerSettingsEnable /t REG_DWORD /d 1 /f >nul
)
reg unload HKLM\NP05J_CUT >nul

echo [4/4] Offline Cutover Complete on %DrivePath%!
echo ============================================================================
echo  [DONE] Safely eject USB Mass Storage and boot with boot-np05j-s5-opt-v19.img
echo  Verify in Windows with: np05jctl status
echo ============================================================================
pause
exit /b 0
"""

ROLLBACK_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J Rollback to Np05jStubPep v5.2.0.0 + Np05jThermalPerf v5.3.0.0

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
pushd "%~dp0"

echo ============================================================================
echo  NP05J Emergency Rollback to Np05jStubPep v5.2.0.0 + Np05jThermalPerf v5.3.0.0
echo ============================================================================
echo.

echo [1/4] Importing Certificates...
certutil -addstore -f ROOT ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_leaf.crt" >nul

echo [2/4] Re-installing Np05jStubPep v5.2.0.0 ^& Np05jThermalPerf v5.3.0.0...
pnputil /add-driver ".\rollback\Np05jStubPep\Np05jStubPep.inf" /install
pnputil /add-driver ".\rollback\Np05jThermalPerf\Np05jThermalPerf.inf" /install

echo [3/4] Locking Legacy ImagePaths ^& Enabling Np05jStubPep/Np05jThermalPerf...
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jstubpep.inf_*") do (
    fc /b "%%F\Np05jStubPep.sys" ".\rollback\Np05jStubPep\Np05jStubPep.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jStubPep.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v Start /t REG_DWORD /d 0 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jthermalperf.inf_*") do (
    fc /b "%%F\Np05jThermalPerf.sys" ".\rollback\Np05jThermalPerf\Np05jThermalPerf.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jThermalPerf" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jThermalPerf.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jThermalPerf" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)

echo [4/4] Disabling qcpep8750 ^& Np05jUnifiedThermalGov...
for %%S in (qcpep8750 Np05jUnifiedThermalGov) do (
    reg query "HKLM\SYSTEM\CurrentControlSet\Services\%%S" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\%%S" /v Start /t REG_DWORD /d 4 /f >nul 2>&1
    )
)

echo ============================================================================
echo  [DONE] Reboot ONCE to return to Np05jStubPep v5.2.0.0 + Np05jThermalPerf v5.3.0.0.
echo  Offline WinPE/Mass-Storage Fallback ^(if Windows cannot boot, replace G: with drive^):
echo    dism /Image:G:\ /Add-Driver /Driver:.\rollback /Recurse /ForceUnsigned
echo    reg load HKLM\NP05J_RB G:\Windows\System32\config\SYSTEM
echo    reg add HKLM\NP05J_RB\ControlSet001\Services\Np05jStubPep /v Start /t REG_DWORD /d 0 /f
echo    reg add HKLM\NP05J_RB\ControlSet001\Services\Np05jThermalPerf /v Start /t REG_DWORD /d 3 /f
echo    reg add HKLM\NP05J_RB\ControlSet001\Services\qcpep8750 /v Start /t REG_DWORD /d 4 /f
echo    reg add HKLM\NP05J_RB\ControlSet001\Services\Np05jUnifiedThermalGov /v Start /t REG_DWORD /d 4 /f
echo    reg unload HKLM\NP05J_RB
echo ============================================================================
pause
exit /b 0
"""

README_TXT = r"""NP05J (SM8750 Pakala) Native PEP Cutover Bundle v6.0.0.0 (v2612.14-r43)
==========================================================================

Drivers in .\drivers\:
  - qcpep8750 v6.0.0.0             (ACPI\\QCOM0F17 — 12-core Native SM8750 PEP + IOCTL 0x873)
  - Np05jUnifiedThermalGov v6.0.0.0 (ACPI\\NUBI0501 — TSENS/VADC Hub + PID Fan + Arbiter + IOCTL 0x807)
  - Np05jChargeBypass v3.0.0.0      (ACPI\\NUBI0507 — SmartChargeBypass <1000uW filter + hysteresis)

ControlCenter Tools:
  - np05jctl.exe v2.13             (IOCTL 0x873 Native PEP stats, 0x807 UnifiedThermalGov, phase7 toggles)
  - Np05jHwDaemon.exe v2.12        (Instant button/sleep listener + SlideToShutDown)
  - Apply_NP05J_*.ps1 / Diagnose_NP05J_*.ps1

Safe Progressive Rollout (paired with boot-np05j-s5-opt-v19.img):
  1. Run INSTALL_LIVE.cmd (or INSTALL_OFFLINE.cmd in USB Mass Storage / WinPE)
     -> Defaults to RailArbiterDryRun=1, EnableCoordS0ix=0, EnableDynamicDdrRpmh=0,
        EnableAossQmp=0, LockIntSteerNoPark=1
  2. Reboot and inspect telemetry:
       np05jctl status
  3. Enable native rails/S0ix/DDR step-by-step:
       np05jctl phase7 dryrun 0
       np05jctl phase7 ddr 1
       np05jctl phase7 s0ix 1

Emergency Rollback:
  Run ROLLBACK_TO_STUBPEP.cmd as Administrator to restore Np05jStubPep v5.2.0.0 + Np05jThermalPerf v5.3.0.0.
"""


def _lint_cmd_text(lbl: str, text: str) -> None:
    depth = 0
    for ln_no, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        if not s or s.lower().startswith("rem ") or s.startswith("::"):
            continue
        if s.lower().startswith(("echo ", "title ")):
            in_q, esc = False, False
            for ch in s:
                if esc:
                    esc = False
                    continue
                if ch == "^":
                    esc = True
                    continue
                if ch == '"':
                    in_q = not in_q
                    continue
                if not in_q:
                    assert ch not in "&|<>", f"Unescaped cmd metachar {ch!r} in {lbl}:{ln_no}: {s}"
                    if depth > 0:
                        assert ch != ")", f"Unescaped ')' inside block in {lbl}:{ln_no}: {s}"
        if s.startswith(")"):
            depth = max(0, depth - 1)
        if s.endswith("(") and not s.lower().startswith("echo "):
            depth += 1


def _verify_ossl(ca_crt: Path, path: Path) -> None:
    cp = subprocess.run(
        ["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(path)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "Jan  1 00:00:00 2024 GMT" in cp.stdout and "Signature verification: ok" in cp.stdout, (
        f"Signature verify failed on {path}:\n{cp.stdout}"
    )


def main() -> None:
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)

    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"

    # 1. Certs
    certs_dst = WORK / "certs"
    certs_dst.mkdir()
    shutil.copy2(ca_crt, certs_dst / "np05j_testsign.crt")
    shutil.copy2(leaf_crt, certs_dst / "np05j_leaf.crt")

    # 2. Active Cutover Drivers (STRICTLY 3 files each from clean staging)
    drv_specs = [
        ("qcpep8750", STAGING / "Stage1_Np05jNativePep/qcpep8750"),
        ("Np05jUnifiedThermalGov", STAGING / "Stage2_CoreBusGpioUsbCThermal/Np05jUnifiedThermalGov"),
        ("Np05jChargeBypass", STAGING / "Stage4_SubsysPilAudioPower/Np05jChargeBypass"),
    ]
    for name, src_dir in drv_specs:
        dst_dir = WORK / "drivers" / name
        dst_dir.mkdir(parents=True)
        for fn in (f"{name}.sys", f"{name}.inf", f"{name}.cat"):
            sp = src_dir / fn
            assert sp.is_file(), f"Missing staged driver file: {sp}"
            shutil.copy2(sp, dst_dir / fn)
        _verify_ossl(ca_crt, dst_dir / f"{name}.sys")
        _verify_ossl(ca_crt, dst_dir / f"{name}.cat")

    # 3. Signed Rollback v5 Packages (strictly in rollback/, NEVER in drivers/)
    for rb_name in ("Np05jStubPep", "Np05jThermalPerf"):
        src_rb = RB_DIR / rb_name
        dst_rb = WORK / "rollback" / rb_name
        dst_rb.mkdir(parents=True)
        for fn in (f"{rb_name}.sys", f"{rb_name}.inf", f"{rb_name}.cat"):
            sp = src_rb / fn
            assert sp.is_file(), f"Missing rollback file: {sp}"
            shutil.copy2(sp, dst_rb / fn)
        _verify_ossl(ca_crt, dst_rb / f"{rb_name}.sys")
        _verify_ossl(ca_crt, dst_rb / f"{rb_name}.cat")

    # 4. ControlCenter v2.13 / v2.12 + Scripts
    cc_dst = WORK / "ControlCenter"
    cc_dst.mkdir()
    assert b"np05jctl v2.14" in (CC_DIR / "np05jctl.exe").read_bytes(), "np05jctl.exe is not v2.14!"
    assert b"NP05J_DAEMON_PROBE_OK v2.12" in (CC_DIR / "Np05jHwDaemon.exe").read_bytes(), "Np05jHwDaemon.exe is not v2.12!"
    for fn in (
        "np05jctl.exe",
        "Np05jHwDaemon.exe",
        "Apply_NP05J_Power_Thermal_SleepWake.ps1",
        "Diagnose_NP05J_Power_Thermal_Sleep.ps1",
        "Apply_NP05J_Restart_Fix.ps1",
        "Diagnose_NP05J_Restart_Hang.ps1",
    ):
        sp = CC_DIR / fn
        assert sp.is_file(), f"Missing ControlCenter file: {sp}"
        shutil.copy2(sp, cc_dst / fn)
    _verify_ossl(ca_crt, cc_dst / "np05jctl.exe")
    _verify_ossl(ca_crt, cc_dst / "Np05jHwDaemon.exe")

    # 5. Scripts & README
    assert "powershell" not in INSTALL_OFFLINE_CMD.lower(), "INSTALL_OFFLINE.cmd must be pure CMD (zero PowerShell)!"
    loads = len(re.findall(r"(?im)^\s*reg\s+load\s+HKLM\\NP05J_CUT\b", INSTALL_OFFLINE_CMD))
    unloads = len(re.findall(r"(?im)^\s*reg\s+unload\s+HKLM\\NP05J_CUT\b", INSTALL_OFFLINE_CMD))
    assert loads == 1 and unloads >= loads, f"Unbalanced reg load/unload: {loads} vs {unloads}"

    for fname, body in (
        ("INSTALL_LIVE.cmd", INSTALL_LIVE_CMD),
        ("INSTALL_OFFLINE.cmd", INSTALL_OFFLINE_CMD),
        ("ROLLBACK_TO_STUBPEP.cmd", ROLLBACK_CMD),
    ):
        _lint_cmd_text(fname, body)
        (WORK / fname).write_bytes(body.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii"))

    (WORK / "README_CUTOVER_v6.txt").write_bytes(
        README_TXT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
    )

    # 6. Build atomic zip
    tmp_zip = OUT_ZIP.with_suffix(".zip.tmp")
    if tmp_zip.exists():
        tmp_zip.unlink()
    with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rt, _, files in os.walk(WORK):
            for fn in sorted(files):
                fp = Path(rt) / fn
                zf.write(fp, fp.relative_to(WORK).as_posix())
    with zipfile.ZipFile(tmp_zip, "r") as zf:
        assert zf.testzip() is None, "Corrupt zip member in Cutover bundle!"
        members = zf.namelist()
    tmp_zip.replace(OUT_ZIP)

    sz = OUT_ZIP.stat().st_size
    sha = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    print(f"[PASS] Built {OUT_ZIP.name}: {sz:,} B ({sz / 1024:.1f} KiB), {len(members)} members")
    print(f"       SHA256: {sha}")


if __name__ == "__main__":
    main()
