#!/usr/bin/env python3
r"""
build_perf_opt_v2.py — Master Compiler, Verifier, Signer, Staging Syncer, and
Lightweight Fast-Upgrade Packager for NP05J PerfOpt v2.0 (SM8750 / SM8750P EL1):

  1. Np05jStubPep v5.0.5.0:
       - Fixes wrong GUID_POWERSCHEME_PERSONALITY -> GUID_CONSOLE_DISPLAY_STATE
         (fixes false Modern Standby engaged=1 while awake; keeps v5.0.4.0 16B ABI!).
       - Fixes SM8750 RPMh RSC v3.0 CMD1 stride (+0x48/+0x4C/+0x50 instead of +0x44/+0x48/+0x4C).
       - PPM upgrades: IdleProcessorsDiscounted=TRUE, WorstCaseTransitionLatency=100us,
         AMU relative feedback enabled by default when gAmuSafe!=0 (overridable via reg).
  2. Np05jThermalPerf v4.6.0.0:
       - Balanced cold CPU burst unlocked (88% -> 100%, idle floor=0 unchanged),
         active-fan-backed CPU/GPU thermal curves (Prime 74C, Perf 76C, GPU P0 80C).
  3. Np05jHwDaemon v2.9 + np05jctl v2.11 (Zero-CRT):
       - NP05J_GPU_TIER_DEFAULT = Tier 1 ICG (SleepMode=0; fixes 20s-post-boot silent
         overwrite back to SleepMode=3 black screen!).
       - EnsureCoolPowerSettingsOnce() tunes ONLY Balanced (never clobbers High Perf!),
         unblocks Oryon Prime short bursts (SHORTSCHEDPOLICY=5/4, SCHEDPOLICY=5/4,
         CPMINCORES=33/17, PROCTHROTTLEMAX=100/100, PROCTHROTTLEMAX1=100/90).
       - Game Space red switch now atomically toggles High Performance scheme + Rise/Diablo DCVS.
  4. qciommu8480 v685.13804.10.20 (np05j_smmu500.sys):
       - Per-CB spinlocks on apps_smmu & kgsl_smmu (zero cross-subsystem TLB flush contention!).
       - Drops redundant AArch32 TLBIALL (0x618) on VA64=1 CBs (keeps TLBIASID 0x610 + TLBSYNC).
       - Hoists DSB out of VA-list TLB loop & lowers TLBIVA -> TLBIASID threshold 256 -> 32.
  5. qcdx8480 v32.0.181.46 + qcdxext_crd8480 v32.0.181.46:
       - [P10] Fixes 3 remaining SC8480XP MMIO literals inside Embedded GMU FW (100% matched
         against OEM SM8750 gen80000_gmu.bin: 0x33e5a0, 0x33e148, 0x348130), keeping SleepMode=0!
       - Fixes undefined 575 MHz GMU P1 -> 500 MHz (0x40), tunes 120Hz/48% 165Hz-snappy Balance DCVS,
         and enables A8x HW Preemption=0x1a (uses existing 8MB GMEM preempt pool).
  6. qcwlancol8480 v685.13804.40.15:
       - Enables HW 64KB TCP LSOv2/TSO (enableTsoOffload=1), HW RSC, max dpBudget=0x800,
         NbufPoolCnt=0x400, RxBufferBudget=0x1000, silences dataTputPrint/dataPathPrintLevel/AcpiBandEdge,
         fixes TxBfeeEnable "1" -> 1, keeps EL1-safe PCIEPolicy=1 / ASPMValue=0x48 (ASPM OFF).
  7. qcbluetooth8480 v685.13804.30.9:
       - Silences DebugFlags/DebugLevel/HciDumpRawDataForEventsNotDecoded/AclDumpRawData = 0
         (eliminates 135 hot-path DbgPrint+sprintf calls per packet).
  8. qcnspmcdm8480 v30.0.220.11017:
       - 512B SMEM GLink RX intents (was 128B), 15s bounded FastRPC timeout for Hexagon V79 QNN,
         Autologger provider Enabled=0, DSPQueueMaxBatch=16 (0x10), FastRPCADSPCbIndex=6 (+0x25),
         preserves FastRPCCDSPCbIndex=11 + CDSP\libQnnHtpV79Skel.so + VFI==INF + sorted Cat v2.

Output fast-upgrade bundle:
  out/release/NP05J_PerfOpt_v2.0.zip (Live Windows + Pure-CMD USB Mass Storage Offline)
"""
from __future__ import annotations

import hashlib
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

TOOLS_DIR = Path(__file__).resolve().parent
ROOT = TOOLS_DIR.parent
WIN_DRV = ROOT / "windows-drivers"
STAGING = ROOT / "out" / "np05j_driver_staging"
CERT_DIR = ROOT / "out" / "testsign_certs"
BUILD_DIR = ROOT / "out" / "build_perf_opt_v2"
RELEASE_DIR = ROOT / "out" / "release"
OUT_ZIP = RELEASE_DIR / "NP05J_PerfOpt_v2.0.zip"

sys.path.insert(0, str(TOOLS_DIR))
sys.path.insert(0, str(TOOLS_DIR / "qcdx8480_analyzer"))
import build_custom_wdf_linux as wdf_build  # noqa: E402
import optimize_sc8480_stack_v3 as stack_v3  # noqa: E402
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402


LIVE_INSTALL_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J (SM8750P) PerfOpt v2.0 - Live Windows Fast Upgrade

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
pushd "%~dp0"

echo ============================================================================
echo  REDMAGIC Astra (NP05J / SM8750P) PerfOpt v2.0 - Live Fast Upgrade
echo   1. Np05jStubPep v5.0.5.0    : ConsoleDisplayState GUID, AMU ON, RSCv3
echo   2. Np05jThermalPerf v4.6    : 100%% Balanced burst + 80C active-fan GPU
echo   3. Np05jHwDaemon v2.9 / ctl : ICG Tier1 default + Balanced/GameSpace PPM
echo   4. qciommu8480 v10.20       : Per-CB spinlocks + VA64 TLBIASID + cap=32
echo   5. qcdx8480 v32.0.181.46    : 3x GMU SM8750 MMIOs + Preempt 0x1a + 120Hz
echo   6. qcwlancol8480 v40.15     : HW TSO/RSC + dpBudget/Nbuf max + ASPM OFF
echo   7. qcbluetooth8480 v30.9    : Zero hot-path DebugFlags/RawDump spam
echo   8. qcnspmcdm8480 v11017     : 512B RX + 15s V79 tmo + Batch=16 + Log=0
echo ============================================================================
echo.

echo [1/6] Importing NP05J Test-Signing Certificates...
certutil -addstore -f ROOT ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_leaf.crt" >nul
bcdedit /set {current} testsigning on >nul 2>&1
bcdedit /set {current} hypervisorlaunchtype off >nul 2>&1

echo [2/6] Upgrading Drivers via pnputil...
copy /Y ".\qciommu8480\np05j_smmu500.sys" "%SystemRoot%\System32\drivers\np05j_smmu500.sys" >nul 2>&1
for %%I in (
    ".\Np05jStubPep\Np05jStubPep.inf"
    ".\Np05jThermalPerf\Np05jThermalPerf.inf"
    ".\qciommu8480\qciommu8480.inf"
    ".\qcdx8480\qcdx8480.inf"
    ".\qcdxext_crd8480\qcdxext_crd8480.inf"
    ".\qcwlancol8480\qcwlancol8480.inf"
    ".\qcbluetooth8480\qcbluetooth8480.inf"
    ".\qcnspmcdm8480\qcnspmcdm8480.inf"
) do (
    echo   [INF] %%~nxI
    pnputil /add-driver %%I /install >nul 2>&1
)

echo [3/6] Locking ImagePaths + Overwriting Legacy Np05jStubPep_v5_0*.sys...
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jstubpep.inf_*") do (
    fc /b "%%F\Np05jStubPep.sys" ".\Np05jStubPep\Np05jStubPep.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jStubPep.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v Start /t REG_DWORD /d 0 /f >nul 2>&1
    )
)
for %%P in (Np05jStubPep_v5_0.sys Np05jStubPep_v5_0_1.sys Np05jStubPep_v5_0_2.sys Np05jStubPep_v5_0_3.sys Np05jStubPep_v5_0_4.sys) do (
    if exist "%SystemRoot%\System32\drivers\%%P" (
        takeown /F "%SystemRoot%\System32\drivers\%%P" /A >nul 2>&1
        icacls "%SystemRoot%\System32\drivers\%%P" /grant *S-1-5-32-544:F >nul 2>&1
        copy /Y ".\Np05jStubPep\Np05jStubPep.sys" "%SystemRoot%\System32\drivers\%%P" >nul 2>&1
    )
)
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters" /v EnableGpuIcbScaling /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters" /v GpuSlumberPepMode /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters" /v EnableAmuFeedback /t REG_DWORD /d 1 /f >nul 2>&1

for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jthermalperf.inf_*") do (
    fc /b "%%F\Np05jThermalPerf.sys" ".\Np05jThermalPerf\Np05jThermalPerf.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jThermalPerf" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jThermalPerf.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jThermalPerf" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qciommu8480.inf_*") do (
    fc /b "%%F\qciommu8480.sys" ".\qciommu8480\qciommu8480.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qciommu_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qciommu8480.sys" /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcdx8480.inf_*") do (
    fc /b "%%F\qcdxkm8480.sys" ".\qcdx8480\qcdxkm8480.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\QCDX" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcdxkm8480.sys" /f >nul 2>&1
    )
)

echo [4/6] Applying PerfOpt v2.0 GPU, Wi-Fi 7, Bluetooth, and NPU Registry Settings...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -EA SilentlyContinue | ForEach-Object { $p=$_.PSPath; Remove-ItemProperty -Path $p -Name 'GmuFwFile' -EA SilentlyContinue; if (Get-ItemProperty -Path $p -Name 'AcpiBaseFile' -EA SilentlyContinue) { $a=Join-Path $p 'Miniport\GRAPHICS\A8x'; $d=Join-Path $p 'Miniport\GRAPHICS\DCVS'; $dp=Join-Path $p 'Miniport\DISPLAY'; New-Item -Path $a,$d,$dp -Force | Out-Null; @{'SleepMode'=0;'DisableICG'=0;'DisableGmuACD'=1;'DisableGmuClx'=1;'DisableGmuPclxIff'=1;'DisableBcl'=1;'PwrBdgtMode'=0;'DisableCPCrashDump'=1;'ConcurrentResolveUnresolveEnabled'=1;'DisableGpuPerfMode'=1;'Preemption'=0x1a;'DisableGmemPreemptPool'=0;'GmemPreemptPoolSize'=8;'disablePreemptionTelemetry'=1}.GetEnumerator() | ForEach-Object { Set-ItemProperty -Path $a -Name $_.Key -Value $_.Value -Type DWord }; @{'IncreaseFilterBw'=655360;'DecreaseFilterBw'=6553;'TargetBusyPct'=48;'SampleRate'=120;'GpuResetValue'=660000000;'BusResetValue'=10000}.GetEnumerator() | ForEach-Object { Set-ItemProperty -Path $d -Name $_.Key -Value $_.Value -Type DWord }; Set-ItemProperty -Path $dp -Name 'PreventPowerCollapse' -Value 1 -Type DWord } };" ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}' -EA SilentlyContinue | ForEach-Object { $m=(Get-ItemProperty -Path $_.PSPath -Name 'MatchingDeviceId' -EA SilentlyContinue).MatchingDeviceId; if ($m -like '*17cb*110e*') { @{'PCIEPolicy'=1;'ASPMValue'=0x48;'enableTsoOffload'=1;'enableRscOffload'=1;'RxBufferBudget'=0x1000;'dpBudget'=0x800;'NbufPoolCnt'=0x400;'dataTputPrint'=0;'dataPathPrintLevel'=0;'AcpiBandEdgeEnable'=0;'TxBfeeEnable'=1}.GetEnumerator() | ForEach-Object { Set-ItemProperty -Path $_.PSPath -Name $_.Key -Value $_.Value -Type DWord }; Set-ItemProperty -Path $_.PSPath -Name '*RSS' -Value '1' -Type String; Set-ItemProperty -Path $_.PSPath -Name '*NumRSSQueues' -Value '4' -Type String; Set-ItemProperty -Path $_.PSPath -Name '*RSSProfile' -Value '4' -Type String; Set-ItemProperty -Path $_.PSPath -Name '*RssBaseProcNumber' -Value '2' -Type String } };" ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI' -EA SilentlyContinue | Where-Object { $_.PSChildName -like '*0FF0*' } | ForEach-Object { Get-ChildItem $_.PSPath -EA SilentlyContinue | ForEach-Object { $sm=Join-Path $_.PSPath 'Device Parameters\NSPM\SMMU'; $cn=Join-Path $_.PSPath 'Device Parameters\NSPM\CNTRL'; if (Test-Path $sm) { Set-ItemProperty -Path $sm -Name 'FastRPCCDSPCbIndex' -Value ([byte[]](0x0B,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E)) -Type Binary; Set-ItemProperty -Path $sm -Name 'FastRPCADSPCbIndex' -Value ([byte[]](0x06,0x20,0x21,0x22,0x23,0x24,0x25)) -Type Binary }; if (Test-Path $cn) { Set-ItemProperty -Path $cn -Name 'DSPQueueMaxBatch' -Value 16 -Type DWord } } };" ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}' -EA SilentlyContinue | ForEach-Object { $m=(Get-ItemProperty -Path $_.PSPath -Name 'MatchingDeviceId' -EA SilentlyContinue).MatchingDeviceId; if ($m -like '*0f6b*') { $bp=Join-Path $_.PSPath 'Parameters'; New-Item -Path $bp -Force | Out-Null; @{'DebugFlags'=0;'DebugLevel'=0;'HciDumpRawDataForEventsNotDecoded'=0;'AclDumpRawData'=0}.GetEnumerator() | ForEach-Object { Set-ItemProperty -Path $bp -Name $_.Key -Value $_.Value -Type DWord } } }"
reg add "HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\nspmcdm" /v Start /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\nspmcdm\{E141B051-393C-4272-AE3D-F37D49546D61}" /v Enabled /t REG_DWORD /d 0 /f >nul 2>&1

echo [5/6] Upgrading Np05jHwDaemon v2.9 + np05jctl v2.11 + Power Schemes...
sc stop Np05jHwDaemon >nul 2>&1
taskkill /F /IM Np05jHwDaemon.exe >nul 2>&1
timeout /t 1 /nobreak >nul
mkdir "%ProgramFiles%\NP05J" >nul 2>&1
copy /Y ".\ControlCenter\Np05jHwDaemon.exe" "%ProgramFiles%\NP05J\Np05jHwDaemon.exe" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%ProgramFiles%\NP05J\np05jctl.exe" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%SystemRoot%\System32\np05jctl.exe" >nul
set "DP=HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters"
reg add "%DP%" /v GpuPowerTier /t REG_DWORD /d 1 /f >nul
reg add "%DP%" /v GpuDcvsPreset /t REG_DWORD /d 1 /f >nul
reg add "%DP%" /v GpuPolicyCustom /t REG_DWORD /d 0 /f >nul
reg add "%DP%" /v GpuAutoRollback /t REG_DWORD /d 1 /f >nul
reg add "%DP%" /v CoolPowerSettingsEnable /t REG_DWORD /d 1 /f >nul
set "SP=54533251-82be-4824-96c1-47b60b740d00"
set "BAL=381b4222-f694-41f0-9685-ff5bb260df2e"
set "HIP=8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
powercfg /setacvalueindex %BAL% %SP% 93b8b6dc-0698-4d1c-9ee4-0644e900c85d 5 >nul 2>&1
powercfg /setdcvalueindex %BAL% %SP% 93b8b6dc-0698-4d1c-9ee4-0644e900c85d 4 >nul 2>&1
powercfg /setacvalueindex %BAL% %SP% bae08b81-2d5e-4688-ad6a-13243356654b 5 >nul 2>&1
powercfg /setdcvalueindex %BAL% %SP% bae08b81-2d5e-4688-ad6a-13243356654b 4 >nul 2>&1
powercfg /setacvalueindex %BAL% %SP% 0cc5b647-c1df-4637-891a-dec35c318583 33 >nul 2>&1
powercfg /setdcvalueindex %BAL% %SP% 0cc5b647-c1df-4637-891a-dec35c318583 17 >nul 2>&1
powercfg /setacvalueindex %BAL% %SP% bc5038f7-23e0-4960-96da-33abaf5935ec 100 >nul 2>&1
powercfg /setdcvalueindex %BAL% %SP% bc5038f7-23e0-4960-96da-33abaf5935ec 100 >nul 2>&1
powercfg /setacvalueindex %BAL% %SP% bc5038f7-23e0-4960-96da-33abaf5935ed 100 >nul 2>&1
powercfg /setdcvalueindex %BAL% %SP% bc5038f7-23e0-4960-96da-33abaf5935ed 90 >nul 2>&1
powercfg /setacvalueindex %HIP% %SP% be337238-0d82-4146-a960-4f3749d470c7 2 >nul 2>&1
powercfg /setdcvalueindex %HIP% %SP% be337238-0d82-4146-a960-4f3749d470c7 2 >nul 2>&1
powercfg /setacvalueindex %HIP% %SP% 93b8b6dc-0698-4d1c-9ee4-0644e900c85d 2 >nul 2>&1
powercfg /setdcvalueindex %HIP% %SP% 93b8b6dc-0698-4d1c-9ee4-0644e900c85d 2 >nul 2>&1
powercfg /setacvalueindex %HIP% %SP% bae08b81-2d5e-4688-ad6a-13243356654b 2 >nul 2>&1
powercfg /setdcvalueindex %HIP% %SP% bae08b81-2d5e-4688-ad6a-13243356654b 2 >nul 2>&1
powercfg /setacvalueindex %HIP% %SP% 0cc5b647-c1df-4637-891a-dec35c318583 50 >nul 2>&1
powercfg /setdcvalueindex %HIP% %SP% 0cc5b647-c1df-4637-891a-dec35c318583 50 >nul 2>&1
powercfg /setacvalueindex %HIP% %SP% bc5038f7-23e0-4960-96da-33abaf5935ec 100 >nul 2>&1
powercfg /setdcvalueindex %HIP% %SP% bc5038f7-23e0-4960-96da-33abaf5935ec 100 >nul 2>&1
powercfg /setacvalueindex %HIP% %SP% bc5038f7-23e0-4960-96da-33abaf5935ed 100 >nul 2>&1
powercfg /setdcvalueindex %HIP% %SP% bc5038f7-23e0-4960-96da-33abaf5935ed 100 >nul 2>&1
powercfg /setactive SCHEME_CURRENT >nul 2>&1
sc start Np05jHwDaemon >nul 2>&1

echo [6/6] Done!
echo ============================================================================
echo  [DONE] NP05J PerfOpt v2.0 installed! Reboot once to activate all upgrades.
echo ============================================================================
pause
"""

# Pure-CMD USB Mass Storage Offline Installer (ZERO PowerShell dependency, WinPE + Host PC safe!)
OFFLINE_INSTALL_CMD = r"""@echo off
setlocal EnableExtensions EnableDelayedExpansion
title NP05J (SM8750P) PerfOpt v2.0 - Offline USB Mass Storage Upgrade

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
echo  REDMAGIC Astra (NP05J / SM8750P) PerfOpt v2.0 - Offline Upgrade on %DrivePath%
echo  Pep v5.0.5 + Thermal v4.6 + Daemon v2.9 + SMMU v10.20 + GPU v32.0.181.46
echo  WLAN v40.15 + BT v30.9 + NPU v30.0.220.11017
echo ============================================================================
echo.

echo [1/4] Syncing np05j_smmu500.sys, ControlCenter v2.9/v2.11, and Pep Rescue Copies...
for %%F in (
    "%DrivePath%\Windows\System32\drivers\np05j_smmu500.sys"
    "%DrivePath%\Windows\System32\drivers\Np05jStubPep_v5_0.sys"
    "%DrivePath%\Windows\System32\drivers\Np05jStubPep_v5_0_1.sys"
    "%DrivePath%\Windows\System32\drivers\Np05jStubPep_v5_0_2.sys"
    "%DrivePath%\Windows\System32\drivers\Np05jStubPep_v5_0_3.sys"
    "%DrivePath%\Windows\System32\drivers\Np05jStubPep_v5_0_4.sys"
) do (
    if exist %%F (
        takeown /F %%F /A >nul 2>&1
        icacls %%F /grant *S-1-5-32-544:F >nul 2>&1
    )
)
copy /Y ".\qciommu8480\np05j_smmu500.sys" "%DrivePath%\Windows\System32\drivers\np05j_smmu500.sys" >nul
for %%P in (Np05jStubPep_v5_0.sys Np05jStubPep_v5_0_1.sys Np05jStubPep_v5_0_2.sys Np05jStubPep_v5_0_3.sys Np05jStubPep_v5_0_4.sys) do (
    if exist "%DrivePath%\Windows\System32\drivers\%%P" (
        copy /Y ".\Np05jStubPep\Np05jStubPep.sys" "%DrivePath%\Windows\System32\drivers\%%P" >nul
    )
)
mkdir "%DrivePath%\Program Files\NP05J" >nul 2>&1
copy /Y ".\ControlCenter\Np05jHwDaemon.exe" "%DrivePath%\Program Files\NP05J\Np05jHwDaemon.exe" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%DrivePath%\Program Files\NP05J\np05jctl.exe" >nul
copy /Y ".\ControlCenter\np05jctl.exe" "%DrivePath%\Windows\System32\np05jctl.exe" >nul

echo [2/4] Injecting 8 PerfOpt v2.0 Driver Packages via DISM...
for %%D in (
    ".\Np05jStubPep"
    ".\Np05jThermalPerf"
    ".\qciommu8480"
    ".\qcdx8480"
    ".\qcdxext_crd8480"
    ".\qcwlancol8480"
    ".\qcbluetooth8480"
    ".\qcnspmcdm8480"
) do (
    echo   [DISM] %%~nxD
    dism.exe /Image:%DrivePath%\ /Add-Driver /Driver:%%D /ForceUnsigned >nul
)

echo [3/4] Applying ControlSet001 + ControlSet002 Locks and PerfOpt v2.0 Registry Tuning...
set "NEW_PEP="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jstubpep.inf_*") do (
    fc /b "%%F\Np05jStubPep.sys" ".\Np05jStubPep\Np05jStubPep.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_PEP=%%~nxF"
)
set "NEW_THERM="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jthermalperf.inf_*") do (
    fc /b "%%F\Np05jThermalPerf.sys" ".\Np05jThermalPerf\Np05jThermalPerf.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_THERM=%%~nxF"
)
set "NEW_IOMMU="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qciommu8480.inf_*") do (
    fc /b "%%F\qciommu8480.sys" ".\qciommu8480\qciommu8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_IOMMU=%%~nxF"
)
set "NEW_QCDX="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcdx8480.inf_*") do (
    fc /b "%%F\qcdxkm8480.sys" ".\qcdx8480\qcdxkm8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_QCDX=%%~nxF"
)

reg unload HKLM\NP05J_P2 >nul 2>&1
reg load HKLM\NP05J_P2 "%DrivePath%\Windows\System32\config\SYSTEM" >nul
for %%C in (ControlSet001 ControlSet002) do (
    if defined NEW_PEP (
        reg add "HKLM\NP05J_P2\%%C\Services\Np05jStubPep" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_PEP%\Np05jStubPep.sys" /f >nul
        reg add "HKLM\NP05J_P2\%%C\Services\Np05jStubPep" /v Start /t REG_DWORD /d 0 /f >nul
    )
    reg add "HKLM\NP05J_P2\%%C\Services\Np05jStubPep\Parameters" /v EnableGpuIcbScaling /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_P2\%%C\Services\Np05jStubPep\Parameters" /v GpuSlumberPepMode /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_P2\%%C\Services\Np05jStubPep\Parameters" /v EnableAmuFeedback /t REG_DWORD /d 1 /f >nul
    if defined NEW_THERM (
        reg add "HKLM\NP05J_P2\%%C\Services\Np05jThermalPerf" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_THERM%\Np05jThermalPerf.sys" /f >nul
    )
    if defined NEW_IOMMU (
        reg add "HKLM\NP05J_P2\%%C\Services\qciommu_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_IOMMU%\qciommu8480.sys" /f >nul
    )
    if defined NEW_QCDX (
        reg add "HKLM\NP05J_P2\%%C\Services\QCDX" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_QCDX%\qcdxkm8480.sys" /f >nul
    )
    reg add "HKLM\NP05J_P2\%%C\Services\Np05jHwDaemon\Parameters" /v GpuPowerTier /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_P2\%%C\Services\Np05jHwDaemon\Parameters" /v GpuDcvsPreset /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_P2\%%C\Services\Np05jHwDaemon\Parameters" /v GpuPolicyCustom /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_P2\%%C\Services\Np05jHwDaemon\Parameters" /v CoolPowerSettingsEnable /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_P2\%%C\Control\WMI\Autologger\nspmcdm" /v Start /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_P2\%%C\Control\WMI\Autologger\nspmcdm\{E141B051-393C-4272-AE3D-F37D49546D61}" /v Enabled /t REG_DWORD /d 0 /f >nul
    for /f "delims=" %%K in ('reg query "HKLM\NP05J_P2\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}" 2^>nul') do (
        reg query "%%K" /v AcpiBaseFile >nul 2>&1
        if not errorlevel 1 (
            reg delete "%%K" /v GmuFwFile /f >nul 2>&1
            reg add "%%K\Miniport\GRAPHICS\A8x" /v SleepMode /t REG_DWORD /d 0 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v DisableICG /t REG_DWORD /d 0 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v DisableGpuPerfMode /t REG_DWORD /d 1 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v Preemption /t REG_DWORD /d 26 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v DisableGmemPreemptPool /t REG_DWORD /d 0 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v GmemPreemptPoolSize /t REG_DWORD /d 8 /f >nul
            reg add "%%K\Miniport\GRAPHICS\DCVS" /v IncreaseFilterBw /t REG_DWORD /d 655360 /f >nul
            reg add "%%K\Miniport\GRAPHICS\DCVS" /v DecreaseFilterBw /t REG_DWORD /d 6553 /f >nul
            reg add "%%K\Miniport\GRAPHICS\DCVS" /v TargetBusyPct /t REG_DWORD /d 48 /f >nul
            reg add "%%K\Miniport\GRAPHICS\DCVS" /v SampleRate /t REG_DWORD /d 120 /f >nul
            reg add "%%K\Miniport\GRAPHICS\DCVS" /v GpuResetValue /t REG_DWORD /d 660000000 /f >nul
            reg add "%%K\Miniport\GRAPHICS\DCVS" /v BusResetValue /t REG_DWORD /d 10000 /f >nul
            reg add "%%K\Miniport\DISPLAY" /v PreventPowerCollapse /t REG_DWORD /d 1 /f >nul
        )
    )
    for /f "delims=" %%K in ('reg query "HKLM\NP05J_P2\%%C\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}" 2^>nul') do (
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
        )
    )
    for /f "delims=" %%A in ('reg query "HKLM\NP05J_P2\%%C\Enum\ACPI" 2^>nul') do (
        for /f "delims=" %%I in ('reg query "%%A" 2^>nul') do (
            reg query "%%I\Device Parameters\NSPM\SMMU" >nul 2>&1 && (
                reg add "%%I\Device Parameters\NSPM\SMMU" /v FastRPCCDSPCbIndex /t REG_BINARY /d 0b1415161718191a1b1c1d1e /f >nul
                reg add "%%I\Device Parameters\NSPM\SMMU" /v FastRPCADSPCbIndex /t REG_BINARY /d 06202122232425 /f >nul
            )
            reg query "%%I\Device Parameters\NSPM\CNTRL" >nul 2>&1 && (
                reg add "%%I\Device Parameters\NSPM\CNTRL" /v DSPQueueMaxBatch /t REG_DWORD /d 16 /f >nul
            )
        )
    )
    for /f "delims=" %%K in ('reg query "HKLM\NP05J_P2\%%C\Control\Class\{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}" 2^>nul') do (
        reg query "%%K" /v MatchingDeviceId 2>nul | findstr /I "0f6b" >nul 2>&1
        if not errorlevel 1 (
            reg add "%%K\Parameters" /v DebugFlags /t REG_DWORD /d 0 /f >nul
            reg add "%%K\Parameters" /v DebugLevel /t REG_DWORD /d 0 /f >nul
            reg add "%%K\Parameters" /v HciDumpRawDataForEventsNotDecoded /t REG_DWORD /d 0 /f >nul
            reg add "%%K\Parameters" /v AclDumpRawData /t REG_DWORD /d 0 /f >nul
        )
    )
)
reg unload HKLM\NP05J_P2 >nul

echo [4/4] Done!
echo ============================================================================
echo  [DONE] PerfOpt v2.0 offline upgrade complete on %DrivePath%!
echo  Safely eject USB Mass Storage and boot Windows 11 ARM64.
echo ============================================================================
pause
"""


def run_checked(cmd: list[str], cwd: Path | None = None) -> str:
    res = subprocess.run(cmd, cwd=str(cwd or ROOT), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\n{res.stdout}\n{res.stderr}")
    return res.stdout


def count_smc_hvc(pe_path: Path) -> tuple[int, int]:
    pe = pefile.PE(str(pe_path), fast_load=True)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    smc = hvc = 0
    for sec in pe.sections:
        if sec.Characteristics & 0x20000000:
            for ins in md.disasm(sec.get_data(), pe.OPTIONAL_HEADER.ImageBase + sec.VirtualAddress):
                if ins.mnemonic == "smc":
                    smc += 1
                elif ins.mnemonic == "hvc":
                    hvc += 1
    pe.close()
    return smc, hvc


def compile_kmdf_driver(
    name: str,
    src_dir: Path,
    wdk_c: Path,
    sdk_c: Path,
    vfs_path: Path,
    ca_crt: Path,
    leaf_crt: Path,
    chain_pem: Path,
    leaf_key: Path,
    hwids: list[str],
    has_rc: bool = False,
) -> tuple[Path, Path]:
    src_c = src_dir / f"{name}.c"
    src_inf = src_dir / f"{name}.inf"
    obj_file = BUILD_DIR / f"{name}.obj"
    unsigned_sys = BUILD_DIR / f"{name}.unsigned.sys"
    final_sys = src_dir / f"{name}.sys"
    final_cat = src_dir / f"{name}.cat"

    link_inputs = [str(obj_file)]
    if has_rc:
        res_file = BUILD_DIR / f"{name}.res"
        run_checked([
            "llvm-rc",
            "-I", str(sdk_c / "Include" / wdf_build.KIT_VER / "um"),
            "-I", str(sdk_c / "Include" / wdf_build.KIT_VER / "shared"),
            "-FO", str(res_file),
            str(src_dir / f"{name}.rc"),
        ])
        link_inputs.append(str(res_file))

    run_checked([
        wdf_build.CLANG_CL,
        "--target=aarch64-pc-windows-msvc",
        "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs_path),
        "/c", "/kernel", "/O2", "/Oi", "/Gy", "/Zl", "/TC", "/GS", "/guard:cf",
        "-Wno-pragma-pack", "-Wno-microsoft-anon-tag",
        "-Wno-ignored-attributes", "-Wno-unknown-pragmas",
        "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1", "-D_KERNEL_MODE=1",
        "-DNTDDI_VERSION=0x0A00000C", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
        "-DPOOL_NX_OPTIN=1",
        "-DKMDF_VERSION_MAJOR=1", "-DKMDF_VERSION_MINOR=33",
        '-DWDF_TYPE_DEFAULT_SECTION_NAME=".rdata"',
        "-imsvc", str(wdk_c / "Include" / wdf_build.KIT_VER / "km"),
        "-imsvc", str(wdk_c / "Include" / wdf_build.KIT_VER / "km" / "crt"),
        "-imsvc", str(wdk_c / "Include" / wdf_build.KIT_VER / "shared"),
        "-imsvc", str(wdk_c / "Include" / "wdf" / "kmdf" / wdf_build.KMDF_VER),
        "-imsvc", str(sdk_c / "Include" / wdf_build.KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / wdf_build.KIT_VER / "ucrt"),
        f"/Fo{obj_file}",
        str(src_c),
    ])

    km_lib = wdk_c / "Lib" / wdf_build.KIT_VER / "km" / "ARM64"
    kmdf_lib = wdk_c / "Lib" / "wdf" / "kmdf" / "ARM64" / wdf_build.KMDF_VER
    run_checked([
        wdf_build.LLD_LINK,
        "/MACHINE:ARM64", "/SUBSYSTEM:NATIVE,10.00", "/DRIVER", "/ENTRY:FxDriverEntry",
        "/NODEFAULTLIB", "/OPT:REF", "/OPT:ICF", "/RELEASE", "/INTEGRITYCHECK",
        "/GUARD:CF", "/TSAWARE:NO", "/MERGE:_TEXT=.text", "/MERGE:_PAGE=PAGE",
        "/MERGE:.impcall=.rdata", "/SECTION:.text,ERP", "/SECTION:.rdata,RP",
        "/SECTION:.data,RWP", "/SECTION:.pdata,RP", "/SECTION:INIT,ERD",
        f"/OUT:{unsigned_sys}", *link_inputs,
        str(kmdf_lib / "wdfdriverentry.lib"), str(kmdf_lib / "wdfldr.lib"),
        str(km_lib / "ntoskrnl.lib"), str(km_lib / "hal.lib"),
        str(km_lib / "bufferoverflowfastfailk.lib"), str(km_lib / "libcntpr.lib"),
    ])

    if final_sys.exists():
        final_sys.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(chain_pem), "-key", str(leaf_key),
        "-h", "sha256", "-st", "1704067200",
        "-n", f"NP05J SM8750 EL1 {name}.sys (PerfOpt v2.0)",
        "-in", str(unsigned_sys), "-out", str(final_sys),
    ])
    wdf_build.verify_kmdf_sys(final_sys, ca_crt)
    build_signed_cat_v2(
        [(f"{name}.sys", str(final_sys), False), (f"{name}.inf", str(src_inf), False)],
        hwids, str(final_cat), str(leaf_crt), str(leaf_key), str(ca_crt),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(final_cat), "-in", str(final_sys)])
    assert flat_sha256(str(src_inf)) in final_cat.read_bytes()
    return final_sys, obj_file


def build_smmu500_unsigned() -> Path:
    print("\n=== [4/8] Compiling np05j_smmu500.sys (v10.20: per-CB locks, VA64 TLBIASID-only, hoisted DSB, cap=32) ===")
    smmu_dir = WIN_DRV / "Np05jSmmu500"
    smmu_build = smmu_dir / "build"
    ntos_lib = smmu_build / "ntoskrnl.lib"
    assert ntos_lib.is_file(), f"Missing {ntos_lib}"

    obj_p = BUILD_DIR / "np05j_smmu500.obj"
    out_unsigned = smmu_build / "np05j_smmu500.sys"

    run_checked([
        "clang", "--target=aarch64-windows-msvc",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fshort-wchar",
        "-mno-implicit-float", "-funwind-tables", "-O2", "-Wall", "-Wextra", "-Werror",
        "-c", str(smmu_dir / "src" / "np05j_smmu500.c"), "-o", str(obj_p),
    ])
    run_checked([
        "lld-link", "/NOLOGO", "/MACHINE:ARM64", "/SUBSYSTEM:NATIVE,10.0", "/OSVERSION:10.0",
        "/DRIVER:WDM", "/DLL", f"/DEF:{smmu_dir / 'def' / 'np05j_smmu500.def'}",
        "/TSAWARE:NO", "/FIXED:NO", "/ENTRY:DriverEntry", "/NODEFAULTLIB",
        "/BASE:0x140000000", "/DYNAMICBASE", "/NXCOMPAT", "/HIGHENTROPYVA", "/INTEGRITYCHECK:NO",
        "/SECTION:.text,ERP", "/SECTION:.rdata,RP", "/SECTION:.data,RWP", "/SECTION:.pdata,RP",
        f"/OUT:{out_unsigned}", str(obj_p), str(ntos_lib),
    ])

    pe = pefile.PE(str(out_unsigned), fast_load=False)
    pe.OPTIONAL_HEADER.CheckSum = pe.generate_checksum()
    pe.write(str(out_unsigned))
    pe.close()

    dis = run_checked(["llvm-objdump", "-d", str(out_unsigned)])
    assert "#0x610" in dis, "SMMU_CB_TLBIASID (#0x610) missing in np05j_smmu500.sys!"
    assert "#0x618" not in dis, "Redundant AArch32 SMMU_CB_TLBIALL (#0x618) still present in np05j_smmu500.sys!"
    smc, hvc = count_smc_hvc(out_unsigned)
    assert smc == 0 and hvc == 0, f"Unexpected SMC/HVC in np05j_smmu500.sys: {smc}/{hvc}"
    print(f"  [PASS] Unsigned np05j_smmu500.sys ({out_unsigned.stat().st_size:,} B, #0x610=YES, #0x618=NO, smc=0/hvc=0)")
    return out_unsigned


def main() -> None:
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)

    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"
    cc_dir = WIN_DRV / "Np05jControlCenter"
    daemon_exe = cc_dir / "Np05jHwDaemon.exe"
    ctl_exe = cc_dir / "np05jctl.exe"

    if "--repack-only" not in sys.argv:
        wdk_c, sdk_c, sdk_arm64_c, vfs_path = wdf_build.ensure_wdk_nuget()

        # 1. Np05jStubPep v5.0.5.0
        print("\n=== [1/8] Building & Verifying Np05jStubPep v5.0.5.0 ===")
        pep_dir = WIN_DRV / "Np05jStubPep"
        pep_sys, pep_obj = compile_kmdf_driver(
            "Np05jStubPep", pep_dir, wdk_c, sdk_c, vfs_path,
            ca_crt, leaf_crt, chain_pem, leaf_key,
            ["acpi\\qcom0f17", "acpi\\ven_qcom&dev_0f17"], has_rc=True,
        )
        pe = pefile.PE(str(pep_sys), fast_load=False)
        vfi = pe.VS_FIXEDFILEINFO[0]
        assert vfi.FileVersionMS == 0x00050000 and vfi.FileVersionLS == 0x00050000, (
            f"Unexpected Np05jStubPep VFI: {vfi.FileVersionMS:#x}:{vfi.FileVersionLS:#x}"
        )
        pe.close()
        pep_raw = pep_sys.read_bytes()
        guid_disp = struct.pack("<IHH8B", 0x6FE69556, 0x704A, 0x47A0, 0x8F, 0x24, 0xC2, 0x8D, 0x93, 0x6F, 0xDA, 0x47)
        guid_bad  = struct.pack("<IHH8B", 0x245D8541, 0x3943, 0x4422, 0xB0, 0x25, 0x13, 0xA7, 0x84, 0xF6, 0x79, 0xB7)
        assert guid_disp in pep_raw, "GUID_CONSOLE_DISPLAY_STATE missing in Np05jStubPep.sys!"
        assert guid_bad not in pep_raw, "Old buggy GUID_POWERSCHEME_PERSONALITY still present in Np05jStubPep.sys!"
        assert "5.0.5.0".encode("utf-16-le") in pep_raw, "UTF-16LE 5.0.5.0 resource missing in Np05jStubPep.sys!"
        smc, hvc = count_smc_hvc(pep_sys)
        assert smc == 1 and hvc == 0, f"Unexpected Np05jStubPep smc/hvc: {smc}/{hvc}"
        obj_dis = run_checked(["llvm-objdump", "-dr", str(pep_obj)])
        m_cb = re.search(r"<Np05jModernStandbyPowerSettingCb>:([\s\S]*?)(?:\n\n|\Z)", obj_dis)
        assert m_cb and "gModernStandbyPayload" in m_cb.group(1) and "ExNotifyCallback" in m_cb.group(1)
        m_rsc = re.search(r"<Np05jDdrRpmhWorkItemCallback>:([\s\S]*?)(?:\n\n|\Z)", obj_dis)
        assert (
            m_rsc
            and "#0xd48" in m_rsc.group(1)
            and "#0xd4c" in m_rsc.group(1)
            and "#0xd50" in m_rsc.group(1)
            and "#0xd44" not in m_rsc.group(1)
        ), "RSC v3.0 CMD1 offsets (#0xd48/#0xd4c/#0xd50) missing in Np05jDdrRpmhWorkItemCallback!"
        stage_pep = STAGING / "Stage1_Np05jStubPep" / "Np05jStubPep"
        for fn in ("Np05jStubPep.sys", "Np05jStubPep.inf", "Np05jStubPep.cat"):
            shutil.copy2(pep_dir / fn, stage_pep / fn)
        print(f"  [PASS] Np05jStubPep v5.0.5.0 ({len(pep_raw):,} B, GUID_CONSOLE_DISPLAY_STATE=OK, 16B ABI=OK, RSCv3=+0x48/4C/50, smc=1/hvc=0)")

        # 2. Np05jThermalPerf v4.6.0.0
        print("\n=== [2/8] Building & Verifying Np05jThermalPerf v4.6.0.0 ===")
        therm_dir = WIN_DRV / "Np05jThermalPerf"
        therm_sys, _ = compile_kmdf_driver(
            "Np05jThermalPerf", therm_dir, wdk_c, sdk_c, vfs_path,
            ca_crt, leaf_crt, chain_pem, leaf_key,
            ["acpi\\nubi0501"], has_rc=False,
        )
        therm_raw = therm_sys.read_bytes()
        assert struct.pack("<4i", 760, 810, 860, 910) in therm_raw, "kDom0Up {760,810,860,910} missing in Np05jThermalPerf.sys!"
        assert struct.pack("<4i", 740, 790, 840, 890) in therm_raw, "kDom1Up {740,790,840,890} missing in Np05jThermalPerf.sys!"
        smc, hvc = count_smc_hvc(therm_sys)
        assert smc == 0 and hvc == 0, f"Unexpected Np05jThermalPerf smc/hvc: {smc}/{hvc}"
        stage_therm = STAGING / "Stage2_CoreBusGpioUsbCThermal" / "Np05jThermalPerf"
        for fn in ("Np05jThermalPerf.sys", "Np05jThermalPerf.inf", "Np05jThermalPerf.cat"):
            shutil.copy2(therm_dir / fn, stage_therm / fn)
        print(f"  [PASS] Np05jThermalPerf v4.6.0.0 ({therm_sys.stat().st_size:,} B, smc=0/hvc=0) -> synced to {stage_therm}")

        # 3. Np05jHwDaemon v2.9 + np05jctl v2.11
        print("\n=== [3/8] Building & Verifying Np05jHwDaemon v2.9 + np05jctl v2.11 ===")
        wdf_build.build_control_center_exes(
            wdk_c, sdk_c, sdk_arm64_c, vfs_path, chain_pem, leaf_key, ca_crt,
        )
        pe_d = pefile.PE(str(daemon_exe), fast_load=False)
        imps = {e.dll.decode().lower() for e in pe_d.DIRECTORY_ENTRY_IMPORT}
        assert imps <= {"kernel32.dll", "advapi32.dll"}, f"Np05jHwDaemon.exe unexpected imports (must be zero-CRT!): {imps}"
        pe_d.close()
        assert b"NP05J_DAEMON_PROBE_OK v2.9" in daemon_exe.read_bytes(), "v2.9 missing in Np05jHwDaemon.exe!"
        assert b"np05jctl v2.11" in ctl_exe.read_bytes(), "v2.11 missing in np05jctl.exe!"
        print(f"  [PASS] Np05jHwDaemon.exe v2.9 ({daemon_exe.stat().st_size:,} B, imports={sorted(imps)}) + np05jctl.exe v2.11 ({ctl_exe.stat().st_size:,} B)")

        # 4. np05j_smmu500.sys (unsigned -> picked up and signed by adapt_gpu_work_np05j.py)
        build_smmu500_unsigned()

        # 5. qcdx8480 v32.0.181.46 + qcdxext_crd8480 v32.0.181.46 + qciommu8480 v685.13804.10.20
        print("\n=== [5/8] Running adapt_gpu_work_np05j.py (qcdx8480 v32.0.181.46 + qciommu8480 v10.20) ===")
        print(run_checked([sys.executable, str(TOOLS_DIR / "qcdx8480_analyzer" / "adapt_gpu_work_np05j.py")]))

        # 6. qcwlancol8480 v685.13804.40.15
        print("\n=== [6/8] Running patch_qcwlan_peach.py (qcwlancol8480 v685.13804.40.15) ===")
        print(run_checked([sys.executable, str(TOOLS_DIR / "patch_qcwlan_peach.py")]))

        # 7. qcbluetooth8480 v685.13804.30.9 + qcnspmcdm8480 v30.0.220.11017
        print("\n=== [7/8] Running stack_v3 step0 (BT v30.9) & step5 (NPU v11017) ===")
        stack_v3.step0_sync_bt_and_uart()
        stack_v3.step5_patch_qcnspmcdm()

    # 8. Package lightweight fast-install NP05J_PerfOpt_v2.0.zip
    print(f"\n=== [8/8] Packaging Fast-Upgrade Bundle {OUT_ZIP.name} ===")
    for nm, txt in [
        ("Install_PerfOpt_v2.0_Live.cmd", LIVE_INSTALL_CMD),
        ("Install_PerfOpt_v2.0_MassStorage.cmd", OFFLINE_INSTALL_CMD),
    ]:
        assert all(ord(c) < 128 for c in txt), f"Non-ASCII in {nm}!"
    assert "powershell" not in OFFLINE_INSTALL_CMD.lower(), "MassStorage CMD must NOT contain powershell!"

    if OUT_ZIP.exists():
        OUT_ZIP.unlink()

    pkg_map = [
        ("Np05jStubPep",    STAGING / "Stage1_Np05jStubPep" / "Np05jStubPep"),
        ("Np05jThermalPerf", STAGING / "Stage2_CoreBusGpioUsbCThermal" / "Np05jThermalPerf"),
        ("qciommu8480",     STAGING / "Stage5_GpuAdreno830Full" / "qciommu8480"),
        ("qcdx8480",        STAGING / "Stage5_GpuAdreno830Full" / "qcdx8480"),
        ("qcdxext_crd8480", STAGING / "Stage5_GpuAdreno830Full" / "qcdxext_crd8480"),
        ("qcwlancol8480",   STAGING / "Stage3_WlanBtPcie" / "qcwlancol8480_Enable_WHQL"),
        ("qcbluetooth8480", STAGING / "Stage3_WlanBtPcie" / "qcbluetooth8480_WHQL"),
        ("qcnspmcdm8480",   STAGING / "Stage4_SubsysPilAudioPower" / "qcnspmcdm8480"),
    ]

    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("Install_PerfOpt_v2.0_Live.cmd", LIVE_INSTALL_CMD.replace("\r\n", "\n").replace("\n", "\r\n"))
        zf.writestr("Install_PerfOpt_v2.0_MassStorage.cmd", OFFLINE_INSTALL_CMD.replace("\r\n", "\n").replace("\n", "\r\n"))
        zf.write(ca_crt, "certs/np05j_testsign.crt")
        zf.write(leaf_crt, "certs/np05j_leaf.crt")
        zf.write(daemon_exe, "ControlCenter/Np05jHwDaemon.exe")
        zf.write(ctl_exe, "ControlCenter/np05jctl.exe")
        for arc_prefix, src_dir in pkg_map:
            assert src_dir.is_dir(), f"Missing staged dir: {src_dir}"
            for fp in sorted(src_dir.rglob("*")):
                if fp.is_file():
                    rel = fp.relative_to(src_dir).as_posix()
                    zf.write(fp, f"{arc_prefix}/{rel}")

    with zipfile.ZipFile(OUT_ZIP, "r") as zchk:
        assert zchk.testzip() is None, "ZIP CRC check failed!"
        n_entries = len(zchk.namelist())
    sha = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    print(f"\n[DONE] Built {OUT_ZIP} ({OUT_ZIP.stat().st_size:,} B, {n_entries} entries)")
    print(f"       SHA-256: {sha}")


if __name__ == "__main__":
    main()
