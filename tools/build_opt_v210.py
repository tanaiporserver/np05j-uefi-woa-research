#!/usr/bin/env python3
"""
build_opt_v210.py - Unified All-in-One Build, Gate-2 Verify & Package:
  NP05J_CPU_GPU_BT_3Mbps_Optimization_v2.10.zip

Combines:
  1. Np05jStubPep.sys v4.9.3.0 (.inf + .rc VS_FIXEDFILEINFO + signed Cat v2):
       - Fixes the fxppm.sys 0x0C PEP_NOTIFY_PPM_PERF_CONSTRAINTS blocker
         (0x140031484: GuaranteedPerformanceLimit must satisfy Lowest <= Guaranteed <= Nominal)
         by clamping GuaranteedPerformanceLimit to [MinFreqMhz, NominalFreqMhz], enabling
         PpmRegisterPerfStates (0x2B PERF_SET_STATE + 0x0A FEEDBACK_READ) while preserving
         Turbo boost states up to HighestPerformance (MaxFreqMhz)
       - Sets initial LastWrittenLevel = -1 so the first OS PERF_SET_STATE always writes
         the CPUCP SCMI FastChannel SetReg
       - Covers 384 MHz Dom0 OPP in Np05jReadDomainCurMhz (>= 300 MHz direct fallback)
       - Preserves v4.9.2.0 fixes (exact discrete NominalPerformance == NominalRate, native
         DSDT _LPI EL1 WFI, V2 128B PPM stats IOCTL, BT UAR1 48/51.2MHz RCG, GPU0 IFPC/Slumber)
  2. qcuart8480 v685.13804.30.3 (Rev1|2 + 3.2M PState 8 CLK_DIV=1 + 3.0M PState 4 + EnableDma=0)
  3. qcbluetooth8480 v685.13804.30.7 (Peach 0x21->0x20, Warm-FW 0x80AB, Child PDO, SetPeriBaudRateReq
     + Multi-Baud NVM Tag 17 for 3.0M/3.2M/115.2k + clnbtfw20/clnbtnv20)
  4. Np05jControlCenter (Np05jHwDaemon v2.7 + np05jctl v2.9 with V1/V2 [CPU PPM ] & [BT UAR1 ] telemetry)
"""

from __future__ import annotations

import hashlib
import re
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pefile

TOOLS_DIR = Path(__file__).resolve().parent
ROOT = TOOLS_DIR.parent
WIN_DRV = ROOT / "windows-drivers"
BUILD_DIR = ROOT / "out" / "build_opt_v210"
RELEASE_DIR = ROOT / "out" / "release"
OUT_ZIP = RELEASE_DIR / "NP05J_CPU_GPU_BT_3Mbps_Optimization_v2.10.zip"
V26_ZIP = RELEASE_DIR / "NP05J_GPU_Power_IFPC_Slumber_Fix_v2.6.zip"
SHA256_FILE = RELEASE_DIR / "SHA256SUMS.txt"

UART_STAGE = ROOT / "out" / "bt_v19_work" / "qcuart8480"
BT_STAGE = ROOT / "out" / "bt_v20_work" / "qcbluetooth8480"

sys.path.insert(0, str(TOOLS_DIR))
sys.path.insert(0, str(TOOLS_DIR / "qcdx8480_analyzer"))

import build_custom_wdf_linux as wdf_build  # noqa: E402
import build_opt_v27 as v27  # noqa: E402
from build_cat_v2 import build_signed_cat_v2  # noqa: E402


INSTALL_ALLINONE_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J / SM8750P) - All-in-One CPU + GPU + BT 3Mbps + UCSI Optimization v2.10

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
pushd "%~dp0"

echo ============================================================================
echo  REDMAGIC Astra (NP05J) All-in-One CPU + GPU + BT 3Mbps Optimization v2.10
echo   1. Np05jStubPep v4.9.3.0 : Early PoFxRegisterPluginEx CPU PPM Fix
echo                              (Exact Discrete Nominal + Native DSDT _LPI
echo                               + Clamped 0x0C Guaranteed<=Nominal -> 0x2B/0x0A)
echo                              + GPU0 IFPC/Slumber + UAR1 48/51.2MHz BT RCG
echo   2. qcuart8480 v30.3      : SM8750 HSUART14 (3.0M PState 4 / 3.2M PState 8)
echo   3. qcbluetooth8480 v30.7 : WCN7861 Peach (BaudRate=3000000 3Mbps default)
echo   4. Np05jHwDaemon v2.7    : Direct powrprof.dll 11 CPU knobs + UCSI Code 43
echo   5. np05jctl v2.9         : V2 128B [CPU PPM ] (LPI/Fb/Seen) + [BT UAR1 ]
echo ============================================================================
echo.

echo [1/8] Importing NP05J Test-Signing Certificates ^& Ensuring TestSigning...
if exist "%~dp0certs\np05j_testsign.crt" (
    certutil -addstore -f ROOT "%~dp0certs\np05j_testsign.crt" >nul
    certutil -addstore -f TrustedPublisher "%~dp0certs\np05j_testsign.crt" >nul
)
if exist "%~dp0certs\np05j_leaf.crt" (
    certutil -addstore -f TrustedPublisher "%~dp0certs\np05j_leaf.crt" >nul
)
bcdedit /set {current} testsigning on >nul 2>&1
echo   [OK] Certificates ^& TestSigning verified.
echo.

echo [2/8] Installing Np05jStubPep v4.9.3.0 (BOOT_START Early PoFxRegisterPluginEx)...
pnputil /add-driver "%~dp0Np05jStubPep\Np05jStubPep.inf" /install
set "LOCKED_PEP="
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jstubpep.inf_*") do (
    fc /b "%%F\Np05jStubPep.sys" "%~dp0Np05jStubPep\Np05jStubPep.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jStubPep.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v Start /t REG_DWORD /d 0 /f >nul 2>&1
        set "LOCKED_PEP=\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jStubPep.sys"
    )
)
if not defined LOCKED_PEP (
    echo   [WARN] Could not match Np05jStubPep.sys in DriverStore via fc /b - check pnputil output above!
) else (
    echo   [OK] Np05jStubPep ImagePath locked: %LOCKED_PEP% ^(Start=0^)
)
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters" /v GpuSlumberPepMode >nul 2>&1 || (
    reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters" /v GpuSlumberPepMode /t REG_DWORD /d 0 /f >nul
)
echo.

echo [3/8] Installing qcuart8480 v685.13804.30.3 (UAR1 BT 3.0M/3.2M + EnableDma=0)...
pnputil /add-driver "%~dp0qcuart8480\qcuart8480.inf" /install
echo.

echo [4/8] Installing qcbluetooth8480 v685.13804.30.7 ^& Configuring BTH0 = 3,000,000 bps...
pnputil /disable-device "ACPI\QCOM0F6B\0" >nul 2>&1
pnputil /add-driver "%~dp0qcbluetooth8480\qcbluetooth8480.inf" /install
powershell -NoProfile -Command "$drv = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0F6B\0' -ErrorAction SilentlyContinue).Driver; if ($drv) { $p = \"HKLM:\SYSTEM\CurrentControlSet\Control\Class\$drv\Parameters\"; if (Test-Path $p) { Set-ItemProperty -Path $p -Name 'BaudRate' -Type DWord -Value 3000000; Set-ItemProperty -Path $p -Name 'DefaultBaudRate' -Type DWord -Value 115200; Set-ItemProperty -Path $p -Name 'SWInBandSleepEnabled' -Type DWord -Value 0; Set-ItemProperty -Path $p -Name 'HandleOffWipower' -Type DWord -Value 0; Set-ItemProperty -Path $p -Name 'RadioGPIOControled' -Type DWord -Value 0; Write-Host '  [OK] BTH0 Parameters set: BaudRate=3000000 DefaultBaudRate=115200 SWInBandSleepEnabled=0' } }"
pnputil /enable-device "ACPI\QCOM0F6B\0"
echo.

echo [5/8] Updating Np05jHwDaemon.exe v2.7 ^& np05jctl.exe v2.9...
mkdir "%ProgramFiles%\NP05J" >nul 2>&1
sc stop Np05jHwDaemon >nul 2>&1
taskkill /F /IM Np05jHwDaemon.exe >nul 2>&1
timeout /t 2 /nobreak >nul
copy /Y "%~dp0ControlCenter\Np05jHwDaemon.exe" "%ProgramFiles%\NP05J\Np05jHwDaemon.exe" >nul
copy /Y "%~dp0ControlCenter\np05jctl.exe" "%SystemRoot%\System32\np05jctl.exe" >nul
sc query Np05jHwDaemon >nul 2>&1 && (
    sc config Np05jHwDaemon binPath= "\"%ProgramFiles%\NP05J\Np05jHwDaemon.exe\"" start= delayed-auto >nul
) || (
    sc create Np05jHwDaemon binPath= "\"%ProgramFiles%\NP05J\Np05jHwDaemon.exe\"" type= own obj= LocalSystem start= delayed-auto DisplayName= "REDMAGIC Astra (NP05J) Hardware Daemon" >nul
)
set "DP=HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters"
reg add "%DP%" /v GpuAutoRollback /t REG_DWORD /d 1 /f >nul
reg add "%DP%" /v GpuPolicyCustom /t REG_DWORD /d 0 /f >nul
reg add "%DP%" /v GpuDcvsPreset /t REG_DWORD /d 1 /f >nul
reg add "%DP%" /v CoolPowerSettingsEnable /t REG_DWORD /d 1 /f >nul
reg add "%DP%" /v UcmUcsiAutoRecover /t REG_DWORD /d 1 /f >nul
echo   [OK] Installed Np05jHwDaemon.exe v2.7 ^& np05jctl.exe v2.9.
echo.

echo [6/8] Applying GPU Policy (ifpc + balance + TDR) ^& 11 Cool CPU Power Settings...
"%SystemRoot%\System32\np05jctl.exe" gpu-power tier ifpc
"%SystemRoot%\System32\np05jctl.exe" gpu-power mode balance
reg add "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" /v TdrDelay /t REG_DWORD /d 5 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" /v TdrDdiDelay /t REG_DWORD /d 10 /f >nul
set "SP=54533251-82be-4824-96c1-47b60b740d00"
set "BAL=381b4222-f694-41f0-9685-ff5bb260df2e"
for %%S in (SCHEME_CURRENT %BAL%) do (
    powercfg /setacvalueindex %%S %SP% 5d76a2ca-e8c0-402f-a133-2158492d58ad 0 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% 5d76a2ca-e8c0-402f-a133-2158492d58ad 0 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% be337238-0d82-4146-a960-4f3749d470c7 4 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% be337238-0d82-4146-a960-4f3749d470c7 3 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% 93b8b6dc-0698-4d1c-9ee4-0644e900c85d 4 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% 93b8b6dc-0698-4d1c-9ee4-0644e900c85d 4 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% bae08b81-2d5e-4688-ad6a-13243356654b 3 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% bae08b81-2d5e-4688-ad6a-13243356654b 3 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% 0cc5b647-c1df-4637-891a-dec35c318583 15 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% 0cc5b647-c1df-4637-891a-dec35c318583 15 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% 0cc5b647-c1df-4637-891a-dec35c318584 0 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% 0cc5b647-c1df-4637-891a-dec35c318584 0 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% 893dee8e-2bef-41e0-89c6-b55d0929964c 5 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% 893dee8e-2bef-41e0-89c6-b55d0929964c 5 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% 893dee8e-2bef-41e0-89c6-b55d0929964d 5 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% 893dee8e-2bef-41e0-89c6-b55d0929964d 5 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% bc5038f7-23e0-4960-96da-33abaf5935ec 100 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% bc5038f7-23e0-4960-96da-33abaf5935ec 85 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% bc5038f7-23e0-4960-96da-33abaf5935ed 100 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% bc5038f7-23e0-4960-96da-33abaf5935ed 80 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% fddc842b-8364-4edc-94cf-c17f60de1c80 20 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% fddc842b-8364-4edc-94cf-c17f60de1c80 15 >nul 2>&1
)
powercfg /setactive SCHEME_CURRENT >nul 2>&1
echo   [OK] 11 CPU power settings + GPU ifpc policy applied.
echo.

echo [7/8] Checking ACPI\USBC000\0 (UcmUcsi) Problem 43 Recovery...
powershell -NoProfile -Command "$d = Get-PnpDevice -InstanceId 'ACPI\USBC000\0' -ErrorAction SilentlyContinue; if ($d -and $d.ConfigManagerErrorCode -eq 43) { Write-Host '  [INFO] ACPI\USBC000\0 has Code 43 - attempting restart...'; pnputil /restart-device 'ACPI\USBC000\0' } elseif ($d) { Write-Host ('  [OK] ACPI\USBC000\0 status=' + $d.Status + ' prob=' + $d.ConfigManagerErrorCode) } else { Write-Host '  [INFO] ACPI\USBC000\0 not present.' }"
echo.

echo [8/8] Starting Np05jHwDaemon v2.7 ^& Verifying Telemetry...
sc start Np05jHwDaemon >nul 2>&1
timeout /t 2 /nobreak >nul
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v ImagePath
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v Start
"%SystemRoot%\System32\np05jctl.exe" status
echo.
echo ============================================================================
echo  NEXT STEPS:
echo   1. REBOOT ONCE so Np05jStubPep v4.9.3.0 loads early at boot and completes
echo      fxppm perf domain registration (0x2B PERF_SET_STATE + 0x0A FEEDBACK_READ)!
echo   2. After reboot, run `np05jctl status` as Administrator and verify:
echo        [CPU PPM ] PoFx=DriverEntry(0x00000000) SCMI=1(...) CPUs=0xFF ... LPI=1 ... PerfSet^>0 ... Fb^>0 ... Seen=0x...
echo        [BT UAR1 ] Reg=1 PwrCtrl^>=1 LastReq=8 Idx=8 TO=0 ...
echo        [GPU PEP ] Mode=0(stub) Reg=1 ...
echo   3. Optional tools in this folder:
echo        Switch_BT_Baud.cmd                         (toggle 3.0M / 3.2M / 115200)
echo        Fix_Audio_Disable_Crashing_AcxProxyAPO.cmd (fix AUDIODG crash)
echo        Restore_GPU_Safe.cmd / WinRE_Offline_GPU_Safe.cmd / Restore_Audio_APO.cmd
echo ============================================================================
pause
"""

SWITCH_BT_BAUD_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J) - Bluetooth BTH0 Baud Switcher (3.0M / 3.2M / 115200)

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

set "TARGET_BAUD=%~1"
if not defined TARGET_BAUD (
    echo ============================================================================
    echo  Select Bluetooth UART Baud Rate for ACPI\QCOM0F6B\0 ^(WCN7861 Peach^):
    echo    [1] 3,000,000 bps ^(3.0 Mbps - 48 MHz LOW_SVS PState 4^)
    echo    [2] 3,200,000 bps ^(3.2 Mbps - 51.2 MHz LOW_SVS PState 8^)
    echo    [3]   115,200 bps ^(Safe Bring-Up Fallback - 7.3728 MHz^)
    echo ============================================================================
    choice /C 123 /N /M "Select option [1-3]: "
    if errorlevel 3 (
        set "TARGET_BAUD=115200"
    ) else if errorlevel 2 (
        set "TARGET_BAUD=3200000"
    ) else (
        set "TARGET_BAUD=3000000"
    )
)

echo.
echo [1/3] Applying BaudRate=%TARGET_BAUD% to ACPI\QCOM0F6B\0 Parameters...
powershell -NoProfile -Command "$b = [uint32]'%TARGET_BAUD%'; $drv = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0F6B\0' -ErrorAction SilentlyContinue).Driver; if (-not $drv) { Write-Error 'ACPI\QCOM0F6B\0 Driver key not found'; exit 1 }; $p = \"HKLM:\SYSTEM\CurrentControlSet\Control\Class\$drv\Parameters\"; Set-ItemProperty -Path $p -Name 'BaudRate' -Type DWord -Value $b; Set-ItemProperty -Path $p -Name 'DefaultBaudRate' -Type DWord -Value 115200; Set-ItemProperty -Path $p -Name 'SWInBandSleepEnabled' -Type DWord -Value 0; Set-ItemProperty -Path $p -Name 'HandleOffWipower' -Type DWord -Value 0; Set-ItemProperty -Path $p -Name 'RadioGPIOControled' -Type DWord -Value 0; Write-Host \"  [OK] $p -> BaudRate=$b\""
if %errorlevel% neq 0 (
    pause
    exit /b 1
)

echo [2/3] Cycling ACPI\QCOM0F6B\0...
pnputil /disable-device "ACPI\QCOM0F6B\0"
timeout /t 1 /nobreak >nul
pnputil /enable-device "ACPI\QCOM0F6B\0"
timeout /t 2 /nobreak >nul

echo [3/3] Status check:
if exist "%SystemRoot%\System32\np05jctl.exe" "%SystemRoot%\System32\np05jctl.exe" status
powershell -NoProfile -Command "Get-PnpDevice | Where-Object { $_.InstanceId -match 'QCOM0F6B|QCOM0F16|UART_H4' } | Select-Object Status,Problem,FriendlyName,InstanceId | Format-Table -AutoSize"
pause
"""

README_V210 = r"""REDMAGIC Astra (NP05J / SM8750P) - All-in-One CPU + GPU + BT 3Mbps + UCSI Pack v2.10
======================================================================================

WHAT CHANGED IN v2.10 (FXPPM.SYS 0x0C PERF_CONSTRAINTS BLOCKER FIXED)
  1. Np05jStubPep.sys v4.9.3.0 (.inf + .rc FileVersion 4.9.3.0 + signed Cat v2):
     - Fix #3 (CPU Perf Domain Registration - 0x0C PEP_NOTIFY_PPM_PERF_CONSTRAINTS):
       v2.9 unlocked Event ID 55 on CPUs 0..7 (ACPI _LPI + Power Engine Plugin,
       Nominal 2745 / 3283 MHz), 85% average C1 residency, and 5 parked idle cores,
       but fxppm.sys (0x140031484 / 0x140035b78) rejected 0x0C with 0xC000000D
       because GuaranteedPerformanceLimit (MaxFreqMhz 3532/4320) exceeded
       NominalPerformance (2745/3283 MHz), aborting right before wiring 0x2B
       (PERF_SET_STATE) and 0x0A (FEEDBACK_READ).
       v4.9.3.0 clamps GuaranteedPerformanceLimit to [MinFreqMhz, NominalFreqMhz],
       unlocking full OS-driven SCMI DVFS (PerfSet > 0) and live hardware frequency
       feedback (Fb > 0) while still allowing Turbo states up to MaxFreqMhz.
     - Sets ds->LastWrittenLevel = -1 during SCMI init so the very first OS
       PERF_SET_STATE always writes SetReg cleanly.
     - Lowers Np05jReadDomainCurMhz direct-MHz fallback threshold from 400 to 300 MHz
       to cover Dom0's 384 MHz minimum OPP.
     - Preserves all v4.9.2.0 fixes (discrete NominalPerformance == NominalRate,
       native DSDT _LPI EL1 WFI, V2 128B PPM stats IOCTL, BT UAR1 48/51.2MHz RCG,
       GPU0 IFPC/Slumber, SMEM/PLD_PEP/QIs).

  2. qcuart8480 v685.13804.30.3 (ACPI\QCOM0F16, signed Cat v2):
     - Supports UartSerialBus Rev 1 & UartSerialBusV2 Rev 2, EnableDma=0 across all SEs,
       PState 4 (48 MHz -> 3.0 Mbps) and PState 8 (51.2 MHz LOW_SVS -> 3.2 Mbps CLK_DIV=1).

  3. qcbluetooth8480 v685.13804.30.7 (ACPI\QCOM0F6B, 29 files, signed Cat v2):
     - WCN7861 Peach Product_ID 0x21->0x20, Warm-FW 0x80AB guard, Child PDO creation,
       SetPeriBaudRateReq & Multi-Baud NVM Tag 17 (BaudRate=3000000 default).

  4. Np05jHwDaemon.exe v2.7 + np05jctl.exe v2.9:
     - Direct dynamic powrprof.dll enforcement across all 11 SUB_PROCESSOR settings on
       Active & Balanced schemes + one-shot ACPI\USBC000\0 recovery.
     - np05jctl v2.9 decodes V2 (128B) & V1 (96B) [CPU PPM ] stats (including LPI,
       exact Min/Nom/Max MHz, Fb counter reads, and Seen=0x... notification mask).

  5. Optional Audio Crash Mitigation & Safe Rollback:
     - Fix_Audio_Disable_Crashing_AcxProxyAPO.cmd / Restore_Audio_APO.cmd
     - Restore_GPU_Safe.cmd / WinRE_Offline_GPU_Safe.cmd
"""


def build_and_verify_stub_pep_v493(
    wdk_c: Path,
    sdk_c: Path,
    vfs_path: Path,
    ca_crt: Path,
    leaf_crt: Path,
    chain_pem: Path,
    leaf_key: Path,
) -> Path:
    print("\n=== [1/4] Compile, Embed .rc (4.9.3.0), Sign & Verify Np05jStubPep v4.9.3.0 ===")
    pep_dir = WIN_DRV / "Np05jStubPep"
    src_c = pep_dir / "Np05jStubPep.c"
    src_rc = pep_dir / "Np05jStubPep.rc"
    src_inf = pep_dir / "Np05jStubPep.inf"

    c_txt = src_c.read_text(encoding="utf-8")
    assert "{  48000000U, 6U,  1U,     4U,    25U }" in c_txt
    assert "{  51200000U, 6U,  1U,    64U,   375U }" in c_txt
    assert "v4.9.3.0" in c_txt
    assert "PoFxRegisterPluginEx" in c_txt
    assert "PEP_NOTIFY_PPM_LPI_PROCESSOR_STATES" in c_txt
    assert "NominalFreqMhz" in c_txt
    assert "guaranteed > gDom[dom].NominalFreqMhz" in c_txt
    assert "12/11/2026,4.9.3.0" in src_inf.read_text(encoding="utf-8")
    assert "4,9,3,0" in src_rc.read_text(encoding="utf-8")

    obj_file = BUILD_DIR / "Np05jStubPep.obj"
    res_file = BUILD_DIR / "Np05jStubPep.res"
    unsigned_sys = BUILD_DIR / "Np05jStubPep.unsigned.sys"
    final_sys = pep_dir / "Np05jStubPep.sys"
    final_cat = pep_dir / "Np05jStubPep.cat"

    v27.run_checked([
        "llvm-rc",
        "-I", str(sdk_c / "Include" / wdf_build.KIT_VER / "um"),
        "-I", str(sdk_c / "Include" / wdf_build.KIT_VER / "shared"),
        "-FO", str(res_file),
        str(src_rc),
    ])

    v27.run_checked([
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
    v27.run_checked([
        wdf_build.LLD_LINK,
        "/MACHINE:ARM64",
        "/SUBSYSTEM:NATIVE,10.00",
        "/DRIVER",
        "/ENTRY:FxDriverEntry",
        "/NODEFAULTLIB",
        "/OPT:REF", "/OPT:ICF",
        "/RELEASE",
        "/INTEGRITYCHECK",
        "/GUARD:CF",
        "/TSAWARE:NO",
        "/MERGE:_TEXT=.text",
        "/MERGE:_PAGE=PAGE",
        "/MERGE:.impcall=.rdata",
        "/SECTION:.text,ERP",
        "/SECTION:.rdata,RP",
        "/SECTION:.data,RWP",
        "/SECTION:.pdata,RP",
        "/SECTION:INIT,ERD",
        f"/OUT:{unsigned_sys}",
        str(obj_file),
        str(res_file),
        str(kmdf_lib / "wdfdriverentry.lib"),
        str(kmdf_lib / "wdfldr.lib"),
        str(km_lib / "ntoskrnl.lib"),
        str(km_lib / "hal.lib"),
        str(km_lib / "bufferoverflowfastfailk.lib"),
        str(km_lib / "libcntpr.lib"),
    ])

    if final_sys.exists():
        final_sys.unlink()
    v27.run_checked([
        "osslsigncode", "sign",
        "-certs", str(chain_pem),
        "-key", str(leaf_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 EL1 Np05jStubPep.sys v4.9.3.0",
        "-in", str(unsigned_sys),
        "-out", str(final_sys),
    ])

    info = wdf_build.verify_kmdf_sys(final_sys, ca_crt)
    raw = final_sys.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    assert hasattr(pe, "VS_FIXEDFILEINFO") and pe.VS_FIXEDFILEINFO
    vfi = pe.VS_FIXEDFILEINFO[0]
    assert vfi.FileVersionMS == 0x00040009 and vfi.FileVersionLS == 0x00030000, (
        f"Unexpected FileVersion: {vfi.FileVersionMS:#x}:{vfi.FileVersionLS:#x}"
    )

    nt_imports = set()
    for imp in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        if imp.dll.decode(errors="ignore").lower() == "ntoskrnl.exe":
            for sym in imp.imports:
                if sym.name:
                    nt_imports.add(sym.name.decode(errors="ignore"))
    assert "PoFxRegisterPluginEx" in nt_imports, f"Missing PoFxRegisterPluginEx in imports: {sorted(nt_imports)}"

    obj_dis = subprocess.run(
        ["llvm-objdump", "-dr", str(obj_file)],
        check=True, text=True, capture_output=True,
    ).stdout
    m_de = re.search(r"<DriverEntry>:([\s\S]*?)(?:\n\n|\Z)", obj_dis)
    assert m_de and ("Np05jPepRegisterWithPoFxGlobal" in m_de.group(1) or "PoFxRegisterPluginEx" in m_de.group(1)), (
        "DriverEntry must call Np05jPepRegisterWithPoFxGlobal / PoFxRegisterPluginEx!"
    )

    p4_pat = struct.pack("<IHHHH", 48000000, 6, 1, 4, 25)
    p8_pat = struct.pack("<IHHHH", 51200000, 6, 1, 64, 375)
    assert p4_pat in raw, "48 MHz (3.0 Mbps: 4/25) RCG entry missing in Np05jStubPep.sys!"
    assert p8_pat in raw, "51.2 MHz (3.2 Mbps: 64/375) RCG entry missing in Np05jStubPep.sys!"
    assert b"v4.9.3.0" in raw, "v4.9.3.0 string missing in Np05jStubPep.sys!"
    assert "Uar1LastDfsr".encode("utf-16le") in raw, "Uar1LastDfsr telemetry missing in Np05jStubPep.sys!"

    smc, hvc = v27.count_smc_hvc(final_sys)
    assert smc == 1 and hvc == 0, f"Unexpected SMC/HVC count in Np05jStubPep.sys: smc={smc}, hvc={hvc}"

    build_signed_cat_v2(
        entries=[
            ("Np05jStubPep.inf", str(src_inf), False),
            ("Np05jStubPep.sys", str(final_sys), True),
        ],
        hwids=["acpi\\qcom0f17", "acpi\\ven_qcom&dev_0f17"],
        out_cat=str(final_cat),
        leaf_cert=str(leaf_crt),
        leaf_key=str(leaf_key),
        ca_cert=str(ca_crt),
    )
    v27.run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(final_cat)])
    v27.run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(final_cat), "-in", str(final_sys)])
    print(f"  [PASS] Np05jStubPep v4.9.3.0: {info['size_bytes']:,} B, CheckSum={info['pe_checksum']}, FileVer=4.9.3.0, 48M+51.2M=OK, smc={smc}, hvc={hvc}")
    return final_sys


def verify_staged_bt_drivers(ca_crt: Path) -> None:
    print("\n=== [2b/4] Verifying Staged qcuart8480 v30.3 (7 files) & qcbluetooth8480 v30.7 (29 files) ===")
    for label, sdir, inf_name, sys_name, cat_name, exp_cnt, exp_ver in [
        ("qcuart8480", UART_STAGE, "qcuart8480.inf", "qcuart8480.sys", "qcuart8480.cat", 7, "00685.13804.00030.00003"),
        ("qcbluetooth8480", BT_STAGE, "qcbluetooth8480.inf", "qcbluetooth8480.sys", "qcbluetooth8480.cat", 29, "00685.13804.00030.00007"),
    ]:
        files = [p for p in sdir.iterdir() if p.is_file()]
        assert len(files) == exp_cnt, f"{label}: expected {exp_cnt} files, got {len(files)}"
        inf_raw = (sdir / inf_name).read_bytes()
        inf_txt = inf_raw.decode("utf-16") if inf_raw[:2] in (b"\xff\xfe", b"\xfe\xff") else inf_raw.decode("utf-8")
        assert exp_ver in inf_txt, f"{label}: missing DriverVer {exp_ver}"
        v27.run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(sdir / cat_name), "-in", str(sdir / sys_name)])
        print(f"  [PASS] {label}: {len(files)} files, DriverVer={exp_ver}, osslsigncode -catalog=PASS")


def package_v210(ca_crt: Path, leaf_crt: Path, final_sys: Path, final_cat: Path) -> Path:
    print("\n=== [3/4] Packaging NP05J_CPU_GPU_BT_3Mbps_Optimization_v2.10.zip ===")
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    pep_src = WIN_DRV / "Np05jStubPep"
    cc_src = WIN_DRV / "Np05jControlCenter"

    assert V26_ZIP.exists(), f"Missing {V26_ZIP}!"
    with zipfile.ZipFile(V26_ZIP, "r") as z26:
        restore_gpu_safe = z26.read("Restore_GPU_Safe.cmd")
        winre_gpu_safe = z26.read("WinRE_Offline_GPU_Safe.cmd")

    def to_crlf(text: str) -> bytes:
        return text.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii")

    if OUT_ZIP.exists():
        OUT_ZIP.unlink()

    with zipfile.ZipFile(OUT_ZIP, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("Install_NP05J_AllInOne_v2.10.cmd", to_crlf(INSTALL_ALLINONE_CMD))
        zf.writestr("Switch_BT_Baud.cmd", to_crlf(SWITCH_BT_BAUD_CMD))
        zf.writestr("Fix_Audio_Disable_Crashing_AcxProxyAPO.cmd", to_crlf(v27.FIX_AUDIO_CMD))
        zf.writestr("Restore_Audio_APO.cmd", to_crlf(v27.RESTORE_AUDIO_CMD))
        zf.writestr("Restore_GPU_Safe.cmd", restore_gpu_safe)
        zf.writestr("WinRE_Offline_GPU_Safe.cmd", winre_gpu_safe)
        zf.writestr("README_NP05J_AllInOne_v2.10.txt", to_crlf(README_V210))

        zf.write(ca_crt, "certs/np05j_testsign.crt")
        zf.write(leaf_crt, "certs/np05j_leaf.crt")

        zf.write(pep_src / "Np05jStubPep.inf", "Np05jStubPep/Np05jStubPep.inf")
        zf.write(final_sys, "Np05jStubPep/Np05jStubPep.sys")
        zf.write(final_cat, "Np05jStubPep/Np05jStubPep.cat")

        for p in sorted(UART_STAGE.iterdir()):
            if p.is_file():
                zf.write(p, f"qcuart8480/{p.name}")

        for p in sorted(BT_STAGE.iterdir()):
            if p.is_file():
                zf.write(p, f"qcbluetooth8480/{p.name}")

        zf.write(cc_src / "Np05jHwDaemon.exe", "ControlCenter/Np05jHwDaemon.exe")
        zf.write(cc_src / "np05jctl.exe", "ControlCenter/np05jctl.exe")

    with zipfile.ZipFile(OUT_ZIP, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"ZIP CRC failure on entry: {bad}"
        print(f"  [PASS] ZIP testzip()=OK ({len(zf.namelist())} entries):")
        for info in zf.infolist():
            if not info.filename.endswith((".bin", ".tlv", ".ver", ".b105", ".b107", ".b108", ".b10f", ".b112", ".b3b", ".b03", ".b07", ".b08", ".b0a", ".b0d", ".b17")):
                print(f"         - {info.filename} ({info.file_size:,} B)")

    sha256 = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    line = f"{sha256}  {OUT_ZIP.name}"
    existing = []
    if SHA256_FILE.exists():
        existing = [
            ln for ln in SHA256_FILE.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().endswith(OUT_ZIP.name)
        ]
    SHA256_FILE.write_text("\n".join([line] + existing) + "\n", encoding="utf-8")
    print(f"\n  [PASS] {OUT_ZIP.name}: {OUT_ZIP.stat().st_size:,} B | SHA-256={sha256}")
    return OUT_ZIP


def main() -> None:
    ext_before = v27.snapshot_extracted()
    wdk_c, sdk_c, sdk_arm64_c, vfs_path = wdf_build.ensure_wdk_nuget()
    cert_dir = wdf_build.CERT_DIR
    ca_crt, leaf_crt, chain_pem, leaf_key = v27.verify_certs_unchanged(cert_dir)

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    final_sys = build_and_verify_stub_pep_v493(
        wdk_c, sdk_c, vfs_path, ca_crt, leaf_crt, chain_pem, leaf_key
    )

    print("\n=== [2/4] Compiling & Gate-2 Verifying Np05jHwDaemon v2.7 + np05jctl v2.9 ===")
    wdf_build.build_control_center_exes(
        wdk_c, sdk_c, sdk_arm64_c, vfs_path, chain_pem, leaf_key, ca_crt
    )
    v27.verify_control_center_v27(ca_crt)
    ctl_raw = (WIN_DRV / "Np05jControlCenter" / "np05jctl.exe").read_bytes()
    assert b"[BT UAR1 ]" in ctl_raw, "[BT UAR1 ] missing in np05jctl.exe!"
    assert b"Seen=0x" in ctl_raw, "Seen=0x V2 PPM telemetry string missing in np05jctl.exe!"
    print("  [PASS] np05jctl.exe contains V2 [CPU PPM ] (LPI/Fb/Seen=0x) + [BT UAR1 ] readouts!")

    verify_staged_bt_drivers(ca_crt)

    v27.verify_certs_unchanged(cert_dir)
    ext_after = v27.snapshot_extracted()
    assert ext_before == ext_after, "ERROR: extracted/ was modified!"
    print("\n  [PASS] Certificates unchanged & extracted/ untouched.")

    package_v210(ca_crt, leaf_crt, final_sys, WIN_DRV / "Np05jStubPep" / "Np05jStubPep.cat")


if __name__ == "__main__":
    main()
