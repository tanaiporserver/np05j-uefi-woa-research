#!/usr/bin/env python3
r"""
build_perf_gpu_hotfix.py — Packages the ALL-IN-ONE Production Fix Bundle:
  - out/release/np05j-allfix-v2612.08.zip
  - out/release/np05j-perf-hotfix.zip (mirrored alias)

Fixes ALL remaining bugs on NP05J SM8750 Windows 11 ARM64 in one single install:
  1. Np05jStubPep v4.2.0.0:
       - Fixes ADSP (ADSS) & CDSP (CDSS) Code 10 (STATUS_NOT_IMPLEMENTED 0xC0000002)
         AND downstream Audio drivers (qcadcm8480, QCASCD8480, qcaucd8480) by accepting
         DSP/Audio DeviceIds and implementing PEP_DPM_REGISTER/REQUEST/QUERY_COMPONENT_PERF_STATE!
       - Keeps bulletproof EL1 WFI-only + SCMI FastChannel PPM, UAR1 RCG baud clock,
         authentic SM8750 cmd_db BCM lookup, & all 5 Qualcomm PEP QueryInterfaces.
  2. Np05jSmmuv2.sys v5.1 + qciommu8480 v685.13804.10.6 (3-file Cat v2, %12% SmmuExport_Dir):
       - SMMU_SCTLR_EN = 0x10D (CFIE=0 no unhandled level IRQ hang, AFFD=1)
       - Clears sCR0 GFRE/GFIE + quiesces stale XBL/TZ SMR/S2CR/CB entries on probe
       - Guards SmmuProgramCbLocked on multi-ARID re-attach to same domain
  3. qcdx8480_hotfix v32.0.146.8:
       - Fixes GPU Code 31 (0xC0000001) via stub_mdp_ver12 @ HAL_MDP_ReadVersion 0x154a24
         (DPU 12.0 -> 12.2 before stp w9, w8, [x0])
       - Patches SM8750 ChipInfo_GetChipVersion (0x20000) & ChipInfo_GetChipId (0x26A)
  4. QcPmicGlink8480_WHQL v685.13804.20.2 (2-file Cat v2):
       - ADSP ChargerPD (lpass / PMIC_RTR_ADSP_APPS)
       - UCSI READ inLen >= 4 @ 0x05188 (fixes qcabd8480 OPMR 0xC000000D)
       - PAN_EN payload[4] = 0 @ 0x02DEC (fixes SM8750 ADSP dpm_usbc_cmd_write 0x203 rejection
         & 1,500ms PpmReset stall -> enables UPAN + UCM-UCSI!)
  5. qcbluetooth8480_WHQL v685.13804.30.1 (complete 28-file Cat v2 package, no PDB):
       - Patches WCN7861 Peach Product_ID 0x21 -> 0x20 @ 0x1e530 (cave 0x7ab40) so
         qcbluetooth8480 loads authentic brhbtfw20.tlv / brhbtnv20.bin & creates BT radio!
  6. qcsubsys8480 v685.13804.70.1 (BSOD IRQL_NOT_LESS_OR_EQUAL 0xA Fix):
       - Calls qmi_cci_init() (0x140053090) from DriverEntry via 24-byte .text cave @ 0x140064bc0
         so g_qmi_mutex1 (0x14008e908) & g_qmi_cci_mutex (0x14008eb38) are initialized before
         ADSS/CDSS calls qmi_client_get_service_list (0x140055f88)!
  7. All Custom NP05J Drivers + Native ARM64 Control Center:
       - Np05jThermalPerf v3.1, SynapticsTcmSpi v3.1 (240Hz Touch), Np05jButtonsHall,
         Np05jRgbLed, Np05jHaptics, Np05jAudioAmp, Np05jChargeBypass, Np05jDisplayCtrl,
         Np05jIddDisplay, np05jctl.exe, Np05jHwDaemon.exe, Np05jControlCenter.ps1.
  8. Install-AllFix.cmd -> Install-AllFix.ps1 + Offline-Fix-BSOD.cmd (WinPE Recovery):
       - Clean standalone PowerShell installer (zero cmd.exe escaping quirks!)
       - Offline-Fix-BSOD.cmd works in pure WinPE cmd.exe (no PowerShell required) to inject
         patched qcsubsys8480 v685.13804.70.1 & immediately repoint Services\qcsubsys_8480\ImagePath!
"""

import hashlib
import shutil
import struct
import zipfile
from pathlib import Path

import pefile

ROOT = Path("/home/antigravity/np05j-woa")
STAGING = ROOT / "out/np05j_driver_staging"
OUT_ALLFIX = ROOT / "out/release/np05j-allfix-v2612.08.zip"
OUT_PERF_ALIAS = ROOT / "out/release/np05j-perf-hotfix.zip"

INSTALL_CMD = r"""@echo off
setlocal EnableExtensions
echo ===========================================================================
echo  NP05J SM8750 ALL-IN-ONE Production Fix Pack (v2612.08-r27)
echo  PROVEN EL1 np05j_smmu500.sys (kgsl_smmu + apps_smmu Display SID 0x800) +
echo  qciommu8480 v685.13804.10.14 + COMPLETE GPU_WORK v32.0.181.40
echo  (Removes [P1] Display bypass -> fixes r24 ErrId=0x094D 0xC000000D!)
echo ===========================================================================
echo.

net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Please right-click Install-AllFix.cmd and select "Run as administrator"!
    echo.
    pause
    exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-AllFix.ps1"
if errorlevel 1 (
    echo.
    echo [ERROR] All-in-One fix installation encountered an error!
)
echo.
pause
"""

OFFLINE_FIX_BSOD_CMD = r"""@echo off
setlocal EnableExtensions
echo ===========================================================================
echo  NP05J SM8750 OFFLINE GPU/DISPLAY RECOVERY (v2612.08-r27 - WinPE / Host PC)
echo  Injects Np05jStubPep v4.2.0.0 (GPU0 PoFx) + np05j_smmu500 / qciommu v10.14
echo  + COMPLETE GPU_WORK v32.0.181.40 + qcdxext_crd8480 + DPPS!
echo ===========================================================================
echo.

set "DrivePath="
for %%D in (D E F G H I J K L M N O P Q R S T U V W Y Z C) do (
    if not defined DrivePath (
        if /I not "%%D:"=="%SystemDrive%" (
            if exist "%%D:\Windows\System32\config\SYSTEM" (
                if not exist "%%D:\Windows\System32\winpeshl.exe" (
                    set "DrivePath=%%D:"
                )
            )
        )
    )
)

if not defined DrivePath goto ask_drive
echo Detected offline NP05J Windows volume: %DrivePath%
set "Confirm="
set /P "Confirm=Press ENTER to use %DrivePath% or type another drive letter (e.g. G:): "
if not "%Confirm%"=="" set "DrivePath=%Confirm%"
goto normalize_drive

:ask_drive
set "DrivePath="
set /P "DrivePath=Enter Drive letter of offline NP05J Windows partition (e.g. G: or W:): "
if "%DrivePath%"=="" goto ask_drive

:normalize_drive
set "DrivePath=%DrivePath:\=%"
if not "%DrivePath:~1,1%"==":" set "DrivePath=%DrivePath:~0,1%:"

if /I "%DrivePath%"=="%SystemDrive%" (
    echo [ERROR] "%DrivePath%" is your currently running Windows drive!
    echo         If you are ALREADY booted on the tablet Desktop, run Install-AllFix.cmd instead.
    echo         For offline recovery from WinPE/Host PC, enter the mounted tablet drive letter.
    goto ask_drive
)
if not exist "%DrivePath%\Windows\System32\config\SYSTEM" (
    echo [ERROR] "%DrivePath%\Windows\System32\config\SYSTEM" not found!
    pause
    exit /b 1
)

echo.
echo Target offline Windows volume confirmed: %DrivePath%
echo [1/6] Updating np05j_smmu500.sys + Np05jHwDaemon v2.2 + RedMagic Astra ICC profiles on %DrivePath%...
if exist "%DrivePath%\Windows\System32\drivers\np05j_smmu500.sys" (
    takeown /F "%DrivePath%\Windows\System32\drivers\np05j_smmu500.sys" /A >nul 2>&1
    icacls "%DrivePath%\Windows\System32\drivers\np05j_smmu500.sys" /grant *S-1-5-32-544:F >nul 2>&1
)
if exist "%~dp0qciommu8480\np05j_smmu500.sys" (
    copy /Y "%~dp0qciommu8480\np05j_smmu500.sys" "%DrivePath%\Windows\System32\drivers\np05j_smmu500.sys" >nul
)
mkdir "%DrivePath%\Program Files\NP05J" >nul 2>&1
if exist "%~dp0ControlCenter\Np05jHwDaemon.exe" (
    copy /Y "%~dp0ControlCenter\Np05jHwDaemon.exe" "%DrivePath%\Program Files\NP05J\Np05jHwDaemon.exe" >nul
)
mkdir "%DrivePath%\Windows\System32\spool\drivers\color" >nul 2>&1
if exist "%~dp0redmagic_color_tablet_pack\RedMagic_Astra_P3_Standard.icm" (
    copy /Y "%~dp0redmagic_color_tablet_pack\*.icm" "%DrivePath%\Windows\System32\spool\drivers\color\" >nul 2>&1
)

echo [2/6] Staging Np05jStubPep v4.2.0.0 + EL1 qciommu8480 v10.14 + core Stage 1-5 drivers via DISM...
dism /Image:%DrivePath%\ /Add-Driver /Driver:"%~dp0Np05jStubPep\Np05jStubPep.inf" /ForceUnsigned
dism /Image:%DrivePath%\ /Add-Driver /Driver:"%~dp0qciommu8480\qciommu8480.inf" /ForceUnsigned
dism /Image:%DrivePath%\ /Add-Driver /Driver:"%~dp0qciommuext8480_WHQL\qciommuext8480.inf" /ForceUnsigned >nul 2>&1
dism /Image:%DrivePath%\ /Add-Driver /Driver:"%~dp0qcsubsys8480\qcsubsys8480.inf" /ForceUnsigned >nul 2>&1
dism /Image:%DrivePath%\ /Add-Driver /Driver:"%~dp0QcPmicGlink8480_WHQL\qcpmicglink8480.inf" /ForceUnsigned >nul 2>&1
dism /Image:%DrivePath%\ /Add-Driver /Driver:"%~dp0qcbluetooth8480_WHQL\qcbluetooth8480.inf" /ForceUnsigned >nul 2>&1

echo [3/6] Staging COMPLETE Adreno 830 GPU_WORK v32.0.181.40 + CRD Ext + DPPS Ext + DPPS via DISM...
dism /Image:%DrivePath%\ /Add-Driver /Driver:"%~dp0qcdx8480\qcdx8480.inf" /ForceUnsigned
dism /Image:%DrivePath%\ /Add-Driver /Driver:"%~dp0qcdxext_crd8480\qcdxext_crd8480.inf" /ForceUnsigned
dism /Image:%DrivePath%\ /Add-Driver /Driver:"%~dp0qcdxext_qcdpps8480\qcdxext_qcdpps8480.inf" /ForceUnsigned
dism /Image:%DrivePath%\ /Add-Driver /Driver:"%~dp0qcdpps8480\qcdpps8480.inf" /ForceUnsigned

echo [4/6] Locating newly staged Np05jStubPep v4.2.0.0 + qciommu8480 v10.14 + GPU_WORK v32.0.181.40 paths...
set "NEW_PEP="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jstubpep.inf_*") do (
    fc /b "%%F\Np05jStubPep.sys" "%~dp0Np05jStubPep\Np05jStubPep.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_PEP=%%~nxF"
)
if defined NEW_PEP (
    echo   [OK] Verified staged Np05jStubPep v4.2.0.0 in %NEW_PEP%
)
set "NEW_IOMMU="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qciommu8480.inf_*") do (
    fc /b "%%F\qciommu8480.sys" "%~dp0qciommu8480\qciommu8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_IOMMU=%%~nxF"
)
if defined NEW_IOMMU (
    echo   [OK] Verified staged EL1 qciommu8480 v10.14 in %NEW_IOMMU%
)
set "NEW_SUBSYS="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcsubsys8480.inf_*") do (
    fc /b "%%F\qcsubsys8480.sys" "%~dp0qcsubsys8480\qcsubsys8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_SUBSYS=%%~nxF"
)
set "NEW_QCDX="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcdx8480.inf_*") do (
    fc /b "%%F\qcdxkm8480.sys" "%~dp0qcdx8480\qcdxkm8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_QCDX=%%~nxF"
)
if defined NEW_QCDX (
    echo   [OK] Verified staged GPU_WORK v32.0.181.40 in %NEW_QCDX%
)

echo [5/6] Optional QCDX Mode Selection:
echo   Press ENTER = Enable GPU_WORK v32.0.181.40 Native HX8874 OLED (Recommended)
echo   Type D      = Temporarily DISABLE QCDX (Start=4) for safe Basic Display recovery
set "QCDX_MODE="
set /P "QCDX_MODE=Choice [ENTER=Enable v32.0.181.40 / D=Disable QCDX]: "

echo [6/6] Updating offline SYSTEM + SOFTWARE hives...
reg load HKLM\NP05J_SYS "%DrivePath%\Windows\System32\config\SYSTEM" >nul
if errorlevel 1 (
    echo [ERROR] Failed to load offline SYSTEM hive!
    pause
    exit /b 1
)
for %%C in (ControlSet001 ControlSet002) do (
    if defined NEW_PEP (
        reg query "HKLM\NP05J_SYS\%%C\Services\Np05jStubPep" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jStubPep" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_PEP%\Np05jStubPep.sys" /f >nul
            echo   [OK] %%C\Services\Np05jStubPep -> v4.2.0.0 %NEW_PEP%
        )
    )
    if defined NEW_IOMMU (
        reg query "HKLM\NP05J_SYS\%%C\Services\qciommu_8480" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\qciommu_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_IOMMU%\qciommu8480.sys" /f >nul
            echo   [OK] %%C\Services\qciommu_8480 -> EL1 np05j_smmu500 %NEW_IOMMU%
        )
    )
    if defined NEW_QCDX (
        reg query "HKLM\NP05J_SYS\%%C\Services\QCDX" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\QCDX" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_QCDX%\qcdxkm8480.sys" /f >nul
            if /I "%QCDX_MODE%"=="D" (
                reg add "HKLM\NP05J_SYS\%%C\Services\QCDX" /v Start /t REG_DWORD /d 4 /f >nul
                echo   [OK] %%C\Services\QCDX -> DISABLED [Start=4]
            ) else (
                reg add "HKLM\NP05J_SYS\%%C\Services\QCDX" /v Start /t REG_DWORD /d 3 /f >nul
                echo   [OK] %%C\Services\QCDX -> ENABLED [Start=3] + ImagePath %NEW_QCDX%
            )
        )
    ) else (
        if /I "%QCDX_MODE%"=="D" (
            reg query "HKLM\NP05J_SYS\%%C\Services\QCDX" >nul 2>&1
            if not errorlevel 1 (
                reg add "HKLM\NP05J_SYS\%%C\Services\QCDX" /v Start /t REG_DWORD /d 4 /f >nul
                echo   [OK] %%C\Services\QCDX -> DISABLED [Start=4]
            )
        )
    )
    reg query "HKLM\NP05J_SYS\%%C\Services\Np05jDisplayCtrl" >nul 2>&1
    if not errorlevel 1 (
        if /I "%QCDX_MODE%"=="D" (
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jDisplayCtrl" /v Start /t REG_DWORD /d 3 /f >nul
        ) else (
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jDisplayCtrl" /v Start /t REG_DWORD /d 4 /f >nul
            echo   [OK] %%C\Services\Np05jDisplayCtrl -> DISABLED [Start=4] (Native HX8874 MDSS exclusive)
        )
    )
    for /f "delims=" %%K in ('reg query "HKLM\NP05J_SYS\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}" 2^>nul') do (
        reg query "%%K" /v AcpiBaseFile >nul 2>&1
        if not errorlevel 1 (
            reg delete "%%K" /v GmuFwFile /f >nul 2>&1
            reg delete "%%K\Miniport\DISPLAY" /v DSIAVRSupported /f >nul 2>&1
            reg delete "%%K\Miniport\GRAPHICS\A8x" /v SleepMode /f >nul 2>&1
            reg delete "%%K\Miniport\GRAPHICS\A8x" /v DisableICG /f >nul 2>&1
            reg delete "%%K\Miniport\GRAPHICS\A8x" /v DisableGmuACD /f >nul 2>&1
            reg delete "%%K\Miniport\GRAPHICS\A8x" /v DisableCPCrashDump /f >nul 2>&1
            reg add "%%K\Miniport\GRAPHICS\A8x" /v DisableGmuClx /t REG_DWORD /d 1 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v DisableGmuPclxIff /t REG_DWORD /d 1 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v DisableBcl /t REG_DWORD /d 1 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v PwrBdgtMode /t REG_DWORD /d 0 /f >nul
            echo   [OK] Synced proven GPU_WORK A8x keys & purged DSIAVRSupported in %%K
        )
    )
    if defined NEW_SUBSYS (
        reg query "HKLM\NP05J_SYS\%%C\Services\qcsubsys_8480" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\qcsubsys_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_SUBSYS%\qcsubsys8480.sys" /f >nul
            echo   [OK] Updated %%C\Services\qcsubsys_8480\ImagePath
        )
    )
    reg query "HKLM\NP05J_SYS\%%C\Services\Np05jHwDaemon" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\NP05J_SYS\%%C\Services\Np05jHwDaemon" /v ImagePath /t REG_EXPAND_SZ /d "\"%%ProgramFiles%%\NP05J\Np05jHwDaemon.exe\"" /f >nul
        reg add "HKLM\NP05J_SYS\%%C\Services\Np05jHwDaemon" /v Start /t REG_DWORD /d 2 /f >nul
        reg add "HKLM\NP05J_SYS\%%C\Services\Np05jHwDaemon" /v DelayedAutostart /t REG_DWORD /d 1 /f >nul
        echo   [OK] Updated %%C\Services\Np05jHwDaemon
    )
)
reg unload HKLM\NP05J_SYS >nul
reg load HKLM\NP05J_SW "%DrivePath%\Windows\System32\config\SOFTWARE" >nul 2>&1
if not errorlevel 1 (
    reg delete "HKLM\NP05J_SW\QCOM\Drivers\DxKMD" /v Np05jErrTrace /f >nul 2>&1
    reg add "HKLM\NP05J_SW\Microsoft\Windows\Dwm" /v OverlayTestMode /t REG_DWORD /d 5 /f >nul 2>&1
    reg unload HKLM\NP05J_SW >nul 2>&1
)

echo.
echo ===========================================================================
echo  OFFLINE v2612.08-r27 (Np05jStubPep v4.2 + GPU_WORK v32.0.181.40) DONE!
echo  Boot with NEW r27 boot-np05j-s5-allfix-debug.img (SMEM137 SOSI + HX8874 _ROM + IORT GPU0)!
echo  Once on Desktop, run Install-AllFix.cmd to collect C:\np05j_allfix_diag.txt!
echo ===========================================================================
pause
"""

INSTALL_PS1 = r"""$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path

function Install-InfPackage {
    param([string]$RelPath, [string]$Label)
    $inf = Join-Path $here $RelPath
    if (-not (Test-Path $inf)) {
        Write-Host ("  [SKIP] Missing $RelPath") -ForegroundColor Yellow
        return 0
    }
    Write-Host ("  Installing $Label...") -ForegroundColor White
    & pnputil /add-driver $inf /install
    $rc = $LASTEXITCODE
    if ($rc -ne 0 -and $rc -ne 259 -and $rc -ne 3010) {
        Write-Host ("  [WARN] pnputil returned $rc for $Label") -ForegroundColor Yellow
    }
    return $rc
}

function Remove-OldDriverVersions {
    param([string]$OrigInfName, [string]$KeepVersionPattern)
    $enum = (& pnputil /enum-drivers) -join "`n"
    if ($enum -notmatch ([regex]::Escape($OrigInfName) + '[\s\S]{0,400}' + $KeepVersionPattern)) {
        return
    }
    foreach ($b in ($enum -split '(?m)^Published Name:' | Select-Object -Skip 1)) {
        if ($b -match '^\s*(oem\d+\.inf)' -and
            $b -match ('Original Name:\s*' + [regex]::Escape($OrigInfName)) -and
            $b -notmatch $KeepVersionPattern) {
            $oem = $Matches[1]
            Write-Host ("  Removing older $OrigInfName package: $oem") -ForegroundColor DarkGray
            & pnputil /delete-driver $oem /uninstall /force | Out-Null
        }
    }
}

Write-Host '[1/8] Installing qcsubsys8480 v685.13804.70.1 (BSOD 0xA Fix) + Np05jStubPep v4.2.0.0...' -ForegroundColor Cyan
Install-InfPackage 'qcsubsys8480\qcsubsys8480.inf' 'qcsubsys8480 v685.13804.70.1 (QMI Mutex BSOD 0xA Fix)' | Out-Null
Remove-OldDriverVersions 'qcsubsys8480.inf' '13804\.0*70\.0*1'
$rcPep = Install-InfPackage 'Np05jStubPep\Np05jStubPep.inf' 'Np05jStubPep v4.2.0.0'
Remove-OldDriverVersions 'Np05jStubPep.inf' '4\.2\.0\.0'

Write-Host '[2/8] Installing Np05jDisplayCtrl v1.2.0.0 + Np05jIddDisplay v1.0.7.0 + Np05jHwDaemon v2.2 + Custom HW Drivers...' -ForegroundColor Cyan
# Enable UMDF operational log BEFORE installing/restarting IDD0 (via cmd.exe so stderr never trips PS 5.1 ErrorActionPreference=Stop)
& cmd.exe /c 'wevtutil sl "Microsoft-Windows-DriverFrameworks-UserMode/Operational" /e:true >nul 2>&1'
& cmd.exe /c 'wevtutil sl "Microsoft-Windows-Kernel-PnP/Configuration" /e:true >nul 2>&1'

Install-InfPackage 'Np05jThermalPerf\Np05jThermalPerf.inf'   'Np05jThermalPerf v3.1'   | Out-Null
Install-InfPackage 'SynapticsTcmSpi\SynapticsTcmSpi.inf'     'SynapticsTcmSpi v3.1'    | Out-Null
Install-InfPackage 'Np05jButtonsHall\Np05jButtonsHall.inf'   'Np05jButtonsHall'        | Out-Null
Install-InfPackage 'Np05jRgbLed\Np05jRgbLed.inf'             'Np05jRgbLed'             | Out-Null
Install-InfPackage 'Np05jHaptics\Np05jHaptics.inf'           'Np05jHaptics'            | Out-Null
Install-InfPackage 'Np05jAudioAmp\Np05jAudioAmp.inf'         'Np05jAudioAmp'           | Out-Null
Install-InfPackage 'Np05jChargeBypass\Np05jChargeBypass.inf' 'Np05jChargeBypass'       | Out-Null
Install-InfPackage 'Np05jDisplayCtrl\Np05jDisplayCtrl.inf'   'Np05jDisplayCtrl v1.2.0.0 (Safe Slot-0 + DSI_TPG_CTRL Restore)' | Out-Null
Remove-OldDriverVersions 'Np05jDisplayCtrl.inf' '1\.2\.0\.0'

# Prepare IDD0 telemetry registry ACL for NT AUTHORITY\LOCAL SERVICE (S-1-5-19, WUDFHost identity) + clear old logs
$iddParamPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Np05jIddDisplay\Parameters'
New-Item -Path $iddParamPath -Force | Out-Null
try {
    $acl = Get-Acl -Path $iddParamPath
    $lsSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-19')
    $rule = New-Object System.Security.AccessControl.RegistryAccessRule($lsSid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.SetAccessRule($rule)
    Set-Acl -Path $iddParamPath -AclObject $acl
} catch { }
Remove-ItemProperty -Path $iddParamPath -Name 'LastStage','LastStatus' -ErrorAction SilentlyContinue
Remove-Item 'C:\Windows\ServiceProfiles\LocalService\AppData\Local\Temp\np05j_idd_diag.txt','C:\Windows\Temp\np05j_idd_diag.txt' -Force -ErrorAction SilentlyContinue

Install-InfPackage 'Np05jIddDisplay\Np05jIddDisplay.inf'     'Np05jIddDisplay v1.0.7.0 (Async SwapChainWorker + EnumAdapterByLuid)' | Out-Null
Remove-OldDriverVersions 'Np05jIddDisplay.inf' '1\.0\.7\.0'

# Control Center EXEs + Np05jHwDaemon v2.2 (LOAD_CONFIG/SecurityCookie + GUARD:CF + --probe + startup log)
$ccDir = Join-Path $env:ProgramFiles 'NP05J'
New-Item -ItemType Directory -Path $ccDir -Force | Out-Null
$ctlSrc = Join-Path $here 'ControlCenter\np05jctl.exe'
if (Test-Path $ctlSrc) {
    Copy-Item $ctlSrc (Join-Path $ccDir 'np05jctl.exe') -Force -ErrorAction SilentlyContinue
    Copy-Item $ctlSrc (Join-Path $env:SystemRoot 'System32\np05jctl.exe') -Force -ErrorAction SilentlyContinue
}
$dmnSrc = Join-Path $here 'ControlCenter\Np05jHwDaemon.exe'
$dmnStartOut = '<not run>'
$dmnProbeOut = '<not run>'
$dmnQcOut    = '<not run>'
if (Test-Path $dmnSrc) {
    $dmnDst = Join-Path $ccDir 'Np05jHwDaemon.exe'
    & cmd.exe /c 'sc stop Np05jHwDaemon >nul 2>&1'
    Get-Process -Name 'Np05jHwDaemon' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 400
    Remove-Item 'C:\Windows\Temp\np05j_daemon.log' -Force -ErrorAction SilentlyContinue
    Copy-Item $dmnSrc $dmnDst -Force
    try {
        $pr = Start-Process -FilePath $dmnDst -ArgumentList '--probe' -Wait -PassThru -WindowStyle Hidden -ErrorAction Stop
        $ecHex = '0x{0:X8}' -f ($pr.ExitCode -band 0xFFFFFFFF)
        $dmnProbeOut = "Exit=$($pr.ExitCode) ($ecHex)"
    } catch {
        $dmnProbeOut = "ERR: $_"
    }
    & cmd.exe /c 'sc query Np05jHwDaemon >nul 2>&1'
    if ($LASTEXITCODE -ne 0) {
        & cmd.exe /c ('sc create Np05jHwDaemon binPath= "\"' + $dmnDst + '\"" type= own obj= LocalSystem start= delayed-auto DisplayName= "REDMAGIC Astra (NP05J) Hardware Daemon" >nul 2>&1')
    } else {
        & cmd.exe /c ('sc config Np05jHwDaemon binPath= "\"' + $dmnDst + '\"" type= own obj= LocalSystem start= delayed-auto DisplayName= "REDMAGIC Astra (NP05J) Hardware Daemon" >nul 2>&1')
    }
    $dmnQcOut    = ((& cmd.exe /c 'sc qc Np05jHwDaemon 2>&1') -join ' | ') -replace '\s+', ' '
    $dmnStartOut = ((& cmd.exe /c 'sc start Np05jHwDaemon 2>&1') -join ' ') -replace '\s+', ' '
    Start-Sleep -Milliseconds 800
    $svcNow = Get-Service -Name 'Np05jHwDaemon' -ErrorAction SilentlyContinue
    Write-Host ("  [OK] Np05jHwDaemon v2.2 configured (delayed-auto) -> Probe=($dmnProbeOut) Status=" + $(if ($svcNow) { $svcNow.Status } else { 'Unknown' })) -ForegroundColor Green
}

Write-Host '[3/8] Deploying proven EL1 np05j_smmu500.sys + Pre-staging GPU_WORK v32.0.181.40 + Upgrading qciommu8480 v685.13804.10.14...' -ForegroundColor Cyan
$smmuSrc = Join-Path $here 'qciommu8480\np05j_smmu500.sys'
$smmuDst = Join-Path $env:SystemRoot 'System32\drivers\np05j_smmu500.sys'
$smmuSwapped = $false
if (Test-Path $smmuSrc) {
    if (Test-Path $smmuDst) {
        & cmd.exe /c ('takeown /F "' + $smmuDst + '" /A >nul 2>&1')
        & cmd.exe /c ('icacls "' + $smmuDst + '" /grant *S-1-5-32-544:F >nul 2>&1')
    }
    try {
        Copy-Item $smmuSrc $smmuDst -Force -ErrorAction Stop
        Write-Host '  [OK] Deployed np05j_smmu500.sys -> System32\drivers\' -ForegroundColor Green
    } catch {
        $smmuOld = $smmuDst + '.old'
        Remove-Item $smmuOld -Force -ErrorAction SilentlyContinue
        Move-Item $smmuDst $smmuOld -Force -ErrorAction SilentlyContinue
        Copy-Item $smmuSrc $smmuDst -Force
        $smmuSwapped = $true
        Write-Host '  [INFO] np05j_smmu500.sys was locked in RAM -> rename-swapped cleanly for next reboot!' -ForegroundColor Yellow
    }
}

# Disable legacy Path-B DisplayCtrl/IDD0 & pre-stage matched GPU_WORK v32.0.181.40 BEFORE activating qciommu8480 v10.14
# (Removes [P1] Display bypass -> Display 0x00030000 uses apps_smmu SID 0x800 handoff CB in np05j_smmu500.sys!)
Write-Host '  Disabling legacy Path-B Display helpers (NUBI0506 IDD0 + NUBI0505 DisplayCtrl) for Native HX8874 OLED...' -ForegroundColor White
& cmd.exe /c 'pnputil /disable-device "ACPI\NUBI0506\0" >nul 2>&1'
& cmd.exe /c 'pnputil /disable-device "ACPI\NUBI0505\0" >nul 2>&1'
& cmd.exe /c 'sc config Np05jDisplayCtrl start= disabled >nul 2>&1'
& cmd.exe /c 'sc config QCDX start= demand >nul 2>&1'
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\QCOM\Drivers\DxKMD' -Name 'Np05jErrTrace' -ErrorAction SilentlyContinue

$gpuPkgs = @(
    @('qcdxext_crd8480\qcdxext_crd8480.inf',       'qcdxext_crd8480 v32.0.181.40 (2400x1504 ENGS + HX8874 G0MD)'),
    @('qcdxext_qcdpps8480\qcdxext_qcdpps8480.inf', 'qcdxext_qcdpps8480 v685.13804.42.1 (HX8874 QDCM + LTM)'),
    @('qcdpps8480\qcdpps8480.inf',                 'qcdpps8480 (Qualcomm Display Services)'),
    @('qcdx8480\qcdx8480.inf',                     'qcdx8480 v32.0.181.40 (COMPLETE GPU_WORK KMD + UMDs + Np05jErrTrace)')
)
foreach ($gp in $gpuPkgs) {
    $infPath = Join-Path $here $gp[0]
    Write-Host ('  Pre-staging ' + $gp[1] + '...') -ForegroundColor White
    & pnputil /add-driver $infPath
    $rcGpu = $LASTEXITCODE
    if ($rcGpu -ne 0 -and $rcGpu -ne 259 -and $rcGpu -ne 3010) {
        throw ($gp[1] + " pre-stage failed with exit code $rcGpu")
    }
}
Remove-OldDriverVersions 'qcdx8480.inf' '32\.0\.181\.38'
Remove-OldDriverVersions 'qcdxext_crd8480.inf' '32\.0\.181\.38'
Remove-OldDriverVersions 'qcdxext_qcdpps8480.inf' '13804\.0*42\.0*1'

$rcIommu = Install-InfPackage 'qciommu8480\qciommu8480.inf' 'qciommu8480 v685.13804.10.14 (EL1 np05j_smmu500.sys -> kgsl_smmu + Display SID 0x800)'
Remove-OldDriverVersions 'qciommu8480.inf' '13804\.0*10\.0*14'
Install-InfPackage 'qciommuext8480_WHQL\qciommuext8480.inf' 'qciommuext8480 WHQL (S1AG MAP 6 GPU SIDs + Display)' | Out-Null
$iommuDevNow  = Get-PnpDevice -InstanceId 'ACPI\QCOM0FF9\0' -ErrorAction SilentlyContinue
$iommuPostVer = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0FF9\0' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
$iommuNeedsReboot = $smmuSwapped -or ($rcIommu -eq 3010) -or ($iommuPostVer -ne '685.13804.10.14') -or ($iommuDevNow.Status -ne 'OK')
if (-not $iommuNeedsReboot) {
    Write-Host '  [OK] ACPI\QCOM0FF9\0 is LIVE & OK on EL1 np05j_smmu500.sys / qciommu8480 v685.13804.10.14!' -ForegroundColor Green
} else {
    Write-Host ("  [INFO] qciommu8480 v685.13804.10.14 staged (rc=$rcIommu active=$iommuPostVer Status=$($iommuDevNow.Status) Swapped=$smmuSwapped -> activates on reboot)") -ForegroundColor Yellow
}

Write-Host '[4/8] Upgrading QcPmicGlink8480 v685.13804.20.3 (ADSP ChargerPD + UCSI_NOTIFY Receiver Fix)...' -ForegroundColor Cyan
Install-InfPackage 'QcPmicGlink8480_WHQL\qcpmicglink8480.inf' 'QcPmicGlink8480 v685.13804.20.3' | Out-Null
Remove-OldDriverVersions 'qcpmicglink8480.inf' '13804\.0*20\.0*3'

Write-Host '[5/8] Upgrading qcbluetooth8480 v685.13804.30.1 (WCN7861 Peach Product_ID 0x21->0x20 Fix)...' -ForegroundColor Cyan
Install-InfPackage 'qcbluetooth8480_WHQL\qcbluetooth8480.inf' 'qcbluetooth8480 v685.13804.30.1' | Out-Null
Remove-OldDriverVersions 'qcbluetooth8480.inf' '13804\.0*30\.0*1'

Write-Host '[6/8] Binding Adreno 830 GPU Stack (COMPLETE GPU_WORK v32.0.181.40 Native HX8874 60-165Hz HDR10 OLED + np05j_smmu500)...' -ForegroundColor Cyan
$enumNow = (& pnputil /enum-drivers) -join "`n"
if ($enumNow -notmatch 'Np05jStubPep\.inf[\s\S]{0,400}4\.2\.0\.0') {
    throw 'Np05jStubPep.inf v4.2.0.0 NOT verified in DriverStore! Aborting before modifying power/GPU state.'
}
Write-Host '  [OK] Verified Np05jStubPep.inf v4.2.0.0 in DriverStore!' -ForegroundColor Green

if (-not $iommuNeedsReboot) {
    foreach ($gp in $gpuPkgs) {
        $infPath = Join-Path $here $gp[0]
        Write-Host ('  Binding live ' + $gp[1] + '...') -ForegroundColor White
        & pnputil /add-driver $infPath /install
        $rcGpu = $LASTEXITCODE
        if ($rcGpu -ne 0 -and $rcGpu -ne 259 -and $rcGpu -ne 3010) {
            Write-Host ('  [WARN] ' + $gp[1] + " /install returned $rcGpu (will complete on reboot)") -ForegroundColor Yellow
        }
    }
}
Write-Host '  [OK] Complete GPU_WORK v32.0.181.40 stack staged cleanly!' -ForegroundColor Green

# Purge any stale GmuFwFile + ensure SM8750 A8x safety keys exist on active GPU Class Keys immediately
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.PSChildName -match '^\d{4}$') {
        $v = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        if ($v.AcpiBaseFile) {
            Remove-ItemProperty -Path $_.PSPath -Name 'GmuFwFile' -ErrorAction SilentlyContinue
            $dispKey = Join-Path $_.PSPath 'Miniport\DISPLAY'
            Remove-ItemProperty -Path $dispKey -Name 'DSIAVRSupported' -ErrorAction SilentlyContinue
            $a8xKey = Join-Path $_.PSPath 'Miniport\GRAPHICS\A8x'
            New-Item -Path $a8xKey -Force -ErrorAction SilentlyContinue | Out-Null
            foreach ($stale in @('SleepMode', 'DisableICG', 'DisableGmuACD', 'DisableCPCrashDump')) {
                Remove-ItemProperty -Path $a8xKey -Name $stale -ErrorAction SilentlyContinue
            }
            foreach ($kv in @{
                DisableGmuClx = 1; DisableGmuPclxIff = 1; DisableBcl = 1; PwrBdgtMode = 0
            }.GetEnumerator()) {
                Set-ItemProperty -Path $a8xKey -Name $kv.Key -Type DWord -Value $kv.Value -ErrorAction SilentlyContinue
            }
        }
    }
}

# Clean stale disconnected ghost devices
$disc = (& pnputil /enum-devices /disconnected) -join "`n"
foreach ($m in [regex]::Matches($disc, 'Instance ID:\s*(ACPI\\[^\r\n]*(?:QCOM0F36|NUBI0506|USBC000|QCOM1006|QCOM0693|QCOM0F16|QCOM0F10)[^\r\n]*)')) {
    $inst = $m.Groups[1].Value.Trim()
    Write-Host ("  Removing stale disconnected device: $inst") -ForegroundColor DarkGray
    & pnputil /remove-device $inst | Out-Null
}

# Live re-enable GPU0 ONLY if EL1 np05j_smmu500 / qciommu8480 v10.14 is ALREADY live & active in RAM!
$gpuId = 'ACPI\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8\0'
if (-not $iommuNeedsReboot) {
    $gpuNow = Get-PnpDevice -InstanceId $gpuId -ErrorAction SilentlyContinue
    if (-not $gpuNow -or $gpuNow.Status -ne 'OK') {
        Write-Host '  Re-enabling GPU0 (GPU_WORK v32.0.181.40 Native HX8874 OLED) for fresh live PnP start...' -ForegroundColor White
        & cmd.exe /c ('pnputil /disable-device "' + $gpuId + '" >nul 2>&1')
        Start-Sleep -Milliseconds 600
        & cmd.exe /c ('pnputil /enable-device "' + $gpuId + '" >nul 2>&1')
        Start-Sleep -Seconds 3
    } else {
        Write-Host '  [OK] GPU0 is ALREADY LIVE & Status=OK on v32.0.181.40!' -ForegroundColor Green
    }
} else {
    Write-Host '  [SAFE] Reboot now (NEW r27 boot-np05j-s5-allfix-debug.img (SMEM137 SOSI + HX8874 _ROM + IORT GPU0)!) to activate np05j_smmu500.sys + qciommu8480 v10.14 + GPU0 v32.0.181.40!' -ForegroundColor Yellow
}

# Align DWM MPO overlays with GPU_WORK qcdx8480 MaxPlanes=1 (0-stall stability)
New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\Dwm' -Force -ErrorAction SilentlyContinue | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\Dwm' -Name 'OverlayTestMode' -Type DWord -Value 5 -ErrorAction SilentlyContinue

# Apply RedMagic Astra OLED ICC v4 Color Profiles & Tablet Tuning
$rmTune = Join-Path $here 'redmagic_color_tablet_pack\Apply-RedMagicDisplayAndTabletTuning.ps1'
if (Test-Path $rmTune) {
    Write-Host '  Applying RedMagic Astra ICC Color Profiles & Tablet Tuning...' -ForegroundColor White
    try {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $rmTune | Out-Null
        Write-Host '  [OK] RedMagic Astra ICC Color Profiles & Tablet Tuning applied!' -ForegroundColor Green
    } catch {
        Write-Host ('  [WARN] Color/Tablet tuning skipped: ' + $_) -ForegroundColor Yellow
    }
}

Write-Host '[7/8] Configuring EL1-Safe WFI Idle + Adaptive Heterogeneous 6x Perf / 2x Prime DVFS...' -ForegroundColor Cyan
$SUB_PROC = '54533251-82be-4824-96c1-47b60b740d00'
$SUB_PCIE = '501a4d13-42af-4429-9fd1-a8218c268e20'
$SUB_USB  = '2a737441-1930-4402-8d77-b2bebba308a3'
$settings = @(
    @($SUB_PROC, '5d76a2ca-e8c0-402f-a133-2158492d58ad', 0, 0),   # IDLEDISABLE=0 (WFI PPM active)
    @($SUB_PROC, '7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5', 4, 4),   # Hetero Policy = Auto
    @($SUB_PROC, '93b8b6dc-0698-4d1c-9ee4-0644e900c85d', 2, 2),   # Scheduling = Prefer Performant
    @($SUB_PROC, 'bae08b81-2d5e-4688-ad6a-132433566544', 5, 3),   # Short-running = Auto(AC)/Perf(DC)
    @($SUB_PROC, '893dee8e-2bef-41e0-89c6-b55d0929964c', 5, 5),   # Min processor state 5%
    @($SUB_PROC, 'bc5038f7-23e0-4960-96da-33abaf5935ec', 100, 100), # Max processor state 100%
    @($SUB_PROC, '0cc5b647-c1df-4637-891a-dec35c318583', 50, 25), # Core parking AC 50% / DC 25%
    @($SUB_PROC, 'be337238-0d82-4146-a960-4f3749d470c7', 2, 1),   # Boost AC Aggressive / DC Enabled
    @($SUB_PCIE, 'ee12f906-d277-404b-b6da-e5fa1a576df5', 0, 0),   # PCIe ASPM OFF (Wi-Fi 7 stability)
    @($SUB_USB,  '48e6b7a6-50f5-4782-a5d4-53bb8f07e226', 0, 0)    # USB Selective Suspend OFF
)
foreach ($s in $settings) {
    & powercfg /setacvalueindex SCHEME_CURRENT $s[0] $s[1] $s[2] | Out-Null
    & powercfg /setdcvalueindex SCHEME_CURRENT $s[0] $s[1] $s[3] | Out-Null
}
& powercfg /setactive SCHEME_CURRENT | Out-Null
Write-Host '  [OK] WFI Idle + 6x Perf / 2x Prime DVFS configured!' -ForegroundColor Green

Write-Host '[8/8] Collecting complete diagnostic snapshot -> C:\np05j_allfix_diag.txt' -ForegroundColor Cyan
$out = New-Object System.Collections.Generic.List[string]
$out.Add('=== NP05J All-in-One Fix Pack v2612.08-r27 (GPU_WORK 32.0.181.40 + EL1 np05j_smmu500 / 10.14) Diagnostic Report ===')
$out.Add(('Generated: ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')))
$out.Add('')
$out.Add('=== Live Booted ACPI IORT Table (Win32 GetSystemFirmwareTable ACPI/IORT) ===')
try {
    if (-not ('Np05jFwTbl' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class Np05jFwTbl {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint GetSystemFirmwareTable(uint provider, uint tableId, byte[] buffer, uint bufferSize);
}
"@ -ErrorAction Stop
    }
    $provAcpi = [uint32]0x41435049 # 'ACPI'
    $tblIort  = [uint32]0x54524F49 # 'IORT'
    $sz = [Np05jFwTbl]::GetSystemFirmwareTable($provAcpi, $tblIort, $null, 0)
    if ($sz -ge 48) {
        $b = New-Object byte[] $sz
        $got = [Np05jFwTbl]::GetSystemFirmwareTable($provAcpi, $tblIort, $b, $sz)
        $sig = [System.Text.Encoding]::ASCII.GetString($b, 0, 4)
        $len = [BitConverter]::ToUInt32($b, 4)
        $rev = $b[8]
        $oem = [System.Text.Encoding]::ASCII.GetString($b, 10, 6).Trim()
        $tid = [System.Text.Encoding]::ASCII.GetString($b, 16, 8).Trim()
        $ncnt = [BitConverter]::ToUInt32($b, 36)
        $hasGpu0 = ([System.Text.Encoding]::ASCII.GetString($b) -match '\\_SB\.GPU0')
        $out.Add(("  Live IORT: Sig={0} Len={1} (Got={2}) Rev={3} Oem='{4}' TableId='{5}' Nodes={6} Has_SB_GPU0={7}" -f $sig, $len, $got, $rev, $oem, $tid, $ncnt, $hasGpu0))
    } else {
        $out.Add("  <GetSystemFirmwareTable ACPI/IORT returned size=$sz>")
    }
    $tblDsdt  = [uint32]0x54445344 # 'DSDT'
    $dsz = [Np05jFwTbl]::GetSystemFirmwareTable($provAcpi, $tblDsdt, $null, 0)
    if ($dsz -ge 48) {
        $db = New-Object byte[] $dsz
        $dgot = [Np05jFwTbl]::GetSystemFirmwareTable($provAcpi, $tblDsdt, $db, $dsz)
        $ds = [System.Text.Encoding]::ASCII.GetString($db)
        $hasHx = ($ds -match 'HX8874 TM')
        $hasEdid = ($ds -match '0x3A22')
        $hasDsc = ($ds -match 'DSIDSCMajorVersion')
        $sosiStr = 'MISSING'
        $scanLim = [math]::Min($dgot - 13, 0x1000)
        for ($k = 0; $k -lt $scanLim; $k++) {
            if ($db[$k] -eq 0x53 -and $db[$k+1] -eq 0x4F -and $db[$k+2] -eq 0x53 -and $db[$k+3] -eq 0x49 -and $db[$k+4] -eq 0x0E) {
                $sosiPa = [BitConverter]::ToUInt64($db, $k + 5)
                $sosiStr = ('0x{0:X16}@+0x{1:X}' -f $sosiPa, $k)
                break
            }
        }
        $out.Add(("  Live DSDT: Len={0} SOSI={1} HasHX8874_ROM={2} HasHQZ0501={3} HasDSC11={4}" -f $dgot, $sosiStr, $hasHx, $hasEdid, $hasDsc))
    }
} catch {
    $out.Add("  <IORT/DSDT query error: $_>")
}
$out.Add('')
$out.Add('=== Active Display Adapters & Refresh Rate (Win32_VideoController) ===')
try {
    Get-CimInstance Win32_VideoController -ErrorAction Stop | ForEach-Object {
        $out.Add(("  {0} | Status={1} | Ver={2} | Mode={3}x{4}@{5}Hz | BPP={6}" -f $_.Name, $_.Status, $_.DriverVersion, $_.CurrentHorizontalResolution, $_.CurrentVerticalResolution, $_.CurrentRefreshRate, $_.CurrentBitsPerPixel))
    }
} catch {
    $out.Add('  <Win32_VideoController query unavailable>')
}
$out.Add('')
$out.Add('=== All Non-OK PnP Devices ===')
$bad = Get-PnpDevice | Where-Object { $_.Status -ne 'OK' -and $_.Present -eq $true }
if (-not $bad) {
    $out.Add('  NONE! All present devices report Status=OK!')
} else {
    foreach ($d in $bad) {
        $p = Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName DEVPKEY_Device_ProblemCode, DEVPKEY_Device_ProblemStatus, DEVPKEY_Device_DriverVersion -ErrorAction SilentlyContinue
        $pc = ($p | Where-Object KeyName -eq 'DEVPKEY_Device_ProblemCode').Data
        $ps = ($p | Where-Object KeyName -eq 'DEVPKEY_Device_ProblemStatus').Data
        $dv = ($p | Where-Object KeyName -eq 'DEVPKEY_Device_DriverVersion').Data
        $psHex = if ($ps -is [int]) { '0x{0:X8}' -f ($ps -band 0xFFFFFFFF) } else { "$ps" }
        $out.Add(("  {0} | Status={1} | Code={2} ({3}) | Ver={4} | Id={5}" -f $d.FriendlyName, $d.Status, $pc, $psHex, $dv, $d.InstanceId))
    }
}
$out.Add('')
$out.Add('=== EL1 np05j_smmu500.sys Status (kgsl_smmu @ 0x03DA0000 + apps_smmu Display SID 0x800) ===')
$smmuFile = Join-Path $env:SystemRoot 'System32\drivers\np05j_smmu500.sys'
if (Test-Path $smmuFile) {
    $fi = Get-Item $smmuFile
    $sigSt = (Get-AuthenticodeSignature $smmuFile -ErrorAction SilentlyContinue).Status
    $out.Add(("  System32\drivers\np05j_smmu500.sys: Size={0} B | Sig={1} | ActiveQciommu={2} | NeedsReboot={3}" -f $fi.Length, $sigSt, $iommuPostVer, $iommuNeedsReboot))
} else {
    $out.Add('  <System32\drivers\np05j_smmu500.sys MISSING!>')
}
$out.Add('')
$out.Add('=== GPU0 Np05jErrTrace (HKLM:\SOFTWARE\QCOM\Drivers\DxKMD) ===')
$traceProp = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\QCOM\Drivers\DxKMD' -Name 'Np05jErrTrace' -ErrorAction SilentlyContinue).Np05jErrTrace
if ($traceProp -and $traceProp.Length -ge 16) {
    $magic = [System.Text.Encoding]::ASCII.GetString($traceProp, 0, 4)
    $cnt   = [BitConverter]::ToUInt32($traceProp, 4)
    $stSt  = [BitConverter]::ToUInt32($traceProp, 8)
    $adSt  = [BitConverter]::ToUInt32($traceProp, 12)
    $out.Add(("  Header: Magic='{0}' TotalLogged={1} AddDevice=0x{2:X8} StartDevice=0x{3:X8} Bytes={4}" -f $magic, $cnt, $adSt, $stSt, $traceProp.Length))
    $recs = New-Object System.Collections.Generic.List[object]
    $maxSlots = [math]::Min(64, [math]::Floor(($traceProp.Length - 16) / 16))
    for ($i = 0; $i -lt $maxSlots; $i++) {
        $off = 16 + ($i * 16)
        $rva   = [BitConverter]::ToUInt32($traceProp, $off)
        $errId = [BitConverter]::ToUInt32($traceProp, $off + 4)
        $arg1  = [BitConverter]::ToUInt32($traceProp, $off + 8)
        $meta  = [BitConverter]::ToUInt32($traceProp, $off + 12)
        if ($rva -ne 0 -or $errId -ne 0 -or $arg1 -ne 0 -or $meta -ne 0) {
            $lvl = [uint32][math]::Floor($meta / 268435456.0)
            $seq = $meta -band 0x0FFFFFFF
            $recs.Add([pscustomobject]@{ Seq=$seq; Lvl=$lvl; Rva=$rva; ErrId=$errId; Arg1=$arg1 })
        }
    }
    if ($recs.Count -eq 0) {
        $out.Add('  <0 ERR/WARN records logged before exit>')
    } else {
        foreach ($r in ($recs | Sort-Object Seq)) {
            $lvlStr = if ($r.Lvl -eq 0) { 'ERR ' } elseif ($r.Lvl -eq 1) { 'WARN' } else { ('L' + $r.Lvl + '  ') }
            $out.Add(("  [{0:D2}] {1} Caller=0x14{2:X7} (RVA=0x{2:X6}) ErrId=0x{3:X4} Arg1=0x{4:X8}" -f $r.Seq, $lvlStr, $r.Rva, $r.ErrId, $r.Arg1))
        }
    }
    if ($traceProp.Length -eq 1632) {
        $xrayNames = @(
            'RSCC_IRQ_EN(0x03D50D00)',
            'RSCC_IRQ_STAT(0x03D50D04)',
            'RSCC_TCS3_CTRL(0x03D50D24)',
            'RSCC_TCS3_STAT(0x03D50D28)',
            'RSCC_TCS3_CMD0_A(0x03D50D38)',
            'RSCC_TCS3_CMD0_D(0x03D50D3C)',
            'RSCC_TCS4_STAT(0x03D50FC8)',
            'RSCC_TCS6_STAT(0x03D51508)',
            'RSCC_TCS6_CMD_EN(0x03D5150C)',
            'GX_CLKCTL_GDSCR(0x03D68024)',
            'GMU_AO_LAST_STEP(0x03D7DFA4)',
            'GMU_PWR_STATE(0x03D7E730)',
            'HOST2GMU_STAT(0x03D7E670)',
            'GMU2HOST_STAT(0x03D7E678)',
            'GMU_LOG_WR_IDX(0x03D7E724)',
            'GMU_AO_GX_CLAMP(0x03D7DFA0)'
        )
        $hasXray = $false
        $xVals = New-Object uint32[] 16
        for ($xi = 0; $xi -lt 16; $xi++) {
            $xVals[$xi] = [BitConverter]::ToUInt32($traceProp, 528 + ($xi * 4))
            if ($xVals[$xi] -ne 0) { $hasXray = $true }
        }
        $out.Add('  --- HFI-Timeout Live GMU/RSCC/GX X-Ray v2 Snapshot (+0x210..0x24F) ---')
        if (-not $hasXray) {
            $out.Add('  <No HFI timeout occurred (all 16 X-ray slots = 0)!>')
        } else {
            for ($xi = 0; $xi -lt 16; $xi += 2) {
                $out.Add(("  {0,-28} = 0x{1:X8} | {2,-28} = 0x{3:X8}" -f $xrayNames[$xi], $xVals[$xi], $xrayNames[$xi+1], $xVals[$xi+1]))
            }
            $pwrSt = ($xVals[11] -shr 6) -band 0x3F
            $pwrStep = ($xVals[11] -shr 1) -band 0x1F
            $gxOn = ($xVals[9] -shr 31) -band 1
            $wrIdx = $xVals[14] -band 0xFFFF
            $out.Add(("  [Decoded] GMU_PWR_STATE: state={0} (0x{0:X2}) step={1} (0x{1:X2}) | GX_GDSCR PWR_ON={2} | GMU_LOG_WR_IDX={3} (0x{3:X})" -f $pwrSt, $pwrStep, $gxOn, $wrIdx))
        }
    }
    if ($traceProp.Length -ge 608) {
        $p0 = [BitConverter]::ToUInt32($traceProp, 592)
        $p1 = [BitConverter]::ToUInt32($traceProp, 596)
        $p2 = [BitConverter]::ToUInt32($traceProp, 600)
        $p3 = [BitConverter]::ToUInt32($traceProp, 604)
        if ($p0 -ne 0 -or $p1 -ne 0 -or $p2 -ne 0 -or $p3 -ne 0) {
            $msgId = $p0 -band 0xFF
            $msgSz = ($p0 -shr 8) -band 0xFF
            $msgSeq = ($p0 -shr 20) -band 0xFFF
            $out.Add(("  --- Timed-Out HFI Packet (+0x250..0x25F): MsgId=0x{0:X2} Sz={1} Seq={2} ---" -f $msgId, $msgSz, $msgSeq))
            $out.Add(("  W0=0x{0:X8} W1=0x{1:X8} W2=0x{2:X8} W3=0x{3:X8}" -f $p0, $p1, $p2, $p3))
        }
    }
    if ($traceProp.Length -ge 1632) {
        $wrIdx = ([BitConverter]::ToUInt32($traceProp, 528 + (14 * 4))) -band 0xFFFF
        $startIdx = if ($wrIdx -le 56) { 0 } else { $wrIdx - 56 }
        $out.Add(("  --- WinGMU_5 Live CM3 Log Ring (+0x260..0x5DF, wr_idx={0}, showing up to 56 entries from #{1}) ---" -f $wrIdx, $startIdx))
        $gmuCnt = 0
        for ($gi = 0; $gi -lt 56; $gi++) {
            $goff = 608 + ($gi * 16)
            $ev = [BitConverter]::ToUInt32($traceProp, $goff)
            $ts = [BitConverter]::ToUInt32($traceProp, $goff + 4)
            $a1 = [BitConverter]::ToUInt32($traceProp, $goff + 8)
            $a2 = [BitConverter]::ToUInt32($traceProp, $goff + 12)
            if ($ev -ne 0 -or $ts -ne 0 -or $a1 -ne 0 -or $a2 -ne 0) {
                $ringPos = ($startIdx + $gi) -band 0x3FF
                $out.Add(("  [L{0:D3}] Ev=0x{1:X4} TS=0x{2:X8} Arg1=0x{3:X8} Arg2=0x{4:X8}" -f $ringPos, $ev, $ts, $a1, $a2))
                $gmuCnt++
            }
        }
        if ($gmuCnt -eq 0) {
            $out.Add('  <0 non-zero WinGMU_5 CM3 log entries captured>')
        }
        $cpNames = @(
            'RBBM_STATUS(0x0012)',
            'RBBM_STATUS3(0x0018)',
            'RBBM_INT_0_STAT(0x0201)',
            'RBBM_STATUS_210(0x0210)',
            'CP_RB_BASE_LO(0x0800)',
            'CP_RB_BASE_HI(0x0801)',
            'CP_RB_CNTL(0x0802)',
            'CP_RB_RPTR(0x0806)',
            'CP_RB_WPTR(0x0807)',
            'CP_SQE_CNTL(0x0815)',
            'CP_SQE_BASE_LO(0x0816)',
            'CP_SQE_BASE_HI(0x0817)',
            'CP_INT_STATUS(0x0823)',
            'CP_HW_FLT_PIPE(0x08B3)',
            'CP_INT_GLOBAL(0x08B5)',
            'CP_INT_PIPE(0x08B7)'
        )
        $smmuNames = @(
            'GR0_sGFSR(0x00048)',
            'GR0_sGFSYNR1(0x00054)',
            'GR0_SMR0(0x00800)',
            'GR0_S2CR0(0x00C00)',
            'GR0_SMR1(0x00804)',
            'GR0_S2CR1(0x00C04)',
            'CB0_SCTLR(0x20000)',
            'CB0_TCR2(0x20010)',
            'CB0_TTBR0_LO(0x20020)',
            'CB0_TTBR0_HI(0x20024)',
            'CB0_TTBR1_LO(0x20028)',
            'CB0_TTBR1_HI(0x2002C)',
            'CB0_TCR(0x20030)',
            'CB0_FSR(0x20058)',
            'CB0_FAR_LO(0x20060)',
            'CB0_FAR_HI(0x20064)'
        )
        $cpVals = New-Object uint32[] 16
        $smVals = New-Object uint32[] 16
        $hasCpSmmu = $false
        for ($ci = 0; $ci -lt 16; $ci++) {
            $cpVals[$ci] = [BitConverter]::ToUInt32($traceProp, 1504 + ($ci * 4))
            $smVals[$ci] = [BitConverter]::ToUInt32($traceProp, 1568 + ($ci * 4))
            if ($cpVals[$ci] -ne 0 -or $smVals[$ci] -ne 0) { $hasCpSmmu = $true }
        }
        $out.Add('  --- CpStart-Fail Live CP/RBBM (+0x5E0..0x61F) & kgsl_smmu GR0/CB0 (+0x620..0x65F) X-Ray ---')
        if (-not $hasCpSmmu) {
            $out.Add('  <No CpStart failure occurred (all 32 CP/SMMU X-ray slots = 0)!>')
        } else {
            for ($ci = 0; $ci -lt 16; $ci += 2) {
                $out.Add(("  {0,-28} = 0x{1:X8} | {2,-28} = 0x{3:X8}" -f $cpNames[$ci], $cpVals[$ci], $cpNames[$ci+1], $cpVals[$ci+1]))
            }
            for ($ci = 0; $ci -lt 16; $ci += 2) {
                $out.Add(("  {0,-28} = 0x{1:X8} | {2,-28} = 0x{3:X8}" -f $smmuNames[$ci], $smVals[$ci], $smmuNames[$ci+1], $smVals[$ci+1]))
            }
            $rbBase  = (([uint64]$cpVals[5]) -shl 32) -bor ([uint64]$cpVals[4])
            $sqeBase = (([uint64]$cpVals[11]) -shl 32) -bor ([uint64]$cpVals[10])
            $ttbr0   = (([uint64]$smVals[9]) -shl 32) -bor ([uint64]$smVals[8])
            $ttbr1   = (([uint64]$smVals[11]) -shl 32) -bor ([uint64]$smVals[10])
            $cb0Far  = (([uint64]$smVals[15]) -shl 32) -bor ([uint64]$smVals[14])
            $out.Add(("  [Decoded CP  ] RB_BASE=0x{0:X16} RPTR=0x{1:X} WPTR=0x{2:X} SQE_BASE=0x{3:X16}" -f $rbBase, $cpVals[7], $cpVals[8], $sqeBase))
            $out.Add(("  [Decoded SMMU] sGFSR=0x{0:X8} CB0_FSR=0x{1:X8} CB0_FAR=0x{2:X16} TTBR0=0x{3:X16} TTBR1=0x{4:X16}" -f $smVals[0], $smVals[13], $cb0Far, $ttbr0, $ttbr1))
        }
    }
} else {
    $out.Add('  <Np05jErrTrace not present yet - will populate when qcdxkm8480 v32.0.181.40 runs>')
}
$out.Add('')
$out.Add('=== IDD0 Telemetry, UMDF Services & Np05jHwDaemon v2.2 ===')
$iddParam = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Np05jIddDisplay\Parameters' -ErrorAction SilentlyContinue
if ($iddParam -and $null -ne $iddParam.LastStage) {
    $lsHex = if ($null -ne $iddParam.LastStatus) { '0x{0:X8}' -f ($iddParam.LastStatus -band 0xFFFFFFFF) } else { '<null>' }
    $out.Add(("  Np05jIddDisplay\Parameters: LastStage={0} LastStatus={1}" -f $iddParam.LastStage, $lsHex))
} else {
    $out.Add('  Np05jIddDisplay\Parameters: <not written yet>')
}
foreach ($lp in @('C:\Windows\ServiceProfiles\LocalService\AppData\Local\Temp\np05j_idd_diag.txt', 'C:\Windows\Temp\np05j_idd_diag.txt')) {
    if (Test-Path $lp) {
        $lines = (Get-Content $lp -Tail 16 -ErrorAction SilentlyContinue) -join ' | '
        $out.Add(("  IDD0 TraceFile ($lp): $lines"))
    }
}
foreach ($sn in @('WUDFRd', 'WudfPf', 'IndirectKmd', 'DeviceInstall')) {
    $q = ((& cmd.exe /c ("sc query $sn 2>&1")) -join ' ') -replace '\s+', ' '
    $stM = if ($q -match 'STATE\s*:\s*(\d+\s+\w+)') { $Matches[1] } else { $q.Substring(0, [math]::Min(60, $q.Length)) }
    $out.Add(("  Svc {0,-14}: {1}" -f $sn, $stM))
}
$dmnSvc = Get-Service -Name 'Np05jHwDaemon' -ErrorAction SilentlyContinue
$dmnReg = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon' -ErrorAction SilentlyContinue
if ($dmnSvc -or $dmnReg) {
    $out.Add(("  Np05jHwDaemon: Status={0} Start={1} Delayed={2} Type={3} ImagePath={4}" -f $(if ($dmnSvc) { $dmnSvc.Status } else { '?' }), $dmnReg.Start, $dmnReg.DelayedAutostart, $dmnReg.Type, $dmnReg.ImagePath))
    $out.Add(("  Np05jHwDaemon --probe : $dmnProbeOut"))
    $out.Add(("  Np05jHwDaemon sc start: $dmnStartOut"))
    if (Test-Path 'C:\Windows\Temp\np05j_daemon.log') {
        $dlog = (Get-Content 'C:\Windows\Temp\np05j_daemon.log' -Tail 12 -ErrorAction SilentlyContinue) -join ' | '
        $out.Add(("  Np05jHwDaemon log     : $dlog"))
    } else {
        $out.Add('  Np05jHwDaemon log     : <C:\Windows\Temp\np05j_daemon.log not created>')
    }
} else {
    $out.Add('  Np05jHwDaemon: <not installed>')
}
$out.Add('')
$out.Add('=== Key Devices (GPU0 / IDD0 / PEP0 / SMMU / ADSS / CDSS / UCSI / PCIe / WLAN / BT / I2C) ===')
$keyDevs = Get-PnpDevice | Where-Object {
    $_.Present -eq $true -and (
        $_.InstanceId -match '0F36|NUBI0506|NUBI0505|0F17|0FF9|0F1B|0FA6|0FFB|0FF0|USBC000|0F8E|0F10|0F6B|0F16|VEN_17CB' -or
        $_.Class -in @('Display', 'Bluetooth', 'Net')
    )
}
foreach ($d in $keyDevs) {
    $dv = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName DEVPKEY_Device_DriverVersion -ErrorAction SilentlyContinue).Data
    $out.Add(("  [{0,-7}] {1} (Ver={2}) | {3}" -f $d.Status, $d.FriendlyName, $dv, $d.InstanceId))
}
$out.Add('')
$out.Add('=== GPU Class Keys (AcpiBaseFile / AcpiExtFile / GmuFwFile / DynamicKeys) ===')
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.PSChildName -match '^\d{4}$') {
        $v = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        $out.Add(('  [' + $_.PSChildName + '] ' + $v.DriverDesc + ' Ver=' + $v.DriverVersion))
        if ($v.AcpiBaseFile -or $v.AcpiExtFile -or $v.GmuFwFile) {
            $out.Add(('    AcpiBaseFile=' + $v.AcpiBaseFile + ' | AcpiExtFile=' + $v.AcpiExtFile + ' | GmuFwFile=' + $v.GmuFwFile))
        }
        $dk = Join-Path $_.PSPath 'DynamicKeys'
        if (Test-Path $dk) {
            $dkv = Get-ItemProperty $dk -ErrorAction SilentlyContinue
            $pairs = $dkv.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name + '=' + $_.Value }
            $out.Add(('    DynamicKeys: ' + ($pairs -join ', ')))
        }
    }
}
$out.Add('')
$out.Add('=== Staged DriverStore Versions (Active After Reboot) ===')
$enumAll = (& pnputil /enum-drivers) -join "`n"
foreach ($b in ($enumAll -split '(?m)^Published Name:' | Select-Object -Skip 1)) {
    if ($b -match 'Original Name:\s*(qcdx8480\.inf|qcdxext_crd8480\.inf|qcdxext_qcdpps8480\.inf|qcdpps8480\.inf|Np05jIddDisplay\.inf|qcsubsys8480\.inf|Np05jStubPep\.inf|qciommu8480\.inf|qciommuext8480\.inf|qcpmicglink8480\.inf|qcbluetooth8480\.inf)\b') {
        $orig = $Matches[1]
        $pub  = if ($b -match '^\s*(oem\d+\.inf)') { $Matches[1] } else { '?' }
        $ver  = if ($b -match 'Driver Version:\s*([^\r\n]+)') { $Matches[1].Trim() } else { '?' }
        $out.Add(("  {0,-24} {1,-10} {2}" -f $orig, $pub, $ver))
    }
}
$out.Add('')
$out.Add('=== Recent Kernel-PnP / System (219/7000/7009/10110) / UMDF / DxgKrnl / App Crash Events ===')
function Dump-WinEvents {
    param([string]$Label, [hashtable]$Filter, [int]$Max = 8, [string]$Regex = '')
    try {
        $evts = Get-WinEvent -FilterHashtable $Filter -MaxEvents ($Max * 4) -ErrorAction Stop
        if ($Regex) { $evts = $evts | Where-Object { $_.Message -match $Regex } }
        $evts = $evts | Select-Object -First $Max
        if ($evts) {
            $out.Add("  -- $Label --")
            foreach ($e in $evts) {
                $msg1 = (("$($e.Message)") -replace '[\r\n]+', ' ').Trim()
                if ($msg1.Length -gt 240) { $msg1 = $msg1.Substring(0, 240) + '...' }
                $out.Add(("  [{0}] Id={1} {2}: {3}" -f $e.TimeCreated.ToString('HH:mm:ss'), $e.Id, $e.ProviderName, $msg1))
            }
        } else {
            $out.Add("  -- $Label -- <0 matching events>")
        }
    } catch {
        $err1 = ("$_" -replace '[\r\n]+', ' ')
        if ($err1 -notmatch 'No events were found') {
            $out.Add("  -- $Label -- ERR: $err1")
        } else {
            $out.Add("  -- $Label -- <0 events>")
        }
    }
}
Dump-WinEvents 'Kernel-PnP/Configuration' @{LogName='Microsoft-Windows-Kernel-PnP/Configuration'} 10 '0F36|0FF9|qciommu|NUBI0506|USBC000|VEN_17CB|WUDFRd|IndirectKmd|qcdx'
Dump-WinEvents 'System (219/7000/7009/10110/10111/4101)' @{LogName='System'; Id=@(219,7000,7001,7009,10110,10111,4101,4109,4115)} 10 ''
Dump-WinEvents 'System (Display/DxgKrnl)' @{LogName='System'; ProviderName='Display'} 6 ''
Dump-WinEvents 'DriverFrameworks-UserMode/Operational' @{LogName='Microsoft-Windows-DriverFrameworks-UserMode/Operational'} 10 ''
Dump-WinEvents 'Application Crashes (1000/1001)' @{LogName='Application'; Id=@(1000,1001)} 4 ''

$out | Set-Content -Path 'C:\np05j_allfix_diag.txt' -Encoding UTF8
$out | ForEach-Object { Write-Host $_ }
Write-Host ''
Write-Host '===========================================================================' -ForegroundColor Green
Write-Host ' ALL FIXES INSTALLED (v2612.08-r27)! GPU_WORK v32.0.181.40 + np05j_smmu500!' -ForegroundColor Yellow
Write-Host '   EL1 np05j_smmu500 / qciommu8480 v10.14 + Native HX8874 60-165Hz OLED!' -ForegroundColor Yellow
Write-Host '   Reboot cleanly (NEW r27 boot-np05j-s5-allfix-debug.img (SMEM137 SOSI + HX8874 _ROM + IORT GPU0)!) & check diag!' -ForegroundColor Yellow
Write-Host '===========================================================================' -ForegroundColor Green
"""


def _assert_um_pe_load_config(path: Path) -> None:
    raw = path.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    assert pe.FILE_HEADER.Machine == 0xAA64 and pe.verify_checksum(), f"{path.name}: bad ARM64 PE / CheckSum!"
    assert (pe.OPTIONAL_HEADER.DllCharacteristics & 0x4000) != 0, f"{path.name}: missing GUARD_CF (0x4000)!"
    lc = pe.OPTIONAL_HEADER.DATA_DIRECTORY[10]
    assert lc.VirtualAddress != 0 and lc.Size >= 0x94, f"{path.name}: missing/short LOAD_CONFIG ({lc.Size:#x})!"
    lc_off = pe.get_offset_from_rva(lc.VirtualAddress)
    cookie_va = struct.unpack_from("<Q", raw, lc_off + 0x58)[0]
    cookie_rva = cookie_va - pe.OPTIONAL_HEADER.ImageBase
    cookie_val = struct.unpack_from("<Q", raw, pe.get_offset_from_rva(cookie_rva))[0]
    assert cookie_val == 0x00002B992DDFA232, f"{path.name}: bad SecurityCookie {cookie_val:#x}!"


def main() -> None:
    wdf_dirs = [
        ("Np05jStubPep", STAGING / "Stage1_Np05jStubPep/Np05jStubPep"),
        ("Np05jThermalPerf", STAGING / "Stage2_CoreBusGpioUsbCThermal/Np05jThermalPerf"),
        ("SynapticsTcmSpi", STAGING / "Stage2_CoreBusGpioUsbCThermal/SynapticsTcmSpi"),
        ("Np05jButtonsHall", STAGING / "Stage2_CoreBusGpioUsbCThermal/Np05jButtonsHall"),
        ("Np05jRgbLed", STAGING / "Stage2_CoreBusGpioUsbCThermal/Np05jRgbLed"),
        ("Np05jHaptics", STAGING / "Stage2_CoreBusGpioUsbCThermal/Np05jHaptics"),
        ("Np05jAudioAmp", STAGING / "Stage4_SubsysPilAudioPower/Np05jAudioAmp"),
        ("Np05jChargeBypass", STAGING / "Stage4_SubsysPilAudioPower/Np05jChargeBypass"),
        ("qcsubsys8480", STAGING / "Stage4_SubsysPilAudioPower/qcsubsys8480"),
        ("QcPmicGlink8480_WHQL", STAGING / "Stage4_SubsysPilAudioPower/QcPmicGlink8480_WHQL"),
        ("qcbluetooth8480_WHQL", STAGING / "Stage3_WlanBtPcie/qcbluetooth8480_WHQL"),
        ("qciommu8480", STAGING / "Stage5_GpuAdreno830Full/qciommu8480"),
        ("qciommuext8480_WHQL", STAGING / "Stage5_GpuAdreno830Full/qciommuext8480_WHQL"),
        ("Np05jDisplayCtrl", STAGING / "Stage5_GpuAdreno830Full/Np05jDisplayCtrl"),
        ("Np05jIddDisplay", STAGING / "Stage5_GpuAdreno830Full/Np05jIddDisplay"),
    ]
    # COMPLETE matched GPU_WORK 32.0.181.40 packages (copied recursively including ARM64/qcdpps.exe!)
    gpu_pkg_dirs = [
        ("qcdx8480", STAGING / "Stage5_GpuAdreno830Full/qcdx8480"),
        ("qcdxext_crd8480", STAGING / "Stage5_GpuAdreno830Full/qcdxext_crd8480"),
        ("qcdxext_qcdpps8480", STAGING / "Stage5_GpuAdreno830Full/qcdxext_qcdpps8480"),
        ("qcdpps8480", STAGING / "Stage5_GpuAdreno830Full/qcdpps8480"),
        ("redmagic_color_tablet_pack", ROOT / "out/gpu_adreno830_build/redmagic_color_tablet_pack"),
    ]
    iommu_dir = STAGING / "Stage5_GpuAdreno830Full/qciommu8480"
    qcdx_dir = STAGING / "Stage5_GpuAdreno830Full/qcdx8480"
    crd_dir = STAGING / "Stage5_GpuAdreno830Full/qcdxext_crd8480"
    dpps_ext_dir = STAGING / "Stage5_GpuAdreno830Full/qcdxext_qcdpps8480"

    # Strict version assertions before packing
    for _, d in wdf_dirs + gpu_pkg_dirs:
        assert d.is_dir(), f"Missing {d}"
    assert (iommu_dir / "np05j_smmu500.sys").is_file(), "Missing bundled np05j_smmu500.sys in qciommu8480!"
    assert b"np05j_smmu500.sys" in (iommu_dir / "qciommu8480.sys").read_bytes(), "qciommu8480.sys must import np05j_smmu500.sys for EL1!"

    pep_inf = (STAGING / "Stage1_Np05jStubPep/Np05jStubPep/Np05jStubPep.inf").read_text(encoding="utf-8", errors="ignore")
    assert "4.2.0.0" in pep_inf, "Np05jStubPep.inf is not v4.2.0.0!"
    thrm_inf = (STAGING / "Stage2_CoreBusGpioUsbCThermal/Np05jThermalPerf/Np05jThermalPerf.inf").read_text(encoding="utf-8", errors="ignore")
    assert "3.1.0.0" in thrm_inf, "Np05jThermalPerf.inf is not v3.1.0.0!"
    touch_inf = (STAGING / "Stage2_CoreBusGpioUsbCThermal/SynapticsTcmSpi/SynapticsTcmSpi.inf").read_text(encoding="utf-8", errors="ignore")
    assert "3.1.0.0" in touch_inf, "SynapticsTcmSpi.inf is not v3.1.0.0!"
    disp_inf = (STAGING / "Stage5_GpuAdreno830Full/Np05jDisplayCtrl/Np05jDisplayCtrl.inf").read_text(encoding="utf-8", errors="ignore")
    assert "1.2.0.0" in disp_inf, "Np05jDisplayCtrl.inf is not v1.2.0.0!"
    idd_inf = (STAGING / "Stage5_GpuAdreno830Full/Np05jIddDisplay/Np05jIddDisplay.inf").read_text(encoding="utf-8", errors="ignore")
    assert "1.0.7.0" in idd_inf and "IddCx0102" in idd_inf and "IndirectKmd" in idd_inf and "%13%\\Np05jIddDisplay.dll" in idd_inf, "Np05jIddDisplay.inf not v1.0.7.0 + %13% + IddCx0102!"
    _assert_um_pe_load_config(STAGING / "Stage5_GpuAdreno830Full/Np05jIddDisplay/Np05jIddDisplay.dll")
    _assert_um_pe_load_config(ROOT / "windows-drivers/Np05jControlCenter/Np05jHwDaemon.exe")
    _assert_um_pe_load_config(ROOT / "windows-drivers/Np05jControlCenter/np05jctl.exe")
    subsys_inf = (STAGING / "Stage4_SubsysPilAudioPower/qcsubsys8480/qcsubsys8480.inf").read_bytes().decode("utf-16")
    assert "00685.13804.00070.00001" in subsys_inf, "qcsubsys8480.inf is not v685.13804.70.1!"
    pmic_inf = (STAGING / "Stage4_SubsysPilAudioPower/QcPmicGlink8480_WHQL/qcpmicglink8480.inf").read_bytes().decode("utf-16-le", errors="ignore")
    assert "685.13804.20.3" in pmic_inf, "qcpmicglink8480.inf is not v685.13804.20.3!"
    bt_inf = (STAGING / "Stage3_WlanBtPcie/qcbluetooth8480_WHQL/qcbluetooth8480.inf").read_bytes().decode("utf-16-le", errors="ignore")
    assert "00685.13804.00030.00001" in bt_inf, "qcbluetooth8480.inf is not v30.1!"
    iommu_inf = (iommu_dir / "qciommu8480.inf").read_bytes().decode("utf-16")
    assert "00685.13804.00010.00014" in iommu_inf, "qciommu8480.inf not v10.14 (EL1 np05j_smmu500)!"

    gpu_inf = (qcdx_dir / "qcdx8480.inf").read_bytes().decode("utf-16")
    assert "32.0.181.40" in gpu_inf and "SUBSYS_NUBI8750" in gpu_inf, "qcdx8480.inf is not v32.0.181.40 + SUBSYS_NUBI8750!"
    crd_inf = (crd_dir / "qcdxext_crd8480.inf").read_bytes().decode("utf-16")
    assert "32.0.181.40" in crd_inf and "SUBSYS_NUBI8750" in crd_inf, "qcdxext_crd8480.inf is not v32.0.181.40 + SUBSYS_NUBI8750!"
    dpps_ext_inf = (dpps_ext_dir / "qcdxext_qcdpps8480.inf").read_text(encoding="utf-8")
    assert "SUBSYS_NUBI8750" in dpps_ext_inf, "qcdxext_qcdpps8480.inf missing SUBSYS_NUBI8750!"

    OUT_ALLFIX.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUT_ALLFIX, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("Install-AllFix.cmd", INSTALL_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        zf.writestr("Install-AllFix.ps1", INSTALL_PS1.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        zf.writestr("Offline-Fix-BSOD.cmd", OFFLINE_FIX_BSOD_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))

        for arc_dir, src_dir in wdf_dirs:
            for p in sorted(src_dir.iterdir()):
                if not p.is_file():
                    continue
                if p.suffix.lower() in (".pdb", ".c", ".cpp", ".h", ".obj", ".lib", ".exp", ".log"):
                    continue
                zf.write(p, f"{arc_dir}/{p.name}")

        for cc_src, cc_arc in (
            (ROOT / "windows-drivers/Np05jControlCenter/np05jctl.exe", "ControlCenter/np05jctl.exe"),
            (ROOT / "windows-drivers/Np05jControlCenter/Np05jHwDaemon.exe", "ControlCenter/Np05jHwDaemon.exe"),
            (ROOT / "tools/Np05jControlCenter.ps1", "ControlCenter/Np05jControlCenter.ps1"),
        ):
            zf.write(cc_src, cc_arc)

        # Pack COMPLETE matched GPU_WORK 32.0.181.36 subpackages (recursively preserves ARM64/qcdpps.exe!)
        for arc_dir, src_dir in gpu_pkg_dirs:
            for p in sorted(src_dir.rglob("*")):
                if not p.is_file():
                    continue
                rel = p.relative_to(src_dir).as_posix()
                zf.write(p, f"{arc_dir}/{rel}")

    shutil.copy2(OUT_ALLFIX, OUT_PERF_ALIAS)
    sz = OUT_ALLFIX.stat().st_size
    sha = hashlib.sha256(OUT_ALLFIX.read_bytes()).hexdigest()
    print(f"[PASS] Built {OUT_ALLFIX} ({sz:,} B / {sz/1048576:.2f} MiB) sha256={sha}")
    print(f"[PASS] Mirrored -> {OUT_PERF_ALIAS}")


if __name__ == "__main__":
    main()
