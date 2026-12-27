#!/usr/bin/env python3
r"""
build_v39_usbc_host_fix_zip.py — Build NP05J_USBC_Gen2_Code43_HostFix_v39.zip
Packages:
  - UEFI v39 RELEASE + DEBUG (boot-np05j-s5-opt-v39.img, boot-np05j-s5-opt-v39-debug.img)
  - Np05jUsbFnFilter v2.0.0.0 (Unified Host + Function Lower Filter, Function INF)
  - Np05jUsbHostExt v2.0.0.0 (Host Extension INF for URS\VEN_PNP&DEV_0CA1&HOST)
  - QcUrsExt_WHQL (RoleSwitchMode=6)
  - Install_USBC_Fix_Live.cmd, Install_USBC_Fix_Offline_WinPE.cmd,
    Switch_USB_RoleMode.cmd, Diagnose_USBC_v39.ps1, README.txt
"""
from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
STG = ROOT / "out/np05j_driver_staging"
REL = ROOT / "out/release"
CERTS = ROOT / "out/testsign_certs"
OUT_ZIP = REL / "NP05J_USBC_Gen2_Code43_HostFix_v39.zip"

CA_CRT = CERTS / "np05j_testsign.crt"
LEAF_CRT = CERTS / "np05j_leaf.crt"

INSTALL_LIVE_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J) — v39 USB-C 3.2 Gen 2 + Code 43 + Host Fix Installer (Live)
(NET FILE||(powershell -NoProfile -Command "Start-Process '%~f0' -Verb RunAs" & exit /b))>nul 2>&1
pushd "%~dp0"

echo ============================================================================
echo  REDMAGIC Astra (NP05J / SM8750) — v39 USB-C 3.2 Gen 2 + Code 43 Host Fix
echo  - UEFI v39: 166-pair QMP PHY preserve/re-init + 5x SM8750 Host DWC3 regs
echo              + non-destructive PMGL.UPAN + self-VBUS interlock fix
echo  - Driver v2.0.0.0: Np05jUsbFnFilter + Np05jUsbHostExt (Host + Function)
echo              + PMIH0108 eusb2-repeater@fd00 Host/Device tuning + QMP init
echo ============================================================================

echo [1/5] Importing NP05J Test-Signing Certificates + Enabling TestSigning...
certutil -addstore -f ROOT ".\Certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\Certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\Certs\np05j_leaf.crt" >nul
bcdedit /set testsigning on >nul 2>&1
bcdedit /set nointegritychecks on >nul 2>&1

echo [2/5] Applying Standard Mobile Control\USBFN Configuration...
reg add "HKLM\SYSTEM\CurrentControlSet\Control\USBFN" /v idVendor /t REG_DWORD /d 0x19D2 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\USBFN" /v idProduct /t REG_DWORD /d 0x0509 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\USBFN" /v bcdDevice /t REG_DWORD /d 0x0100 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\USBFN" /v iSerialNumber /t REG_DWORD /d 1 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\USBFN" /v IncludeDefaultCfg /t REG_DWORD /d 1 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\USBFN" /v ManufacturerString /t REG_SZ /d "nubia" /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\USBFN" /v ProductString /t REG_SZ /d "REDMAGIC Astra (NP05J)" /f >nul
reg query "HKLM\SYSTEM\CurrentControlSet\Control\USBFN" /v CurrentConfiguration >nul 2>&1 || (
    reg add "HKLM\SYSTEM\CurrentControlSet\Control\USBFN" /v CurrentConfiguration /t REG_SZ /d "Default" /f >nul
)

echo [3/5] Installing QcUrsExt, Np05jUsbFnFilter v2.0.0.0, and Np05jUsbHostExt v2.0.0.0...
pnputil /add-driver ".\Drivers\QcUrsExt_WHQL\qcursext.inf" /install
pnputil /add-driver ".\Drivers\Np05jUsbFnFilter\Np05jUsbFnFilter.inf" /install
pnputil /add-driver ".\Drivers\Np05jUsbHostExt\Np05jUsbHostExt.inf" /install

echo [4/5] Locking Np05jUsbFnFilter v2.0 Service Path & Parameters...
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jusbfnfilter.inf_*") do (
    fc /b "%%F\Np05jUsbFnFilter.sys" ".\Drivers\Np05jUsbFnFilter\Np05jUsbFnFilter.sys" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jUsbFnFilter.sys" /f >nul
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter" /v Start /t REG_DWORD /d 3 /f >nul
    )
)
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter\Parameters" /v EnableGen2Ssp /t REG_DWORD /d 1 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter\Parameters" /v DisableU1U2 /t REG_DWORD /d 1 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter\Parameters" /v DisableLpm /t REG_DWORD /d 1 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter\Parameters" /v ManageRepeater /t REG_DWORD /d 1 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter\Parameters" /v ManageQmpPhy /t REG_DWORD /d 1 /f >nul

echo [5/5] Disabling Runtime Idle (IdleInWorkingState=0, D3ColdSupported=0) on URS0 / Host / RootHub...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$paths = @('HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\PNP0CA1\0\Device Parameters','HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOMFFE1\0\Device Parameters');" ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\URS\VEN_PNP&DEV_0CA1&HOST' -ErrorAction SilentlyContinue | ForEach-Object { $paths += ($_.PSPath + '\Device Parameters') };" ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USB\ROOT_HUB30' -ErrorAction SilentlyContinue | ForEach-Object { $paths += ($_.PSPath + '\Device Parameters') };" ^
  "foreach ($p in $paths) { if (Test-Path $p) { try { New-Item -Path ($p + '\WDF') -Force -ErrorAction SilentlyContinue | Out-Null; Set-ItemProperty -Path ($p + '\WDF') -Name 'IdleInWorkingState' -Type DWord -Value 0 -ErrorAction SilentlyContinue; Set-ItemProperty -Path $p -Name 'D3ColdSupported' -Type DWord -Value 0 -ErrorAction SilentlyContinue; Write-Host ('  [OK] ' + $p) } catch {} } }"

echo.
echo [DONE] Test UEFI v39 RAM-only first (NEVER flash untested boot images directly):
echo   fastboot boot UEFI\boot-np05j-s5-opt-v39.img
echo Then plug a USB-C 3.2 Gen 2 device or OTG hub and run:
echo   powershell -ExecutionPolicy Bypass -File Diagnose_USBC_v39.ps1
pause
"""

INSTALL_OFFLINE_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J) — v39 USB-C 3.2 Gen 2 Host Fix Installer (Offline / WinPE)
reg query "HKU\S-1-5-19" >nul 2>&1 || (
    echo [ERROR] Run as Administrator or inside WinPE.
    pause
    exit /b 1
)
pushd "%~dp0"

set "DrivePath="
for %%D in (C D E F G H I J K L M N O P Q R S T U V W X Y Z) do (
    if /I not "%%D:"=="%SystemDrive%" (
        if exist "%%D:\Windows\System32\Config\SYSTEM" (
            if not defined DrivePath set "DrivePath=%%D:"
        )
    )
)
if not defined DrivePath (
    echo [ERROR] No offline Windows volume found (excluding %SystemDrive%).
    pause
    exit /b 1
)
echo Target Offline Windows Volume: %DrivePath%

echo [1/3] Injecting v39 USB-C Host+Function Drivers via DISM...
dism /Image:%DrivePath%\ /Add-Driver /Driver:".\Drivers\QcUrsExt_WHQL\qcursext.inf" /ForceUnsigned
dism /Image:%DrivePath%\ /Add-Driver /Driver:".\Drivers\Np05jUsbFnFilter\Np05jUsbFnFilter.inf" /ForceUnsigned
dism /Image:%DrivePath%\ /Add-Driver /Driver:".\Drivers\Np05jUsbHostExt\Np05jUsbHostExt.inf" /ForceUnsigned

echo [2/3] Updating Offline SYSTEM Hive (Control\USBFN + Service Locks + IdleInWorkingState=0)...
reg unload HKLM\NP05J_V39_SYS >nul 2>&1
reg load HKLM\NP05J_V39_SYS "%DrivePath%\Windows\System32\Config\SYSTEM" || exit /b 1

set "NEW_UFN="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jusbfnfilter.inf_*") do (
    fc /b "%%F\Np05jUsbFnFilter.sys" ".\Drivers\Np05jUsbFnFilter\Np05jUsbFnFilter.sys" >nul 2>&1 && set "NEW_UFN=%%~nxF"
)

for %%C in (ControlSet001) do (
    reg add "HKLM\NP05J_V39_SYS\%%C\Control\USBFN" /v idVendor /t REG_DWORD /d 0x19D2 /f >nul
    reg add "HKLM\NP05J_V39_SYS\%%C\Control\USBFN" /v idProduct /t REG_DWORD /d 0x0509 /f >nul
    reg add "HKLM\NP05J_V39_SYS\%%C\Control\USBFN" /v bcdDevice /t REG_DWORD /d 0x0100 /f >nul
    reg add "HKLM\NP05J_V39_SYS\%%C\Control\USBFN" /v iSerialNumber /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V39_SYS\%%C\Control\USBFN" /v IncludeDefaultCfg /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V39_SYS\%%C\Control\USBFN" /v ManufacturerString /t REG_SZ /d "nubia" /f >nul
    reg add "HKLM\NP05J_V39_SYS\%%C\Control\USBFN" /v ProductString /t REG_SZ /d "REDMAGIC Astra (NP05J)" /f >nul
    reg query "HKLM\NP05J_V39_SYS\%%C\Control\USBFN" /v CurrentConfiguration >nul 2>&1 || (
        reg add "HKLM\NP05J_V39_SYS\%%C\Control\USBFN" /v CurrentConfiguration /t REG_SZ /d "Default" /f >nul
    )
    if defined NEW_UFN (
        reg add "HKLM\NP05J_V39_SYS\%%C\Services\Np05jUsbFnFilter" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_UFN%\Np05jUsbFnFilter.sys" /f >nul
        reg add "HKLM\NP05J_V39_SYS\%%C\Services\Np05jUsbFnFilter" /v Start /t REG_DWORD /d 3 /f >nul
    )
    reg add "HKLM\NP05J_V39_SYS\%%C\Services\Np05jUsbFnFilter\Parameters" /v EnableGen2Ssp /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V39_SYS\%%C\Services\Np05jUsbFnFilter\Parameters" /v DisableU1U2 /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V39_SYS\%%C\Services\Np05jUsbFnFilter\Parameters" /v DisableLpm /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V39_SYS\%%C\Services\Np05jUsbFnFilter\Parameters" /v ManageRepeater /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V39_SYS\%%C\Services\Np05jUsbFnFilter\Parameters" /v ManageQmpPhy /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V39_SYS\%%C\Enum\ACPI\PNP0CA1\0\Device Parameters" /v D3ColdSupported /t REG_DWORD /d 0 /f >nul 2>&1
    reg add "HKLM\NP05J_V39_SYS\%%C\Enum\ACPI\PNP0CA1\0\Device Parameters\WDF" /v IdleInWorkingState /t REG_DWORD /d 0 /f >nul 2>&1
)
reg unload HKLM\NP05J_V39_SYS

echo [3/3] Done! Safe-eject and boot RAM-only test:
echo   fastboot boot UEFI\boot-np05j-s5-opt-v39.img
pause
"""

SWITCH_ROLE_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J) — USB-C RoleSwitchMode Switcher (Auto vs Host-Only)
(NET FILE||(powershell -NoProfile -Command "Start-Process '%~f0' -Verb RunAs" & exit /b))>nul 2>&1

echo ============================================================================
echo  NP05J USB-C RoleSwitchMode Helper (ACPI\PNP0CA1\0)
echo ============================================================================
echo  Note on DRP Devices and 5V VBUS:
echo    - True UFP peripherals (USB-A OTG adapters, flash drives, mice, keyboards):
echo      ADSP ChargerPD automatically sources 5.1V VBUS in Auto mode (Mode 6).
echo    - Unpowered DRP hubs/docks/SSDs: NP05J's RSA-signed ADSP firmware uses
echo      Try.SNK (en-snk=1, en-src=0), so an unpowered DRP hub may negotiate as
echo      Source instead of Sink. For such hubs, plug PD power into the hub or use
echo      a USB-C-to-USB-A OTG adapter (5.1k Rd).
echo    - Mode 1 (Force Host-Only) keeps USBXHCI always attached in Windows even
echo      before UCSI reports UFP, useful for debugging Host enumeration.
echo.
echo  [1] Mode 6 = Auto Role Switch via UCSI (Default — Host + Device + PD)
echo  [2] Mode 1 = Force Host-Only (Always keep USBXHCI loaded)
echo  [3] Mode 2 = Force Device-Only (Always keep UFXSynopsys loaded)
echo  [Q] Quit
echo.
set /p CHOICE="Select mode [1/2/3/Q]: "
if /I "%CHOICE%"=="1" set "NEWMODE=6"
if /I "%CHOICE%"=="2" set "NEWMODE=1"
if /I "%CHOICE%"=="3" set "NEWMODE=2"
if not defined NEWMODE exit /b 0

reg add "HKLM\SYSTEM\CurrentControlSet\Enum\ACPI\PNP0CA1\0\Device Parameters" /v RoleSwitchMode /t REG_DWORD /d %NEWMODE% /f
echo.
echo [OK] Set RoleSwitchMode=%NEWMODE% on ACPI\PNP0CA1\0.
echo Restarting ACPI\PNP0CA1\0 (or reboot Windows to apply cleanly)...
pnputil /restart-device "ACPI\PNP0CA1\0"
pause
"""

DIAG_PS1 = r"""# Diagnose_USBC_v39.ps1 — Inspect NP05J SM8750 USB-C 3.2 Gen 2, QMP PHY, eUSB2 Repeater & Code 43 Status
Write-Host "=== 1. PnP USB / URS / Code 43 Check ===" -ForegroundColor Cyan
Get-PnpDevice | Where-Object {
    $_.InstanceId -match 'PNP0CA1|QCOMFFE1|USB\\ROOT_HUB|URS\\|USBFN|VID_0000' -or
    $_.FriendlyName -match 'USB|Synopsys|Role Switch|Function|Unknown USB'
} | Select-Object Status, Problem, Class, FriendlyName, InstanceId | Format-Table -AutoSize

Write-Host "=== 2. ACPI\PNP0CA1\0 RoleSwitchMode & Idle Policy ===" -ForegroundColor Cyan
$ursKey = 'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\PNP0CA1\0\Device Parameters'
if (Test-Path $ursKey) {
    $u = Get-ItemProperty $ursKey -ErrorAction SilentlyContinue
    $w = Get-ItemProperty ($ursKey + '\WDF') -ErrorAction SilentlyContinue
    [pscustomobject]@{
        RoleSwitchMode     = $u.RoleSwitchMode
        D3ColdSupported    = $u.D3ColdSupported
        IdleInWorkingState = $w.IdleInWorkingState
    } | Format-List
}

Write-Host "=== 3. Np05jUsbFnFilter v2.0 Hardware Telemetry (Host + Function + QMP + eUSB2) ===" -ForegroundColor Cyan
$fltPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter\Parameters'
if (Test-Path $fltPath) {
    $p = Get-ItemProperty $fltPath
    $roleMap = @{ 0 = 'Unknown'; 1 = 'HOST (xHCI)'; 2 = 'FUNCTION (USBFn)' }
    $pcs = if ($null -ne $p.LastPcsStatus1) { [uint32]$p.LastPcsStatus1 } else { 0xFFFFFFFF }
    $qmpOk = (($pcs -band 0x40) -eq 0) -and ($pcs -ne 0xFFFFFFFF)
    $er = if ($null -ne $p.LastEusb2Regs) { [uint32]$p.LastEusb2Regs } else { 0 }
    [pscustomobject]@{
        DriverVersion    = if ($null -ne $p.DriverVersion) { '0x{0:X8}' -f [uint32]$p.DriverVersion } else { 'v1.0 (old!)' }
        LastRole         = $roleMap[[int]$p.LastRole]
        InHostMode       = $p.InHostMode
        InDeviceMode     = $p.InDeviceMode
        ReapplyCount     = $p.ReapplyCount
        QmpReinitCount   = $p.QmpReinitCount
        LastGccQmpCbcr   = ('0x{0:X8}' -f [uint32]$p.LastGccQmpCbcr)
        LastPcsStatus1   = ('0x{0:X8} (QMP_LOCKED={1})' -f $pcs, $qmpOk)
        LastQmpTypeC     = ('0x{0:X8}' -f [uint32]$p.LastQmpTypeC)
        LastGsnpsid      = ('0x{0:X8}' -f [uint32]$p.LastGsnpsid)
        LastGcfg         = ('0x{0:X8}' -f [uint32]$p.LastGcfg)
        LastGctl         = ('0x{0:X8}' -f [uint32]$p.LastGctl)
        LastGuctl1       = ('0x{0:X8} (HS_HOST_RESUME={1})' -f [uint32]$p.LastGuctl1, (([uint32]$p.LastGuctl1 -band 0x400) -ne 0))
        LastGuctl3       = ('0x{0:X8} (RETRY_DIS={1})' -f [uint32]$p.LastGuctl3, (([uint32]$p.LastGuctl3 -band 0x10000) -ne 0))
        LastGsbuscfg1    = ('0x{0:X8}' -f [uint32]$p.LastGsbuscfg1)
        LastGrxthrcfg    = ('0x{0:X8}' -f [uint32]$p.LastGrxthrcfg)
        LastLu3Lfps      = ('0x{0:X8}' -f [uint32]$p.LastLu3Lfps)
        LastLluctl       = ('0x{0:X8} (FORCE_GEN1={1})' -f [uint32]$p.LastLluctl, (([uint32]$p.LastLluctl -band 0x400) -ne 0))
        LastEusb2Apid    = $p.LastEusb2Apid
        LastEusb2Owned   = $p.LastEusb2Owned
        LastEusb2Regs    = ('STATUS=0x{0:X2} EN_CTL1=0x{1:X2} FORCE_EN5=0x{2:X2} FORCE_VAL5=0x{3:X2}' -f (($er -shr 24) -band 0xFF), (($er -shr 16) -band 0xFF), (($er -shr 8) -band 0xFF), ($er -band 0xFF))
    } | Format-List
} else {
    Write-Warning "Np05jUsbFnFilter Parameters telemetry not written yet."
}
"""

README_TXT = """REDMAGIC Astra (NP05J / SM8750P) — Release v39: USB-C 3.2 Gen 2 + Code 43 + Host/VBUS Fix
============================================================================================

Root Causes Fixed in v39
------------------------
1. Dead USB 3.2 Port 2 (reported 3.0 / NoDeviceConnected):
   - Np05jUsbCTypeCDxe (ReadyToBoot) and DSDT PMGL.UPAN previously pulsed QMP DP_COM_SW_RESET /
     PCS_SW_RESET WITHOUT replaying the 166-pair SM8750 QMP USB3 SERDES/TX/RX/PCS init sequence
     from vendor_boot_5.dts, wiping out UsbConfigDxe's locked QMP PHY on every boot and attach!
   - Fixed in UEFI v39 (Np05jUsbCTypeCDxe skips reset if QMP already locked in matching mode/orientation
     and replays all 166 pairs whenever re-init is required; DSDT PMGL.UPAN updates GPIO61 + TYPEC_CTRL
     without blank-resetting QMP) and in Np05jUsbFnFilter v2.0.0.0 (replays all 166 QMP pairs safely at
     PASSIVE_LEVEL in Windows whenever PCS_STATUS1.BIT6 != 0 or CC orientation flips).
2. Port 1 USB 2.0 Code 43 (USB\\VID_0000&PID_0002, 0x40010000):
   - DSDT USB0._DSM(1) was missing 5 mandatory SM8750 M31 eUSB2 Host registers (GUCTL1 |= 0x81600400,
     GUCTL3 |= 0x00010000, GSBUSCFG1 |= 0x00001E00, GRXTHRCFG |= 0x04630000, LU3LFPSRXTIM 0x00060005),
     and forced QSCRATCH_GENERAL_CFG onto dead PIPE3 clock without checking PCS_STATUS1.BIT6.
   - PMIH0108 eusb2-repeater@fd00 (SPMI SID 7) was never programmed for Host mode (0x46=0x80,
     0x51=0x0A, 0x53=0x02, 0xE8|=0x40, 0xED|=0x40) in Windows because Np05jUsbFnFilter v1.0 only
     bound Function mode.
   - Fixed in BOTH DSDT v39 (USB0._DSM(1) + URS0 _S0W=0) and new Np05jUsbHostExt v2.0.0.0 Extension INF
     attaching Np05jUsbFnFilter.sys v2.0.0.0 as Lower Filter on URS\\VEN_PNP&DEV_0CA1&HOST.
3. Auto-Role VBUS 5V Handoff & DRP Behavior:
   - Fixed self-VBUS anti-backfeed bug in Np05jUsbCTypeCDxe.c where sourcing our own 5V VBUS tripped
     GetVbusDetectStatus() and turned VBUS OFF at ReadyToBoot.
   - Added Switch_USB_RoleMode.cmd (Mode 6 Auto <-> Mode 1 Host-Only) and IdleInWorkingState=0.
   - Note: NP05J's RSA-signed ADSP firmware (adsp_dtb.b01) sets Try.SNK (en-snk=1, en-src=0), so true
     UFP devices (USB-A OTG adapters, flash drives) receive 5.1V VBUS automatically, while unpowered
     DRP hubs/docks may negotiate as Source unless PD-powered or connected via a 5.1k Rd OTG adapter.

Safe RAM-Only Testing Instructions
----------------------------------
NEVER flash untested boot images directly to boot_a.
1. Run Install_USBC_Fix_Live.cmd (as Administrator) inside Windows (or Install_USBC_Fix_Offline_WinPE.cmd).
2. Reboot to fastboot and RAM-boot UEFI v39:
     fastboot boot UEFI\\boot-np05j-s5-opt-v39.img
3. Plug a USB-C 3.2 Gen 2 SSD / hub / OTG device and run:
     powershell -ExecutionPolicy Bypass -File Diagnose_USBC_v39.ps1
"""


def main() -> None:
    required = [
        REL / "boot-np05j-s5-opt-v39.img",
        REL / "boot-np05j-s5-opt-v39-debug.img",
        CA_CRT,
        LEAF_CRT,
        STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUsbFnFilter/Np05jUsbFnFilter.sys",
        STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUsbFnFilter/Np05jUsbFnFilter.inf",
        STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUsbFnFilter/Np05jUsbFnFilter.cat",
        STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUsbHostExt/Np05jUsbFnFilter.sys",
        STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUsbHostExt/Np05jUsbHostExt.inf",
        STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUsbHostExt/Np05jUsbHostExt.cat",
        STG / "Stage2_CoreBusGpioUsbCThermal/QcUrsExt_WHQL/qcursext.inf",
        STG / "Stage2_CoreBusGpioUsbCThermal/QcUrsExt_WHQL/qcursext.cat",
    ]
    for p in required:
        assert p.is_file(), f"Missing required input: {p}"

    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if OUT_ZIP.exists():
        OUT_ZIP.unlink()

    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("Install_USBC_Fix_Live.cmd", INSTALL_LIVE_CMD.replace("\n", "\r\n"))
        zf.writestr("Install_USBC_Fix_Offline_WinPE.cmd", INSTALL_OFFLINE_CMD.replace("\n", "\r\n"))
        zf.writestr("Switch_USB_RoleMode.cmd", SWITCH_ROLE_CMD.replace("\n", "\r\n"))
        zf.writestr("Diagnose_USBC_v39.ps1", DIAG_PS1.replace("\n", "\r\n"))
        zf.writestr("README.txt", README_TXT.replace("\n", "\r\n"))

        zf.write(REL / "boot-np05j-s5-opt-v39.img", "UEFI/boot-np05j-s5-opt-v39.img")
        zf.write(REL / "boot-np05j-s5-opt-v39-debug.img", "UEFI/boot-np05j-s5-opt-v39-debug.img")
        zf.write(CA_CRT, "Certs/np05j_testsign.crt")
        zf.write(LEAF_CRT, "Certs/np05j_leaf.crt")

        for pkg in ("Np05jUsbFnFilter", "Np05jUsbHostExt", "QcUrsExt_WHQL"):
            pkg_dir = STG / "Stage2_CoreBusGpioUsbCThermal" / pkg
            for f in sorted(pkg_dir.iterdir()):
                if f.is_file():
                    zf.write(f, f"Drivers/{pkg}/{f.name}")

    # Integrity verify zip
    with zipfile.ZipFile(OUT_ZIP, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"Corrupt zip member: {bad}"
        names = zf.namelist()

    data = OUT_ZIP.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    print(f"[PASS] Built {OUT_ZIP} ({len(data):,} B, {len(names)} files)")
    print(f"  SHA-256: {sha256}")
    print(f"  MD5:     {md5}")
    for n in names:
        print(f"  - {n}")


if __name__ == "__main__":
    main()
