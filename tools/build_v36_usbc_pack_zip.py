#!/usr/bin/env python3
"""
build_v36_usbc_pack_zip.py — Build NP05J_v36_USBC_Gen2_RoleSwitch_Pack.zip
Combines Phase A (UEFI v36 RELEASE+DEBUG + qcpep8750 v6.6.0.0) & Phase B (Np05jUsbFnFilter v1.0.0.0 + QcUrsExt_WHQL).
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
STG = ROOT / "out/np05j_driver_staging"
REL = ROOT / "out/release"
CERTS = ROOT / "out/testsign_certs"
OUT_ZIP = REL / "NP05J_v36_USBC_Gen2_RoleSwitch_Pack.zip"

CA_CRT = CERTS / "np05j_testsign.crt"
LEAF_CRT = CERTS / "np05j_leaf.crt"

INSTALL_LIVE_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J) — v36 USB-C 3.2 Gen 2 Role Switch Installer (Live)
(NET FILE||(powershell -NoProfile -Command "Start-Process '%~f0' -Verb RunAs" & exit /b))>nul 2>&1
pushd "%~dp0"

echo [1/4] Importing NP05J Test-Signing Certificates + Enabling TestSigning...
certutil -addstore -f ROOT ".\Certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\Certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\Certs\np05j_leaf.crt" >nul
bcdedit /set testsigning on >nul 2>&1
bcdedit /set nointegritychecks on >nul 2>&1

echo [2/4] Applying Standard Mobile Control\USBFN Configuration...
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

echo [3/4] Installing QcUrsExt, qcpep8750 v6.6.0.0, and Np05jUsbFnFilter v1.0.0.0...
pnputil /add-driver ".\Drivers\QcUrsExt_WHQL\qcursext.inf" /install
pnputil /add-driver ".\Drivers\qcpep8750\qcpep8750.inf" /install
pnputil /add-driver ".\Drivers\Np05jUsbFnFilter\Np05jUsbFnFilter.inf" /install

echo [4/4] Enforcing Service Parameters & Locking ImagePaths...
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcpep8750.inf_*") do (
    fc /b "%%F\qcpep8750.sys" ".\Drivers\qcpep8750\qcpep8750.sys" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcpep8750.sys" /f >nul
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750" /v Start /t REG_DWORD /d 0 /f >nul
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jusbfnfilter.inf_*") do (
    fc /b "%%F\Np05jUsbFnFilter.sys" ".\Drivers\Np05jUsbFnFilter\Np05jUsbFnFilter.sys" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jUsbFnFilter.sys" /f >nul
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter" /v Start /t REG_DWORD /d 3 /f >nul
    )
)

echo.
echo [DONE] Reboot via RAM-only fastboot test first:
echo   fastboot boot UEFI\boot-np05j-s5-opt-v36.img
echo Then run: powershell -ExecutionPolicy Bypass -File Diagnose_USBC_RoleSwitch.ps1
pause
"""

INSTALL_OFFLINE_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J) — v36 USB-C 3.2 Gen 2 Installer (Offline / WinPE)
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

echo [1/3] Injecting v36 Drivers via DISM...
dism /Image:%DrivePath%\ /Add-Driver /Driver:".\Drivers\QcUrsExt_WHQL\qcursext.inf" /ForceUnsigned
dism /Image:%DrivePath%\ /Add-Driver /Driver:".\Drivers\qcpep8750\qcpep8750.inf" /ForceUnsigned
dism /Image:%DrivePath%\ /Add-Driver /Driver:".\Drivers\Np05jUsbFnFilter\Np05jUsbFnFilter.inf" /ForceUnsigned

echo [2/3] Updating Offline SYSTEM Hive (Control\USBFN + Service Locks)...
reg unload HKLM\NP05J_V36_SYS >nul 2>&1
reg load HKLM\NP05J_V36_SYS "%DrivePath%\Windows\System32\Config\SYSTEM" || exit /b 1

set "NEW_PEP="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcpep8750.inf_*") do (
    fc /b "%%F\qcpep8750.sys" ".\Drivers\qcpep8750\qcpep8750.sys" >nul 2>&1 && set "NEW_PEP=%%~nxF"
)
set "NEW_UFN="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jusbfnfilter.inf_*") do (
    fc /b "%%F\Np05jUsbFnFilter.sys" ".\Drivers\Np05jUsbFnFilter\Np05jUsbFnFilter.sys" >nul 2>&1 && set "NEW_UFN=%%~nxF"
)

for %%C in (ControlSet001) do (
    reg add "HKLM\NP05J_V36_SYS\%%C\Control\USBFN" /v idVendor /t REG_DWORD /d 0x19D2 /f >nul
    reg add "HKLM\NP05J_V36_SYS\%%C\Control\USBFN" /v idProduct /t REG_DWORD /d 0x0509 /f >nul
    reg add "HKLM\NP05J_V36_SYS\%%C\Control\USBFN" /v bcdDevice /t REG_DWORD /d 0x0100 /f >nul
    reg add "HKLM\NP05J_V36_SYS\%%C\Control\USBFN" /v iSerialNumber /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V36_SYS\%%C\Control\USBFN" /v IncludeDefaultCfg /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_V36_SYS\%%C\Control\USBFN" /v ManufacturerString /t REG_SZ /d "nubia" /f >nul
    reg add "HKLM\NP05J_V36_SYS\%%C\Control\USBFN" /v ProductString /t REG_SZ /d "REDMAGIC Astra (NP05J)" /f >nul
    reg query "HKLM\NP05J_V36_SYS\%%C\Control\USBFN" /v CurrentConfiguration >nul 2>&1 || (
        reg add "HKLM\NP05J_V36_SYS\%%C\Control\USBFN" /v CurrentConfiguration /t REG_SZ /d "Default" /f >nul
    )
    if defined NEW_PEP (
        reg add "HKLM\NP05J_V36_SYS\%%C\Services\qcpep8750" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_PEP%\qcpep8750.sys" /f >nul
        reg add "HKLM\NP05J_V36_SYS\%%C\Services\qcpep8750" /v Start /t REG_DWORD /d 0 /f >nul
    )
    if defined NEW_UFN (
        reg add "HKLM\NP05J_V36_SYS\%%C\Services\Np05jUsbFnFilter" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_UFN%\Np05jUsbFnFilter.sys" /f >nul
        reg add "HKLM\NP05J_V36_SYS\%%C\Services\Np05jUsbFnFilter" /v Start /t REG_DWORD /d 3 /f >nul
        reg add "HKLM\NP05J_V36_SYS\%%C\Services\Np05jUsbFnFilter\Parameters" /v EnableGen2Ssp /t REG_DWORD /d 1 /f >nul
        reg add "HKLM\NP05J_V36_SYS\%%C\Services\Np05jUsbFnFilter\Parameters" /v DisableU1U2 /t REG_DWORD /d 1 /f >nul
        reg add "HKLM\NP05J_V36_SYS\%%C\Services\Np05jUsbFnFilter\Parameters" /v DisableLpm /t REG_DWORD /d 1 /f >nul
        reg add "HKLM\NP05J_V36_SYS\%%C\Services\Np05jUsbFnFilter\Parameters" /v ManageRepeater /t REG_DWORD /d 1 /f >nul
    )
)
reg unload HKLM\NP05J_V36_SYS

echo [3/3] Done! Safe-eject and boot RAM-only test:
echo   fastboot boot UEFI\boot-np05j-s5-opt-v36.img
pause
"""

DIAG_PS1 = r"""# Diagnose_USBC_RoleSwitch.ps1 — Inspect NP05J SM8750 USB-C Gen 2 Role Switch & USBFn Telemetry
Write-Host "=== 1. PnP USB / URS / USBFn Devices ===" -ForegroundColor Cyan
Get-PnpDevice | Where-Object {
    $_.InstanceId -match 'PNP0CA1|QCOMFFE1|USB\\ROOT_HUB|URS\\|USBFN' -or
    $_.FriendlyName -match 'USB|Synopsys|Role Switch|Function'
} | Select-Object Status, Class, FriendlyName, InstanceId | Format-Table -AutoSize

Write-Host "`n=== 2. Standard Mobile Control\USBFN Identity ===" -ForegroundColor Cyan
$usbfnPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\USBFN'
if (Test-Path $usbfnPath) {
    Get-ItemProperty $usbfnPath | Select-Object idVendor, idProduct, bcdDevice, iSerialNumber, IncludeDefaultCfg, ManufacturerString, ProductString, CurrentConfiguration | Format-List
} else {
    Write-Warning "Control\USBFN missing!"
}

Write-Host "=== 3. Np05jUsbFnFilter Hardware Telemetry ===" -ForegroundColor Cyan
$fltPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter\Parameters'
if (Test-Path $fltPath) {
    $p = Get-ItemProperty $fltPath
    $speedMap = @{ 0 = 'HS (480M)'; 1 = 'FS (12M)'; 4 = 'SS Gen1 (5G)'; 5 = 'SSP Gen2 (10G)' }
    $dcfgSpd = if ($null -ne $p.LastDcfg) { $p.LastDcfg -band 7 } else { -1 }
    $dstsSpd = if ($null -ne $p.LastDsts) { $p.LastDsts -band 7 } else { -1 }
    [pscustomobject]@{
        InDeviceMode   = $p.InDeviceMode
        ReapplyCount   = $p.ReapplyCount
        LastGsnpsid    = ('0x{0:X8}' -f [uint32]$p.LastGsnpsid)
        LastGcfg       = ('0x{0:X8}' -f [uint32]$p.LastGcfg)
        LastHspc       = ('0x{0:X8}' -f [uint32]$p.LastHspc)
        LastSspc       = ('0x{0:X8}' -f [uint32]$p.LastSspc)
        LastDcfg       = ('0x{0:X8} ({1})' -f [uint32]$p.LastDcfg, $speedMap[$dcfgSpd])
        LastDsts       = ('0x{0:X8} (Speed={1}, LinkState={2})' -f [uint32]$p.LastDsts, $speedMap[$dstsSpd], (([uint32]$p.LastDsts -shr 18) -band 0xF))
        LastLluctl     = ('0x{0:X8} (FORCE_GEN1={1})' -f [uint32]$p.LastLluctl, (([uint32]$p.LastLluctl -band 0x400) -ne 0))
        LastEusb2Apid  = $p.LastEusb2Apid
        LastEusb2Owned = $p.LastEusb2Owned
    } | Format-List
} else {
    Write-Host "Np05jUsbFnFilter Parameters telemetry not written yet (switch to Device Mode once)." -ForegroundColor Yellow
}
"""

README_TXT = """REDMAGIC Astra (NP05J / SM8750P) — Release v36: USB-C 3.2 Gen 2 Auto Role Switch (Phase A + B)
====================================================================================================

What's Included
---------------
1. UEFI/boot-np05j-s5-opt-v36.img (+ -debug.img):
   - URS0._DSD (RoleSwitchMode = 6 UCM External)
   - USB0._PS0 & USB0._DSM Function 1 (Post-reset SM8750 Host DWC3 Gen 2 + eUSB2 recovery)
   - USB0.RHUB.PRT2._DSM Function 5 (Disable U1/U2 LPM transitions on USB3 root hub port)
   - UFN0._PS0 / _PS3: Fixes old 0x00900000 BIT23 typo -> 0x10100000 (SW_SESSVLD_SEL | UTMI_OTG_VBUS_VALID)
     + 0x01000000 (SS_PHY_CTRL.LANE0_PWR_PRESENT) + DCFG.DEVSPD=5 (10 Gbps SSP) + LLUCTL.FORCE_GEN1=0
     + clean _PS3 release on Host return
   - PMGL.UPAN: QMP_COM_SW_RESET pulse, QOVR clear, QMOD programming, bounded PSTS PHYSTATUS polling
2. Drivers/qcpep8750/ (v6.6.0.0):
   - Classifies UFN alongside USB/URS0/XHCI in DpmStateMachine.c for USB power gating stability.
3. Drivers/Np05jUsbFnFilter/ (v1.0.0.0):
   - KMDF 1.33 Lower Filter for URS Function mode (ufxsynopsys.sys).
   - 20/100/300 ms post-reset timer reapplies DWC3 Gen 2 + U1/U2 quirks safely (never interrupts active U0).
   - Strict SpmiV7IsApidOwnedByEe0() guard for PM8550B eusb2-repeater@fd00 Host/Device clock bit toggling.
   - Standard Mobile Control\\USBFN identity: nubia / REDMAGIC Astra (NP05J) VID=0x19D2 PID=0x0509.
4. Drivers/QcUrsExt_WHQL/:
   - Qualcomm URS Extension (RoleSwitchMode = 6).

Safe RAM-Only Testing Instructions
----------------------------------
NEVER flash untested boot images directly to boot_a. Test via RAM-only fastboot first:
  1. Run Install_v36_Live.cmd (as Administrator) inside Windows, OR Install_v36_Offline_WinPE.cmd in WinPE.
  2. Reboot into fastboot and boot RAM-only:
       fastboot boot UEFI\\boot-np05j-s5-opt-v36.img
  3. Test Host mode (USB-C flash drive / hub at 10 Gbps) and Device mode (plug USB-C cable to Host PC).
  4. Inspect diagnostics:
       powershell -ExecutionPolicy Bypass -File Diagnose_USBC_RoleSwitch.ps1

Important Limitation Note (Phase C — Mobile MTP Responder)
----------------------------------------------------------
Windows 11 Desktop ARM64 does NOT ship an inbox USBFn MTP responder class driver (unlike Windows Phone /
Windows 10 Mobile / Android gadgetfs). Phase A + B completes full UCSI/URS hardware role switching,
USB 3.2 Gen 2 (10 Gbps SSP) link bring-up, and standard Mobile Control\\USBFN device descriptors;
a custom KMDF USBFn MTP class driver (Phase C) is required separately if PC MTP file transfer is needed.
"""


def main() -> None:
    files_to_check = [
        REL / "boot-np05j-s5-opt-v36.img",
        REL / "boot-np05j-s5-opt-v36-debug.img",
        CA_CRT,
        LEAF_CRT,
        STG / "Stage1_Np05jNativePep/qcpep8750/qcpep8750.sys",
        STG / "Stage1_Np05jNativePep/qcpep8750/qcpep8750.inf",
        STG / "Stage1_Np05jNativePep/qcpep8750/qcpep8750.cat",
        STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUsbFnFilter/Np05jUsbFnFilter.sys",
        STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUsbFnFilter/Np05jUsbFnFilter.inf",
        STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUsbFnFilter/Np05jUsbFnFilter.cat",
        STG / "Stage2_CoreBusGpioUsbCThermal/QcUrsExt_WHQL/qcursext.inf",
        STG / "Stage2_CoreBusGpioUsbCThermal/QcUrsExt_WHQL/qcursext.cat",
    ]
    for f in files_to_check:
        assert f.is_file(), f"Missing required v36 pack input: {f}"

    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if OUT_ZIP.exists():
        OUT_ZIP.unlink()

    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.write(REL / "boot-np05j-s5-opt-v36.img", "UEFI/boot-np05j-s5-opt-v36.img")
        zf.write(REL / "boot-np05j-s5-opt-v36-debug.img", "UEFI/boot-np05j-s5-opt-v36-debug.img")
        zf.write(CA_CRT, "Certs/np05j_testsign.crt")
        zf.write(LEAF_CRT, "Certs/np05j_leaf.crt")

        for pkg, sub in (
            (STG / "Stage1_Np05jNativePep/qcpep8750", "Drivers/qcpep8750"),
            (STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUsbFnFilter", "Drivers/Np05jUsbFnFilter"),
            (STG / "Stage2_CoreBusGpioUsbCThermal/QcUrsExt_WHQL", "Drivers/QcUrsExt_WHQL"),
        ):
            for p in sorted(pkg.iterdir()):
                if p.is_file():
                    zf.write(p, f"{sub}/{p.name}")

        zf.writestr("Install_v36_Live.cmd", INSTALL_LIVE_CMD.replace("\n", "\r\n").encode("utf-8"))
        zf.writestr("Install_v36_Offline_WinPE.cmd", INSTALL_OFFLINE_CMD.replace("\n", "\r\n").encode("utf-8"))
        zf.writestr("Diagnose_USBC_RoleSwitch.ps1", DIAG_PS1.encode("utf-8"))
        zf.writestr("README_v36.txt", README_TXT.replace("\n", "\r\n").encode("utf-8"))

    # Verify zip integrity + osslsigncode on extracted driver payloads
    with tempfile.TemporaryDirectory(prefix="np05j_v36_zip_chk_") as td:
        with zipfile.ZipFile(OUT_ZIP, "r") as zf:
            bad = zf.testzip()
            assert bad is None, f"Zip CRC corruption at {bad}"
            zf.extractall(td)
        tdp = Path(td)
        for drv in ("qcpep8750", "Np05jUsbFnFilter"):
            d = tdp / "Drivers" / drv
            subprocess.run(
                ["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(d / f"{drv}.cat"), "-in", str(d / f"{drv}.sys")],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run(
                ["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(d / f"{drv}.cat")],
                check=True,
                capture_output=True,
                text=True,
            )

    print(f"[PASS] Built & verified {OUT_ZIP} ({OUT_ZIP.stat().st_size:,} B)")


if __name__ == "__main__":
    main()
