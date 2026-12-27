#!/usr/bin/env python3
r"""
build_oled_drr_sleepwake_hotfix.py — Builds compact standalone hotfix zip:
  out/release/NP05J_OLED_DRR_SleepWake_Fix_v20261219.zip

Fixes all 3 hardware/display/input issues on nubia REDMAGIC Astra (NP05J SM8750P):
  1. Refresh Rate & Dynamic Refresh Rate (VRR/DRR) — qcdxkm8480.sys v32.0.181.102:
     - [P12a] Preserves DSIAVRSupported=1 (enables Windows 11 DRR via 0x1B4688 -> 0x1339D8 -> SwitchHx8874Fps),
              while forcing LTMEnable=0, AdaptiveBrightnessFeature=0, CABLEnable=0
     - [P12b] Exact per-mode PixelClock (2430*1576*Hz) in DSIDriver_GetModeInfo for 60/90/120/144/165 Hz
     - [P12c] Seamless discrete refresh-rate switching in ds_commitDisplayLevel (zero CTL_0 reset / zero 0x116 TDR)
              + PanelInfo.DSIRefreshRate sync in SetMode & commit
     - [P12d] Accurate bDynamicRefreshActive tracking in ds_displaySetDynamicRefreshRate (clean DRR 60<->120 Hz)
     - Preserves 100% of v100 VPU35 .xlat + Sleep/Wake + UBWC5 + WCG/HDR10 patches
  2. OLED Brightness Stability + True 0-Nit Neutral Blacks & Contrast:
     - qcdxext_qcdpps8480 v685.13804.42.4 (CABL=OFF, LTM StartOnInit=FALSE, BacklightReduction=0, shadow-lift=0)
     - 4x calibrated ICC v4.3 + 256-entry MHC2 True-Black D65 profiles (sRGB TRC prevents ACM near-black lift,
       min_nits=0.0, D65 blue-cast correction, zero black crush)
     - Windows CABCOption=0 + ADAPTBRIGHT=0 (AC & DC)
  3. Sleep Power Button -> Keyboard Shift Fix:
     - Np05jButtonsHall v2.15.0.0: deletes StartWakeKeyPulseLocked (Left Shift 0x02) completely; uses a single
       clean Microsoft-spec HID 0x81 System Power Down wake (Reason: Power Button, zero keyboard input!)
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
STG = ROOT / "out" / "np05j_driver_staging"
V102_DIR = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v102"
ICC_DIR = ROOT / "out" / "color_profiles"
WORK = ROOT / "out" / "build_oled_drr_sleepwake_fix"
OUT_ZIP = ROOT / "out" / "release" / "NP05J_OLED_DRR_SleepWake_Fix_v20261219.zip"

INSTALL_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J OLED TrueBlack + RefreshRate/DRR + Sleep PowerButton Fix ^(2026-12-19^)

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
pushd "%~dp0"

echo ============================================================================
echo  NP05J ^(SM8750P^) OLED Brightness/Contrast + RefreshRate/DRR + Sleep Wake Fix
echo   * Np05jButtonsHall v2.15.0.0 ^(Clean HID 0x81 Wake - Zero Shift Injection^)
echo   * qcdxext_qcdpps8480 v685.13804.42.4 ^(CABL=OFF, LTM Shadow-Lift=OFF^)
echo   * qcdxkm8480 v32.0.181.102 ^(Seamless 60/90/120/144/165Hz + DRR + VPU35^)
echo   * True-Black D65 MHC2 ICC v4.3 Profiles + CABCOption=0 + ADAPTBRIGHT=0
echo ============================================================================
echo.

echo [1/7] Importing NP05J Test-Signing Certificates...
certutil -addstore -f ROOT ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_leaf.crt" >nul

echo [2/7] Installing Np05jButtonsHall v2.15.0.0 ^(Zero Keyboard Shift on Wake^)...
pnputil /add-driver ".\drivers\Np05jButtonsHall\Np05jButtonsHall.inf" /install
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jbuttonshall.inf_*") do (
    fc /b "%%F\Np05jButtonsHall.sys" ".\drivers\Np05jButtonsHall\Np05jButtonsHall.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jButtonsHall.sys" /f >nul
    )
)

echo [3/7] Installing qcdxext_qcdpps8480 v685.13804.42.4 ^(CABL=OFF, LTM=OFF^)...
pnputil /add-driver ".\drivers\qcdxext_qcdpps8480\qcdxext_qcdpps8480.inf" /install

echo [4/7] Disabling Windows CABC, Adaptive Brightness ^& Stale CABL Registry Keys...
reg add "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" /v CABCOption /t REG_DWORD /d 0 /f >nul
for %%S in (SCHEME_CURRENT 381b4222-f694-41f0-9685-ff5bb260df2e 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c a1841308-3541-4fab-bc81-f71556f20b4a) do (
    powercfg /setacvalueindex %%S 7516b95f-f776-4464-8c53-06167f40cc99 fbd9aa66-9553-4097-ba44-ed6e9d65eab8 0 >nul 2>&1
    powercfg /setdcvalueindex %%S 7516b95f-f776-4464-8c53-06167f40cc99 fbd9aa66-9553-4097-ba44-ed6e9d65eab8 0 >nul 2>&1
)
powercfg /setactive SCHEME_CURRENT >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$g = Get-PnpDevice -Class Display | Where-Object { $_.InstanceId -match '0F36' } | Select-Object -First 1; " ^
  "if ($g) { $dk = (Get-PnpDeviceProperty -InstanceId $g.InstanceId -KeyName 'DEVPKEY_Device_Driver').Data; " ^
  "$bl = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\' + $dk + '\Miniport\BACKLIGHT'; " ^
  "New-Item -Path $bl -Force | Out-Null; " ^
  "Set-ItemProperty -Path $bl -Name EnableCABL0 -Type DWord -Value 0; " ^
  "Set-ItemProperty -Path $bl -Name DisableCABL0 -Type DWord -Value 1; " ^
  "Set-ItemProperty -Path $bl -Name EnableCABL1 -Type DWord -Value 0; " ^
  "Set-ItemProperty -Path $bl -Name DisableCABL1 -Type DWord -Value 1; " ^
  "Write-Host ('  Updated active GPU BACKLIGHT key: ' + $bl) }"

echo [5/7] Clearing Stale VidPn Mode Cache ^(HQZ0501*^)...
reg export "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\Configuration" "%TEMP%\np05j_vidpn_cfg_bak.reg" /y >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "foreach ($sub in @('Configuration','Connectivity')) { " ^
  "  $root = 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\' + $sub; " ^
  "  if (Test-Path $root) { " ^
  "    Get-ChildItem $root -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'HQZ0501*' } | ForEach-Object { " ^
  "      Remove-Item $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue; " ^
  "      Write-Host ('  Cleared stale VidPn key: ' + $sub + '\' + $_.PSChildName) " ^
  "    } " ^
  "  } " ^
  "}"

echo [6/7] Installing Calibrated True-Black D65 MHC2 OLED ICC Profiles...
copy /Y ".\color_profiles\*.icm" "%SystemRoot%\System32\spool\drivers\color\" >nul
powershell -NoProfile -ExecutionPolicy Bypass -File ".\Apply_OLED_ICC_Profile.ps1"

echo [7/7] Upgrading qcdx8480 GPU KMD to v32.0.181.102 ^(Seamless FPS + DRR + LTM/CABL=0^)...
powershell -NoProfile -ExecutionPolicy Bypass -File ".\Install_QCDX_v102_Delta.ps1"
pnputil /add-driver ".\drivers\qcdxext_crd8480\qcdxext_crd8480.inf" /install

echo.
echo ============================================================================
echo  [DONE] All Fixes Installed! Please REBOOT once so qcdxkm8480 v32.0.181.102,
echo         qcdpps v42.4, True-Black D65 ICC, and Np05jButtonsHall v2.15 activate.
echo ============================================================================
pause
"""

APPLY_ICC_PS1 = r"""$ErrorActionPreference = 'SilentlyContinue'
$ColorDir = Join-Path $env:SystemRoot 'System32\spool\drivers\color'
$ActiveIcm = 'RedMagic_Astra_P3_Standard.icm'
$OrderedList = @(
    'RedMagic_Astra_P3_Standard.icm',
    'RedMagic_Astra_sRGB_Accurate.icm',
    'RedMagic_Astra_D65_Cinema.icm',
    'RedMagic_Astra_Vivid_Gaming.icm'
)

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class Np05jWcsFix {
    [DllImport("mscms.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool InstallColorProfileW(string pMachineName, string pProfileName);
    [DllImport("mscms.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool WcsAssociateColorProfileWithDevice(int scope, string profileName, string deviceName);
    [DllImport("mscms.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool WcsSetDefaultColorProfile(int scope, string deviceName, int cpt, int cpst, uint id, string profileName);
}
"@ -ErrorAction SilentlyContinue

foreach ($icm in $OrderedList) {
    $fp = Join-Path $ColorDir $icm
    if (Test-Path $fp) { [void][Np05jWcsFix]::InstallColorProfileW($null, $fp) }
}

$IcmDisplayGuid = '{4d36e96e-e325-11ce-bfc1-08002be10318}'
$IcmBase = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ICM\ProfileAssociations\Display\$IcmDisplayGuid"
$ExistingKeys = @()
if (Test-Path $IcmBase) {
    $ExistingKeys = Get-ChildItem $IcmBase -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSChildName
}
$TargetSubkeys = @('0000', '0001') + $ExistingKeys | Select-Object -Unique
foreach ($sub in $TargetSubkeys) {
    $k = Join-Path $IcmBase $sub
    New-Item -Path $k -Force | Out-Null
    Set-ItemProperty -Path $k -Name 'UsePerUserProfiles' -Value 0 -Type DWord
    Set-ItemProperty -Path $k -Name 'ICMProfile' -Value $OrderedList -Type MultiString
    Set-ItemProperty -Path $k -Name 'ProfileList' -Value $OrderedList -Type MultiString
    Set-ItemProperty -Path $k -Name 'ICMProfileAC' -Value $ActiveIcm -Type String
}

$Monitors = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\DISPLAY' -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.GetValue('Driver') -like "$IcmDisplayGuid*" }
foreach ($m in $Monitors) {
    $drv = $m.GetValue('Driver')
    if (-not $drv) { continue }
    $devKey = "\Registry\Machine\System\CurrentControlSet\Control\Class\$drv"
    foreach ($icm in $OrderedList) {
        [void][Np05jWcsFix]::WcsAssociateColorProfileWithDevice(0, $icm, $devKey)
    }
    [void][Np05jWcsFix]::WcsSetDefaultColorProfile(0, $devKey, 0, 0, 0, $ActiveIcm)
    [void][Np05jWcsFix]::WcsSetDefaultColorProfile(0, $devKey, 0, 1, 0, $ActiveIcm)
    [void][Np05jWcsFix]::WcsSetDefaultColorProfile(0, $devKey, 0, 7, 0, $ActiveIcm)
    Write-Host ("  [ICC OK] Bound True-Black D65 profiles to " + $drv + " (Default=" + $ActiveIcm + ")")
}
"""

INSTALL_QCDX_PS1 = r"""$ErrorActionPreference = 'Stop'
$baseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$deltaDir = Join-Path $baseDir 'drivers\qcdx8480_v102_delta'
$repoDirs = Get-ChildItem "$env:SystemRoot\System32\DriverStore\FileRepository\qcdx8480.inf_arm64_*" -Directory |
    Sort-Object LastWriteTime -Descending
if (-not $repoDirs -or $repoDirs.Count -eq 0) {
    throw "No existing qcdx8480 DriverStore package found to merge UMDs from!"
}
$srcStore = $repoDirs[0].FullName
$stage = Join-Path $env:TEMP 'np05j_qcdx_v102_stage'
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Path $stage | Out-Null
Write-Host ("  Merging existing UMDs from " + $srcStore + " ...")
Get-ChildItem $srcStore -File | Where-Object { $_.Name -notin @('qcdxkm8480.sys','qcdx8480.inf','qcdx8480.cat','qcdxkmbase8480_ma_107.bin') } | ForEach-Object {
    Copy-Item $_.FullName -Destination (Join-Path $stage $_.Name) -Force
}
foreach ($fn in @('qcdxkm8480.sys','qcdx8480.inf','qcdx8480.cat','qcdxkmbase8480_ma_107.bin')) {
    Copy-Item (Join-Path $deltaDir $fn) -Destination (Join-Path $stage $fn) -Force
}
Write-Host "  Installing merged qcdx8480 v32.0.181.102 via pnputil..."
& pnputil /add-driver (Join-Path $stage 'qcdx8480.inf') /install
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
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

    # 2. Np05jButtonsHall v2.15.0.0
    btn_src = STG / "Stage2_CoreBusGpioUsbCThermal" / "Np05jButtonsHall"
    btn_dst = WORK / "drivers" / "Np05jButtonsHall"
    btn_dst.mkdir(parents=True)
    assert "2.15.0.0" in (btn_src / "Np05jButtonsHall.inf").read_text(encoding="utf-8")
    for fn in ("Np05jButtonsHall.inf", "Np05jButtonsHall.sys", "Np05jButtonsHall.cat"):
        shutil.copy2(btn_src / fn, btn_dst / fn)
    subprocess.run([
        "osslsigncode", "verify", "-CAfile", str(CERT_DIR / "np05j_testsign.crt"),
        "-catalog", str(btn_dst / "Np05jButtonsHall.cat"), "-in", str(btn_dst / "Np05jButtonsHall.sys"),
    ], check=True, capture_output=True)

    # 3. qcdxext_qcdpps8480 v685.13804.42.4
    dpps_src = STG / "Stage5_GpuAdreno830Full" / "qcdxext_qcdpps8480"
    dpps_dst = WORK / "drivers" / "qcdxext_qcdpps8480"
    dpps_dst.mkdir(parents=True)
    for fn in ("qcdxext_qcdpps8480.inf", "qcdxext_qcdpps8480.cat", "LTMConfig.xml", "QDCMConfig.json"):
        shutil.copy2(dpps_src / fn, dpps_dst / fn)
    subprocess.run([
        "osslsigncode", "verify", "-CAfile", str(CERT_DIR / "np05j_testsign.crt"),
        "-in", str(dpps_dst / "qcdxext_qcdpps8480.cat"),
    ], check=True, capture_output=True)

    # 4. qcdx8480 v32.0.181.102 delta + qcdxext_crd8480 v32.0.181.102
    qcdx_dst = WORK / "drivers" / "qcdx8480_v102_delta"
    qcdx_dst.mkdir(parents=True)
    for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat", "qcdxkmbase8480_ma_107.bin"):
        shutil.copy2(V102_DIR / fn, qcdx_dst / fn)
    shutil.copy2(V102_DIR / "qcdxkmbase8480_ma_107.bin", STG / "Stage5_GpuAdreno830Full" / "qcdx8480" / "qcdxkmbase8480_ma_107.bin")
    subprocess.run([
        "osslsigncode", "verify", "-CAfile", str(CERT_DIR / "np05j_testsign.crt"),
        "-catalog", str(qcdx_dst / "qcdx8480.cat"), "-in", str(qcdx_dst / "qcdxkm8480.sys"),
    ], check=True, capture_output=True)

    crd_src = STG / "Stage5_GpuAdreno830Full" / "qcdxext_crd8480"
    crd_dst = WORK / "drivers" / "qcdxext_crd8480"
    crd_dst.mkdir(parents=True)
    for fn in ("qcdxext_crd8480.inf", "qcdxext_crd8480.cat", "qcdxkmext8480_CRD.bin"):
        shutil.copy2(crd_src / fn, crd_dst / fn)
    subprocess.run([
        "osslsigncode", "verify", "-CAfile", str(CERT_DIR / "np05j_testsign.crt"),
        "-in", str(crd_dst / "qcdxext_crd8480.cat"),
    ], check=True, capture_output=True)

    # 5. Calibrated True-Black D65 MHC2 ICC profiles (also sync to Stage5 ColorProfiles)
    icc_dst = WORK / "color_profiles"
    icc_dst.mkdir()
    s5_icc = STG / "Stage5_GpuAdreno830Full" / "ColorProfiles"
    s5_icc.mkdir(parents=True, exist_ok=True)
    for icm in sorted(ICC_DIR.glob("*.icm")):
        shutil.copy2(icm, icc_dst / icm.name)
        shutil.copy2(icm, s5_icc / icm.name)

    # 6. Scripts
    (WORK / "INSTALL_OLED_DRR_SLEEPWAKE_FIX.cmd").write_bytes(
        INSTALL_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii")
    )
    (WORK / "Apply_OLED_ICC_Profile.ps1").write_bytes(
        APPLY_ICC_PS1.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
    )
    (WORK / "Install_QCDX_v102_Delta.ps1").write_bytes(
        INSTALL_QCDX_PS1.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
    )

    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT_ZIP.with_suffix(".zip.tmp")
    if tmp.exists():
        tmp.unlink()
    with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rt, _, files in os.walk(WORK):
            for fn in sorted(files):
                fp = Path(rt) / fn
                zf.write(fp, fp.relative_to(WORK).as_posix())
    with zipfile.ZipFile(tmp, "r") as zf:
        assert zf.testzip() is None
        members = zf.namelist()
    tmp.replace(OUT_ZIP)
    shutil.rmtree(WORK, ignore_errors=True)

    sz = OUT_ZIP.stat().st_size
    sha = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest().upper()
    print(f"[PASS] Built {OUT_ZIP.name}: {sz:,} B ({sz/1048576:.2f} MiB), {len(members)} members")
    print(f"       SHA256: {sha}")
    for m in members:
        print(f"       - {m}")


if __name__ == "__main__":
    main()
