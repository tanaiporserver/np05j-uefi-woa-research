#!/usr/bin/env python3
"""
build_v37_50w_charge_fix_zip.py — Build NP05J_USBC_50W_ChargeStability_Fix_v37.zip
Packages:
  - Np05jUnifiedThermalGov v6.4.0.0 (Real ADSP BATT_TEMP 0x0C centi-degC NTC, battery-anchored
    skin proxy, emergency-only >=46C/48.5C thermal charge bypass, rate-limited TSENS slew)
  - Np05jChargeBypass v3.4.0.0 (Native 5A 50W-80W PPS unlimited default ICL, emergency-only
    >=48.5C skin cutoff, startup stale FCC_USER=0 / 3A ICL auto-recovery, ThermalAutoBypass reg)
  - NP05J Test-Signing Root + Leaf Certs + Install_Live.cmd + Install_Offline.cmd
"""
from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
STG = ROOT / "out/np05j_driver_staging"
REL = ROOT / "out/release"
CERTS = ROOT / "out/testsign_certs"
OUT_ZIP = REL / "NP05J_USBC_50W_ChargeStability_Fix_v37.zip"

INSTALL_LIVE_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J) — 50W USB-C PPS Charge Stability Fix (Live)
(NET FILE||(powershell -NoProfile -Command "Start-Process '%~f0' -Verb RunAs" & exit /b))>nul 2>&1
pushd "%~dp0"

echo [1/3] Importing NP05J Test-Signing Certificates...
certutil -addstore -f ROOT ".\Certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\Certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\Certs\np05j_leaf.crt" >nul

echo [2/3] Installing Np05jUnifiedThermalGov v6.4.0.0 & Np05jChargeBypass v3.4.0.0...
pnputil /add-driver ".\Drivers\Np05jUnifiedThermalGov\Np05jUnifiedThermalGov.inf" /install
pnputil /add-driver ".\Drivers\Np05jChargeBypass\Np05jChargeBypass.inf" /install

echo [3/3] Waiting 3 seconds for ADSP startup sync & verifying live status...
timeout /t 3 /nobreak >nul
if exist "C:\Program Files\NP05J\np05jctl.exe" (
    "C:\Program Files\NP05J\np05jctl.exe" status
) else (
    pnputil /enum-devices /instanceid "ACPI\NUBI0501\0"
    pnputil /enum-devices /instanceid "ACPI\NUBI0507\0"
)
echo.
echo [DONE] 50W USB-C PPS Charge Stability Fix installed (no reboot required).
pause
"""

INSTALL_OFFLINE_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J) — 50W USB-C PPS Charge Stability Fix (Offline / WinPE)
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
dism /Image:%DrivePath%\ /Add-Driver /Driver:".\Drivers\Np05jUnifiedThermalGov\Np05jUnifiedThermalGov.inf" /ForceUnsigned
dism /Image:%DrivePath%\ /Add-Driver /Driver:".\Drivers\Np05jChargeBypass\Np05jChargeBypass.inf" /ForceUnsigned
echo.
echo [DONE] Offline injection complete on %DrivePath%.
pause
"""

README_TXT = """REDMAGIC Astra (NP05J / SM8750P) — 50W USB-C PPS Charge Stability Fix (v37)
==========================================================================

Root Causes Fixed:
1. Np05jUnifiedThermalGov v6.4.0.0:
   - Reads real SM8750 ADSP battery NTC via IOCTL_NP05J_PMIC_BC_RAW BATT[0x0C] (centi-degC -> deci-degC)
     so [Battery] reports real temperature (e.g. 37.3 C) instead of 0.0 C / fake TSENS3-14 C.
   - Anchors chassis skin temperature proxy to real battery NTC + 20% (TSENS3 - Batt) when BATT[0x2A]==0.
   - Fixes ThermalPepArbiter: removes false ChargeBypassRecommended on brief CPU bursts (max_die >= 70 C)
     and normal 50W fast-charge battery temps (37-44 C); emergency-only cutoff at real Batt >= 46.0 C
     or Skin >= 48.5 C (releases <= 43.0 C / <= 45.0 C).
   - Fixes TsensVadcHub FilterSensor rate-limiting so Oryon Prime bursts don't latch forever as outliers.

2. Np05jChargeBypass v3.4.0.0:
   - Defaults MaxCurrentMa to 0 (unlimited / native ADSP 5A 50W-80W PPS) instead of clamping
     USB_INPUT_CURR_LIMIT to 3000 mA (3A).
   - Raises emergency skin cutoff from 44.0 C to 48.5 C so normal 50W fast charging is never interrupted.
   - Adds one-time startup ADSP sync on D0Entry to release stale FCC_USER=0 or <5A ICL clamps immediately.
   - Adds optional registry toggle HKLM\\SYSTEM\\CurrentControlSet\\Services\\Np05jChargeBypass\\Parameters\\ThermalAutoBypass
     (REG_DWORD: 1 = emergency-only default, 0 = manual/SOC-limit only).

Install:
  - Live Windows: Right-click Install_Live.cmd -> Run as administrator (no reboot required).
  - Offline / WinPE: Run Install_Offline.cmd.
"""


def main() -> None:
    REL.mkdir(parents=True, exist_ok=True)
    entries = [
        ("Certs/np05j_testsign.crt", CERTS / "np05j_testsign.crt"),
        ("Certs/np05j_leaf.crt", CERTS / "np05j_leaf.crt"),
        ("Drivers/Np05jUnifiedThermalGov/Np05jUnifiedThermalGov.sys",
         STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUnifiedThermalGov/Np05jUnifiedThermalGov.sys"),
        ("Drivers/Np05jUnifiedThermalGov/Np05jUnifiedThermalGov.inf",
         STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUnifiedThermalGov/Np05jUnifiedThermalGov.inf"),
        ("Drivers/Np05jUnifiedThermalGov/Np05jUnifiedThermalGov.cat",
         STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUnifiedThermalGov/Np05jUnifiedThermalGov.cat"),
        ("Drivers/Np05jChargeBypass/Np05jChargeBypass.sys",
         STG / "Stage4_SubsysPilAudioPower/Np05jChargeBypass/Np05jChargeBypass.sys"),
        ("Drivers/Np05jChargeBypass/Np05jChargeBypass.inf",
         STG / "Stage4_SubsysPilAudioPower/Np05jChargeBypass/Np05jChargeBypass.inf"),
        ("Drivers/Np05jChargeBypass/Np05jChargeBypass.cat",
         STG / "Stage4_SubsysPilAudioPower/Np05jChargeBypass/Np05jChargeBypass.cat"),
    ]
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arc, src in entries:
            assert src.is_file(), f"Missing {src}"
            zf.write(src, arc)
        zf.writestr("Install_Live.cmd", INSTALL_LIVE_CMD.replace("\n", "\r\n"))
        zf.writestr("Install_Offline.cmd", INSTALL_OFFLINE_CMD.replace("\n", "\r\n"))
        zf.writestr("README.txt", README_TXT.replace("\n", "\r\n"))

    raw = OUT_ZIP.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    md5 = hashlib.md5(raw).hexdigest()
    print(f"[PACK OK] {OUT_ZIP} ({len(raw):,} B)")
    print(f"  SHA-256: {sha}")
    print(f"  MD5    : {md5}")


if __name__ == "__main__":
    main()
