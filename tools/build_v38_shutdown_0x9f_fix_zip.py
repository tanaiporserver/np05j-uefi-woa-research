#!/usr/bin/env python3
"""
build_v38_shutdown_0x9f_fix_zip.py — Build NP05J_v38_Shutdown_0x9F_50WCharge_Fix.zip
Packages all P0/P1 BSOD 0x9F + Shutdown/Reboot + 50W USB-C Charge Stability drivers:
  - qcadcm8480 v5133.748.0.15 (S5/SSR Zero-Deadlock D0Exit/GslDeinit + WDF Idle=0)
  - Np05jAudioAmp v2.6.0.0 (PowerManaged=WdfFalse + InD0 fast-exit + S5 non-blocking D0Exit)
  - qcpep8750 v6.7.0.0 (20ms UFS/bootstat drain barrier + Shutdown SMC 0x84000008 ONLY NO PS_HOLD)
  - Np05jUnifiedThermalGov v6.4.0.0 (Real ADSP BATT[0x0C] NTC + 50W ChargeSafe emergency-only bypass)
  - Np05jChargeBypass v3.5.0.0 (Native 5A PPS ICL + StartupSync + PowerManaged=WdfFalse)
  - Np05jHaptics v3.4.0.0 (PowerManaged=WdfFalse + InD3 fast-exit)
  - Np05jMicroPump v1.2.0.0 (PowerManaged=WdfFalse + S5 non-blocking D0Exit)
  - Np05jButtonsHall v2.14.0.0 (PowerManaged=WdfFalse on EventQueue + DefaultQueue)
  - Np05jFmTag v1.2.0.0 (PowerManaged=WdfFalse + FmTagEvtD0Exit InD3 guard)
"""
from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
STG = ROOT / "out/np05j_driver_staging"
REL = ROOT / "out/release"
CERTS = ROOT / "out/testsign_certs"
OUT_ZIP = REL / "NP05J_v38_Shutdown_0x9F_50WCharge_Fix.zip"

PKGS = [
    ("qcadcm8480",            STG / "Stage4_SubsysPilAudioPower/qcadcm8480_NoSound_WHQL",       "qcadcm8480.inf"),
    ("Np05jAudioAmp",         STG / "Stage4_SubsysPilAudioPower/Np05jAudioAmp",                 "Np05jAudioAmp.inf"),
    ("qcpep8750",             STG / "Stage1_Np05jNativePep/qcpep8750",                          "qcpep8750.inf"),
    ("Np05jUnifiedThermalGov",STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUnifiedThermalGov",     "Np05jUnifiedThermalGov.inf"),
    ("Np05jChargeBypass",     STG / "Stage4_SubsysPilAudioPower/Np05jChargeBypass",             "Np05jChargeBypass.inf"),
    ("Np05jHaptics",          STG / "Stage2_CoreBusGpioUsbCThermal/Np05jHaptics",               "Np05jHaptics.inf"),
    ("Np05jMicroPump",        STG / "Stage2_CoreBusGpioUsbCThermal/Np05jMicroPump",             "Np05jMicroPump.inf"),
    ("Np05jButtonsHall",      STG / "Stage2_CoreBusGpioUsbCThermal/Np05jButtonsHall",           "Np05jButtonsHall.inf"),
    ("Np05jFmTag",            STG / "Stage2_CoreBusGpioUsbCThermal/Np05jFmTag",                 "Np05jFmTag.inf"),
]

INSTALL_LIVE_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J) — v38 Shutdown / BSOD 0x9F / 50W Charge Fix (Live)
(NET FILE||(powershell -NoProfile -Command "Start-Process '%~f0' -Verb RunAs" & exit /b))>nul 2>&1
pushd "%~dp0"

echo [1/3] Importing NP05J Test-Signing Certificates...
certutil -addstore -f ROOT ".\Certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\Certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\Certs\np05j_leaf.crt" >nul

echo [2/3] Installing v38 Shutdown / 0x9F / 50W Charge Drivers (9 packages)...
pnputil /add-driver ".\Drivers\Np05jAudioAmp\Np05jAudioAmp.inf" /install
pnputil /add-driver ".\Drivers\qcadcm8480\qcadcm8480.inf" /install
pnputil /add-driver ".\Drivers\qcpep8750\qcpep8750.inf" /install
pnputil /add-driver ".\Drivers\Np05jUnifiedThermalGov\Np05jUnifiedThermalGov.inf" /install
pnputil /add-driver ".\Drivers\Np05jChargeBypass\Np05jChargeBypass.inf" /install
pnputil /add-driver ".\Drivers\Np05jHaptics\Np05jHaptics.inf" /install
pnputil /add-driver ".\Drivers\Np05jMicroPump\Np05jMicroPump.inf" /install
pnputil /add-driver ".\Drivers\Np05jButtonsHall\Np05jButtonsHall.inf" /install
pnputil /add-driver ".\Drivers\Np05jFmTag\Np05jFmTag.inf" /install

echo [3/3] Locking qcpep8750 v6.7.0.0 ImagePath for boot-start (Start=0)...
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcpep8750.inf_*") do (
    fc /b "%%F\qcpep8750.sys" ".\Drivers\qcpep8750\qcpep8750.sys" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcpep8750.sys" /f >nul
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750" /v Start /t REG_DWORD /d 0 /f >nul
    )
)

echo.
echo [DONE] All 9 v38 drivers installed. Pair with boot-np05j-s5-opt-v38.img (fastboot boot first to test!).
pause
"""

INSTALL_OFFLINE_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J) — v38 Shutdown / BSOD 0x9F / 50W Charge Fix (Offline / WinPE)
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
for %%I in (
    ".\Drivers\Np05jAudioAmp\Np05jAudioAmp.inf"
    ".\Drivers\qcadcm8480\qcadcm8480.inf"
    ".\Drivers\qcpep8750\qcpep8750.inf"
    ".\Drivers\Np05jUnifiedThermalGov\Np05jUnifiedThermalGov.inf"
    ".\Drivers\Np05jChargeBypass\Np05jChargeBypass.inf"
    ".\Drivers\Np05jHaptics\Np05jHaptics.inf"
    ".\Drivers\Np05jMicroPump\Np05jMicroPump.inf"
    ".\Drivers\Np05jButtonsHall\Np05jButtonsHall.inf"
    ".\Drivers\Np05jFmTag\Np05jFmTag.inf"
) do (
    dism /Image:%DrivePath%\ /Add-Driver /Driver:%%I /ForceUnsigned
)
echo.
echo [DONE] Offline injection complete on %DrivePath%.
pause
"""

README_TXT = """REDMAGIC Astra (NP05J / SM8750P) — v38 Shutdown, BSOD 0x9F & 50W Charge Fix Pack
================================================================================

Fixes Included:
1. P0 BSOD 0x9F (0x3) 300-Second Shutdown Hang & ADSP SSR 0xC000038E Unload Hang:
   - Np05jAudioAmp v2.6.0.0: PowerManaged=WdfFalse, instant STATUS_SUCCESS in TfaEvtIoWrite when InD0==0,
     100ms bounded locks & non-blocking S5/D3Final exit.
   - qcadcm8480 v5133.748.0.15: Removed blocking ZwWriteFile(Np05jAudioAmp) and 7x GSL_HW_RSC PRM
     release from Np05jWrapGslDeinit (D3Final/SSR) and removed Np05jNotifyAmps from Np05jWrapD0Exit.

2. Clean Shutdown & Reboot (Zero false/false bootstat races):
   - qcpep8750 v6.7.0.0: 20ms dsb/isb + UFS/bootstat drain barrier before PSCI SMC; Shutdown issues
     PSCI_SYSTEM_OFF (0x84000008) ONLY (no MPM_PS_HOLD hard-reset).
   - PowerManaged=WdfFalse + InD3 fast-exit across Np05jChargeBypass v3.5.0.0, Np05jHaptics v3.4.0.0,
     Np05jMicroPump v1.2.0.0, Np05jButtonsHall v2.14.0.0, Np05jFmTag v1.2.0.0.

3. 50W USB-C PPS Charge Stability:
   - Np05jUnifiedThermalGov v6.4.0.0 (real ADSP BATT[0x0C] NTC + emergency-only >=46C/48.5C bypass).
   - Np05jChargeBypass v3.5.0.0 (native 5A PPS ICL + startup stale bypass/ICL auto-recovery).

Pair with Mu-Silicium UEFI boot-np05j-s5-opt-v38.img (ResetSystem.c Shutdown NO-PS_HOLD +
0-nit OLED Offline Charger Mode on androidboot.mode=charger: hold Power 0.8s to boot Windows,
unplug USB-C for 1.5s to power off cleanly).
"""


def main() -> None:
    REL.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(CERTS / "np05j_testsign.crt", "Certs/np05j_testsign.crt")
        zf.write(CERTS / "np05j_leaf.crt", "Certs/np05j_leaf.crt")
        for folder, pkg_dir, _inf in PKGS:
            assert pkg_dir.is_dir(), f"Missing {pkg_dir}"
            for f in sorted(pkg_dir.rglob("*")):
                if f.is_file():
                    rel = f.relative_to(pkg_dir).as_posix()
                    zf.write(f, f"Drivers/{folder}/{rel}")
        zf.writestr("Install_Live.cmd", INSTALL_LIVE_CMD.replace("\n", "\r\n"))
        zf.writestr("Install_Offline.cmd", INSTALL_OFFLINE_CMD.replace("\n", "\r\n"))
        zf.writestr("README.txt", README_TXT.replace("\n", "\r\n"))

    raw = OUT_ZIP.read_bytes()
    print(f"[PACK OK] {OUT_ZIP} ({len(raw):,} B)")
    print(f"  SHA-256: {hashlib.sha256(raw).hexdigest()}")
    print(f"  MD5    : {hashlib.md5(raw).hexdigest()}")


if __name__ == "__main__":
    main()
