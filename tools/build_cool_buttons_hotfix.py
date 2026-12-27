#!/usr/bin/env python3
r"""
build_cool_buttons_hotfix.py — Stages + Cat-v2 signs the v2.5 Surface-style button / cooler-idle
driver set and builds out/release/NP05J_CoolIdle_SurfaceButtons_Fix_v2.5.zip

  - Np05jButtonsHall v2.5.0.0 : Power hold 1.5 s -> SlideToShutDown, Power+VolUp screenshot,
                                Power+VolDown Ctrl+Alt+Del, short press on release
  - Np05jHwDaemon v2.4        : launches SlideToShutDown.exe in user session, cached registry reads
  - SynapticsTcmSpi v3.2.0.0  : screen-off doze (100 ms poll + IC wakeup-gesture mode) instead of 125-250 Hz
  - Np05jRgbLed v2.12.0.0     : LEDs dark + animation paused with screen off, adaptive TFA watchdog
  - Np05jThermalPerf v4.3.0.0 : (rebuilt) 10 s battery poll + cached tag
"""

import hashlib
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
WIN = ROOT / "windows-drivers"
STAGE = ROOT / "out" / "np05j_driver_staging" / "Stage2_CoreBusGpioUsbCThermal"
CERT_DIR = ROOT / "out" / "testsign_certs"
ROOT_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"
OUT_ZIP = ROOT / "out" / "release" / "NP05J_CoolIdle_SurfaceButtons_Fix_v2.5.zip"
DESKTOP_WORK = ROOT / "out" / "np05j_desktop_driver_pack_work"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2  # noqa: E402

DRIVERS = [
    ("Np05jButtonsHall", "acpi\\nubi0504", "2.5.0.0"),
    ("SynapticsTcmSpi", "acpi\\syna8874", "3.2.0.0"),
    ("Np05jRgbLed", "acpi\\nubi0502", "2.12.0.0"),
    ("Np05jThermalPerf", "acpi\\nubi0501", "4.3.0.0"),
]

INSTALL_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J) - Cool Idle + Surface Buttons Hotfix v2.5
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
pushd "%~dp0"
echo ============================================================================
echo  NP05J Cool Idle + Surface-Style Hardware Buttons Hotfix v2.5
echo   Power tap = screen off/on ^| Power hold 1.5s = Slide to shut down
echo   Power+VolUp = Screenshot ^| Power+VolDown = Ctrl+Alt+Del
echo ============================================================================
echo.
echo [1/4] Certificates ^& TestSigning...
certutil -addstore -f ROOT "%~dp0certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher "%~dp0certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher "%~dp0certs\np05j_leaf.crt" >nul
bcdedit /set {current} testsigning on >nul 2>&1

echo [2/4] Installing drivers...
for %%D in (Np05jButtonsHall SynapticsTcmSpi Np05jRgbLed Np05jThermalPerf) do (
    pnputil /add-driver "%~dp0%%D\%%D.inf" /install
    for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\%%D.inf_*") do (
        fc /b "%%F\%%D.sys" "%~dp0%%D\%%D.sys" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\SYSTEM\CurrentControlSet\Services\%%D" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\%%D.sys" /f >nul 2>&1
            echo   [OK] %%D -^> %%~nxF
        )
    )
)
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters" /v PowerLongPressMs /t REG_DWORD /d 1500 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters" /v SurfaceChordsEnable /t REG_DWORD /d 1 /f >nul

echo [3/4] Updating Np05jHwDaemon v2.4 + np05jctl...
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
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v PowerLongSlideToShutdown /t REG_DWORD /d 1 /f >nul
sc start Np05jHwDaemon >nul 2>&1

echo [4/4] Status:
powershell -NoProfile -Command "Get-PnpDevice | ? { $_.InstanceId -match 'NUBI0504|NUBI0502|NUBI0501|SYNA8874' } | ft Status,FriendlyName,InstanceId -AutoSize; Get-Service Np05jHwDaemon | ft Status,Name -AutoSize"
echo.
echo REBOOT ONCE to load the new drivers.
pause
"""


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"FAIL {' '.join(cmd)}\n{r.stdout}\n{r.stderr}")
    return r.stdout


def read_inf(p: Path) -> str:
    raw = p.read_bytes()
    enc = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
    return raw.decode(enc)


def main() -> None:
    for name, hwid, ver in DRIVERS:
        src = WIN / name
        dst = STAGE / name
        assert ver in read_inf(src / f"{name}.inf"), f"{name}.inf is not {ver}"
        cat = src / f"{name}.cat"
        build_signed_cat_v2(
            [(f"{name}.sys", str(src / f"{name}.sys"), False), (f"{name}.inf", str(src / f"{name}.inf"), False)],
            [hwid], str(cat), str(LEAF_CRT), str(LEAF_KEY), str(ROOT_CRT),
        )
        run(["osslsigncode", "verify", "-CAfile", str(ROOT_CRT), "-catalog", str(cat), "-in", str(src / f"{name}.sys")])
        dst.mkdir(parents=True, exist_ok=True)
        for ext in ("c", "inf", "sys", "cat"):
            shutil.copy2(src / f"{name}.{ext}", dst / f"{name}.{ext}")
        print(f"[STAGED] {name} v{ver} ({(dst / f'{name}.sys').stat().st_size:,} B)")

    tmp = OUT_ZIP.with_suffix(".zip.tmp")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("Install_CoolIdle_SurfaceButtons.cmd", INSTALL_CMD.replace("\n", "\r\n").encode("utf-8"))
        for c in ("np05j_testsign.crt", "np05j_leaf.crt"):
            zf.write(CERT_DIR / c, f"certs/{c}")
        for name, _, _ in DRIVERS:
            for ext in ("inf", "sys", "cat"):
                zf.write(STAGE / name / f"{name}.{ext}", f"{name}/{name}.{ext}")
        for exe in ("Np05jHwDaemon.exe", "np05jctl.exe"):
            zf.write(WIN / "Np05jControlCenter" / exe, f"ControlCenter/{exe}")
    with zipfile.ZipFile(tmp) as zf:
        assert zf.testzip() is None
    tmp.replace(OUT_ZIP)
    print(f"[PASS] {OUT_ZIP.name} {OUT_ZIP.stat().st_size:,} B sha256={hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()}")


if __name__ == "__main__":
    main()
