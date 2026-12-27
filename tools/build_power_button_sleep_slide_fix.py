#!/usr/bin/env python3
r"""
build_power_button_sleep_slide_fix.py — Builds standalone compact hotfix zip
out/release/NP05J_PowerButton_Sleep_SlideShutdown_Fix_v20261214.zip:
  - Np05jButtonsHall v2.11.0.0 (deterministic ReleaseTimer Hold >= 1.5 s even
    with 4x GpioInt connected, Dimmed DisplayState=2 sleep/hold parity,
    PendingLongUntil100ns re-arm race latch, 2-stage resilient wake)
  - Np05jHwDaemon v2.11 (instant boot listening, hardened 3-path
    SlideToShutDown.exe launcher w/ userenv + Winlogon/LocalSystem lockscreen
    fallback, INTSTEERLOAD=100 + PBUTTONACTION=1 enforcement)
  - Native S0ix unlock: removes stale CsEnabled / PlatformAoAcOverride=0,
    sets PBUTTONACTION=1 / SBUTTONACTION=1 / LIDACTION=1 / HIBERIDLE=0 while
    preserving CPMINCORES=100 / INTSTEERMODE=4 / INTSTEERLOAD=100 Gunyah guards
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
STG_BTN = ROOT / "out" / "np05j_driver_staging" / "Stage2_CoreBusGpioUsbCThermal" / "Np05jButtonsHall"
CC_DIR = ROOT / "windows-drivers" / "Np05jControlCenter"
CERT_DIR = ROOT / "out" / "testsign_certs"
WORK = ROOT / "out" / "build_powerbutton_sleep_slide_fix"
OUT_ZIP = ROOT / "out" / "release" / "NP05J_PowerButton_Sleep_SlideShutdown_Fix_v20261214.zip"

INSTALL_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J Power Button Sleep ^& Hold-to-SlideToShutDown Fix ^(2026-12-14^)

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
pushd "%~dp0"

echo ============================================================================
echo  NP05J ^(SM8750^) Power Button Sleep + 1.5s Hold SlideToShutDown Hotfix
echo   * Np05jButtonsHall v2.11.0.0 ^(ReleaseTimer Hold + Dimmed Sleep + Latch^)
echo   * Np05jHwDaemon v2.11 ^(Instant Listener + UserEnv + LockScreen SlideToShutDown^)
echo   * Unlocks Native Modern Standby S0ix ^(removes CsEnabled / PlatformAoAcOverride^)
echo   * Enforces PBUTTONACTION=1 Sleep + CPMINCORES=100 + INTSTEERMODE=4 + INTSTEERLOAD=100
echo ============================================================================
echo.

echo [1/5] Importing NP05J Test-Signing Certificates...
certutil -addstore -f ROOT ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_leaf.crt" >nul

echo [2/5] Unlocking Native Modern Standby ^(S0ix^) + Disabling S4 Hibernate...
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v CsEnabled /f >nul 2>&1
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v PlatformAoAcOverride /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabled /t REG_DWORD /d 0 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" /v HiberbootEnabled /t REG_DWORD /d 0 /f >nul
powercfg /hibernate off >nul 2>&1

echo [3/5] Installing Np05jButtonsHall v2.11.0.0 ^& Locking DriverStore ImagePath...
pnputil /add-driver ".\Np05jButtonsHall\Np05jButtonsHall.inf" /install >nul 2>&1
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jbuttonshall.inf_*") do (
    fc /b "%%F\Np05jButtonsHall.sys" ".\Np05jButtonsHall\Np05jButtonsHall.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jButtonsHall.sys" /f >nul
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall" /v Start /t REG_DWORD /d 3 /f >nul
    )
)
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters" /v PowerButtonEnable /t REG_DWORD /d 1 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters" /v HallLidSleepEnable /t REG_DWORD /d 1 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters" /v PowerLongPressMs /t REG_DWORD /d 1500 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters" /v WakeEscalateEnable /t REG_DWORD /d 1 /f >nul

echo [4/5] Deploying Np05jHwDaemon v2.11 ^(Immediate Auto-Start^) ^& Power Button Schemes...
sc stop Np05jHwDaemon >nul 2>&1
taskkill /F /IM Np05jHwDaemon.exe >nul 2>&1
timeout /t 1 /nobreak >nul
mkdir "%ProgramFiles%\NP05J" >nul 2>&1
mkdir "%ProgramData%\NP05J" >nul 2>&1
copy /Y ".\ControlCenter\Np05jHwDaemon.exe" "%ProgramFiles%\NP05J\Np05jHwDaemon.exe" >nul
copy /Y ".\ControlCenter\Apply_NP05J_Power_Thermal_SleepWake.ps1" "%ProgramData%\NP05J\Apply_NP05J_Power_Thermal_SleepWake.ps1" >nul 2>&1
copy /Y ".\ControlCenter\Diagnose_NP05J_Power_Thermal_Sleep.ps1" "%ProgramData%\NP05J\Diagnose_NP05J_Power_Thermal_Sleep.ps1" >nul 2>&1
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

for %%S in (SCHEME_CURRENT 381b4222-f694-41f0-9685-ff5bb260df2e 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c a1841308-3541-4fab-bc81-f71556f20b4a) do (
    for %%B in (7648efa3-dd9c-4e3e-b566-50f929386280 96996bc0-ad50-47ec-923b-6f41874dd9eb 5ca83367-6e45-459f-a27b-476b1d01c936) do (
        powercfg /setacvalueindex %%S 4f971e89-eebd-4455-a8de-9e59040e7347 %%B 1 >nul 2>&1
        powercfg /setdcvalueindex %%S 4f971e89-eebd-4455-a8de-9e59040e7347 %%B 1 >nul 2>&1
    )
    powercfg /setacvalueindex %%S 238c9fa8-0aad-41ed-83f4-97be242c8f20 9d7815a6-7ee4-497e-8888-515a05f02364 0 >nul 2>&1
    powercfg /setdcvalueindex %%S 238c9fa8-0aad-41ed-83f4-97be242c8f20 9d7815a6-7ee4-497e-8888-515a05f02364 0 >nul 2>&1
    powercfg /setacvalueindex %%S 238c9fa8-0aad-41ed-83f4-97be242c8f20 f15576e8-98b7-4186-b944-eafa664402d9 1 >nul 2>&1
    powercfg /setdcvalueindex %%S 238c9fa8-0aad-41ed-83f4-97be242c8f20 f15576e8-98b7-4186-b944-eafa664402d9 0 >nul 2>&1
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

echo [5/5] Verifying Status...
powercfg /a
sc query Np05jHwDaemon
powershell -NoProfile -Command "$d=Get-PnpDevice -InstanceId 'ACPI\NUBI0504\0' -ErrorAction SilentlyContinue; if ($d) { $v=(Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data; Write-Host ('Np05jButtonsHall DriverVersion : ' + $v) }"
echo.
echo ============================================================================
echo  [DONE] Power Button Sleep + Hold SlideToShutDown Fix Installed!
echo  IMPORTANT: Reboot ONCE with boot-np05j-s5-opt-v19.img ^(RAM-only test first:
echo    fastboot boot boot-np05j-s5-opt-v19.img^) so Windows clears the old
echo    PlatformAoAcOverride=0 kernel state and activates Modern Standby S0ix +
echo    Np05jButtonsHall v2.11.0.0!
echo ============================================================================
pause
"""

README_TXT = """NP05J (SM8750) Power Button Sleep & Hold-to-SlideToShutDown Hotfix (2026-12-14)
===================================================================================

What Was Fixed:
1. Power button did NOT enter Sleep mode:
   - Previous offline/online guards wrote PlatformAoAcOverride=0, CsEnabled=0, and
     PBUTTONACTION=4 (Turn Off Display only) across all schemes, disabling Modern Standby
     (S0ix) in the Windows kernel even when FACP had LOW_POWER_S0_IDLE_CAPABLE=1.
   - Fix removes CsEnabled / PlatformAoAcOverride and sets PBUTTONACTION=1 (Sleep),
     SBUTTONACTION=1 (Sleep), LIDACTION=1 (Sleep), HIBERIDLE=0 across all schemes.
   - Also fixes Np05jButtonsHall DisplayState == 2 (Dimmed) so short press sleeps and
     hold triggers SlideToShutDown even while the screen is dimmed.

2. Holding the Power button did NOT open SlideToShutDown:
   - With 4x GpioInt connected in Np05jButtonsHall, the safety poll drops to 2000 ms,
     so a 1.5 s hold missed the long-press check and fired Sleep on button release.
   - Np05jButtonsHall v2.11.0.0 arms ReleaseTimer at press start for PowerHoldDue100ns
     (1500 ms), handles boundary releases >= 1500 ms, and latches PendingLongUntil100ns
     (1000 ms) if Np05jHwDaemon is momentarily between inverted-call WAIT_EVENT polls.
   - Np05jHwDaemon v2.11 removes the 3 s startup sleep before opening \\\\.\\Np05jButtonsHall,
     switches to immediate auto-start (DelayedAutostart=0), passes a full userenv
     environment block to SlideToShutDown.exe, and adds a session-targeted LocalSystem
     (winsta0\\default + winsta0\\Winlogon) fallback for lock-screen invocations.

How to Install:
1. Boot Windows 11 ARM64 on NP05J using boot-np05j-s5-opt-v19.img (test RAM-only first:
   `fastboot boot boot-np05j-s5-opt-v19.img`).
2. Extract this zip and run `INSTALL_POWERBUTTON_SLEEP_SLIDE_FIX.cmd` as Administrator.
3. Reboot ONCE (again with `boot-np05j-s5-opt-v19.img`) so Windows clears cached
   PlatformAoAcOverride=0 and loads Np05jButtonsHall v2.11.0.0 + Np05jHwDaemon v2.11.
4. Test:
   - Short press Power button -> enters Modern Standby (S0ix) Sleep; press again to wake.
   - Hold Power button >= 1.5 s -> opens Windows SlideToShutDown UI.
   - Verify with `C:\\ProgramData\\NP05J\\Diagnose_NP05J_Power_Thermal_Sleep.ps1`.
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


def main() -> None:
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)

    btn_dst = WORK / "Np05jButtonsHall"
    btn_dst.mkdir()
    inf_txt = (STG_BTN / "Np05jButtonsHall.inf").read_text(encoding="utf-8")
    assert "2.11.0.0" in inf_txt, "Staged Np05jButtonsHall.inf is not v2.11.0.0!"
    for fn in ("Np05jButtonsHall.inf", "Np05jButtonsHall.sys", "Np05jButtonsHall.cat"):
        shutil.copy2(STG_BTN / fn, btn_dst / fn)

    ver = subprocess.run(
        [
            "osslsigncode", "verify",
            "-CAfile", str(CERT_DIR / "np05j_testsign.crt"),
            "-catalog", str(btn_dst / "Np05jButtonsHall.cat"),
            "-in", str(btn_dst / "Np05jButtonsHall.sys"),
        ],
        check=True, capture_output=True, text=True,
    )
    assert "Jan  1 00:00:00 2024 GMT" in ver.stdout and "Signature verification: ok" in ver.stdout, ver.stdout

    cc_dst = WORK / "ControlCenter"
    cc_dst.mkdir()
    dm_raw = (CC_DIR / "Np05jHwDaemon.exe").read_bytes()
    assert b"NP05J_DAEMON_PROBE_OK v2.11" in dm_raw, "Np05jHwDaemon.exe is not v2.11!"
    for fn in ("Np05jHwDaemon.exe", "Apply_NP05J_Power_Thermal_SleepWake.ps1", "Diagnose_NP05J_Power_Thermal_Sleep.ps1"):
        shutil.copy2(CC_DIR / fn, cc_dst / fn)

    certs_dst = WORK / "certs"
    certs_dst.mkdir()
    for fn in ("np05j_testsign.crt", "np05j_leaf.crt"):
        shutil.copy2(CERT_DIR / fn, certs_dst / fn)

    _lint_cmd_text("INSTALL_POWERBUTTON_SLEEP_SLIDE_FIX.cmd", INSTALL_CMD)
    (WORK / "INSTALL_POWERBUTTON_SLEEP_SLIDE_FIX.cmd").write_bytes(
        INSTALL_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii")
    )
    (WORK / "README_POWERBUTTON_FIX.txt").write_bytes(
        README_TXT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
    )

    tmp_zip = OUT_ZIP.with_suffix(".zip.tmp")
    if tmp_zip.exists():
        tmp_zip.unlink()
    with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rt, _, files in os.walk(WORK):
            for fn in sorted(files):
                fp = Path(rt) / fn
                zf.write(fp, fp.relative_to(WORK).as_posix())
    with zipfile.ZipFile(tmp_zip, "r") as zf:
        assert zf.testzip() is None
        members = zf.namelist()
    tmp_zip.replace(OUT_ZIP)

    sz = OUT_ZIP.stat().st_size
    sha = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    print(f"[PASS] Built {OUT_ZIP.name}: {sz:,} B ({sz / 1024:.1f} KiB), {len(members)} members")
    print(f"       SHA256: {sha}")


if __name__ == "__main__":
    main()
