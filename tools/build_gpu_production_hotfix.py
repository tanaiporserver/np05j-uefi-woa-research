#!/usr/bin/env python3
r"""
build_gpu_production_hotfix.py — out/release/NP05J_GPU_Production_Policy_v2.5.zip

Adreno 830 (qcdx8480 v32.0.181.42) production power policy, no GPU driver reinstall needed:
  - Tier ICG (default): hardware clock gating ON (DisableICG=0), IFPC still off (SleepMode=0)
  - Balance DCVS re-tune: 120 Hz / 55% busy / 832 MHz reset (was 165 Hz / 42% / 967 MHz)
  - Np05jHwDaemon v2.5 enforces the policy and auto-rolls back one tier on any TDR (Display/4101),
    bugcheck (1001) or unexpected power loss (Kernel-Power/41) logged after the tier was applied
  - TdrDelay=5 / TdrDdiDelay=10 to avoid false TDR -> 0x116 under heavy GMU/HFI load
  - Restore_GPU_Safe.cmd: one-click return to the original bring-up values
"""

import hashlib
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
CC = ROOT / "windows-drivers" / "Np05jControlCenter"
OUT = ROOT / "out" / "release" / "NP05J_GPU_Production_Policy_v2.5.zip"

INSTALL = r"""@echo off
setlocal EnableExtensions
title NP05J Adreno 830 Production GPU Policy v2.5
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
pushd "%~dp0"
echo ============================================================================
echo  NP05J Adreno 830 Production GPU Policy v2.5
echo   - Hardware clock gating ON (cooler idle), IFPC off (stable)
echo   - Balance DCVS 120Hz / 55%% busy / 832 MHz reset
echo   - Np05jHwDaemon v2.5 auto-rollback on TDR / BSOD / power loss
echo ============================================================================
echo.
echo [1/4] Updating Np05jHwDaemon v2.5 + np05jctl...
mkdir "%ProgramFiles%\NP05J" >nul 2>&1
sc stop Np05jHwDaemon >nul 2>&1
taskkill /F /IM Np05jHwDaemon.exe >nul 2>&1
timeout /t 2 /nobreak >nul
copy /Y "%~dp0Np05jHwDaemon.exe" "%ProgramFiles%\NP05J\Np05jHwDaemon.exe" >nul
copy /Y "%~dp0np05jctl.exe" "%SystemRoot%\System32\np05jctl.exe" >nul
sc query Np05jHwDaemon >nul 2>&1 && (
    sc config Np05jHwDaemon binPath= "\"%ProgramFiles%\NP05J\Np05jHwDaemon.exe\"" start= delayed-auto >nul
) || (
    sc create Np05jHwDaemon binPath= "\"%ProgramFiles%\NP05J\Np05jHwDaemon.exe\"" type= own obj= LocalSystem start= delayed-auto DisplayName= "REDMAGIC Astra (NP05J) Hardware Daemon" >nul
)

echo [2/4] Applying GPU tier ICG + Balance DCVS...
set "P=HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters"
reg add "%P%" /v GpuAutoRollback /t REG_DWORD /d 1 /f >nul
reg add "%P%" /v GpuDcvsPreset /t REG_DWORD /d 1 /f >nul
"%SystemRoot%\System32\np05jctl.exe" gpu tier icg
"%SystemRoot%\System32\np05jctl.exe" gpu mode balance

echo [3/4] TDR headroom (TdrDelay=5, TdrDdiDelay=10)...
reg add "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" /v TdrDelay /t REG_DWORD /d 5 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" /v TdrDdiDelay /t REG_DWORD /d 10 /f >nul

echo [4/4] Starting daemon...
sc start Np05jHwDaemon >nul 2>&1
"%SystemRoot%\System32\np05jctl.exe" gpu status
echo.
echo REBOOT ONCE so qcdx8480 picks up the new GPU policy.
echo If anything looks wrong, run Restore_GPU_Safe.cmd (or: np05jctl gpu tier safe).
pause
"""

RESTORE = r"""@echo off
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo Restoring original NP05J bring-up GPU values (DisableICG=1, SleepMode=0)...
"%SystemRoot%\System32\np05jctl.exe" gpu tier safe
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v GpuPowerTier /t REG_DWORD /d 0 /f >nul
echo Done. Reboot to apply.
pause
"""

with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    zf.writestr("Install_GPU_Production_Policy.cmd", INSTALL.replace("\n", "\r\n").encode("utf-8"))
    zf.writestr("Restore_GPU_Safe.cmd", RESTORE.replace("\n", "\r\n").encode("utf-8"))
    for exe in ("Np05jHwDaemon.exe", "np05jctl.exe"):
        zf.write(CC / exe, exe)
with zipfile.ZipFile(OUT) as zf:
    assert zf.testzip() is None
print(f"[PASS] {OUT.name} {OUT.stat().st_size:,} B sha256={hashlib.sha256(OUT.read_bytes()).hexdigest()}")
