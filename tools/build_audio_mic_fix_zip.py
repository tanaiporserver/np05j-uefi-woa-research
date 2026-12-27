#!/usr/bin/env python3
"""
build_audio_mic_fix_zip.py — Build standalone 1-click hotfix zip:
  out/release/NP05J_Audio_Mic_DesktopFix_v2.4.zip

Fixes Audio dropping after Desktop logon & broken built-in dual-mic bringup:
  - Np05jAudioAmp v2.4.0.0 (embedded 51 ZTE tfa98xx.cnt bitfields Left 0x34 / Right 0x35,
    250ms SPB timeout, lazy SPB/rev recovery, post-BCLK 150ms fast rearm, continuous active-stream watchdog,
    automatic WCD9395/SWR2/TX_MACRO dual-mic bringup + live link verify + D0Exit sleep reset, IdleInWorkingState=0)
  - qcadcm8480 v5133.748.0.14 (split Core/Mic vs PRI_MI2S_IBIT PRM state + post-GSL_OPEN amp wake + IdleInWorkingState=0)
  - qcasd8480 v5118.125.0.7, qcaucd8480 v685.13804.10.6, qcascd8480 v5145.1342.0.3, qcsubsys8480 v685.13804.70.13 (IdleInWorkingState=0)
  - np05jctl.exe v2.14 (with `np05jctl audio` & `np05jctl mic` diagnostics/recovery)
  - Fixed AudioBringup Check_Audio_After_Reboot scripts (targeting \\\\.\\Np05jAudioAmp)
  - Live (INSTALL_LIVE.cmd), Pure-CMD Offline (INSTALL_OFFLINE.cmd), and CHECK_AUDIO_AND_MIC.cmd
"""
import hashlib
import os
import re
import shutil
import tempfile
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
STAGING = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower"
AB_DIR = ROOT / "out" / "np05j_desktop_driver_pack_work" / "tools" / "AudioBringup"
CTL_EXE = ROOT / "windows-drivers" / "Np05jControlCenter" / "np05jctl.exe"
OUT_ZIP = ROOT / "out" / "release" / "NP05J_Audio_Mic_DesktopFix_v2.4.zip"

DRIVER_SOURCES = [
    ("Np05jAudioAmp", "Np05jAudioAmp", "Np05jAudioAmp.inf"),
    ("qcadcm8480",    "qcadcm8480_NoSound_WHQL", "qcadcm8480.inf"),
    ("qcasd8480",     "qcasd8480_4500_WHQL", "qcasd8480.inf"),
    ("qcaucd8480",    "qcaucd8480_WHQL", "qcaucd8480.inf"),
    ("qcascd8480",    "qcascd8480_headsemic_WHQL", "qcascd8480.inf"),
    ("qcsubsys8480",  "qcsubsys8480", "qcsubsys8480.inf"),
]

INSTALL_LIVE_CMD = r"""@echo off
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"
title NP05J SM8750 Audio + Dual Mic Desktop Fix v2.4 (LIVE)

net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Please right-click INSTALL_LIVE.cmd and choose "Run as administrator"!
    pause
    exit /b 1
)

echo ============================================================================
echo   NP05J SM8750 Audio + Built-In Dual Mic Desktop Fix v2.4 [LIVE]
echo   qcadcm8480 v5133.748.0.14 + Np05jAudioAmp v2.4.0.0 + WDF Idle=0 + np05jctl v2.14
echo ============================================================================
echo.

echo [1/5] Installing NP05J Test Signing Certificates...
certutil -addstore -f Root ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_leaf.crt" >nul
del /f /q "%SystemRoot%\Temp\np05j_mic_disable.flag" >nul 2>&1

echo [2/5] Installing updated Audio + Amp packages via pnputil...
for %%D in (Np05jAudioAmp qcadcm8480 qcaucd8480 qcasd8480 qcascd8480) do (
    for %%I in (".\drivers\%%D\*.inf") do (
        echo   - pnputil /add-driver "%%~nxI" /install
        pnputil /add-driver "%%~fI" /install
    )
)
echo   - pnputil /add-driver "qcsubsys8480.inf" [STAGE ONLY]
pnputil /add-driver ".\drivers\qcsubsys8480\qcsubsys8480.inf"

echo [3/5] Locking qcsubsys8480 + qcadcm8480 DriverStore ImagePath + Start=3...
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcsubsys8480.inf_*") do (
    fc /b "%%F\qcsubsys8480.sys" ".\drivers\qcsubsys8480\qcsubsys8480.sys" >nul 2>&1
    if not errorlevel 1 reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcsubsys_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcsubsys8480.sys" /f >nul
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcadcm8480.inf_*") do (
    fc /b "%%F\qcadcm8480.sys" ".\drivers\qcadcm8480\qcadcm8480.sys" >nul 2>&1
    if not errorlevel 1 reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcadcm" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcadcm8480.sys" /f >nul
)
for %%S in (qcadcm qcaucd qcasd Np05jAudioAmp qci2c_8480 qcsubsys_8480) do (
    reg query "HKLM\SYSTEM\CurrentControlSet\Services\%%S" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\%%S" /v Start /t REG_DWORD /d 3 /f >nul
    )
)
for %%S in (Audiosrv AudioEndpointBuilder) do (
    reg query "HKLM\SYSTEM\CurrentControlSet\Services\%%S" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\%%S" /v Start /t REG_DWORD /d 2 /f >nul
    )
)

echo [4/5] Enforcing WDF IdleInWorkingState=0 across Audio + I2C3 Enum instances...
for %%R in (ACPI ADSS ADSP ADCM AUCD) do (
    for /f "delims=" %%A in ('reg query "HKLM\SYSTEM\CurrentControlSet\Enum\%%R" 2^>nul') do (
        for /f "delims=" %%I in ('reg query "%%A" 2^>nul') do (
            for %%S in (qcadcm qcasd qcaucd QCASCD qcsubsys_8480 qci2c_8480 Np05jAudioAmp) do (
                reg query "%%I" /v Service 2>nul | findstr /I /C:"%%S" >nul 2>&1 && (
                    reg add "%%I\Device Parameters\WDF" /v IdleInWorkingState /t REG_DWORD /d 0 /f >nul
                )
            )
        )
    )
)

echo [5/5] Installing np05jctl.exe v2.14 + triggering PnP scan...
mkdir "%ProgramFiles%\NP05J" >nul 2>&1
mkdir "%ProgramData%\NP05J" >nul 2>&1
copy /Y ".\tools\np05jctl.exe" "%ProgramFiles%\NP05J\np05jctl.exe" >nul
copy /Y ".\tools\np05jctl.exe" "%ProgramData%\NP05J\np05jctl.exe" >nul
copy /Y ".\tools\np05jctl.exe" "%SystemRoot%\System32\np05jctl.exe" >nul
pnputil /scan-devices >nul 2>&1

echo.
echo ============================================================================
echo   [DONE] NP05J Audio + Dual Mic Desktop Fix v2.4 applied LIVE!
echo   1. REBOOT Windows ONCE now so updated qcadcm8480 + Np05jAudioAmp load cleanly.
echo   2. After reboot, run CHECK_AUDIO_AND_MIC.cmd to verify speakers + built-in mics!
echo ============================================================================
pause
"""

INSTALL_OFFLINE_CMD = r"""@echo off
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"
title NP05J SM8750 Audio + Dual Mic Desktop Fix v2.4 (OFFLINE)

net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Please run INSTALL_OFFLINE.cmd as Administrator!
    pause
    exit /b 1
)

set "TARGET_DRV=%~1"
if defined TARGET_DRV (
    set "TARGET_DRV=%TARGET_DRV:~0,1%:"
    goto :check_drv
)

for %%D in (D E F G H I J K L M N O P Q R S T U V W X Y Z C) do (
    if /I not "%%D:"=="%SystemDrive%" (
        if exist "%%D:\Windows\System32\config\SYSTEM" (
            if not defined TARGET_DRV set "TARGET_DRV=%%D:"
        )
    )
)

:check_drv
if not defined TARGET_DRV (
    echo [ERROR] Could not auto-detect offline Windows drive ^(excluding %SystemDrive%^).
    echo Usage: INSTALL_OFFLINE.cmd D:
    pause
    exit /b 1
)

set "DrivePath=%TARGET_DRV%"
if not exist "%DrivePath%\Windows\System32\config\SYSTEM" (
    echo [ERROR] Offline SYSTEM hive not found at %DrivePath%\Windows\System32\config\SYSTEM
    pause
    exit /b 1
)

echo ============================================================================
echo   NP05J SM8750 Audio + Dual Mic Desktop Fix v2.4 [OFFLINE: %DrivePath%]
echo ============================================================================
echo.

echo [1/4] Injecting updated Audio + Amp INFs into %DrivePath%\ ...
for %%D in (Np05jAudioAmp qcadcm8480 qcaucd8480 qcasd8480 qcascd8480 qcsubsys8480) do (
    for %%I in (".\drivers\%%D\*.inf") do (
        echo   - dism /Add-Driver: %%~nxI
        dism /Image:%DrivePath%\ /Add-Driver /Driver:"%%~fI" /ForceUnsigned
        if errorlevel 1 echo   [WARN] DISM returned %ERRORLEVEL% for %%~nxI
    )
)

echo [2/4] Resolving new DriverStore ImagePath entries on %DrivePath%\ ...
set "NEW_SUBSYS="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcsubsys8480.inf_*") do (
    fc /b "%%F\qcsubsys8480.sys" ".\drivers\qcsubsys8480\qcsubsys8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_SUBSYS=%%~nxF"
)
set "NEW_ADCM="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcadcm8480.inf_*") do (
    fc /b "%%F\qcadcm8480.sys" ".\drivers\qcadcm8480\qcadcm8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_ADCM=%%~nxF"
)

echo [3/4] Copying np05jctl.exe v2.14 + clearing stale mic disable flag...
mkdir "%DrivePath%\Program Files\NP05J" >nul 2>&1
mkdir "%DrivePath%\ProgramData\NP05J" >nul 2>&1
copy /Y ".\tools\np05jctl.exe" "%DrivePath%\Program Files\NP05J\np05jctl.exe" >nul
copy /Y ".\tools\np05jctl.exe" "%DrivePath%\ProgramData\NP05J\np05jctl.exe" >nul
copy /Y ".\tools\np05jctl.exe" "%DrivePath%\Windows\System32\np05jctl.exe" >nul
del /f /q "%DrivePath%\Windows\Temp\np05j_mic_disable.flag" >nul 2>&1

echo [4/4] Patching offline SYSTEM hive ^(Service ImagePath + WDF IdleInWorkingState=0^)...
reg unload HKLM\NP05J_AUD >nul 2>&1
reg load HKLM\NP05J_AUD "%DrivePath%\Windows\System32\config\SYSTEM"
if errorlevel 1 (
    echo [ERROR] Failed to load %DrivePath%\Windows\System32\config\SYSTEM
    pause
    exit /b 1
)

for %%C in (ControlSet001 ControlSet002) do (
    reg query "HKLM\NP05J_AUD\%%C\Services" >nul 2>&1 && (
        if defined NEW_SUBSYS (
            reg add "HKLM\NP05J_AUD\%%C\Services\qcsubsys_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_SUBSYS%\qcsubsys8480.sys" /f >nul
        )
        if defined NEW_ADCM (
            reg add "HKLM\NP05J_AUD\%%C\Services\qcadcm" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_ADCM%\qcadcm8480.sys" /f >nul
        )
        for %%S in (qcadcm qcaucd qcasd Np05jAudioAmp qci2c_8480 qcsubsys_8480) do (
            reg query "HKLM\NP05J_AUD\%%C\Services\%%S" >nul 2>&1 && (
                reg add "HKLM\NP05J_AUD\%%C\Services\%%S" /v Start /t REG_DWORD /d 3 /f >nul
            )
        )
        for %%S in (Audiosrv AudioEndpointBuilder) do (
            reg query "HKLM\NP05J_AUD\%%C\Services\%%S" >nul 2>&1 && (
                reg add "HKLM\NP05J_AUD\%%C\Services\%%S" /v Start /t REG_DWORD /d 2 /f >nul
            )
        )
        for %%R in (ACPI ADSS ADSP ADCM AUCD) do (
            for /f "delims=" %%A in ('reg query "HKLM\NP05J_AUD\%%C\Enum\%%R" 2^>nul') do (
                for /f "delims=" %%I in ('reg query "%%A" 2^>nul') do (
                    for %%S in (qcadcm qcasd qcaucd QCASCD qcsubsys_8480 qci2c_8480 Np05jAudioAmp) do (
                        reg query "%%I" /v Service 2>nul | findstr /I /C:"%%S" >nul 2>&1 && (
                            reg add "%%I\Device Parameters\WDF" /v IdleInWorkingState /t REG_DWORD /d 0 /f >nul
                        )
                    )
                )
            )
        )
    )
)

reg unload HKLM\NP05J_AUD
if errorlevel 1 (
    echo [WARN] reg unload HKLM\NP05J_AUD returned nonzero!
)

echo.
echo ============================================================================
echo   [DONE] Offline Audio + Dual Mic Fix v2.4 applied to %DrivePath%\ !
echo   Boot into Windows and run CHECK_AUDIO_AND_MIC.cmd to verify.
echo ============================================================================
pause
"""

CHECK_AUDIO_AND_MIC_CMD = r"""@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title NP05J SM8750 Audio + Built-In Dual Mic Check

echo ============================================================================
echo   NP05J SM8750 Audio + Built-In Dual Mic Health Check
echo ============================================================================
echo.

echo [1] Smart Speaker Amps ^(Dual TFA9874 via \\.\Np05jAudioAmp^):
".\tools\np05jctl.exe" audio status
echo.

echo [2] Built-In Dual Microphones ^(WCD9395 + SWR2 + TX_MACRO^):
".\tools\np05jctl.exe" mic diag
if errorlevel 1 (
    echo   Attempting automatic mic pipeline init ^(profile 0^)...
    ".\tools\np05jctl.exe" mic init 0
)
echo.

echo [3] Running full PowerShell Audio + WaveIn Dual-Mic Recording Check...
powershell -NoProfile -ExecutionPolicy Bypass -File ".\tools\Check_Audio_After_Reboot.ps1" -NoNotepad

echo.
echo Full report saved to: %USERPROFILE%\Desktop\np05j_audio_after_reboot.txt
pause
"""


def lint_cmd_text(lbl: str, text: str) -> None:
    text.encode("ascii")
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
    print(f"=== Building {OUT_ZIP.name} ===")
    assert CTL_EXE.is_file(), f"Missing {CTL_EXE}"
    for _, sub, req_inf in DRIVER_SOURCES:
        assert (STAGING / sub / req_inf).is_file(), f"Missing {STAGING / sub / req_inf}"

    for lbl, txt in (
        ("INSTALL_LIVE.cmd", INSTALL_LIVE_CMD),
        ("INSTALL_OFFLINE.cmd", INSTALL_OFFLINE_CMD),
        ("CHECK_AUDIO_AND_MIC.cmd", CHECK_AUDIO_AND_MIC_CMD),
    ):
        lint_cmd_text(lbl, txt)
    assert "powershell" not in INSTALL_OFFLINE_CMD.lower()
    loads = len(re.findall(r"(?im)^\s*reg\s+load\s+HKLM\\NP05J_AUD\b", INSTALL_OFFLINE_CMD))
    unloads = len(re.findall(r"(?im)^\s*reg\s+unload\s+HKLM\\NP05J_AUD\b", INSTALL_OFFLINE_CMD))
    assert loads == 1 and unloads >= loads

    tmp_zip = OUT_ZIP.with_suffix(".zip.tmp")
    if tmp_zip.exists():
        tmp_zip.unlink()

    with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for crt in ("np05j_testsign.crt", "np05j_leaf.crt"):
            zf.write(CERT_DIR / crt, f"certs/{crt}")

        for dst_sub, src_sub, _ in DRIVER_SOURCES:
            src_d = STAGING / src_sub
            for p in sorted(src_d.rglob("*")):
                if p.is_file() and p.suffix.lower() not in (".c", ".cpp", ".h", ".s", ".obj", ".pdb", ".lib", ".exp", ".def"):
                    rel = p.relative_to(src_d).as_posix()
                    zf.write(p, f"drivers/{dst_sub}/{rel}")

        zf.write(CTL_EXE, "tools/np05jctl.exe")
        zf.write(AB_DIR / "Check_Audio_After_Reboot.cmd", "tools/Check_Audio_After_Reboot.cmd")
        zf.write(AB_DIR / "Check_Audio_After_Reboot.ps1", "tools/Check_Audio_After_Reboot.ps1")

        for cmd_name, content in (
            ("INSTALL_LIVE.cmd", INSTALL_LIVE_CMD),
            ("INSTALL_OFFLINE.cmd", INSTALL_OFFLINE_CMD),
            ("CHECK_AUDIO_AND_MIC.cmd", CHECK_AUDIO_AND_MIC_CMD),
        ):
            crlf = content.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii")
            zf.writestr(cmd_name, crlf)

    with zipfile.ZipFile(tmp_zip, "r") as zf:
        assert zf.testzip() is None
    tmp_zip.replace(OUT_ZIP)
    sha = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    print(f"  [PASS] Built {OUT_ZIP.name} ({OUT_ZIP.stat().st_size:,} B, SHA256={sha})")


if __name__ == "__main__":
    main()
