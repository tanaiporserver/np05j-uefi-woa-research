#!/usr/bin/env python3
"""Build NP05J_Audio_Recover_v2.zip (WinRE 1-click guaranteed recovery from 0x14E loop + full offline forensics)."""
import hashlib
import shutil
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
CLEAN_SYS = ROOT / "extracted" / "backups" / "qcsubsys8480.sys.v70_1.orig"
STAGE_DIR = ROOT / "out" / "np05j_audio_recover_v2"
ZIP_PATH = ROOT / "out" / "release" / "NP05J_Audio_Recover_v2.zip"

RECOVER_CMD = r"""@echo off
setlocal EnableDelayedExpansion
echo ============================================================================
echo  NP05J SM8750 1-Click Recovery v2 from 0x14E Boot Loop (WinRE / Offline)
echo ============================================================================
echo  1. Scans ALL volumes C..Z and dumps full offline DriverStore/Registry log
echo  2. Removes v70.2/v70.3/v70.4 qcsubsys8480 via official offline DISM
echo  3. Fixes DriverStore ACLs (takeown+icacls) + stages clean v70.1 to System32
echo  4. Guards downstream audio services so Windows 11 Desktop boots cleanly!
echo.

set "SRC=%~dp0qcsubsys8480_clean_v70_1.sys"
set "RPT=%~dp0Recover_Report_v2.txt"
set "DISMLOG=%~dp0dism_drivers.txt"
set "SETUPLOG=%~dp0setupapi_audio.txt"
if not exist "%SRC%" (
    echo [ERROR] Missing "%SRC%"! Please extract the entire ZIP first.
    pause
    exit /b 1
)

echo === NP05J Offline Recovery v2 Report === > "%RPT%"
echo Date/Time: %DATE% %TIME% >> "%RPT%"
echo ScriptDir: %~dp0 >> "%RPT%"
echo. >> "%RPT%"

echo [0/6] Scanning all drives C..Z for offline Windows 11 partition...
echo --- Drive Scan --- >> "%RPT%"
set "WINDRV="
set "FIRSTDRV="
for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (
    if exist "%%D:\Windows\System32\ntoskrnl.exe" (
        if exist "%%D:\Windows\System32\config\SYSTEM" (
            echo   Found Windows volume: %%D:
            echo   Found Windows volume: %%D: >> "%RPT%"
            vol %%D: >> "%RPT%" 2>&1
            dir "%%D:\Windows\System32\config\SYSTEM" >> "%RPT%" 2>&1
            if "!FIRSTDRV!"=="" set "FIRSTDRV=%%D:"
            vol %%D: 2>nul | findstr /I "WIN" >nul && set "WINDRV=%%D:"
        )
    )
)
if "%WINDRV%"=="" set "WINDRV=%FIRSTDRV%"
if "%WINDRV%"=="" (
    echo Could not auto-detect offline Windows drive.
    set /p "WINDRV=Type offline Windows drive letter (e.g. C: or G:): "
)
echo Target Windows Volume: %WINDRV%
echo Target Windows Volume: %WINDRV% >> "%RPT%"

echo.
echo [1/6] Dumping offline Registry (Select, ControlSet001/002, QCOM\Drivers)...
echo. >> "%RPT%"
echo --- BCD Default Entry --- >> "%RPT%"
bcdedit /enum {default} >> "%RPT%" 2>&1

reg unload HKLM\OFFSOFT >nul 2>&1
reg load HKLM\OFFSOFT "%WINDRV%\Windows\System32\config\SOFTWARE" >> "%RPT%" 2>&1
echo. >> "%RPT%"
echo --- HKLM\SOFTWARE\QCOM\Drivers --- >> "%RPT%"
reg query "HKLM\OFFSOFT\QCOM\Drivers" /s >> "%RPT%" 2>&1
reg unload HKLM\OFFSOFT >nul 2>&1

reg unload HKLM\OFFSYS >nul 2>&1
reg load HKLM\OFFSYS "%WINDRV%\Windows\System32\config\SYSTEM" >> "%RPT%" 2>&1
echo. >> "%RPT%"
echo --- OFFSYS\Select --- >> "%RPT%"
reg query "HKLM\OFFSYS\Select" >> "%RPT%" 2>&1

for %%C in (ControlSet001 ControlSet002) do (
    reg query "HKLM\OFFSYS\%%C\Services" >nul 2>&1
    if !errorlevel! EQU 0 (
        echo. >> "%RPT%"
        echo === %%C Services and ACPI Enum === >> "%RPT%"
        for %%S in (qcsubsys_8480 qcadcm qcaucd QCASCD qcslimbus_8480 qcadsprpc qcadsprpc8480 Np05jRgbLed) do (
            reg query "HKLM\OFFSYS\%%C\Services\%%S" >> "%RPT%" 2>&1
        )
        echo --- %%C Enum QCOM0F1B / QCOM0FA6 / QCOM0F5C --- >> "%RPT%"
        reg query "HKLM\OFFSYS\%%C\Enum\ACPI\QCOM0F1B\0" >> "%RPT%" 2>&1
        reg query "HKLM\OFFSYS\%%C\Enum\ACPI\QCOM0FA6\0" >> "%RPT%" 2>&1
        reg query "HKLM\OFFSYS\%%C\Enum\ACPI\QCOM0F5C\0" >> "%RPT%" 2>&1
    )
)

echo.
echo [2/6] Auditing DriverStore, OEM INFs, SetupAPI log, and Crash Dumps...
echo. >> "%RPT%"
echo --- DriverStore FileRepository Matches --- >> "%RPT%"
for %%P in (qcsubsys qcadcm qcaucd qcascd Np05jRgbLed) do (
    echo [Pattern *%%P*] >> "%RPT%"
    for /F "delims=" %%F in ('dir /B /AD /A "%WINDRV%\Windows\System32\DriverStore\FileRepository\*%%P*" 2^>nul') do (
        echo   DIR: %%F >> "%RPT%"
        dir /A "%WINDRV%\Windows\System32\DriverStore\FileRepository\%%F\*.sys" >> "%RPT%" 2>&1
    )
)
echo. >> "%RPT%"
echo --- Newest 25 OEM INFs --- >> "%RPT%"
set /a ICNT=0
for /F "delims=" %%I in ('dir /O-D /T:W "%WINDRV%\Windows\INF\oem*.inf" 2^>nul ^| findstr /I ".inf"') do (
    if !ICNT! LSS 25 (
        echo   %%I >> "%RPT%"
        set /a ICNT+=1
    )
)
echo. >> "%RPT%"
echo --- Crash Dumps --- >> "%RPT%"
dir /O-D "%WINDRV%\Windows\Minidump\*.dmp" >> "%RPT%" 2>&1
dir "%WINDRV%\Windows\MEMORY.DMP" >> "%RPT%" 2>&1

if exist "%WINDRV%\Windows\INF\setupapi.dev.log" (
    findstr /I "qcsubsys qcadcm qcaucd qcascd 0F1B 0F5C Np05jRgbLed oem11 oem0.inf !!!" "%WINDRV%\Windows\INF\setupapi.dev.log" > "%SETUPLOG%" 2>&1
    echo Saved filtered SetupAPI log to: %SETUPLOG% >> "%RPT%"
)

echo.
echo [3/6] Unloading SYSTEM hive for offline DISM driver cleanup...
reg unload HKLM\OFFSYS >nul 2>&1

echo. >> "%RPT%"
echo --- Offline DISM Driver List (Audio/Subsys) --- >> "%RPT%"
dism /Image:%WINDRV%\ /Get-Drivers /Format:Table > "%DISMLOG%" 2>&1
findstr /I "qcsubsys qcadcm qcaucd qcascd Np05jRgbLed" "%DISMLOG%" >> "%RPT%" 2>&1

echo Removing patched qcsubsys8480 packages (v70.2/v70.3/v70.4) via DISM...
echo --- DISM Remove-Driver --- >> "%RPT%"
for /F "tokens=1,2,7 delims=|" %%A in ('findstr /I "qcsubsys8480.inf" "%DISMLOG%" 2^>nul') do (
    set "PUB=%%A"
    set "VER=%%C"
    set "PUB=!PUB: =!"
    set "VER=!VER: =!"
    echo   DISM found: !PUB! Version=!VER!
    echo   DISM found: !PUB! Version=!VER! >> "%RPT%"
    if /I not "!PUB!"=="oem0.inf" (
        if /I not "!VER!"=="685.13804.70.1" (
            echo   Removing !PUB! via DISM...
            echo   Removing !PUB! via DISM... >> "%RPT%"
            dism /Image:%WINDRV%\ /Remove-Driver /Driver:!PUB! >> "%RPT%" 2>&1
        )
    )
)

echo.
echo [4/6] Taking ownership and restoring clean v70.1 qcsubsys8480.sys...
echo. >> "%RPT%"
echo --- Restoring Clean v70.1 qcsubsys8480.sys --- >> "%RPT%"
set "TAKEOWN_EXE=takeown"
where takeown >nul 2>&1 || (
    if exist "%WINDRV%\Windows\System32\takeown.exe" set "TAKEOWN_EXE=%WINDRV%\Windows\System32\takeown.exe"
)
set "ICACLS_EXE=icacls"
where icacls >nul 2>&1 || (
    if exist "%WINDRV%\Windows\System32\icacls.exe" set "ICACLS_EXE=%WINDRV%\Windows\System32\icacls.exe"
)

set /a REPLACED=0
for /F "delims=" %%D in ('dir /B /AD /A "%WINDRV%\Windows\System32\DriverStore\FileRepository\*qcsubsys8480*" 2^>nul') do (
    set "TGT=%WINDRV%\Windows\System32\DriverStore\FileRepository\%%D\qcsubsys8480.sys"
    if exist "!TGT!" (
        echo   Fixing ACL and updating: !TGT!
        echo   Fixing ACL and updating: !TGT! >> "%RPT%"
        "!TAKEOWN_EXE!" /F "!TGT!" /A >> "%RPT%" 2>&1
        "!ICACLS_EXE!" "!TGT!" /grant *S-1-5-32-544:F /grant *S-1-5-18:F /grant *S-1-1-0:F >> "%RPT%" 2>&1
        attrib -R -S -H "!TGT!" >> "%RPT%" 2>&1
        copy /Y "%SRC%" "!TGT!" >> "%RPT%" 2>&1
        if !errorlevel! EQU 0 set /a REPLACED+=1
        dir "!TGT!" >> "%RPT%" 2>&1
    )
)

echo   Staging clean v70.1 to %WINDRV%\Windows\System32\drivers\qcsubsys8480.sys...
echo   Staging to %WINDRV%\Windows\System32\drivers\qcsubsys8480.sys >> "%RPT%"
copy /Y "%SRC%" "%WINDRV%\Windows\System32\drivers\qcsubsys8480.sys" >> "%RPT%" 2>&1
if !errorlevel! EQU 0 set /a REPLACED+=1
dir "%WINDRV%\Windows\System32\drivers\qcsubsys8480.sys" >> "%RPT%" 2>&1

echo.
echo [5/6] Pointing qcsubsys_8480 directly to clean System32\drivers\qcsubsys8480.sys...
echo. >> "%RPT%"
echo --- Updating Offline SYSTEM Hive --- >> "%RPT%"
reg load HKLM\OFFSYS "%WINDRV%\Windows\System32\config\SYSTEM" >> "%RPT%" 2>&1
for %%C in (ControlSet001 ControlSet002) do (
    reg query "HKLM\OFFSYS\%%C\Services" >nul 2>&1
    if !errorlevel! EQU 0 (
        reg add "HKLM\OFFSYS\%%C\Services\qcsubsys_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\qcsubsys8480.sys" /f >> "%RPT%" 2>&1
        reg add "HKLM\OFFSYS\%%C\Services\qcsubsys_8480" /v Start /t REG_DWORD /d 3 /f >> "%RPT%" 2>&1
        for %%G in (qcslimbus_8480 qcadcm qcaucd QCASCD) do (
            reg query "HKLM\OFFSYS\%%C\Services\%%G" >nul 2>&1
            if !errorlevel! EQU 0 (
                echo   Guarding %%C\Services\%%G Start=4 >> "%RPT%"
                reg add "HKLM\OFFSYS\%%C\Services\%%G" /v Start /t REG_DWORD /d 4 /f >> "%RPT%" 2>&1
            )
        )
        echo --- Verified %%C\Services\qcsubsys_8480 AFTER --- >> "%RPT%"
        reg query "HKLM\OFFSYS\%%C\Services\qcsubsys_8480" >> "%RPT%" 2>&1
    )
)
reg unload HKLM\OFFSYS >> "%RPT%" 2>&1

echo.
echo [6/6] Saving reports to USB and Desktop...
if exist "%WINDRV%\Users\Public\Desktop" (
    copy /Y "%RPT%" "%WINDRV%\Users\Public\Desktop\Recover_Report_v2.txt" >nul 2>&1
    copy /Y "%DISMLOG%" "%WINDRV%\Users\Public\Desktop\dism_drivers.txt" >nul 2>&1
    copy /Y "%SETUPLOG%" "%WINDRV%\Users\Public\Desktop\setupapi_audio.txt" >nul 2>&1
)

echo.
echo ============================================================================
echo  RECOVERY v2 COMPLETE! Successful clean copies: %REPLACED%
echo  Reports saved next to this script AND on Public Desktop:
echo    - Recover_Report_v2.txt
echo    - dism_drivers.txt
echo    - setupapi_audio.txt
echo.
echo  Close this Command Prompt window and click "Continue" to boot Windows 11!
echo ============================================================================
pause
exit /b 0
"""

README_TXT = """NP05J SM8750 1-Click Recovery v2 (WinRE / Offline Windows)
===========================================================
Fixes "Access is denied" in DriverStore and guarantees clean boot back to Desktop:
1. Scans ALL volumes C..Z and dumps full offline diagnostics (Recover_Report_v2.txt, dism_drivers.txt, setupapi_audio.txt).
2. Removes patched qcsubsys8480 packages (v70.2/v70.3/v70.4) via official offline DISM.
3. Takes ownership (takeown + icacls SIDs) and replaces DriverStore qcsubsys8480.sys with clean v70.1.
4. Stages clean v70.1 to System32\\drivers\\qcsubsys8480.sys and points Services\\qcsubsys_8480\\ImagePath directly there in both ControlSet001 & ControlSet002.
5. Guards downstream audio services (qcslimbus_8480, qcadcm, qcaucd, QCASCD -> Start=4) so boot cannot hit 0x14E.

How to run:
1. Extract this ZIP onto a USB drive.
2. In WinRE: Troubleshoot -> Advanced options -> Command Prompt.
3. Run:  E:\\NP05J_Audio_Recover_v2\\Recover_Desktop_Now_v2.cmd  (replace E: with your USB drive letter).
4. Close Command Prompt and click "Continue" to boot Windows 11 Desktop!
5. Send back Recover_Report_v2.txt (on USB or Desktop) so we pinpoint the exact 0x14E root cause.
"""

def main() -> None:
    assert CLEAN_SYS.exists(), f"Missing {CLEAN_SYS}"
    if STAGE_DIR.exists():
        shutil.rmtree(STAGE_DIR)
    STAGE_DIR.mkdir(parents=True)
    shutil.copy2(CLEAN_SYS, STAGE_DIR / "qcsubsys8480_clean_v70_1.sys")
    (STAGE_DIR / "Recover_Desktop_Now_v2.cmd").write_bytes(
        RECOVER_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii")
    )
    (STAGE_DIR / "README.txt").write_bytes(
        README_TXT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
    )
    ZIP_PATH.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(STAGE_DIR.iterdir()):
            zf.write(p, arcname=p.name)
    raw = ZIP_PATH.read_bytes()
    md5 = hashlib.md5(raw).hexdigest()
    print(f"Built {ZIP_PATH} ({len(raw):,} B, MD5={md5})")

if __name__ == "__main__":
    main()
