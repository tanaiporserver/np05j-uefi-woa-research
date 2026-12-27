#!/usr/bin/env python3
"""Build compact standalone Pack 22 hotfix zip:
  out/release/NP05J_QcPep8750_Xpu124_SmmuPdata_Fix_v6.1.zip

Contains:
  - certs/np05j_testsign.crt + np05j_leaf.crt
  - drivers/qcpep8750/       (v6.0.1.0 — 0x17850000 XPU-lock WHEA 0x124 fix, EnableCpussSleepStats=0, EnableAmuFeedback=0)
  - drivers/qciommu8480/     (v00685.13804.00010.00028 — np05j_smmu500.sys v10.26a rebuilt with -funwind-tables .pdata)
  - INSTALL_LIVE.cmd         (Live Windows Administrator installer)
  - INSTALL_OFFLINE.cmd      (Pure-CMD Offline USB Mass Storage / WinPE installer, ZERO PowerShell)
"""

import hashlib
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path
import pefile

ROOT = Path("/home/antigravity/np05j-woa")
STAGING = ROOT / "out" / "np05j_driver_staging"
CERT_DIR = ROOT / "out" / "testsign_certs"
WORK = ROOT / "out" / "_work_qcpep_xpu124_smmu_v61"
OUT_ZIP = ROOT / "out" / "release" / "NP05J_QcPep8750_Xpu124_SmmuPdata_Fix_v6.1.zip"

INSTALL_LIVE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J SM8750 Pack 22 Hotfix v6.1 (qcpep8750 XPU 0x124 Fix + np05j_smmu500 .pdata)

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Please right-click and select Run as Administrator!
    pause
    exit /b 1
)
pushd "%~dp0"

echo ============================================================================
echo  NP05J ^(SM8750^) Pack 22 Hotfix v6.1 - Live Windows Installer
echo   * qcpep8750 v6.0.1.0: blocks XPU-locked 0x17850000 ^(WHEA 0x124 fix^)
echo   * Defaults: EnableAmuFeedback=0, EnableCpussSleepStats=0
echo   * qciommu8480 v10.28 + np05j_smmu500.sys v10.26a WITH ARM64 .pdata
echo ============================================================================
echo.

echo [1/4] Trusting NP05J Test-Signing Certificates...
certutil -addstore -f Root ".\certs\np05j_testsign.crt" >nul 2>&1
certutil -addstore -f TrustedPublisher ".\certs\np05j_testsign.crt" >nul 2>&1
certutil -addstore -f TrustedPublisher ".\certs\np05j_leaf.crt" >nul 2>&1

echo [2/4] Updating System32\drivers\np05j_smmu500.sys ^(with .pdata unwind table^)...
if exist "%SystemRoot%\System32\drivers\np05j_smmu500.sys" (
    takeown /F "%SystemRoot%\System32\drivers\np05j_smmu500.sys" /A >nul 2>&1
    icacls "%SystemRoot%\System32\drivers\np05j_smmu500.sys" /grant *S-1-5-32-544:F >nul 2>&1
)
copy /Y ".\drivers\qciommu8480\np05j_smmu500.sys" "%SystemRoot%\System32\drivers\np05j_smmu500.sys" >nul 2>&1
if errorlevel 1 (
    del /F /Q "%SystemRoot%\System32\drivers\np05j_smmu500.sys.old" >nul 2>&1
    move /Y "%SystemRoot%\System32\drivers\np05j_smmu500.sys" "%SystemRoot%\System32\drivers\np05j_smmu500.sys.old" >nul 2>&1
    copy /Y ".\drivers\qciommu8480\np05j_smmu500.sys" "%SystemRoot%\System32\drivers\np05j_smmu500.sys" >nul 2>&1
)

echo [3/4] Installing qcpep8750 v6.0.1.0 + qciommu8480 v10.28...
pnputil /add-driver ".\drivers\qcpep8750\qcpep8750.inf" /install
pnputil /add-driver ".\drivers\qciommu8480\qciommu8480.inf" /install

echo [4/4] Locking ImagePaths ^& Safe Registry Defaults...
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcpep8750.inf_*") do (
    fc /b "%%F\qcpep8750.sys" ".\drivers\qcpep8750\qcpep8750.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcpep8750.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750" /v Start /t REG_DWORD /d 0 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qciommu8480.inf_*") do (
    fc /b "%%F\qciommu8480.sys" ".\drivers\qciommu8480\qciommu8480.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qciommu_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qciommu8480.sys" /f >nul 2>&1
    )
)
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableAmuFeedback /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableCpussSleepStats /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v RailArbiterDryRun /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableCoordS0ix /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v LockIntSteerNoPark /t REG_DWORD /d 1 /f >nul 2>&1

echo ============================================================================
echo  [DONE] Pack 22 Hotfix v6.1 installed! Please reboot with boot-np05j-s5-opt-v25.img.
echo ============================================================================
pause
exit /b 0
"""

INSTALL_OFFLINE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J SM8750 Pack 22 Hotfix v6.1 - Offline USB Mass Storage Installer

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Please right-click and select Run as Administrator!
    pause
    exit /b 1
)
pushd "%~dp0"

set "DrivePath=%~1"
if not defined DrivePath (
    for %%L in (D E F G H I J K L M N O P Q R S T U V W X Y Z) do (
        if /I not "%%L:"=="%SystemDrive%" (
            if exist "%%L:\Windows\System32\config\SYSTEM" (
                if exist "%%L:\Windows\System32\drivers\np05j_smmu500.sys" (
                    set "DrivePath=%%L:"
                ) else if not defined DrivePath (
                    set "DrivePath=%%L:"
                )
            )
        )
    )
)
if not defined DrivePath (
    set /p "DrivePath=Enter NP05J Windows drive letter (e.g. G:): "
)
set "DrivePath=%DrivePath:~0,1%:"
if /I "%DrivePath%"=="%SystemDrive%" (
    echo [ERROR] Refusing to modify active host %SystemDrive%!
    pause
    exit /b 1
)
if not exist "%DrivePath%\Windows\System32\config\SYSTEM" (
    echo [ERROR] Offline SYSTEM hive not found on %DrivePath%!
    pause
    exit /b 1
)

echo ============================================================================
echo  NP05J ^(SM8750^) Pack 22 Hotfix v6.1 on %DrivePath% ^(Pure-CMD Offline^)
echo   * qcpep8750 v6.0.1.0 ^(fixes WHEA 0x124 on 0x17850000, AMU/SocStats=0^)
echo   * qciommu8480 v10.28 + np05j_smmu500.sys v10.26a WITH ARM64 .pdata
echo ============================================================================
echo.

echo [1/4] Updating %DrivePath%\Windows\System32\drivers\np05j_smmu500.sys...
copy /Y ".\drivers\qciommu8480\np05j_smmu500.sys" "%DrivePath%\Windows\System32\drivers\np05j_smmu500.sys" >nul
if errorlevel 1 (
    echo [ERROR] Failed to copy np05j_smmu500.sys to %DrivePath%!
    pause
    exit /b 1
)

echo [2/4] Injecting qcpep8750 v6.0.1.0 + qciommu8480 v10.28 via DISM...
dism.exe /Image:%DrivePath%\ /Add-Driver /Driver:.\drivers /Recurse /ForceUnsigned
if errorlevel 1 (
    echo [WARN] DISM reported non-zero status; continuing to update existing DriverStore entries...
)

echo [3/4] Replacing matching binaries in DriverStore ^& Locking Offline Registry...
set "NEW_PEP="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcpep8750.inf_*") do (
    fc /b "%%F\qcpep8750.sys" ".\drivers\qcpep8750\qcpep8750.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_PEP=%%~nxF"
)
if not defined NEW_PEP (
    for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcpep8750.inf_*") do (
        copy /Y ".\drivers\qcpep8750\qcpep8750.sys" "%%F\qcpep8750.sys" >nul 2>&1
        copy /Y ".\drivers\qcpep8750\qcpep8750.inf" "%%F\qcpep8750.inf" >nul 2>&1
        copy /Y ".\drivers\qcpep8750\qcpep8750.cat" "%%F\qcpep8750.cat" >nul 2>&1
        set "NEW_PEP=%%~nxF"
    )
)
set "NEW_IOMMU="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qciommu8480.inf_*") do (
    fc /b "%%F\np05j_smmu500.sys" ".\drivers\qciommu8480\np05j_smmu500.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_IOMMU=%%~nxF"
)
if not defined NEW_IOMMU (
    for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qciommu8480.inf_*") do (
        copy /Y ".\drivers\qciommu8480\np05j_smmu500.sys" "%%F\np05j_smmu500.sys" >nul 2>&1
        copy /Y ".\drivers\qciommu8480\qciommu8480.inf" "%%F\qciommu8480.inf" >nul 2>&1
        copy /Y ".\drivers\qciommu8480\qciommu8480.cat" "%%F\qciommu8480.cat" >nul 2>&1
        set "NEW_IOMMU=%%~nxF"
    )
)

reg unload HKLM\NP05J_FIX61 >nul 2>&1
reg load HKLM\NP05J_FIX61 "%DrivePath%\Windows\System32\config\SYSTEM" >nul
if errorlevel 1 (
    echo [ERROR] Failed to load offline SYSTEM hive on %DrivePath%!
    pause
    exit /b 1
)
for %%C in (ControlSet001 ControlSet002) do (
    if defined NEW_PEP (
        reg add "HKLM\NP05J_FIX61\%%C\Services\qcpep8750" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_PEP%\qcpep8750.sys" /f >nul
        reg add "HKLM\NP05J_FIX61\%%C\Services\qcpep8750" /v Start /t REG_DWORD /d 0 /f >nul
    )
    if defined NEW_IOMMU (
        reg add "HKLM\NP05J_FIX61\%%C\Services\qciommu_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_IOMMU%\qciommu8480.sys" /f >nul
    )
    reg add "HKLM\NP05J_FIX61\%%C\Services\qcpep8750\Parameters" /v EnableAmuFeedback /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_FIX61\%%C\Services\qcpep8750\Parameters" /v EnableCpussSleepStats /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_FIX61\%%C\Services\qcpep8750\Parameters" /v RailArbiterDryRun /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_FIX61\%%C\Services\qcpep8750\Parameters" /v EnableCoordS0ix /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_FIX61\%%C\Services\qcpep8750\Parameters" /v LockIntSteerNoPark /t REG_DWORD /d 1 /f >nul
)
reg unload HKLM\NP05J_FIX61 >nul

echo [4/4] Offline Pack 22 Hotfix v6.1 Complete on %DrivePath%!
echo ============================================================================
echo  [DONE] Safely eject USB Mass Storage and boot with boot-np05j-s5-opt-v25.img
echo ============================================================================
pause
exit /b 0
"""


def _verify_ossl(ca_crt: Path, path: Path) -> None:
    cp = subprocess.run(
        ["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(path)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "Signature verification: ok" in cp.stdout, f"Signature verify failed on {path}"


def main() -> None:
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)

    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    (WORK / "certs").mkdir()
    shutil.copy2(ca_crt, WORK / "certs/np05j_testsign.crt")
    shutil.copy2(leaf_crt, WORK / "certs/np05j_leaf.crt")

    # Copy staged qcpep8750 v6.0.1.0
    pep_src = STAGING / "Stage1_Np05jNativePep/qcpep8750"
    pep_dst = WORK / "drivers/qcpep8750"
    pep_dst.mkdir(parents=True)
    for fn in ("qcpep8750.sys", "qcpep8750.inf", "qcpep8750.cat"):
        shutil.copy2(pep_src / fn, pep_dst / fn)
    _verify_ossl(ca_crt, pep_dst / "qcpep8750.sys")
    _verify_ossl(ca_crt, pep_dst / "qcpep8750.cat")

    # Copy staged qciommu8480 v10.28 + np05j_smmu500.sys (.pdata)
    iommu_src = STAGING / "Stage5_GpuAdreno830Full/qciommu8480"
    iommu_dst = WORK / "drivers/qciommu8480"
    iommu_dst.mkdir(parents=True)
    for fn in ("qciommu8480.sys", "np05j_smmu500.sys", "qciommu8480.inf", "qciommu8480.cat"):
        shutil.copy2(iommu_src / fn, iommu_dst / fn)
    _verify_ossl(ca_crt, iommu_dst / "qciommu8480.sys")
    _verify_ossl(ca_crt, iommu_dst / "np05j_smmu500.sys")
    _verify_ossl(ca_crt, iommu_dst / "qciommu8480.cat")

    pe_smmu = pefile.PE(str(iommu_dst / "np05j_smmu500.sys"), fast_load=False)
    assert pe_smmu.OPTIONAL_HEADER.DATA_DIRECTORY[3].Size > 0, "np05j_smmu500.sys missing .pdata!"
    pe_smmu.close()

    assert "powershell" not in INSTALL_OFFLINE_CMD.lower()
    loads = len(re.findall(r"(?im)^\s*reg\s+load\s+HKLM\\NP05J_FIX61\b", INSTALL_OFFLINE_CMD))
    unloads = len(re.findall(r"(?im)^\s*reg\s+unload\s+HKLM\\NP05J_FIX61\b", INSTALL_OFFLINE_CMD))
    assert loads == 1 and unloads >= loads

    for fname, body in (("INSTALL_LIVE.cmd", INSTALL_LIVE_CMD), ("INSTALL_OFFLINE.cmd", INSTALL_OFFLINE_CMD)):
        (WORK / fname).write_bytes(body.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii"))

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
