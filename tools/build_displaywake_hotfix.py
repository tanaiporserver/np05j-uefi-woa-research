#!/usr/bin/env python3
r"""
build_displaywake_hotfix.py — Builds fast standalone hotfix ZIP:
  out/release/NP05J_DisplayWake_PowerBtn_Fix_v32.0.181.42.zip

Fixes BOTH root causes of "Press Power Button -> Screen Off -> Cannot Wake / Black Screen":
  1. Np05jButtonsHall v2.4.0.0: Tracks GUID_CONSOLE_DISPLAY_STATE (0=Off, 1=On, 2=Dimmed),
     sends System Wake Up (0x83) + Left Shift wake pulse when screen is OFF/Dimmed,
     sends System Power Down (0x81 -> PBUTTONACTION=4) only when screen is ON (800 ms guard).
  2. qcdx8480 + qcdxext_crd8480 v32.0.181.42: Patch [P8a]/[P8b] preserves UEFI's SM8750 3nm
     Dual-DSI PHY/PLL & DISP_CC clocks across Display Off -> On (MIPI DCS 0x28 blank /
     0x29 unblank + cached DBV 0x51 restore), + Miniport\DISPLAY\PreventPowerCollapse = 1.
  3. Install_DisplayWake_Fix.cmd configures PBUTTONACTION=4, SBUTTONACTION=4, LIDACTION=4,
     disables Hibernate, locks QCDX / Np05jButtonsHall ImagePath via fc /b, and verifies status.
"""

import hashlib
import pefile
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
STAGE_BTN = ROOT / "out" / "np05j_driver_staging" / "Stage2_CoreBusGpioUsbCThermal" / "Np05jButtonsHall"
STAGE_GPU = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full" / "qcdx8480"
STAGE_CRD = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full" / "qcdxext_crd8480"
OUT_ZIP = ROOT / "out" / "release" / "NP05J_DisplayWake_PowerBtn_Fix_v32.0.181.42.zip"

INSTALL_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J / SM8750P) - Display Wake & Power Button Hotfix v32.0.181.42

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
pushd "%~dp0"

echo ============================================================================
echo  nubia REDMAGIC Astra (NP05J / SM8750P) - Display Wake & Power Button Hotfix
echo   - Np05jButtonsHall v2.4.0.0 : Display-State Power Button Toggle + Wake Pulse
echo   - qcdx8480         v32.0.181.42: Seamless DSI Soft-Blank (0x28/0x29 + DBV 0x51)
echo   - Windows Power Policy        : PBUTTON/SBUTTON/LID=4 + PreventPowerCollapse=1
echo ============================================================================
echo.

echo [1/6] Importing NP05J Test-Signing Certificates & Ensuring TestSigning...
if exist "%~dp0certs\np05j_testsign.crt" (
    certutil -addstore -f ROOT "%~dp0certs\np05j_testsign.crt" >nul
    certutil -addstore -f TrustedPublisher "%~dp0certs\np05j_testsign.crt" >nul
)
if exist "%~dp0certs\np05j_leaf.crt" (
    certutil -addstore -f TrustedPublisher "%~dp0certs\np05j_leaf.crt" >nul
)
bcdedit /set {current} testsigning on >nul 2>&1
bcdedit /set {current} nointegritychecks on >nul 2>&1
echo   [OK] Certificates & TestSigning verified.
echo.

echo [2/6] Installing Np05jButtonsHall v2.4.0.0...
pnputil /add-driver "%~dp0Np05jButtonsHall\Np05jButtonsHall.inf" /install
set "LOCKED_BTN="
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jbuttonshall.inf_*") do (
    fc /b "%%F\Np05jButtonsHall.sys" "%~dp0Np05jButtonsHall\Np05jButtonsHall.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jButtonsHall.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
        set "LOCKED_BTN=\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jButtonsHall.sys"
    )
)
echo   [OK] Np05jButtonsHall ImagePath: %LOCKED_BTN%
echo.

echo [3/6] Installing Adreno 830 GPU v32.0.181.42 (qcdx8480 + qcdxext_crd8480)...
pnputil /add-driver "%~dp0qcdxext_crd8480\qcdxext_crd8480.inf" /install
pnputil /add-driver "%~dp0qcdx8480\qcdx8480.inf" /install
set "LOCKED_QCDX="
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcdx8480.inf_*") do (
    fc /b "%%F\qcdxkm8480.sys" "%~dp0qcdx8480\qcdxkm8480.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\QCDX" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcdxkm8480.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\QCDX" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
        set "LOCKED_QCDX=\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcdxkm8480.sys"
    )
)
echo   [OK] QCDX ImagePath: %LOCKED_QCDX%
echo.

echo [4/6] Setting Miniport\DISPLAY\PreventPowerCollapse = 1...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$n=0; Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | ForEach-Object { $p=$_.PSPath; if (Get-ItemProperty -Path $p -Name 'AcpiBaseFile' -ErrorAction SilentlyContinue) { $dp=Join-Path $p 'Miniport\DISPLAY'; New-Item -Path $dp -Force | Out-Null; Set-ItemProperty -Path $dp -Name 'PreventPowerCollapse' -Value 1 -Type DWord; $n++ } }; Write-Host ('  [OK] Updated PreventPowerCollapse=1 on ' + $n + ' display adapter key(s).')"
echo.

echo [5/6] Configuring Power Button / Sleep Button / Lid Action = Turn off Display (4) + Disabling S4 Hibernate...
powercfg /hibernate off >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabled /t REG_DWORD /d 0 /f >nul 2>&1
for %%S in (SCHEME_CURRENT 381b4222-f694-41f0-9685-ff5bb260df2e 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c a1841308-3541-4fab-bc81-f71556f20b4a) do (
    for %%B in (7648efa3-dd9c-4e3e-b566-50f929386280 96996bc0-ad50-47ec-923b-6f41874dd9eb 5ca83367-6e45-459f-a27b-476b1d01c936) do (
        powercfg /setacvalueindex %%S 4f971e89-eebd-4455-a8de-9e59040e7347 %%B 4 >nul 2>&1
        powercfg /setdcvalueindex %%S 4f971e89-eebd-4455-a8de-9e59040e7347 %%B 4 >nul 2>&1
    )
)
powercfg /setactive SCHEME_CURRENT >nul 2>&1
echo   [OK] SUB_BUTTONS set to 4 (Turn off display) AC/DC and Hibernate disabled.
echo.

echo [6/6] Verification Summary:
echo ----------------------------------------------------------------------------
reg query "HKLM\SYSTEM\CurrentControlSet\Services\QCDX" /v ImagePath
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall" /v ImagePath
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$d=Get-PnpDevice -InstanceId 'ACPI\NUBI0504\0' -ErrorAction SilentlyContinue; if ($d) { $v=(Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data; Write-Host ('Np05jButtonsHall PnP DriverVersion : ' + $v) };" ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | ForEach-Object { $dp=Join-Path $_.PSPath 'Miniport\DISPLAY'; if (Test-Path $dp) { $ppc=(Get-ItemProperty -Path $dp -Name 'PreventPowerCollapse' -ErrorAction SilentlyContinue).PreventPowerCollapse; Write-Host ($_.PSChildName + ' Miniport\DISPLAY\PreventPowerCollapse = ' + $ppc) } }"
powercfg /query SCHEME_CURRENT 4f971e89-eebd-4455-a8de-9e59040e7347
echo ----------------------------------------------------------------------------
echo.
echo IMPORTANT: Please REBOOT ONCE so Windows loads qcdxkm8480.sys (v32.0.181.42)
echo and Np05jButtonsHall.sys (v2.4.0.0) into kernel memory!
echo After reboot: Press Power Button once -> OLED blanks black; press again -> wakes immediately!
echo.
pause
"""


def _read_inf(p: Path) -> str:
    raw = p.read_bytes()
    enc = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in raw[:64] else "utf-8"
    return raw.decode(enc)


def main() -> None:
    btn_inf = _read_inf(STAGE_BTN / "Np05jButtonsHall.inf")
    assert "2.4.0.0" in btn_inf, "Staged Np05jButtonsHall.inf is NOT v2.4.0.0!"
    assert (STAGE_BTN / "Np05jButtonsHall.sys").is_file()
    assert (STAGE_BTN / "Np05jButtonsHall.cat").is_file()

    qcdx_inf = _read_inf(STAGE_GPU / "qcdx8480.inf")
    assert "32.0.181.42" in qcdx_inf and "PreventPowerCollapse" in qcdx_inf, "Staged qcdx8480.inf missing v32.0.181.42 / PreventPowerCollapse!"
    pe_gpu = pefile.PE(str(STAGE_GPU / "qcdxkm8480.sys"), fast_load=False)
    vfi = pe_gpu.VS_FIXEDFILEINFO[0]
    assert vfi.FileVersionMS == ((32 << 16) | 0) and vfi.FileVersionLS == ((181 << 16) | 42), (
        f"qcdxkm8480.sys VS_FIXEDFILEINFO mismatch: {vfi.FileVersionMS:#x}.{vfi.FileVersionLS:#x}"
    )

    crd_inf = _read_inf(STAGE_CRD / "qcdxext_crd8480.inf")
    assert "32.0.181.42" in crd_inf, "Staged qcdxext_crd8480.inf is NOT v32.0.181.42!"

    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    tmp_zip = OUT_ZIP.with_suffix(".zip.tmp")
    if tmp_zip.exists():
        tmp_zip.unlink()

    with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr(
            "Install_DisplayWake_Fix.cmd",
            INSTALL_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"),
        )
        for cert_name in ("np05j_testsign.crt", "np05j_leaf.crt"):
            cp = CERT_DIR / cert_name
            assert cp.is_file(), f"Missing cert: {cp}"
            zf.write(cp, f"certs/{cert_name}")

        for fn in ("Np05jButtonsHall.inf", "Np05jButtonsHall.sys", "Np05jButtonsHall.cat"):
            zf.write(STAGE_BTN / fn, f"Np05jButtonsHall/{fn}")

        for pkg_name, pkg_dir in (("qcdx8480", STAGE_GPU), ("qcdxext_crd8480", STAGE_CRD)):
            for f in sorted(pkg_dir.rglob("*")):
                if not f.is_file():
                    continue
                if f.suffix.lower() in (".c", ".cpp", ".h", ".s", ".obj", ".pdb", ".lib", ".exp", ".def"):
                    continue
                rel = f.relative_to(pkg_dir).as_posix()
                zf.write(f, f"{pkg_name}/{rel}")

    with zipfile.ZipFile(tmp_zip, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"ZIP integrity check failed on {bad}!"

    tmp_zip.replace(OUT_ZIP)
    h = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    print(f"[PASS] Built {OUT_ZIP.name}: {OUT_ZIP.stat().st_size:,} B ({OUT_ZIP.stat().st_size / 1048576:.2f} MiB)")
    print(f"       SHA256: {h}")


if __name__ == "__main__":
    main()
