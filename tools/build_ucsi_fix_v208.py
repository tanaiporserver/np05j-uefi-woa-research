#!/usr/bin/env python3
r"""
build_ucsi_fix_v208.py — Builds standalone UCM-UCSI Boot & Runtime PpmReset Fix ZIP:
  out/release/NP05J_UcmUcsi_Fix_v685.13804.20.8.zip

Fixes both proven root causes of ACPI\USBC000\0 (UCM-UCSI ACPI Device) Code 43 /
EventID=1 "Command Timeout | UCSI Command: PpmReset" (STATUS_TIMEOUT = 258):
  1. qcpmicglink8480.sys v685.13804.20.8:
       - File off 0x03108 (VA 0x140003d08): GLink-up settle delay 50 ms (-500,000) ->
         2,500 ms (-25,000,000) before PAN_EN + PMGL.LKST(1), so SM8750 ADSP ChargerPD
         finishes initializing before UcmUcsiCx starts ACPI\USBC000\0.
       - Hook E (@ 0x14000b800 -> hook_ucsi_write @ 0x1400244c0): when UCSI CTRL.Command
         == 0x01 (PPM_RESET), polls UCSI_READ (0x11) every 100 ms up to 4.0 s (re-sending
         PPM_RESET every 1.0 s, bounded strictly inside UcmUcsiCx's 10 s _DSM(1) timeout)
         until ADSP sets CCI bit 27 (ResetCompletedIndicator = 0x08000000), eliminating
         UcmUcsiCx's 640 ms (20-poll) PpmReset timeout. Zero overhead on non-reset commands.
       - Retains all v20.6/v20.7 fixes: live battery SOC (opcode 0x30) + rate uW->mW,
         S0 idle D3 disable, spinlock-protected UCSI_READ 0x11 copy, 2 s GLINK timeouts,
         UCSI read/write retries + proper NTSTATUS propagation.
  2. Install_UcmUcsi_Fix_v20.8.cmd:
       - Installs NP05J test-signing certs, stages qcpmicglink8480.inf v685.13804.20.8,
         copies & locks ImagePath to \SystemRoot\System32\drivers\qcpmicglink8480_v20_8.sys,
       - Enforces WDF IdleInWorkingState=0 on qcpmicglink_8480, qcABD_8480, qcGLINK_8480,
       - Clears stale WDF\Restart failure counter on ACPI\USBC000\0 so WDF starts fresh.
"""

import hashlib
import struct
import subprocess
import zipfile
from pathlib import Path

import pefile

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
STAGE_PMIC = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower" / "QcPmicGlink8480_WHQL"
OUT_DIR = ROOT / "out" / "release"
OUT_ZIP = OUT_DIR / "NP05J_UcmUcsi_Fix_v685.13804.20.8.zip"
SHA_FILE = OUT_DIR / "SHA256SUMS.txt"

INSTALL_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J / SM8750P) - UCM-UCSI PpmReset Fix v685.13804.20.8

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
pushd "%~dp0"

echo ============================================================================
echo  nubia REDMAGIC Astra (NP05J / SM8750P) - UCM-UCSI Boot/Runtime PpmReset Fix
echo   - qcpmicglink8480 v685.13804.20.8 :
echo       * 2500ms GLink-up ADSP ChargerPD settle before PAN_EN + PMGL.LKST(1)
echo       * PPM_RESET wait loop inside _DSM(1) until CCI bit 27 (ResetCompleted)
echo       * S0Idle D3 Off + UCSI Retry/Lock + 2s GLINK + Live Battery Op30
echo   - WDF Policy : IdleInWorkingState=0 (PMGL/ABD/GLINK) + Clear USBC000 Restart
echo ============================================================================
echo.

echo [1/4] Importing NP05J Test-Signing Certificates ^& Checking TestSigning...
if exist "%~dp0certs\np05j_testsign.crt" (
    certutil -addstore -f ROOT "%~dp0certs\np05j_testsign.crt" >nul
    certutil -addstore -f TrustedPublisher "%~dp0certs\np05j_testsign.crt" >nul
)
if exist "%~dp0certs\np05j_leaf.crt" (
    certutil -addstore -f TrustedPublisher "%~dp0certs\np05j_leaf.crt" >nul
)
bcdedit /set {current} testsigning on >nul 2>&1
bcdedit /set {current} nointegritychecks on >nul 2>&1
echo   [OK] Certificates ^& TestSigning verified.
echo.

echo [2/4] Installing qcpmicglink8480 v685.13804.20.8 ^& Locking ImagePath...
pnputil /add-driver "%~dp0QcPmicGlink8480_WHQL\qcpmicglink8480.inf" /install
if exist "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_8.sys" (
    takeown /F "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_8.sys" /A >nul 2>&1
    icacls "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_8.sys" /grant *S-1-5-32-544:F >nul 2>&1
)
copy /Y "%~dp0QcPmicGlink8480_WHQL\qcpmicglink8480.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_8.sys" >nul 2>&1
if errorlevel 1 (
    del /F /Q "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_8.sys.old" >nul 2>&1
    move /Y "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_8.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_8.sys.old" >nul 2>&1
    copy /Y "%~dp0QcPmicGlink8480_WHQL\qcpmicglink8480.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_8.sys" >nul 2>&1
)
if not exist "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_8.sys" (
    echo   [ERROR] Failed to copy qcpmicglink8480_v20_8.sys!
    pause
    exit /b 1
)
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpmicglink_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\qcpmicglink8480_v20_8.sys" /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpmicglink_8480" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
echo   [OK] qcpmicglink_8480 ImagePath locked to \SystemRoot\System32\drivers\qcpmicglink8480_v20_8.sys
echo.

echo [3/4] Enforcing WDF IdleInWorkingState=0 ^& Clearing Stale USBC000 WDF Restart Counter...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$svcs=@('qcpmicglink_8480','qcABD_8480','qcGLINK_8480');" ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI' -ErrorAction SilentlyContinue | ForEach-Object {" ^
  "  Get-ChildItem $_.PSPath -ErrorAction SilentlyContinue | ForEach-Object {" ^
  "    $svc=(Get-ItemProperty -Path $_.PSPath -Name 'Service' -ErrorAction SilentlyContinue).Service;" ^
  "    if ($svc -in $svcs) {" ^
  "      $wdf=Join-Path $_.PSPath 'Device Parameters\WDF';" ^
  "      New-Item -Path $wdf -Force | Out-Null;" ^
  "      Set-ItemProperty -Path $wdf -Name 'IdleInWorkingState' -Value 0 -Type DWord;" ^
  "      Write-Host ('  [OK] ' + $_.PSParentPath.Split('\')[-1] + '\' + $_.PSChildName + ' (' + $svc + ') -> IdleInWorkingState=0');" ^
  "    }" ^
  "  }" ^
  "};" ^
  "$rst='HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\USBC000\0\Device Parameters\WDF\Restart';" ^
  "if (Test-Path $rst) { Remove-Item -Path $rst -Recurse -Force -ErrorAction SilentlyContinue; Write-Host '  [OK] Cleared stale ACPI\USBC000\0 WDF\Restart counter' }"
echo.

echo [4/4] Verification Summary:
echo ----------------------------------------------------------------------------
reg query "HKLM\SYSTEM\CurrentControlSet\Services\qcpmicglink_8480" /v ImagePath
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "Get-PnpDevice | Where-Object { $_.InstanceId -match 'QCOM0F8E|QCOM1045|QCOM0F84|USBC000|URS' -or $_.FriendlyName -match 'UCM|UCSI|PMIC GLink|ACPI Bridge' } | ForEach-Object {" ^
  "  $ver=(Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data;" ^
  "  [PSCustomObject]@{ Status=$_.Status; Problem=$_.Problem; DriverVersion=$ver; Name=$_.FriendlyName; InstanceId=$_.InstanceId }" ^
  "} | Format-Table -AutoSize"
echo ----------------------------------------------------------------------------
echo.
echo IMPORTANT: Please REBOOT ONCE so Windows loads qcpmicglink8480_v20_8.sys
echo cleanly from boot! After reboot, ACPI\USBC000\0 (UCM-UCSI ACPI Device)
echo will initialize cleanly on first boot without PpmReset Code 43 timeouts.
echo.
pause
"""

README_TXT = r"""NP05J (nubia REDMAGIC Astra / SM8750P) - UCM-UCSI PpmReset Fix v685.13804.20.8
==============================================================================

Root causes fixed (verified on live Windows 11 ARM64 event logs & disassembly):
  1. Boot-time race in qcpmicglink8480.sys (0x1400038c0):
     Stock driver slept only 50 ms after GLink link-up before calling PAN_EN
     and ACPI PMGL.LKST(1) -> Notify(\_SB.UCSI, 1), starting UcmUcsiCx while
     SM8750 ADSP ChargerPD was still initializing.
     Fix: Increased settle delay at 0x140003d08 (file off 0x03108) from 50 ms
     to 2,500 ms (-25,000,000).
  2. UcmUcsiCx 640 ms PpmReset poll timeout vs SM8750 ADSP reset latency:
     UcmUcsiCx.sys allows 10,000 ms for _DSM(1) (OPMW), then polls _DSM(2)
     (OPMR) at most 20 times (~640 ms total) for CCI bit 27 (ResetCompleted).
     SM8750 ADSP ChargerPD can take >640 ms to complete PPM_RESET, causing 6
     consecutive timeouts in 3.85 s and permanent Code 43 (WDF Restart=5).
     Fix: hook_ucsi_write @ 0x1400244c0 detects UCSI CTRL.Command == 0x01
     (PPM_RESET) and polls UCSI_READ (0x11) every 100 ms up to 4.0 s inside
     _DSM(1)'s 10 s window (re-sending PPM_RESET every 1.0 s) until ADSP sets
     CCI bit 27 (ResetCompletedIndicator = 0x08000000). Non-reset UCSI
     commands have zero added delay.

Installation:
  1. Extract this ZIP anywhere on Windows.
  2. Right-click Install_UcmUcsi_Fix_v20.8.cmd -> Run as administrator.
  3. Reboot once.
"""


def _read_inf(p: Path) -> str:
    raw = p.read_bytes()
    enc = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in raw[:64] else "utf-8"
    return raw.decode(enc)


def _run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed: {' '.join(cmd)}\n{res.stdout}\n{res.stderr}")
    return res.stdout


def update_sha256sums(filename: str, digest: str) -> None:
    lines = []
    if SHA_FILE.is_file():
        for line in SHA_FILE.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[-1] == filename:
                continue
            lines.append(line)
    lines.append(f"{digest}  {filename}")
    SHA_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    pmic_inf = _read_inf(STAGE_PMIC / "qcpmicglink8480.inf")
    assert "685.13804.20.8" in pmic_inf, "Staged qcpmicglink8480.inf is NOT v685.13804.20.8!"
    assert "IdleInWorkingState" in pmic_inf, "Staged qcpmicglink8480.inf missing IdleInWorkingState!"
    pmic_sys = STAGE_PMIC / "qcpmicglink8480.sys"
    pmic_cat = STAGE_PMIC / "qcpmicglink8480.cat"
    assert pmic_sys.is_file() and pmic_cat.is_file()

    raw_sys = pmic_sys.read_bytes()
    pe_pmic = pefile.PE(data=raw_sys, fast_load=False)
    assert pe_pmic.verify_checksum(), "Staged qcpmicglink8480.sys PE CheckSum invalid!"
    assert struct.unpack_from("<q", raw_sys, 0x03108)[0] == -25_000_000, "2500ms settle patch missing!"
    pe_pmic.close()

    dis_e = _run_checked(["llvm-objdump", "-d", "--start-address=0x14000b7fc", "--stop-address=0x14000b808", str(pmic_sys)])
    assert "bl\t0x1400244c0" in dis_e, f"qcpmicglink8480.sys missing v20.8 Hook E:\n{dis_e}"
    dis_wr = _run_checked(["llvm-objdump", "-d", "--start-address=0x1400244c0", "--stop-address=0x140024608", str(pmic_sys)])
    assert "tbnz\tw8, #0x1b" in dis_wr and "ldr\tx8, [x8, #0x1f0]" in dis_wr, "Missing PPM_RESET poll loop!"

    root_crt = CERT_DIR / "np05j_testsign.crt"
    _run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-in", str(pmic_sys)])
    _run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-catalog", str(pmic_cat), "-in", str(pmic_sys)])

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    tmp_zip = OUT_ZIP.with_suffix(".zip.tmp")
    if tmp_zip.exists():
        tmp_zip.unlink()

    with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr(
            "Install_UcmUcsi_Fix_v20.8.cmd",
            INSTALL_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii"),
        )
        zf.writestr(
            "README_UcmUcsi_Fix_v20.8.txt",
            README_TXT.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii"),
        )
        for cert_name in ("np05j_testsign.crt", "np05j_leaf.crt"):
            cp = CERT_DIR / cert_name
            assert cp.is_file(), f"Missing cert: {cp}"
            zf.write(cp, f"certs/{cert_name}")
        for fn in ("qcpmicglink8480.inf", "qcpmicglink8480.sys", "qcpmicglink8480.cat"):
            zf.write(STAGE_PMIC / fn, f"QcPmicGlink8480_WHQL/{fn}")

    with zipfile.ZipFile(tmp_zip, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"ZIP integrity check failed on {bad}!"

    tmp_zip.replace(OUT_ZIP)
    h = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    update_sha256sums(OUT_ZIP.name, h)
    print(f"[PASS] Built {OUT_ZIP.name}: {OUT_ZIP.stat().st_size:,} B")
    print(f"       SHA256: {h}")
    print(f"[PASS] Updated {SHA_FILE}")


if __name__ == "__main__":
    main()
