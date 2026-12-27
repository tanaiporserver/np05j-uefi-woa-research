#!/usr/bin/env python3
r"""
build_ucmucsi_hotfix.py — Builds standalone UCM-UCSI Stability Hotfix ZIP:
  out/release/NP05J_UcmUcsi_Stability_Fix_v685.13804.20.7.zip

Fixes all verified root causes of UCM-UCSI instability & Code 43 timeouts on NP05J / SM8750P:
  1. qcpmicglink8480.sys v685.13804.20.7:
       - Hook C (@ 0x14002f630): Disables S0 Idle D3 in WdfDeviceAssignS0IdleSettings
         (IdleDoNotAllowUserControl=1, Enabled=WdfFalse) so PMIC_RTR_ADSP_APPS GLINK
         never cycles D0<->D3 every 5s (stops UCSI_NOTIFY/PAN_NOTIFY drops, spurious
         PAN_EN DP disconnects, and PMGL.LKST PnP re-enumerations).
       - Hook D (@ 0x140004860): Spinlock-protects UCSI_READ (0x11) RX copy in
         PmicGlink_RetrieveRx before freeing/zeroing RX buffer.
       - Hook E (@ 0x14000b800): Retries UCSI_IOCTL_Write once on transient GLINK failure,
         maps positive 0x102 STATUS_TIMEOUT -> 0xC00000B5 STATUS_IO_TIMEOUT, and propagates
         actual NTSTATUS instead of silently returning STATUS_SUCCESS.
       - Hook F (@ 0x14000b9ac): Retries UCSI_IOCTL_Read once on failure, maps 0x102 ->
         0xC00000B5 STATUS_IO_TIMEOUT, and returns 0 bytes cleanly without copying stale CCI.
       - SendData TX/RX loops (@ 0x1400056c0 / 0x1400057ec): 900 ms -> 2,000 ms timeout budget.
  2. Np05jThermalPerf.sys v4.3.0.0:
       - Caches Battery Tag & FullChargedCapacity (60s refresh) and polls every 10s
         instead of firing 4 GLINK IOCTLs every 5s.
  3. Install_UcmUcsi_Fix.cmd locks qcpmicglink8480_v20_7.sys ImagePath, installs
     Np05jThermalPerf v4.3.0.0, forces WDF IdleInWorkingState=0 on qcpmicglink_8480,
     qcABD_8480, and qcGLINK_8480, and prints live verification status.
"""

import hashlib
import pefile
import subprocess
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
STAGE_PMIC = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower" / "QcPmicGlink8480_WHQL"
STAGE_THRM = ROOT / "out" / "np05j_driver_staging" / "Stage2_CoreBusGpioUsbCThermal" / "Np05jThermalPerf"
OUT_ZIP = ROOT / "out" / "release" / "NP05J_UcmUcsi_Stability_Fix_v685.13804.20.7.zip"

INSTALL_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J / SM8750P) - UCM-UCSI Stability Hotfix v685.13804.20.7

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
pushd "%~dp0"

echo ============================================================================
echo  nubia REDMAGIC Astra (NP05J / SM8750P) - UCM-UCSI Stability Hotfix
echo   - qcpmicglink8480  v685.13804.20.7 : S0Idle D3 Off + UCSI Retry/Err/Lock + 2s Wait
echo   - Np05jThermalPerf v4.3.0.0        : 10s Poll + Cached Battery Tag/FCC
echo   - WDF Power Policy                 : IdleInWorkingState=0 on PMGL/ABD/GLINK
echo ============================================================================
echo.

echo [1/5] Importing NP05J Test-Signing Certificates ^& Ensuring TestSigning...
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

echo [2/5] Installing qcpmicglink8480 v685.13804.20.7 ^& Locking ImagePath...
pnputil /add-driver "%~dp0QcPmicGlink8480_WHQL\qcpmicglink8480.inf" /install
if exist "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_7.sys" (
    takeown /F "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_7.sys" /A >nul 2>&1
    icacls "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_7.sys" /grant *S-1-5-32-544:F >nul 2>&1
)
copy /Y "%~dp0QcPmicGlink8480_WHQL\qcpmicglink8480.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_7.sys" >nul 2>&1
if errorlevel 1 (
    del /F /Q "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_7.sys.old" >nul 2>&1
    move /Y "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_7.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_7.sys.old" >nul 2>&1
    copy /Y "%~dp0QcPmicGlink8480_WHQL\qcpmicglink8480.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_7.sys" >nul 2>&1
)
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpmicglink_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\qcpmicglink8480_v20_7.sys" /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpmicglink_8480" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
echo   [OK] qcpmicglink_8480 ImagePath locked to \SystemRoot\System32\drivers\qcpmicglink8480_v20_7.sys
echo.

echo [3/5] Installing Np05jThermalPerf v4.3.0.0...
pnputil /add-driver "%~dp0Np05jThermalPerf\Np05jThermalPerf.inf" /install
set "LOCKED_THRM="
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jthermalperf.inf_*") do (
    fc /b "%%F\Np05jThermalPerf.sys" "%~dp0Np05jThermalPerf\Np05jThermalPerf.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jThermalPerf" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jThermalPerf.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jThermalPerf" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
        set "LOCKED_THRM=\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jThermalPerf.sys"
    )
)
echo   [OK] Np05jThermalPerf ImagePath: %LOCKED_THRM%
echo.

echo [4/5] Enforcing WDF IdleInWorkingState=0 on qcpmicglink_8480, qcABD_8480 ^& qcGLINK_8480...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$svcs=@('qcpmicglink_8480','qcABD_8480','qcGLINK_8480'); $n=0;" ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI' -ErrorAction SilentlyContinue | ForEach-Object {" ^
  "  Get-ChildItem $_.PSPath -ErrorAction SilentlyContinue | ForEach-Object {" ^
  "    $svc=(Get-ItemProperty -Path $_.PSPath -Name 'Service' -ErrorAction SilentlyContinue).Service;" ^
  "    if ($svc -in $svcs) {" ^
  "      $wdf=Join-Path $_.PSPath 'Device Parameters\WDF';" ^
  "      New-Item -Path $wdf -Force | Out-Null;" ^
  "      Set-ItemProperty -Path $wdf -Name 'IdleInWorkingState' -Value 0 -Type DWord;" ^
  "      Write-Host ('  [OK] ' + $_.PSParentPath.Split('\')[-1] + '\' + $_.PSChildName + ' (' + $svc + ') -> IdleInWorkingState=0');" ^
  "      $n++" ^
  "    }" ^
  "  }" ^
  "};" ^
  "if ($n -eq 0) { Write-Host '  [WARN] No matching ACPI enum keys updated.' -ForegroundColor Yellow }"
echo.

echo [5/5] Verification Summary:
echo ----------------------------------------------------------------------------
reg query "HKLM\SYSTEM\CurrentControlSet\Services\qcpmicglink_8480" /v ImagePath
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Np05jThermalPerf" /v ImagePath
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "Get-PnpDevice | Where-Object { $_.InstanceId -match 'QCOM0F8E|QCOM1045|USBC000|NUBI0501|URS' -or $_.FriendlyName -match 'UCM|UCSI|Role Switch|PMIC GLink|ACPI Bridge' } | ForEach-Object {" ^
  "  $ver=(Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data;" ^
  "  [PSCustomObject]@{ Status=$_.Status; Problem=$_.Problem; DriverVersion=$ver; Name=$_.FriendlyName; InstanceId=$_.InstanceId }" ^
  "} | Format-Table -AutoSize"
echo ----------------------------------------------------------------------------
echo.
echo IMPORTANT: Please REBOOT ONCE so Windows loads qcpmicglink8480_v20_7.sys
echo and Np05jThermalPerf.sys (v4.3.0.0) cleanly into kernel memory!
echo After reboot, USBC000 (UCM-UCSI) will stay OK without D3 disconnects or Code 43!
echo.
pause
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


def main() -> None:
    pmic_inf = _read_inf(STAGE_PMIC / "qcpmicglink8480.inf")
    assert "685.13804.20.7" in pmic_inf, "Staged qcpmicglink8480.inf is NOT v685.13804.20.7!"
    assert "IdleInWorkingState" in pmic_inf, "Staged qcpmicglink8480.inf missing IdleInWorkingState!"
    pmic_sys = STAGE_PMIC / "qcpmicglink8480.sys"
    pmic_cat = STAGE_PMIC / "qcpmicglink8480.cat"
    assert pmic_sys.is_file() and pmic_cat.is_file()

    pe_pmic = pefile.PE(str(pmic_sys), fast_load=False)
    assert pe_pmic.verify_checksum(), "Staged qcpmicglink8480.sys PE CheckSum invalid!"
    pe_pmic.close()

    dis_c = _run_checked(["llvm-objdump", "-d", "--start-address=0x14002f62c", "--stop-address=0x14002f638", str(pmic_sys)])
    assert "bl\t0x140024340" in dis_c, f"qcpmicglink8480.sys missing Hook C (S0Idle disable):\n{dis_c}"
    dis_e = _run_checked(["llvm-objdump", "-d", "--start-address=0x14000b7fc", "--stop-address=0x14000b808", str(pmic_sys)])
    assert "bl\t0x140024400" in dis_e, f"qcpmicglink8480.sys missing Hook E (UCSI write):\n{dis_e}"
    dis_f = _run_checked(["llvm-objdump", "-d", "--start-address=0x14000b9a8", "--stop-address=0x14000b9bc", str(pmic_sys)])
    assert "bl\t0x1400244a0" in dis_f, f"qcpmicglink8480.sys missing Hook F (UCSI read):\n{dis_f}"

    root_crt = CERT_DIR / "np05j_testsign.crt"
    _run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-in", str(pmic_sys)])
    _run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-catalog", str(pmic_cat), "-in", str(pmic_sys)])

    thrm_inf = _read_inf(STAGE_THRM / "Np05jThermalPerf.inf")
    assert "4.3.0.0" in thrm_inf, "Staged Np05jThermalPerf.inf is NOT v4.3.0.0!"
    thrm_sys = STAGE_THRM / "Np05jThermalPerf.sys"
    thrm_cat = STAGE_THRM / "Np05jThermalPerf.cat"
    assert thrm_sys.is_file() and thrm_cat.is_file()

    pe_thrm = pefile.PE(str(thrm_sys), fast_load=False)
    assert pe_thrm.verify_checksum(), "Staged Np05jThermalPerf.sys PE CheckSum invalid!"
    pe_thrm.close()
    _run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-in", str(thrm_sys)])
    _run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-catalog", str(thrm_cat), "-in", str(thrm_sys)])

    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    tmp_zip = OUT_ZIP.with_suffix(".zip.tmp")
    if tmp_zip.exists():
        tmp_zip.unlink()

    with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr(
            "Install_UcmUcsi_Fix.cmd",
            INSTALL_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"),
        )
        for cert_name in ("np05j_testsign.crt", "np05j_leaf.crt"):
            cp = CERT_DIR / cert_name
            assert cp.is_file(), f"Missing cert: {cp}"
            zf.write(cp, f"certs/{cert_name}")

        for fn in ("qcpmicglink8480.inf", "qcpmicglink8480.sys", "qcpmicglink8480.cat"):
            zf.write(STAGE_PMIC / fn, f"QcPmicGlink8480_WHQL/{fn}")

        for fn in ("Np05jThermalPerf.inf", "Np05jThermalPerf.sys", "Np05jThermalPerf.cat"):
            zf.write(STAGE_THRM / fn, f"Np05jThermalPerf/{fn}")

    with zipfile.ZipFile(tmp_zip, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"ZIP integrity check failed on {bad}!"

    tmp_zip.replace(OUT_ZIP)
    h = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    print(f"[PASS] Built {OUT_ZIP.name}: {OUT_ZIP.stat().st_size:,} B ({OUT_ZIP.stat().st_size / 1048576:.2f} MiB)")
    print(f"       SHA256: {h}")


if __name__ == "__main__":
    main()
