#!/usr/bin/env python3
"""
build_touch_hotfix.py — Stages SynapticsTcmSpi v3.1.0.0 (Fixes WdfDeviceCreate 0xC0000079,
Himax Pass-0 false positive, deterministic GPIO48..51 SPI4 timing, TCM v2 BUSY/seq handling,
and MS Touchscreen HID descriptor), generates & verifies its CatalogVersion 2.0
SynapticsTcmSpi.cat (signed Jan 1 2024 GMT), and builds self-contained
out/release/np05j-touch-hotfix.zip.
"""

import hashlib
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
SRC_DIR = ROOT / "windows-drivers/SynapticsTcmSpi"
STAGE_DIR = ROOT / "out/np05j_driver_staging/Stage2_CoreBusGpioUsbCThermal/SynapticsTcmSpi"
CERT_DIR = ROOT / "out/testsign_certs"
OUT_ZIP = ROOT / "out/release/np05j-touch-hotfix.zip"

sys.path.insert(0, str(ROOT / "tools/qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2  # noqa: E402

INSTALL_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J SM8750 Touchscreen Hotfix v4.0.0.0

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ============================================================================
echo  nubia REDMAGIC Astra (NP05J) - SynapticsTcmSpi v4.0.0.0
echo  Architecture:
echo    1. WOA-Project/SynapticsTouch native KMDF 1.33 HID miniport (mshidkmdf)
echo    2. Native Synaptics TouchComm v2 (TCM v2) SPI4 (TLMM GPIO48..51 + GENI)
echo    3. Official ZTE NP05J 10-field tuning (240Hz, 0xFA=0x0222, edge/corner)
echo    4. Atomic 10-finger 64B parallel HID report + 256B THQA + fixed PoAc
echo    5. WDF Control Device \\.\Np05jTouch (0x860/0x861/0x862 ABI preserved)
echo ============================================================================
echo.

echo [1/5] Trusting NP05J test-signing certificates and ensuring TestSigning...
if exist "%~dp0certs\np05j_testsign.crt" (
    certutil -addstore -f ROOT "%~dp0certs\np05j_testsign.crt" >nul
    certutil -addstore -f TrustedPublisher "%~dp0certs\np05j_testsign.crt" >nul
)
if exist "%~dp0certs\np05j_leaf.crt" (
    certutil -addstore -f TrustedPublisher "%~dp0certs\np05j_leaf.crt" >nul
)
bcdedit /set {current} testsigning on >nul 2>&1
bcdedit /set {current} nointegritychecks on >nul 2>&1
echo Certificates and BCD TestSigning updated.
echo.

echo [2/5] Installing leaf-signed SynapticsTcmSpi v4.0.0.0 driver package...
pnputil /add-driver "%~dp0SynapticsTcmSpi.inf" /install
echo pnputil exit code: %errorlevel%
echo.

echo [3/5] Restarting ACPI\SYNA8874 touch device so v4.0.0.0 loads live...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Read-Touch-Diag.ps1" -Restart
echo.

echo [4/5] Waiting 3 seconds for hardware reset, SPI4 probe, and ZTE DC tuning...
timeout /t 3 /nobreak >nul
echo.

echo [5/5] Live NP05J Touch Hardware Telemetry (try touching the screen now!):
echo ----------------------------------------------------------------------------
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Read-Touch-Diag.ps1"
echo ----------------------------------------------------------------------------
echo.
pause
"""

READ_DIAG_PS1 = r"""param(
    [switch]$Restart,
    [int]$GameMode = -1,
    [ValidateSet(0, 180, 240)]
    [int]$ReportRate = 0,
    [int]$Sensibility = -1,
    [int]$FollowHand = -1,
    [int]$Stability = -1,
    [int]$AxisMode = -1
)

$p = "HKLM:\SYSTEM\CurrentControlSet\Services\SynapticsTcmSpi\Parameters"

if ($Restart) {
    $devs = Get-PnpDevice | Where-Object { $_.InstanceId -like '*SYNA8874*' }
    if (-not $devs) {
        Write-Host "WARNING: No ACPI\SYNA8874 device found! Scanning for hardware changes..."
        pnputil /scan-devices | Out-Null
        Start-Sleep -Milliseconds 1000
        $devs = Get-PnpDevice | Where-Object { $_.InstanceId -like '*SYNA8874*' }
    }
    foreach ($d in $devs) {
        Write-Host ("Restarting " + $d.InstanceId + " (Status=" + $d.Status + ", Problem=" + $d.Problem + ")")
        Disable-PnpDevice -InstanceId $d.InstanceId -Confirm:$false -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 600
        Enable-PnpDevice -InstanceId $d.InstanceId -Confirm:$false -ErrorAction SilentlyContinue
    }
    exit 0
}

$tuneReq = ($GameMode -ge 0) -or ($ReportRate -gt 0) -or ($Sensibility -ge 0) -or ($FollowHand -ge 0) -or ($Stability -ge 0) -or ($AxisMode -ge 0)
if ($tuneReq) {
    if (-not (Test-Path $p)) { New-Item -Path $p -Force | Out-Null }
    $cur = Get-ItemProperty $p -ErrorAction SilentlyContinue
    $gen = if ($null -ne $cur.ConfigGeneration) { ([uint32]$cur.ConfigGeneration) + 1 } else { 2 }
    if ($GameMode -ge 0) {
        $gm = if ($GameMode -ne 0) { 1 } else { 0 }
        Set-ItemProperty -Path $p -Name "GameMode" -Type DWord -Value $gm
        Write-Host ("Set GameMode = {0} (ZTE DC 0xEF & 0xF8)" -f $gm)
    }
    if ($ReportRate -eq 180 -or $ReportRate -eq 240) {
        $rm = if ($ReportRate -eq 240) { 2 } else { 1 }
        Set-ItemProperty -Path $p -Name "ReportRateMode" -Type DWord -Value $rm
        Write-Host ("Set ReportRate = {0}Hz (ZTE DC 0xE6 = {1})" -f $ReportRate, $rm)
    }
    if ($Sensibility -ge 0 -and $Sensibility -le 4) { Set-ItemProperty -Path $p -Name "SensibilityLevel" -Type DWord -Value $Sensibility }
    if ($FollowHand  -ge 0 -and $FollowHand  -le 4) { Set-ItemProperty -Path $p -Name "FollowHandLevel"  -Type DWord -Value $FollowHand  }
    if ($Stability   -ge 0 -and $Stability   -le 4) { Set-ItemProperty -Path $p -Name "StabilityLevel"   -Type DWord -Value $Stability   }
    if ($AxisMode    -ge 0 -and $AxisMode    -le 4) {
        Set-ItemProperty -Path $p -Name "TouchAxisMode" -Type DWord -Value $AxisMode
        Write-Host ("Set TouchAxisMode = {0} (0=Auto, 1=Direct, 2=90CW, 3=90CCW, 4=180)" -f $AxisMode)
    }
    Set-ItemProperty -Path $p -Name "ConfigGeneration" -Type DWord -Value $gen
    Write-Host ("Triggered live hot-reload (ConfigGeneration={0}) - waiting 2.5s..." -f $gen)
    Start-Sleep -Milliseconds 2500
}

Write-Host "--- PnP Touch & VHF Device Status ---"
$tpDevs = Get-PnpDevice | Where-Object {
    $_.InstanceId -like '*SYNA8874*' -or
    $_.InstanceId -like '*VID_06CB*' -or
    $_.FriendlyName -like '*touch*'
}
$tpDevs | Format-Table Status, Problem, Class, FriendlyName, InstanceId -AutoSize

foreach ($d in ($tpDevs | Where-Object { $_.InstanceId -like '*SYNA8874*' })) {
    $probStatus = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_ProblemStatus' -ErrorAction SilentlyContinue).Data
    $drvVer     = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
    $svc        = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_Service' -ErrorAction SilentlyContinue).Data
    $lfilt      = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_LowerFilters' -ErrorAction SilentlyContinue).Data
    Write-Host ("  SYNA8874 Detail: Service={0} DriverVer={1} LowerFilters={2} Problem={3} ProblemStatus=0x{4:X8}" -f `
        $svc, $drvVer, ($lfilt -join ','), $d.Problem, ([uint32]($probStatus -as [uint32])))
}

Write-Host "--- SynapticsTcmSpi v3.1.0.0 Telemetry ---"
if (Test-Path $p) {
    $props = Get-ItemProperty $p
    $names = @(
        'DiagDriverVer','DiagProbeStage','DiagLastCmdStatus','DiagVhfStatus',
        'DiagFwRev','DiagIfDisable','DiagBusMode','DiagProto',
        'DiagInitGpio48Cfg','DiagInitGpio161Cfg','DiagInitGpio162Cfg','DiagIrqPinAfterReset',
        'DiagTcmVersion','DiagTcmMode','DiagTcmFlags','DiagSensorMaxX','DiagSensorMaxY',
        'DiagZteTuningMask','DiagReadbackReportRate','DiagReadbackPackedTuning',
        'DiagActivePollUs','DiagPalmRejects','TouchAxisMode',
        'DiagIrqHits','DiagTouchFrames','DiagLastX','DiagLastY','DiagLastActiveCount'
    )
    foreach ($name in $names) {
        if ($null -ne $props.$name) {
            $v = [uint32]$props.$name
            Write-Host ("  {0,-26} = 0x{1:X8} ({2})" -f $name, $v, $v)
        }
    }
    if ($null -ne $props.DiagProbeRx) {
        $hex = ($props.DiagProbeRx | ForEach-Object { "{0:X2}" -f $_ }) -join " "
        Write-Host ("  {0,-26} = {1}" -f "DiagProbeRx", $hex)
    }
} else {
    Write-Host "  Parameters key not created yet (reboot Windows once or check SYNA8874 ProblemStatus above)."
}
"""


def main() -> None:
    STAGE_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Stage compiled & leaf-signed SynapticsTcmSpi.sys + INF + source
    for fn in ("SynapticsTcmSpi.sys", "SynapticsTcmSpi.inf", "SynapticsTcmSpi.c"):
        src = SRC_DIR / fn
        assert src.is_file(), f"Missing {src}"
        shutil.copy2(src, STAGE_DIR / fn)

    staged_sys = STAGE_DIR / "SynapticsTcmSpi.sys"
    staged_inf = STAGE_DIR / "SynapticsTcmSpi.inf"
    staged_cat = STAGE_DIR / "SynapticsTcmSpi.cat"

    inf_text = staged_inf.read_text(encoding="utf-8")
    assert "4.2.1.0" in inf_text, "Staged INF is not v4.2.1.0!"
    assert "CatalogFile = SynapticsTcmSpi.cat" in inf_text, "Missing CatalogFile!"
    assert "UpperFilters" in inf_text and "mshidkmdf" in inf_text, "Missing mshidkmdf UpperFilter!"
    assert "HKR,,Security,," in inf_text, "Missing INF Security SDDL!"

    # 2. Generate CatalogVersion 2.0 SynapticsTcmSpi.cat signed with leaf cert @ Jan 1 2024 GMT
    build_signed_cat_v2(
        [
            ("SynapticsTcmSpi.sys", str(staged_sys), False),
            ("SynapticsTcmSpi.inf", str(staged_inf), False),
        ],
        ["acpi\\syna8874"],
        str(staged_cat),
        str(CERT_DIR / "np05j_leaf.crt"),
        str(CERT_DIR / "np05j_leaf.key"),
        str(CERT_DIR / "np05j_testsign.crt"),
    )

    # 3. Verify .cat PKCS#7 signature, .sys catalog match, and .inf flat SHA-256 member hash
    ca_file = str(CERT_DIR / "np05j_testsign.crt")
    res_cat = subprocess.run(
        ["osslsigncode", "verify", "-CAfile", ca_file, "-in", str(staged_cat)],
        capture_output=True, text=True,
    )
    assert res_cat.returncode == 0, f"Catalog verify failed:\n{res_cat.stdout}\n{res_cat.stderr}"
    assert "Jan  1 00:00:00 2024 GMT" in res_cat.stdout, f"Unexpected cat signing time:\n{res_cat.stdout}"

    res_sys = subprocess.run(
        ["osslsigncode", "verify", "-CAfile", ca_file, "-catalog", str(staged_cat), "-in", str(staged_sys)],
        capture_output=True, text=True,
    )
    assert res_sys.returncode == 0, f"Catalog verify failed for .sys:\n{res_sys.stdout}\n{res_sys.stderr}"
    assert "Jan  1 00:00:00 2024 GMT" in res_sys.stdout, f"Unexpected .sys signing time:\n{res_sys.stdout}"

    inf_sha = hashlib.sha256(staged_inf.read_bytes()).digest()
    assert inf_sha in staged_cat.read_bytes(), "INF SHA-256 digest not found in SynapticsTcmSpi.cat!"
    print(f"[PASS] SynapticsTcmSpi.cat (Cat v2, {staged_cat.stat().st_size} B) verified for .sys + .inf @ Jan 1 2024 GMT!")

    # Also keep copy of .cat in windows-drivers/SynapticsTcmSpi/ and out/release/
    shutil.copy2(staged_cat, SRC_DIR / "SynapticsTcmSpi.cat")
    shutil.copy2(staged_sys, ROOT / "out/release/SynapticsTcmSpi.sys")

    # Also use the live updated Read-Touch-Diag.ps1 from ControlCenter
    diag_ps_src = ROOT / "windows-drivers/Np05jControlCenter/Read-Touch-Diag.ps1"
    diag_ps_txt = diag_ps_src.read_text(encoding="utf-8") if diag_ps_src.is_file() else READ_DIAG_PS1

    # 4. Build self-contained out/release/np05j-touch-hotfix.zip
    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.write(staged_inf, "np05j-touch-hotfix/SynapticsTcmSpi.inf")
        zf.write(staged_sys, "np05j-touch-hotfix/SynapticsTcmSpi.sys")
        zf.write(staged_cat, "np05j-touch-hotfix/SynapticsTcmSpi.cat")
        zf.write(CERT_DIR / "np05j_testsign.crt", "np05j-touch-hotfix/certs/np05j_testsign.crt")
        zf.write(CERT_DIR / "np05j_leaf.crt", "np05j-touch-hotfix/certs/np05j_leaf.crt")
        zf.writestr(
            "np05j-touch-hotfix/Install-Touch-Hotfix.cmd",
            INSTALL_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"),
        )
        zf.writestr(
            "np05j-touch-hotfix/Read-Touch-Diag.ps1",
            diag_ps_txt.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"),
        )

    sha = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    print(f"[PASS] Built {OUT_ZIP} ({OUT_ZIP.stat().st_size:,} bytes, SHA-256={sha})")


if __name__ == "__main__":
    main()

