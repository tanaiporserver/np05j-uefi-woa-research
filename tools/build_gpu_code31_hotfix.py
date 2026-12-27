#!/usr/bin/env python3
r"""
build_gpu_code31_hotfix.py — Packages standalone lightweight GPU Code 31 hotfix:
  out/release/np05j-gpu-code31-fix-v32.0.146.7.zip

Contains:
  - qcdx8480_hotfix/{qcdxkm8480.sys, qcdxkmbase8480_ma_107.bin, qcdx8480.inf, qcdx8480.cat}
    (v32.0.146.7: fixes guaranteed 0xC0000001 Code 31 in Init_2 -> QDIDriverEntry -> MDPInit -> 0x140122e38
     by hooking HAL_MDP_ReadVersion @ 0x140154a24 BEFORE stp w9, w8, [x0] so SM8750 DPU 12.0 is
     remapped to DPU 12.2 in gMdpHwInfo (+0x10) and HAL_MDP_Init_HAL!)
  - Install-GPU-Fix.cmd:
    1. Overlays the 4 signed v32.0.146.7 files onto the existing DriverStore qcdx8480.inf_* package
    2. Installs via pnputil /add-driver ... /install and cleans older qcdx8480 oem*.inf packages
    3. Restarts GPU0 (ACPI\VEN_QCOM&DEV_0F36*) and writes full live GPU/SMMU/WDDM telemetry to C:\np05j_gpu_diag.txt
"""

import hashlib
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
SRC_QCDX = ROOT / "out/gpu_adreno830_build/qcdx8480"
OUT_ZIP = ROOT / "out/release/np05j-gpu-code31-fix-v32.0.146.7.zip"

INSTALL_CMD = r"""@echo off
setlocal EnableExtensions
echo ===========================================================================
echo  NP05J SM8750 Adreno 830 GPU Code 31 Hotfix (qcdx8480 v32.0.146.7)
echo  Fix: HAL_MDP_ReadVersion (0x154a24) DPU 12.0 -^> 12.2 remap before store
echo ===========================================================================
echo.

net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Please right-click Install-GPU-Fix.cmd and select "Run as administrator"!
    echo.
    pause
    exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-GPU-Fix.ps1"
if errorlevel 1 (
    echo.
    echo [ERROR] GPU hotfix installation failed!
)
echo.
pause
"""

INSTALL_PS1 = r"""$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$patchDir = Join-Path $here 'qcdx8480_hotfix'
$repo = 'C:\Windows\System32\DriverStore\FileRepository'

$existing = Get-ChildItem -Path $repo -Directory -Filter 'qcdx8480.inf_*' -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1

if (-not $existing) {
    throw 'No existing qcdx8480.inf_* found in Windows DriverStore! Please install the base NP05J driver pack first.'
}

Write-Host ('[1/4] Base DriverStore package: ' + $existing.FullName) -ForegroundColor Cyan
$tmp = Join-Path $env:TEMP 'np05j_qcdx8480_v32_0_146_7'
if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
New-Item -ItemType Directory -Path $tmp | Out-Null

Copy-Item -Path (Join-Path $existing.FullName '*') -Destination $tmp -Recurse -Force
foreach ($f in @('qcdxkm8480.sys', 'qcdxkmbase8480_ma_107.bin', 'qcdx8480.inf', 'qcdx8480.cat')) {
    Copy-Item -Path (Join-Path $patchDir $f) -Destination $tmp -Force
}

$enumBefore = (& pnputil /enum-drivers) -join "`n"
$oldOems = @()
foreach ($b in ($enumBefore -split '(?m)^Published Name:' | Select-Object -Skip 1)) {
    if ($b -match '^\s*(oem\d+\.inf)' -and $b -match 'Original Name:\s*qcdx8480\.inf' -and $b -notmatch '32\.0\.146\.7') {
        $oldOems += $Matches[1]
    }
}

Write-Host '[2/4] Installing signed qcdx8480.inf v32.0.146.7 into DriverStore...' -ForegroundColor Cyan
& pnputil /add-driver (Join-Path $tmp 'qcdx8480.inf') /install
$rc = $LASTEXITCODE
if ($rc -ne 0 -and $rc -ne 259 -and $rc -ne 3010) {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    throw ('pnputil failed with exit code ' + $rc)
}

$enumAfter = (& pnputil /enum-drivers) -join "`n"
if ($enumAfter -notmatch '32\.0\.146\.7') {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    throw 'qcdx8480.inf v32.0.146.7 not found in DriverStore!'
}

foreach ($oem in $oldOems) {
    Write-Host ('  Removing older qcdx8480 package: ' + $oem)
    & pnputil /delete-driver $oem /uninstall /force | Out-Null
}
Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue

Write-Host '[3/4] Restarting GPU0 device...' -ForegroundColor Cyan
$gpu = Get-PnpDevice | Where-Object { $_.InstanceId -like 'ACPI\VEN_QCOM&DEV_0F36*' } | Select-Object -First 1
if ($gpu) {
    & pnputil /restart-device $gpu.InstanceId
}
Start-Sleep -Seconds 3

Write-Host '[4/4] Collecting GPU diagnostic report -> C:\np05j_gpu_diag.txt' -ForegroundColor Cyan
$out = New-Object System.Collections.Generic.List[string]
$out.Add('=== GPU0 / Display / IDD0 / SMMU PnP Status ===')
$devs = Get-PnpDevice | Where-Object {
    $_.InstanceId -like 'ACPI\VEN_QCOM&DEV_0F36*' -or
    $_.InstanceId -like 'ACPI\NUBI0506*' -or
    $_.InstanceId -like 'ACPI\NUBI0505*' -or
    $_.InstanceId -like '*SMMU*' -or
    $_.FriendlyName -like '*IOMMU*' -or
    $_.Class -eq 'Display'
}
foreach ($d in $devs) {
    $p = Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName `
        DEVPKEY_Device_ProblemCode, DEVPKEY_Device_ProblemStatus, `
        DEVPKEY_Device_DriverVersion, DEVPKEY_Device_DriverInfPath -ErrorAction SilentlyContinue
    $out.Add(('{0} | Status={1} | Id={2}' -f $d.FriendlyName, $d.Status, $d.InstanceId))
    foreach ($x in $p) {
        $val = $x.Data
        if ($x.KeyName -eq 'DEVPKEY_Device_ProblemStatus' -and $val -is [int]) {
            $val = ('0x{0:X8}' -f ($val -band 0xFFFFFFFF))
        }
        $out.Add(('  {0} = {1}' -f $x.KeyName, $val))
    }
}

$out.Add('=== GPU DynamicKeys / Registry ===')
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.PSChildName -match '^\d{4}$') {
        $v = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        $out.Add(('[' + $_.PSChildName + '] DriverDesc=' + $v.DriverDesc + ' DriverVersion=' + $v.DriverVersion + ' MatchingDeviceId=' + $v.MatchingDeviceId))
        $dk = Join-Path $_.PSPath 'DynamicKeys'
        if (Test-Path $dk) {
            $dkv = Get-ItemProperty $dk -ErrorAction SilentlyContinue
            $pairs = $dkv.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name + '=' + $_.Value }
            $out.Add(('  DynamicKeys: ' + ($pairs -join ', ')))
        } else {
            $out.Add('  DynamicKeys: <not present>')
        }
    }
}

$out.Add('=== DriverStore qcdx8480 Entries ===')
foreach ($b in (((& pnputil /enum-drivers) -join "`n") -split '(?m)^Published Name:' | Select-Object -Skip 1)) {
    if ($b -match 'Original Name:\s*qcdx8480\.inf') {
        $out.Add(('Published Name:' + $b.Trim()))
    }
}

$out.Add('=== Np05jSmmuv2 / Display / QCDX Event Log (last 30m) ===')
$evts = Get-WinEvent -FilterHashtable @{LogName = 'System'; StartTime = (Get-Date).AddMinutes(-30)} -ErrorAction SilentlyContinue |
    Where-Object {
        $_.ProviderName -match 'qcdx|dxg|Display|smmu|iommu|Np05j|Kernel-PnP' -or
        $_.Message -match 'QCOM0F36|QCDX|SMMU|kgsl|NUBI0506'
    } |
    Select-Object -First 30
foreach ($e in $evts) {
    $msg = ($e.Message -replace '\r?\n', ' ')
    $out.Add(('{0:HH:mm:ss} [{1}] ID={2}: {3}' -f $e.TimeCreated, $e.ProviderName, $e.Id, $msg))
}

$out | Set-Content -Path 'C:\np05j_gpu_diag.txt' -Encoding UTF8
$out | ForEach-Object { Write-Host $_ }
Write-Host ''
if ($rc -eq 3010) {
    Write-Host '[DONE] Driver staged (reboot required). Please REBOOT Windows, then check Device Manager!' -ForegroundColor Yellow
} else {
    Write-Host '[DONE] Report saved to C:\np05j_gpu_diag.txt. Reboot recommended if GPU0 did not immediately turn green.' -ForegroundColor Green
}
"""


def main() -> None:
    qcdx_files = ["qcdxkm8480.sys", "qcdxkmbase8480_ma_107.bin", "qcdx8480.inf", "qcdx8480.cat"]
    for fn in qcdx_files:
        p = SRC_QCDX / fn
        assert p.is_file(), f"Missing {p}"
    inf_txt = (SRC_QCDX / "qcdx8480.inf").read_bytes().decode("utf-16")
    assert "32.0.146.7" in inf_txt, "qcdx8480.inf is not v32.0.146.7!"

    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("Install-GPU-Fix.cmd", INSTALL_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        zf.writestr("Install-GPU-Fix.ps1", INSTALL_PS1.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        for fn in qcdx_files:
            zf.write(SRC_QCDX / fn, f"qcdx8480_hotfix/{fn}")

    sz = OUT_ZIP.stat().st_size
    sha = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    print(f"[PASS] Built {OUT_ZIP} ({sz:,} bytes / {sz/1048576:.2f} MiB) sha256={sha}")
    with zipfile.ZipFile(OUT_ZIP, "r") as zf:
        for info in zf.infolist():
            print(f"  {info.filename:44s} {info.file_size:10,d} B -> {info.compress_size:9,d} B")


if __name__ == "__main__":
    main()
