#!/usr/bin/env python3
"""Build verified consolidated release hotfix zip for NP05J Tier 1->2 + HDR Fix v111 + ThermalGov v6.9."""
from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
STG = ROOT / "out" / "np05j_driver_staging"
OUT_ZIP = ROOT / "out" / "release" / "NP05J_Tier12_HDRFix_v111_Thermal69_20261220.zip"

INSTALL_PS1 = r'''#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host "=== NP05J Tier 1->2 + HDR Fix (qcdx v32.0.181.111) + ThermalGov v6.9.0.0 Installer ===" -ForegroundColor Cyan

# 1. Install GPU/VPU driver (HDR Split-OPB Linear NV12 + MdlMap CB aliasing + VP9 altref fix)
pnputil /add-driver "$Root\qcdx8480\qcdx8480.inf" /install
if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3010) { throw "qcdx8480 install failed ($LASTEXITCODE)" }

# 2. Install ThermalGov v6.9.0.0 (PMK8550 ADC5 Gen3 SDAM board thermistors)
pnputil /add-driver "$Root\Np05jUnifiedThermalGov\Np05jUnifiedThermalGov.inf" /install
if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3010) { throw "Np05jUnifiedThermalGov install failed ($LASTEXITCODE)" }

# 3. Update np05jctl.exe (displays [BoardADC] Skin/WLAN/XO/USB/PMK/PM8550/VPH)
foreach ($dst in @("C:\Windows\System32\np05jctl.exe", "C:\Program Files\NP05J\np05jctl.exe", "C:\ProgramData\NP05J\np05jctl.exe")) {
    $dir = Split-Path $dst -Parent
    if (Test-Path $dir) { Copy-Item -Force "$Root\tools\np05jctl.exe" $dst }
}

# 4. Stage ported/sanitized Tier 1B/1C driver packages (auto-bind when UEFI Np05jTierMask activates them)
foreach ($inf in @(
    "$Root\Tier12_Drivers\qcgpi8480_WHQL\qcgpi8480.inf",
    "$Root\Tier12_Drivers\qcsecapp_WHQL\qcsecapp.inf",
    "$Root\Tier12_Drivers\qccdi8480_WHQL\qccdi8480.inf",
    "$Root\Tier12_Drivers\qcsubsys_ext_soccp8480\qcsubsys_ext_soccp8480.inf",
    "$Root\Tier12_Drivers\qcSSGServicesUMD8480_WHQL\qcSSGServicesUMD8480.inf"
)) {
    pnputil /add-driver $inf
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 259 -and $LASTEXITCODE -ne 3010) { throw "Stage failed: $inf" }
}

Write-Host "ALL PACKAGES INSTALLED SUCCESSFULLY. Please reboot to activate." -ForegroundColor Green
'''


def add_dir(zf: zipfile.ZipFile, src: Path, arc: str) -> None:
    for f in sorted(src.iterdir()):
        if f.is_file() and f.suffix.lower() not in (".pdb",):
            zf.write(f, arcname=f"{arc}/{f.name}")


def main() -> int:
    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if OUT_ZIP.exists():
        OUT_ZIP.unlink()
    with zipfile.ZipFile(OUT_ZIP, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("Install_Tier12_HDRFix_Thermal69.ps1", INSTALL_PS1)
        add_dir(zf, STG / "Stage5_GpuAdreno830Full" / "qcdx8480", "qcdx8480")
        add_dir(zf, STG / "Stage2_CoreBusGpioUsbCThermal" / "Np05jUnifiedThermalGov", "Np05jUnifiedThermalGov")
        zf.write(ROOT / "windows-drivers" / "Np05jControlCenter" / "np05jctl.exe", arcname="tools/np05jctl.exe")
        add_dir(zf, STG / "Stage2_CoreBusGpioUsbCThermal" / "qcgpi8480_WHQL", "Tier12_Drivers/qcgpi8480_WHQL")
        add_dir(zf, STG / "Stage6_ExperimentalEl1PilNpuEvaScm" / "qcsecapp_WHQL", "Tier12_Drivers/qcsecapp_WHQL")
        add_dir(zf, STG / "Stage2_CoreBusGpioUsbCThermal" / "qccdi8480_WHQL", "Tier12_Drivers/qccdi8480_WHQL")
        add_dir(zf, STG / "Stage4_SubsysPilAudioPower" / "qcsubsys_ext_soccp8480", "Tier12_Drivers/qcsubsys_ext_soccp8480")
        add_dir(zf, STG / "Stage6_ExperimentalEl1PilNpuEvaScm" / "qcSSGServicesUMD8480_WHQL", "Tier12_Drivers/qcSSGServicesUMD8480_WHQL")

    with zipfile.ZipFile(OUT_ZIP, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"Corrupt zip entry: {bad}"
        cnt = len(zf.namelist())
    sha = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest().upper()
    print(f"[PASS] {OUT_ZIP} ({OUT_ZIP.stat().st_size:,} B, {cnt} entries, testzip=OK)")
    print(f"       SHA-256 = {sha}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
