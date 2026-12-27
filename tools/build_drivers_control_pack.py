#!/usr/bin/env python3
"""
build_drivers_control_pack.py — Builds the complete NP05J SM8750 Full Patch Driver Pack
& REDMAGIC Control Center archive (`out/release/np05j-drivers-control-pack.zip`):
  - Full unified SM8750 patched driver staging tree (Stages 1-6: 100 ported SC8480XP packages
    + ALL 8 custom NP05J drivers, ALL modified packages Leaf-signed with CatalogVersion 2.0 .cat)
  - Full Adreno 830 v2 HDR10 OLED + 256B CTA-861-G EDID + EL1 SMMUv2 + DPPS/QDCM/LTM
  - Native WCN7861 Peach Wi-Fi 7 (0x110E) + BT + Audio/DTS/ACDB + Pakala Sensors/IMU + ADSP PD 56W+
  - 3 Authentic ICC v4.3 Color Profiles + Install_NP05J_Color_And_Tablet.ps1
  - REDMAGIC Control Center GUI (`Np05jControlCenter.ps1`) + One-Click Master Installer (`Install_All_NP05J_Drivers.cmd`)
  - Certificates (`np05j_testsign.crt` + `np05j_leaf.crt`) & HX8874 Panel XML
"""

import hashlib
import os
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
STAGING = ROOT / "out" / "np05j_driver_staging"
COLOR_DIR = ROOT / "out" / "color_profiles"
CERT_DIR = ROOT / "out" / "testsign_certs"
OUT_ZIP = ROOT / "out" / "release" / "np05j-drivers-control-pack.zip"
PANEL_XML = ROOT / "Mu-Silicium" / "Binaries" / "np05j" / "RawFiles" / "Panel_zte_himax_hx8874_9p06_dsc_cmd.xml"


def add_tree(zf: zipfile.ZipFile, src_dir: Path, arc_prefix: str) -> int:
    cnt = 0
    for root, _, files in os.walk(src_dir):
        for fn in sorted(files):
            full = Path(root) / fn
            rel = full.relative_to(src_dir).as_posix()
            zf.write(full, f"{arc_prefix}/{rel}")
            cnt += 1
    return cnt


def main() -> None:
    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    # Strict safety check before zipping
    for bad in ("qcpep*", "qcppx*", "qcsyscache*"):
        assert not list(STAGING.rglob(bad)), f"SAFETY ABORT: {bad} found in staging!"

    count = 0
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=5) as zf:
        # Top-level installers & Control Center (GUI + Native ARM64 CLI & Hardware Daemon)
        for src, arc in [
            (ROOT / "tools" / "Install_All_NP05J_Drivers.cmd", "Install_All_NP05J_Drivers.cmd"),
            (ROOT / "tools" / "Np05jControlCenter.ps1", "Np05jControlCenter.ps1"),
            (ROOT / "windows-drivers" / "Np05jControlCenter" / "np05jctl.exe", "np05jctl.exe"),
            (ROOT / "windows-drivers" / "Np05jControlCenter" / "Np05jHwDaemon.exe", "Np05jHwDaemon.exe"),
            (ROOT / "tools" / "Install_NP05J_Color_And_Tablet.ps1", "ColorProfiles/Install_NP05J_Color_And_Tablet.ps1"),
            (ROOT / "tools" / "prep_win11_offline.ps1", "prep_win11_offline.ps1"),
            (CERT_DIR / "np05j_testsign.crt", "certs/np05j_testsign.crt"),
            (CERT_DIR / "np05j_leaf.crt", "certs/np05j_leaf.crt"),
            (PANEL_XML, "Panel_zte_himax_hx8874_9p06_dsc_cmd.xml"),
            (STAGING / "staging_manifest.json", "staging_manifest.json"),
        ]:
            assert src.is_file(), f"Missing required file: {src}"
            zf.write(src, arc)
            count += 1

        # 3 ICC v4.3 Color Profiles
        count += add_tree(zf, COLOR_DIR, "ColorProfiles")

        # Complete Stages 1-6 SM8750 patched driver tree
        for stage in (
            "Stage1_Np05jStubPep",
            "Stage2_CoreBusGpioUsbCThermal",
            "Stage3_WlanBtPcie",
            "Stage4_SubsysPilAudioPower",
            "Stage5_GpuAdreno830Full",
            "Stage6_ExperimentalEl1PilNpuEvaScm",
        ):
            sdir = STAGING / stage
            assert sdir.is_dir(), f"Missing stage dir: {sdir}"
            count += add_tree(zf, sdir, f"drivers/{stage}")

    sz = OUT_ZIP.stat().st_size
    h = hashlib.sha256()
    with OUT_ZIP.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    print(f"[PASS] Built {OUT_ZIP.name}: {count} files, {sz:,} B ({sz/1048576:.1f} MiB)")
    print(f"       SHA256: {h.hexdigest()}")


if __name__ == "__main__":
    main()
