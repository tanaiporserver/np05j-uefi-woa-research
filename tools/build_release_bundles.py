#!/usr/bin/env python3
"""
build_release_bundles.py — Builds & integrity-verifies:
  1. out/release/np05j-sm8750-woa-uefi-tools-docs.zip
     (Lightweight reproducible bundle: latest Stage 5 opt-v5 + safe boot_a + Stage 0/4/6 UEFI images,
      fresh 3 MiB SILICIUM_UEFI*.fd, Patched Qualcomm DXEs, ACPI Stages 0-6 + 7 native .aslc,
      complete Mu-Silicium upstream EL1 delta + np05jPkg + DTB/config, custom WDF/UMDF/APO drivers,
      6 MHC2 ICC v4.3 color profiles, DISM log, patchkit/staging manifests, public .crt certs, tools, docs)
  2. out/release/np05j-sm8750-woa-complete.zip
     (All-in-One: everything above + full 6-Stage SM8750 ported driver staging tree)
"""

import argparse
import hashlib
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
RELEASE = ROOT / "out" / "release"

EXCLUDE_DIRS = {"__pycache__", ".git", "Build", "linux_img_work", "__MACOSX"}
EXCLUDE_SUFFIXES = {".pyc", ".pyo", ".tmp", ".obj", ".key", ".pfx", ".p12"}
FORBIDDEN_SUFFIXES = (".key", ".pfx", ".p12")


def add_path(zf: zipfile.ZipFile, src: Path, arc_base: str, seen: set[str]) -> int:
    count = 0
    if src.is_file():
        if src.suffix.lower() in EXCLUDE_SUFFIXES:
            return 0
        if arc_base in seen:
            return 0
        zf.write(src, arc_base)
        seen.add(arc_base)
        return 1
    if not src.is_dir():
        return 0
    for p in sorted(src.rglob("*")):
        if not p.is_file():
            continue
        if any(part in EXCLUDE_DIRS for part in p.parts):
            continue
        if p.suffix.lower() in EXCLUDE_SUFFIXES:
            continue
        rel = p.relative_to(src)
        arc = f"{arc_base}/{rel.as_posix()}"
        if arc in seen:
            continue
        zf.write(p, arc)
        seen.add(arc)
        count += 1
    return count


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def build_bundle(out_zip: Path, entries: list[tuple[Path, str]]) -> None:
    tmp = out_zip.with_suffix(".zip.tmp")
    if tmp.exists():
        tmp.unlink()
    total = 0
    seen: set[str] = set()
    with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for src, arc in entries:
            if not src.exists():
                print(f"[SKIP] missing optional path: {src}")
                continue
            total += add_path(zf, src, arc, seen)
    # Fail-closed CRC + security/hygiene audit before atomic replace
    with zipfile.ZipFile(tmp, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"Corrupt member in {out_zip.name}: {bad}"
        names = zf.namelist()
        leaks = [
            n
            for n in names
            if n.lower().endswith(FORBIDDEN_SUFFIXES)
            or any(f"/{d}/" in f"/{n}" for d in EXCLUDE_DIRS)
        ]
        assert not leaks, f"Security/hygiene leak in {out_zip.name}: {leaks[:10]}"
    tmp.replace(out_zip)
    print(
        f"[PASS] {out_zip.name}: {total} files, {out_zip.stat().st_size:,} B "
        f"({out_zip.stat().st_size / (1024*1024):.2f} MiB) | SHA256={sha256_file(out_zip)}",
        flush=True,
    )


def get_common_entries() -> list[tuple[Path, str]]:
    mu = ROOT / "Mu-Silicium"
    return [
        # Latest Production Stage 5 (opt-v5) + Safe boot_a (s5-sensors) + Stage 0/4/5-S0ix/6 UEFI Boot Images
        (RELEASE / "boot-np05j-s5-opt-v5.img", "out/boot-np05j-s5-opt-v5.img"),
        (RELEASE / "boot-np05j-s5-opt-v5-debug.img", "out/boot-np05j-s5-opt-v5-debug.img"),
        (RELEASE / "boot-np05j-s5-sensors.img", "out/boot-np05j-s5-sensors.img"),
        (RELEASE / "boot-np05j-safe-debug.img", "out/boot-np05j-safe-debug.img"),
        (RELEASE / "boot-np05j-allstages.img", "out/boot-np05j-allstages.img"),
        (RELEASE / "boot-np05j-allstages-debug.img", "out/boot-np05j-allstages-debug.img"),
        (RELEASE / "boot-np05j-gpu.img", "out/boot-np05j-gpu.img"),
        (RELEASE / "boot-np05j-gpu-debug.img", "out/boot-np05j-gpu-debug.img"),
        (RELEASE / "boot-np05j.img", "out/boot-np05j.img"),
        (RELEASE / "boot-np05j-debug.img", "out/boot-np05j-debug.img"),
        # Latest 3 MiB UEFI Flash Devices (matched to opt-v5 RELEASE & DEBUG)
        (ROOT / "out" / "SILICIUM_UEFI.fd", "out/SILICIUM_UEFI.fd"),
        (ROOT / "out" / "SILICIUM_UEFI_DEBUG.fd", "out/SILICIUM_UEFI_DEBUG.fd"),
        # Public Test-Signing Certificates ONLY (NEVER private .key)
        (ROOT / "out" / "testsign_certs" / "np05j_testsign.crt", "out/testsign_certs/np05j_testsign.crt"),
        (ROOT / "out" / "testsign_certs" / "np05j_leaf.crt", "out/testsign_certs/np05j_leaf.crt"),
        # MHC2 ICC v4.3 Color Profiles, Manifests & DISM Log
        (ROOT / "out" / "color_profiles", "out/color_profiles"),
        (ROOT / "out" / "np05j_driver_staging" / "staging_manifest.json", "out/np05j_driver_staging/staging_manifest.json"),
        (ROOT / "out" / "patchkit_lock.json", "out/patchkit_lock.json"),
        (RELEASE / "np05j_dism_build.log", "out/np05j_dism_build.log"),
        # Custom Linux-Built Windows ARM64 Drivers & Control Center
        (ROOT / "windows-drivers", "windows-drivers"),
        # Complete Mu-Silicium NP05J Platform + Upstream EL1 Patch Delta (100% git status coverage)
        (mu / "BootShim" / "BootShim.S", "Mu-Silicium/BootShim/BootShim.S"),
        (mu / "Platforms" / "ZTE" / "np05jPkg", "Mu-Silicium/Platforms/ZTE/np05jPkg"),
        (mu / "Resources" / "Configs" / "np05j.toml", "Mu-Silicium/Resources/Configs/np05j.toml"),
        (mu / "Resources" / "DTBs" / "np05j.dtb", "Mu-Silicium/Resources/DTBs/np05j.dtb"),
        (mu / "Resources" / "DTBs" / "np05j.dts", "Mu-Silicium/Resources/DTBs/np05j.dts"),
        (mu / "Silicon" / "Qualcomm" / "PakalaPkg", "Mu-Silicium/Silicon/Qualcomm/PakalaPkg"),
        (mu / "Silicon" / "Qualcomm" / "QcomPkg" / "Drivers" / "IortDtDxe" / "IortDtDxe.c", "Mu-Silicium/Silicon/Qualcomm/QcomPkg/Drivers/IortDtDxe/IortDtDxe.c"),
        (mu / "Silicon" / "Qualcomm" / "QcomPkg" / "Library" / "ErrataPatchesLib", "Mu-Silicium/Silicon/Qualcomm/QcomPkg/Library/ErrataPatchesLib"),
        (mu / "Silicon" / "Qualcomm" / "QcomPkg" / "Library" / "PlatformPeiLib" / "UefiConfig.c", "Mu-Silicium/Silicon/Qualcomm/QcomPkg/Library/PlatformPeiLib/UefiConfig.c"),
        (mu / "Silicon" / "Qualcomm" / "QcomPkg" / "Library" / "PlatformPeiLib" / "XblProtocols.c", "Mu-Silicium/Silicon/Qualcomm/QcomPkg/Library/PlatformPeiLib/XblProtocols.c"),
        (mu / "Silicon" / "Qualcomm" / "QcomPkg" / "Library" / "RamManagerLib" / "RamManager.c", "Mu-Silicium/Silicon/Qualcomm/QcomPkg/Library/RamManagerLib/RamManager.c"),
        (mu / "Silicon" / "Qualcomm" / "QcomPkg" / "Library" / "RfsProtectionLib" / "RfsProtection.c", "Mu-Silicium/Silicon/Qualcomm/QcomPkg/Library/RfsProtectionLib/RfsProtection.c"),
        (mu / "Silicon" / "Qualcomm" / "QcomPkg" / "Library" / "SmBiosTableLib" / "Utils.c", "Mu-Silicium/Silicon/Qualcomm/QcomPkg/Library/SmBiosTableLib/Utils.c"),
        (mu / "Silicon" / "Silicium" / "SiliciumPkg" / "Drivers" / "RamManagerDxe" / "RamManager.c", "Mu-Silicium/Silicon/Silicium/SiliciumPkg/Drivers/RamManagerDxe/RamManager.c"),
        (mu / "Silicon" / "Silicium" / "SiliciumPkg" / "Drivers" / "SmBiosTableDxe" / "TableDefinitions.h", "Mu-Silicium/Silicon/Silicium/SiliciumPkg/Drivers/SmBiosTableDxe/TableDefinitions.h"),
        (mu / "Silicon" / "Silicium" / "SiliciumPkg" / "Include" / "Protocol" / "Fastboot.h", "Mu-Silicium/Silicon/Silicium/SiliciumPkg/Include/Protocol/Fastboot.h"),
        (mu / "Silicon" / "Silicium" / "SiliciumPkg" / "Library" / "AslUpdateLib" / "AslUpdateLib.c", "Mu-Silicium/Silicon/Silicium/SiliciumPkg/Library/AslUpdateLib/AslUpdateLib.c"),
        (mu / "Silicon" / "Silicium" / "SiliciumPkg" / "Library" / "BootManagerLib", "Mu-Silicium/Silicon/Silicium/SiliciumPkg/Library/BootManagerLib"),
        (mu / "Silicon" / "Silicium" / "SiliciumPkg" / "Library" / "FrameBufferSerialPortLib", "Mu-Silicium/Silicon/Silicium/SiliciumPkg/Library/FrameBufferSerialPortLib"),
        (mu / "Silicon" / "Silicium" / "SiliciumPkg" / "Library" / "KernelErrataPatcherLib", "Mu-Silicium/Silicon/Silicium/SiliciumPkg/Library/KernelErrataPatcherLib"),
        (mu / "Silicon" / "Silicium" / "SiliciumPkg" / "Sec", "Mu-Silicium/Silicon/Silicium/SiliciumPkg/Sec"),
        (mu / "Silicon" / "Silicium" / "SiliciumPkg" / "SiliciumPkg.dec", "Mu-Silicium/Silicon/Silicium/SiliciumPkg/SiliciumPkg.dec"),
        (mu / "Mu_Basecore" / "MdeModulePkg" / "Core" / "Dxe" / "DxeMain" / "DxeMain.c", "Mu-Silicium/Mu_Basecore/MdeModulePkg/Core/Dxe/DxeMain/DxeMain.c"),
        # Patched Qualcomm DXEs & Staged ACPI Tables
        (mu / "Binaries" / "np05j", "Mu-Silicium/Binaries/np05j"),
        (mu / "Silicium-ACPI" / "Platforms" / "ZTE" / "np05j", "Mu-Silicium/Silicium-ACPI/Platforms/ZTE/np05j"),
        (mu / "Silicium-ACPI" / "Silicon" / "Qualcomm" / "Pakala", "Mu-Silicium/Silicium-ACPI/Silicon/Qualcomm/Pakala"),
        # Build Toolchain & Documentation
        (ROOT / "tools", "tools"),
        (ROOT / "docs", "docs"),
    ]


def main():
    ap = argparse.ArgumentParser(description="Build NP05J SM8750 WoA release bundles")
    ap.add_argument(
        "--only",
        choices=("all", "uefi-tools-docs", "complete"),
        default="all",
        help="Select which bundle(s) to build (default: all)",
    )
    args = ap.parse_args()

    RELEASE.mkdir(parents=True, exist_ok=True)
    common_entries = get_common_entries()

    if args.only in ("all", "uefi-tools-docs"):
        build_bundle(RELEASE / "np05j-sm8750-woa-uefi-tools-docs.zip", common_entries)

    if args.only in ("all", "complete"):
        complete_entries = list(common_entries)
        for stage in (
            "Stage1_Np05jStubPep",
            "Stage2_CoreBusGpioUsbCThermal",
            "Stage3_WlanBtPcie",
            "Stage4_SubsysPilAudioPower",
            "Stage5_GpuAdreno830Full",
            "Stage6_ExperimentalEl1PilNpuEvaScm",
        ):
            complete_entries.append((ROOT / "out" / "np05j_driver_staging" / stage, f"out/np05j_driver_staging/{stage}"))
        build_bundle(RELEASE / "np05j-sm8750-woa-complete.zip", complete_entries)


if __name__ == "__main__":
    main()
