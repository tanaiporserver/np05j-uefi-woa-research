#!/usr/bin/env python3
"""
build_smmuv2_export.py — Compile, PE-verify, Leaf-sign, and package Np05jSmmuv2.sys v4.0.0.0
(SM8750 kgsl_smmu @ 0x03DA0000 EL1 Kernel Export Driver) AND bundle it inside qciommu8480
with automatic %12% (C:\\Windows\\System32\\drivers\\) deployment via qciommu8480.inf + Cat v2!

Steps:
  1. Compile windows-drivers/Np05jSmmuv2/Np05jSmmuv2.c -> Np05jSmmuv2.sys using LLVM clang-cl +
     lld-link + official WDK 10.0.28000.0 ARM64 headers/libs (/DRIVER:WDM /DLL /GUARD:CF
     /TSAWARE:NO /INTEGRITYCHECK /SECTION:.text,ERP/.rdata,RP/.data,RWP/.pdata,RP).
  2. Sign Np05jSmmuv2.sys with NP05J CA:FALSE Leaf Cert (-st 1704067200 = Jan 1 00:00:00 2024 GMT)
     and strictly verify PE32+ ARM64 flags, non-paged sections, CFG LoadConfig, exports, and signature.
  3. Patch/verify qciommu8480.sys (.np05j section importing Np05jSmmuv2.sys!IoGetIommuInterface,
     ARM64 DVRT sec=9 off=0x1B0 preserved, Leaf signed -st 1704067200).
  4. Upgrade qciommu8480.inf (UTF-16LE + CRLF, DriverVer=12/06/2026,00685.13804.00010.00004) so
     SmmuExport_Dir = 12 automatically copies Np05jSmmuv2.sys to C:\\Windows\\System32\\drivers\\.
  5. Rebuild CatalogVersion 2.0 qciommu8480.cat covering ALL 3 files (qciommu8480.sys,
     Np05jSmmuv2.sys, qciommu8480.inf) for ACPI\\QCOM0FF9 and verify with osslsigncode -catalog.
  6. Sync all build & staging directories cleanly.
"""

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

import pefile

ROOT = Path("/home/antigravity/np05j-woa")
WIN_DRV = ROOT / "windows-drivers" / "Np05jSmmuv2"
WDK_ROOT = ROOT / "extracted" / "wdk_nuget"
CERT_DIR = ROOT / "out" / "testsign_certs"
BUILD_DIR = ROOT / "out" / "custom_wdf_build"
GPU_IOMMU_DIR = ROOT / "out" / "gpu_adreno830_build" / "qciommu8480"
STAGING_STAGE5 = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full"
SRC_IOMMU_INF = ROOT / "extracted/hp_sc8480/unpacked/sp171771/src/Driver/qciommu8480_WHQL/qciommu8480.inf"

KIT_VER = "10.0.28000.0"
CLANG_CL = "/usr/lib/llvm-18/bin/clang-cl"
LLD_LINK = "/usr/lib/llvm-18/bin/lld-link"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402
from patch_qciommu_smmuv2 import SRC_SYS as ORIG_QCIOMMU_SYS, patch_qciommu  # noqa: E402


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] Command failed: {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def build_and_sign_smmuv2() -> Path:
    wdk_c = WDK_ROOT / "wdk" / "c"
    sdk_c = WDK_ROOT / "sdk" / "c"
    vfs_path = WDK_ROOT / "vfs_overlay.json"
    assert wdk_c.is_dir() and sdk_c.is_dir() and vfs_path.is_file(), "WDK NuGet missing! Run build_custom_wdf_linux.py first."

    src_c = WIN_DRV / "Np05jSmmuv2.c"
    def_file = WIN_DRV / "Np05jSmmuv2.def"
    obj_file = BUILD_DIR / "Np05jSmmuv2.obj"
    unsigned_sys = BUILD_DIR / "Np05jSmmuv2.unsigned.sys"
    final_sys = WIN_DRV / "Np05jSmmuv2.sys"

    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Compile ARM64 Kernel Export Driver with /guard:cf
    compile_cmd = [
        CLANG_CL,
        "--target=aarch64-pc-windows-msvc",
        "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs_path),
        "/c", "/kernel", "/O2", "/Oi", "/Gy", "/Zl", "/TC", "/GS", "/guard:cf",
        "-Wno-pragma-pack", "-Wno-microsoft-anon-tag",
        "-Wno-ignored-attributes", "-Wno-unknown-pragmas",
        "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1", "-D_KERNEL_MODE=1",
        "-DNTDDI_VERSION=0x0A00000C", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
        "-DPOOL_NX_OPTIN=1",
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "km"),
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "km" / "crt"),
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "ucrt"),
        f"/Fo{obj_file}",
        str(src_c),
    ]
    out = run_checked(compile_cmd)
    if out.strip():
        print(out.strip())

    # 2. Link ARM64 WDM Kernel Export Driver (/DRIVER:WDM /DLL, ALL sections NonPaged, NO TSAWARE)
    km_lib = wdk_c / "Lib" / KIT_VER / "km" / "ARM64"
    link_cmd = [
        LLD_LINK,
        "/MACHINE:ARM64",
        "/SUBSYSTEM:NATIVE,10.00",
        "/DRIVER:WDM",
        "/DLL",
        "/ENTRY:DllInitialize",
        f"/DEF:{def_file}",
        "/NODEFAULTLIB",
        "/OPT:REF", "/OPT:ICF",
        "/RELEASE",
        "/INTEGRITYCHECK",
        "/GUARD:CF",
        "/TSAWARE:NO",
        "/MERGE:.impcall=.rdata",
        "/SECTION:.text,ERP",
        "/SECTION:.rdata,RP",
        "/SECTION:.data,RWP",
        "/SECTION:.pdata,RP",
        f"/OUT:{unsigned_sys}",
        str(obj_file),
        str(km_lib / "ntoskrnl.lib"),
        str(km_lib / "hal.lib"),
        str(km_lib / "bufferoverflowfastfailk.lib"),
    ]
    out = run_checked(link_cmd)
    if out.strip():
        print(out.strip())

    # 3. Sign with NP05J CA:FALSE Leaf Cert (-st 1704067200 = Jan 1 00:00:00 2024 GMT)
    if final_sys.exists():
        final_sys.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(CERT_DIR / "np05j_leaf_chain.pem"),
        "-key", str(CERT_DIR / "np05j_leaf.key"),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 EL1 kgsl_smmu Export Driver Np05jSmmuv2.sys v5.7",
        "-in", str(unsigned_sys),
        "-out", str(final_sys),
    ])

    # 4. Strict PE32+ & Signature verification
    pe = pefile.PE(str(final_sys), fast_load=False)
    assert pe.FILE_HEADER.Machine == 0xAA64, f"Not ARM64: {pe.FILE_HEADER.Machine:#x}"
    assert (pe.FILE_HEADER.Characteristics & 0x2000) != 0, "Missing IMAGE_FILE_DLL flag!"
    assert pe.OPTIONAL_HEADER.Subsystem == 1, f"Not NATIVE subsystem: {pe.OPTIONAL_HEADER.Subsystem}"
    assert (pe.OPTIONAL_HEADER.DllCharacteristics & 0x8000) == 0, "TSAWARE (0x8000) must be cleared!"
    assert (pe.OPTIONAL_HEADER.DllCharacteristics & 0x4000) != 0, "GUARD_CF (0x4000) must be set!"
    assert pe.verify_checksum(), "Invalid PE CheckSum!"

    sec_map = {}
    for s in pe.sections:
        nm = s.Name.decode("ascii", "ignore").rstrip("\x00")
        assert nm not in sec_map, f"Duplicate section {nm}!"
        assert s.Characteristics != 0, f"Zero-flag section {nm} rejected by Windows kernel loader!"
        sec_map[nm] = (s.Characteristics, s.Misc_VirtualSize)
    assert ".impcall" not in sec_map, "Unmerged .impcall section found!"
    assert sec_map[".text"][0] == 0x68000020, f"Bad .text flags: {sec_map['.text'][0]:#x}"
    assert sec_map[".rdata"][0] == 0x48000040, f"Bad .rdata flags: {sec_map['.rdata'][0]:#x}"
    assert sec_map[".data"][0] == 0xC8000040, f"Bad .data flags: {sec_map['.data'][0]:#x}"
    assert sec_map[".pdata"][0] == 0x48000040 and sec_map[".pdata"][1] > 0, f"Bad .pdata: {sec_map['.pdata']}"
    assert sec_map[".reloc"][1] > 0, "Empty .reloc section!"

    exp_names = {e.name.decode("ascii", "ignore") for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    for req in ("IoGetIommuInterface", "DllInitialize", "DllUnload"):
        assert req in exp_names, f"Missing required export {req}!"

    v_out = run_checked([
        "osslsigncode", "verify",
        "-CAfile", str(CERT_DIR / "np05j_testsign.crt"),
        "-in", str(final_sys),
    ])
    assert "Jan  1 00:00:00 2024 GMT" in v_out, f"Missing 2024-01-01 signing time!\n{v_out}"
    sha = hashlib.sha256(final_sys.read_bytes()).hexdigest()
    print(f"[PASS] Built & verified Np05jSmmuv2.sys v5.7.0.0 ({final_sys.stat().st_size:,} B, SHA256={sha[:16]}...)")
    print(f"       DllChars=0x{pe.OPTIONAL_HEADER.DllCharacteristics:04X} (GUARD_CF=1, TSAWARE=0) | Exports={sorted(exp_names)}")
    return final_sys


def build_qciommu_inf(src_inf: Path, dst_inf: Path) -> None:
    txt = src_inf.read_bytes().decode("utf-16")
    # Normalize to \n for deterministic transforms, then emit UTF-16LE + CRLF
    txt = txt.replace("\r\n", "\n")

    assert "DriverVer = 12/23/2025,00685.13804.00010.00000" in txt
    txt = txt.replace(
        "DriverVer = 12/23/2025,00685.13804.00010.00000",
        "DriverVer = 12/09/2026,00685.13804.00010.00013",
        1,
    )

    assert "[DestinationDirs]\nDefaultDestDir = 13\n" in txt
    txt = txt.replace(
        "[DestinationDirs]\nDefaultDestDir = 13\n",
        "[DestinationDirs]\nDefaultDestDir = 13\nSmmuExport_Dir = 12\n",
        1,
    )

    assert "[SourceDisksFiles]\nqciommu8480.sys = 1\n" in txt
    txt = txt.replace(
        "[SourceDisksFiles]\nqciommu8480.sys = 1\n",
        "[SourceDisksFiles]\nqciommu8480.sys = 1\nNp05jSmmuv2.sys = 1\n",
        1,
    )

    assert "CopyFiles=Drivers_Dir\n" in txt
    txt = txt.replace(
        "CopyFiles=Drivers_Dir\n",
        "CopyFiles=Drivers_Dir, SmmuExport_Dir\n",
        1,
    )

    assert "[Drivers_Dir]\nqciommu8480.sys\n" in txt
    txt = txt.replace(
        "[Drivers_Dir]\nqciommu8480.sys\n",
        "[Drivers_Dir]\nqciommu8480.sys\n\n[SmmuExport_Dir]\nNp05jSmmuv2.sys\n",
        1,
    )

    # Encode with UTF-16LE BOM + Windows CRLF
    dst_inf.parent.mkdir(parents=True, exist_ok=True)
    dst_inf.write_bytes(txt.replace("\n", "\r\n").encode("utf-16"))
    # Round-trip sanity check
    chk = dst_inf.read_bytes().decode("utf-16")
    for token in (
        "12/09/2026,00685.13804.00010.00013",
        "SmmuExport_Dir = 12",
        "Np05jSmmuv2.sys = 1",
        "CopyFiles=Drivers_Dir, SmmuExport_Dir",
        "[SmmuExport_Dir]",
    ):
        assert token in chk, f"Missing token in generated qciommu8480.inf: {token}"
    print(f"[PASS] Generated UTF-16LE {dst_inf} (v10.13, SmmuExport_Dir=12 -> Np05jSmmuv2.sys v5.7)")


def main() -> None:
    # 1. Build & sign Np05jSmmuv2.sys v5.7.0.0
    smmu_sys = build_and_sign_smmuv2()

    # 2. Ensure freshly patched & Leaf-signed qciommu8480.sys in GPU_IOMMU_DIR
    GPU_IOMMU_DIR.mkdir(parents=True, exist_ok=True)
    qciommu_sys = GPU_IOMMU_DIR / "qciommu8480.sys"
    res = patch_qciommu(ORIG_QCIOMMU_SYS, qciommu_sys)
    print(f"[PASS] Patched & signed qciommu8480.sys: {res}")

    # 3. Bundle Np05jSmmuv2.sys + updated qciommu8480.inf inside GPU_IOMMU_DIR
    bundled_smmu = GPU_IOMMU_DIR / "Np05jSmmuv2.sys"
    shutil.copy2(smmu_sys, bundled_smmu)
    qciommu_inf = GPU_IOMMU_DIR / "qciommu8480.inf"
    build_qciommu_inf(SRC_IOMMU_INF, qciommu_inf)

    # 4. Build CatalogVersion 2.0 qciommu8480.cat covering ALL 3 files
    qciommu_cat = GPU_IOMMU_DIR / "qciommu8480.cat"
    build_signed_cat_v2(
        [
            ("qciommu8480.sys", str(qciommu_sys), False),
            ("Np05jSmmuv2.sys", str(bundled_smmu), False),
            ("qciommu8480.inf", str(qciommu_inf), False),
        ],
        ["acpi\\qcom0ff9"],
        str(qciommu_cat),
        str(CERT_DIR / "np05j_leaf.crt"),
        str(CERT_DIR / "np05j_leaf.key"),
        str(CERT_DIR / "np05j_testsign.crt"),
    )

    # 5. Strictly verify Cat v2 signature, 2024-01-01 timestamp, both .sys hashes, and .inf flat digest
    cat_v = run_checked([
        "osslsigncode", "verify",
        "-CAfile", str(CERT_DIR / "np05j_testsign.crt"),
        "-in", str(qciommu_cat),
    ])
    assert "Jan  1 00:00:00 2024 GMT" in cat_v, "qciommu8480.cat missing Jan 1 2024 GMT signing time!"
    for pe_file in (qciommu_sys, bundled_smmu):
        run_checked([
            "osslsigncode", "verify",
            "-CAfile", str(CERT_DIR / "np05j_testsign.crt"),
            "-catalog", str(qciommu_cat),
            "-in", str(pe_file),
        ])
    inf_digest = flat_sha256(str(qciommu_inf))
    assert inf_digest in qciommu_cat.read_bytes(), "qciommu8480.inf flat SHA-256 missing from qciommu8480.cat!"
    print(f"[PASS] Verified 3-file CatalogVersion 2.0 {qciommu_cat} ({qciommu_cat.stat().st_size:,} B)")

    # 6. Sync to Stage5_GpuAdreno830Full/{qciommu8480, Np05jSmmuv2}
    stg_iommu = STAGING_STAGE5 / "qciommu8480"
    stg_iommu.mkdir(parents=True, exist_ok=True)
    for fn in ("qciommu8480.sys", "Np05jSmmuv2.sys", "qciommu8480.inf", "qciommu8480.cat"):
        shutil.copy2(GPU_IOMMU_DIR / fn, stg_iommu / fn)

    stg_smmu = STAGING_STAGE5 / "Np05jSmmuv2"
    stg_smmu.mkdir(parents=True, exist_ok=True)
    shutil.copy2(smmu_sys, stg_smmu / "Np05jSmmuv2.sys")

    print("[PASS] Synced Np05jSmmuv2.sys v5.7.0.0 + 3-file qciommu8480 v10.13 package to build & staging!")


if __name__ == "__main__":
    main()
