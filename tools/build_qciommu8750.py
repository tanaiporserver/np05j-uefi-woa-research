#!/usr/bin/env python3
"""
build_qciommu8750.py — Host-test, Cross-Compile (KMDF 1.33 ARM64), Sign, Catalog v2,
Verify, and Package the native SM8750P IOMMU driver `qciommu8750` (ACPI\\QCOM0FF9).

Zero Wine / Zero Windows required.
Output:
  - windows-drivers/qciommu8750/qciommu8750.sys  (SHA-256 leaf-signed KMDF 1.33 ARM64)
  - windows-drivers/qciommu8750/qciommu8750.cat  (CatalogVersion 2.0 signed)
  - out/qciommu8750_build/pkg/{qciommu8750.inf,qciommu8750.sys,qciommu8750.cat}
  - out/release/NP05J_NativeIommu_QcIommu8750_v1.0.zip
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))

import build_custom_wdf_linux as wdf_build  # noqa: E402
from build_cat_v2 import build_signed_cat_v2, flat_sha256, pe_authenticode_sha256  # noqa: E402

DRV_NAME = "qciommu8750"
DRV_DIR = ROOT / "windows-drivers" / DRV_NAME
BUILD_DIR = ROOT / "out" / "qciommu8750_build"
PKG_DIR = BUILD_DIR / "pkg"
RELEASE_DIR = ROOT / "out" / "release"
ZIP_PATH = RELEASE_DIR / "NP05J_NativeIommu_QcIommu8750_v1.0.zip"
CERT_DIR = ROOT / "out" / "testsign_certs"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_host_tests() -> None:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    test_bin = BUILD_DIR / "test_qciommu8750_host"
    cmd = [
        "gcc",
        "-std=c11",
        "-O1",
        "-g",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fsanitize=address,undefined",
        "-DQCIOMMU8750_HOST_TEST",
        f"-I{DRV_DIR / 'include'}",
        str(DRV_DIR / "tests" / "test_qciommu8750_host.c"),
        str(DRV_DIR / "core" / "qciommu8750_hw.c"),
        str(DRV_DIR / "core" / "qciommu8750_pt.c"),
        str(DRV_DIR / "core" / "qciommu8750_vcm.c"),
        "-o",
        str(test_bin),
    ]
    print("[HOST-TEST] Compiling ASan+UBSan verification suite ...")
    wdf_build.run_checked(cmd)
    print("[HOST-TEST] Running test_qciommu8750_host ...")
    res = subprocess.run([str(test_bin)], capture_output=True, text=True, check=True)
    print(res.stdout.strip())


def build_driver_and_cat() -> dict:
    kit = wdf_build.ensure_wdk_nuget()
    drv_spec = [
        {
            "name": DRV_NAME,
            "extra_libs": [],
            "extra_includes": ["include", "core"],
            "extra_srcs": [
                "core/qciommu8750_hw.c",
                "core/qciommu8750_pt.c",
                "core/qciommu8750_vcm.c",
            ],
        }
    ]
    results = wdf_build.build_kmdf(drv_spec, ROOT / "windows-drivers", BUILD_DIR / "obj", kit)
    info = results[0]

    sys_src = DRV_DIR / f"{DRV_NAME}.sys"
    inf_src = DRV_DIR / f"{DRV_NAME}.inf"
    cat_dst = DRV_DIR / f"{DRV_NAME}.cat"
    assert sys_src.is_file() and inf_src.is_file()

    if PKG_DIR.exists():
        shutil.rmtree(PKG_DIR)
    PKG_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copy2(sys_src, PKG_DIR / sys_src.name)
    shutil.copy2(inf_src, PKG_DIR / inf_src.name)

    pkg_cat = PKG_DIR / f"{DRV_NAME}.cat"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    root_crt = CERT_DIR / "np05j_testsign.crt"
    assert leaf_crt.is_file() and leaf_key.is_file() and root_crt.is_file()

    print("[CAT-V2] Generating & signing CatalogVersion 2.0 qciommu8750.cat ...")
    build_signed_cat_v2(
        [
            (sys_src.name, str(PKG_DIR / sys_src.name), False),
            (inf_src.name, str(PKG_DIR / inf_src.name), False),
        ],
        ["acpi\\qcom0ff9"],
        str(pkg_cat),
        str(leaf_crt),
        str(leaf_key),
        str(root_crt),
    )
    shutil.copy2(pkg_cat, cat_dst)

    # Verify catalog signature, PE Authenticode catalog membership (.sys), and exact SHA-256 digests in signed CTL
    wdf_build.run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-in", str(pkg_cat)])
    wdf_build.run_checked([
        "osslsigncode", "verify",
        "-CAfile", str(root_crt),
        "-catalog", str(pkg_cat),
        "-in", str(PKG_DIR / sys_src.name),
    ])
    cat_bytes = pkg_cat.read_bytes()
    sys_auth_digest = pe_authenticode_sha256(str(PKG_DIR / sys_src.name))
    inf_flat_digest = flat_sha256(str(PKG_DIR / inf_src.name))
    assert sys_auth_digest in cat_bytes, "Signed .cat missing PE Authenticode SHA-256 of qciommu8750.sys!"
    assert inf_flat_digest in cat_bytes, "Signed .cat missing flat SHA-256 of qciommu8750.inf!"
    assert "acpi\\qcom0ff9".encode("utf-16be") in cat_bytes or "acpi\\qcom0ff9".encode("utf-16le") in cat_bytes, (
        "Signed .cat missing HWID1 acpi\\qcom0ff9!"
    )
    print(
        f"[CAT-V2 PASS] qciommu8750.cat verified! "
        f"PE-Auth={sys_auth_digest.hex().upper()[:16]}... | INF-Flat={inf_flat_digest.hex().upper()[:16]}..."
    )

    info["inf_sha256"] = sha256_file(inf_src)
    info["cat_size_bytes"] = pkg_cat.stat().st_size
    info["cat_sha256"] = sha256_file(pkg_cat)
    return info


def build_release_bundle(info: dict) -> None:
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)

    install_ps1 = r"""#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Cutover NP05J (SM8750P EL1) ACPI\QCOM0FF9 from qciommu8480 + np05j_smmu500 to native qciommu8750 v1.0.0.1.
    Preserves existing qciommu8480 DriverStore package so Rollback-QcIommu8480.ps1 can revert cleanly.
#>
$ErrorActionPreference = 'Stop'
$pkg = Split-Path -Parent $MyInvocation.MyCommand.Path
$inf = Join-Path $pkg 'qciommu8750.inf'
if (-not (Test-Path $inf)) { throw "Missing $inf" }

Write-Host "[1/3] Staging qciommu8750.inf into DriverStore (Test-Signing must be enabled)..."
pnputil /add-driver $inf /install
if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3010) {
    throw "pnputil /add-driver failed with exit code $LASTEXITCODE"
}

Write-Host "[2/3] Verifying ACPI\QCOM0FF9 assignment..."
Get-PnpDevice -InstanceId 'ACPI\QCOM0FF9\*' | Format-Table Status, Class, FriendlyName, InstanceId -AutoSize

Write-Host "[3/3] Done! Reboot Windows once so qciommu8750.sys binds cleanly before GPU/Display/DSP clients start."
"""

    rollback_ps1 = r"""#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Rollback NP05J ACPI\QCOM0FF9 from qciommu8750 back to qciommu8480 + np05j_smmu500.
#>
$ErrorActionPreference = 'Stop'
$oemInfs = pnputil /enum-drivers | Select-String -Pattern 'qciommu8750\.inf' -Context 2,0
foreach ($m in $oemInfs) {
    foreach ($line in $m.Context.PreContext) {
        if ($line -match '(oem\d+\.inf)') {
            Write-Host "Removing $($Matches[1]) (qciommu8750.inf)..."
            pnputil /delete-driver $Matches[1] /uninstall /force
        }
    }
}
Write-Host "Rescanning PnP so ACPI\QCOM0FF9 rebinds to qciommu8480.inf... Reboot recommended."
pnputil /scan-devices
"""

    readme_txt = (
        "NP05J SM8750P EL1 Native ARM MMU-500 IOMMU Driver (qciommu8750 v1.0.0.1)\n"
        "=======================================================================\n"
        "Clean-room standalone KMDF 1.33 replacement for:\n"
        "  qciommu8480.sys (.niat patch) + np05j_smmu500.sys + qciommuext8480.inf\n\n"
        "Key invariants:\n"
        "  - Targets ACPI\\QCOM0FF9 directly; publishes ATCU + V3 (400B) / V4 (408B) / V5 (416B)\n"
        "  - Embedded 177-row SM8750P hyp.img IORT policy table (strictly VMID 0x03 HLOS only)\n"
        "  - APPS_SMMU @ 0x15000000: CB 6..82 dynamic window, SMR 6..126, XBL Display MdpCb preserved\n"
        "  - KGSL_SMMU @ 0x03DA0000: SIDs {0,1,4,5,7} only; SID 2 (0x0A) & SID 3 (0x26) hard-denied\n"
        "  - ZERO writes to sCR0, sCR2, sGFSR, TLBIALLNSNH, TLBIALLH, CB_ACTLR\n"
        "  - Diagnostic interface: \\\\.\\QcIommu8750 (Admin/System SDDL only)\n\n"
        "Cutover:  powershell -ExecutionPolicy Bypass -File .\\Install-QcIommu8750.ps1  (then reboot)\n"
        "Rollback: powershell -ExecutionPolicy Bypass -File .\\Rollback-QcIommu8480.ps1 (then reboot)\n"
    )

    (PKG_DIR / "Install-QcIommu8750.ps1").write_text(install_ps1, encoding="utf-8")
    (PKG_DIR / "Rollback-QcIommu8480.ps1").write_text(rollback_ps1, encoding="utf-8")
    (PKG_DIR / "README.txt").write_text(readme_txt, encoding="utf-8")

    # SHA256SUMS.txt
    files = sorted(p for p in PKG_DIR.iterdir() if p.is_file() and p.name != "SHA256SUMS.txt")
    sums_lines = [f"{sha256_file(p)}  {p.name}" for p in files]
    (PKG_DIR / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    if ZIP_PATH.exists():
        ZIP_PATH.unlink()
    with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for p in sorted(PKG_DIR.iterdir()):
            if p.is_file():
                zf.write(p, arcname=f"qciommu8750/{p.name}")

    info["bundle_zip"] = str(ZIP_PATH)
    info["bundle_zip_size"] = ZIP_PATH.stat().st_size
    info["bundle_zip_sha256"] = sha256_file(ZIP_PATH)
    manifest = BUILD_DIR / "qciommu8750_build_manifest.json"
    manifest.write_text(json.dumps(info, indent=2), encoding="utf-8")
    print(f"[BUNDLE OK] {ZIP_PATH} ({info['bundle_zip_size']:,} B) | SHA-256={info['bundle_zip_sha256']}")


def main() -> None:
    run_host_tests()
    info = build_driver_and_cat()
    build_release_bundle(info)


if __name__ == "__main__":
    main()
