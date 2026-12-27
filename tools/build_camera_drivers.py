#!/usr/bin/env python3
"""
build_camera_drivers.py — Linux cross-build, PE audit, leaf-sign, and CatalogVersion 2.0 pack
for Np05jCamRear.sys and Np05jCamFront.sys (SM8750P bare-metal CAMSS AVStream NV12).
"""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parent.parent
CAM_DIR = ROOT / "windows-drivers" / "Np05jCamera"
WDK_ROOT = ROOT / "extracted" / "wdk_nuget"
BUILD_DIR = ROOT / "out" / "camera_build"
CERT_DIR = ROOT / "out" / "testsign_certs"
KIT_VER = "10.0.28000.0"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2  # noqa: E402


def _tool(name: str) -> str:
    pinned = Path(f"/usr/lib/llvm-18/bin/{name}")
    if pinned.exists():
        return str(pinned)
    return shutil.which(f"{name}-18") or shutil.which(name) or str(pinned)


CLANG_CL = _tool("clang-cl")
LLD_LINK = _tool("lld-link")
CLANG = _tool("clang")
LLVM_RC = _tool("llvm-rc")


def run_checked(cmd: list[str]) -> None:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        raise SystemExit(res.returncode)
    if res.stderr.strip():
        print(res.stderr.strip())


def ensure_certs() -> tuple[Path, Path, Path]:
    crt = CERT_DIR / "np05j_testsign.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"
    leaf_crt = chain_pem if (leaf_key.exists() and chain_pem.exists()) else (CERT_DIR / "np05j_leaf.crt")
    if not (crt.exists() and leaf_crt.exists() and leaf_key.exists()):
        raise FileNotFoundError(f"Missing testsign certs in {CERT_DIR}")
    return crt, leaf_crt, leaf_key


def build_one(name: str, wdk_c: Path, sdk_c: Path, vfs: Path, chkstk_obj: Path,
              ca_crt: Path, leaf_crt: Path, leaf_key: Path) -> dict:
    cflags = [
        CLANG_CL,
        "--target=aarch64-pc-windows-msvc",
        "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs),
        "/c", "/O2", "/Oi", "/Gy", "/Zl", "/kernel", "/GS-", "/guard:cf",
        "-Wno-pragma-pack", "-Wno-microsoft-anon-tag", "-Wno-ignored-attributes",
        "-Wno-unknown-pragmas", "-Wno-duplicate-decl-specifier",
        "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1", "-D_KERNEL_MODE=1",
        "-DNTDDI_VERSION=0x0A000010", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "km"),
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "km" / "crt"),
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "um"),
        "-imsvc", str(ROOT / "windows-drivers" / "Common" / "msvc_shim"),
        "-I", str(CAM_DIR),
    ]
    core_obj = BUILD_DIR / "np05j_cam_core.obj"
    if not core_obj.exists():
        run_checked(cflags + [f"/Fo{core_obj}", str(CAM_DIR / "np05j_cam_core.c")])

    drv_obj = BUILD_DIR / f"{name}.obj"
    run_checked(cflags + [f"/Fo{drv_obj}", str(CAM_DIR / f"{name}.c")])

    res_file = BUILD_DIR / f"{name}.res"
    run_checked([
        LLVM_RC,
        "/I", str(sdk_c / "Include" / KIT_VER / "um"),
        "/I", str(sdk_c / "Include" / KIT_VER / "shared"),
        "/FO", str(res_file),
        str(CAM_DIR / f"{name}.rc"),
    ])

    km_lib = wdk_c / "Lib" / KIT_VER / "km" / "ARM64"
    unsigned_sys = BUILD_DIR / f"{name}.unsigned.sys"
    final_sys = CAM_DIR / f"{name}.sys"
    run_checked([
        LLD_LINK,
        "/MACHINE:ARM64",
        "/SUBSYSTEM:NATIVE,10.00",
        "/DRIVER",
        "/ENTRY:DriverEntry",
        "/NODEFAULTLIB",
        "/OPT:REF", "/OPT:ICF",
        "/RELEASE",
        "/INTEGRITYCHECK",
        "/GUARD:CF",
        "/TSAWARE:NO",
        "/SECTION:.text,ERP",
        "/SECTION:.rdata,RP",
        "/SECTION:.data,RWP",
        "/SECTION:.pdata,RP",
        "/SECTION:INIT,ERD",
        "/MERGE:.impcall=.rdata",
        f"/OUT:{unsigned_sys}",
        str(drv_obj),
        str(core_obj),
        str(chkstk_obj),
        str(res_file),
        str(km_lib / "ks.lib"),
        str(km_lib / "ksguid.lib"),
        str(km_lib / "ntoskrnl.lib"),
        str(km_lib / "hal.lib"),
        str(km_lib / "libcntpr.lib"),
    ])

    if final_sys.exists():
        final_sys.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(leaf_crt),
        "-key", str(leaf_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", f"NP05J SM8750P CAMSS AVStream {name}.sys",
        "-in", str(unsigned_sys),
        "-out", str(final_sys),
    ])

    raw = final_sys.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    assert pe.FILE_HEADER.Machine == 0xAA64, f"{name}: not ARM64"
    assert pe.OPTIONAL_HEADER.Subsystem == 1, f"{name}: not NATIVE"
    assert pe.verify_checksum(), f"{name}: invalid PE CheckSum"
    sec_map = {s.Name.decode("ascii", "ignore").rstrip("\x00"): s.Characteristics for s in pe.sections}
    assert sec_map.get(".text") == 0x68000020, f"{name}: bad .text {sec_map.get('.text'):#x}"
    assert sec_map.get(".rdata") == 0x48000040, f"{name}: bad .rdata {sec_map.get('.rdata'):#x}"
    assert sec_map.get(".data") == 0xC8000040, f"{name}: bad .data {sec_map.get('.data'):#x}"
    if "INIT" in sec_map:
        assert sec_map["INIT"] == 0x62000020, f"{name}: bad INIT {sec_map['INIT']:#x}"
    assert ".impcall" not in sec_map, f"{name}: unmerged .impcall"
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(final_sys)])

    cat_out = CAM_DIR / f"{name}.cat"
    build_signed_cat_v2(
        [
            (f"{name}.sys", str(final_sys), False),
            (f"{name}.inf", str(CAM_DIR / f"{name}.inf"), False),
        ],
        [f"root\\{name.lower()}"],
        str(cat_out),
        str(CERT_DIR / "np05j_leaf.crt"),
        str(CERT_DIR / "np05j_leaf.key"),
        str(ca_crt),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_out), "-in", str(final_sys)])
    inf_sha = hashlib.sha256((CAM_DIR / f"{name}.inf").read_bytes()).digest()
    assert inf_sha in cat_out.read_bytes(), f"{name}: INF SHA-256 missing from {cat_out.name}"

    return {
        "name": f"{name}.sys",
        "size": len(raw),
        "checksum": f"{pe.OPTIONAL_HEADER.CheckSum:#010x}",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "cat_sha256": hashlib.sha256(cat_out.read_bytes()).hexdigest(),
    }


def main() -> int:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    wdk_c = WDK_ROOT / "wdk" / "c"
    sdk_c = WDK_ROOT / "sdk" / "c"
    vfs = WDK_ROOT / "vfs_overlay.json"
    ca_crt, leaf_crt, leaf_key = ensure_certs()

    chkstk_obj = BUILD_DIR / "arm64_chkstk.obj"
    run_checked([
        CLANG, "--target=aarch64-pc-windows-msvc", "-c",
        str(ROOT / "windows-drivers" / "Common" / "arm64_chkstk.S"),
        "-o", str(chkstk_obj),
    ])
    core_obj = BUILD_DIR / "np05j_cam_core.obj"
    if core_obj.exists():
        core_obj.unlink()

    results = []
    for drv in ("Np05jCamRear", "Np05jCamFront"):
        res = build_one(drv, wdk_c, sdk_c, vfs, chkstk_obj, ca_crt, leaf_crt, leaf_key)
        print(f"[PASS] {res['name']} ({res['size']} B, csum={res['checksum']}, sha256={res['sha256'][:16]}...)")
        results.append(res)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
