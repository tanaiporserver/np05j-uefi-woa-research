#!/usr/bin/env python3
"""build_np05jlink.py — Cross-compile, PE-verify, and leaf-sign np05jlink.exe (ARM64)."""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parent.parent
LINK_DIR = ROOT / "windows-drivers" / "Np05jLink"
WDK_ROOT = ROOT / "extracted" / "wdk_nuget"
BUILD_DIR = ROOT / "out" / "np05jlink_build"
CERT_DIR = ROOT / "out" / "testsign_certs"
KIT_VER = "10.0.28000.0"


def _tool(name: str) -> str:
    p = Path(f"/usr/lib/llvm-18/bin/{name}")
    return str(p) if p.exists() else (shutil.which(f"{name}-18") or shutil.which(name) or str(p))


CLANG_CL = _tool("clang-cl")
CLANG = _tool("clang")
LLD_LINK = _tool("lld-link")


def run_checked(cmd: list[str]) -> None:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}\n{res.stdout}\n{res.stderr}", file=sys.stderr)
        raise SystemExit(res.returncode)
    if res.stderr.strip():
        print(res.stderr.strip())


def main() -> int:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    sdk_c = WDK_ROOT / "sdk" / "c"
    sdk_arm64 = WDK_ROOT / "sdk_arm64" / "c"
    vfs = WDK_ROOT / "vfs_overlay.json"
    um_lib = sdk_arm64 / "um" / "arm64"

    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_chain = CERT_DIR / "np05j_leaf_chain.pem"
    leaf_key = CERT_DIR / "np05j_leaf.key"

    chkstk = BUILD_DIR / "arm64_chkstk.obj"
    run_checked([
        CLANG, "--target=aarch64-pc-windows-msvc", "-c",
        str(ROOT / "windows-drivers" / "Common" / "arm64_chkstk.S"),
        "-o", str(chkstk),
    ])

    obj = BUILD_DIR / "np05jlink.obj"
    run_checked([
        CLANG_CL,
        "--target=aarch64-pc-windows-msvc",
        "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs),
        "/c", "/TP", "/O2", "/Oi", "/Gy", "/Zl", "/EHs-c-", "/GR-", "/GS", "/guard:cf",
        "-Wno-pragma-pack", "-Wno-microsoft-anon-tag", "-Wno-ignored-attributes", "-Wno-unknown-pragmas",
        "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1", "-DUNICODE", "-D_UNICODE",
        "-DNTDDI_VERSION=0x0A00000C", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "um"),
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "ucrt"),
        "-imsvc", str(ROOT / "windows-drivers" / "Common" / "msvc_shim"),
        f"/Fo{obj}",
        str(LINK_DIR / "np05jlink.c"),
    ])

    unsigned = BUILD_DIR / "np05jlink.unsigned.exe"
    final = LINK_DIR / "np05jlink.exe"
    run_checked([
        LLD_LINK,
        "/MACHINE:ARM64",
        "/SUBSYSTEM:CONSOLE,10.00",
        "/ENTRY:mainCRTStartup",
        "/NODEFAULTLIB",
        "/OPT:REF", "/OPT:ICF",
        "/RELEASE",
        "/GUARD:CF",
        "/MERGE:.impcall=.rdata",
        "/INCLUDE:_load_config_used",
        f"/OUT:{unsigned}",
        str(obj),
        str(chkstk),
        str(um_lib / "BufferOverflowU.lib"),
        str(um_lib / "kernel32.Lib"),
        str(um_lib / "AdvAPI32.Lib"),
        str(um_lib / "cfgmgr32.lib"),
    ])

    if final.exists():
        final.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(leaf_chain),
        "-key", str(leaf_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J USB Recovery Link np05jlink.exe",
        "-in", str(unsigned),
        "-out", str(final),
    ])

    raw = final.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    assert pe.FILE_HEADER.Machine == 0xAA64
    assert pe.verify_checksum()
    assert (pe.OPTIONAL_HEADER.DllCharacteristics & 0x4000) != 0
    assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[5].Size > 0
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(final)])
    print(f"[PASS] np05jlink.exe ({len(raw)} B, csum={pe.OPTIONAL_HEADER.CheckSum:#010x}, sha256={hashlib.sha256(raw).hexdigest()[:16]}...)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
