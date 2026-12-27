#!/usr/bin/env python3
"""
build_control_center.py — Cross-compile, PE/LoadConfig/CFG-verify, and leaf-sign:
  - np05jctl.exe              (CONSOLE, v2.21 w/ uefi-diag, cam-diag, usb-role)
  - Np05jHwDaemon.exe         (WINDOWS, w/ AbandonedBatteryCount=1 auto-heal)
  - Np05jControlCenterGui.exe (WINDOWS, self-contained dark-mode Win32 6-tab GUI)
"""
from __future__ import annotations

import hashlib
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parent.parent
CC_DIR = ROOT / "windows-drivers" / "Np05jControlCenter"
WDK_ROOT = ROOT / "extracted" / "wdk_nuget"
BUILD_DIR = ROOT / "out" / "cc_build"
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


def verify_um_load_config(pe: pefile.PE, raw: bytes, label: str) -> None:
    oh = pe.OPTIONAL_HEADER
    assert (oh.DllCharacteristics & 0x4000) != 0, f"{label}: missing GUARD_CF"
    assert hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG"), f"{label}: missing LOAD_CONFIG"
    lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.Size >= 0x94, f"{label}: LOAD_CONFIG too small: {lc.Size:#x}"
    cookie_rva = lc.SecurityCookie - oh.ImageBase
    cookie_val = struct.unpack_from("<Q", raw, pe.get_offset_from_rva(cookie_rva))[0]
    assert cookie_val == 0x00002B992DDFA232, f"{label}: bad SecurityCookie {cookie_val:#x}"
    gf_rva = lc.GuardCFFunctionTable - oh.ImageBase
    stride = ((lc.GuardFlags >> 28) & 0xF) + 4
    gfoff = pe.get_offset_from_rva(gf_rva)
    gfs = [struct.unpack_from("<I", raw, gfoff + i * stride)[0] for i in range(lc.GuardCFFunctionCount)]
    assert len(gfs) > 0 and all(gfs[i] < gfs[i + 1] for i in range(len(gfs) - 1)), f"{label}: unsorted GFIDS"
    assert oh.AddressOfEntryPoint in gfs, f"{label}: EntryPoint missing from GFIDS"


def main() -> int:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    sdk_c = WDK_ROOT / "sdk" / "c"
    sdk_arm64 = WDK_ROOT / "sdk_arm64" / "c"
    vfs = WDK_ROOT / "vfs_overlay.json"
    um_lib = sdk_arm64 / "um" / "arm64"
    ucrt_lib = sdk_arm64 / "ucrt" / "arm64"

    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_chain = CERT_DIR / "np05j_leaf_chain.pem"
    leaf_key = CERT_DIR / "np05j_leaf.key"

    chkstk = BUILD_DIR / "arm64_chkstk.obj"
    run_checked([
        CLANG, "--target=aarch64-pc-windows-msvc", "-c",
        str(ROOT / "windows-drivers" / "Common" / "arm64_chkstk.S"),
        "-o", str(chkstk),
    ])

    targets = [
        ("np05jctl", "CONSOLE,10.00", "mainCRTStartup", True,
         ["kernel32.Lib", "AdvAPI32.Lib", "ntdll.lib"]),
        ("Np05jHwDaemon", "WINDOWS,10.00", "WinMainCRTStartup", False,
         ["kernel32.Lib", "AdvAPI32.Lib"]),
        ("Np05jControlCenterGui", "WINDOWS,10.00", "WinMainCRTStartup", True,
         ["kernel32.Lib", "AdvAPI32.Lib", "User32.Lib", "Gdi32.Lib", "ComCtl32.Lib"]),
    ]

    for name, subsys, entry_sym, use_ucrt, libs in targets:
        src = CC_DIR / f"{name}.cpp"
        obj = BUILD_DIR / f"{name}.obj"
        unsigned = BUILD_DIR / f"{name}.unsigned.exe"
        final = CC_DIR / f"{name}.exe"

        run_checked([
            CLANG_CL,
            "--target=aarch64-pc-windows-msvc",
            "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs),
            "/c", "/O2", "/Oi", "/Gy", "/Zl", "/EHs-c-", "/GR-", "/GS", "/guard:cf",
            "-Wno-pragma-pack", "-Wno-microsoft-anon-tag", "-Wno-ignored-attributes", "-Wno-unknown-pragmas",
            "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1", "-DUNICODE", "-D_UNICODE",
            "-DDBG=0", "-DNDEBUG", "-DNP05J_PROD_RELEASE=1",
            "-DNTDDI_VERSION=0x0A00000C", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
            "-imsvc", str(sdk_c / "Include" / KIT_VER / "um"),
            "-imsvc", str(sdk_c / "Include" / KIT_VER / "shared"),
            "-imsvc", str(sdk_c / "Include" / KIT_VER / "ucrt"),
            "-imsvc", str(ROOT / "windows-drivers" / "Common" / "msvc_shim"),
            f"/Fo{obj}",
            str(src),
        ])

        link_cmd = [
            LLD_LINK,
            "/MACHINE:ARM64",
            f"/SUBSYSTEM:{subsys}",
            f"/ENTRY:{entry_sym}",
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
        ]
        if use_ucrt:
            link_cmd.append(str(ucrt_lib / "ucrt.lib"))
        link_cmd.extend(str(um_lib / lib) for lib in libs)
        run_checked(link_cmd)

        if final.exists():
            final.unlink()
        run_checked([
            "osslsigncode", "sign",
            "-certs", str(leaf_chain),
            "-key", str(leaf_key),
            "-h", "sha256",
            "-st", "1704067200",
            "-n", f"NP05J REDMAGIC Astra {name}.exe",
            "-in", str(unsigned),
            "-out", str(final),
        ])

        raw = final.read_bytes()
        pe = pefile.PE(data=raw, fast_load=False)
        assert pe.FILE_HEADER.Machine == 0xAA64
        assert pe.verify_checksum()
        assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress % 4 == 0
        assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[5].Size > 0
        data_sec = [s for s in pe.sections if s.Name.startswith(b".data")][0]
        assert data_sec.SizeOfRawData > 0
        verify_um_load_config(pe, raw, f"{name}.exe")
        run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(final)])
        print(
            f"[PASS] {name}.exe ({len(raw):,} B, csum={pe.OPTIONAL_HEADER.CheckSum:#010x}, "
            f"sha256={hashlib.sha256(raw).hexdigest()[:16]}...)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
