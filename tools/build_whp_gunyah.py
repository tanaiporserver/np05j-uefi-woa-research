#!/usr/bin/env python3
"""
Build, PE/CFG/Export verify, and leaf-sign:
  1. WhpGuestTrampoline.S  -> WhpGuestTrampolineBin.h (ARM64 EL1 Cooperative BootShim @ IPA 0x81F00000)
  2. WhpTestGuestPayload.S -> WhpTestGuestBin.h       (ARM64 EL1 WHP Verification Guest @ IPA 0x80000000)
  3. windows-drivers/Np05jWhpGunyah/WinHvPlatform.dll (Drop-In Official ARM64 WHP -> Gunyah EL2 Shim, 58 exports)
  4. windows-drivers/Np05jWhpGunyah/np05j_whp_test.exe (Official WinHvPlatform.h Test Harness)
"""
from __future__ import annotations

import hashlib
import re
import struct
import sys
from pathlib import Path

import pefile

ROOT = Path("/home/antigravity/np05j-woa")
sys.path.insert(0, str(ROOT / "tools"))
import build_custom_wdf_linux as bld

WHP_DIR = ROOT / "windows-drivers" / "Np05jWhpGunyah"
VMM_DIR = ROOT / "windows-drivers" / "Np05jGunyahVmm"
OBJ_DIR = ROOT / "out" / "custom_wdf_build" / "whp_gunyah"

CLANG_ELF = "/usr/lib/llvm-18/bin/clang"
LD_LLD = "/usr/lib/llvm-18/bin/ld.lld"
LLVM_OBJCOPY = "/usr/lib/llvm-18/bin/llvm-objcopy"
LLVM_RC = "/usr/lib/llvm-18/bin/llvm-rc"


def assemble_raw_arm64(
    src_s: Path,
    out_hdr: Path,
    sym_name: str,
    link_base: int,
    entry_sym: str,
    check_arm64_hdr: bool = False,
) -> bytes:
    OBJ_DIR.mkdir(parents=True, exist_ok=True)
    elf_obj = OBJ_DIR / f"{src_s.stem}.o"
    elf_linked = OBJ_DIR / f"{src_s.stem}.elf"
    raw_bin = OBJ_DIR / f"{src_s.stem}.bin"

    bld.run_checked([
        CLANG_ELF,
        "--target=aarch64-none-elf",
        "-c",
        str(src_s),
        "-o", str(elf_obj),
    ])
    bld.run_checked([
        LD_LLD,
        "-nostdlib",
        f"-Ttext={link_base:#x}",
        "-e", entry_sym,
        str(elf_obj),
        "-o", str(elf_linked),
    ])
    bld.run_checked([
        LLVM_OBJCOPY,
        "-O", "binary",
        str(elf_linked),
        str(raw_bin),
    ])

    data = raw_bin.read_bytes()
    assert len(data) > 0, f"Empty assembled binary for {src_s}"
    if check_arm64_hdr:
        assert len(data) >= 64, "Trampoline < 64 B"
        magic = data[0x38:0x3C]
        assert magic == b"ARM\x64", f"Missing ARM64 Linux magic @ +0x38: got {magic!r}"

    lines = [
        f"/* Auto-generated from {src_s.name} ({len(data)} bytes) — DO NOT EDIT BY HAND */",
        f"#pragma once",
        f"#include <stdint.h>",
        f"static const uint8_t {sym_name}[{len(data)}] = {{",
    ]
    for i in range(0, len(data), 16):
        chunk = ", ".join(f"0x{b:02X}" for b in data[i:i + 16])
        lines.append(f"    {chunk},")
    lines.append("};")
    out_hdr.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[ASM OK] {src_s.name} -> {out_hdr.name} ({len(data)} B, SHA256={hashlib.sha256(data).hexdigest()[:16].upper()})")
    return data


def parse_def_exports(def_path: Path) -> list[str]:
    exports = []
    in_exp = False
    for ln in def_path.read_text(encoding="utf-8").splitlines():
        s = ln.split(";")[0].strip()
        if not s:
            continue
        if s.upper() == "EXPORTS":
            in_exp = True
            continue
        if in_exp:
            exports.append(s.split()[0])
    return exports


def build_whp_dll(kit, crt_path, sign_key, sign_crt) -> dict:
    wdk_c, sdk_c, sdk_arm64_c, vfs_path = kit
    OBJ_DIR.mkdir(parents=True, exist_ok=True)
    um_lib = sdk_arm64_c / "um" / "arm64"
    ucrt_lib = sdk_arm64_c / "ucrt" / "arm64"
    chkstk_obj = bld.ensure_arm64_chkstk_obj()

    c_obj = OBJ_DIR / "WinHvPlatform.obj"
    vb_obj = OBJ_DIR / "WhpVirtioBackend.obj"
    res_file = OBJ_DIR / "WinHvPlatform.res"
    unsigned_dll = OBJ_DIR / "WinHvPlatform.unsigned.dll"
    final_dll = WHP_DIR / "WinHvPlatform.dll"
    def_file = WHP_DIR / "WinHvPlatform.def"

    common_cflags = [
        bld.CLANG_CL,
        "--target=aarch64-pc-windows-msvc",
        "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs_path),
        "/c", "/O2", "/Oi", "/Gy", "/Zl", "/TC", "/GS", "/guard:cf",
        "-Wno-pragma-pack", "-Wno-microsoft-anon-tag",
        "-Wno-ignored-attributes", "-Wno-unknown-pragmas", "-Wno-deprecated-declarations",
        "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1",
        "-DDBG=0", "-DNDEBUG", "-D_CRT_SECURE_NO_WARNINGS",
        "-DNTDDI_VERSION=0x0A00000C", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
        "-imsvc", str(sdk_c / "Include" / bld.KIT_VER / "um"),
        "-imsvc", str(sdk_c / "Include" / bld.KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / bld.KIT_VER / "ucrt"),
        "-imsvc", str(ROOT / "windows-drivers" / "Common" / "msvc_shim"),
        "-I", str(WHP_DIR),
        "-I", str(VMM_DIR),
    ]
    bld.run_checked(common_cflags + [f"/Fo{c_obj}", str(WHP_DIR / "WinHvPlatform.c")])
    bld.run_checked(common_cflags + [f"/Fo{vb_obj}", str(WHP_DIR / "WhpVirtioBackend.c")])

    bld.run_checked([
        LLVM_RC,
        "/I", str(sdk_c / "Include" / bld.KIT_VER / "um"),
        "/I", str(sdk_c / "Include" / bld.KIT_VER / "shared"),
        "/FO", str(res_file),
        str(WHP_DIR / "WinHvPlatform.rc"),
    ])

    bld.run_checked([
        bld.LLD_LINK,
        "/MACHINE:ARM64",
        "/SUBSYSTEM:WINDOWS,10.00",
        "/DLL",
        "/ENTRY:DllMain",
        "/NODEFAULTLIB",
        "/OPT:REF", "/OPT:ICF",
        "/RELEASE",
        "/GUARD:CF",
        "/MERGE:.impcall=.rdata",
        "/INCLUDE:_load_config_used",
        f"/DEF:{def_file}",
        f"/OUT:{unsigned_dll}",
        str(c_obj),
        str(vb_obj),
        str(res_file),
        str(chkstk_obj),
        str(um_lib / "BufferOverflowU.lib"),
        str(ucrt_lib / "ucrt.lib"),
        str(um_lib / "kernel32.Lib"),
        str(um_lib / "WS2_32.Lib"),
    ])

    if final_dll.exists():
        final_dll.unlink()
    bld.run_checked([
        "osslsigncode", "sign",
        "-certs", str(sign_crt),
        "-key", str(sign_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J Drop-In WinHvPlatform.dll (Gunyah EL2 Shim)",
        "-in", str(unsigned_dll),
        "-out", str(final_dll),
    ])

    raw = final_dll.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    assert pe.FILE_HEADER.Machine == 0xAA64, f"Not ARM64: {pe.FILE_HEADER.Machine:#x}"
    assert (pe.FILE_HEADER.Characteristics & 0x2000) != 0, "Missing IMAGE_FILE_DLL!"
    assert pe.verify_checksum(), "Invalid PE CheckSum for WinHvPlatform.dll!"
    imp_rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress
    assert imp_rva % 4 == 0, f"Unaligned IMPORT RVA: {imp_rva:#x}"
    exp_map = {e.name.decode("ascii", "ignore"): e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    expected_exps = parse_def_exports(def_file)
    missing = [e for e in expected_exps if e not in exp_map]
    assert not missing, f"Missing WHP exports: {missing}"
    assert len(exp_map) == len(expected_exps), f"Unexpected export count: {len(exp_map)} != {len(expected_exps)}"
    imp_dlls = sorted({e.dll.decode("ascii", "ignore") for e in pe.DIRECTORY_ENTRY_IMPORT})
    assert any(d.lower() == "ws2_32.dll" for d in imp_dlls), f"Expected WS2_32.dll import in WinHvPlatform.dll, got {imp_dlls}"
    bld._verify_um_load_config(pe, raw, "WinHvPlatform.dll")
    bld.run_checked(["osslsigncode", "verify", "-CAfile", str(crt_path), "-in", str(final_dll)])

    sha = hashlib.sha256(raw).hexdigest().upper()
    print(f"[DLL OK] {final_dll.name} ({len(raw):,} B, Exports={len(exp_map)}/{len(expected_exps)}, Imports={imp_dlls}) CheckSum={pe.OPTIONAL_HEADER.CheckSum:#010x} SHA256={sha}")
    return {"size": len(raw), "sha256": sha, "exports": len(exp_map), "imports": imp_dlls}


def build_whp_exe(kit, crt_path, sign_key, sign_crt, stem: str, desc: str) -> dict:
    wdk_c, sdk_c, sdk_arm64_c, vfs_path = kit
    um_lib = sdk_arm64_c / "um" / "arm64"
    ucrt_lib = sdk_arm64_c / "ucrt" / "arm64"
    chkstk_obj = bld.ensure_arm64_chkstk_obj()

    c_obj = OBJ_DIR / f"{stem}.obj"
    unsigned_exe = OBJ_DIR / f"{stem}.unsigned.exe"
    final_exe = WHP_DIR / f"{stem}.exe"

    bld.run_checked([
        bld.CLANG_CL,
        "--target=aarch64-pc-windows-msvc",
        "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs_path),
        "/c", "/O2", "/Oi", "/Gy", "/Zl", "/TC", "/GS", "/guard:cf",
        "-Wno-pragma-pack", "-Wno-microsoft-anon-tag",
        "-Wno-ignored-attributes", "-Wno-unknown-pragmas", "-Wno-deprecated-declarations",
        "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1",
        "-DDBG=0", "-DNDEBUG", "-D_CRT_SECURE_NO_WARNINGS",
        "-DNTDDI_VERSION=0x0A00000C", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
        "-imsvc", str(sdk_c / "Include" / bld.KIT_VER / "um"),
        "-imsvc", str(sdk_c / "Include" / bld.KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / bld.KIT_VER / "ucrt"),
        "-imsvc", str(ROOT / "windows-drivers" / "Common" / "msvc_shim"),
        "-I", str(WHP_DIR),
        "-I", str(VMM_DIR),
        f"/Fo{c_obj}",
        str(WHP_DIR / f"{stem}.c"),
    ])

    bld.run_checked([
        bld.LLD_LINK,
        "/MACHINE:ARM64",
        "/SUBSYSTEM:CONSOLE,10.00",
        "/ENTRY:mainCRTStartup",
        "/NODEFAULTLIB",
        "/OPT:REF", "/OPT:ICF",
        "/RELEASE",
        "/GUARD:CF",
        "/MERGE:.impcall=.rdata",
        "/INCLUDE:_load_config_used",
        f"/OUT:{unsigned_exe}",
        str(c_obj),
        str(chkstk_obj),
        str(um_lib / "WinHvPlatform.lib"),
        str(um_lib / "BufferOverflowU.lib"),
        str(ucrt_lib / "ucrt.lib"),
        str(um_lib / "kernel32.Lib"),
    ])

    if final_exe.exists():
        final_exe.unlink()
    bld.run_checked([
        "osslsigncode", "sign",
        "-certs", str(sign_crt),
        "-key", str(sign_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", desc,
        "-in", str(unsigned_exe),
        "-out", str(final_exe),
    ])

    raw = final_exe.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    assert pe.FILE_HEADER.Machine == 0xAA64, f"Not ARM64: {pe.FILE_HEADER.Machine:#x}"
    assert pe.verify_checksum(), f"Invalid PE CheckSum for {final_exe.name}!"
    imp_dlls = sorted({e.dll.decode("ascii", "ignore") for e in pe.DIRECTORY_ENTRY_IMPORT})
    assert any(d.lower() == "winhvplatform.dll" for d in imp_dlls), f"Expected WinHvPlatform.dll import, got {imp_dlls}"
    bld._verify_um_load_config(pe, raw, final_exe.name)
    bld.run_checked(["osslsigncode", "verify", "-CAfile", str(crt_path), "-in", str(final_exe)])

    sha = hashlib.sha256(raw).hexdigest().upper()
    print(f"[EXE OK] {final_exe.name} ({len(raw):,} B, Imports={imp_dlls}) CheckSum={pe.OPTIONAL_HEADER.CheckSum:#010x} SHA256={sha}")
    return {"size": len(raw), "sha256": sha, "imports": imp_dlls}


if __name__ == "__main__":
    kit = bld.ensure_wdk_nuget()
    crt_path, sign_key, sign_crt = bld.signing_files()
    assemble_raw_arm64(
        WHP_DIR / "WhpGuestTrampoline.S",
        WHP_DIR / "WhpGuestTrampolineBin.h",
        "gWhpGuestTrampolineBin",
        link_base=0x81F00000,
        entry_sym="_start",
        check_arm64_hdr=True,
    )
    assemble_raw_arm64(
        WHP_DIR / "WhpTestGuestPayload.S",
        WHP_DIR / "WhpTestGuestBin.h",
        "gWhpTestGuestBin",
        link_base=0x80000000,
        entry_sym="_payload_start",
        check_arm64_hdr=False,
    )
    build_whp_dll(kit, crt_path, sign_key, sign_crt)
    build_whp_exe(kit, crt_path, sign_key, sign_crt, "np05j_whp_test", "NP05J Official WHP Verification Harness np05j_whp_test.exe")
    build_whp_exe(kit, crt_path, sign_key, sign_crt, "np05j_whp_vmm", "NP05J Official WHP Full-Kernel ARM64 VMM np05j_whp_vmm.exe")
