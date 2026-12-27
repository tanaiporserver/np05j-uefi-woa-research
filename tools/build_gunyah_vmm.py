#!/usr/bin/env python3
"""Build, PE/CFG/WdfBindInfo verify, leaf-sign, and generate CatalogVersion 2.0 .cat for:
  1. windows-drivers/Np05jGunyahVmm/Np05jGunyahVmm.sys  (KMDF 1.33 + KPCR(x18)-safe HVC64 ASM)
  2. windows-drivers/Np05jGunyahVmm/Np05jGunyahVmm.cat  (CatalogVersion 2.0 SHA1+SHA256)
  3. windows-drivers/Np05jGunyahVmm/np05j_gunyah_vmm.exe (ARM64 Native CLI)
"""
import hashlib
import subprocess
import sys
from pathlib import Path

import pefile

ROOT = Path("/home/antigravity/np05j-woa")
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))

import build_custom_wdf_linux as bld
import build_cat_v2 as catv2

DRV_DIR = ROOT / "windows-drivers" / "Np05jGunyahVmm"
OBJ_DIR = ROOT / "out" / "custom_wdf_build" / "gunyah_vmm"


def build_sys(kit, crt_path, sign_key, sign_crt) -> dict:
    wdk_c, sdk_c, _, vfs_path = kit
    OBJ_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Assemble Np05jGunyahHcall.S (KPCR x18-safe ARM64 COFF with .pdata SEH)
    asm_obj = OBJ_DIR / "Np05jGunyahHcall.obj"
    bld.run_checked([
        "/usr/lib/llvm-18/bin/clang",
        "--target=aarch64-pc-windows-msvc",
        "-c",
        str(DRV_DIR / "Np05jGunyahHcall.S"),
        "-o", str(asm_obj),
    ])

    # 2. Compile Np05jGunyahVmm.c (KMDF 1.33)
    c_obj = OBJ_DIR / "Np05jGunyahVmm.obj"
    bld.run_checked([
        bld.CLANG_CL,
        "--target=aarch64-pc-windows-msvc",
        "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs_path),
        "/c", "/kernel", "/O2", "/Oi", "/Gy", "/Zl", "/TC", "/GS", "/guard:cf",
        "-Wno-pragma-pack", "-Wno-microsoft-anon-tag",
        "-Wno-ignored-attributes", "-Wno-unknown-pragmas",
        "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1", "-D_KERNEL_MODE=1",
        "-DDBG=0", "-DNDEBUG", "-DNP05J_PROD_RELEASE=1",
        "-DNTDDI_VERSION=0x0A00000C", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
        "-DPOOL_NX_OPTIN=1",
        "-DKMDF_VERSION_MAJOR=1", "-DKMDF_VERSION_MINOR=33",
        '-DWDF_TYPE_DEFAULT_SECTION_NAME=".rdata"',
        "-imsvc", str(wdk_c / "Include" / bld.KIT_VER / "km"),
        "-imsvc", str(wdk_c / "Include" / bld.KIT_VER / "km" / "crt"),
        "-imsvc", str(wdk_c / "Include" / bld.KIT_VER / "shared"),
        "-imsvc", str(wdk_c / "Include" / "wdf" / "kmdf" / bld.KMDF_VER),
        "-imsvc", str(sdk_c / "Include" / bld.KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / bld.KIT_VER / "ucrt"),
        "-I", str(DRV_DIR),
        f"/Fo{c_obj}",
        str(DRV_DIR / "Np05jGunyahVmm.c"),
    ])

    # 3. Compile RC
    res_file = OBJ_DIR / "Np05jGunyahVmm.res"
    bld.run_checked([
        "/usr/lib/llvm-18/bin/llvm-rc",
        "/I", str(sdk_c / "Include" / bld.KIT_VER / "um"),
        "/I", str(sdk_c / "Include" / bld.KIT_VER / "shared"),
        "/FO", str(res_file),
        str(DRV_DIR / "Np05jGunyahVmm.rc"),
    ])

    # 4. Link KMDF 1.33 .sys
    unsigned_sys = OBJ_DIR / "Np05jGunyahVmm.unsigned.sys"
    final_sys = DRV_DIR / "Np05jGunyahVmm.sys"
    km_lib = wdk_c / "Lib" / bld.KIT_VER / "km" / "ARM64"
    kmdf_lib = wdk_c / "Lib" / "wdf" / "kmdf" / "ARM64" / bld.KMDF_VER
    bld.run_checked([
        bld.LLD_LINK,
        "/MACHINE:ARM64",
        "/SUBSYSTEM:NATIVE,10.00",
        "/DRIVER",
        "/ENTRY:FxDriverEntry",
        "/NODEFAULTLIB",
        "/OPT:REF", "/OPT:ICF",
        "/RELEASE",
        "/INTEGRITYCHECK",
        "/GUARD:CF",
        "/TSAWARE:NO",
        "/MERGE:_TEXT=.text",
        "/MERGE:_PAGE=PAGE",
        "/MERGE:.impcall=.rdata",
        "/SECTION:.text,ERP",
        "/SECTION:.rdata,RP",
        "/SECTION:.data,RWP",
        "/SECTION:.pdata,RP",
        "/SECTION:INIT,ERD",
        f"/OUT:{unsigned_sys}",
        str(c_obj),
        str(asm_obj),
        str(res_file),
        str(kmdf_lib / "wdfdriverentry.lib"),
        str(kmdf_lib / "wdfldr.lib"),
        str(km_lib / "wdmsec.lib"),
        str(km_lib / "ntoskrnl.lib"),
        str(km_lib / "hal.lib"),
        str(km_lib / "bufferoverflowfastfailk.lib"),
        str(km_lib / "libcntpr.lib"),
    ])

    if final_sys.exists():
        final_sys.unlink()
    bld.run_checked([
        "osslsigncode", "sign",
        "-certs", str(sign_crt),
        "-key", str(sign_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750P Gunyah EL2 VMM Driver Np05jGunyahVmm.sys",
        "-in", str(unsigned_sys),
        "-out", str(final_sys),
    ])

    info = bld.verify_kmdf_sys(final_sys, crt_path)
    print(f"[SYS OK] {final_sys.name} ({info['size_bytes']:,} B) CheckSum={info['pe_checksum']} SHA256={info['sha256'].upper()}")
    return info


def build_cat(crt_path, sign_key, sign_crt) -> Path:
    cat_path = DRV_DIR / "Np05jGunyahVmm.cat"
    leaf_crt = bld.CERT_DIR / "np05j_leaf.crt"
    catv2.build_signed_cat_v2(
        entries=[
            ("Np05jGunyahVmm.sys", str(DRV_DIR / "Np05jGunyahVmm.sys"), False),
            ("Np05jGunyahVmm.inf", str(DRV_DIR / "Np05jGunyahVmm.inf"), False),
        ],
        hwids=["root\\np05jgunyahvmm", "acpi\\nubi0510"],
        out_cat=str(cat_path),
        leaf_cert=str(leaf_crt),
        leaf_key=str(sign_key),
        ca_cert=str(crt_path),
    )
    bld.run_checked([
        "osslsigncode", "verify",
        "-CAfile", str(crt_path),
        "-in", str(cat_path),
    ])
    bld.run_checked([
        "osslsigncode", "verify",
        "-CAfile", str(crt_path),
        "-catalog", str(cat_path),
        "-in", str(DRV_DIR / "Np05jGunyahVmm.sys"),
    ])
    sha = hashlib.sha256(cat_path.read_bytes()).hexdigest().upper()
    print(f"[CAT OK] {cat_path.name} ({cat_path.stat().st_size:,} B) SHA256={sha}")
    return cat_path


def build_cli(kit, crt_path, sign_key, sign_crt) -> dict:
    wdk_c, sdk_c, sdk_arm64_c, vfs_path = kit
    obj_file = OBJ_DIR / "np05j_gunyah_vmm.obj"
    unsigned_exe = OBJ_DIR / "np05j_gunyah_vmm.unsigned.exe"
    final_exe = DRV_DIR / "np05j_gunyah_vmm.exe"
    um_lib = sdk_arm64_c / "um" / "arm64"
    ucrt_lib = sdk_arm64_c / "ucrt" / "arm64"
    chkstk_obj = bld.ensure_arm64_chkstk_obj()

    bld.run_checked([
        bld.CLANG_CL,
        "--target=aarch64-pc-windows-msvc",
        "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs_path),
        "/c", "/O2", "/Oi", "/Gy", "/Zl", "/TC", "/GS", "/guard:cf",
        "-Wno-pragma-pack", "-Wno-microsoft-anon-tag",
        "-Wno-ignored-attributes", "-Wno-unknown-pragmas", "-Wno-deprecated-declarations",
        "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1",
        "-DDBG=0", "-DNDEBUG", "-DNP05J_PROD_RELEASE=1",
        "-D_CRT_SECURE_NO_WARNINGS",
        "-DNTDDI_VERSION=0x0A00000C", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
        "-imsvc", str(sdk_c / "Include" / bld.KIT_VER / "um"),
        "-imsvc", str(sdk_c / "Include" / bld.KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / bld.KIT_VER / "ucrt"),
        "-imsvc", str(ROOT / "windows-drivers" / "Common" / "msvc_shim"),
        "-I", str(DRV_DIR),
        f"/Fo{obj_file}",
        str(DRV_DIR / "np05j_gunyah_vmm.c"),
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
        str(obj_file),
        str(chkstk_obj),
        str(um_lib / "BufferOverflowU.lib"),
        str(ucrt_lib / "ucrt.lib"),
        str(um_lib / "kernel32.Lib"),
        str(um_lib / "AdvAPI32.Lib"),
        str(um_lib / "ntdll.lib"),
    ])

    if final_exe.exists():
        final_exe.unlink()
    bld.run_checked([
        "osslsigncode", "sign",
        "-certs", str(sign_crt),
        "-key", str(sign_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750P Gunyah EL2 VMM CLI np05j_gunyah_vmm.exe",
        "-in", str(unsigned_exe),
        "-out", str(final_exe),
    ])

    raw = final_exe.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    assert pe.FILE_HEADER.Machine == 0xAA64, f"Not ARM64: {pe.FILE_HEADER.Machine:#x}"
    assert pe.verify_checksum(), "PE CheckSum invalid for np05j_gunyah_vmm.exe"
    imp_rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress
    assert imp_rva % 4 == 0, f"Unaligned IMPORT RVA: {imp_rva:#x}"
    reloc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    assert reloc_dd.VirtualAddress != 0 and reloc_dd.Size != 0, "Missing BASERELOC"
    bld._verify_um_load_config(pe, raw, "np05j_gunyah_vmm.exe")
    bld.run_checked(["osslsigncode", "verify", "-CAfile", str(crt_path), "-in", str(final_exe)])

    info = {
        "driver": final_exe.name,
        "size_bytes": len(raw),
        "pe_checksum": f"{pe.OPTIONAL_HEADER.CheckSum:#010x}",
        "entry_rva": f"{pe.OPTIONAL_HEADER.AddressOfEntryPoint:#x}",
        "sha256": hashlib.sha256(raw).hexdigest().upper(),
    }
    print(f"[CLI OK] {final_exe.name} ({info['size_bytes']:,} B) CheckSum={info['pe_checksum']} SHA256={info['sha256']}")
    return info


if __name__ == "__main__":
    kit = bld.ensure_wdk_nuget()
    crt_path, sign_key, sign_crt = bld.signing_files()
    build_sys(kit, crt_path, sign_key, sign_crt)
    build_cat(crt_path, sign_key, sign_crt)
    build_cli(kit, crt_path, sign_key, sign_crt)
