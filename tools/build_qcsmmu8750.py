#!/usr/bin/env python3
"""
build_qcsmmu8750.py — Standalone Linux Builder, GCC ASan/UBSan Host Test Runner,
ARM64 KMDF 1.33 Cross-Compiler, Authenticode Leaf Signer, CatalogVersion 2.0 Generator,
and Verifier for `qcsmmu8750` + `SMMC.bin` Phase 1 (Zero-UEFI Drop-In).

Strict ownership: reads WDK/SDK NuGet & signing certs read-only; writes ONLY to:
  - windows-drivers/qcsmmu8750/{SMMC.bin,qcsmmu8750.sys,qcsmmu8750.cat}
  - out/qcsmmu8750_build/
  - out/qcsmmu8750_v1000/{qcsmmu8750.sys,qcsmmu8750.inf,SMMC.bin,qcsmmu8750.cat,qcsmmu8750_build_manifest.json}
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import (  # noqa: E402
    build_signed_cat_v2,
    flat_sha1,
    flat_sha256,
    pe_authenticode_sha1,
    pe_authenticode_sha256,
)

DRV_NAME    = "qcsmmu8750"
DRV_DIR     = ROOT / "windows-drivers" / DRV_NAME
WDK_ROOT    = ROOT / "extracted" / "wdk_nuget"
CERT_DIR    = ROOT / "out" / "testsign_certs"
BUILD_DIR   = ROOT / "out" / "qcsmmu8750_build"
DELIV_DIR   = ROOT / "out" / "qcsmmu8750_v1000"

KIT_VER     = "10.0.28000.0"
KMDF_VER    = "1.33"

def _tool(name: str) -> str:
    pinned = Path(f"/usr/lib/llvm-18/bin/{name}")
    if pinned.exists():
        return str(pinned)
    return shutil.which(f"{name}-18") or shutil.which(name) or str(pinned)


CLANG_CL    = _tool("clang-cl")
LLD_LINK    = _tool("lld-link")
LLVM_RC     = _tool("llvm-rc")

CORE_SRCS = [
    "core/qcsmmu8750_pofx.c",
    "core/qcsmmu8750_reg.c",
    "core/qcsmmu8750_hw.c",
    "core/qcsmmu8750_pt.c",
    "core/qcsmmu8750_vcm.c",
]


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_checked(cmd: list[str]) -> subprocess.CompletedProcess:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] Command failed (rc={res.returncode}): {' '.join(cmd)}", file=sys.stderr)
        if res.stdout.strip():
            print(res.stdout, file=sys.stderr)
        if res.stderr.strip():
            print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res


def ensure_smmc_bin() -> Path:
    smmc_path = DRV_DIR / "SMMC.bin"
    res = run_checked([
        sys.executable,
        str(ROOT / "tools" / "build_smmc_8750_bin.py"),
        "-o", str(smmc_path),
    ])
    print(res.stdout.strip())
    assert smmc_path.is_file() and smmc_path.stat().st_size == 1403, f"Unexpected SMMC.bin size: {smmc_path.stat().st_size}"
    return smmc_path


def run_host_tests() -> dict:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    test_bin = BUILD_DIR / "test_qcsmmu8750_host"
    cmd = [
        "gcc",
        "-std=c11",
        "-O1",
        "-g",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fsanitize=address,undefined",
        "-DQCSMMU8750_HOST_TEST",
        f"-I{DRV_DIR / 'include'}",
        str(DRV_DIR / "tests" / "test_qcsmmu8750_host.c"),
        *[str(DRV_DIR / s) for s in CORE_SRCS],
        "-o", str(test_bin),
    ]
    print("[HOST-TEST] Compiling GCC ASan+UBSan verification suite (-Wall -Wextra -Werror) ...")
    comp = run_checked(cmd)
    assert not comp.stderr.strip(), f"Unexpected GCC warnings:\n{comp.stderr}"
    print("[HOST-TEST] Running test_qcsmmu8750_host ...")
    res = run_checked([str(test_bin)])
    print(res.stdout.strip())
    assert not res.stderr.strip(), f"Unexpected ASan/UBSan stderr:\n{res.stderr}"
    return {"passed": True, "stdout": res.stdout.strip()}


def verify_kmdf_sys(sys_path: Path, root_crt: Path) -> dict:
    raw = sys_path.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    assert pe.FILE_HEADER.Machine == 0xAA64, f"Not ARM64: {pe.FILE_HEADER.Machine:#x}"
    assert pe.OPTIONAL_HEADER.Subsystem == 1, f"Not NATIVE subsystem: {pe.OPTIONAL_HEADER.Subsystem}"
    assert pe.verify_checksum(), f"PE CheckSum invalid for {sys_path.name}"

    sec_map = {}
    for s in pe.sections:
        name = s.Name.decode("ascii", "ignore").rstrip("\x00")
        assert name not in sec_map, f"Duplicate section {name}!"
        assert s.Characteristics != 0, f"Zero-flag section {name}!"
        sec_map[name] = s.Characteristics

    assert sec_map.get(".text")  == 0x68000020, f"Bad .text flags: {sec_map.get('.text'):#x}"
    assert sec_map.get(".rdata") == 0x48000040, f"Bad .rdata flags: {sec_map.get('.rdata'):#x}"
    assert sec_map.get(".data")  == 0xC8000040, f"Bad .data flags: {sec_map.get('.data'):#x}"
    assert sec_map.get("INIT")   == 0x62000020, f"Bad INIT flags (must be ERD): {sec_map.get('INIT'):#x}"
    assert ".impcall" not in sec_map, "Unmerged .impcall section found!"

    wdf_ok = False
    for s in pe.sections:
        if s.Name.startswith(b".data"):
            d = s.get_data()
            for off in range(0, len(d) - 32, 8):
                sz, ptr, maj, minv, bld, fcnt = struct.unpack_from("<I4xQIIII", d, off)
                if sz == 0x58 and maj == 1 and minv == 33 and fcnt >= 400:
                    wdf_ok = True
                    break
    assert wdf_ok, f"WdfBindInfo KMDF 1.33 struct not found in {sys_path.name}!"

    # Collect PE imports and verify PoFx* linkage
    imports_by_dll: dict[str, list[str]] = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("ascii", "ignore")
        imports_by_dll[dll] = sorted(imp.name.decode("ascii", "ignore") for imp in entry.imports if imp.name)

    pofx_imports = [s for s in imports_by_dll.get("ntoskrnl.exe", []) if s.startswith("PoFx")]
    for req in (
        "PoFxRegisterDevice",
        "PoFxStartDevicePowerManagement",
        "PoFxUnregisterDevice",
        "PoFxActivateComponent",
        "PoFxIdleComponent",
        "PoFxCompleteIdleCondition",
        "PoFxCompleteIdleState",
        "PoFxCompleteDevicePowerNotRequired",
        "PoFxReportDevicePoweredOn",
    ):
        assert req in pofx_imports, f"Missing required PoFx import: {req} (found: {pofx_imports})"

    verify_res = run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-in", str(sys_path)])

    return {
        "driver": sys_path.name,
        "size_bytes": len(raw),
        "pe_checksum": f"{pe.OPTIONAL_HEADER.CheckSum:#010x}",
        "entry_rva": f"{pe.OPTIONAL_HEADER.AddressOfEntryPoint:#x}",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sections": {k: f"{v:#010x}" for k, v in sec_map.items()},
        "kmdf_version": KMDF_VER,
        "pofx_imports": pofx_imports,
        "all_imports": imports_by_dll,
        "osslsigncode_verify_rc": verify_res.returncode,
    }


def cross_compile_and_sign() -> dict:
    wdk_c = WDK_ROOT / "wdk" / "c"
    sdk_c = WDK_ROOT / "sdk" / "c"
    vfs_path = WDK_ROOT / "vfs_overlay.json"
    assert (wdk_c / "Include").is_dir() and vfs_path.is_file(), "Missing WDK NuGet / VFS overlay in extracted/wdk_nuget/"

    root_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"
    sign_crt = chain_pem if chain_pem.is_file() else leaf_crt
    assert root_crt.is_file() and leaf_crt.is_file() and leaf_key.is_file()

    obj_dir = BUILD_DIR / "obj"
    obj_dir.mkdir(parents=True, exist_ok=True)
    unsigned_sys = obj_dir / f"{DRV_NAME}.unsigned.sys"
    final_sys = DRV_DIR / f"{DRV_NAME}.sys"

    base_compile_flags = [
        CLANG_CL,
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
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "km"),
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "km" / "crt"),
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "shared"),
        "-imsvc", str(wdk_c / "Include" / "wdf" / "kmdf" / KMDF_VER),
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "ucrt"),
        "-I", str(DRV_DIR / "include"),
        "-I", str(DRV_DIR / "core"),
    ]

    src_rels = [f"{DRV_NAME}.c", *CORE_SRCS]
    obj_files: list[Path] = []
    print("[COMPILE] Cross-compiling ARM64 KMDF 1.33 objects with clang-cl ...")
    for rel_src in src_rels:
        src_c = DRV_DIR / rel_src
        assert src_c.is_file(), f"Missing C source: {src_c}"
        stem = Path(rel_src).with_suffix("").as_posix().replace("/", "__")
        obj_file = obj_dir / f"{DRV_NAME}__{stem}.obj"
        res = run_checked([*base_compile_flags, f"/Fo{obj_file}", str(src_c)])
        assert not res.stderr.strip(), f"Unexpected clang-cl warnings in {rel_src}:\n{res.stderr}"
        obj_files.append(obj_file)

    rc_file = DRV_DIR / f"{DRV_NAME}.rc"
    res_file = obj_dir / f"{DRV_NAME}.res"
    run_checked([
        LLVM_RC,
        "/I", str(sdk_c / "Include" / KIT_VER / "um"),
        "/I", str(sdk_c / "Include" / KIT_VER / "shared"),
        "/FO", str(res_file),
        str(rc_file),
    ])

    km_lib   = wdk_c / "Lib" / KIT_VER / "km" / "ARM64"
    kmdf_lib = wdk_c / "Lib" / "wdf" / "kmdf" / "ARM64" / KMDF_VER
    print("[LINK] Linking ARM64 KMDF 1.33 qcsmmu8750.sys with lld-link ...")
    run_checked([
        LLD_LINK,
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
        *[str(o) for o in obj_files],
        str(res_file),
        str(kmdf_lib / "wdfdriverentry.lib"),
        str(kmdf_lib / "wdfldr.lib"),
        str(km_lib / "ntoskrnl.lib"),
        str(km_lib / "hal.lib"),
        str(km_lib / "bufferoverflowfastfailk.lib"),
        str(km_lib / "libcntpr.lib"),
    ])

    if final_sys.exists():
        final_sys.unlink()
    print("[SIGN] Test-signing qcsmmu8750.sys (SHA-256 leaf cert, -st 1704067200) ...")
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(sign_crt),
        "-key", str(leaf_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750P EL1 Native ARM MMU-500 SMMU Driver qcsmmu8750.sys",
        "-in", str(unsigned_sys),
        "-out", str(final_sys),
    ])

    info = verify_kmdf_sys(final_sys, root_crt)
    print(
        f"[BUILD+SIGN OK] {final_sys.name} ({info['size_bytes']:,} B) | "
        f"CheckSum={info['pe_checksum']} | Entry={info['entry_rva']} | "
        f"PoFxImports={len(info['pofx_imports'])} | osslsigncode=PASS"
    )
    return info


def build_cat_and_deliverables(info: dict) -> dict:
    root_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"

    sys_src  = DRV_DIR / f"{DRV_NAME}.sys"
    inf_src  = DRV_DIR / f"{DRV_NAME}.inf"
    smmc_src = DRV_DIR / "SMMC.bin"
    cat_drv  = DRV_DIR / f"{DRV_NAME}.cat"
    assert sys_src.is_file() and inf_src.is_file() and smmc_src.is_file()

    if DELIV_DIR.exists():
        shutil.rmtree(DELIV_DIR)
    DELIV_DIR.mkdir(parents=True, exist_ok=True)

    deliv_sys  = DELIV_DIR / sys_src.name
    deliv_inf  = DELIV_DIR / inf_src.name
    deliv_smmc = DELIV_DIR / smmc_src.name
    deliv_cat  = DELIV_DIR / f"{DRV_NAME}.cat"

    shutil.copy2(sys_src,  deliv_sys)
    shutil.copy2(inf_src,  deliv_inf)
    shutil.copy2(smmc_src, deliv_smmc)

    print("[CAT-V2] Generating & signing CatalogVersion 2.0 qcsmmu8750.cat (sys + inf + SMMC.bin, HWIDs QCOM0FF9 & QCOM0F09) ...")
    build_signed_cat_v2(
        [
            (deliv_sys.name,  str(deliv_sys),  False),
            (deliv_inf.name,  str(deliv_inf),  False),
            (deliv_smmc.name, str(deliv_smmc), False),
        ],
        ["acpi\\qcom0ff9", "acpi\\qcom0f09"],
        str(deliv_cat),
        str(leaf_crt),
        str(leaf_key),
        str(root_crt),
    )
    shutil.copy2(deliv_cat, cat_drv)

    # Verify PKCS#7 catalog signature (-verbose prints all verified CTL members), standalone PE signature,
    # and PE catalog verification (-catalog). Note: osslsigncode 2.8 -catalog only parses PE/MSI/CAB/Script
    # inputs for -in; flat files (SMMC.bin & qcsmmu8750.inf) are verified via the signed CTL member list
    # emitted by `osslsigncode verify -verbose -in qcsmmu8750.cat` PLUS exact raw DER SHA-256 & SHA-1 checks.
    v_cat  = run_checked(["osslsigncode", "verify", "-verbose", "-CAfile", str(root_crt), "-in", str(deliv_cat)])
    v_sys  = run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-in", str(deliv_sys)])
    vc_sys = run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-catalog", str(deliv_cat), "-in", str(deliv_sys)])

    cat_bytes  = deliv_cat.read_bytes()
    sys_auth   = pe_authenticode_sha256(str(deliv_sys))
    sys_auth1  = pe_authenticode_sha1(str(deliv_sys))
    inf_flat   = flat_sha256(str(deliv_inf))
    inf_flat1  = flat_sha1(str(deliv_inf))
    smmc_flat  = flat_sha256(str(deliv_smmc))
    smmc_flat1 = flat_sha1(str(deliv_smmc))

    assert sys_auth   in cat_bytes and sys_auth1  in cat_bytes, "Catalog missing PE SHA-256/SHA-1 of qcsmmu8750.sys!"
    assert inf_flat   in cat_bytes and inf_flat1  in cat_bytes, "Catalog missing flat SHA-256/SHA-1 of qcsmmu8750.inf!"
    assert smmc_flat  in cat_bytes and smmc_flat1 in cat_bytes, "Catalog missing flat SHA-256/SHA-1 of SMMC.bin!"
    for hwid in ("acpi\\qcom0ff9", "acpi\\qcom0f09"):
        assert hwid.encode("utf-16le") in cat_bytes or hwid.encode("utf-16be") in cat_bytes, f"Catalog missing {hwid}!"

    # Assert osslsigncode's own verified CTL member output contains all 3 filenames & exact SHA-256 digests
    ctl_out = v_cat.stdout
    assert "Signature verification: ok" in ctl_out
    assert "File name: qcsmmu8750.sys" in ctl_out and sys_auth.hex().upper() in ctl_out
    assert "File name: qcsmmu8750.inf" in ctl_out and inf_flat.hex().upper() in ctl_out
    assert "File name: smmc.bin"       in ctl_out and smmc_flat.hex().upper() in ctl_out

    info["deliverables"] = {
        "qcsmmu8750.sys":  {"path": str(deliv_sys),  "size": deliv_sys.stat().st_size,  "sha256": sha256_file(deliv_sys)},
        "qcsmmu8750.inf":  {"path": str(deliv_inf),  "size": deliv_inf.stat().st_size,  "sha256": sha256_file(deliv_inf)},
        "SMMC.bin":        {"path": str(deliv_smmc), "size": deliv_smmc.stat().st_size, "sha256": sha256_file(deliv_smmc)},
        "qcsmmu8750.cat":  {"path": str(deliv_cat),  "size": deliv_cat.stat().st_size,  "sha256": sha256_file(deliv_cat)},
    }
    info["verification"] = {
        "osslsigncode_verify_cat_rc":         v_cat.returncode,
        "osslsigncode_verify_sys_rc":         v_sys.returncode,
        "osslsigncode_verify_catalog_sys_rc": vc_sys.returncode,
        "ctl_smmc_digest_verified":           True,
        "ctl_inf_digest_verified":            True,
        "ctl_hwids_verified":                 ["acpi\\qcom0ff9", "acpi\\qcom0f09"],
        "pe_authenticode_sha256":             sys_auth.hex(),
        "inf_flat_sha256":                    inf_flat.hex(),
        "smmc_flat_sha256":                   smmc_flat.hex(),
    }

    manifest = BUILD_DIR / "qcsmmu8750_build_manifest.json"
    manifest.write_text(json.dumps(info, indent=2), encoding="utf-8")
    print(
        f"[CAT-V2 PASS] All deliverables verified in {DELIV_DIR}:\n"
        f"  osslsigncode verify cat={v_cat.returncode}, sys={v_sys.returncode}, -catalog sys={vc_sys.returncode} | "
        f"CTL SHA-256+SHA-1 matched for qcsmmu8750.sys + qcsmmu8750.inf + SMMC.bin | HWIDs=QCOM0FF9,QCOM0F09"
    )
    return info


def main() -> None:
    ensure_smmc_bin()
    host_res = run_host_tests()
    info = cross_compile_and_sign()
    info["host_tests"] = host_res
    build_cat_and_deliverables(info)
    print("\n[SUCCESS] qcsmmu8750 + SMMC.bin Phase 1 build, host ASan/UBSan tests, signing, & Catalog v2 verification ALL PASSED!")


if __name__ == "__main__":
    main()
