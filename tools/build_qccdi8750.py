#!/usr/bin/env python3
"""
build_qccdi8750.py — Host-test, Cross-Compile (ARM64 KMDF 1.33), Verify, Test-Sign,
and Generate/Verify CatalogVersion 2.0 for Native SM8750P qccdi8750.sys.

Mirrors tools/build_custom_wdf_linux.py rules strictly:
  - Case-insensitive Clang VFS overlay (-Xclang -ivfsoverlay)
  - -DWDF_TYPE_DEFAULT_SECTION_NAME=".rdata"
  - /SECTION:INIT,ERD, .text,ERP, .rdata,RP, .data,RWP, .pdata,RP, /MERGE:.impcall=.rdata
  - /RELEASE /INTEGRITYCHECK /GUARD:CF /TSAWARE:NO + libcntpr.lib + wdmsec.lib
  - Backdated leaf cert signing (-st 1704067200)
  - CatalogVersion 2.0 dual-hash .cat via tools/qcdx8480_analyzer/build_cat_v2.py
  - Full PE + zero-SMC/HVC + osslsigncode -catalog verification
"""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parent.parent
DRV_DIR = ROOT / "windows-drivers" / "qccdi8750"
BUILD_DIR = ROOT / "out" / "custom_wdf_build"
CERT_DIR = ROOT / "out" / "testsign_certs"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))

from build_custom_wdf_linux import build_kmdf, ensure_wdk_nuget, run_checked  # noqa: E402
from build_cat_v2 import (  # noqa: E402
    build_signed_cat_v2,
    flat_sha1,
    flat_sha256,
    pe_authenticode_sha1,
    pe_authenticode_sha256,
)


def run_host_unit_tests() -> str:
    test_src = DRV_DIR / "test_qccdi8750.c"
    with tempfile.TemporaryDirectory(prefix="qccdi8750_test_") as td:
        exe = Path(td) / "test_qccdi8750"
        run_checked([
            "gcc",
            "-std=c11",
            "-O1",
            "-g",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I", str(DRV_DIR),
            str(test_src),
            "-o", str(exe),
        ])
        res = subprocess.run([str(exe)], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Host unit tests failed:\n{res.stdout}\n{res.stderr}")
        print(res.stdout.strip())
        return res.stdout.strip()


def audit_zero_smc_hvc_and_resources(sys_path: Path) -> dict:
    raw = sys_path.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)

    smc_hvc_hits = []
    for s in pe.sections:
        sname = s.Name.decode("ascii", "ignore").rstrip("\x00")
        if sname not in (".text", "INIT", "PAGE"):
            continue
        code = s.get_data()
        for off in range(0, len(code) - 3, 4):
            word = struct.unpack_from("<I", code, off)[0]
            # ARM64 SMC (#imm16): 0xD4000003 | (imm16 << 5), HVC (#imm16): 0xD4000002 | (imm16 << 5)
            if (word & 0xFFE0001F) in (0xD4000002, 0xD4000003):
                smc_hvc_hits.append((sname, s.VirtualAddress + off, word))

    assert len(smc_hvc_hits) == 0, f"Forbidden SMC/HVC instructions detected: {smc_hvc_hits}"

    has_rsrc = any(s.Name.rstrip(b"\x00") == b".rsrc" for s in pe.sections)
    assert has_rsrc, "Missing .rsrc version resource section!"

    imports = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("ascii", "ignore")
            imports[dll] = sorted(
                imp.name.decode("ascii", "ignore") for imp in entry.imports if imp.name
            )

    return {
        "smc_hvc_count": len(smc_hvc_hits),
        "has_rsrc": has_rsrc,
        "imports": imports,
    }


def main() -> int:
    print("=== [1/4] Host C11 ASan/UBSan Unit Tests ===")
    run_host_unit_tests()

    print("\n=== [2/4] ARM64 KMDF 1.33 Compile, Link & Leaf Sign ===")
    kit = ensure_wdk_nuget()
    drv_spec = [{"name": "qccdi8750", "extra_libs": ["wdmsec.lib"]}]
    results = build_kmdf(drv_spec, ROOT / "windows-drivers", BUILD_DIR, kit)
    info = results[0]

    sys_path = DRV_DIR / "qccdi8750.sys"
    inf_path = DRV_DIR / "qccdi8750.inf"
    cat_path = DRV_DIR / "qccdi8750.cat"

    print("\n=== [3/4] Static EL1 Safety Audit (Zero SMC/HVC + .rsrc + Imports) ===")
    audit = audit_zero_smc_hvc_and_resources(sys_path)
    print(f"[AUDIT PASS] SMC/HVC count = {audit['smc_hvc_count']} | .rsrc = {audit['has_rsrc']}")
    for dll, syms in audit["imports"].items():
        print(f"  Import {dll} ({len(syms)}): {', '.join(syms)}")

    print("\n=== [4/4] CatalogVersion 2.0 Generation & Verification ===")
    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"

    entries = [
        ("qccdi8750.inf", str(inf_path), False),
        ("qccdi8750.sys", str(sys_path), False),
    ]
    hwids = [
        "acpi\\ven_qcom&dev_0f2f&subsys_nubi8750",
        "acpi\\qcom0f2f",
    ]
    build_signed_cat_v2(entries, hwids, str(cat_path), str(leaf_crt), str(leaf_key), str(ca_crt))

    run_checked([
        "osslsigncode", "verify",
        "-CAfile", str(ca_crt),
        "-in", str(cat_path),
    ])
    print(f"[CAT SIG PASS] osslsigncode verify -in {cat_path.name}")

    run_checked([
        "osslsigncode", "verify",
        "-CAfile", str(ca_crt),
        "-catalog", str(cat_path),
        "-in", str(sys_path),
    ])
    print(f"[CAT VERIFY PASS] osslsigncode verify -catalog {cat_path.name} -in {sys_path.name}")

    cat_bytes = cat_path.read_bytes()
    sys_auth_256 = pe_authenticode_sha256(str(sys_path))
    sys_auth_1 = pe_authenticode_sha1(str(sys_path))
    inf_flat_256 = flat_sha256(str(inf_path))
    inf_flat_1 = flat_sha1(str(inf_path))
    assert sys_auth_256 in cat_bytes, "SYS Authenticode SHA-256 missing in .cat!"
    assert sys_auth_1 in cat_bytes, "SYS Authenticode SHA-1 missing in .cat!"
    assert inf_flat_256 in cat_bytes, "INF Flat SHA-256 missing in .cat!"
    assert inf_flat_1 in cat_bytes, "INF Flat SHA-1 missing in .cat!"
    assert "CatalogVersion".encode("utf-16be") in cat_bytes, "CatalogVersion attr missing!"
    assert "acpi\\qcom0f2f\x00".encode("utf-16le") in cat_bytes, "HWID acpi\\qcom0f2f missing!"
    assert "acpi\\ven_qcom&dev_0f2f&subsys_nubi8750\x00".encode("utf-16le") in cat_bytes, "HWID subsys missing!"
    print(
        f"[CAT DUAL-HASH PASS] SYS(SHA256={sys_auth_256.hex().upper()[:16]}.., SHA1={sys_auth_1.hex().upper()[:16]}..) "
        f"+ INF(SHA256={inf_flat_256.hex().upper()[:16]}.., SHA1={inf_flat_1.hex().upper()[:16]}..)"
    )

    summary = {
        "kmdf_info": info,
        "audit": audit,
        "files": {
            fn: {
                "path": str(DRV_DIR / fn),
                "size": (DRV_DIR / fn).stat().st_size,
                "sha256": hashlib.sha256((DRV_DIR / fn).read_bytes()).hexdigest().upper(),
            }
            for fn in ("qccdi8750.h", "qccdi8750.c", "qccdi8750.inf", "qccdi8750.rc",
                       "test_qccdi8750.c", "qccdi8750.sys", "qccdi8750.cat")
        },
        "catalog_verified": True,
    }
    print("\n=== SUMMARY ===")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
