#!/usr/bin/env python3
"""
build_scmf_8750_bin.py — Native SM8750P (sun / ZTE NP05J) Qualcomm AeoB SCMF.bin Builder,
Verifier & Driver Package Synchronizer.

Observed SM8750P Silicon & ACPI Parity:
  - Linux DTS (extracted/dts/vendor_boot_5.dts:45-49):
      firmware/qcom_scm { compatible = "qcom,scm"; qcom,dload-mode = <0x02 0x19000>; }
      No extra HLOS clocks or GDSCs beyond SoC CX ARC rail (cmd_db "cx.lvl" ->
      Qualcomm Windows PEP NPA resource "/arc/client/rail_cx").
  - NP05J ACPI DSDT (Mu-Silicium/Silicium-ACPI/Platforms/ZTE/np05j/DSDT.asl:853, 3802):
      Device (SCM0) { Name (_HID, "QCOM1001") } -> ACPI path "\\_SB.SCM0".
  - Binary Format (Qualcomm 'AeoB' v1 recursive TLV):
      Header (12 B): <4s "AeoB", u32 total_sz, u32 root_cnt=1>
      Root 0:
        PKG ["DEVICE", "\\_SB.SCM0",
          PKG ["COMPONENT", 0,
            PKG ["FSTATE", 0, PKG ["NPARESOURCE", PKG [1, "/arc/client/rail_cx", 1]]],
            PKG ["FSTATE", 1, PKG ["NPARESOURCE", PKG [1, "/arc/client/rail_cx", 0]]]
          ]
        ]
  - Verified byte-for-byte identical (269 B, SHA-256 675444f3...6bc121) to both
    SM8550 (Kailua) and SC8480XP (Glymur) reference SCMF.bin blobs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

ROOT = Path("/home/antigravity/np05j-woa")
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))

from build_smmc_8750_bin import (  # noqa: E402
    enc_aeob,
    enc_int,
    enc_pkg,
    enc_str,
    parse_aeob,
    reencode_tree,
)
from build_cat_v2 import build_signed_cat_v2  # noqa: E402

EXPECTED_SHA256 = "675444f3dc3eaf7fca95d26ba7247baea0ddec28e41c6e7d31362fa20f6bc121"
SRC_QCSCM_DIR = ROOT / "out" / "iris_vpu35_pilot" / "qcscm8480_d3fix"
OUT_PKG_DIR = ROOT / "out" / "qcscm8750_scmf"
CERT_DIR = ROOT / "out" / "testsign_certs"


def enc_npa_resource(npa_type: int, resource_name: str, level: int) -> bytes:
    """Encode Qualcomm AeoB NPARESOURCE node: PKG[STR 'NPARESOURCE', PKG[INT type, STR name, INT level]]."""
    return enc_pkg([
        enc_str("NPARESOURCE"),
        enc_pkg([
            enc_int(npa_type),
            enc_str(resource_name),
            enc_int(level),
        ]),
    ])


def build_sm8750_scmf(acpi_path: str = r"\_SB.SCM0") -> bytes:
    r"""Build native SM8750P SCMF.bin (AeoB TLV graph for \_SB.SCM0 Comp 0 F0/F1 -> /arc/client/rail_cx)."""
    f0 = enc_pkg([
        enc_str("FSTATE"),
        enc_int(0),
        enc_npa_resource(1, "/arc/client/rail_cx", 1),
    ])
    f1 = enc_pkg([
        enc_str("FSTATE"),
        enc_int(1),
        enc_npa_resource(1, "/arc/client/rail_cx", 0),
    ])
    comp0 = enc_pkg([
        enc_str("COMPONENT"),
        enc_int(0),
        f0,
        f1,
    ])
    dev = enc_pkg([
        enc_str("DEVICE"),
        enc_str(acpi_path),
        comp0,
    ])
    return enc_aeob([dev])


def verify_scmf(blob: bytes) -> None:
    tree = parse_aeob(blob)
    rt = reencode_tree(tree)
    assert rt == blob, "Round-trip AeoB re-encode mismatch!"
    assert len(tree) == 1 and tree[0][0] == "DEVICE" and tree[0][1] == r"\_SB.SCM0"
    comp = tree[0][2]
    assert comp[0] == "COMPONENT" and comp[1] == 0
    f0, f1 = comp[2], comp[3]
    assert f0 == ["FSTATE", 0, ["NPARESOURCE", [1, "/arc/client/rail_cx", 1]]]
    assert f1 == ["FSTATE", 1, ["NPARESOURCE", [1, "/arc/client/rail_cx", 0]]]
    sha = hashlib.sha256(blob).hexdigest()
    print(f"[PASS] SM8750P SCMF.bin verified ({len(blob)} B, SHA256={sha})")
    print(f"       Cross-SoC Kailua/Glymur parity: {sha == EXPECTED_SHA256}")
    print("       Decoded AeoB tree:", json.dumps(tree))


def build_package(blob: bytes, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    scmf_path = out_dir / "SCMF.bin"
    scmf_path.write_bytes(blob)

    src_sys = SRC_QCSCM_DIR / "qcscm8480.sys"
    src_inf = SRC_QCSCM_DIR / "qcscm8480.inf"
    if not src_sys.is_file() or not src_inf.is_file():
        raise FileNotFoundError(f"Missing qcscm8480 source in {SRC_QCSCM_DIR}")

    dst_sys = out_dir / "qcscm8480.sys"
    dst_inf = out_dir / "qcscm8480.inf"
    dst_cat = out_dir / "qcscm8480.cat"

    shutil.copy2(src_sys, dst_sys)
    raw_inf = src_inf.read_bytes()
    enc = "utf-16" if raw_inf[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
    inf_txt = raw_inf.decode(enc)
    inf_txt = re.sub(
        r"(?m)^DriverVer\s*=.*$",
        "DriverVer = 12/22/2026,685.13804.30.3",
        inf_txt,
    )
    assert "SCMF.bin = 1" in inf_txt and "%13%\\SCMF.bin" in inf_txt
    dst_inf.write_bytes(inf_txt.replace("\r\n", "\n").replace("\n", "\r\n").encode(enc))

    entries: List[Tuple[str, str, bool]] = [
        ("qcscm8480.sys", str(dst_sys), True),
        ("qcscm8480.inf", str(dst_inf), False),
        ("SCMF.bin", str(scmf_path), False),
    ]
    build_signed_cat_v2(
        entries,
        ["ACPI\\QCOM1001"],
        str(dst_cat),
        str(CERT_DIR / "np05j_leaf.crt"),
        str(CERT_DIR / "np05j_leaf.key"),
        str(CERT_DIR / "np05j_testsign.crt"),
    )
    r = subprocess.run(
        [
            "osslsigncode", "verify",
            "-CAfile", str(CERT_DIR / "np05j_testsign.crt"),
            "-catalog", str(dst_cat),
            "-in", str(dst_sys),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if r.returncode != 0 or ("Succeeded" not in r.stdout and "Succeeded" not in r.stderr):
        raise RuntimeError(f"Catalog verify failed:\n{r.stdout}\n{r.stderr}")
    print(f"[PASS] Packaged & CatalogVersion 2.0 verified: {out_dir}")
    for f in (scmf_path, dst_sys, dst_inf, dst_cat):
        print(f"       {f.name:<16s} {f.stat().st_size:7d} B  SHA256={hashlib.sha256(f.read_bytes()).hexdigest()}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", type=Path, default=OUT_PKG_DIR)
    ap.add_argument("--bin-only", type=Path, default=None)
    args = ap.parse_args()

    blob = build_sm8750_scmf()
    verify_scmf(blob)
    if args.bin_only:
        args.bin_only.parent.mkdir(parents=True, exist_ok=True)
        args.bin_only.write_bytes(blob)
        print(f"[OK] Wrote {args.bin_only}")
    else:
        build_package(blob, args.out_dir)


if __name__ == "__main__":
    main()
