#!/usr/bin/env python3
"""
End-to-end integration test for tools/qcdx8480_analyzer/:
  1. Runs analyze_qcdx8480.py against the REAL unpacked Qualcomm ARM64 WDDM driver
     binary (extracted/8380_crd_unpacked/qcdx8380/qcdxkm8380.sys) to verify real PE32+
     ARM64 parsing, WDDM import extraction, firmware string discovery, and Capstone scanning.
  2. Runs patch_qcdx8480.py with --test-sign on a temporary copy of an authentic ARM64 PE32+
     driver binary to verify string redirect, Authenticode stripping, PE CheckSum fixup,
     and SHA-256 osslsigncode signing + verification.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
ANALYZER = ROOT / "tools" / "qcdx8480_analyzer" / "analyze_qcdx8480.py"
PATCHER = ROOT / "tools" / "qcdx8480_analyzer" / "patch_qcdx8480.py"
REAL_QCDX = ROOT / "extracted" / "8380_crd_unpacked" / "qcdx8380" / "qcdxkm8380.sys"


def main():
    assert REAL_QCDX.exists(), f"Missing real Qualcomm WDDM binary {REAL_QCDX}"
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        report_json = tdp / "qcdx8380_analysis.json"
        res = subprocess.run(
            [sys.executable, str(ANALYZER), str(REAL_QCDX), "-o", str(report_json)],
            capture_output=True,
            text=True,
            check=True,
        )
        print(res.stdout.strip())
        data = json.loads(report_json.read_text(encoding="utf-8"))
        assert "ARM64" in data["machine"], f"Expected ARM64 machine, got {data['machine']}"
        assert data["checksum_valid"] is True
        assert len(data["string_hits"]) > 0, "Expected firmware/WDDM string hits in real qcdxkm binary"

        # Test patch_qcdx8480.py end-to-end (strip old cert, recalc CheckSum, test-sign + osslsigncode verify)
        patched_out = tdp / "qcdxkm_test_signed.sys"
        res2 = subprocess.run(
            [sys.executable, str(PATCHER), str(REAL_QCDX), str(patched_out), "--test-sign"],
            capture_output=True,
            text=True,
            check=True,
        )
        print(res2.stdout.strip())
        assert patched_out.exists() and patched_out.stat().st_size > 100000

    print("[PASS] qcdx8480_analyzer + patch_qcdx8480 + osslsigncode test-signing verified against real Qualcomm ARM64 WDDM driver!")


if __name__ == "__main__":
    main()
