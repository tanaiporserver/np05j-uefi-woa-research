#!/usr/bin/env python3
"""
Deterministic ARM64 PE32+ Binary Patcher & Test-Signer for qcdxkm8480.sys (Path A Render-Only).
Targets Adreno 830v2 (0x44050001, 3 slices / 12 MiB GMEM / 1200 MHz) on nubia REDMAGIC Astra (NP05J).

Operations:
  1. Redirects embedded Gen 8 firmware strings (gen80100_* -> gen80000_*) in-place (equal length,
     supporting both ASCII and UTF-16LE) so the driver loads NP05J's authentic signed
     gen80000_zap.mbn, gen80000_sqe.fw, gen80000_gmu.bin.
  2. Applies JSON-driven fail-closed ARM64 instruction/data patches (Chip ID 0x44050001 mapping &
     Render-Only NumberOfVideoPresentSources=0 DPU bypass).
  3. Strips invalidated Qualcomm Authenticode signature, recalculates PE CheckSum via pefile,
     verifies PE CheckSum, and optionally test-signs with a self-signed SHA-256 certificate via osslsigncode.
"""

import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile


def replace_equal_len_strings(buf: bytearray, replacements: list[tuple[str, str]]) -> list[dict]:
    records = []
    for old_s, new_s in replacements:
        assert len(old_s) == len(new_s), f"Length mismatch: {old_s!r} vs {new_s!r}"
        for enc in ("ascii", "utf-16-le"):
            ob = old_s.encode(enc)
            nb = new_s.encode(enc)
            pos = 0
            count = 0
            while True:
                idx = buf.find(ob, pos)
                if idx == -1:
                    break
                buf[idx : idx + len(nb)] = nb
                count += 1
                pos = idx + len(nb)
            if count:
                records.append({"encoding": enc, "from": old_s, "to": new_s, "count": count})
    return records


def strip_authenticode_and_fix_checksum(buf: bytearray) -> int:
    pe = pefile.PE(data=bytes(buf))
    sec_entry = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    if sec_entry.VirtualAddress and sec_entry.Size:
        cert_off = sec_entry.VirtualAddress
        # Truncate trailing certificate table if at EOF
        if cert_off + sec_entry.Size == len(buf):
            del buf[cert_off:]
        # Zero SECURITY directory entry (index 4 in DataDirectory)
        pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
        opt_off = pe_off + 24
        magic = struct.unpack_from("<H", buf, opt_off)[0]
        dd_off = opt_off + (112 if magic == 0x20B else 96)
        struct.pack_into("<II", buf, dd_off + 4 * 8, 0, 0)

    pe2 = pefile.PE(data=bytes(buf))
    cksum = pe2.generate_checksum()
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    struct.pack_into("<I", buf, pe_off + 24 + 64, cksum)
    pe3 = pefile.PE(data=bytes(buf))
    assert pe3.verify_checksum(), "Recalculated PE CheckSum failed verification!"
    return cksum


def test_sign_pe(in_path: Path, out_path: Path, cert_dir: Path) -> None:
    cert_dir.mkdir(parents=True, exist_ok=True)
    key = cert_dir / "np05j_testsign.key"
    crt = cert_dir / "np05j_testsign.crt"
    if not key.exists() or not crt.exists():
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(crt), "-days", "3650",
                "-subj", "/CN=NP05J-WoA Test Signing Authority/O=NP05J-WoA",
            ],
            check=True,
            capture_output=True,
        )
    if out_path.exists():
        out_path.unlink()
    subprocess.run(
        [
            "osslsigncode", "sign",
            "-certs", str(crt),
            "-key", str(key),
            "-h", "sha256",
            "-n", "NP05J Render-Only Adreno 830v2 Driver",
            "-in", str(in_path),
            "-out", str(out_path),
        ],
        check=True,
        capture_output=True,
    )
    # Verify signature integrity with osslsigncode
    subprocess.run(
        ["osslsigncode", "verify", "-CAfile", str(crt), "-in", str(out_path)],
        check=True,
        capture_output=True,
    )


def apply_word_patches(buf: bytearray, spec_path: Path) -> list[dict]:
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    applied = []
    for p in spec.get("word_patches", []):
        off = int(p["file_off"], 16)
        exp = int(p["expect_word"], 16)
        new = int(p["new_word"], 16)
        got = struct.unpack_from("<I", buf, off)[0]
        if got != exp:
            raise RuntimeError(f"Fail-closed mismatch at {off:#x}: got {got:#010x}, expected {exp:#010x}")
        struct.pack_into("<I", buf, off, new)
        applied.append({"file_off": f"{off:#x}", "desc": p.get("desc", ""), "orig": f"{got:#010x}", "new": f"{new:#010x}"})
    return applied


def main():
    ap = argparse.ArgumentParser(description="Patch & test-sign qcdxkm8480.sys for NP05J Adreno 830v2 Render-Only")
    ap.add_argument("input_sys", type=Path)
    ap.add_argument("output_sys", type=Path)
    ap.add_argument("--patch-spec", type=Path, default=None, help="Optional JSON file with exact offset word_patches")
    ap.add_argument("--test-sign", action="store_true", help="Sign output PE with self-signed cert via osslsigncode")
    ap.add_argument("--cert-dir", type=Path, default=Path("/home/antigravity/np05j-woa/out/testsign_certs"))
    args = ap.parse_args()

    buf = bytearray(args.input_sys.read_bytes())
    orig_sha = hashlib.sha256(buf).hexdigest()

    # 1. Redirect Gen 8 Glymur firmware filenames -> NP05J authentic Adreno 830v2 filenames
    fw_reps = [
        ("gen80100_zap", "gen80000_zap"),
        ("gen80100_sqe", "gen80000_sqe"),
        ("gen80100_gmu", "gen80000_gmu"),
        ("gen80100_aqe", "gen80000_aqe"),
    ]
    str_records = replace_equal_len_strings(buf, fw_reps)

    # 2. Apply fail-closed ARM64 word patches (Chip ID 0x44050001 + Render-Only Display bypass)
    word_records = apply_word_patches(buf, args.patch_spec) if args.patch_spec else []

    # 3. Strip old Authenticode & recalculate PE CheckSum
    cksum = strip_authenticode_and_fix_checksum(buf)

    args.output_sys.parent.mkdir(parents=True, exist_ok=True)
    if args.test_sign:
        with tempfile.TemporaryDirectory() as td:
            unsigned_tmp = Path(td) / "unsigned.sys"
            unsigned_tmp.write_bytes(buf)
            test_sign_pe(unsigned_tmp, args.output_sys, args.cert_dir)
    else:
        args.output_sys.write_bytes(buf)

    final_bytes = args.output_sys.read_bytes()
    pe_final = pefile.PE(data=final_bytes)
    assert pe_final.verify_checksum(), "Final PE CheckSum verification failed!"

    summary = {
        "input": str(args.input_sys),
        "output": str(args.output_sys),
        "orig_sha256": orig_sha,
        "patched_sha256": hashlib.sha256(final_bytes).hexdigest(),
        "pe_checksum": f"{pe_final.OPTIONAL_HEADER.CheckSum:#010x}",
        "test_signed": args.test_sign,
        "string_redirects": str_records,
        "word_patches": word_records,
    }
    print(json.dumps(summary, indent=2))
    print(f"[PASS] Patched & verified {args.output_sys} (CheckSum={summary['pe_checksum']}, test_signed={args.test_sign})")


if __name__ == "__main__":
    main()
