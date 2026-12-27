#!/usr/bin/env python3
"""
patch_wpp_zero_err_v54.py — Fail-closed WPP Zero-Error Optimization Patcher for NP05J SM8750.

Fixes the ONLY 2 remaining TRACE_LEVEL_ERROR WPP sites across all 50 active Qualcomm drivers
(verified via live WPP ETL captures on DESKTOP-UD7SE7F + Qualcomm PDBs + ARM64 disassembly):

1. qcbattminiclass8480.sys (v685.13804.10.2 -> v685.13804.10.3):
   - QueryWmiDataBlock (PmicBatteryMiniclassDevice.c:1312 & 1317):
     Checks `status == 0` (`cbz w23`) instead of `NT_SUCCESS(status)` (`tbz w23, #31`),
     falsely logging TRACE_LEVEL_ERROR when `BatteryClassQueryWmiDataBlock()` returns
     `STATUS_PENDING (0x00000103)` on normal async WMI queries.
   - RVA 0x1DFA0 (file 0x1BDA0): 37050034 (cbz w23, #0x14001e044) -> 3705F836 (tbz w23, #31, #0x14001e044)
   - RVA 0x1DFC4 (file 0x1BDC4): 17040034 (cbz w23, #0x14001e044) -> 1704F836 (tbz w23, #31, #0x14001e044)

2. qcSensors8480.dll (v685.13804.10.6 -> v685.13804.10.7):
   - CSensor::NotifyDataCb (Sensor.cpp:281):
     SM8750 ADSP SensorPD emits standard `msg_id=768` (SNS_STD_SENSOR_PHYSICAL_CONFIG_EVENT)
     and `msg_id=1022` (SNS_STD_FLUSH_EVENT) on sensor start/stop; SC8480XP's switch only checks
     {0x201, 0x301, 0x309, 0x401} and falls through to TRACE_LEVEL_ERROR "Unknown indicaion.".
   - Lowers that fallback log from TRACE_LEVEL_ERROR (2) to TRACE_LEVEL_INFORMATION (4) and
     disables forced IFR error recording while preserving the message for Level=4 diagnostics:
     - RVA 0x107C7C (file 0x10707C): 1F090071 (cmp w8, #2) -> 1F110071 (cmp w8, #4)
     - RVA 0x107CB8 (file 0x1070B8): 28008052 (mov w8, #1) -> 08008052 (mov w8, #0)
     - RVA 0x107D48 (file 0x107148): 44008052 (mov w4, #2) -> 84008052 (mov w4, #4)
"""
from __future__ import annotations

import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"
CHAIN_PEM = CERT_DIR / "np05j_leaf_chain.pem"
STAGE4 = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2  # noqa: E402


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed: {' '.join(cmd)}\n{res.stdout}\n{res.stderr}")
    return res.stdout + res.stderr


def strip_pe_signature(raw: bytearray) -> bytearray:
    pe = pefile.PE(data=bytes(raw))
    sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    if sec_dir.VirtualAddress and sec_dir.Size:
        cert_off = sec_dir.VirtualAddress
        raw = bytearray(raw[:cert_off])
        # Zero Security Directory entry
        dd_off = pe.OPTIONAL_HEADER.get_file_offset() + (
            0x70 if pe.OPTIONAL_HEADER.Magic == 0x20B else 0x60
        ) + 4 * 8
        struct.pack_into("<II", raw, dd_off, 0, 0)
    return raw


def fix_pe_checksum(raw: bytearray) -> bytearray:
    pe = pefile.PE(data=bytes(raw))
    csum_off = pe.OPTIONAL_HEADER.get_file_offset() + 0x40
    struct.pack_into("<I", raw, csum_off, 0)
    pe2 = pefile.PE(data=bytes(raw))
    csum = pe2.generate_checksum()
    struct.pack_into("<I", raw, csum_off, csum)
    return raw


def sign_pe_inplace(path: Path, desc: str) -> None:
    tmp = path.with_suffix(path.suffix + ".signed_tmp")
    if tmp.exists():
        tmp.unlink()
    try:
        run_checked([
            "osslsigncode", "sign",
            "-certs", str(CHAIN_PEM),
            "-key", str(LEAF_KEY),
            "-h", "sha256",
            "-st", "1704067200",
            "-n", desc,
            "-in", str(path),
            "-out", str(tmp),
        ])
        shutil.move(str(tmp), str(path))
    finally:
        if tmp.exists():
            tmp.unlink()
    run_checked(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(path)])


def patch_pe_fail_closed(
    pe_path: Path,
    patches: list[tuple[int, bytes, bytes, str]],
    desc: str,
) -> bool:
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    raw = bytearray(pe_path.read_bytes())
    pe = pefile.PE(data=bytes(raw))
    base = pe.OPTIONAL_HEADER.ImageBase

    already = True
    for rva, old_b, new_b, expected_asm in patches:
        foff = pe.get_offset_from_rva(rva)
        cur = bytes(raw[foff:foff + len(old_b)])
        if cur == new_b:
            continue
        already = False
        if cur != old_b:
            raise RuntimeError(
                f"{pe_path.name} RVA {hex(rva)} (off {hex(foff)}) mismatch: got {cur.hex()}, expected {old_b.hex()}"
            )

    if already:
        print(f"  [IDEMPOTENT] {pe_path.name} already patched; ensuring valid leaf signature...")
        res = subprocess.run(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(pe_path)], capture_output=True)
        if res.returncode != 0:
            raw = fix_pe_checksum(strip_pe_signature(raw))
            pe_path.write_bytes(bytes(raw))
            sign_pe_inplace(pe_path, desc)
        return False

    raw = strip_pe_signature(raw)
    pe_clean = pefile.PE(data=bytes(raw))
    for rva, old_b, new_b, expected_asm in patches:
        foff = pe_clean.get_offset_from_rva(rva)
        assert bytes(raw[foff:foff + len(old_b)]) == old_b
        raw[foff:foff + len(new_b)] = new_b
        ins = list(md.disasm(new_b, base + rva))[0]
        got_asm = f"{ins.mnemonic} {ins.op_str}".strip()
        if expected_asm not in got_asm:
            raise RuntimeError(f"Disasm verify failed at {hex(rva)}: got '{got_asm}', want '{expected_asm}'")
        print(f"  [PATCH] {pe_path.name} RVA {hex(rva)}: {old_b.hex()} -> {new_b.hex()} ({got_asm})")

    raw = fix_pe_checksum(raw)
    pe_path.write_bytes(bytes(raw))
    sign_pe_inplace(pe_path, desc)
    print(f"  [SIGNED OK] {pe_path.name}")
    return True


def update_inf_driver_ver(inf_path: Path, new_ver: str) -> None:
    raw = inf_path.read_bytes()
    if raw.startswith(b"\xff\xfe"):
        enc = "utf-16-le"
        text = raw[2:].decode(enc)
        bom = b"\xff\xfe"
    else:
        enc = "utf-8"
        text = raw.decode(enc, errors="replace")
        bom = b""
    new_text, n = re.subn(
        r"(?im)^(DriverVer\s*=\s*)[0-9/]+,[0-9.]+",
        rf"\g<1>{new_ver}",
        text,
        count=1,
    )
    if n != 1:
        raise RuntimeError(f"DriverVer not updated in {inf_path}")
    inf_path.write_bytes(bom + new_text.encode(enc))
    print(f"  [INF OK] {inf_path.name} -> DriverVer = {new_ver}")


def rebuild_pkg_cat(pkg_dir: Path, cat_name: str, hwids: list[str], verify_bin: str) -> None:
    entries = []
    for p in sorted(pkg_dir.rglob("*")):
        if not p.is_file() or p.suffix.lower() == ".cat":
            continue
        rel = p.relative_to(pkg_dir).as_posix()
        pe_trust = p.suffix.lower() in (".sys", ".dll", ".exe")
        entries.append((rel, str(p), pe_trust))
    cat_path = pkg_dir / cat_name
    build_signed_cat_v2(entries, hwids, str(cat_path), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_checked([
        "osslsigncode", "verify",
        "-CAfile", str(CA_CRT),
        "-catalog", str(cat_path),
        "-in", str(pkg_dir / verify_bin),
    ])
    print(f"  [CAT v2 OK] {cat_path.name} ({len(entries)} files verified)")


def main() -> None:
    print("=== [1/2] Patching qcbattminiclass8480.sys (STATUS_PENDING 0x103 NT_SUCCESS fix) ===")
    batt_dir = STAGE4 / "qcbattminiclass8480"
    patch_pe_fail_closed(
        batt_dir / "qcbattminiclass8480.sys",
        [
            (0x1DFA0, bytes.fromhex("37050034"), bytes.fromhex("3705f836"), "tbz w23, #0x1f"),
            (0x1DFC4, bytes.fromhex("17040034"), bytes.fromhex("1704f836"), "tbz w23, #0x1f"),
        ],
        "NP05J SM8750 qcbattminiclass8480.sys v685.13804.10.3 (WMI STATUS_PENDING Fix)",
    )
    update_inf_driver_ver(batt_dir / "qcbattminiclass8480.inf", "12/17/2026,685.13804.10.3")
    rebuild_pkg_cat(
        batt_dir,
        "qcbattminiclass8480.cat",
        ["ACPI\\QCOM0F84"],
        "qcbattminiclass8480.sys",
    )

    print("\n=== [2/2] Patching qcSensors8480.dll (Sensor.cpp:281 msg_id 768/1022 INFO level) ===")
    sens_dir = STAGE4 / "qcSensors8480_WHQL"
    patch_pe_fail_closed(
        sens_dir / "qcSensors8480.dll",
        [
            (0x107C7C, bytes.fromhex("1f090071"), bytes.fromhex("1f110071"), "cmp w8, #4"),
            (0x107CB8, bytes.fromhex("28008052"), bytes.fromhex("08008052"), "mov w8, #0"),
            (0x107D48, bytes.fromhex("44008052"), bytes.fromhex("84008052"), "mov w4, #4"),
        ],
        "NP05J SM8750 qcSensors8480.dll v685.13804.10.7 (Zero-Error SensorPD 768/1022)",
    )
    update_inf_driver_ver(sens_dir / "qcSensors8480.inf", "12/17/2026,00685.13804.00010.00007")
    rebuild_pkg_cat(
        sens_dir,
        "qcSensors8480.cat",
        ["ACPI\\QCOM1047", "ACPI\\QCOM0693", "ACPI\\QCOM0FEC", "ACPI\\QCOM1048"],
        "qcSensors8480.dll",
    )
    print("\n[ALL DONE] WPP Zero-Error patches verified & catalog-signed!")


if __name__ == "__main__":
    main()
