#!/usr/bin/env python3
"""
port_tier12_infs.py — Fail-Closed Tier 1B/1C INF Porter & Cat v2 Re-Signer for NP05J SM8750P:
  1. qcgpi8480.inf: Remove Glymur-only QUP\\0 (4172..4187) and QUP\\1..2 indices 12..15 (4220..4228),
     set NumGpii=12 for QUP\\1 (311..330) and QUP\\2 (620..631) preserving 1:1 GPII channel indexing.
  2. qcsecapp.inf: Remove XPU-forbidden TzDiagBasePtr=0x14680720 (verified clean skip @ 0x301bc..0x30258).
  3. qccdi8480.inf: Remove XPU-forbidden MiniDumpConfigRegAddr=0x1FD9000 (verified clean 0xDEADBEEF skip
     @ 0xbc3c..0xbce4) and SHAREDIMEM/TZ_LOG (0x14680000/0x14680720) IMEM regions.
  Rebuilds signed CatalogVersion 2.0 (.cat) and verifies every .cat and .sys via osslsigncode.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "tools" / "patchkit"))

from build_cat_v2 import build_signed_cat_v2  # noqa: E402
from patch_np05j_v2_fixes import (  # noqa: E402
    CA_CRT,
    LEAF_CRT,
    LEAF_KEY,
    bump_driver_ver,
    extract_inf_hwids,
    read_inf_raw,
    run_cmd,
    write_inf_raw,
)

DRIVER_DATE = "12/20/2026"
STG = ROOT / "out" / "np05j_driver_staging"


def resign_dir_cat(pkg_dir: Path, inf_name: str, cat_name: str, verify_pe: str) -> None:
    inf_path = pkg_dir / inf_name
    cat_path = pkg_dir / cat_name
    txt, _ = read_inf_raw(inf_path)
    hwids = extract_inf_hwids(txt)
    assert hwids, f"No HWIDs found in {inf_path}"
    entries = [
        (f.name, str(f), False)
        for f in sorted(pkg_dir.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    build_signed_cat_v2(entries, hwids, str(cat_path), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_path)])
    run_cmd(
        [
            "osslsigncode",
            "verify",
            "-CAfile",
            str(CA_CRT),
            "-catalog",
            str(cat_path),
            "-in",
            str(pkg_dir / verify_pe),
        ]
    )
    print(f"  [PASS] {cat_name} signed + verified against {verify_pe} ({len(entries)} files, {len(hwids)} HWIDs)")


def port_qcgpi8480() -> None:
    pkg_dir = STG / "Stage2_CoreBusGpioUsbCThermal" / "qcgpi8480_WHQL"
    inf_path = pkg_dir / "qcgpi8480.inf"
    txt, enc = read_inf_raw(inf_path)
    nl = "\r\n" if "\r\n" in txt else "\n"

    new_hw_block = nl.join(
        [
            "[Hardware_Registry_Base_8480]",
            "; NP05J SM8750P QUPv3 GPI DMA (vendor_boot_1.dts qcom,gpi-dma@a00000 & @800000)",
            "; Glymur-only QUP\\0 (4172..4187) and indices 12..15 (4220..4228) removed.",
            "; Indices 0..11 preserved 1:1 with hardware GPII channels; DSDT exposes only HLOS GPII 1..4.",
            'HKR,QUP\\1,"NumGpii",%REG_DWORD%, 12',
            'HKR,Interrupt\\1,"0",%REG_DWORD%, 311',
            'HKR,Interrupt\\1,"1",%REG_DWORD%, 312',
            'HKR,Interrupt\\1,"2",%REG_DWORD%, 313',
            'HKR,Interrupt\\1,"3",%REG_DWORD%, 314',
            'HKR,Interrupt\\1,"4",%REG_DWORD%, 315',
            'HKR,Interrupt\\1,"5",%REG_DWORD%, 316',
            'HKR,Interrupt\\1,"6",%REG_DWORD%, 325',
            'HKR,Interrupt\\1,"7",%REG_DWORD%, 326',
            'HKR,Interrupt\\1,"8",%REG_DWORD%, 327',
            'HKR,Interrupt\\1,"9",%REG_DWORD%, 328',
            'HKR,Interrupt\\1,"10",%REG_DWORD%, 329',
            'HKR,Interrupt\\1,"11",%REG_DWORD%, 330',
            "",
            'HKR,QUP\\2,"NumGpii",%REG_DWORD%, 12',
            'HKR,Interrupt\\2,"0",%REG_DWORD%, 620',
            'HKR,Interrupt\\2,"1",%REG_DWORD%, 621',
            'HKR,Interrupt\\2,"2",%REG_DWORD%, 622',
            'HKR,Interrupt\\2,"3",%REG_DWORD%, 623',
            'HKR,Interrupt\\2,"4",%REG_DWORD%, 624',
            'HKR,Interrupt\\2,"5",%REG_DWORD%, 625',
            'HKR,Interrupt\\2,"6",%REG_DWORD%, 626',
            'HKR,Interrupt\\2,"7",%REG_DWORD%, 627',
            'HKR,Interrupt\\2,"8",%REG_DWORD%, 628',
            'HKR,Interrupt\\2,"9",%REG_DWORD%, 629',
            'HKR,Interrupt\\2,"10",%REG_DWORD%, 630',
            'HKR,Interrupt\\2,"11",%REG_DWORD%, 631',
            "",
        ]
    )

    pat = re.compile(r"\[Hardware_Registry_Base_8480\].*?(?=\[Drivers_Dir\])", re.S)
    assert pat.search(txt), "Could not find [Hardware_Registry_Base_8480] in qcgpi8480.inf"
    txt_new = pat.sub(lambda _: new_hw_block + nl, txt, count=1)
    active = "\n".join(l for l in txt_new.splitlines() if not l.lstrip().startswith(";"))
    assert "4172" not in active and "4220" not in active and "4225" not in active
    txt_new = bump_driver_ver(txt_new, "00685.13804.00040.00001", date_str=DRIVER_DATE)
    write_inf_raw(inf_path, txt_new, enc)
    print("[1/3] Ported qcgpi8480.inf (SM8750P QUP1/QUP2 NumGpii=12, 0 Glymur 41xx/42xx IRQs)")
    resign_dir_cat(pkg_dir, "qcgpi8480.inf", "qcgpi8480.cat", "qcgpi8480.sys")


def sanitize_qcsecapp() -> None:
    pkg_dir = STG / "Stage6_ExperimentalEl1PilNpuEvaScm" / "qcsecapp_WHQL"
    inf_path = pkg_dir / "qcsecapp.inf"
    txt, enc = read_inf_raw(inf_path)
    nl = "\r\n" if "\r\n" in txt else "\n"

    lines = txt.splitlines()
    out_lines = []
    removed = 0
    has_enable_sec_logs = False
    for line in lines:
        if "TzDiagBasePtr" in line and not line.lstrip().startswith(";"):
            out_lines.append("; [NP05J EL1 XPU-SAFE] Disable SecureLogs/TzDiag IMEM read (0x14680720 via UEFI TZDIAG_DESCRIPTOR -> WHEA 0x124 @ +0x563c)")
            out_lines.append('HKR,Parameters,"EnableSecureLogs",%REG_DWORD%,0')
            removed += 1
            has_enable_sec_logs = True
        else:
            if "EnableSecureLogs" in line and not line.lstrip().startswith(";"):
                has_enable_sec_logs = True
            out_lines.append(line)
    assert removed >= 1 or has_enable_sec_logs, "TzDiagBasePtr/EnableSecureLogs not found in qcsecapp.inf!"
    txt_new = nl.join(out_lines) + nl
    active = "\n".join(l for l in txt_new.splitlines() if not l.lstrip().startswith(";"))
    assert "0x14680720" not in active and 'EnableSecureLogs",%REG_DWORD%,0' in active
    txt_new = bump_driver_ver(txt_new, "00685.13804.00030.00003", date_str=DRIVER_DATE)
    write_inf_raw(inf_path, txt_new, enc)
    print(f"[2/3] Sanitized qcsecapp.inf (EnableSecureLogs=0, removed {removed} TzDiagBasePtr line)")
    resign_dir_cat(pkg_dir, "qcsecapp.inf", "qcsecapp.cat", "qcsecapp.sys")


def sanitize_qccdi8480() -> None:
    pkg_dir = STG / "Stage2_CoreBusGpioUsbCThermal" / "qccdi8480_WHQL"
    inf_path = pkg_dir / "qccdi8480.inf"
    txt, enc = read_inf_raw(inf_path)
    nl = "\r\n" if "\r\n" in txt else "\n"

    bad_tokens = (
        "MiniDumpConfigRegAddr",
        "MiniDumpConfigRegValue",
        "MEMRUNS\\SHAREDIMEM",
        "MEMRUNS\\TZ_LOG",
    )
    lines = txt.splitlines()
    out_lines = []
    removed = 0
    for line in lines:
        stripped = line.lstrip()
        if not stripped.startswith(";") and any(tok in line for tok in bad_tokens):
            out_lines.append(f"; [NP05J EL1 XPU-SAFE REMOVED] {stripped}")
            removed += 1
        else:
            out_lines.append(line)
    assert removed >= 1 or "NP05J EL1 XPU-SAFE REMOVED" in txt, "No XPU-unsafe lines found in qccdi8480.inf!"
    txt_new = nl.join(out_lines) + nl
    active_lines = "\n".join(l for l in txt_new.splitlines() if not l.lstrip().startswith(";"))
    for forbidden in ("0x1FD9000", "0x14680000", "0x14680720", "SHAREDIMEM", "TZ_LOG"):
        assert forbidden not in active_lines, f"Forbidden token {forbidden} still active in qccdi8480.inf!"
    txt_new = bump_driver_ver(txt_new, "00685.13804.00010.00003", date_str=DRIVER_DATE)
    write_inf_raw(inf_path, txt_new, enc)
    print(f"[3/3] Sanitized qccdi8480.inf (removed {removed} TCSR/IMEM lines)")
    resign_dir_cat(pkg_dir, "qccdi8480.inf", "qccdi8480.cat", "qccdi8480.sys")


def main() -> int:
    port_qcgpi8480()
    sanitize_qcsecapp()
    sanitize_qccdi8480()
    print("ALL 3 TIER 1B/1C INFS PORTED, SANITIZED, AND CAT-V2 VERIFIED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
