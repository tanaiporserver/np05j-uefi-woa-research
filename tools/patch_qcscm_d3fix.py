#!/usr/bin/env python3
"""
patch_qcscm_d3fix.py — Surgical 1-instruction fix for qcscm8480.sys D3Final Restart deadlock
discovered via Ghidra 12.2 decompilation (scratch/rea_out/qcscm8480/functions/0x14003ef10.c).

Root Cause (Observed in Ghidra 12.2):
  In `SCMEvtDeviceD0Exit` (0x14003ef10), when `TargetState == WdfPowerDeviceD3Final (4)`
  (Windows Restart / Shutdown), `qcscm8480.sys` synchronously calls:
    - `FUN_1400052a8` -> `KeWaitForSingleObject(thread, INFINITE)`
    - `FUN_1400063c8` / `FUN_1400067a8` -> `TreeSendIrp (0x140010880)` -> `IOCTL 0x568004`
      to `QcTrEE8480` (`ACPI\\QCOM103E`), whose power-managed WDF queue is ALREADY stopped
      in D3Final because TREE depends on SCM0!
  This deadlocks forever in D3Final AFTER Event 13 and AFTER display power-off, causing the
  exact black-screen Restart hang requiring a 10-second power-button hold!

Fix:
  - 0x14003F070: `b.ne #0x14003f2b8` (0x54001241) -> `b #0x14003f2b8` (0x14000092)
    Skip D3Final synchronous TreeSendIrp / thread-join teardown on Shutdown/Restart.
"""
from __future__ import annotations

import hashlib
import shutil
import struct
import sys
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
SRC_DIR = ROOT / "out" / "iris_vpu35_pilot" / "qcscm8480"
DST_DIR = ROOT / "out" / "iris_vpu35_pilot" / "qcscm8480_d3fix"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
from adapt_gpu_work_np05j import (  # noqa: E402
    parse_pe_protected_ranges,
    ranges_overlap,
    sign_pe_with_np05j_ca,
    strip_pe_signature,
)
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

PATCH_VA = 0x14003F070
EXP_WORD = 0x54001241  # b.ne #0x14003f2b8
NEW_WORD = 0x14000092  # b #0x14003f2b8


def main() -> None:
    assert SRC_DIR.is_dir(), f"Missing {SRC_DIR}"
    if DST_DIR.exists():
        shutil.rmtree(DST_DIR)
    shutil.copytree(SRC_DIR, DST_DIR)

    sys_p = DST_DIR / "qcscm8480.sys"
    raw = bytearray(strip_pe_signature(sys_p))
    pe = pefile.PE(data=bytes(raw), fast_load=False)
    ib = pe.OPTIONAL_HEADER.ImageBase
    prot = parse_pe_protected_ranges(pe, bytes(raw))
    rva = PATCH_VA - ib
    off = pe.get_offset_from_rva(rva)
    cur_w = struct.unpack_from("<I", raw, off)[0]
    assert cur_w == EXP_WORD, f"Mismatch at 0x{PATCH_VA:x}: got 0x{cur_w:08x}, exp 0x{EXP_WORD:08x}"
    for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
        for b0, b1, desc in prot[k]:
            assert not ranges_overlap(rva, rva + 4, b0, b1), f"OVERLAP vs {k} {desc}"

    struct.pack_into("<I", raw, off, NEW_WORD)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    i_old = next(md.disasm(struct.pack("<I", cur_w), PATCH_VA))
    i_new = next(md.disasm(struct.pack("<I", NEW_WORD), PATCH_VA))
    print(f"  [PATCH] 0x{PATCH_VA:x} SCMEvtDeviceD0Exit(D3Final): {i_old.mnemonic} {i_old.op_str} -> {i_new.mnemonic} {i_new.op_str}")
    print(f"[PASS] Zero-Overlap Guard: 1 site x (DVRT={len(prot['dvrt_ranges'])}, RELOC={len(prot['reloc_ranges'])}, IAT={len(prot['iat_ranges'])})")
    pe.close()

    pe2 = pefile.PE(data=bytes(raw), fast_load=False)
    chk = pe2.generate_checksum()
    pe2.OPTIONAL_HEADER.CheckSum = chk
    out_unsigned = bytearray(pe2.write())
    pe2.close()

    sign_pe_with_np05j_ca(
        bytes(out_unsigned),
        sys_p,
        "NP05J SM8750 EL1 qcscm8480.sys v685.13804.30.2 (Fix D3Final TreeSendIrp Restart Deadlock)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(sys_p)])
    sha = hashlib.sha256(sys_p.read_bytes()).hexdigest()[:16].upper()
    print(f"[PASS] qcscm8480.sys signed! CheckSum={hex(chk)} SHA256={sha}")

    inf_p = DST_DIR / "qcscm8480.inf"
    txt, enc = read_inf_raw(inf_p)
    txt = bump_driver_ver(txt, "685.13804.30.2", date_str="12/18/2026")
    assert "12/18/2026,685.13804.30.2" in txt
    write_inf_raw(inf_p, txt, enc)

    hwids = extract_inf_hwids(txt)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    cat_p = DST_DIR / "qcscm8480.cat"
    build_signed_cat_v2(entries, hwids, str(cat_p), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(sys_p)])
    print(f"[CAT OK] qcscm8480_d3fix/qcscm8480.cat ({len(entries)} entries, DriverVer=12/18/2026,685.13804.30.2)")


if __name__ == "__main__":
    main()
