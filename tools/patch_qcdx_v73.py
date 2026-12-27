#!/usr/bin/env python3
"""
patch_qcdx_v73.py — Surgical pilot upgrade of qcdxkm8480.sys (v32.0.181.72 -> v32.0.181.73)
fixing SM8750 Iris 3.5 WRAPPER_INTR_MASK (0x0AAB0010) upper-bit masking bug that silenced
VIDC_IRQ (IRQ 206) on SubmitCommand!

Root Cause Proven Live via v72 + qcpep8750 v6.11.8.0 Wrapper Telemetry:
  - Right after cold boot on v72, live MMIO readback proved:
      WRAPPER_INTR_STATUS (0x0AAB000C) = 0x00000004 (A2HCPU pending!)
      WRAPPER_INTR_MASK   (0x0AAB0010) = 0x00000077 (bit 2 masked, bit 3 unmasked)
  - On SubmitCommand (+0.602s), `0x140086734` wrote `0xFFFFFFF3` (upper bits 31..7 = 1!)
    to `0x0AAB0010`, and ZERO `VedISR` fired for 10 full seconds despite `INTR_STATUS=0x04`!
  - By contrast, on v70/v71 when `0x00000073` (upper bits 31..7 = 0, matching Linux
    `msm_vidc_iris35.c:151-157`) was written to `0x0AAB0010`, `VIDC_IRQ` fired IMMEDIATELY!

Fixes (3 instructions total):
  * [P9u-1] `0x140086734`: `mov w8, #-0xd` (0xFFFFFFF3) -> `mov w8, #0x73` (0x52800E68)
            (unmask A2HCPU bit 2 + A2HWD bit 3 WITHOUT setting upper mask bits 31..7!).
  * [P9u-2] `0x140086754`: `mov w1, #-5` (0x12800081) -> `mov w1, #0x73` (0x52800E61)
            (keep WPP log accurate: `Set Venus nIntrMask 0x00000073`).
  * [P9u-3] `0x140085C14`: `cmn w8, #0xd` (0x3100351F) -> `cmp w8, #0x73` (0x7101CD1F)
            (match shadow mask fast-path check to `0x73`).
"""
from __future__ import annotations

import hashlib
import shutil
import struct
import sys
import zipfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
SRC_V72 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v72"
DST_V73 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v73"
DELTA_ZIP = ROOT / "scratch" / "qcdx_v73_delta.zip"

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

PATCHES = [
    (
        0x140086734,
        0x12800188,  # mov w8, #-13 (0xFFFFFFF3)
        0x52800E68,  # mov w8, #0x73
        "[P9u-1] Write 0x00000073 (not 0xFFFFFFF3) to SM8750 WRAPPER_INTR_MASK (0x0AAB0010) on SubmitCommand",
    ),
    (
        0x140086754,
        0x12800081,  # mov w1, #-5
        0x52800E61,  # mov w1, #0x73
        "[P9u-2] Update WPP log operand for Set Venus nIntrMask to 0x73",
    ),
    (
        0x140085C14,
        0x3100351F,  # cmn w8, #13
        0x7101CD1F,  # cmp w8, #0x73
        "[P9u-3] Match nIntrMask fast-path check to 0x73",
    ),
]


def bump_pe_version(data: bytearray, old_ls: int, new_ls: int) -> None:
    sig = struct.pack("<I", 0xFEEF04BD)
    idx = data.find(sig)
    assert idx != -1
    fms, fls, pms, pls = struct.unpack_from("<4I", data, idx + 8)
    assert fms == 0x00200000 and fls == old_ls, f"Unexpected FileVersion: {hex(fms)}:{hex(fls)}"
    struct.pack_into("<I", data, idx + 12, new_ls)
    if pls == old_ls:
        struct.pack_into("<I", data, idx + 20, new_ls)
    print(f"  [VER] Bumped PE VS_FIXEDFILEINFO {hex(old_ls)} -> {hex(new_ls)}")


def main() -> None:
    assert SRC_V72.is_dir(), f"Missing {SRC_V72}"
    if DST_V73.exists():
        shutil.rmtree(DST_V73)
    shutil.copytree(SRC_V72, DST_V73)

    kmd_p = DST_V73 / "qcdxkm8480.sys"
    raw = bytearray(strip_pe_signature(kmd_p))
    pe = pefile.PE(data=bytes(raw), fast_load=False)
    ib = pe.OPTIONAL_HEADER.ImageBase
    assert ib == 0x140000000
    prot = parse_pe_protected_ranges(pe, bytes(raw))
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    for va, exp_w, new_w, label in PATCHES:
        rva = va - ib
        off = pe.get_offset_from_rva(rva)
        cur_w = struct.unpack_from("<I", raw, off)[0]
        assert cur_w == exp_w, f"{label} mismatch at {hex(va)}: got {hex(cur_w)}, exp {hex(exp_w)}"
        for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
            for b0, b1, desc in prot[k]:
                assert not ranges_overlap(rva, rva + 4, b0, b1), f"OVERLAP {label} vs {k} {desc}"
        struct.pack_into("<I", raw, off, new_w)
        i_old = next(md.disasm(struct.pack("<I", cur_w), va))
        i_new = next(md.disasm(struct.pack("<I", new_w), va))
        print(f"  [PATCH] 0x{va:x} {label}: {i_old.mnemonic} {i_old.op_str} -> {i_new.mnemonic} {i_new.op_str}")

    print(
        f"[PASS] Zero-Overlap Guard: {len(PATCHES)} sites x "
        f"(DVRT={len(prot['dvrt_ranges'])}, RELOC={len(prot['reloc_ranges'])}, IAT={len(prot['iat_ranges'])})"
    )

    bump_pe_version(raw, 0x00B50048, 0x00B50049)
    pe.close()

    pe2 = pefile.PE(data=bytes(raw), fast_load=False)
    chk = pe2.generate_checksum()
    pe2.OPTIONAL_HEADER.CheckSum = chk
    lc = pe2.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
    out_unsigned = bytearray(pe2.write())
    pe2.close()

    sign_pe_with_np05j_ca(
        bytes(out_unsigned),
        kmd_p,
        "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.73 (Iris VPU35 WRAPPER_INTR_MASK 0x73 Fix + Zero-Storm 0x77 + Keep-F0 + D3 Fix)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(kmd_p)])
    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    vv = pe_v.VS_FIXEDFILEINFO[0]
    assert (vv.FileVersionMS, vv.FileVersionLS) == (0x00200000, 0x00B50049)
    pe_v.close()
    sha = hashlib.sha256(kmd_p.read_bytes()).hexdigest()[:16].upper()
    print(f"[PASS] qcdxkm8480.sys v32.0.181.73 signed & DVRT-verified! CheckSum={hex(chk)} SHA256={sha}")

    inf_p = DST_V73 / "qcdx8480.inf"
    txt, enc = read_inf_raw(inf_p)
    txt = bump_driver_ver(txt, "32.0.181.73", date_str="12/18/2026")
    assert "QCDX_MftRegistration, QCDX_AcpiConfig_ma_107" in txt
    assert "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO, PreventPowerCollapse, %REG_DWORD%, 1" in txt
    assert "12/18/2026,32.0.181.73" in txt
    write_inf_raw(inf_p, txt, enc)

    hwids = extract_inf_hwids(txt)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V73.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    cat_p = DST_V73 / "qcdx8480.cat"
    build_signed_cat_v2(entries, hwids, str(cat_p), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(DST_V73 / pe_name)])
    print(f"[CAT OK] qcdx8480_v73/qcdx8480.cat ({len(entries)} entries, DriverVer=12/18/2026,32.0.181.73)")

    if DELTA_ZIP.exists():
        DELTA_ZIP.unlink()
    with zipfile.ZipFile(DELTA_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(DST_V73 / fn, fn)
    print(f"[ZIP OK] {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
