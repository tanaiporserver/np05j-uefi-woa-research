#!/usr/bin/env python3
"""
patch_qcdx_v77.py — Surgical pilot upgrade of qcdxkm8480.sys (v32.0.181.76 -> v32.0.181.77):
  * [P9y] 4KB-align Iris VPU35 SFR buffer (`0xDF0600C0` -> `0xDF061000`) in `VedInitVideoCore`:
          Ghidra Xtensa decompilation of SM8750 `vpu35_4v.mbn` (`init_sfr` @ VA `0x04abb3..0x04abd8`)
          proved that `vpu35_4v.mbn` reads `CPU_CS +0x5C (HFI_SFR_ADDR)` and masks `& 0xFFFFF000`,
          turning `0xDF0600C0` into `0xDF060000` (inside DBGQ tail, where `*0xDF060000 == 0`),
          causing both `'Init SFR msg, NOT an error\\n'` and `'Err_Fatal - <file>:<line>:...'`
          to be silently dropped.
          Moving SFR by `+0xF40` (`0xDF0600C0 -> 0xDF061000`, 100% inside the 8KB SFR+MMAP slot
          with zero overlap against DBGQ `0xDF0400C0..0xDF0600BF`, SyncBuffer `0xDF0620C0`, or
          CacheLog `0xDF0630C0`) enables full Xtensa SFR diagnostics on SM8750 VPU35!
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
SRC_V76 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v76"
DST_V77 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v77"
DELTA_ZIP = ROOT / "scratch" / "qcdx_v77_delta.zip"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
from adapt_gpu_work_np05j import (  # noqa: E402
    enc_b,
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

CAVE_VA = 0x1407E9DB0  # Inside skipped VedCheckAndEnablePowerPlaneV2 error path (after 0x1407e9da4: b 0x1407eab1c)

PATCHES = [
    (
        0x1407DC494,
        0xF900CEB9,  # str x25, [x21, #0x198]
        enc_b(0x1407DC494, CAVE_VA),
        "[P9y-0] Jump to 4KB-aligned SFR cave (0xDF0600C0 -> 0xDF061000)",
    ),
    (
        CAVE_VA + 0x0,
        0x18006CF4,  # ldr w20, #0x1407eab4c (dead skipped path)
        0x913D0339,  # add x25, x25, #0xf40  (VA: 0xDF0600C0 -> 0xDF061000)
        "[P9y-1] Cave: add x25, x25, #0xf40",
    ),
    (
        CAVE_VA + 0x4,
        0x2A1403E2,  # mov w2, w20 (dead skipped path)
        0x113D016B,  # add w11, w11, #0xf40  (IOVA: 0xDF0600C0 -> 0xDF061000)
        "[P9y-2] Cave: add w11, w11, #0xf40",
    ),
    (
        CAVE_VA + 0x8,
        0x5280E667,  # mov w7, #0x733 (dead skipped path)
        0xF900CEB9,  # str x25, [x21, #0x198] (original instruction)
        "[P9y-3] Cave: str x25, [x21, #0x198]",
    ),
    (
        CAVE_VA + 0xC,
        0x5280E646,  # mov w6, #0x732 (dead skipped path)
        enc_b(CAVE_VA + 0xC, 0x1407DC498),
        "[P9y-4] Cave: b #0x1407dc498",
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
    assert SRC_V76.is_dir(), f"Missing {SRC_V76}"
    if DST_V77.exists():
        shutil.rmtree(DST_V77)
    shutil.copytree(SRC_V76, DST_V77)

    kmd_p = DST_V77 / "qcdxkm8480.sys"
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

    bump_pe_version(raw, 0x00B5004C, 0x00B5004D)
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
        "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.77 (4KB-aligned Iris VPU35 SFR 0xDF061000)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(kmd_p)])
    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    vv = pe_v.VS_FIXEDFILEINFO[0]
    assert (vv.FileVersionMS, vv.FileVersionLS) == (0x00200000, 0x00B5004D)
    pe_v.close()
    sha = hashlib.sha256(kmd_p.read_bytes()).hexdigest()[:16].upper()
    print(f"[PASS] qcdxkm8480.sys v32.0.181.77 signed & DVRT-verified! CheckSum={hex(chk)} SHA256={sha}")

    inf_p = DST_V77 / "qcdx8480.inf"
    txt, enc = read_inf_raw(inf_p)
    txt = bump_driver_ver(txt, "32.0.181.77", date_str="12/18/2026")
    assert "QCDX_MftRegistration, QCDX_AcpiConfig_ma_107" in txt
    assert "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO, PreventPowerCollapse, %REG_DWORD%, 1" in txt
    assert "12/18/2026,32.0.181.77" in txt
    write_inf_raw(inf_p, txt, enc)

    hwids = extract_inf_hwids(txt)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V77.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    cat_p = DST_V77 / "qcdx8480.cat"
    build_signed_cat_v2(entries, hwids, str(cat_p), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(DST_V77 / pe_name)])
    print(f"[CAT OK] qcdx8480_v77/qcdx8480.cat ({len(entries)} entries, DriverVer=12/18/2026,32.0.181.77)")

    if DELTA_ZIP.exists():
        DELTA_ZIP.unlink()
    with zipfile.ZipFile(DELTA_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(DST_V77 / fn, fn)
    print(f"[ZIP OK] {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
