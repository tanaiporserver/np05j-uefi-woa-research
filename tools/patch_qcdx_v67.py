#!/usr/bin/env python3
"""
patch_qcdx_v67.py — Surgical pilot upgrade of qcdxkm8480.sys (v32.0.181.66 -> v32.0.181.67)
completing SM8750 Iris VPU35 (vpu35_4v.mbn / vfw-3.5:rel0022) VedHfiSysInitV2 & VedStartEngine:

Root Cause Proven via Sequential Boot ETL (scratch/vpu66_seq_decoded.txt):
  - On v32.0.181.66, [P9h] (skip HFI_BUFFER_FW_CACHE_LOG_REGION) and [P9i]
    (SM8750 6-codec HFI_PROP_CODEC_CAPS fallback) BOTH succeeded cleanly
    (VideoDecoderProfileCount jumped from 2 -> 10 with all 6 codecs returning
    CreateVideoDecoder = S_OK).
  - The ONLY remaining timeout in VedHfiSysInitV2 was HFI_PROP_IMAGE_VERSION
    (0x03000001): nSysPropQueryCnt stayed 0x00000001 for 391 ms, leaving
    bEngineSysInitDone = 0 and causing VedInitVideoCore to mark the core
    unrecoverable.
  - Fix [P9j] (3 insns in VedHfiSysInitV2):
      1. 0x1407d6aac: `bl #0x1407d7ea0` (VedHfiPropImgVer) -> `mov w0, #0`
      2. 0x1407d6ab0: `mov w21, #1` (nSysPropQueryCnt=1)   -> `mov w21, #0`
      3. 0x1407d7230: `and w8, w26, #4`                    -> `mov w8, #4`
         (so bEngineSysInitDone becomes 1 as soon as BOTH HFI_CMD_INIT bit 0
         and HFI_PROP_CODEC_CAPS bit 1 complete cleanly!).
  - Fix [P9k] (1 insn in VedStartEngine):
      4. 0x1407bbd38: `bl #0x1407ec950` (VedUpdateVenusImgVersSmem) -> `mov w0, #0`
         (telemetry-only SMEM string write for image version).
  - Never modifies Stage 1-5 production staging tree (out/np05j_driver_staging/).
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
SRC_V66 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v66"
DST_V67 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v67"
DELTA_ZIP = ROOT / "scratch" / "qcdx_v67_delta.zip"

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


def enc_bl(pc: int, target: int) -> int:
    delta = target - pc
    assert (delta & 3) == 0 and -(1 << 27) <= delta < (1 << 27)
    return 0x94000000 | ((delta >> 2) & 0x03FFFFFF)


PATCHES = [
    # (VA, expected_word, new_word, label)
    (0x1407D6AAC, enc_bl(0x1407D6AAC, 0x1407D7EA0), 0x52800000, "[P9j-1] Skip VedHfiPropImgVer (mov w0, #0)"),
    (0x1407D6AB0, 0x52800035,                       0x52800015, "[P9j-2] nSysPropQueryCnt = 0 (mov w21, #0)"),
    (0x1407D7230, 0x121E0348,                       0x52800088, "[P9j-3] Treat ImgVer bit2 satisfied (mov w8, #4)"),
    (0x1407BBD38, enc_bl(0x1407BBD38, 0x1407EC950), 0x52800000, "[P9k]   Skip VedUpdateVenusImgVersSmem (mov w0, #0)"),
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
    assert SRC_V66.is_dir(), f"Missing {SRC_V66}"
    if DST_V67.exists():
        shutil.rmtree(DST_V67)
    shutil.copytree(SRC_V66, DST_V67)

    kmd_p = DST_V67 / "qcdxkm8480.sys"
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

    print(f"[PASS] Zero-Overlap Guard: {len(PATCHES)} sites x (DVRT={len(prot['dvrt_ranges'])}, RELOC={len(prot['reloc_ranges'])}, IAT={len(prot['iat_ranges'])})")

    bump_pe_version(raw, 0x00B50042, 0x00B50043)
    pe.close()

    pe2 = pefile.PE(data=bytes(raw), fast_load=False)
    chk = pe2.generate_checksum()
    pe2.OPTIONAL_HEADER.CheckSum = chk
    lc = pe2.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
    out_unsigned = bytearray(pe2.write())
    pe2.close()

    sign_pe_with_np05j_ca(bytes(out_unsigned), kmd_p, "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.67 (Iris VPU35 SysInitV2 Complete)")
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(kmd_p)])
    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    vv = pe_v.VS_FIXEDFILEINFO[0]
    assert (vv.FileVersionMS, vv.FileVersionLS) == (0x00200000, 0x00B50043)
    pe_v.close()
    sha = hashlib.sha256(kmd_p.read_bytes()).hexdigest()[:16].upper()
    print(f"[PASS] qcdxkm8480.sys v32.0.181.67 signed & DVRT-verified! CheckSum={hex(chk)} SHA256={sha}")

    inf_p = DST_V67 / "qcdx8480.inf"
    txt, enc = read_inf_raw(inf_p)
    txt = bump_driver_ver(txt, "32.0.181.67", date_str="12/18/2026")
    assert "QCDX_MftRegistration, QCDX_AcpiConfig_ma_107" in txt
    assert "12/18/2026,32.0.181.67" in txt
    write_inf_raw(inf_p, txt, enc)

    hwids = extract_inf_hwids(txt)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V67.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    cat_p = DST_V67 / "qcdx8480.cat"
    build_signed_cat_v2(entries, hwids, str(cat_p), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(DST_V67 / pe_name)])
    print(f"[CAT OK] qcdx8480_v67/qcdx8480.cat ({len(entries)} entries, DriverVer=12/18/2026,32.0.181.67)")

    if DELTA_ZIP.exists():
        DELTA_ZIP.unlink()
    with zipfile.ZipFile(DELTA_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(DST_V67 / fn, fn)
    print(f"[ZIP OK] {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
