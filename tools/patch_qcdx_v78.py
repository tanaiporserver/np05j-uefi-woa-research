#!/usr/bin/env python3
"""
patch_qcdx_v78.py — Surgical pilot upgrade of qcdxkm8480.sys (v32.0.181.77 -> v32.0.181.78):
  ROOT CAUSE PROVEN VIA LIVE 4KB-ALIGNED SFR (0xDF061000) + XTENSA DISASSEMBLY OF vpu35_4v.mbn:
    SFR = "QC_IMAGE_VERSION_STRING=vfw-3.5:rel0022-482bf22174dcab9e30355183db8ae7b0ea2be2dc
           Err_Fatal - venus_c2_parsing.c:1257:a6a6a:1"
    In `vpu35_4v.mbn` `VenusHostDriver_ParseC2SysPacket` (VA 0x0a6a3d..0x0a6a6a):
      SC8480XP-v3.6-only `HFI_PROP_CODEC_CAPS (0x06000001)` hits `default:`
      ("HostDriver: This system command is not yet supported") -> replies flags=2 ->
      IMMEDIATELY calls `assert_loop(0, 1257, "venus_c2_parsing.c")`, emitting
      `0x05000003 (HFI_SYS_ERROR_FATAL)`, setting `CPU_CS_CTRL_STATUS = 0x3`, and halting
      Xtensa forever in `0x04af58: j 0x04af58` BEFORE any decode session can ever run!

  FIX [P9z] (fail-closed, Zero-Overlap Guard + DVRT 12:0x30B0):
    1. 0x1407D6424 (VedHfiSysInitV2): `bl #0x1407d87b8` (VedHfiPropCodecCaps) -> `mov w0, #0`
       Never send unsupported `0x06000001` over CMDQ to SM8750 `vpu35_4v.mbn`.
    2. 0x1407D32BC (VedProcessHfiPropCapsResp): `cmp w2, #1` -> `b #0x1402c8f30`
       Unconditionally populate the verified 6-codec SM8750 Iris VPU35 capabilities table.
    3. 0x1407D6F58 -> cave 0x1407E9DC0..0x1407E9DDC (inside skipped VedCheckAndEnablePowerPlaneV2):
       Immediately after `VedProcessHfiCmdInitResp` succeeds, invoke
       `VedProcessHfiPropCapsResp(pEngine, pMsgHeader)` locally and set `w26 |= 3` so
       `VedInitVideoCore` completes with all 6 codecs AND Xtensa remains 100% alive (`CTRL_STATUS=0x1`,
       `SFR="Init SFR msg, NOT an error\\n"`, zero `0x05000003`)!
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
SRC_V77 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v77"
DST_V78 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v78"
DELTA_ZIP = ROOT / "scratch" / "qcdx_v78_delta.zip"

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


def enc_bl(pc: int, target: int) -> int:
    delta = target - pc
    assert (delta & 3) == 0 and -(1 << 27) <= delta < (1 << 27), f"BL out of range: {hex(delta)}"
    return 0x94000000 | ((delta >> 2) & 0x03FFFFFF)


def enc_tbz(pc: int, target: int, rt: int, bit: int) -> int:
    delta = target - pc
    assert (delta & 3) == 0 and -(1 << 15) <= delta < (1 << 15), f"TBZ out of range: {hex(delta)}"
    b5 = (bit >> 5) & 1
    b40 = bit & 0x1F
    imm14 = (delta >> 2) & 0x3FFF
    return (b5 << 31) | (0x36 << 24) | (b40 << 19) | (imm14 << 5) | (rt & 0x1F)


CAVE_VA = 0x1407E9DC0  # Right after P9y SFR cave (0x1407e9db0..0x1407e9dbc) in skipped PowerPlaneV2 error path

PATCHES = [
    (
        0x1407D6424,
        0x940008E5,  # bl #0x1407d87b8 (VedHfiPropCodecCaps)
        0x52800000,  # mov w0, #0
        "[P9z-1] Skip sending unsupported 0x06000001 (HFI_PROP_CODEC_CAPS) to vpu35_4v.mbn",
    ),
    (
        0x1407D32BC,
        0x7100045F,  # cmp w2, #1
        enc_b(0x1407D32BC, 0x1402C8F30),
        "[P9z-2] VedProcessHfiPropCapsResp: unconditionally populate 6-codec SM8750 table",
    ),
    (
        0x1407D6F58,
        0x3200035A,  # orr w26, w26, #1
        enc_b(0x1407D6F58, CAVE_VA),
        "[P9z-3] Jump to local SM8750 caps synthesis cave after VedProcessHfiCmdInitResp",
    ),
    (
        CAVE_VA + 0x00,
        0x5280E625,  # mov w5, #0x731
        0x3200035A,  # orr w26, w26, #1
        "[P9z-4] Cave: orr w26, w26, #1",
    ),
    (
        CAVE_VA + 0x04,
        0x5280E604,  # mov w4, #0x730
        enc_tbz(CAVE_VA + 0x04, CAVE_VA + 0x0C, 0, 31),  # tbz w0, #31, cave+0x0c
        "[P9z-5] Cave: tbz w0, #31, +8 (run local caps on Init success)",
    ),
    (
        CAVE_VA + 0x08,
        0x5280E5E3,  # mov w3, #0x72f
        enc_b(CAVE_VA + 0x08, 0x1407D6F5C),  # error path
        "[P9z-6] Cave: b #0x1407d6f5c (Init error path)",
    ),
    (
        CAVE_VA + 0x0C,
        0xD2800001,  # mov x1, #0
        0xF9401BE0,  # ldr x0, [sp, #0x30] (pEngine)
        "[P9z-7] Cave: ldr x0, [sp, #0x30]",
    ),
    (
        CAVE_VA + 0x10,
        0x52842CE0,  # mov w0, #0x2167
        0xF94017E1,  # ldr x1, [sp, #0x28] (pMsgHeader)
        "[P9z-8] Cave: ldr x1, [sp, #0x28]",
    ),
    (
        CAVE_VA + 0x14,
        0x97E0A253,  # bl #0x140012720
        enc_bl(CAVE_VA + 0x14, 0x1407D3200),  # bl VedProcessHfiPropCapsResp
        "[P9z-9] Cave: bl #0x1407d3200 (VedProcessHfiPropCapsResp)",
    ),
    (
        CAVE_VA + 0x18,
        0x90000A08,  # adrp x8, #0x140929000
        0x321F035A,  # orr w26, w26, #2
        "[P9z-10] Cave: orr w26, w26, #2",
    ),
    (
        CAVE_VA + 0x1C,
        0x91290100,  # add x0, x8, #0xa40
        enc_b(CAVE_VA + 0x1C, 0x1407D6F5C),  # return to VedHfiSysInitV2
        "[P9z-11] Cave: b #0x1407d6f5c",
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
    assert SRC_V77.is_dir(), f"Missing {SRC_V77}"
    if DST_V78.exists():
        shutil.rmtree(DST_V78)
    shutil.copytree(SRC_V77, DST_V78)

    kmd_p = DST_V78 / "qcdxkm8480.sys"
    raw = bytearray(strip_pe_signature(kmd_p))
    pe = pefile.PE(data=bytes(raw), fast_load=False)
    ib = pe.OPTIONAL_HEADER.ImageBase
    assert ib == 0x140000000
    prot = parse_pe_protected_ranges(pe, bytes(raw))
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    # Verify our cave encodings match exact native instructions in the binary
    assert struct.unpack_from("<I", raw, pe.get_offset_from_rva(0x1407D703C - ib))[0] == 0x321F035A
    assert struct.unpack_from("<I", raw, pe.get_offset_from_rva(0x1407D7034 - ib))[0] == 0xF9401BE0
    assert struct.unpack_from("<I", raw, pe.get_offset_from_rva(0x1407D6F3C - ib))[0] == 0xF94017E1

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

    bump_pe_version(raw, 0x00B5004D, 0x00B5004E)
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
        "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.78 (Skip unsupported 0x06000001 HFI_PROP_CODEC_CAPS -> zero venus_c2_parsing.c:1257 assert!)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(kmd_p)])
    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    vv = pe_v.VS_FIXEDFILEINFO[0]
    assert (vv.FileVersionMS, vv.FileVersionLS) == (0x00200000, 0x00B5004E)
    pe_v.close()
    sha = hashlib.sha256(kmd_p.read_bytes()).hexdigest()[:16].upper()
    print(f"[PASS] qcdxkm8480.sys v32.0.181.78 signed & DVRT-verified! CheckSum={hex(chk)} SHA256={sha}")

    inf_p = DST_V78 / "qcdx8480.inf"
    txt, enc = read_inf_raw(inf_p)
    txt = bump_driver_ver(txt, "32.0.181.78", date_str="12/18/2026")
    assert "QCDX_MftRegistration, QCDX_AcpiConfig_ma_107" in txt
    assert "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO, PreventPowerCollapse, %REG_DWORD%, 1" in txt
    assert "12/18/2026,32.0.181.78" in txt
    write_inf_raw(inf_p, txt, enc)

    hwids = extract_inf_hwids(txt)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V78.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    cat_p = DST_V78 / "qcdx8480.cat"
    build_signed_cat_v2(entries, hwids, str(cat_p), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(DST_V78 / pe_name)])
    print(f"[CAT OK] qcdx8480_v78/qcdx8480.cat ({len(entries)} entries, DriverVer=12/18/2026,32.0.181.78)")

    if DELTA_ZIP.exists():
        DELTA_ZIP.unlink()
    with zipfile.ZipFile(DELTA_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(DST_V78 / fn, fn)
    print(f"[ZIP OK] {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
