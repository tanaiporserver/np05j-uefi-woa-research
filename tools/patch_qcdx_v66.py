#!/usr/bin/env python3
"""
patch_qcdx_v66.py — Surgical pilot upgrade of qcdxkm8480.sys (v32.0.181.65 -> v32.0.181.66)
for SM8750 Iris VPU35 (vpu35_4v.mbn / vfw-3.5:rel0022) HFI v2 System Init compatibility:

Root Causes Proven via Live Boot ETL (scratch/vpu65_pep6115_boot_decoded.txt) +
ARM64 Disassembly + Binary Diff of SC8480XP vfw-3.6 vs SM8750 vfw-3.5:
  1. [P9h] VedHfiSysInitV2 (VA 0x1407d67a4) sends SC8480XP-v3.6-only
     HFI_BUFFER_FW_CACHE_LOG_REGION (HFI_CMD_BUFFER 0x01000009, index=0x12, size=0x40000).
     SM8750 vpu35_4v.mbn (vfw-3.5) does not implement type 0x12 in HFI_CMD_BUFFER,
     causing subsequent HFI_PROP_IMAGE_VERSION (0x03000001) to stall/time out.
     Fix: replace `bl #0x14080bc10` with `mov w0, #0` (preserving all live registers
     x22-x25 and ExFreePoolWithTag(x21)).
  2. [P9i] VedProcessHfiPropCapsResp (VA 0x1407d32d0 -> fothk cave 0x1402c8f20..0x1402c8ff8):
     SM8750 vpu35_4v.mbn does not implement SC8480XP-v3.6-only HFI_PROP_CODEC_CAPS
     (0x06000001) and replies with packet.flags = 0x2 (UNSUPPORTED/INFO).
     Fix: on packet.flags == 2, iterate Qualcomm's own VedParseBaseCapabilitesV2
     (0x1407d4100) over the 6-entry SM8750 Iris VPU35 hfi_codec_caps table
     (H.264 Dec/Enc, HEVC Dec/Enc, VP9 Dec, AV1 Dec) matching vfw-3.6 literals at
     0x1901e8..0x1901fc, then jump straight into VedProcessHfiPropCapsResp's native
     post-loop at 0x1407d362c (0x1407d49b8 + 0x1407ec1f0 + memcpy 0x178 + return 0).
  3. Restore QCDX_MftRegistration in pilot qcdx8480.inf (32.0.181.66) on
     QCDX_Inst_Base_8480_ma_107.NT for Media Foundation HW decode/encode MFTs.
  4. Never modifies Stage 1-5 production staging tree (out/np05j_driver_staging/).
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
SRC_V65 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v65"
DST_V66 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v66"
DELTA_ZIP = ROOT / "scratch" / "qcdx_v66_delta.zip"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
from adapt_gpu_work_np05j import (  # noqa: E402
    enc_b,
    enc_bcond,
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

CAVE_VA = 0x1402C8F20
TABLE_VA = 0x1402C8F68
TABLE_END = TABLE_VA + 6 * 24  # 0x1402C8FF8 <= 0x1402C9000


def enc_bl(pc: int, target: int) -> int:
    delta = target - pc
    assert (delta & 3) == 0 and -(1 << 27) <= delta < (1 << 27), f"BL out of range: {hex(delta)}"
    return 0x94000000 | ((delta >> 2) & 0x03FFFFFF)


def enc_adr(pc: int, target: int, rd: int) -> int:
    delta = target - pc
    assert -(1 << 20) <= delta < (1 << 20), f"ADR out of range: {hex(delta)}"
    immlo = delta & 0x3
    immhi = (delta >> 2) & 0x7FFFF
    return (immlo << 29) | (0x10 << 24) | (immhi << 5) | (rd & 0x1F)


def enc_tbz(pc: int, target: int, rt: int, bit: int) -> int:
    delta = target - pc
    assert (delta & 3) == 0 and -(1 << 15) <= delta < (1 << 15), f"TBZ out of range: {hex(delta)}"
    b5 = (bit >> 5) & 1
    b40 = bit & 0x1F
    imm14 = (delta >> 2) & 0x3FFF
    return (b5 << 31) | (0x36 << 24) | (b40 << 19) | (imm14 << 5) | (rt & 0x1F)


def build_cave_bytes() -> bytes:
    code_words = [
        0x7100085F,                                    # 0x1402c8f20: cmp  w2, #2
        enc_bcond(0x1402C8F24, 0x1402C8F30, 0),        # 0x1402c8f24: b.eq 0x1402c8f30
        0x52802327,                                    # 0x1402c8f28: mov  w7, #0x119
        enc_b(0x1402C8F2C, 0x1407D32D4),               # 0x1402c8f2c: b    0x1407d32d4
        enc_adr(0x1402C8F30, TABLE_VA, 25),            # 0x1402c8f30: adr  x25, #0x1402c8f68
        0x528000DC,                                    # 0x1402c8f34: mov  w28, #6
        0x52800013,                                    # 0x1402c8f38: mov  w19, #0
        0xAA1903E1,                                    # 0x1402c8f3c: mov  x1, x25
        0xAA1803E0,                                    # 0x1402c8f40: mov  x0, x24
        enc_bl(0x1402C8F44, 0x1407D4100),              # 0x1402c8f44: bl   0x1407d4100 (VedParseBaseCapabilitesV2)
        enc_tbz(0x1402C8F48, 0x1402C8F50, 0, 31),      # 0x1402c8f48: tbz  w0, #31, 0x1402c8f50
        enc_b(0x1402C8F4C, 0x1407D3718),               # 0x1402c8f4c: b    0x1407d3718 (parse error path)
        0x11000673,                                    # 0x1402c8f50: add  w19, w19, #1
        0x91006339,                                    # 0x1402c8f54: add  x25, x25, #0x18
        0x6B1C027F,                                    # 0x1402c8f58: cmp  w19, w28
        enc_bcond(0x1402C8F5C, 0x1402C8F3C, 3),        # 0x1402c8f5c: b.lo 0x1402c8f3c
        0x52800013,                                    # 0x1402c8f60: mov  w19, #0
        enc_b(0x1402C8F64, 0x1407D362C),               # 0x1402c8f64: b    0x1407d362c (post-loop!)
    ]
    assert CAVE_VA + len(code_words) * 4 == TABLE_VA

    # 6 x struct hfi_codec_caps (24 bytes each) matching SM8750 Iris VPU35 & vfw-3.6 literals:
    # (eCodecType, nColorFormat, nMaxMinWidth, nMaxMinHeight, nMaxMBsPerFrame, nMaxMBsPerSecond)
    #   1=H264 Dec, 2=H264 Enc, 3=HEVC Dec, 4=HEVC Enc, 5=VP9 Dec, 7=AV1 Dec
    #   nColorFormat: bits 1..4 -> NV12 + NV12_UBWC + TP10 + P010 (0x06 for H264, 0x1E for 10-bit codecs)
    #   7680x4320..96x96 = 0x1E000060 / 0x10E00060, 129600 MBs/frame (0x1FA40), 3888000 MBs/s (0x3B5380)
    #   4096x2160..96x96 = 0x10000060 / 0x08700060, 34560 MBs/frame (0x8700), 2073600 MBs/s (0x1FA400)
    caps_entries = [
        (1, 0x00000006, 0x1E000060, 0x10E00060, 0x0001FA40, 0x003B5380),  # H.264 Dec
        (2, 0x00000006, 0x10000060, 0x08700060, 0x00008700, 0x001FA400),  # H.264 Enc
        (3, 0x0000001E, 0x1E000060, 0x10E00060, 0x0001FA40, 0x003B5380),  # HEVC Dec (8+10-bit)
        (4, 0x0000001E, 0x1E000060, 0x10E00060, 0x0001FA40, 0x003B5380),  # HEVC Enc
        (5, 0x0000001E, 0x1E000060, 0x10E00060, 0x0001FA40, 0x003B5380),  # VP9 Dec (8+10-bit)
        (7, 0x0000001E, 0x1E000060, 0x10E00060, 0x0001FA40, 0x003B5380),  # AV1 Dec (8+10-bit)
    ]
    blob = bytearray()
    for w in code_words:
        blob.extend(struct.pack("<I", w))
    for entry in caps_entries:
        blob.extend(struct.pack("<6I", *entry))
    assert CAVE_VA + len(blob) == TABLE_END == 0x1402C8FF8
    return bytes(blob)


def bump_pe_version(data: bytearray, old_str: str, new_str: str, old_ls: int, new_ls: int) -> None:
    # Update VS_FIXEDFILEINFO FileVersionLS / ProductVersionLS
    sig = struct.pack("<I", 0xFEEF04BD)
    idx = data.find(sig)
    assert idx != -1, "VS_FIXEDFILEINFO not found"
    fms, fls, pms, pls = struct.unpack_from("<4I", data, idx + 8)
    assert fms == 0x00200000 and fls == old_ls, f"Unexpected FileVersion: {hex(fms)}:{hex(fls)}"
    struct.pack_into("<I", data, idx + 12, new_ls)
    if pls == old_ls:
        struct.pack_into("<I", data, idx + 20, new_ls)
    # Update UTF-16LE version strings in .rsrc if present (Qualcomm .rsrc keeps 32.0.181.0)
    old_u16 = old_str.encode("utf-16-le")
    new_u16 = new_str.encode("utf-16-le")
    cnt = data.count(old_u16)
    if cnt:
        data[:] = data.replace(old_u16, new_u16)
    # Update ASCII version string in .data if present
    old_asc = old_str.encode("ascii")
    new_asc = new_str.encode("ascii")
    asc_cnt = data.count(old_asc)
    if asc_cnt:
        data[:] = data.replace(old_asc, new_asc)
    print(f"  [VER] Bumped PE VS_FIXEDFILEINFO {hex(old_ls)} -> {hex(new_ls)} (u16={cnt}, asc={asc_cnt})")


def main() -> None:
    assert SRC_V65.is_dir(), f"Missing {SRC_V65}"
    if DST_V66.exists():
        shutil.rmtree(DST_V66)
    shutil.copytree(SRC_V65, DST_V66)

    kmd_p = DST_V66 / "qcdxkm8480.sys"
    raw = bytearray(strip_pe_signature(kmd_p))

    pe = pefile.PE(data=bytes(raw), fast_load=False)
    ib = pe.OPTIONAL_HEADER.ImageBase
    assert ib == 0x140000000
    prot = parse_pe_protected_ranges(pe, bytes(raw))
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def va_to_off(va: int) -> int:
        return pe.get_offset_from_rva(va - ib)

    def check_no_overlap(label: str, va: int, sz: int) -> None:
        rva = va - ib
        for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
            for b0, b1, desc in prot[k]:
                assert not ranges_overlap(rva, rva + sz, b0, b1), (
                    f"OVERLAP: {label} [{rva:#x}..{rva+sz:#x}) overlaps {k} {desc} [{b0:#x}..{b1:#x})"
                )

    # 1. Verify & apply [P9h] skip HFI_BUFFER_FW_CACHE_LOG_REGION (0x1407d67a4)
    p9h_va = 0x1407D67A4
    p9h_off = va_to_off(p9h_va)
    cur_p9h = struct.unpack_from("<I", raw, p9h_off)[0]
    exp_p9h = enc_bl(p9h_va, 0x14080BC10)
    assert cur_p9h == exp_p9h, f"[P9h] mismatch at {hex(p9h_va)}: got {hex(cur_p9h)}, exp {hex(exp_p9h)}"
    check_no_overlap("[P9h]", p9h_va, 4)
    struct.pack_into("<I", raw, p9h_off, 0x52800000)  # mov w0, #0

    # 2. Verify & apply [P9i] VedProcessHfiPropCapsResp fallback hook (0x1407d32d0 -> 0x1402c8f20)
    p9i_va = 0x1407D32D0
    p9i_off = va_to_off(p9i_va)
    cur_p9i = struct.unpack_from("<I", raw, p9i_off)[0]
    assert cur_p9i == 0x52802327, f"[P9i] mismatch at {hex(p9i_va)}: got {hex(cur_p9i)}"
    check_no_overlap("[P9i]", p9i_va, 4)
    struct.pack_into("<I", raw, p9i_off, enc_b(p9i_va, CAVE_VA))

    # 3. Verify fothk cave region 0x1402c8f20..0x1402c8ff8 is ALL ZERO and unprotected
    cave_blob = build_cave_bytes()
    cave_off = va_to_off(CAVE_VA)
    assert raw[cave_off : cave_off + len(cave_blob)] == bytes(len(cave_blob)), "fothk cave region not zero!"
    check_no_overlap("[P9i-cave]", CAVE_VA, len(cave_blob))
    raw[cave_off : cave_off + len(cave_blob)] = cave_blob
    print(f"[PASS] Zero-Overlap Guard: 3 regions x (DVRT={len(prot['dvrt_ranges'])}, RELOC={len(prot['reloc_ranges'])}, IAT={len(prot['iat_ranges'])})")

    # 4. Disassemble & verify every patched instruction + cave!
    print("=== Capstone Verification ===")
    for label, va, off, sz in [
        ("[P9h] VedHfiSysInitV2 skip CacheLog", p9h_va, p9h_off, 4),
        ("[P9i] VedProcessHfiPropCapsResp hook", p9i_va, p9i_off, 4),
        ("[P9i] fothk cave code", CAVE_VA, cave_off, TABLE_VA - CAVE_VA),
    ]:
        print(f"  {label}:")
        for ins in md.disasm(bytes(raw[off : off + sz]), va):
            print(f"    0x{ins.address:x}: {ins.mnemonic:8s} {ins.op_str}")

    # 5. Bump PE version 32.0.181.65 -> 32.0.181.66
    bump_pe_version(raw, "32.0.181.65", "32.0.181.66", 0x00B50041, 0x00B50042)
    pe.close()

    # 6. Recompute PE CheckSum, write unsigned, and sign with NP05J CA
    pe2 = pefile.PE(data=bytes(raw), fast_load=False)
    chk = pe2.generate_checksum()
    pe2.OPTIONAL_HEADER.CheckSum = chk
    lc = pe2.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
    out_unsigned = bytearray(pe2.write())
    pe2.close()

    sign_pe_with_np05j_ca(bytes(out_unsigned), kmd_p, "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.66 (Iris VPU35 HFI Caps+NoCacheLog)")

    # Verify signed PE
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(kmd_p)])
    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    vv = pe_v.VS_FIXEDFILEINFO[0]
    assert (vv.FileVersionMS, vv.FileVersionLS) == (0x00200000, 0x00B50042)
    pe_v.close()
    sha = hashlib.sha256(kmd_p.read_bytes()).hexdigest()[:16].upper()
    print(f"[PASS] qcdxkm8480.sys v32.0.181.66 signed & DVRT-verified! CheckSum={hex(chk)} SHA256={sha}")

    # 7. Update pilot qcdx8480.inf: DriverVer=12/18/2026,32.0.181.66 + restore QCDX_MftRegistration!
    inf_p = DST_V66 / "qcdx8480.inf"
    txt, enc = read_inf_raw(inf_p)
    txt = bump_driver_ver(txt, "32.0.181.66", date_str="12/18/2026")
    old_addreg = "QCDX_SoftwareDeviceSettings, QCDX_AcpiConfig_ma_107"
    new_addreg = "QCDX_SoftwareDeviceSettings, QCDX_MftRegistration, QCDX_AcpiConfig_ma_107"
    if old_addreg in txt:
        txt = txt.replace(old_addreg, new_addreg, 1)
    assert "QCDX_MftRegistration, QCDX_AcpiConfig_ma_107" in txt, "QCDX_MftRegistration not restored!"
    assert "12/18/2026,32.0.181.66" in txt
    write_inf_raw(inf_p, txt, enc)

    # 8. Rebuild & sign qcdx8480.cat (CatalogVersion 2.0) and verify all PEs
    hwids = extract_inf_hwids(txt)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V66.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    cat_p = DST_V66 / "qcdx8480.cat"
    build_signed_cat_v2(entries, hwids, str(cat_p), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(DST_V66 / pe_name)])
    print(f"[CAT OK] qcdx8480_v66/qcdx8480.cat ({len(entries)} entries, DriverVer=12/18/2026,32.0.181.66)")

    # 9. Build delta zip for fast MCP deployment
    if DELTA_ZIP.exists():
        DELTA_ZIP.unlink()
    with zipfile.ZipFile(DELTA_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(DST_V66 / fn, fn)
    print(f"[ZIP OK] {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
