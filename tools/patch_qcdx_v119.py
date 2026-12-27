#!/usr/bin/env python3
"""
patch_qcdx_v119.py — Fail-Closed Production Path B KMD Builder for NP05J SM8750 (v32.0.181.119):
  - 100% of verified v118 (Iris VPU35 C2 HFIv2 + OLED/DRR + StandbyGuard GSIV 0x73 +
    DIRQL/fault-dump/deinit guards + 3nm DP PHY v2 [72/72 regs verified] + DPTX0 clk 0x8200 +
    HPD OUT 0x91 + Path B RevId=0xD600030A / [gpu+0x11c4]=0x44060000 / DDRInfo=0x2090 intact)
  - NEW v32.0.181.119 KMD P0/P1/P2 Production Fixes (Track A):
    1. [VM-P0-1] Decode-only [P9z-2] compaction (VA 0x1402c8f34 mov w28,#6->#4 +
       table FOff 0x2c7568..0x2c75f8 compacted to {1,3,5,7} with trailing 48B zeroed)
       — prevents guaranteed Video Encode TDR / BSOD 0x119.
    2. [KM-02 / VM-P0-3a] VA 0x140737304 (FOff 0x5e6f04): ldp w9,w8,[x19,#0x10] ->
       b #0x140737334 so UMDP+0x1B0/+0x1B4 never ORs fake AV1E bits (0x80/0x1c0)
       when DisableVideo2=1.
    3. [KM-03] PAGE:0x8ad3d0 (FOff 0x75cfd0): BltLib FamilyId literal 0x0070D600 ->
       0x0070D501 (Adreno 830v2).
    4. [KM-10] GetDDRStats (PAGE:0x71b128/0x71b15c/0x71b168): ubfx x9,x8,#0xe,#5 ->
       ubfx x9,x8,#0xd,#6 and lsl x8,x8,#1 -> nop, restoring non-zero 4-ch LPDDR5X peak
       DDR bandwidth (74,400 MB/s) in UMDRIVERPRIVATE+0x38C while keeping DDRInfo=0x2090
       at 0x6f1e58 100% untouched for BltLib 4-ch UBWC macro-tiling!
    5. [vpu_c2_xlat.c v119]: VM-P1-2 (10-bit P010 linear OPB stride 2B/px + 512B align),
       VM-P1-3 (MAX_MDL_ENTRIES 256->1024 + LRU eviction + telemetry), VM-P1-4 (8 MiB
       staging ring + 64-slot active DMA overlap guard released on HFI_BUFFER_BITSTREAM),
       VM-P2-1 (Fence/Pend/PendingRaw FIFOs widened 16->64), VM-P2-2 (non-aliased 8-session
       SPS/PPS config staging via CB#13 ring + 8x256B SyncBuffer fallback).
    6. [KM-05] Stripped qcdxkmext8480_CRD.bin (ENGS 2,979B [2400x1504] + PMCL 57,983B
       [8 COMPONENTs] = 61,038 B; all 9 SC8480XP G0MD..GPMD foreign display sections stripped).
  - Outputs strictly under /home/antigravity/np05j-woa/scratch/qcdx_v119_work/kmd_stage/
    (NEVER modifies v117, v118, Stage5_GpuAdreno830Full, DSDT.asl, UEFI images, or extracted/).
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
SRC_V78_SYS = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v78" / "qcdxkm8480.sys"
SRC_CRD_BIN = ROOT / "extracted" / "gpu_work_32_0_181_34" / "qcdxext_crd8480" / "qcdxkmext8480_CRD.bin"
SRC_CRD_SHA256 = "e1304dbc0a863c36eb896bdf914501016e793a21894cd6379f26c5db30685641"
XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat"
STAGE_DIR = ROOT / "scratch" / "qcdx_v119_work" / "kmd_stage"
BUILD_DIR = STAGE_DIR / "xlat_build"
OUT_SYS = STAGE_DIR / "qcdxkm8480.sys"
OUT_CRD = STAGE_DIR / "qcdxkmext8480_CRD.bin"
AUDIT_JSON = STAGE_DIR / "v119_kmd_preflight_audit.json"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
sys.path.insert(0, "/home/antigravity/.gemini/config/plugins/np05j-woa-re-kit/mcp_server")
import np05j_re_mcp as re_mcp  # noqa: E402
from adapt_gpu_work_np05j import (  # noqa: E402
    enc_b,
    parse_pe_protected_ranges,
    ranges_overlap,
    sign_pe_with_np05j_ca,
    strip_pe_signature,
)
from patch_np05j_v2_fixes import CA_CRT, run_cmd  # noqa: E402
from patch_qcdx_v100 import (  # noqa: E402
    ARM64_BLR_X15,
    ARM64_NOP,
    DEAD_FOTHK_EXPECTED,
    IMAGE_BASE,
    P9Z_OLD_EXPECTED,
    PACIBSP,
    RVA_XLAT_BASE,
    VA_CRT_SLOT,
    VA_DEAD_FOTHK_STUB,
    VA_ORIG_READ,
    VA_ORIG_WRITE,
    VA_P9Z_CAVE,
    VA_P9Z_OLD_BASE,
    VA_P9Z_SLACK_END,
    VA_TRY_READ,
    VA_TRY_WRITE,
    VA_VCM_MAP_CALL,
    VA_VCM_UNMAP_CALL,
    VA_XLAT_BASE,
    VER_LS_OLD,
    VER_MS_EXPECTED,
    XLAT_MAGIC_V2,
    XLAT_VERSION_V2,
    append_xlat_section_option_a,
    bump_pe_version,
    enc_bl,
    parse_fixed_file_info,
    sha256_file,
)
from patch_qcdx_v101 import (  # noqa: E402
    VA_CAVE_PANELCFG,
    VA_CAVE_PIXCLK,
    VA_CAVE_SEAMLESS,
    VA_CAVE_SETMODE,
    build_caves,
)
from patch_qcdx_v102 import verify_simulation_v102  # noqa: E402
from patch_qcdx_v111 import (  # noqa: E402
    ORIG_DISP_INTR_BL,
    VA_DISP_INTR_CALL,
    XLAT_MAX_SIZE_O2,
    verify_standby_guard_disasm,
)
from patch_qcdx_v118 import (  # noqa: E402
    DP3NM_ALL_SYMS,
    DP3NM_GFIDS_WHITELIST,
    DP3NM_HAL_HOOKS,
    DP_XLAT_FEATURES,
    DP_XLAT_MAGIC,
    DP_XLAT_VERSION,
    NEW_ACPI_HPD_IN_MASK,
    NEW_ACPI_HPD_OUT_CMP,
    NEW_ACPI_HPD_OUT_MASK,
    NEW_ACPI_HPD_OUT_SUB,
    NEW_DPTX0_LINK_DPIN_CLK,
    ORIG_ACPI_HPD_IN_MASK,
    ORIG_ACPI_HPD_OUT_CMP,
    ORIG_ACPI_HPD_OUT_MASK,
    ORIG_ACPI_HPD_OUT_SUB,
    ORIG_ACPI_MAP_W0,
    ORIG_DP_VER_GATE,
    ORIG_DPTX0_LINK_DPIN_CLK,
    ORIG_MDP_SET_HPD_IN_BL,
    ORIG_MDP_SET_HPD_OUT_BL,
    ORIG_VED_DEINIT_CORE_BL,
    ORIG_VED_PIL_UNLOAD_BL,
    ORIG_VIDLIB_INTR_BL,
    RVA_DP_PHY_RES,
    RVA_DPTX0_LINK_DPIN_CLK,
    VA_ACPI_HPD_IN_MASK,
    VA_ACPI_HPD_OUT_CMP,
    VA_ACPI_HPD_OUT_MASK,
    VA_ACPI_HPD_OUT_SUB,
    VA_ACPI_MAP_ENTRY,
    VA_DP_VER_GATE,
    VA_DP_XLAT_SLOT,
    VA_MDP_SET_HPD_IN_CALL,
    VA_MDP_SET_HPD_OUT_CALL,
    VA_ORIG_VED_DECODE,
    VA_VED_DECODE_INTR,
    VA_VED_DEINIT_CORE_CALL,
    VA_VED_PIL_UNLOAD_CALL,
    VA_VIDLIB_INTR_CALL,
    VED_FAULT_DUMP_CALLS,
    VED_INIT_CORE_CALLS,
    VED_PROC_INTR_CALLS,
    verify_dp_phy_v118_disasm,
)

DRIVER_VER_STR = "32.0.181.119"
VER_LS_NEW = 0x00B50077  # 181.119

# ============================================================================
# NEW v119 KMD P0/P1/P2 Patch Sites (Path B)
# ============================================================================
# 1. [VM-P0-1] Decode-only [P9z-2] compaction: stop H.264/HEVC HW encode TDR / BSOD 0x119
VA_VMP01_CNT   = IMAGE_BASE + 0x2C8F34
ORIG_VMP01_CNT = 0x528000DC  # mov w28, #6
NEW_VMP01_CNT  = 0x5280009C  # mov w28, #4

RVA_VMP01_TBL = 0x2C8F68
VMP01_ENTRY_SZ = 0x18
VMP01_ORIG_ENTRIES = (
    (0x1, 0x6,  0x1E000060, 0x10E00060, 0x1FA40, 0x3B5380),  # H.264 Decode (KEEP -> [0])
    (0x2, 0x6,  0x10000060, 0x08700060, 0x08700, 0x1FA400),  # H.264 Encode (DROP)
    (0x3, 0x1E, 0x1E000060, 0x10E00060, 0x1FA40, 0x3B5380),  # HEVC Decode  (KEEP -> [1])
    (0x4, 0x1E, 0x1E000060, 0x10E00060, 0x1FA40, 0x3B5380),  # HEVC Encode  (DROP)
    (0x5, 0x1E, 0x1E000060, 0x10E00060, 0x1FA40, 0x3B5380),  # VP9 Decode   (KEEP -> [2])
    (0x7, 0x1E, 0x1E000060, 0x10E00060, 0x1FA40, 0x3B5380),  # AV1 Decode   (KEEP -> [3])
)
VMP01_NEW_ENTRIES = (
    VMP01_ORIG_ENTRIES[0],  # codec 1: H.264 Dec
    VMP01_ORIG_ENTRIES[2],  # codec 3: HEVC Dec
    VMP01_ORIG_ENTRIES[4],  # codec 5: VP9 Dec
    VMP01_ORIG_ENTRIES[5],  # codec 7: AV1 Dec
    (0, 0, 0, 0, 0, 0),     # zero-padded slot 4
    (0, 0, 0, 0, 0, 0),     # zero-padded slot 5
)

# 2. [KM-02 / VM-P0-3a] Skip false AV1E fallback ORs into UMDRIVERPRIVATE+0x1B0/+0x1B4 when DisableVideo2=1
VA_KM02_AV1E_SKIP   = IMAGE_BASE + 0x737304
ORIG_KM02_AV1E_SKIP = 0x29422269  # ldp w9, w8, [x19, #0x10]
NEW_KM02_AV1E_SKIP  = 0x1400000C  # b #0x140737334

# 3. [KM-03] KMD BltLib FN 0x8ACF20 FamilyId literal table: 0x0070D600 -> 0x0070D501 (Adreno 830v2)
RVA_KM03_BLTLIB_FAM  = 0x8AD3D0
ORIG_KM03_BLTLIB_FAM = 0x0070D600
NEW_KM03_BLTLIB_FAM  = 0x0070D501

# 4. [KM-10] GetDDRStats 4-ch LPDDR5X peak DDR BW fix (preserves DDRInfo=0x2090 @ 0x6F1E58 untouched!)
VA_KM10_UBFX_1   = IMAGE_BASE + 0x71B128
VA_KM10_UBFX_2   = IMAGE_BASE + 0x71B15C
ORIG_KM10_UBFX   = 0xD34E4909  # ubfx x9, x8, #0xe, #5
NEW_KM10_UBFX    = 0xD34D4909  # ubfx x9, x8, #0xd, #6  ((0x2090 >> 13) & 0x3F = 1; (0x4090 >> 13) = 2)
VA_KM10_LSL1     = IMAGE_BASE + 0x71B168
ORIG_KM10_LSL1   = 0xD37FF908  # lsl x8, x8, #1
NEW_KM10_LSL1    = ARM64_NOP   # nop (shift-by-1 folded into #0xe -> #0xd before truncation)

# Path B identity invariants (MUST remain 100% untouched!)
RVA_INV_DDRINFO = 0x6F1E58  # mov w8, #0x2090 (0x52841208)
RVA_INV_REVID   = 0x785164  # Path B RevId = 0xD600030A
RVA_INV_FAMID   = 0x785170  # FamilyId = 0x0070D501


def compile_and_audit_xlat_v119() -> tuple[bytes, dict[str, tuple[int, int]]]:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    obj_vpu = BUILD_DIR / "vpu_c2_xlat.o"
    obj_dp = BUILD_DIR / "dp_phy_3nm_xlat.o"
    elf = BUILD_DIR / "xlat_v119.elf"
    flat = BUILD_DIR / "xlat_v119.bin"

    base_cflags = [
        "clang",
        "--target=aarch64-none-elf",
        "-march=armv8.2-a+lse",
        "-mgeneral-regs-only",
        "-ffreestanding",
        "-ffixed-x18",
        "-fno-builtin",
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-fno-unwind-tables",
        "-fno-jump-tables",
        "-fno-plt",
        "-fno-pie",
        "-mno-outline-atomics",
        "-mcmodel=small",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wframe-larger-than=1024",
    ]
    subprocess.run(
        base_cflags
        + ["-DXLAT_ENABLE_HEVC=1", "-DXLAT_ENABLE_AV1=1", "-c", str(XLAT_DIR / "vpu_c2_xlat.c"), "-o", str(obj_vpu)],
        check=True,
    )
    subprocess.run(
        base_cflags + ["-c", str(XLAT_DIR / "dp_phy_3nm_xlat.c"), "-o", str(obj_dp)],
        check=True,
    )

    lld_cmd = [
        "ld.lld",
        "-T",
        str(XLAT_DIR / "vpu_dp_xlat_v112.ld"),
        "--gc-sections",
        "--no-dynamic-linker",
        "-static",
        "-u", "XlatOnWrite",
        "-u", "XlatOnRead",
        "-u", "XlatCallVcmMap",
        "-u", "XlatCallVcmUnmap",
        "-u", "XlatDecodeDisplayIntrGuard",
        "-u", "XlatVedPilUnload",
        "-u", "XlatVedInitVideoCore",
        "-u", "XlatVedProcessInterrupts",
        "-u", "XlatVidlibDecodeAndClearInterrupts",
        "-u", "XlatVedDecodeAndClearInterrupts",
        "-u", "XlatVedFaultDumpGuard",
        "-u", "XlatVedDeInitVideoCore",
    ]
    for s in DP3NM_ALL_SYMS:
        lld_cmd += ["-u", s]
    lld_cmd += [str(obj_vpu), str(obj_dp), "-o", str(elf)]
    subprocess.run(lld_cmd, check=True)
    subprocess.run(["llvm-objcopy", "-O", "binary", str(elf), str(flat)], check=True)

    rel_out = subprocess.check_output(["llvm-readelf", "-r", str(elf)], text=True)
    if "no relocations" not in rel_out.lower():
        raise RuntimeError(f"FAIL-CLOSED: relocations found in xlat_v119.elf!\n{rel_out}")

    nm_out = subprocess.check_output(["llvm-nm", "-S", "-n", str(elf)], text=True)
    syms: dict[str, tuple[int, int]] = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            syms[parts[3]] = (int(parts[0], 16), int(parts[1], 16))
        elif len(parts) >= 3:
            syms[parts[2]] = (int(parts[0], 16), 0)

    assert syms.get("XlatOnWrite", (None, 0))[0] == VA_XLAT_BASE
    for req in (
        "XlatOnRead",
        "XlatCallVcmMap",
        "XlatCallVcmUnmap",
        "XlatDecodeDisplayIntrGuard",
        "XlatVedPilUnload",
        "XlatVedInitVideoCore",
        "XlatVedProcessInterrupts",
        "XlatVidlibDecodeAndClearInterrupts",
        "XlatVedDecodeAndClearInterrupts",
        "XlatVedFaultDumpGuard",
        "XlatVedDeInitVideoCore",
        *DP3NM_ALL_SYMS,
    ):
        va, sz = syms.get(req, (None, 0))
        assert va is not None and va > VA_XLAT_BASE and sz > 0, f"Missing/invalid symbol {req}: {va}, {sz}"

    dis_out = subprocess.check_output(["llvm-objdump", "-d", str(elf)], text=True)
    x18_hits = []
    fp_hits = []
    for line in dis_out.splitlines():
        if "\t" not in line:
            continue
        asm = line.split("\t", 2)[-1]
        if re.search(r"\b[xw]18\b", asm):
            x18_hits.append(line)
        if re.search(r"\b[qvdsbh]([0-9]|[12][0-9]|3[01])\b", asm):
            fp_hits.append(line)
    if x18_hits:
        raise RuntimeError("FAIL-CLOSED: x18 KPCR register touched!\n" + "\n".join(x18_hits[:10]))
    if fp_hits:
        raise RuntimeError("FAIL-CLOSED: FP/SIMD register touched!\n" + "\n".join(fp_hits[:10]))

    blob = flat.read_bytes()
    assert 0 < len(blob) <= XLAT_MAX_SIZE_O2, (
        f"Combined .xlat blob {len(blob)} (0x{len(blob):x}) exceeds cap 0x{XLAT_MAX_SIZE_O2:x}"
    )
    print(
        f"  [BUILD] xlat_v119.bin (-O2) = {len(blob):,} bytes (0x{len(blob):x} <= 0x{XLAT_MAX_SIZE_O2:x}), "
        f"0 relocs, 0 x18, 0 FP/SIMD | VPU v119 + StandbyGuard + 10 DP3NM v2 symbols verified"
    )
    for s in DP3NM_ALL_SYMS:
        va, sz = syms[s]
        print(f"          {s:28s} @ 0x{va:09x} ({sz:4d} B)")
    return blob, syms


def build_stripped_crd_bin(src_path: Path, dst_path: Path) -> dict[str, object]:
    """[KM-05] Strip pristine 11-section SC8480XP qcdxkmext8480_CRD.bin -> ENGS + PMCL only."""
    raw = src_path.read_bytes()
    src_sha = hashlib.sha256(raw).hexdigest()
    assert src_sha == SRC_CRD_SHA256, f"Pristine CRD SHA256 mismatch: {src_sha} != {SRC_CRD_SHA256}"
    hdr_sz, magic, ver, num_sec, ent_sz = struct.unpack_from("<5I", raw, 0)
    assert (hdr_sz, magic, ver, num_sec, ent_sz) == (0x34, 0x80807070, 1, 11, 12), (
        f"Unexpected CRD header: {(hdr_sz, hex(magic), ver, num_sec, ent_sz)}"
    )
    orig_name32 = raw[20:hdr_sz]
    assert orig_name32.startswith(b"8480_CRD_EXT\x00")

    sections: dict[bytes, bytes] = {}
    removed_tags: list[str] = []
    for i in range(num_sec):
        tag, off, sz = struct.unpack_from("<4sII", raw, hdr_sz + i * ent_sz)
        assert off + sz <= len(raw)
        if tag in (b"ENGS", b"PMCL"):
            sections[tag] = raw[off : off + sz]
        else:
            removed_tags.append(tag.decode("ascii", errors="replace"))

    assert b"ENGS" in sections and b"PMCL" in sections
    engs = sections[b"ENGS"]
    pmcl = sections[b"PMCL"]
    assert len(engs) == 2979 and b"DISPLAYS\x00" in engs and struct.pack("<I", 2400) in engs and struct.pack("<I", 1504) in engs
    assert len(pmcl) == 57983 and pmcl.count(b"COMPONENT\x00") == 8
    assert removed_tags == ["G0MD", "G7MD", "G8MD", "G9MD", "GKMD", "GLMD", "GMMD", "GNMD", "GPMD"]

    new_num = 2
    new_hdr = struct.pack("<IIIII32s", hdr_sz, magic, ver, new_num, ent_sz, orig_name32)
    engs_off = hdr_sz + new_num * ent_sz  # 0x4C
    pmcl_off = engs_off + len(engs)       # 0xBEF
    new_tbl = struct.pack("<4sII", b"ENGS", engs_off, len(engs)) + struct.pack("<4sII", b"PMCL", pmcl_off, len(pmcl))
    out_blob = new_hdr + new_tbl + engs + pmcl
    assert len(out_blob) == 0x4C + 2979 + 57983 == 61038

    # Self-verify against exact KMD fn_530578 checks (0x140530bd0..0x140530c84)
    fsize = len(out_blob)
    vhdr, vmag, vver, vcnt, vent = struct.unpack_from("<5I", out_blob, 0)
    assert (vhdr, vmag, vver, vcnt, vent) == (0x34, 0x80807070, 1, 2, 12)
    assert vhdr + vcnt * vent <= fsize
    vtags = []
    for i in range(vcnt):
        t, o, s = struct.unpack_from("<4sII", out_blob, vhdr + i * vent)
        assert o < fsize and s <= fsize and (o + s) <= fsize
        assert out_blob[o : o + s] == sections[t]
        vtags.append(t.decode("ascii"))
    assert vtags == ["ENGS", "PMCL"]
    for bad in (b"G0MD", b"G7MD", b"G8MD", b"G9MD", b"GKMD", b"GLMD", b"GMMD", b"GNMD", b"GPMD"):
        assert bad not in out_blob[:0x60], f"Foreign tag {bad!r} still in header!"

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    dst_path.write_bytes(out_blob)
    out_sha = hashlib.sha256(out_blob).hexdigest()
    print(
        f"  [PASS] Stripped CRD bin -> {dst_path} ({fsize:,} B, SHA256={out_sha}) | "
        f"kept ENGS({len(engs)}B, 2400x1504)+PMCL({len(pmcl)}B, 8 COMPONENTs), removed {len(removed_tags)} SC8480XP G*MD sections"
    )
    return {
        "source_path": str(src_path),
        "source_size": len(raw),
        "source_sha256": src_sha,
        "output_path": str(dst_path),
        "output_size": fsize,
        "output_sha256": out_sha,
        "kept_sections": [
            {"tag": "ENGS", "offset": hex(engs_off), "size": len(engs), "sha256": hashlib.sha256(engs).hexdigest()},
            {"tag": "PMCL", "offset": hex(pmcl_off), "size": len(pmcl), "sha256": hashlib.sha256(pmcl).hexdigest()},
        ],
        "removed_sections": removed_tags,
    }


def verify_v119_kmd_patches_disasm(sys_path: Path) -> None:
    """Verify all new v119 P0/P1/P2 sites + Path B identity invariants in final signed PE."""
    pe_v = pefile.PE(str(sys_path), fast_load=False)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    try:
        # Checksum + version + DVRT + 13 sections
        assert pe_v.verify_checksum(), "Signed PE CheckSum verification failed!"
        assert pe_v.FILE_HEADER.NumberOfSections == 13
        assert pe_v.DOS_HEADER.e_lfanew == 0x80
        xlat_sec = pe_v.sections[12]
        assert xlat_sec.Name.rstrip(b"\x00") == b".xlat"
        assert xlat_sec.VirtualAddress == RVA_XLAT_BASE and xlat_sec.Characteristics == 0x68000020
        lc = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
        ffi = pe_v.VS_FIXEDFILEINFO[0]
        assert (ffi.FileVersionMS, ffi.FileVersionLS, ffi.ProductVersionLS) == (
            VER_MS_EXPECTED,
            VER_LS_NEW,
            VER_LS_NEW,
        )

        # 1. [VM-P0-1] mov w28, #4 + compacted decode-only table {1,3,5,7,0,0}
        fo_cnt = pe_v.get_offset_from_rva(VA_VMP01_CNT - IMAGE_BASE)
        ins_cnt = list(md.disasm(pe_v.__data__[fo_cnt : fo_cnt + 4], VA_VMP01_CNT))[0]
        assert ins_cnt.mnemonic == "mov" and ins_cnt.op_str == "w28, #4", f"Bad VM-P0-1 cnt: {ins_cnt.mnemonic} {ins_cnt.op_str}"
        fo_tbl = pe_v.get_offset_from_rva(RVA_VMP01_TBL)
        for i, exp_ent in enumerate(VMP01_NEW_ENTRIES):
            got = struct.unpack_from("<6I", pe_v.__data__, fo_tbl + i * VMP01_ENTRY_SZ)
            assert got == exp_ent, f"VM-P0-1 table[{i}] mismatch: {got} != {exp_ent}"

        # 2. [KM-02 / VM-P0-3a] b #0x140737334
        fo_av1 = pe_v.get_offset_from_rva(VA_KM02_AV1E_SKIP - IMAGE_BASE)
        ins_av1 = list(md.disasm(pe_v.__data__[fo_av1 : fo_av1 + 4], VA_KM02_AV1E_SKIP))[0]
        assert ins_av1.mnemonic == "b" and int(ins_av1.op_str.lstrip("#"), 16) == 0x140737334, (
            f"Bad KM-02 insn: {ins_av1.mnemonic} {ins_av1.op_str}"
        )

        # 3. [KM-03] BltLib FamilyId literal 0x0070D501
        fo_blt = pe_v.get_offset_from_rva(RVA_KM03_BLTLIB_FAM)
        blt_val = struct.unpack_from("<I", pe_v.__data__, fo_blt)[0]
        assert blt_val == NEW_KM03_BLTLIB_FAM, f"Bad KM-03 literal: 0x{blt_val:08x}"

        # 4. [KM-10] GetDDRStats ubfx #0xd, #6 (x2) + nop
        for va_u in (VA_KM10_UBFX_1, VA_KM10_UBFX_2):
            fo_u = pe_v.get_offset_from_rva(va_u - IMAGE_BASE)
            ins_u = list(md.disasm(pe_v.__data__[fo_u : fo_u + 4], va_u))[0]
            assert ins_u.mnemonic == "ubfx" and ins_u.op_str == "x9, x8, #0xd, #6", (
                f"Bad KM-10 ubfx @ 0x{va_u:x}: {ins_u.mnemonic} {ins_u.op_str}"
            )
        fo_lsl = pe_v.get_offset_from_rva(VA_KM10_LSL1 - IMAGE_BASE)
        ins_lsl = list(md.disasm(pe_v.__data__[fo_lsl : fo_lsl + 4], VA_KM10_LSL1))[0]
        assert ins_lsl.mnemonic == "nop", f"Bad KM-10 lsl->nop: {ins_lsl.mnemonic} {ins_lsl.op_str}"

        # 5. Path B identity invariants UNTOUCHED (32-bit literal pool & mov w8, #0x2090)
        fo_ddr = pe_v.get_offset_from_rva(RVA_INV_DDRINFO)
        assert struct.unpack_from("<I", pe_v.__data__, fo_ddr)[0] == 0x52841208, "DDRInfo 0x2090 at 0x6F1E58 altered!"
        fo_rev = pe_v.get_offset_from_rva(RVA_INV_REVID)
        fo_fam = pe_v.get_offset_from_rva(RVA_INV_FAMID)
        rev_val = struct.unpack_from("<I", pe_v.__data__, fo_rev)[0]
        fam_val = struct.unpack_from("<I", pe_v.__data__, fo_fam)[0]
        assert rev_val == 0xD600030A, f"Path B RevId @ 0x785164 altered: 0x{rev_val:08x}"
        assert fam_val == 0x0070D501, f"Path B FamilyId @ 0x785170 altered: 0x{fam_val:08x}"
        print(
            f"  [PASS] v119 KMD P0/P1/P2 + Path B invariants verified: "
            f"VM-P0-1 (w28=#4, {{1,3,5,7}}), KM-02 (b 0x140737334), KM-03 (0x0070D501), "
            f"KM-10 (2x ubfx #0xd,#6 + nop; DDRInfo=0x2090 untouched!), "
            f"Path B RevId=0x{rev_val:08X}, FamilyId=0x{fam_val:08X}"
        )
    finally:
        pe_v.close()


def main() -> int:
    if not SRC_V78_SYS.is_file():
        print(f"ERROR: source v78 KMD missing: {SRC_V78_SYS}", file=sys.stderr)
        return 1
    if not SRC_CRD_BIN.is_file():
        print(f"ERROR: pristine CRD bin missing: {SRC_CRD_BIN}", file=sys.stderr)
        return 1

    STAGE_DIR.mkdir(parents=True, exist_ok=True)

    print("[1/7] Compiling & auditing -O2 standalone ARM64 .xlat (VPU35 v119 + StandbyGuard + 3nm DP PHY v2)...")
    xlat_blob, syms = compile_and_audit_xlat_v119()
    va_on_write = syms["XlatOnWrite"][0]
    va_on_read = syms["XlatOnRead"][0]
    va_vcm_map = syms["XlatCallVcmMap"][0]
    va_vcm_unmap = syms["XlatCallVcmUnmap"][0]
    va_disp_guard, sz_disp_guard = syms["XlatDecodeDisplayIntrGuard"]
    va_pil_unload, sz_pil_unload = syms["XlatVedPilUnload"]
    va_init_core, sz_init_core = syms["XlatVedInitVideoCore"]
    va_proc_intr, sz_proc_intr = syms["XlatVedProcessInterrupts"]
    va_vidlib_intr, sz_vidlib_intr = syms["XlatVidlibDecodeAndClearInterrupts"]
    va_ved_dec_intr, sz_ved_dec_intr = syms["XlatVedDecodeAndClearInterrupts"]
    va_fault_dump, sz_fault_dump = syms["XlatVedFaultDumpGuard"]
    va_deinit_core, sz_deinit_core = syms["XlatVedDeInitVideoCore"]

    print(f"[2/7] Preparing pristine v78 KMD copy in {STAGE_DIR} (v117/v118/Stage5/extracted untouched)...")
    tmp_src = BUILD_DIR / "qcdxkm8480_v78_copy.sys"
    shutil.copy2(SRC_V78_SYS, tmp_src)

    buf = bytearray(strip_pe_signature(tmp_src))
    pe = pefile.PE(data=bytes(buf), fast_load=False)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    assert image_base == IMAGE_BASE
    prot = parse_pe_protected_ranges(pe, bytes(buf))
    cfg_rvas: set[int] = prot["cfg_rvas"]
    assert len(cfg_rvas) > 0
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    checked_ranges: list[tuple[int, int, str]] = []

    def dis1(va: int, word: int) -> str:
        insns = list(md.disasm(struct.pack("<I", word), va))
        return f"{insns[0].mnemonic} {insns[0].op_str}" if insns else f".word 0x{word:08x}"

    def check_zero_overlap(
        rva_start: int, rva_end: int, label: str, allow_exact_cfg_entry: bool = False
    ) -> None:
        for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
            for pr_start, pr_end, pr_name in prot[k]:
                if ranges_overlap(rva_start, rva_end, pr_start, pr_end):
                    raise RuntimeError(
                        f"OVERLAP GUARD: {label} [0x{rva_start:x}..0x{rva_end:x}) overlaps {k} {pr_name}"
                    )
        for cfg_rva in cfg_rvas:
            if ranges_overlap(rva_start, rva_end, cfg_rva, cfg_rva + 4):
                if allow_exact_cfg_entry and rva_start == cfg_rva and rva_end == cfg_rva + 4 and cfg_rva in DP3NM_GFIDS_WHITELIST:
                    continue
                raise RuntimeError(
                    f"GFIDS OVERLAP GUARD: {label} [0x{rva_start:x}..0x{rva_end:x}) hits GFIDS entry 0x{cfg_rva:x}"
                )
        checked_ranges.append((rva_start, rva_end, label))

    def patch_word(
        va: int, exp_w: int, new_w: int, desc: str, allow_exact_cfg_entry: bool = False
    ) -> None:
        rva = va - image_base
        check_zero_overlap(rva, rva + 4, desc, allow_exact_cfg_entry=allow_exact_cfg_entry)
        foff = pe.get_offset_from_rva(rva)
        assert foff is not None, f"RVA 0x{rva:x} unmapped ({desc})"
        cur_w = struct.unpack_from("<I", buf, foff)[0]
        if cur_w != exp_w:
            raise RuntimeError(
                f"FAIL-CLOSED MISMATCH at 0x{va:x} ({desc}): got 0x{cur_w:08x} ({dis1(va, cur_w)}), "
                f"expected 0x{exp_w:08x} ({dis1(va, exp_w)})"
            )
        struct.pack_into("<I", buf, foff, new_w)
        print(f"  0x{va:x} (foff 0x{foff:x}): {dis1(va, cur_w):34s} -> {dis1(va, new_w):34s} | {desc}")

    def patch_qword(va: int, exp_q: int, new_q: int, desc: str) -> None:
        rva = va - image_base
        check_zero_overlap(rva, rva + 8, desc)
        foff = pe.get_offset_from_rva(rva)
        assert foff is not None, f"RVA 0x{rva:x} unmapped ({desc})"
        cur_q = struct.unpack_from("<Q", buf, foff)[0]
        if cur_q != exp_q:
            raise RuntimeError(
                f"FAIL-CLOSED MISMATCH at 0x{va:x} ({desc}): got 0x{cur_q:016x}, expected 0x{exp_q:016x}"
            )
        struct.pack_into("<Q", buf, foff, new_q)
        print(f"  0x{va:x} (foff 0x{foff:x}): 0x{cur_q:016x} -> 0x{new_q:016x} | {desc}")

    # Verify section headers & bump DxKmdAto / .CRT VirtualSize (0x1C0) & .CRT RW permissions
    text_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"][0]
    dx_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b"DxKmdAto"][0]
    crt_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".CRT"][0]
    assert dx_sec.Misc_VirtualSize == 0x128 and dx_sec.SizeOfRawData == 0x200
    assert crt_sec.Misc_VirtualSize == 0x8 and crt_sec.SizeOfRawData == 0x200
    assert crt_sec.Characteristics == 0x48000040
    p9z_slack_rva = VA_P9Z_CAVE - image_base
    p9z_slack_end_rva = VA_P9Z_SLACK_END - image_base
    assert text_sec.VirtualAddress <= p9z_slack_rva and p9z_slack_end_rva <= (
        text_sec.VirtualAddress + text_sec.Misc_VirtualSize
    )
    struct.pack_into("<I", buf, dx_sec.get_file_offset() + 8, 0x1F0)
    struct.pack_into("<I", buf, crt_sec.get_file_offset() + 8, 0x1C0)
    struct.pack_into("<I", buf, crt_sec.get_file_offset() + 36, 0xC8000040)

    print("[3/7] Applying 100% of v118 base + NEW v119 Path B P0/P1/P2 KMD patches...")
    # 3a. VPU35 C2 HFIv2 + Display Standby Anti-Storm Guard hooks (verbatim from v117/v118)
    for va, exp_w, new_w, desc in (
        (VA_TRY_WRITE, PACIBSP, enc_b(VA_TRY_WRITE, va_on_write), f"[P12a] TryWrite -> b XlatOnWrite (0x{va_on_write:x})"),
        (VA_TRY_READ, PACIBSP, enc_b(VA_TRY_READ, va_on_read), f"[P12b] TryRead  -> b XlatOnRead  (0x{va_on_read:x})"),
        (VA_ORIG_WRITE + 0, 0x00000000, PACIBSP, "[P12c+0] OrigWriteTramp: pacibsp"),
        (VA_ORIG_WRITE + 4, 0x00000000, enc_b(VA_ORIG_WRITE + 4, VA_TRY_WRITE + 4), "[P12c+4] OrigWriteTramp: b TryWrite+4"),
        (VA_ORIG_READ + 0, 0x00000000, PACIBSP, "[P12d+0] OrigReadTramp: pacibsp"),
        (VA_ORIG_READ + 4, 0x00000000, enc_b(VA_ORIG_READ + 4, VA_TRY_READ + 4), "[P12d+4] OrigReadTramp: b TryRead+4"),
        (VA_VCM_MAP_CALL, ARM64_BLR_X15, enc_bl(VA_VCM_MAP_CALL, va_vcm_map), f"[P12e] VedMapMemRegion -> bl XlatCallVcmMap (0x{va_vcm_map:x})"),
        (VA_VCM_UNMAP_CALL, ARM64_BLR_X15, enc_bl(VA_VCM_UNMAP_CALL, va_vcm_unmap), f"[P12f] VedUnmapMemRegion -> bl XlatCallVcmUnmap (0x{va_vcm_unmap:x})"),
        (VA_DISP_INTR_CALL, ORIG_DISP_INTR_BL, enc_bl(VA_DISP_INTR_CALL, va_disp_guard), f"[FIX-MDSS-STANDBY-IRQ] DxKmDdiInterruptRoutine -> bl XlatDecodeDisplayIntrGuard (0x{va_disp_guard:x})"),
        (VA_VED_PIL_UNLOAD_CALL, ORIG_VED_PIL_UNLOAD_BL, enc_bl(VA_VED_PIL_UNLOAD_CALL, va_pil_unload), f"[FIX-VPU-PRE-PAS-SHUTDOWN] VedDeInitVideoCore -> bl XlatVedPilUnload (0x{va_pil_unload:x})"),
    ):
        patch_word(va, exp_w, new_w, desc)
    for va, exp_w, desc in VED_INIT_CORE_CALLS:
        patch_word(va, exp_w, enc_bl(va, va_init_core), f"{desc} (0x{va_init_core:x})")
    for va, exp_w, desc in VED_PROC_INTR_CALLS:
        patch_word(va, exp_w, enc_bl(va, va_proc_intr), f"{desc} (0x{va_proc_intr:x})")
    patch_word(
        VA_VIDLIB_INTR_CALL,
        ORIG_VIDLIB_INTR_BL,
        enc_bl(VA_VIDLIB_INTR_CALL, va_vidlib_intr),
        f"[FIX-VPU-DIRQL-ISR-1] DxKmDdiInterruptRoutine -> bl XlatVidlibDecodeAndClearInterrupts (0x{va_vidlib_intr:x})",
    )
    patch_word(
        VA_VED_DECODE_INTR,
        PACIBSP,
        enc_b(VA_VED_DECODE_INTR, va_ved_dec_intr),
        f"[FIX-VPU-DIRQL-ISR-2] VedDecodeAndClearInterrupts -> b XlatVedDecodeAndClearInterrupts (0x{va_ved_dec_intr:x})",
        allow_exact_cfg_entry=True,
    )
    patch_word(VA_ORIG_VED_DECODE + 0, 0x00000000, PACIBSP, "[FIX-VPU-DIRQL-TRAMP+0] OrigVedDecodeTramp: pacibsp")
    patch_word(
        VA_ORIG_VED_DECODE + 4,
        0x00000000,
        enc_b(VA_ORIG_VED_DECODE + 4, VA_VED_DECODE_INTR + 4),
        "[FIX-VPU-DIRQL-TRAMP+4] OrigVedDecodeTramp: b VedDecodeAndClearInterrupts+4",
    )
    for va, exp_w, desc in VED_FAULT_DUMP_CALLS:
        patch_word(va, exp_w, enc_bl(va, va_fault_dump), f"{desc} (0x{va_fault_dump:x})")
    patch_word(
        VA_VED_DEINIT_CORE_CALL,
        ORIG_VED_DEINIT_CORE_BL,
        enc_bl(VA_VED_DEINIT_CORE_CALL, va_deinit_core),
        f"[FIX-VPU-DEINIT-GUARD] VedPreResetEngine -> bl XlatVedDeInitVideoCore (0x{va_deinit_core:x})",
    )

    # 3b. XLAT_CRT_SLOT (.CRT+0x100, 64 B) + DP_XLAT_SLOT (.CRT+0x140, 128 B, v2 + FeatureFlags=0x0F)
    crt_rva = VA_CRT_SLOT - image_base
    check_zero_overlap(crt_rva, crt_rva + 64, "XLAT_CRT_SLOT")
    crt_foff = pe.get_offset_from_rva(crt_rva)
    assert crt_foff is not None and all(b == 0 for b in buf[crt_foff : crt_foff + 64])
    struct.pack_into("<IIQII", buf, crt_foff, XLAT_MAGIC_V2, XLAT_VERSION_V2, 0, 0, 0)

    dp_slot_rva = VA_DP_XLAT_SLOT - image_base
    check_zero_overlap(dp_slot_rva, dp_slot_rva + 128, "DP_XLAT_SLOT")
    dp_slot_foff = pe.get_offset_from_rva(dp_slot_rva)
    assert dp_slot_foff is not None and all(b == 0 for b in buf[dp_slot_foff : dp_slot_foff + 128])
    struct.pack_into("<II", buf, dp_slot_foff, DP_XLAT_MAGIC, DP_XLAT_VERSION)
    struct.pack_into("<I", buf, dp_slot_foff + 0x7C, DP_XLAT_FEATURES)

    # 3c. [P13] VP9 PERSIST 0x880000 -> 0x8E0000
    for va, exp_w, new_w, desc in (
        (0x14080B2F0, 0x52A0111B, 0x52A011DB, "[P13-1] VP9 PERSIST mov w27, #0x880000 -> #0x8e0000"),
        (0x14080B47C, 0x52A01101, 0x52A011C1, "[P13-2] VP9 PERSIST mov w1,  #0x880000 -> #0x8e0000"),
        (0x14080B4AC, 0x52A01104, 0x52A011C4, "[P13-3] VP9 PERSIST mov w4,  #0x880000 -> #0x8e0000"),
    ):
        patch_word(va, exp_w, new_w, desc)

    # 3d. [P14] HEVC PERSIST 0x3D100 -> 0xB5100
    patch_word(0x14080B6EC, 0x1140F529, 0x1142D529, "[P14] HEVC PERSIST #0x3d,lsl#12 -> #0xb5,lsl#12")

    # 3e. [FIX-KMD1..5]
    for va, exp_w, new_w, desc in (
        (0x1407DC540, 0x11400509, 0x11410509, "[FIX-KMD1-1] BUF_1B0 offset #1,lsl#12 -> #0x41,lsl#12"),
        (0x1407DC550, 0x91400508, 0x91410508, "[FIX-KMD1-2] BUF_1B0 offset #1,lsl#12 -> #0x41,lsl#12"),
    ):
        patch_word(va, exp_w, new_w, desc)

    check_zero_overlap(p9z_slack_rva, p9z_slack_end_rva, "[FIX-KMD2] reclaimed .text slack")
    p9z_slack_foff = pe.get_offset_from_rva(p9z_slack_rva)
    assert p9z_slack_foff is not None
    assert struct.unpack_from("<I", buf, p9z_slack_foff)[0] == 0x7100071F
    assert struct.unpack_from("<I", buf, p9z_slack_foff + (VA_P9Z_SLACK_END - VA_P9Z_CAVE) - 4)[0] == 0x17FB4A08
    p9z_new_insns = [
        0x3200035A,
        0x36F80040,
        enc_b(0x1402C7F48, 0x1407D6F5C),
        0xF9401BE0,
        0xF94017E1,
        enc_bl(0x1402C7F54, 0x1407D3200),
        0x37F80040,
        0x321F035A,
        enc_b(0x1402C7F60, 0x1407D6F5C),
    ]
    for i, w in enumerate(p9z_new_insns):
        struct.pack_into("<I", buf, p9z_slack_foff + i * 4, w)
    rem_start = len(p9z_new_insns) * 4
    rem_len = (VA_P9Z_SLACK_END - VA_P9Z_CAVE) - rem_start
    buf[p9z_slack_foff + rem_start : p9z_slack_foff + rem_start + rem_len] = b"\x00" * rem_len
    patch_word(0x1407D6F58, 0x14004B9A, enc_b(0x1407D6F58, VA_P9Z_CAVE), "[FIX-KMD2] Repoint [P9z] -> 0x1402c7f40")
    for i, exp_w in enumerate(P9Z_OLD_EXPECTED):
        patch_word(VA_P9Z_OLD_BASE + i * 4, exp_w, ARM64_NOP, f"[FIX-KMD2] NOP-clean old [P9z] word[{i}]")
    patch_word(0x140077498, ARM64_NOP, 0x35001228, "[FIX-KMD3] Restore VedPreResetEngine cbnz w8")
    patch_word(0x1402C8D58, 0x52800075, ARM64_NOP, "[FIX-KMD4-1] Clean dead mov w21,#3 -> nop")
    patch_word(0x1407D32D0, enc_b(0x1407D32D0, VA_DEAD_FOTHK_STUB), 0x52802327, "[FIX-KMD4-2] Restore mov w7,#0x119")
    patch_word(0x140073AA0, 0x36300088, ARM64_NOP, "[FIX-KMD5a] Vidlib_DecodeAndClearInterrupts(multi): tbz w8,#6 -> nop")
    patch_word(0x140071AB4, 0x36300088, ARM64_NOP, "[FIX-KMD5b] VedDecodeAndClearInterrupts(single/Node3): tbz w8,#6 -> nop")
    for i, exp_w in enumerate(DEAD_FOTHK_EXPECTED):
        patch_word(VA_DEAD_FOTHK_STUB + i * 4, exp_w, 0x00000000, f"[FIX-KMD4-3] Zero dead fothk word[{i}]")

    # 3f. 100% of v102 OLED / DRR / PixelClock / SeamlessFPS patches (preserving DSIAVRSupported=1 @ 0x2C86F0!)
    fo_avr = pe.get_offset_from_rva(0x2C86F0)
    assert struct.unpack_from("<I", buf, fo_avr)[0] == 0xB92372C8, "0x2C86F0 must stay DSIAVRSupported=1!"
    caves = build_caves()
    for va, exp_w, new_w, desc in (
        (image_base + 0x2C8790, 0xB92706C8, 0xB92706DF, "v102 P12a-2: LTMEnable=0"),
        (image_base + 0x2C87B0, 0xA8C17BFD, enc_b(0x2C87B0, VA_CAVE_PANELCFG), "v102 P12a-3: PanelCfg -> CABL/AB=0"),
        (image_base + 0x2C8968, 0x528004C8, enc_b(0x2C8968, VA_CAVE_PIXCLK), "v102 P12b: GetModeInfo -> exact PixelClock"),
        (image_base + 0x2C8B04, 0x53107C21, enc_b(0x2C8B04, VA_CAVE_SETMODE), "v102 P12c-1: SetMode -> sync DSIRefreshRate"),
        (image_base + 0x12A6BC, 0x54000201, enc_b(0x12A6BC, VA_CAVE_SEAMLESS), "v102 P12c-2: ds_commitDisplayLevel -> seamless FPS"),
    ):
        patch_word(va, exp_w, new_w, desc)

    for name in ("CAVE_PANELCFG", "CAVE_PIXCLK", "CAVE_SETMODE", "CAVE_SEAMLESS", "CAVE_DRR_ACT"):
        rva, blob = caves[name]
        check_zero_overlap(rva, rva + len(blob), f"v102 {name}")
        fo = pe.get_offset_from_rva(rva)
        assert bytes(buf[fo : fo + len(blob)]) == b"\x00" * len(blob), f"{name} slack not zero!"
    for name, (rva, blob) in caves.items():
        if name not in ("CAVE_PANELCFG", "CAVE_PIXCLK", "CAVE_SETMODE", "CAVE_SEAMLESS", "CAVE_DRR_ACT"):
            check_zero_overlap(rva, rva + len(blob), f"v102 {name}")
        fo = pe.get_offset_from_rva(rva)
        buf[fo : fo + len(blob)] = blob
        print(f"  [CAVE ] {name:14s} @ 0x{rva:06x} ({len(blob)} B)")

    # 3g. 100% of verified v118 SM8750 3nm DP PHY + DPTX0 Clock + Multi-Orientation + HPD OUT (0x91) patches
    check_zero_overlap(RVA_DP_PHY_RES, RVA_DP_PHY_RES + 8, "[DP-3NM-RES] DP PHY PA/Size")
    fo_res = pe.get_offset_from_rva(RVA_DP_PHY_RES)
    assert fo_res is not None
    cur_pa, cur_sz = struct.unpack_from("<II", buf, fo_res)
    if (cur_pa, cur_sz) != (0x00FD0000, 0x00020000):
        raise RuntimeError(f"FAIL-CLOSED MISMATCH at 0x57eaf8: (0x{cur_pa:08x}, 0x{cur_sz:08x})")
    struct.pack_into("<II", buf, fo_res, 0x088E8000, 0x00004000)
    print(f"  0x{image_base + RVA_DP_PHY_RES:x} (foff 0x{fo_res:x}): PA 0x00FD0000 sz 0x20000 -> PA 0x088E8000 sz 0x4000 | [DP-3NM-RES]")

    check_zero_overlap(RVA_DPTX0_LINK_DPIN_CLK, RVA_DPTX0_LINK_DPIN_CLK + 4, "[DP-3NM-CLK] DPTX0 link dpin clk 0x838C -> 0x8200")
    fo_clk = pe.get_offset_from_rva(RVA_DPTX0_LINK_DPIN_CLK)
    assert fo_clk is not None
    cur_clk = struct.unpack_from("<I", buf, fo_clk)[0]
    if cur_clk != ORIG_DPTX0_LINK_DPIN_CLK:
        raise RuntimeError(f"FAIL-CLOSED MISMATCH at 0x57c85c: 0x{cur_clk:08x} != 0x{ORIG_DPTX0_LINK_DPIN_CLK:08x}")
    struct.pack_into("<I", buf, fo_clk, NEW_DPTX0_LINK_DPIN_CLK)
    print(f"  0x{image_base + RVA_DPTX0_LINK_DPIN_CLK:x} (foff 0x{fo_clk:x}): 0x{cur_clk:08x} -> 0x{NEW_DPTX0_LINK_DPIN_CLK:08x} | [DP-3NM-CLK] DPTX0_LINK_DIV_CLK_SRC")

    patch_word(VA_DP_VER_GATE, ORIG_DP_VER_GATE, ARM64_NOP, "[DP-3NM-VER] HAL_DP_PhyFxnsInit b.hi -> nop (v1.5.1)")
    for rva, sym_name, desc in DP3NM_HAL_HOOKS:
        va = image_base + rva
        tgt_va = syms[sym_name][0]
        patch_word(va, PACIBSP, enc_b(va, tgt_va), f"{desc} -> b {sym_name} (0x{tgt_va:x})", allow_exact_cfg_entry=True)

    va_acpi_map = syms["Dp3nm_MapAcpiEventToDispId"][0]
    va_hpd_hook = syms["Dp3nm_HookSetHpdInfo"][0]
    patch_word(VA_ACPI_MAP_ENTRY, ORIG_ACPI_MAP_W0, enc_b(VA_ACPI_MAP_ENTRY, va_acpi_map), f"[DP-HPD-1] MapAcpiEvent -> b Dp3nm_MapAcpiEventToDispId (0x{va_acpi_map:x})")
    patch_qword(VA_ACPI_HPD_IN_MASK, ORIG_ACPI_HPD_IN_MASK, NEW_ACPI_HPD_IN_MASK, "[DP-HPD-2] ACPI HPD IN 64-bit mask -> 0x0002000000000075")
    patch_word(VA_ACPI_HPD_OUT_SUB, ORIG_ACPI_HPD_OUT_SUB, NEW_ACPI_HPD_OUT_SUB, "[DP-HPD-3] ACPI HPD OUT sub w8, w1, #0x93 -> #0x91")
    patch_word(VA_ACPI_HPD_OUT_CMP, ORIG_ACPI_HPD_OUT_CMP, NEW_ACPI_HPD_OUT_CMP, "[DP-HPD-4] ACPI HPD OUT cmp w8, #0x3d -> #0x3f")
    patch_qword(VA_ACPI_HPD_OUT_MASK, ORIG_ACPI_HPD_OUT_MASK, NEW_ACPI_HPD_OUT_MASK, "[DP-HPD-5] ACPI HPD OUT 64-bit mask -> 0x8000800000000005")
    patch_word(VA_MDP_SET_HPD_IN_CALL, ORIG_MDP_SET_HPD_IN_BL, enc_bl(VA_MDP_SET_HPD_IN_CALL, va_hpd_hook), f"[DP-HPD-6] HPD IN  MDP_SetHpdInfo -> bl Dp3nm_HookSetHpdInfo (0x{va_hpd_hook:x})")
    patch_word(VA_MDP_SET_HPD_OUT_CALL, ORIG_MDP_SET_HPD_OUT_BL, enc_bl(VA_MDP_SET_HPD_OUT_CALL, va_hpd_hook), f"[DP-HPD-7] HPD OUT MDP_SetHpdInfo -> bl Dp3nm_HookSetHpdInfo (0x{va_hpd_hook:x})")

    # 3h. NEW v119 Path B P0/P1/P2 KMD patches
    #   [VM-P0-1a] Compact [P9z-2] decode-only codec table {1,3,5,7} + mov w28,#6 -> #4
    patch_word(VA_VMP01_CNT, ORIG_VMP01_CNT, NEW_VMP01_CNT, "[VM-P0-1] [P9z-2] mov w28, #6 -> #4 (decode-only)")
    tbl_len = len(VMP01_ORIG_ENTRIES) * VMP01_ENTRY_SZ
    check_zero_overlap(RVA_VMP01_TBL, RVA_VMP01_TBL + tbl_len, "[VM-P0-1] [P9z-2] codec table {1,3,5,7}")
    fo_tbl = pe.get_offset_from_rva(RVA_VMP01_TBL)
    assert fo_tbl is not None
    for i, exp_ent in enumerate(VMP01_ORIG_ENTRIES):
        cur_ent = struct.unpack_from("<6I", buf, fo_tbl + i * VMP01_ENTRY_SZ)
        if cur_ent != exp_ent:
            raise RuntimeError(f"FAIL-CLOSED MISMATCH in VM-P0-1 table[{i}]: {cur_ent} != {exp_ent}")
    for i, new_ent in enumerate(VMP01_NEW_ENTRIES):
        struct.pack_into("<6I", buf, fo_tbl + i * VMP01_ENTRY_SZ, *new_ent)
    print(f"  0x{image_base + RVA_VMP01_TBL:x} (foff 0x{fo_tbl:x}): compacted 6x24B {{1,2,3,4,5,7}} -> 4x24B {{1,3,5,7}} + 48B zero | [VM-P0-1]")

    #   [KM-02 / VM-P0-3a] Skip false AV1E fallback ORs into UMDRIVERPRIVATE+0x1B0/+0x1B4
    patch_word(VA_KM02_AV1E_SKIP, ORIG_KM02_AV1E_SKIP, NEW_KM02_AV1E_SKIP, "[KM-02/VM-P0-3a] UMDP AV1E fallback -> b 0x140737334")

    #   [KM-03] KMD BltLib FamilyId 0x0070D600 -> 0x0070D501
    check_zero_overlap(RVA_KM03_BLTLIB_FAM, RVA_KM03_BLTLIB_FAM + 4, "[KM-03] BltLib FamilyId 0x0070D600 -> 0x0070D501")
    fo_km03 = pe.get_offset_from_rva(RVA_KM03_BLTLIB_FAM)
    assert fo_km03 is not None
    cur_km03 = struct.unpack_from("<I", buf, fo_km03)[0]
    if cur_km03 != ORIG_KM03_BLTLIB_FAM:
        raise RuntimeError(f"FAIL-CLOSED MISMATCH at KM-03 0x8ad3d0: 0x{cur_km03:08x} != 0x{ORIG_KM03_BLTLIB_FAM:08x}")
    struct.pack_into("<I", buf, fo_km03, NEW_KM03_BLTLIB_FAM)
    print(f"  0x{image_base + RVA_KM03_BLTLIB_FAM:x} (foff 0x{fo_km03:x}): 0x{cur_km03:08x} -> 0x{NEW_KM03_BLTLIB_FAM:08x} | [KM-03] BltLib FamilyId")

    #   [KM-10] GetDDRStats 4-ch LPDDR5X peak DDR BW fix (preserves DDRInfo=0x2090 @ 0x6F1E58!)
    patch_word(VA_KM10_UBFX_1, ORIG_KM10_UBFX, NEW_KM10_UBFX, "[KM-10-1] GetDDRStats ubfx x9, x8, #0xe, #5 -> #0xd, #6")
    patch_word(VA_KM10_UBFX_2, ORIG_KM10_UBFX, NEW_KM10_UBFX, "[KM-10-2] GetDDRStats ubfx x9, x8, #0xe, #5 -> #0xd, #6")
    patch_word(VA_KM10_LSL1, ORIG_KM10_LSL1, NEW_KM10_LSL1, "[KM-10-3] GetDDRStats lsl x8, x8, #1 -> nop")

    print(
        f"  [PASS] Zero-Overlap Guard: {len(checked_ranges)} ranges x "
        f"(DVRT={len(prot['dvrt_ranges'])}, .reloc={len(prot['reloc_ranges'])}, "
        f"IAT={len(prot['iat_ranges'])}, GFIDS={len(cfg_rvas)} [9 whitelisted CFG entries]) = 0 unexpected overlaps!"
    )

    # 4. Run np05j_re_mcp preflight audit across ALL v119 patch ranges on SRC_V78_SYS!
    print(f"[4/7] Running np05j_re_mcp preflight audit across all {len(checked_ranges)} v119 patch ranges...")
    pe_re = re_mcp.PEImage(str(SRC_V78_SYS))
    re_dvrt = pe_re.dvrt_info()
    iat_rva, iat_sz = pe_re.dirs.get("IAT", (0, 0))
    new_v119_rvas = {
        VA_VMP01_CNT - image_base,
        RVA_VMP01_TBL,
        VA_KM02_AV1E_SKIP - image_base,
        RVA_KM03_BLTLIB_FAM,
        VA_KM10_UBFX_1 - image_base,
        VA_KM10_UBFX_2 - image_base,
        VA_KM10_LSL1 - image_base,
    }
    audit_records = []
    direct_mcp_verified = 0
    for rva_start, rva_end, label in checked_ranges:
        blen = rva_end - rva_start
        off = pe_re.rva_to_offset(rva_start)
        assert off is not None and off + blen <= len(pe_re.data), f"Out of bounds {label}"
        before = pe_re.data[off : off + blen]
        sec = pe_re.section_for_rva(rva_start)
        relocs = pe_re.reloc_entries_in_range(rva_start, blen)
        pdata = pe_re.pdata_entries_in_range(rva_start, blen)
        iat_ov = bool(iat_rva and iat_sz and rva_start < iat_rva + iat_sz and rva_end > iat_rva)
        dvrt_ov = False
        if re_dvrt.get("present") and re_dvrt.get("dvrt_rva"):
            drva = int(re_dvrt["dvrt_rva"], 16)
            dvrt_ov = rva_start <= drva < rva_end
        safe = (len(relocs) == 0) and (not iat_ov) and (not dvrt_ov)
        if rva_start in new_v119_rvas:
            direct = re_mcp.tool_patch_preflight_audit({
                "pe_path": str(SRC_V78_SYS),
                "rva": hex(rva_start),
                "byte_len": blen,
            })
            assert direct["safe_for_patch"] == safe and direct["reloc_overlaps"] == relocs and direct["iat_overlap"] == iat_ov
            direct_mcp_verified += 1
        assert safe is True, f"PREFLIGHT FAILED for {label} @ 0x{rva_start:x}"
        assert relocs == [], f"RELOC COLLISION at {label} @ 0x{rva_start:x}: {relocs}"
        assert iat_ov is False, f"IAT COLLISION at {label} @ 0x{rva_start:x}"
        assert dvrt_ov is False, f"DVRT COLLISION at {label} @ 0x{rva_start:x}"
        audit_records.append({
            "label": label,
            "rva": f"0x{rva_start:06x}",
            "va": f"0x{image_base + rva_start:09x}",
            "file_offset": hex(off),
            "byte_len": blen,
            "section": sec["name"] if sec else None,
            "safe_for_patch": safe,
            "reloc_overlaps": relocs,
            "iat_overlap": iat_ov,
            "dvrt_overlap": dvrt_ov,
            "pdata_overlap_count": len(pdata),
            "is_all_zero_slack": all(b == 0 for b in before),
            "direct_tool_verified": rva_start in new_v119_rvas,
        })
    assert direct_mcp_verified == len(new_v119_rvas)

    bump_pe_version(buf, VER_LS_OLD, VER_LS_NEW)
    pe.close()

    # Append PE Section #13 `.xlat` (Option A, e_lfanew=0x80, DVRT 12:0x30B0 untouched)
    append_xlat_section_option_a(buf, xlat_blob)

    pe2 = pefile.PE(data=bytes(buf), fast_load=False)
    chk = pe2.generate_checksum()
    pe2.OPTIONAL_HEADER.CheckSum = chk
    lc = pe2.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
    assert pe2.FILE_HEADER.NumberOfSections == 13
    out_unsigned = bytes(pe2.write())
    pe2.close()
    print(f"[5/7] Verified 13-section PE (pre-sign CheckSum=0x{chk:08x}, DVRT 12:0x30B0 intact)")

    print("[6/7] Leaf-signing qcdxkm8480.sys v119 + OLED/DRR, StandbyGuard, DP 3nm, VPU & v119 P0/P1/P2 audits...")
    sign_pe_with_np05j_ca(
        out_unsigned,
        OUT_SYS,
        f"NP05J SM8750 EL1 qcdxkm8480.sys v{DRIVER_VER_STR} (PathB + VPU35-v119 + OLED/DRR + StandbyGuard + DP1.4-3nmPHY-v2)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(OUT_SYS)])
    verify_simulation_v102(OUT_SYS)
    verify_standby_guard_disasm(OUT_SYS, va_disp_guard, sz_disp_guard)
    verify_dp_phy_v118_disasm(OUT_SYS, syms)
    verify_v119_kmd_patches_disasm(OUT_SYS)

    # Verify all VPU hooks preserved intact
    pe_chk = pefile.PE(str(OUT_SYS), fast_load=False)
    signed_chk = pe_chk.OPTIONAL_HEADER.CheckSum
    md_chk = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for call_va, exp_tgt in (
        [(VA_VED_PIL_UNLOAD_CALL, va_pil_unload)]
        + [(va, va_init_core) for va, _, _ in VED_INIT_CORE_CALLS]
        + [(va, va_proc_intr) for va, _, _ in VED_PROC_INTR_CALLS]
        + [(VA_VIDLIB_INTR_CALL, va_vidlib_intr), (VA_VED_DEINIT_CORE_CALL, va_deinit_core)]
        + [(va, va_fault_dump) for va, _, _ in VED_FAULT_DUMP_CALLS]
    ):
        fo_c = pe_chk.get_offset_from_rva(call_va - IMAGE_BASE)
        ins_c = list(md_chk.disasm(pe_chk.__data__[fo_c : fo_c + 4], call_va))[0]
        assert ins_c.mnemonic == "bl" and int(ins_c.op_str.lstrip("#"), 16) == exp_tgt, f"Bad BL at 0x{call_va:x}"
    for fn_name, fn_va, fn_sz, orig_va in (
        ("XlatVedPilUnload", va_pil_unload, sz_pil_unload, 0x1407DB468),
        ("XlatVedInitVideoCore", va_init_core, sz_init_core, 0x1407DB5F8),
        ("XlatVedProcessInterrupts", va_proc_intr, sz_proc_intr, 0x140085978),
        ("XlatVidlibDecodeAndClearInterrupts", va_vidlib_intr, sz_vidlib_intr, 0x140072B38),
        ("XlatVedDecodeAndClearInterrupts", va_ved_dec_intr, sz_ved_dec_intr, VA_ORIG_VED_DECODE),
        ("XlatVedFaultDumpGuard", va_fault_dump, sz_fault_dump, 0x1400A4B90),
        ("XlatVedDeInitVideoCore", va_deinit_core, sz_deinit_core, 0x1407DE3F0),
    ):
        fo_fn = pe_chk.get_offset_from_rva(fn_va - IMAGE_BASE)
        fn_tgts = {
            int(i.op_str.lstrip("#"), 16)
            for i in md_chk.disasm(pe_chk.__data__[fo_fn : fo_fn + fn_sz], fn_va)
            if i.mnemonic in ("b", "bl")
        }
        assert orig_va in fn_tgts, f"{fn_name} missing target 0x{orig_va:x}: {fn_tgts}"
    pe_chk.close()
    sys_sha = sha256_file(OUT_SYS)
    print(f"      qcdxkm8480.sys v119 SHA256 = {sys_sha} ({OUT_SYS.stat().st_size:,} B, CheckSum=0x{signed_chk:08X})")

    print("[7/7] Building & verifying stripped qcdxkmext8480_CRD.bin ([KM-05], ENGS+PMCL only)...")
    crd_meta = build_stripped_crd_bin(SRC_CRD_BIN, OUT_CRD)

    AUDIT_JSON.write_text(
        json.dumps(
            {
                "input_pe": str(SRC_V78_SYS),
                "input_sha256": sha256_file(SRC_V78_SYS),
                "output_pe": str(OUT_SYS),
                "output_sha256": sys_sha,
                "output_size": OUT_SYS.stat().st_size,
                "presign_checksum": f"0x{chk:08x}",
                "signed_checksum": f"0x{signed_chk:08x}",
                "target_version": DRIVER_VER_STR,
                "total_sites": len(audit_records),
                "direct_tool_patch_preflight_audit_sites": direct_mcp_verified,
                "all_safe_for_patch": all(r["safe_for_patch"] for r in audit_records),
                "reloc_collisions": sum(len(r["reloc_overlaps"]) for r in audit_records),
                "iat_collisions": sum(1 for r in audit_records if r["iat_overlap"]),
                "dvrt_collisions": sum(1 for r in audit_records if r["dvrt_overlap"]),
                "crd_stripped": crd_meta,
                "sites": audit_records,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(
        f"  [PASS] Audit JSON written -> {AUDIT_JSON} "
        f"({len(audit_records)}/{len(audit_records)} safe, {direct_mcp_verified} direct MCP, 0 collisions)"
    )
    print(f"DONE: {STAGE_DIR} (v117, v118, Stage5, DSDT, UEFI & extracted untouched)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
