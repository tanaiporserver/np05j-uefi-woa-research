#!/usr/bin/env python3
"""
patch_qcdx_v98.py — Fail-Closed Patcher for NP05J SM8750 Iris VPU35 Phase 1
(qcdxkm8480.sys v32.0.181.78 -> v32.0.181.98):

  - Compiles & audits standalone ARM64 C2 HFIv2 translator (tools/vpu_c2_xlat/vpu_c2_xlat.c)
    at exact VA 0x1400EF100 with strict CAVE_MAX_SIZE = 0x2D78 (11,640 B, live-proven v94 cave),
    0 relocations, 0 x18/w18, 0 FP/SIMD, stack frame <= 1024 B.
  - [P12a..d]: Hooks VedHfiWQueueTryWrite/TryRead + OrigWriteTramp/OrigReadTramp + .CRT+0x100 'NPX2'.
  - [P13]: Patches 3 VP9 HFI_BUFFER_PERSIST_VP9D sites (0x880000 -> 0x8E0000) in VedHfi8XHTDecCalcIntbufSize.
  - [FIX-KMD1]: Fixes [P9y] BUF_1B0 / BUF_1C0 0xF40 overlap (+0x1000 -> +0x41000).
  - [FIX-KMD2]: Relocates guarded 9-insn [P9z] cave out of VedCheckAndEnablePowerPlaneV2's .pdata frame
    into reclaimed orphaned .text slack 0x1402c7f40..0x1402c7f64 (zeroing 0x1402c7f64..0x1402c7ffc),
    repoints 0x1407d6f58, and NOP-cleans old 0x1407e9dc0..0x1407e9de0.
  - [FIX-KMD3]: Restores VedPreResetEngine nResetCount guard (cbnz w8, #0x1400776dc) at 0x140077498.
  - [FIX-KMD4]: Cleans dead code (0x1402c8d58, 0x1407d32d0, 0x1402c8f20..0x1402c8f30) and
    unconditionally syncs both dwFileVersionLS and dwProductVersionLS to 0x00B50062 (32.0.181.98).
  - Fail-closed Zero-Overlap Guard (DVRT, .reloc, IAT, GuardCF GFIDS), DVRT 12:0x30B0 check,
    PE CheckSum, leaf signing (-st 1704067200), post-sign PE-vs-INF version verification,
    and CatalogVersion 2.0 osslsigncode verify -catalog on qcdxkm8480.sys & UMD DLLs.
"""
from __future__ import annotations

import hashlib
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
SRC_V78 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v78"
DST_V98 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v98"
XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat"
BUILD_DIR = ROOT / "scratch" / "vpu_c2_xlat_build"
DELTA_ZIP = ROOT / "scratch" / "qcdx_v98_delta.zip"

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

IMAGE_BASE = 0x140000000
VA_CAVE_BASE = 0x1400EF100
CAVE_MAX_SIZE = 0x2D78  # 11,640 B strictly inside live-proven v94 cave 0x1400EF100..0x1400F1E78

DRIVER_DATE = "12/18/2026"
DRIVER_VER_STR = "32.0.181.98"
VER_MS_EXPECTED = 0x00200000  # 32.0
VER_LS_OLD = 0x00B5004E       # 181.78
VER_LS_NEW = 0x00B50062       # 181.98

VA_TRY_WRITE = 0x14009A730  # pacibsp (0xd503237f)
VA_TRY_READ = 0x1400996B8   # pacibsp (0xd503237f)

VA_ORIG_WRITE = 0x140001144  # DxKmdAto slack: pacibsp; b 0x14009a734
VA_ORIG_READ = 0x140001164   # DxKmdAto slack: pacibsp; b 0x1400996bc

VA_CRT_SLOT = 0x1406EE100    # .CRT+0x100 slack (non-paged RW)
XLAT_MAGIC_V2 = 0x3258504E   # 'NPX2'
XLAT_VERSION_V2 = 2

PACIBSP = 0xD503237F
ARM64_NOP = 0xD503201F

# [FIX-KMD2] Reclaimed orphaned .text slack for guarded [P9z] cave
VA_P9Z_CAVE = 0x1402C7F40
VA_P9Z_SLACK_END = 0x1402C7FFC
VA_P9Z_OLD_BASE = 0x1407E9DC0
P9Z_OLD_EXPECTED = [
    0x3200035A,
    0x36F80040,
    0x17FFB465,
    0xF9401BE0,
    0xF94017E1,
    0x97FFA50B,
    0x321F035A,
    0x17FFB460,
]

# [FIX-KMD4] Unreachable fothk dead stub
VA_DEAD_FOTHK_STUB = 0x1402C8F20
DEAD_FOTHK_EXPECTED = [
    0x7100085F,
    0x54000060,
    0x52802327,
    0x141428EA,
]


def enc_bl(src_va: int, dst_va: int) -> int:
    """Encode ARM64 BL (Branch with Link) with fail-closed alignment & +/-128 MB range check."""
    diff = dst_va - src_va
    assert (diff % 4) == 0, f"BL misaligned: 0x{src_va:x} -> 0x{dst_va:x}"
    imm26 = diff >> 2
    assert -(1 << 25) <= imm26 < (1 << 25), f"BL out of range: 0x{src_va:x} -> 0x{dst_va:x}"
    return 0x94000000 | (imm26 & 0x03FFFFFF)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def parse_fixed_file_info(data: bytes | bytearray) -> tuple[int, int, int, int, int]:
    """Locate VS_FIXEDFILEINFO (0xFEEF04BD) and return (offset, fms, fls, pms, pls)."""
    sig = struct.pack("<I", 0xFEEF04BD)
    idx = data.find(sig)
    assert idx != -1, "VS_FIXEDFILEINFO signature 0xFEEF04BD not found!"
    assert data.find(sig, idx + 4) == -1, "Multiple VS_FIXEDFILEINFO signatures found!"
    fms, fls, pms, pls = struct.unpack_from("<4I", data, idx + 8)
    return idx, fms, fls, pms, pls


def bump_pe_version(data: bytearray, old_ls: int, new_ls: int) -> None:
    idx, fms, fls, pms, pls = parse_fixed_file_info(data)
    assert fms == VER_MS_EXPECTED and fls == old_ls, (
        f"Unexpected FileVersion: {hex(fms)}:{hex(fls)} (expected {hex(VER_MS_EXPECTED)}:{hex(old_ls)})"
    )
    # Unconditionally sync BOTH dwFileVersionLS and dwProductVersionLS (fixes v65-v95 stale pls bug)
    struct.pack_into("<I", data, idx + 12, new_ls)
    struct.pack_into("<I", data, idx + 20, new_ls)
    print(
        f"  [VER] Bumped PE VS_FIXEDFILEINFO @ 0x{idx:x}: "
        f"fls 0x{fls:08x} -> 0x{new_ls:08x}, pls 0x{pls:08x} -> 0x{new_ls:08x} (pms=0x{pms:08x})"
    )


def verify_final_pe_and_inf_version(sys_path: Path, inf_path: Path) -> None:
    """Fail-closed post-sign verification that PE VS_FIXEDFILEINFO and INF DriverVer match 32.0.181.98."""
    signed_bytes = sys_path.read_bytes()
    idx, fms, fls, pms, pls = parse_fixed_file_info(signed_bytes)
    assert fms == VER_MS_EXPECTED, f"Signed PE dwFileVersionMS mismatch: 0x{fms:08x}"
    assert fls == VER_LS_NEW, f"Signed PE dwFileVersionLS mismatch: 0x{fls:08x} != 0x{VER_LS_NEW:08x}"
    assert pls == VER_LS_NEW, f"Signed PE dwProductVersionLS mismatch: 0x{pls:08x} != 0x{VER_LS_NEW:08x}"

    pe_v = pefile.PE(data=signed_bytes, fast_load=False)
    try:
        assert pe_v.verify_checksum(), "Signed PE CheckSum verification failed!"
        lc = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0, (
            f"Signed PE DVRT mismatch: {lc.DynamicValueRelocTableSection}:0x{lc.DynamicValueRelocTableOffset:x}"
        )
        assert hasattr(pe_v, "VS_FIXEDFILEINFO") and len(pe_v.VS_FIXEDFILEINFO) == 1, (
            "Signed PE missing parsed VS_FIXEDFILEINFO resource!"
        )
        ffi = pe_v.VS_FIXEDFILEINFO[0]
        assert ffi.FileVersionMS == VER_MS_EXPECTED, f"pefile FileVersionMS mismatch: 0x{ffi.FileVersionMS:08x}"
        assert ffi.FileVersionLS == VER_LS_NEW, f"pefile FileVersionLS mismatch: 0x{ffi.FileVersionLS:08x}"
        assert ffi.ProductVersionLS == VER_LS_NEW, f"pefile ProductVersionLS mismatch: 0x{ffi.ProductVersionLS:08x}"
    finally:
        pe_v.close()

    inf_disk, _ = read_inf_raw(inf_path)
    expected_inf_ver = f"{DRIVER_DATE},{DRIVER_VER_STR}"
    assert expected_inf_ver in inf_disk, f"INF on disk missing {expected_inf_ver}!"

    print(
        f"  [PASS] Post-sign PE vs INF sync: fms=0x{fms:08x} fls=0x{fls:08x} pls=0x{pls:08x} "
        f"(raw @ 0x{idx:x} + pefile VS_FIXEDFILEINFO) == INF '{expected_inf_ver}', DVRT 12:0x30B0 intact"
    )


def compile_and_audit_xlat() -> tuple[bytes, int, int]:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    obj = BUILD_DIR / "vpu_c2_xlat.o"
    elf = BUILD_DIR / "vpu_c2_xlat.elf"
    flat = BUILD_DIR / "vpu_c2_xlat.bin"

    clang_cmd = [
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
        "-Os",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wframe-larger-than=1024",
        "-c",
        str(XLAT_DIR / "vpu_c2_xlat.c"),
        "-o",
        str(obj),
    ]
    subprocess.run(clang_cmd, check=True)

    lld_cmd = [
        "ld.lld",
        "-T",
        str(XLAT_DIR / "vpu_c2_xlat.ld"),
        "--gc-sections",
        "--no-dynamic-linker",
        "-static",
        str(obj),
        "-o",
        str(elf),
    ]
    subprocess.run(lld_cmd, check=True)
    subprocess.run(["llvm-objcopy", "-O", "binary", str(elf), str(flat)], check=True)

    # Audit 1: 0 relocations
    rel_out = subprocess.check_output(["llvm-readelf", "-r", str(elf)], text=True)
    if "no relocations" not in rel_out.lower():
        raise RuntimeError(f"FAIL-CLOSED: relocations found in vpu_c2_xlat.elf!\n{rel_out}")

    # Audit 2: symbol addresses
    nm_out = subprocess.check_output(["llvm-nm", "-n", str(elf)], text=True)
    syms: dict[str, int] = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            syms[parts[2]] = int(parts[0], 16)
    va_on_write = syms.get("XlatOnWrite")
    va_on_read = syms.get("XlatOnRead")
    assert va_on_write == VA_CAVE_BASE, f"Expected XlatOnWrite at 0x{VA_CAVE_BASE:x}, got {va_on_write}"
    assert va_on_read is not None and va_on_read > VA_CAVE_BASE, f"Missing XlatOnRead symbol: {va_on_read}"

    # Audit 3: 0 x18/w18 touches and 0 FP/SIMD register operands in disassembly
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
    assert 0 < len(blob) <= CAVE_MAX_SIZE, (
        f"Translator blob size {len(blob)} (0x{len(blob):x}) exceeds strict v94 cave cap 0x{CAVE_MAX_SIZE:x} ({CAVE_MAX_SIZE} B)"
    )
    print(
        f"  [BUILD] vpu_c2_xlat.bin = {len(blob):,} bytes (0x{len(blob):x} <= 0x{CAVE_MAX_SIZE:x}), "
        f"0 relocs, 0 x18, 0 FP/SIMD | XlatOnWrite=0x{va_on_write:x}, XlatOnRead=0x{va_on_read:x}"
    )
    return blob, va_on_write, va_on_read


def main() -> int:
    if not SRC_V78.is_dir():
        print(f"ERROR: source v78 missing: {SRC_V78}", file=sys.stderr)
        return 1

    print("[1/7] Compiling & auditing standalone ARM64 C2 HFIv2 translator...")
    xlat_blob, va_on_write, va_on_read = compile_and_audit_xlat()

    print(f"[2/7] Staging v78 -> {DST_V98}")
    if DST_V98.exists():
        shutil.rmtree(DST_V98)
    shutil.copytree(SRC_V78, DST_V98)

    sys_path = DST_V98 / "qcdxkm8480.sys"
    inf_path = DST_V98 / "qcdx8480.inf"
    cat_path = DST_V98 / "qcdx8480.cat"

    buf = bytearray(strip_pe_signature(sys_path))
    pe = pefile.PE(data=bytes(buf), fast_load=False)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    assert image_base == IMAGE_BASE, f"Unexpected ImageBase: {hex(image_base)}"
    prot = parse_pe_protected_ranges(pe, bytes(buf))
    cfg_rvas: set[int] = prot["cfg_rvas"]
    assert len(cfg_rvas) > 0, "FAIL-CLOSED: GuardCFFunctionTable (GFIDS) parsed 0 entries!"
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    checked_ranges: list[tuple[int, int, str]] = []

    def dis1(va: int, word: int) -> str:
        insns = list(md.disasm(struct.pack("<I", word), va))
        return f"{insns[0].mnemonic} {insns[0].op_str}" if insns else f".word 0x{word:08x}"

    def check_zero_overlap(rva_start: int, rva_end: int, label: str) -> None:
        for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
            for pr_start, pr_end, pr_name in prot[k]:
                if ranges_overlap(rva_start, rva_end, pr_start, pr_end):
                    raise RuntimeError(
                        f"OVERLAP GUARD: {label} [0x{rva_start:x}..0x{rva_end:x}) overlaps {k} {pr_name}"
                    )
        for cfg_rva in cfg_rvas:
            if ranges_overlap(rva_start, rva_end, cfg_rva, cfg_rva + 4):
                raise RuntimeError(
                    f"GFIDS OVERLAP GUARD: {label} [0x{rva_start:x}..0x{rva_end:x}) hits GFIDS entry 0x{cfg_rva:x}"
                )
        checked_ranges.append((rva_start, rva_end, label))

    def patch_word(va: int, exp_w: int, new_w: int, desc: str) -> None:
        rva = va - image_base
        check_zero_overlap(rva, rva + 4, desc)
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

    # Verify section headers & bump DxKmdAto / .CRT VirtualSize & .CRT RW permissions
    text_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"][0]
    dx_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b"DxKmdAto"][0]
    crt_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".CRT"][0]
    assert dx_sec.Misc_VirtualSize == 0x128 and dx_sec.SizeOfRawData == 0x200
    assert crt_sec.Misc_VirtualSize == 0x8 and crt_sec.SizeOfRawData == 0x200
    assert crt_sec.Characteristics == 0x48000040
    # Verify translator cave & reclaimed [P9z] slack are strictly inside non-paged RX .text
    cave_rva = VA_CAVE_BASE - image_base
    assert text_sec.VirtualAddress <= cave_rva and (cave_rva + len(xlat_blob)) <= (
        text_sec.VirtualAddress + text_sec.SizeOfRawData
    ), "Translator cave outside .text!"
    p9z_slack_rva = VA_P9Z_CAVE - image_base
    p9z_slack_end_rva = VA_P9Z_SLACK_END - image_base
    assert text_sec.VirtualAddress <= p9z_slack_rva and p9z_slack_end_rva <= (
        text_sec.VirtualAddress + text_sec.Misc_VirtualSize
    ), "[FIX-KMD2] P9z slack outside .text VirtualSize!"
    assert (text_sec.Characteristics & 0x60000020) == 0x60000020, "Unexpected .text characteristics"
    assert (text_sec.Characteristics & 0x02000000) == 0, ".text must not be discardable"

    dx_hdr_off = dx_sec.get_file_offset()
    crt_hdr_off = crt_sec.get_file_offset()
    struct.pack_into("<I", buf, dx_hdr_off + 8, 0x1F0)
    struct.pack_into("<I", buf, crt_hdr_off + 8, 0x140)
    struct.pack_into("<I", buf, crt_hdr_off + 36, 0xC8000040)

    print("[3/7] Applying translator cave, [P12a..d], [P13] VP9, and [FIX-KMD1..4]...")
    # 3a. Standalone C2 HFIv2 translator in dead Ved2Av1eHwl .text cave
    check_zero_overlap(cave_rva, cave_rva + len(xlat_blob), "vpu_c2_xlat cave")
    cave_foff = pe.get_offset_from_rva(cave_rva)
    assert cave_foff is not None
    buf[cave_foff : cave_foff + len(xlat_blob)] = xlat_blob
    print(
        f"  [CAVE] Wrote {len(xlat_blob):,} bytes at VA 0x{VA_CAVE_BASE:x}..0x{VA_CAVE_BASE + len(xlat_blob):x} "
        f"(foff 0x{cave_foff:x}, 0 overlaps)"
    )

    # 3b. [P12a..d] entry hooks & OrigWriteTramp / OrigReadTramp in DxKmdAto
    p12_patches = [
        (
            VA_TRY_WRITE,
            PACIBSP,
            enc_b(VA_TRY_WRITE, va_on_write),
            f"[P12a] VedHfiWQueueTryWrite -> b XlatOnWrite (0x{va_on_write:x})",
        ),
        (
            VA_TRY_READ,
            PACIBSP,
            enc_b(VA_TRY_READ, va_on_read),
            f"[P12b] VedHfiWQueueTryRead  -> b XlatOnRead  (0x{va_on_read:x})",
        ),
        (VA_ORIG_WRITE + 0, 0x00000000, PACIBSP, "[P12c+0] OrigWriteTramp: pacibsp"),
        (
            VA_ORIG_WRITE + 4,
            0x00000000,
            enc_b(VA_ORIG_WRITE + 4, VA_TRY_WRITE + 4),
            "[P12c+4] OrigWriteTramp: b VedHfiWQueueTryWrite+4",
        ),
        (VA_ORIG_READ + 0, 0x00000000, PACIBSP, "[P12d+0] OrigReadTramp: pacibsp"),
        (
            VA_ORIG_READ + 4,
            0x00000000,
            enc_b(VA_ORIG_READ + 4, VA_TRY_READ + 4),
            "[P12d+4] OrigReadTramp: b VedHfiWQueueTryRead+4",
        ),
    ]
    for va, exp_w, new_w, desc in p12_patches:
        patch_word(va, exp_w, new_w, desc)

    # 3c. Stamp XLAT_CRT_SLOT in .CRT+0x100 (VA 0x1406ee100)
    crt_rva = VA_CRT_SLOT - image_base
    check_zero_overlap(crt_rva, crt_rva + 64, "XLAT_CRT_SLOT")
    crt_foff = pe.get_offset_from_rva(crt_rva)
    assert crt_foff is not None
    assert all(b == 0 for b in buf[crt_foff : crt_foff + 64]), ".CRT slack not zero!"
    struct.pack_into("<IIQII", buf, crt_foff, XLAT_MAGIC_V2, XLAT_VERSION_V2, 0, 0, 0)
    print(f"  0x{VA_CRT_SLOT:x} (foff 0x{crt_foff:x}): XLAT_CRT_SLOT Magic='NPX2' Ver=2 Ctx=0 Flags=0")

    # 3d. [P13] VP9 HFI_BUFFER_PERSIST_VP9D 0x880000 -> 0x8E0000 in VedHfi8XHTDecCalcIntbufSize
    p13_patches = [
        (0x14080B2F0, 0x52A0111B, 0x52A011DB, "[P13-1] VP9 PERSIST mov w27, #0x880000 -> #0x8e0000"),
        (0x14080B47C, 0x52A01101, 0x52A011C1, "[P13-2] VP9 PERSIST mov w1,  #0x880000 -> #0x8e0000"),
        (0x14080B4AC, 0x52A01104, 0x52A011C4, "[P13-3] VP9 PERSIST mov w4,  #0x880000 -> #0x8e0000"),
    ]
    for va, exp_w, new_w, desc in p13_patches:
        patch_word(va, exp_w, new_w, desc)

    # 3e. [FIX-KMD1] Fix [P9y] BUF_1B0 / BUF_1C0 0xF40 overlap (+0x1000 -> +0x41000)
    kmd1_patches = [
        (0x1407DC540, 0x11400509, 0x11410509, "[FIX-KMD1-1] BUF_1B0 offset #1,lsl#12 -> #0x41,lsl#12"),
        (0x1407DC550, 0x91400508, 0x91410508, "[FIX-KMD1-2] BUF_1B0 offset #1,lsl#12 -> #0x41,lsl#12"),
    ]
    for va, exp_w, new_w, desc in kmd1_patches:
        patch_word(va, exp_w, new_w, desc)

    # 3f. [FIX-KMD2] Relocate guarded 9-insn [P9z] cave into reclaimed .text slack 0x1402c7f40..0x1402c7f64
    check_zero_overlap(p9z_slack_rva, p9z_slack_end_rva, "[FIX-KMD2] reclaimed .text slack 0x1402c7f40..0x1402c7ffc")
    p9z_slack_foff = pe.get_offset_from_rva(p9z_slack_rva)
    assert p9z_slack_foff is not None
    # Fail-closed sanity check on orphaned v47 cave head & tail before reclaiming
    head_w = struct.unpack_from("<I", buf, p9z_slack_foff)[0]
    tail_w = struct.unpack_from("<I", buf, p9z_slack_foff + (VA_P9Z_SLACK_END - VA_P9Z_CAVE) - 4)[0]
    assert head_w == 0x7100071F and tail_w == 0x17FB4A08, (
        f"[FIX-KMD2] Unexpected orphaned slack head=0x{head_w:08x} tail=0x{tail_w:08x}"
    )

    p9z_new_insns = [
        0x3200035A,                          # 0x1402c7f40: orr w26, w26, #1
        0x36F80040,                          # 0x1402c7f44: tbz w0, #0x1f, #0x1402c7f4c
        enc_b(0x1402C7F48, 0x1407D6F5C),     # 0x1402c7f48: b #0x1407d6f5c
        0xF9401BE0,                          # 0x1402c7f4c: ldr x0, [sp, #0x30]
        0xF94017E1,                          # 0x1402c7f50: ldr x1, [sp, #0x28]
        enc_bl(0x1402C7F54, 0x1407D3200),    # 0x1402c7f54: bl #0x1407d3200
        0x37F80040,                          # 0x1402c7f58: tbnz w0, #0x1f, #0x1402c7f60
        0x321F035A,                          # 0x1402c7f5c: orr w26, w26, #2
        enc_b(0x1402C7F60, 0x1407D6F5C),     # 0x1402c7f60: b #0x1407d6f5c
    ]
    assert len(p9z_new_insns) == 9
    for i, w in enumerate(p9z_new_insns):
        va = VA_P9Z_CAVE + i * 4
        struct.pack_into("<I", buf, p9z_slack_foff + i * 4, w)
        print(f"  0x{va:x} (foff 0x{p9z_slack_foff + i * 4:x}): {dis1(va, w):34s} | [FIX-KMD2] guarded [P9z] cave[{i}]")

    # Zero dead remainder 0x1402c7f64..0x1402c7ffc
    rem_start = len(p9z_new_insns) * 4
    rem_len = (VA_P9Z_SLACK_END - VA_P9Z_CAVE) - rem_start
    assert rem_len == 0x1402C7FFC - 0x1402C7F64
    buf[p9z_slack_foff + rem_start : p9z_slack_foff + rem_start + rem_len] = b"\x00" * rem_len
    print(
        f"  [FIX-KMD2] Zeroed dead remainder 0x{VA_P9Z_CAVE + rem_start:x}..0x{VA_P9Z_SLACK_END:x} ({rem_len} bytes)"
    )

    # Repoint 0x1407d6f58 -> b 0x1402c7f40
    patch_word(
        0x1407D6F58,
        0x14004B9A,
        enc_b(0x1407D6F58, VA_P9Z_CAVE),
        "[FIX-KMD2] Repoint [P9z] branch -> 0x1402c7f40",
    )

    # NOP-clean old 0x1407e9dc0..0x1407e9de0 (8 words)
    for i, exp_w in enumerate(P9Z_OLD_EXPECTED):
        patch_word(
            VA_P9Z_OLD_BASE + i * 4,
            exp_w,
            ARM64_NOP,
            f"[FIX-KMD2] NOP-clean old [P9z] word[{i}]",
        )

    # 3g. [FIX-KMD3] Restore VedPreResetEngine nResetCount guard
    patch_word(
        0x140077498,
        ARM64_NOP,
        0x35001228,
        "[FIX-KMD3] Restore VedPreResetEngine cbnz w8, #0x1400776dc",
    )

    # 3h. [FIX-KMD4] Dead code cleanup (fothk + PAGE) & unconditional PE version sync
    patch_word(0x1402C8D58, 0x52800075, ARM64_NOP, "[FIX-KMD4-1] Clean dead mov w21, #3 -> nop")
    patch_word(
        0x1407D32D0,
        enc_b(0x1407D32D0, VA_DEAD_FOTHK_STUB),
        0x52802327,
        "[FIX-KMD4-2] Restore mov w7, #0x119 (bypass dead fothk stub)",
    )
    for i, exp_w in enumerate(DEAD_FOTHK_EXPECTED):
        patch_word(
            VA_DEAD_FOTHK_STUB + i * 4,
            exp_w,
            0x00000000,
            f"[FIX-KMD4-3] Zero unreachable fothk stub word[{i}]",
        )

    print(
        f"  [PASS] Zero-Overlap Guard: {len(checked_ranges)} patch ranges x "
        f"(DVRT={len(prot['dvrt_ranges'])}, .reloc={len(prot['reloc_ranges'])}, "
        f"IAT={len(prot['iat_ranges'])}, GFIDS={len(cfg_rvas)}) = 0 overlaps!"
    )

    bump_pe_version(buf, VER_LS_OLD, VER_LS_NEW)
    pe.close()

    pe2 = pefile.PE(data=bytes(buf), fast_load=False)
    chk = pe2.generate_checksum()
    pe2.OPTIONAL_HEADER.CheckSum = chk
    lc = pe2.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0, (
        f"DVRT corrupted: {lc.DynamicValueRelocTableSection}:0x{lc.DynamicValueRelocTableOffset:x}"
    )
    out_unsigned = bytes(pe2.write())
    pe2.close()
    print(f"[4/7] Verified PE (CheckSum=0x{chk:08x}, DVRT 12:0x30B0 intact)")

    print("[5/7] Leaf-signing qcdxkm8480.sys (-st 1704067200)...")
    sign_pe_with_np05j_ca(
        out_unsigned,
        sys_path,
        f"NP05J SM8750 EL1 qcdxkm8480.sys v{DRIVER_VER_STR} (Phase 1 H.264+VP9 C2 HFIv2 Translator + KMD1..4 Fixes)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(sys_path)])
    sys_sha = sha256_file(sys_path)
    print(f"      qcdxkm8480.sys SHA256 = {sys_sha}")

    print(f"[6/7] Bumping INF DriverVer -> {DRIVER_VER_STR} (AddReg untouched) & generating CatalogVersion 2.0...")
    inf_raw, inf_enc = read_inf_raw(inf_path)
    inf_new = bump_driver_ver(inf_raw, DRIVER_VER_STR, date_str=DRIVER_DATE)
    assert f"{DRIVER_DATE},{DRIVER_VER_STR}" in inf_new
    write_inf_raw(inf_path, inf_new, inf_enc)

    # Automated post-sign PE vs INF version verification
    verify_final_pe_and_inf_version(sys_path, inf_path)

    hwids = extract_inf_hwids(inf_new)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V98.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    build_signed_cat_v2(entries, hwids, str(cat_path), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_path)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(
            ["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_path), "-in", str(DST_V98 / pe_name)]
        )
    cat_sha = sha256_file(cat_path)
    print(f"      qcdx8480.cat   SHA256 = {cat_sha}")

    print(f"[7/7] Building fast-upload delta zip -> {DELTA_ZIP}")
    DELTA_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if DELTA_ZIP.exists():
        DELTA_ZIP.unlink()
    with zipfile.ZipFile(DELTA_ZIP, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(DST_V98 / fn, arcname=fn)
    print(f"DONE: {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
