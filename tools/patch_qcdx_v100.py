#!/usr/bin/env python3
"""
patch_qcdx_v100.py — Fail-Closed Patcher for NP05J SM8750 Iris VPU35 Full 4-Codec
(H.264 + VP9 + HEVC + AV1) on Appended PE Section #13 (.xlat @ VA 0x14095A000):

  v32.0.181.100 upgrades over v99:
  - [XLAT-TEARDOWN]: Holds DXVA_CMD_SESSION_END_V2's paired DXVA_CMD_CLOSE_FENCE_V2
    as FENCE_WAIT_CLOSE until Xtensa finishes HFI_CMD_STOP (both ports), internal/persist
    buffer return tracking (+ HFI_BUF_HOST_FLAG_RELEASE fallback for any unreturned
    port-1 internal buffer), and HFI_CMD_CLOSE ACK — eliminating CB_1940 WRITE
    Translation Faults (FAR=0x25EB0600 inside VP9 PERSIST) from premature VedUnmapMemRegion!
  - [XLAT-PIXELCB]: Separates HFI_BUF_HOST_FLAGS_CB_NON_SECURE_PIXEL (0x2000) for
    HFI_BUFFER_RAW output surfaces dynamically matched against qcdxkm8480 VedVcmReserveMemory's
    actual SMMU context bank index (pVcmHandle+0x5C: 1=CB_1947 -> 0x2000, 0=CB_1940 -> 0x0200),
    keeping bitstream/internal/persist/FG-DPB buffers on CB_NON_SEC (0x0200).
  - [XLAT-UNMAP-DIAG]: Logs C2XLAT UNMAP_RACE in XlatCallVcmUnmap if Windows ever unmaps
    an active/closing session's internal/persist buffer prior to HFI_CMD_CLOSE.
  - Preserves all audited v99 hooks ([P12a..f], [P13] VP9, [P14] HEVC, [FIX-KMD1..4]),
    Option A PE Section #13 (.xlat, DVRT 12:0x30B0 untouched), Zero-Overlap Guard,
    PE CheckSum, leaf signing (-st 1704067200), post-sign PE-vs-INF check (32.0.181.100),
    and CatalogVersion 2.0 osslsigncode verify -catalog.
"""
from __future__ import annotations

import hashlib
import os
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
DST_V100 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v100"
XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat"
BUILD_DIR = ROOT / "scratch" / "vpu_c2_xlat_v100_build"
DELTA_ZIP = ROOT / "scratch" / "qcdx_v100_delta.zip"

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
VA_XLAT_BASE = 0x14095A000
RVA_XLAT_BASE = 0x0095A000
XLAT_MAX_SIZE = 0x10000  # 64 KiB cap inside appended non-paged RX .xlat section

DRIVER_DATE = "12/19/2026"
DRIVER_VER_STR = "32.0.181.100"
VER_MS_EXPECTED = 0x00200000  # 32.0
VER_LS_OLD = 0x00B5004E       # 181.78
VER_LS_NEW = 0x00B50064       # 181.100

VA_TRY_WRITE = 0x14009A730  # pacibsp (0xd503237f)
VA_TRY_READ = 0x1400996B8   # pacibsp (0xd503237f)
VA_VCM_MAP_CALL = 0x14006D6B4    # blr x15 (0xd63f01e0) in VedMapMemRegion
VA_VCM_UNMAP_CALL = 0x14006E08C  # blr x15 (0xd63f01e0) in VedUnmapMemRegion

VA_ORIG_WRITE = 0x140001144  # DxKmdAto slack: pacibsp; b 0x14009a734
VA_ORIG_READ = 0x140001164   # DxKmdAto slack: pacibsp; b 0x1400996bc

VA_CRT_SLOT = 0x1406EE100    # .CRT+0x100 slack (non-paged RW)
XLAT_MAGIC_V2 = 0x3258504E   # 'NPX2'
XLAT_VERSION_V2 = 2

PACIBSP = 0xD503237F
ARM64_NOP = 0xD503201F
ARM64_BLR_X15 = 0xD63F01E0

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


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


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
    struct.pack_into("<I", data, idx + 12, new_ls)
    struct.pack_into("<I", data, idx + 20, new_ls)
    print(
        f"  [VER] Bumped PE VS_FIXEDFILEINFO @ 0x{idx:x}: "
        f"fls 0x{fls:08x} -> 0x{new_ls:08x}, pls 0x{pls:08x} -> 0x{new_ls:08x} (pms=0x{pms:08x})"
    )


def append_xlat_section_option_a(buf: bytearray, xlat_blob: bytes) -> None:
    """
    Append PE section #13 (`.xlat` at RVA 0x95A000, non-paged RX 0x68000020) using Option A:
    shift PE headers [0x118..0x400) -> [0x80..0x368) (e_lfanew = 0x80, zero raw-data shift).
    """
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    assert e_lfanew == 0x118, f"Unexpected e_lfanew: 0x{e_lfanew:x}"
    assert buf[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"
    num_sec = struct.unpack_from("<H", buf, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", buf, e_lfanew + 20)[0]
    assert num_sec == 12 and opt_sz == 0xF0, f"Unexpected PE layout: sec={num_sec} opt=0x{opt_sz:x}"

    sec_table_old = e_lfanew + 24 + opt_sz  # 0x220
    sec_table_end_old = sec_table_old + num_sec * 40  # 0x400
    assert sec_table_old == 0x220 and sec_table_end_old == 0x400
    size_of_headers = struct.unpack_from("<I", buf, e_lfanew + 24 + 60)[0]
    size_of_image = struct.unpack_from("<I", buf, e_lfanew + 24 + 56)[0]
    size_of_code = struct.unpack_from("<I", buf, e_lfanew + 24 + 4)[0]
    assert size_of_headers == 0x400
    assert size_of_image == RVA_XLAT_BASE, f"Expected SizeOfImage 0x{RVA_XLAT_BASE:x}, got 0x{size_of_image:x}"
    assert len(buf) == 0x807400, f"Expected unsigned PE length 0x807400, got 0x{len(buf):x}"

    # Shift PE headers [0x118..0x400) -> [0x80..0x368)
    new_lfanew = 0x80
    hdr_bytes = bytes(buf[e_lfanew:sec_table_end_old])  # 0x2E8 bytes
    buf[new_lfanew : new_lfanew + len(hdr_bytes)] = hdr_bytes
    buf[new_lfanew + len(hdr_bytes) : 0x400] = b"\x00" * (0x400 - (new_lfanew + len(hdr_bytes)))
    struct.pack_into("<I", buf, 0x3C, new_lfanew)

    raw_off = len(buf)  # 0x807400 (already 0x200 aligned)
    assert (raw_off % 0x200) == 0
    virt_sz = len(xlat_blob)
    raw_sz = align_up(virt_sz, 0x200)
    new_img_sz = RVA_XLAT_BASE + align_up(virt_sz, 0x1000)
    new_code_sz = size_of_code + raw_sz

    # Update NumberOfSections, SizeOfCode, SizeOfImage
    struct.pack_into("<H", buf, new_lfanew + 6, 13)
    struct.pack_into("<I", buf, new_lfanew + 24 + 4, new_code_sz)
    struct.pack_into("<I", buf, new_lfanew + 24 + 56, new_img_sz)

    # Write section #13 header `.xlat` at 0x368..0x390
    sec13_off = new_lfanew + 24 + opt_sz + 12 * 40  # 0x368
    assert sec13_off == 0x368 and sec13_off + 40 <= 0x400
    sec13_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".xlat\x00\x00\x00",
        virt_sz,
        RVA_XLAT_BASE,
        raw_sz,
        raw_off,
        0,
        0,
        0,
        0,
        0x68000020,  # IMAGE_SCN_CNT_CODE | MEM_EXECUTE | MEM_READ | MEM_NOT_PAGED
    )
    buf[sec13_off : sec13_off + 40] = sec13_hdr

    # Append padded raw bytes
    buf.extend(xlat_blob)
    buf.extend(b"\x00" * (raw_sz - virt_sz))
    print(
        f"  [XLAT] Appended PE section #13 '.xlat': VA=0x{VA_XLAT_BASE:x} VSize=0x{virt_sz:x} "
        f"RawOff=0x{raw_off:x} RawSize=0x{raw_sz:x} SizeOfImage=0x{new_img_sz:x} (e_lfanew=0x80)"
    )


def verify_final_pe_and_inf_version(sys_path: Path, inf_path: Path) -> None:
    """Fail-closed post-sign verification that PE VS_FIXEDFILEINFO, .xlat section #13, DVRT, and INF match."""
    signed_bytes = sys_path.read_bytes()
    idx, fms, fls, pms, pls = parse_fixed_file_info(signed_bytes)
    assert fms == VER_MS_EXPECTED, f"Signed PE dwFileVersionMS mismatch: 0x{fms:08x}"
    assert fls == VER_LS_NEW, f"Signed PE dwFileVersionLS mismatch: 0x{fls:08x} != 0x{VER_LS_NEW:08x}"
    assert pls == VER_LS_NEW, f"Signed PE dwProductVersionLS mismatch: 0x{pls:08x} != 0x{VER_LS_NEW:08x}"

    pe_v = pefile.PE(data=signed_bytes, fast_load=False)
    try:
        assert pe_v.verify_checksum(), "Signed PE CheckSum verification failed!"
        assert pe_v.FILE_HEADER.NumberOfSections == 13, (
            f"Expected 13 sections, got {pe_v.FILE_HEADER.NumberOfSections}"
        )
        xlat_sec = pe_v.sections[12]
        assert xlat_sec.Name.rstrip(b"\x00") == b".xlat"
        assert xlat_sec.VirtualAddress == RVA_XLAT_BASE
        assert xlat_sec.Characteristics == 0x68000020
        lc = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0, (
            f"Signed PE DVRT mismatch: {lc.DynamicValueRelocTableSection}:0x{lc.DynamicValueRelocTableOffset:x}"
        )
        assert hasattr(pe_v, "VS_FIXEDFILEINFO") and len(pe_v.VS_FIXEDFILEINFO) == 1, (
            "Signed PE missing parsed VS_FIXEDFILEINFO resource!"
        )
        ffi = pe_v.VS_FIXEDFILEINFO[0]
        assert ffi.FileVersionMS == VER_MS_EXPECTED
        assert ffi.FileVersionLS == VER_LS_NEW
        assert ffi.ProductVersionLS == VER_LS_NEW
    finally:
        pe_v.close()

    inf_disk, _ = read_inf_raw(inf_path)
    expected_inf_ver = f"{DRIVER_DATE},{DRIVER_VER_STR}"
    assert expected_inf_ver in inf_disk, f"INF on disk missing {expected_inf_ver}!"

    print(
        f"  [PASS] Post-sign PE vs INF sync: 13 sections (.xlat @ 0x{VA_XLAT_BASE:x}), "
        f"fms=0x{fms:08x} fls=0x{fls:08x} pls=0x{pls:08x} == INF '{expected_inf_ver}', DVRT 12:0x30B0 intact"
    )


def compile_and_audit_xlat() -> tuple[bytes, int, int, int, int]:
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
        "-DXLAT_ENABLE_HEVC=1",
        "-DXLAT_ENABLE_AV1=1",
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
        str(XLAT_DIR / "vpu_c2_xlat_xlat.ld"),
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
    va_vcm_map = syms.get("XlatCallVcmMap")
    va_vcm_unmap = syms.get("XlatCallVcmUnmap")
    assert va_on_write == VA_XLAT_BASE, f"Expected XlatOnWrite at 0x{VA_XLAT_BASE:x}, got {va_on_write}"
    assert va_on_read is not None and va_on_read > VA_XLAT_BASE
    assert va_vcm_map is not None and va_vcm_map > VA_XLAT_BASE
    assert va_vcm_unmap is not None and va_vcm_unmap > VA_XLAT_BASE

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
    assert 0 < len(blob) <= XLAT_MAX_SIZE, (
        f"Translator blob size {len(blob)} (0x{len(blob):x}) exceeds .xlat cap 0x{XLAT_MAX_SIZE:x}"
    )
    print(
        f"  [BUILD] vpu_c2_xlat.bin = {len(blob):,} bytes (0x{len(blob):x} <= 0x{XLAT_MAX_SIZE:x}), "
        f"0 relocs, 0 x18, 0 FP/SIMD | OnWrite=0x{va_on_write:x} OnRead=0x{va_on_read:x} "
        f"VcmMap=0x{va_vcm_map:x} VcmUnmap=0x{va_vcm_unmap:x}"
    )
    return blob, va_on_write, va_on_read, va_vcm_map, va_vcm_unmap


def stage_tree_hardlink_untouched(src: Path, dst: Path) -> None:
    """Copy modified files (qcdxkm8480.sys, qcdx8480.inf) and hardlink untouched UMD DLLs to conserve disk space."""
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True, exist_ok=True)
    copy_names = {"qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"}
    for item in src.iterdir():
        target = dst / item.name
        if item.is_file():
            if item.name.lower() in copy_names:
                shutil.copy2(item, target)
            else:
                os.link(item, target)
        elif item.is_dir():
            shutil.copytree(item, target)


def main() -> int:
    if not SRC_V78.is_dir():
        print(f"ERROR: source v78 missing: {SRC_V78}", file=sys.stderr)
        return 1

    print("[1/7] Compiling & auditing standalone ARM64 4-codec C2 HFIv2 translator...")
    xlat_blob, va_on_write, va_on_read, va_vcm_map, va_vcm_unmap = compile_and_audit_xlat()

    print(f"[2/7] Staging v78 -> {DST_V100} (hardlinking untouched UMD DLLs)")
    stage_tree_hardlink_untouched(SRC_V78, DST_V100)

    sys_path = DST_V100 / "qcdxkm8480.sys"
    inf_path = DST_V100 / "qcdx8480.inf"
    cat_path = DST_V100 / "qcdx8480.cat"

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

    # Verify section headers & bump DxKmdAto / .CRT VirtualSize & .CRT RW permissions BEFORE shifting PE headers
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

    dx_hdr_off = dx_sec.get_file_offset()
    crt_hdr_off = crt_sec.get_file_offset()
    struct.pack_into("<I", buf, dx_hdr_off + 8, 0x1F0)
    struct.pack_into("<I", buf, crt_hdr_off + 8, 0x140)
    struct.pack_into("<I", buf, crt_hdr_off + 36, 0xC8000040)

    print("[3/7] Applying [P12a..f], [P13] VP9, [P14] HEVC, [FIX-KMD1..4], and appending PE section #13 (.xlat)...")
    # 3a. [P12a..f] entry hooks, OrigWriteTramp/OrigReadTramp, and VcmMap/VcmUnmap hooks
    p12_patches = [
        (VA_TRY_WRITE, PACIBSP, enc_b(VA_TRY_WRITE, va_on_write), f"[P12a] TryWrite -> b XlatOnWrite (0x{va_on_write:x})"),
        (VA_TRY_READ, PACIBSP, enc_b(VA_TRY_READ, va_on_read), f"[P12b] TryRead  -> b XlatOnRead  (0x{va_on_read:x})"),
        (VA_ORIG_WRITE + 0, 0x00000000, PACIBSP, "[P12c+0] OrigWriteTramp: pacibsp"),
        (VA_ORIG_WRITE + 4, 0x00000000, enc_b(VA_ORIG_WRITE + 4, VA_TRY_WRITE + 4), "[P12c+4] OrigWriteTramp: b TryWrite+4"),
        (VA_ORIG_READ + 0, 0x00000000, PACIBSP, "[P12d+0] OrigReadTramp: pacibsp"),
        (VA_ORIG_READ + 4, 0x00000000, enc_b(VA_ORIG_READ + 4, VA_TRY_READ + 4), "[P12d+4] OrigReadTramp: b TryRead+4"),
        (VA_VCM_MAP_CALL, ARM64_BLR_X15, enc_bl(VA_VCM_MAP_CALL, va_vcm_map), f"[P12e] VedMapMemRegion -> bl XlatCallVcmMap (0x{va_vcm_map:x})"),
        (VA_VCM_UNMAP_CALL, ARM64_BLR_X15, enc_bl(VA_VCM_UNMAP_CALL, va_vcm_unmap), f"[P12f] VedUnmapMemRegion -> bl XlatCallVcmUnmap (0x{va_vcm_unmap:x})"),
    ]
    for va, exp_w, new_w, desc in p12_patches:
        patch_word(va, exp_w, new_w, desc)

    # 3b. Stamp XLAT_CRT_SLOT in .CRT+0x100 (VA 0x1406ee100)
    crt_rva = VA_CRT_SLOT - image_base
    check_zero_overlap(crt_rva, crt_rva + 64, "XLAT_CRT_SLOT")
    crt_foff = pe.get_offset_from_rva(crt_rva)
    assert crt_foff is not None
    assert all(b == 0 for b in buf[crt_foff : crt_foff + 64]), ".CRT slack not zero!"
    struct.pack_into("<IIQII", buf, crt_foff, XLAT_MAGIC_V2, XLAT_VERSION_V2, 0, 0, 0)
    print(f"  0x{VA_CRT_SLOT:x} (foff 0x{crt_foff:x}): XLAT_CRT_SLOT Magic='NPX2' Ver=2 Ctx=0 Flags=0")

    # 3c. [P13] VP9 HFI_BUFFER_PERSIST_VP9D 0x880000 -> 0x8E0000
    for va, exp_w, new_w, desc in (
        (0x14080B2F0, 0x52A0111B, 0x52A011DB, "[P13-1] VP9 PERSIST mov w27, #0x880000 -> #0x8e0000"),
        (0x14080B47C, 0x52A01101, 0x52A011C1, "[P13-2] VP9 PERSIST mov w1,  #0x880000 -> #0x8e0000"),
        (0x14080B4AC, 0x52A01104, 0x52A011C4, "[P13-3] VP9 PERSIST mov w4,  #0x880000 -> #0x8e0000"),
    ):
        patch_word(va, exp_w, new_w, desc)

    # 3d. [P14] HEVC HFI_BUFFER_PERSIST_H265D 0x3D100 -> 0xB5100 (+0x78000 for 0xAD100 PERSIST + 4KB align slack)
    patch_word(
        0x14080B6EC,
        0x1140F529,
        0x1142D529,
        "[P14] HEVC PERSIST add w9, w9, #0x3d, lsl #12 -> #0xb5, lsl #12",
    )

    # 3e. [FIX-KMD1..4]
    for va, exp_w, new_w, desc in (
        (0x1407DC540, 0x11400509, 0x11410509, "[FIX-KMD1-1] BUF_1B0 offset #1,lsl#12 -> #0x41,lsl#12"),
        (0x1407DC550, 0x91400508, 0x91410508, "[FIX-KMD1-2] BUF_1B0 offset #1,lsl#12 -> #0x41,lsl#12"),
    ):
        patch_word(va, exp_w, new_w, desc)

    check_zero_overlap(p9z_slack_rva, p9z_slack_end_rva, "[FIX-KMD2] reclaimed .text slack 0x1402c7f40..0x1402c7ffc")
    p9z_slack_foff = pe.get_offset_from_rva(p9z_slack_rva)
    assert p9z_slack_foff is not None
    head_w = struct.unpack_from("<I", buf, p9z_slack_foff)[0]
    tail_w = struct.unpack_from("<I", buf, p9z_slack_foff + (VA_P9Z_SLACK_END - VA_P9Z_CAVE) - 4)[0]
    assert head_w == 0x7100071F and tail_w == 0x17FB4A08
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
    patch_word(0x140077498, ARM64_NOP, 0x35001228, "[FIX-KMD3] Restore VedPreResetEngine cbnz w8, #0x1400776dc")
    patch_word(0x1402C8D58, 0x52800075, ARM64_NOP, "[FIX-KMD4-1] Clean dead mov w21, #3 -> nop")
    patch_word(0x1407D32D0, enc_b(0x1407D32D0, VA_DEAD_FOTHK_STUB), 0x52802327, "[FIX-KMD4-2] Restore mov w7, #0x119")
    for i, exp_w in enumerate(DEAD_FOTHK_EXPECTED):
        patch_word(VA_DEAD_FOTHK_STUB + i * 4, exp_w, 0x00000000, f"[FIX-KMD4-3] Zero dead fothk word[{i}]")

    print(
        f"  [PASS] Zero-Overlap Guard: {len(checked_ranges)} patch ranges x "
        f"(DVRT={len(prot['dvrt_ranges'])}, .reloc={len(prot['reloc_ranges'])}, "
        f"IAT={len(prot['iat_ranges'])}, GFIDS={len(cfg_rvas)}) = 0 overlaps!"
    )

    bump_pe_version(buf, VER_LS_OLD, VER_LS_NEW)
    pe.close()

    # 3f. Option A PE section #13 `.xlat` append (after all raw-offset patches!)
    append_xlat_section_option_a(buf, xlat_blob)

    pe2 = pefile.PE(data=bytes(buf), fast_load=False)
    chk = pe2.generate_checksum()
    pe2.OPTIONAL_HEADER.CheckSum = chk
    lc = pe2.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0, (
        f"DVRT corrupted: {lc.DynamicValueRelocTableSection}:0x{lc.DynamicValueRelocTableOffset:x}"
    )
    assert pe2.FILE_HEADER.NumberOfSections == 13
    out_unsigned = bytes(pe2.write())
    pe2.close()
    print(f"[4/7] Verified 13-section PE (CheckSum=0x{chk:08x}, DVRT 12:0x30B0 intact)")

    print("[5/7] Leaf-signing qcdxkm8480.sys (-st 1704067200)...")
    sign_pe_with_np05j_ca(
        out_unsigned,
        sys_path,
        f"NP05J SM8750 EL1 qcdxkm8480.sys v{DRIVER_VER_STR} (4-Codec H.264+VP9+HEVC+AV1 .xlat C2 HFIv2 + CloseFence + PixelCB)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(sys_path)])
    sys_sha = sha256_file(sys_path)
    print(f"      qcdxkm8480.sys SHA256 = {sys_sha}")

    print(f"[6/7] Bumping INF DriverVer -> {DRIVER_VER_STR} (AddReg untouched) & generating CatalogVersion 2.0...")
    inf_raw, inf_enc = read_inf_raw(inf_path)
    inf_new = bump_driver_ver(inf_raw, DRIVER_VER_STR, date_str=DRIVER_DATE)
    assert f"{DRIVER_DATE},{DRIVER_VER_STR}" in inf_new
    write_inf_raw(inf_path, inf_new, inf_enc)

    verify_final_pe_and_inf_version(sys_path, inf_path)

    hwids = extract_inf_hwids(inf_new)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V100.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    build_signed_cat_v2(entries, hwids, str(cat_path), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_path)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(
            ["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_path), "-in", str(DST_V100 / pe_name)]
        )
    cat_sha = sha256_file(cat_path)
    print(f"      qcdx8480.cat   SHA256 = {cat_sha}")

    print(f"[7/7] Building fast-upload delta zip -> {DELTA_ZIP}")
    DELTA_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if DELTA_ZIP.exists():
        DELTA_ZIP.unlink()
    with zipfile.ZipFile(DELTA_ZIP, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(DST_V100 / fn, arcname=fn)
    print(f"DONE: {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
