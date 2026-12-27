#!/usr/bin/env python3
"""
patch_qcdx_v81.py — Standalone In-Binary SM8750 Iris VPU35 Android C2 HFIv2 Runtime Translator
patched directly into qcdxkm8480.sys (v32.0.181.78 -> v32.0.181.92):

  - Compiles & links tools/vpu_c2_xlat/vpu_c2_xlat.c at exact VA 0x1400EF100
    (inside dead 64 KB SC8480XP-only Ved2Av1eHwl non-paged .text cave).
  - 100% KASLR-safe PC-relative ARM64 code (0 relocations, 0 x18 touches, -mgeneral-regs-only).
  - 100% self-contained inside qcdxkm8480.sys (ZERO external driver dependency;
    .CRT+0x100 Magic='NPX2' so qcpep8750 v6.12.x ignores it cleanly).
  - Fail-closed expected-word checks, Zero-Overlap Guard (DVRT/.reloc/IAT),
    DVRT 12:0x30B0 integrity check, PE CheckSum, leaf signing (-st 1704067200),
    and CatalogVersion 2.0 verification.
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
DST_V82 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v92"
XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat"
BUILD_DIR = ROOT / "scratch" / "vpu_c2_xlat_build"
DELTA_ZIP = ROOT / "scratch" / "qcdx_v92_delta.zip"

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
CAVE_MAX_SIZE = 0x2DE8  # 56 KB cap inside 0x1400EE000..0x1400FE000 dead Ved2Av1eHwl .text cave

VA_TRY_WRITE = 0x14009A730  # pacibsp (0xd503237f)
VA_TRY_READ = 0x1400996B8   # pacibsp (0xd503237f)

VA_ORIG_WRITE = 0x140001144  # DxKmdAto slack: pacibsp; b 0x14009a734
VA_ORIG_READ = 0x140001164   # DxKmdAto slack: pacibsp; b 0x1400996bc

VA_CRT_SLOT = 0x1406EE100    # .CRT+0x100 slack (non-paged RW)
XLAT_MAGIC_V2 = 0x3258504E   # 'NPX2'
XLAT_VERSION_V2 = 2

PACIBSP = 0xD503237F


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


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
        raise RuntimeError(f"FAIL-CLOSED: x18 KPCR register touched!\n" + "\n".join(x18_hits[:10]))
    if fp_hits:
        raise RuntimeError(f"FAIL-CLOSED: FP/SIMD register touched!\n" + "\n".join(fp_hits[:10]))

    blob = flat.read_bytes()
    assert 0 < len(blob) <= CAVE_MAX_SIZE, f"Translator blob size 0x{len(blob):x} exceeds cap 0x{CAVE_MAX_SIZE:x}"
    print(
        f"  [BUILD] vpu_c2_xlat.bin = {len(blob):,} bytes (0x{len(blob):x}), "
        f"0 relocs, 0 x18, 0 FP/SIMD | XlatOnWrite=0x{va_on_write:x}, XlatOnRead=0x{va_on_read:x}"
    )
    return blob, va_on_write, va_on_read


def main() -> int:
    if not SRC_V78.is_dir():
        print(f"ERROR: source v78 missing: {SRC_V78}", file=sys.stderr)
        return 1

    print("[1/7] Compiling & auditing standalone ARM64 C2 HFIv2 translator...")
    xlat_blob, va_on_write, va_on_read = compile_and_audit_xlat()

    print(f"[2/7] Staging v78 -> {DST_V82}")
    if DST_V82.exists():
        shutil.rmtree(DST_V82)
    shutil.copytree(SRC_V78, DST_V82)

    sys_path = DST_V82 / "qcdxkm8480.sys"
    inf_path = DST_V82 / "qcdx8480.inf"
    cat_path = DST_V82 / "qcdx8480.cat"

    buf = bytearray(strip_pe_signature(sys_path))
    pe = pefile.PE(data=bytes(buf), fast_load=False)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    assert image_base == IMAGE_BASE, f"Unexpected ImageBase: {hex(image_base)}"
    prot = parse_pe_protected_ranges(pe, bytes(buf))
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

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

    # Verify section headers & bump DxKmdAto / .CRT VirtualSize & .CRT RW permissions
    text_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"][0]
    dx_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b"DxKmdAto"][0]
    crt_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".CRT"][0]
    assert dx_sec.Misc_VirtualSize == 0x128 and dx_sec.SizeOfRawData == 0x200
    assert crt_sec.Misc_VirtualSize == 0x8 and crt_sec.SizeOfRawData == 0x200
    assert crt_sec.Characteristics == 0x48000040
    # Verify translator cave is strictly inside non-paged RX .text
    cave_rva = VA_CAVE_BASE - image_base
    assert text_sec.VirtualAddress <= cave_rva and (cave_rva + len(xlat_blob)) <= (
        text_sec.VirtualAddress + text_sec.SizeOfRawData
    ), "Cave outside .text!"
    assert (text_sec.Characteristics & 0x60000020) == 0x60000020, "Unexpected .text characteristics"
    assert (text_sec.Characteristics & 0x02000000) == 0, ".text must not be discardable"

    dx_hdr_off = dx_sec.get_file_offset()
    crt_hdr_off = crt_sec.get_file_offset()
    struct.pack_into("<I", buf, dx_hdr_off + 8, 0x1F0)
    struct.pack_into("<I", buf, crt_hdr_off + 8, 0x140)
    struct.pack_into("<I", buf, crt_hdr_off + 36, 0xC8000040)

    print("[3/7] Injecting standalone translator into dead Ved2Av1eHwl .text cave (0x1400ef100)...")
    check_zero_overlap(cave_rva, cave_rva + len(xlat_blob), "vpu_c2_xlat cave")
    cave_foff = pe.get_offset_from_rva(cave_rva)
    assert cave_foff is not None
    buf[cave_foff : cave_foff + len(xlat_blob)] = xlat_blob
    print(f"  [CAVE] Wrote {len(xlat_blob):,} bytes at VA 0x{VA_CAVE_BASE:x}..0x{VA_CAVE_BASE + len(xlat_blob):x} (foff 0x{cave_foff:x}, 0 overlaps)")

    # Patch entry hooks & OrigWriteTramp / OrigReadTramp in DxKmdAto
    patches = [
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
    for va, exp_w, new_w, desc in patches:
        rva = va - image_base
        check_zero_overlap(rva, rva + 4, desc)
        foff = pe.get_offset_from_rva(rva)
        assert foff is not None
        cur_w = struct.unpack_from("<I", buf, foff)[0]
        if cur_w != exp_w:
            raise RuntimeError(
                f"FAIL-CLOSED MISMATCH at 0x{va:x} ({desc}): got 0x{cur_w:08x} ({dis1(va, cur_w)}), "
                f"expected 0x{exp_w:08x} ({dis1(va, exp_w)})"
            )
        struct.pack_into("<I", buf, foff, new_w)
        print(f"  0x{va:x} (foff 0x{foff:x}): {dis1(va, cur_w):34s} -> {dis1(va, new_w):34s} | {desc}")

    # Stamp XLAT_CRT_SLOT in .CRT+0x100 (VA 0x1406ee100)
    crt_rva = VA_CRT_SLOT - image_base
    check_zero_overlap(crt_rva, crt_rva + 64, "XLAT_CRT_SLOT")
    crt_foff = pe.get_offset_from_rva(crt_rva)
    assert crt_foff is not None
    assert all(b == 0 for b in buf[crt_foff : crt_foff + 64]), ".CRT slack not zero!"
    struct.pack_into("<IIQII", buf, crt_foff, XLAT_MAGIC_V2, XLAT_VERSION_V2, 0, 0, 0)
    print(f"  0x{VA_CRT_SLOT:x} (foff 0x{crt_foff:x}): XLAT_CRT_SLOT Magic='NPX2' Ver=2 Ctx=0 Flags=0")

    bump_pe_version(buf, 0x00B5004E, 0x00B5005C)
    pe.close()

    pe2 = pefile.PE(data=bytes(buf), fast_load=False)
    chk = pe2.generate_checksum()
    pe2.OPTIONAL_HEADER.CheckSum = chk
    lc = pe2.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
    out_unsigned = bytes(pe2.write())
    pe2.close()
    print(f"[4/7] Verified PE (CheckSum=0x{chk:08x}, DVRT 12:0x30B0 intact)")

    print("[5/7] Leaf-signing qcdxkm8480.sys (-st 1704067200)...")
    sign_pe_with_np05j_ca(
        out_unsigned,
        sys_path,
        "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.92 (Standalone In-Binary Android C2 HFIv2 Runtime Translator for Iris VPU35)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(sys_path)])
    print(f"      qcdxkm8480.sys SHA256 = {sha256_file(sys_path)[:16]}")

    print("[6/7] Bumping INF DriverVer -> 32.0.181.92 & generating CatalogVersion 2.0...")
    inf_raw, inf_enc = read_inf_raw(inf_path)
    inf_new = bump_driver_ver(inf_raw, "32.0.181.92", date_str="12/18/2026")
    assert "12/18/2026,32.0.181.92" in inf_new
    write_inf_raw(inf_path, inf_new, inf_enc)
    hwids = extract_inf_hwids(inf_new)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V82.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    build_signed_cat_v2(entries, hwids, str(cat_path), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_path)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_path), "-in", str(DST_V82 / pe_name)])
    print(f"      qcdx8480.cat SHA256 = {sha256_file(cat_path)[:16]}")

    print(f"[7/7] Building fast-upload delta zip -> {DELTA_ZIP}")
    DELTA_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if DELTA_ZIP.exists():
        DELTA_ZIP.unlink()
    with zipfile.ZipFile(DELTA_ZIP, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(DST_V82 / fn, arcname=fn)
    print(f"DONE: {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
