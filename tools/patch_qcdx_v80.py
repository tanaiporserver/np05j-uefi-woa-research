#!/usr/bin/env python3
"""
patch_qcdx_v80.py — Surgical fail-closed HFIv2 Runtime Translator hook on qcdxkm8480.sys
(v32.0.181.78 -> v32.0.181.80):

  Branched cleanly from v78 (where SM8750 Iris VPU35 PIL auth, VIDEO_CC, SMMU CB#13,
  and HFI_CMD_INIT 0x01000001 all succeed cleanly with CTRL_STATUS=0x40000001 and
  SFR="Init SFR msg, NOT an error\\n").

  Installs two 7-instruction fail-closed tail-call trampolines in non-paged executable
  section `DxKmdAto` slack (0x140001130..0x14000116b) and a 64-byte non-paged RW
  NP05J_VPU_HOOK_BLOCK in `.CRT` slack (0x1406ee100..0x1406ee13f):
    - Hook #1: VedHfiWQueueTryWrite (0x14009a730) -> HookBlock.OnWriteFn (offset +0x08)
      Passes &orig_write_trampoline in x5 (6th arg). If OnWriteFn == NULL, executes
      original `pacibsp; b 0x14009a734` (bit-for-bit identical to stock v78!).
    - Hook #2: VedHfiWQueueTryRead  (0x1400996b8) -> HookBlock.OnReadFn  (offset +0x10)
      Passes &orig_read_trampoline in x6 (7th arg). If OnReadFn == NULL, executes
      original `pacibsp; b 0x1400996bc` (bit-for-bit identical to stock v78!).

  The runtime protocol translator itself (DXVA-HFIv2 <-> SM8750 Android C2 HFIv2 for
  vpu35_4v.mbn) lives in signed EL1 kernel driver `qcpep8750.sys` (core/Np05jVpuXlat.c)
  and arms HookBlock atomically via PsSetLoadImageNotifyRoutine when qcdxkm8480.sys loads.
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
SRC_V78 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v78"
DST_V80 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v80"
DELTA_ZIP = ROOT / "scratch" / "qcdx_v80_delta.zip"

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

# Hook entry points in qcdxkm8480.sys (v78)
VA_TRY_WRITE = 0x14009A730  # pacibsp (0xd503233f)
VA_TRY_READ = 0x1400996B8   # pacibsp (0xd503233f)

# Trampoline cave in non-paged RX section `DxKmdAto` (0x140001000, rsz=0x200, vsz=0x128 -> 0x1f0)
VA_STUB_WRITE = 0x140001130
VA_ORIG_WRITE = 0x140001144
VA_STUB_READ = 0x140001150
VA_ORIG_READ = 0x140001164

# Control block in non-paged `.CRT` slack (0x1406ee000, rsz=0x200, vsz=0x8 -> 0x140, ch -> RW)
VA_HOOK_BLOCK = 0x1406EE100
HOOK_MAGIC = 0x4C58504E  # 'NPXL'
HOOK_VERSION = 1


def enc_adrp(pc: int, target_page: int, rd: int) -> int:
    delta = (target_page & ~0xFFF) - (pc & ~0xFFF)
    assert (delta & 0xFFF) == 0
    imm = delta >> 12
    assert -(1 << 20) <= imm < (1 << 20), f"ADRP out of range: {imm}"
    if imm < 0:
        imm += (1 << 21)
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def enc_adr(pc: int, target: int, rd: int) -> int:
    imm = target - pc
    assert -(1 << 20) <= imm < (1 << 20), f"ADR out of range: {imm}"
    if imm < 0:
        imm += (1 << 21)
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x10000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def enc_ldr_uimm64(rt: int, rn: int, byte_off: int) -> int:
    assert (byte_off & 7) == 0 and 0 <= byte_off < 0x8000
    imm12 = byte_off >> 3
    return 0xF9400000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def enc_cbz64(pc: int, target: int, rt: int) -> int:
    delta = target - pc
    assert (delta & 3) == 0
    imm19 = delta >> 2
    assert -(1 << 18) <= imm19 < (1 << 18)
    if imm19 < 0:
        imm19 += (1 << 19)
    return 0xB4000000 | ((imm19 & 0x7FFFF) << 5) | (rt & 0x1F)


def enc_br(rn: int) -> int:
    return 0xD61F0000 | ((rn & 0x1F) << 5)


PACIBSP = 0xD503237F


def build_trampolines() -> list[tuple[int, int, int, str]]:
    hook_page = VA_HOOK_BLOCK & ~0xFFF
    patches: list[tuple[int, int, int, str]] = []

    # Entry hooks (replace 1st insn `pacibsp` with `b stub`)
    patches.append((
        VA_TRY_WRITE,
        PACIBSP,
        enc_b(VA_TRY_WRITE, VA_STUB_WRITE),
        "[P11a] VedHfiWQueueTryWrite -> b stub_write (DxKmdAto)",
    ))
    patches.append((
        VA_TRY_READ,
        PACIBSP,
        enc_b(VA_TRY_READ, VA_STUB_READ),
        "[P11b] VedHfiWQueueTryRead  -> b stub_read  (DxKmdAto)",
    ))

    # stub_write at 0x140001130 (7 insns = 28 bytes)
    stub_write_insns = [
        (0x00, enc_adrp(VA_STUB_WRITE + 0x00, hook_page, 16), "adrp x16, HookBlock_page"),
        (0x04, enc_ldr_uimm64(16, 16, (VA_HOOK_BLOCK + 0x08) & 0xFFF), "ldr x16, [x16, #0x108] (OnWriteFn)"),
        (0x08, enc_cbz64(VA_STUB_WRITE + 0x08, VA_ORIG_WRITE, 16), "cbz x16, orig_write (fail-closed)"),
        (0x0C, enc_adr(VA_STUB_WRITE + 0x0C, VA_ORIG_WRITE, 5), "adr x5, orig_write (6th arg)"),
        (0x10, enc_br(16), "br x16 (tail-call OnWriteFn)"),
        (0x14, PACIBSP, "orig_write: pacibsp"),
        (0x18, enc_b(VA_ORIG_WRITE + 4, VA_TRY_WRITE + 4), "b VedHfiWQueueTryWrite+4"),
    ]
    for off, insn, desc in stub_write_insns:
        patches.append((VA_STUB_WRITE + off, 0x00000000, insn, f"[P11c+{off:02x}] {desc}"))

    # stub_read at 0x140001150 (7 insns = 28 bytes)
    stub_read_insns = [
        (0x00, enc_adrp(VA_STUB_READ + 0x00, hook_page, 16), "adrp x16, HookBlock_page"),
        (0x04, enc_ldr_uimm64(16, 16, (VA_HOOK_BLOCK + 0x10) & 0xFFF), "ldr x16, [x16, #0x110] (OnReadFn)"),
        (0x08, enc_cbz64(VA_STUB_READ + 0x08, VA_ORIG_READ, 16), "cbz x16, orig_read (fail-closed)"),
        (0x0C, enc_adr(VA_STUB_READ + 0x0C, VA_ORIG_READ, 6), "adr x6, orig_read (7th arg)"),
        (0x10, enc_br(16), "br x16 (tail-call OnReadFn)"),
        (0x14, PACIBSP, "orig_read: pacibsp"),
        (0x18, enc_b(VA_ORIG_READ + 4, VA_TRY_READ + 4), "b VedHfiWQueueTryRead+4"),
    ]
    for off, insn, desc in stub_read_insns:
        patches.append((VA_STUB_READ + off, 0x00000000, insn, f"[P11d+{off:02x}] {desc}"))

    return patches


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


def main() -> int:
    if not SRC_V78.is_dir():
        print(f"ERROR: source v78 missing: {SRC_V78}", file=sys.stderr)
        return 1

    print(f"[1/6] Staging v78 -> {DST_V80}")
    if DST_V80.exists():
        shutil.rmtree(DST_V80)
    shutil.copytree(SRC_V78, DST_V80)

    sys_path = DST_V80 / "qcdxkm8480.sys"
    inf_path = DST_V80 / "qcdx8480.inf"
    cat_path = DST_V80 / "qcdx8480.cat"

    buf = bytearray(strip_pe_signature(sys_path))
    pe = pefile.PE(data=bytes(buf), fast_load=False)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    assert image_base == IMAGE_BASE, f"Unexpected ImageBase: {hex(image_base)}"
    prot = parse_pe_protected_ranges(pe, bytes(buf))
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def dis1(va: int, word: int) -> str:
        insns = list(md.disasm(struct.pack("<I", word), va))
        return f"{insns[0].mnemonic} {insns[0].op_str}" if insns else f".word 0x{word:08x}"

    # Verify & update DxKmdAto and .CRT section headers (keeping SizeOfRawData & VirtualAddress unchanged!)
    dx_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b"DxKmdAto"][0]
    crt_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".CRT"][0]
    assert dx_sec.Misc_VirtualSize == 0x128 and dx_sec.SizeOfRawData == 0x200
    assert crt_sec.Misc_VirtualSize == 0x8 and crt_sec.SizeOfRawData == 0x200
    assert crt_sec.Characteristics == 0x48000040

    dx_hdr_off = dx_sec.get_file_offset()
    crt_hdr_off = crt_sec.get_file_offset()
    struct.pack_into("<I", buf, dx_hdr_off + 8, 0x1F0)
    struct.pack_into("<I", buf, crt_hdr_off + 8, 0x140)
    struct.pack_into("<I", buf, crt_hdr_off + 36, 0xC8000040)

    print("[2/6] Applying fail-closed [P11] HFIv2 Runtime Translator trampolines...")
    patches = build_trampolines()
    for va, exp_w, new_w, desc in patches:
        rva = va - image_base
        foff = pe.get_offset_from_rva(rva)
        if foff is None:
            raise RuntimeError(f"Unmapped RVA 0x{rva:x} ({desc})")
        for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
            for pr_start, pr_end, pr_name in prot[k]:
                if ranges_overlap(rva, rva + 4, pr_start, pr_end):
                    raise RuntimeError(f"OVERLAP GUARD: 0x{va:x} overlaps {k} {pr_name}")
        cur_w = struct.unpack_from("<I", buf, foff)[0]
        if cur_w != exp_w:
            raise RuntimeError(
                f"FAIL-CLOSED MISMATCH at 0x{va:x} ({desc}): got 0x{cur_w:08x} ({dis1(va, cur_w)}), "
                f"expected 0x{exp_w:08x} ({dis1(va, exp_w)})"
            )
        struct.pack_into("<I", buf, foff, new_w)
        print(f"  0x{va:x} (foff 0x{foff:x}): {dis1(va, cur_w):34s} -> {dis1(va, new_w):34s} | {desc}")

    # Stamp NP05J_VPU_HOOK_BLOCK in .CRT+0x100 (VA 0x1406ee100)
    hb_rva = VA_HOOK_BLOCK - image_base
    hb_foff = pe.get_offset_from_rva(hb_rva)
    assert hb_foff is not None
    for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
        for pr_start, pr_end, pr_name in prot[k]:
            if ranges_overlap(hb_rva, hb_rva + 64, pr_start, pr_end):
                raise RuntimeError(f"OVERLAP GUARD: HookBlock overlaps {k} {pr_name}")
    assert all(b == 0 for b in buf[hb_foff : hb_foff + 64]), "HookBlock .CRT slack not zero!"
    struct.pack_into("<IIQQ", buf, hb_foff, HOOK_MAGIC, HOOK_VERSION, 0, 0)
    print(f"  0x{VA_HOOK_BLOCK:x} (foff 0x{hb_foff:x}): NP05J_VPU_HOOK_BLOCK Magic='NPXL' Ver=1 OnWrite=0 OnRead=0")

    bump_pe_version(buf, 0x00B5004E, 0x00B50050)
    pe.close()

    pe2 = pefile.PE(data=bytes(buf), fast_load=False)
    chk = pe2.generate_checksum()
    pe2.OPTIONAL_HEADER.CheckSum = chk
    lc = pe2.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
    out_unsigned = bytes(pe2.write())
    pe2.close()
    print(f"[3/6] Verified PE (CheckSum=0x{chk:08x}, DVRT 12:0x30B0 intact)")

    print("[4/6] Leaf-signing qcdxkm8480.sys (-st 1704067200)...")
    sign_pe_with_np05j_ca(
        out_unsigned,
        sys_path,
        "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.80 (Fail-closed HFIv2 Runtime Translator hook in DxKmdAto/.CRT for Np05jVpuXlat)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(sys_path)])
    print(f"      qcdxkm8480.sys SHA256 = {sha256_file(sys_path)[:16]}")

    print("[5/6] Bumping INF DriverVer -> 32.0.181.80 & generating CatalogVersion 2.0...")
    inf_raw, inf_enc = read_inf_raw(inf_path)
    inf_new = bump_driver_ver(inf_raw, "32.0.181.80", date_str="12/18/2026")
    assert "12/18/2026,32.0.181.80" in inf_new
    write_inf_raw(inf_path, inf_new, inf_enc)
    hwids = extract_inf_hwids(inf_new)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V80.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    build_signed_cat_v2(entries, hwids, str(cat_path), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_path)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_path), "-in", str(DST_V80 / pe_name)])
    print(f"      qcdx8480.cat SHA256 = {sha256_file(cat_path)[:16]}")

    print(f"[6/6] Building fast-upload delta zip -> {DELTA_ZIP}")
    DELTA_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if DELTA_ZIP.exists():
        DELTA_ZIP.unlink()
    with zipfile.ZipFile(DELTA_ZIP, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(DST_V80 / fn, arcname=fn)
    print(f"DONE: {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
