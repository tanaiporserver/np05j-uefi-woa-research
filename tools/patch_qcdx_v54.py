#!/usr/bin/env python3
"""
patch_qcdx_v54.py — Surgical upgrade of qcdxkm8480.sys (v32.0.181.53 -> v32.0.181.54):
  1. Upgraded [P8a] at RVA 0x2C8D00 (fothk clean zero slack):
     - Sleep (w23 != 1): sends DCS 0x51 0x00 0x00 BEFORE DCS 0x28 0x00 (zeros HX8874 OLED DBV).
     - Wake  (w23 == 1): sends DCS 0x29 0x00 + DCS 0x51 <HI> <LO> (cached DBV or 0x0800).
     - Hooked from VA 0x14019A814 (DSIDriver_PowerUp).
  2. Upgraded [P8d2] wake tail at RVA 0x2C8E00 (fothk clean zero slack):
     - On w25 == 1 (wake), invokes 0x14012E780(w0=w26, w1=1, x2=x24) which calls
       0x140156C60 to reset dsBacklight state cleanly WITHOUT touching MDP pipes or
       calling 0x1401933B0 (DISP_OSAL_ResetEvent / KeClearEvent).
     - Hooked from VA 0x1402C7ED8 -> b #0x1402C8E00 -> b #0x14012C0F0.
  3. Bumps VS_FIXEDFILEINFO to 32.0.181.54, preserves DVRT (12 sec @ 0x30B0),
     recomputes PE CheckSum, leaf-signs KMD, bumps INFs to 12/15/2026,32.0.181.54,
     and rebuilds CatalogVersion 2.0 .cat for qcdx8480 & qcdxext_crd8480.
"""
from __future__ import annotations

import shutil
import struct
import sys
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
STG_S5 = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full"
GPU_BUILD = ROOT / "out" / "gpu_adreno830_build"
QCDX_DIR = STG_S5 / "qcdx8480"
CRD_DIR = STG_S5 / "qcdxext_crd8480"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
from adapt_gpu_work_np05j import (  # noqa: E402
    enc_adrp,
    enc_b,
    enc_bcond,
    enc_bl,
    enc_cbz,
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

VA_HOOK_P8A = 0x19A814
VA_CAVE_P8A = 0x2C8D00
VA_HOOK_P8D2 = 0x2C7ED8
VA_CAVE_P8D2 = 0x2C8E00


def build_p8a_v54_cave() -> list[int]:
    w: list[int] = []

    def pc() -> int:
        return VA_CAVE_P8A + len(w) * 4

    def emit(insn: int) -> None:
        w.append(insn)

    emit(0x7100071F)                              # cmp w24, #1 (Primary OLED)
    idx_fb1 = len(w); emit(0)                     # b.ne fallback
    emit(enc_adrp(pc(), 0x5D0AF8, 8))             # adrp x8, #0x5d0000
    emit(0xF9457D08)                              # ldr x8, [x8, #0xaf8]
    idx_fb2 = len(w); emit(0)                     # cbz x8, fallback
    emit(0xF9400509)                              # ldr x9, [x8, #8]
    idx_fb3 = len(w); emit(0)                     # cbz x9, fallback
    emit(0xF9400D09)                              # ldr x9, [x8, #0x18]
    idx_fb4 = len(w); emit(0)                     # cbz x9, fallback

    emit(0xD10043FF)                              # sub sp, sp, #0x10
    emit(0x710006FF)                              # cmp w23, #1
    idx_wake = len(w); emit(0)                    # b.eq wake_path

    # Sleep path (w23 != 1): DCS 0x51 00 00 -> DCS 0x28 00
    emit(0x52800A28)                              # mov w8, #0x51
    emit(0xB90003E8)                              # str w8, [sp] ({0x51,0x00,0x00,0x00})
    emit(0x52800020)                              # mov w0, #1
    emit(0xAA1503E1)                              # mov x1, x21
    emit(0x52800722)                              # mov w2, #0x39
    emit(0x910003E3)                              # mov x3, sp
    emit(0x52800064)                              # mov w4, #3
    emit(0x52860205)                              # mov w5, #0x3010
    emit(enc_bl(pc(), 0x1B3280))                  # bl DSIDriver_Write

    emit(0x52800508)                              # mov w8, #0x28
    emit(0x790003E8)                              # strh w8, [sp] ({0x28,0x00})
    emit(0x52800020)                              # mov w0, #1
    emit(0xAA1503E1)                              # mov x1, x21
    emit(0x528000A2)                              # mov w2, #5
    emit(0x910003E3)                              # mov x3, sp
    emit(0x52800044)                              # mov w4, #2
    emit(0x52860205)                              # mov w5, #0x3010
    emit(enc_bl(pc(), 0x1B3280))                  # bl DSIDriver_Write

    emit(0x910043FF)                              # add sp, sp, #0x10
    emit(0x52800075)                              # mov w21, #3
    emit(enc_b(pc(), 0x19A95C))                   # b DSIDriver_PowerUp clean return

    # Wake path (w23 == 1): DCS 0x29 00 -> DCS 0x51 <HI> <LO>
    wake_rva = pc()
    emit(0x52800528)                              # mov w8, #0x29
    emit(0x790003E8)                              # strh w8, [sp] ({0x29,0x00})
    emit(0x52800020)                              # mov w0, #1
    emit(0xAA1503E1)                              # mov x1, x21
    emit(0x528000A2)                              # mov w2, #5
    emit(0x910003E3)                              # mov x3, sp
    emit(0x52800044)                              # mov w4, #2
    emit(0x52860205)                              # mov w5, #0x3010
    emit(enc_bl(pc(), 0x1B3280))                  # bl DSIDriver_Write

    emit(enc_adrp(pc(), 0x5C0058, 8))             # adrp x8, #0x5c0000
    emit(0xB9405908)                              # ldr w8, [x8, #0x58]
    idx_dbv = len(w); emit(0)                     # cbnz w8, have_dbv
    emit(0x52810008)                              # mov w8, #0x800
    have_dbv_rva = pc()
    emit(0x52800A29)                              # mov w9, #0x51
    emit(0x390003E9)                              # strb w9, [sp]
    emit(0x53083D09)                              # ubfx w9, w8, #8, #8
    emit(0x390007E9)                              # strb w9, [sp, #1]
    emit(0x39000BE8)                              # strb w8, [sp, #2]
    emit(0x52800020)                              # mov w0, #1
    emit(0xAA1503E1)                              # mov x1, x21
    emit(0x52800722)                              # mov w2, #0x39
    emit(0x910003E3)                              # mov x3, sp
    emit(0x52800064)                              # mov w4, #3
    emit(0x52860205)                              # mov w5, #0x3010
    emit(enc_bl(pc(), 0x1B3280))                  # bl DSIDriver_Write

    emit(0x910043FF)                              # add sp, sp, #0x10
    emit(enc_b(pc(), 0x19A88C))                   # b DSIDriver_PowerUp on-state epilogue

    fb_rva = pc()
    emit(0x710006FF)                              # cmp w23, #1 (displaced 0x19A814)
    emit(enc_b(pc(), 0x19A818))                   # b #0x14019a818

    w[idx_fb1] = enc_bcond(VA_CAVE_P8A + idx_fb1 * 4, fb_rva, 1)
    w[idx_fb2] = enc_cbz(VA_CAVE_P8A + idx_fb2 * 4, fb_rva, 8, is64=True)
    w[idx_fb3] = enc_cbz(VA_CAVE_P8A + idx_fb3 * 4, fb_rva, 9, is64=True)
    w[idx_fb4] = enc_cbz(VA_CAVE_P8A + idx_fb4 * 4, fb_rva, 9, is64=True)
    w[idx_wake] = enc_bcond(VA_CAVE_P8A + idx_wake * 4, wake_rva, 0)
    w[idx_dbv] = enc_cbz(VA_CAVE_P8A + idx_dbv * 4, have_dbv_rva, 8, is64=False, nz=True)

    assert len(w) * 4 <= 0x100, f"P8a cave exceeds 256B: {len(w)*4}"
    return w


def build_p8d2_v54_cave() -> list[int]:
    w: list[int] = []

    def pc() -> int:
        return VA_CAVE_P8D2 + len(w) * 4

    w.append(0x7100073F)                          # cmp w25, #1
    w.append(enc_bcond(pc(), VA_CAVE_P8D2 + 12, 0))  # b.eq #0x2c8e0c
    w.append(enc_b(pc(), 0x12C0F0))               # b #0x14012c0f0 (+-128MB)
    w.append(0xAA1803E2)                          # mov x2, x24
    w.append(0x52800021)                          # mov w1, #1
    w.append(0x2A1A03E0)                          # mov w0, w26
    w.append(enc_bl(pc(), 0x12E780))              # bl #0x14012e780 (dsBacklight reset, NO pipe wipe)
    w.append(enc_b(pc(), 0x12C0F0))               # b #0x14012c0f0 (still skips KeClearEvent!)
    assert len(w) * 4 == 32
    return w


def patch_kmd() -> None:
    kmd_p = QCDX_DIR / "qcdxkm8480.sys"
    unsigned = strip_pe_signature(kmd_p)
    buf = bytearray(unsigned)
    pe = pefile.PE(data=bytes(buf), fast_load=False)

    assert pe.FILE_HEADER.NumberOfSections == 12
    lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
    assert struct.unpack_from("<II", buf, pe.get_offset_from_rva(0x785110)) == (0x927CED28, 0xF9000288)

    p8a_words = build_p8a_v54_cave()
    p8d2_words = build_p8d2_v54_cave()
    p8a_bytes = b"".join(struct.pack("<I", x) for x in p8a_words)
    p8d2_bytes = b"".join(struct.pack("<I", x) for x in p8d2_words)

    prot = parse_pe_protected_ranges(pe, bytes(buf))
    check_specs = [
        (VA_HOOK_P8A, VA_HOOK_P8A + 4, "P8a hook @ 0x19A814", True),
        (VA_HOOK_P8D2, VA_HOOK_P8D2 + 4, "P8d2 hook @ 0x2C7ED8", True),
        (VA_CAVE_P8A, VA_CAVE_P8A + len(p8a_bytes), "P8a v54 cave @ 0x2C8D00", False),
        (VA_CAVE_P8D2, VA_CAVE_P8D2 + len(p8d2_bytes), "P8d2 v54 cave @ 0x2C8E00", False),
    ]
    for r0, r1, label, chk_fothk in check_specs:
        kinds = ("dvrt_ranges", "reloc_ranges", "iat_ranges", "fothk_ranges") if chk_fothk else ("dvrt_ranges", "reloc_ranges", "iat_ranges")
        for k in kinds:
            for b0, b1, desc in prot[k]:
                assert not ranges_overlap(r0, r1, b0, b1), (
                    f"OVERLAP: {label} [{r0:#x}..{r1:#x}) overlaps {k} {desc} [{b0:#x}..{b1:#x})!"
                )
    print(
        f"[PASS] Zero-Overlap Guard: 4 ranges x (DVRT={len(prot['dvrt_ranges'])}, "
        f".reloc={len(prot['reloc_ranges'])}, IAT={len(prot['iat_ranges'])}) = 0 overlaps!"
    )

    off_hook_p8a = pe.get_offset_from_rva(VA_HOOK_P8A)
    off_hook_p8d2 = pe.get_offset_from_rva(VA_HOOK_P8D2)
    off_cave_p8a = pe.get_offset_from_rva(VA_CAVE_P8A)
    off_cave_p8d2 = pe.get_offset_from_rva(VA_CAVE_P8D2)

    # Check current contents (support both .53 -> .54 upgrade and idempotent re-run on .54)
    old_b_p8a = enc_b(VA_HOOK_P8A, 0x2C7F40)
    new_b_p8a = enc_b(VA_HOOK_P8A, VA_CAVE_P8A)
    cur_b_p8a = struct.unpack_from("<I", buf, off_hook_p8a)[0]
    assert cur_b_p8a in (old_b_p8a, new_b_p8a), f"Unexpected 0x19A814: {cur_b_p8a:#x}"

    old_b_p8d2 = enc_b(VA_HOOK_P8D2, 0x12C0F0)
    new_b_p8d2 = enc_b(VA_HOOK_P8D2, VA_CAVE_P8D2)
    cur_b_p8d2 = struct.unpack_from("<I", buf, off_hook_p8d2)[0]
    assert cur_b_p8d2 in (old_b_p8d2, new_b_p8d2), f"Unexpected 0x2C7ED8: {cur_b_p8d2:#x}"

    cur_cave_p8a = bytes(buf[off_cave_p8a : off_cave_p8a + len(p8a_bytes)])
    assert cur_cave_p8a in (b"\x00" * len(p8a_bytes), p8a_bytes), "0x2C8D00 slack not zero/expected!"
    cur_cave_p8d2 = bytes(buf[off_cave_p8d2 : off_cave_p8d2 + len(p8d2_bytes)])
    assert cur_cave_p8d2 in (b"\x00" * len(p8d2_bytes), p8d2_bytes), "0x2C8E00 slack not zero/expected!"

    struct.pack_into("<I", buf, off_hook_p8a, new_b_p8a)
    struct.pack_into("<I", buf, off_hook_p8d2, new_b_p8d2)
    buf[off_cave_p8a : off_cave_p8a + len(p8a_bytes)] = p8a_bytes
    buf[off_cave_p8d2 : off_cave_p8d2 + len(p8d2_bytes)] = p8d2_bytes

    vfi_off = bytes(buf).find(struct.pack("<I", 0xFEEF04BD))
    assert vfi_off == 0x803A88, f"Unexpected VS_FIXEDFILEINFO offset: {vfi_off:#x}"
    fms, fls, pms, pls = struct.unpack_from("<IIII", buf, vfi_off + 8)
    assert fms == 0x00200000 and fls in (0x00B50035, 0x00B50036), f"Unexpected FileVer: {fms:#x}:{fls:#x}"
    struct.pack_into("<I", buf, vfi_off + 8 + 4, 0x00B50036)   # 32.0.181.54
    struct.pack_into("<I", buf, vfi_off + 8 + 12, 0x00B50036)

    pe.close()
    sign_pe_with_np05j_ca(bytes(buf), kmd_p, "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.54")

    # Verify disassembly of final signed binary
    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    v_v = pe_v.VS_FIXEDFILEINFO[0]
    assert (v_v.FileVersionMS, v_v.FileVersionLS) == (0x00200000, 0x00B50036)
    base = pe_v.OPTIONAL_HEADER.ImageBase
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    print(f"--- [P8a v54] @ VA 0x{base + VA_CAVE_P8A:x} ({len(p8a_bytes)} B) ---")
    for ins in md.disasm(pe_v.get_data(VA_CAVE_P8A, len(p8a_bytes)), base + VA_CAVE_P8A):
        print(f"  0x{ins.address:x}: {ins.mnemonic:8s} {ins.op_str}")
    print(f"--- [P8d2 v54] @ VA 0x{base + VA_CAVE_P8D2:x} ({len(p8d2_bytes)} B) ---")
    for ins in md.disasm(pe_v.get_data(VA_CAVE_P8D2, len(p8d2_bytes)), base + VA_CAVE_P8D2):
        print(f"  0x{ins.address:x}: {ins.mnemonic:8s} {ins.op_str}")
    pe_v.close()


def rebuild_infs_and_cats() -> None:
    for pkg_dir, inf_name, cat_name, verify_pes in [
        (QCDX_DIR, "qcdx8480.inf", "qcdx8480.cat", [QCDX_DIR / "qcdxkm8480.sys", QCDX_DIR / "qcdx12arm64xum.dll", QCDX_DIR / "qcdx11arm64xum.dll"]),
        (CRD_DIR, "qcdxext_crd8480.inf", "qcdxext_crd8480.cat", []),
    ]:
        inf_p = pkg_dir / inf_name
        txt, enc = read_inf_raw(inf_p)
        txt = bump_driver_ver(txt, "32.0.181.54", date_str="12/15/2026")
        assert "12/15/2026,32.0.181.54" in txt
        write_inf_raw(inf_p, txt, enc)
        hwids = extract_inf_hwids(txt)
        entries = [(f.name, str(f), False) for f in sorted(pkg_dir.iterdir(), key=lambda x: x.name.lower()) if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")]
        cat_p = pkg_dir / cat_name
        build_signed_cat_v2(entries, hwids, str(cat_p), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
        run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
        for pe_p in verify_pes:
            run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(pe_p)])
        print(f"[CAT OK] {pkg_dir.name}/{cat_name} ({len(entries)} entries, DriverVer=12/15/2026,32.0.181.54)")

    if (GPU_BUILD / "qcdx8480").is_dir():
        for fn in ("qcdxkm8480.sys", "qcdxkmbase8480_ma_107.bin", "qcdx8480.inf", "qcdx8480.cat"):
            if (QCDX_DIR / fn).is_file():
                shutil.copy2(QCDX_DIR / fn, GPU_BUILD / "qcdx8480" / fn)
    if (GPU_BUILD / "qcdxext_crd8480").is_dir():
        for fn in ("qcdxext_crd8480.inf", "qcdxext_crd8480.cat"):
            shutil.copy2(CRD_DIR / fn, GPU_BUILD / "qcdxext_crd8480" / fn)


def main() -> None:
    patch_kmd()
    rebuild_infs_and_cats()
    print("[PASS] qcdx8480 & qcdxext_crd8480 upgraded to 32.0.181.54 cleanly.")


if __name__ == "__main__":
    main()
