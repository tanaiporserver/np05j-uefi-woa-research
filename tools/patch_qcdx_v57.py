#!/usr/bin/env python3
"""
patch_qcdx_v57.py — Surgical upgrade of qcdxkm8480.sys (v32.0.181.56 -> v32.0.181.57)
to enable true 10-bit Wide Color Gamut (WCG DCI-P3 ACM) & HDR10 FP16 scanout on NP05J
(SM8750 MDSS 11.0 UBWC 5.0 + Himax HX8874 9.06" Dual-DSI DSC 1.1 10-bpc OLED):

Root Causes Proven via Live Capture (IMG_2518.jpeg + 0x116/0x117 Minidump) +
ARM64 Disassembly + ZTE Official SM8750 Kernel Source (sde_hw_sspp.c:348-352):
  1. [P11a] SM8750 UBWC 5.0 SSPP_UBWC_STATIC_CTRL (+0x44 / +0x1C0) BIT(31) Bug
     in HAL_MDP_SourcePipe_SurfaceConfig (RVA 0x177C2C..0x177C40):
     - ZTE SM8750 sde_hw_sspp.c:349 requires BIT(31)|BIT(30) (0xC0000000) for ALL
       non-YUV formats (0x01..0x18: BGRA8, RGB10A2, and FP16 0x18).
     - Stock qcdxkm8480.sys checks `cmp w12, #0xd` + mask `0x2840` and CLEARS
       BIT(31) for fmt=0x18 (FP16) & fmt=0x10..0x17 (RGB10A2), causing MDSS 11.0
       UBWC 5.0 tile corruption (green/magenta rainbow stripes on non-black tiles
       with razor-sharp solid-black zero tiles, IMG_2518.jpeg).
     - Fix: extend non-YUV range to `cmp w12, #0x18` (0x01..0x18 -> BIT(31)|BIT(30)
       0xC0000000), keeping YUV (0x19..0x2F) on the existing clear-BIT(31) path.
  2. [P11b] Seamless 8-bpc <-> 10-bpc ColorSpace/WireFormat Switch in
     ds_commitDisplayLevel (RVA 0x12A6CC & 0x12A6DC):
     - HX8874 + MDSS DSC (ProfileID=8) already runs in 10-bpc DSC 1.1 from boot.
     - Stock 0x12A6CC/0x12A6DC clears bModeSet=0 on ColorSpace/WireFormat change
       and calls ds_displayChangeMode -> HAL_MDP_ControlPath_Reset -> 0x116 TDR.
     - ds_commitDisplayLevel already updates CurrentColorSpace ([x21+0x3aac]) and
       CurrentWireFormat ([x21+0x3ab0]) at 0x12BA84/0x12BA9C on the seamless path.
     - Fix: NOP 0x12A6CC and 0x12A6DC so WCG/HDR10 toggles stay 100% seamless.
"""
from __future__ import annotations

import hashlib
import shutil
import struct
import sys
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
STG_S5 = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full"
GPU_BUILD = ROOT / "out" / "gpu_adreno830_build"
BACKUP_DIR = ROOT / "extracted" / "backups"
QCDX_DIR = STG_S5 / "qcdx8480"
CRD_DIR = STG_S5 / "qcdxext_crd8480"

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

PATCHES = [
    # [P11a] SM8750 UBWC 5.0 SSPP_UBWC_STATIC_CTRL BIT(31)|BIT(30) for ALL non-YUV (0x01..0x18 incl. RGB10A2 & FP16)
    (0x177C2C, 0x7100359F, 0x7100619F, "P11a: cmp w12, #0xd -> cmp w12, #0x18 (include RGB10A2 + FP16)"),
    (0x177C34, 0x5285080A, 0x3400042C, "P11a: mov w10, #0x2840 -> cbz w12, #0x140177cb8 (skip fmt 0)"),
    (0x177C38, 0x1ACC254A, 0xD503201F, "P11a: lsr w10 -> nop"),
    (0x177C3C, 0x360003EA, 0xD503201F, "P11a: tbz w10 -> nop"),
    (0x177C40, 0x320101EA, 0x320205EA, "P11a: orr w10, w15, #0x80000000 -> #0xC0000000 (UBWC 5.0 BIT31|BIT30)"),
    # [P11b] Seamless ColorSpace & WireFormat (8-bpc <-> 10-bpc) switch without HAL_MDP_ControlPath_Reset
    (0x12A6CC, 0x54000181, 0xD503201F, "P11b: ColorSpace change b.ne 0x12a6fc -> nop (no CTL_0 reset)"),
    (0x12A6DC, 0x54000101, 0xD503201F, "P11b: WireFormat change b.ne 0x12a6fc -> nop (panel already 10-bpc DSC)"),
]


def patch_kmd() -> None:
    kmd_p = QCDX_DIR / "qcdxkm8480.sys"
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    bak_v56 = BACKUP_DIR / "qcdxkm8480.sys.v32_0_181_56"
    if not bak_v56.exists():
        shutil.copy2(kmd_p, bak_v56)
        print(f"[BACKUP] Saved signed v32.0.181.56 -> {bak_v56}")

    unsigned = strip_pe_signature(bak_v56)
    buf = bytearray(unsigned)
    pe = pefile.PE(data=bytes(buf), fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase

    assert pe.FILE_HEADER.NumberOfSections == 12
    lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
    assert struct.unpack_from("<II", buf, pe.get_offset_from_rva(0x785110)) == (0x927CED28, 0xF9000288)
    # Verify v56 baseline fixes intact
    assert struct.unpack_from("<III", buf, pe.get_offset_from_rva(0x064CF0)) == (
        0x71000C3F, enc_bcond(0x064CF4, 0x064D58, 1), 0xD503201F
    ), "[P8g] missing!"
    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(0x009058))[0] == enc_b(0x009058, 0x0092C0), "[P8h] missing!"
    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(0x062368))[0] == enc_b(0x062368, 0x06290C), "[P8i] missing!"
    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(0x2C8C80))[0] == 0x7100071F, "[P8e v56] missing!"

    prot = parse_pe_protected_ranges(pe, bytes(buf))
    for rva, _, _, label in PATCHES:
        for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
            for b0, b1, desc in prot[k]:
                assert not ranges_overlap(rva, rva + 4, b0, b1), (
                    f"OVERLAP: {label} [{rva:#x}..{rva+4:#x}) overlaps {k} {desc} [{b0:#x}..{b1:#x})!"
                )
    print(
        f"[PASS] Zero-Overlap Guard: {len(PATCHES)} sites x (DVRT={len(prot['dvrt_ranges'])}, "
        f".reloc={len(prot['reloc_ranges'])}, IAT={len(prot['iat_ranges'])}) = 0 overlaps!"
    )

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    print("=== Applying [P11a]/[P11b] to qcdxkm8480.sys (v32.0.181.57) ===")
    for rva, exp_w, new_w, label in PATCHES:
        fo = pe.get_offset_from_rva(rva)
        cur_w = struct.unpack_from("<I", buf, fo)[0]
        assert cur_w == exp_w, f"FAIL-CLOSED @ 0x{rva:x}: got 0x{cur_w:08x}, exp 0x{exp_w:08x}"
        bi = list(md.disasm(struct.pack("<I", cur_w), base + rva))
        ai = list(md.disasm(struct.pack("<I", new_w), base + rva))
        assert len(bi) == 1 and len(ai) == 1, f"Invalid insn @ 0x{rva:x}"
        struct.pack_into("<I", buf, fo, new_w)
        print(f"  0x{rva:06x}: {bi[0].mnemonic:5s} {bi[0].op_str:<26s} -> {ai[0].mnemonic:5s} {ai[0].op_str:<26s} [{label}]")

    # Bump VS_FIXEDFILEINFO to 32.0.181.57 (0x00B50039)
    vfi_off = bytes(buf).find(struct.pack("<I", 0xFEEF04BD))
    assert vfi_off == 0x803A88, f"Unexpected VS_FIXEDFILEINFO offset: {vfi_off:#x}"
    fms, fls, pms, pls = struct.unpack_from("<IIII", buf, vfi_off + 8)
    assert fms == 0x00200000 and fls in (0x00B50038, 0x00B50039), f"Unexpected FileVer: {fms:#x}:{fls:#x}"
    struct.pack_into("<I", buf, vfi_off + 8 + 4, 0x00B50039)
    struct.pack_into("<I", buf, vfi_off + 8 + 12, 0x00B50039)

    pe.close()
    sign_pe_with_np05j_ca(bytes(buf), kmd_p, "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.57 (10-bit WCG/FP16 UBWC5)")

    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    v_v = pe_v.VS_FIXEDFILEINFO[0]
    assert (v_v.FileVersionMS, v_v.FileVersionLS) == (0x00200000, 0x00B50039)
    pe_v.close()
    sha = hashlib.sha256(kmd_p.read_bytes()).hexdigest()[:16].upper()
    print(f"[PASS] qcdxkm8480.sys v32.0.181.57 signed & DVRT-verified! SHA256={sha}")


def rebuild_infs_and_cats() -> None:
    for pkg_dir, inf_name, cat_name, ver_str, verify_pes in [
        (
            QCDX_DIR,
            "qcdx8480.inf",
            "qcdx8480.cat",
            "32.0.181.57",
            [QCDX_DIR / "qcdxkm8480.sys", QCDX_DIR / "qcdx12arm64xum.dll", QCDX_DIR / "qcdx11arm64xum.dll"],
        ),
        (
            CRD_DIR,
            "qcdxext_crd8480.inf",
            "qcdxext_crd8480.cat",
            "32.0.181.57",
            [],
        ),
    ]:
        inf_p = pkg_dir / inf_name
        txt, enc = read_inf_raw(inf_p)
        txt = bump_driver_ver(txt, ver_str, date_str="12/17/2026")
        assert f"12/17/2026,{ver_str}" in txt
        write_inf_raw(inf_p, txt, enc)
        hwids = extract_inf_hwids(txt)
        entries = [
            (f.name, str(f), False)
            for f in sorted(pkg_dir.iterdir(), key=lambda x: x.name.lower())
            if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
        ]
        cat_p = pkg_dir / cat_name
        build_signed_cat_v2(entries, hwids, str(cat_p), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
        run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
        for pe_p in verify_pes:
            run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(pe_p)])
        print(f"[CAT OK] {pkg_dir.name}/{cat_name} ({len(entries)} entries, DriverVer=12/17/2026,{ver_str})")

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
    print("[PASS] qcdx8480 v32.0.181.57 (SM8750 UBWC 5.0 FP16/RGB10A2 + Seamless 10-bit WCG/HDR10) ready!")


if __name__ == "__main__":
    main()
