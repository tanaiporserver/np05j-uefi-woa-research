#!/usr/bin/env python3
"""
patch_qcdx_v55.py — Surgical upgrade of qcdxkm8480.sys (v32.0.181.54 -> v32.0.181.55)
and np05j_smmu500.sys (v10.27 / qciommu8480.inf 00685.13804.00010.00029) to eliminate
Modern Standby Sleep -> Wake "panel lit, no image" on NP05J (HX8874 Dual-DSI OLED):

  1. [P8g] QDI_DriverDStatePowerChange @ RVA 0x064CF0..0x064CFB (12 B in-place):
     - D0 wake from PowerActionSleep (w1==2) returns 0 cleanly (matching D3 @ 0x064C88),
       stopping 0x140066C60(1) from calling HAL_MDP_ControlPath_Reset + DISP_PAL_POWER_ClkOff
       while bModeSet stays 1. PowerActionHibernate (w1==3) preserved intact.
  2. [P8h] AggregateMdpSmmuState @ RVA 0x009058 (4 B in-place):
     - When w20==0 (S0ix F3 or D3 power-off), returns STATUS_SUCCESS without deactivating
       MdpNonSecurePT (SmmuDomainDetachDevice) or calling SmmuSetPowerState(Display, OFF).
       Cold boot (w20==1, state==0) still runs full SmmuSetPowerState(ON) + Activate.
  3. [P8i] QDI_DriverFStateChangeNotify @ RVA 0x062368 (4 B in-place):
     - Components w23==4 (MDPBlt), 5 (Rotator), 6 return 0 cleanly without DISP_PAL_POWER_ClkOff,
       power-vote drop, or out-of-sync ResumeFromPowerCollapse / 0x140135488.
  4. [P8e v55] @ RVA 0x2C8C80 (4 B in-place):
     - Branches directly to 0x1400628D8 so F3->F0 does NOT light the OLED before DWM commits
       the first visible frame (leaving bPowerState==0 for [P8f2 v55]).
  5. [P8f2 v55] @ RVA 0x2C8CB0..0x2C8CF7 (72 B in existing cave + 16 B zero slack):
     - On first frame commit with bModeSet==1 && bPowerState==0 (bit 17 == 0), invokes
       ds_displayChangePowerState(1, 1, 0, 0) AND sets w22 = 0x00111110; str w22, [sp]
       so ds_commitDisplayLevel executes the display-level CTL_0 flush loop @ 0x14012B89C.
  6. [P8a v55] @ RVA 0x2C8D00 (248 B in existing cave):
     - Sends DCS 0x51 00 00 + DCS 0x28 (len=1) on sleep and DCS 0x29 (len=1) + DCS 0x51 <DBV>
       on wake in authentic ZTE HX8874 LP broadcast mode (w5 = 0x3020).
  7. Builds & leaf-signs hardened np05j_smmu500.sys (preserves live MdpCb SCTLR.M=1 on matching
     re-attach and retains Display HLOS AttachedHw/CbIndex across transient detach), syncs into
     Stage5 qciommu8480, bumps DriverVer, and rebuilds CatalogVersion 2.0 .cat files.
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
IOMMU_DIR = STG_S5 / "qciommu8480"

sys.path.insert(0, str(ROOT / "tools"))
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
from build_custom_wdf_linux import build_smmu500_export  # noqa: E402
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

VA_P8G = 0x064CF0
VA_P8H = 0x009058
VA_P8I = 0x062368
VA_P8E = 0x2C8C80
VA_P8F2 = 0x2C8CB0
VA_P8A = 0x2C8D00


def build_p8f2_v55_cave() -> list[int]:
    w: list[int] = []

    def pc() -> int:
        return VA_P8F2 + len(w) * 4

    def emit(insn: int) -> None:
        w.append(insn)

    emit(0x36880048)                              # tbz w8, #17, #0x2c8cb8
    emit(enc_b(pc(), 0x12A51C))                   # b #0x14012a51c (stock dirty-bit-17 power path)
    emit(0xB9400A69)                              # ldr w9, [x19, #8] (dispId)
    emit(0x7100053F)                              # cmp w9, #1 (Primary OLED)
    idx_sk1 = len(w); emit(0)                     # b.ne skip
    emit(0xB9400EAA)                              # ldr w10, [x21, #0xc] (bModeSet)
    idx_sk2 = len(w); emit(0)                     # cbz w10, skip
    emit(0xB97AB6AA)                              # ldr w10, [x21, #0x3ab4] (bPowerState)
    idx_sk3 = len(w); emit(0)                     # cbnz w10, skip
    emit(0xD2800003)                              # mov x3, #0
    emit(0x52800002)                              # mov w2, #0
    emit(0x52800021)                              # mov w1, #1
    emit(0x52800020)                              # mov w0, #1
    emit(enc_bl(pc(), 0x12BF10))                  # bl ds_displayChangePowerState(1, 1, 0, 0)
    emit(0x52822216)                              # movz w22, #0x1110
    emit(0x72A00236)                              # movk w22, #0x0011, lsl #16 -> w22 = 0x00111110
    emit(0xB90003F6)                              # str w22, [sp] (display flush mask spill slot)
    skip_rva = pc()
    emit(enc_b(pc(), 0x12A61C))                   # b #0x14012a61c (resume ds_commitDisplayLevel)

    w[idx_sk1] = enc_bcond(VA_P8F2 + idx_sk1 * 4, skip_rva, 1)
    w[idx_sk2] = enc_cbz(VA_P8F2 + idx_sk2 * 4, skip_rva, 10, is64=False, nz=False)
    w[idx_sk3] = enc_cbz(VA_P8F2 + idx_sk3 * 4, skip_rva, 10, is64=False, nz=True)

    assert len(w) * 4 == 72 and VA_P8F2 + len(w) * 4 <= VA_P8A
    return w


def build_p8a_v55_cave() -> list[int]:
    w: list[int] = []

    def pc() -> int:
        return VA_P8A + len(w) * 4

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

    # Sleep path (w23 != 1): DCS 0x51 00 00 -> DCS 0x28 (len=1, LP broadcast 0x3020)
    emit(0x52800A28)                              # mov w8, #0x51
    emit(0xB90003E8)                              # str w8, [sp] ({0x51,0x00,0x00,0x00})
    emit(0x52800020)                              # mov w0, #1
    emit(0xAA1503E1)                              # mov x1, x21
    emit(0x52800722)                              # mov w2, #0x39
    emit(0x910003E3)                              # mov x3, sp
    emit(0x52800064)                              # mov w4, #3
    emit(0x52860405)                              # mov w5, #0x3020 (Dual-DSI broadcast + LP mode)
    emit(enc_bl(pc(), 0x1B3280))                  # bl DSIDriver_Write

    emit(0x52800508)                              # mov w8, #0x28
    emit(0x790003E8)                              # strh w8, [sp] ({0x28,0x00})
    emit(0x52800020)                              # mov w0, #1
    emit(0xAA1503E1)                              # mov x1, x21
    emit(0x528000A2)                              # mov w2, #5 (DCS short write 0-param)
    emit(0x910003E3)                              # mov x3, sp
    emit(0x52800024)                              # mov w4, #1 (1-byte DCS command)
    emit(0x52860405)                              # mov w5, #0x3020 (Dual-DSI broadcast + LP mode)
    emit(enc_bl(pc(), 0x1B3280))                  # bl DSIDriver_Write

    emit(0x910043FF)                              # add sp, sp, #0x10
    emit(0x52800075)                              # mov w21, #3
    emit(enc_b(pc(), 0x19A95C))                   # b DSIDriver_PowerUp clean return

    # Wake path (w23 == 1): DCS 0x29 (len=1) -> DCS 0x51 <HI> <LO> (LP broadcast 0x3020)
    wake_rva = pc()
    emit(0x52800528)                              # mov w8, #0x29
    emit(0x790003E8)                              # strh w8, [sp] ({0x29,0x00})
    emit(0x52800020)                              # mov w0, #1
    emit(0xAA1503E1)                              # mov x1, x21
    emit(0x528000A2)                              # mov w2, #5
    emit(0x910003E3)                              # mov x3, sp
    emit(0x52800024)                              # mov w4, #1
    emit(0x52860405)                              # mov w5, #0x3020 (Dual-DSI broadcast + LP mode)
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
    emit(0x52860405)                              # mov w5, #0x3020 (Dual-DSI broadcast + LP mode)
    emit(enc_bl(pc(), 0x1B3280))                  # bl DSIDriver_Write

    emit(0x910043FF)                              # add sp, sp, #0x10
    emit(enc_b(pc(), 0x19A88C))                   # b DSIDriver_PowerUp on-state epilogue

    fb_rva = pc()
    emit(0x710006FF)                              # cmp w23, #1 (displaced 0x19A814)
    emit(enc_b(pc(), 0x19A818))                   # b #0x14019a818

    w[idx_fb1] = enc_bcond(VA_P8A + idx_fb1 * 4, fb_rva, 1)
    w[idx_fb2] = enc_cbz(VA_P8A + idx_fb2 * 4, fb_rva, 8, is64=True)
    w[idx_fb3] = enc_cbz(VA_P8A + idx_fb3 * 4, fb_rva, 9, is64=True)
    w[idx_fb4] = enc_cbz(VA_P8A + idx_fb4 * 4, fb_rva, 9, is64=True)
    w[idx_wake] = enc_bcond(VA_P8A + idx_wake * 4, wake_rva, 0)
    w[idx_dbv] = enc_cbz(VA_P8A + idx_dbv * 4, have_dbv_rva, 8, is64=False, nz=True)

    assert len(w) * 4 == 248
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

    p8g_bytes = struct.pack("<III", 0x71000C3F, enc_bcond(VA_P8G + 4, 0x064D58, 1), 0xD503201F)
    p8h_bytes = struct.pack("<I", enc_b(VA_P8H, 0x0092C0))
    p8i_bytes = struct.pack("<I", enc_b(VA_P8I, 0x06290C))
    p8e_bytes = struct.pack("<I", enc_b(VA_P8E, 0x0628D8))
    p8f2_bytes = b"".join(struct.pack("<I", x) for x in build_p8f2_v55_cave())
    p8a_bytes = b"".join(struct.pack("<I", x) for x in build_p8a_v55_cave())

    prot = parse_pe_protected_ranges(pe, bytes(buf))
    check_specs = [
        (VA_P8G, VA_P8G + len(p8g_bytes), "[P8g] QDI_DriverDStatePowerChange @ 0x064CF0", True),
        (VA_P8H, VA_P8H + len(p8h_bytes), "[P8h] AggregateMdpSmmuState @ 0x009058", True),
        (VA_P8I, VA_P8I + len(p8i_bytes), "[P8i] QDI_DriverFStateChangeNotify @ 0x062368", True),
        (VA_P8E, VA_P8E + len(p8e_bytes), "[P8e v55] F3->F0 defer @ 0x2C8C80", False),
        (VA_P8F2, VA_P8F2 + len(p8f2_bytes), "[P8f2 v55] Commit wake + 0x111110 flush @ 0x2C8CB0", False),
        (VA_P8A, VA_P8A + len(p8a_bytes), "[P8a v55] LP mode DCS 0x51/0x28/0x29 @ 0x2C8D00", False),
    ]
    for r0, r1, label, chk_fothk in check_specs:
        kinds = (
            ("dvrt_ranges", "reloc_ranges", "iat_ranges", "fothk_ranges")
            if chk_fothk
            else ("dvrt_ranges", "reloc_ranges", "iat_ranges")
        )
        for k in kinds:
            for b0, b1, desc in prot[k]:
                assert not ranges_overlap(r0, r1, b0, b1), (
                    f"OVERLAP: {label} [{r0:#x}..{r1:#x}) overlaps {k} {desc} [{b0:#x}..{b1:#x})!"
                )
    print(
        f"[PASS] Zero-Overlap Guard: 6 ranges x (DVRT={len(prot['dvrt_ranges'])}, "
        f".reloc={len(prot['reloc_ranges'])}, IAT={len(prot['iat_ranges'])}) = 0 overlaps!"
    )

    def apply_checked(rva: int, expected_old: bytes, new_bytes: bytes, label: str) -> None:
        off = pe.get_offset_from_rva(rva)
        cur = bytes(buf[off : off + len(new_bytes)])
        assert cur in (expected_old, new_bytes), (
            f"Unexpected bytes at {label} (RVA {rva:#x}): got {cur.hex()} expected {expected_old.hex()}"
        )
        buf[off : off + len(new_bytes)] = new_bytes

    apply_checked(VA_P8G, struct.pack("<III", 0x51000828, 0x7100051F, 0x54000308), p8g_bytes, "[P8g]")
    apply_checked(VA_P8H, struct.pack("<I", 0x34000577), p8h_bytes, "[P8h]")
    apply_checked(VA_P8I, struct.pack("<I", 0x510012E8), p8i_bytes, "[P8i]")
    apply_checked(VA_P8E, struct.pack("<I", 0x7100071F), p8e_bytes, "[P8e v55]")

    # [P8f2 v55]: verify existing .54 60B cave + 12B zero tail (or prior .55)
    off_f2 = pe.get_offset_from_rva(VA_P8F2)
    cur_f2 = bytes(buf[off_f2 : off_f2 + len(p8f2_bytes)])
    if cur_f2 != p8f2_bytes:
        assert cur_f2[:4] == struct.pack("<I", 0x36880048) and (
            cur_f2[60:] == b"\x00" * 12 or cur_f2[28:32] == struct.pack("<I", 0xB97AB2AA)
        ), f"Unexpected [P8f2] contents @ 0x2C8CB0: {cur_f2.hex()}"
        buf[off_f2 : off_f2 + len(p8f2_bytes)] = p8f2_bytes

    # [P8a v55]: verify existing .54 248B cave (or already .55)
    off_p8a = pe.get_offset_from_rva(VA_P8A)
    cur_p8a = bytes(buf[off_p8a : off_p8a + len(p8a_bytes)])
    if cur_p8a != p8a_bytes:
        assert cur_p8a[:4] == struct.pack("<I", 0x7100071F), f"Unexpected [P8a] @ 0x2C8D00: {cur_p8a[:16].hex()}"
        buf[off_p8a : off_p8a + len(p8a_bytes)] = p8a_bytes

    # Bump VS_FIXEDFILEINFO to 32.0.181.55 (0x00B50037)
    vfi_off = bytes(buf).find(struct.pack("<I", 0xFEEF04BD))
    assert vfi_off == 0x803A88, f"Unexpected VS_FIXEDFILEINFO offset: {vfi_off:#x}"
    fms, fls, pms, pls = struct.unpack_from("<IIII", buf, vfi_off + 8)
    assert fms == 0x00200000 and fls in (0x00B50036, 0x00B50037), f"Unexpected FileVer: {fms:#x}:{fls:#x}"
    struct.pack_into("<I", buf, vfi_off + 8 + 4, 0x00B50037)   # 32.0.181.55
    struct.pack_into("<I", buf, vfi_off + 8 + 12, 0x00B50037)

    pe.close()
    sign_pe_with_np05j_ca(bytes(buf), kmd_p, "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.55")

    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    v_v = pe_v.VS_FIXEDFILEINFO[0]
    assert (v_v.FileVersionMS, v_v.FileVersionLS) == (0x00200000, 0x00B50037)
    base = pe_v.OPTIONAL_HEADER.ImageBase
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for label, rva, sz in [
        ("[P8g] QDI_DriverDStatePowerChange", VA_P8G, 12),
        ("[P8h] AggregateMdpSmmuState", VA_P8H, 4),
        ("[P8i] QDI_DriverFStateChangeNotify", VA_P8I, 4),
        ("[P8e v55]", VA_P8E, 4),
        ("[P8f2 v55]", VA_P8F2, len(p8f2_bytes)),
        ("[P8a v55]", VA_P8A, len(p8a_bytes)),
    ]:
        print(f"--- {label} @ VA 0x{base + rva:x} ({sz} B) ---")
        for ins in md.disasm(pe_v.get_data(rva, sz), base + rva):
            print(f"  0x{ins.address:x}: {ins.mnemonic:8s} {ins.op_str}")
    pe_v.close()


def rebuild_smmu500() -> None:
    info = build_smmu500_export(LEAF_CRT, LEAF_KEY, CA_CRT)
    built_sys = ROOT / "windows-drivers" / "Np05jSmmu500" / "build" / "np05j_smmu500.sys"
    shutil.copy2(built_sys, IOMMU_DIR / "np05j_smmu500.sys")
    if (GPU_BUILD / "qciommu8480").is_dir():
        shutil.copy2(built_sys, GPU_BUILD / "qciommu8480" / "np05j_smmu500.sys")
    print(f"[SMMU OK] np05j_smmu500.sys ({info['size_bytes']:,} B, sha256={info['sha256'][:16]}...) synced to qciommu8480")


def rebuild_infs_and_cats() -> None:
    for pkg_dir, inf_name, cat_name, ver_str, verify_pes in [
        (
            QCDX_DIR,
            "qcdx8480.inf",
            "qcdx8480.cat",
            "32.0.181.55",
            [QCDX_DIR / "qcdxkm8480.sys", QCDX_DIR / "qcdx12arm64xum.dll", QCDX_DIR / "qcdx11arm64xum.dll"],
        ),
        (
            CRD_DIR,
            "qcdxext_crd8480.inf",
            "qcdxext_crd8480.cat",
            "32.0.181.55",
            [],
        ),
        (
            IOMMU_DIR,
            "qciommu8480.inf",
            "qciommu8480.cat",
            "00685.13804.00010.00029",
            [IOMMU_DIR / "qciommu8480.sys", IOMMU_DIR / "np05j_smmu500.sys"],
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
    if (GPU_BUILD / "qciommu8480").is_dir():
        for fn in ("np05j_smmu500.sys", "qciommu8480.inf", "qciommu8480.cat"):
            if (IOMMU_DIR / fn).is_file():
                shutil.copy2(IOMMU_DIR / fn, GPU_BUILD / "qciommu8480" / fn)


def main() -> None:
    patch_kmd()
    rebuild_smmu500()
    rebuild_infs_and_cats()
    print("[PASS] qcdx8480 v32.0.181.55 + qciommu8480/np05j_smmu500 v10.27 built, signed & verified.")


if __name__ == "__main__":
    main()
