#!/usr/bin/env python3
"""
adapt_gpu_work_np05j.py — Adapt proven-working SM8750 NP05J GPU_WORK (32.0.181.34)
+ proven-working EL1 np05j_smmu500.sys / qciommu8480 (v685.13804.10.14)
to our nubia REDMAGIC Astra (NP05J) Stage-5 EL1 UEFI (boot-np05j-s5-allfix-debug.img).

Adapts all 6 components cleanly (ZERO UEFI reflash required over r23 IORT UEFI!):
  1. qcdx8480 (32.0.181.38):
     - Surgical Stage-5 EL1 KMD patches on qcdxkm8480.sys (0 DVRT/.reloc/fothk/IAT overlaps):
       [NO P1!] Display 0x6F9028 stays UNTOUCHED (mov w6, #0xff) so Display (ARID 0x00030000)
            and GPU (ARID 0x03xxxxxx) BOTH go through qciommu8480 v10.14 -> np05j_smmu500.sys
            (apps_smmu READ-ONLY GR0 scan for XBL Display SID 0x800 CB + kgsl_smmu @ 0x03DA0000)
            with matching SMMU stages (fixes r24 ErrId=0x094D ArmSmmuV2::GenerateAssociations 0xC000000D!).
       [P2] ACPI IORT GPU0 fallback @ PAGE 0x72e4bc..0x72e4d0 (4-level PT, 49-bit VA) safety net.
       [P3] Stage-5 missing SCM/TrEE/PIL interface stubs @ 0x73e330, 0x73e950, 0x73ec70, 0x75ab38
            (mov w0, #0; ret — eliminates 30s timeouts & fatal StartDevice aborts without Stage 6).
       [P4] TrEE IOCTL Helper (fn_00b1c8) NULL guard @ .text 0x00b1f0 -> .text slack 0x2c7f00
            (prevents [NULL+0x28] BSOD when RegisterAndActivateTrEEInterfaces is stubbed).
       [P5] VS_FIXEDFILEINFO sync @ 0x803a88 -> 32.0.181.38 (matches INF DriverVer, prevents 0xC0000182).
       [P6] Lightweight Np05jErrTrace (AddDevice + StartDevice + 32-entry ERR/WARN ring -> Registry).
     - Replaces qcdxkmsuc8480.mbn with NP05J OEM gen80000_zap.mbn (keeps OEM gen80000_gmu.bin + qcvss8480.mbn).
     - Re-signs ONLY the 3 custom-signed PEs (qcdxkm8480.sys, qcdx12arm64xum.dll, qcdx11arm64xum.dll)
       with our installed backdated NP05J Test-Sign CA (-st 1704067200), keeping all 40 genuine
       Qualcomm/DigiCert WHQL binaries untouched!
     - Adds ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8 (+ &SUBSYS_NUBI8750) -> ma_107 in qcdx8480.inf,
       plus SM8750 A8x safety registry keys, and builds signed CatalogVersion 2.0 qcdx8480.cat (18 PETrust DLLs).
  2. qcdxext_crd8480 (32.0.181.38):
     - Adds ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8 + &SUBSYS_NUBI8750 to qcdxext_crd8480.inf
       (provides 2400x1504/1504x2400 ENGS + G0MD HX8874 FSTATE/PSTATE in qcdxkmext8480_CRD.bin).
     - Builds signed CatalogVersion 2.0 qcdxext_crd8480.cat with our PKI.
  3. qcdxext_qcdpps8480 (685.13804.42.1):
     - Adds ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8 + &SUBSYS_NUBI8750 to qcdxext_qcdpps8480.inf
       (ships GPU_WORK's HX8874 QDCMConfig.json + LTMConfig.xml).
     - Builds signed CatalogVersion 2.0 qcdxext_qcdpps8480.cat with our PKI.
  4. qcdpps8480:
     - Preserves genuine DigiCert-signed ARM64/qcdpps.exe and signs CatalogVersion 2.0 qcdpps8480.cat with our PKI.
  5. redmagic_color_tablet_pack:
     - Syncs the 3 RedMagic Astra ICC v4 color profiles + Apply-RedMagicDisplayAndTabletTuning.ps1.
  6. qciommu8480 (685.13804.10.14) + np05j_smmu500.sys:
     - Proven-working EL1 ARM SMMU-500 export driver (kgsl_smmu @ 0x03DA0000 CB0/SID 0,1,4,5,7 +
       apps_smmu @ 0x15000000 READ-ONLY GR0 scan for XBL Display SID 0x800 handoff CB) + .niat-patched
       qciommu8480.sys, re-signed with our backdated NP05J Test-Sign CA & 3-file CatalogVersion 2.0.
"""

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
SRC_GW = ROOT / "extracted" / "gpu_work_32_0_181_34"
SRC_SMMU500 = ROOT / "extracted" / "gpu_work_smmu_ref"
VENDOR_FW = ROOT / "extracted" / "firmware" / "np05j_vendor_fw"
CERT_DIR = ROOT / "out" / "testsign_certs"
OUT_BUILD = ROOT / "out" / "gpu_adreno830_build"
STAGING_S5 = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full"

LEAF_CRT = str(CERT_DIR / "np05j_leaf.crt")
LEAF_KEY = str(CERT_DIR / "np05j_leaf.key")
LEAF_CHAIN = str(CERT_DIR / "np05j_leaf_chain.pem")
CA_CRT = str(CERT_DIR / "np05j_testsign.crt")

DRIVER_DATE = "12/12/2026"
GPU_VER_STR = "32.0.181.47"
GPU_VER_MS = (32 << 16) | 0
GPU_VER_LS = (181 << 16) | 47  # 0x00B5002F
DPPS_EXT_VER_STR = "00685.13804.00042.00002"
IOMMU_VER_STR = "00685.13804.00010.00021"

sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2  # noqa: E402
from np05j_patchkit import parse_pe_protected_ranges, ranges_overlap  # noqa: E402


def enc_b(src_rva: int, dst_rva: int) -> int:
    diff = dst_rva - src_rva
    assert (diff % 4) == 0
    imm26 = diff >> 2
    assert -(1 << 25) <= imm26 < (1 << 25), f"B out of range: {src_rva:#x} -> {dst_rva:#x}"
    return 0x14000000 | (imm26 & 0x03FFFFFF)


def enc_bl(src_rva: int, dst_rva: int) -> int:
    return enc_b(src_rva, dst_rva) | 0x80000000


def enc_adrp(pc_rva: int, target_rva: int, rd: int) -> int:
    delta_pages = (target_rva >> 12) - (pc_rva >> 12)
    assert -(1 << 20) <= delta_pages < (1 << 20), f"ADRP out of range: {pc_rva:#x} -> {target_rva:#x}"
    imm = delta_pages & 0x1FFFFF
    immlo = imm & 3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def enc_cbz(pc_rva: int, dst_rva: int, rt: int, is64: bool = True, nz: bool = False) -> int:
    diff = dst_rva - pc_rva
    assert (diff % 4) == 0
    imm19 = diff >> 2
    assert -(1 << 18) <= imm19 < (1 << 18), f"CBZ out of range: {pc_rva:#x} -> {dst_rva:#x}"
    op = (0xB4000000 if is64 else 0x34000000) | (0x01000000 if nz else 0)
    return op | ((imm19 & 0x7FFFF) << 5) | (rt & 0x1F)


def enc_bcond(pc_rva: int, dst_rva: int, cond: int) -> int:
    diff = dst_rva - pc_rva
    assert (diff % 4) == 0
    imm19 = diff >> 2
    assert -(1 << 18) <= imm19 < (1 << 18), f"B.cond out of range: {pc_rva:#x} -> {dst_rva:#x}"
    return 0x54000000 | ((imm19 & 0x7FFFF) << 5) | (cond & 0xF)


def dis64(words: list[int], base_va: int) -> list[str]:
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    raw = b"".join(struct.pack("<I", w) for w in words)
    return [f"0x{i.address:09x}: {i.mnemonic:6s} {i.op_str}" for i in md.disasm(raw, base_va)]


def strip_pe_signature(path: Path) -> bytes:
    """Remove trailing Authenticode signature and return clean unsigned PE bytes."""
    with tempfile.TemporaryDirectory() as td:
        u = Path(td) / "unsigned.bin"
        r = subprocess.run(
            ["osslsigncode", "remove-signature", "-in", str(path), "-out", str(u)],
            capture_output=True,
            text=True,
        )
        if r.returncode == 0 and u.is_file():
            raw = bytearray(u.read_bytes())
        else:
            raw = bytearray(path.read_bytes())
            pe = pefile.PE(data=bytes(raw), fast_load=True)
            dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
            if dd.VirtualAddress and dd.Size and dd.VirtualAddress + dd.Size == len(raw):
                del raw[dd.VirtualAddress:]
            pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
            struct.pack_into("<II", raw, pe_off + 24 + 112 + 4 * 8, 0, 0)
    return bytes(raw)


def sign_pe_with_np05j_ca(unsigned_bytes: bytes, dst: Path, desc: str) -> None:
    """Recalculate PE CheckSum, sign with NP05J backdated CA (-st 1704067200), and verify."""
    buf = bytearray(unsigned_bytes)
    pe = pefile.PE(data=bytes(buf), fast_load=False)
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    cksum = pe.generate_checksum()
    struct.pack_into("<I", buf, pe_off + 24 + 64, cksum)

    if dst.exists():
        dst.unlink()
    with tempfile.TemporaryDirectory() as td:
        u = Path(td) / "in.bin"
        u.write_bytes(buf)
        subprocess.run(
            [
                "osslsigncode", "sign",
                "-certs", LEAF_CHAIN,
                "-key", LEAF_KEY,
                "-h", "sha256",
                "-st", "1704067200",
                "-n", desc,
                "-in", str(u),
                "-out", str(dst),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
    subprocess.run(
        ["osslsigncode", "verify", "-CAfile", CA_CRT, "-in", str(dst)],
        check=True,
        capture_output=True,
        text=True,
    )
    pe_v = pefile.PE(str(dst), fast_load=False)
    assert pe_v.verify_checksum(), f"{dst.name}: CheckSum verification failed after signing!"


def assert_zero_overlaps(pe_obj: pefile.PE, raw_bytes: bytes, ranges_to_check: list[tuple[int, int, str]]) -> None:
    prot = parse_pe_protected_ranges(pe_obj, raw_bytes)
    for r0, r1, label in ranges_to_check:
        for k in ("dvrt_ranges", "reloc_ranges", "fothk_ranges", "iat_ranges"):
            for b0, b1, desc in prot[k]:
                assert not ranges_overlap(r0, r1, b0, b1), (
                    f"OVERLAP DETECTED: {label} [{r0:#x}..{r1:#x}) overlaps {k} {desc} [{b0:#x}..{b1:#x})!"
                )
    print(f"  [PASS] Zero-Overlap Guard: {len(ranges_to_check)} patch ranges x "
          f"(DVRT={len(prot['dvrt_ranges'])}, .reloc={len(prot['reloc_ranges'])}, "
          f"fothk={len(prot['fothk_ranges'])}, IAT={len(prot['iat_ranges'])}) = 0 overlaps!")


def adapt_kmd(kmd_path: Path) -> None:
    print(f"\n=== [1/5] Adapting GPU_WORK qcdxkm8480.sys (32.0.181.34 -> {GPU_VER_STR} Stage-5 EL1 + Np05jSmmuv2 v5.7 + Np05jErrTrace) ===")
    unsigned = strip_pe_signature(kmd_path)
    buf = bytearray(unsigned)
    pe = pefile.PE(data=bytes(buf), fast_load=False)

    # Verify original DVRT & key GPU_WORK invariants before patching
    lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    orig_dvrt_sec = lc.DynamicValueRelocTableSection
    orig_dvrt_off = lc.DynamicValueRelocTableOffset
    assert orig_dvrt_sec == 12 and orig_dvrt_off == 0x30B0, (
        f"Unexpected GPU_WORK DVRT: sec={orig_dvrt_sec} off={orig_dvrt_off:#x}"
    )

    def r2f(rva: int) -> int:
        off = pe.get_offset_from_rva(rva)
        assert off is not None, f"RVA {rva:#x} unmapped!"
        return off

    # [P6] Lightweight Np05jErrTrace (AddDevice + StartDevice + 32-entry ring buffer -> HKLM\SOFTWARE\QCOM\Drivers\DxKMD\Np05jErrTrace)
    #   - Static 8B ptr slot in .data BSS slack @ 0x6E1FE0 (expands .data VSz 0x223FE0 -> 0x224000 within existing page)
    #   - Value name L"Np05jErrTrace\0" in PAGEDATA slack @ 0x952420 (expands PAGEDATA VSz 0x1414 -> 0x1440 within RSz=0x1600)
    #   - Non-paged ring recorder stub_err_trace in DxKmdAto slack @ 0x0010E0 (hooked from 0x01261C)
    #   - Paged alloc & flush stubs in PAGE slack @ 0x950CE0 (hooked from AddDevice 0x72D818/0x72E6D8 & StartDevice 0x734704)
    TRACE_PTR_VA = 0x6E1FE0
    TRACE_VALNAME_VA = 0x952420
    DXKMDATO_CAVE_VA = 0x0010E0
    PAGE_CAVE_VA = 0x950CE0

    # Assemble DxKmdAto non-paged stub_err_trace (0x0010E0)
    ato_words: list[int] = []
    def ato_pc() -> int: return DXKMDATO_CAVE_VA + len(ato_words) * 4
    def ato_emit(w: int) -> None: ato_words.append(w)

    stub_err_trace = ato_pc()
    ato_emit(0x7100041F)                                        # cmp w0, #1 (ERR=0 or WARN=1)
    idx_bhi = len(ato_words); ato_emit(0)                       # b.hi .orig
    ato_emit(enc_adrp(ato_pc(), TRACE_PTR_VA, 8))               # adrp x8, #0x6e1000
    ato_emit(0xF947F108)                                        # ldr x8, [x8, #0xfe0] (pTraceBuf)
    idx_cbz_buf = len(ato_words); ato_emit(0)                   # cbz x8, .orig
    ato_emit(0xB9400509)                                        # ldr w9, [x8, #4] (seq)
    ato_emit(0x1100052A)                                        # add w10, w9, #1
    ato_emit(0xB900050A)                                        # str w10, [x8, #4]
    ato_emit(0x1200152A)                                        # and w10, w9, #0x3f (64-entry ring)
    ato_emit(0x9100410B)                                        # add x11, x8, #0x10
    ato_emit(0x8B0A116B)                                        # add x11, x11, x10, lsl #4
    ato_emit(enc_adrp(ato_pc(), 0x000000, 12))                  # adrp x12, ImageBase (ASLR-safe)
    ato_emit(0xCB0C002C)                                        # sub x12, x1, x12 (caller_rva)
    ato_emit(0x29006D6C)                                        # stp w12, w27, [x11] (rva, errId)
    ato_emit(0x2A00712D)                                        # orr w13, w9, w0, lsl #28 (lvl|seq)
    ato_emit(0x2901357A)                                        # stp w26, w13, [x11, #8] (arg1, lvl|seq)
    err_orig_va = ato_pc()
    ato_emit(enc_cbz(ato_pc(), 0x012678, 0, is64=False))        # cbz w0, #0x140012678 (displaced 0x01261C)
    ato_emit(enc_b(ato_pc(), 0x012620))                         # b #0x140012620
    ato_words[idx_bhi] = enc_bcond(DXKMDATO_CAVE_VA + idx_bhi * 4, err_orig_va, 8)  # B.HI
    ato_words[idx_cbz_buf] = enc_cbz(DXKMDATO_CAVE_VA + idx_cbz_buf * 4, err_orig_va, 8, is64=True)
    assert len(ato_words) * 4 <= 0x120, f"DxKmdAto cave overflow: {len(ato_words)*4}"

    # Assemble PAGE slack stubs (0x950CE0): stub_trace_alloc + stub_flush_add + stub_flush_start + stub_flush_common
    pg_words: list[int] = []
    def pg_pc() -> int: return PAGE_CAVE_VA + len(pg_words) * 4
    def pg_emit(w: int) -> None: pg_words.append(w)

    stub_trace_alloc = pg_pc()
    pg_emit(0xAA0003F5)                                         # mov x21, x0
    pg_emit(0xAA0103F4)                                         # mov x20, x1
    pg_emit(enc_adrp(pg_pc(), TRACE_PTR_VA, 8))                 # adrp x8, #0x6e1000
    pg_emit(0xF947F109)                                         # ldr x9, [x8, #0xfe0]
    idx_alloc_done1 = len(pg_words); pg_emit(0)                 # cbnz x9, .alloc_done
    pg_emit(0xD2800800)                                         # mov x0, #0x40 (POOL_FLAG_NON_PAGED)
    pg_emit(0xD2808201)                                         # mov x1, #0x410 (1040 bytes = 16B hdr + 64x16B, zeroed)
    pg_emit(0x528A09C2)                                         # movz w2, #0x504e ('NP')
    pg_emit(0x72A6A602)                                         # movk w2, #0x3530, lsl #16 ('05')
    pg_emit(enc_adrp(pg_pc(), 0x2C9000, 8))                     # adrp x8, #0x2c9000 (IAT)
    pg_emit(0xF941C908)                                         # ldr x8, [x8, #0x390] (ExAllocatePool2)
    pg_emit(0xD63F0100)                                         # blr x8
    idx_alloc_done2 = len(pg_words); pg_emit(0)                 # cbz x0, .alloc_done
    pg_emit(0x528A09C9)                                         # movz w9, #0x504e ('NP')
    pg_emit(0x72A6A609)                                         # movk w9, #0x3530, lsl #16 ('05')
    pg_emit(0xB9000009)                                         # str w9, [x0] (hdr.magic = 'NP05')
    pg_emit(enc_adrp(pg_pc(), TRACE_PTR_VA, 8))                 # adrp x8, #0x6e1000
    pg_emit(0xF907F100)                                         # str x0, [x8, #0xfe0]
    alloc_done_va = pg_pc()
    pg_emit(0xAA1503E0)                                         # mov x0, x21
    pg_emit(0xAA1403E1)                                         # mov x1, x20
    pg_emit(0x4F00E410)                                         # movi v16.16b, #0 (displaced 0x72D818)
    pg_emit(enc_b(pg_pc(), 0x72D81C))                           # b #0x14072d81c
    pg_words[idx_alloc_done1] = enc_cbz(PAGE_CAVE_VA + idx_alloc_done1 * 4, alloc_done_va, 9, is64=True, nz=True)
    pg_words[idx_alloc_done2] = enc_cbz(PAGE_CAVE_VA + idx_alloc_done2 * 4, alloc_done_va, 0, is64=True, nz=False)

    stub_flush_add = pg_pc()
    pg_emit(enc_adrp(pg_pc(), TRACE_PTR_VA, 5))                 # adrp x5, #0x6e1000
    pg_emit(0xF947F0A5)                                         # ldr x5, [x5, #0xfe0]
    idx_skip_add = len(pg_words); pg_emit(0)                    # cbz x5, .skip_add
    pg_emit(0xB9000CB6)                                         # str w22, [x5, #0xc] (hdr.addStatus)
    idx_bl_add = len(pg_words); pg_emit(0)                      # bl stub_flush_common
    skip_add_va = pg_pc()
    pg_emit(0x2A1603E0)                                         # mov w0, w22 (displaced 0x72E6D8)
    pg_emit(enc_b(pg_pc(), 0x72E6DC))                           # b #0x14072e6dc
    pg_words[idx_skip_add] = enc_cbz(PAGE_CAVE_VA + idx_skip_add * 4, skip_add_va, 5, is64=True)

    stub_flush_start = pg_pc()
    pg_emit(enc_adrp(pg_pc(), TRACE_PTR_VA, 5))                 # adrp x5, #0x6e1000
    pg_emit(0xF947F0A5)                                         # ldr x5, [x5, #0xfe0]
    idx_skip_start = len(pg_words); pg_emit(0)                  # cbz x5, .skip_start
    pg_emit(0xB90008B5)                                         # str w21, [x5, #0x8] (hdr.startStatus)
    idx_bl_start = len(pg_words); pg_emit(0)                    # bl stub_flush_common
    skip_start_va = pg_pc()
    pg_emit(0x2A1503E0)                                         # mov w0, w21 (displaced 0x734704)
    pg_emit(enc_b(pg_pc(), 0x734708))                           # b #0x140734708
    pg_words[idx_skip_start] = enc_cbz(PAGE_CAVE_VA + idx_skip_start * 4, skip_start_va, 5, is64=True)

    stub_flush_common = pg_pc()
    pg_emit(0xAA0503E0)                                         # mov x0, x5 (non-NULL dummy; w4=0 never derefs)
    pg_emit(0xD2800001)                                         # mov x1, #0 (subkey = NULL)
    pg_emit(0x52800002)                                         # mov w2, #0 (REG_OPTION_NON_VOLATILE)
    pg_emit(enc_adrp(pg_pc(), TRACE_VALNAME_VA, 3))             # adrp x3, #0x952000
    pg_emit(0x91108063)                                         # add x3, x3, #0x420 (L"Np05jErrTrace")
    pg_emit(0x52800004)                                         # mov w4, #0 (HKLM\SOFTWARE\QCOM\Drivers\DxKMD)
    pg_emit(0x52800066)                                         # mov w6, #3 (REG_BINARY)
    pg_emit(0x52808207)                                         # mov w7, #0x410 (1040 bytes)
    pg_emit(enc_b(pg_pc(), 0x71DDD0))                           # b WriteDriverReg (tail-call!)
    pg_words[idx_bl_add] = enc_bl(PAGE_CAVE_VA + idx_bl_add * 4, stub_flush_common)
    pg_words[idx_bl_start] = enc_bl(PAGE_CAVE_VA + idx_bl_start * 4, stub_flush_common)
    assert len(pg_words) * 4 <= 0x120, f"PAGE cave overflow: {len(pg_words)*4}"

    # [P8a] Seamless Dual-DSI OLED Soft-Blank/Unblank in DSIDriver_PowerUp (0x19A814 -> 0x2C7F40)
    # Preserves UEFI's SM8750 3nm Dual-DSI PHY/PLL & DISP_CC clocks on Display Off -> On, sending
    # MIPI DCS 0x28 (Display OFF) on blank and DCS 0x29 (Display ON) + cached DBV 0x51 (0x5C0058) on wake!
    DSI_SOFTBLANK_CAVE_VA = 0x2C7F40
    dsi_words: list[int] = []
    def dsi_pc() -> int: return DSI_SOFTBLANK_CAVE_VA + len(dsi_words) * 4
    def dsi_emit(w: int) -> None: dsi_words.append(w)

    dsi_emit(0x7100071F)                                        # cmp w24, #1 (DisplayId == 1 Primary eDP/DSI)
    idx_fb1 = len(dsi_words); dsi_emit(0)                       # b.ne .fallback
    dsi_emit(enc_adrp(dsi_pc(), 0x5D0AF8, 8))                   # adrp x8, #0x5d0000
    dsi_emit(0xF9457D08)                                        # ldr x8, [x8, #0xaf8] (gDsiCtx[1])
    idx_fb2 = len(dsi_words); dsi_emit(0)                       # cbz x8, .fallback
    dsi_emit(0xF9400509)                                        # ldr x9, [x8, #0x08] (hDevice[0])
    idx_fb3 = len(dsi_words); dsi_emit(0)                       # cbz x9, .fallback
    dsi_emit(0xF9400D09)                                        # ldr x9, [x8, #0x18] (hDisplay[0])
    idx_fb4 = len(dsi_words); dsi_emit(0)                       # cbz x9, .fallback

    dsi_emit(0xD10043FF)                                        # sub sp, sp, #0x10
    dsi_emit(0x52800508)                                        # mov w8, #0x28 (MIPI DCS Display OFF)
    dsi_emit(0x52800529)                                        # mov w9, #0x29 (MIPI DCS Display ON)
    dsi_emit(0x710006FF)                                        # cmp w23, #1 (1 = Display ON, 0 or 2 = Display OFF)
    dsi_emit(0x1A880128)                                        # csel w8, w9, w8, eq
    dsi_emit(0x790003E8)                                        # strh w8, [sp] ({0x28/0x29, 0x00})
    dsi_emit(0x52800020)                                        # mov w0, #1
    dsi_emit(0xAA1503E1)                                        # mov x1, x21 (pPanelAttr)
    dsi_emit(0x528000A2)                                        # mov w2, #0x05 (DCS Short Write 0-param)
    dsi_emit(0x910003E3)                                        # mov x3, sp
    dsi_emit(0x52800044)                                        # mov w4, #2
    dsi_emit(0x52860205)                                        # mov w5, #0x3010 (HS + Dual-DSI broadcast + no-TE)
    dsi_emit(enc_bl(dsi_pc(), 0x1B3280))                        # bl DSIDriver_Write
    dsi_emit(0x710006FF)                                        # cmp w23, #1
    idx_on = len(dsi_words); dsi_emit(0)                        # b.eq .power_on_dbv
    dsi_emit(0x910043FF)                                        # add sp, sp, #0x10
    dsi_emit(0x52800075)                                        # mov w21, #3 (expected by 0x19A948)
    dsi_emit(enc_b(dsi_pc(), 0x19A920))                         # b DSIDriver_PowerUp off-state epilogue

    power_on_va = dsi_pc()
    dsi_emit(enc_adrp(dsi_pc(), 0x5C0058, 8))                   # adrp x8, #0x5c0000
    dsi_emit(0xB9405908)                                        # ldr w8, [x8, #0x58] (cached GPU_WORK DBV)
    idx_have_dbv = len(dsi_words); dsi_emit(0)                  # cbnz w8, .have_dbv
    dsi_emit(0x52810008)                                        # mov w8, #0x800 (~50% safe fallback)
    have_dbv_va = dsi_pc()
    dsi_emit(0x52800A29)                                        # mov w9, #0x51 (MIPI DCS WRDISBV)
    dsi_emit(0x390003E9)                                        # strb w9, [sp]
    dsi_emit(0x53083D09)                                        # ubfx w9, w8, #8, #8
    dsi_emit(0x390007E9)                                        # strb w9, [sp, #1]
    dsi_emit(0x39000BE8)                                        # strb w8, [sp, #2]
    dsi_emit(0x52800020)                                        # mov w0, #1
    dsi_emit(0xAA1503E1)                                        # mov x1, x21
    dsi_emit(0x52800722)                                        # mov w2, #0x39 (DCS Long Write)
    dsi_emit(0x910003E3)                                        # mov x3, sp
    dsi_emit(0x52800064)                                        # mov w4, #3
    dsi_emit(0x52860205)                                        # mov w5, #0x3010
    dsi_emit(enc_bl(dsi_pc(), 0x1B3280))                        # bl DSIDriver_Write
    dsi_emit(0x910043FF)                                        # add sp, sp, #0x10
    dsi_emit(enc_b(dsi_pc(), 0x19A88C))                         # b DSIDriver_PowerUp on-state epilogue

    fallback_va = dsi_pc()
    dsi_emit(0x710006FF)                                        # cmp w23, #1 (displaced 0x19A814)
    dsi_emit(enc_b(dsi_pc(), 0x19A818))                         # b #0x14019a818

    dsi_words[idx_fb1] = enc_bcond(DSI_SOFTBLANK_CAVE_VA + idx_fb1 * 4, fallback_va, 1)  # B.NE
    dsi_words[idx_fb2] = enc_cbz(DSI_SOFTBLANK_CAVE_VA + idx_fb2 * 4, fallback_va, 8, is64=True)
    dsi_words[idx_fb3] = enc_cbz(DSI_SOFTBLANK_CAVE_VA + idx_fb3 * 4, fallback_va, 9, is64=True)
    dsi_words[idx_fb4] = enc_cbz(DSI_SOFTBLANK_CAVE_VA + idx_fb4 * 4, fallback_va, 9, is64=True)
    dsi_words[idx_on] = enc_bcond(DSI_SOFTBLANK_CAVE_VA + idx_on * 4, power_on_va, 0)  # B.EQ
    dsi_words[idx_have_dbv] = enc_cbz(DSI_SOFTBLANK_CAVE_VA + idx_have_dbv * 4, have_dbv_va, 8, is64=False, nz=True)
    assert DSI_SOFTBLANK_CAVE_VA + len(dsi_words) * 4 <= 0x2C8000, f".text slack overflow: {len(dsi_words)*4}"

    # Verify 0x6F9028 stays UNTOUCHED (mov w6, #0xff) so Display (0x00030000) and GPU (0x03xxxxxx)
    # BOTH go through qciommu8480 v10.14 -> np05j_smmu500.sys (apps_smmu Display SID 0x800 handoff CB
    # + kgsl_smmu @ 0x03DA0000) with matching SMMU stages (eliminates r24 ErrId=0x094D 0xC000000D!).
    assert struct.unpack_from("<I", buf, r2f(0x6F9028))[0] == 0x52801FE6, "0x6F9028 must remain untouched mov w6, #0xff!"

    # Build patch table: (rva, expected_u32, new_u32, label)
    patches: list[tuple[int, int, int, str]] = [
        # [P2] Safety-net ACPI IORT GPU0 fallback (4-level PT, 49-bit VA = 0x31) if ever booted on old IORT
        (0x72E4BC, 0x52809506, 0x52800088, "IORT GPU0 fallback: mov w8, #4 (4-level PT)"),
        (0x72E4C0, 0x528094E5, 0x3929F328, "IORT GPU0 fallback: strb w8, [x25, #0xa7c]"),
        (0x72E4C4, 0x528094C4, 0x52800628, "IORT GPU0 fallback: mov w8, #0x31 (49-bit VA)"),
        (0x72E4C8, 0x528094A3, 0x3929F728, "IORT GPU0 fallback: strb w8, [x25, #0xa7d]"),
        (0x72E4CC, 0x52809482, 0x52800015, "IORT GPU0 fallback: mov w21, #0 (STATUS_SUCCESS)"),
        (0x72E4D0, 0x2A1703E1, enc_b(0x72E4D0, 0x72E534), "IORT GPU0 fallback: b 0x72e534 (free IORT & succeed)"),

        # [P3] Stage-5 missing SCM / TrEE / PIL interface stubs (instant STATUS_SUCCESS, 0s wait)
        (0x73E330, 0xD503237F, 0x52800000, "Stage-5 SCM stub: mov w0, #0"),
        (0x73E334, 0xA9BC7BFD, 0xD65F03C0, "Stage-5 SCM stub: ret"),
        (0x73E950, 0xD503237F, 0x52800000, "Stage-5 TrEE stub: mov w0, #0"),
        (0x73E954, 0xA9BE53F3, 0xD65F03C0, "Stage-5 TrEE stub: ret"),
        (0x73EC70, 0xD503237F, 0x52800000, "Stage-5 PIL stub: mov w0, #0"),
        (0x73EC74, 0xA9BE53F3, 0xD65F03C0, "Stage-5 PIL stub: ret"),
        (0x75AB38, 0xD503237F, 0x52800000, "Stage-5 GfxLib PIL stub: mov w0, #0"),
        (0x75AB3C, 0xA9BF53F3, 0xD65F03C0, "Stage-5 GfxLib PIL stub: ret"),

        # [P4] TrEE IOCTL Helper (fn_00b1c8) NULL guard: 0x00b1f0 -> .text end slack 0x2c7f00
        (0x00B1F0, 0xF9401728, enc_b(0x00B1F0, 0x2C7F00), "TrEE Helper 0x00b1f0 -> b 0x2c7f00 (NULL guard)"),
        (0x2C7F00, 0x00000000, 0xB4000079, "TrEE NULL guard: cbz x25, +12 (0x2c7f0c)"),
        (0x2C7F04, 0x00000000, 0xF9401728, "TrEE NULL guard: ldr x8, [x25, #0x28]"),
        (0x2C7F08, 0x00000000, enc_b(0x2C7F08, 0x00B1F4), "TrEE NULL guard: b 0x00b1f4"),
        (0x2C7F0C, 0x00000000, 0xD2800008, "TrEE NULL guard: mov x8, #0 (takes clean 0x00b208 err)"),
        (0x2C7F10, 0x00000000, enc_b(0x2C7F10, 0x00B1F4), "TrEE NULL guard: b 0x00b1f4"),

        # [P7] SM8750-AB (0x26A) + SM8750P (0x27F) FamilyId = 0xA8 guard (strict superset of GPU_WORK 0x2C8398, 0 fothk overlap!)
        (0x10C834, 0x1406EED9, enc_b(0x10C834, 0x2C7F18), "GetChipInfo 0x10c834 -> b 0x2c7f18 (SM8750/P FamilyId=0xA8)"),
        (0x2C7F18, 0x00000000, 0xB9406E68, "P7: ldr w8, [x19, #0x6c] (raw SocInfo FamilyId)"),
        (0x2C7F1C, 0x00000000, 0xB9400A89, "P7: ldr w9, [x20, #8] (SocInfo SocId)"),
        (0x2C7F20, 0x00000000, 0x7109FD3F, "P7: cmp w9, #0x27f (SM8750P = 639)"),
        (0x2C7F24, 0x00000000, enc_bcond(0x2C7F24, 0x2C7F38, 0), "P7: b.eq 0x2c7f38"),
        (0x2C7F28, 0x00000000, 0x7109A93F, "P7: cmp w9, #0x26a (SM8750-AB = 618)"),
        (0x2C7F2C, 0x00000000, enc_bcond(0x2C7F2C, 0x2C7F38, 0), "P7: b.eq 0x2c7f38"),
        (0x2C7F30, 0x00000000, 0x7100891F, "P7: cmp w8, #0x22 (GPU_WORK legacy family threshold)"),
        (0x2C7F34, 0x00000000, enc_bcond(0x2C7F34, 0x2C7F3C, 8), "P7: b.hi 0x2c7f3c"),
        (0x2C7F38, 0x00000000, 0x52801508, "P7: mov w8, #0xa8 (Adreno 830 FamilyId)"),
        (0x2C7F3C, 0x00000000, enc_b(0x2C7F3C, 0x10C838), "P7: b 0x10c838 (str w8, [x20, #0x14])"),

        # [P6] Np05jErrTrace lightweight 64-slot telemetry hooks (zero functional impact)
        (0x01261C, 0x340002E0, enc_b(0x01261C, stub_err_trace), "Np05jErrTrace: LogError 0x01261c -> stub_err_trace"),
        (0x72D818, 0x4F00E410, enc_b(0x72D818, stub_trace_alloc), "Np05jErrTrace: AddDevice entry -> stub_trace_alloc"),
        (0x72E6D8, 0x2A1603E0, enc_b(0x72E6D8, stub_flush_add), "Np05jErrTrace: AddDevice exit -> stub_flush_add"),
        (0x734704, 0x2A1503E0, enc_b(0x734704, stub_flush_start), "Np05jErrTrace: StartDevice exit -> stub_flush_start"),

        # [P8] EL1 Seamless Dual-DSI Soft-Blank/Unblank & SetMode PHY preservation
        (0x19A814, 0x710006FF, enc_b(0x19A814, DSI_SOFTBLANK_CAVE_VA), "P8a DSIDriver_PowerUp -> seamless DCS 0x28/0x29+0x51 cave"),
        (0x1B2FB4, 0xB4000060, enc_b(0x1B2FB4, 0x1B2FC0), "P8b1 DSIDriver_SetMode: skip DSI_Display_Close"),
        (0x1B2FD0, 0x52800004, 0x52800024, "P8b2 DSIDriver_SetMode: force bSeamless=1 (skip HAL_DSI_Phy_Config)"),
        (0x1B30D0, 0x54000962, enc_b(0x1B30D0, 0x1B31FC), "P8b3 DSIDriver_SetMode: skip Loop2 DSI_SOFT_RESET & PHY lane reset"),

        # [P10] Fix remaining SC8480XP MMIO literals inside Embedded GMU FW (.rdata 0x33A890..0x358A50,
        #       100% verified 1-for-1 against OEM SM8750 gen80000_gmu.bin; 0 DVRT/reloc overlaps):
        #         - 0x33E5A0: gpu_cc_hub_clk_src CMD_RCGR (0x440993F0 -> 0x440993EC)
        #         - 0x33E148: gpu_cc_gx_ahb_ff_clk CBCR   (0x44068060 -> 0x44099064)
        #         - 0x348130: gx_clkctl register          (0x44068054 -> 0x4406805C)
        #         - 0x350B70: stub SC8480XP-only 0x4409F000 chip-rev probe -> movs r0, #0; bx lr
        (0x33E5A0, 0x440993F0, 0x440993EC, "P10a Embedded GMU FW: gpu_cc_hub_clk_src 0x440993F0 -> 0x440993EC"),
        (0x33E148, 0x44068060, 0x44099064, "P10b Embedded GMU FW: gpu_cc_gx_ahb_ff_clk 0x44068060 -> 0x44099064"),
        (0x348130, 0x44068054, 0x4406805C, "P10c Embedded GMU FW: gx_clkctl 0x44068054 -> 0x4406805C"),
        (0x350B70, 0x6800480A, 0x47702000, "P10d Embedded GMU FW: stub SC8480XP 0x4409F000 read -> movs r0,#0; bx lr"),
    ]
    # Ensure stock SleepMode handler @ 0x785110..0x785114 stays untouched (NO [P9] GMU IFPC GX collapse on SM8750 EL1)
    assert struct.unpack_from("<II", buf, r2f(0x785110)) == (0x927CED28, 0xF9000288), (
        "0x785110..0x785114 must remain untouched stock (no [P9] IFPC force)!"
    )
    for i, w in enumerate(dsi_words):
        patches.append((DSI_SOFTBLANK_CAVE_VA + i * 4, 0x00000000, w, f"P8a .text slack dsi_softblank+{i*4:#x}"))
    for i, w in enumerate(ato_words):
        patches.append((DXKMDATO_CAVE_VA + i * 4, 0x00000000, w, f"P6a DxKmdAto stub_err_trace+{i*4:#x}"))
    for i, w in enumerate(pg_words):
        patches.append((PAGE_CAVE_VA + i * 4, 0x00000000, w, f"P6b PAGE trace_alloc/flush+{i*4:#x}"))

    # Zero-Overlap Guard check BEFORE mutating any bytes
    overlap_ranges = [(rva, rva + 4, lbl) for rva, _, _, lbl in patches]
    overlap_ranges.append((TRACE_VALNAME_VA, TRACE_VALNAME_VA + 32, "P6c PAGEDATA L\"Np05jErrTrace\""))
    overlap_ranges.append((TRACE_PTR_VA, TRACE_PTR_VA + 8, "P6d .data BSS pTraceBuf"))
    assert_zero_overlaps(pe, unsigned, overlap_ranges)

    # Apply code patches with strict fail-closed verification
    for rva, exp, new, lbl in patches:
        off = r2f(rva)
        cur = struct.unpack_from("<I", buf, off)[0]
        assert cur == exp, f"{lbl} @ RVA {rva:#x}: expected {exp:#010x}, got {cur:#010x}"
        struct.pack_into("<I", buf, off, new)

    # Write L"Np05jErrTrace\0" into PAGEDATA slack @ 0x952420
    valname_bytes = "Np05jErrTrace\x00".encode("utf-16-le")
    val_off = r2f(TRACE_VALNAME_VA)
    assert buf[val_off : val_off + len(valname_bytes)] == b"\x00" * len(valname_bytes), "PAGEDATA slack not zero!"
    buf[val_off : val_off + len(valname_bytes)] = valname_bytes

    # Disassemble & sanity-check patched sequences via Capstone
    for base_rva, count, name in [
        (0x6F9028, 1, "Display InitSmmu UNTOUCHED (mov w6, #0xff -> apps_smmu SID 0x800)"),
        (0x72E4BC, 6, "P2 IORT GPU0 fallback (49-bit)"),
        (0x73E330, 2, "P3a SCM stub"),
        (0x73E950, 2, "P3b TrEE stub"),
        (0x73EC70, 2, "P3c PIL stub"),
        (0x75AB38, 2, "P3d GfxLib PIL stub"),
        (0x00B1F0, 1, "P4a TrEE Helper branch"),
        (0x2C7F00, 5, "P4b TrEE NULL guard stub"),
        (0x10C834, 1, "P7a GetChipInfo branch"),
        (0x2C7F18, 10, "P7b SM8750/SM8750P FamilyId=0xA8 guard"),
        (DXKMDATO_CAVE_VA, len(ato_words), "P6a DxKmdAto stub_err_trace"),
        (PAGE_CAVE_VA, len(pg_words), "P6b PAGE stub_trace_alloc + flush"),
        (0x19A814, 1, "P8a DSIDriver_PowerUp branch"),
        (DSI_SOFTBLANK_CAVE_VA, len(dsi_words), "P8a .text slack seamless DSI 0x28/0x29+0x51"),
        (0x1B2FB4, 1, "P8b1 SetMode skip DSI_Display_Close"),
        (0x1B2FD0, 1, "P8b2 SetMode force bSeamless=1"),
        (0x1B30D0, 1, "P8b3 SetMode skip Loop2 reset"),
    ]:
        ws = [struct.unpack_from("<I", buf, r2f(base_rva + 4 * i))[0] for i in range(count)]
        lines = dis64(ws, 0x140000000 + base_rva)
        assert len(lines) == count, f"Invalid ARM64 instruction in {name}!"
        print(f"  [PATCH] {name}:")
        for line in lines:
            print(f"    {line}")
    print("  [PATCH] P10 Embedded GMU FW SM8750 MMIOs: 0x33e5a0=0x440993ec, 0x33e148=0x44099064, 0x348130=0x4406805c")

    # Update section Misc_VirtualSizes strictly within existing raw/page allocations
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    opt_sz = struct.unpack_from("<H", buf, pe_off + 20)[0]
    sec_tbl = pe_off + 24 + opt_sz
    sec_updates = [
        (0, b"DxKmdAto", 0x001000, 0x0000E0, 0x000200, (DXKMDATO_CAVE_VA - 0x001000) + len(ato_words) * 4),
        (1, b".text\x00\x00\x00", 0x002000, 0x2C5E90, 0x2C6000, (DSI_SOFTBLANK_CAVE_VA - 0x002000) + len(dsi_words) * 4),
        (4, b".data\x00\x00\x00", 0x4BE000, 0x223FE0, 0x0D7C00, 0x224000),
        (7, b"PAGE\x00\x00\x00\x00", 0x6EF000, 0x261CD8, 0x261E00, (PAGE_CAVE_VA - 0x6EF000) + len(pg_words) * 4),
        (8, b"PAGEDATA", 0x951000, 0x001414, 0x001600, 0x001440),
    ]
    for s_idx, s_name, exp_va, exp_vsz, exp_rsz, new_vsz in sec_updates:
        hdr = sec_tbl + s_idx * 40
        assert buf[hdr : hdr + 8] == s_name, f"Section {s_idx} mismatch: {buf[hdr:hdr+8]!r}"
        cur_vsz, cur_va, cur_rsz = struct.unpack_from("<3I", buf, hdr + 8)
        assert cur_va == exp_va and cur_vsz == exp_vsz and cur_rsz == exp_rsz, (
            f"Section {s_name!r} unexpected layout: VA={cur_va:#x} VSz={cur_vsz:#x} RSz={cur_rsz:#x}"
        )
        if s_idx != 4:
            assert new_vsz <= exp_rsz
        struct.pack_into("<I", buf, hdr + 8, new_vsz)
        print(f"  [PATCH] {s_name.decode().rstrip(chr(0))} Misc_VirtualSize: {cur_vsz:#x} -> {new_vsz:#x}")

    # [P5] Sync VS_FIXEDFILEINFO dwFileVersionLS -> GPU_VER_STR (matches INF DriverVer!)
    vfi_off = buf.find(b"\xbd\x04\xef\xfe")
    assert vfi_off == 0x803A88, f"Unexpected VS_FIXEDFILEINFO offset: {vfi_off:#x}"
    fms, fls = struct.unpack_from("<II", buf, vfi_off + 8)
    assert fms == GPU_VER_MS and fls == 0x00B50000, f"Unexpected FileVer: {fms:#x}.{fls:#x}"
    struct.pack_into("<I", buf, vfi_off + 12, GPU_VER_LS)
    print(f"  [PATCH] VS_FIXEDFILEINFO @ 0x{vfi_off:x}: 32.0.181.0 -> {GPU_VER_STR}")

    # Sign with OUR backdated NP05J Test-Sign CA & verify DVRT + VS_FIXEDFILEINFO
    sign_pe_with_np05j_ca(bytes(buf), kmd_path, f"NP05J SM8750 Adreno 830 KMD ({GPU_VER_STR})")
    pe_chk = pefile.PE(str(kmd_path), fast_load=False)
    lc_chk = pe_chk.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_chk.DynamicValueRelocTableSection == orig_dvrt_sec
    assert lc_chk.DynamicValueRelocTableOffset == orig_dvrt_off
    vfi = pe_chk.VS_FIXEDFILEINFO[0]
    assert vfi.FileVersionMS == GPU_VER_MS and vfi.FileVersionLS == GPU_VER_LS
    # Verify GPU_WORK key invariants remain intact
    signed_raw = kmd_path.read_bytes()
    assert struct.pack("<I", 0x20485699) in signed_raw, "Missing Taycan-Elu PLL0 inside GMU_B!"
    assert struct.pack("<I", 0x08010100) in signed_raw, "Missing A830v2 GMU_CHIPID 0x08010100!"
    print(f"  [PASS] {kmd_path.name} ({kmd_path.stat().st_size:,} B) DVRT(sec=12,off=0x30b0) + VFI({GPU_VER_STR}) + osslsigncode OK!")


def resign_custom_umd(path: Path) -> None:
    unsigned = strip_pe_signature(path)
    sign_pe_with_np05j_ca(unsigned, path, f"NP05J SM8750 Adreno 830 UMD ({path.name})")
    print(f"  [PASS] Re-signed {path.name} ({path.stat().st_size:,} B) with NP05J CA (PETrust ready)")


def optimize_ma_107_bin(bin_path: Path) -> None:
    """Tune SM8750-AB (Bin 2) Adreno 830 P-states, GMU clocks, and DCVS defaults in qcdxkmbase8480_ma_107.bin."""
    buf = bytearray(bin_path.read_bytes())
    assert len(buf) == 116132, f"Unexpected {bin_path.name} size: {len(buf)}"

    # A. GRAPHICS_FREQ_CONTROL -> exact SM8750-AB (vendor_boot_5.dts pwrlevels-2) corners + upgraded DDR bus floors
    gfx_pstates = [
        # (idx, exp_freq, new_freq, exp_pct, new_pct, exp_vlvl, new_vlvl, exp_acd, new_acd, exp_bus, new_bus)
        (0, 1050000000, 1100000000, 100, 100, 0x1C0, 0x1C0, 0xA82A5FFD, 0x88295FFD, (2, 0, 0),  (0, 0, 0)),
        (1,  967000000,  967000000,  92,  88, 0x1A0, 0x140, 0x882C5FFD, 0x882A5FFD, (3, 1, 0),  (0, 0, 0)),
        (2,  900000000,  900000000,  86,  82, 0x140, 0x100, 0xA82E5FFD, 0x882A5FFD, (4, 2, 0),  (4, 1, 0)),
        (3,  832000000,  832000000,  79,  76, 0x100, 0x0E0, 0xC0285FFD, 0x882A5FFD, (5, 3, 1),  (4, 1, 0)),
        (4,  607000000,  660000000,  58,  60, 0x080, 0x090, 0xE02D5FFD, 0x882C5FFD, (7, 5, 3),  (7, 5, 3)),
        (5,  443000000,  443000000,  42,  40, 0x040, 0x040, 0x00000000, 0xC02E5FFD, (8, 7, 5),  (8, 7, 5)),
        (6,  342000000,  342000000,   0,   0, 0x038, 0x038, 0x00000000, 0x00000000, (10, 9, 7), (10, 9, 7)),
        (7,          0,          0,   0,   0, 0x000, 0x000, 0x00000000, 0x00000000, (11, 11, 10), (11, 11, 10)),
    ]
    gbase = buf.find(b"GRAPHICS_FREQ_CONTROL\x00")
    assert gbase != -1, "Missing GRAPHICS_FREQ_CONTROL in ma_107.bin"
    pos = gbase
    for idx, ef, nf, ep, npct, ev, nv, ea, na, eb, nb in gfx_pstates:
        pos = buf.find(b"PSTATE\x00", pos)
        assert pos != -1, f"Missing GRAPHICS PSTATE {idx}"
        idx_off = pos + 11
        assert struct.unpack_from("<Q", buf, idx_off)[0] == idx
        freq_off = idx_off + 12
        sub_gpu = buf.find(b"GPU\x00", pos, pos + 120)
        assert sub_gpu != -1
        pct_off = sub_gpu + 8
        vlvl_off = pct_off + 8 + 8
        acd_off = vlvl_off + 12
        bmin_off = acd_off + 24
        bdef_off = acd_off + 36
        bmax_off = acd_off + 48

        assert struct.unpack_from("<Q", buf, freq_off)[0] == ef, f"P{idx} freq mismatch @ {freq_off:#x}"
        assert struct.unpack_from("<Q", buf, pct_off)[0] == ep, f"P{idx} pct mismatch @ {pct_off:#x}"
        assert struct.unpack_from("<Q", buf, vlvl_off)[0] == ev, f"P{idx} vlvl mismatch @ {vlvl_off:#x}"
        assert struct.unpack_from("<Q", buf, acd_off)[0] == ea, f"P{idx} acd mismatch @ {acd_off:#x}"
        cur_bus = (
            struct.unpack_from("<Q", buf, bmin_off)[0],
            struct.unpack_from("<Q", buf, bdef_off)[0],
            struct.unpack_from("<Q", buf, bmax_off)[0],
        )
        assert cur_bus == eb, f"P{idx} bus mismatch: {cur_bus} != {eb}"

        struct.pack_into("<Q", buf, freq_off, nf)
        struct.pack_into("<Q", buf, pct_off, npct)
        struct.pack_into("<Q", buf, vlvl_off, nv)
        struct.pack_into("<Q", buf, acd_off, na)
        struct.pack_into("<Q", buf, bmin_off, nb[0])
        struct.pack_into("<Q", buf, bdef_off, nb[1])
        struct.pack_into("<Q", buf, bmax_off, nb[2])
        pos += 10

    # B. GMU_FREQ_CONTROL -> strictly descending distinct SM8750 GMU frequencies (650/575/500 MHz, proven working in DeepOpt v1.1;
    #    NEVER duplicate P1==P2=500000 which can trigger GMU H2F_MSG_PERF_TABLE Code 43!).
    gmu_pstates = [
        (0, 750000, 650000, 0x100, 0x80),
        (1, 700000, 575000, 0x080, 0x80),
        (2, 575000, 500000, 0x040, 0x40),
    ]
    mbase = buf.find(b"GMU_FREQ_CONTROL\x00")
    assert mbase != -1, "Missing GMU_FREQ_CONTROL in ma_107.bin"
    pos = mbase
    for gidx, ef, nf, ev, nv in gmu_pstates:
        pos = buf.find(b"PSTATE\x00", pos)
        assert pos != -1, f"Missing GMU PSTATE {gidx}"
        idx_off = pos + 11
        assert struct.unpack_from("<Q", buf, idx_off)[0] == gidx
        freq_off = idx_off + 12
        vlvl_off = freq_off + 28
        assert struct.unpack_from("<Q", buf, freq_off)[0] == ef, f"GMU P{gidx} freq mismatch @ {freq_off:#x}"
        assert struct.unpack_from("<Q", buf, vlvl_off)[0] == ev, f"GMU P{gidx} vlvl mismatch @ {vlvl_off:#x}"
        struct.pack_into("<Q", buf, freq_off, nf)
        struct.pack_into("<Q", buf, vlvl_off, nv)
        pos += 10

    # C. REGR\GRAPHICS\DCVS defaults inside ma_107.bin (165Hz-snappy low-idle Balance profile, matches Np05jGpuPolicy.h)
    dcvs_updates = [
        (b"IncreaseFilterBw\x00", 524288,    655360),
        (b"DecreaseFilterBw\x00", 6553,      65536),
        (b"TargetBusyPct\x00",    45,        48),
        (b"SampleRate\x00",       120,       120),
        (b"GpuResetValue\x00",    900000000, 342000000),
        (b"BusResetValue\x00",    10944,     3000),
    ]
    for key, exp_val, new_val in dcvs_updates:
        koff = buf.find(key)
        assert koff != -1, f"Missing DCVS REGR key {key!r}"
        vhdr = koff + len(key)
        atype, alen = struct.unpack_from("<HH", buf, vhdr)
        assert atype == 0 and alen == 8, f"Unexpected type/len for {key!r}: {(atype, alen)}"
        cur = struct.unpack_from("<Q", buf, vhdr + 4)[0]
        assert cur == exp_val, f"{key!r} mismatch: {cur} != {exp_val}"
        struct.pack_into("<Q", buf, vhdr + 4, new_val)

    assert len(buf) == 116132
    bin_path.write_bytes(bytes(buf))
    print("  [PASS] Optimized qcdxkmbase8480_ma_107.bin (SM8750-AB 1100 MHz peak + 650/575/500M GMU + 342MHz/3000MBs/1Hz Balance DCVS)")


def patch_qcdx8480_inf(inf_path: Path) -> None:
    raw = inf_path.read_bytes()
    txt = raw.decode("utf-16-le")
    # 1. Bump DriverVer -> GPU_VER_STR
    assert "DriverVer = 12/10/2026,32.0.181.34" in txt, "Expected DriverVer 12/10/2026,32.0.181.34 in GPU_WORK qcdx8480.inf!"
    txt = txt.replace("DriverVer = 12/10/2026,32.0.181.34", f"DriverVer = {DRIVER_DATE},{GPU_VER_STR}", 1)

    # 2. Remove dead HW Video MFT registration from active AddReg lines while Video is disabled
    txt = re.sub(
        r"(AddReg\s*=\s*QCDX_SoftwareDeviceSettings),\s*QCDX_MftRegistration,\s*(QCDX_AcpiConfig[^\r\n]*)",
        r"\1, \2",
        txt,
    )

    # 3. Add exact NP05J SUBSYS_NUBI8750 HWIDs right at top of [QC.NTARM64.10.0...16299] (mapped to ma_107 just like CRD08480&REV_00A8!)
    anchor = "%QC_Device_3%        = QCDX_Inst_Base_8480_ma_107, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_CRD08480&REV_00A8"
    assert anchor in txt, "Missing CRD08480&REV_00A8 anchor in qcdx8480.inf!"
    nubi_lines = (
        "%QC_Device_NP05J%    = QCDX_Inst_Base_8480_ma_107, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8\r\n"
        "%QC_Device_NP05J%    = QCDX_Inst_Base_8480_ma_107, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750\r\n"
        + anchor
    )
    txt = txt.replace(anchor, nubi_lines, 1)

    # 4. EL1-Safe ICG (DisableICG=0, SleepMode=0) + A8x Proven-Working Preemption=0x10 (Level 1; avoids L1B/L2 Code 43!)
    #    + 120Hz Balance DCVS + DisableGpuPerfMode=1
    a8x_anchor = "HKR, Miniport\\GRAPHICS\\A8x, DisableGmuPclxIff, %REG_DWORD%, 1"
    assert a8x_anchor in txt, "Missing DisableGmuPclxIff anchor in qcdx8480.inf!"
    opt_lines = (
        a8x_anchor
        + "\r\n"
        + "HKR, Miniport\\GRAPHICS\\A8x, SleepMode,                         %REG_DWORD%, 0\r\n"
        + "HKR, Miniport\\GRAPHICS\\A8x, DisableICG,                        %REG_DWORD%, 0\r\n"
        + "HKR, Miniport\\GRAPHICS\\A8x, DisableGmuACD,                     %REG_DWORD%, 1\r\n"
        + "HKR, Miniport\\GRAPHICS\\A8x, DisableCPCrashDump,                %REG_DWORD%, 1\r\n"
        + "HKR, Miniport\\GRAPHICS\\A8x, ConcurrentResolveUnresolveEnabled, %REG_DWORD%, 1\r\n"
        + "HKR, Miniport\\GRAPHICS\\A8x, DisableGpuPerfMode,                %REG_DWORD%, 1\r\n"
        + "HKR, Miniport\\GRAPHICS\\A8x, Preemption,                        %REG_DWORD%, 0x10\r\n"
        + "HKR, Miniport\\GRAPHICS\\A8x, DisableGmemPreemptPool,            %REG_DWORD%, 0\r\n"
        + "HKR, Miniport\\GRAPHICS\\A8x, GmemPreemptPoolSize,               %REG_DWORD%, 6\r\n"
        + "HKR, Miniport\\GRAPHICS\\A8x, disablePreemptionTelemetry,        %REG_DWORD%, 1\r\n"
        + "HKR, Miniport\\GRAPHICS\\DCVS, IncreaseFilterBw,                 %REG_DWORD%, 655360\r\n"
        + "HKR, Miniport\\GRAPHICS\\DCVS, DecreaseFilterBw,                 %REG_DWORD%, 6553\r\n"
        + "HKR, Miniport\\GRAPHICS\\DCVS, TargetBusyPct,                    %REG_DWORD%, 48\r\n"
        + "HKR, Miniport\\GRAPHICS\\DCVS, SampleRate,                       %REG_DWORD%, 120\r\n"
        + "HKR, Miniport\\GRAPHICS\\DCVS, GpuResetValue,                    %REG_DWORD%, 660000000\r\n"
        + "HKR, Miniport\\GRAPHICS\\DCVS, BusResetValue,                    %REG_DWORD%, 10000\r\n"
        + "HKR, Miniport\\DISPLAY, PreventPowerCollapse,                    %REG_DWORD%, 1"
    )
    txt = txt.replace(a8x_anchor, opt_lines, 1)

    # 5. Add QC_Device_NP05J friendly string
    str_anchor = 'QC_Device_3        = "Qualcomm(R) Adreno(TM) X2-85 GPU"'
    assert str_anchor in txt
    txt = txt.replace(
        str_anchor,
        str_anchor + '\r\nQC_Device_NP05J    = "Qualcomm(R) Adreno(TM) 830 GPU (SM8750 NP05J HDR10 OLED)"',
        1,
    )

    inf_path.write_bytes(txt.encode("utf-16-le"))
    print(f"  [PASS] Updated qcdx8480.inf -> {DRIVER_DATE},{GPU_VER_STR} + SUBSYS_NUBI8750&REV_00A8 (Tier 1 ICG + Preemption 0x10 + 120Hz Balance DCVS)")


def patch_qcdxext_crd8480_inf(inf_path: Path) -> None:
    raw = inf_path.read_bytes()
    txt = raw.decode("utf-16-le")
    assert "DriverVer = 05/20/2026,32.0.145.4" in txt
    txt = txt.replace("DriverVer = 05/20/2026,32.0.145.4", f"DriverVer = {DRIVER_DATE},{GPU_VER_STR}", 1)

    anchor = "%QC_Device%          = QCDX_Inst_Ext_8480, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_CRD08480"
    assert anchor in txt, "Missing CRD08480 anchor in qcdxext_crd8480.inf!"
    nubi_lines = (
        "%QC_Device%          = QCDX_Inst_Ext_8480, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8\r\n"
        "%QC_Device%          = QCDX_Inst_Ext_8480, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750\r\n"
        + anchor
    )
    txt = txt.replace(anchor, nubi_lines, 1)
    inf_path.write_bytes(txt.encode("utf-16-le"))
    print(f"  [PASS] Updated qcdxext_crd8480.inf -> {DRIVER_DATE},{GPU_VER_STR} + SUBSYS_NUBI8750")


def patch_qcdxext_qcdpps8480_inf(inf_path: Path) -> None:
    txt = inf_path.read_text(encoding="utf-8")
    assert "DriverVer    = 12/04/2026,00685.13804.00042.00000" in txt
    txt = txt.replace(
        "DriverVer    = 12/04/2026,00685.13804.00042.00000",
        f"DriverVer    = {DRIVER_DATE},{DPPS_EXT_VER_STR}",
        1,
    )
    anchor = "%QC_Device%    = QCDPPS_Inst_Ext_Base, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_CRD08480&REV_00A8"
    assert anchor in txt
    nubi_lines = (
        "%QC_Device%    = QCDPPS_Inst_Ext_Base, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8\r\n"
        "%QC_Device%    = QCDPPS_Inst_Ext_Base, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750\r\n"
        + anchor
    )
    txt = txt.replace(anchor, nubi_lines, 1)
    inf_path.write_text(txt, encoding="utf-8")
    print(f"  [PASS] Updated qcdxext_qcdpps8480.inf -> {DRIVER_DATE},{DPPS_EXT_VER_STR} + SUBSYS_NUBI8750")


def optimize_dpps_configs(dpps_ext_dir: Path) -> None:
    """Fix QDCMConfig.json (>1 MiB KMD 0x1401968b4 rejection & missing 'HX8874 TM' panel key)
    and LTMConfig.xml (disable LCD BacklightReduction on OLED + enable 2 SDR/HDR configs)."""
    qdcm_path = dpps_ext_dir / "QDCMConfig.json"
    orig_qdcm = json.loads(qdcm_path.read_text(encoding="utf-8"))
    modes = orig_qdcm.get("HX8874_9p06_cmd_mode_panel_with_DSC") or orig_qdcm.get("NP05J_OLED")
    assert isinstance(modes, dict) and "HDR" in modes and "p3" in modes and "srgb" in modes
    assert 1 <= len(modes) <= 16, f"Unexpected QDCM modes count: {len(modes)}"
    # Keep the 8 curated primary + bin-endpoint modes (strictly <=16 and < 1 MiB KMD 0x100000 cap!)
    preferred_modes = ("HDR", "native", "p3", "srgb", "dcip3_256", "dcip3_270", "srgb256", "srgb270")
    curated_modes = {k: modes[k] for k in preferred_modes if k in modes}
    assert "HDR" in curated_modes and "p3" in curated_modes and "srgb" in curated_modes
    # Single canonical panel key "HX8874 TM" matching DSDT _ROM <PanelName>HX8874 TM</PanelName>
    compact_qdcm = {
        "COPYRIGHT": orig_qdcm.get("COPYRIGHT", "Qualcomm / NP05J HX8874 OLED"),
        "Version": orig_qdcm.get("Version", "1.0"),
        "Common": orig_qdcm.get("Common", {}),
        "HX8874 TM": curated_modes,
    }
    qdcm_out = json.dumps(compact_qdcm, separators=(",", ":"))
    assert len(qdcm_out.encode("utf-8")) < 0x100000, f"QDCMConfig.json still >= 1 MiB: {len(qdcm_out)}"
    qdcm_path.write_text(qdcm_out, encoding="utf-8")
    print(f"  [PASS] Compacted QDCMConfig.json -> {len(qdcm_out):,} B (< 1 MiB KMD limit), key='HX8874 TM' ({len(curated_modes)} modes)")

    ltm_path = dpps_ext_dir / "LTMConfig.xml"
    oled_ltm_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<!--\n"
        " * RedMagic Astra (NP05J) HX8874 OLED LTM Configuration (Windows QDI Schema)\n"
        " * OLED-safe: BacklightReductionEnable=0 (no LCD dimming), SDR + HDR configs\n"
        "-->\n"
        '<Group id="LTMConfig">\n'
        "    <version>1</version>\n"
        "    <StartOnInit>TRUE</StartOnInit>\n"
        "    <NumConfigs>2</NumConfigs>\n"
        "    <DefaultLux>500</DefaultLux>\n"
        "    <ConfigName>RedMagic_HX8874_SDR</ConfigName>\n"
        "    <BrightnessStrength>128</BrightnessStrength>\n"
        "    <TemporalFilterSpeedStepSizeOne>8</TemporalFilterSpeedStepSizeOne>\n"
        "    <BacklightReductionTableInput>0 2048 3072 3584 4095</BacklightReductionTableInput>\n"
        "    <BacklightReductionTableOutput>0 2048 3072 3584 4095</BacklightReductionTableOutput>\n"
        "    <BacklightReductionTableLength>5</BacklightReductionTableLength>\n"
        "    <BacklightReductionEnable>0</BacklightReductionEnable>\n"
        "    <AmbientLightToContrastStrTableInput>10000 25000</AmbientLightToContrastStrTableInput>\n"
        "    <AmbientLightToContrastStrTableOutput>128 256</AmbientLightToContrastStrTableOutput>\n"
        "    <AmbientLightToContrastStrTableLength>2</AmbientLightToContrastStrTableLength>\n"
        "    <AmbientLightToContrastStrEnable>1</AmbientLightToContrastStrEnable>\n"
        "    <BacklightToContrastStrTableInput>0 1024 2048 3072 4095</BacklightToContrastStrTableInput>\n"
        "    <BacklightToContrastStrTableOutput>255 255 255 255 255</BacklightToContrastStrTableOutput>\n"
        "    <BacklightToContrastStrTableLength>5</BacklightToContrastStrTableLength>\n"
        "    <BacklightToContrastStrEnable>1</BacklightToContrastStrEnable>\n"
        "    <ConfigName1>RedMagic_HX8874_HDR</ConfigName1>\n"
        "    <BrightnessStrength1>96</BrightnessStrength1>\n"
        "    <TemporalFilterSpeedStepSizeOne1>8</TemporalFilterSpeedStepSizeOne1>\n"
        "    <BacklightReductionEnable1>0</BacklightReductionEnable1>\n"
        "    <AmbientLightToContrastStrEnable1>1</AmbientLightToContrastStrEnable1>\n"
        "    <BacklightToContrastStrEnable1>0</BacklightToContrastStrEnable1>\n"
        "</Group>\n"
    )
    ltm_path.write_text(oled_ltm_xml, encoding="utf-8")
    print(f"  [PASS] Updated LTMConfig.xml ({len(oled_ltm_xml):,} B, StartOnInit=TRUE, NumConfigs=2, OLED BacklightReductionEnable=0)")


def build_package_cat(pkg_dir: Path, cat_name: str, hwids: list[str], pe_trust_set: set[str] | None = None, verify_files: list[str] | None = None) -> None:
    pe_trust_set = {x.lower() for x in (pe_trust_set or set())}
    entries: list[tuple[str, str, bool]] = []
    for p in sorted(pkg_dir.rglob("*")):
        if not p.is_file() or p.suffix.lower() == ".cat":
            continue
        rel = p.relative_to(pkg_dir).as_posix().replace("/", "\\")
        entries.append((rel, str(p), p.name.lower() in pe_trust_set))

    out_cat = pkg_dir / cat_name
    build_signed_cat_v2(entries, hwids, str(out_cat), LEAF_CRT, LEAF_KEY, CA_CRT)

    # 1. Verify the signed catalog itself with osslsigncode
    subprocess.run(
        ["osslsigncode", "verify", "-CAfile", CA_CRT, "-in", str(out_cat)],
        check=True,
        capture_output=True,
        text=True,
    )
    cat_bytes = out_cat.read_bytes()
    # 2. Verify PE files via osslsigncode -catalog and non-PE files via embedded SHA-256 flat digest
    for rel in (verify_files or []):
        fp = pkg_dir / rel
        if fp.suffix.lower() in (".sys", ".dll", ".exe"):
            subprocess.run(
                ["osslsigncode", "verify", "-CAfile", CA_CRT, "-catalog", str(out_cat), "-in", str(fp)],
                check=True,
                capture_output=True,
                text=True,
            )
        else:
            d = hashlib.sha256(fp.read_bytes()).digest()
            assert d in cat_bytes, f"Flat SHA-256 digest of {rel} missing from {cat_name}!"
    print(f"  [PASS] {cat_name} ({len(entries)} files, {out_cat.stat().st_size:,} B) verified!")


def main() -> None:
    assert SRC_GW.is_dir(), f"Missing archived GPU_WORK source: {SRC_GW}"
    OUT_BUILD.mkdir(parents=True, exist_ok=True)

    # Copy all 5 GPU_WORK subpackages freshly into out/gpu_adreno830_build/
    subpkgs = ["qcdx8480", "qcdxext_crd8480", "qcdxext_qcdpps8480", "qcdpps8480", "redmagic_color_tablet_pack"]
    for sp in subpkgs:
        dst = OUT_BUILD / sp
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(SRC_GW / sp, dst)

    # 1. qcdx8480: replace qcdxkmsuc8480.mbn with NP05J OEM ZAP and qcvss8480.mbn with NP05J OEM vpu35_4v.mbn (keep OEM gen80000_gmu.bin)
    qcdx_dir = OUT_BUILD / "qcdx8480"
    oem_zap = VENDOR_FW / "gen80000_zap.mbn"
    oem_vpu = VENDOR_FW / "vpu35_4v.mbn"
    assert oem_zap.is_file(), f"Missing NP05J OEM ZAP: {oem_zap}"
    assert oem_vpu.is_file(), f"Missing NP05J OEM VPU: {oem_vpu}"
    shutil.copy2(oem_zap, qcdx_dir / "qcdxkmsuc8480.mbn")
    shutil.copy2(oem_vpu, qcdx_dir / "qcvss8480.mbn")
    print(f"=== Synced NP05J OEM ZAP ({(qcdx_dir / 'qcdxkmsuc8480.mbn').stat().st_size:,} B) + VPU vpu35_4v ({(qcdx_dir / 'qcvss8480.mbn').stat().st_size:,} B) ===")

    # Adapt KMD + optimize ma_107.bin + re-sign the 2 custom-patched UMDs + patch INF + build signed catalog
    adapt_kmd(qcdx_dir / "qcdxkm8480.sys")
    optimize_ma_107_bin(qcdx_dir / "qcdxkmbase8480_ma_107.bin")
    print("\n=== [2/5] Re-signing Custom-Patched UMDs (40 WHQL DLLs stay untouched) ===")
    resign_custom_umd(qcdx_dir / "qcdx12arm64xum.dll")
    resign_custom_umd(qcdx_dir / "qcdx11arm64xum.dll")
    patch_qcdx8480_inf(qcdx_dir / "qcdx8480.inf")

    pe_trust_set = {
        "qcdx11arm64xum.dll", "qcdx11x86um.dll", "qcdx11chpeum.dll",
        "qcdxdmlarm64x.dll", "qcdxdmlx86.dll", "qcdxdmlchpe.dll",
        "qcdx12arm64xum.dll", "qcdx12x86um.dll", "qcdx12chpeum.dll",
        "qcgpuarm64xcompilercore.dll", "qcgpux86compilercore.dll", "qcgpuchpecompilercore.dll",
        "qcdxsdarm64x.dll", "qcdxsdx86.dll", "qcdxsdchpe.dll",
        "qcegparm64x.dll", "qcegpx86.dll", "qcegpchpe.dll",
    }
    build_package_cat(
        qcdx_dir,
        "qcdx8480.cat",
        [
            "acpi\\ven_qcom&dev_0f36&subsys_nubi8750&rev_00a8",
            "acpi\\ven_qcom&dev_0f36&subsys_nubi8750",
            "acpi\\ven_qcom&dev_0f36&subsys_crd08480&rev_00a8",
            "acpi\\ven_qcom&dev_0f36&rev_00a8",
            "acpi\\ven_qcom&dev_0f36",
        ],
        pe_trust_set=pe_trust_set,
        verify_files=["qcdxkm8480.sys", "qcdxkmbase8480_ma_107.bin", "qcvss8480.mbn", "qcdx12arm64xum.dll", "qcdx11arm64xum.dll", "qcvkarm64xum.dll", "qcdx8480.inf"],
    )

    # 2. qcdxext_crd8480
    print("\n=== [3/5] Adapting qcdxext_crd8480 (2400x1504 ENGS + HX8874 G0MD) ===")
    crd_dir = OUT_BUILD / "qcdxext_crd8480"
    patch_qcdxext_crd8480_inf(crd_dir / "qcdxext_crd8480.inf")
    build_package_cat(
        crd_dir,
        "qcdxext_crd8480.cat",
        [
            "acpi\\ven_qcom&dev_0f36&subsys_nubi8750&rev_00a8",
            "acpi\\ven_qcom&dev_0f36&subsys_nubi8750",
            "acpi\\ven_qcom&dev_0f36&subsys_crd08480",
            "acpi\\ven_qcom&dev_0f36&subsys_np058750",
        ],
        verify_files=["qcdxext_crd8480.inf", "qcdxkmext8480_CRD.bin"],
    )

    # 3. qcdxext_qcdpps8480
    print("\n=== [4/5] Adapting qcdxext_qcdpps8480 (HX8874 TM <1MiB QDCMConfig.json + OLED LTMConfig.xml) ===")
    dpps_ext_dir = OUT_BUILD / "qcdxext_qcdpps8480"
    stale_ltm = dpps_ext_dir / "ltm_config_HX8874.xml"
    if stale_ltm.exists():
        stale_ltm.unlink()
    optimize_dpps_configs(dpps_ext_dir)
    patch_qcdxext_qcdpps8480_inf(dpps_ext_dir / "qcdxext_qcdpps8480.inf")
    build_package_cat(
        dpps_ext_dir,
        "qcdxext_qcdpps8480.cat",
        [
            "acpi\\ven_qcom&dev_0f36&subsys_nubi8750&rev_00a8",
            "acpi\\ven_qcom&dev_0f36&subsys_nubi8750",
            "acpi\\ven_qcom&dev_0f36&subsys_crd08480&rev_00a8",
            "acpi\\ven_qcom&dev_0f36",
        ],
        verify_files=["qcdxext_qcdpps8480.inf", "QDCMConfig.json", "LTMConfig.xml"],
    )

    # 4. qcdpps8480
    print("\n=== [5/5] Adapting qcdpps8480 (DigiCert qcdpps.exe + NP05J Catalog v2) ===")
    dpps_dir = OUT_BUILD / "qcdpps8480"
    build_package_cat(
        dpps_dir,
        "qcdpps8480.cat",
        [
            "swc\\ven_qcom&dev_0f36&swc_qcdpps8480",
            "swc\\ven_qcom&dev_0ff5&swc_qcdpps8480",
        ],
        verify_files=["qcdpps8480.inf", "ARM64/qcdpps.exe"],
    )

    # 5. Stage proven-working EL1 np05j_smmu500.sys + .niat-patched qciommu8480.sys
    print(f"\n=== [6/6] Staging Proven EL1 np05j_smmu500.sys + .niat qciommu8480 ({IOMMU_VER_STR}) ===")
    iommu_dir = OUT_BUILD / "qciommu8480"
    if iommu_dir.exists():
        shutil.rmtree(iommu_dir)
    iommu_dir.mkdir(parents=True)

    smmu_unsigned = ROOT / "windows-drivers" / "Np05jSmmu500" / "build" / "np05j_smmu500.sys"
    qciommu_src = SRC_SMMU500 / "archive1" / "qciommu8480.sys"
    qciommu_inf_src = SRC_SMMU500 / "archive1" / "qciommu8480.inf"
    assert smmu_unsigned.is_file() and qciommu_src.is_file() and qciommu_inf_src.is_file(), (
        f"Missing optimized smmu500 ({smmu_unsigned}) or qciommu files under {SRC_SMMU500}!"
    )

    sign_pe_with_np05j_ca(
        smmu_unsigned.read_bytes(),
        iommu_dir / "np05j_smmu500.sys",
        "NP05J SM8750P EL1 ARM SMMU-500 Export Driver (kgsl_smmu + Display SID 0x800)",
    )
    qciommu_unsigned = strip_pe_signature(qciommu_src)
    assert b"np05j_smmu500.sys\x00" in qciommu_unsigned and b"Np05jGetIommuInterface\x00" in qciommu_unsigned
    sign_pe_with_np05j_ca(
        qciommu_unsigned,
        iommu_dir / "qciommu8480.sys",
        f"NP05J SM8750P Qualcomm IOMMU Driver ({IOMMU_VER_STR})",
    )
    pe_iommu = pefile.PE(str(iommu_dir / "qciommu8480.sys"), fast_load=False)
    lc_iommu = pe_iommu.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_iommu.DynamicValueRelocTableSection == 9 and lc_iommu.DynamicValueRelocTableOffset == 0x1B0, (
        f"Unexpected qciommu8480.sys DVRT: sec={lc_iommu.DynamicValueRelocTableSection} off={lc_iommu.DynamicValueRelocTableOffset:#x}"
    )

    inf_txt = qciommu_inf_src.read_bytes().decode("utf-16")
    assert "DriverVer = 12/10/2026,00685.13804.00010.00002" in inf_txt
    assert "np05j_smmu500.sys = 1" in inf_txt and "SmmuExport_Dir = 12" in inf_txt
    inf_txt = inf_txt.replace(
        "DriverVer = 12/10/2026,00685.13804.00010.00002",
        f"DriverVer = {DRIVER_DATE},{IOMMU_VER_STR}",
        1,
    )
    (iommu_dir / "qciommu8480.inf").write_bytes(inf_txt.encode("utf-16"))

    build_package_cat(
        iommu_dir,
        "qciommu8480.cat",
        ["acpi\\qcom0ff9"],
        verify_files=["qciommu8480.sys", "np05j_smmu500.sys", "qciommu8480.inf"],
    )
    print(f"  [PASS] Staged & verified np05j_smmu500.sys ({(iommu_dir / 'np05j_smmu500.sys').stat().st_size:,} B) + qciommu8480 ({IOMMU_VER_STR})!")

    # 6. Sync adapted GPU_WORK + proven np05j_smmu500 qciommu8480 cleanly into out/np05j_driver_staging/Stage5_GpuAdreno830Full/
    print(f"\n=== Syncing Adapted GPU_WORK ({GPU_VER_STR}) + EL1 np05j_smmu500 qciommu8480 ({IOMMU_VER_STR}) into Stage5_GpuAdreno830Full ===")
    for pkg in ("qcdx8480", "qcdxext_crd8480", "qcdxext_qcdpps8480", "qcdpps8480", "qciommu8480"):
        dst = STAGING_S5 / pkg
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(OUT_BUILD / pkg, dst)
        print(f"  [SYNC] {dst} ({sum(1 for x in dst.rglob('*') if x.is_file())} files)")

    # Mirror signed np05j_smmu500.sys into Stage5_GpuAdreno830Full/Np05jSmmuv2/ for Desktop 7z meta-package (prune stale Np05jSmmuv2.sys)
    smmu_mirror_dir = STAGING_S5 / "Np05jSmmuv2"
    if smmu_mirror_dir.exists():
        shutil.rmtree(smmu_mirror_dir)
    smmu_mirror_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(iommu_dir / "np05j_smmu500.sys", smmu_mirror_dir / "np05j_smmu500.sys")
    print(f"  [SYNC] {smmu_mirror_dir / 'np05j_smmu500.sys'} ({(smmu_mirror_dir / 'np05j_smmu500.sys').stat().st_size:,} B)")

    # Regenerate authentic MHC2 ICC v4.3 profiles and replace stale RedMagic_Astra_*.icm copies
    subprocess.run([sys.executable, str(ROOT / "tools" / "generate_np05j_icc_profiles.py")], check=True)
    gen_icc_dir = ROOT / "out" / "color_profiles"
    for icm_name in (
        "RedMagic_Astra_P3_Standard.icm",
        "RedMagic_Astra_sRGB_Accurate.icm",
        "RedMagic_Astra_Vivid_Gaming.icm",
    ):
        src_icm = gen_icc_dir / icm_name
        assert src_icm.is_file(), f"Missing generated MHC2 ICC profile: {src_icm}"
        shutil.copy2(src_icm, OUT_BUILD / "redmagic_color_tablet_pack" / icm_name)

    # Patch Apply-RedMagicDisplayAndTabletTuning.ps1 (monitor enum HQZ0501+NUB0509, ProfileList dedup,
    # ConvertibleSlateMode=0, AutoRotation Enable=1, per-scheme PERFBOOSTMODE [PERF-08]) before syncing
    apply_ps1 = OUT_BUILD / "redmagic_color_tablet_pack" / "Apply-RedMagicDisplayAndTabletTuning.ps1"
    if apply_ps1.is_file():
        ptxt = apply_ps1.read_text(encoding="utf-8")
        ptxt, n_perf = re.subn(
            r"powercfg\s+/setacvalueindex\s+SCHEME_CURRENT\s+SUB_PROCESSOR\s+PERFBOOSTMODE\s+\d+\s+2>\$null\s*\r?\n"
            r"powercfg\s+/setdcvalueindex\s+SCHEME_CURRENT\s+SUB_PROCESSOR\s+PERFBOOSTMODE\s+\d+\s+2>\$null",
            "powercfg /setacvalueindex 381b4222-f694-41f0-9685-ff5bb260df2e SUB_PROCESSOR PERFBOOSTMODE 4 2>$null\n"
            "powercfg /setdcvalueindex 381b4222-f694-41f0-9685-ff5bb260df2e SUB_PROCESSOR PERFBOOSTMODE 3 2>$null\n"
            "powercfg /setacvalueindex 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c SUB_PROCESSOR PERFBOOSTMODE 2 2>$null\n"
            "powercfg /setdcvalueindex 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c SUB_PROCESSOR PERFBOOSTMODE 2 2>$null\n"
            "powercfg /setacvalueindex a1841308-3541-4fab-bc81-f71556f20b4a SUB_PROCESSOR PERFBOOSTMODE 3 2>$null\n"
            "powercfg /setdcvalueindex a1841308-3541-4fab-bc81-f71556f20b4a SUB_PROCESSOR PERFBOOSTMODE 3 2>$null",
            ptxt,
        )
        assert n_perf == 1, f"Expected AC/DC PERFBOOSTMODE block in {apply_ps1.name}: n={n_perf}"
        ptxt = ptxt.replace(
            "$hqzKeys = Get-ChildItem 'HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\DISPLAY\\HQZ0501' -ErrorAction SilentlyContinue",
            "$hqzKeys = @()\nforeach ($monId in @('HQZ0501', 'NUB0509')) { $hqzKeys += Get-ChildItem \"HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\DISPLAY\\$monId\" -ErrorAction SilentlyContinue }",
        )
        ptxt = ptxt.replace(
            '$ordered = @("RedMagic_Astra_Vivid_Gaming.icm", "RedMagic_Astra_sRGB_Accurate.icm", $DefaultProfile)',
            '$ordered = @($profiles | Where-Object { $_ -ne $DefaultProfile }) + @($DefaultProfile)',
        )
        ptxt = ptxt.replace(
            '$_.PSChildName -like "HQZ0501*"',
            '($_.PSChildName -like "HQZ0501*" -or $_.PSChildName -like "NUB0509*")',
        )
        ptxt = ptxt.replace(
            'Set-ItemProperty -Path $rotPath -Name "SlateEnable" -Type DWord -Value 1',
            'Set-ItemProperty -Path $rotPath -Name "Enable" -Type DWord -Value 1\n        Set-ItemProperty -Path $rotPath -Name "SlateEnable" -Type DWord -Value 1\n        New-Item -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\PriorityControl" -Force | Out-Null\n        Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\PriorityControl" -Name "ConvertibleSlateMode" -Type DWord -Value 0',
        )
        apply_ps1.write_text(ptxt, encoding="utf-8")
        print("  [PASS] Updated Apply-RedMagicDisplayAndTabletTuning.ps1 (HQZ0501+NUB0509, ProfileList dedup, Slate=0, AutoRot=1, PERFBOOST AC=4/DC=3)")

    # Sync RedMagic Color Profiles + tuning scripts into Stage5_GpuAdreno830Full/ColorProfiles/
    color_dst = STAGING_S5 / "ColorProfiles"
    color_dst.mkdir(parents=True, exist_ok=True)
    for f in sorted((OUT_BUILD / "redmagic_color_tablet_pack").iterdir()):
        if f.is_file():
            shutil.copy2(f, color_dst / f.name)
            print(f"  [SYNC] ColorProfiles/{f.name} ({f.stat().st_size:,} B)")
    inst_ps1 = ROOT / "tools" / "Install_NP05J_Color_And_Tablet.ps1"
    if inst_ps1.is_file():
        shutil.copy2(inst_ps1, color_dst / inst_ps1.name)
        print(f"  [SYNC] ColorProfiles/{inst_ps1.name} ({inst_ps1.stat().st_size:,} B)")

    kmd_sha = hashlib.sha256((STAGING_S5 / "qcdx8480" / "qcdxkm8480.sys").read_bytes()).hexdigest()
    smmu_sha = hashlib.sha256((STAGING_S5 / "qciommu8480" / "np05j_smmu500.sys").read_bytes()).hexdigest()
    print(f"\n[DONE] GPU_WORK ({GPU_VER_STR}) + EL1 np05j_smmu500 qciommu8480 ({IOMMU_VER_STR}) adapted & staged cleanly!")
    print(f"       qcdxkm8480.sys    sha256={kmd_sha}")
    print(f"       np05j_smmu500.sys sha256={smmu_sha}")


if __name__ == "__main__":
    main()
