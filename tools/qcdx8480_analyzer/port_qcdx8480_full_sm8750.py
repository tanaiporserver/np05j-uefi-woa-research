#!/usr/bin/env python3
"""Full Hardware Port of qcdx8480 (Adreno X2-85 / SC8480XP) -> Adreno 830 v2 (SM8750 NP05J).

Implements all verified patches (Parts 3-7):
  - Part 3: SM8750 OEM firmwares (gen80000_zap.mbn -> qcdxkmsuc8480.mbn,
            vpu35_4v.mbn -> qcvss8480.mbn, gen80000_gmu.bin, embed gen80000_sqe.fw
            & gen80000_aqe.fw) + WinGMU_5 Taycan-Eko -> Taycan-Elu PLL0/PLL1 + DCVS 0x18080044
  - Part 4: Adreno 830 v2 KMD (FamilyID=0x0070D501, 3 slices / ActiveSliceMask=0x7,
            RB_CCU_CNTL 0x8E07=0x68, RB_CMP_NC_MODE_CNTL 0x8F00=0x00020006,
            CP_PROTECT_CNTL 0x084E=0 on Pipes 1/2/3, SW Preemption bit 20 cleared,
            X2-85-only nonctxt chicken skipped) + UMD (qcdx11arm64xum.dll &
            qcdx12arm64xum.dll ARM64 + ARM64EC ChipID=0x44050001 & missing 0x0070D501)
  - Part 5: qcdxkmbase8480_ma_107.bin (SM8750-AB OPP 342-1050 MHz, MaxPState=5 [443 MHz],
            EnableSystemCache=0) + PoFxIssueComponentPerfStateChange hook clamping GX/BW OFF
  - Part 6: DPU 12.0 -> 12.2 routing (ZERO .reloc/DVRT modification!), NumDSPP=4,
            Dual-DSI (2 controllers, mask 0x3, internal DSI 0x12), block ULPS state 4,
            fix w22 retry underflow in DSIDriver_Write/Read, NULL-guard hDsi0/hDsi1
  - Part 7: PE CheckSum recalculation, Authenticode signing (CA:FALSE leaf cert,
            -st 1704067200), authentic Microsoft CatalogVersion 2.0 (.cat) generation
            for both qcdx8480 and qciommu8480, full Capstone/pefile/osslsigncode verification.
"""

import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import pefile
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_ARCH_ARM, CS_MODE_THUMB

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build_cat_v2 import build_signed_cat_v2, is_pe_file

ROOT = "/home/antigravity/np05j-woa"
SRC_QCDX = os.path.join(ROOT, "extracted/hp_sc8480/unpacked/sp171771/src/Driver/qcdx8480")
SRC_IOMMU = os.path.join(ROOT, "extracted/hp_sc8480/unpacked/sp171771/src/Driver/qciommu8480_WHQL")
VENDOR_FW = os.path.join(ROOT, "extracted/firmware/np05j_vendor_fw")
CERT_DIR = os.path.join(ROOT, "out/testsign_certs")
LEAF_CHAIN = os.path.join(CERT_DIR, "np05j_leaf_chain.pem")
LEAF_CRT = os.path.join(CERT_DIR, "np05j_leaf.crt")
LEAF_KEY = os.path.join(CERT_DIR, "np05j_leaf.key")
CA_CRT = os.path.join(CERT_DIR, "np05j_testsign.crt")

OUT_BASE = os.path.join(ROOT, "out/gpu_adreno830_build")
OUT_QCDX = os.path.join(OUT_BASE, "qcdx8480")
OUT_IOMMU = os.path.join(OUT_BASE, "qciommu8480")

md64 = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


# --- ARM64 encoders ---
def enc_b(src: int, dst: int) -> int:
    diff = dst - src
    assert diff % 4 == 0 and abs(diff) < (1 << 27), f"b out of range: 0x{src:x} -> 0x{dst:x}"
    return 0x14000000 | ((diff >> 2) & 0x03FFFFFF)


def enc_bl(src: int, dst: int) -> int:
    diff = dst - src
    assert diff % 4 == 0 and abs(diff) < (1 << 27), f"bl out of range: 0x{src:x} -> 0x{dst:x}"
    return 0x94000000 | ((diff >> 2) & 0x03FFFFFF)


def enc_bcond(src: int, dst: int, cond: int) -> int:
    diff = dst - src
    assert diff % 4 == 0 and abs(diff) < (1 << 20), f"b.cond out of range: 0x{src:x} -> 0x{dst:x}"
    return 0x54000000 | (((diff >> 2) & 0x7FFFF) << 5) | (cond & 0xF)


def enc_cbz(src: int, dst: int, rt: int, is64: bool = True) -> int:
    diff = dst - src
    assert diff % 4 == 0 and abs(diff) < (1 << 20), f"cbz out of range: 0x{src:x} -> 0x{dst:x}"
    op = 0xB4000000 if is64 else 0x34000000
    return op | (((diff >> 2) & 0x7FFFF) << 5) | (rt & 0x1F)


def enc_cbnz(src: int, dst: int, rt: int, is64: bool = True) -> int:
    diff = dst - src
    assert diff % 4 == 0 and abs(diff) < (1 << 20), f"cbnz out of range: 0x{src:x} -> 0x{dst:x}"
    op = 0xB5000000 if is64 else 0x35000000
    return op | (((diff >> 2) & 0x7FFFF) << 5) | (rt & 0x1F)


def enc_adrp(src: int, dst: int, rd: int) -> int:
    diff_pages = ((dst & ~0xFFF) - (src & ~0xFFF)) >> 12
    assert -(1 << 20) <= diff_pages < (1 << 20), f"adrp out of range: 0x{src:x} -> 0x{dst:x}"
    imm21 = diff_pages & 0x1FFFFF
    return 0x90000000 | ((imm21 & 3) << 29) | (((imm21 >> 2) & 0x7FFFF) << 5) | (rd & 0x1F)


def enc_adr(src: int, dst: int, rd: int) -> int:
    diff = dst - src
    assert -(1 << 20) <= diff < (1 << 20), f"adr out of range: 0x{src:x} -> 0x{dst:x}"
    imm21 = diff & 0x1FFFFF
    return 0x10000000 | ((imm21 & 3) << 29) | (((imm21 >> 2) & 0x7FFFF) << 5) | (rd & 0x1F)


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def patch_u32(buf: bytearray, off: int, expect: int, new: int, label: str) -> None:
    cur = struct.unpack_from("<I", buf, off)[0]
    assert cur == expect, f"[{label}] @ f=0x{off:x}: expected 0x{expect:08x}, got 0x{cur:08x}"
    struct.pack_into("<I", buf, off, new)


def patch_bytes(buf: bytearray, off: int, expect_hex: str, new_hex: str, label: str) -> None:
    exp = bytes.fromhex(expect_hex)
    nw = bytes.fromhex(new_hex)
    assert len(exp) == len(nw)
    cur = bytes(buf[off : off + len(exp)])
    assert cur == exp, f"[{label}] @ f=0x{off:x}: expected {expect_hex}, got {cur.hex()}"
    buf[off : off + len(nw)] = nw


def dis64_one(word: int, va: int) -> str:
    ins = list(md64.disasm(struct.pack("<I", word), va))
    return f"{ins[0].mnemonic} {ins[0].op_str}" if ins else "<invalid>"


def strip_and_sign_pe(path: str) -> None:
    """Strip any existing signature, recalculate PE CheckSum, sign with leaf cert, verify."""
    tmp_unsigned = path + ".unsigned.tmp"
    r = subprocess.run(
        ["osslsigncode", "remove-signature", "-in", path, "-out", tmp_unsigned],
        capture_output=True,
        text=True,
    )
    if r.returncode == 0 and os.path.exists(tmp_unsigned):
        os.replace(tmp_unsigned, path)
    elif os.path.exists(tmp_unsigned):
        os.remove(tmp_unsigned)

    # Recalculate PE CheckSum on unsigned PE
    pe = pefile.PE(path, fast_load=True)
    new_cs = pe.generate_checksum()
    cs_off = pe.OPTIONAL_HEADER.get_file_offset() + 64
    raw = bytearray(open(path, "rb").read())
    struct.pack_into("<I", raw, cs_off, new_cs)
    open(path, "wb").write(raw)
    pe.close()

    # Sign with CA:FALSE leaf cert + fixed signing time 2024-01-01
    tmp_signed = path + ".signed.tmp"
    subprocess.run(
        [
            "osslsigncode", "sign",
            "-certs", LEAF_CHAIN,
            "-key", LEAF_KEY,
            "-h", "sha256",
            "-st", "1704067200",
            "-in", path,
            "-out", tmp_signed,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    os.replace(tmp_signed, path)

    # Verify CheckSum + Authenticode signature
    pe2 = pefile.PE(path, fast_load=True)
    assert pe2.verify_checksum(), f"PE CheckSum verification FAILED on {path}!"
    pe2.close()
    subprocess.run(
        ["osslsigncode", "verify", "-CAfile", CA_CRT, "-in", path],
        check=True,
        capture_output=True,
        text=True,
    )


def strip_pe_signature_checked(path: str) -> None:
    pe = pefile.PE(path, fast_load=True)
    sec_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    has_sig = sec_dd.VirtualAddress != 0 or sec_dd.Size != 0
    pe.close()
    if has_sig:
        tmp_u = path + ".unsig"
        subprocess.run(
            ["osslsigncode", "remove-signature", "-in", path, "-out", tmp_u],
            check=True,
            capture_output=True,
            text=True,
        )
        os.replace(tmp_u, path)
        pe_chk = pefile.PE(path, fast_load=True)
        sec_dd2 = pe_chk.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        pe_chk.close()
        assert sec_dd2.VirtualAddress == 0 and sec_dd2.Size == 0, (
            f"Signature still present after strip on {path}: VA={sec_dd2.VirtualAddress:#x} Sz={sec_dd2.Size:#x}"
        )


def check_pe_zero_overlap(pe_path: str, orig_bytes: bytes, new_bytes: bytes | bytearray, label: str) -> None:
    assert len(orig_bytes) == len(new_bytes), f"[{label}] length mismatch: {len(orig_bytes)} != {len(new_bytes)}"
    patchkit_dir = os.path.join(ROOT, "tools", "patchkit")
    if patchkit_dir not in sys.path:
        sys.path.insert(0, patchkit_dir)
    from np05j_patchkit import parse_pe_protected_ranges

    pe = pefile.PE(pe_path, fast_load=True)
    try:
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"],
            ]
        )
        prot = parse_pe_protected_ranges(pe, orig_bytes)
        sec_map = [
            (s.PointerToRawData, s.PointerToRawData + s.SizeOfRawData, s.VirtualAddress)
            for s in pe.sections
            if s.SizeOfRawData > 0
        ]
    finally:
        pe.close()

    protected = (
        prot["dvrt_ranges"]
        + prot["reloc_ranges"]
        + prot["fothk_ranges"]
        + prot["iat_ranges"]
    )
    mod_rvas: list[tuple[int, int]] = []
    n = len(orig_bytes)
    pos = 0
    while pos < n:
        end_blk = min(pos + 4096, n)
        if orig_bytes[pos:end_blk] == new_bytes[pos:end_blk]:
            pos = end_blk
            continue
        i = pos
        while i < end_blk:
            if orig_bytes[i] == new_bytes[i]:
                i += 1
                continue
            j = i + 1
            while j < n and orig_bytes[j] != new_bytes[j]:
                j += 1
            for raw_s, raw_e, va_s in sec_map:
                ov_s = max(i, raw_s)
                ov_e = min(j, raw_e)
                if ov_s < ov_e:
                    mod_rvas.append((va_s + (ov_s - raw_s), va_s + (ov_e - raw_s)))
            i = j
        pos = max(pos + 4096, i)

    overlaps = []
    for r_s, r_e in mod_rvas:
        for p_s, p_e, p_kind in protected:
            if max(r_s, p_s) < min(r_e, p_e):
                overlaps.append(f"patch[0x{r_s:x}..0x{r_e:x}) overlaps {p_kind}[0x{p_s:x}..0x{p_e:x})")
    assert not overlaps, f"[{label}] ZERO-OVERLAP GUARD FAILED: {'; '.join(overlaps[:8])}"
    print(
        f"  [GUARD] {label}: {len(mod_rvas)} patched section runs verified vs "
        f"DVRT={len(prot['dvrt_ranges'])}, reloc={len(prot['reloc_ranges'])}, "
        f"fothk={len(prot['fothk_ranges'])}, IAT={len(prot['iat_ranges'])} -> 0 overlaps"
    )


def patch_kmd(kmd_path: str, full_display_path_a: bool = False) -> None:
    print(f"\n=== Patching qcdxkm8480.sys (mode={'Path-A Full Display' if full_display_path_a else 'Render-Only + Path-B IddCx'}) ===")
    strip_pe_signature_checked(kmd_path)

    pe = pefile.PE(kmd_path, fast_load=False)
    orig_buf = open(kmd_path, "rb").read()
    buf = bytearray(orig_buf)
    orig_sec_cnt = len(pe.sections)
    assert orig_sec_cnt == 12, f"Expected 12 sections, got {orig_sec_cnt}"
    reloc_sec = pe.sections[-1]
    assert reloc_sec.Name.rstrip(b"\x00") == b".reloc"

    # Verify LoadConfig DVRT before patching
    lc_rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"]
    ].VirtualAddress
    lc_off = pe.get_offset_from_rva(lc_rva)
    dvrt_off_before, dvrt_sec_before = struct.unpack_from("<IH", buf, lc_off + 0xE0)
    assert (dvrt_off_before, dvrt_sec_before) == (0x2F24, 12), f"Unexpected DVRT: {dvrt_off_before:#x}, {dvrt_sec_before}"

    def r2f(rva: int) -> int:
        return pe.get_offset_from_rva(rva)

    # ------------------------------------------------------------------
    # PART 3A: Embed OEM SM8750 SQE (gen80000_sqe.fw) & AQE (gen80000_aqe.fw)
    # ------------------------------------------------------------------
    sqe_raw = open(os.path.join(VENDOR_FW, "gen80000_sqe.fw"), "rb").read()
    assert sqe_raw[:4] == b"\x00\x00\x00\x00" and len(sqe_raw) == 111476
    sqe_payload = sqe_raw[4:]
    sqe_dwords = len(sqe_payload) // 4
    assert sqe_dwords == 0x6CDC and struct.unpack_from("<II", sqe_payload, 0) == (0x01500077, 0x01006CDC)
    sqe_off = r2f(0x3B4C10)
    sqe_slot_bytes = 0x74DC * 4
    assert len(sqe_payload) <= sqe_slot_bytes
    buf[sqe_off : sqe_off + len(sqe_payload)] = sqe_payload
    buf[sqe_off + len(sqe_payload) : sqe_off + sqe_slot_bytes] = b"\x00" * (sqe_slot_bytes - len(sqe_payload))
    patch_u32(buf, r2f(0x5BAFC0), 0x52801328, 0x52800EE8, "SQE ver 0x99->0x77")
    patch_u32(buf, r2f(0x5BAFC8), 0x528E9B88, 0x528D9B88, "SQE dwords 0x74dc->0x6cdc")

    aqe_raw = open(os.path.join(VENDOR_FW, "gen80000_aqe.fw"), "rb").read()
    assert aqe_raw[:4] == b"\x00\x00\x00\x00" and len(aqe_raw) == 25044
    aqe_payload = aqe_raw[4:]
    aqe_dwords = len(aqe_payload) // 4
    assert aqe_dwords == 0x1874 and struct.unpack_from("<II", aqe_payload, 0) == (0x01500014, 0x01001874)
    aqe_off = r2f(0x3AE6A0)
    aqe_slot_bytes = 0x1945 * 4
    assert len(aqe_payload) <= aqe_slot_bytes
    buf[aqe_off : aqe_off + len(aqe_payload)] = aqe_payload
    buf[aqe_off + len(aqe_payload) : aqe_off + aqe_slot_bytes] = b"\x00" * (aqe_slot_bytes - len(aqe_payload))
    patch_u32(buf, r2f(0x5BB000), 0x528004C8, 0x52800288, "AQE ver 0x26->0x14")
    patch_u32(buf, r2f(0x5BB008), 0x528328A8, 0x52830E88, "AQE dwords 0x1945->0x1874")
    print("  [OK] Embedded SM8750 SQE (ver 0x77, 0x6cdc dwords) & AQE (ver 0x14, 0x1874 dwords)")

    # ------------------------------------------------------------------
    # PART 3B: WinGMU_5 Taycan-Eko -> Taycan-Elu PLL0/PLL1 + DCVS 0x18080044
    # ------------------------------------------------------------------
    BASE_VA = 0x4000
    BASE_FOFF = 0x27E330
    def gmu_off(va: int) -> int:
        return BASE_FOFF + (va - BASE_VA)

    gmu_patches = [
        (0x7992, "0029", "00bf", "VCO cmp r1,#0 -> nop"),
        (0x7994, "06d0", "00bf", "VCO beq 0x79a4 -> nop"),
        (0x7998, "0229", "00bf", "VCO cmp r1,#2 -> nop"),
        (0x799A, "08d0", "08e0", "VCO beq 0x79ae -> b 0x79ae"),
        (0x7C88, "6261", "2262", "CONFIG_CTL [r4,#0x14]->[r4,#0x20]"),
        (0x7C90, "a161", "6162", "CONFIG_CTL_U [r4,#0x18]->[r4,#0x24]"),
        (0x7C94, "e161", "a162", "CONFIG_CTL_U1 [r4,#0x1c]->[r4,#0x28]"),
        (0x7C98, "2162", "00bf", "skip Eko [r4,#0x20] -> nop"),
        (0x7C9C, "6162", "e162", "TEST_CTL [r4,#0x24]->[r4,#0x2c]"),
        (0x7CA0, "a162", "2163", "TEST_CTL_U [r4,#0x28]->[r4,#0x30]"),
        (0x7CA4, "e162", "00bf", "skip Eko [r4,#0x2c] -> nop"),
        (0x7CA8, "e160", "a161", "USER_CTL [r4,#0x0c]->[r4,#0x18]"),
        (0x7CAC, "2061", "e061", "USER_CTL_U [r4,#0x10]->[r4,#0x1c]"),
        (0x7CD0, "c0f30800", "40f48800", "L_VAL ubfx -> orr.w r0,r0,#0x440000"),
        (0x7CD4, "6060", "2061", "L_VAL [r4,#4]->[r4,#0x10]"),
        (0x7CF0, "e068", "a069", "USER_CTL1 ldr [r4,#0x0c]->[r4,#0x18]"),
        (0x7CF6, "e060", "a061", "USER_CTL1 str [r4,#0x0c]->[r4,#0x18]"),
        (0x7CFA, "2069", "a069", "USER_CTL0 ldr [r4,#0x10]->[r4,#0x18]"),
        (0x7D00, "40f00070", "00bf00bf", "drop Eko orr #0x2000000 -> nop;nop"),
        (0x7D04, "2061", "a061", "USER_CTL0 str [r4,#0x10]->[r4,#0x18]"),
        (0x7D12, "a060", "6061", "ALPHA_VAL [r4,#8]->[r4,#0x14]"),
        (0x7D36, "3869", "f869", "PLL0 USER_CTL_U ldr [r7,#0x10]->[r7,#0x1c]"),
        (0x7D3C, "3861", "f861", "PLL0 USER_CTL_U str [r7,#0x10]->[r7,#0x1c]"),
        (0x7D3E, "f868", "b869", "PLL0 USER_CTL ldr1 [r7,#0x0c]->[r7,#0x18]"),
        (0x7D44, "f860", "b861", "PLL0 USER_CTL str1 [r7,#0x0c]->[r7,#0x18]"),
        (0x7D46, "f868", "b869", "PLL0 USER_CTL ldr2 [r7,#0x0c]->[r7,#0x18]"),
        (0x7D4C, "f860", "b861", "PLL0 USER_CTL str2 [r7,#0x0c]->[r7,#0x18]"),
        (0x7DEA, "05d0", "05e0", "PLL_SetFreq beq 0x7df8 -> b 0x7df8"),
        (0x7DFC, "6860", "2861", "PLL_SetFreq L_VAL [r5,#4]->[r5,#0x10]"),
        (0x7E06, "a860", "6861", "PLL_SetFreq ALPHA_VAL [r5,#8]->[r5,#0x14]"),
        (0x7E12, "a8b1", "00bf", "PLL_SetFreq cbz r0,0x7e40 -> nop"),
        (0x7F7A, "08b3", "00bf", "PLL_Enable cbz r0,0x7fc0 -> nop"),
        (0x7F92, "09b9", "01e0", "PLL_Enable cbnz r1,0x7f98 -> b 0x7f98"),
        (0x7FA0, "50b1", "00bf", "PLL_Enable cbz r0,0x7fb8 -> nop"),
        (0x7FCA, "2063", "6060", "PLL_Enable OPMODE [r4,#0x30]->[r4,#4]"),
        (0x7FDA, "0720", "0520", "PLL_Enable PLL_MODE #7->#5"),
        (0xF1C6, "16d0", "00bf", "DCVS counter beq 0xf1f6 -> nop"),
        # v2612.08-r14: Skip unconditional out-of-range 0x4409F000 (0x03D9F000) read before ChipID==0x80B check
        (0x16ECC, "08480068", "00207047", "fn_16ecc: movs r0,#0; bx lr (skip 0x4409f000 read on SM8750)"),
        # v2612.08-r16: OEM gen80000_gmu.bin SM8750 parity fixes (HFI 0x1E GX_BW_PERF_VOTE timeout!)
        # 1) Skip SC8480XP-only IRQ 0x28 registration & 0x4408EC04=0xFFFFFFFF write (keep 0x1807e660=2 intact!)
        (0x0D832, "fff74dfd", "00bf00bf", "skip SC8480XP-only IRQ 0x28 registration (OEM 0x0DB48)"),
        (0x0D85E, "0860", "00bf", "skip SC8480XP-only 0x4408EC04=0xFFFFFFFF write (OEM 0x0DB48)"),
        # 2) Match OEM 0x123EC & 0x109E4: SM8750 cfg[1]+0x20==0 skips gmxc.lvl (0x300d0) on TCS6 (GX-ON)
        (0x14C4C, "3bb1", "07e0", "TCS6 init: skip 0x300d0 gmxc.lvl @ TCS6+0x48 (b #0x14c5e, OEM 0x123EC)"),
        (0x12A88, "01d1", "01e0", "TCS6_CMD_ENABLE (0x4405150c): skip bit3 gmxc (b #0x12a8e, OEM 0x109E4)"),
        # v2612.08-r18: Proven from r17 live CM3 log [L104]-[L105] (Ev=0x23/0x70 -> 3.08ms -> Ev=0x21/3/0x1264 NMI Assert!):
        # ResMgrCalibrateDcvsLvl (0x10914) polls 0x0F17C (0x18080050/40/44 CPRh voltages) and triggers fatal NMI assert (0x86C)
        # if GMXC/closed-loop CPRh reads 0 after 100 retries! Fall back cleanly to nominal 800 mV (0x320) ONLY on 0 after timeout.
        (0x0F1D2, "01d0", "10d0", "0x0F17C voltage timeout -> beq #0xf1f6 (800mV fallback if 0)"),
        (0x0F1F6, "1cb1012c05d00020", "08b94ff44870ece7", "0x0F1F6: cbnz r0,#0xf1fc; mov.w r0,#0x320; b #0xf1d8 (prevent ResMgrCalibrateDcvsLvl NMI)"),
        # v2612.08-r20: Proven from r19 fresh cold-boot CM3 log ([L062] -> 313 us -> [L063] Ev=0x0000 Arg1=0x03ED -> 0x1264 NMI!)
        # 4 OEM gen80000_gmu.bin Taycan-Elu PLL0 (0x44064000) parity fixes:
        #   1) Clear OUTCTRL|BYPASSNL|RESET_N (#7) at PLL_Init start (0x07C76, matching OEM 0x01BDA + clean warm re-init), keeping entry[1] (r0=5 -> +40B)
        #   2) Skip SC8480XP USER_CTL_U (+0x1C) bit 12..13 bfi at 0x07D2E (OEM 0x01C58 leaves USER_CTL_U = 0)
        #   3) Skip SetPllPostDiv PLL0 L_VAL (+0x10) bit 12..13 corruption at 0x08354 (cbz r1, #0x8366 keeps PLL1 intact!)
        #   4) Widen PollReg per-step delay at 0x0A226 from 20 ticks (1.04us -> 313us) to 96 ticks (5.0us -> 1.1ms cold VCO lock budget)
        (0x07C76, "fff76ffe072817d0484900eb8000", "216821f0070121604849052000bf", "PLL_Init: OEM PLL_MODE &= ~7 (RESET_N=0/OUTCTRL=0) + entry[1] r0=5"),
        (0x07D2E, "30b1", "06e0", "PLL_Init: skip SC8480XP USER_CTL_U (+0x1C) bit12..13 bfi (OEM parity)"),
        (0x08354, "41b1", "39b1", "SetPllPostDiv: cbz r1,#0x8366 (skip PLL0 L_VAL+0x10 corruption, keep PLL1)"),
        (0x0A226, "1420", "6020", "PollReg: delay 20->96 ticks (5us/iter -> 1.1ms cold PLL0 lock budget)"),
    ]
    for va, exp_h, new_h, lbl in gmu_patches:
        patch_bytes(buf, gmu_off(va), exp_h, new_h, f"WinGMU_5 {lbl}")
        insns = list(md_t.disasm(bytes(buf[gmu_off(va) : gmu_off(va) + len(bytes.fromhex(new_h))]), va))
        assert insns, f"Invalid Thumb-2 at 0x{va:x}"

    patch_u32(buf, 0x2958DC, 0x02000000, 0x00000000, "WinGMU_5 w5[1] word 9 -> 0")
    # v2612.08-r14: MUST include 0x154DC (chip_cfg[1] selected by GMU_CHIPID=0x08010100!) so fn_8738/fn_75b0
    # never touch non-existent SC8480XP 0x4408A010 / 0x4408A824 / 0x4408A708!
    for cfg_va in (0x154DC, 0x15A04, 0x15BBC, 0x15F2C, 0x160E4):
        patch_u32(buf, gmu_off(cfg_va) + 0x9C, 0x00000001, 0x00000000, f"WinGMU_5 chip_cfg 0x{cfg_va:x}+0x9c -> 0")
    # v2612.08-r16: Point chip_cfg[1]+0x88 to 0x001004A8 (76-entry table 100% bit-for-bit identical to OEM SM8750 0x101030,
    # eliminating 20 SC8480XP-only writes at 0x180808c4..0x180808fc!) and zero chip_cfg[1]+0xC0 (eliminating 23 SC8480XP-only
    # writes at 0x1807f800..0x1807f908 absent from OEM gen80000_gmu.bin!)
    patch_u32(buf, gmu_off(0x154DC) + 0x88, 0x00100710, 0x001004A8, "WinGMU_5 chip_cfg[1]+0x88 reg-table 0x100710->0x1004a8 (OEM SM8750)")
    patch_u32(buf, gmu_off(0x154DC) + 0xC0, 0x00100BB8, 0x00000000, "WinGMU_5 chip_cfg[1]+0xc0 0x1807f800 tbl 0x100bb8->0 (absent in OEM)")
    # v2612.08-r14: Remap 3 SC8480XP-shifted WinGMU_5 MMIO literals to exact SM8750 ClockDxe.efi / OEM gen80000_gmu.bin addrs
    patch_u32(buf, gmu_off(0x07C48), 0x440993F0, 0x440993EC, "WinGMU_5 hub_clk_src CMD_RCGR 0x440993F0->0x440993EC (SM8750)")
    patch_u32(buf, gmu_off(0x0783C), 0x44068060, 0x44099064, "WinGMU_5 gx_ahb_ff_clk CBCR 0x44068060->0x44099064 (SM8750)")
    patch_u32(buf, gmu_off(0x0F984), 0x44068054, 0x4406805C, "WinGMU_5 gx_clkctl 0x44068054->0x4406805C (SM8750 OEM)")
    print("  [OK] Patched WinGMU_5 Taycan-Elu PLL0/PLL1 + DCVS + SM8750 chip_cfg[1](+0x88/+0x9c/+0xc0)/TCS6-gmxc/0x4408ec04/hub/gx_ahb_ff/0x4406805C/0x4409F000")

    # ------------------------------------------------------------------
    # PART 4: Adreno 830 v2 KMD Profile + ZAP Fallback + BTI br x16 + Render-Only Default
    # ------------------------------------------------------------------
    kmd_word_patches = [
        (0x5B28DC, 0x54000100, 0x14000008, "A830 gate 1: b.eq -> b #0x5b28fc"),
        (0x5B2F74, 0x54000180, 0x1400000C, "A830 gate 2: b.eq -> b #0x5b2fa4"),
        (0x5B2FAC, 0x54000100, 0x14000008, "A830 gate 3: b.eq -> b #0x5b2fcc"),
        (0x5B2FE0, 0x540005E1, 0xD503201F, "A830 gate 4: rev b.ne -> nop"),
        (0x5B3074, 0x54000E49, 0x14000072, "A830 gate 5: b.ls -> b #0x5b323c (3 slices)"),
        (0x5B2E00, 0x530C3EA8, 0x52800068, "Force num_slices = 3 (mov w8, #3)"),
        (0x5B2E3C, 0x12000D00, 0x528000E0, "Force ActiveSliceMask = 0x7 (mov w0, #7)"),
        (0x5B13E4, 0x37000488, 0x14000024, "RB_CCU_CNTL 0x8E07=0x68: tbnz -> b #0x5b1474"),
        (0x5B152C, 0xB9529E68, 0x528000D9, "RB_CMP_NC_MODE_CNTL: mov w25, #6"),
        (0x5B1530, 0x7100111F, 0x72A00059, "RB_CMP_NC_MODE_CNTL: movk w25, #2, lsl #16"),
        (0x5B1534, 0x540001A0, 0x1400000F, "RB_CMP_NC_MODE_CNTL: b #0x5b1570"),
        (0x5B23A0, 0xB8295916, 0xB829591F, "CP_PROTECT_CNTL Pipe 1 -> str wzr"),
        (0x5B2404, 0xB8295916, 0xB829591F, "CP_PROTECT_CNTL Pipe 2 -> str wzr"),
        (0x5B2470, 0x52800108, 0x52800008, "CP_PROTECT_CNTL Pipe 3 -> mov w8, #0"),
        (0x5A5180, 0xB26C0108, 0xD503201F, "SW Preemption 1: clear bit 20 -> nop"),
        (0x5B6CE0, 0xB26C0108, 0xD503201F, "SW Preemption 2: clear bit 20 -> nop"),
        # P0 ZAP Fallback Default (EnableFallbackToDisableSecureMode default 0 -> 1)
        (0x596FE0, 0x52800008, 0x52800028, "ZAP fallback default site 1: mov w8, #1"),
        (0x5A5084, 0x52800008, 0x52800028, "ZAP fallback default site 2: mov w8, #1"),
        (0x5B6BB8, 0x52800008, 0x52800028, "ZAP fallback default site 3: mov w8, #1"),
        # v2612.08-r14: Never write TZ/XPU2-protected RBBM_SECVID_TRUST_CNTL (0x03D3D000) from Non-Secure EL1!
        (0x5B1200, 0xF9400A75, enc_b(0x5B1200, 0x5B12B8), "EL1 ZAP fallback: b #0x5b12b8 (skip XPU2 0x03D3D000 write)"),
        # v2612.08-r19: Proven from r18 live silicon log ([L300] HFI #6 0x1E ACKed + [L301..L321] OOB_BOOT_SLUMBER GX ON + OOB_ACK!):
        #   fn_041ea0 @ 0x0420DC reads SC8480XP cx_misc+0xC8 (0x00027832 = 0x03D9E0C8) bit 31 -> ErrId=0x0E2E ("FrequencyLimitViolated")
        #   -> returns FALSE to 0x5BF9C0 ([12] 0x5BF9E0). Branch directly to 0x042154 so GPU drops cleanly to nominal boot OPP & GmuStart returns TRUE!
        (0x0420E8, 0x36F80368, enc_b(0x0420E8, 0x042154), "SM8750 FreqLimit bypass: b #0x42154 (skip SC8480XP 0x27832 bit31, drop to nominal OPP)"),
        # v2612.08-r19: Preventive EL1 XPU2 guards on post-GmuStart RBBM_SECVID_TSB (0x03D3E000..0x03D3E008)
        (0x5B0B14, 0xF9400A74, enc_b(0x5B0B14, 0x5B0B5C), "EL1 RBBM_SECVID guard 1: b #0x5b0b5c (skip XPU2 0x03D3E008 read)"),
        (0x5B10B4, 0x340006A8, enc_b(0x5B10B4, 0x5B1188), "EL1 RBBM_SECVID guard 2: b #0x5b1188 (skip XPU2 0x03D3E000..0x03D3E008 writes)"),
        # PART 6 inline patches: DPU 12.0 + Dual-DSI + w22 underflow fix
        (0x1540EC, 0x54000063, 0xD503201F, "HAL_MDP_SetupHardwareInfo: accept DPU 12.0 (nop)"),
        (0x18472C, 0x2A1603E8, 0x2A0003F4, "DSIDriver_Write: mov w20, w0"),
        (0x184730, 0x2A0003F4, 0x710006D6, "DSIDriver_Write: subs w22, w22, #1"),
        (0x184734, 0x510006D6, enc_bcond(0x184734, 0x184704, 12), "DSIDriver_Write: b.gt #0x184704"),
        (0x184738, 0x35FFFE68, 0x52800056, "DSIDriver_Write: mov w22, #2"),
        (0x184B24, 0x2A1603E8, 0x2A0003FC, "DSIDriver_Read: mov w28, w0"),
        (0x184B28, 0x2A0003FC, 0x710006D6, "DSIDriver_Read: subs w22, w22, #1"),
        (0x184B2C, 0x510006D6, enc_bcond(0x184B2C, 0x184AF8, 12), "DSIDriver_Read: b.gt #0x184af8"),
        (0x184B30, 0x35FFFE48, 0x52800056, "DSIDriver_Read: mov w22, #2"),
        # PART 4B: SM8750 EL1 ChipVersion / ChipId / ChipFamily / QTimer / QFPROM / CMD_DB (BTI-safe br x16!)
        (0x0EEE30, 0xA9BF53F3, 0xB4000060, "ChipInfo_GetChipVersion: cbz x0, #0xeee3c"),
        (0x0EEE34, 0xA9BF7BFD, 0x52A00048, "ChipInfo_GetChipVersion: mov w8, #0x20000 (v2.0)"),
        (0x0EEE38, 0x910003FD, 0xB9000008, "ChipInfo_GetChipVersion: str w8, [x0]"),
        (0x0EEE3C, 0xAA0003F4, 0xD65F03C0, "ChipInfo_GetChipVersion: ret"),
        (0x0EEE70, 0xA9BF53F3, 0xB4000060, "ChipInfo_GetChipId: cbz x0, #0xeee7c"),
        (0x0EEE74, 0xA9BF7BFD, 0x52804D48, "ChipInfo_GetChipId: mov w8, #0x26a (618 = SM8750 Pakala)"),
        (0x0EEE78, 0x910003FD, 0xB9000008, "ChipInfo_GetChipId: str w8, [x0]"),
        (0x0EEE7C, 0xAA0003F4, 0xD65F03C0, "ChipInfo_GetChipId: ret"),
        (0x0EEEB0, 0xA9BF53F3, 0xB4000060, "ChipInfo_GetChipFamily: cbz x0, #0xeeebc"),
        (0x0EEEB4, 0xA9BF7BFD, 0x52801508, "ChipInfo_GetChipFamily: mov w8, #0xa8 (Gen8 A8x)"),
        (0x0EEEB8, 0x910003FD, 0xB9000008, "ChipInfo_GetChipFamily: str w8, [x0]"),
        (0x0EEEBC, 0xAA0003F4, 0xD65F03C0, "ChipInfo_GetChipFamily: ret"),
        (0x55A310, 0xD503237F, 0xD65F03C0, "MapQTimer: ret (use architectural KeQueryPerformanceCounter)"),
        (0x55A448, 0xD503237F, 0xD65F03C0, "MapReg_0x5f0: ret (skip QFPROM 0x5f0)"),
        (0x00AD90, 0xD503237F, 0x52800000, "CheckReg_0x5f0: mov w0, #0 (retail silicon)"),
        (0x00AD94, 0xA9BF53F3, 0xD65F03C0, "CheckReg_0x5f0: ret"),
        # MapCmdDb (0x0F6A00) & UnmapCmdDb (0x0F6AA0) — prologue/PAC/.pdata-preserving bypass of
        # SC8480XP AOP MSGRAM 0x0C300000 -> map/unmap SM8750 CmdDB 0x81C60000 (0x20000) directly!
        (0x0F6A28, 0xD2A00201, 0xD2A00041, "MapCmdDb: mov x1, #0x20000 (SM8750 CmdDB size)"),
        (0x0F6A2C, 0xD2A18600, 0xD2B038C0, "MapCmdDb: mov x0, #0x81c60000 (SM8750 CmdDB phys)"),
        (0x0F6A34, 0x52801508, 0x14000017, "MapCmdDb: b #0x0f6a90 (bypass 0x0c300000 AOP MSGRAM)"),
        (0x0F6AC0, 0x2A0103F4, enc_cbz(0x0F6AC0, 0x0F6B1C, 19, is64=True), "UnmapCmdDb: cbz x19, #0x0f6b1c (NULL guard)"),
        (0x0F6AC4, 0x52804042, 0xD2A00041, "UnmapCmdDb: mov x1, #0x20000"),
        (0x0F6AC8, 0xD2A00201, 0x14000011, "UnmapCmdDb: b #0x0f6b0c (bypass 0x0c300000 AOP MSGRAM)"),
        (0x0F6ACC, 0xD2A18600, 0xD503201F, "UnmapCmdDb: nop (remove 0x0c300000 literal)"),
        # Bypass SC8480XP MMIO write 0x0EF3D280 @ 0x5C1548 (preserve prologue & return w0=1 SUCCESS!)
        (0x5C1548, 0x52800013, 0x52800033, "Write_0x0ef3d280: mov w19, #1 (SUCCESS)"),
        (0x5C154C, 0x7102843F, 0x1400003B, "Write_0x0ef3d280: b #0x5c1638 (skip 0x0ef3d280 write)"),
        # Skip redundant early 0x03D9F000 LPAC fuse read in StartDevice (DisableLpac=1 already clears [x19,#0x2500])
        (0x568DD4, 0x540003A0, enc_b(0x568DD4, 0x568ED4), "StartDevice LPAC fuse: b #0x568ed4 (DisableLpac=1)"),
        # PART 4C: Stage-5 EL1 GPU StartDevice Code 31 Fixes
        (0x554894, 0xD28000C2, 0xD28000E2, "PoFxRegisterComponentPerfStates: mov x2, #7"),
        (0x572AC8, 0xD503237F, 0x52800000, "Stage6 SCM wait: mov w0, #0"),
        (0x572ACC, 0xA9BC7BFD, 0xD65F03C0, "Stage6 SCM wait: ret"),
        (0x572FF0, 0xD503237F, 0x52800000, "Stage6 TrEE wait: mov w0, #0"),
        (0x572FF4, 0xA9BE53F3, 0xD65F03C0, "Stage6 TrEE wait: ret"),
        (0x573298, 0xD503237F, 0x52800000, "Stage6 PIL wait (0x5f50): mov w0, #0"),
        (0x57329C, 0xA9BE53F3, 0xD65F03C0, "Stage6 PIL wait (0x5f50): ret"),
        # PART 4C-2 (v2612.08-r13): Skip 30s Stage-6 PILActivation wait (GUID_DEVINTERFACE_PIL_TZ from PIL0._STA=0);
        # leaves [x19+0x1650]=NULL (100% NULL-guarded at 0x58b960/0x58bf0c/0x58c890/0x595a8c/0x59759c) so
        # 0x5B35D8 enters kgsl_smmu attach + WinGMU_5 boot + EnableFallbackToDisableSecureMode cleanly!
        (0x58C668, 0xD503237F, 0x52800000, "Stage6 PILActivation wait (0x1650): mov w0, #0"),
        (0x58C66C, 0xA9BF53F3, 0xD65F03C0, "Stage6 PILActivation wait (0x1650): ret"),
        # PART 4D: AcpiIORTTableParse fallback when \_SB.GPU0 is omitted from EL1 IORT (no kgsl_smmu HAL race):
        # Defaults to 4-level page table + 48-bit (0x30) MemoryAddressSizeLimit matching Np05jSmmuv2 kgsl_smmu!
        (0x5651F8, 0x52807F25, 0x52800088, "IORT GPU0 fallback: mov w8, #4 (4-level PT)"),
        (0x5651FC, 0x52807F04, 0x3928C348, "IORT GPU0 fallback: strb w8, [x26, #0xa30]"),
        (0x565200, 0x52807EE3, 0x52800608, "IORT GPU0 fallback: mov w8, #0x30 (48-bit VA)"),
        (0x565204, 0x52807EC2, 0x3928C748, "IORT GPU0 fallback: strb w8, [x26, #0xa31]"),
        (0x565208, 0x52807EA1, 0x52800018, "IORT GPU0 fallback: mov w24, #0 (STATUS_SUCCESS)"),
        (0x56520C, 0x52823480, enc_b(0x56520C, 0x5652F4), "IORT GPU0 fallback: b #0x5652f4 (free IORT & succeed)"),
        # PART 4E (v2612.08-r12/r13): SM8750 Adreno 830 v2 GMU ChipID (0x08010100) + Safety Defaults
        # NOTE: Do NOT NOP 0x5BE214 / do NOT load Linux/KGSL gen80000_gmu.bin (incompatible HFI protocol);
        # keep original cbz w0 @ 0x5BE214 so patched Windows HFI WinGMU_5 (0x50020025 Taycan-Elu) runs!
        (0x5BC1F0, 0xD503237F, 0x52800000, "QFPROM_0x221c8224: mov w0, #0 (EL1 safe stub matching 0x55a448)"),
        (0x5BC1F4, 0xA9BF53F3, 0xD65F03C0, "QFPROM_0x221c8224: ret"),
        (0x5BF31C, 0x52A10155, 0x18003B95, "GMU ChipID: 0x080A0000 -> ldr w21, #0x5bfa8c (SM8750 0x08010100)"),
        (0x5B6A5C, 0x52800068, 0x52800008, "GMU SleepMode default 3 -> 0 (disable IFPC/Slumber on stub PEP)"),
        (0x5B6A74, 0x52800068, 0x52800008, "GMU SleepMode >6 clamp 3 -> 0"),
        (0x5B6AC0, 0x52800008, 0x52800028, "GMU DisableICG default 0 -> 1"),
        (0x5B6AC4, 0xB90013FF, 0xB90013E8, "GMU DisableICG store w8 (#1) to [sp, #0x10]"),
        (0x5B6B20, 0x5280000B, 0x5280002B, "GMU DisableGmuACD default 0 -> 1"),
        (0x5B6B24, 0xB90013FF, 0xB90013EB, "GMU DisableGmuACD store w11 (#1) to [sp, #0x10]"),
        (0x5B1264, 0xB2610108, 0x9260F908, "GMU DisableBcl site 1: clear bit 31 by default"),
        (0x5B714C, 0xB2610108, 0x9260F908, "GMU DisableBcl site 2: clear bit 31 by default"),
        (0x5B719C, 0xB25F0108, 0x925EF908, "GMU DisableGmuClx: clear bit 33 by default"),
        (0x5B71EC, 0xB25E0108, 0x925DF908, "GMU DisableGmuPclxIff: clear bit 34 by default"),
        # PART 4F (v2612.08-r11): Cap HighestAcceptableAddress + MdlEx HighAddress to 36-bit (0xFFFFFFFFF) for 24GB NP05J RAM
        (0x582CE4, 0x54000089, enc_b(0x582CE4, 0x582CF4), "DriverCaps PA cap: force 36-bit branch b #0x582cf4"),
        (0x582CF4, 0xB2407FE8, 0xB2408FE8, "DriverCaps PA cap: mov x8, #0xfffffffff (36-bit HighestAcceptableAddress)"),
        (0x566EC4, 0x92800001, 0xB2408FE1, "MmAllocatePagesForMdlEx 1: cap HighAddress to 36-bit (0xfffffffff)"),
        (0x566FBC, 0x92800001, 0xB2408FE1, "MmAllocatePagesForMdlEx 2: cap HighAddress to 36-bit (0xfffffffff)"),
        (0x576A04, 0x92800001, 0xB2408FE1, "MmAllocatePagesForMdlEx 3: cap HighAddress to 36-bit (0xfffffffff)"),
    ]
    if not full_display_path_a:
        # WDDM 3.2 TRUE Render-Only Default (v2612.08-r14 FIXED!):
        #   - 0x5745C8 -> 0x574634: skips ONLY MDPInit (0x52D578/0x5C3E18) while PRESERVING
        #     ALL THREE GPU/GMU Page Table attaches (0x4A68 GlobalPT SID 0/1/4, 0x4A70 PerProcessPT,
        #     and 0x4A78 GraphicsGmuPT SID 5 — fixing OCIMEM.BIN kgsl_smmu sGFSR=0x80000002 USF SID=5!)
        #   - 0x574704 -> 0x57487C: skips ForceSeamlessBootTransition (0x5E568) + Display PT
        #     ActivatePageTableDisplay (0x4A80/0x4A90) + 0x5E738 cleanly, preserving UEFI DisplayDxe!
        kmd_word_patches.extend([
            (0x5745C8, 0x910063E1, enc_b(0x5745C8, 0x574634), "Render-Only: skip MDPInit -> GPU/GMU PT attach @ 0x574634 (SID 0/1/4/5!)"),
            (0x57463C, 0xB90A06D7, 0xD503201F, "Render-Only: NOP bMdpInitialized=1 (fixes StopDevice Display_Deinit KeWaitForSingleObject BSOD 0xA!)"),
            (0x574704, 0xD0000B08, enc_b(0x574704, 0x57487C), "Render-Only: skip Display SeamlessBoot + Display PT (0x4A80/0x4A90) -> 0x57487c"),
            (0x574A0C, 0x910B0293, 0xB902C29F, "Render-Only: NumDisplays=0 (str wzr, [x20, #0x2c0])"),
            (0x574A10, 0xB4002BD3, 0x52800013, "Render-Only: status=0 (mov w19, #0)"),
            (0x574A14, 0xF9621289, enc_b(0x574A14, 0x574DA0), "Render-Only: skip Display enum -> GPU Engine Start Loop @ 0x574da0"),
            (0x569824, 0xF9621268, 0xB900029F, "Render-Only: NumVidPnSources=0 (str wzr, [x20])"),
            (0x569828, 0xB4002348, enc_b(0x569828, 0x5698B0), "Render-Only: skip 0-byte VidPn alloc -> 0x5698b0"),
            (0x5698B8, 0xB9000128, 0xB900013F, "Render-Only: *pNumVidPnSources = 0 (str wzr, [x9])"),
            (0x5698BC, 0x94002E9D, 0x52800000, "Render-Only: skip DxgkDdiStartDisplay -> mov w0, #0"),
            (0x569934, 0xB9000109, 0xB900011F, "Render-Only: *pNumChildren = 0 (str wzr, [x8])"),
        ])

    for rva, exp, nw, lbl in kmd_word_patches:
        patch_u32(buf, r2f(rva), exp, nw, lbl)
        print(f"    KMD 0x{rva:06x}: {dis64_one(nw, 0x140000000 + rva):<34s} ({lbl})")

    # Remap SC8480XP QFPROM 0x361C8xxx literals -> SM8750 QFPROM 0x221C8xxx & zero SC8480XP TCSR 0x01FDE01C
    patch_u32(buf, r2f(0x55A500), 0x361C873C, 0x221C873C, "SM8750 QFPROM 0x361C873C->0x221C873C @ 0x55a500")
    patch_u32(buf, r2f(0x55A504), 0x00000000, 0x00000000, "SM8750 QFPROM hi32==0 @ 0x55a504")
    patch_u32(buf, r2f(0x5BC278), 0x361C8224, 0x221C8224, "SM8750 QFPROM 0x361C8224->0x221C8224 @ 0x5bc278 (A8X_5bc1f0)")
    patch_u32(buf, r2f(0x5BC27C), 0x00000000, 0x00000000, "SM8750 QFPROM hi32==0 @ 0x5bc27c")
    patch_u32(buf, r2f(0x3D7ED8), 0x01FDE01C, 0x00000000, "Zero SC8480XP TCSR 0x01FDE01C @ .data 0x3d7ed8")

    # Remap all 3 SC8480XP QTimer Frame 0 literal pools (0x17811000 -> SM8750 0x16801000)
    for qt_rva in (0x55A438, 0x5EC788, 0x5EC790):
        patch_u32(buf, r2f(qt_rva), 0x17811000, 0x16801000, f"SM8750 QTimer 0x17811000->0x16801000 @ 0x{qt_rva:x}")

    # Report FamilyID = 0x0070D501 across ALL 6 FamilyID literal pools in qcdxkm8480.sys
    for fid_rva in (0x0E99D4, 0x5B32B8, 0x68E6B8, 0x68EB44, 0x6C02BC, 0x6C46F4):
        patch_u32(buf, r2f(fid_rva), 0x0070D600, 0x0070D501, f"FamilyID 0x70D600->0x70D501 @ 0x{fid_rva:x}")

    # nonctxt_regs @ 0x27c320: skip X2-85-only [22] 0xae74 = 0x80000000 (mask 1 -> 0)
    nc_off = r2f(0x27C320) + 22 * 12
    assert struct.unpack_from("<III", buf, nc_off) == (0xAE74, 0x80000000, 1)
    struct.pack_into("<I", buf, nc_off + 8, 0)

    # DPU 12.2 data patches: NumDSPP = 4, Dual-DSI = 2 controllers / mask 0x3 / internal DSI 0x12
    patch_u32(buf, r2f(0x15B7EC), 0x00000002, 0x00000004, "DPU 12.2 NumDSPP 2->4")
    patch_u32(buf, r2f(0x336304), 0x00000000, 0x00000002, "DPU 12.2 NumDSI 0->2")
    patch_u32(buf, r2f(0x335AD8), 0x00000000, 0x00000003, "DPU 12.2 cap+0x48 Dual-DSI mask 0->3")
    patch_u32(buf, r2f(0x335ADC), 0x00000011, 0x00000012, "DPU 12.2 cap+0x48 Internal DSI 0x11->0x12")
    patch_u32(buf, r2f(0x3367A8), 0x00000000, 0x00000003, "DPU 12.2 cap+0x90 Dual-DSI mask 0->3")
    patch_u32(buf, r2f(0x3367AC), 0x00000011, 0x00000012, "DPU 12.2 cap+0x90 Internal DSI 0x11->0x12")

    # ------------------------------------------------------------------
    # PLACE TRAMPOLINES IN NON-PAGED EXECUTABLE SECTION #1 (DxKmdAto)
    # ------------------------------------------------------------------
    cave_sec = pe.sections[0]
    assert cave_sec.Name.rstrip(b"\x00") == b"DxKmdAto"
    assert (cave_sec.Characteristics & 0xE2000020) == 0x60000020
    assert (cave_sec.Characteristics & 0x02000000) == 0
    new_sec_va = cave_sec.VirtualAddress + align_up(cave_sec.Misc_VirtualSize, 16)
    new_sec_raw = cave_sec.PointerToRawData + align_up(cave_sec.Misc_VirtualSize, 16)
    avail_cave = (cave_sec.PointerToRawData + cave_sec.SizeOfRawData) - new_sec_raw

    code = bytearray()
    def cur_rva() -> int:
        return new_sec_va + len(code)
    def emit(w: int) -> None:
        code.extend(struct.pack("<I", w))

    # --- Stub 1: HAL_MDP_ReadVersion DPU 12.0 -> 12.2 remap (hook @ 0x154a24) ---
    # Hooks BEFORE `stp w9, w8, [x0]` so BOTH HAL_MDP_Init (0x14a370 -> gMdpHwInfo+0x10)
    # AND HAL_MDP_Init_HAL (0x154aa0) see Minor=2, fixing 0x140122e38 TABLE2[12][0]==0x3E
    # -> MDP_STATUS_NOT_SUPPORTED (7) -> QDIDriverEntry -> 0xC0000001 (Code 31)!
    stub_mdp_ver12 = cur_rva()
    emit(0x7100313F)                                         # cmp w9, #12 (Major == 12?)
    emit(enc_bcond(cur_rva(), cur_rva() + 12, 1))            # b.ne .store
    emit(enc_cbnz(cur_rva(), cur_rva() + 8, 8, is64=False))  # cbnz w8, .store (Minor == 0?)
    emit(0x52800048)                                         # mov w8, #2 (12.0 -> 12.2)
    # .store:
    emit(0x29002009)                                         # stp w9, w8, [x0] (displaced from 0x154a24)
    emit(enc_b(cur_rva(), 0x154A28))                         # b #0x154a28

    # --- Stub 2: PoFxIssueComponentPerfStateChange GX/BW OFF clamp (BTI-safe br x16!) ---
    stub_pofx = cur_rva()
    emit(0x7100045F)
    pofx_b_ne_real_1 = cur_rva(); emit(0)
    emit(0xB9400069)
    emit(0xF940046A)
    emit(0x71000D3F)
    pofx_b_ne_bw = cur_rva(); emit(0)
    emit(0xF1001D5F)
    pofx_b_lo_real_1 = cur_rva(); emit(0)
    emit(0xD28000AA)
    emit(0xF900046A)
    pofx_b_real = cur_rva(); emit(0)
    pofx_check_bw = cur_rva()
    emit(0x7100113F)
    pofx_b_ne_real_2 = cur_rva(); emit(0)
    emit(0xF1002D5F)
    pofx_b_lo_real_2 = cur_rva(); emit(0)
    emit(0xD280014A)
    emit(0xF900046A)
    pofx_call_real = cur_rva()
    emit(0xAA0803F0)                           # mov x16, x8 (BTI-safe indirect branch reg)
    emit(0xD61F0200)                           # br x16 (BTI-safe tail-call PoFxIssueComponentPerfStateChange)
    struct.pack_into("<I", code, pofx_b_ne_real_1 - new_sec_va, enc_bcond(pofx_b_ne_real_1, pofx_call_real, 1))
    struct.pack_into("<I", code, pofx_b_ne_bw - new_sec_va, enc_bcond(pofx_b_ne_bw, pofx_check_bw, 1))
    struct.pack_into("<I", code, pofx_b_lo_real_1 - new_sec_va, enc_bcond(pofx_b_lo_real_1, pofx_call_real, 3))
    struct.pack_into("<I", code, pofx_b_real - new_sec_va, enc_b(pofx_b_real, pofx_call_real))
    struct.pack_into("<I", code, pofx_b_ne_real_2 - new_sec_va, enc_bcond(pofx_b_ne_real_2, pofx_call_real, 1))
    struct.pack_into("<I", code, pofx_b_lo_real_2 - new_sec_va, enc_bcond(pofx_b_lo_real_2, pofx_call_real, 3))

    # --- Stub 3: Block ULPS state 4 in DSI_Device_SetProperty case 0x11 (hook @ 0x199010) ---
    stub_ulps = cur_rva()
    emit(0xB9400288)                           # ldr w8, [x20] (displaced from 0x199010)
    emit(0x7100111F)                           # cmp w8, #4 (DSI_STATE_ULPS)
    emit(enc_bcond(cur_rva(), cur_rva() + 12, 1))  # b.ne .cont
    emit(0x52800015)                           # mov w21, #0 (MDP_STATUS_OK)
    emit(enc_b(cur_rva(), 0x199210))           # b #0x199210 (return OK)
    # .cont:
    emit(enc_b(cur_rva(), 0x199014))           # b #0x199014

    # --- Stub 4: hDsi0/hDsi1 NULL Guard for DSI_Write (hooks @ 0x18470c & 0x187304) ---
    stub_dsi_write = cur_rva()
    emit(enc_cbz(cur_rva(), cur_rva() + 8, 0, is64=True))  # cbz x0, .null_ok
    emit(enc_b(cur_rva(), 0x198550))           # b #0x198550 (tail-call DSI_Write)
    # .null_ok:
    emit(0xB9002C3F)                           # str wzr, [x1, #0x2c] (uStatus = 0)
    emit(0x52800000)                           # mov w0, #0
    emit(0xD65F03C0)                           # ret

    # --- Stub 5: hDsi0/hDsi1 NULL Guard for DSI_Read (hook @ 0x184b00) ---
    stub_dsi_read = cur_rva()
    emit(enc_cbz(cur_rva(), cur_rva() + 8, 0, is64=True))  # cbz x0, .null_ok
    emit(enc_b(cur_rva(), 0x198828))           # b #0x198828 (tail-call DSI_Read)
    # .null_ok:
    emit(0x2906FC3F)                           # stp wzr, wzr, [x1, #0x34] (clear status/err)
    emit(0x52800000)                           # mov w0, #0
    emit(0xD65F03C0)                           # ret

    # --- Stub 6: TrEE Helper 0x14000a388 NULL Guard (hook @ 0x00a3ac) ---
    stub_tree_null = cur_rva()
    emit(enc_cbz(cur_rva(), cur_rva() + 12, 24, is64=True))  # cbz x24, .tree_null
    emit(0xF9401708)                           # ldr x8, [x24, #0x28] (displaced from 0x00a3ac)
    emit(enc_b(cur_rva(), 0x00A3B0))           # b #0x00a3b0
    # .tree_null:
    emit(0xD2800008)                           # mov x8, #0 (triggers built-in cbnz x8 -> 0xC0000001)
    emit(enc_b(cur_rva(), 0x00A3B0))           # b #0x00a3b0

    # --- Stub 7: In-Driver ERR/WARN Ring-Buffer Recorder (hook fn_010ea8 @ 0x010ee4) ---
    # Non-paged, lock-free, IRQL-safe recorder into .data BSS 0x520300 (528B: 16B hdr + 32x16B):
    #   hdr: [0]='NP05', [4]=count, [8]=StartDevice status, [12]=AddDevice status
    #   rec: [0]=caller_rva (ASLR-independent!), [4]=errId, [8]=arg1 (NTSTATUS), [12]=(lvl<<28)|seq
    TRACE_BSS_VA = 0x520300
    stub_err_trace = cur_rva()
    emit(0x7100041F)                                         # cmp w0, #1 (ERR=0 or WARN=1)
    err_bhi_orig = cur_rva(); emit(0)                        # b.hi .orig (skip INFO=2)
    emit(enc_adrp(cur_rva(), TRACE_BSS_VA, 8))               # adrp x8, #0x520000
    emit(0x910C0108)                                         # add x8, x8, #0x300
    emit(0xB9400509)                                         # ldr w9, [x8, #4] (seq)
    emit(0x1100052A)                                         # add w10, w9, #1
    emit(0xB900050A)                                         # str w10, [x8, #4]
    emit(0x1200112A)                                         # and w10, w9, #0x1f (idx 0..31)
    emit(0x9100410B)                                         # add x11, x8, #0x10
    emit(0x8B0A116B)                                         # add x11, x11, x10, lsl #4
    emit(enc_adrp(cur_rva(), 0x000000, 12))                  # adrp x12, ImageBase (ASLR-safe)
    emit(0xCB0C002C)                                         # sub x12, x1, x12 (caller RVA)
    emit(0x29006D6C)                                         # stp w12, w27, [x11] (rva, errId)
    emit(0x2A00712D)                                         # orr w13, w9, w0, lsl #28 (lvl|seq)
    emit(0x2901357A)                                         # stp w26, w13, [x11, #8] (arg1, lvl|seq)
    emit(0x528A09CC)                                         # movz w12, #0x504e ('NP')
    emit(0x72A6A60C)                                         # movk w12, #0x3530, lsl #16 ('05')
    emit(0xB900010C)                                         # str w12, [x8] (magic 'NP05')
    err_orig = cur_rva()
    emit(enc_cbz(cur_rva(), 0x010F40, 0, is64=False))        # cbz w0, #0x10f40 (displaced)
    emit(enc_b(cur_rva(), 0x010EE8))                         # b #0x10ee8
    struct.pack_into("<I", code, err_bhi_orig - new_sec_va, enc_bcond(err_bhi_orig, err_orig, 8))

    # Wire the 9 hook sites to DxKmdAto cave stubs
    hook_sites = [
        (0x154A24, 0x29002009, enc_b(0x154A24, stub_mdp_ver12), "HAL_MDP_ReadVersion -> stub_mdp_ver12"),
        (0x008F48, 0xD63F0100, enc_bl(0x008F48, stub_pofx), "PoFx call 1 -> stub_pofx"),
        (0x008FEC, 0xD63F0100, enc_bl(0x008FEC, stub_pofx), "PoFx call 2 -> stub_pofx"),
        (0x199010, 0xB9400288, enc_b(0x199010, stub_ulps), "DSI_SetProperty case 0x11 -> stub_ulps"),
        (0x18470C, 0x94004F91, enc_bl(0x18470C, stub_dsi_write), "DSIDriver_Write -> stub_dsi_write"),
        (0x187304, 0x94004493, enc_bl(0x187304, stub_dsi_write), "DCS Broadcast -> stub_dsi_write"),
        (0x184B00, 0x94004F4A, enc_bl(0x184B00, stub_dsi_read), "DSIDriver_Read -> stub_dsi_read"),
        (0x00A3AC, 0xF9401708, enc_b(0x00A3AC, stub_tree_null), "TrEE Helper 0x00a3ac -> stub_tree_null"),
        (0x010EE4, 0x340002E0, enc_b(0x010EE4, stub_err_trace), "fn_010ea8 -> stub_err_trace (Np05jErrTrace)"),
    ]
    for rva, exp, nw, lbl in hook_sites:
        patch_u32(buf, r2f(rva), exp, nw, lbl)
        print(f"    HOOK 0x{rva:06x}: {dis64_one(nw, 0x140000000 + rva):<34s} ({lbl})")

    # Verify EVERY instruction in cave disassembles cleanly!
    assert len(code) <= avail_cave, f"Cave overflow: {len(code)} > {avail_cave}"
    assert buf[new_sec_raw : new_sec_raw + len(code)] == b"\x00" * len(code), "DxKmdAto slack not zero!"
    print(f"  [OK] Non-paged DxKmdAto cave at VA=0x{new_sec_va:x}, raw=0x{new_sec_raw:x}, code={len(code)}/{avail_cave} bytes:")
    for pos in range(0, len(code), 4):
        w = struct.unpack_from("<I", code, pos)[0]
        txt = dis64_one(w, 0x140000000 + new_sec_va + pos)
        assert txt != "<invalid>", f"Invalid ARM64 instruction in cave +{pos:#x}: {w:#x}"
        print(f"    0x{new_sec_va+pos:06x}: {w:08x}  {txt}")

    buf[new_sec_raw : new_sec_raw + len(code)] = code
    # Update DxKmdAto Misc_VirtualSize so loader/CI sees full executable bounds
    new_vsize = (new_sec_va - cave_sec.VirtualAddress) + len(code)
    assert new_vsize <= cave_sec.SizeOfRawData
    struct.pack_into("<I", buf, cave_sec.get_file_offset() + 8, new_vsize)

    # Expand .data Misc_VirtualSize within existing page (0x520240 -> 0x520960) for 1632B trace + X-Ray v2 + HFI pkt + 64 WinGMU_5 log entries
    data_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".data"][0]
    assert data_sec.VirtualAddress + data_sec.Misc_VirtualSize <= TRACE_BSS_VA
    new_data_vsize = (TRACE_BSS_VA + 0x660) - data_sec.VirtualAddress
    assert (data_sec.VirtualAddress + new_data_vsize) <= 0x521000
    struct.pack_into("<I", buf, data_sec.get_file_offset() + 8, new_data_vsize)

    # Place L"Np05jErrTrace\0" in PAGEDATA slack (VA 0x700420)
    pagedata_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b"PAGEDATA"][0]
    TRACE_VALNAME_VA = 0x700420
    valname_off = pagedata_sec.PointerToRawData + (TRACE_VALNAME_VA - pagedata_sec.VirtualAddress)
    valname_bytes = "Np05jErrTrace\x00".encode("utf-16le")
    assert buf[valname_off : valname_off + len(valname_bytes)] == b"\x00" * len(valname_bytes), "PAGEDATA slack not zero!"
    buf[valname_off : valname_off + len(valname_bytes)] = valname_bytes
    new_pd_vsize = (TRACE_VALNAME_VA - pagedata_sec.VirtualAddress) + align_up(len(valname_bytes), 16)
    assert new_pd_vsize <= pagedata_sec.SizeOfRawData
    struct.pack_into("<I", buf, pagedata_sec.get_file_offset() + 8, new_pd_vsize)

    # ------------------------------------------------------------------
    # PART 7: 10-bit Wide Color + HDR10 OLED + 256-byte CTA-861-G EDID
    #   A. Inline 1-word patches in Build/ReadEDID & GetEDIDSize & GetEDID:
    #      - Allocate/read/return 256B (0x100) EDID instead of 128B (0x80)
    #      - Fallback physical size = 195 mm (0xC3) x 123 mm (0x7B)
    #      - EDID v1.4 (byte 0x13 = 4) & Digital 10-bpc (byte 0x14 = 0xB5)
    #   B. .text slack stub_dsi_hdr10 (VA 0x21fd78, 88/136 B):
    #      - Hook MDP_GetDisplayInfo @ 0x12d2bc for Internal DSI (0x12):
    #        WireFormat = 0x26 (RGB101010 10-bpc), MaxLum = 1050 nits (10500000),
    #        MinLum = 0.002 nits (20), MaxFullFrame = 650 nits (6500000),
    #        ColorFlags = 6 (BT.2020 | ST.2084), PanelTech = 2 (OLED), HDR bit0 = 1
    #   C. PAGE slack stub_edid_cta861 + stub_flush_add/start (VA 0x6fed50..0x6fedf8, 168/176 B):
    #      - Hook 0x5cf4ac: CTA-861-G Block 1 (BT.2020 + HDR10 ST.2084/PQ)
    #      - Hook 0x565430 (DxgkDdiAddDevice exit) & 0x569e68 (DxgkDdiStartDevice exit):
    #        Flush 528B Np05jErrTrace to HKLM\SOFTWARE\QCOM\Drivers\DxKMD via WriteDriverReg (0x5565c0)
    # ------------------------------------------------------------------
    edid_word_patches = [
        (0x5CED74, 0x52808716, 0x52801876, "EDID fallback H-mm: 1080 -> 195 mm (0xC3)"),
        (0x5CED78, 0x5280F015, 0x52800F75, "EDID fallback V-mm: 1920 -> 123 mm (0x7B)"),
        (0x5CEDD8, 0xD2801001, 0xD2802001, "EDID ExAllocatePool: 0x80 -> 0x100 (256B)"),
        (0x5CEF8C, 0x52801008, 0x52802008, "ReadEDIDFromReg bufLen: 0x80 -> 0x100 (256B)"),
        (0x5CEFD8, 0x7102011F, 0x7104011F, "ReadEDIDFromReg size check: 0x80 -> 0x100"),
        (0x5CF234, 0x52800068, 0x52800088, "EDID version: 1.3 -> 1.4 (enables 10-bpc byte 0x14)"),
        (0x5CF240, 0x52801008, 0x528016A8, "EDID byte 0x14: 0x80 -> 0xB5 (Digital 10-bpc)"),
        (0x5CF588, 0x52801008, 0x52802008, "GetEDIDSize: 0x80 -> 0x100 (256B)"),
        (0x5CF5D8, 0x52801009, 0x52802009, "GetEDID *pSize: 0x80 -> 0x100 (256B)"),
        (0x5CF5E0, 0x7102015F, 0x7104015F, "GetEDID bufSize cmp: 0x80 -> 0x100"),
        (0x5CF60C, 0xD2801003, 0xD2802003, "GetEDID memcpy_s count: 0x80 -> 0x100"),
        (0x5CF610, 0xD2801001, 0xD2802001, "GetEDID memcpy_s destSize: 0x80 -> 0x100"),
    ]
    for rva, exp, nw, lbl in edid_word_patches:
        patch_u32(buf, r2f(rva), exp, nw, lbl)
        print(f"    KMD 0x{rva:06x}: {dis64_one(nw, 0x140000000 + rva):<34s} ({lbl})")

    # --- Stub 6: .text slack stub_dsi_hdr10 (hook @ 0x12d2bc) ---
    text_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"][0]
    t_va = text_sec.VirtualAddress + align_up(text_sec.Misc_VirtualSize, 16)
    t_raw = text_sec.PointerToRawData + align_up(text_sec.Misc_VirtualSize, 16)
    t_avail = (text_sec.PointerToRawData + text_sec.SizeOfRawData) - t_raw
    t_code = bytearray()
    def t_rva() -> int:
        return t_va + len(t_code)
    def t_emit(w: int) -> None:
        t_code.extend(struct.pack("<I", w))

    stub_dsi_hdr10 = t_rva()
    t_emit(0xB9024A68)                           # str w8, [x19, #0x248] (displaced)
    t_emit(0xB940066B)                           # ldr w11, [x19, #4] (InterfaceType)
    t_emit(0x7100497F)                           # cmp w11, #0x12 (Internal DSI)
    hdr_bne_done = t_rva(); t_emit(0)            # b.ne .done
    t_emit(0x528004CB)                           # mov w11, #0x26 (RGB101010 10-bpc)
    t_emit(0xB900026B)                           # str w11, [x19, #0]
    t_emit(0x5286F40B)                           # movz w11, #0x37a0  (10500000 = 0x00A037A0)
    t_emit(0x72A0140B)                           # movk w11, #0x00a0, lsl #16
    t_emit(0xB901566B)                           # str w11, [x19, #0x154] (MaxLuminance 1050 nits)
    t_emit(0x5280028B)                           # movz w11, #0x14 (20 = 0.002 nits DTBO blackness)
    t_emit(0xB9015A6B)                           # str w11, [x19, #0x158] (MinLuminance)
    t_emit(0x5285D40B)                           # movz w11, #0x2ea0  (6500000 = 0x00632EA0)
    t_emit(0x72A00C6B)                           # movk w11, #0x0063, lsl #16
    t_emit(0xB9015E6B)                           # str w11, [x19, #0x15c] (MaxFullFrame 650 nits)
    t_emit(0x528000CA)                           # movz w10, #6 (BT.2020 | ST.2084)
    t_emit(0xB902466A)                           # str w10, [x19, #0x244] (ColorFlags)
    t_emit(0x5280004B)                           # movz w11, #2 (OLED)
    t_emit(0xB9024A6B)                           # str w11, [x19, #0x248] (PanelTech)
    t_emit(0xB940866B)                           # ldr w11, [x19, #0x84]
    t_emit(0x3200016B)                           # orr w11, w11, #1 (HDR capable)
    t_emit(0xB900866B)                           # str w11, [x19, #0x84]
    hdr_done = t_rva()
    t_emit(enc_b(t_rva(), 0x12D2C0))             # b #0x12d2c0
    struct.pack_into("<I", t_code, hdr_bne_done - t_va, enc_bcond(hdr_bne_done, hdr_done, 1))

    assert len(t_code) <= t_avail, f".text cave overflow: {len(t_code)} > {t_avail}"
    assert buf[t_raw : t_raw + len(t_code)] == b"\x00" * len(t_code), ".text slack not zero!"
    patch_u32(buf, r2f(0x12D2BC), 0xB9024A68, enc_b(0x12D2BC, stub_dsi_hdr10), "MDP_GetDisplayInfo -> stub_dsi_hdr10")
    print(f"  [OK] .text slack stub_dsi_hdr10 at VA=0x{t_va:x}, {len(t_code)}/{t_avail} B:")
    for pos in range(0, len(t_code), 4):
        w = struct.unpack_from("<I", t_code, pos)[0]
        txt = dis64_one(w, 0x140000000 + t_va + pos)
        assert txt != "<invalid>", f"Invalid ARM64 in .text cave +{pos:#x}: {w:#x}"
        print(f"    0x{t_va+pos:06x}: {w:08x}  {txt}")
    buf[t_raw : t_raw + len(t_code)] = t_code
    t_new_vsize = (t_va - text_sec.VirtualAddress) + len(t_code)
    assert t_new_vsize <= text_sec.SizeOfRawData
    struct.pack_into("<I", buf, text_sec.get_file_offset() + 8, t_new_vsize)

    # --- Stub 7 & 8: PAGE slack stub_edid_cta861 + stub_flush_add/start ---
    page_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b"PAGE"][0]
    p_va = page_sec.VirtualAddress + align_up(page_sec.Misc_VirtualSize, 16)
    p_raw = page_sec.PointerToRawData + align_up(page_sec.Misc_VirtualSize, 16)
    p_avail = (page_sec.PointerToRawData + page_sec.SizeOfRawData) - p_raw
    p_code = bytearray()
    def p_rva() -> int:
        return p_va + len(p_code)
    def p_emit(w: int) -> None:
        p_code.extend(struct.pack("<I", w))

    # CTA-861-G 15-byte Block 1 header + Colorimetry (BT.2020) + HDR10 Static Metadata (ST.2084/PQ 1050/650/0.002 nits) + 0x00 DTD end
    cta_hdr16 = bytes([
        0x02, 0x03, 0x0F, 0x00,                   # CTA-861 rev 3, DTD offset 0x0F (0 native DTDs in stub)
        0xE3, 0x05, 0xC0, 0x00,                   # Colorimetry: BT.2020 RGB + BT.2020 YCC
        0xE6, 0x06, 0x05, 0x01, 0x8D, 0x77, 0x04, 0x00,  # HDR10 PQ: Max 1050, Avg 650, Min 0.002 nits; byte 15 = 0x00 DTD terminator
    ])
    cta_csum = (-sum(cta_hdr16)) & 0xFF
    assert (sum(cta_hdr16) + cta_csum) & 0xFF == 0

    stub_edid_cta861 = p_rva()
    p_emit(0x5280002A)                           # mov w10, #1
    p_emit(0x3901F90A)                           # strb w10, [x8, #0x7e] (1 CTA-861 extension block)
    p_emit(0x3942010A)                           # ldrb w10, [x8, #0x80]
    p_emit(0x7100095F)                           # cmp w10, #2 (already populated by ReadEDIDFromReg?)
    cta_beq_ret = p_rva(); p_emit(0)             # b.eq .ret
    # Zero x8+0x80..x8+0xff (16 qwords via 8-byte loop)
    p_emit(0x9102010A)                           # add x10, x8, #0x80
    p_emit(0x5280020B)                           # mov w11, #16
    cta_zloop = p_rva()
    p_emit(0xF800855F)                           # str xzr, [x10], #8
    p_emit(0x7100056B)                           # subs w11, w11, #1
    p_emit(enc_bcond(p_rva(), cta_zloop, 1))     # b.ne .zloop
    # Load 16-byte CTA-861-G block from PC-relative literal pool & store at [x8, #0x80]
    cta_ldr1 = p_rva(); p_emit(0)                # ldr x10, .cta_lo
    cta_ldr2 = p_rva(); p_emit(0)                # ldr x11, .cta_hi
    p_emit(0xA9082D0A)                           # stp x10, x11, [x8, #0x80]
    p_emit(0x5280000A | (cta_csum << 5))         # mov w10, #cta_csum (Block 1 checksum)
    p_emit(0x3903FD0A)                           # strb w10, [x8, #0xff]
    cta_ret = p_rva()
    p_emit(enc_b(p_rva(), 0x5CF4B0))             # b #0x5cf4b0 (compute Block 0 checksum)
    # Align to 8 bytes for 64-bit literal pool
    if len(p_code) % 8 != 0:
        p_emit(0xD503201F)                       # nop
    cta_lo_va = p_rva()
    p_code.extend(cta_hdr16[:8])
    cta_hi_va = p_rva()
    p_code.extend(cta_hdr16[8:16])

    # Patch branch & PC-relative ldr literals in stub_edid_cta861
    struct.pack_into("<I", p_code, cta_beq_ret - p_va, enc_bcond(cta_beq_ret, cta_ret, 0))
    struct.pack_into("<I", p_code, cta_ldr1 - p_va, 0x5800000A | ((((cta_lo_va - cta_ldr1) >> 2) & 0x7FFFF) << 5))
    struct.pack_into("<I", p_code, cta_ldr2 - p_va, 0x5800000B | ((((cta_hi_va - cta_ldr2) >> 2) & 0x7FFFF) << 5))

    # --- Stub 8: Flush 528B Np05jErrTrace to HKLM\SOFTWARE\QCOM\Drivers\DxKMD on AddDevice & StartDevice exit ---
    stub_flush_add = p_rva()
    p_emit(enc_adrp(p_rva(), TRACE_BSS_VA, 5))   # adrp x5, #0x520000
    p_emit(0x910C00A5)                           # add x5, x5, #0x300
    p_emit(0xB9000CB5)                           # str w21, [x5, #0xc] (header.addStatus)
    p_emit(0xD503201F)                           # nop (ALWAYS flush AddDevice status — proves AddDevice=0x00000000!)
    bl_flush_add = p_rva(); p_emit(0)            # bl stub_flush_common
    p_emit(0x2A1503E0)                           # mov w0, w21 (displaced from 0x565430)
    p_emit(enc_b(p_rva(), 0x565434))             # b #0x565434

    stub_flush_start = p_rva()
    p_emit(enc_adrp(p_rva(), TRACE_BSS_VA, 5))   # adrp x5, #0x520000
    p_emit(0x910C00A5)                           # add x5, x5, #0x300
    p_emit(0xB90008B6)                           # str w22, [x5, #8] (header.startStatus)
    bl_flush_start = p_rva(); p_emit(0)          # bl stub_flush_common
    p_emit(0x2A1603E0)                           # mov w0, w22 (displaced from 0x569e68)
    p_emit(enc_b(p_rva(), 0x569E6C))             # b #0x569e6c

    stub_flush_common = p_rva()
    p_emit(0xAA0503E0)                           # mov x0, x5 (non-NULL dummy; w4=0 never derefs x0)
    p_emit(0xD2800001)                           # mov x1, #0 (subkey = NULL)
    p_emit(0x52800002)                           # mov w2, #0 (REG_OPTION_NON_VOLATILE)
    p_emit(enc_adrp(p_rva(), TRACE_VALNAME_VA, 3))  # adrp x3, #0x700000
    p_emit(0x91108063)                           # add x3, x3, #0x420 (L"Np05jErrTrace")
    p_emit(0x52800004)                           # mov w4, #0 (HKLM\SOFTWARE\QCOM\Drivers\DxKMD)
    p_emit(0x52800066)                           # mov w6, #3 (REG_BINARY)
    p_emit(0x5280CC07)                           # mov w7, #0x660 (1632 bytes: 528B trace + 64B X-Ray v2 + 16B HFI pkt + 1024B WinGMU_5 CM3 log!)
    p_emit(enc_b(p_rva(), 0x5565C0))             # b WriteDriverReg (tail-call!)

    struct.pack_into("<I", p_code, bl_flush_add - p_va, enc_bl(bl_flush_add, stub_flush_common))
    struct.pack_into("<I", p_code, bl_flush_start - p_va, enc_bl(bl_flush_start, stub_flush_common))

    assert len(p_code) <= p_avail, f"PAGE cave overflow: {len(p_code)} > {p_avail}"
    assert buf[p_raw : p_raw + len(p_code)] == b"\x00" * len(p_code), "PAGE slack not zero!"
    patch_u32(buf, r2f(0x5CF4AC), 0x3901F91F, enc_b(0x5CF4AC, stub_edid_cta861), "BuildEDID 0x7E -> stub_edid_cta861")
    patch_u32(buf, r2f(0x565430), 0x2A1503E0, enc_b(0x565430, stub_flush_add), "DxgkDdiAddDevice exit -> stub_flush_add")
    patch_u32(buf, r2f(0x569E68), 0x2A1603E0, enc_b(0x569E68, stub_flush_start), "DxgkDdiStartDevice exit -> stub_flush_start")
    print(f"  [OK] PAGE slack (edid_cta861 + flush_trace) at VA=0x{p_va:x}, {len(p_code)}/{p_avail} B:")
    for pos in list(range(0, cta_lo_va - p_va, 4)) + list(range(stub_flush_add - p_va, len(p_code), 4)):
        w = struct.unpack_from("<I", p_code, pos)[0]
        txt = dis64_one(w, 0x140000000 + p_va + pos)
        assert txt != "<invalid>", f"Invalid ARM64 in PAGE cave +{pos:#x}: {w:#x}"
        print(f"    0x{p_va+pos:06x}: {w:08x}  {txt}")
    buf[p_raw : p_raw + len(p_code)] = p_code
    p_new_vsize = (p_va - page_sec.VirtualAddress) + len(p_code)
    assert p_new_vsize <= page_sec.SizeOfRawData
    struct.pack_into("<I", buf, page_sec.get_file_offset() + 8, p_new_vsize)

    # --- Stub 9: Live GMU/RSCC/GPU_CC X-Ray v2 + HFI Packet + 64-Entry WinGMU_5 CM3 Log Ring Dump ---
    # Placed in 904-byte dead Render-Only PAGE cave 0x574A18..0x574DA0 (bypassed by 0x574A14: b #0x574da0;
    # 0 external branches, 0 .pdata entries), hooked from HfiSendMsg timeout @ 0x5C2A2C.
    # Captures into Np05jErrTrace (0x520300, total 0x660 = 1632 B):
    #   +0x210..+0x24F (64 B):   16 corrected high-signal CX/AO/RSCC/GX_CLKCTL regs via bounds-checked ApertureLookup (0x01C848)
    #   +0x250..+0x25F (16 B):   Timed-out HFI packet 4 DWORDs from [x24] (guarded by tbz x24, #63)
    #   +0x260..+0x65F (1024 B): Last 64 live 16-byte WinGMU_5 CM3 log entries from [x26, #0x1cf0] (guarded by tbz x9, #63)
    XRAY_CAVE_VA = 0x574A18
    XRAY_CAVE_MAX = 0x574DA0 - XRAY_CAVE_VA  # 904 bytes bypassed by 0x574A14: b #0x574da0
    xray_regs = [
        0x14340,  # [00] 0x03D50D00 RSCC_IRQ_ENABLE
        0x14341,  # [01] 0x03D50D04 RSCC_IRQ_STATUS
        0x14349,  # [02] 0x03D50D24 RSCC_TCS3_CONTROL (BW trigger)
        0x1434A,  # [03] 0x03D50D28 RSCC_TCS3_STATUS (BW busy/idle)
        0x1434E,  # [04] 0x03D50D38 RSCC_TCS3_CMD0_ADDR (BCM addr)
        0x1434F,  # [05] 0x03D50D3C RSCC_TCS3_CMD0_DATA (BCM vote data)
        0x143F2,  # [06] 0x03D50FC8 RSCC_TCS4_STATUS (CX/MX/GMXC/MXA)
        0x14542,  # [07] 0x03D51508 RSCC_TCS6_STATUS (GX ON/OFF)
        0x14543,  # [08] 0x03D5150C RSCC_TCS6_CMD_ENABLE
        0x1A009,  # [09] 0x03D68024 GX_CLKCTL_GX_GDSCR (real SM8750 GX GDSC bit31=PWR_ON)
        0x1F7E9,  # [10] 0x03D7DFA4 GMU_AO_LAST_STEP
        0x1F9CC,  # [11] 0x03D7E730 GMU_PWR_STATE (state[11:6] | step[5:1] | 1)
        0x1F99C,  # [12] 0x03D7E670 HOST2GMU_INTR_STATUS
        0x1F99E,  # [13] 0x03D7E678 GMU2HOST_INTR_STATUS
        0x1F9C9,  # [14] 0x03D7E724 GMU_LOG_WR_IDX (live CM3 log ring write index)
        0x1F7E8,  # [15] 0x03D7DFA0 GMU_AO_GX_CLAMP (bit0=clamp, bit1=collapse)
    ]
    assert len(xray_regs) == 16
    x_code = bytearray()
    def x_rva() -> int:
        return XRAY_CAVE_VA + len(x_code)
    def x_emit(w: int) -> None:
        x_code.extend(struct.pack("<I", w))
    def enc_tbz63(src: int, dst: int, rt: int) -> int:
        diff = (dst - src) >> 2
        assert -0x2000 <= diff < 0x2000, f"tbz out of range: {src:#x} -> {dst:#x}"
        return 0xB6F80000 | ((diff & 0x3FFF) << 5) | (rt & 0x1F)

    x_emit(0xA9BD7BFD)                           # stp x29, x30, [sp, #-0x30]!
    x_emit(0xA90153F3)                           # stp x19, x20, [sp, #0x10]
    x_emit(0xA9025BF5)                           # stp x21, x22, [sp, #0x20]
    x_emit(0xF9400B53)                           # ldr x19, [x26, #0x10] (GFX_REGS)
    x_cbz_done = x_rva(); x_emit(0)              # cbz x19, .done
    x_emit(enc_adrp(x_rva(), TRACE_BSS_VA + 0x210, 20))  # adrp x20, #0x520000
    x_emit(0x91144294)                           # add x20, x20, #0x510 (0x520510)
    x_adr_tbl = x_rva(); x_emit(0)               # adr x21, .tbl
    x_emit(0x52800016)                           # mov w22, #0
    x_loop = x_rva()
    x_emit(0xB8767AA1)                           # ldr w1, [x21, x22, lsl #2]
    x_emit(0xAA1303E0)                           # mov x0, x19
    x_emit(enc_bl(x_rva(), 0x01C848))            # bl ApertureLookup(GFX_REGS, reg_dw)
    x_emit(0x7100201F)                           # cmp w0, #8
    x_bhs_unm = x_rva(); x_emit(0)               # b.hs .unmapped
    x_emit(0xD3407C09)                           # ubfx x9, x0, #0, #32
    x_emit(0x8B090A68)                           # add x8, x19, x9, lsl #2
    x_emit(0xB940C10B)                           # ldr w11, [x8, #0xc0] (base_dw)
    x_emit(0x8B090528)                           # add x8, x9, x9, lsl #1
    x_emit(0xF8687A69)                           # ldr x9, [x19, x8, lsl #3] (base_va)
    x_cbz_unm = x_rva(); x_emit(0)               # cbz x9, .unmapped
    x_emit(0xB8767AA1)                           # ldr w1, [x21, x22, lsl #2]
    x_emit(0x4B0B002A)                           # sub w10, w1, w11
    x_emit(0xB86A592C)                           # ldr w12, [x9, w10, uxtw #2]
    x_b_store = x_rva(); x_emit(0)               # b .store
    x_unmapped = x_rva()
    x_emit(0x52BBD5AC)                           # movz w12, #0xDEAD, lsl #16
    x_emit(0x2A00018C)                           # orr w12, w12, w0
    x_store = x_rva()
    x_emit(0xB8367A8C)                           # str w12, [x20, x22, lsl #2]
    x_emit(0x110006D6)                           # add w22, w22, #1
    x_emit(0x710042DF)                           # cmp w22, #16
    x_emit(enc_bcond(x_rva(), x_loop, 3))        # b.lo .loop
    # Copy timed-out HFI packet 4 DWORDs [x24, #0..#15] -> [x20, #0x40..#0x4F] (+0x250)
    x_tbz_pkt = x_rva(); x_emit(0)               # tbz x24, #63, .skip_pkt (canonical kernel VA guard)
    x_emit(0xA9402F0A)                           # ldp x10, x11, [x24]
    x_emit(0xA9042E8A)                           # stp x10, x11, [x20, #0x40]
    x_skip_pkt = x_rva()
    # Copy last 56 live 16-byte WinGMU_5 CM3 log records from [x26, #0x1cf0] -> [x20, #0x50..#0x3CF] (+0x260..+0x5DF)
    # Leaves +0x5E0..+0x65F (128 B = 32 DWORDs) dedicated to stub_cp_smmu_xray (0x5B2334)!
    x_emit(0xF94E7B49)                           # ldr x9, [x26, #0x1cf0] (16KB GMU log buf CPU VA)
    x_tbz_log = x_rva(); x_emit(0)               # tbz x9, #63, .done (canonical kernel VA guard)
    x_emit(0xB9403A8A)                           # ldr w10, [x20, #0x38] (slot[14] = GMU_LOG_WR_IDX)
    x_emit(0x12003D4A)                           # and w10, w10, #0xffff (low 16-bit write idx)
    x_emit(0x7100E14B)                           # subs w11, w10, #56
    x_emit(0x7100E15F)                           # cmp w10, #56
    x_emit(0x1A8B93EA)                           # csel w10, wzr, w11, ls (start = wr<=56 ? 0 : wr-56)
    x_emit(0x9101428B)                           # add x11, x20, #0x50 (dst = 0x520560)
    x_emit(0x5280070C)                           # mov w12, #56 (56 entries * 16B = 896B)
    x_log_loop = x_rva()
    x_emit(0x1200254A)                           # and w10, w10, #0x3ff (mod 1024 entries in 16KB ring)
    x_emit(0x8B2A512D)                           # add x13, x9, w10, uxtw #4 (src = log_va + (idx << 4))
    x_emit(0xA9403DAE)                           # ldp x14, x15, [x13]
    x_emit(0xA8813D6E)                           # stp x14, x15, [x11], #16
    x_emit(0x1100054A)                           # add w10, w10, #1
    x_emit(0x7100058C)                           # subs w12, w12, #1
    x_emit(enc_bcond(x_rva(), x_log_loop, 1))    # b.ne .log_loop
    x_done = x_rva()
    x_emit(0xA9425BF5)                           # ldp x21, x22, [sp, #0x20]
    x_emit(0xA94153F3)                           # ldp x19, x20, [sp, #0x10]
    x_emit(0xA8C37BFD)                           # ldp x29, x30, [sp], #0x30
    x_emit(enc_adrp(x_rva(), 0x221000, 8))       # adrp x8, #0x140221000 (displaced from 0x5C2A2C)
    x_emit(0xD65F03C0)                           # ret
    x_tbl_va = x_rva()
    for dw in xray_regs:
        x_emit(dw)

    # --- Stub 9B (v2612.08-r21): Live CP/RBBM (16 DWORDs) + kgsl_smmu GR0/CB0 (16 DWORDs) X-Ray at 0x5B2334 ---
    # Hooked from 0x5B2334 (b #0x1405b1250, PASSIVE_LEVEL in PAGE right after CpStart 0x5AED00 fails with GX still ON!).
    # Writes 32 DWORDs (128 B) into Np05jErrTrace+0x5E0..+0x65F (0x5208E0..0x52095F), never touched by stub_hfi_xray!
    cp_xray_regs = [
        0x00012,  # [00] RBBM_STATUS
        0x00018,  # [01] RBBM_STATUS3
        0x00201,  # [02] RBBM_INT_0_STATUS
        0x00210,  # [03] RBBM_STATUS_210
        0x00800,  # [04] CP_RB_BASE_LO
        0x00801,  # [05] CP_RB_BASE_HI
        0x00802,  # [06] CP_RB_CNTL
        0x00806,  # [07] CP_RB_RPTR
        0x00807,  # [08] CP_RB_WPTR
        0x00815,  # [09] CP_SQE_CNTL
        0x00816,  # [10] CP_SQE_INSTR_BASE_LO
        0x00817,  # [11] CP_SQE_INSTR_BASE_HI
        0x00823,  # [12] CP_INTERRUPT_STATUS
        0x008B3,  # [13] CP_HW_FAULT_STATUS_PIPE
        0x008B5,  # [14] CP_INTERRUPT_STATUS_GLOBAL
        0x008B7,  # [15] CP_INTERRUPT_STATUS_PIPE
    ]
    smmu_xray_offs = [
        0x00048,  # [00] GR0 sGFSR
        0x00054,  # [01] GR0 sGFSYNR1 (faulting SID!)
        0x00800,  # [02] GR0 SMR[0]
        0x00C00,  # [03] GR0 S2CR[0]
        0x00804,  # [04] GR0 SMR[1]
        0x00C04,  # [05] GR0 S2CR[1]
        0x20000,  # [06] CB0 SCTLR
        0x20010,  # [07] CB0 TCR2
        0x20020,  # [08] CB0 TTBR0_LO
        0x20024,  # [09] CB0 TTBR0_HI
        0x20028,  # [10] CB0 TTBR1_LO
        0x2002C,  # [11] CB0 TTBR1_HI
        0x20030,  # [12] CB0 TCR
        0x20058,  # [13] CB0 FSR
        0x20060,  # [14] CB0 FAR_LO
        0x20064,  # [15] CB0 FAR_HI
    ]
    assert len(cp_xray_regs) == 16 and len(smmu_xray_offs) == 16
    stub_cp_smmu_xray = x_rva()
    x_emit(0xA9BC7BFD)                           # stp x29, x30, [sp, #-0x40]!
    x_emit(0xA90153F3)                           # stp x19, x20, [sp, #0x10]
    x_emit(0xA9025BF5)                           # stp x21, x22, [sp, #0x20]
    x_emit(0xA90363F7)                           # stp x23, x24, [sp, #0x30]
    x_emit(enc_adrp(x_rva(), TRACE_BSS_VA + 0x5E0, 20))  # adrp x20, #0x520000
    x_emit(0x91238294)                           # add x20, x20, #0x8e0 (0x5208e0 = +0x5E0)
    x_emit(0xF9400A73)                           # ldr x19, [x19, #0x10] (GFX_REGS)
    cp_cbz_smmu = x_rva(); x_emit(0)             # cbz x19, .smmu_part
    cp_adr_tbl = x_rva(); x_emit(0)              # adr x21, .cp_tbl
    x_emit(0x52800016)                           # mov w22, #0
    cp_loop = x_rva()
    x_emit(0xB8767AA1)                           # ldr w1, [x21, x22, lsl #2]
    x_emit(0xAA1303E0)                           # mov x0, x19
    x_emit(enc_bl(x_rva(), 0x01C848))            # bl ApertureLookup(GFX_REGS, reg_dw)
    x_emit(0x7100201F)                           # cmp w0, #8
    cp_bhs_unm = x_rva(); x_emit(0)              # b.hs .cp_unm
    x_emit(0xD3407C09)                           # ubfx x9, x0, #0, #32
    x_emit(0x8B090A68)                           # add x8, x19, x9, lsl #2
    x_emit(0xB940C10B)                           # ldr w11, [x8, #0xc0]
    x_emit(0x8B090528)                           # add x8, x9, x9, lsl #1
    x_emit(0xF8687A69)                           # ldr x9, [x19, x8, lsl #3]
    cp_cbz_unm = x_rva(); x_emit(0)              # cbz x9, .cp_unm
    x_emit(0xB8767AA1)                           # ldr w1, [x21, x22, lsl #2]
    x_emit(0x4B0B002A)                           # sub w10, w1, w11
    x_emit(0xB86A592C)                           # ldr w12, [x9, w10, uxtw #2]
    cp_b_store = x_rva(); x_emit(0)              # b .cp_store
    cp_unm = x_rva()
    x_emit(0x52BBD5AC)                           # movz w12, #0xDEAD, lsl #16
    x_emit(0x2A00018C)                           # orr w12, w12, w0
    cp_store = x_rva()
    x_emit(0xB8367A8C)                           # str w12, [x20, x22, lsl #2]
    x_emit(0x110006D6)                           # add w22, w22, #1
    x_emit(0x710042DF)                           # cmp w22, #16
    x_emit(enc_bcond(x_rva(), cp_loop, 3))       # b.lo .cp_loop
    # Part 2: Map kgsl_smmu @ 0x03DA0000 (256 KB, PAGE_READONLY|PAGE_NOCACHE=0x202) and read 16 GR0/CB0 regs
    cp_smmu_part = x_rva()
    x_emit(0xD2A07B40)                           # movz x0, #0x03da, lsl #16 (0x03DA0000)
    x_emit(0xD2A00081)                           # movz x1, #0x0004, lsl #16 (0x40000)
    x_emit(0x52804042)                           # movz w2, #0x0202 (PAGE_READONLY|PAGE_NOCACHE)
    x_emit(enc_adrp(x_rva(), 0x221000, 8))       # adrp x8, #0x140221000
    x_emit(0xF9415108)                           # ldr x8, [x8, #0x2a0] (IAT MmMapIoSpaceEx)
    x_emit(0xD63F0100)                           # blr x8
    x_emit(0xAA0003F7)                           # mov x23, x0
    cp_cbz_done = x_rva(); x_emit(0)             # cbz x23, .cp_done
    cp_adr_smmu = x_rva(); x_emit(0)             # adr x21, .smmu_tbl
    x_emit(0x9101028A)                           # add x10, x20, #0x40 (dst = +0x620)
    x_emit(0x52800016)                           # mov w22, #0
    cp_smmu_loop = x_rva()
    x_emit(0xB8767AA9)                           # ldr w9, [x21, x22, lsl #2]
    x_emit(0xB8694AEC)                           # ldr w12, [x23, w9, uxtw]
    x_emit(0xB836794C)                           # str w12, [x10, x22, lsl #2]
    x_emit(0x110006D6)                           # add w22, w22, #1
    x_emit(0x710042DF)                           # cmp w22, #16
    x_emit(enc_bcond(x_rva(), cp_smmu_loop, 3))  # b.lo .cp_smmu_loop
    x_emit(0xAA1703E0)                           # mov x0, x23
    x_emit(0xD2A00081)                           # movz x1, #0x0004, lsl #16 (0x40000)
    x_emit(enc_adrp(x_rva(), 0x221000, 8))       # adrp x8, #0x140221000
    x_emit(0xF9414508)                           # ldr x8, [x8, #0x288] (IAT MmUnmapIoSpace)
    x_emit(0xD63F0100)                           # blr x8
    cp_done = x_rva()
    x_emit(0xA94363F7)                           # ldp x23, x24, [sp, #0x30]
    x_emit(0xA9425BF5)                           # ldp x21, x22, [sp, #0x20]
    x_emit(0xA94153F3)                           # ldp x19, x20, [sp, #0x10]
    x_emit(0xA8C47BFD)                           # ldp x29, x30, [sp], #0x40
    x_emit(enc_b(x_rva(), 0x5B1250))             # b #0x1405b1250 (displaced from 0x5B2334)
    cp_tbl_va = x_rva()
    for dw in cp_xray_regs:
        x_emit(dw)
    smmu_tbl_va = x_rva()
    for off_b in smmu_xray_offs:
        x_emit(off_b)

    struct.pack_into("<I", x_code, x_cbz_done - XRAY_CAVE_VA, enc_cbz(x_cbz_done, x_done, 19, is64=True))
    struct.pack_into("<I", x_code, x_adr_tbl - XRAY_CAVE_VA, enc_adr(x_adr_tbl, x_tbl_va, 21))
    struct.pack_into("<I", x_code, x_bhs_unm - XRAY_CAVE_VA, enc_bcond(x_bhs_unm, x_unmapped, 2))
    struct.pack_into("<I", x_code, x_cbz_unm - XRAY_CAVE_VA, enc_cbz(x_cbz_unm, x_unmapped, 9, is64=True))
    struct.pack_into("<I", x_code, x_b_store - XRAY_CAVE_VA, enc_b(x_b_store, x_store))
    struct.pack_into("<I", x_code, x_tbz_pkt - XRAY_CAVE_VA, enc_tbz63(x_tbz_pkt, x_skip_pkt, 24))
    struct.pack_into("<I", x_code, x_tbz_log - XRAY_CAVE_VA, enc_tbz63(x_tbz_log, x_done, 9))
    struct.pack_into("<I", x_code, cp_cbz_smmu - XRAY_CAVE_VA, enc_cbz(cp_cbz_smmu, cp_smmu_part, 19, is64=True))
    struct.pack_into("<I", x_code, cp_adr_tbl - XRAY_CAVE_VA, enc_adr(cp_adr_tbl, cp_tbl_va, 21))
    struct.pack_into("<I", x_code, cp_bhs_unm - XRAY_CAVE_VA, enc_bcond(cp_bhs_unm, cp_unm, 2))
    struct.pack_into("<I", x_code, cp_cbz_unm - XRAY_CAVE_VA, enc_cbz(cp_cbz_unm, cp_unm, 9, is64=True))
    struct.pack_into("<I", x_code, cp_b_store - XRAY_CAVE_VA, enc_b(cp_b_store, cp_store))
    struct.pack_into("<I", x_code, cp_cbz_done - XRAY_CAVE_VA, enc_cbz(cp_cbz_done, cp_done, 23, is64=True))
    struct.pack_into("<I", x_code, cp_adr_smmu - XRAY_CAVE_VA, enc_adr(cp_adr_smmu, smmu_tbl_va, 21))
    assert len(x_code) <= XRAY_CAVE_MAX, f"X-ray cave overflow: {len(x_code)} > {XRAY_CAVE_MAX}"
    print(f"  [OK] Dead-PAGE stub_hfi_xray v2 + stub_cp_smmu_xray (0x{stub_cp_smmu_xray:x}) at VA=0x{XRAY_CAVE_VA:x}, {len(x_code)}/{XRAY_CAVE_MAX} B:")
    for pos in list(range(0, x_tbl_va - XRAY_CAVE_VA, 4)) + list(range(stub_cp_smmu_xray - XRAY_CAVE_VA, cp_tbl_va - XRAY_CAVE_VA, 4)):
        w = struct.unpack_from("<I", x_code, pos)[0]
        txt = dis64_one(w, 0x140000000 + XRAY_CAVE_VA + pos)
        assert txt != "<invalid>", f"Invalid ARM64 in dead-PAGE xray cave +{pos:#x}: {w:#x}"
        print(f"    0x{XRAY_CAVE_VA+pos:06x}: {w:08x}  {txt}")
    x_off = r2f(XRAY_CAVE_VA)
    buf[x_off : x_off + len(x_code)] = x_code
    patch_u32(buf, r2f(0x5C2A2C), 0xF0FFE2E8, enc_bl(0x5C2A2C, XRAY_CAVE_VA), "HfiSendMsg timeout -> bl stub_hfi_xray v2 (0x574A18)")
    patch_u32(buf, r2f(0x5B2334), 0x17FFFBC7, enc_b(0x5B2334, stub_cp_smmu_xray), "CpStart fail 0x5B2334 -> b stub_cp_smmu_xray")
    pe.close()

    # ------------------------------------------------------------------
    # PART 8: Sync PE VS_FIXEDFILEINFO dwFileVersionLS -> 32.0.146.26
    #   dxgkrnl.sys DpiFdoStartAdapter (0x1f9858 -> 0x1f0b98 -> 0x14ef78)
    #   compares INF DriverVersion vs KMD PE VS_FIXEDFILEINFO; any mismatch
    #   on Major >= 21 aborts with STATUS_DEVICE_CONFIGURATION_ERROR (0xC0000182)!
    # ------------------------------------------------------------------
    vfi_off = buf.find(struct.pack("<I", 0xFEEF04BD))
    assert vfi_off != -1, "VS_FIXEDFILEINFO signature 0xFEEF04BD not found in qcdxkm8480.sys!"
    patch_u32(buf, vfi_off + 8,  0x00200000, 0x00200000, "VS_FIXEDFILEINFO dwFileVersionMS == 32.0")
    patch_u32(buf, vfi_off + 12, 0x00920000, 0x0092001A, "VS_FIXEDFILEINFO dwFileVersionLS 146.0 -> 146.26")
    print(f"  [OK] qcdxkm8480.sys VS_FIXEDFILEINFO @ 0x{vfi_off:x} updated to 32.0.146.26 (exact match with INF DriverVer)")

    check_pe_zero_overlap(kmd_path, orig_buf, buf, "qcdxkm8480.sys")
    open(kmd_path, "wb").write(buf)
    strip_and_sign_pe(kmd_path)

    # Final DVRT + VS_FIXEDFILEINFO integrity assertion on signed KMD
    pe_chk = pefile.PE(kmd_path, fast_load=False)
    vi_chk = pe_chk.VS_FIXEDFILEINFO[0]
    assert (vi_chk.FileVersionMS, vi_chk.FileVersionLS) == (0x00200000, 0x0092001A), (
        f"VS_FIXEDFILEINFO mismatch after signing: {vi_chk.FileVersionMS:#x}.{vi_chk.FileVersionLS:#x}"
    )
    lc_rva2 = pe_chk.OPTIONAL_HEADER.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"]
    ].VirtualAddress
    dvrt_off2, dvrt_sec2 = struct.unpack_from("<IH", open(kmd_path, "rb").read(), pe_chk.get_offset_from_rva(lc_rva2) + 0xE0)
    assert (dvrt_off2, dvrt_sec2) == (0x2F24, 12), f"DVRT corrupted: {dvrt_off2:#x}, {dvrt_sec2}"
    assert len(pe_chk.sections) == 12
    assert pe_chk.sections[11].Name.rstrip(b"\x00") == b".reloc"
    pe_chk.close()
    print("  [PASS] qcdxkm8480.sys DVRT (sec=12 off=0x2f24), HDR10/10-bpc/256B-EDID, CheckSum, & Authenticode VERIFIED!")


def patch_umd_dx12(path: str) -> None:
    print("\n=== Patching qcdx12arm64xum.dll ===")
    strip_pe_signature_checked(path)
    pe = pefile.PE(path, fast_load=True)
    orig_buf = open(path, "rb").read()
    buf = bytearray(orig_buf)
    def r2f(rva: int) -> int:
        return pe.get_offset_from_rva(rva)

    # Compiler target ChipID: 0x44060010/20/30 -> 0x44050001 (ARM64 & ARM64EC)
    chip_sites = [
        (0x0FD330, 0x52800608), (0x0FD34C, 0x52800408), (0x0FD368, 0x52800208),
        (0x348508, 0x52800608), (0x348524, 0x52800408), (0x348540, 0x52800208),
    ]
    for rva, exp_lo in chip_sites:
        patch_u32(buf, r2f(rva), exp_lo, 0x52800028, f"DX12 ChipID lo -> #1 @ 0x{rva:x}")
        patch_u32(buf, r2f(rva + 4), 0x72A880C8, 0x72A880A8, f"DX12 ChipID hi -> #0x4405 @ 0x{rva+4:x}")

    # All 10 missing 0x0070D501 sites: mov wRd, #0xd600 -> mov wRd, #0xd501
    d600_rvas = [0x0C4400, 0x0C650C, 0x0FD1FC, 0x2E9BB0, 0x2EAF54, 0x2EB044, 0x2EE228, 0x2F05EC, 0x2F0CAC, 0x3483D4]
    for rva in d600_rvas:
        off = r2f(rva)
        w = struct.unpack_from("<I", buf, off)[0]
        assert (w & 0xFFFFFFE0) == 0x529AC000, f"DX12 expected mov w*,#0xd600 @ 0x{rva:x}, got 0x{w:08x}"
        rd = w & 0x1F
        struct.pack_into("<I", buf, off, 0x529AA020 | rd)
    pe.close()
    check_pe_zero_overlap(path, orig_buf, buf, "qcdx12arm64xum.dll")
    open(path, "wb").write(buf)
    strip_and_sign_pe(path)
    print(f"  [PASS] qcdx12arm64xum.dll: 6 ChipID (0x44050001) + {len(d600_rvas)} FamilyID (0x70D501) patched & signed!")


def patch_umd_dx11(path: str) -> None:
    print("\n=== Patching qcdx11arm64xum.dll ===")
    strip_pe_signature_checked(path)
    pe = pefile.PE(path, fast_load=True)
    orig_buf = open(path, "rb").read()
    buf = bytearray(orig_buf)
    def r2f(rva: int) -> int:
        return pe.get_offset_from_rva(rva)

    # Compiler target ChipID: 0x44060010/20/30 -> 0x44050001 (ARM64 x2 & ARM64EC x2)
    chip_sites = [
        (0x189414, 0x52800608), (0x189420, 0x52800408), (0x18942C, 0x52800208),
        (0x189DE0, 0x52800608), (0x189DEC, 0x52800408), (0x189DF8, 0x52800208),
        (0x55834C, 0x52800608), (0x558358, 0x52800408), (0x558364, 0x52800208),
        (0x558D0C, 0x52800608), (0x558D18, 0x52800408), (0x558D24, 0x52800208),
    ]
    for rva, exp_lo in chip_sites:
        patch_u32(buf, r2f(rva), exp_lo, 0x52800028, f"DX11 ChipID lo -> #1 @ 0x{rva:x}")
        patch_u32(buf, r2f(rva + 4), 0x72A880C8, 0x72A880A8, f"DX11 ChipID hi -> #0x4405 @ 0x{rva+4:x}")

    # All 11 verified sites missing 0x0070D501: mov wRd, #0xd600 -> mov wRd, #0xd501
    d600_rvas = [
        0x12CAE8, 0x1892C4, 0x189C90, 0x2BC084, 0x2CA154,
        0x4B6170, 0x4B6280, 0x5581FC, 0x558BBC, 0x654E7C, 0x6653B0,
    ]
    for rva in d600_rvas:
        off = r2f(rva)
        w = struct.unpack_from("<I", buf, off)[0]
        assert (w & 0xFFFFFFE0) == 0x529AC000, f"DX11 expected mov w*,#0xd600 @ 0x{rva:x}, got 0x{w:08x}"
        rd = w & 0x1F
        struct.pack_into("<I", buf, off, 0x529AA020 | rd)
    pe.close()
    check_pe_zero_overlap(path, orig_buf, buf, "qcdx11arm64xum.dll")
    open(path, "wb").write(buf)
    strip_and_sign_pe(path)
    print(f"  [PASS] qcdx11arm64xum.dll: 12 ChipID (0x44050001) + {len(d600_rvas)} FamilyID (0x70D501) patched & signed!")


def patch_ma_107_bin(path: str) -> None:
    print("\n=== Patching qcdxkmbase8480_ma_107.bin ===")
    buf = bytearray(open(path, "rb").read())
    assert len(buf) == 115843

    # Fix Adreno 830 GMEM size in ENGS\GRAPHICS\PROPERTIES: 3 slices x 4 MB = 12 MB (was X2-85 5.25/15.75 MB!)
    assert buf[0x62D : 0x62D + 17] == b"GmemSizePerSlice\x00"
    assert struct.unpack_from("<Q", buf, 0x642)[0] == 0x540000
    struct.pack_into("<Q", buf, 0x642, 0x400000)
    assert buf[0x652 : 0x652 + 9] == b"GmemSize\x00"
    assert struct.unpack_from("<Q", buf, 0x65F)[0] == 0xFC0000
    struct.pack_into("<Q", buf, 0x65F, 0xC00000)

    # Verify GRAPHICS_FREQ_CONTROL header u64s
    assert struct.unpack_from("<Q", buf, 0x17320)[0] == 8
    assert struct.unpack_from("<Q", buf, 0x1732C)[0] == 3
    assert struct.unpack_from("<Q", buf, 0x17341)[0] == 4
    assert struct.unpack_from("<Q", buf, 0x1734D)[0] == 4
    # Set MaxPState floor to P5 (443 MHz)
    struct.pack_into("<Q", buf, 0x17341, 5)
    struct.pack_into("<Q", buf, 0x1734D, 5)

    # NP05J SM8750-AB OPP table (pwrlevels-1 from vendor_boot_5.dts) with ALL ACD words zeroed (DisableGmuACD=1!)
    opp_table = [
        # (idx, freq_hz, pct, vlvl, acd)
        (0, 1050000000, 100, 0x1A0, 0x00000000),
        (1,  900000000,  86, 0x100, 0x00000000),
        (2,  734000000,  70, 0x0C0, 0x00000000),
        (3,  660000000,  63, 0x090, 0x00000000),
        (4,  525000000,  50, 0x050, 0x00000000),
        (5,  443000000,  42, 0x040, 0x00000000),  # MaxPState floor
        (6,  342000000,  33, 0x038, 0x00000000),
        (7,          0,   0, 0x000, 0x00000000),  # GX OFF (clamped to P5 by PoFx hook)
    ]
    for idx, freq, pct, vlvl, acd in opp_table:
        o = 0x17355 + idx * 0x73
        assert buf[o : o + 4] == b"\x03\x00\x6f\x00"
        assert struct.unpack_from("<Q", buf, o + 0x13)[0] == idx
        struct.pack_into("<Q", buf, o + 0x1F, freq)
        struct.pack_into("<Q", buf, o + 0x43, pct)
        struct.pack_into("<Q", buf, o + 0x53, vlvl)
        struct.pack_into("<Q", buf, o + 0x5F, acd)

    # Verify 12 BW PStates @ 0x17772 (already match SM8750 DDR bus table 19.05 GB/s max)
    assert struct.unpack_from("<Q", buf, 0x1773D)[0] == 12
    assert buf[0x17772 : 0x17776] == b"\x03\x00\x47\x00"
    assert struct.unpack_from("<Q", buf, 0x17772 + 0x1F)[0] == 19046400000

    # v2612.08-r16: Patch GMU_FREQ_CONTROL @ 0x17B7A from SC8480XP (750/700/575 MHz, vlvl 0x100/0x80/0x40)
    # to NP05J SM8750 SunP v2 (vendor_boot_7.dts qcom,gmu-freq-table = 500 MHz @ 0x40, 650 MHz @ 0x80;
    # default boot PState index=2 -> 500 MHz @ 0x40 SVS!)
    gmu_opp_table = [
        (0, 750000, 650000, 0x100, 0x80),
        (1, 700000, 575000, 0x080, 0x80),
        (2, 575000, 500000, 0x040, 0x40),
    ]
    for gidx, exp_freq, new_freq, exp_vlvl, new_vlvl in gmu_opp_table:
        go = 0x17B7A + gidx * 0x4F
        assert buf[go : go + 4] == b"\x03\x00\x4b\x00"
        assert struct.unpack_from("<Q", buf, go + 0x13)[0] == gidx
        assert struct.unpack_from("<Q", buf, go + 0x1F)[0] == exp_freq, f"GMU_FREQ[{gidx}] freq mismatch"
        assert struct.unpack_from("<Q", buf, go + 0x3B)[0] == exp_vlvl, f"GMU_FREQ[{gidx}] vlvl mismatch"
        struct.pack_into("<Q", buf, go + 0x1F, new_freq)
        struct.pack_into("<Q", buf, go + 0x3B, new_vlvl)

    # 10_REGR hardening for SM8750 EL1 (GPU-first bringup + NO SC8480 LLCC / IO Coherency / Secure Aperture / AQE / CP CrashDump):
    regr_patches = [
        (0x1BE7D, b"SupportsSecureInAperture\x00", 0x1BE9A, 1, 0, "SupportsSecureInAperture=0"),
        (0x1BEAA, b"ZeroFlagSupportInPTE\x00",     0x1BEC3, 1, 0, "ZeroFlagSupportInPTE=0"),
        (0x1BED3, b"SupportsCacheCoherency\x00",   0x1BEEE, 1, 0, "SupportsCacheCoherency=0"),
        (0x1BF4C, b"ZeroPageLowAddr\x00",          0x1BF60, 0x81D00000, 0, "GRAPHICS\\ZeroPageLowAddr=0 (avoid SMEM 0x81D00000)"),
        (0x1BFD8, b"EnableSystemCache\x00",        0x1BFEE, 1, 0, "GRAPHICS\\EnableSystemCache=0"),
        (0x1BFFE, b"EnableSysCacheForGpuhtw\x00",  0x1C01A, 1, 0, "GRAPHICS\\EnableSysCacheForGpuhtw=0"),
        (0x1C02A, b"DisableLpac\x00",              0x1C03A, 0, 1, "GRAPHICS\\DisableLpac=1"),
        (0x1C04A, b"DisableAqe\x00",               0x1C059, 0, 1, "GRAPHICS\\DisableAqe=1"),
        (0x1C1A4, b"DisableCPCrashDump\x00",       0x1C1BB, 0, 1, "A8x\\DisableCPCrashDump=1"),
        (0x1C1CB, b"Preemption\x00",               0x1C1DA, 0x1A, 0x10, "A8x\\Preemption=16"),
        (0x1C240, b"DisableVideo\x00",             0x1C251, 0, 1, "VIDEO\\DisableVideo=1 (Phase-1 GPU-first)"),
        (0x1C261, b"EnableSystemCache\x00",        0x1C277, 1, 0, "VIDEO\\EnableSystemCache=0"),
        (0x1C296, b"DisableVideo\x00",             0x1C2A7, 1, 1, "VIDEO3\\DisableVideo=1 (verify)"),
        (0x1C2B7, b"EnableSystemCache\x00",        0x1C2CD, 1, 0, "VIDEO3\\EnableSystemCache=0"),
        (0x1C2EC, b"DisableVideo2\x00",            0x1C2FE, 0, 1, "VIDEO2\\DisableVideo2=1 (no SC8480 VIDEO2)"),
        (0x1C3F7, b"EnableSystemCache\x00",        0x1C40D, 1, 0, "DISPLAY\\EnableSystemCache=0"),
    ]
    for name_off, expect_name, val_off, expect_val, new_val, lbl in regr_patches:
        assert buf[name_off : name_off + len(expect_name)] == expect_name, f"Mismatch at 0x{name_off:x} ({lbl})"
        cur_val = struct.unpack_from("<Q", buf, val_off)[0]
        assert cur_val == expect_val, f"[{lbl}] @ 0x{val_off:x}: expected 0x{expect_val:x}, got 0x{cur_val:x}"
        struct.pack_into("<Q", buf, val_off, new_val)

    open(path, "wb").write(buf)
    print("  [PASS] qcdxkmbase8480_ma_107.bin: SM8750 GMEM 12MB + OPP (0 ACD) + SecureAperture/ZeroFlag/Coherency/LLCC=0 + DisableAqe/DisableLpac/DisableCPCrashDump/DisableVideo*=1 + Preemption=16!")


def _make_dtd(hact: int, hblk: int, vact: int, vblk: int, hz: int, hmm: int = 195, vmm: int = 123) -> bytes:
    hsync_off, hsync_pw = 48, 32
    vsync_off, vsync_pw = 8, 8
    pclk_10khz = ((hact + hblk) * (vact + vblk) * hz) // 10000
    assert 0 < pclk_10khz <= 0xFFFF, f"DTD pixel clock overflow for {hact}x{vact}@{hz}: {pclk_10khz}"
    dtd = bytearray(18)
    struct.pack_into("<H", dtd, 0, pclk_10khz)
    dtd[2] = hact & 0xFF
    dtd[3] = hblk & 0xFF
    dtd[4] = ((hact >> 4) & 0xF0) | ((hblk >> 8) & 0x0F)
    dtd[5] = vact & 0xFF
    dtd[6] = vblk & 0xFF
    dtd[7] = ((vact >> 4) & 0xF0) | ((vblk >> 8) & 0x0F)
    dtd[8] = hsync_off & 0xFF
    dtd[9] = hsync_pw & 0xFF
    dtd[10] = ((vsync_off & 0xF) << 4) | (vsync_pw & 0xF)
    dtd[11] = (((hsync_off >> 8) & 3) << 6) | (((hsync_pw >> 8) & 3) << 4) | (((vsync_off >> 4) & 3) << 2) | ((vsync_pw >> 4) & 3)
    dtd[12] = hmm & 0xFF
    dtd[13] = vmm & 0xFF
    dtd[14] = ((hmm >> 4) & 0xF0) | ((vmm >> 8) & 0x0F)
    dtd[15] = 0
    dtd[16] = 0
    dtd[17] = 0x1E  # Digital Separate Sync +H +V
    return bytes(dtd)


def build_np05j_edid_256() -> bytes:
    """Build exact 256-byte EDID v1.4 (Block 0 + Block 1 CTA-861-G) for NP05J 9.06" HX8874 OLED (60-165Hz, 195x123mm, HDR10)."""
    b0 = bytearray(128)
    b0[0:8] = bytes([0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00])
    # Manufacturer 'NUB' (N=14, U=21, B=2) big-endian, Product 0x0509 LE, Serial 1
    struct.pack_into(">H", b0, 8, (14 << 10) | (21 << 5) | 2)
    struct.pack_into("<H", b0, 10, 0x0509)
    struct.pack_into("<I", b0, 12, 1)
    b0[16] = 1                                    # Week 1
    b0[17] = 2026 - 1990                          # Year 2026 (36)
    b0[18] = 1                                    # EDID 1.4
    b0[19] = 4
    b0[20] = 0xB5                                 # Digital, 10-bit per primary color!
    b0[21] = 20                                   # 20 cm (~195 mm rounded)
    b0[22] = 12                                   # 12 cm (~123 mm)
    b0[23] = 120                                  # Gamma 2.2
    b0[24] = 0x0A                                 # RGB 4:4:4 + Preferred Timing in DTD 1

    # Authentic NP05J HX8874 DTBO OLED DCI-P3 CIE xy primaries (10-bit fixed point * 1024)
    rx = int(round((34015 / 50000.0) * 1024))     # 0.6803
    ry = int(round((15980 / 50000.0) * 1024))     # 0.3196
    gx = int(round((13030 / 50000.0) * 1024))     # 0.2606
    gy = int(round((34670 / 50000.0) * 1024))     # 0.6934
    bx = int(round(( 6950 / 50000.0) * 1024))     # 0.1390
    by = int(round(( 2565 / 50000.0) * 1024))     # 0.0513
    wx = int(round(0.3127 * 1024))                # D65 calibrated white
    wy = int(round(0.3290 * 1024))
    b0[25] = ((rx & 3) << 6) | ((ry & 3) << 4) | ((gx & 3) << 2) | (gy & 3)
    b0[26] = ((bx & 3) << 6) | ((by & 3) << 4) | ((wx & 3) << 2) | (wy & 3)
    b0[27:35] = bytes([rx >> 2, ry >> 2, gx >> 2, gy >> 2, bx >> 2, by >> 2, wx >> 2, wy >> 2])
    b0[38:54] = bytes([0x01, 0x01] * 8)

    # DTD 1 @ 0x36: 2400x1504 @ 60Hz (safe default), exact physical 195 mm x 123 mm
    b0[54:72] = _make_dtd(2400, 160, 1504, 32, 60, 195, 123)
    # DTD 2 @ 0x48: 2400x1504 @ 165Hz (max refresh), exact physical 195 mm x 123 mm
    b0[72:90] = _make_dtd(2400, 160, 1504, 32, 165, 195, 123)
    # Monitor Name Descriptor @ 0x5A
    b0[90:108] = bytes([0x00, 0x00, 0x00, 0xFC, 0x00]) + b"NP05J OLED\n  "
    # Display Range Limits Descriptor (0xFD) @ 0x6C: 60..165 Hz V, 90..255 kHz H, 650 MHz Max PClk
    b0[108:126] = bytes([
        0x00, 0x00, 0x00, 0xFD, 0x00,
        60, 165, 90, 255, 65, 0x01,
        0x0A, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    ])
    b0[126] = 0x01                                # 1 CTA-861-G Extension Block
    b0[127] = (-sum(b0[:127])) & 0xFF

    # Block 1 (CTA-861-G Extension: BT.2020 Colorimetry + HDR10 ST.2084/PQ 1050/650/0.002 nits + 120Hz/144Hz DTDs)
    b1 = bytearray(128)
    b1[0:15] = bytes([
        0x02, 0x03, 0x0F, 0x03,                   # DTDs start at byte 15 (0x0F), 3 native DTDs
        0xE3, 0x05, 0xC0, 0x00,                   # Colorimetry: BT.2020 RGB/YCC
        0xE6, 0x06, 0x05, 0x01, 0x8D, 0x77, 0x04, # HDR10 Static Metadata (no trailing 0x00)
    ])
    b1[15:33] = _make_dtd(2400, 160, 1504, 32, 120, 195, 123)
    b1[33:51] = _make_dtd(2400, 160, 1504, 32, 144, 195, 123)
    b1[51:69] = _make_dtd(2400, 160, 1504, 32, 90, 195, 123)
    b1[127] = (-sum(b1[:127])) & 0xFF

    edid = bytes(b0) + bytes(b1)
    assert len(edid) == 256
    assert sum(edid[:128]) % 256 == 0 and sum(edid[128:]) % 256 == 0
    return edid


def build_np05j_ext_bin(path: str) -> None:
    """Build SM8750 NP05J AcpiExtFile (0x80807070) with:
      - ENGS (2,923B: DISPLAYS/MDP5.x 8 display descriptors matching IDs 0,7..13 + MMUINFO + PRIMARY_SOURCE_MODES)
      - PMCL (57,983B: 8 power COMPONENTs IDs 0,7..13 -> total 7 base + 8 ext = 15 components)
    Fixes BOTH StartDevice 0xC000000D (PMCL ErrId=0x0AEC) AND 0xC000008B (ENGS/DISPLAYS ErrId=0x027B/0x0967),
    while keeping ALL SC8480XP CRD Display/Panel/PMIC method overrides (G0MD/G7MD..GNMD/GPMD) excluded!"""
    crd_ext_path = os.path.join(
        ROOT, "extracted/hp_sc8480/unpacked/sp171771/src/Driver/qcdxext_crd8480_WHQL/qcdxkmext8480_CRD.bin"
    )
    crd_raw = open(crd_ext_path, "rb").read()
    chdr, cmag, cver, ccnt, cent = struct.unpack_from("<5I", crd_raw, 0)
    assert (chdr, cmag, cver, cent) == (0x34, 0x80807070, 1, 12), "Unexpected CRD ext header!"
    engs_payload = None
    pmcl_payload = None
    for i in range(ccnt):
        tag, off, sz = struct.unpack_from("<4sII", crd_raw, chdr + i * cent)
        if tag == b"ENGS":
            engs_payload = crd_raw[off : off + sz]
        elif tag == b"PMCL":
            pmcl_payload = crd_raw[off : off + sz]
    assert engs_payload is not None and len(engs_payload) == 2923 and b"DISPLAYS\x00" in engs_payload, (
        f"Unexpected CRD ENGS payload size: {0 if engs_payload is None else len(engs_payload)}"
    )
    assert pmcl_payload is not None and len(pmcl_payload) == 57983, (
        f"Unexpected CRD PMCL payload size: {0 if pmcl_payload is None else len(pmcl_payload)}"
    )
    assert pmcl_payload.count(b"COMPONENT\x00") == 8, "CRD PMCL must contain exactly 8 COMPONENT entries!"

    hdr_sz = 0x34          # 52 bytes
    magic = 0x80807070
    version = 1
    num_entries = 2
    entry_sz = 12
    name32 = b"NP05J_SM8750_ENGS_PMCL_EXT".ljust(32, b"\x00")
    hdr = struct.pack("<IIIII32s", hdr_sz, magic, version, num_entries, entry_sz, name32)
    assert len(hdr) == 0x34
    engs_off = hdr_sz + num_entries * entry_sz  # 0x4C (76 bytes)
    pmcl_off = engs_off + len(engs_payload)     # 0xBB7 (2999 bytes)
    entries = (
        struct.pack("<4sII", b"ENGS", engs_off, len(engs_payload))
        + struct.pack("<4sII", b"PMCL", pmcl_off, len(pmcl_payload))
    )
    assert len(entries) == 24
    blob = hdr + entries + engs_payload + pmcl_payload
    assert len(blob) == 0x4C + 2923 + 57983 == 60982
    # Self-verify against exact fn_530578 checks (0x140530bd0..0x140530c84):
    fsize = len(blob)
    assert 0 < hdr_sz <= fsize and magic == 0x80807070 and version == 1 and num_entries == 2
    assert 0 < entry_sz <= fsize
    assert hdr_sz + num_entries * entry_sz <= fsize
    for off, payload in ((engs_off, engs_payload), (pmcl_off, pmcl_payload)):
        assert off < fsize and len(payload) <= fsize and (off + len(payload)) <= fsize
    open(path, "wb").write(blob)
    print(f"  [PASS] Built {len(blob)}-byte {os.path.basename(path)} (0x80807070, ENGS=2,923B [DISPLAYS] + PMCL=57,983B [8 COMPONENTs IDs 0,7..13], 0 CRD G*MD/GPMD overrides)")


def patch_qcdx_inf(path: str) -> None:
    print("\n=== Patching qcdx8480.inf ===")
    txt = open(path, "rb").read().decode("utf-16")

    # 1. Bump DriverVer (12/09/2026,32.0.146.26) matching qcdxkm8480.sys VS_FIXEDFILEINFO (fixes dxgkrnl 0xC0000182!)
    assert "DriverVer = 01/27/2026,32.0.146.0" in txt
    txt = txt.replace("DriverVer = 01/27/2026,32.0.146.0", "DriverVer = 12/09/2026,32.0.146.26", 1)

    # 2. Add qcdxkmext8480_np05j.bin to SourceDisksFiles & QCDX.Files.NTarm_13_ma_107
    assert "qcdxkmbase8480_ma_107.bin        = 0,," in txt
    txt = txt.replace(
        "qcdxkmbase8480_ma_107.bin        = 0,,",
        "qcdxkmbase8480_ma_107.bin        = 0,,\r\n"
        "qcdxkmext8480_np05j.bin          = 0,,",
        1,
    )
    assert "[QCDX.Files.NTarm_13_ma_107]\r\nqcdxkmbase8480_ma_107.bin" in txt
    txt = txt.replace(
        "[QCDX.Files.NTarm_13_ma_107]\r\nqcdxkmbase8480_ma_107.bin",
        "[QCDX.Files.NTarm_13_ma_107]\r\n"
        "qcdxkmbase8480_ma_107.bin\r\n"
        "qcdxkmext8480_np05j.bin",
        1,
    )

    # 3. Route QCOM0F36 / REV_00A8 / SUBSYS_NUBI8750&REV_00A8 / SUBSYS_CRD08480&REV_00A8 to QCDX_Inst_Base_8480_ma_107
    old_base = "%QC_Device_4%        = QCDX_Inst_Base_185_8480, ACPI\\VEN_QCOM&DEV_0F36"
    assert old_base in txt
    txt = txt.replace(
        old_base,
        "%QC_Device_NP05J%    = QCDX_Inst_Base_8480_ma_107, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8\r\n"
        "%QC_Device_NP05J%    = QCDX_Inst_Base_8480_ma_107, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_CRD08480&REV_00A8\r\n"
        "%QC_Device_NP05J%    = QCDX_Inst_Base_8480_ma_107, ACPI\\VEN_QCOM&DEV_0F36",
        1,
    )
    old_a8 = "%QC_Device_3%        = QCDX_Inst_Base_8480_ma_185, ACPI\\VEN_QCOM&DEV_0F36&REV_00A8"
    assert old_a8 in txt
    txt = txt.replace(
        old_a8,
        "%QC_Device_NP05J%    = QCDX_Inst_Base_8480_ma_107, ACPI\\VEN_QCOM&DEV_0F36&REV_00A8",
        1,
    )

    # 4. Inject AcpiExtFile (%13%\qcdxkmext8480_np05j.bin) + SM8750 A8x safety keys + 256B EDID
    #    (NO GmuFwFile: use internal Windows HFI WinGMU_5 0x50020025 Taycan-Elu + GMU_CHIPID 0x08010100!)
    edid256 = build_np05j_edid_256()
    edid_hex = ",\\\r\n  ".join(
        ",".join(f"{b:02X}" for b in edid256[i : i + 16]) for i in range(0, 256, 16)
    )
    assert "[QCDX_AcpiConfig_ma_107]\r\n" in txt
    txt = txt.replace(
        "[QCDX_AcpiConfig_ma_107]\r\n",
        "[QCDX_AcpiConfig_ma_107]\r\n"
        "HKR, , AcpiExtFile, %REG_SZ%, %13%\\qcdxkmext8480_np05j.bin\r\n"
        "HKR, , EnableFallbackToDisableSecureMode, %REG_DWORD%, 1\r\n"
        "HKR, , ReadEDIDFromReg, %REG_DWORD%, 1\r\n"
        "HKR, Miniport\\GRAPHICS\\A8x, SleepMode, %REG_DWORD%, 0\r\n"
        "HKR, Miniport\\GRAPHICS\\A8x, DisableICG, %REG_DWORD%, 1\r\n"
        "HKR, Miniport\\GRAPHICS\\A8x, DisableGmuACD, %REG_DWORD%, 1\r\n"
        "HKR, Miniport\\GRAPHICS\\A8x, DisableGmuClx, %REG_DWORD%, 1\r\n"
        "HKR, Miniport\\GRAPHICS\\A8x, DisableGmuPclxIff, %REG_DWORD%, 1\r\n"
        "HKR, Miniport\\GRAPHICS\\A8x, DisableBcl, %REG_DWORD%, 1\r\n"
        "HKR, Miniport\\GRAPHICS\\A8x, PwrBdgtMode, %REG_DWORD%, 0\r\n"
        "HKR, Miniport\\GRAPHICS\\A8x, DisableCPCrashDump, %REG_DWORD%, 1\r\n"
        "HKR, Display, DSIAVRSupported, %REG_DWORD%, 1\r\n"
        "HKR, Display, DSIDynamicRefreshRates, %REG_DWORD%, 1\r\n"
        f"HKR, Display, PanelEdid, %REG_BINARY%, \\\r\n  {edid_hex}\r\n",
        1,
    )

    # 5. Add QC_Device_NP05J string
    assert "[Strings]" in txt
    txt = txt.replace(
        "[Strings]\r\n",
        '[Strings]\r\nQC_Device_NP05J = "Qualcomm(R) Adreno(TM) 830 GPU (SM8750 NP05J HDR10 OLED)"\r\n',
        1,
    )

    open(path, "wb").write(txt.encode("utf-16"))
    print("  [PASS] qcdx8480.inf updated (ma_107 + GMEM 12MB + GMU Freq 650/500MHz + AcpiExtFile + OEM WinGMU_5 SM8750 ColdBootPLL0 + TCS6 + HFI X-Ray v2 CM3Log + 0x57463C Fix + GPU/GMU PT, DriverVer 32.0.146.26)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Port qcdx8480 (SC8480XP) -> Adreno 830v2 (SM8750 NP05J)")
    parser.add_argument(
        "--full-display-path-a",
        action="store_true",
        help="Build Phase 7D Path A (Full Display+Render) instead of default Path B Render-Only WDDM 3.2",
    )
    args = parser.parse_args()

    # 1. Stage fresh qcdx8480 directory
    if os.path.exists(OUT_QCDX):
        shutil.rmtree(OUT_QCDX)
    shutil.copytree(SRC_QCDX, OUT_QCDX)

    # 2. Replace OEM SM8750 firmwares (Part 3 — ZAP + VPU only; GMU uses internal patched WinGMU_5 0x50020025)
    shutil.copy2(os.path.join(VENDOR_FW, "gen80000_zap.mbn"), os.path.join(OUT_QCDX, "qcdxkmsuc8480.mbn"))
    shutil.copy2(os.path.join(VENDOR_FW, "vpu35_4v.mbn"), os.path.join(OUT_QCDX, "qcvss8480.mbn"))
    print("=== Replaced OEM SM8750 Firmwares ===")
    for fn in ("qcdxkmsuc8480.mbn", "qcvss8480.mbn"):
        p = os.path.join(OUT_QCDX, fn)
        print(f"  {fn:22s} {os.path.getsize(p):10d} B  sha256={hashlib.sha256(open(p,'rb').read()).hexdigest()[:16]}...")

    # 3. Apply all binary patches & sign modified binaries
    patch_kmd(os.path.join(OUT_QCDX, "qcdxkm8480.sys"), full_display_path_a=args.full_display_path_a)
    patch_umd_dx12(os.path.join(OUT_QCDX, "qcdx12arm64xum.dll"))
    patch_umd_dx11(os.path.join(OUT_QCDX, "qcdx11arm64xum.dll"))
    patch_ma_107_bin(os.path.join(OUT_QCDX, "qcdxkmbase8480_ma_107.bin"))
    build_np05j_ext_bin(os.path.join(OUT_QCDX, "qcdxkmext8480_np05j.bin"))
    patch_qcdx_inf(os.path.join(OUT_QCDX, "qcdx8480.inf"))

    # 4. Generate authentic signed CatalogVersion 2.0 qcdx8480.cat
    print("\n=== Generating Signed CatalogVersion 2.0 qcdx8480.cat ===")
    pe_trust_set = {
        "qcdx11arm64xum.dll", "qcdx11x86um.dll", "qcdx11chpeum.dll",
        "qcdxdmlarm64x.dll", "qcdxdmlx86.dll", "qcdxdmlchpe.dll",
        "qcdx12arm64xum.dll", "qcdx12x86um.dll", "qcdx12chpeum.dll",
        "qcgpuarm64xcompilercore.dll", "qcgpux86compilercore.dll", "qcgpuchpecompilercore.dll",
        "qcdxsdarm64x.dll", "qcdxsdx86.dll", "qcdxsdchpe.dll",
        "qcegparm64x.dll", "qcegpx86.dll", "qcegpchpe.dll",
    }
    cat_entries = []
    for fn in sorted(os.listdir(OUT_QCDX)):
        if fn.lower().endswith(".cat"):
            continue
        p = os.path.join(OUT_QCDX, fn)
        if os.path.isfile(p):
            cat_entries.append((fn, p, fn.lower() in pe_trust_set))

    qcdx_cat = os.path.join(OUT_QCDX, "qcdx8480.cat")
    build_signed_cat_v2(
        cat_entries,
        [
            "acpi\\ven_qcom&dev_0f36&subsys_nubi8750&rev_00a8",
            "acpi\\ven_qcom&dev_0f36&subsys_crd08480&rev_00a8",
            "acpi\\ven_qcom&dev_0f36&rev_00a8",
            "acpi\\ven_qcom&dev_0f36",
        ],
        qcdx_cat,
        LEAF_CRT,
        LEAF_KEY,
        CA_CRT,
    )
    # Verify key PE binaries against qcdx8480.cat using osslsigncode -catalog!
    for check_fn in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll", "qcvkarm64xum.dll"):
        subprocess.run(
            ["osslsigncode", "verify", "-CAfile", CA_CRT, "-catalog", qcdx_cat, "-in", os.path.join(OUT_QCDX, check_fn)],
            check=True,
            capture_output=True,
            text=True,
        )
    print(f"  [PASS] qcdx8480.cat ({len(cat_entries)} files, {os.path.getsize(qcdx_cat)} B) verified via osslsigncode -catalog!")

    # 5. Delegate qciommu8480 + Np05jSmmuv2.sys 3-file package build to build_smmuv2_export.py
    #    (NEVER clobber the 3-file SmmuExport_Dir=12 qciommu8480.inf / .cat with a 2-file version!)
    print("\n=== Delegating qciommu8480 + Np05jSmmuv2.sys v5.0 to build_smmuv2_export.py ===")
    subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "build_smmuv2_export.py")],
        check=True,
    )
    mode_lbl = "Path A (Full Display+Render)" if args.full_display_path_a else "Path B (WDDM 3.2 Render-Only)"
    print(f"\nALL qcdx8480 [{mode_lbl}] + qciommu8480 + Np05jSmmuv2 v5.0 SM8750 PATCHES & SIGNATURES PASSED 100%!")


if __name__ == "__main__":
    main()
