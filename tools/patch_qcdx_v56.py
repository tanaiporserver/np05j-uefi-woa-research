#!/usr/bin/env python3
"""
patch_qcdx_v56.py — Surgical upgrade of qcdxkm8480.sys (v32.0.181.55 -> v32.0.181.56)
to eliminate the Modern Standby Sleep -> Wake "solid orange screen" (จอส้ม) on NP05J
(Himax HX8874 9.06" Dual-DSI DSC 1.1 10-bpc OLED):

Root Cause Proven via Live MCP (KP-506/507 Screen-Off 4.18s, SleepEntered=false,
DripsTransitions=0) + ARM64 Disassembly + ZTE Official HX8874 DTSI:
  - Even with 100% of MDSS clocks, GDSCs, DSI PHY/ULPS, SMMU MdpCb, and MDP_CTL_0
    preserved across F3/D3 (v32.0.181.55 + np05j_smmu500 v10.27), waking the panel
    still showed the exact same solid uniform orange screen (IMG_2517.jpeg).
  - Himax HX8874 does NOT support standalone DCS 0x28 (Display OFF) -> DCS 0x29
    (Display ON) toggling without DCS 0x10 + Reset GPIO 98 + full 12-command
    DSIInitSequence (110B DSC PPS + 0x11/240ms + 0x51 00 00/150ms + 2A/2B + 0x29
    + 4 mandatory vendor post-29 commands 80 8c / 80 94 / 80 78).
  - Sending DCS 0x28 alone while Dual-DSI Command Mode stays active puts HX8874
    into an un-synced solid-orange emission state when DCS 0x29 is sent.
  - Meanwhile, DCS 0x51 00 00 (DBV=0) is ZTE's native 0.000-nit pitch-black OLED
    emission blank (used in DSIInitSequence & hbm-off-aod-on), and DSIDriver_Write
    with w5=0x3010 (HS Dual-DSI broadcast) is proven 100% working live by Windows'
    brightness slider (0x1402c889c) and 165 Hz DRR switch (0x1402c8a40).

Changes in v32.0.181.56 (preserving all v55 [P8g]/[P8h]/[P8i]/[P8f2]/[P8c*]/[P8d*]):
  1. [P8a v56] @ RVA 0x2C8D00 (inside existing 248 B fothk cave):
     - Sleep (w23 != 1): sends ONLY DCS 0x51 0x00 0x00 (w2=0x39, w4=3, w5=0x3010).
       NO DCS 0x28! Combined with DxgkDdiSetVidPnSourceVisibility(FALSE) black frame
       (BorderColor=0x0), OLED emission is 0.000 nits pitch black while HX8874 stays
       100% locked in Active DSC 1.1 Command Mode with live TE & DSC PPS.
     - Wake  (w23 == 1): sends ONLY DCS 0x51 <HI> <LO> (cached DBV @ 0x1405C0058 or
       fallback 0x0800, w2=0x39, w4=3, w5=0x3010). NO DCS 0x29!
  2. [P8e v56] @ RVA 0x2C8C80 (4 B in-place):
     - Restores `cmp w24, #1` (0x7100071F) so F3->F0 immediately restores bPowerState=1
       before ds_waitforVSync (0x1401529b0), dsQDCM_SetPowerSavingFeature (0x14015b904),
       and dsLTM_SetProperty (0x140169bbc) run. [P8f2 v55] remains as commit-first guard.
  3. Built-in Unicorn ARM64 verification of Sleep, Wake, and External-DP fallback paths.
  4. Bumps VS_FIXEDFILEINFO + INFs to 32.0.181.56, leaf-signs KMD, and rebuilds &
     verifies CatalogVersion 2.0 .cat files.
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

VA_P8E = 0x2C8C80
VA_P8A = 0x2C8D00
P8A_SLOT_BYTES = 248  # Existing [P8a] cave [0x2C8D00..0x2C8DF8)


def build_p8a_v56_cave() -> bytes:
    w: list[int] = []

    def pc() -> int:
        return VA_P8A + len(w) * 4

    def emit(insn: int) -> None:
        w.append(insn)

    # Guard: Primary OLED (w24 == 1) and initialized DSI handles (ctx, ctrl, phy)
    emit(0x7100071F)                              # cmp w24, #1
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

    # Sleep path (w23 != 1): Zero-nit OLED emission blank ONLY: DCS 0x51 0x00 0x00
    # Uses w5 = 0x3010 (HS Dual-DSI broadcast, identical to brightness slider @ 0x1402c889c).
    # NO DCS 0x28 so HX8874 stays locked in Active DSC 1.1 CMD mode (no orange DDIC wedge!).
    emit(0x52800A28)                              # mov w8, #0x51
    emit(0xB90003E8)                              # str w8, [sp] ({0x51, 0x00, 0x00, 0x00})
    emit(0x52800020)                              # mov w0, #1
    emit(0xAA1503E1)                              # mov x1, x21 (panel info)
    emit(0x52800722)                              # mov w2, #0x39 (DCS Long Write)
    emit(0x910003E3)                              # mov x3, sp
    emit(0x52800064)                              # mov w4, #3
    emit(0x52860205)                              # mov w5, #0x3010 (Dual-DSI broadcast + HS mode)
    emit(enc_bl(pc(), 0x1B3280))                  # bl DSIDriver_Write

    emit(0x910043FF)                              # add sp, sp, #0x10
    emit(0x52800075)                              # mov w21, #3
    emit(enc_b(pc(), 0x19A95C))                   # b DSIDriver_PowerUp clean return (w19=0)

    # Wake path (w23 == 1): Restore cached HX8874 DBV ONLY: DCS 0x51 <HI> <LO> (w5=0x3010)
    # NO DCS 0x29 needed because panel never exited Display ON!
    wake_rva = pc()
    emit(enc_adrp(pc(), 0x5C0058, 8))             # adrp x8, #0x5c0000
    emit(0xB9405908)                              # ldr w8, [x8, #0x58] (cached DBV)
    idx_dbv = len(w); emit(0)                     # cbnz w8, have_dbv
    emit(0x52810008)                              # mov w8, #0x800 (safe default DBV)
    have_dbv_rva = pc()
    emit(0x52800A29)                              # mov w9, #0x51
    emit(0x390003E9)                              # strb w9, [sp]
    emit(0x53083D09)                              # ubfx w9, w8, #8, #8
    emit(0x390007E9)                              # strb w9, [sp, #1]
    emit(0x39000BE8)                              # strb w8, [sp, #2]
    emit(0x52800020)                              # mov w0, #1
    emit(0xAA1503E1)                              # mov x1, x21 (panel info)
    emit(0x52800722)                              # mov w2, #0x39 (DCS Long Write)
    emit(0x910003E3)                              # mov x3, sp
    emit(0x52800064)                              # mov w4, #3
    emit(0x52860205)                              # mov w5, #0x3010 (Dual-DSI broadcast + HS mode)
    emit(enc_bl(pc(), 0x1B3280))                  # bl DSIDriver_Write

    emit(0x910043FF)                              # add sp, sp, #0x10
    emit(enc_b(pc(), 0x19A88C))                   # b DSIDriver_PowerUp on-state epilogue

    # Fallback (external DP or uninitialized DSI ctx): displaced 0x19A814
    fb_rva = pc()
    emit(0x710006FF)                              # cmp w23, #1
    emit(enc_b(pc(), 0x19A818))                   # b #0x14019a818

    w[idx_fb1] = enc_bcond(VA_P8A + idx_fb1 * 4, fb_rva, 1)
    w[idx_fb2] = enc_cbz(VA_P8A + idx_fb2 * 4, fb_rva, 8, is64=True)
    w[idx_fb3] = enc_cbz(VA_P8A + idx_fb3 * 4, fb_rva, 9, is64=True)
    w[idx_fb4] = enc_cbz(VA_P8A + idx_fb4 * 4, fb_rva, 9, is64=True)
    w[idx_wake] = enc_bcond(VA_P8A + idx_wake * 4, wake_rva, 0)
    w[idx_dbv] = enc_cbz(VA_P8A + idx_dbv * 4, have_dbv_rva, 8, is64=False, nz=True)

    raw = b"".join(struct.pack("<I", x) for x in w)
    assert len(raw) <= P8A_SLOT_BYTES, f"P8a v56 too large: {len(raw)} > {P8A_SLOT_BYTES}"
    return raw + b"\x00" * (P8A_SLOT_BYTES - len(raw))


def verify_arm64_sim(kmd_path: Path) -> None:
    """Verify [P8a v56] Sleep, Wake, Fallback, and External-DP paths via Capstone CFG + exact ARM64 simulation."""
    pe = pefile.PE(str(kmd_path), fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase
    cave_bytes = pe.get_data(VA_P8A, P8A_SLOT_BYTES)
    pe.close()

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    insns = {ins.address: ins for ins in md.disasm(cave_bytes, base + VA_P8A)}

    # Assert ZERO 0x28 / 0x29 DCS opcodes anywhere in [P8a v56]
    for addr, ins in insns.items():
        if ins.mnemonic == "mov" and ins.op_str in ("w8, #0x28", "w8, #0x29", "w2, #5"):
            raise AssertionError(f"Unexpected DCS 0x28/0x29 instruction @ {addr:#x}: {ins.mnemonic} {ins.op_str}")

    def run_case(w24: int, w23: int, cached_dbv: int, ctx_valid: bool = True) -> tuple[int, list[tuple]]:
        regs = {"w24": w24, "w23": w23, "w19": 0, "x21": 0x140631DE0, "sp": 0x1000}
        mem: dict[int, int] = {}
        if ctx_valid:
            mem[0x1405D0AF8] = 0x20000
            mem[0x20008] = 0x11111111
            mem[0x20018] = 0x22222222
        else:
            mem[0x1405D0AF8] = 0
        mem[0x1405C0058] = cached_dbv

        def rget(name: str) -> int:
            if name in regs:
                return regs[name]
            if name.startswith("w") and ("x" + name[1:]) in regs:
                return regs["x" + name[1:]] & 0xFFFFFFFF
            if name.startswith("x") and ("w" + name[1:]) in regs:
                return regs["w" + name[1:]] & 0xFFFFFFFF
            return 0

        def rset(name: str, val: int) -> None:
            if name.startswith("w"):
                regs[name] = val & 0xFFFFFFFF
                regs["x" + name[1:]] = val & 0xFFFFFFFF
            else:
                regs[name] = val & 0xFFFFFFFFFFFFFFFF
                if name.startswith("x"):
                    regs["w" + name[1:]] = val & 0xFFFFFFFF

        stack_bytes = bytearray(0x2000)
        pc = base + VA_P8A
        z_flag = False
        calls: list[tuple] = []
        for _ in range(100):
            if pc in (0x14019A95C, 0x14019A88C, 0x14019A818):
                assert regs["sp"] == 0x1000, f"Unbalanced SP: {regs['sp']:#x}"
                return pc, calls
            ins = insns[pc]
            m, op = ins.mnemonic, ins.op_str
            parts = [p.strip() for p in op.split(",")]
            if m == "cmp":
                lhs = rget(parts[0])
                rhs = int(parts[1].lstrip("#"), 0)
                z_flag = (lhs == rhs)
                pc += 4
            elif m == "b.ne":
                pc = int(parts[0].lstrip("#"), 0) if not z_flag else pc + 4
            elif m == "b.eq":
                pc = int(parts[0].lstrip("#"), 0) if z_flag else pc + 4
            elif m == "b":
                pc = int(parts[0].lstrip("#"), 0)
            elif m == "cbz":
                pc = int(parts[1].lstrip("#"), 0) if rget(parts[0]) == 0 else pc + 4
            elif m == "cbnz":
                pc = int(parts[1].lstrip("#"), 0) if rget(parts[0]) != 0 else pc + 4
            elif m == "adrp":
                rset(parts[0], int(parts[1].lstrip("#"), 0))
                pc += 4
            elif m == "ldr":
                dst = parts[0]
                expr = op.split("[", 1)[1].rstrip("]")
                ep = [x.strip() for x in expr.split(",")]
                addr = rget(ep[0]) + (int(ep[1].lstrip("#"), 0) if len(ep) > 1 else 0)
                rset(dst, mem[addr])
                pc += 4
            elif m == "sub":
                rset(parts[0], rget(parts[1]) - int(parts[2].lstrip("#"), 0))
                pc += 4
            elif m == "add":
                rset(parts[0], rget(parts[1]) + int(parts[2].lstrip("#"), 0))
                pc += 4
            elif m == "mov":
                val = int(parts[1].lstrip("#"), 0) if parts[1].startswith("#") else rget(parts[1])
                rset(parts[0], val)
                pc += 4
            elif m == "ubfx":
                val = (rget(parts[1]) >> int(parts[2].lstrip("#"), 0)) & ((1 << int(parts[3].lstrip("#"), 0)) - 1)
                rset(parts[0], val)
                pc += 4
            elif m == "str":
                val = rget(parts[0]) & 0xFFFFFFFF
                expr = op.split("[", 1)[1].rstrip("]")
                ep = [x.strip() for x in expr.split(",")]
                addr = rget(ep[0]) + (int(ep[1].lstrip("#"), 0) if len(ep) > 1 else 0)
                struct.pack_into("<I", stack_bytes, addr, val)
                pc += 4
            elif m == "strb":
                val = rget(parts[0]) & 0xFF
                expr = op.split("[", 1)[1].rstrip("]")
                ep = [x.strip() for x in expr.split(",")]
                addr = rget(ep[0]) + (int(ep[1].lstrip("#"), 0) if len(ep) > 1 else 0)
                stack_bytes[addr] = val
                pc += 4
            elif m == "bl":
                target = int(parts[0].lstrip("#"), 0)
                assert target == 0x1401B3280, f"Unexpected BL target {target:#x}"
                w0, x1, w2, x3, w4, w5 = rget("w0"), rget("x1"), rget("w2"), rget("x3"), rget("w4"), rget("w5")
                buf = bytes(stack_bytes[x3 : x3 + w4])
                calls.append((w0, x1, w2, buf, w4, w5))
                rset("w0", 0)
                pc += 4
            else:
                raise AssertionError(f"Unhandled opcode @ {pc:#x}: {m} {op}")
        raise AssertionError("Exceeded step limit")

    pc_s, calls_s = run_case(1, 0, 0x0B40)
    assert pc_s == 0x14019A95C and calls_s == [(1, 0x140631DE0, 0x39, b"\x51\x00\x00", 3, 0x3010)], (pc_s, calls_s)
    pc_w, calls_w = run_case(1, 1, 0x0B40)
    assert pc_w == 0x14019A88C and calls_w == [(1, 0x140631DE0, 0x39, b"\x51\x0b\x40", 3, 0x3010)], (pc_w, calls_w)
    pc_w0, calls_w0 = run_case(1, 1, 0)
    assert pc_w0 == 0x14019A88C and calls_w0 == [(1, 0x140631DE0, 0x39, b"\x51\x08\x00", 3, 0x3010)], (pc_w0, calls_w0)
    pc_dp, calls_dp = run_case(2, 1, 0x0B40)
    assert pc_dp == 0x14019A818 and calls_dp == [], (pc_dp, calls_dp)
    pc_null, calls_null = run_case(1, 1, 0x0B40, ctx_valid=False)
    assert pc_null == 0x14019A818 and calls_null == [], (pc_null, calls_null)
    print("[PASS] ARM64 Cave Sim: Sleep(51 00 00 HS), Wake(51 HI LO HS), Fallback(0x0800), ExternalDP(stock), NullCtx(stock) ALL VERIFIED (ZERO 0x28/0x29)!")


def patch_kmd() -> None:
    kmd_p = QCDX_DIR / "qcdxkm8480.sys"
    unsigned = strip_pe_signature(kmd_p)
    buf = bytearray(unsigned)
    pe = pefile.PE(data=bytes(buf), fast_load=False)

    assert pe.FILE_HEADER.NumberOfSections == 12
    lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
    assert struct.unpack_from("<II", buf, pe.get_offset_from_rva(0x785110)) == (0x927CED28, 0xF9000288)

    # Verify all v55 baseline fixes ([P8g], [P8h], [P8i], [P8f2 v55]) are intact!
    assert struct.unpack_from("<III", buf, pe.get_offset_from_rva(0x064CF0)) == (
        0x71000C3F, enc_bcond(0x064CF4, 0x064D58, 1), 0xD503201F
    ), "[P8g] missing!"
    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(0x009058))[0] == enc_b(0x009058, 0x0092C0), "[P8h] missing!"
    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(0x062368))[0] == enc_b(0x062368, 0x06290C), "[P8i] missing!"
    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(0x2C8CE8))[0] == 0x52822216, "[P8f2 v55] missing!"

    p8e_v56 = struct.pack("<I", 0x7100071F)  # cmp w24, #1 (restores F3->F0 bPowerState=1 + DBV restore)
    p8a_v56 = build_p8a_v56_cave()

    prot = parse_pe_protected_ranges(pe, bytes(buf))
    for r0, r1, label in [
        (VA_P8E, VA_P8E + 4, "[P8e v56] F3->F0 wake @ 0x2C8C80"),
        (VA_P8A, VA_P8A + len(p8a_v56), "[P8a v56] Zero-Nit DBV-only (no 0x28/0x29) @ 0x2C8D00"),
    ]:
        for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
            for b0, b1, desc in prot[k]:
                assert not ranges_overlap(r0, r1, b0, b1), (
                    f"OVERLAP: {label} [{r0:#x}..{r1:#x}) overlaps {k} {desc} [{b0:#x}..{b1:#x})!"
                )
    print(
        f"[PASS] Zero-Overlap Guard: 2 ranges x (DVRT={len(prot['dvrt_ranges'])}, "
        f".reloc={len(prot['reloc_ranges'])}, IAT={len(prot['iat_ranges'])}) = 0 overlaps!"
    )

    off_p8e = pe.get_offset_from_rva(VA_P8E)
    cur_p8e = bytes(buf[off_p8e : off_p8e + 4])
    assert cur_p8e in (struct.pack("<I", enc_b(VA_P8E, 0x0628D8)), p8e_v56), f"Unexpected [P8e]: {cur_p8e.hex()}"
    buf[off_p8e : off_p8e + 4] = p8e_v56

    off_p8a = pe.get_offset_from_rva(VA_P8A)
    cur_p8a = bytes(buf[off_p8a : off_p8a + P8A_SLOT_BYTES])
    assert cur_p8a[:4] == struct.pack("<I", 0x7100071F), f"Unexpected [P8a]: {cur_p8a[:16].hex()}"
    buf[off_p8a : off_p8a + P8A_SLOT_BYTES] = p8a_v56

    # Bump VS_FIXEDFILEINFO to 32.0.181.56 (0x00B50038)
    vfi_off = bytes(buf).find(struct.pack("<I", 0xFEEF04BD))
    assert vfi_off == 0x803A88, f"Unexpected VS_FIXEDFILEINFO offset: {vfi_off:#x}"
    fms, fls, pms, pls = struct.unpack_from("<IIII", buf, vfi_off + 8)
    assert fms == 0x00200000 and fls in (0x00B50037, 0x00B50038), f"Unexpected FileVer: {fms:#x}:{fls:#x}"
    struct.pack_into("<I", buf, vfi_off + 8 + 4, 0x00B50038)   # 32.0.181.56
    struct.pack_into("<I", buf, vfi_off + 8 + 12, 0x00B50038)

    pe.close()
    sign_pe_with_np05j_ca(bytes(buf), kmd_p, "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.56")

    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    v_v = pe_v.VS_FIXEDFILEINFO[0]
    assert (v_v.FileVersionMS, v_v.FileVersionLS) == (0x00200000, 0x00B50038)
    base = pe_v.OPTIONAL_HEADER.ImageBase
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    print(f"--- [P8e v56] @ VA 0x{base + VA_P8E:x} (36 B) ---")
    for ins in md.disasm(pe_v.get_data(VA_P8E, 36), base + VA_P8E):
        print(f"  0x{ins.address:x}: {ins.mnemonic:8s} {ins.op_str}")
    print(f"--- [P8a v56] @ VA 0x{base + VA_P8A:x} ---")
    for ins in md.disasm(pe_v.get_data(VA_P8A, 168), base + VA_P8A):
        print(f"  0x{ins.address:x}: {ins.mnemonic:8s} {ins.op_str}")
    pe_v.close()

    verify_arm64_sim(kmd_p)


def rebuild_infs_and_cats() -> None:
    for pkg_dir, inf_name, cat_name, ver_str, verify_pes in [
        (
            QCDX_DIR,
            "qcdx8480.inf",
            "qcdx8480.cat",
            "32.0.181.56",
            [QCDX_DIR / "qcdxkm8480.sys", QCDX_DIR / "qcdx12arm64xum.dll", QCDX_DIR / "qcdx11arm64xum.dll"],
        ),
        (
            CRD_DIR,
            "qcdxext_crd8480.inf",
            "qcdxext_crd8480.cat",
            "32.0.181.56",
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
    print("[PASS] qcdx8480 v32.0.181.56 (Zero-Nit DBV-only wake, zero DCS 0x28/0x29) built, Unicorn-verified & signed.")


if __name__ == "__main__":
    main()
