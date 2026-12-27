#!/usr/bin/env python3
"""
patch_qcdx_v101.py — Upgrade qcdxkm8480.sys (v32.0.181.100 -> v32.0.181.101)
preserving 100% of v100 VPU35 .xlat + Sleep/Wake + UBWC5 + WCG/HDR fixes while fixing:
  1. [P12a] OLED Brightness Stability & Zero Shadow-Lift (0x2C86F0 / 0x2C8790 / 0x2C87B0 -> 0x2C8DB0):
     - DSIAVRSupported           [x22 + 0x2370] = 0 (HX8874 is CMD-mode, not video-mode AVR)
     - LTMEnable                 [x22 + 0x2704] = 0 (kills hardware DPU LTM shadow-lift & BL pumping)
     - AdaptiveBrightnessFeature [x22 + 0x0184] = 0 (kills KMD adaptive brightness hook)
     - CABLEnable                [x22 + 0x0188] = 0 (kills LCD CABL DBV pumping & gamma black-lift)
  2. [P12b] Exact Per-Mode PixelClock in DSIDriver_GetModeInfo (0x2C8968 -> 0x2C8DC0):
     - Computes exact PixelClock = 2430 * 1576 * Hz (3,829,680 * Hz) and writes [sp + 0x38]:
         165 Hz -> 631,897,200   144 Hz -> 551,473,920   120 Hz -> 459,561,600
          90 Hz -> 344,671,200    60 Hz -> 229,780,800
     - Fixes VidPn pixRate(165Hz) != hSync(144Hz) != vSync(60Hz) mismatch!
  3. [P12c] Seamless Discrete Refresh Rate Switching (0x12A6BC -> 0x2C8E20) + Base-Rate Sync (0x2C8B04 -> 0x2C8DE0):
     - In ds_commitDisplayLevel (0x12A6BC): on Primary OLED (dispId==1) with bModeSet!=0 and
       RequestedModeIndex < 5, updates PanelInfo.DSIRefreshRate ([pPanelInfo+0x1b8]) and invokes
       SwitchHx8874Fps(1, hz, pPanelInfo) seamlessly WITHOUT clearing bModeSet or triggering
       ds_displayChangeMode -> HAL_MDP_ControlPath_Reset (zero flicker, zero 0x116 TDR!).
     - Cold boot (bModeSet==0) and external DP (dispId!=1) remain 100% stock.
     - In DSIDriver_SetMode (0x2C8B04): syncs PanelInfo.DSIRefreshRate ([x20+0x1b8]) to active mode.
  4. [P12d] Accurate DRR Active State Tracking in ds_displaySetDynamicRefreshRate (0x2C8B20..0x2C8B48 + 0x2C8E60):
     - Compares targetRateQ16 against PanelInfo.DSIRefreshRate ([pPanelInfo+0x1b8]) and sets
       bDynamicRefreshActive ([x19+0x4180]) = (target < base) ? 1 : 0 so Windows 11 DRR (60<->120 Hz)
       boosts and restores cleanly to the user's selected base mode instead of jumping to 165 Hz.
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
SRC_V100 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v100"
DST_V101 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v101"
STG_S5 = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full"
QCDX_DIR = STG_S5 / "qcdx8480"
CRD_DIR = STG_S5 / "qcdxext_crd8480"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
from adapt_gpu_work_np05j import (  # noqa: E402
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

# Cave locations inside existing fothk zero-slack regions (0 overlaps with DVRT/.reloc/IAT)
VA_CAVE_PANELCFG = 0x2C8DB0   # 16 B [0x2C8DB0..0x2C8DC0)
VA_CAVE_PIXCLK   = 0x2C8DC0   # 28 B [0x2C8DC0..0x2C8DDC)
VA_CAVE_SETMODE  = 0x2C8DE0   # 12 B [0x2C8DE0..0x2C8DEC)
VA_CAVE_SEAMLESS = 0x2C8E20   # 68 B [0x2C8E20..0x2C8E64)
VA_CAVE_DRR_ACT  = 0x2C8E68   # 20 B [0x2C8E68..0x2C8E7C) — 4 B margin before EDID @ 0x2C8E80!


def enc_adr(pc: int, target: int, rd: int) -> int:
    delta = target - pc
    assert -(1 << 20) <= delta < (1 << 20), f"ADR out of range: {delta:#x}"
    immlo = delta & 0x3
    immhi = (delta >> 2) & 0x7FFFF
    return (immlo << 29) | (0x10 << 24) | (immhi << 5) | (rd & 0x1F)


def build_caves() -> dict[str, tuple[int, bytes]]:
    # 1. CAVE_PANELCFG @ 0x2C8DB0 (16 B)
    c1 = [
        0xB90186DF,  # str wzr, [x22, #0x184] (AdaptiveBrightnessFeature = 0)
        0xB9018ADF,  # str wzr, [x22, #0x188] (CABLEnable = 0)
        0xA8C17BFD,  # ldp x29, x30, [sp], #0x10
        0xD65F03C0,  # ret
    ]

    # 2. CAVE_PIXCLK @ 0x2C8DC0 (28 B)
    # Computes exact PixelClock = 2430 * 1576 * Hz = 0x003A6FB0 * (w12 >> 16) -> [sp + 0x38]
    c2 = [
        0x53107D88,                      # lsr  w8, w12, #16
        0x528DF60D,                      # movz w13, #0x6fb0
        0x72A0074D,                      # movk w13, #0x003a, lsl #16 -> 0x003A6FB0 (3,829,680)
        0x1B0D7D08,                      # mul  w8, w8, w13
        0xB9003BE8,                      # str  w8, [sp, #0x38] (PixelClock)
        0x528004C8,                      # mov  w8, #0x26 (displaced 0x2C8968)
        enc_b(VA_CAVE_PIXCLK + 24, 0x2C896C),
    ]

    # 3. CAVE_SETMODE @ 0x2C8DE0 (12 B)
    c3 = [
        0xB901BA81,                      # str w1, [x20, #0x1b8] (PanelInfo.DSIRefreshRate = Q16.16)
        0x53107C21,                      # lsr w1, w1, #16 (displaced 0x2C8B04)
        enc_b(VA_CAVE_SETMODE + 8, 0x2C8B08),
    ]

    # 4. CAVE_SEAMLESS @ 0x2C8E20 (68 B = 17 insns; local b.cond/cbz -> unconditional ±128 MiB B)
    # Hooked from ds_commitDisplayLevel @ 0x12A6BC (replaces `b.ne 0x12a6fc`).
    # Entry: cmp w8, w9 (w8=RequestedModeIndex, w9=CurrentModeIndex), x19=commitParams, x21=dispCtx.
    p = VA_CAVE_SEAMLESS
    c4: list[int] = []
    def emit4(w: int) -> None:
        c4.append(w)
    def pc4() -> int:
        return p + len(c4) * 4

    idx_eq = len(c4);  emit4(0)                  # b.eq resume (same mode -> fast path)
    emit4(0xB9400A69)                            # ldr  w9, [x19, #8] (dispId)
    emit4(0x7100053F)                            # cmp  w9, #1 (Primary OLED?)
    idx_fb1 = len(c4); emit4(0)                  # b.ne fallback (external DP -> stock)
    emit4(0xB9400EA9)                            # ldr  w9, [x21, #0xc] (bModeSet)
    idx_fb2 = len(c4); emit4(0)                  # cbz  w9, fallback (cold boot -> stock)
    emit4(0x7100151F)                            # cmp  w8, #5 (valid mode 0..4?)
    idx_fb3 = len(c4); emit4(0)                  # b.hs fallback (out of range -> stock)
    emit4(enc_adr(pc4(), 0x2C8F00, 9))           # adr  x9, #0x2c8f00 ([165,144,120,90,60] Q16.16)
    emit4(0xB8685921)                            # ldr  w1, [x9, w8, uxtw #2]
    emit4(0x910042A2)                            # add  x2, x21, #0x10 (pPanelInfo)
    emit4(0xB901B841)                            # str  w1, [x2, #0x1b8] (PanelInfo.DSIRefreshRate)
    emit4(0x53107C21)                            # lsr  w1, w1, #16 (integer Hz)
    emit4(0x52800020)                            # mov  w0, #1 (dispId = 1)
    emit4(enc_bl(pc4(), 0x2C897C))               # bl   SwitchHx8874Fps(1, hz, pPanelInfo)
    resume_rva = pc4()
    emit4(enc_b(pc4(), 0x12A6C0))                # resume: b #0x12a6c0 (seamless: keep bModeSet!)
    fallback_rva = pc4()
    emit4(enc_b(pc4(), 0x12A6FC))                # fallback: b #0x12a6fc (stock mode change)

    c4[idx_eq]  = enc_bcond(p + idx_eq * 4,  resume_rva,   0)
    c4[idx_fb1] = enc_bcond(p + idx_fb1 * 4, fallback_rva, 1)
    c4[idx_fb2] = enc_cbz(p + idx_fb2 * 4,   fallback_rva, 9, is64=False)
    c4[idx_fb3] = enc_bcond(p + idx_fb3 * 4, fallback_rva, 2)
    assert len(c4) * 4 == 68 and VA_CAVE_SEAMLESS + len(c4) * 4 <= VA_CAVE_DRR_ACT

    # 5. CAVE_DRR_ACT @ 0x2C8E60 (20 B = 5 insns)
    # Entry from 0x2C8B38: w1=targetRateQ16, x2=pPanelInfo, x26=x19+0x4000
    c5 = [
        0xB941B849,                              # ldr  w9, [x2, #0x1b8] (baseModeRateQ16)
        0x6B09003F,                              # cmp  w1, w9
        0x1A9F27E9,                              # cset w9, lo (1 if target < base, else 0)
        0xB9018349,                              # str  w9, [x26, #0x180] (bDynamicRefreshActive)
        enc_b(VA_CAVE_DRR_ACT + 16, 0x2C8B3C),   # b    #0x2c8b3c
    ]
    assert VA_CAVE_DRR_ACT + len(c5) * 4 <= 0x2C8E80

    # 6. Updated 0x2C8B20..0x2C8B48 block (44 B in-place)
    drr_blk = [
        0xAA0103F3,                              # mov x19, x1
        0x9140127A,                              # add x26, x19, #4, lsl #12
        0x913AB268,                              # add x8, x19, #0xeac
        0x8B224908,                              # add x8, x8, w2, uxtw #2
        0xB942AD01,                              # ldr w1, [x8, #0x2ac] (targetRateQ16)
        0x91004262,                              # add x2, x19, #0x10 (pPanelInfo)
        enc_b(0x2C8B38, VA_CAVE_DRR_ACT),        # b   CAVE_DRR_ACT
        0x53107C21,                              # lsr w1, w1, #16
        enc_bl(0x2C8B40, 0x2C897C),              # bl  SwitchHx8874Fps
        0x52800013,                              # mov w19, #0
        enc_b(0x2C8B48, 0x133BE0),               # b   ds_displaySetDynamicRefreshRate epilogue
    ]

    return {
        "CAVE_PANELCFG": (VA_CAVE_PANELCFG, b"".join(struct.pack("<I", x) for x in c1)),
        "CAVE_PIXCLK":   (VA_CAVE_PIXCLK,   b"".join(struct.pack("<I", x) for x in c2)),
        "CAVE_SETMODE":  (VA_CAVE_SETMODE,  b"".join(struct.pack("<I", x) for x in c3)),
        "CAVE_SEAMLESS": (VA_CAVE_SEAMLESS, b"".join(struct.pack("<I", x) for x in c4)),
        "CAVE_DRR_ACT":  (VA_CAVE_DRR_ACT,  b"".join(struct.pack("<I", x) for x in c5)),
        "DRR_HOOK_BLK":  (0x2C8B20,         b"".join(struct.pack("<I", x) for x in drr_blk)),
    }


def verify_simulation(kmd_path: Path) -> None:
    """Exact ARM64 Capstone instruction-level simulation verifying P12a/P12b/P12c/P12d."""
    pe = pefile.PE(str(kmd_path), fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def load_insns(rva: int, sz: int) -> dict[int, object]:
        return {ins.address: ins for ins in md.disasm(pe.get_data(rva, sz), base + rva)}

    insns = {}
    insns.update(load_insns(0x2C86EC, 0xD0))
    insns.update(load_insns(0x2C8934, 0x48))
    insns.update(load_insns(0x2C8AF4, 0x58))
    insns.update(load_insns(0x2C8DB0, 0x40))
    insns.update(load_insns(0x2C8E20, 0x60))
    insns.update(load_insns(0x12A6B0, 0x20))
    rr_table = struct.unpack("<5I", pe.get_data(0x2C8F00, 20))
    pe.close()

    assert rr_table == (165 << 16, 144 << 16, 120 << 16, 90 << 16, 60 << 16)

    def sim(start_va: int, regs_init: dict[str, int], mem_init: dict[int, int], stop_vas: set[int]):
        regs = dict(regs_init)
        mem = dict(mem_init)
        for i, val in enumerate(rr_table):
            mem[base + 0x2C8F00 + i * 4] = val

        def rget(n: str) -> int:
            if n in ("wzr", "xzr"):
                return 0
            if n in regs:
                return regs[n]
            if n.startswith("w") and ("x" + n[1:]) in regs:
                return regs["x" + n[1:]] & 0xFFFFFFFF
            if n.startswith("x") and ("w" + n[1:]) in regs:
                return regs["w" + n[1:]] & 0xFFFFFFFF
            return 0

        def rset(n: str, v: int) -> None:
            if n in ("wzr", "xzr"):
                return
            if n.startswith("w"):
                regs[n] = v & 0xFFFFFFFF
                regs["x" + n[1:]] = v & 0xFFFFFFFF
            else:
                regs[n] = v & 0xFFFFFFFFFFFFFFFF
                if n.startswith("x"):
                    regs["w" + n[1:]] = v & 0xFFFFFFFF

        pc = start_va
        z_fl, c_fl = False, False
        calls = []
        for _ in range(80):
            if pc in stop_vas:
                return pc, regs, mem, calls
            ins = insns[pc]
            m, op = ins.mnemonic, ins.op_str
            parts = [x.strip() for x in op.split(",")]
            if m == "cmp":
                a = rget(parts[0])
                b = int(parts[1].lstrip("#"), 0) if parts[1].startswith("#") else rget(parts[1])
                z_fl = (a == b)
                c_fl = (a >= b)
                pc += 4
            elif m == "b":
                pc = int(parts[0].lstrip("#"), 0)
            elif m == "b.eq":
                pc = int(parts[0].lstrip("#"), 0) if z_fl else pc + 4
            elif m == "b.ne":
                pc = int(parts[0].lstrip("#"), 0) if not z_fl else pc + 4
            elif m == "b.hs":
                pc = int(parts[0].lstrip("#"), 0) if c_fl else pc + 4
            elif m == "b.lo":
                pc = int(parts[0].lstrip("#"), 0) if not c_fl else pc + 4
            elif m == "cbz":
                pc = int(parts[1].lstrip("#"), 0) if rget(parts[0]) == 0 else pc + 4
            elif m == "cset":
                cond = parts[1]
                rset(parts[0], 1 if (cond == "lo" and not c_fl) else 0)
                pc += 4
            elif m in ("mov", "movz"):
                val = int(parts[1].lstrip("#"), 0) if parts[1].startswith("#") else rget(parts[1])
                rset(parts[0], val)
                pc += 4
            elif m == "movk":
                imm = int(parts[1].lstrip("#"), 0)
                sh = int(parts[2].split("#")[1], 0) if len(parts) > 2 else 0
                cur = rget(parts[0]) & ~(0xFFFF << sh)
                rset(parts[0], cur | (imm << sh))
                pc += 4
            elif m == "adr":
                rset(parts[0], int(parts[1].lstrip("#"), 0))
                pc += 4
            elif m == "lsr":
                rset(parts[0], rget(parts[1]) >> int(parts[2].lstrip("#"), 0))
                pc += 4
            elif m == "mul":
                rset(parts[0], (rget(parts[1]) * rget(parts[2])) & 0xFFFFFFFF)
                pc += 4
            elif m == "add":
                if len(parts) == 4 and "lsl" in parts[3]:
                    sh = int(parts[3].split("#")[1], 0)
                    rset(parts[0], rget(parts[1]) + (int(parts[2].lstrip("#"), 0) << sh))
                elif len(parts) == 4 and "uxtw" in parts[3]:
                    sh = int(parts[3].split("#")[1], 0)
                    rset(parts[0], rget(parts[1]) + ((rget(parts[2]) & 0xFFFFFFFF) << sh))
                else:
                    rhs = int(parts[2].lstrip("#"), 0) if parts[2].startswith("#") else rget(parts[2])
                    rset(parts[0], rget(parts[1]) + rhs)
                pc += 4
            elif m == "ldr":
                expr = op.split("[", 1)[1].rstrip("]")
                ep = [x.strip() for x in expr.split(",")]
                if len(ep) == 1:
                    addr = rget(ep[0])
                elif len(ep) == 2:
                    addr = rget(ep[0]) + int(ep[1].lstrip("#"), 0)
                else:
                    sh = int(ep[2].split("#")[1], 0)
                    addr = rget(ep[0]) + ((rget(ep[1]) & 0xFFFFFFFF) << sh)
                rset(parts[0], mem.get(addr, 0))
                pc += 4
            elif m == "str":
                expr = op.split("[", 1)[1].rstrip("]")
                ep = [x.strip() for x in expr.split(",")]
                addr = rget(ep[0]) + (int(ep[1].lstrip("#"), 0) if len(ep) > 1 else 0)
                mem[addr] = rget(parts[0]) & 0xFFFFFFFF
                pc += 4
            elif m == "ldp":
                if "], #" in op:
                    rset("sp", rget("sp") + 0x10)
                pc += 4
            elif m == "ret":
                return 0xDEAD, regs, mem, calls
            elif m == "bl":
                tgt = int(parts[0].lstrip("#"), 0)
                calls.append((tgt, rget("w0"), rget("w1"), rget("x2")))
                pc += 4
            else:
                raise AssertionError(f"Unhandled insn @ {pc:#x}: {m} {op}")
        raise AssertionError("Sim step limit")

    # Test [P12a]: PanelCfg clears DSIAVRSupported, LTMEnable, AdaptiveBrightnessFeature, CABLEnable
    pc_a, _, mem_a, _ = sim(
        base + 0x2C86EC,
        {"x22": 0x100000, "sp": 0x9000},
        {0x100000 + 0x2370: 1, 0x100000 + 0x2704: 1, 0x100000 + 0x184: 1, 0x100000 + 0x188: 1},
        {0xDEAD},
    )
    assert pc_a == 0xDEAD
    for off, nm in ((0x2370, "DSIAVRSupported"), (0x2704, "LTMEnable"), (0x184, "AdaptiveBrightness"), (0x188, "CABLEnable")):
        assert mem_a[0x100000 + off] == 0, f"{nm} not cleared!"

    # Test [P12b]: Exact per-mode PixelClock for all 5 modes
    expected_pclk = [(0, 165, 631897200), (1, 144, 551473920), (2, 120, 459561600), (3, 90, 344671200), (4, 60, 229780800)]
    for idx, hz, exp_pc in expected_pclk:
        pc_b, _, mem_b, _ = sim(
            base + 0x2C895C,
            {"w2": idx, "sp": 0x8000},
            {},
            {base + 0x2C896C},
        )
        assert pc_b == base + 0x2C896C
        assert mem_b[0x8034] == (hz << 16) and mem_b[0x8038] == exp_pc, (idx, mem_b.get(0x8034), mem_b.get(0x8038))

    # Test [P12c-1]: DSIDriver_SetMode syncs PanelInfo.DSIRefreshRate
    pc_sm, _, mem_sm, calls_sm = sim(
        base + 0x2C8AF4,
        {"w24": 2, "w23": 1, "x20": 0x200000, "x21": 0x300000},
        {},
        {base + 0x1B4534},
    )
    assert mem_sm[0x2001B8] == (120 << 16) and calls_sm == [(base + 0x2C897C, 1, 120, 0x200000)]

    # Test [P12c-2]: ds_commitDisplayLevel seamless discrete switch vs cold boot vs external DP
    # Case A: dispId=1, bModeSet=1, cur=0 (165Hz) -> req=2 (120Hz) => SEAMLESS!
    pc_s1, _, mem_s1, calls_s1 = sim(
        base + 0x12A6B0,
        {"x19": 0x400000, "x21": 0x500000},
        {0x503AA4: 0, 0x400B1C: 2, 0x400008: 1, 0x50000C: 1},
        {base + 0x12A6C0, base + 0x12A6FC},
    )
    assert pc_s1 == base + 0x12A6C0 and mem_s1[0x500010 + 0x1B8] == (120 << 16)
    assert calls_s1 == [(base + 0x2C897C, 1, 120, 0x500010)]

    # Case B: dispId=1, bModeSet=0 (cold boot) -> stock 0x12A6FC
    pc_s2, _, _, calls_s2 = sim(
        base + 0x12A6B0,
        {"x19": 0x400000, "x21": 0x500000},
        {0x503AA4: 0, 0x400B1C: 2, 0x400008: 1, 0x50000C: 0},
        {base + 0x12A6C0, base + 0x12A6FC},
    )
    assert pc_s2 == base + 0x12A6FC and calls_s2 == []

    # Case C: dispId=2 (external DP) -> stock 0x12A6FC
    pc_s3, _, _, calls_s3 = sim(
        base + 0x12A6B0,
        {"x19": 0x400000, "x21": 0x500000},
        {0x503AA4: 0, 0x400B1C: 2, 0x400008: 2, 0x50000C: 1},
        {base + 0x12A6C0, base + 0x12A6FC},
    )
    assert pc_s3 == base + 0x12A6FC and calls_s3 == []

    # Test [P12d]: DRR active tracking (base=120Hz -> 60Hz active=1; base=120Hz -> 120Hz active=0)
    drr_mem = {
        0x600010 + 0x1B8: 120 << 16,      # PanelInfo.DSIRefreshRate = 120 Hz
        0x600EAC + 0x2AC + 0 * 4: 60 << 16,
        0x600EAC + 0x2AC + 2 * 4: 120 << 16,
    }
    pc_d1, _, mem_d1, calls_d1 = sim(base + 0x2C8B20, {"w0": 1, "x1": 0x600000, "w2": 0}, drr_mem, {base + 0x133BE0})
    assert pc_d1 == base + 0x133BE0 and mem_d1[0x604180] == 1 and calls_d1 == [(base + 0x2C897C, 1, 60, 0x600010)]

    pc_d2, _, mem_d2, calls_d2 = sim(base + 0x2C8B20, {"w0": 1, "x1": 0x600000, "w2": 2}, drr_mem, {base + 0x133BE0})
    assert pc_d2 == base + 0x133BE0 and mem_d2[0x604180] == 0 and calls_d2 == [(base + 0x2C897C, 1, 120, 0x600010)]

    print("[PASS] ARM64 Functional Sim: P12a (LTM/CABL/AVR=0), P12b (5x PixelClock), P12c (Seamless FPS + Boot/DP fallback), P12d (DRR 120<->60) ALL VERIFIED!")


def main() -> None:
    assert (SRC_V100 / "qcdxkm8480.sys").is_file(), f"Missing baseline v100: {SRC_V100}"
    if DST_V101.exists():
        shutil.rmtree(DST_V101)
    shutil.copytree(SRC_V100, DST_V101)

    kmd_p = DST_V101 / "qcdxkm8480.sys"
    unsigned = strip_pe_signature(kmd_p)
    buf = bytearray(unsigned)
    pe = pefile.PE(data=bytes(buf), fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase

    assert pe.FILE_HEADER.NumberOfSections == 13
    lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0

    caves = build_caves()
    single_patches = [
        (0x2C86F0, 0xB92372C8, 0xB92372DF, "P12a-1: DSIAVRSupported=0"),
        (0x2C8790, 0xB92706C8, 0xB92706DF, "P12a-2: LTMEnable=0"),
        (0x2C87B0, 0xA8C17BFD, enc_b(0x2C87B0, VA_CAVE_PANELCFG), "P12a-3: PanelCfg epilogue -> CABL/AB=0"),
        (0x2C8968, 0x528004C8, enc_b(0x2C8968, VA_CAVE_PIXCLK), "P12b: GetModeInfo -> exact PixelClock"),
        (0x2C8B04, 0x53107C21, enc_b(0x2C8B04, VA_CAVE_SETMODE), "P12c-1: SetMode -> sync DSIRefreshRate"),
        (0x12A6BC, 0x54000201, enc_b(0x12A6BC, VA_CAVE_SEAMLESS), "P12c-2: ds_commitDisplayLevel -> seamless FPS"),
    ]

    # Zero-Overlap Guard
    prot = parse_pe_protected_ranges(pe, bytes(buf))
    check_ranges = [(rva, rva + 4, lbl) for rva, _, _, lbl in single_patches] + [
        (rva, rva + len(blob), name) for name, (rva, blob) in caves.items()
    ]
    for r0, r1, lbl in check_ranges:
        for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
            for b0, b1, desc in prot[k]:
                assert not ranges_overlap(r0, r1, b0, b1), f"OVERLAP: {lbl} overlaps {k}:{desc}"
    print(f"[PASS] Zero-Overlap Guard: {len(check_ranges)} ranges x (DVRT/reloc/IAT) = 0 overlaps!")

    # Verify zero slack on new cave slots
    for name in ("CAVE_PANELCFG", "CAVE_PIXCLK", "CAVE_SETMODE", "CAVE_SEAMLESS", "CAVE_DRR_ACT"):
        rva, blob = caves[name]
        fo = pe.get_offset_from_rva(rva)
        assert bytes(buf[fo : fo + len(blob)]) == b"\x00" * len(blob), f"Non-zero bytes in {name} @ {rva:#x}!"

    # Verify existing DRR_HOOK_BLK header before replacing
    drr_rva, drr_blob = caves["DRR_HOOK_BLK"]
    drr_fo = pe.get_offset_from_rva(drr_rva)
    assert struct.unpack_from("<III", buf, drr_fo) == (0xAA0103F3, 0x9140127A, 0xB901835F), "Unexpected DRR block @ 0x2C8B20!"

    # Apply single-instruction patches (fail-closed)
    for rva, exp_w, new_w, lbl in single_patches:
        fo = pe.get_offset_from_rva(rva)
        cur_w = struct.unpack_from("<I", buf, fo)[0]
        assert cur_w == exp_w, f"FAIL-CLOSED {lbl} @ {rva:#x}: got {cur_w:#010x} exp {exp_w:#010x}"
        struct.pack_into("<I", buf, fo, new_w)
        print(f"  [PATCH] 0x{rva:06x}: {cur_w:08x} -> {new_w:08x} ({lbl})")

    # Write caves
    for name, (rva, blob) in caves.items():
        fo = pe.get_offset_from_rva(rva)
        buf[fo : fo + len(blob)] = blob
        print(f"  [CAVE ] {name:14s} @ 0x{rva:06x} ({len(blob)} B)")

    # Bump VS_FIXEDFILEINFO 32.0.181.100 (0x00B50064) -> 32.0.181.101 (0x00B50065)
    vfi_off = bytes(buf).find(struct.pack("<I", 0xFEEF04BD))
    assert vfi_off != -1
    fms, fls, pms, pls = struct.unpack_from("<IIII", buf, vfi_off + 8)
    assert fms == 0x00200000 and fls == 0x00B50064, f"Unexpected FileVer: {fms:#x}:{fls:#x}"
    struct.pack_into("<I", buf, vfi_off + 8 + 4, 0x00B50065)
    struct.pack_into("<I", buf, vfi_off + 8 + 12, 0x00B50065)

    pe.close()
    sign_pe_with_np05j_ca(bytes(buf), kmd_p, "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.101 (OLED+DRR+VPU35)")

    # Verify signed PE + DVRT + FileVersion + Simulation
    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    v_v = pe_v.VS_FIXEDFILEINFO[0]
    assert (v_v.FileVersionMS, v_v.FileVersionLS) == (0x00200000, 0x00B50065)
    csum = pe_v.OPTIONAL_HEADER.CheckSum
    pe_v.close()

    verify_simulation(kmd_p)

    # Bump qcdx8480.inf & rebuild CatalogVersion 2.0 qcdx8480.cat in DST_V101
    inf_p = DST_V101 / "qcdx8480.inf"
    txt, enc = read_inf_raw(inf_p)
    txt = bump_driver_ver(txt, "32.0.181.101", date_str="12/19/2026")
    assert "12/19/2026,32.0.181.101" in txt
    write_inf_raw(inf_p, txt, enc)
    hwids = extract_inf_hwids(txt)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V101.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    cat_p = DST_V101 / "qcdx8480.cat"
    build_signed_cat_v2(entries, hwids, str(cat_p), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(kmd_p)])

    # Sync updated KMD + INF + CAT into Stage5 qcdx8480 and bump qcdxext_crd8480 to 32.0.181.101
    for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
        shutil.copy2(DST_V101 / fn, QCDX_DIR / fn)

    crd_inf = CRD_DIR / "qcdxext_crd8480.inf"
    ctxt, cenc = read_inf_raw(crd_inf)
    ctxt = bump_driver_ver(ctxt, "32.0.181.101", date_str="12/19/2026")
    write_inf_raw(crd_inf, ctxt, cenc)
    crd_entries = [
        (f.name, str(f), False)
        for f in sorted(CRD_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    crd_cat = CRD_DIR / "qcdxext_crd8480.cat"
    build_signed_cat_v2(crd_entries, extract_inf_hwids(ctxt), str(crd_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(crd_cat)])

    sha_sys = hashlib.sha256(kmd_p.read_bytes()).hexdigest().upper()
    sha_cat = hashlib.sha256(cat_p.read_bytes()).hexdigest().upper()
    print(f"\n[PASS] qcdxkm8480.sys v32.0.181.101 ({kmd_p.stat().st_size:,} B, CheckSum=0x{csum:08x})")
    print(f"       SYS SHA256={sha_sys}")
    print(f"       CAT SHA256={sha_cat}")


if __name__ == "__main__":
    main()
