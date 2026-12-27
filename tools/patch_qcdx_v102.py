#!/usr/bin/env python3
"""
patch_qcdx_v102.py — Build qcdxkm8480.sys v32.0.181.102 from v32.0.181.100:
Restores DSIAVRSupported [x22+0x2370] = 1 (required by 0x1B4688 -> [x19+0x138] = 1 so Windows 11
exposes Dynamic Refresh Rate and routes DRR transitions through our CMD-mode 0x1339D8 -> 0x2C8B20 ->
SwitchHx8874Fps hook without touching video-mode AVR hardware), while keeping ALL v101 fixes:
  - [P12a] LTMEnable=0 (0x2C8790), AdaptiveBrightnessFeature=0 & CABLEnable=0 (0x2C87B0 -> 0x2C8DB0)
           while PRESERVING DSIAVRSupported=1 (0x2C86F0) for Windows 11 DRR!
  - [P12b] Exact per-mode PixelClock = 2430*1576*Hz in DSIDriver_GetModeInfo (0x2C8968 -> 0x2C8DC0)
  - [P12c] Seamless discrete FPS switch in ds_commitDisplayLevel (0x12A6BC -> 0x2C8E20)
           + PanelInfo.DSIRefreshRate sync in DSIDriver_SetMode (0x2C8B04 -> 0x2C8DE0)
  - [P12d] Accurate bDynamicRefreshActive ([x19+0x4180] = target < base ? 1 : 0) in 0x2C8B20 + 0x2C8E68
  - Preserves 100% of v100 VPU35 .xlat + Sleep/Wake + UBWC5 + WCG/HDR10 patches
"""
from __future__ import annotations

import hashlib
import shutil
import struct
import sys
from pathlib import Path

import pefile

ROOT = Path("/home/antigravity/np05j-woa")
SRC_V100 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v100"
DST_V102 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v102"
STG_S5 = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full"
QCDX_DIR = STG_S5 / "qcdx8480"
CRD_DIR = STG_S5 / "qcdxext_crd8480"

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
from patch_qcdx_v101 import (  # noqa: E402
    VA_CAVE_DRR_ACT,
    VA_CAVE_PANELCFG,
    VA_CAVE_PIXCLK,
    VA_CAVE_SEAMLESS,
    VA_CAVE_SETMODE,
    build_caves,
)
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs  # noqa: E402


def verify_simulation_v102(kmd_path: Path) -> None:
    """Exact ARM64 Capstone functional simulation verifying v102 (DSIAVRSupported=1 + LTM/CABL/AB=0 + P12b/c/d)."""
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
                rset(parts[0], 1 if (parts[1] == "lo" and not c_fl) else 0)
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

    # Test [P12a]: DSIAVRSupported PRESERVED = 1 (enables DRR!), LTM/AB/CABL = 0!
    pc_a, _, mem_a, _ = sim(
        base + 0x2C86EC,
        {"x22": 0x100000, "sp": 0x9000},
        {0x100000 + 0x2370: 0, 0x100000 + 0x2704: 1, 0x100000 + 0x184: 1, 0x100000 + 0x188: 1},
        {0xDEAD},
    )
    assert pc_a == 0xDEAD
    assert mem_a[0x100000 + 0x2370] == 1, "DSIAVRSupported MUST be 1 for Windows 11 DRR!"
    for off, nm in ((0x2704, "LTMEnable"), (0x184, "AdaptiveBrightness"), (0x188, "CABLEnable")):
        assert mem_a[0x100000 + off] == 0, f"{nm} not cleared!"

    # Test [P12b]: Exact per-mode PixelClock
    for idx, hz, exp_pc in [(0, 165, 631897200), (1, 144, 551473920), (2, 120, 459561600), (3, 90, 344671200), (4, 60, 229780800)]:
        pc_b, _, mem_b, _ = sim(base + 0x2C895C, {"w2": idx, "sp": 0x8000}, {}, {base + 0x2C896C})
        assert pc_b == base + 0x2C896C and mem_b[0x8034] == (hz << 16) and mem_b[0x8038] == exp_pc

    # Test [P12c]: Seamless discrete switch
    pc_s1, _, mem_s1, calls_s1 = sim(
        base + 0x12A6B0,
        {"x19": 0x400000, "x21": 0x500000},
        {0x503AA4: 0, 0x400B1C: 2, 0x400008: 1, 0x50000C: 1},
        {base + 0x12A6C0, base + 0x12A6FC},
    )
    assert pc_s1 == base + 0x12A6C0 and mem_s1[0x500010 + 0x1B8] == (120 << 16)
    assert calls_s1 == [(base + 0x2C897C, 1, 120, 0x500010)]

    # Test [P12d]: DRR 120 <-> 60 Hz
    drr_mem = {0x600010 + 0x1B8: 120 << 16, 0x600EAC + 0x2AC: 60 << 16, 0x600EAC + 0x2AC + 8: 120 << 16}
    pc_d1, _, mem_d1, calls_d1 = sim(base + 0x2C8B20, {"w0": 1, "x1": 0x600000, "w2": 0}, drr_mem, {base + 0x133BE0})
    assert pc_d1 == base + 0x133BE0 and mem_d1[0x604180] == 1 and calls_d1 == [(base + 0x2C897C, 1, 60, 0x600010)]
    pc_d2, _, mem_d2, calls_d2 = sim(base + 0x2C8B20, {"w0": 1, "x1": 0x600000, "w2": 2}, drr_mem, {base + 0x133BE0})
    assert pc_d2 == base + 0x133BE0 and mem_d2[0x604180] == 0 and calls_d2 == [(base + 0x2C897C, 1, 120, 0x600010)]

    print("[PASS] ARM64 Functional Sim v102: DSIAVRSupported=1 (DRR ON!), LTM/CABL/AB=0, 5x PixelClock, Seamless FPS, DRR 120<->60 ALL VERIFIED!")


def main() -> None:
    assert (SRC_V100 / "qcdxkm8480.sys").is_file(), f"Missing baseline v100: {SRC_V100}"
    if DST_V102.exists():
        shutil.rmtree(DST_V102)
    shutil.copytree(SRC_V100, DST_V102)

    kmd_p = DST_V102 / "qcdxkm8480.sys"
    unsigned = strip_pe_signature(kmd_p)
    buf = bytearray(unsigned)
    pe = pefile.PE(data=bytes(buf), fast_load=False)
    assert pe.FILE_HEADER.NumberOfSections == 13
    lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0

    # Verify 0x2C86F0 stays DSIAVRSupported = 1 (0xB92372C8: str w8, [x22, #0x2370])!
    fo_avr = pe.get_offset_from_rva(0x2C86F0)
    assert struct.unpack_from("<I", buf, fo_avr)[0] == 0xB92372C8, "0x2C86F0 must stay DSIAVRSupported=1!"

    caves = build_caves()
    single_patches = [
        (0x2C8790, 0xB92706C8, 0xB92706DF, "P12a-2: LTMEnable=0"),
        (0x2C87B0, 0xA8C17BFD, enc_b(0x2C87B0, VA_CAVE_PANELCFG), "P12a-3: PanelCfg epilogue -> CABL/AB=0"),
        (0x2C8968, 0x528004C8, enc_b(0x2C8968, VA_CAVE_PIXCLK), "P12b: GetModeInfo -> exact PixelClock"),
        (0x2C8B04, 0x53107C21, enc_b(0x2C8B04, VA_CAVE_SETMODE), "P12c-1: SetMode -> sync DSIRefreshRate"),
        (0x12A6BC, 0x54000201, enc_b(0x12A6BC, VA_CAVE_SEAMLESS), "P12c-2: ds_commitDisplayLevel -> seamless FPS"),
    ]

    prot = parse_pe_protected_ranges(pe, bytes(buf))
    check_ranges = [(rva, rva + 4, lbl) for rva, _, _, lbl in single_patches] + [
        (rva, rva + len(blob), name) for name, (rva, blob) in caves.items()
    ]
    for r0, r1, lbl in check_ranges:
        for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
            for b0, b1, desc in prot[k]:
                assert not ranges_overlap(r0, r1, b0, b1), f"OVERLAP: {lbl} overlaps {k}:{desc}"
    print(f"[PASS] Zero-Overlap Guard: {len(check_ranges)} ranges x (DVRT/reloc/IAT) = 0 overlaps!")

    for name in ("CAVE_PANELCFG", "CAVE_PIXCLK", "CAVE_SETMODE", "CAVE_SEAMLESS", "CAVE_DRR_ACT"):
        rva, blob = caves[name]
        fo = pe.get_offset_from_rva(rva)
        assert bytes(buf[fo : fo + len(blob)]) == b"\x00" * len(blob)

    for rva, exp_w, new_w, lbl in single_patches:
        fo = pe.get_offset_from_rva(rva)
        cur_w = struct.unpack_from("<I", buf, fo)[0]
        assert cur_w == exp_w, f"FAIL-CLOSED {lbl} @ {rva:#x}: got {cur_w:#010x} exp {exp_w:#010x}"
        struct.pack_into("<I", buf, fo, new_w)
        print(f"  [PATCH] 0x{rva:06x}: {cur_w:08x} -> {new_w:08x} ({lbl})")

    for name, (rva, blob) in caves.items():
        fo = pe.get_offset_from_rva(rva)
        buf[fo : fo + len(blob)] = blob
        print(f"  [CAVE ] {name:14s} @ 0x{rva:06x} ({len(blob)} B)")

    # Bump VS_FIXEDFILEINFO 32.0.181.100 (0x00B50064) -> 32.0.181.102 (0x00B50066)
    vfi_off = bytes(buf).find(struct.pack("<I", 0xFEEF04BD))
    assert vfi_off != -1
    fms, fls, _, _ = struct.unpack_from("<IIII", buf, vfi_off + 8)
    assert fms == 0x00200000 and fls == 0x00B50064
    struct.pack_into("<I", buf, vfi_off + 8 + 4, 0x00B50066)
    struct.pack_into("<I", buf, vfi_off + 8 + 12, 0x00B50066)

    pe.close()
    sign_pe_with_np05j_ca(bytes(buf), kmd_p, "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.102 (OLED+DRR-Restored+VPU35)")

    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    v_v = pe_v.VS_FIXEDFILEINFO[0]
    assert (v_v.FileVersionMS, v_v.FileVersionLS) == (0x00200000, 0x00B50066)
    csum = pe_v.OPTIONAL_HEADER.CheckSum
    pe_v.close()

    verify_simulation_v102(kmd_p)

    # Bump qcdx8480.inf & rebuild CatalogVersion 2.0 qcdx8480.cat
    inf_p = DST_V102 / "qcdx8480.inf"
    txt, enc = read_inf_raw(inf_p)
    txt = bump_driver_ver(txt, "32.0.181.102", date_str="12/19/2026")
    assert "12/19/2026,32.0.181.102" in txt
    write_inf_raw(inf_p, txt, enc)
    hwids = extract_inf_hwids(txt)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V102.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    cat_p = DST_V102 / "qcdx8480.cat"
    build_signed_cat_v2(entries, hwids, str(cat_p), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(kmd_p)])

    # Sync into Stage5 qcdx8480 + bump qcdxext_crd8480 to 32.0.181.102
    for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat", "qcdxkmbase8480_ma_107.bin"):
        shutil.copy2(DST_V102 / fn, QCDX_DIR / fn)

    crd_inf = CRD_DIR / "qcdxext_crd8480.inf"
    ctxt, cenc = read_inf_raw(crd_inf)
    ctxt = bump_driver_ver(ctxt, "32.0.181.102", date_str="12/19/2026")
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
    print(f"\n[PASS] qcdxkm8480.sys v32.0.181.102 ({kmd_p.stat().st_size:,} B, CheckSum=0x{csum:08x})")
    print(f"       SYS SHA256={sha_sys}")
    print(f"       CAT SHA256={sha_cat}")


if __name__ == "__main__":
    main()
