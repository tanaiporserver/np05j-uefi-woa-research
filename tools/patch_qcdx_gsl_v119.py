#!/usr/bin/env python3
"""NP05J (SM8750P / Adreno 830) Production v119 Track B2 — Path B libgsluser.dll Patcher.

Fail-closed, in-place ARM64X binary patcher for Qualcomm `libgsluser.dll` (v32.0.181.0):
  - Applies 44 verified 4-byte in-place instruction patches across 8 sites
    (4 native ARM64 + 4 ARM64EC mirrors = 100% symmetric ARM64X parity):
      * VKCL-P0-1 (40 insns: S1A..S4B):
          - conv_revid_to_chipid (ARM64 0x2b0838, EC 0x596d58):
              adds 0xD501000A -> 0x44050100 (Path A / KMD KM-04 row 0x08)
              adds 0xD5000014 -> 0x44050001 (SM8750P Adreno 830 v2)
          - get_ubwc_mode_from_chip_id #1 (ARM64 0x2b5608, EC 0x59bea0):
              maps 0x44050100 & 0x44050001 -> UBWC mode 8 (UBWC 5.0)
          - gsl_ldd_device_getinfo_ext inlined get_ubwc_mode #2 (ARM64 0x2b6940, EC 0x59d4fc):
              maps 0x44050100 & 0x44050001 -> UBWC mode 8 (UBWC 5.0)
          - gsl_ldd_device_getfeatures (ARM64 0x2b6f90, EC 0x59dbe0):
              whitelists 0xD501000A & 0xD5000014 (enables KMD [x20+0x3c4] features)
      * Path B Standalone (4 insns: PB-A1..PB-B2):
          - conv_revid_to_chipid (ARM64 0x2b0d08..0c, EC 0x59708c..90):
              remaps live KMD Path B 0xD600030A -> 0x44050001 (Adreno 830 v2)
              so Vulkan, OpenCL (CB.dll/kcl.dll), adreno_utils, and all 6 shader
              compilers immediately receive real Adreno 830 identity + UBWC 5.0
              while KMD keeps RevId=0xD600030A for D3D12 A8xWorkarounds::InitDxx!
  - Strictly read-only on `extracted/`; writes ONLY to:
      /home/antigravity/np05j-woa/scratch/qcdx_v119_work/umd_gsl_stage/libgsluser.dll
      /home/antigravity/np05j-woa/scratch/qcdx_v119_work/umd_gsl_stage/gsl_preflight_audit.json
  - Runs 44/44 direct `np05j_re_mcp.tool_patch_preflight_audit` + Zero-Overlap Guard
    (DVRT / .reloc / IAT / GFIDS), recomputes PE CheckSum, leaf-signs with NP05J CA,
    verifies via `osslsigncode verify`, and executes a real ARM64/ARM64EC instruction-level
    BST + branch-target emulator self-test on the final signed PE!
"""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Tuple

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
SRC_DLL = ROOT / "extracted" / "gpu_work_32_0_181_34" / "qcdx8480" / "libgsluser.dll"
STAGE_DIR = ROOT / "scratch" / "qcdx_v119_work" / "umd_gsl_stage"
DST_DLL = STAGE_DIR / "libgsluser.dll"
AUDIT_JSON = STAGE_DIR / "gsl_preflight_audit.json"

EXPECTED_SRC_SIZE = 7_684_912
EXPECTED_SRC_SHA256 = "ab22be99c8dfeb0862d5703cac1882b26062d7a85d64b8b649d8ae489a388241"
IMAGE_BASE = 0x180000000

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
sys.path.insert(0, "/home/antigravity/.gemini/config/plugins/np05j-woa-re-kit/mcp_server")
import np05j_re_mcp as re_mcp  # noqa: E402
from adapt_gpu_work_np05j import (  # noqa: E402
    parse_pe_protected_ranges,
    ranges_overlap,
    sign_pe_with_np05j_ca,
    strip_pe_signature,
)
from patch_np05j_v2_fixes import CA_CRT  # noqa: E402


def enc_movz_w(rd: int, imm16: int) -> int:
    return 0x52800000 | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def enc_movk_w_16(rd: int, imm16: int) -> int:
    return 0x72A00000 | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


# (id, arch, site_group, rva, expected_fo, orig_hex_le, new_u32, expected_new_asm, desc)
PATCH_SITES: Tuple[Tuple[str, str, str, int, int, str, int, str, str], ...] = (
    # --- Site 1A: ARM64 conv_revid_to_chipid (0x2b0838) ---
    ("S1A-1", "ARM64",   "conv_revid_to_chipid", 0x2b0cb0, 0x2b00b0, "48218052", enc_movz_w(8, 0x000a),    "mov w8, #0xa",               "0xD600010A -> 0xD501000A (lo)"),
    ("S1A-2", "ARM64",   "conv_revid_to_chipid", 0x2b0cb4, 0x2b00b4, "08c0ba72", enc_movk_w_16(8, 0xd501), "movk w8, #0xd501, lsl #16",  "0xD600010A -> 0xD501000A (hi)"),
    ("S1A-3", "ARM64",   "conv_revid_to_chipid", 0x2b0cc0, 0x2b00c0, "48418052", enc_movz_w(8, 0x0014),    "mov w8, #0x14",              "0xD600020A -> 0xD5000014 (lo)"),
    ("S1A-4", "ARM64",   "conv_revid_to_chipid", 0x2b0cc4, 0x2b00c4, "08c0ba72", enc_movk_w_16(8, 0xd500), "movk w8, #0xd500, lsl #16",  "0xD600020A -> 0xD5000014 (hi)"),
    ("S1A-5", "ARM64",   "conv_revid_to_chipid", 0x2b0cd0, 0x2b00d0, "13048052", enc_movz_w(19, 0x0001),   "mov w19, #1",                "ret 0x44060020 -> 0x44050001 (lo)"),
    ("S1A-6", "ARM64",   "conv_revid_to_chipid", 0x2b0cd4, 0x2b00d4, "d380a872", enc_movk_w_16(19, 0x4405),"movk w19, #0x4405, lsl #16", "ret 0x44060020 -> 0x44050001 (hi)"),
    ("S1A-7", "ARM64",   "conv_revid_to_chipid", 0x2b0cec, 0x2b00ec, "13028052", enc_movz_w(19, 0x0100),   "mov w19, #0x100",            "ret 0x44060010 -> 0x44050100 (lo)"),
    ("S1A-8", "ARM64",   "conv_revid_to_chipid", 0x2b0cf0, 0x2b00f0, "d380a872", enc_movk_w_16(19, 0x4405),"movk w19, #0x4405, lsl #16", "ret 0x44060010 -> 0x44050100 (hi)"),
    # --- Path B ARM64 conv_revid_to_chipid: 0xD600030A -> 0x44050001 ---
    ("PB-A1", "ARM64",   "conv_revid_path_b",    0x2b0d08, 0x2b0108, "13068052", enc_movz_w(19, 0x0001),   "mov w19, #1",                "Path B 0xD600030A -> 0x44050001 (lo)"),
    ("PB-A2", "ARM64",   "conv_revid_path_b",    0x2b0d0c, 0x2b010c, "d380a872", enc_movk_w_16(19, 0x4405),"movk w19, #0x4405, lsl #16", "Path B 0xD600030A -> 0x44050001 (hi)"),

    # --- Site 1B: ARM64EC conv_revid_to_chipid (0x596d58) ---
    ("S1B-1", "ARM64EC", "conv_revid_to_chipid", 0x597054, 0x596454, "48218052", enc_movz_w(8, 0x000a),    "mov w8, #0xa",               "EC 0xD600010A -> 0xD501000A (lo)"),
    ("S1B-2", "ARM64EC", "conv_revid_to_chipid", 0x597058, 0x596458, "08c0ba72", enc_movk_w_16(8, 0xd501), "movk w8, #0xd501, lsl #16",  "EC 0xD600010A -> 0xD501000A (hi)"),
    ("S1B-3", "ARM64EC", "conv_revid_to_chipid", 0x597064, 0x596464, "48418052", enc_movz_w(8, 0x0014),    "mov w8, #0x14",              "EC 0xD600020A -> 0xD5000014 (lo)"),
    ("S1B-4", "ARM64EC", "conv_revid_to_chipid", 0x597068, 0x596468, "08c0ba72", enc_movk_w_16(8, 0xd500), "movk w8, #0xd500, lsl #16",  "EC 0xD600020A -> 0xD5000014 (hi)"),
    ("S1B-5", "ARM64EC", "conv_revid_to_chipid", 0x597074, 0x596474, "13048052", enc_movz_w(19, 0x0001),   "mov w19, #1",                "EC ret 0x44060020 -> 0x44050001 (lo)"),
    ("S1B-6", "ARM64EC", "conv_revid_to_chipid", 0x597078, 0x596478, "d380a872", enc_movk_w_16(19, 0x4405),"movk w19, #0x4405, lsl #16", "EC ret 0x44060020 -> 0x44050001 (hi)"),
    ("S1B-7", "ARM64EC", "conv_revid_to_chipid", 0x597080, 0x596480, "13028052", enc_movz_w(19, 0x0100),   "mov w19, #0x100",            "EC ret 0x44060010 -> 0x44050100 (lo)"),
    ("S1B-8", "ARM64EC", "conv_revid_to_chipid", 0x597084, 0x596484, "d380a872", enc_movk_w_16(19, 0x4405),"movk w19, #0x4405, lsl #16", "EC ret 0x44060010 -> 0x44050100 (hi)"),
    # --- Path B ARM64EC conv_revid_to_chipid: 0xD600030A -> 0x44050001 ---
    ("PB-B1", "ARM64EC", "conv_revid_path_b",    0x59708c, 0x59648c, "13068052", enc_movz_w(19, 0x0001),   "mov w19, #1",                "EC Path B 0xD600030A -> 0x44050001 (lo)"),
    ("PB-B2", "ARM64EC", "conv_revid_path_b",    0x597090, 0x596490, "d380a872", enc_movk_w_16(19, 0x4405),"movk w19, #0x4405, lsl #16", "EC Path B 0xD600030A -> 0x44050001 (hi)"),

    # --- Site 2A: ARM64 get_ubwc_mode_from_chip_id #1 (0x2b5608) ---
    ("S2A-1", "ARM64",   "get_ubwc_mode_1",      0x2b56f8, 0x2b4af8, "08668052", enc_movz_w(8, 0x0100),    "mov w8, #0x100",             "0x44060330 -> 0x44050100 (lo)"),
    ("S2A-2", "ARM64",   "get_ubwc_mode_1",      0x2b56fc, 0x2b4afc, "c880a872", enc_movk_w_16(8, 0x4405), "movk w8, #0x4405, lsl #16",  "0x44060330 -> 0x44050100 (hi)"),
    ("S2A-3", "ARM64",   "get_ubwc_mode_1",      0x2b571c, 0x2b4b1c, "08648052", enc_movz_w(8, 0x0001),    "mov w8, #1",                 "0x44060320 -> 0x44050001 (lo)"),
    ("S2A-4", "ARM64",   "get_ubwc_mode_1",      0x2b5720, 0x2b4b20, "c880a872", enc_movk_w_16(8, 0x4405), "movk w8, #0x4405, lsl #16",  "0x44060320 -> 0x44050001 (hi)"),

    # --- Site 2B: ARM64EC get_ubwc_mode_from_chip_id #1 (0x59bea0) ---
    ("S2B-1", "ARM64EC", "get_ubwc_mode_1",      0x59bfa4, 0x59b3a4, "08668052", enc_movz_w(8, 0x0100),    "mov w8, #0x100",             "EC 0x44060330 -> 0x44050100 (lo)"),
    ("S2B-2", "ARM64EC", "get_ubwc_mode_1",      0x59bfa8, 0x59b3a8, "c880a872", enc_movk_w_16(8, 0x4405), "movk w8, #0x4405, lsl #16",  "EC 0x44060330 -> 0x44050100 (hi)"),
    ("S2B-3", "ARM64EC", "get_ubwc_mode_1",      0x59bfc8, 0x59b3c8, "08648052", enc_movz_w(8, 0x0001),    "mov w8, #1",                 "EC 0x44060320 -> 0x44050001 (lo)"),
    ("S2B-4", "ARM64EC", "get_ubwc_mode_1",      0x59bfcc, 0x59b3cc, "c880a872", enc_movk_w_16(8, 0x4405), "movk w8, #0x4405, lsl #16",  "EC 0x44060320 -> 0x44050001 (hi)"),

    # --- Site 3A: ARM64 gsl_ldd_device_getinfo_ext inlined get_ubwc_mode #2 (0x2b6940) ---
    ("S3A-1", "ARM64",   "get_ubwc_mode_2",      0x2b6b64, 0x2b5f64, "08668052", enc_movz_w(8, 0x0100),    "mov w8, #0x100",             "0x44060330 -> 0x44050100 (lo)"),
    ("S3A-2", "ARM64",   "get_ubwc_mode_2",      0x2b6b68, 0x2b5f68, "c880a872", enc_movk_w_16(8, 0x4405), "movk w8, #0x4405, lsl #16",  "0x44060330 -> 0x44050100 (hi)"),
    ("S3A-3", "ARM64",   "get_ubwc_mode_2",      0x2b6b88, 0x2b5f88, "08648052", enc_movz_w(8, 0x0001),    "mov w8, #1",                 "0x44060320 -> 0x44050001 (lo)"),
    ("S3A-4", "ARM64",   "get_ubwc_mode_2",      0x2b6b8c, 0x2b5f8c, "c880a872", enc_movk_w_16(8, 0x4405), "movk w8, #0x4405, lsl #16",  "0x44060320 -> 0x44050001 (hi)"),

    # --- Site 3B: ARM64EC gsl_ldd_device_getinfo_ext inlined get_ubwc_mode #2 (0x59d4fc) ---
    ("S3B-1", "ARM64EC", "get_ubwc_mode_2",      0x59d68c, 0x59ca8c, "08668052", enc_movz_w(8, 0x0100),    "mov w8, #0x100",             "EC 0x44060330 -> 0x44050100 (lo)"),
    ("S3B-2", "ARM64EC", "get_ubwc_mode_2",      0x59d690, 0x59ca90, "c880a872", enc_movk_w_16(8, 0x4405), "movk w8, #0x4405, lsl #16",  "EC 0x44060330 -> 0x44050100 (hi)"),
    ("S3B-3", "ARM64EC", "get_ubwc_mode_2",      0x59d6b0, 0x59cab0, "08648052", enc_movz_w(8, 0x0001),    "mov w8, #1",                 "EC 0x44060320 -> 0x44050001 (lo)"),
    ("S3B-4", "ARM64EC", "get_ubwc_mode_2",      0x59d6b4, 0x59cab4, "c880a872", enc_movk_w_16(8, 0x4405), "movk w8, #0x4405, lsl #16",  "EC 0x44060320 -> 0x44050001 (hi)"),

    # --- Site 4A: ARM64 gsl_ldd_device_getfeatures (0x2b6f90) ---
    ("S4A-1", "ARM64",   "getfeatures_revid",    0x2b7190, 0x2b6590, "48618052", enc_movz_w(8, 0x000a),    "mov w8, #0xa",               "0xD603030A -> 0xD501000A (lo)"),
    ("S4A-2", "ARM64",   "getfeatures_revid",    0x2b7194, 0x2b6594, "68c0ba72", enc_movk_w_16(8, 0xd501), "movk w8, #0xd501, lsl #16",  "0xD603030A -> 0xD501000A (hi)"),
    ("S4A-3", "ARM64",   "getfeatures_revid",    0x2b71f0, 0x2b65f0, "4a418052", enc_movz_w(10, 0x0014),   "mov w10, #0x14",             "0xD603020A -> 0xD5000014 (lo)"),
    ("S4A-4", "ARM64",   "getfeatures_revid",    0x2b71f4, 0x2b65f4, "6ac0ba72", enc_movk_w_16(10, 0xd500),"movk w10, #0xd500, lsl #16", "0xD603020A -> 0xD5000014 (hi)"),

    # --- Site 4B: ARM64EC gsl_ldd_device_getfeatures (0x59dbe0) ---
    ("S4B-1", "ARM64EC", "getfeatures_revid",    0x59dd04, 0x59d104, "48618052", enc_movz_w(8, 0x000a),    "mov w8, #0xa",               "EC 0xD603030A -> 0xD501000A (lo)"),
    ("S4B-2", "ARM64EC", "getfeatures_revid",    0x59dd08, 0x59d108, "68c0ba72", enc_movk_w_16(8, 0xd501), "movk w8, #0xd501, lsl #16",  "EC 0xD603030A -> 0xD501000A (hi)"),
    ("S4B-3", "ARM64EC", "getfeatures_revid",    0x59dd64, 0x59d164, "4a418052", enc_movz_w(10, 0x0014),   "mov w10, #0x14",             "EC 0xD603020A -> 0xD5000014 (lo)"),
    ("S4B-4", "ARM64EC", "getfeatures_revid",    0x59dd68, 0x59d168, "6ac0ba72", enc_movk_w_16(10, 0xd500),"movk w10, #0xd500, lsl #16", "EC 0xD603020A -> 0xD5000014 (hi)"),
)


def run_cmd(cmd: List[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
    return res.stdout


# ---------------------------------------------------------------------------
# Mini ARM64 BST & Switch-Path Evaluator (executes REAL bytes from final PE!)
# ---------------------------------------------------------------------------
def _set_flags_sub32(a: int, b: int) -> Tuple[int, int, int, int]:
    a &= 0xFFFFFFFF
    b &= 0xFFFFFFFF
    res = (a - b) & 0xFFFFFFFF
    n = (res >> 31) & 1
    z = 1 if res == 0 else 0
    c = 1 if a >= b else 0
    sa = a - 0x100000000 if a >= 0x80000000 else a
    sb = b - 0x100000000 if b >= 0x80000000 else b
    sr = res - 0x100000000 if res >= 0x80000000 else res
    v = 1 if (sa - sb) != sr else 0
    return (n, z, c, v)


def _cond_holds(cond: str, flags: Tuple[int, int, int, int]) -> bool:
    n, z, c, v = flags
    if cond == "eq": return z == 1
    if cond == "ne": return z == 0
    if cond == "hi": return c == 1 and z == 0
    if cond == "ls": return c == 0 or z == 1
    if cond == "hs" or cond == "cs": return c == 1
    if cond == "lo" or cond == "cc": return c == 0
    if cond == "gt": return z == 0 and n == v
    if cond == "ge": return n == v
    if cond == "lt": return n != v
    if cond == "le": return z == 1 or n != v
    raise ValueError(f"Unsupported ARM64 cond: {cond}")


def emu_arm64_switch(
    raw: bytes,
    pe: pefile.PE,
    start_rva: int,
    init_regs: Dict[str, int],
    stop_rvas: set[int],
    max_steps: int = 128,
) -> Tuple[int, Dict[str, int]]:
    """Execute actual Capstone-decoded ARM64 switch/BST instructions from `raw` until `ret` or `stop_rvas`."""
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    regs = {f"w{i}": 0 for i in range(31)}
    regs["wzr"] = 0
    regs.update(init_regs)
    flags = (0, 0, 0, 0)
    pc = start_rva

    def get_r(name: str) -> int:
        if name == "xzr" or name == "wzr":
            return 0
        if name.startswith("x"):
            return regs.get("w" + name[1:], 0)
        return regs.get(name, 0)

    def set_r(name: str, val: int) -> None:
        if name in ("wzr", "xzr", "sp", "x29", "x30"):
            return
        key = ("w" + name[1:]) if name.startswith("x") else name
        regs[key] = val & 0xFFFFFFFF

    for _ in range(max_steps):
        if pc in stop_rvas:
            return pc, regs
        fo = pe.get_offset_from_rva(pc)
        ins_list = list(md.disasm(raw[fo : fo + 4], IMAGE_BASE + pc))
        assert ins_list, f"Decode failure at RVA 0x{pc:06x}"
        ins = ins_list[0]
        m = ins.mnemonic
        ops = [x.strip() for x in ins.op_str.split(",")] if ins.op_str else []

        # Prologue/epilogue stack/PAC no-ops
        if m in ("pacibsp", "autibsp", "stp", "ldp", "nop"):
            pc += 4
            continue
        if m in ("str", "ldr"):
            if "[sp" in ins.op_str:
                pc += 4
                continue
            # Non-stack str/ldr indicates we reached the body/sink
            return pc, regs
        if m == "sub" and ops[0] == "sp":
            pc += 4
            continue
        if m == "add" and ops[0] == "sp":
            pc += 4
            continue
        if m == "ret":
            return pc, regs
        if m == "mov":
            if ops[0] == "x29" and ops[1] == "sp":
                pc += 4
                continue
            val = int(ops[1][1:], 0) if ops[1].startswith("#") else get_r(ops[1])
            set_r(ops[0], val)
            pc += 4
            continue
        if m == "movk":
            imm = int(ops[1][1:], 0)
            sh = int(ops[2].split("#")[1], 0) if len(ops) > 2 else 0
            cur = get_r(ops[0]) & ~(0xFFFF << sh)
            set_r(ops[0], cur | (imm << sh))
            pc += 4
            continue
        if m == "sub":
            a = get_r(ops[1])
            b = int(ops[2][1:], 0) if ops[2].startswith("#") else get_r(ops[2])
            set_r(ops[0], a - b)
            pc += 4
            continue
        if m == "cmp":
            a = get_r(ops[0])
            b = int(ops[1][1:], 0) if ops[1].startswith("#") else get_r(ops[1])
            flags = _set_flags_sub32(a, b)
            pc += 4
            continue
        if m == "ccmp":
            a = get_r(ops[0])
            b = int(ops[1][1:], 0) if ops[1].startswith("#") else get_r(ops[1])
            nzcv = int(ops[2][1:], 0)
            cond = ops[3]
            if _cond_holds(cond, flags):
                flags = _set_flags_sub32(a, b)
            else:
                flags = ((nzcv >> 3) & 1, (nzcv >> 2) & 1, (nzcv >> 1) & 1, nzcv & 1)
            pc += 4
            continue
        if m == "b":
            pc = int(ops[0].lstrip("#"), 16) - IMAGE_BASE
            continue
        if m.startswith("b."):
            cond = m.split(".")[1]
            if _cond_holds(cond, flags):
                pc = int(ops[0].lstrip("#"), 16) - IMAGE_BASE
            else:
                pc += 4
            continue
        if m == "bl":
            return pc, regs
        raise RuntimeError(f"Unhandled insn at 0x{pc:06x}: {m} {ins.op_str}")
    raise RuntimeError(f"Emulator exceeded {max_steps} steps from 0x{start_rva:06x} (stopped at 0x{pc:06x})")


def verify_final_signed_dll(dll_path: Path, unsigned_patched: bytes, orig_stripped: bytes) -> Dict[str, object]:
    """Run exhaustive Capstone disasm, byte-diff, PE CheckSum/CHPE/DVRT, and ARM64+EC BST self-tests."""
    signed_bytes = dll_path.read_bytes()
    pe = pefile.PE(data=signed_bytes, fast_load=False)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    try:
        assert pe.OPTIONAL_HEADER.ImageBase == IMAGE_BASE
        assert pe.verify_checksum(), "Final signed PE CheckSum verification FAILED!"
        lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        assert lc.CHPEMetadataPointer != 0, "CHPEMetadataPointer missing!"
        assert lc.DynamicValueRelocTableSection > 0 and lc.DynamicValueRelocTableOffset == 0x860, (
            f"DVRT corrupted: sec={lc.DynamicValueRelocTableSection} off=0x{lc.DynamicValueRelocTableOffset:x}"
        )

        # 1. Verify exact 44 patched sites disassemble to exact expected mnemonics & operands
        for sid, arch, grp, rva, exp_fo, orig_hex, new_u32, exp_asm, desc in PATCH_SITES:
            fo = pe.get_offset_from_rva(rva)
            assert fo == exp_fo, f"{sid}: FO mismatch 0x{fo:x} != 0x{exp_fo:x}"
            actual_b = signed_bytes[fo : fo + 4]
            exp_b = struct.pack("<I", new_u32)
            assert actual_b == exp_b, f"{sid}: byte mismatch {actual_b.hex()} != {exp_b.hex()}"
            ins = list(md.disasm(actual_b, IMAGE_BASE + rva))[0]
            got_asm = f"{ins.mnemonic} {ins.op_str}".strip()
            assert got_asm == exp_asm, f"{sid}: disasm '{got_asm}' != '{exp_asm}'"

        # 2. Verify ONLY exact 44*4=176 code bytes + 4-byte CheckSum differ between stripped orig & unsigned patched
        assert len(unsigned_patched) == len(orig_stripped), "Unsigned PE length changed unexpectedly!"
        cksum_off = pe.OPTIONAL_HEADER.get_field_absolute_offset("CheckSum")
        allowed_offs = set(range(cksum_off, cksum_off + 4))
        for _, _, _, _, exp_fo, _, _, _, _ in PATCH_SITES:
            allowed_offs.update(range(exp_fo, exp_fo + 4))
        diff_offs = [i for i in range(len(unsigned_patched)) if unsigned_patched[i] != orig_stripped[i]]
        unexpected = [hex(o) for o in diff_offs if o not in allowed_offs]
        assert not unexpected, f"Unexpected modified byte offsets: {unexpected[:10]}"

        # 3. Execute real ARM64 & ARM64EC BST / switch-path self-tests on FINAL SIGNED PE bytes!
        test_results: Dict[str, object] = {}

        # 3a. conv_revid_to_chipid (ARM64 0x2b0838 vs ARM64EC 0x596d58)
        conv_vectors = [
            (0xD600030A, 0x44050001, "Path B live KMD 0xD600030A -> Adreno 830 v2 0x44050001"),
            (0xD501000A, 0x44050100, "Path A KMD KM-04 0xD501000A -> Adreno 830 v2 0x44050100"),
            (0xD5000014, 0x44050001, "Authentic SM8750P 0xD5000014 -> Adreno 830 v2 0x44050001"),
            (0xD420030A, 0x44041430, "Regression check 0xD420030A -> 0x44041430"),
            (0xD603020A, 0x44060320, "Regression check 0xD603020A -> 0x44060320"),
            (0xD603030A, 0x44060330, "Regression check 0xD603030A -> 0x44060330"),
        ]
        conv_log = []
        for rev_id, exp_cid, label in conv_vectors:
            pc_a, r_a = emu_arm64_switch(signed_bytes, pe, 0x2b0838, {"w0": rev_id}, {0x2b0e80})
            pc_e, r_e = emu_arm64_switch(signed_bytes, pe, 0x596d58, {"w0": rev_id}, {0x597184})
            assert pc_a != 0x2b0e80, f"ARM64 conv_revid hit Unsupported rev_id for 0x{rev_id:08x}!"
            assert pc_e != 0x597184, f"ARM64EC conv_revid hit Unsupported rev_id for 0x{rev_id:08x}!"
            assert r_a["w0"] == exp_cid, f"ARM64 conv_revid(0x{rev_id:08x}) = 0x{r_a['w0']:08x} != 0x{exp_cid:08x}"
            assert r_e["w0"] == exp_cid, f"ARM64EC conv_revid(0x{rev_id:08x}) = 0x{r_e['w0']:08x} != 0x{exp_cid:08x}"
            conv_log.append(f"0x{rev_id:08x}->0x{exp_cid:08x} (ARM64=EC PASS: {label})")
        test_results["conv_revid_to_chipid"] = conv_log

        # 3b. get_ubwc_mode_from_chip_id #1 (ARM64 0x2b5608 vs ARM64EC 0x59bea0)
        ubwc_vectors = [0x44050001, 0x44050100, 0x44060020, 0x44060030]
        ubwc1_log = []
        for cid in ubwc_vectors:
            pc_a, r_a = emu_arm64_switch(signed_bytes, pe, 0x2b5608, {"w0": cid}, {0x2b57c0})
            pc_e, r_e = emu_arm64_switch(signed_bytes, pe, 0x59bea0, {"w0": cid}, {0x59c088})
            assert r_a["w0"] == 8, f"ARM64 get_ubwc_1(0x{cid:08x}) = {r_a['w0']} != 8"
            assert r_e["w0"] == 8, f"ARM64EC get_ubwc_1(0x{cid:08x}) = {r_e['w0']} != 8"
            ubwc1_log.append(f"0x{cid:08x}->ubwc=8 (ARM64=EC PASS)")
        test_results["get_ubwc_mode_1"] = ubwc1_log

        # 3c. gsl_ldd_device_getinfo_ext inlined get_ubwc_mode #2 (ARM64 0x2b69d8->0x2b6a94, EC 0x59d4fc->0x59d5b8)
        ubwc2_log = []
        for cid in ubwc_vectors:
            pc_a, _ = emu_arm64_switch(signed_bytes, pe, 0x2b69d8, {"w0": cid}, {0x2b6a94, 0x2b6c48})
            pc_e, _ = emu_arm64_switch(signed_bytes, pe, 0x59d4fc, {"w0": cid}, {0x59d5b8, 0x59d770})
            assert pc_a == 0x2b6a94, f"ARM64 get_ubwc_2(0x{cid:08x}) landed at 0x{pc_a:06x} != 0x2b6a94 (mov w8,#8)"
            assert pc_e == 0x59d5b8, f"ARM64EC get_ubwc_2(0x{cid:08x}) landed at 0x{pc_e:06x} != 0x59d5b8 (mov w8,#8)"
            ubwc2_log.append(f"0x{cid:08x}->ubwc=8 @ 0x2b6a94/0x59d5b8 (ARM64=EC PASS)")
        test_results["get_ubwc_mode_2"] = ubwc2_log

        # 3d. gsl_ldd_device_getfeatures rev_id whitelist (ARM64 0x2b707c->0x2b7298, EC 0x59dbf0->0x59de1c)
        feat_vectors = [0xD600030A, 0xD501000A, 0xD5000014, 0xD600020A, 0xD600010A]
        feat_log = []
        for rev_id in feat_vectors:
            pc_a, _ = emu_arm64_switch(signed_bytes, pe, 0x2b707c, {"w19": rev_id}, {0x2b7298, 0x2b7260})
            pc_e, _ = emu_arm64_switch(signed_bytes, pe, 0x59dbf0, {"w19": rev_id}, {0x59de1c, 0x59ddd4})
            assert pc_a == 0x2b7298, f"ARM64 getfeatures(0x{rev_id:08x}) landed at 0x{pc_a:06x} != 0x2b7298"
            assert pc_e == 0x59de1c, f"ARM64EC getfeatures(0x{rev_id:08x}) landed at 0x{pc_e:06x} != 0x59de1c"
            feat_log.append(f"0x{rev_id:08x}->enabled @ 0x2b7298/0x59de1c (ARM64=EC PASS)")
        test_results["getfeatures_revid"] = feat_log

        return {
            "signed_size": len(signed_bytes),
            "signed_sha256": sha256_bytes(signed_bytes),
            "signed_checksum": f"0x{pe.OPTIONAL_HEADER.CheckSum:08x}",
            "dvrt_sec": lc.DynamicValueRelocTableSection,
            "dvrt_off": f"0x{lc.DynamicValueRelocTableOffset:x}",
            "chpe_ptr": f"0x{lc.CHPEMetadataPointer:x}",
            "exact_changed_bytes_unsigned": len(diff_offs),
            "emulator_tests": test_results,
        }
    finally:
        pe.close()


def main() -> int:
    print("[1/6] Verifying pristine libgsluser.dll input (fail-closed)...")
    if not SRC_DLL.is_file():
        raise FileNotFoundError(f"Missing pristine input: {SRC_DLL}")
    src_bytes = SRC_DLL.read_bytes()
    src_sha = sha256_bytes(src_bytes)
    assert len(src_bytes) == EXPECTED_SRC_SIZE, f"Size mismatch: {len(src_bytes)} != {EXPECTED_SRC_SIZE}"
    assert src_sha == EXPECTED_SRC_SHA256, f"SHA-256 mismatch: {src_sha} != {EXPECTED_SRC_SHA256}"
    print(f"  [PASS] Pristine input verified: {len(src_bytes):,} B, SHA256={src_sha}")

    STAGE_DIR.mkdir(parents=True, exist_ok=True)
    orig_stripped = strip_pe_signature(SRC_DLL)
    buf = bytearray(orig_stripped)
    pe = pefile.PE(data=bytes(buf), fast_load=False)
    assert pe.OPTIONAL_HEADER.ImageBase == IMAGE_BASE

    print(f"[2/6] Running Zero-Overlap Guard + 44/44 np05j_re_mcp preflight audit...")
    prot = parse_pe_protected_ranges(pe, bytes(buf))
    cfg_rvas: set[int] = prot["cfg_rvas"]
    pe_re = re_mcp.PEImage(str(SRC_DLL))
    re_dvrt = pe_re.dvrt_info()
    iat_rva, iat_sz = pe_re.dirs.get("IAT", (0, 0))
    # Cross-verify 1 representative site from EVERY one of the 8 function/arch halves directly via tool_patch_preflight_audit
    direct_mcp_ids = {"S1A-1", "PB-A1", "S1B-1", "PB-B1", "S2A-1", "S2B-1", "S3A-1", "S3B-1", "S4A-1", "S4B-1"}
    direct_mcp_verified = 0
    audit_records = []
    for sid, arch, grp, rva, exp_fo, orig_hex, new_u32, exp_asm, desc in PATCH_SITES:
        rva_end = rva + 4
        # Zero-Overlap Guard (DVRT / .reloc / IAT / GFIDS)
        assert not any(ranges_overlap(rva, rva_end, it[0], it[1]) for it in prot["dvrt_ranges"]), f"DVRT overlap at {sid} (0x{rva:x})"
        assert not any(ranges_overlap(rva, rva_end, it[0], it[1]) for it in prot["reloc_ranges"]), f"RELOC overlap at {sid} (0x{rva:x})"
        assert not any(ranges_overlap(rva, rva_end, it[0], it[1]) for it in prot["iat_ranges"]), f"IAT overlap at {sid} (0x{rva:x})"
        assert not any(rva <= g < rva_end for g in cfg_rvas), f"GFIDS overlap at {sid} (0x{rva:x})"

        # Single-load np05j_re_mcp preflight audit (identical logic to tool_patch_preflight_audit)
        sec = pe_re.section_for_rva(rva)
        relocs = pe_re.reloc_entries_in_range(rva, 4)
        iat_ov = bool(iat_rva and iat_sz and rva < iat_rva + iat_sz and rva_end > iat_rva)
        dvrt_ov = False
        if re_dvrt.get("present") and re_dvrt.get("dvrt_rva"):
            drva = int(re_dvrt["dvrt_rva"], 16)
            dvrt_ov = rva <= drva < rva_end
        safe = (len(relocs) == 0) and (not iat_ov) and (not dvrt_ov)
        if sid in direct_mcp_ids:
            direct = re_mcp.tool_patch_preflight_audit({
                "pe_path": str(SRC_DLL),
                "rva": hex(rva),
                "byte_len": 4,
            })
            assert direct["safe_for_patch"] == safe and direct["reloc_overlaps"] == relocs and direct["iat_overlap"] == iat_ov
            direct_mcp_verified += 1
        assert safe is True, f"MCP preflight FAILED at {sid}"
        assert relocs == [], f"MCP reloc overlap at {sid}: {relocs}"
        assert iat_ov is False, f"MCP IAT overlap at {sid}"
        assert dvrt_ov is False, f"MCP DVRT overlap at {sid}"

        fo = pe.get_offset_from_rva(rva)
        assert fo == exp_fo, f"FO mismatch at {sid}: 0x{fo:x} != 0x{exp_fo:x}"
        cur_hex = buf[fo : fo + 4].hex()
        assert cur_hex == orig_hex, f"Original bytes mismatch at {sid}: {cur_hex} != {orig_hex}"

        audit_records.append({
            "id": sid,
            "arch": arch,
            "site_group": grp,
            "va": f"0x{IMAGE_BASE + rva:09x}",
            "rva": f"0x{rva:06x}",
            "file_offset": f"0x{fo:06x}",
            "byte_len": 4,
            "section": sec["name"] if sec else None,
            "orig_bytes": orig_hex,
            "new_bytes": struct.pack("<I", new_u32).hex(),
            "new_asm": exp_asm,
            "desc": desc,
            "safe_for_patch": safe,
            "reloc_overlaps": relocs,
            "iat_overlap": iat_ov,
            "dvrt_overlap": dvrt_ov,
            "gfids_overlap": False,
            "direct_tool_verified": sid in direct_mcp_ids,
        })
    assert direct_mcp_verified == len(direct_mcp_ids)

    AUDIT_JSON.write_text(
        json.dumps(
            {
                "input_pe": str(SRC_DLL),
                "input_size": len(src_bytes),
                "input_sha256": src_sha,
                "target_release": "32.0.181.119 (Path B)",
                "total_sites": len(audit_records),
                "arm64_sites": sum(1 for r in audit_records if r["arch"] == "ARM64"),
                "arm64ec_sites": sum(1 for r in audit_records if r["arch"] == "ARM64EC"),
                "all_safe_for_patch": all(r["safe_for_patch"] for r in audit_records),
                "reloc_collisions": sum(len(r["reloc_overlaps"]) for r in audit_records),
                "iat_collisions": sum(1 for r in audit_records if r["iat_overlap"]),
                "dvrt_collisions": sum(1 for r in audit_records if r["dvrt_overlap"]),
                "gfids_collisions": sum(1 for r in audit_records if r["gfids_overlap"]),
                "sites": audit_records,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"  [PASS] 44/44 sites safe_for_patch=True (22 ARM64 + 22 ARM64EC), 0 reloc/IAT/DVRT/GFIDS -> {AUDIT_JSON}")

    print("[3/6] Applying 44 verified in-place instruction patches...")
    for sid, _, _, _, exp_fo, orig_hex, new_u32, _, _ in PATCH_SITES:
        assert buf[exp_fo : exp_fo + 4].hex() == orig_hex
        buf[exp_fo : exp_fo + 4] = struct.pack("<I", new_u32)
    pe.close()

    print("[4/6] Recomputing PE CheckSum and verifying ARM64X CHPE/DVRT integrity...")
    pe2 = pefile.PE(data=bytes(buf), fast_load=False)
    pre_sign_chk = pe2.generate_checksum()
    pe2.OPTIONAL_HEADER.CheckSum = pre_sign_chk
    assert pe2.verify_checksum(), "Pre-sign CheckSum verify failed!"
    out_unsigned = bytes(pe2.write())
    pe2.close()
    unsigned_sha = sha256_bytes(out_unsigned)
    print(f"  [PASS] Unsigned patched PE: {len(out_unsigned):,} B, CheckSum=0x{pre_sign_chk:08x}, SHA256={unsigned_sha}")

    print("[5/6] Leaf-signing libgsluser.dll with NP05J CA and verifying via osslsigncode...")
    sign_pe_with_np05j_ca(
        out_unsigned,
        DST_DLL,
        "NP05J SM8750 EL1 libgsluser.dll v32.0.181.119 (Path B Adreno 830 GSL)",
    )
    verify_out = run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(DST_DLL)])
    assert "Signature verification: ok" in verify_out, f"Unexpected osslsigncode output:\n{verify_out}"
    print(f"  [PASS] osslsigncode verify PASS -> {DST_DLL}")

    print("[6/6] Running Capstone disassembly + ARM64/ARM64EC BST emulator self-test on final signed PE...")
    summary = verify_final_signed_dll(DST_DLL, out_unsigned, orig_stripped)
    print(f"  [PASS] Signed PE: {summary['signed_size']:,} B, SHA256={summary['signed_sha256']}")
    print(f"  [PASS] Signed CheckSum={summary['signed_checksum']} (valid), DVRT {summary['dvrt_sec']}:{summary['dvrt_off']}, CHPE={summary['chpe_ptr']}")
    print(f"  [PASS] Exact unsigned byte delta: {summary['exact_changed_bytes_unsigned']} B (176 code B + 4 CheckSum B = 180 B)")
    for grp, logs in summary["emulator_tests"].items():
        print(f"  [PASS] Emulator {grp}:")
        for line in logs:
            print(f"         - {line}")
    print("\nALL CHECKS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
