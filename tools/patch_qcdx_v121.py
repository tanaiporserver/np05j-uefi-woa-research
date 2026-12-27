#!/usr/bin/env python3
"""
patch_qcdx_v121.py — Fail-Closed Production Path B + USB-C DP 1.4 Alt-Mode +
INTERNAL DISPLAY0 Dual-DSI MDSS Optimization Builder for NP05J SM8750P
(qcdx8480 v32.0.181.121 + qcdxext_crd8480 v32.0.181.121).

Preserves 100% of verified v32.0.181.120 (Path B KMD + VPU35 v119 + OLED/DRR +
StandbyGuard GSIV 0x73 + PreventPowerCollapse=1 / [P8a..i] + ULPS disabled +
3nm DP PHY v2 [72/72 regs] + DPTX0 clk 0x8200 + HPD OUT 0x91 + DP-V120-1/2/3 +
VM-P0-1 + KM-02 + KM-03 + KM-10 + ENGS 2,979B untouched + 59/65 unchanged files)
and applies ONLY the 3 verified INTERNAL DISPLAY0 (dispId=1) MDSS optimizations:

  1. [DISP-P0-1] Authentic SM8750P PMCL in qcdxext_crd8480/qcdxkmext8480_CRD.bin:
       - Preserves stripped 2-section 0x80807070 container (ENGS 2,979 B bit-identical + PMCL AeoB).
       - Updates PRIMDISPLAY_POWER_STATES -> INTERNAL1_CORE_CLOCK_CONTROL from 13 SC8480XP OPPs
         (717/660[def]/600/532/417/337/205/156/150/100/85.71/19.2/0 MHz) to exact 10 SM8750P
         dispcc-sun.c OPPs (575[max@NOMINAL_L1]/532[def]/417/337/207/156/100/85.71/19.2/0 MHz;
         default index = 1 -> 532 MHz; fothk 0x2c8bd0 floor 10-3 = P7 = 85.71 MHz).
       - Updates PRIMDISPLAY_POWER_STATES -> INTERNAL1_EBI_BANDWIDTH from 82 SC8480XP states
         (38.221 GB/s..0.400 GB/s..0, default P67 = 2.0 GB/s) to authentic 63 SM8750P dtbo_33 states
         (28.500 GB/s [max-bw-high]..2.500 GB/s [default P50 = min-core-ib]..0.800 GB/s [min-dram-ib]..0;
         fothk 0x2c8bd0 floor 63-2 = P61 = 0.800 GB/s).
       - All other 7 PMCL COMPONENTs (SECDISPLAY, EX1..EX6) and ENGS remain 100% bit-identical.
  2. [DISP-P0-2] Exact VTotal=1576 TEAR-CHECK SYNC_HEIGHT + 144 Hz Precision + AutoRefresh Clear:
       - VA 0x1402C858C (FOff 0x2C6B8C): mov w9, #0x611 (1553) -> mov w9, #0x628 (1576 = HX8874 VTotal).
       - VA 0x1402C89D8 (FOff 0x2C6FD8): mov w22, #0x54 (84)   -> mov w22, #0x55 (85) for 144 Hz.
         Fixes +1.26%..+2.21% high TEAR-CHECK clock drift across all 5 rates:
           60 Hz -> 60.01 Hz (+0.02%), 90 Hz -> 90.24 Hz (+0.27%), 120 Hz -> 120.62 Hz (+0.52%),
           144 Hz -> 143.33 Hz (-0.47%), 165 Hz -> 164.63 Hz (-0.22%).
       - VA 0x1402C8A38 (FOff 0x2C7038): tbnz w9, #0x1f, #0x1402c8ae4 -> b #0x1402c7f70
         (32-byte cave in verified 152 B all-zero reclaimed .text slack 0x1402C7F64..0x1402C7FFC,
         leaving the 128 B CTA-861 HDR10 EDID Extension Block 0x1402C8E80..0x1402C8EFF untouched):
         defensively clears AutoRefresh bit 31 on INTF_1 (+0x362b4) and INTF_2 (+0x372b4)
         via `tbz #31` fast-path + `and w9, w9, #0x7fffffff` + `str`, then proceeds with FPS switch.
  3. [DISP-P2-2] Fail-Closed VBIF_NRT Guard (absent on SM8750P: qcom,sde-num-nrt-paths=0):
       - VA 0x140181E20..0x140181E28 (FOff 0x180420..0x180428):
         adrp x10, #0x140597000; ldr x9, [x10, #0xa88] -> mov w0, #0; ret
         (leaf function, 0 reloc/DVRT/IAT/GFIDS collisions; sole caller 0x1401833a0 ignores w0).

Outputs:
  - Complete signed 65-file package: /home/antigravity/np05j-woa/out/qcdx8480_prod_v121/
  - Diffs / SHA256SUMS.txt / audit JSON (outside catalog tree):
      /home/antigravity/np05j-woa/scratch/qcdx_v121_work/

NEVER modifies out/qcdx8480_prod_v119/, out/qcdx8480_prod_v120/, extracted/, DSDT.asl,
qcpep8750/, UEFI images, or legacy patch scripts.
"""
from __future__ import annotations

import copy
import difflib
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
SRC_V78_SYS = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v78" / "qcdxkm8480.sys"
SRC_V120_DIR = ROOT / "out" / "qcdx8480_prod_v120"
XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat"
WORK_DIR = ROOT / "scratch" / "qcdx_v121_work"
BUILD_DIR = WORK_DIR / "xlat_build"
OUT_DIR = ROOT / "out" / "qcdx8480_prod_v121"
OUT_CRD_DIR = OUT_DIR / "qcdxext_crd8480"
OUT_SYS = OUT_DIR / "qcdxkm8480.sys"
OUT_CRD_BIN = OUT_CRD_DIR / "qcdxkmext8480_CRD.bin"
AUDIT_JSON = WORK_DIR / "v121_preflight_audit.json"
SHA256SUMS_PATH = WORK_DIR / "SHA256SUMS.txt"
INF_DIFF_PATH = WORK_DIR / "qcdx8480_inf_v120_to_v121.diff"
CRD_INF_DIFF_PATH = WORK_DIR / "qcdxext_crd8480_inf_v120_to_v121.diff"
CRD_PMCL_DIFF_PATH = WORK_DIR / "crd_pmcl_v120_to_v121.diff"

CERT_DIR = ROOT / "out" / "testsign_certs"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
sys.path.insert(0, "/home/antigravity/.gemini/config/plugins/np05j-woa-re-kit/mcp_server")
import np05j_re_mcp as re_mcp  # noqa: E402
from adapt_gpu_work_np05j import (  # noqa: E402
    enc_b,
    parse_pe_protected_ranges,
    ranges_overlap,
    sign_pe_with_np05j_ca,
    strip_pe_signature,
)
from build_cat_v2 import build_signed_cat_v2, flat_sha1, flat_sha256  # noqa: E402
from patch_np05j_v2_fixes import (  # noqa: E402
    extract_inf_hwids,
    read_inf_raw,
    run_cmd,
    write_inf_raw,
)
from patch_qcdx_v100 import (  # noqa: E402
    ARM64_BLR_X15,
    ARM64_NOP,
    DEAD_FOTHK_EXPECTED,
    IMAGE_BASE,
    P9Z_OLD_EXPECTED,
    PACIBSP,
    RVA_XLAT_BASE,
    VA_CRT_SLOT,
    VA_DEAD_FOTHK_STUB,
    VA_ORIG_READ,
    VA_ORIG_WRITE,
    VA_P9Z_CAVE,
    VA_P9Z_OLD_BASE,
    VA_P9Z_SLACK_END,
    VA_TRY_READ,
    VA_TRY_WRITE,
    VA_VCM_MAP_CALL,
    VA_VCM_UNMAP_CALL,
    VA_XLAT_BASE,
    VER_LS_OLD,
    VER_MS_EXPECTED,
    XLAT_MAGIC_V2,
    XLAT_VERSION_V2,
    append_xlat_section_option_a,
    bump_pe_version,
    enc_bl,
)
from patch_qcdx_v101 import (  # noqa: E402
    VA_CAVE_PANELCFG,
    VA_CAVE_PIXCLK,
    VA_CAVE_SEAMLESS,
    VA_CAVE_SETMODE,
    build_caves,
)
from patch_qcdx_v102 import verify_simulation_v102  # noqa: E402
from patch_qcdx_v111 import (  # noqa: E402
    ORIG_DISP_INTR_BL,
    VA_DISP_INTR_CALL,
    XLAT_MAX_SIZE_O2,
    verify_standby_guard_disasm,
)
from patch_qcdx_v118 import (  # noqa: E402
    DP3NM_GFIDS_WHITELIST,
    DP3NM_HAL_HOOKS,
    DP_XLAT_MAGIC,
    NEW_ACPI_HPD_IN_MASK,
    NEW_ACPI_HPD_OUT_CMP,
    NEW_ACPI_HPD_OUT_MASK,
    NEW_ACPI_HPD_OUT_SUB,
    NEW_DPTX0_LINK_DPIN_CLK,
    ORIG_ACPI_HPD_IN_MASK,
    ORIG_ACPI_HPD_OUT_CMP,
    ORIG_ACPI_HPD_OUT_MASK,
    ORIG_ACPI_HPD_OUT_SUB,
    ORIG_ACPI_MAP_W0,
    ORIG_DP_VER_GATE,
    ORIG_DPTX0_LINK_DPIN_CLK,
    ORIG_MDP_SET_HPD_IN_BL,
    ORIG_MDP_SET_HPD_OUT_BL,
    ORIG_VED_DEINIT_CORE_BL,
    ORIG_VED_PIL_UNLOAD_BL,
    ORIG_VIDLIB_INTR_BL,
    RVA_DP_PHY_RES,
    RVA_DPTX0_LINK_DPIN_CLK,
    VA_ACPI_HPD_IN_MASK,
    VA_ACPI_HPD_OUT_CMP,
    VA_ACPI_HPD_OUT_MASK,
    VA_ACPI_HPD_OUT_SUB,
    VA_ACPI_MAP_ENTRY,
    VA_DP_VER_GATE,
    VA_DP_XLAT_SLOT,
    VA_MDP_SET_HPD_IN_CALL,
    VA_MDP_SET_HPD_OUT_CALL,
    VA_ORIG_VED_DECODE,
    VA_VED_DECODE_INTR,
    VA_VED_DEINIT_CORE_CALL,
    VA_VED_PIL_UNLOAD_CALL,
    VA_VIDLIB_INTR_CALL,
    VED_FAULT_DUMP_CALLS,
    VED_INIT_CORE_CALLS,
    VED_PROC_INTR_CALLS,
)
from patch_qcdx_v119 import (  # noqa: E402
    NEW_KM02_AV1E_SKIP,
    NEW_KM03_BLTLIB_FAM,
    NEW_KM10_LSL1,
    NEW_KM10_UBFX,
    NEW_VMP01_CNT,
    ORIG_KM02_AV1E_SKIP,
    ORIG_KM03_BLTLIB_FAM,
    ORIG_KM10_LSL1,
    ORIG_KM10_UBFX,
    ORIG_VMP01_CNT,
    RVA_INV_DDRINFO,
    RVA_INV_FAMID,
    RVA_INV_REVID,
    RVA_KM03_BLTLIB_FAM,
    RVA_VMP01_TBL,
    VA_KM02_AV1E_SKIP,
    VA_KM10_LSL1,
    VA_KM10_UBFX_1,
    VA_KM10_UBFX_2,
    VA_VMP01_CNT,
    VMP01_ENTRY_SZ,
    VMP01_NEW_ENTRIES,
    VMP01_ORIG_ENTRIES,
)
from patch_qcdx_v120 import (  # noqa: E402
    DP3NM_V120_ALL_SYMS,
    DP_XLAT_FEATURES_V120,
    DP_XLAT_VERSION_V120,
    NEW_EXT_FSTATE_OFF_BIT2,
    NEW_EXT_FSTATE_OFF_SKIP,
    NEW_EXT_FSTATE_WAKE_RET,
    NEW_EXT_FSTATE_WAKE_SKIP,
    OLED_BRANCH_A_INVARIANTS,
    ORIG_EXT_FSTATE_OFF_BIT2,
    ORIG_EXT_FSTATE_OFF_SKIP,
    ORIG_EXT_FSTATE_WAKE_RET,
    ORIG_EXT_FSTATE_WAKE_SKIP,
    ORIG_INIT_PANEL_PARSER_BL,
    VA_DP_XML_COLOR_FMT,
    VA_DP_XML_CONN_TYPE,
    VA_EXT_FSTATE_OFF_BIT2,
    VA_EXT_FSTATE_OFF_SKIP,
    VA_EXT_FSTATE_WAKE_RET,
    VA_EXT_FSTATE_WAKE_SKIP,
    VA_INIT_PANEL_PARSER_CALL,
    VA_ORIG_INIT_PANEL_PARSER,
    verify_dp_phy_v120_disasm,
)

# ============================================================================
# v121 Version & Read-Only v120 Baseline Invariants
# ============================================================================
DRIVER_DATE = "12/21/2026"
DRIVER_VER_STR = "32.0.181.121"
VER_LS_NEW = 0x00B50079  # 181.121

EXPECTED_V120_SYS_SHA256 = "ca94023d31c2c17faefea36379d22d89224d277b3d6e568dd9c16b60498c32f7"
EXPECTED_V120_INF_SHA256 = "3f989acbd9c42c4bb8e929cbf1713b52d842e8589213aa01927f103c98a2f60f"
EXPECTED_V120_CRD_INF_SHA256 = "09e1ba8311b95b3457f94e7aab059a887ab5a2197d3bae0f3f2cf123866c481e"
EXPECTED_V120_CRD_BIN_SHA256 = "2b2ded9f2be50e3621cc788b40d584200589fd2288b0b9eb280aa6572a27a3b3"

# ============================================================================
# NEW v121 INTERNAL DISPLAY0 Dual-DSI MDSS Patch Sites
# ============================================================================
# [DISP-P0-2a] TEAR-CHECK SYNC_HEIGHT: 0x611 (1553) -> 0x628 (1576 = HX8874 VTotal)
VA_TEAR_SYNC_HEIGHT   = IMAGE_BASE + 0x2C858C
ORIG_TEAR_SYNC_HEIGHT = 0x5280C229  # mov w9, #0x611
NEW_TEAR_SYNC_HEIGHT  = 0x5280C509  # mov w9, #0x628

# [DISP-P0-2b] SwitchHx8874Fps 144 Hz vsync_cnt: 0x54 (84) -> 0x55 (85)
VA_FPS_144_VSYNC_CNT   = IMAGE_BASE + 0x2C89D8
ORIG_FPS_144_VSYNC_CNT = 0x52800A96  # mov w22, #0x54
NEW_FPS_144_VSYNC_CNT  = 0x52800AB6  # mov w22, #0x55

# [DISP-P0-2c] SwitchHx8874Fps AutoRefresh bit 31 defensive clear (INTF_1 +0x362b4 & INTF_2 +0x372b4)
VA_AUTOREF_HOOK   = IMAGE_BASE + 0x2C8A38
ORIG_AUTOREF_HOOK = 0x37F80569  # tbnz w9, #0x1f, #0x1402c8ae4
VA_CAVE_AUTOREF   = IMAGE_BASE + 0x2C7F70  # 32 B in verified 152 B all-zero reclaimed .text slack 0x2C7F64..0x2C7FFC
VA_AUTOREF_RESUME = IMAGE_BASE + 0x2C8A3C
VA_EDID_EXT1_BASE = IMAGE_BASE + 0x2C8E80  # 128 B live CTA-861 HDR10 EDID Extension Block #1 (MUST stay untouched!)
EDID_EXT1_LEN     = 128
CAVE_AUTOREF_INSNS = (
    0x36F80069,  # 0x1402c7f70: tbz w9, #0x1f, #0x1402c7f7c   (fast-path skip write if INTF_1 bit31==0)
    0x12007929,  # 0x1402c7f74: and w9, w9, #0x7fffffff       (bic bit 31, preserve bits [30:0])
    0xB902B509,  # 0x1402c7f78: str w9, [x8, #0x2b4]          (clear INTF_1_AUTOREFRESH_CONFIG bit31)
    0xB952B509,  # 0x1402c7f7c: ldr w9, [x8, #0x12b4]         (read  INTF_2_AUTOREFRESH_CONFIG +0x372b4)
    0x36F80069,  # 0x1402c7f80: tbz w9, #0x1f, #0x1402c7f8c   (fast-path skip write if INTF_2 bit31==0)
    0x12007929,  # 0x1402c7f84: and w9, w9, #0x7fffffff       (bic bit 31, preserve bits [30:0])
    0xB912B509,  # 0x1402c7f88: str w9, [x8, #0x12b4]         (clear INTF_2_AUTOREFRESH_CONFIG bit31)
    enc_b(VA_CAVE_AUTOREF + 0x1C, VA_AUTOREF_RESUME),  # 0x1402c7f8c: b #0x1402c8a3c
)

# [DISP-P2-2] Fail-closed VBIF_NRT (+0xB8200) guard (absent on SM8750P; leaf function, 0 GFIDS/reloc)
VA_VBIF_NRT_W0   = IMAGE_BASE + 0x181E20
ORIG_VBIF_NRT_W0 = 0xD00020AA  # adrp x10, #0x140597000
NEW_VBIF_NRT_W0  = 0x52800000  # mov w0, #0 (HAL_MDSS_STATUS_SUCCESS)
VA_VBIF_NRT_W1   = IMAGE_BASE + 0x181E24
ORIG_VBIF_NRT_W1 = 0xF9454549  # ldr x9, [x10, #0xa88]
NEW_VBIF_NRT_W1  = 0xD65F03C0  # ret

# [DISP-P0-1] Authentic SM8750P PMCL Tables (dispcc-sun.c + dtbo_33_id0x0.dts)
# (freq_hz, power_tier) — 10 P-states, default_idx = 1 (532 MHz NOMINAL), max = 575 MHz NOMINAL_L1
SM8750P_MDP_CORE_CLK_PSTATES: tuple[tuple[int, int], ...] = (
    (575_000_000, 1),  # P0: NOMINAL_L1 (SM8750P silicon max)
    (532_000_000, 1),  # P1: NOMINAL (DEFAULT)
    (417_000_000, 2),  # P2: LOW_L1
    (337_000_000, 2),  # P3: LOW
    (207_000_000, 3),  # P4: LOWER
    (156_000_000, 3),  # P5: LOWER_D1
    (100_000_000, 3),  # P6: LOWER_D1
    (85_710_000,  3),  # P7: LOWER_D1 (fothk 0x2c8bd0 floor: 10 - 3 = 7)
    (19_200_000,  3),  # P8: BI_TCXO / MIN_SVS
    (0,           3),  # P9: OFF
)
SM8750P_MDP_CORE_CLK_DEFAULT_IDX = 1  # 532 MHz

# Authentic SM8750P EBI/MNOC Bandwidth P-states (dtbo_33: max-high=28.5 GB/s, min-core=2.5 GB/s, min-dram=0.8 GB/s)
def _build_sm8750p_ebi_bw_pstates() -> tuple[tuple[int, int], ...]:
    rows: list[tuple[int, int]] = [(28_500_000_000, 0)]  # P0: exact dtbo_33 max-bw-high
    # P1..P30: 28,020.6 MB/s down to 10,620.6 MB/s in 600 MB/s steps (tier 0)
    bw = 28_020_600_000
    while bw >= 10_620_600_000:
        rows.append((bw, 0))
        bw -= 600_000_000
    # P31..P42: 10,126 MB/s + 9,600..5,600 MB/s in 400 MB/s steps (tier 1)
    rows.append((10_126_000_000, 1))
    for mb in range(9600, 5200, -400):
        rows.append((mb * 1_000_000, 1))
    # P43..P49: 5,200..2,800 MB/s in 400 MB/s steps (tier 2)
    for mb in range(5200, 2400, -400):
        rows.append((mb * 1_000_000, 2))
    # P50 (DEFAULT): exact dtbo_33 min-core-ib = 2.5 GB/s (tier 2)
    rows.append((2_500_000_000, 2))
    # P51..P52: 2,400, 2,000 MB/s (tier 2)
    rows.append((2_400_000_000, 2))
    rows.append((2_000_000_000, 2))
    # P53..P61: 1,600..800 MB/s (exact dtbo_33 min-dram-ib = 0.8 GB/s; fothk 0x2c8bd0 floor: 63 - 2 = 61)
    rows.append((1_600_000_000, 2))
    for mb in range(1500, 700, -100):
        rows.append((mb * 1_000_000, 2))
    # P62: OFF floor = 0 (tier 2)
    rows.append((0, 2))
    return tuple(rows)

SM8750P_EBI_BW_PSTATES: tuple[tuple[int, int], ...] = _build_sm8750p_ebi_bw_pstates()
SM8750P_EBI_BW_DEFAULT_IDX = 50  # 2,500,000,000 B/s (2.5 GB/s = min-core-ib)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def run_ossl(args: list[str]) -> str:
    res = subprocess.run(["osslsigncode", *args], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"osslsigncode {' '.join(args)} FAILED (rc={res.returncode}):\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout


# ============================================================================
# Lossless Windows ACPI_EVAL_OUTPUT_BUFFER ('AeoB') Parser & Serializer
# ============================================================================
def parse_aeob_items(buf: bytes, pos: int, end: int) -> list[tuple[str, Any]]:
    items: list[tuple[str, Any]] = []
    while pos < end:
        if pos + 2 > end:
            raise ValueError(f"AeoB truncated tag at 0x{pos:x}")
        tag = struct.unpack_from("<H", buf, pos)[0]
        if tag == 0x0000:
            if pos + 4 <= end and struct.unpack_from("<H", buf, pos + 2)[0] == 0x0008:
                val = struct.unpack_from("<Q", buf, pos + 4)[0]
                items.append(("INT64", val))
                pos += 12
            else:
                # 2-byte zero pad after <4B ACPI_METHOD_ARGUMENT (min arg size = 8B)
                items.append(("PAD2", b"\x00\x00"))
                pos += 2
        elif tag == 0x0001:
            ln = struct.unpack_from("<H", buf, pos + 2)[0]
            items.append(("STR", buf[pos + 4 : pos + 4 + ln]))
            pos += 4 + ln
        elif tag == 0x0002:
            ln = struct.unpack_from("<H", buf, pos + 2)[0]
            items.append(("BIN", buf[pos + 4 : pos + 4 + ln]))
            pos += 4 + ln
        elif tag == 0x0003:
            ln = struct.unpack_from("<H", buf, pos + 2)[0]
            sub = parse_aeob_items(buf, pos + 4, pos + 4 + ln)
            items.append(("GRP16", sub))
            pos += 4 + ln
        else:
            raise ValueError(f"Unknown AeoB tag 0x{tag:04x} at 0x{pos:x}")
    if pos != end:
        raise ValueError(f"AeoB overran end: pos=0x{pos:x} != end=0x{end:x}")
    return items


def serialize_aeob_items(items: list[tuple[str, Any]]) -> bytes:
    out = bytearray()
    for kind, val in items:
        if kind == "INT64":
            out += struct.pack("<HHQ", 0, 8, val)
        elif kind == "PAD2":
            out += b"\x00\x00"
        elif kind == "STR":
            out += struct.pack("<HH", 1, len(val)) + val
        elif kind == "BIN":
            out += struct.pack("<HH", 2, len(val)) + val
        elif kind == "GRP16":
            body = serialize_aeob_items(val)
            assert len(body) <= 0xFFFF, f"AeoB GRP16 length overflow: {len(body)}"
            out += struct.pack("<HH", 3, len(body)) + body
        else:
            raise ValueError(f"Unsupported AeoB item kind: {kind}")
    return bytes(out)


def parse_aeob_buffer(blob: bytes) -> tuple[bytes, int, list[tuple[str, Any]]]:
    magic, total_len, count = struct.unpack_from("<4sII", blob, 0)
    assert magic == b"AeoB", f"Bad AeoB magic: {magic!r}"
    assert total_len == len(blob), f"AeoB length header {total_len} != actual {len(blob)}"
    items = parse_aeob_items(blob, 12, len(blob))
    assert count == len(items), f"AeoB top-level count {count} != parsed {len(items)}"
    return magic, count, items


def serialize_aeob_buffer(magic: bytes, items: list[tuple[str, Any]]) -> bytes:
    body = serialize_aeob_items(items)
    total_len = 12 + len(body)
    return struct.pack("<4sII", magic, total_len, len(items)) + body


def make_pstate_node(idx: int, value: int, tier: int) -> tuple[str, list[tuple[str, Any]]]:
    return (
        "GRP16",
        [
            ("STR", b"PSTATE\x00"),
            ("INT64", idx),
            ("INT64", value),
            ("INT64", tier),
        ],
    )


def render_primdisplay_xml(comp_items: list[tuple[str, Any]]) -> str:
    """Render PRIMDISPLAY_POWER_STATES AeoB component cleanly as well-formed XML for auditing & unified diffs."""
    lines = ['<?xml version="1.0" encoding="utf-8"?>']
    comp_name = comp_items[3][1].rstrip(b"\x00").decode("ascii")
    hw_block = comp_items[4][1].rstrip(b"\x00").decode("ascii")
    lines.append(f'<Component Name="{comp_name}" HwBlock="{hw_block}">')
    for kind, val in comp_items:
        if kind != "GRP16" or not val or val[0] != ("STR", b"PSTATE_SET\x00"):
            continue
        ps_id = val[1][1]
        ps_name = val[2][1].rstrip(b"\x00").decode("ascii")
        # Layout: [0]=STR("PSTATE_SET"), [1]=INT64(id), [2]=STR(name), [3]=STR("*"), [4]=PAD2,
        #         [5]=STR(type), [6]=INT64(count), [7]=INT64(default_idx), [8]=INT64(flags), [9..]=PSTATE GRP16s
        ps_type = val[5][1].rstrip(b"\x00").decode("ascii")
        ps_cnt = val[6][1]
        ps_def = val[7][1]
        ps_flg = val[8][1]
        lines.append(
            f'  <PStateSet Id="{ps_id}" Name="{ps_name}" Type="{ps_type}" '
            f'Count="{ps_cnt}" DefaultIndex="{ps_def}" Flags="{ps_flg}">'
        )
        for pkind, pval in val[9:]:
            assert pkind == "GRP16" and pval[0] == ("STR", b"PSTATE\x00")
            lines.append(f'    <PState Index="{pval[1][1]}" Value="{pval[2][1]}" Tier="{pval[3][1]}" />')
        lines.append("  </PStateSet>")
    lines.append("</Component>")
    return "\n".join(lines) + "\n"


def build_v121_crd_bin(src_crd: Path, dst_crd: Path, diff_out: Path) -> dict[str, Any]:
    """[DISP-P0-1] Update PRIMDISPLAY_POWER_STATES PMCL in stripped CRD.bin to authentic SM8750P OPPs & EBI BW."""
    raw = src_crd.read_bytes()
    src_sha = hashlib.sha256(raw).hexdigest()
    assert src_sha == EXPECTED_V120_CRD_BIN_SHA256, f"v120 CRD.bin SHA mismatch: {src_sha}"

    hdr_sz, magic, ver, num_sec, ent_sz = struct.unpack_from("<5I", raw, 0)
    assert (hdr_sz, magic, ver, num_sec, ent_sz) == (0x34, 0x80807070, 1, 2, 12)
    orig_name32 = raw[20:hdr_sz]
    assert orig_name32.startswith(b"8480_CRD_EXT\x00")

    sections: dict[bytes, bytes] = {}
    for i in range(num_sec):
        tag, off, sz = struct.unpack_from("<4sII", raw, hdr_sz + i * ent_sz)
        assert off + sz <= len(raw)
        sections[tag] = raw[off : off + sz]
    assert list(sections.keys()) == [b"ENGS", b"PMCL"]

    engs = sections[b"ENGS"]
    orig_pmcl = sections[b"PMCL"]
    assert len(engs) == 2979 and len(orig_pmcl) == 57983

    # Step 1: Parse + verify 100% bit-identical round-trip BEFORE mutating
    amagic, acount, orig_tree = parse_aeob_buffer(orig_pmcl)
    assert serialize_aeob_buffer(amagic, orig_tree) == orig_pmcl, "FAIL-CLOSED: AeoB round-trip mismatch!"
    assert acount == 11 and orig_tree[2] == ("INT64", 8)

    # Snapshot unmodified components [4..10] for bit-identity verification
    other_comp_bytes_before = [serialize_aeob_items([orig_tree[i]]) for i in range(4, 11)]

    new_tree = copy.deepcopy(orig_tree)
    prim_kind, prim_items = new_tree[3]
    assert prim_kind == "GRP16" and prim_items[0] == ("STR", b"COMPONENT\x00")
    assert prim_items[3] == ("STR", b"PRIMDISPLAY_POWER_STATES\x00")
    orig_xml = render_primdisplay_xml(orig_tree[3][1])

    updated_sets: list[str] = []
    for idx, (k, v) in enumerate(prim_items):
        if k != "GRP16" or not v or v[0] != ("STR", b"PSTATE_SET\x00"):
            continue
        ps_name = v[2][1].rstrip(b"\x00").decode("ascii")
        if ps_name == "INTERNAL1_CORE_CLOCK_CONTROL":
            assert v[5] == ("STR", b"CORE_CLOCK\x00")
            assert v[6] == ("INT64", 13) and v[7] == ("INT64", 1)
            assert len(v[9:]) == 13 and v[9][1][2] == ("INT64", 717_000_000)
            new_pstates = [
                make_pstate_node(i, hz, tier)
                for i, (hz, tier) in enumerate(SM8750P_MDP_CORE_CLK_PSTATES)
            ]
            # Validate strictly monotonic descending + SM8750P ceiling
            vals = [hz for hz, _ in SM8750P_MDP_CORE_CLK_PSTATES]
            assert vals == sorted(vals, reverse=True) and len(set(vals)) == len(vals)
            assert vals[0] == 575_000_000 and vals[SM8750P_MDP_CORE_CLK_DEFAULT_IDX] == 532_000_000
            assert vals[-1] == 0 and vals[len(vals) - 3] == 85_710_000
            v[6] = ("INT64", len(new_pstates))
            v[7] = ("INT64", SM8750P_MDP_CORE_CLK_DEFAULT_IDX)
            v[9:] = new_pstates
            updated_sets.append(ps_name)
        elif ps_name == "INTERNAL1_EBI_BANDWIDTH":
            assert v[5] == ("STR", b"BANDWIDTH\x00")
            assert v[6] == ("INT64", 82) and v[7] == ("INT64", 67)
            assert len(v[9:]) == 82 and v[9][1][2] == ("INT64", 38_220_600_000)
            new_pstates = [
                make_pstate_node(i, bw, tier)
                for i, (bw, tier) in enumerate(SM8750P_EBI_BW_PSTATES)
            ]
            vals = [bw for bw, _ in SM8750P_EBI_BW_PSTATES]
            assert vals == sorted(vals, reverse=True) and len(set(vals)) == len(vals)
            assert vals[0] == 28_500_000_000
            assert vals[SM8750P_EBI_BW_DEFAULT_IDX] == 2_500_000_000
            assert vals[-2] == 800_000_000 and vals[-1] == 0
            v[6] = ("INT64", len(new_pstates))
            v[7] = ("INT64", SM8750P_EBI_BW_DEFAULT_IDX)
            v[9:] = new_pstates
            updated_sets.append(ps_name)

    assert updated_sets == ["INTERNAL1_CORE_CLOCK_CONTROL", "INTERNAL1_EBI_BANDWIDTH"]

    new_xml = render_primdisplay_xml(new_tree[3][1])
    # Verify XML well-formedness using stdlib ElementTree
    import xml.etree.ElementTree as ET
    ET.fromstring(orig_xml)
    ET.fromstring(new_xml)

    diff_txt = "".join(
        difflib.unified_diff(
            orig_xml.splitlines(keepends=True),
            new_xml.splitlines(keepends=True),
            fromfile="v120/qcdxkmext8480_CRD.bin:PMCL/PRIMDISPLAY_POWER_STATES.xml",
            tofile="v121/qcdxkmext8480_CRD.bin:PMCL/PRIMDISPLAY_POWER_STATES.xml",
        )
    )
    diff_out.parent.mkdir(parents=True, exist_ok=True)
    diff_out.write_text(diff_txt, encoding="utf-8")

    # Serialize updated PMCL and verify round-trip + other 7 components untouched
    new_pmcl = serialize_aeob_buffer(amagic, new_tree)
    rt_magic, rt_cnt, rt_tree = parse_aeob_buffer(new_pmcl)
    assert rt_magic == b"AeoB" and rt_cnt == 11
    assert serialize_aeob_buffer(rt_magic, rt_tree) == new_pmcl
    other_comp_bytes_after = [serialize_aeob_items([rt_tree[i]]) for i in range(4, 11)]
    assert other_comp_bytes_after == other_comp_bytes_before, "Non-primary PMCL component unexpectedly modified!"

    # Repack 0x80807070 2-section container (ENGS untouched + updated PMCL)
    new_hdr = struct.pack("<IIIII32s", hdr_sz, magic, ver, 2, ent_sz, orig_name32)
    engs_off = hdr_sz + 2 * ent_sz  # 0x4C
    pmcl_off = engs_off + len(engs)  # 0xBEF
    new_tbl = struct.pack("<4sII", b"ENGS", engs_off, len(engs)) + struct.pack("<4sII", b"PMCL", pmcl_off, len(new_pmcl))
    out_blob = new_hdr + new_tbl + engs + new_pmcl

    # Self-verify against exact KMD fn_530578 container invariants
    fsize = len(out_blob)
    vhdr, vmag, vver, vcnt, vent = struct.unpack_from("<5I", out_blob, 0)
    assert (vhdr, vmag, vver, vcnt, vent) == (0x34, 0x80807070, 1, 2, 12)
    assert vhdr + vcnt * vent <= fsize
    for i, (exp_tag, exp_data) in enumerate([(b"ENGS", engs), (b"PMCL", new_pmcl)]):
        t, o, s = struct.unpack_from("<4sII", out_blob, vhdr + i * vent)
        assert t == exp_tag and o < fsize and o + s <= fsize and out_blob[o : o + s] == exp_data
    assert hashlib.sha256(engs).hexdigest() == hashlib.sha256(sections[b"ENGS"]).hexdigest()

    dst_crd.parent.mkdir(parents=True, exist_ok=True)
    dst_crd.write_bytes(out_blob)
    out_sha = hashlib.sha256(out_blob).hexdigest()
    print(
        f"  [PASS] [DISP-P0-1] Rebuilt qcdxkmext8480_CRD.bin -> {dst_crd.name} "
        f"({fsize:,} B, delta={fsize - len(raw):+d} B, SHA256={out_sha})\n"
        f"         ENGS={len(engs):,} B (100% bit-identical) | PMCL={len(new_pmcl):,} B (AeoB v3.2, 8 COMPONENTs, 7/8 bit-identical)\n"
        f"         INTERNAL1_CORE_CLOCK_CONTROL: 10 OPPs (575 max / 532 def / 85.71 floor / 0 off)\n"
        f"         INTERNAL1_EBI_BANDWIDTH:      63 P-states (28.5 GB/s max / 2.5 GB/s def / 0.8 GB/s floor / 0 off)"
    )
    return {
        "source_size": len(raw),
        "source_sha256": src_sha,
        "output_size": fsize,
        "output_sha256": out_sha,
        "engs_size": len(engs),
        "engs_sha256": hashlib.sha256(engs).hexdigest(),
        "pmcl_size": len(new_pmcl),
        "pmcl_sha256": hashlib.sha256(new_pmcl).hexdigest(),
        "core_clock_pstates": len(SM8750P_MDP_CORE_CLK_PSTATES),
        "core_clock_default_idx": SM8750P_MDP_CORE_CLK_DEFAULT_IDX,
        "core_clock_max_hz": SM8750P_MDP_CORE_CLK_PSTATES[0][0],
        "core_clock_default_hz": SM8750P_MDP_CORE_CLK_PSTATES[SM8750P_MDP_CORE_CLK_DEFAULT_IDX][0],
        "ebi_bw_pstates": len(SM8750P_EBI_BW_PSTATES),
        "ebi_bw_default_idx": SM8750P_EBI_BW_DEFAULT_IDX,
        "ebi_bw_max_bps": SM8750P_EBI_BW_PSTATES[0][0],
        "ebi_bw_default_bps": SM8750P_EBI_BW_PSTATES[SM8750P_EBI_BW_DEFAULT_IDX][0],
        "ebi_bw_min_active_bps": SM8750P_EBI_BW_PSTATES[-2][0],
    }


def compile_and_audit_xlat_v121() -> tuple[bytes, dict[str, tuple[int, int]]]:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    obj_vpu = BUILD_DIR / "vpu_c2_xlat.o"
    obj_dp = BUILD_DIR / "dp_phy_3nm_xlat.o"
    elf = BUILD_DIR / "xlat_v121.elf"
    flat = BUILD_DIR / "xlat_v121.bin"

    base_cflags = [
        "clang",
        "--target=aarch64-none-elf",
        "-march=armv8.2-a+lse",
        "-mgeneral-regs-only",
        "-ffreestanding",
        "-ffixed-x18",
        "-fno-builtin",
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-fno-unwind-tables",
        "-fno-jump-tables",
        "-fno-plt",
        "-fno-pie",
        "-mno-outline-atomics",
        "-mcmodel=small",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wframe-larger-than=1024",
    ]
    subprocess.run(
        base_cflags
        + ["-DXLAT_ENABLE_HEVC=1", "-DXLAT_ENABLE_AV1=1", "-c", str(XLAT_DIR / "vpu_c2_xlat.c"), "-o", str(obj_vpu)],
        check=True,
    )
    subprocess.run(
        base_cflags
        + ["-DDP3NM_V120_HOOK_INIT_PANEL_PARSER=1", "-c", str(XLAT_DIR / "dp_phy_3nm_xlat.c"), "-o", str(obj_dp)],
        check=True,
    )

    lld_cmd = [
        "ld.lld",
        "-T",
        str(XLAT_DIR / "vpu_dp_xlat_v112.ld"),
        "--gc-sections",
        "--no-dynamic-linker",
        "-static",
        f"--defsym=OrigInitPanelParser=0x{VA_ORIG_INIT_PANEL_PARSER:x}",
        f"--defsym=gDpXmlConnType=0x{VA_DP_XML_CONN_TYPE:x}",
        f"--defsym=gDpXmlColorFmt=0x{VA_DP_XML_COLOR_FMT:x}",
        "-u", "XlatOnWrite",
        "-u", "XlatOnRead",
        "-u", "XlatCallVcmMap",
        "-u", "XlatCallVcmUnmap",
        "-u", "XlatDecodeDisplayIntrGuard",
        "-u", "XlatVedPilUnload",
        "-u", "XlatVedInitVideoCore",
        "-u", "XlatVedProcessInterrupts",
        "-u", "XlatVidlibDecodeAndClearInterrupts",
        "-u", "XlatVedDecodeAndClearInterrupts",
        "-u", "XlatVedFaultDumpGuard",
        "-u", "XlatVedDeInitVideoCore",
    ]
    for s in DP3NM_V120_ALL_SYMS:
        lld_cmd += ["-u", s]
    lld_cmd += [str(obj_vpu), str(obj_dp), "-o", str(elf)]
    subprocess.run(lld_cmd, check=True)
    subprocess.run(["llvm-objcopy", "-O", "binary", str(elf), str(flat)], check=True)

    rel_out = subprocess.check_output(["llvm-readelf", "-r", str(elf)], text=True)
    if "no relocations" not in rel_out.lower():
        raise RuntimeError(f"FAIL-CLOSED: relocations found in xlat_v121.elf!\n{rel_out}")

    nm_out = subprocess.check_output(["llvm-nm", "-S", "-n", str(elf)], text=True)
    syms: dict[str, tuple[int, int]] = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            syms[parts[3]] = (int(parts[0], 16), int(parts[1], 16))
        elif len(parts) >= 3:
            syms[parts[2]] = (int(parts[0], 16), 0)

    assert syms.get("XlatOnWrite", (None, 0))[0] == VA_XLAT_BASE
    for req in (
        "XlatOnRead",
        "XlatCallVcmMap",
        "XlatCallVcmUnmap",
        "XlatDecodeDisplayIntrGuard",
        "XlatVedPilUnload",
        "XlatVedInitVideoCore",
        "XlatVedProcessInterrupts",
        "XlatVidlibDecodeAndClearInterrupts",
        "XlatVedDecodeAndClearInterrupts",
        "XlatVedFaultDumpGuard",
        "XlatVedDeInitVideoCore",
        *DP3NM_V120_ALL_SYMS,
    ):
        va, sz = syms.get(req, (None, 0))
        assert va is not None and va > VA_XLAT_BASE and sz > 0, f"Missing/invalid symbol {req}: {va}, {sz}"

    dis_out = subprocess.check_output(["llvm-objdump", "-d", str(elf)], text=True)
    x18_hits = []
    fp_hits = []
    for line in dis_out.splitlines():
        if "\t" not in line:
            continue
        asm = line.split("\t", 2)[-1]
        if re.search(r"\b[xw]18\b", asm):
            x18_hits.append(line)
        if re.search(r"\b[qvdsbh]([0-9]|[12][0-9]|3[01])\b", asm):
            fp_hits.append(line)
    if x18_hits:
        raise RuntimeError("FAIL-CLOSED: x18 KPCR register touched!\n" + "\n".join(x18_hits[:10]))
    if fp_hits:
        raise RuntimeError("FAIL-CLOSED: FP/SIMD register touched!\n" + "\n".join(fp_hits[:10]))

    blob = flat.read_bytes()
    assert 0 < len(blob) <= XLAT_MAX_SIZE_O2, (
        f"Combined .xlat blob {len(blob)} (0x{len(blob):x}) exceeds cap 0x{XLAT_MAX_SIZE_O2:x}"
    )
    print(
        f"  [BUILD] xlat_v121.bin (-O2) = {len(blob):,} bytes (0x{len(blob):x} <= 0x{XLAT_MAX_SIZE_O2:x}), "
        f"0 relocs, 0 x18, 0 FP/SIMD | VPU v119 + StandbyGuard + 11 DP3NM v120 symbols verified"
    )
    return blob, syms


def verify_mdss_dsi0_v121_disasm(sys_path: Path) -> None:
    """Verify [DISP-P0-2] SYNC_HEIGHT=0x628, 144Hz=0x55, AutoRefresh clear cave, TE math, and [DISP-P2-2] VBIF_NRT guard."""
    pe_v = pefile.PE(str(sys_path), fast_load=False)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    try:
        # 1. [DISP-P0-2a] SYNC_HEIGHT = 0x628 (1576)
        fo_sh = pe_v.get_offset_from_rva(VA_TEAR_SYNC_HEIGHT - IMAGE_BASE)
        ins_sh = list(md.disasm(pe_v.__data__[fo_sh : fo_sh + 4], VA_TEAR_SYNC_HEIGHT))[0]
        assert ins_sh.mnemonic == "mov" and ins_sh.op_str == "w9, #0x628", (
            f"Bad SYNC_HEIGHT @ 0x{VA_TEAR_SYNC_HEIGHT:x}: {ins_sh.mnemonic} {ins_sh.op_str}"
        )

        # 2. [DISP-P0-2b] All 5 SwitchHx8874Fps vsync_cnt values + exact TEAR-CHECK frequency math
        expected_cnts = [
            (60,  IMAGE_BASE + 0x2C899C, 0xCB),
            (90,  IMAGE_BASE + 0x2C89B0, 0x87),
            (120, IMAGE_BASE + 0x2C89C4, 0x65),
            (144, IMAGE_BASE + 0x2C89D8, 0x55),
            (165, IMAGE_BASE + 0x2C89E4, 0x4A),
        ]
        math_summary = []
        for target_hz, va_cnt, exp_cnt in expected_cnts:
            fo_c = pe_v.get_offset_from_rva(va_cnt - IMAGE_BASE)
            ins_c = list(md.disasm(pe_v.__data__[fo_c : fo_c + 4], va_cnt))[0]
            assert ins_c.mnemonic == "mov" and ins_c.op_str == f"w22, #0x{exp_cnt:x}", (
                f"Bad {target_hz}Hz vsync_cnt @ 0x{va_cnt:x}: {ins_c.mnemonic} {ins_c.op_str}"
            )
            eff_hz = 19_200_000.0 / (1576 * exp_cnt)
            err_pct = (eff_hz - target_hz) / target_hz * 100.0
            assert abs(err_pct) < 0.60, f"TEAR-CHECK drift too high for {target_hz}Hz: {eff_hz:.2f}Hz ({err_pct:+.2f}%)"
            math_summary.append(f"{target_hz}Hz->0x{exp_cnt:02x}={eff_hz:.2f}Hz({err_pct:+.2f}%)")

        # 3. [DISP-P0-2c] AutoRefresh clear hook + 32-byte cave disassembly
        fo_hk = pe_v.get_offset_from_rva(VA_AUTOREF_HOOK - IMAGE_BASE)
        ins_hk = list(md.disasm(pe_v.__data__[fo_hk : fo_hk + 4], VA_AUTOREF_HOOK))[0]
        assert ins_hk.mnemonic == "b" and int(ins_hk.op_str.lstrip("#"), 16) == VA_CAVE_AUTOREF, (
            f"Bad AutoRefresh hook @ 0x{VA_AUTOREF_HOOK:x}: {ins_hk.mnemonic} {ins_hk.op_str}"
        )
        fo_cv = pe_v.get_offset_from_rva(VA_CAVE_AUTOREF - IMAGE_BASE)
        cv_insns = list(md.disasm(pe_v.__data__[fo_cv : fo_cv + len(CAVE_AUTOREF_INSNS) * 4], VA_CAVE_AUTOREF))
        exp_cv_asm = [
            ("tbz", f"w9, #0x1f, #0x{VA_CAVE_AUTOREF + 0x0C:x}"),
            ("and", "w9, w9, #0x7fffffff"),
            ("str", "w9, [x8, #0x2b4]"),
            ("ldr", "w9, [x8, #0x12b4]"),
            ("tbz", f"w9, #0x1f, #0x{VA_CAVE_AUTOREF + 0x1C:x}"),
            ("and", "w9, w9, #0x7fffffff"),
            ("str", "w9, [x8, #0x12b4]"),
            ("b",   f"#0x{VA_AUTOREF_RESUME:x}"),
        ]
        assert len(cv_insns) == len(exp_cv_asm)
        for ins, (em, eo) in zip(cv_insns, exp_cv_asm):
            assert ins.mnemonic == em and ins.op_str == eo, (
                f"Bad AutoRefresh cave @ 0x{ins.address:x}: {ins.mnemonic} {ins.op_str} != {em} {eo}"
            )

        # Functional micro-simulation of CAVE_AUTOREF_CLR (fast-path 0 writes + clear-both-INTFs path)
        for init_i1, init_i2, exp_w1, exp_w2 in (
            (0x00000002, 0x00000002, None, None),          # Fast path: bit31 already 0 -> 0 writes!
            (0x80000002, 0x00000002, 0x00000002, None),    # INTF_1 bit31 set -> cleared, bits[30:0] preserved!
            (0x80000002, 0x80000004, 0x00000002, 0x00000004),  # Both INTF_1 & INTF_2 set -> both cleared!
        ):
            reg_x8 = 0xAE36000
            mem = {reg_x8 + 0x2B4: init_i1, reg_x8 + 0x12B4: init_i2}
            writes: dict[int, int] = {}
            w9 = mem[reg_x8 + 0x2B4]
            pc = VA_CAVE_AUTOREF
            imap = {ins.address: ins for ins in cv_insns}
            while pc != VA_AUTOREF_RESUME:
                ins = imap[pc]
                if ins.mnemonic == "tbz":
                    tgt = int(ins.op_str.split(",")[-1].strip().lstrip("#"), 16)
                    pc = tgt if ((w9 >> 31) & 1) == 0 else pc + 4
                elif ins.mnemonic == "and":
                    w9 &= 0x7FFFFFFF
                    pc += 4
                elif ins.mnemonic == "str":
                    off = int(ins.op_str.split("#")[1].rstrip("]"), 0)
                    mem[reg_x8 + off] = w9
                    writes[reg_x8 + off] = w9
                    pc += 4
                elif ins.mnemonic == "ldr":
                    off = int(ins.op_str.split("#")[1].rstrip("]"), 0)
                    w9 = mem[reg_x8 + off]
                    pc += 4
                elif ins.mnemonic == "b":
                    pc = int(ins.op_str.lstrip("#"), 16)
                else:
                    raise AssertionError(f"Unexpected insn in cave sim: {ins.mnemonic}")
            assert writes.get(reg_x8 + 0x2B4) == exp_w1 and writes.get(reg_x8 + 0x12B4) == exp_w2

        # 4. [DISP-P2-2] VBIF_NRT guard @ 0x140181e20..0x140181e28
        fo_vb = pe_v.get_offset_from_rva(VA_VBIF_NRT_W0 - IMAGE_BASE)
        vb_insns = list(md.disasm(pe_v.__data__[fo_vb : fo_vb + 8], VA_VBIF_NRT_W0))
        assert len(vb_insns) == 2
        assert vb_insns[0].mnemonic == "mov" and vb_insns[0].op_str == "w0, #0"
        assert vb_insns[1].mnemonic == "ret"

        # 5. Fail-closed CTA-861 HDR10 EDID Extension Block #1 integrity (0x1402C8E80..0x1402C8EFF)
        fo_edid = pe_v.get_offset_from_rva(VA_EDID_EXT1_BASE - IMAGE_BASE)
        edid_v121 = bytes(pe_v.__data__[fo_edid : fo_edid + EDID_EXT1_LEN])
        pe_v120 = pefile.PE(str(SRC_V120_DIR / "qcdxkm8480.sys"), fast_load=True)
        try:
            fo_edid_120 = pe_v120.get_offset_from_rva(VA_EDID_EXT1_BASE - IMAGE_BASE)
            edid_v120 = bytes(pe_v120.__data__[fo_edid_120 : fo_edid_120 + EDID_EXT1_LEN])
        finally:
            pe_v120.close()
        assert edid_v121 == edid_v120, (
            "FAIL-CLOSED: CTA-861 HDR10 EDID Extension Block #1 (0x1402C8E80..0x1402C8EFF) differs from v120!"
        )
        edid_sum = sum(edid_v121) & 0xFF
        assert edid_sum == 0x00, (
            f"FAIL-CLOSED: CTA-861 HDR10 EDID Extension Block #1 checksum invalid: 0x{edid_sum:02x} != 0x00!"
        )

        # 6. Preserve critical safety guardrails: UBWC5 [P11a], Seamless [P11b], ULPS block (0x1cdbe4), Branch A OLED
        fo_p11a = pe_v.get_offset_from_rva(0x177C40)
        assert struct.unpack_from("<I", pe_v.__data__, fo_p11a)[0] == 0x320205EA
        fo_ulps = pe_v.get_offset_from_rva(0x1CDBE4)
        ins_ulps = list(md.disasm(pe_v.__data__[fo_ulps : fo_ulps + 4], IMAGE_BASE + 0x1CDBE4))[0]
        assert ins_ulps.mnemonic == "b" and int(ins_ulps.op_str.lstrip("#"), 16) == IMAGE_BASE + 0x2C8C1C

        print(
            "  [PASS] INTERNAL DISPLAY0 Dual-DSI MDSS v121 verified:\n"
            f"         - [DISP-P0-2a/b] SYNC_HEIGHT=0x628 (1576) + TEAR-CHECK math: {' | '.join(math_summary)}\n"
            f"         - [DISP-P0-2c]   0x1402C8A38 -> CAVE_AUTOREF_CLR @ 0x{VA_CAVE_AUTOREF:X} (32 B reclaimed .text slack, 3-case micro-sim PASS)\n"
            "         - [DISP-P2-2]    0x140181E20 -> mov w0, #0; ret (VBIF_NRT fail-closed guard)\n"
            "         - CTA-861 HDR10 EDID Ext Block #1 (0x1402C8E80..0x1402C8EFF): bit-identical to v120, checksum=0x00 PASS\n"
            "         - Guardrails intact: UBWC5 [P11a], ULPS block (0x1CDBE4), Primary OLED Branch A"
        )
    finally:
        pe_v.close()


def verify_v119_to_v121_kmd_invariants(sys_path: Path, syms: dict[str, tuple[int, int]]) -> int:
    """Verify PE version 32.0.181.121, CheckSum, DVRT, v119 P0/P1/P2, Path B, and all VPU hooks."""
    pe_v = pefile.PE(str(sys_path), fast_load=False)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    try:
        assert pe_v.verify_checksum(), "Signed PE CheckSum verification failed!"
        assert pe_v.FILE_HEADER.NumberOfSections == 13
        assert pe_v.DOS_HEADER.e_lfanew == 0x80
        xlat_sec = pe_v.sections[12]
        assert xlat_sec.Name.rstrip(b"\x00") == b".xlat"
        assert xlat_sec.VirtualAddress == RVA_XLAT_BASE and xlat_sec.Characteristics == 0x68000020
        lc = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
        ffi = pe_v.VS_FIXEDFILEINFO[0]
        assert (ffi.FileVersionMS, ffi.FileVersionLS, ffi.ProductVersionLS) == (
            VER_MS_EXPECTED,
            VER_LS_NEW,
            VER_LS_NEW,
        )

        # v119 VM-P0-1, KM-02, KM-03, KM-10, Path B invariants
        fo_cnt = pe_v.get_offset_from_rva(VA_VMP01_CNT - IMAGE_BASE)
        ins_cnt = list(md.disasm(pe_v.__data__[fo_cnt : fo_cnt + 4], VA_VMP01_CNT))[0]
        assert ins_cnt.mnemonic == "mov" and ins_cnt.op_str == "w28, #4"
        fo_tbl = pe_v.get_offset_from_rva(RVA_VMP01_TBL)
        for i, exp_ent in enumerate(VMP01_NEW_ENTRIES):
            assert struct.unpack_from("<6I", pe_v.__data__, fo_tbl + i * VMP01_ENTRY_SZ) == exp_ent

        fo_av1 = pe_v.get_offset_from_rva(VA_KM02_AV1E_SKIP - IMAGE_BASE)
        ins_av1 = list(md.disasm(pe_v.__data__[fo_av1 : fo_av1 + 4], VA_KM02_AV1E_SKIP))[0]
        assert ins_av1.mnemonic == "b" and int(ins_av1.op_str.lstrip("#"), 16) == 0x140737334

        fo_blt = pe_v.get_offset_from_rva(RVA_KM03_BLTLIB_FAM)
        assert struct.unpack_from("<I", pe_v.__data__, fo_blt)[0] == NEW_KM03_BLTLIB_FAM

        for va_u in (VA_KM10_UBFX_1, VA_KM10_UBFX_2):
            fo_u = pe_v.get_offset_from_rva(va_u - IMAGE_BASE)
            ins_u = list(md.disasm(pe_v.__data__[fo_u : fo_u + 4], va_u))[0]
            assert ins_u.mnemonic == "ubfx" and ins_u.op_str == "x9, x8, #0xd, #6"
        fo_lsl = pe_v.get_offset_from_rva(VA_KM10_LSL1 - IMAGE_BASE)
        ins_lsl = list(md.disasm(pe_v.__data__[fo_lsl : fo_lsl + 4], VA_KM10_LSL1))[0]
        assert ins_lsl.mnemonic == "nop"

        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(RVA_INV_DDRINFO))[0] == 0x52841208
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(RVA_INV_REVID))[0] == 0xD600030A
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(RVA_INV_FAMID))[0] == 0x0070D501

        # All VPU hooks intact
        va_pil_unload, sz_pil_unload = syms["XlatVedPilUnload"]
        va_init_core, sz_init_core = syms["XlatVedInitVideoCore"]
        va_proc_intr, sz_proc_intr = syms["XlatVedProcessInterrupts"]
        va_vidlib_intr, sz_vidlib_intr = syms["XlatVidlibDecodeAndClearInterrupts"]
        va_ved_dec_intr, sz_ved_dec_intr = syms["XlatVedDecodeAndClearInterrupts"]
        va_fault_dump, sz_fault_dump = syms["XlatVedFaultDumpGuard"]
        va_deinit_core, sz_deinit_core = syms["XlatVedDeInitVideoCore"]

        for call_va, exp_tgt in (
            [(VA_VED_PIL_UNLOAD_CALL, va_pil_unload)]
            + [(va, va_init_core) for va, _, _ in VED_INIT_CORE_CALLS]
            + [(va, va_proc_intr) for va, _, _ in VED_PROC_INTR_CALLS]
            + [(VA_VIDLIB_INTR_CALL, va_vidlib_intr), (VA_VED_DEINIT_CORE_CALL, va_deinit_core)]
            + [(va, va_fault_dump) for va, _, _ in VED_FAULT_DUMP_CALLS]
        ):
            fo_c = pe_v.get_offset_from_rva(call_va - IMAGE_BASE)
            ins_c = list(md.disasm(pe_v.__data__[fo_c : fo_c + 4], call_va))[0]
            assert ins_c.mnemonic == "bl" and int(ins_c.op_str.lstrip("#"), 16) == exp_tgt, f"Bad BL at 0x{call_va:x}"

        for fn_name, fn_va, fn_sz, orig_va in (
            ("XlatVedPilUnload", va_pil_unload, sz_pil_unload, 0x1407DB468),
            ("XlatVedInitVideoCore", va_init_core, sz_init_core, 0x1407DB5F8),
            ("XlatVedProcessInterrupts", va_proc_intr, sz_proc_intr, 0x140085978),
            ("XlatVidlibDecodeAndClearInterrupts", va_vidlib_intr, sz_vidlib_intr, 0x140072B38),
            ("XlatVedDecodeAndClearInterrupts", va_ved_dec_intr, sz_ved_dec_intr, VA_ORIG_VED_DECODE),
            ("XlatVedFaultDumpGuard", va_fault_dump, sz_fault_dump, 0x1400A4B90),
            ("XlatVedDeInitVideoCore", va_deinit_core, sz_deinit_core, 0x1407DE3F0),
        ):
            fo_fn = pe_v.get_offset_from_rva(fn_va - IMAGE_BASE)
            fn_tgts = {
                int(i.op_str.lstrip("#"), 16)
                for i in md.disasm(pe_v.__data__[fo_fn : fo_fn + fn_sz], fn_va)
                if i.mnemonic in ("b", "bl")
            }
            assert orig_va in fn_tgts, f"{fn_name} missing target 0x{orig_va:x}: {fn_tgts}"

        signed_chk = pe_v.OPTIONAL_HEADER.CheckSum
        print(
            f"  [PASS] v121 PE + v119/v120 P0/P1/P2 + Path B + VPU invariants verified: "
            f"Ver={DRIVER_VER_STR}, CheckSum=0x{signed_chk:08X}, 13 sections, DVRT 12:0x30B0 intact"
        )
        return signed_chk
    finally:
        pe_v.close()


def main() -> int:
    if not SRC_V78_SYS.is_file():
        print(f"ERROR: source v78 KMD missing: {SRC_V78_SYS}", file=sys.stderr)
        return 1
    if not SRC_V120_DIR.is_dir():
        print(f"ERROR: source v120 prod dir missing: {SRC_V120_DIR}", file=sys.stderr)
        return 1

    # Fail-closed verification of read-only v120 inputs
    assert sha256_file(SRC_V120_DIR / "qcdxkm8480.sys") == EXPECTED_V120_SYS_SHA256
    assert sha256_file(SRC_V120_DIR / "qcdx8480.inf") == EXPECTED_V120_INF_SHA256
    assert sha256_file(SRC_V120_DIR / "qcdxext_crd8480" / "qcdxext_crd8480.inf") == EXPECTED_V120_CRD_INF_SHA256
    assert sha256_file(SRC_V120_DIR / "qcdxext_crd8480" / "qcdxkmext8480_CRD.bin") == EXPECTED_V120_CRD_BIN_SHA256

    WORK_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    print("[1/9] Compiling & auditing -O2 standalone ARM64 .xlat (VPU35 v119 + StandbyGuard + 3nm DP PHY v120)...")
    xlat_blob, syms = compile_and_audit_xlat_v121()
    va_on_write = syms["XlatOnWrite"][0]
    va_on_read = syms["XlatOnRead"][0]
    va_vcm_map = syms["XlatCallVcmMap"][0]
    va_vcm_unmap = syms["XlatCallVcmUnmap"][0]
    va_disp_guard, sz_disp_guard = syms["XlatDecodeDisplayIntrGuard"]
    va_pil_unload = syms["XlatVedPilUnload"][0]
    va_init_core = syms["XlatVedInitVideoCore"][0]
    va_proc_intr = syms["XlatVedProcessInterrupts"][0]
    va_vidlib_intr = syms["XlatVidlibDecodeAndClearInterrupts"][0]
    va_ved_dec_intr = syms["XlatVedDecodeAndClearInterrupts"][0]
    va_fault_dump = syms["XlatVedFaultDumpGuard"][0]
    va_deinit_core = syms["XlatVedDeInitVideoCore"][0]

    print(f"[2/9] Preparing pristine v78 KMD copy in {BUILD_DIR} (v119/v120/extracted/DSDT untouched)...")
    tmp_src = BUILD_DIR / "qcdxkm8480_v78_copy.sys"
    shutil.copy2(SRC_V78_SYS, tmp_src)

    buf = bytearray(strip_pe_signature(tmp_src))
    pe = pefile.PE(data=bytes(buf), fast_load=False)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    assert image_base == IMAGE_BASE
    prot = parse_pe_protected_ranges(pe, bytes(buf))
    cfg_rvas: set[int] = prot["cfg_rvas"]
    assert len(cfg_rvas) > 0
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    checked_ranges: list[tuple[int, int, str]] = []

    def dis1(va: int, word: int) -> str:
        insns = list(md.disasm(struct.pack("<I", word), va))
        return f"{insns[0].mnemonic} {insns[0].op_str}" if insns else f".word 0x{word:08x}"

    def check_zero_overlap(
        rva_start: int, rva_end: int, label: str, allow_exact_cfg_entry: bool = False
    ) -> None:
        for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
            for pr_start, pr_end, pr_name in prot[k]:
                if ranges_overlap(rva_start, rva_end, pr_start, pr_end):
                    raise RuntimeError(
                        f"OVERLAP GUARD: {label} [0x{rva_start:x}..0x{rva_end:x}) overlaps {k} {pr_name}"
                    )
        for cfg_rva in cfg_rvas:
            if ranges_overlap(rva_start, rva_end, cfg_rva, cfg_rva + 4):
                if allow_exact_cfg_entry and rva_start == cfg_rva and rva_end == cfg_rva + 4 and cfg_rva in DP3NM_GFIDS_WHITELIST:
                    continue
                raise RuntimeError(
                    f"GFIDS OVERLAP GUARD: {label} [0x{rva_start:x}..0x{rva_end:x}) hits GFIDS entry 0x{cfg_rva:x}"
                )
        checked_ranges.append((rva_start, rva_end, label))

    def patch_word(
        va: int, exp_w: int, new_w: int, desc: str, allow_exact_cfg_entry: bool = False
    ) -> None:
        rva = va - image_base
        check_zero_overlap(rva, rva + 4, desc, allow_exact_cfg_entry=allow_exact_cfg_entry)
        foff = pe.get_offset_from_rva(rva)
        assert foff is not None, f"RVA 0x{rva:x} unmapped ({desc})"
        cur_w = struct.unpack_from("<I", buf, foff)[0]
        if cur_w != exp_w:
            raise RuntimeError(
                f"FAIL-CLOSED MISMATCH at 0x{va:x} ({desc}): got 0x{cur_w:08x} ({dis1(va, cur_w)}), "
                f"expected 0x{exp_w:08x} ({dis1(va, exp_w)})"
            )
        struct.pack_into("<I", buf, foff, new_w)
        print(f"  0x{va:x} (foff 0x{foff:x}): {dis1(va, cur_w):34s} -> {dis1(va, new_w):34s} | {desc}")

    def patch_qword(va: int, exp_q: int, new_q: int, desc: str) -> None:
        rva = va - image_base
        check_zero_overlap(rva, rva + 8, desc)
        foff = pe.get_offset_from_rva(rva)
        assert foff is not None, f"RVA 0x{rva:x} unmapped ({desc})"
        cur_q = struct.unpack_from("<Q", buf, foff)[0]
        if cur_q != exp_q:
            raise RuntimeError(
                f"FAIL-CLOSED MISMATCH at 0x{va:x} ({desc}): got 0x{cur_q:016x}, expected 0x{exp_q:016x}"
            )
        struct.pack_into("<Q", buf, foff, new_q)
        print(f"  0x{va:x} (foff 0x{foff:x}): 0x{cur_q:016x} -> 0x{new_q:016x} | {desc}")

    text_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"][0]
    dx_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b"DxKmdAto"][0]
    crt_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".CRT"][0]
    assert dx_sec.Misc_VirtualSize == 0x128 and dx_sec.SizeOfRawData == 0x200
    assert crt_sec.Misc_VirtualSize == 0x8 and crt_sec.SizeOfRawData == 0x200
    assert crt_sec.Characteristics == 0x48000040
    p9z_slack_rva = VA_P9Z_CAVE - image_base
    p9z_slack_end_rva = VA_P9Z_SLACK_END - image_base
    assert text_sec.VirtualAddress <= p9z_slack_rva and p9z_slack_end_rva <= (
        text_sec.VirtualAddress + text_sec.Misc_VirtualSize
    )
    struct.pack_into("<I", buf, dx_sec.get_file_offset() + 8, 0x1F0)
    struct.pack_into("<I", buf, crt_sec.get_file_offset() + 8, 0x1C0)
    struct.pack_into("<I", buf, crt_sec.get_file_offset() + 36, 0xC8000040)

    print("[3/9] Applying 100% of v120 KMD + NEW v121 INTERNAL DISPLAY0 MDSS patches...")
    # 3a. VPU35 C2 HFIv2 + Display Standby Anti-Storm Guard hooks
    for va, exp_w, new_w, desc in (
        (VA_TRY_WRITE, PACIBSP, enc_b(VA_TRY_WRITE, va_on_write), f"[P12a] TryWrite -> b XlatOnWrite (0x{va_on_write:x})"),
        (VA_TRY_READ, PACIBSP, enc_b(VA_TRY_READ, va_on_read), f"[P12b] TryRead  -> b XlatOnRead  (0x{va_on_read:x})"),
        (VA_ORIG_WRITE + 0, 0x00000000, PACIBSP, "[P12c+0] OrigWriteTramp: pacibsp"),
        (VA_ORIG_WRITE + 4, 0x00000000, enc_b(VA_ORIG_WRITE + 4, VA_TRY_WRITE + 4), "[P12c+4] OrigWriteTramp: b TryWrite+4"),
        (VA_ORIG_READ + 0, 0x00000000, PACIBSP, "[P12d+0] OrigReadTramp: pacibsp"),
        (VA_ORIG_READ + 4, 0x00000000, enc_b(VA_ORIG_READ + 4, VA_TRY_READ + 4), "[P12d+4] OrigReadTramp: b TryRead+4"),
        (VA_VCM_MAP_CALL, ARM64_BLR_X15, enc_bl(VA_VCM_MAP_CALL, va_vcm_map), f"[P12e] VedMapMemRegion -> bl XlatCallVcmMap (0x{va_vcm_map:x})"),
        (VA_VCM_UNMAP_CALL, ARM64_BLR_X15, enc_bl(VA_VCM_UNMAP_CALL, va_vcm_unmap), f"[P12f] VedUnmapMemRegion -> bl XlatCallVcmUnmap (0x{va_vcm_unmap:x})"),
        (VA_DISP_INTR_CALL, ORIG_DISP_INTR_BL, enc_bl(VA_DISP_INTR_CALL, va_disp_guard), f"[FIX-MDSS-STANDBY-IRQ] DxKmDdiInterruptRoutine -> bl XlatDecodeDisplayIntrGuard (0x{va_disp_guard:x})"),
        (VA_VED_PIL_UNLOAD_CALL, ORIG_VED_PIL_UNLOAD_BL, enc_bl(VA_VED_PIL_UNLOAD_CALL, va_pil_unload), f"[FIX-VPU-PRE-PAS-SHUTDOWN] VedDeInitVideoCore -> bl XlatVedPilUnload (0x{va_pil_unload:x})"),
    ):
        patch_word(va, exp_w, new_w, desc)
    for va, exp_w, desc in VED_INIT_CORE_CALLS:
        patch_word(va, exp_w, enc_bl(va, va_init_core), f"{desc} (0x{va_init_core:x})")
    for va, exp_w, desc in VED_PROC_INTR_CALLS:
        patch_word(va, exp_w, enc_bl(va, va_proc_intr), f"{desc} (0x{va_proc_intr:x})")
    patch_word(
        VA_VIDLIB_INTR_CALL,
        ORIG_VIDLIB_INTR_BL,
        enc_bl(VA_VIDLIB_INTR_CALL, va_vidlib_intr),
        f"[FIX-VPU-DIRQL-ISR-1] DxKmDdiInterruptRoutine -> bl XlatVidlibDecodeAndClearInterrupts (0x{va_vidlib_intr:x})",
    )
    patch_word(
        VA_VED_DECODE_INTR,
        PACIBSP,
        enc_b(VA_VED_DECODE_INTR, va_ved_dec_intr),
        f"[FIX-VPU-DIRQL-ISR-2] VedDecodeAndClearInterrupts -> b XlatVedDecodeAndClearInterrupts (0x{va_ved_dec_intr:x})",
        allow_exact_cfg_entry=True,
    )
    patch_word(VA_ORIG_VED_DECODE + 0, 0x00000000, PACIBSP, "[FIX-VPU-DIRQL-TRAMP+0] OrigVedDecodeTramp: pacibsp")
    patch_word(
        VA_ORIG_VED_DECODE + 4,
        0x00000000,
        enc_b(VA_ORIG_VED_DECODE + 4, VA_VED_DECODE_INTR + 4),
        "[FIX-VPU-DIRQL-TRAMP+4] OrigVedDecodeTramp: b VedDecodeAndClearInterrupts+4",
    )
    for va, exp_w, desc in VED_FAULT_DUMP_CALLS:
        patch_word(va, exp_w, enc_bl(va, va_fault_dump), f"{desc} (0x{va_fault_dump:x})")
    patch_word(
        VA_VED_DEINIT_CORE_CALL,
        ORIG_VED_DEINIT_CORE_BL,
        enc_bl(VA_VED_DEINIT_CORE_CALL, va_deinit_core),
        f"[FIX-VPU-DEINIT-GUARD] VedPreResetEngine -> bl XlatVedDeInitVideoCore (0x{va_deinit_core:x})",
    )

    # 3b. XLAT_CRT_SLOT (.CRT+0x100, 64 B) + DP_XLAT_SLOT (.CRT+0x140, 128 B, v3 + FeatureFlags=0x7F)
    crt_rva = VA_CRT_SLOT - image_base
    check_zero_overlap(crt_rva, crt_rva + 64, "XLAT_CRT_SLOT")
    crt_foff = pe.get_offset_from_rva(crt_rva)
    assert crt_foff is not None and all(b == 0 for b in buf[crt_foff : crt_foff + 64])
    struct.pack_into("<IIQII", buf, crt_foff, XLAT_MAGIC_V2, XLAT_VERSION_V2, 0, 0, 0)

    dp_slot_rva = VA_DP_XLAT_SLOT - image_base
    check_zero_overlap(dp_slot_rva, dp_slot_rva + 128, "DP_XLAT_SLOT")
    dp_slot_foff = pe.get_offset_from_rva(dp_slot_rva)
    assert dp_slot_foff is not None and all(b == 0 for b in buf[dp_slot_foff : dp_slot_foff + 128])
    struct.pack_into("<II", buf, dp_slot_foff, DP_XLAT_MAGIC, DP_XLAT_VERSION_V120)
    struct.pack_into("<I", buf, dp_slot_foff + 0x7C, DP_XLAT_FEATURES_V120)

    # 3c-3e. [P13], [P14], [FIX-KMD1..5]
    for va, exp_w, new_w, desc in (
        (0x14080B2F0, 0x52A0111B, 0x52A011DB, "[P13-1] VP9 PERSIST mov w27, #0x880000 -> #0x8e0000"),
        (0x14080B47C, 0x52A01101, 0x52A011C1, "[P13-2] VP9 PERSIST mov w1,  #0x880000 -> #0x8e0000"),
        (0x14080B4AC, 0x52A01104, 0x52A011C4, "[P13-3] VP9 PERSIST mov w4,  #0x880000 -> #0x8e0000"),
        (0x14080B6EC, 0x1140F529, 0x1142D529, "[P14] HEVC PERSIST #0x3d,lsl#12 -> #0xb5,lsl#12"),
        (0x1407DC540, 0x11400509, 0x11410509, "[FIX-KMD1-1] BUF_1B0 offset #1,lsl#12 -> #0x41,lsl#12"),
        (0x1407DC550, 0x91400508, 0x91410508, "[FIX-KMD1-2] BUF_1B0 offset #1,lsl#12 -> #0x41,lsl#12"),
    ):
        patch_word(va, exp_w, new_w, desc)

    check_zero_overlap(p9z_slack_rva, p9z_slack_end_rva, "[FIX-KMD2] reclaimed .text slack")
    p9z_slack_foff = pe.get_offset_from_rva(p9z_slack_rva)
    assert p9z_slack_foff is not None
    assert struct.unpack_from("<I", buf, p9z_slack_foff)[0] == 0x7100071F
    assert struct.unpack_from("<I", buf, p9z_slack_foff + (VA_P9Z_SLACK_END - VA_P9Z_CAVE) - 4)[0] == 0x17FB4A08
    p9z_new_insns = [
        0x3200035A,
        0x36F80040,
        enc_b(0x1402C7F48, 0x1407D6F5C),
        0xF9401BE0,
        0xF94017E1,
        enc_bl(0x1402C7F54, 0x1407D3200),
        0x37F80040,
        0x321F035A,
        enc_b(0x1402C7F60, 0x1407D6F5C),
    ]
    for i, w in enumerate(p9z_new_insns):
        struct.pack_into("<I", buf, p9z_slack_foff + i * 4, w)
    rem_start = len(p9z_new_insns) * 4
    rem_len = (VA_P9Z_SLACK_END - VA_P9Z_CAVE) - rem_start
    buf[p9z_slack_foff + rem_start : p9z_slack_foff + rem_start + rem_len] = b"\x00" * rem_len
    patch_word(0x1407D6F58, 0x14004B9A, enc_b(0x1407D6F58, VA_P9Z_CAVE), "[FIX-KMD2] Repoint [P9z] -> 0x1402c7f40")
    for i, exp_w in enumerate(P9Z_OLD_EXPECTED):
        patch_word(VA_P9Z_OLD_BASE + i * 4, exp_w, ARM64_NOP, f"[FIX-KMD2] NOP-clean old [P9z] word[{i}]")
    patch_word(0x140077498, ARM64_NOP, 0x35001228, "[FIX-KMD3] Restore VedPreResetEngine cbnz w8")
    patch_word(0x1402C8D58, 0x52800075, ARM64_NOP, "[FIX-KMD4-1] Clean dead mov w21,#3 -> nop")
    patch_word(0x1407D32D0, enc_b(0x1407D32D0, VA_DEAD_FOTHK_STUB), 0x52802327, "[FIX-KMD4-2] Restore mov w7,#0x119")
    patch_word(0x140073AA0, 0x36300088, ARM64_NOP, "[FIX-KMD5a] Vidlib_DecodeAndClearInterrupts(multi): tbz w8,#6 -> nop")
    patch_word(0x140071AB4, 0x36300088, ARM64_NOP, "[FIX-KMD5b] VedDecodeAndClearInterrupts(single/Node3): tbz w8,#6 -> nop")
    for i, exp_w in enumerate(DEAD_FOTHK_EXPECTED):
        patch_word(VA_DEAD_FOTHK_STUB + i * 4, exp_w, 0x00000000, f"[FIX-KMD4-3] Zero dead fothk word[{i}]")

    # 3f. v102 OLED / DRR / PixelClock / SeamlessFPS (DSIAVRSupported=1 @ 0x2C86F0 untouched)
    fo_avr = pe.get_offset_from_rva(0x2C86F0)
    assert struct.unpack_from("<I", buf, fo_avr)[0] == 0xB92372C8, "0x2C86F0 must stay DSIAVRSupported=1!"
    caves = build_caves()
    for va, exp_w, new_w, desc in (
        (image_base + 0x2C8790, 0xB92706C8, 0xB92706DF, "v102 P12a-2: LTMEnable=0"),
        (image_base + 0x2C87B0, 0xA8C17BFD, enc_b(0x2C87B0, VA_CAVE_PANELCFG), "v102 P12a-3: PanelCfg -> CABL/AB=0"),
        (image_base + 0x2C8968, 0x528004C8, enc_b(0x2C8968, VA_CAVE_PIXCLK), "v102 P12b: GetModeInfo -> exact PixelClock"),
        (image_base + 0x2C8B04, 0x53107C21, enc_b(0x2C8B04, VA_CAVE_SETMODE), "v102 P12c-1: SetMode -> sync DSIRefreshRate"),
        (image_base + 0x12A6BC, 0x54000201, enc_b(0x12A6BC, VA_CAVE_SEAMLESS), "v102 P12c-2: ds_commitDisplayLevel -> seamless FPS"),
    ):
        patch_word(va, exp_w, new_w, desc)
    for name in ("CAVE_PANELCFG", "CAVE_PIXCLK", "CAVE_SETMODE", "CAVE_SEAMLESS", "CAVE_DRR_ACT"):
        rva, blob = caves[name]
        check_zero_overlap(rva, rva + len(blob), f"v102 {name}")
        fo = pe.get_offset_from_rva(rva)
        assert bytes(buf[fo : fo + len(blob)]) == b"\x00" * len(blob), f"{name} slack not zero!"
    for name, (rva, blob) in caves.items():
        if name not in ("CAVE_PANELCFG", "CAVE_PIXCLK", "CAVE_SETMODE", "CAVE_SEAMLESS", "CAVE_DRR_ACT"):
            check_zero_overlap(rva, rva + len(blob), f"v102 {name}")
        fo = pe.get_offset_from_rva(rva)
        buf[fo : fo + len(blob)] = blob

    # 3g. v118 SM8750 3nm DP PHY + DPTX0 Clock + Multi-Orientation + HPD OUT (0x91)
    check_zero_overlap(RVA_DP_PHY_RES, RVA_DP_PHY_RES + 8, "[DP-3NM-RES] DP PHY PA/Size")
    fo_res = pe.get_offset_from_rva(RVA_DP_PHY_RES)
    assert struct.unpack_from("<II", buf, fo_res) == (0x00FD0000, 0x00020000)
    struct.pack_into("<II", buf, fo_res, 0x088E8000, 0x00004000)

    check_zero_overlap(RVA_DPTX0_LINK_DPIN_CLK, RVA_DPTX0_LINK_DPIN_CLK + 4, "[DP-3NM-CLK] DPTX0 link dpin clk 0x838C -> 0x8200")
    fo_clk = pe.get_offset_from_rva(RVA_DPTX0_LINK_DPIN_CLK)
    assert struct.unpack_from("<I", buf, fo_clk)[0] == ORIG_DPTX0_LINK_DPIN_CLK
    struct.pack_into("<I", buf, fo_clk, NEW_DPTX0_LINK_DPIN_CLK)

    patch_word(VA_DP_VER_GATE, ORIG_DP_VER_GATE, ARM64_NOP, "[DP-3NM-VER] HAL_DP_PhyFxnsInit b.hi -> nop (v1.5.1)")
    for rva, sym_name, desc in DP3NM_HAL_HOOKS:
        va = image_base + rva
        tgt_va = syms[sym_name][0]
        patch_word(va, PACIBSP, enc_b(va, tgt_va), f"{desc} -> b {sym_name} (0x{tgt_va:x})", allow_exact_cfg_entry=True)

    va_acpi_map = syms["Dp3nm_MapAcpiEventToDispId"][0]
    va_hpd_hook = syms["Dp3nm_HookSetHpdInfo"][0]
    patch_word(VA_ACPI_MAP_ENTRY, ORIG_ACPI_MAP_W0, enc_b(VA_ACPI_MAP_ENTRY, va_acpi_map), f"[DP-HPD-1] MapAcpiEvent -> b Dp3nm_MapAcpiEventToDispId (0x{va_acpi_map:x})")
    patch_qword(VA_ACPI_HPD_IN_MASK, ORIG_ACPI_HPD_IN_MASK, NEW_ACPI_HPD_IN_MASK, "[DP-HPD-2] ACPI HPD IN 64-bit mask -> 0x0002000000000075")
    patch_word(VA_ACPI_HPD_OUT_SUB, ORIG_ACPI_HPD_OUT_SUB, NEW_ACPI_HPD_OUT_SUB, "[DP-HPD-3] ACPI HPD OUT sub w8, w1, #0x93 -> #0x91")
    patch_word(VA_ACPI_HPD_OUT_CMP, ORIG_ACPI_HPD_OUT_CMP, NEW_ACPI_HPD_OUT_CMP, "[DP-HPD-4] ACPI HPD OUT cmp w8, #0x3d -> #0x3f")
    patch_qword(VA_ACPI_HPD_OUT_MASK, ORIG_ACPI_HPD_OUT_MASK, NEW_ACPI_HPD_OUT_MASK, "[DP-HPD-5] ACPI HPD OUT 64-bit mask -> 0x8000800000000005")
    patch_word(VA_MDP_SET_HPD_IN_CALL, ORIG_MDP_SET_HPD_IN_BL, enc_bl(VA_MDP_SET_HPD_IN_CALL, va_hpd_hook), f"[DP-HPD-6] HPD IN  MDP_SetHpdInfo -> bl Dp3nm_HookSetHpdInfo (0x{va_hpd_hook:x})")
    patch_word(VA_MDP_SET_HPD_OUT_CALL, ORIG_MDP_SET_HPD_OUT_BL, enc_bl(VA_MDP_SET_HPD_OUT_CALL, va_hpd_hook), f"[DP-HPD-7] HPD OUT MDP_SetHpdInfo -> bl Dp3nm_HookSetHpdInfo (0x{va_hpd_hook:x})")

    # 3h. v119 Path B P0/P1/P2 KMD patches
    patch_word(VA_VMP01_CNT, ORIG_VMP01_CNT, NEW_VMP01_CNT, "[VM-P0-1] [P9z-2] mov w28, #6 -> #4 (decode-only)")
    tbl_len = len(VMP01_ORIG_ENTRIES) * VMP01_ENTRY_SZ
    check_zero_overlap(RVA_VMP01_TBL, RVA_VMP01_TBL + tbl_len, "[VM-P0-1] [P9z-2] codec table {1,3,5,7}")
    fo_tbl = pe.get_offset_from_rva(RVA_VMP01_TBL)
    for i, exp_ent in enumerate(VMP01_ORIG_ENTRIES):
        assert struct.unpack_from("<6I", buf, fo_tbl + i * VMP01_ENTRY_SZ) == exp_ent
    for i, new_ent in enumerate(VMP01_NEW_ENTRIES):
        struct.pack_into("<6I", buf, fo_tbl + i * VMP01_ENTRY_SZ, *new_ent)

    patch_word(VA_KM02_AV1E_SKIP, ORIG_KM02_AV1E_SKIP, NEW_KM02_AV1E_SKIP, "[KM-02/VM-P0-3a] UMDP AV1E fallback -> b 0x140737334")
    check_zero_overlap(RVA_KM03_BLTLIB_FAM, RVA_KM03_BLTLIB_FAM + 4, "[KM-03] BltLib FamilyId 0x0070D600 -> 0x0070D501")
    fo_km03 = pe.get_offset_from_rva(RVA_KM03_BLTLIB_FAM)
    assert struct.unpack_from("<I", buf, fo_km03)[0] == ORIG_KM03_BLTLIB_FAM
    struct.pack_into("<I", buf, fo_km03, NEW_KM03_BLTLIB_FAM)
    patch_word(VA_KM10_UBFX_1, ORIG_KM10_UBFX, NEW_KM10_UBFX, "[KM-10-1] GetDDRStats ubfx x9, x8, #0xe, #5 -> #0xd, #6")
    patch_word(VA_KM10_UBFX_2, ORIG_KM10_UBFX, NEW_KM10_UBFX, "[KM-10-2] GetDDRStats ubfx x9, x8, #0xe, #5 -> #0xd, #6")
    patch_word(VA_KM10_LSL1, ORIG_KM10_LSL1, NEW_KM10_LSL1, "[KM-10-3] GetDDRStats lsl x8, x8, #1 -> nop")

    # 3i. v120 External DP0 (dispId=4 / EXTERNAL1) KMD patches (5 sites)
    va_ip_hook = syms["Dp3nm_HookInitPanelParser"][0]
    patch_word(
        VA_INIT_PANEL_PARSER_CALL,
        ORIG_INIT_PANEL_PARSER_BL,
        enc_bl(VA_INIT_PANEL_PARSER_CALL, va_ip_hook),
        f"[DP-V120-2] DPDriver_DrvInstall initializePanelParser -> bl Dp3nm_HookInitPanelParser (0x{va_ip_hook:x})",
    )
    patch_word(VA_EXT_FSTATE_WAKE_SKIP, ORIG_EXT_FSTATE_WAKE_SKIP, NEW_EXT_FSTATE_WAKE_SKIP, "[DP-V120-3a] Branch B (EXT-only) F0 wake: restore mov w0, #1")
    patch_word(VA_EXT_FSTATE_WAKE_RET, ORIG_EXT_FSTATE_WAKE_RET, NEW_EXT_FSTATE_WAKE_RET, "[DP-V120-3b] Branch B (EXT-only) F0 tail: restore b #0x1400628d8")
    patch_word(VA_EXT_FSTATE_OFF_BIT2, ORIG_EXT_FSTATE_OFF_BIT2, NEW_EXT_FSTATE_OFF_BIT2, "[DP-V120-3c] Branch B (EXT-only) F3 off: restore str w8, [x22, #0x3b18]")
    patch_word(VA_EXT_FSTATE_OFF_SKIP, ORIG_EXT_FSTATE_OFF_SKIP, NEW_EXT_FSTATE_OFF_SKIP, "[DP-V120-3d] Branch B (EXT-only) F3 teardown: restore mov w0, w24")

    # 3j. NEW v121 INTERNAL DISPLAY0 Dual-DSI MDSS Patches ([DISP-P0-2] + [DISP-P2-2])
    patch_word(
        VA_TEAR_SYNC_HEIGHT,
        ORIG_TEAR_SYNC_HEIGHT,
        NEW_TEAR_SYNC_HEIGHT,
        "[DISP-P0-2a] TEAR-CHECK SYNC_HEIGHT 0x611 (1553) -> 0x628 (1576 = HX8874 VTotal)",
    )
    patch_word(
        VA_FPS_144_VSYNC_CNT,
        ORIG_FPS_144_VSYNC_CNT,
        NEW_FPS_144_VSYNC_CNT,
        "[DISP-P0-2b] SwitchHx8874Fps 144Hz vsync_cnt 0x54 (84) -> 0x55 (85 -> 143.33 Hz)",
    )
    patch_word(
        VA_AUTOREF_HOOK,
        ORIG_AUTOREF_HOOK,
        enc_b(VA_AUTOREF_HOOK, VA_CAVE_AUTOREF),
        f"[DISP-P0-2c] SwitchHx8874Fps AutoRefresh bit31 -> b CAVE_AUTOREF_CLR (0x{VA_CAVE_AUTOREF:x})",
    )
    cave_autoref_rva = VA_CAVE_AUTOREF - image_base
    cave_autoref_len = len(CAVE_AUTOREF_INSNS) * 4
    check_zero_overlap(cave_autoref_rva, cave_autoref_rva + cave_autoref_len, "[DISP-P0-2c] CAVE_AUTOREF_CLR (reclaimed .text slack)")
    cave_autoref_fo = pe.get_offset_from_rva(cave_autoref_rva)
    assert cave_autoref_fo is not None and bytes(buf[cave_autoref_fo : cave_autoref_fo + cave_autoref_len]) == b"\x00" * cave_autoref_len, (
        f"FAIL-CLOSED: CAVE_AUTOREF_CLR slack 0x{VA_CAVE_AUTOREF:x}..0x{VA_CAVE_AUTOREF+cave_autoref_len:x} is NOT all-zero!"
    )
    for i, w in enumerate(CAVE_AUTOREF_INSNS):
        struct.pack_into("<I", buf, cave_autoref_fo + i * 4, w)
    print(f"  0x{VA_CAVE_AUTOREF:x} (foff 0x{cave_autoref_fo:x}): wrote {cave_autoref_len} B CAVE_AUTOREF_CLR (INTF_1/2 bit31 defensive clear)")

    patch_word(
        VA_VBIF_NRT_W0,
        ORIG_VBIF_NRT_W0,
        NEW_VBIF_NRT_W0,
        "[DISP-P2-2a] VBIF_NRT (+0xB8200) guard: adrp x10 -> mov w0, #0",
    )
    patch_word(
        VA_VBIF_NRT_W1,
        ORIG_VBIF_NRT_W1,
        NEW_VBIF_NRT_W1,
        "[DISP-P2-2b] VBIF_NRT (+0xB8200) guard: ldr x9 -> ret",
    )

    print(
        f"  [PASS] Zero-Overlap Guard: {len(checked_ranges)} ranges x "
        f"(DVRT={len(prot['dvrt_ranges'])}, .reloc={len(prot['reloc_ranges'])}, "
        f"IAT={len(prot['iat_ranges'])}, GFIDS={len(cfg_rvas)} [9 whitelisted CFG entries]) = 0 unexpected overlaps!"
    )

    # 4. Run np05j_re_mcp preflight audit across ALL patch ranges + direct tool_patch_preflight_audit on ALL new v121 + v120/v119 sites!
    print(f"[4/9] Running np05j_re_mcp preflight audit across all {len(checked_ranges)} v121 patch ranges...")
    pe_re = re_mcp.PEImage(str(SRC_V78_SYS))
    re_dvrt = pe_re.dvrt_info()
    iat_rva, iat_sz = pe_re.dirs.get("IAT", (0, 0))
    direct_audit_rvas = {
        VA_TEAR_SYNC_HEIGHT - image_base,
        VA_FPS_144_VSYNC_CNT - image_base,
        VA_AUTOREF_HOOK - image_base,
        VA_CAVE_AUTOREF - image_base,
        VA_VBIF_NRT_W0 - image_base,
        VA_VBIF_NRT_W1 - image_base,
        VA_INIT_PANEL_PARSER_CALL - image_base,
        VA_EXT_FSTATE_WAKE_SKIP - image_base,
        VA_EXT_FSTATE_WAKE_RET - image_base,
        VA_EXT_FSTATE_OFF_BIT2 - image_base,
        VA_EXT_FSTATE_OFF_SKIP - image_base,
        VA_VMP01_CNT - image_base,
        RVA_VMP01_TBL,
        VA_KM02_AV1E_SKIP - image_base,
        RVA_KM03_BLTLIB_FAM,
        VA_KM10_UBFX_1 - image_base,
        VA_KM10_UBFX_2 - image_base,
        VA_KM10_LSL1 - image_base,
    }
    audit_records = []
    direct_mcp_verified = 0
    for rva_start, rva_end, label in checked_ranges:
        blen = rva_end - rva_start
        off = pe_re.rva_to_offset(rva_start)
        assert off is not None and off + blen <= len(pe_re.data), f"Out of bounds {label}"
        before = pe_re.data[off : off + blen]
        sec = pe_re.section_for_rva(rva_start)
        relocs = pe_re.reloc_entries_in_range(rva_start, blen)
        pdata = pe_re.pdata_entries_in_range(rva_start, blen)
        iat_ov = bool(iat_rva and iat_sz and rva_start < iat_rva + iat_sz and rva_end > iat_rva)
        dvrt_ov = False
        if re_dvrt.get("present") and re_dvrt.get("dvrt_rva"):
            drva = int(re_dvrt["dvrt_rva"], 16)
            dvrt_ov = rva_start <= drva < rva_end
        safe = (len(relocs) == 0) and (not iat_ov) and (not dvrt_ov)
        if rva_start in direct_audit_rvas:
            direct = re_mcp.tool_patch_preflight_audit({
                "pe_path": str(SRC_V78_SYS),
                "rva": hex(rva_start),
                "byte_len": blen,
            })
            assert direct["safe_for_patch"] == safe and direct["reloc_overlaps"] == relocs and direct["iat_overlap"] == iat_ov
            direct_mcp_verified += 1
        assert safe is True, f"PREFLIGHT FAILED for {label} @ 0x{rva_start:x}"
        assert relocs == [] and iat_ov is False and dvrt_ov is False
        audit_records.append({
            "label": label,
            "rva": f"0x{rva_start:06x}",
            "va": f"0x{image_base + rva_start:09x}",
            "file_offset": hex(off),
            "byte_len": blen,
            "section": sec["name"] if sec else None,
            "safe_for_patch": safe,
            "reloc_overlaps": relocs,
            "iat_overlap": iat_ov,
            "dvrt_overlap": dvrt_ov,
            "pdata_overlap_count": len(pdata),
            "is_all_zero_slack": all(b == 0 for b in before),
            "direct_tool_verified": rva_start in direct_audit_rvas,
        })
    assert direct_mcp_verified == len(direct_audit_rvas)

    bump_pe_version(buf, VER_LS_OLD, VER_LS_NEW)
    pe.close()

    # Append PE Section #13 `.xlat` (Option A, e_lfanew=0x80, DVRT 12:0x30B0 untouched)
    append_xlat_section_option_a(buf, xlat_blob)

    pe2 = pefile.PE(data=bytes(buf), fast_load=False)
    chk = pe2.generate_checksum()
    pe2.OPTIONAL_HEADER.CheckSum = chk
    lc = pe2.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
    assert pe2.FILE_HEADER.NumberOfSections == 13
    out_unsigned = bytes(pe2.write())
    pe2.close()
    print(f"[5/9] Verified 13-section PE (pre-sign CheckSum=0x{chk:08x}, DVRT 12:0x30B0 intact)")

    # 6. Clone complete 65-file v120 prod package -> out/qcdx8480_prod_v121/ (isolated copies, NO hardlinks!)
    print(f"[6/9] Cloning untouched 65-file v120 package -> {OUT_DIR} & signing qcdxkm8480.sys v121...")
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_CRD_DIR.mkdir(parents=True, exist_ok=True)

    skip_rels = {
        "qcdxkm8480.sys",
        "qcdx8480.inf",
        "qcdx8480.cat",
        "qcdxext_crd8480/qcdxkmext8480_CRD.bin",
        "qcdxext_crd8480/qcdxext_crd8480.inf",
        "qcdxext_crd8480/qcdxext_crd8480.cat",
    }
    for src_f in sorted(SRC_V120_DIR.rglob("*"), key=lambda p: str(p.relative_to(SRC_V120_DIR)).lower()):
        if not src_f.is_file():
            continue
        rel = src_f.relative_to(SRC_V120_DIR)
        if rel.as_posix() in skip_rels:
            continue
        dst_f = OUT_DIR / rel
        dst_f.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_f, dst_f)

    # Leaf-sign qcdxkm8480.sys v121 directly into OUT_DIR
    sign_pe_with_np05j_ca(
        out_unsigned,
        OUT_SYS,
        f"NP05J SM8750P EL1 qcdxkm8480.sys v{DRIVER_VER_STR} (PathB + VPU35-v119 + DP1.4-v120 + MDSS-DSI0-v121)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(OUT_SYS)])
    verify_simulation_v102(OUT_SYS)
    verify_standby_guard_disasm(OUT_SYS, va_disp_guard, sz_disp_guard)
    verify_dp_phy_v120_disasm(OUT_SYS, syms)
    verify_mdss_dsi0_v121_disasm(OUT_SYS)
    signed_chk = verify_v119_to_v121_kmd_invariants(OUT_SYS, syms)
    sys_sha = sha256_file(OUT_SYS)
    print(f"      qcdxkm8480.sys v121 SHA256 = {sys_sha} ({OUT_SYS.stat().st_size:,} B, CheckSum=0x{signed_chk:08X})")

    # 7. [DISP-P0-1] Build authentic SM8750P qcdxkmext8480_CRD.bin + bump qcdxext_crd8480.inf + rebuild qcdxext_crd8480.cat
    print("[7/9] Building authentic SM8750P qcdxkmext8480_CRD.bin + bumping qcdxext_crd8480.inf -> 32.0.181.121 & rebuilding CRD cat...")
    crd_meta = build_v121_crd_bin(
        SRC_V120_DIR / "qcdxext_crd8480" / "qcdxkmext8480_CRD.bin",
        OUT_CRD_BIN,
        CRD_PMCL_DIFF_PATH,
    )

    crd_inf_v120_txt, crd_inf_enc = read_inf_raw(SRC_V120_DIR / "qcdxext_crd8480" / "qcdxext_crd8480.inf")
    assert crd_inf_enc == "utf-16le-bom", f"Unexpected CRD INF encoding: {crd_inf_enc}"
    old_crd_ver_line = "DriverVer = 12/20/2026,32.0.181.119"
    new_ver_line = f"DriverVer = {DRIVER_DATE},{DRIVER_VER_STR}"
    assert crd_inf_v120_txt.count(old_crd_ver_line) == 1
    crd_inf_v121_txt = crd_inf_v120_txt.replace(old_crd_ver_line, new_ver_line, 1)
    out_crd_inf = OUT_CRD_DIR / "qcdxext_crd8480.inf"
    write_inf_raw(out_crd_inf, crd_inf_v121_txt, crd_inf_enc)
    rt_crd_txt, rt_crd_enc = read_inf_raw(out_crd_inf)
    assert rt_crd_enc == "utf-16le-bom" and rt_crd_txt.replace("\r\n", "\n") == crd_inf_v121_txt.replace("\r\n", "\n")

    CRD_INF_DIFF_PATH.write_text(
        "".join(
            difflib.unified_diff(
                crd_inf_v120_txt.replace("\r\n", "\n").splitlines(keepends=True),
                crd_inf_v121_txt.replace("\r\n", "\n").splitlines(keepends=True),
                fromfile="out/qcdx8480_prod_v120/qcdxext_crd8480/qcdxext_crd8480.inf",
                tofile="out/qcdx8480_prod_v121/qcdxext_crd8480/qcdxext_crd8480.inf",
            )
        ),
        encoding="utf-8",
    )

    crd_hwids = extract_inf_hwids(crd_inf_v121_txt)
    crd_entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_CRD_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    assert len(crd_entries) == 2, f"Expected 2 CRD catalog entries, got {len(crd_entries)}"
    out_crd_cat = OUT_CRD_DIR / "qcdxext_crd8480.cat"
    build_signed_cat_v2(crd_entries, crd_hwids, str(out_crd_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    # 8. Bump qcdx8480.inf (strictly 1-line DriverVer change; UTF-16LE+BOM+CRLF) + rebuild qcdx8480.cat
    print("[8/9] Bumping qcdx8480.inf -> 12/21/2026,32.0.181.121 & rebuilding CatalogVersion 2.0 qcdx8480.cat...")
    inf_v120_txt, inf_enc = read_inf_raw(SRC_V120_DIR / "qcdx8480.inf")
    assert inf_enc == "utf-16le-bom", f"Unexpected v120 INF encoding: {inf_enc}"
    old_main_ver_line = "DriverVer = 12/21/2026,32.0.181.120"
    assert inf_v120_txt.count(old_main_ver_line) == 1, "Expected exactly 1 DriverVer line in v120 qcdx8480.inf!"
    inf_v121_txt = inf_v120_txt.replace(old_main_ver_line, new_ver_line, 1)

    out_inf = OUT_DIR / "qcdx8480.inf"
    write_inf_raw(out_inf, inf_v121_txt, inf_enc)
    rt_txt, rt_enc = read_inf_raw(out_inf)
    assert rt_enc == "utf-16le-bom" and rt_txt.replace("\r\n", "\n") == inf_v121_txt.replace("\r\n", "\n")

    INF_DIFF_PATH.write_text(
        "".join(
            difflib.unified_diff(
                inf_v120_txt.replace("\r\n", "\n").splitlines(keepends=True),
                inf_v121_txt.replace("\r\n", "\n").splitlines(keepends=True),
                fromfile="out/qcdx8480_prod_v120/qcdx8480.inf",
                tofile="out/qcdx8480_prod_v121/qcdx8480.inf",
            )
        ),
        encoding="utf-8",
    )

    main_hwids = extract_inf_hwids(inf_v121_txt)
    main_entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    assert len(main_entries) == 61, f"Expected 61 catalog entries, got {len(main_entries)}"
    out_cat = OUT_DIR / "qcdx8480.cat"
    build_signed_cat_v2(main_entries, main_hwids, str(out_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    # 9. Full cryptographic & bit-identity verification across ALL 65 files
    print("[9/9] Verifying CatalogVersion 2.0 membership on ALL 40/40 PEs + 21/21 non-PEs + 2/2 CRD + bit-identity vs v120...")
    run_ossl(["verify", "-CAfile", str(CA_CRT), "-in", str(out_cat)])
    run_ossl(["verify", "-CAfile", str(CA_CRT), "-in", str(out_crd_cat)])

    cat_bytes = out_cat.read_bytes()
    pe_verified = []
    nonpe_verified = []
    for fname, fpath, _ in main_entries:
        p = Path(fpath)
        if fname.lower().endswith((".sys", ".dll", ".exe")):
            run_ossl(["verify", "-CAfile", str(CA_CRT), "-catalog", str(out_cat), "-in", str(p)])
            pe_verified.append(fname)
        else:
            assert flat_sha256(str(p)) in cat_bytes, f"Flat SHA256 missing in qcdx8480.cat for {fname}"
            assert flat_sha1(str(p)) in cat_bytes, f"Flat SHA1 missing in qcdx8480.cat for {fname}"
            assert (fname.lower() + "\x00").encode("utf-16le") in cat_bytes, f"File attr missing for {fname}"
            nonpe_verified.append(fname)
    assert len(pe_verified) == 40 and len(nonpe_verified) == 21

    crd_cat_bytes = out_crd_cat.read_bytes()
    crd_verified = []
    for fname in ("qcdxext_crd8480.inf", "qcdxkmext8480_CRD.bin"):
        p = OUT_CRD_DIR / fname
        assert flat_sha256(str(p)) in crd_cat_bytes, f"Flat SHA256 missing in CRD cat for {fname}"
        assert flat_sha1(str(p)) in crd_cat_bytes, f"Flat SHA1 missing in CRD cat for {fname}"
        assert (fname.lower() + "\x00").encode("utf-16le") in crd_cat_bytes, f"File attr missing in CRD cat for {fname}"
        crd_verified.append(fname)
    assert len(crd_verified) == 2

    all_v121_files = sorted(
        [p for p in OUT_DIR.rglob("*") if p.is_file()],
        key=lambda x: str(x.relative_to(OUT_DIR)).lower(),
    )
    all_v120_rels = sorted(
        [p.relative_to(SRC_V120_DIR).as_posix() for p in SRC_V120_DIR.rglob("*") if p.is_file()],
        key=str.lower,
    )
    all_v121_rels = [p.relative_to(OUT_DIR).as_posix() for p in all_v121_files]
    assert all_v121_rels == all_v120_rels and len(all_v121_files) == 65

    changed_files = []
    unchanged_count = 0
    sha_lines = []
    manifest_rows = []
    for p in all_v121_files:
        rel = p.relative_to(OUT_DIR).as_posix()
        d121 = sha256_file(p)
        d120 = sha256_file(SRC_V120_DIR / rel)
        sha_lines.append(f"{d121}  {rel}")
        manifest_rows.append({"path": rel, "size": p.stat().st_size, "sha256": d121, "changed_vs_v120": d121 != d120})
        if d121 != d120:
            changed_files.append(rel)
        else:
            unchanged_count += 1
    assert sorted(changed_files) == sorted(skip_rels), f"Unexpected changed files vs v120: {changed_files}"
    assert unchanged_count == 59

    SHA256SUMS_PATH.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")

    AUDIT_JSON.write_text(
        json.dumps(
            {
                "target_version": DRIVER_VER_STR,
                "target_date": DRIVER_DATE,
                "input_kmd_pe": str(SRC_V78_SYS),
                "input_kmd_sha256": sha256_file(SRC_V78_SYS),
                "baseline_v120_dir": str(SRC_V120_DIR),
                "output_dir": str(OUT_DIR),
                "total_files": len(all_v121_files),
                "changed_files_vs_v120": sorted(changed_files),
                "unchanged_bit_identical_vs_v120": unchanged_count,
                "qcdxkm8480_sys": {
                    "size": OUT_SYS.stat().st_size,
                    "sha256": sys_sha,
                    "presign_checksum": f"0x{chk:08x}",
                    "signed_checksum": f"0x{signed_chk:08x}",
                    "xlat_blob_bytes": len(xlat_blob),
                },
                "qcdx8480_inf": {
                    "size": out_inf.stat().st_size,
                    "sha256": sha256_file(out_inf),
                    "encoding": rt_enc,
                },
                "qcdx8480_cat": {
                    "size": out_cat.stat().st_size,
                    "sha256": sha256_file(out_cat),
                    "hwids": len(main_hwids),
                    "pe_catalog_verified": len(pe_verified),
                    "nonpe_catalog_verified": len(nonpe_verified),
                },
                "qcdxext_crd8480": {
                    "crd_bin": crd_meta,
                    "inf_size": out_crd_inf.stat().st_size,
                    "inf_sha256": sha256_file(out_crd_inf),
                    "cat_size": out_crd_cat.stat().st_size,
                    "cat_sha256": sha256_file(out_crd_cat),
                    "cat_hwids": len(crd_hwids),
                    "cat_verified_files": crd_verified,
                },
                "preflight_audit": {
                    "total_sites": len(audit_records),
                    "direct_tool_patch_preflight_audit_sites": direct_mcp_verified,
                    "all_safe_for_patch": all(r["safe_for_patch"] for r in audit_records),
                    "reloc_collisions": sum(len(r["reloc_overlaps"]) for r in audit_records),
                    "iat_collisions": sum(1 for r in audit_records if r["iat_overlap"]),
                    "dvrt_collisions": sum(1 for r in audit_records if r["dvrt_overlap"]),
                    "sites": audit_records,
                },
                "files": manifest_rows,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    print(
        f"\nDONE: NP05J qcdx8480 v{DRIVER_VER_STR} built & verified!\n"
        f"  Package dir:     {OUT_DIR} (65 files: 40/40 PE -catalog PASS, 21/21 non-PE PASS, 2/2 CRD PASS)\n"
        f"  Changed vs v120: 6 files ({', '.join(sorted(changed_files))}); 59/65 bit-identical to v120\n"
        f"  qcdxkm8480.sys:  {sys_sha} ({OUT_SYS.stat().st_size:,} B, CheckSum=0x{signed_chk:08X})\n"
        f"  qcdx8480.inf:    {sha256_file(out_inf)} ({out_inf.stat().st_size:,} B)\n"
        f"  qcdx8480.cat:    {sha256_file(out_cat)} ({out_cat.stat().st_size:,} B)\n"
        f"  CRD.bin:         {crd_meta['output_sha256']} ({crd_meta['output_size']:,} B)\n"
        f"  CRD.inf:         {sha256_file(out_crd_inf)} ({out_crd_inf.stat().st_size:,} B)\n"
        f"  CRD.cat:         {sha256_file(out_crd_cat)} ({out_crd_cat.stat().st_size:,} B)\n"
        f"  PMCL diff:       {CRD_PMCL_DIFF_PATH}\n"
        f"  SHA256SUMS.txt:  {SHA256SUMS_PATH}\n"
        f"  Audit JSON:      {AUDIT_JSON}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
