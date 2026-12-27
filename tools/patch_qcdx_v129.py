#!/usr/bin/env python3
"""
patch_qcdx_v129.py — Fail-Closed Production Builder for NP05J SM8750P
qcdx8480 v32.0.181.129 (qcdx8480 + qcdxext_crd8480 version sync):

Preserves 100% of verified v32.0.181.125 (VPU35 StageInFlight zero-leak, VP9 Unified DPB,
UBWC_STRIDE_SCANLINE all-4-codec parity, DRR Allowlist [60/90/120/144/165 Hz], DRR
CAVE_SEAMLESS_P1 stuck-at-60 recovery, Dead-VPU 0x1003->0x1001 cold recovery, 14-prop
Master Encoder Config, EDID_EXT1 untouched, StandbyGuard GSIV 0x73, 3nm DP PHY v2 +
DP-V120-1/2/3, MDSS DSI0 v121, Tier B1/C1/C2 Adreno 830, KM-02/03/10/11) WITH 3 major
verified upgrades:

  1. VPU35 H.264 / HEVC Hardware Encode Fixes (.xlat — 0 new PE patch sites):
     - Fix E1: Pre-scan HFI_PROP_PICTURE_TYPE (0x03000162) before HFI_CMD_BUFFER in XlatOnRead,
       eliminating 1-frame off-by-one IDR/P lag & stale IDR leak; map IDR|I|CRA|BLA -> 1, B -> 4, P -> 2.
     - Fix E2: Send HFI_CMD_DRAIN with HFI_HOST_FLAGS_NON_DISCARDABLE (0x04, flags=0x07),
       add 8-slot EncRxQ multi-event FIFO + EncDrainAcked + XlatEncHasInflightOut + *pOutPending=1
       chaining, eliminating the 9.58s EOS (0x11004) deadlock & LAST+data_size>0 drop.
     - Fix E3: Exact HFI Gen2 enum parity for HFI_PROP_QUALITY_MODE (1=MAX_QUALITY, 2=POWER_SAVE)
       and HFI_PROP_SEQ_HEADER_MODE (1=SEPARATE, 4=PREFIX_WITH_SYNC_FRAME, 2=JOINED).

  2. DPU 12.0 Hardware LTM ("Change brightness based on content" Genuine Enablement):
     - Revert RVA 0x143130 (FileOff 0x141730): keep stock ubfx w9, w0, #3, #1 (0x53030C09)
       so SmoothBrightness works and AdaptiveBrightness (0x143070) stays advertised via Bit 31 LTM.
     - Enable LTMEnable = 1 at RVA 0x2C8790 (FileOff 0x2C6D90): keep stock str w8, [x22, #0x2704]
       (0xB92706C8, w8==1 from 0x2C8788) instead of v102..v125 str wzr; keep CAVE_PANELCFG
       (0x2C8DB0: AdaptiveBrightnessFeature=0, CABLEnable=0) so CABL remains OFF.
     - Direct AHB MMIO for LTM (REGDMA v3.0 safe guard) at RVA 0x582828 (FileOff 0x580228, .data
       sLutDmaCfg.uFeatureMask): 0x000001CB -> 0x0000014B (clears bit 7 LTM REGDMA so
       dsLTM_Config_VLUT uses verified direct AHB MMIO to LTM_0..3 @ +0x6A300).

  3. SM8750P Low-OPP qcdxkmbase8480_ma_107.bin (Option A: P7=222 MHz @ 0x34, P8=160 MHz @ 0x32,
     P9=0 Hz sentinel, +302 B -> 116,434 B) + INF GpuResetValue=222000000 + hardlinked >= 1 MiB
     unchanged companion DLLs from v125 -> v126.

NEVER modifies extracted/, out/qcdx8480_prod_v122..v125/, or out/np05j_driver_staging/.
"""
from __future__ import annotations

import copy
import difflib
import json
import os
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
SRC_V125_DIR = ROOT / "out" / "qcdx8480_prod_v125"
XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat"
WORK_DIR = ROOT / "scratch" / "qcdx_v129_work"
BUILD_DIR = WORK_DIR / "xlat_build"
OUT_DIR = ROOT / "out" / "qcdx8480_prod_v129"
OUT_SYS = OUT_DIR / "qcdxkm8480.sys"
OUT_MA107 = OUT_DIR / "qcdxkmbase8480_ma_107.bin"
OUT_CRD_DIR = OUT_DIR / "qcdxext_crd8480"
AUDIT_JSON = WORK_DIR / "v129_preflight_audit.json"
SHA256SUMS_PATH = WORK_DIR / "SHA256SUMS.txt"
INF_DIFF_PATH = WORK_DIR / "qcdx8480_inf_v125_to_v129.diff"
CRD_INF_DIFF_PATH = WORK_DIR / "qcdxext_crd8480_inf_v125_to_v129.diff"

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
    enc_bl,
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
)
from patch_qcdx_v101 import (  # noqa: E402
    VA_CAVE_DRR_ACT,
    VA_CAVE_PANELCFG,
    VA_CAVE_PIXCLK,
    VA_CAVE_SETMODE,
    build_caves as build_caves_v101,
)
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
from patch_qcdx_v121 import (  # noqa: E402
    EDID_EXT1_LEN,
    NEW_TEAR_SYNC_HEIGHT,
    NEW_VBIF_NRT_W0,
    NEW_VBIF_NRT_W1,
    ORIG_TEAR_SYNC_HEIGHT,
    ORIG_VBIF_NRT_W0,
    ORIG_VBIF_NRT_W1,
    VA_EDID_EXT1_BASE,
    VA_TEAR_SYNC_HEIGHT,
    VA_VBIF_NRT_W0,
    VA_VBIF_NRT_W1,
)
from patch_qcdx_v122 import (  # noqa: E402
    NEW_IFPC_HYST,
    NEW_KM11_LIT,
    NEW_KM11_MOV,
    ORIG_IFPC_HYST,
    ORIG_KM11_LIT,
    ORIG_KM11_MOV,
    VA_IFPC_HYST,
    VA_KM11_LIT,
    VA_KM11_MOV,
)
from patch_qcdx_v123 import (  # noqa: E402
    ORIG_POSTMODE_HOOK,
    ORIG_SEAMLESS_HOOK,
    RVA_CAVE_AUTOREF,
    RVA_CAVE_CMD_NO_INTF,
    RVA_CAVE_SEAMLESS_P1,
    RVA_CAVE_SEAMLESS_P2,
    RVA_POSTMODE_HOOK,
    RVA_SEAMLESS_HOOK,
    RVA_SWITCH_FPS,
    SWITCH_FPS_LEN,
    run_ossl,
    sha256_file,
)
from patch_qcdx_v125 import (  # noqa: E402
    CAVE_SEAMLESS_P1_V125_LEN,
    NEW_DRR_ALLOWLIST,
    ORIG_BRIGHTNESS_CABC_CAP,
    ORIG_DRR_ALLOWLIST,
    RVA_BRIGHTNESS_CABC_CAP,
    RVA_DRR_ALLOWLIST,
    VA_BRIGHTNESS_CABC_CAP,
    build_v125_drr_patches,
)

# ============================================================================
# v126 Version & Read-Only v125 Baseline Invariants
# ============================================================================
DRIVER_DATE = "12/22/2026"
DRIVER_VER_STR = "32.0.181.129"
VER_LS_NEW = 0x00B50081  # 181.129

EXPECTED_V125_SYS_SHA256 = "30b2060d4b871245c44c139a011200bcdbd8af597db88596c4b11ee97657aa2a"
EXPECTED_V125_INF_SHA256 = "893efaa11a5dd37bc296af6a476ed6dd5591fb65bed26a382c2615315c4a331b"
EXPECTED_V125_CAT_SHA256 = "5f9c43ebbff525496ca1e6bf46f1d66b2ad50ca00fc3cb539578030c0278f1f2"
EXPECTED_V125_MA107_SHA256 = "b6290e2733ed7305a2d7aea1f9e2331be79570f65a9e21eb00b06e438d444257"
EXPECTED_V125_CRD_INF_SHA256 = "816b50c0d2959848bb02cfa5991315f81ea03f9dade94d012450c31183c856b3"
EXPECTED_V125_CRD_CAT_SHA256 = "41483ee20422ea6d518697586b41dc66856949c7e2b4c93bf5ca747839679153"
EXPECTED_V125_CRD_BIN_SHA256 = "9ac45b7127bee1636899917dca3ff1a4ac2230a77a5edda12cf371a81a3362b4"

# ============================================================================
# NEW v126 DPU 12.0 Hardware LTM Patch Constants
# ============================================================================
# 1. RVA 0x143130: Reverted to stock ubfx w9, w0, #3, #1 (0x53030C09) — SmoothBrightness intact!
# 2. RVA 0x2C8790: Reverted to stock str w8, [x22, #0x2704] (0xB92706C8) — LTMEnable = 1!
RVA_LTM_ENABLE = 0x2C8790
VA_LTM_ENABLE = IMAGE_BASE + RVA_LTM_ENABLE
STOCK_LTM_ENABLE_MOV = 0x52800028  # mov w8, #1 @ 0x2C8788
STOCK_LTM_ENABLE_STR = 0xB92706C8  # str w8, [x22, #0x2704] @ 0x2C8790

# 3. RVA 0x582828 (.data sLutDmaCfg.uFeatureMask): clear bit 7 (0x80) LTM REGDMA -> direct AHB MMIO
RVA_LUTDMA_FEATURE_MASK = 0x582828
VA_LUTDMA_FEATURE_MASK = IMAGE_BASE + RVA_LUTDMA_FEATURE_MASK
ORIG_LUTDMA_FEATURE_MASK = 0x000001CB
NEW_LUTDMA_FEATURE_MASK = 0x0000014B

# ============================================================================
# Exact SM8750P Live AOP ARC gfx.lvl VLVL Allowlist (from CODERAM.BIN ARC[5])
# ============================================================================
LIVE_SM8750P_GFX_LVL = {
    0x000, 0x032, 0x034, 0x038, 0x03C, 0x040, 0x050, 0x080,
    0x090, 0x0C0, 0x0E0, 0x100, 0x140, 0x1A0, 0x1C0, 0x1C4,
}


# ============================================================================
# Strict Lossless Windows ACPI_EVAL_OUTPUT_BUFFER ('AeoB') Parser & Serializer
# ============================================================================
def parse_aeob_exact(blob: bytes) -> list[tuple[str, Any]]:
    """Parse an AeoB section using exact Windows ACPI_METHOD_ARGUMENT_LENGTH = 4 + max(4, ln)."""
    assert len(blob) >= 12, f"AeoB too short: {len(blob)}"
    magic, total_len, count = struct.unpack_from("<4sII", blob, 0)
    assert magic == b"AeoB", f"Bad AeoB magic: {magic!r}"
    assert total_len == len(blob), f"AeoB total_len 0x{total_len:x} != actual 0x{len(blob):x}"

    def parse_seq(pos: int, end: int) -> list[tuple[str, Any]]:
        items: list[tuple[str, Any]] = []
        while pos < end:
            assert pos + 4 <= end, f"Truncated TLV header at 0x{pos:x}"
            typ, ln = struct.unpack_from("<HH", blob, pos)
            val_start = pos + 4
            val_end = val_start + ln
            step = 4 + max(4, ln)
            assert pos + step <= end, f"TLV overflow at 0x{pos:x}: typ={typ} ln={ln} end=0x{end:x}"
            if typ == 0:
                assert ln == 8, f"Unexpected INT len {ln} at 0x{pos:x}"
                items.append(("INT64", struct.unpack_from("<Q", blob, val_start)[0]))
            elif typ == 1:
                items.append(("STR", blob[val_start:val_end]))
            elif typ == 2:
                items.append(("BIN", blob[val_start:val_end]))
            elif typ == 3:
                items.append(("PKG", parse_seq(val_start, val_end)))
            else:
                raise ValueError(f"Unknown AeoB TLV type {typ} at 0x{pos:x}")
            pad_len = step - 4 - ln
            if pad_len:
                assert blob[val_end : pos + step] == b"\x00" * pad_len, f"Nonzero pad at 0x{val_end:x}"
            pos += step
        assert pos == end, f"Unconsumed bytes: 0x{pos:x} != 0x{end:x}"
        return items

    tree = parse_seq(12, len(blob))
    assert len(tree) == count, f"AeoB top-level count {len(tree)} != header {count}"
    return tree


def serialize_aeob_exact(tree: list[tuple[str, Any]]) -> bytes:
    """Serialize an AeoB tree with exact Windows ACPI_METHOD_ARGUMENT_LENGTH padding."""
    def ser_seq(items: list[tuple[str, Any]]) -> bytes:
        out = bytearray()
        for kind, val in items:
            if kind == "INT64":
                out += struct.pack("<HHQ", 0, 8, val)
            elif kind == "STR":
                out += struct.pack("<HH", 1, len(val)) + val
                if len(val) < 4:
                    out += b"\x00" * (4 - len(val))
            elif kind == "BIN":
                out += struct.pack("<HH", 2, len(val)) + val
                if len(val) < 4:
                    out += b"\x00" * (4 - len(val))
            elif kind == "PKG":
                body = ser_seq(val)
                assert len(body) <= 0xFFFF, f"AeoB PKG length overflow: {len(body)}"
                out += struct.pack("<HH", 3, len(body)) + body
                if len(body) < 4:
                    out += b"\x00" * (4 - len(body))
            else:
                raise ValueError(f"Unknown AeoB node kind: {kind}")
        return bytes(out)

    body = ser_seq(tree)
    return struct.pack("<4sII", b"AeoB", 12 + len(body), len(tree)) + body


def parse_consolidated_container(data: bytes) -> tuple[bytes, list[tuple[str, int, int, bytes]]]:
    """Parse 0x80807070 Qualcomm consolidated ACPI binary container strictly."""
    hdr_sz, magic, ver, num_ent, ent_sz = struct.unpack_from("<IIIII", data, 0)
    assert hdr_sz == 0x34 and magic == 0x80807070 and ver == 1 and num_ent == 12 and ent_sz == 12
    header = data[:hdr_sz]
    sections: list[tuple[str, int, int, bytes]] = []
    cur_end = hdr_sz + num_ent * ent_sz
    for i in range(num_ent):
        o = hdr_sz + i * ent_sz
        tag = data[o : o + 4].decode("ascii")
        off, sz = struct.unpack_from("<II", data, o + 4)
        assert off == cur_end, f"Non-contiguous dir[{i}] {tag}: off=0x{off:x} != 0x{cur_end:x}"
        assert off + sz <= len(data), f"Out-of-bounds dir[{i}] {tag}"
        sections.append((tag, off, sz, data[off : off + sz]))
        cur_end = off + sz
    assert cur_end == len(data), f"Trailing unconsumed bytes: 0x{cur_end:x} != 0x{len(data):x}"
    return header, sections


def build_and_verify_ma107_option_a(src_path: Path, dst_path: Path) -> dict[str, Any]:
    """Transform v125 qcdxkmbase8480_ma_107.bin (116,132 B, 8 P-states) into Option A
    (116,434 B, 10 P-states: P7=222 MHz @ 0x34, P8=160 MHz @ 0x32, P9=0 Hz sentinel)
    via lossless recursive AeoB AST transformation + full fail-closed verification."""
    assert sha256_file(src_path) == EXPECTED_V125_MA107_SHA256, "v125 ma_107.bin SHA-256 mismatch!"
    src_data = src_path.read_bytes()
    assert len(src_data) == 116_132, f"Unexpected v125 ma_107.bin size: {len(src_data)}"

    header, src_secs = parse_consolidated_container(src_data)
    # Verify lossless round-trip on all 12 source sections BEFORE editing
    src_trees: dict[str, list[tuple[str, Any]]] = {}
    src_bw_raw: bytes | None = None
    src_gmu_raw: bytes | None = None
    for tag, _off, _sz, raw in src_secs:
        tree = parse_aeob_exact(raw)
        assert serialize_aeob_exact(tree) == raw, f"Source AeoB round-trip mismatch on {tag}!"
        src_trees[tag] = tree

    # 1. ENGS: update PwrBdgtCapIdx 6 -> 8
    engs_tree = copy.deepcopy(src_trees["ENGS"])
    pwr_bdgt_updated = 0

    def walk_engs(nodes: list[tuple[str, Any]]) -> None:
        nonlocal pwr_bdgt_updated
        for kind, val in nodes:
            if kind == "PKG":
                if len(val) >= 2 and val[0] == ("STR", b"PwrBdgtCapIdx\x00"):
                    assert val[1] == ("INT64", 6), f"Unexpected ENGS.PwrBdgtCapIdx: {val[1]}"
                    val[1] = ("INT64", 8)
                    pwr_bdgt_updated += 1
                walk_engs(val)

    walk_engs(engs_tree)
    assert pwr_bdgt_updated == 1, f"Expected 1 PwrBdgtCapIdx in ENGS, got {pwr_bdgt_updated}"

    # 2. PMCL: update GRAPHICS_FREQ_CONTROL (8 -> 10 P-states: P6 pct 0->31, +P7 222MHz, +P8 160MHz, P9 0Hz)
    pmcl_tree = copy.deepcopy(src_trees["PMCL"])
    freq_updated = False
    for kind, comp in pmcl_tree:
        if kind != "PKG" or len(comp) < 4:
            continue
        if comp[0] == ("STR", b"COMPONENT\x00") and comp[3] == ("STR", b"GRAPHICS_POWER_STATES\x00"):
            for ek, ev in comp:
                if ek != "PKG" or len(ev) < 6 or ev[0] != ("STR", b"ENGINE_PSTATE_SET\x00"):
                    continue
                ename = ev[2][1].rstrip(b"\x00").decode("ascii")
                if ename == "GRAPHICS_BW_CONTROL":
                    src_bw_raw = serialize_aeob_exact([("PKG", ev)])
                elif ename == "GMU_FREQ_CONTROL":
                    src_gmu_raw = serialize_aeob_exact([("PKG", ev)])
                elif ename == "GRAPHICS_FREQ_CONTROL":
                    assert ev[4] == ("INT64", 8), f"Unexpected NumPStates: {ev[4]}"
                    assert ev[5] == ("INT64", 4), f"Unexpected NumCustomData: {ev[5]}"
                    ev[4] = ("INT64", 10)

                    # Find P6 (342 MHz) and P7 (0 Hz sentinel) indices in ev
                    pstate_positions = [
                        i for i, item in enumerate(ev)
                        if item[0] == "PKG" and item[1] and item[1][0] == ("STR", b"PSTATE\x00")
                    ]
                    assert len(pstate_positions) == 8, f"Expected 8 PSTATE entries, got {len(pstate_positions)}"
                    p6_pos = pstate_positions[6]
                    p7_pos = pstate_positions[7]
                    assert p7_pos == p6_pos + 1

                    p6_pkg = ev[p6_pos][1]
                    sentinel_pkg = ev[p7_pos][1]
                    assert p6_pkg[1] == ("INT64", 6) and p6_pkg[2] == ("INT64", 342_000_000) and p6_pkg[3] == ("INT64", 6)
                    assert p6_pkg[4][1][0] == ("STR", b"GPU\x00") and p6_pkg[4][1][1] == ("INT64", 0)
                    assert sentinel_pkg[1] == ("INT64", 7) and sentinel_pkg[2] == ("INT64", 0) and sentinel_pkg[3] == ("INT64", 7)

                    # Clone P6 template BEFORE modifying P6 pct
                    p7_pkg = copy.deepcopy(p6_pkg)
                    p8_pkg = copy.deepcopy(p6_pkg)

                    # Update P6 (342 MHz): GPU_pct 0 -> 31 (0x1f)
                    p6_pkg[4][1][1] = ("INT64", 31)

                    # Configure P7 (222 MHz @ vlvl 0x34, pct=20, bmin=10, bdef=9, bmax=8)
                    p7_pkg[1] = ("INT64", 7)
                    p7_pkg[2] = ("INT64", 222_000_000)
                    p7_pkg[3] = ("INT64", 7)
                    p7_pkg[4][1][1] = ("INT64", 20)
                    p7_pkg[5][1][:] = [
                        ("INT64", 0x34), ("INT64", 0), ("INT64", 0),
                        ("INT64", 10), ("INT64", 9), ("INT64", 8),
                    ]

                    # Configure P8 (160 MHz @ vlvl 0x32, pct=0, bmin=10, bdef=9, bmax=8)
                    p8_pkg[1] = ("INT64", 8)
                    p8_pkg[2] = ("INT64", 160_000_000)
                    p8_pkg[3] = ("INT64", 8)
                    p8_pkg[4][1][1] = ("INT64", 0)
                    p8_pkg[5][1][:] = [
                        ("INT64", 0x32), ("INT64", 0), ("INT64", 0),
                        ("INT64", 10), ("INT64", 9), ("INT64", 8),
                    ]

                    # Update trailing 0 Hz sentinel: idx 7->9, f3 7->9
                    sentinel_pkg[1] = ("INT64", 9)
                    sentinel_pkg[3] = ("INT64", 9)

                    # Insert P7 & P8 right before the 0 Hz sentinel
                    ev.insert(p7_pos, ("PKG", p8_pkg))
                    ev.insert(p7_pos, ("PKG", p7_pkg))
                    freq_updated = True
    assert freq_updated and src_bw_raw is not None and src_gmu_raw is not None

    # 3. REGR: update DCVS\GpuResetValue 342,000,000 -> 222,000,000
    regr_tree = copy.deepcopy(src_trees["REGR"])
    gpu_rst_updated = 0

    def walk_regr(nodes: list[tuple[str, Any]]) -> None:
        nonlocal gpu_rst_updated
        for kind, val in nodes:
            if kind == "PKG":
                if len(val) >= 2 and val[0] == ("STR", b"GpuResetValue\x00"):
                    assert val[1] == ("INT64", 342_000_000), f"Unexpected REGR.GpuResetValue: {val[1]}"
                    val[1] = ("INT64", 222_000_000)
                    gpu_rst_updated += 1
                walk_regr(val)

    walk_regr(regr_tree)
    assert gpu_rst_updated == 1, f"Expected 1 GpuResetValue in REGR, got {gpu_rst_updated}"

    # 4. Reassemble consolidated 0x80807070 container cleanly
    new_sec_blobs: list[tuple[str, bytes]] = []
    for tag, _off, _sz, raw in src_secs:
        if tag == "ENGS":
            new_sec_blobs.append((tag, serialize_aeob_exact(engs_tree)))
        elif tag == "PMCL":
            new_sec_blobs.append((tag, serialize_aeob_exact(pmcl_tree)))
        elif tag == "REGR":
            new_sec_blobs.append((tag, serialize_aeob_exact(regr_tree)))
        else:
            new_sec_blobs.append((tag, raw))

    dir_buf = bytearray()
    payload_buf = bytearray()
    cur_off = len(header) + len(new_sec_blobs) * 12
    for tag, blob in new_sec_blobs:
        dir_buf += tag.encode("ascii") + struct.pack("<II", cur_off, len(blob))
        payload_buf += blob
        cur_off += len(blob)

    out_bytes = header + bytes(dir_buf) + bytes(payload_buf)
    dst_path.write_bytes(out_bytes)

    # 5. Strict Fail-Closed Post-Write Verification (Byte Offsets + Recursive AeoB + Silicon Parity)
    assert len(out_bytes) == 116_434, f"Expected 116,434 B, got {len(out_bytes)}"
    assert struct.unpack_from("<I", out_bytes, 0x0000A8)[0] == 0x000051D0, "dir[9] PMCL.size mismatch"
    assert struct.unpack_from("<I", out_bytes, 0x0000B0)[0] == 0x0001C004, "dir[10] REGR.off mismatch"
    assert struct.unpack_from("<I", out_bytes, 0x0000BC)[0] == 0x0001C664, "dir[11] TMDT.off mismatch"
    assert struct.unpack_from("<Q", out_bytes, 0x000572)[0] == 8, "ENGS.PwrBdgtCapIdx @ 0x572 != 8"
    assert struct.unpack_from("<I", out_bytes, 0x016E38)[0] == 0x000051D0, "PMCL AeoB total_sz mismatch"
    assert struct.unpack_from("<H", out_bytes, 0x016E66)[0] == 0x1016, "GRAPHICS_POWER_STATES len mismatch"
    assert struct.unpack_from("<H", out_bytes, 0x017249)[0] == 0x066A, "GRAPHICS_FREQ_CONTROL len mismatch"
    assert struct.unpack_from("<Q", out_bytes, 0x01729A)[0] == 10, "NumPStates @ 0x1729a != 10"
    assert struct.unpack_from("<Q", out_bytes, 0x017659 + 0x43)[0] == 31, "P6 GPU_pct @ 0x1769c != 31"
    assert struct.unpack_from("<Q", out_bytes, 0x0176F0 + 0x13)[0] == 7, "P7 idx != 7"
    assert struct.unpack_from("<Q", out_bytes, 0x0176F0 + 0x1F)[0] == 222_000_000, "P7 freq != 222MHz"
    assert struct.unpack_from("<Q", out_bytes, 0x0176F0 + 0x53)[0] == 0x34, "P7 vlvl != 0x34"
    assert struct.unpack_from("<Q", out_bytes, 0x0176F0 + 151 + 0x13)[0] == 8, "P8 idx != 8"
    assert struct.unpack_from("<Q", out_bytes, 0x0176F0 + 151 + 0x1F)[0] == 160_000_000, "P8 freq != 160MHz"
    assert struct.unpack_from("<Q", out_bytes, 0x0176F0 + 151 + 0x53)[0] == 0x32, "P8 vlvl != 0x32"
    assert struct.unpack_from("<Q", out_bytes, 0x0176F0 + 302 + 0x13)[0] == 9, "P9 sentinel idx != 9"
    assert struct.unpack_from("<Q", out_bytes, 0x0176F0 + 302 + 0x1F)[0] == 0, "P9 sentinel freq != 0"
    assert struct.unpack_from("<Q", out_bytes, 0x0176F0 + 302 + 0x2B)[0] == 9, "P9 sentinel f3 != 9"
    assert struct.unpack_from("<Q", out_bytes, 0x01C200 + 302)[0] == 222_000_000, "REGR GpuResetValue != 222MHz"

    # Re-parse entire container & all 12 AeoB sections from disk (0 unconsumed bytes!)
    disk_bytes = dst_path.read_bytes()
    _hdr2, dst_secs = parse_consolidated_container(disk_bytes)
    parsed_pstates: list[tuple[int, int, int, int, int, int, int, int, int]] = []
    dst_bw_raw: bytes | None = None
    dst_gmu_raw: bytes | None = None
    verified_pwr_cap: int | None = None
    verified_gpu_rst: int | None = None

    for tag, _off, _sz, raw in dst_secs:
        tree = parse_aeob_exact(raw)
        assert serialize_aeob_exact(tree) == raw, f"Post-write round-trip mismatch on {tag}!"
        if tag == "ENGS":
            def find_cap(ns: list[tuple[str, Any]]) -> None:
                nonlocal verified_pwr_cap
                for k, v in ns:
                    if k == "PKG":
                        if len(v) >= 2 and v[0] == ("STR", b"PwrBdgtCapIdx\x00"):
                            verified_pwr_cap = v[1][1]
                        find_cap(v)
            find_cap(tree)
        elif tag == "REGR":
            def find_rst(ns: list[tuple[str, Any]]) -> None:
                nonlocal verified_gpu_rst
                for k, v in ns:
                    if k == "PKG":
                        if len(v) >= 2 and v[0] == ("STR", b"GpuResetValue\x00"):
                            verified_gpu_rst = v[1][1]
                        find_rst(v)
            find_rst(tree)
        elif tag == "PMCL":
            for k, comp in tree:
                if k == "PKG" and len(comp) >= 4 and comp[0] == ("STR", b"COMPONENT\x00") and comp[3] == ("STR", b"GRAPHICS_POWER_STATES\x00"):
                    for ek, ev in comp:
                        if ek == "PKG" and len(ev) >= 6 and ev[0] == ("STR", b"ENGINE_PSTATE_SET\x00"):
                            ename = ev[2][1].rstrip(b"\x00").decode("ascii")
                            if ename == "GRAPHICS_BW_CONTROL":
                                dst_bw_raw = serialize_aeob_exact([("PKG", ev)])
                            elif ename == "GMU_FREQ_CONTROL":
                                dst_gmu_raw = serialize_aeob_exact([("PKG", ev)])
                            elif ename == "GRAPHICS_FREQ_CONTROL":
                                assert ev[4] == ("INT64", 10) and ev[5] == ("INT64", 4)
                                for pk, pv in ev:
                                    if pk == "PKG" and pv and pv[0] == ("STR", b"PSTATE\x00"):
                                        c = [x[1] for x in pv[5][1]]
                                        parsed_pstates.append((
                                            pv[1][1], pv[2][1], pv[3][1], pv[4][1][1][1],
                                            c[0], c[1], c[2], c[3], c[4], c[5],
                                        ))

    expected_freqs = [
        1100_000_000, 967_000_000, 900_000_000, 832_000_000,
        660_000_000, 443_000_000, 342_000_000, 222_000_000,
        160_000_000, 0,
    ]
    assert len(parsed_pstates) == 10
    assert [p[1] for p in parsed_pstates] == expected_freqs, f"Freq table mismatch: {[p[1] for p in parsed_pstates]}"
    assert [p[0] for p in parsed_pstates] == list(range(10))
    assert [p[2] for p in parsed_pstates] == list(range(10))
    assert [p[3] for p in parsed_pstates] == [100, 88, 82, 76, 60, 40, 31, 20, 0, 0]
    vlvls = [p[4] for p in parsed_pstates]
    assert vlvls == [0x1C0, 0x140, 0x100, 0x0E0, 0x090, 0x040, 0x038, 0x034, 0x032, 0x000]
    for v in vlvls:
        assert v in LIVE_SM8750P_GFX_LVL, f"vlvl 0x{v:x} not in live SM8750P gfx.lvl!"
    for i in range(len(vlvls) - 1):
        assert vlvls[i] >= vlvls[i + 1], f"vlvl not monotonic at P{i}"
    for p in parsed_pstates[6:9]:  # 342, 222, 160 MHz -> acd == 0
        assert p[5] == 0 and p[6] == 0, f"Non-zero ACD on low OPP P{p[0]}"
    assert parsed_pstates[7][7:10] == (10, 9, 8) and parsed_pstates[8][7:10] == (10, 9, 8)
    assert verified_pwr_cap == 8 and verified_gpu_rst == 222_000_000
    assert dst_bw_raw == src_bw_raw, "GRAPHICS_BW_CONTROL altered!"
    assert dst_gmu_raw == src_gmu_raw, "GMU_FREQ_CONTROL altered!"

    ma_sha = sha256_file(dst_path)
    print(
        f"  [PASS] ma_107.bin Option A verified: {len(disk_bytes):,} B (+302 B), 12/12 AeoB sections 0-unconsumed, "
        f"10 P-states (1100..160/0 MHz, P7=222@0x34, P8=160@0x32), PwrBdgtCapIdx=8, GpuResetValue=222MHz, "
        f"BW/GMU bit-identical | SHA256={ma_sha}"
    )
    return {
        "size": len(disk_bytes),
        "sha256": ma_sha,
        "pstates_mhz": [f // 1_000_000 for f in expected_freqs],
        "vlvls": [hex(v) for v in vlvls],
        "pwr_bdgt_cap_idx": verified_pwr_cap,
        "gpu_reset_value_hz": verified_gpu_rst,
    }


def compile_and_audit_xlat_v128() -> tuple[bytes, dict[str, tuple[int, int]]]:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    obj_vpu = BUILD_DIR / "vpu_c2_xlat.o"
    obj_dp = BUILD_DIR / "dp_phy_3nm_xlat.o"
    elf = BUILD_DIR / "xlat_v128.elf"
    flat = BUILD_DIR / "xlat_v128.bin"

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
        raise RuntimeError(f"FAIL-CLOSED: relocations found in xlat_v128.elf!\n{rel_out}")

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
        f"  [BUILD] xlat_v128.bin (-O2) = {len(blob):,} bytes (0x{len(blob):x} <= 0x{XLAT_MAX_SIZE_O2:x}, "
        f"headroom={XLAT_MAX_SIZE_O2 - len(blob):,} B), 0 relocs, 0 x18, 0 FP/SIMD"
    )
    return blob, syms


def transform_v126_inf(inf_v125_txt: str) -> str:
    """Bump DriverVer .125 -> .126 and update DCVS GpuResetValue 342000000 -> 222000000 cleanly."""
    replacements = [
        ("DriverVer = 12/22/2026,32.0.181.125", f"DriverVer = {DRIVER_DATE},{DRIVER_VER_STR}"),
        (
            "HKR, Miniport\\GRAPHICS\\DCVS, GpuResetValue,                    %REG_DWORD%, 342000000",
            "HKR, Miniport\\GRAPHICS\\DCVS, GpuResetValue,                    %REG_DWORD%, 222000000",
        ),
    ]
    txt = inf_v125_txt
    for old_s, new_s in replacements:
        cnt = txt.count(old_s)
        assert cnt == 1, f"FAIL-CLOSED: Expected exactly 1 match for {old_s!r} in v125 qcdx8480.inf, got {cnt}"
        txt = txt.replace(old_s, new_s, 1)

    for must_have in (
        "HKR, Miniport\\GRAPHICS\\A8x, Preemption,                        %REG_DWORD%, 0x10",
        "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO2, DisableVideo2, %REG_DWORD%, 1",
        "HKLM, SOFTWARE\\QCOM\\MFTs\\VideoEncoder, VEncDisableEncoding, %REG_DWORD%, 0",
        "HKLM, SOFTWARE\\QCOM\\MFTs\\VideoEncoder, VEncDisableUbwc, %REG_DWORD%, 1",
        "HKR, Miniport\\DISPLAY, PreventPowerCollapse,                    %REG_DWORD%, 1",
        "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO, PreventPowerCollapse, %REG_DWORD%, 1",
        "HKR, Miniport\\GRAPHICS\\A8x, DisableGpuPerfMode,                %REG_DWORD%, 1",
        "HKR, Miniport\\GRAPHICS\\A8x, DisableBcl,        %REG_DWORD%, 1",
        "HKR, Miniport\\GRAPHICS\\A8x, DisableGmuACD,                     %REG_DWORD%, 1",
        "HKR, Miniport\\GRAPHICS\\DCVS, GpuResetValue,                    %REG_DWORD%, 222000000",
        "HKR, Miniport\\GRAPHICS\\DCVS, BusResetValue,                    %REG_DWORD%, 3000",
        "HKR, Miniport\\GRAPHICS\\DCVS, TargetBusyPct,                    %REG_DWORD%, 48",
        "HKR, Miniport\\GRAPHICS\\DCVS, DecreaseFilterBw,                 %REG_DWORD%, 65536",
        "HKR, Miniport\\GRAPHICS\\DCVS, SampleRate,                       %REG_DWORD%, 120",
        r"HKLM, SOFTWARE\Classes\CLSID\{0705AB91-0EC9-4D51-90E2-00C3360F41C4}",
    ):
        assert must_have.lower() in txt.lower(), f"FAIL-CLOSED: Required INF key missing: {must_have}"
    assert "qcav1e8480" not in txt.lower(), "FAIL-CLOSED: qcav1e8480 must remain stripped!"
    return txt


def transform_v126_crd_inf(crd_inf_v125_txt: str) -> str:
    """Sync qcdxext_crd8480.inf DriverVer 12/22/2026,32.0.181.125 -> 12/22/2026,32.0.181.126."""
    old_ver = "DriverVer = 12/22/2026,32.0.181.125"
    new_ver = f"DriverVer = {DRIVER_DATE},{DRIVER_VER_STR}"
    assert crd_inf_v125_txt.count(old_ver) == 1, "Expected exactly 1 DriverVer line in v125 qcdxext_crd8480.inf!"
    return crd_inf_v125_txt.replace(old_ver, new_ver, 1)


def verify_v128_capstone_and_invariants(sys_path: Path, syms: dict[str, tuple[int, int]]) -> int:
    """Full Capstone disassembly + structural audit of ALL v126 LTM, DRR, VPU35, and baseline invariants."""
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

        def dis_range(rva: int, nbytes: int) -> list[tuple[int, str, str]]:
            fo = pe_v.get_offset_from_rva(rva)
            insns = list(md.disasm(pe_v.__data__[fo : fo + nbytes], IMAGE_BASE + rva))
            assert len(insns) * 4 == nbytes, f"Undecoded insn in 0x{rva:x}..0x{rva+nbytes:x}"
            return [(i.address, i.mnemonic, i.op_str) for i in insns]

        # 1. Verify NEW v126 DPU 12.0 Hardware LTM sites:
        #    (a) RVA 0x143130 restored to stock ubfx w9, w0, #3, #1 (SmoothBrightness intact)
        br_dis = dis_range(RVA_BRIGHTNESS_CABC_CAP, 8)
        assert [x[1:] for x in br_dis] == [
            ("ubfx", "w9, w0, #3, #1"),
            ("str", "w9, [x2, #0x38]"),
        ], br_dis

        #    (b) RVA 0x2C8788..0x2C8794 sets LTMEnable = 1 ([x22, #0x2704] = w8 = 1)
        ltm_dis = dis_range(RVA_LTM_ENABLE - 8, 12)
        assert [x[1:] for x in ltm_dis] == [
            ("mov", "w8, #1"),
            ("str", "w8, [x22, #0x26f8]"),
            ("str", "w8, [x22, #0x2704]"),
        ], ltm_dis

        #    (c) RVA 0x2C87B0 still branches to CAVE_PANELCFG (CABL stays OFF!)
        assert dis_range(0x2C87B0, 4) == [(IMAGE_BASE + 0x2C87B0, "b", f"#0x{IMAGE_BASE + VA_CAVE_PANELCFG:x}")]

        #    (d) RVA 0x582828 (.data sLutDmaCfg.uFeatureMask) == 0x0000014B (bit 7 LTM REGDMA cleared)
        fo_lut = pe_v.get_offset_from_rva(RVA_LUTDMA_FEATURE_MASK)
        got_lut = struct.unpack_from("<I", pe_v.__data__, fo_lut)[0]
        assert got_lut == NEW_LUTDMA_FEATURE_MASK, f"sLutDmaCfg.uFeatureMask mismatch: 0x{got_lut:08x}"

        # 2. Verify preserved v125 DRR allowlist + CAVE_SEAMLESS_P1 + EDID_EXT1 + CAVE_DRR_ACT
        fo_drr = pe_v.get_offset_from_rva(RVA_DRR_ALLOWLIST)
        got_drr = struct.unpack_from("<5I", pe_v.__data__, fo_drr)
        assert got_drr == NEW_DRR_ALLOWLIST, f"DRR allowlist mismatch: {got_drr}"
        assert dis_range(RVA_SEAMLESS_HOOK, 4) == [(IMAGE_BASE + RVA_SEAMLESS_HOOK, "b", f"#0x{IMAGE_BASE + RVA_CAVE_SEAMLESS_P1:x}")]
        assert dis_range(RVA_POSTMODE_HOOK, 4) == [(IMAGE_BASE + RVA_POSTMODE_HOOK, "b", f"#0x{IMAGE_BASE + RVA_CAVE_CMD_NO_INTF:x}")]
        p1_dis = dis_range(RVA_CAVE_SEAMLESS_P1, CAVE_SEAMLESS_P1_V125_LEN)
        assert len(p1_dis) == 15 and p1_dis[-1][1:] == ("b", "#0x1402c7fd0")

        fo_edid = pe_v.get_offset_from_rva(VA_EDID_EXT1_BASE - IMAGE_BASE)
        fo_drr_act = pe_v.get_offset_from_rva(VA_CAVE_DRR_ACT)
        edid_v126 = bytes(pe_v.__data__[fo_edid : fo_edid + EDID_EXT1_LEN])
        drr_act_v126 = bytes(pe_v.__data__[fo_drr_act : fo_drr_act + 24])
        pe_v125 = pefile.PE(str(SRC_V125_DIR / "qcdxkm8480.sys"), fast_load=True)
        try:
            edid_v125 = bytes(pe_v125.__data__[pe_v125.get_offset_from_rva(VA_EDID_EXT1_BASE - IMAGE_BASE) :][:EDID_EXT1_LEN])
            drr_act_v125 = bytes(pe_v125.__data__[pe_v125.get_offset_from_rva(VA_CAVE_DRR_ACT) :][:24])
        finally:
            pe_v125.close()
        assert edid_v126 == edid_v125 and (sum(edid_v126) & 0xFF) == 0x00, "EDID_EXT1 mismatch!"
        assert drr_act_v126 == drr_act_v125, "CAVE_DRR_ACT mismatch!"

        # 3. Verify preserved v121/v122/v124 invariants
        assert dis_range(VA_TEAR_SYNC_HEIGHT - IMAGE_BASE, 4)[0][1:] == ("mov", "w9, #0x628")
        assert [x[1:] for x in dis_range(VA_VBIF_NRT_W0 - IMAGE_BASE, 8)] == [("mov", "w0, #0"), ("ret", "")]
        assert dis_range(VA_VMP01_CNT - IMAGE_BASE, 4)[0][1:] == ("mov", "w28, #6")
        assert dis_range(VA_KM02_AV1E_SKIP - IMAGE_BASE, 4)[0][1:] == ("b", "#0x140737334")
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(VA_IFPC_HYST - IMAGE_BASE))[0] == NEW_IFPC_HYST
        assert dis_range(VA_KM11_MOV - IMAGE_BASE, 4)[0][1:] == ("mov", "w24, #0xe00000")
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(VA_KM11_LIT - IMAGE_BASE))[0] == NEW_KM11_LIT
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(RVA_KM03_BLTLIB_FAM))[0] == NEW_KM03_BLTLIB_FAM
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(RVA_INV_DDRINFO))[0] == 0x52841208
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(RVA_INV_REVID))[0] == 0xD600030A
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(RVA_INV_FAMID))[0] == 0x0070D501

        for call_va, exp_tgt in (
            [(VA_VED_PIL_UNLOAD_CALL, syms["XlatVedPilUnload"][0])]
            + [(va, syms["XlatVedInitVideoCore"][0]) for va, _, _ in VED_INIT_CORE_CALLS]
            + [(va, syms["XlatVedProcessInterrupts"][0]) for va, _, _ in VED_PROC_INTR_CALLS]
            + [(VA_VIDLIB_INTR_CALL, syms["XlatVidlibDecodeAndClearInterrupts"][0]),
               (VA_VED_DEINIT_CORE_CALL, syms["XlatVedDeInitVideoCore"][0])]
            + [(va, syms["XlatVedFaultDumpGuard"][0]) for va, _, _ in VED_FAULT_DUMP_CALLS]
        ):
            assert dis_range(call_va - IMAGE_BASE, 4)[0][1:] == ("bl", f"#0x{exp_tgt:x}")

        signed_chk = pe_v.OPTIONAL_HEADER.CheckSum
        print(
            f"  [PASS] v126 Capstone & PE invariants verified: Ver={DRIVER_VER_STR}, CheckSum=0x{signed_chk:08X}, "
            f"0x143130=ubfx(SmoothBrightness), 0x2C8790=LTMEnable(1), 0x582828=0x14B(LTM Direct AHB MMIO), "
            f"DRR allowlist [60/90/120/144/165Hz], EDID_EXT1 bit-identical (sum=0x00)"
        )
        return signed_chk
    finally:
        pe_v.close()


def verify_unicorn_suite_v128(sys_path: Path) -> int:
    """Full Unicorn ARM64 execution suite verifying ALL 28 DRR tests + 3 NEW v126 LTM tests (31 total)!"""
    from unicorn import (
        UC_ARCH_ARM64,
        UC_HOOK_CODE,
        UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,
        UC_MODE_ARM,
        Uc,
    )
    from unicorn.arm64_const import (
        UC_ARM64_REG_CPACR_EL1,
        UC_ARM64_REG_PC,
        UC_ARM64_REG_SP,
        UC_ARM64_REG_W0,
        UC_ARM64_REG_W1,
        UC_ARM64_REG_W2,
        UC_ARM64_REG_W4,
        UC_ARM64_REG_W5,
        UC_ARM64_REG_W8,
        UC_ARM64_REG_W9,
        UC_ARM64_REG_W20,
        UC_ARM64_REG_X1,
        UC_ARM64_REG_X2,
        UC_ARM64_REG_X3,
        UC_ARM64_REG_X8,
        UC_ARM64_REG_X19,
        UC_ARM64_REG_X21,
        UC_ARM64_REG_X22,
        UC_ARM64_REG_X30,
    )

    pe = pefile.PE(str(sys_path), fast_load=False)
    img_bytes = pe.get_memory_mapped_image()
    pe.close()

    img_map_sz = (len(img_bytes) + 0xFFFF) & ~0xFFFF
    STACK_BASE = 0x150000000
    STACK_SIZE = 0x10000
    HEAP_BASE = 0x160000000
    HEAP_SIZE = 0x100000
    MDSS_BASE = 0x170000000
    MDSS_SIZE = 0x100000

    VA_DSI_WRITE = IMAGE_BASE + 0x1B3280
    VA_GLOBAL_HZ = IMAGE_BASE + 0x5C0000
    VA_DSI_CTXS = IMAGE_BASE + 0x5D0AF0
    VA_MDSS_PTR = IMAGE_BASE + 0x597A88
    VA_RET_SENTINEL = 0x15000FFC0

    def make_emu():
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
        mu.mem_map(IMAGE_BASE, img_map_sz)
        mu.mem_write(IMAGE_BASE, img_bytes)
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_map(HEAP_BASE, HEAP_SIZE)
        mu.mem_map(MDSS_BASE, MDSS_SIZE)
        dsi_ctx1 = HEAP_BASE + 0x10000
        mu.mem_write(dsi_ctx1 + 0x18, struct.pack("<Q", HEAP_BASE + 0x11000))
        mu.mem_write(dsi_ctx1 + 0x20, struct.pack("<Q", HEAP_BASE + 0x12000))
        mu.mem_write(VA_DSI_CTXS + 1 * 8, struct.pack("<Q", dsi_ctx1))
        mu.mem_write(VA_MDSS_PTR, struct.pack("<Q", MDSS_BASE))
        mu.mem_write(VA_GLOBAL_HZ + 0x50, b"\x00" * 16)
        return mu

    def r32(mu, addr: int) -> int:
        return struct.unpack("<I", mu.mem_read(addr, 4))[0]

    def w32(mu, addr: int, val: int) -> None:
        mu.mem_write(addr, struct.pack("<I", val & 0xFFFFFFFF))

    def attach_cntvct_hook(mu, step_ticks: int = 200):
        state = {"ticks": 1_000_000, "reads": 0}
        xreg_map = {
            i: getattr(__import__("unicorn.arm64_const", fromlist=[f"UC_ARM64_REG_X{i}"]), f"UC_ARM64_REG_X{i}")
            for i in range(29)
        }

        def hook_mrs(uc, addr, size, _ud):
            insn = struct.unpack("<I", uc.mem_read(addr, 4))[0]
            if (insn & 0xFFFFFFE0) == 0xD53BE040:
                rt = insn & 0x1F
                uc.reg_write(xreg_map[rt], state["ticks"])
                state["ticks"] += step_ticks
                state["reads"] += 1
                uc.reg_write(UC_ARM64_REG_PC, addr + 4)

        mu.hook_add(UC_HOOK_CODE, hook_mrs)
        return state

    commit_req = HEAP_BASE + 0x20000
    disp_ctx1 = HEAP_BASE + 0x30000
    sp0 = STACK_BASE + 0x8000
    passed = 0

    # TEST 1: Patch A — Active mode switch (165 Hz [0] -> 60 Hz [4])
    mu = make_emu()
    tstate = attach_cntvct_hook(mu, step_ticks=240)
    dcs_pkts: list[tuple[int, int, int, int, bytes, int]] = []
    mmio_writes: list[tuple[int, int]] = []

    def hook_dsi_ok(uc, addr, size, _ud):
        if addr == VA_DSI_WRITE:
            dcs_pkts.append((
                uc.reg_read(UC_ARM64_REG_W0),
                uc.reg_read(UC_ARM64_REG_X1),
                uc.reg_read(UC_ARM64_REG_W2),
                uc.reg_read(UC_ARM64_REG_W5),
                bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X3), uc.reg_read(UC_ARM64_REG_W4))),
                tstate["ticks"],
            ))
            uc.reg_write(UC_ARM64_REG_W0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

    mu.hook_add(UC_HOOK_CODE, hook_dsi_ok, begin=VA_DSI_WRITE, end=VA_DSI_WRITE + 4)
    mu.hook_add(UC_HOOK_MEM_WRITE, lambda uc, ac, a, s, v, u: mmio_writes.append((a - MDSS_BASE, v & 0xFFFFFFFF)),
                begin=MDSS_BASE, end=MDSS_BASE + MDSS_SIZE - 1)
    w32(mu, disp_ctx1 + 0x3AA4, 0)
    w32(mu, commit_req + 0xB1C, 4)
    w32(mu, commit_req + 0x008, 1)
    w32(mu, disp_ctx1 + 0x00C, 1)
    w32(mu, VA_GLOBAL_HZ + 0x54, 165)
    w32(mu, sp0 + 8, 0xDEADBEEF)
    w32(mu, MDSS_BASE + 0x362B4, 0x80000002)
    w32(mu, MDSS_BASE + 0x372B4, 0x80000004)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X19, commit_req)
    mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
    mu.reg_write(UC_ARM64_REG_W20, 0x777)
    mu.emu_start(IMAGE_BASE + 0x12A6B0, IMAGE_BASE + 0x12A878, count=500)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12A878
    assert r32(mu, disp_ctx1 + 0x10 + 0x1B8) == (60 << 16)
    assert r32(mu, commit_req + 0xBD8 + 0x1B8) == (60 << 16)
    assert r32(mu, sp0 + 8) == 0 and mu.reg_read(UC_ARM64_REG_W20) == 0
    assert r32(mu, VA_GLOBAL_HZ + 0x54) == 60
    assert len(dcs_pkts) == 2 and (dcs_pkts[1][5] - dcs_pkts[0][5]) >= 960
    assert mmio_writes == [
        (0x362B4, 0x00000002), (0x372B4, 0x00000004),
        (0x36284, 0), (0x37284, 0),
        (0x36288, (0x18 << 16) | 0xCB), (0x37288, (0x18 << 16) | 0xCB),
        (0x36284, 1), (0x37284, 1),
    ]
    passed += 1

    # TEST 2 & 2b: DCS Pkt 1 & Pkt 2 fail-closed -> 0x14012a750
    for fail_pkt, err_code, target_idx in ((1, 0x5A, 2), (2, 0x7E, 3)):
        mu = make_emu()
        attach_cntvct_hook(mu, step_ticks=240)
        dcs_n = [0]
        tw = []

        def h_fail(uc, addr, size, _ud, fp=fail_pkt, ec=err_code):
            if addr == VA_DSI_WRITE:
                dcs_n[0] += 1
                uc.reg_write(UC_ARM64_REG_W0, ec if dcs_n[0] == fp else 0)
                uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

        mu.hook_add(UC_HOOK_CODE, h_fail, begin=VA_DSI_WRITE, end=VA_DSI_WRITE + 4)
        mu.hook_add(UC_HOOK_MEM_WRITE, lambda uc, ac, a, s, v, u: tw.append((a - MDSS_BASE, v & 0xFFFFFFFF)),
                    begin=MDSS_BASE, end=MDSS_BASE + MDSS_SIZE - 1)
        w32(mu, disp_ctx1 + 0x3AA4, 0)
        w32(mu, commit_req + 0xB1C, target_idx)
        w32(mu, commit_req + 0x008, 1)
        w32(mu, disp_ctx1 + 0x00C, 1)
        w32(mu, VA_GLOBAL_HZ + 0x54, 165)
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_X19, commit_req)
        mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
        mu.emu_start(IMAGE_BASE + 0x12A6B0, IMAGE_BASE + 0x12A750, count=500)
        assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12A750
        assert mu.reg_read(UC_ARM64_REG_W20) == err_code
        assert dcs_n[0] == fail_pkt and r32(mu, VA_GLOBAL_HZ + 0x54) == 165
        assert not any(off in (0x36284, 0x36288, 0x37284, 0x37288) for off, _ in tw)
        passed += 1

    # TEST 3a & 3b: Bug 2B same-mode fast-path & DRR stuck-at-60 recovery
    mu = make_emu()
    dcs_cnt3a = [0]
    sw_called3a = [False]
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: sw_called3a.__setitem__(0, True),
                begin=IMAGE_BASE + RVA_SWITCH_FPS, end=IMAGE_BASE + RVA_SWITCH_FPS + 4)
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: dcs_cnt3a.__setitem__(0, dcs_cnt3a[0] + 1),
                begin=VA_DSI_WRITE, end=VA_DSI_WRITE + 4)
    w32(mu, disp_ctx1 + 0x3AA4, 2)
    w32(mu, commit_req + 0xB1C, 2)
    w32(mu, commit_req + 0x008, 1)
    w32(mu, disp_ctx1 + 0x00C, 1)
    w32(mu, VA_GLOBAL_HZ + 0x54, 120)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X19, commit_req)
    mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
    mu.emu_start(IMAGE_BASE + 0x12A6B0, IMAGE_BASE + 0x12A878, count=200)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12A878 and sw_called3a[0] and dcs_cnt3a[0] == 0
    passed += 1

    mu = make_emu()
    tstate3b = attach_cntvct_hook(mu, step_ticks=240)
    dcs_3b: list[tuple[bytes, int]] = []
    mmio_3b: list[tuple[int, int]] = []

    def hook_dsi_3b(uc, addr, size, _ud):
        if addr == VA_DSI_WRITE:
            dcs_3b.append((bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X3), uc.reg_read(UC_ARM64_REG_W4))), tstate3b["ticks"]))
            uc.reg_write(UC_ARM64_REG_W0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

    mu.hook_add(UC_HOOK_CODE, hook_dsi_3b, begin=VA_DSI_WRITE, end=VA_DSI_WRITE + 4)
    mu.hook_add(UC_HOOK_MEM_WRITE, lambda uc, ac, a, s, v, u: mmio_3b.append((a - MDSS_BASE, v & 0xFFFFFFFF)),
                begin=MDSS_BASE, end=MDSS_BASE + MDSS_SIZE - 1)
    w32(mu, disp_ctx1 + 0x3AA4, 2)
    w32(mu, commit_req + 0xB1C, 2)
    w32(mu, commit_req + 0x008, 1)
    w32(mu, disp_ctx1 + 0x00C, 1)
    w32(mu, VA_GLOBAL_HZ + 0x54, 60)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X19, commit_req)
    mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
    mu.emu_start(IMAGE_BASE + 0x12A6B0, IMAGE_BASE + 0x12A878, count=500)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12A878 and r32(mu, VA_GLOBAL_HZ + 0x54) == 120
    assert len(dcs_3b) == 2 and mmio_3b[2] == (0x36288, (0x18 << 16) | 0x65)
    passed += 1

    # TEST 4: Already-at-target-Hz (w8!=w9, g_active_hz == target)
    mu = make_emu()
    dcs_cnt4 = [0]
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: dcs_cnt4.__setitem__(0, dcs_cnt4[0] + 1), begin=VA_DSI_WRITE, end=VA_DSI_WRITE + 4)
    w32(mu, disp_ctx1 + 0x3AA4, 0)
    w32(mu, commit_req + 0xB1C, 4)
    w32(mu, commit_req + 0x008, 1)
    w32(mu, disp_ctx1 + 0x00C, 1)
    w32(mu, VA_GLOBAL_HZ + 0x54, 60)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X19, commit_req)
    mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
    mu.emu_start(IMAGE_BASE + 0x12A6B0, IMAGE_BASE + 0x12A878, count=200)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12A878 and dcs_cnt4[0] == 0
    passed += 1

    # TEST 5 (5 sub-cases): Cold boot / External DP / Mode>=5 fallback paths
    for disp_id, b_active, cur_m, req_m, exp_pc in (
        (1, 0, 0, 2, IMAGE_BASE + 0x12A6FC),
        (1, 0, 2, 2, IMAGE_BASE + 0x12A6C0),
        (4, 1, 0, 1, IMAGE_BASE + 0x12A6FC),
        (4, 1, 1, 1, IMAGE_BASE + 0x12A6C0),
        (1, 1, 0, 5, IMAGE_BASE + 0x12A6FC),
    ):
        mu = make_emu()
        w32(mu, disp_ctx1 + 0x3AA4, cur_m)
        w32(mu, commit_req + 0xB1C, req_m)
        w32(mu, commit_req + 0x008, disp_id)
        w32(mu, disp_ctx1 + 0x00C, b_active)
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_X19, commit_req)
        mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
        mu.emu_start(IMAGE_BASE + 0x12A6B0, exp_pc, count=100)
        assert mu.reg_read(UC_ARM64_REG_PC) == exp_pc
        passed += 1

    # TEST 6 (3 sub-cases): Patch B — CAVE_CMD_NO_INTF_SETUP
    for flags_w8, iface_mode, exp_pc in (
        (0x00010000, 2, IMAGE_BASE + 0x12EB94),
        (0x00010000, 1, IMAGE_BASE + 0x12EB50),
        (0x00000000, 1, IMAGE_BASE + 0x12EB94),
    ):
        mu = make_emu()
        w32(mu, disp_ctx1 + 0x44, iface_mode)
        mu.reg_write(UC_ARM64_REG_X22, disp_ctx1)
        mu.reg_write(UC_ARM64_REG_W8, flags_w8)
        mu.emu_start(IMAGE_BASE + RVA_POSTMODE_HOOK, exp_pc, count=50)
        assert mu.reg_read(UC_ARM64_REG_PC) == exp_pc
        passed += 1

    # TEST 7a & 7b: Patch C — CAVE_AUTOREF_CLR poll + 10ms timeout
    mu = make_emu()
    attach_cntvct_hook(mu, step_ticks=1000)
    poll_reads = {"dsi0": 0, "dsi1": 0}

    def hook_dsi_stat_read(uc, access, addr, size, value, _ud):
        off = addr - MDSS_BASE
        if off == 0x94008:
            poll_reads["dsi0"] += 1
            w32(uc, MDSS_BASE + 0x94008, 1 if poll_reads["dsi0"] == 1 else 0)
        elif off == 0x96008:
            poll_reads["dsi1"] += 1
            w32(uc, MDSS_BASE + 0x96008, 2 if poll_reads["dsi1"] <= 2 else 0)

    mu.hook_add(UC_HOOK_MEM_READ, hook_dsi_stat_read, begin=MDSS_BASE + 0x94000, end=MDSS_BASE + 0x97000)
    w32(mu, MDSS_BASE + 0x362B4, 0x80000001)
    w32(mu, MDSS_BASE + 0x372B4, 0x00000003)
    w32(mu, MDSS_BASE + 0x94008, 1)
    w32(mu, MDSS_BASE + 0x96008, 2)
    mu.reg_write(UC_ARM64_REG_X8, MDSS_BASE + 0x36000)
    mu.reg_write(UC_ARM64_REG_W9, 0x80000001)
    mu.emu_start(IMAGE_BASE + RVA_CAVE_AUTOREF, IMAGE_BASE + 0x2C8A3C, count=500)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x2C8A3C and poll_reads == {"dsi0": 3, "dsi1": 3}
    passed += 1

    mu = make_emu()
    tstate_to = attach_cntvct_hook(mu, step_ticks=48_000)
    w32(mu, MDSS_BASE + 0x94008, 3)
    w32(mu, MDSS_BASE + 0x96008, 3)
    mu.reg_write(UC_ARM64_REG_X8, MDSS_BASE + 0x36000)
    mu.reg_write(UC_ARM64_REG_W9, 0)
    mu.emu_start(IMAGE_BASE + RVA_CAVE_AUTOREF, IMAGE_BASE + 0x2C8A3C, count=500)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x2C8A3C and tstate_to["reads"] == 5
    passed += 1

    # TEST 8 (5 sub-cases): All 5 refresh rates (60/90/120/144/165 Hz) through SwitchHx8874Fps
    for target_hz, exp_cnt in ((60, 0xCB), (90, 0x87), (120, 0x65), (144, 0x55), (165, 0x4A)):
        mu = make_emu()
        attach_cntvct_hook(mu, step_ticks=480)
        pkts = []
        writes = []

        def h_dsi(uc, addr, size, _ud):
            if addr == VA_DSI_WRITE:
                pkts.append(bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X3), uc.reg_read(UC_ARM64_REG_W4))))
                uc.reg_write(UC_ARM64_REG_W0, 0)
                uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

        mu.hook_add(UC_HOOK_CODE, h_dsi, begin=VA_DSI_WRITE, end=VA_DSI_WRITE + 4)
        mu.hook_add(UC_HOOK_MEM_WRITE, lambda uc, ac, a, s, v, u: writes.append((a - MDSS_BASE, v & 0xFFFFFFFF)),
                    begin=MDSS_BASE, end=MDSS_BASE + MDSS_SIZE - 1)
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
        mu.reg_write(UC_ARM64_REG_W0, 1)
        mu.reg_write(UC_ARM64_REG_W1, target_hz)
        mu.reg_write(UC_ARM64_REG_X2, disp_ctx1 + 0x10)
        mu.emu_start(IMAGE_BASE + RVA_SWITCH_FPS, VA_RET_SENTINEL, count=500)
        assert mu.reg_read(UC_ARM64_REG_W0) == 0 and r32(mu, VA_GLOBAL_HZ + 0x54) == target_hz
        assert writes[2] == (0x36288, (0x18 << 16) | exp_cnt)
        passed += 1

    # TEST 9a (2 sub-cases) & 9b (5 sub-cases): v102 CAVE_DRR_ACT + CAVE_PIXCLK regression
    for drr_idx, exp_hz, exp_act in ((0, 60, 1), (2, 120, 0)):
        mu = make_emu()
        attach_cntvct_hook(mu, step_ticks=480)
        mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: (uc.reg_write(UC_ARM64_REG_W0, 0), uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))),
                    begin=VA_DSI_WRITE, end=VA_DSI_WRITE + 4)
        w32(mu, disp_ctx1 + 0x10 + 0x1B8, 120 << 16)
        w32(mu, disp_ctx1 + 0xEAC + 0x2AC + 0, 60 << 16)
        w32(mu, disp_ctx1 + 0xEAC + 0x2AC + 8, 120 << 16)
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_W0, 1)
        mu.reg_write(UC_ARM64_REG_X1, disp_ctx1)
        mu.reg_write(UC_ARM64_REG_W2, drr_idx)
        mu.emu_start(IMAGE_BASE + 0x2C8B20, IMAGE_BASE + 0x133BE0, count=500)
        assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x133BE0
        assert r32(mu, disp_ctx1 + 0x4180) == exp_act and r32(mu, VA_GLOBAL_HZ + 0x54) == exp_hz
        passed += 1

    for idx, hz, exp_pc in ((0, 165, 631897200), (1, 144, 551473920), (2, 120, 459561600), (3, 90, 344671200), (4, 60, 229780800)):
        mu = make_emu()
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_W2, idx)
        mu.emu_start(IMAGE_BASE + 0x2C895C, IMAGE_BASE + 0x2C896C, count=50)
        assert r32(mu, sp0 + 0x34) == (hz << 16) and r32(mu, sp0 + 0x38) == exp_pc
        passed += 1

    # TEST 10a (NEW v126 LTM): RVA 0x143130 restored to stock ubfx w9, w0, #3, #1 (SmoothBrightness)
    for w0_in, exp_sbc in ((0xFDE1797F, 1), (0x80000001, 0)):
        mu = make_emu()
        cap_struct = HEAP_BASE + 0x40000
        w32(mu, cap_struct + 0x38, 0xDEADBEEF)
        mu.reg_write(UC_ARM64_REG_W0, w0_in)
        mu.reg_write(UC_ARM64_REG_X2, cap_struct)
        mu.emu_start(VA_BRIGHTNESS_CABC_CAP, VA_BRIGHTNESS_CABC_CAP + 8, count=10)
        assert mu.reg_read(UC_ARM64_REG_PC) == VA_BRIGHTNESS_CABC_CAP + 8
        assert mu.reg_read(UC_ARM64_REG_W9) == exp_sbc and r32(mu, cap_struct + 0x38) == exp_sbc
    passed += 1

    # TEST 10b (NEW v126 LTM): RVA 0x2C8788..0x2C8794 sets LTMEnable = 1 ([x22, #0x2704]) while CAVE_PANELCFG keeps CABL=0
    mu = make_emu()
    panel_cfg = HEAP_BASE + 0x50000
    w32(mu, panel_cfg + 0x2704, 0)
    w32(mu, panel_cfg + 0x184, 1)
    w32(mu, panel_cfg + 0x188, 1)
    mu.reg_write(UC_ARM64_REG_X22, panel_cfg)
    mu.emu_start(VA_LTM_ENABLE - 8, VA_LTM_ENABLE + 4, count=10)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_LTM_ENABLE + 4
    assert r32(mu, panel_cfg + 0x26F8) == 1 and r32(mu, panel_cfg + 0x2704) == 1
    # Verify CAVE_PANELCFG (0x2C8DB0) still zeros AdaptiveBrightnessFeature (+0x184) & CABLEnable (+0x188)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.emu_start(IMAGE_BASE + VA_CAVE_PANELCFG, IMAGE_BASE + VA_CAVE_PANELCFG + 8, count=10)
    assert r32(mu, panel_cfg + 0x184) == 0 and r32(mu, panel_cfg + 0x188) == 0
    passed += 1

    # TEST 10c (NEW v126 LTM): .data:0x582828 == 0x0000014B (LTM REGDMA bit 7 cleared -> direct AHB MMIO)
    mu = make_emu()
    assert r32(mu, VA_LUTDMA_FEATURE_MASK) == NEW_LUTDMA_FEATURE_MASK
    passed += 1

    print(f"  [PASS] Unicorn ARM64 v126 Verification Suite: ALL {passed}/{passed} tests PASSED (28 DRR + 3 LTM)!")
    return passed


def main() -> int:
    if not SRC_V78_SYS.is_file():
        print(f"ERROR: source v78 KMD missing: {SRC_V78_SYS}", file=sys.stderr)
        return 1
    if not SRC_V125_DIR.is_dir():
        print(f"ERROR: source v125 prod dir missing: {SRC_V125_DIR}", file=sys.stderr)
        return 1

    # Fail-closed verification of read-only v125 baseline BEFORE building
    assert sha256_file(SRC_V125_DIR / "qcdxkm8480.sys") == EXPECTED_V125_SYS_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdx8480.inf") == EXPECTED_V125_INF_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdx8480.cat") == EXPECTED_V125_CAT_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxkmbase8480_ma_107.bin") == EXPECTED_V125_MA107_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxext_crd8480" / "qcdxext_crd8480.inf") == EXPECTED_V125_CRD_INF_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxext_crd8480" / "qcdxext_crd8480.cat") == EXPECTED_V125_CRD_CAT_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxext_crd8480" / "qcdxkmext8480_CRD.bin") == EXPECTED_V125_CRD_BIN_SHA256

    WORK_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    print("[1/9] Compiling & auditing -O2 standalone ARM64 .xlat (VPU35 v129: Encode Fixes E1..E5 + E6(STAGE_BUF SeqHdr) + E7(PrefixSeqHdr=1 -> HFI_SEQ_HEADER_PREFIX_WITH_SYNC_FRAME=4 priority))...")
    xlat_blob, syms = compile_and_audit_xlat_v128()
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

    print(f"[2/9] Preparing pristine v78 KMD copy in {BUILD_DIR} (v122..v125/extracted strictly read-only)...")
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
        edid_rva0 = VA_EDID_EXT1_BASE - image_base
        edid_rva1 = edid_rva0 + EDID_EXT1_LEN
        if ranges_overlap(rva_start, rva_end, edid_rva0, edid_rva1):
            raise RuntimeError(f"EDID OVERLAP GUARD: {label} [0x{rva_start:x}..0x{rva_end:x})")
        for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
            for pr_start, pr_end, pr_name in prot[k]:
                if ranges_overlap(rva_start, rva_end, pr_start, pr_end):
                    raise RuntimeError(f"OVERLAP GUARD: {label} overlaps {k} {pr_name}")
        for cfg_rva in cfg_rvas:
            if ranges_overlap(rva_start, rva_end, cfg_rva, cfg_rva + 4):
                if allow_exact_cfg_entry and rva_start == cfg_rva and rva_end == cfg_rva + 4 and cfg_rva in DP3NM_GFIDS_WHITELIST:
                    continue
                raise RuntimeError(f"GFIDS OVERLAP GUARD: {label} hits GFIDS entry 0x{cfg_rva:x}")
        checked_ranges.append((rva_start, rva_end, label))

    def patch_word(
        va: int, exp_w: int, new_w: int, desc: str, allow_exact_cfg_entry: bool = False
    ) -> None:
        rva = va - image_base
        check_zero_overlap(rva, rva + 4, desc, allow_exact_cfg_entry=allow_exact_cfg_entry)
        foff = pe.get_offset_from_rva(rva)
        assert foff is not None
        cur_w = struct.unpack_from("<I", buf, foff)[0]
        if cur_w != exp_w:
            raise RuntimeError(
                f"FAIL-CLOSED MISMATCH at 0x{va:x} ({desc}): got 0x{cur_w:08x} ({dis1(va, cur_w)}), "
                f"expected 0x{exp_w:08x} ({dis1(va, exp_w)})"
            )
        struct.pack_into("<I", buf, foff, new_w)

    def patch_qword(va: int, exp_q: int, new_q: int, desc: str) -> None:
        rva = va - image_base
        check_zero_overlap(rva, rva + 8, desc)
        foff = pe.get_offset_from_rva(rva)
        assert foff is not None
        cur_q = struct.unpack_from("<Q", buf, foff)[0]
        if cur_q != exp_q:
            raise RuntimeError(f"FAIL-CLOSED MISMATCH at 0x{va:x} ({desc})")
        struct.pack_into("<Q", buf, foff, new_q)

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

    print("[3/9] Applying all verified v125 KMD patches + NEW v126 DPU 12.0 LTM (0x143130/0x2C8790/0x582828) & v126 .xlat hooks...")
    for va, exp_w, new_w, desc in (
        (VA_TRY_WRITE, PACIBSP, enc_b(VA_TRY_WRITE, va_on_write), "[P12a] TryWrite -> XlatOnWrite"),
        (VA_TRY_READ, PACIBSP, enc_b(VA_TRY_READ, va_on_read), "[P12b] TryRead -> XlatOnRead"),
        (VA_ORIG_WRITE + 0, 0x00000000, PACIBSP, "[P12c+0] OrigWriteTramp"),
        (VA_ORIG_WRITE + 4, 0x00000000, enc_b(VA_ORIG_WRITE + 4, VA_TRY_WRITE + 4), "[P12c+4] OrigWriteTramp"),
        (VA_ORIG_READ + 0, 0x00000000, PACIBSP, "[P12d+0] OrigReadTramp"),
        (VA_ORIG_READ + 4, 0x00000000, enc_b(VA_ORIG_READ + 4, VA_TRY_READ + 4), "[P12d+4] OrigReadTramp"),
        (VA_VCM_MAP_CALL, ARM64_BLR_X15, enc_bl(VA_VCM_MAP_CALL, va_vcm_map), "[P12e] VedMapMemRegion"),
        (VA_VCM_UNMAP_CALL, ARM64_BLR_X15, enc_bl(VA_VCM_UNMAP_CALL, va_vcm_unmap), "[P12f] VedUnmapMemRegion"),
        (VA_DISP_INTR_CALL, ORIG_DISP_INTR_BL, enc_bl(VA_DISP_INTR_CALL, va_disp_guard), "[FIX-MDSS-STANDBY-IRQ]"),
        (VA_VED_PIL_UNLOAD_CALL, ORIG_VED_PIL_UNLOAD_BL, enc_bl(VA_VED_PIL_UNLOAD_CALL, va_pil_unload), "[FIX-VPU-PRE-PAS-SHUTDOWN]"),
    ):
        patch_word(va, exp_w, new_w, desc)
    for va, exp_w, desc in VED_INIT_CORE_CALLS:
        patch_word(va, exp_w, enc_bl(va, va_init_core), desc)
    for va, exp_w, desc in VED_PROC_INTR_CALLS:
        patch_word(va, exp_w, enc_bl(va, va_proc_intr), desc)
    patch_word(VA_VIDLIB_INTR_CALL, ORIG_VIDLIB_INTR_BL, enc_bl(VA_VIDLIB_INTR_CALL, va_vidlib_intr), "[FIX-VPU-DIRQL-ISR-1]")
    patch_word(VA_VED_DECODE_INTR, PACIBSP, enc_b(VA_VED_DECODE_INTR, va_ved_dec_intr), "[FIX-VPU-DIRQL-ISR-2]", allow_exact_cfg_entry=True)
    patch_word(VA_ORIG_VED_DECODE + 0, 0x00000000, PACIBSP, "[FIX-VPU-DIRQL-TRAMP+0]")
    patch_word(VA_ORIG_VED_DECODE + 4, 0x00000000, enc_b(VA_ORIG_VED_DECODE + 4, VA_VED_DECODE_INTR + 4), "[FIX-VPU-DIRQL-TRAMP+4]")
    for va, exp_w, desc in VED_FAULT_DUMP_CALLS:
        patch_word(va, exp_w, enc_bl(va, va_fault_dump), desc)
    patch_word(VA_VED_DEINIT_CORE_CALL, ORIG_VED_DEINIT_CORE_BL, enc_bl(VA_VED_DEINIT_CORE_CALL, va_deinit_core), "[FIX-VPU-DEINIT-GUARD]")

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

    for va, exp_w, new_w, desc in (
        (0x14080B2F0, 0x52A0111B, 0x52A011DB, "[P13-1] VP9 PERSIST"),
        (0x14080B47C, 0x52A01101, 0x52A011C1, "[P13-2] VP9 PERSIST"),
        (0x14080B4AC, 0x52A01104, 0x52A011C4, "[P13-3] VP9 PERSIST"),
        (0x14080B6EC, 0x1140F529, 0x1142D529, "[P14] HEVC PERSIST"),
        (0x1407DC540, 0x11400509, 0x11410509, "[FIX-KMD1-1]"),
        (0x1407DC550, 0x91400508, 0x91410508, "[FIX-KMD1-2]"),
    ):
        patch_word(va, exp_w, new_w, desc)

    check_zero_overlap(p9z_slack_rva, p9z_slack_end_rva, "[FIX-KMD2] reclaimed .text slack")
    p9z_slack_foff = pe.get_offset_from_rva(p9z_slack_rva)
    assert p9z_slack_foff is not None
    assert struct.unpack_from("<I", buf, p9z_slack_foff)[0] == 0x7100071F
    assert struct.unpack_from("<I", buf, p9z_slack_foff + (VA_P9Z_SLACK_END - VA_P9Z_CAVE) - 4)[0] == 0x17FB4A08
    p9z_new_insns = [
        0x3200035A, 0x36F80040, enc_b(0x1402C7F48, 0x1407D6F5C), 0xF9401BE0, 0xF94017E1,
        enc_bl(0x1402C7F54, 0x1407D3200), 0x37F80040, 0x321F035A, enc_b(0x1402C7F60, 0x1407D6F5C),
    ]
    for i, w in enumerate(p9z_new_insns):
        struct.pack_into("<I", buf, p9z_slack_foff + i * 4, w)
    rem_start = len(p9z_new_insns) * 4
    rem_len = (VA_P9Z_SLACK_END - VA_P9Z_CAVE) - rem_start
    buf[p9z_slack_foff + rem_start : p9z_slack_foff + rem_start + rem_len] = b"\x00" * rem_len
    patch_word(0x1407D6F58, 0x14004B9A, enc_b(0x1407D6F58, VA_P9Z_CAVE), "[FIX-KMD2] Repoint [P9z]")
    for i, exp_w in enumerate(P9Z_OLD_EXPECTED):
        patch_word(VA_P9Z_OLD_BASE + i * 4, exp_w, ARM64_NOP, f"[FIX-KMD2] NOP old [P9z][{i}]")
    patch_word(0x140077498, ARM64_NOP, 0x35001228, "[FIX-KMD3]")
    patch_word(0x1402C8D58, 0x52800075, ARM64_NOP, "[FIX-KMD4-1]")
    patch_word(0x1407D32D0, enc_b(0x1407D32D0, VA_DEAD_FOTHK_STUB), 0x52802327, "[FIX-KMD4-2]")
    patch_word(0x140073AA0, 0x36300088, ARM64_NOP, "[FIX-KMD5a]")
    patch_word(0x140071AB4, 0x36300088, ARM64_NOP, "[FIX-KMD5b]")
    for i, exp_w in enumerate(DEAD_FOTHK_EXPECTED):
        patch_word(VA_DEAD_FOTHK_STUB + i * 4, exp_w, 0x00000000, f"[FIX-KMD4-3][{i}]")

    # v126 LTM Enablement: KEEP stock 0x2C8790 = 0xB92706C8 (str w8, [x22, #0x2704], LTMEnable = 1!)
    # while keeping CAVE_PANELCFG (0x2C87B0 -> 0x2C8DB0: AdaptiveBrightnessFeature=0, CABLEnable=0)!
    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(0x2C86F0))[0] == 0xB92372C8
    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(RVA_LTM_ENABLE - 8))[0] == STOCK_LTM_ENABLE_MOV
    patch_word(VA_LTM_ENABLE, STOCK_LTM_ENABLE_STR, STOCK_LTM_ENABLE_STR, "[v126 LTM-2] Preserve LTMEnable = 1 (str w8, [x22,#0x2704])")
    print(
        f"  [v126 LTM-2]  0x{VA_LTM_ENABLE:09x} (foff 0x{pe.get_offset_from_rva(RVA_LTM_ENABLE):x}): "
        f"{dis1(VA_LTM_ENABLE, STOCK_LTM_ENABLE_STR)} (LTMEnable = 1 restored vs v125 str wzr)"
    )

    caves_v101 = build_caves_v101()
    for va, exp_w, new_w, desc in (
        (image_base + 0x2C87B0, 0xA8C17BFD, enc_b(0x2C87B0, VA_CAVE_PANELCFG), "v102 P12a-3"),
        (image_base + 0x2C8968, 0x528004C8, enc_b(0x2C8968, VA_CAVE_PIXCLK), "v102 P12b"),
        (image_base + 0x2C8B04, 0x53107C21, enc_b(0x2C8B04, VA_CAVE_SETMODE), "v102 P12c-1"),
    ):
        patch_word(va, exp_w, new_w, desc)
    for name in ("CAVE_PANELCFG", "CAVE_PIXCLK", "CAVE_SETMODE", "CAVE_DRR_ACT", "DRR_HOOK_BLK"):
        rva, blob = caves_v101[name]
        check_zero_overlap(rva, rva + len(blob), f"v102 {name}")
        fo = pe.get_offset_from_rva(rva)
        if name != "DRR_HOOK_BLK":
            assert bytes(buf[fo : fo + len(blob)]) == b"\x00" * len(blob)
        buf[fo : fo + len(blob)] = blob

    check_zero_overlap(RVA_DP_PHY_RES, RVA_DP_PHY_RES + 8, "[DP-3NM-RES]")
    fo_res = pe.get_offset_from_rva(RVA_DP_PHY_RES)
    assert struct.unpack_from("<II", buf, fo_res) == (0x00FD0000, 0x00020000)
    struct.pack_into("<II", buf, fo_res, 0x088E8000, 0x00004000)

    check_zero_overlap(RVA_DPTX0_LINK_DPIN_CLK, RVA_DPTX0_LINK_DPIN_CLK + 4, "[DP-3NM-CLK]")
    fo_clk = pe.get_offset_from_rva(RVA_DPTX0_LINK_DPIN_CLK)
    assert struct.unpack_from("<I", buf, fo_clk)[0] == ORIG_DPTX0_LINK_DPIN_CLK
    struct.pack_into("<I", buf, fo_clk, NEW_DPTX0_LINK_DPIN_CLK)

    patch_word(VA_DP_VER_GATE, ORIG_DP_VER_GATE, ARM64_NOP, "[DP-3NM-VER]")
    for rva, sym_name, desc in DP3NM_HAL_HOOKS:
        va = image_base + rva
        tgt_va = syms[sym_name][0]
        patch_word(va, PACIBSP, enc_b(va, tgt_va), desc, allow_exact_cfg_entry=True)

    va_acpi_map = syms["Dp3nm_MapAcpiEventToDispId"][0]
    va_hpd_hook = syms["Dp3nm_HookSetHpdInfo"][0]
    patch_word(VA_ACPI_MAP_ENTRY, ORIG_ACPI_MAP_W0, enc_b(VA_ACPI_MAP_ENTRY, va_acpi_map), "[DP-HPD-1]")
    patch_qword(VA_ACPI_HPD_IN_MASK, ORIG_ACPI_HPD_IN_MASK, NEW_ACPI_HPD_IN_MASK, "[DP-HPD-2]")
    patch_word(VA_ACPI_HPD_OUT_SUB, ORIG_ACPI_HPD_OUT_SUB, NEW_ACPI_HPD_OUT_SUB, "[DP-HPD-3]")
    patch_word(VA_ACPI_HPD_OUT_CMP, ORIG_ACPI_HPD_OUT_CMP, NEW_ACPI_HPD_OUT_CMP, "[DP-HPD-4]")
    patch_qword(VA_ACPI_HPD_OUT_MASK, ORIG_ACPI_HPD_OUT_MASK, NEW_ACPI_HPD_OUT_MASK, "[DP-HPD-5]")
    patch_word(VA_MDP_SET_HPD_IN_CALL, ORIG_MDP_SET_HPD_IN_BL, enc_bl(VA_MDP_SET_HPD_IN_CALL, va_hpd_hook), "[DP-HPD-6]")
    patch_word(VA_MDP_SET_HPD_OUT_CALL, ORIG_MDP_SET_HPD_OUT_BL, enc_bl(VA_MDP_SET_HPD_OUT_CALL, va_hpd_hook), "[DP-HPD-7]")

    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(VA_VMP01_CNT - image_base))[0] == ORIG_VMP01_CNT
    fo_p9z_tbl = pe.get_offset_from_rva(RVA_VMP01_TBL)
    for i, exp_ent in enumerate(VMP01_ORIG_ENTRIES):
        assert struct.unpack_from("<6I", buf, fo_p9z_tbl + i * VMP01_ENTRY_SZ) == exp_ent

    patch_word(VA_KM02_AV1E_SKIP, ORIG_KM02_AV1E_SKIP, NEW_KM02_AV1E_SKIP, "[KM-02]")
    check_zero_overlap(RVA_KM03_BLTLIB_FAM, RVA_KM03_BLTLIB_FAM + 4, "[KM-03]")
    fo_km03 = pe.get_offset_from_rva(RVA_KM03_BLTLIB_FAM)
    assert struct.unpack_from("<I", buf, fo_km03)[0] == ORIG_KM03_BLTLIB_FAM
    struct.pack_into("<I", buf, fo_km03, NEW_KM03_BLTLIB_FAM)
    patch_word(VA_KM10_UBFX_1, ORIG_KM10_UBFX, NEW_KM10_UBFX, "[KM-10-1]")
    patch_word(VA_KM10_UBFX_2, ORIG_KM10_UBFX, NEW_KM10_UBFX, "[KM-10-2]")
    patch_word(VA_KM10_LSL1, ORIG_KM10_LSL1, NEW_KM10_LSL1, "[KM-10-3]")

    va_ip_hook = syms["Dp3nm_HookInitPanelParser"][0]
    patch_word(VA_INIT_PANEL_PARSER_CALL, ORIG_INIT_PANEL_PARSER_BL, enc_bl(VA_INIT_PANEL_PARSER_CALL, va_ip_hook), "[DP-V120-2]")
    patch_word(VA_EXT_FSTATE_WAKE_SKIP, ORIG_EXT_FSTATE_WAKE_SKIP, NEW_EXT_FSTATE_WAKE_SKIP, "[DP-V120-3a]")
    patch_word(VA_EXT_FSTATE_WAKE_RET, ORIG_EXT_FSTATE_WAKE_RET, NEW_EXT_FSTATE_WAKE_RET, "[DP-V120-3b]")
    patch_word(VA_EXT_FSTATE_OFF_BIT2, ORIG_EXT_FSTATE_OFF_BIT2, NEW_EXT_FSTATE_OFF_BIT2, "[DP-V120-3c]")
    patch_word(VA_EXT_FSTATE_OFF_SKIP, ORIG_EXT_FSTATE_OFF_SKIP, NEW_EXT_FSTATE_OFF_SKIP, "[DP-V120-3d]")

    patch_word(VA_TEAR_SYNC_HEIGHT, ORIG_TEAR_SYNC_HEIGHT, NEW_TEAR_SYNC_HEIGHT, "[DISP-P0-2a]")
    patch_word(VA_VBIF_NRT_W0, ORIG_VBIF_NRT_W0, NEW_VBIF_NRT_W0, "[DISP-P2-2a]")
    patch_word(VA_VBIF_NRT_W1, ORIG_VBIF_NRT_W1, NEW_VBIF_NRT_W1, "[DISP-P2-2b]")
    patch_word(VA_IFPC_HYST, ORIG_IFPC_HYST, NEW_IFPC_HYST, "[GPU-2 Tier C1]")
    patch_word(VA_KM11_MOV, ORIG_KM11_MOV, NEW_KM11_MOV, "[GPU-2 Tier C2 / KM-11a]")
    patch_word(VA_KM11_LIT, ORIG_KM11_LIT, NEW_KM11_LIT, "[GPU-2 Tier C2 / KM-11b]")

    # Preserved v125 Bug 2A: .rdata:0x4777B0 DRR Allowlist [60, 90, 120, 144, 165 Hz] Q16.16
    check_zero_overlap(RVA_DRR_ALLOWLIST, RVA_DRR_ALLOWLIST + 20, "[v125 Bug 2A] DRR allowlist 60/90/120/144/165Hz")
    fo_drr = pe.get_offset_from_rva(RVA_DRR_ALLOWLIST)
    assert fo_drr is not None and struct.unpack_from("<5I", buf, fo_drr) == ORIG_DRR_ALLOWLIST
    struct.pack_into("<5I", buf, fo_drr, *NEW_DRR_ALLOWLIST)

    # Preserved v125 Bug 2B + v123 DRR Patches A, B, C
    v125_drr = build_v125_drr_patches()
    patch_word(image_base + RVA_SEAMLESS_HOOK, ORIG_SEAMLESS_HOOK, enc_b(RVA_SEAMLESS_HOOK, RVA_CAVE_SEAMLESS_P1), "[v125 Patch A] ds_commitDisplayLevel -> CAVE_SEAMLESS_P1")
    patch_word(image_base + RVA_POSTMODE_HOOK, ORIG_POSTMODE_HOOK, enc_b(RVA_POSTMODE_HOOK, RVA_CAVE_CMD_NO_INTF), "[v125 Patch B] displayPostModeSetOps -> CAVE_CMD_NO_INTF")
    for name in ("CAVE_SEAMLESS_P1", "CAVE_SEAMLESS_P2", "CAVE_CMD_NO_INTF", "CAVE_AUTOREF_CLR", "CAVE_TEAR_UPDATE", "SWITCH_HX8874_FPS"):
        rva, blob = v125_drr[name]
        check_zero_overlap(rva, rva + len(blob), f"[v125 DRR] {name}")
        fo = pe.get_offset_from_rva(rva)
        assert fo is not None
        if name != "SWITCH_HX8874_FPS":
            assert bytes(buf[fo : fo + len(blob)]) == b"\x00" * len(blob), f"{name} @ 0x{rva:x} not zero slack!"
        else:
            assert struct.unpack_from("<I", buf, fo)[0] == 0xA9BC7BFD
            assert struct.unpack_from("<I", buf, fo + SWITCH_FPS_LEN - 4)[0] == 0xD65F03C0
        buf[fo : fo + len(blob)] = blob

    # NEW v126 LTM-1: Keep RVA 0x143130 untouched (stock 0x53030C09 = ubfx w9, w0, #3, #1)
    patch_word(
        VA_BRIGHTNESS_CABC_CAP,
        ORIG_BRIGHTNESS_CABC_CAP,
        ORIG_BRIGHTNESS_CABC_CAP,
        "[v126 LTM-1] Revert v125 0x143130 -> stock ubfx (SmoothBrightness intact)",
    )
    print(
        f"  [v126 LTM-1]  0x{VA_BRIGHTNESS_CABC_CAP:09x} (foff 0x{pe.get_offset_from_rva(RVA_BRIGHTNESS_CABC_CAP):x}): "
        f"{dis1(VA_BRIGHTNESS_CABC_CAP, ORIG_BRIGHTNESS_CABC_CAP)} (reverted vs v125 mov w9,#0)"
    )

    # NEW v126 LTM-3: Direct AHB MMIO for LTM (RVA 0x582828 .data sLutDmaCfg.uFeatureMask 0x1CB -> 0x14B)
    check_zero_overlap(RVA_LUTDMA_FEATURE_MASK, RVA_LUTDMA_FEATURE_MASK + 4, "[v126 LTM-3] Direct AHB MMIO for LTM (clear REGDMA bit 7)")
    fo_lut = pe.get_offset_from_rva(RVA_LUTDMA_FEATURE_MASK)
    assert fo_lut is not None
    cur_lut = struct.unpack_from("<I", buf, fo_lut)[0]
    assert cur_lut == ORIG_LUTDMA_FEATURE_MASK, f"FAIL-CLOSED MISMATCH at 0x{VA_LUTDMA_FEATURE_MASK:x}: got 0x{cur_lut:08x}"
    struct.pack_into("<I", buf, fo_lut, NEW_LUTDMA_FEATURE_MASK)
    print(
        f"  [v126 LTM-3]  0x{VA_LUTDMA_FEATURE_MASK:09x} (foff 0x{fo_lut:x}): "
        f"0x{cur_lut:08x} -> 0x{NEW_LUTDMA_FEATURE_MASK:08x} (LTM bit 7 REGDMA cleared -> direct AHB MMIO)"
    )

    # 4. Run np05j_re_mcp preflight audit across ALL patch ranges + direct tool_patch_preflight_audit on ALL key/new sites!
    print(f"[4/9] Running np05j_re_mcp preflight audit across all {len(checked_ranges)} patch ranges...")
    pe_re = re_mcp.PEImage(str(SRC_V78_SYS))
    re_dvrt = pe_re.dvrt_info()
    iat_rva, iat_sz = pe_re.dirs.get("IAT", (0, 0))
    direct_audit_rvas = {
        VA_TRY_WRITE - image_base,
        VA_TRY_READ - image_base,
        VA_VED_PIL_UNLOAD_CALL - image_base,
        RVA_SEAMLESS_HOOK,
        RVA_CAVE_SEAMLESS_P1,
        RVA_CAVE_SEAMLESS_P2,
        RVA_POSTMODE_HOOK,
        RVA_SWITCH_FPS,
        RVA_DRR_ALLOWLIST,
        RVA_BRIGHTNESS_CABC_CAP,
        RVA_LTM_ENABLE,
        RVA_LUTDMA_FEATURE_MASK,
    }
    audit_records = []
    direct_mcp_verified = 0
    for rva_start, rva_end, label in checked_ranges:
        blen = rva_end - rva_start
        off = pe_re.rva_to_offset(rva_start)
        assert off is not None and off + blen <= len(pe_re.data)
        relocs = pe_re.reloc_entries_in_range(rva_start, blen)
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
        audit_records.append({
            "label": label,
            "rva": f"0x{rva_start:06x}",
            "byte_len": blen,
            "safe_for_patch": safe,
            "direct_tool_verified": rva_start in direct_audit_rvas,
        })
    assert direct_mcp_verified == len(direct_audit_rvas)

    bump_pe_version(buf, VER_LS_OLD, VER_LS_NEW)
    pe.close()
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

    if tmp_src.exists():
        tmp_src.unlink()

    print(f"[6/9] Staging {OUT_DIR} (hardlinking unchanged >= 1 MiB companions from v125 to preserve disk space)...")
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_CRD_DIR.mkdir(parents=True, exist_ok=True)

    skip_rels = {
        "qcdxkm8480.sys",
        "qcdxkmbase8480_ma_107.bin",
        "qcdx8480.inf",
        "qcdx8480.cat",
        "qcdxext_crd8480/qcdxext_crd8480.inf",
        "qcdxext_crd8480/qcdxext_crd8480.cat",
    }
    hardlinked_cnt = 0
    hardlinked_bytes = 0
    copied_cnt = 0
    for src_f in sorted(SRC_V125_DIR.rglob("*"), key=lambda p: str(p.relative_to(SRC_V125_DIR)).lower()):
        if not src_f.is_file():
            continue
        rel = src_f.relative_to(SRC_V125_DIR)
        assert "av1e" not in rel.as_posix().lower()
        if rel.as_posix() in skip_rels:
            continue
        dst_f = OUT_DIR / rel
        dst_f.parent.mkdir(parents=True, exist_ok=True)
        sz = src_f.stat().st_size
        if sz >= 1_048_576:
            os.link(src_f, dst_f)
            hardlinked_cnt += 1
            hardlinked_bytes += sz
        else:
            shutil.copy2(src_f, dst_f)
            copied_cnt += 1
    print(f"      Hardlinked {hardlinked_cnt} unchanged >=1 MiB companions ({hardlinked_bytes / (1024*1024):.1f} MiB saved), copied {copied_cnt} small files")

    print("[7/9] Building Option A qcdxkmbase8480_ma_107.bin (P7=222 MHz @ 0x34, P8=160 MHz @ 0x32) & signing qcdxkm8480.sys v126...")
    ma107_info = build_and_verify_ma107_option_a(SRC_V125_DIR / "qcdxkmbase8480_ma_107.bin", OUT_MA107)

    sign_pe_with_np05j_ca(
        out_unsigned,
        OUT_SYS,
        f"NP05J SM8750P EL1 qcdxkm8480.sys v{DRIVER_VER_STR} (VPU35-EncE1E2E3 + DPU12-LTM + ma107-LowOPP)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(OUT_SYS)])
    verify_standby_guard_disasm(OUT_SYS, va_disp_guard, sz_disp_guard)
    verify_dp_phy_v120_disasm(OUT_SYS, syms)
    signed_chk = verify_v128_capstone_and_invariants(OUT_SYS, syms)
    unicorn_passed = verify_unicorn_suite_v128(OUT_SYS)
    sys_sha = sha256_file(OUT_SYS)
    print(f"      qcdxkm8480.sys v126 SHA256 = {sys_sha} ({OUT_SYS.stat().st_size:,} B, CheckSum=0x{signed_chk:08X})")

    print("[8/9] Updating qcdx8480.inf (GpuResetValue=222000000 + .126) & qcdxext_crd8480.inf (.126) + rebuilding CatalogVersion 2.0 .cat files...")
    inf_v125_txt, inf_enc = read_inf_raw(SRC_V125_DIR / "qcdx8480.inf")
    assert inf_enc == "utf-16le-bom"
    inf_v126_txt = transform_v126_inf(inf_v125_txt)
    out_inf = OUT_DIR / "qcdx8480.inf"
    write_inf_raw(out_inf, inf_v126_txt, inf_enc)
    rt_txt, rt_enc = read_inf_raw(out_inf)
    assert rt_enc == "utf-16le-bom" and rt_txt.replace("\r\n", "\n") == inf_v126_txt.replace("\r\n", "\n")

    INF_DIFF_PATH.write_text(
        "".join(
            difflib.unified_diff(
                inf_v125_txt.replace("\r\n", "\n").splitlines(keepends=True),
                inf_v126_txt.replace("\r\n", "\n").splitlines(keepends=True),
                fromfile="out/qcdx8480_prod_v125/qcdx8480.inf",
                tofile="out/qcdx8480_prod_v129/qcdx8480.inf",
            )
        ),
        encoding="utf-8",
    )

    crd_inf_v125_txt, crd_inf_enc = read_inf_raw(SRC_V125_DIR / "qcdxext_crd8480" / "qcdxext_crd8480.inf")
    assert crd_inf_enc == "utf-16le-bom"
    crd_inf_v126_txt = transform_v126_crd_inf(crd_inf_v125_txt)
    out_crd_inf = OUT_CRD_DIR / "qcdxext_crd8480.inf"
    write_inf_raw(out_crd_inf, crd_inf_v126_txt, crd_inf_enc)
    rt_crd_txt, rt_crd_enc = read_inf_raw(out_crd_inf)
    assert rt_crd_enc == "utf-16le-bom" and rt_crd_txt.replace("\r\n", "\n") == crd_inf_v126_txt.replace("\r\n", "\n")

    CRD_INF_DIFF_PATH.write_text(
        "".join(
            difflib.unified_diff(
                crd_inf_v125_txt.replace("\r\n", "\n").splitlines(keepends=True),
                crd_inf_v126_txt.replace("\r\n", "\n").splitlines(keepends=True),
                fromfile="out/qcdx8480_prod_v125/qcdxext_crd8480/qcdxext_crd8480.inf",
                tofile="out/qcdx8480_prod_v129/qcdxext_crd8480/qcdxext_crd8480.inf",
            )
        ),
        encoding="utf-8",
    )

    main_hwids = extract_inf_hwids(inf_v126_txt)
    main_entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    assert len(main_entries) == 61
    out_cat = OUT_DIR / "qcdx8480.cat"
    build_signed_cat_v2(main_entries, main_hwids, str(out_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    crd_hwids = extract_inf_hwids(crd_inf_v126_txt)
    crd_entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_CRD_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    assert len(crd_entries) == 2
    out_crd_cat = OUT_CRD_DIR / "qcdxext_crd8480.cat"
    build_signed_cat_v2(crd_entries, crd_hwids, str(out_crd_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    print("[9/9] Verifying CatalogVersion 2.0 membership on ALL 40/40 PEs + 21/21 non-PEs + 2/2 CRD + v125 immutability...")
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
            assert flat_sha256(str(p)) in cat_bytes
            assert flat_sha1(str(p)) in cat_bytes
            assert (fname.lower() + "\x00").encode("utf-16le") in cat_bytes
            nonpe_verified.append(fname)
    assert len(pe_verified) == 40 and len(nonpe_verified) == 21

    crd_cat_bytes = out_crd_cat.read_bytes()
    crd_verified = []
    for fname in ("qcdxext_crd8480.inf", "qcdxkmext8480_CRD.bin"):
        p = OUT_CRD_DIR / fname
        assert flat_sha256(str(p)) in crd_cat_bytes
        assert flat_sha1(str(p)) in crd_cat_bytes
        assert (fname.lower() + "\x00").encode("utf-16le") in crd_cat_bytes
        crd_verified.append(fname)
    assert len(crd_verified) == 2

    all_v126_files = sorted([p for p in OUT_DIR.rglob("*") if p.is_file()], key=lambda x: str(x.relative_to(OUT_DIR)).lower())
    all_v125_rels = sorted([p.relative_to(SRC_V125_DIR).as_posix() for p in SRC_V125_DIR.rglob("*") if p.is_file()], key=str.lower)
    assert [p.relative_to(OUT_DIR).as_posix() for p in all_v126_files] == all_v125_rels and len(all_v126_files) == 65

    changed_files = []
    sha_lines = []
    for p in all_v126_files:
        rel = p.relative_to(OUT_DIR).as_posix()
        d126 = sha256_file(p)
        d125 = sha256_file(SRC_V125_DIR / rel)
        sha_lines.append(f"{d126}  {rel}")
        if d126 != d125:
            changed_files.append(rel)
    assert sorted(changed_files) == sorted(skip_rels), f"Unexpected changed files vs v125: {changed_files}"

    # Verify NONE of the 6 modified files share an inode with v125!
    for rel in skip_rels:
        assert (OUT_DIR / rel).stat().st_ino != (SRC_V125_DIR / rel).stat().st_ino, f"Modified file {rel} shares inode with v125!"

    # Post-build v125 immutability check
    assert sha256_file(SRC_V125_DIR / "qcdxkm8480.sys") == EXPECTED_V125_SYS_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdx8480.inf") == EXPECTED_V125_INF_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdx8480.cat") == EXPECTED_V125_CAT_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxkmbase8480_ma_107.bin") == EXPECTED_V125_MA107_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxext_crd8480" / "qcdxext_crd8480.inf") == EXPECTED_V125_CRD_INF_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxext_crd8480" / "qcdxext_crd8480.cat") == EXPECTED_V125_CRD_CAT_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxext_crd8480" / "qcdxkmext8480_CRD.bin") == EXPECTED_V125_CRD_BIN_SHA256
    assert not tmp_src.exists(), "Temporary v78 copy was not deleted!"

    SHA256SUMS_PATH.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    AUDIT_JSON.write_text(
        json.dumps(
            {
                "target_version": DRIVER_VER_STR,
                "target_date": DRIVER_DATE,
                "output_dir": str(OUT_DIR),
                "total_files": len(all_v126_files),
                "hardlinked_companions": hardlinked_cnt,
                "hardlinked_saved_bytes": hardlinked_bytes,
                "changed_files_vs_v125": sorted(changed_files),
                "unicorn_tests_passed": unicorn_passed,
                "preflight_ranges_verified": len(audit_records),
                "preflight_direct_mcp_verified": direct_mcp_verified,
                "qcdxkm8480_sys": {
                    "size": OUT_SYS.stat().st_size,
                    "sha256": sys_sha,
                    "presign_checksum": f"0x{chk:08x}",
                    "signed_checksum": f"0x{signed_chk:08x}",
                    "xlat_blob_bytes": len(xlat_blob),
                    "xlat_headroom_bytes": XLAT_MAX_SIZE_O2 - len(xlat_blob),
                },
                "qcdxkmbase8480_ma_107_bin": ma107_info,
                "qcdx8480_inf": {"size": out_inf.stat().st_size, "sha256": sha256_file(out_inf)},
                "qcdx8480_cat": {
                    "size": out_cat.stat().st_size,
                    "sha256": sha256_file(out_cat),
                    "pe_verified": len(pe_verified),
                    "nonpe_verified": len(nonpe_verified),
                },
                "qcdxext_crd8480_inf": {"size": out_crd_inf.stat().st_size, "sha256": sha256_file(out_crd_inf)},
                "qcdxext_crd8480_cat": {
                    "size": out_crd_cat.stat().st_size,
                    "sha256": sha256_file(out_crd_cat),
                    "verified": len(crd_verified),
                },
                "audit_records": audit_records,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    print("\n=== ALL v126 BUILD & FAIL-CLOSED VERIFICATION GATES PASSED ===")
    print(f"  Output dir:             {OUT_DIR} ({len(all_v126_files)} files, {hardlinked_cnt} >=1MiB hardlinked)")
    print(f"  qcdxkm8480.sys:         {OUT_SYS.stat().st_size:,} B | SHA256={sys_sha}")
    print(f"  qcdxkmbase8480_ma_107:  {OUT_MA107.stat().st_size:,} B | SHA256={ma107_info['sha256']}")
    print(f"  qcdx8480.inf:           {out_inf.stat().st_size:,} B | SHA256={sha256_file(out_inf)}")
    print(f"  qcdx8480.cat:           {out_cat.stat().st_size:,} B | SHA256={sha256_file(out_cat)} (40 PE + 21 non-PE verified)")
    print(f"  qcdxext_crd8480.inf:    {out_crd_inf.stat().st_size:,} B | SHA256={sha256_file(out_crd_inf)}")
    print(f"  qcdxext_crd8480.cat:    {out_crd_cat.stat().st_size:,} B | SHA256={sha256_file(out_crd_cat)} (2/2 verified)")
    print(f"  Preflight audit:        {len(audit_records)}/{len(audit_records)} SAFE ({direct_mcp_verified} direct MCP)")
    print(f"  Unicorn ARM64 suite:    {unicorn_passed}/{unicorn_passed} PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
