#!/usr/bin/env python3
"""
patch_qcdx_v123.py — Fail-Closed Production Builder for NP05J SM8750P
qcdx8480 v32.0.181.123:

Combines 100% of verified v32.0.181.122 (VPU35 Universal Split-DPB/OPB + H.264/HEVC Encode Phase 1
+ Tier B1/C1/C2 Adreno 830 + OLED/DRR + StandbyGuard GSIV 0x73 + 3nm DP PHY v2 + DP-V120-1/2/3 +
MDSS DSI0 v121 + KM-02/03/10/11 + v121 qcdxext_crd8480 SM8750P PMCL untouched) WITH:

  1. VPU35 Decode/Stop/Recovery Fixes (in tools/vpu_c2_xlat/vpu_c2_xlat.c):
     - VP9 PrivDpb/OpbSplit hidden altref (forceVp9Show=0) + skip HFI_BUFFER_RAW for hidden VP9 frames
       (4K unified fallback PrivDpbActive=0 still queues RAW).
     - Sequential HFI_CMD_STOP (Input port FIRST -> wait ACK -> Output port SECOND -> wait ACK -> CLOSE)
       for both Decode (BITSTREAM -> RAW) and Encode (RAW -> BITSTREAM), eliminating concurrent stop assert.
     - Fatal 0x0500000x (0x05000001 WD_TIMEOUT / 0x05000002 NOC / 0x05000003 HFI_SYS_ERROR_FATAL)
       clean pass-through recovery: clears SysInited=0, logs SFR, unwinds dead sessions/fences/Stage/FgPool,
       and passes DXVA_CMD_SESSION_END_V2 / DXVA_CMD_CREATE_SESSION(fail) / DXVA_MSG_EVENT_NOTIFY (0x00021001)
       cleanly to KMD VedDPC without hanging.

  2. Refresh-Rate Switch (DRR) Black Screen Fixes (Patches A, B, C):
     CRITICAL SAFETY NOTE: fothk:0x2C8E80..0x2C8EFF (128 B) is the LIVE CTA-861 HDR10 EDID Extension
     Block #1 (copied verbatim by 0x1402c885c, checksum 0xCC @ 0x2C8EFF -> sum mod 256 == 0).
     Therefore v123 keeps BOTH CAVE_DRR_ACT (0x2C8E68..0x2C8E7C) AND EDID_EXT1 (0x2C8E80..0x2C8EFF)
     100% UNTOUCHED, placing overflow/new caves exclusively in verified zeroed non-paged executable
     slack inside .text (0x2C7F70..0x2C7FFC) and DxKmdAto (0x001190..0x0011E4) with zero overlap!

     - Patch A — CAVE_SEAMLESS (hook RVA 0x12A6BC -> fothk:0x2C8E20..0x2C8E64 + .text:0x2C7FD0..0x2C7FFC):
       * Checks DisplayId==1 ([x19,#8]==1) && DisplayCtx[1].bModeSet!=0 ([x21,#0xc]!=0) && ReqIdx(w8)<5.
       * If NOT: preserves original behavior (w8==w9 -> 0x14012a6c0, else -> 0x14012a6fc).
       * When active on Display 1:
         - If w8!=w9: loads Q16.16 Hz from [0x1402c8f00 + w8*4], updates BOTH [x21+0x10+0x1b8]
           (DisplayCtx[1].PanelInfo.DSIRefreshRate) AND [x19+0xbd8+0x1b8] (CommitReq.PanelInfo.DSIRefreshRate),
           calls SwitchHx8874Fps(1, w1>>16, x21+0x10). Fail-closed: w0!=0 -> mov w20, w0; b 0x14012a750.
         - For BOTH w8!=w9 (after SwitchHx8874Fps==0) AND w8==w9: str wzr, [sp,#8]; mov w20, #0; b 0x14012a878
           (directly into displayPostModeSetOps, 100% bypassing 0x14012a7a4..0x14012a874 DSI reset/clobber!).

     - Patch B — CAVE_CMD_NO_INTF_SETUP (hook RVA 0x12EB4C -> DxKmdAto:0x001190..0x0011A8):
       * Replaces `tbz w8, #0x10, #0x14012eb94` with `b #0x140001190`: tests bit 16 (0 -> 0x14012eb94),
         checks PanelInterfaceMode ([x22, #0x44]): if == 2 (Command Mode) -> 0x14012eb94 (NEVER runs
         Video-mode CheckTimingMatch / HAL_MDP_Interface_Setup!), else -> 0x14012eb50.

     - Patch C — Hardened SwitchHx8874Fps (fothk:0x2C897C..0x2C8AF4) + CAVE_AUTOREF_CLR (.text:0x2C7F70..0x2C7FD0)
       + CAVE_TEAR_UPDATE (DxKmdAto:0x0011B0..0x0011E4):
       * CAVE_AUTOREF_CLR: clears bit 31 of INTF_1/2_TEAR_AUTOREFRESH_CONFIG (+0x362B4/+0x372B4), dsb sy,
         then bounded CNTVCT_EL0 wait (10 ms = 192,000 ticks @ 19.2 MHz) until
         (Rd32(MDSS+0x94008) | Rd32(MDSS+0x96008)) & 3 == 0 (DSI0/1 idle).
       * SwitchHx8874Fps: already-at-target-Hz returns w0=0; sends DCS Pkt 1 (0x29, 80 94 00 80 E7 <hz> 00 01 00,
         flags 0x3010) fail-closed; waits 50 us (+960 ticks CNTVCT_EL0); sends DCS Pkt 2 (0x29,
         80 A0 00 80 E7 04 00 00 00, flags 0x3010) fail-closed; stores g_active_hz; executes glitch-free
         TEAR_CHECK_EN(+0x284)=0; dsb sy; SYNC_CONFIG_VSYNC(+0x288)=(0x18<<16)|cnt; dsb sy;
         TEAR_CHECK_EN(+0x284)=1; dsb sy on BOTH INTF_1 (+0x36000) & INTF_2 (+0x37000); returns w0=0.

NEVER modifies out/qcdx8480_prod_v122/, out/qcdx8480_prod_v121/, extracted/, Mu-Silicium/, or windows-drivers/.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
SRC_V78_SYS = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v78" / "qcdxkm8480.sys"
SRC_V122_DIR = ROOT / "out" / "qcdx8480_prod_v122"
XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat"
WORK_DIR = ROOT / "scratch" / "qcdx_v123_work"
BUILD_DIR = WORK_DIR / "xlat_build"
OUT_DIR = ROOT / "out" / "qcdx8480_prod_v123"
OUT_SYS = OUT_DIR / "qcdxkm8480.sys"
AUDIT_JSON = WORK_DIR / "v123_preflight_audit.json"
SHA256SUMS_PATH = WORK_DIR / "SHA256SUMS.txt"
INF_DIFF_PATH = WORK_DIR / "qcdx8480_inf_v122_to_v123.diff"

CERT_DIR = ROOT / "out" / "testsign_certs"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
sys.path.insert(0, str(ROOT / "scratch" / "v30" / "py"))
sys.path.insert(0, "/home/antigravity/.gemini/config/plugins/np05j-woa-re-kit/mcp_server")

import np05j_re_mcp as re_mcp  # noqa: E402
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
    VA_CAVE_SEAMLESS,
    VA_CAVE_SETMODE,
    build_caves as build_caves_v101,
    enc_adr,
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
    VA_AUTOREF_HOOK,
    VA_CAVE_AUTOREF,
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

# ============================================================================
# v123 Version & Read-Only v122 Baseline Invariants
# ============================================================================
DRIVER_DATE = "12/22/2026"
DRIVER_VER_STR = "32.0.181.123"
VER_LS_NEW = 0x00B5007B  # 181.123

EXPECTED_V122_SYS_SHA256 = "d7100c8c6e7f124d3e11697f0d1aa9cb494cb01aa8ce097553138c9ecb16fc18"
EXPECTED_V122_INF_SHA256 = "93e16ab10cd2ea18bf513a7280bcbe6d7ee9965a4fb4bab96a058d78f72c41db"
EXPECTED_V122_CAT_SHA256 = "9c13b1170de01c397b05458c4f9a034fc838873546b91317e9e64b1dd6233bd8"

# ============================================================================
# NEW v123 DRR Black-Screen Fixes (Patches A, B, C) — Zero EDID Overlap!
# ============================================================================
# Patch A: CAVE_SEAMLESS (hook RVA 0x12A6BC)
RVA_SEAMLESS_HOOK = 0x12A6BC
ORIG_SEAMLESS_HOOK = 0x54000201  # b.ne #0x14012a6fc
RVA_CAVE_SEAMLESS_P1 = VA_CAVE_SEAMLESS  # fothk:0x2C8E20..0x2C8E64 (68 B = 17 insns)
RVA_CAVE_SEAMLESS_P2 = 0x2C7FD0          # .text:0x2C7FD0..0x2C7FFC (44 B = 11 insns, within .text VSize!)

# Patch B: CAVE_CMD_NO_INTF_SETUP (hook RVA 0x12EB4C in displayPostModeSetOps)
RVA_POSTMODE_HOOK = 0x12EB4C
ORIG_POSTMODE_HOOK = 0x36800248          # tbz w8, #0x10, #0x14012eb94
RVA_CAVE_CMD_NO_INTF = 0x001190          # DxKmdAto:0x001190..0x0011A8 (24 B = 6 insns, within VSize 0x1F0!)

# Patch C: Hardened SwitchHx8874Fps + CAVE_AUTOREF_CLR + CAVE_TEAR_UPDATE
RVA_SWITCH_FPS = 0x2C897C                # fothk:0x2C897C..0x2C8AF4 (376 B = 94 insns)
SWITCH_FPS_LEN = 0x178
RVA_CAVE_AUTOREF = VA_CAVE_AUTOREF - IMAGE_BASE  # .text:0x2C7F70..0x2C7FD0 (96 B = 24 insns)
RVA_CAVE_TEAR_UPD = 0x0011B0             # DxKmdAto:0x0011B0..0x0011E4 (52 B = 13 insns, within VSize 0x1F0!)

# Arm64 instruction helpers
def enc_tbz(pc: int, dst: int, rt: int, bit: int, nz: bool = False) -> int:
    diff = dst - pc
    assert (diff % 4) == 0
    imm14 = diff >> 2
    assert -(1 << 13) <= imm14 < (1 << 13), f"TBZ out of range: {pc:#x} -> {dst:#x}"
    b5 = (bit >> 5) & 1
    b40 = bit & 0x1F
    op = 0x37000000 if nz else 0x36000000
    return (b5 << 31) | op | (b40 << 19) | ((imm14 & 0x3FFF) << 5) | (rt & 0x1F)


def build_v123_drr_patches() -> dict[str, tuple[int, bytes]]:
    """Build exact ARM64 machine code for Patches A, B, and C (all targets verified via Capstone & Unicorn)."""
    # ------------------------------------------------------------------
    # Patch A: CAVE_SEAMLESS Part 1 (fothk:0x2C8E20..0x2C8E64, 17 insns = 68 B)
    #        + CAVE_SEAMLESS Part 2 (.text:0x2C7FD0..0x2C7FFC, 11 insns = 44 B)
    # Distance between 0x2C8E20 and 0x2C7FD0 is -0xE50 (-3.6 KiB, well within +-1 MiB b.cond/cbz!)
    # ------------------------------------------------------------------
    p2_bl_switch = RVA_CAVE_SEAMLESS_P2 + 0x00   # 0x2C7FD0
    p2_seamless_done = RVA_CAVE_SEAMLESS_P2 + 0x08  # 0x2C7FD8
    p2_fail = RVA_CAVE_SEAMLESS_P2 + 0x14        # 0x2C7FE4
    p2_fallback = RVA_CAVE_SEAMLESS_P2 + 0x1C    # 0x2C7FEC
    p2_fallback_ne = RVA_CAVE_SEAMLESS_P2 + 0x28 # 0x2C7FF8

    p1 = RVA_CAVE_SEAMLESS_P1
    c_seam_p1 = [
        0xB9400A6A,                                     # +00: ldr  w10, [x19, #8]          (DisplayId)
        0x7100055F,                                     # +04: cmp  w10, #1                 (Primary OLED?)
        enc_bcond(p1 + 0x08, p2_fallback, 1),           # +08: b.ne fallback                (DisplayId != 1)
        0xB9400EAA,                                     # +0c: ldr  w10, [x21, #0xc]        (bModeSet / ACTIVE?)
        enc_cbz(p1 + 0x10, p2_fallback, 10, is64=False),# +10: cbz  w10, fallback           (cold boot / resume)
        0x7100151F,                                     # +14: cmp  w8, #5                  (RequestedModeIndex < 5?)
        enc_bcond(p1 + 0x18, p2_fallback, 2),           # +18: b.hs fallback                (out of range)
        0x6B09011F,                                     # +1c: cmp  w8, w9                  (same mode?)
        enc_bcond(p1 + 0x20, p2_seamless_done, 0),      # +20: b.eq seamless_done           (skip SwitchHx8874Fps -> 0x12a878)
        enc_adr(p1 + 0x24, 0x2C8F00, 10),               # +24: adr  x10, #0x2c8f00          ([165,144,120,90,60] Q16.16)
        0xB8685941,                                     # +28: ldr  w1, [x10, w8, uxtw #2]  (Q16.16 Hz)
        0x910042A2,                                     # +2c: add  x2, x21, #0x10          (&DisplayCtx[1].PanelInfo)
        0xB901B841,                                     # +30: str  w1, [x2, #0x1b8]        (DisplayCtx[1].PanelInfo.DSIRefreshRate)
        0xB90D9261,                                     # +34: str  w1, [x19, #0xd90]       (CommitReq.PanelInfo.DSIRefreshRate = +0xbd8+0x1b8)
        0x53107C21,                                     # +38: lsr  w1, w1, #16             (integer Hz)
        0x52800020,                                     # +3c: mov  w0, #1                  (DisplayId = 1)
        enc_b(p1 + 0x40, p2_bl_switch),                 # +40: b    CAVE_SEAMLESS_P2        (bl SwitchHx8874Fps + dispatch)
    ]
    assert len(c_seam_p1) * 4 == 68 and p1 + len(c_seam_p1) * 4 <= VA_CAVE_DRR_ACT

    p2 = RVA_CAVE_SEAMLESS_P2
    c_seam_p2 = [
        enc_bl(p2 + 0x00, RVA_SWITCH_FPS),              # 0x2C7FD0: bl   SwitchHx8874Fps(1, hz, pPanelInfo)
        enc_cbz(p2 + 0x04, p2_fail, 0, is64=False, nz=True),  # 0x2C7FD4: cbnz w0, fail (fail-closed!)
        0xB9000BFF,                                     # 0x2C7FD8: str  wzr, [sp, #8]      (seamless_done: local status = 0)
        0x52800014,                                     # 0x2C7FDC: mov  w20, #0            (w20 = 0)
        enc_b(p2 + 0x10, 0x12A878),                     # 0x2C7FE0: b    #0x14012a878       (displayPostModeSetOps, skip 0x12a7a4..0x12a874!)
        0x2A0003F4,                                     # 0x2C7FE4: mov  w20, w0            (fail: preserve SwitchHx8874Fps status)
        enc_b(p2 + 0x18, 0x12A750),                     # 0x2C7FE8: b    #0x14012a750       (fail-closed error exit)
        0x6B09011F,                                     # 0x2C7FEC: cmp  w8, w9             (fallback: preserve original behavior)
        enc_bcond(p2 + 0x20, p2_fallback_ne, 1),        # 0x2C7FF0: b.ne fallback_ne
        enc_b(p2 + 0x24, 0x12A6C0),                     # 0x2C7FF4: b    #0x14012a6c0       (original w8 == w9)
        enc_b(p2 + 0x28, 0x12A6FC),                     # 0x2C7FF8: b    #0x14012a6fc       (original w8 != w9)
    ]
    assert len(c_seam_p2) * 4 == 44 and p2 + len(c_seam_p2) * 4 == 0x2C7FFC

    # ------------------------------------------------------------------
    # Patch B: CAVE_CMD_NO_INTF_SETUP (DxKmdAto:0x001190..0x0011A8, 6 insns = 24 B)
    # Hooked from displayPostModeSetOps @ RVA 0x12EB4C
    # ------------------------------------------------------------------
    pb = RVA_CAVE_CMD_NO_INTF
    pb_skip = pb + 0x14
    c_cmd_no_intf = [
        enc_tbz(pb + 0x00, pb_skip, 8, 16, nz=False),   # +00: tbz  w8, #0x10, skip         (if bit 16 == 0 -> skip)
        0xB94046C8,                                     # +04: ldr  w8, [x22, #0x44]        (PanelInterfaceMode)
        0x7100091F,                                     # +08: cmp  w8, #2                  (Command Mode?)
        enc_bcond(pb + 0x0C, pb_skip, 0),               # +0c: b.eq skip                    (NEVER run Video CheckTimingMatch/HAL_MDP_Interface_Setup!)
        enc_b(pb + 0x10, 0x12EB50),                     # +10: b    #0x14012eb50            (Video mode original path)
        enc_b(pb + 0x14, 0x12EB94),                     # +14: b    #0x14012eb94            (skip HAL_MDP_Interface_Setup)
    ]
    assert len(c_cmd_no_intf) * 4 == 24

    # ------------------------------------------------------------------
    # Patch C-1: CAVE_AUTOREF_CLR (.text:0x2C7F70..0x2C7FD0, 24 insns = 96 B)
    # Entry from SwitchHx8874Fps @ 0x2C8A38: x8 = MDSS+0x36000 (INTF_1), w9 = [x8, #0x2b4]
    # Clears INTF_1 & INTF_2 AutoRefresh bit 31, dsb sy, then bounded 10ms CNTVCT_EL0 poll
    # (192,000 ticks @ 19.2 MHz) until (Rd32(MDSS+0x94008) | Rd32(MDSS+0x96008)) & 3 == 0.
    # ------------------------------------------------------------------
    pa = RVA_CAVE_AUTOREF
    pa_poll = pa + 0x38  # insn 14
    pa_done = pa + 0x5C  # insn 23
    c_autoref = [
        enc_tbz(pa + 0x00, pa + 0x0C, 9, 31, nz=False), # +00: tbz  w9, #0x1f, +12
        0x12007929,                                     # +04: and  w9, w9, #0x7fffffff
        0xB902B509,                                     # +08: str  w9, [x8, #0x2b4]        (INTF_1_TEAR_AUTOREFRESH_CONFIG)
        0xB952B509,                                     # +0c: ldr  w9, [x8, #0x12b4]       (INTF_2_TEAR_AUTOREFRESH_CONFIG)
        enc_tbz(pa + 0x10, pa + 0x1C, 9, 31, nz=False), # +10: tbz  w9, #0x1f, +12
        0x12007929,                                     # +14: and  w9, w9, #0x7fffffff
        0xB912B509,                                     # +18: str  w9, [x8, #0x12b4]       (clear INTF_2 bit 31)
        0xD5033F9F,                                     # +1c: dsb  sy
        0xD140D90A,                                     # +20: sub  x10, x8, #0x36, lsl #12 (x10 = MDSS_BASE)
        0x9142514A,                                     # +24: add  x10, x10, #0x94, lsl #12 (x10 = MDSS_BASE + 0x94000)
        0xD53BE04B,                                     # +28: mrs  x11, cntvct_el0         (start ticks)
        0xD29DC00E,                                     # +2c: movz x14, #0xee00            (0x2EE00 = 192,000 = 10ms @ 19.2MHz)
        0xF2A0004E,                                     # +30: movk x14, #0x2, lsl #16
        0xD503201F,                                     # +34: nop                          (align poll loop cleanly)
        0xB940094C,                                     # +38: ldr  w12, [x10, #8]          (DSI0_STATUS: MDSS+0x94008)
        0xB960094D,                                     # +3c: ldr  w13, [x10, #0x2008]     (DSI1_STATUS: MDSS+0x96008)
        0x2A0D018C,                                     # +40: orr  w12, w12, w13
        0x7200059F,                                     # +44: tst  w12, #3                 (CMD_MODE_ENGINE_BUSY | DMA_BUSY)
        enc_bcond(pa + 0x48, pa_done, 0),               # +48: b.eq done                    (idle!)
        0xD53BE04D,                                     # +4c: mrs  x13, cntvct_el0
        0xCB0B01AD,                                     # +50: sub  x13, x13, x11           (elapsed ticks, wraparound-safe)
        0xEB0E01BF,                                     # +54: cmp  x13, x14                (< 192000?)
        enc_bcond(pa + 0x58, pa_poll, 3),               # +58: b.lo poll_loop
        enc_b(pa + 0x5C, 0x2C8A3C),                     # +5c: b    #0x1402c8a3c            (resume SwitchHx8874Fps DCS Pkt 1)
    ]
    assert len(c_autoref) * 4 == 96 and pa + len(c_autoref) * 4 == RVA_CAVE_SEAMLESS_P2

    # ------------------------------------------------------------------
    # Patch C-2: CAVE_TEAR_UPDATE (DxKmdAto:0x0011B0..0x0011E4, 13 insns = 52 B)
    # Glitch-free TEAR_CHECK_EN 0 -> dsb sy -> SYNC_CONFIG_VSYNC -> dsb sy -> TEAR_CHECK_EN 1 -> dsb sy
    # on BOTH INTF_1 (+0x36000) & INTF_2 (+0x37000), then branch to SwitchHx8874Fps ret_ok (0x2C8AE0)!
    # ------------------------------------------------------------------
    pt = RVA_CAVE_TEAR_UPD
    c_tear_upd = [
        0x72A00316,                                     # +00: movk w22, #0x18, lsl #16     ((0x18 << 16) | cnt)
        0x5280002A,                                     # +04: mov  w10, #1
        0x9140D909,                                     # +08: add  x9, x8, #0x36, lsl #12  (INTF_1 = MDSS + 0x36000)
        0xB902853F,                                     # +0c: str  wzr, [x9, #0x284]       (INTF_1 TEAR_CHECK_EN = 0)
        0xB912853F,                                     # +10: str  wzr, [x9, #0x1284]      (INTF_2 TEAR_CHECK_EN = 0)
        0xD5033F9F,                                     # +14: dsb  sy
        0xB9028936,                                     # +18: str  w22, [x9, #0x288]       (INTF_1 SYNC_CONFIG_VSYNC)
        0xB9128936,                                     # +1c: str  w22, [x9, #0x1288]      (INTF_2 SYNC_CONFIG_VSYNC)
        0xD5033F9F,                                     # +20: dsb  sy
        0xB902852A,                                     # +24: str  w10, [x9, #0x284]       (INTF_1 TEAR_CHECK_EN = 1)
        0xB912852A,                                     # +28: str  w10, [x9, #0x1284]      (INTF_2 TEAR_CHECK_EN = 1)
        0xD5033F9F,                                     # +2c: dsb  sy
        enc_b(pt + 0x30, 0x2C8AE0),                     # +30: b    #0x1402c8ae0            (ret_ok: mov w0,#0; epilogue; ret)
    ]
    assert len(c_tear_upd) * 4 == 52 and pt + len(c_tear_upd) * 4 <= 0x11F0

    # ------------------------------------------------------------------
    # Patch C-3: Hardened SwitchHx8874Fps (fothk:0x2C897C..0x2C8AF4, 94 insns = 376 B)
    # Exact in-place replacement; preserves ALL 5 vsync_cnt addresses (0x2C899C/B0/C4/D8/E4)
    # and VA_AUTOREF_HOOK (0x2C8A38)!
    # ------------------------------------------------------------------
    ps = RVA_SWITCH_FPS
    ret_ok_rva = ps + 0x164   # 0x2C8AE0: mov w0, #0
    epil_rva   = ps + 0x168   # 0x2C8AE4: ldp x21, x22 ...; ret
    wait50_rva = ps + 0x104   # 0x2C8A80: 50 us CNTVCT_EL0 poll loop

    c_switch = [
        # 0x2C897C..0x2C89E4 (27 insns): Prologue + 5-rate Hz/vsync_cnt dispatch (144Hz=0x55!)
        0xA9BC7BFD,                                     # 0x2c897c: stp  x29, x30, [sp, #-0x40]!
        0xA90153F3,                                     # 0x2c8980: stp  x19, x20, [sp, #0x10]
        0xA9025BF5,                                     # 0x2c8984: stp  x21, x22, [sp, #0x20]
        0x2A0003F3,                                     # 0x2c8988: mov  w19, w0
        0xAA0203F4,                                     # 0x2c898c: mov  x20, x2
        0x71012C3F,                                     # 0x2c8990: cmp  w1, #0x4b
        enc_bcond(0x2C8994, 0x2C89A4, 8),               # 0x2c8994: b.hi #0x1402c89a4
        0x52800795,                                     # 0x2c8998: mov  w21, #0x3c (60 Hz)
        0x52801976,                                     # 0x2c899c: mov  w22, #0xcb
        enc_b(0x2C89A0, 0x2C89E8),                      # 0x2c89a0: b    #0x1402c89e8
        0x7101A43F,                                     # 0x2c89a4: cmp  w1, #0x69
        enc_bcond(0x2C89A8, 0x2C89B8, 8),               # 0x2c89a8: b.hi #0x1402c89b8
        0x52800B55,                                     # 0x2c89ac: mov  w21, #0x5a (90 Hz)
        0x528010F6,                                     # 0x2c89b0: mov  w22, #0x87
        enc_b(0x2C89B4, 0x2C89E8),                      # 0x2c89b4: b    #0x1402c89e8
        0x7102103F,                                     # 0x2c89b8: cmp  w1, #0x84
        enc_bcond(0x2C89BC, 0x2C89CC, 8),               # 0x2c89bc: b.hi #0x1402c89cc
        0x52800F15,                                     # 0x2c89c0: mov  w21, #0x78 (120 Hz)
        0x52800CB6,                                     # 0x2c89c4: mov  w22, #0x65
        enc_b(0x2C89C8, 0x2C89E8),                      # 0x2c89c8: b    #0x1402c89e8
        0x71026C3F,                                     # 0x2c89cc: cmp  w1, #0x9b
        enc_bcond(0x2C89D0, 0x2C89E0, 8),               # 0x2c89d0: b.hi #0x1402c89e0
        0x52801215,                                     # 0x2c89d4: mov  w21, #0x90 (144 Hz)
        0x52800AB6,                                     # 0x2c89d8: mov  w22, #0x55 (v121 precision!)
        enc_b(0x2C89DC, 0x2C89E8),                      # 0x2c89dc: b    #0x1402c89e8
        0x528014B5,                                     # 0x2c89e0: mov  w21, #0xa5 (165 Hz)
        0x52800956,                                     # 0x2c89e4: mov  w22, #0x4a
        # 0x2C89E8..0x2C8A38 (21 insns): store pending cnt/hz, early-ok if already active, validate DSI/MDSS, AutoRef+DSI-idle
        enc_adrp(0x2C89E8, 0x5C0000, 8),                # 0x2c89e8: adrp x8, #0x1405c0000
        0xB9005116,                                     # 0x2c89ec: str  w22, [x8, #0x50]
        0xB9005D15,                                     # 0x2c89f0: str  w21, [x8, #0x5c]
        0xB9405509,                                     # 0x2c89f4: ldr  w9, [x8, #0x54]   (g_active_hz)
        0x6B15013F,                                     # 0x2c89f8: cmp  w9, w21
        enc_bcond(0x2C89FC, ret_ok_rva, 0),             # 0x2c89fc: b.eq ret_ok            (already at Hz -> return w0=0!)
        enc_adrp(0x2C8A00, 0x5D0000, 9),                # 0x2c8a00: adrp x9, #0x1405d0000
        0x912BC129,                                     # 0x2c8a04: add  x9, x9, #0xaf0
        0xF8737929,                                     # 0x2c8a08: ldr  x9, [x9, x19, lsl #3]
        enc_cbz(0x2C8A0C, epil_rva, 9, is64=True),      # 0x2c8a0c: cbz  x9, epilogue      (error -> returns w0=dispId!=0)
        0xF9400D2A,                                     # 0x2c8a10: ldr  x10, [x9, #0x18]
        enc_cbz(0x2C8A14, epil_rva, 10, is64=True),     # 0x2c8a14: cbz  x10, epilogue
        0xF940112A,                                     # 0x2c8a18: ldr  x10, [x9, #0x20]
        enc_cbz(0x2C8A1C, epil_rva, 10, is64=True),     # 0x2c8a1c: cbz  x10, epilogue
        enc_cbz(0x2C8A20, epil_rva, 20, is64=True),     # 0x2c8a20: cbz  x20, epilogue
        enc_adrp(0x2C8A24, 0x597000, 8),                # 0x2c8a24: adrp x8, #0x140597000
        0xF9454508,                                     # 0x2c8a28: ldr  x8, [x8, #0xa88]  (MDSS_BASE)
        enc_cbz(0x2C8A2C, epil_rva, 8, is64=True),      # 0x2c8a2c: cbz  x8, epilogue
        0x9140D908,                                     # 0x2c8a30: add  x8, x8, #0x36, lsl #12 (INTF_1)
        0xB942B509,                                     # 0x2c8a34: ldr  w9, [x8, #0x2b4]  (INTF_1_TEAR_AUTOREFRESH_CONFIG)
        enc_b(0x2C8A38, RVA_CAVE_AUTOREF),              # 0x2c8a38: b    CAVE_AUTOREF_CLR  (clear AutoRef + poll DSI0/1 idle)
        # 0x2C8A3C..0x2C8A78 (16 insns): DCS Pkt 1 (0x29, 80 94 00 80 E7 <hz> 00 01 00, flags 0x3010)
        0x52929009,                                     # 0x2c8a3c: mov  w9, #0x9480
        0x72B00009,                                     # 0x2c8a40: movk w9, #0x8000, lsl #16 -> 80 94 00 80
        0xB90033E9,                                     # 0x2c8a44: str  w9, [sp, #0x30]
        0x52801CE9,                                     # 0x2c8a48: mov  w9, #0xe7
        0x33181EA9,                                     # 0x2c8a4c: bfi  w9, w21, #8, #8   -> E7 <hz> 00 00
        0x72A02009,                                     # 0x2c8a50: movk w9, #0x100, lsl #16 -> E7 <hz> 00 01
        0xB90037E9,                                     # 0x2c8a54: str  w9, [sp, #0x34]
        0x3900E3FF,                                     # 0x2c8a58: strb wzr, [sp, #0x38]  -> 00
        0x2A1303E0,                                     # 0x2c8a5c: mov  w0, w19
        0xAA1403E1,                                     # 0x2c8a60: mov  x1, x20
        0x52800522,                                     # 0x2c8a64: mov  w2, #0x29
        0x9100C3E3,                                     # 0x2c8a68: add  x3, sp, #0x30
        0x52800124,                                     # 0x2c8a6c: mov  w4, #9
        0x52860205,                                     # 0x2c8a70: mov  w5, #0x3010
        enc_bl(0x2C8A74, 0x1B3280),                     # 0x2c8a74: bl   DSIDriver_Write
        enc_cbz(0x2C8A78, epil_rva, 0, is64=False, nz=True),  # 0x2c8a78: cbnz w0, epilogue (fail-closed!)
        # 0x2C8A7C..0x2C8A8C (5 insns): 50 us CNTVCT_EL0 delay (+960 = 0x3c0 ticks @ 19.2 MHz)
        0xD53BE049,                                     # 0x2c8a7c: mrs  x9, cntvct_el0
        0xD53BE04A,                                     # 0x2c8a80: mrs  x10, cntvct_el0
        0xCB09014A,                                     # 0x2c8a84: sub  x10, x10, x9
        0xF10F015F,                                     # 0x2c8a88: cmp  x10, #0x3c0 (960 ticks = 50 us)
        enc_bcond(0x2C8A8C, wait50_rva, 3),             # 0x2c8a8c: b.lo #0x1402c8a80
        # 0x2C8A90..0x2C8AC4 (14 insns): DCS Pkt 2 (0x29, 80 A0 00 80 E7 04 00 00 00, flags 0x3010)
        0x52941009,                                     # 0x2c8a90: mov  w9, #0xa080
        0x72B00009,                                     # 0x2c8a94: movk w9, #0x8000, lsl #16 -> 80 A0 00 80
        0xB90033E9,                                     # 0x2c8a98: str  w9, [sp, #0x30]
        0x52809CE9,                                     # 0x2c8a9c: mov  w9, #0x4e7        -> E7 04 00 00
        0xB90037E9,                                     # 0x2c8aa0: str  w9, [sp, #0x34]
        0x3900E3FF,                                     # 0x2c8aa4: strb wzr, [sp, #0x38]  -> 00
        0x2A1303E0,                                     # 0x2c8aa8: mov  w0, w19
        0xAA1403E1,                                     # 0x2c8aac: mov  x1, x20
        0x52800522,                                     # 0x2c8ab0: mov  w2, #0x29
        0x9100C3E3,                                     # 0x2c8ab4: add  x3, sp, #0x30
        0x52800124,                                     # 0x2c8ab8: mov  w4, #9
        0x52860205,                                     # 0x2c8abc: mov  w5, #0x3010
        enc_bl(0x2C8AC0, 0x1B3280),                     # 0x2c8ac0: bl   DSIDriver_Write
        enc_cbz(0x2C8AC4, epil_rva, 0, is64=False, nz=True),  # 0x2c8ac4: cbnz w0, epilogue (fail-closed!)
        # 0x2C8AC8..0x2C8AF0 (11 insns): store g_active_hz, reload MDSS, CAVE_TEAR_UPDATE, return w0=0
        enc_adrp(0x2C8AC8, 0x5C0000, 8),                # 0x2c8ac8: adrp x8, #0x1405c0000
        0xB9005515,                                     # 0x2c8acc: str  w21, [x8, #0x54]  (g_active_hz = w21)
        enc_adrp(0x2C8AD0, 0x597000, 8),                # 0x2c8ad0: adrp x8, #0x140597000
        0xF9454508,                                     # 0x2c8ad4: ldr  x8, [x8, #0xa88]  (MDSS_BASE)
        enc_cbz(0x2C8AD8, ret_ok_rva, 8, is64=True),    # 0x2c8ad8: cbz  x8, ret_ok
        enc_b(0x2C8ADC, RVA_CAVE_TEAR_UPD),             # 0x2c8adc: b    CAVE_TEAR_UPDATE  (glitch-free TEAR_CHECK_EN 0->SYNC->1)
        0x52800000,                                     # 0x2c8ae0: mov  w0, #0            (ret_ok!)
        0xA9425BF5,                                     # 0x2c8ae4: ldp  x21, x22, [sp, #0x20]
        0xA94153F3,                                     # 0x2c8ae8: ldp  x19, x20, [sp, #0x10]
        0xA8C47BFD,                                     # 0x2c8aec: ldp  x29, x30, [sp], #0x40
        0xD65F03C0,                                     # 0x2c8af0: ret
    ]
    assert len(c_switch) * 4 == SWITCH_FPS_LEN, f"SwitchHx8874Fps size {len(c_switch)*4} != {SWITCH_FPS_LEN}"

    return {
        "CAVE_SEAMLESS_P1":    (RVA_CAVE_SEAMLESS_P1, b"".join(struct.pack("<I", x) for x in c_seam_p1)),
        "CAVE_SEAMLESS_P2":    (RVA_CAVE_SEAMLESS_P2, b"".join(struct.pack("<I", x) for x in c_seam_p2)),
        "CAVE_CMD_NO_INTF":    (RVA_CAVE_CMD_NO_INTF, b"".join(struct.pack("<I", x) for x in c_cmd_no_intf)),
        "CAVE_AUTOREF_CLR":    (RVA_CAVE_AUTOREF,     b"".join(struct.pack("<I", x) for x in c_autoref)),
        "CAVE_TEAR_UPDATE":    (RVA_CAVE_TEAR_UPD,    b"".join(struct.pack("<I", x) for x in c_tear_upd)),
        "SWITCH_HX8874_FPS":   (RVA_SWITCH_FPS,       b"".join(struct.pack("<I", x) for x in c_switch)),
    }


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


def compile_and_audit_xlat_v123() -> tuple[bytes, dict[str, tuple[int, int]]]:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    obj_vpu = BUILD_DIR / "vpu_c2_xlat.o"
    obj_dp = BUILD_DIR / "dp_phy_3nm_xlat.o"
    elf = BUILD_DIR / "xlat_v123.elf"
    flat = BUILD_DIR / "xlat_v123.bin"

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
        raise RuntimeError(f"FAIL-CLOSED: relocations found in xlat_v123.elf!\n{rel_out}")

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
        f"  [BUILD] xlat_v123.bin (-O2) = {len(blob):,} bytes (0x{len(blob):x} <= 0x{XLAT_MAX_SIZE_O2:x}, "
        f"headroom={XLAT_MAX_SIZE_O2 - len(blob):,} B), 0 relocs, 0 x18, 0 FP/SIMD"
    )
    return blob, syms


def transform_v123_inf(inf_v122_txt: str) -> str:
    """Bump DriverVer .122 -> .123 cleanly while preserving 100% of v122 registry/MFT/DCVS/VPU keys."""
    old_ver = "DriverVer = 12/22/2026,32.0.181.122"
    new_ver = f"DriverVer = {DRIVER_DATE},{DRIVER_VER_STR}"
    assert inf_v122_txt.count(old_ver) == 1, "Expected exactly 1 DriverVer line in v122 qcdx8480.inf!"
    txt = inf_v122_txt.replace(old_ver, new_ver, 1)

    # Assert key v122 invariants are strictly preserved
    for must_have in (
        "HKLM, SOFTWARE\\QCOM\\MFTs\\VideoEncoder, VEncDisableEncoding, %REG_DWORD%, 0",
        "HKLM, SOFTWARE\\QCOM\\MFTs\\VideoEncoder, VEncDisableUbwc, %REG_DWORD%, 1",
        "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO2, DisableVideo2, %REG_DWORD%, 1",
        "HKR, Miniport\\GRAPHICS\\A8x, Preemption,                        %REG_DWORD%, 0x10",
        "HKR, Miniport\\GRAPHICS\\DCVS, GpuResetValue,                    %REG_DWORD%, 660000000",
        "HKR, Miniport\\GRAPHICS\\DCVS, BusResetValue,                    %REG_DWORD%, 10944",
        "HKR, Miniport\\GRAPHICS\\DCVS, SampleRate,                       %REG_DWORD%, 200",
        "HKR, Miniport\\GRAPHICS\\DCVS, TargetBusyPct,                    %REG_DWORD%, 40",
        "HKR, Miniport\\GRAPHICS\\DCVS, DecreaseFilterBw,                 %REG_DWORD%, 16384",
        r"HKLM, SOFTWARE\Classes\CLSID\{0705AB91-0EC9-4D51-90E2-00C3360F41C4}",
    ):
        assert must_have.lower() in txt.lower(), f"FAIL-CLOSED: v122 INF key missing: {must_have}"
    assert "qcav1e8480" not in txt.lower(), "FAIL-CLOSED: qcav1e8480 must remain stripped!"
    return txt


def verify_v123_capstone_and_invariants(sys_path: Path, syms: dict[str, tuple[int, int]]) -> int:
    """Full Capstone disassembly + structural audit of ALL v123 hooks, caves, EDID, DRR, and v122 invariants."""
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

        # Verify section VSize bounds for all cave addresses
        text_sec = [s for s in pe_v.sections if s.Name.rstrip(b"\x00") == b".text"][0]
        dx_sec = [s for s in pe_v.sections if s.Name.rstrip(b"\x00") == b"DxKmdAto"][0]
        fothk_sec = [s for s in pe_v.sections if s.Name.rstrip(b"\x00") == b"fothk"][0]
        assert RVA_CAVE_SEAMLESS_P2 + 44 <= text_sec.VirtualAddress + text_sec.Misc_VirtualSize
        assert RVA_CAVE_TEAR_UPD + 52 <= dx_sec.VirtualAddress + dx_sec.Misc_VirtualSize
        assert RVA_SWITCH_FPS + SWITCH_FPS_LEN <= fothk_sec.VirtualAddress + fothk_sec.Misc_VirtualSize

        def dis_range(rva: int, nbytes: int) -> list[tuple[int, str, str]]:
            fo = pe_v.get_offset_from_rva(rva)
            insns = list(md.disasm(pe_v.__data__[fo : fo + nbytes], IMAGE_BASE + rva))
            assert len(insns) * 4 == nbytes, f"Undecoded insn in 0x{rva:x}..0x{rva+nbytes:x}"
            return [(i.address, i.mnemonic, i.op_str) for i in insns]

        # 1. Verify Patch A hook & caves
        hk_a = dis_range(RVA_SEAMLESS_HOOK, 4)
        assert hk_a == [(IMAGE_BASE + RVA_SEAMLESS_HOOK, "b", f"#0x{IMAGE_BASE + RVA_CAVE_SEAMLESS_P1:x}")], hk_a
        p1_d = dis_range(RVA_CAVE_SEAMLESS_P1, 68)
        p2_d = dis_range(RVA_CAVE_SEAMLESS_P2, 44)
        assert p1_d[0][1:] == ("ldr", "w10, [x19, #8]")
        assert p1_d[12][1:] == ("str", "w1, [x2, #0x1b8]")
        assert p1_d[13][1:] == ("str", "w1, [x19, #0xd90]")
        assert p1_d[16][1:] == ("b", f"#0x{IMAGE_BASE + RVA_CAVE_SEAMLESS_P2:x}")
        assert p2_d[0][1:] == ("bl", f"#0x{IMAGE_BASE + RVA_SWITCH_FPS:x}")
        assert p2_d[1][1:] == ("cbnz", f"w0, #0x{IMAGE_BASE + RVA_CAVE_SEAMLESS_P2 + 0x14:x}")
        assert p2_d[2][1:] == ("str", "wzr, [sp, #8]")
        assert p2_d[3][1:] == ("mov", "w20, #0")
        assert p2_d[4][1:] == ("b", "#0x14012a878")
        assert p2_d[5][1:] == ("mov", "w20, w0")
        assert p2_d[6][1:] == ("b", "#0x14012a750")
        assert p2_d[9][1:] == ("b", "#0x14012a6c0")
        assert p2_d[10][1:] == ("b", "#0x14012a6fc")

        # 2. Verify CAVE_DRR_ACT (0x2C8E68..0x2C8E7C) untouched
        drr_d = dis_range(VA_CAVE_DRR_ACT, 20)
        assert drr_d[0][1:] == ("ldr", "w9, [x2, #0x1b8]")
        assert drr_d[4][1:] == ("b", "#0x1402c8b3c")

        # 3. Verify CTA-861 HDR10 EDID Extension Block #1 (0x2C8E80..0x2C8EFF) 100% untouched & checksum==0!
        fo_edid = pe_v.get_offset_from_rva(VA_EDID_EXT1_BASE - IMAGE_BASE)
        edid_v123 = bytes(pe_v.__data__[fo_edid : fo_edid + EDID_EXT1_LEN])
        pe_v122 = pefile.PE(str(SRC_V122_DIR / "qcdxkm8480.sys"), fast_load=True)
        try:
            fo_edid_122 = pe_v122.get_offset_from_rva(VA_EDID_EXT1_BASE - IMAGE_BASE)
            edid_v122 = bytes(pe_v122.__data__[fo_edid_122 : fo_edid_122 + EDID_EXT1_LEN])
        finally:
            pe_v122.close()
        assert edid_v123 == edid_v122, "FAIL-CLOSED: EDID_EXT1 (0x2C8E80..0x2C8EFF) modified!"
        assert (sum(edid_v123) & 0xFF) == 0x00, "FAIL-CLOSED: EDID_EXT1 checksum invalid!"

        # 4. Verify Patch B hook & CAVE_CMD_NO_INTF_SETUP
        hk_b = dis_range(RVA_POSTMODE_HOOK, 4)
        assert hk_b == [(IMAGE_BASE + RVA_POSTMODE_HOOK, "b", f"#0x{IMAGE_BASE + RVA_CAVE_CMD_NO_INTF:x}")], hk_b
        cb_d = dis_range(RVA_CAVE_CMD_NO_INTF, 24)
        assert cb_d == [
            (IMAGE_BASE + RVA_CAVE_CMD_NO_INTF + 0x00, "tbz",  f"w8, #0x10, #0x{IMAGE_BASE + RVA_CAVE_CMD_NO_INTF + 0x14:x}"),
            (IMAGE_BASE + RVA_CAVE_CMD_NO_INTF + 0x04, "ldr",  "w8, [x22, #0x44]"),
            (IMAGE_BASE + RVA_CAVE_CMD_NO_INTF + 0x08, "cmp",  "w8, #2"),
            (IMAGE_BASE + RVA_CAVE_CMD_NO_INTF + 0x0C, "b.eq", f"#0x{IMAGE_BASE + RVA_CAVE_CMD_NO_INTF + 0x14:x}"),
            (IMAGE_BASE + RVA_CAVE_CMD_NO_INTF + 0x10, "b",    "#0x14012eb50"),
            (IMAGE_BASE + RVA_CAVE_CMD_NO_INTF + 0x14, "b",    "#0x14012eb94"),
        ], cb_d

        # 5. Verify Patch C: CAVE_AUTOREF_CLR, Hardened SwitchHx8874Fps, CAVE_TEAR_UPDATE
        ar_d = dis_range(RVA_CAVE_AUTOREF, 96)
        assert ar_d[7][1:] == ("dsb", "sy")
        assert ar_d[10][1:] == ("mrs", "x11, cntvct_el0")
        assert ar_d[14][1:] == ("ldr", "w12, [x10, #8]")
        assert ar_d[15][1:] == ("ldr", "w13, [x10, #0x2008]")
        assert ar_d[17][1:] == ("tst", "w12, #3")
        assert ar_d[23][1:] == ("b", "#0x1402c8a3c")

        sw_d = dis_range(RVA_SWITCH_FPS, SWITCH_FPS_LEN)
        sw_map = {a: (m, o) for a, m, o in sw_d}
        assert sw_map[0x1402C899C] == ("mov", "w22, #0xcb")
        assert sw_map[0x1402C89B0] == ("mov", "w22, #0x87")
        assert sw_map[0x1402C89C4] == ("mov", "w22, #0x65")
        assert sw_map[0x1402C89D8] == ("mov", "w22, #0x55")
        assert sw_map[0x1402C89E4] == ("mov", "w22, #0x4a")
        assert sw_map[0x1402C89FC] == ("b.eq", "#0x1402c8ae0")
        assert sw_map[0x1402C8A38] == ("b", f"#0x{IMAGE_BASE + RVA_CAVE_AUTOREF:x}")
        assert sw_map[0x1402C8A4C] == ("bfi", "w9, w21, #8, #8")
        assert sw_map[0x1402C8A74] == ("bl", "#0x1401b3280")
        assert sw_map[0x1402C8A78] == ("cbnz", "w0, #0x1402c8ae4")
        assert sw_map[0x1402C8A7C] == ("mrs", "x9, cntvct_el0")
        assert sw_map[0x1402C8A88] == ("cmp", "x10, #0x3c0")
        assert sw_map[0x1402C8AC0] == ("bl", "#0x1401b3280")
        assert sw_map[0x1402C8AC4] == ("cbnz", "w0, #0x1402c8ae4")
        assert sw_map[0x1402C8ADC] == ("b", f"#0x{IMAGE_BASE + RVA_CAVE_TEAR_UPD:x}")
        assert sw_map[0x1402C8AE0] == ("mov", "w0, #0")

        tu_d = dis_range(RVA_CAVE_TEAR_UPD, 52)
        assert [x[1:] for x in tu_d] == [
            ("movk", "w22, #0x18, lsl #16"),
            ("mov",  "w10, #1"),
            ("add",  "x9, x8, #0x36, lsl #12"),
            ("str",  "wzr, [x9, #0x284]"),
            ("str",  "wzr, [x9, #0x1284]"),
            ("dsb",  "sy"),
            ("str",  "w22, [x9, #0x288]"),
            ("str",  "w22, [x9, #0x1288]"),
            ("dsb",  "sy"),
            ("str",  "w10, [x9, #0x284]"),
            ("str",  "w10, [x9, #0x1284]"),
            ("dsb",  "sy"),
            ("b",    "#0x1402c8ae0"),
        ], tu_d

        # 6. Verify v121/v122 invariants (SYNC_HEIGHT, VBIF_NRT, [P9z-2], KM-02/03/10/11, IFPC, VPU hooks)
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

        # Verify VPU hooks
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
            f"  [PASS] v123 Capstone & PE invariants verified: Ver={DRIVER_VER_STR}, CheckSum=0x{signed_chk:08X}, "
            f"Patches A/B/C exact, CAVE_DRR_ACT untouched, EDID_EXT1 bit-identical (sum=0x00), all v122 invariants intact"
        )
        return signed_chk
    finally:
        pe_v.close()


def verify_unicorn_drr_suite(sys_path: Path) -> int:
    """Full Unicorn ARM64 execution unit test verifying ALL v123 DRR Patches A, B, and C + v102 DRR/PixelClock."""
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
        UC_ARM64_REG_W3,
        UC_ARM64_REG_W4,
        UC_ARM64_REG_W5,
        UC_ARM64_REG_W8,
        UC_ARM64_REG_W9,
        UC_ARM64_REG_W20,
        UC_ARM64_REG_W22,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X1,
        UC_ARM64_REG_X2,
        UC_ARM64_REG_X3,
        UC_ARM64_REG_X4,
        UC_ARM64_REG_X5,
        UC_ARM64_REG_X8,
        UC_ARM64_REG_X19,
        UC_ARM64_REG_X20,
        UC_ARM64_REG_X21,
        UC_ARM64_REG_X22,
        UC_ARM64_REG_X26,
        UC_ARM64_REG_X30,
    )

    pe = pefile.PE(str(sys_path), fast_load=False)
    img_bytes = pe.get_memory_mapped_image()
    pe.close()

    # Align PE image size up to 64 KiB
    img_map_sz = (len(img_bytes) + 0xFFFF) & ~0xFFFF
    STACK_BASE = 0x150000000
    STACK_SIZE = 0x10000
    HEAP_BASE  = 0x160000000
    HEAP_SIZE  = 0x100000
    MDSS_BASE  = 0x170000000
    MDSS_SIZE  = 0x100000  # covers +0x36000 INTF_1, +0x37000 INTF_2, +0x94008 DSI0_STATUS, +0x96008 DSI1_STATUS

    VA_DSI_WRITE = IMAGE_BASE + 0x1B3280
    VA_GLOBAL_HZ = IMAGE_BASE + 0x5C0000
    VA_DSI_CTXS  = IMAGE_BASE + 0x5D0AF0
    VA_MDSS_PTR  = IMAGE_BASE + 0x597A88
    VA_RET_SENTINEL = 0x15000FFC0

    def make_emu():
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
        mu.mem_map(IMAGE_BASE, img_map_sz)
        mu.mem_write(IMAGE_BASE, img_bytes)
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_map(HEAP_BASE, HEAP_SIZE)
        mu.mem_map(MDSS_BASE, MDSS_SIZE)
        # Wire valid DSI ctx[1] with non-null +0x18, +0x20 and MDSS_BASE pointer
        dsi_ctx1 = HEAP_BASE + 0x10000
        mu.mem_write(dsi_ctx1 + 0x18, struct.pack("<Q", HEAP_BASE + 0x11000))
        mu.mem_write(dsi_ctx1 + 0x20, struct.pack("<Q", HEAP_BASE + 0x12000))
        mu.mem_write(VA_DSI_CTXS + 1 * 8, struct.pack("<Q", dsi_ctx1))
        mu.mem_write(VA_MDSS_PTR, struct.pack("<Q", MDSS_BASE))
        # Clear g_active_hz
        mu.mem_write(VA_GLOBAL_HZ + 0x50, b"\x00" * 16)
        return mu

    def r32(mu, addr: int) -> int:
        return struct.unpack("<I", mu.mem_read(addr, 4))[0]

    def w32(mu, addr: int, val: int) -> None:
        mu.mem_write(addr, struct.pack("<I", val & 0xFFFFFFFF))

    def attach_cntvct_hook(mu, step_ticks: int = 200):
        """Intercept MRS Xn, CNTVCT_EL0 (0xD53BE040..0xD53BE05F) deterministically so Unicorn works
        consistently across host CPUs and lets us assert exact tick thresholds (960 ticks & 192,000 ticks)."""
        state = {"ticks": 1_000_000, "reads": 0}
        xreg_map = {i: getattr(__import__("unicorn.arm64_const", fromlist=[f"UC_ARM64_REG_X{i}"]), f"UC_ARM64_REG_X{i}") for i in range(29)}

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

    passed = 0

    # ------------------------------------------------------------------
    # TEST 1: Patch A — CAVE_SEAMLESS active mode switch (165 Hz [0] -> 60 Hz [4])
    #         Updates BOTH DisplayCtx[1].PanelInfo.DSIRefreshRate & CommitReq.PanelInfo.DSIRefreshRate,
    #         calls SwitchHx8874Fps(1, 60, x21+0x10) (full execution!), sets [sp,#8]=0, w20=0, jumps to 0x14012a878!
    # ------------------------------------------------------------------
    mu = make_emu()
    tstate = attach_cntvct_hook(mu, step_ticks=240)  # 4 reads = 960 ticks -> 50 us delay verified!
    dcs_pkts: list[tuple[int, int, int, bytes, int]] = []
    mmio_writes: list[tuple[int, int]] = []

    def hook_dsi_ok(uc, addr, size, _ud):
        if addr == VA_DSI_WRITE:
            w0 = uc.reg_read(UC_ARM64_REG_W0)
            x1 = uc.reg_read(UC_ARM64_REG_X1)
            w2 = uc.reg_read(UC_ARM64_REG_W2)
            x3 = uc.reg_read(UC_ARM64_REG_X3)
            w4 = uc.reg_read(UC_ARM64_REG_W4)
            w5 = uc.reg_read(UC_ARM64_REG_W5)
            dcs_pkts.append((w0, x1, w2, w5, bytes(uc.mem_read(x3, w4)), tstate["ticks"]))
            uc.reg_write(UC_ARM64_REG_W0, 0)  # SUCCESS
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

    def hook_mmio_w(uc, access, addr, size, value, _ud):
        mmio_writes.append((addr - MDSS_BASE, value & 0xFFFFFFFF))

    mu.hook_add(UC_HOOK_CODE, hook_dsi_ok, begin=VA_DSI_WRITE, end=VA_DSI_WRITE + 4)
    mu.hook_add(UC_HOOK_MEM_WRITE, hook_mmio_w, begin=MDSS_BASE, end=MDSS_BASE + MDSS_SIZE - 1)

    commit_req = HEAP_BASE + 0x20000
    disp_ctx1  = HEAP_BASE + 0x30000
    sp0 = STACK_BASE + 0x8000
    w32(mu, disp_ctx1 + 0x3AA4, 0)         # CurrentModeIndex = 0 (165 Hz)
    w32(mu, commit_req + 0xB1C, 4)         # RequestedModeIndex = 4 (60 Hz)
    w32(mu, commit_req + 0x008, 1)         # DisplayId = 1
    w32(mu, disp_ctx1 + 0x00C, 1)          # bModeSet = 1 (ACTIVE)
    w32(mu, VA_GLOBAL_HZ + 0x54, 165)      # g_active_hz = 165
    w32(mu, sp0 + 8, 0xDEADBEEF)
    w32(mu, MDSS_BASE + 0x362B4, 0x80000002)  # INTF_1 AutoRef bit 31 SET
    w32(mu, MDSS_BASE + 0x372B4, 0x80000004)  # INTF_2 AutoRef bit 31 SET
    w32(mu, MDSS_BASE + 0x94008, 0)        # DSI0 idle
    w32(mu, MDSS_BASE + 0x96008, 0)        # DSI1 idle

    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X19, commit_req)
    mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
    mu.reg_write(UC_ARM64_REG_W20, 0x777)
    mu.emu_start(IMAGE_BASE + 0x12A6B0, IMAGE_BASE + 0x12A878, count=500)

    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12A878
    assert r32(mu, disp_ctx1 + 0x10 + 0x1B8) == (60 << 16), "DisplayCtx PanelInfo.DSIRefreshRate not updated!"
    assert r32(mu, commit_req + 0xBD8 + 0x1B8) == (60 << 16), "CommitReq PanelInfo.DSIRefreshRate not updated!"
    assert r32(mu, sp0 + 8) == 0 and mu.reg_read(UC_ARM64_REG_W20) == 0
    assert r32(mu, VA_GLOBAL_HZ + 0x54) == 60
    assert len(dcs_pkts) == 2
    assert dcs_pkts[0][:5] == (1, disp_ctx1 + 0x10, 0x29, 0x3010, bytes([0x80, 0x94, 0x00, 0x80, 0xE7, 60, 0x00, 0x01, 0x00]))
    assert dcs_pkts[1][:5] == (1, disp_ctx1 + 0x10, 0x29, 0x3010, bytes([0x80, 0xA0, 0x00, 0x80, 0xE7, 0x04, 0x00, 0x00, 0x00]))
    assert (dcs_pkts[1][5] - dcs_pkts[0][5]) >= 960, f"50us delay too short: {dcs_pkts[1][5] - dcs_pkts[0][5]} ticks"
    # Verify exact MMIO sequence: AutoRef clear (INTF1/2) -> TEAR_CHECK_EN=0 -> SYNC_CONFIG_VSYNC -> TEAR_CHECK_EN=1
    exp_mmio = [
        (0x362B4, 0x00000002),
        (0x372B4, 0x00000004),
        (0x36284, 0x00000000),
        (0x37284, 0x00000000),
        (0x36288, (0x18 << 16) | 0xCB),
        (0x37288, (0x18 << 16) | 0xCB),
        (0x36284, 0x00000001),
        (0x37284, 0x00000001),
    ]
    assert mmio_writes == exp_mmio, f"MMIO sequence mismatch: {mmio_writes}"
    passed += 1

    # ------------------------------------------------------------------
    # TEST 2: Patch A — SwitchHx8874Fps DCS Pkt 1 error returns fail-closed to 0x14012a750 with w20=err,
    #         and DOES NOT send DCS Pkt 2 or mutate g_active_hz or TEAR_CHECK_EN!
    # ------------------------------------------------------------------
    mu = make_emu()
    attach_cntvct_hook(mu, step_ticks=240)
    dcs_err_cnt = [0]

    def hook_dsi_fail(uc, addr, size, _ud):
        if addr == VA_DSI_WRITE:
            dcs_err_cnt[0] += 1
            uc.reg_write(UC_ARM64_REG_W0, 0x5A)  # simulated DSI error status
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

    mu.hook_add(UC_HOOK_CODE, hook_dsi_fail, begin=VA_DSI_WRITE, end=VA_DSI_WRITE + 4)
    w32(mu, disp_ctx1 + 0x3AA4, 0)
    w32(mu, commit_req + 0xB1C, 2)     # 165 -> 120 Hz
    w32(mu, commit_req + 0x008, 1)
    w32(mu, disp_ctx1 + 0x00C, 1)
    w32(mu, VA_GLOBAL_HZ + 0x54, 165)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X19, commit_req)
    mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
    mu.emu_start(IMAGE_BASE + 0x12A6B0, IMAGE_BASE + 0x12A750, count=500)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12A750
    assert mu.reg_read(UC_ARM64_REG_W20) == 0x5A
    assert dcs_err_cnt[0] == 1, "DCS Pkt 2 should NOT be sent after Pkt 1 error!"
    assert r32(mu, VA_GLOBAL_HZ + 0x54) == 165, "g_active_hz must NOT change on failure!"
    passed += 1

    # TEST 2b: Patch A — SwitchHx8874Fps DCS Pkt 2 error returns fail-closed to 0x14012a750 with w20=err,
    #          and DOES NOT mutate g_active_hz or TEAR_CHECK_EN!
    mu = make_emu()
    attach_cntvct_hook(mu, step_ticks=240)
    dcs_err2_cnt = [0]
    tear_writes2 = []

    def hook_dsi_fail2(uc, addr, size, _ud):
        if addr == VA_DSI_WRITE:
            dcs_err2_cnt[0] += 1
            uc.reg_write(UC_ARM64_REG_W0, 0 if dcs_err2_cnt[0] == 1 else 0x7E)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

    mu.hook_add(UC_HOOK_CODE, hook_dsi_fail2, begin=VA_DSI_WRITE, end=VA_DSI_WRITE + 4)
    mu.hook_add(UC_HOOK_MEM_WRITE, lambda uc, ac, a, s, v, u: tear_writes2.append((a - MDSS_BASE, v & 0xFFFFFFFF)),
                begin=MDSS_BASE, end=MDSS_BASE + MDSS_SIZE - 1)
    w32(mu, disp_ctx1 + 0x3AA4, 0)
    w32(mu, commit_req + 0xB1C, 3)     # 165 -> 90 Hz
    w32(mu, commit_req + 0x008, 1)
    w32(mu, disp_ctx1 + 0x00C, 1)
    w32(mu, VA_GLOBAL_HZ + 0x54, 165)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X19, commit_req)
    mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
    mu.emu_start(IMAGE_BASE + 0x12A6B0, IMAGE_BASE + 0x12A750, count=500)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12A750
    assert mu.reg_read(UC_ARM64_REG_W20) == 0x7E
    assert dcs_err2_cnt[0] == 2
    assert r32(mu, VA_GLOBAL_HZ + 0x54) == 165, "g_active_hz must NOT change on Pkt 2 failure!"
    assert not any(off in (0x36284, 0x36288, 0x37284, 0x37288) for off, _ in tear_writes2), f"TEAR regs touched on Pkt 2 error: {tear_writes2}"
    passed += 1

    # ------------------------------------------------------------------
    # TEST 3: Patch A — Same-mode (w8 == w9) on active Display 1 skips SwitchHx8874Fps & jumps to 0x14012a878
    # ------------------------------------------------------------------
    mu = make_emu()
    called_sw = [False]
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: called_sw.__setitem__(0, True), begin=IMAGE_BASE + RVA_SWITCH_FPS, end=IMAGE_BASE + RVA_SWITCH_FPS + 4)
    w32(mu, disp_ctx1 + 0x3AA4, 2)
    w32(mu, commit_req + 0xB1C, 2)     # same mode!
    w32(mu, commit_req + 0x008, 1)
    w32(mu, disp_ctx1 + 0x00C, 1)
    w32(mu, sp0 + 8, 0xCAFEBABE)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X19, commit_req)
    mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
    mu.reg_write(UC_ARM64_REG_W20, 99)
    mu.emu_start(IMAGE_BASE + 0x12A6B0, IMAGE_BASE + 0x12A878, count=100)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12A878
    assert not called_sw[0] and r32(mu, sp0 + 8) == 0 and mu.reg_read(UC_ARM64_REG_W20) == 0
    passed += 1

    # ------------------------------------------------------------------
    # TEST 4: Patch A — Already-at-target-Hz (w8!=w9, g_active_hz == target) returns w0=0 -> 0x14012a878!
    # ------------------------------------------------------------------
    mu = make_emu()
    dcs_cnt4 = [0]
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: dcs_cnt4.__setitem__(0, dcs_cnt4[0] + 1), begin=VA_DSI_WRITE, end=VA_DSI_WRITE + 4)
    w32(mu, disp_ctx1 + 0x3AA4, 0)
    w32(mu, commit_req + 0xB1C, 4)     # 60 Hz
    w32(mu, commit_req + 0x008, 1)
    w32(mu, disp_ctx1 + 0x00C, 1)
    w32(mu, VA_GLOBAL_HZ + 0x54, 60)   # DRR already set hardware to 60 Hz!
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X19, commit_req)
    mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
    mu.emu_start(IMAGE_BASE + 0x12A6B0, IMAGE_BASE + 0x12A878, count=200)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12A878
    assert dcs_cnt4[0] == 0 and mu.reg_read(UC_ARM64_REG_W20) == 0
    assert r32(mu, disp_ctx1 + 0x10 + 0x1B8) == (60 << 16)
    assert r32(mu, commit_req + 0xBD8 + 0x1B8) == (60 << 16)
    passed += 1

    # ------------------------------------------------------------------
    # TEST 5: Patch A — Cold boot ([x21+0xc]==0) & External DP (DisplayId!=1) & Mode>=5 take exact original paths!
    # ------------------------------------------------------------------
    for disp_id, b_active, cur_m, req_m, exp_pc in (
        (1, 0, 0, 2, IMAGE_BASE + 0x12A6FC),  # cold boot, w8 != w9 -> 0x12a6fc
        (1, 0, 2, 2, IMAGE_BASE + 0x12A6C0),  # cold boot, w8 == w9 -> 0x12a6c0
        (4, 1, 0, 1, IMAGE_BASE + 0x12A6FC),  # external DP, w8 != w9 -> 0x12a6fc
        (4, 1, 1, 1, IMAGE_BASE + 0x12A6C0),  # external DP, w8 == w9 -> 0x12a6c0
        (1, 1, 0, 5, IMAGE_BASE + 0x12A6FC),  # out-of-range mode>=5 -> 0x12a6fc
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
        assert mu.reg_read(UC_ARM64_REG_PC) == exp_pc, (disp_id, b_active, cur_m, req_m)
        passed += 1

    # ------------------------------------------------------------------
    # TEST 6: Patch B — CAVE_CMD_NO_INTF_SETUP (RVA 0x12EB4C):
    #         (a) bit16=1 & InterfaceMode==2 (CMD) -> 0x14012eb94 (skips HAL_MDP_Interface_Setup!)
    #         (b) bit16=1 & InterfaceMode==1 (VID) -> 0x14012eb50 (runs Video path!)
    #         (c) bit16=0 & InterfaceMode==1 (VID) -> 0x14012eb94 (skips!)
    # ------------------------------------------------------------------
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
        assert mu.reg_read(UC_ARM64_REG_PC) == exp_pc, (hex(flags_w8), iface_mode)
        passed += 1

    # ------------------------------------------------------------------
    # TEST 7: Patch C — CAVE_AUTOREF_CLR polls DSI0_STATUS | DSI1_STATUS until idle (busy 3 iters -> idle)
    #         AND respects 10ms (192,000 ticks) timeout when permanently busy!
    # ------------------------------------------------------------------
    # 7a: Busy for 3 polls (DSI0 busy, then DSI1 busy, then both idle)
    mu = make_emu()
    attach_cntvct_hook(mu, step_ticks=1000)
    poll_reads = {"dsi0": 0, "dsi1": 0}

    def hook_dsi_stat_read(uc, access, addr, size, value, _ud):
        off = addr - MDSS_BASE
        if off == 0x94008:
            poll_reads["dsi0"] += 1
            # iter 1: DSI0 busy (bit 0); iter 2+: DSI0 idle
            w32(uc, MDSS_BASE + 0x94008, 1 if poll_reads["dsi0"] == 1 else 0)
        elif off == 0x96008:
            poll_reads["dsi1"] += 1
            # iter 1..2: DSI1 busy (bit 1); iter 3+: DSI1 idle
            w32(uc, MDSS_BASE + 0x96008, 2 if poll_reads["dsi1"] <= 2 else 0)

    mu.hook_add(UC_HOOK_MEM_READ, hook_dsi_stat_read, begin=MDSS_BASE + 0x94000, end=MDSS_BASE + 0x97000)
    w32(mu, MDSS_BASE + 0x362B4, 0x80000001)
    w32(mu, MDSS_BASE + 0x372B4, 0x00000003)
    w32(mu, MDSS_BASE + 0x94008, 1)
    w32(mu, MDSS_BASE + 0x96008, 2)
    mu.reg_write(UC_ARM64_REG_X8, MDSS_BASE + 0x36000)
    mu.reg_write(UC_ARM64_REG_W9, 0x80000001)
    mu.emu_start(IMAGE_BASE + RVA_CAVE_AUTOREF, IMAGE_BASE + 0x2C8A3C, count=500)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x2C8A3C
    assert r32(mu, MDSS_BASE + 0x362B4) == 0x00000001 and r32(mu, MDSS_BASE + 0x372B4) == 0x00000003
    assert poll_reads["dsi0"] == 3 and poll_reads["dsi1"] == 3, poll_reads
    passed += 1

    # 7b: Permanently busy -> exits cleanly after 192,000 ticks (10 ms bound, never hangs!)
    mu = make_emu()
    tstate_to = attach_cntvct_hook(mu, step_ticks=48_000)  # 4 iterations * 48,000 = 192,000 ticks
    w32(mu, MDSS_BASE + 0x94008, 3)
    w32(mu, MDSS_BASE + 0x96008, 3)
    mu.reg_write(UC_ARM64_REG_X8, MDSS_BASE + 0x36000)
    mu.reg_write(UC_ARM64_REG_W9, 0)
    mu.emu_start(IMAGE_BASE + RVA_CAVE_AUTOREF, IMAGE_BASE + 0x2C8A3C, count=500)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x2C8A3C
    assert tstate_to["reads"] == 5, f"Expected 1 start + 4 poll CNTVCT reads (192k ticks), got {tstate_to['reads']}"
    passed += 1

    # ------------------------------------------------------------------
    # TEST 8: Patch C — All 5 refresh rates (60/90/120/144/165 Hz) through SwitchHx8874Fps
    # ------------------------------------------------------------------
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
        assert mu.reg_read(UC_ARM64_REG_W0) == 0
        assert r32(mu, VA_GLOBAL_HZ + 0x54) == target_hz
        assert pkts == [
            bytes([0x80, 0x94, 0x00, 0x80, 0xE7, target_hz, 0x00, 0x01, 0x00]),
            bytes([0x80, 0xA0, 0x00, 0x80, 0xE7, 0x04, 0x00, 0x00, 0x00]),
        ]
        assert writes == [
            (0x36284, 0),
            (0x37284, 0),
            (0x36288, (0x18 << 16) | exp_cnt),
            (0x37288, (0x18 << 16) | exp_cnt),
            (0x36284, 1),
            (0x37284, 1),
        ], (target_hz, writes)
        passed += 1

    # ------------------------------------------------------------------
    # TEST 9: v102 CAVE_DRR_ACT + CAVE_PIXCLK + CAVE_PANELCFG regression check under Unicorn!
    # ------------------------------------------------------------------
    # 9a: CAVE_DRR_ACT (base=120Hz -> 60Hz active=1; 120Hz -> 120Hz active=0)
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

    # 9b: CAVE_PIXCLK exact PixelClock for all 5 modes
    for idx, hz, exp_pc in ((0, 165, 631897200), (1, 144, 551473920), (2, 120, 459561600), (3, 90, 344671200), (4, 60, 229780800)):
        mu = make_emu()
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_W2, idx)
        mu.emu_start(IMAGE_BASE + 0x2C895C, IMAGE_BASE + 0x2C896C, count=50)
        assert r32(mu, sp0 + 0x34) == (hz << 16) and r32(mu, sp0 + 0x38) == exp_pc
        passed += 1

    print(f"  [PASS] Unicorn ARM64 Verification Suite: ALL {passed}/{passed} tests PASSED!")
    return passed


def main() -> int:
    if not SRC_V78_SYS.is_file():
        print(f"ERROR: source v78 KMD missing: {SRC_V78_SYS}", file=sys.stderr)
        return 1
    if not SRC_V122_DIR.is_dir():
        print(f"ERROR: source v122 prod dir missing: {SRC_V122_DIR}", file=sys.stderr)
        return 1

    # Fail-closed verification of read-only v122 baseline BEFORE building
    assert sha256_file(SRC_V122_DIR / "qcdxkm8480.sys") == EXPECTED_V122_SYS_SHA256
    assert sha256_file(SRC_V122_DIR / "qcdx8480.inf") == EXPECTED_V122_INF_SHA256
    assert sha256_file(SRC_V122_DIR / "qcdx8480.cat") == EXPECTED_V122_CAT_SHA256

    WORK_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    print("[1/8] Compiling & auditing -O2 standalone ARM64 .xlat (VPU35 v123 fixes + StandbyGuard + 3nm DP PHY)...")
    xlat_blob, syms = compile_and_audit_xlat_v123()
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

    print(f"[2/8] Preparing pristine v78 KMD copy in {BUILD_DIR} (v122/v121/extracted strictly read-only)...")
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
        # Strict CTA-861 HDR10 EDID Extension Block #1 protection (0x2C8E80..0x2C8F00)
        edid_rva0 = VA_EDID_EXT1_BASE - image_base
        edid_rva1 = edid_rva0 + EDID_EXT1_LEN
        if ranges_overlap(rva_start, rva_end, edid_rva0, edid_rva1):
            raise RuntimeError(
                f"EDID OVERLAP GUARD: {label} [0x{rva_start:x}..0x{rva_end:x}) hits CTA-861 HDR10 EDID [0x{edid_rva0:x}..0x{edid_rva1:x})!"
            )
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
    # Bump DxKmdAto VSize (0x128 -> 0x1F0 covers 0x1144..0x11E4) & .CRT VSize (0x8 -> 0x1C0)
    struct.pack_into("<I", buf, dx_sec.get_file_offset() + 8, 0x1F0)
    struct.pack_into("<I", buf, crt_sec.get_file_offset() + 8, 0x1C0)
    struct.pack_into("<I", buf, crt_sec.get_file_offset() + 36, 0xC8000040)

    print("[3/8] Applying v122 KMD patches + NEW v123 DRR Black-Screen Fixes (Patches A, B, C)...")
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

    # 3b. XLAT_CRT_SLOT (.CRT+0x100, 64 B) + DP_XLAT_SLOT (.CRT+0x140, 128 B)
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

    # 3f. v102 OLED / DRR / PixelClock / CAVE_DRR_ACT (keeping DSIAVRSupported=1 & CAVE_DRR_ACT untouched!)
    fo_avr = pe.get_offset_from_rva(0x2C86F0)
    assert struct.unpack_from("<I", buf, fo_avr)[0] == 0xB92372C8, "0x2C86F0 must stay DSIAVRSupported=1!"
    caves_v101 = build_caves_v101()
    for va, exp_w, new_w, desc in (
        (image_base + 0x2C8790, 0xB92706C8, 0xB92706DF, "v102 P12a-2: LTMEnable=0"),
        (image_base + 0x2C87B0, 0xA8C17BFD, enc_b(0x2C87B0, VA_CAVE_PANELCFG), "v102 P12a-3: PanelCfg -> CABL/AB=0"),
        (image_base + 0x2C8968, 0x528004C8, enc_b(0x2C8968, VA_CAVE_PIXCLK), "v102 P12b: GetModeInfo -> exact PixelClock"),
        (image_base + 0x2C8B04, 0x53107C21, enc_b(0x2C8B04, VA_CAVE_SETMODE), "v102 P12c-1: SetMode -> sync DSIRefreshRate"),
    ):
        patch_word(va, exp_w, new_w, desc)
    for name in ("CAVE_PANELCFG", "CAVE_PIXCLK", "CAVE_SETMODE", "CAVE_DRR_ACT", "DRR_HOOK_BLK"):
        rva, blob = caves_v101[name]
        check_zero_overlap(rva, rva + len(blob), f"v102 {name}")
        fo = pe.get_offset_from_rva(rva)
        if name != "DRR_HOOK_BLK":
            assert bytes(buf[fo : fo + len(blob)]) == b"\x00" * len(blob), f"{name} slack not zero!"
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

    # 3h. v119/v122 Path B P0/P1/P2 KMD patches — [P9z-2] 6-codec table {1,2,3,4,5,7} + KM-02/03/10
    fo_p9z_cnt = pe.get_offset_from_rva(VA_VMP01_CNT - image_base)
    assert struct.unpack_from("<I", buf, fo_p9z_cnt)[0] == ORIG_VMP01_CNT
    fo_p9z_tbl = pe.get_offset_from_rva(RVA_VMP01_TBL)
    for i, exp_ent in enumerate(VMP01_ORIG_ENTRIES):
        assert struct.unpack_from("<6I", buf, fo_p9z_tbl + i * VMP01_ENTRY_SZ) == exp_ent

    patch_word(VA_KM02_AV1E_SKIP, ORIG_KM02_AV1E_SKIP, NEW_KM02_AV1E_SKIP, "[KM-02/VM-P0-3a] UMDP AV1E fallback -> b 0x140737334")
    check_zero_overlap(RVA_KM03_BLTLIB_FAM, RVA_KM03_BLTLIB_FAM + 4, "[KM-03] BltLib FamilyId 0x0070D600 -> 0x0070D501")
    fo_km03 = pe.get_offset_from_rva(RVA_KM03_BLTLIB_FAM)
    assert struct.unpack_from("<I", buf, fo_km03)[0] == ORIG_KM03_BLTLIB_FAM
    struct.pack_into("<I", buf, fo_km03, NEW_KM03_BLTLIB_FAM)
    patch_word(VA_KM10_UBFX_1, ORIG_KM10_UBFX, NEW_KM10_UBFX, "[KM-10-1] GetDDRStats ubfx x9, x8, #0xe, #5 -> #0xd, #6")
    patch_word(VA_KM10_UBFX_2, ORIG_KM10_UBFX, NEW_KM10_UBFX, "[KM-10-2] GetDDRStats ubfx x9, x8, #0xe, #5 -> #0xd, #6")
    patch_word(VA_KM10_LSL1, ORIG_KM10_LSL1, NEW_KM10_LSL1, "[KM-10-3] GetDDRStats lsl x8, x8, #1 -> nop")

    # 3i. v120 External DP0 (dispId=4 / EXTERNAL1) KMD patches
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

    # 3j. v121 INTERNAL DISPLAY0 SYNC_HEIGHT & VBIF_NRT + v122 GPU-2 Tier C1/C2
    patch_word(VA_TEAR_SYNC_HEIGHT, ORIG_TEAR_SYNC_HEIGHT, NEW_TEAR_SYNC_HEIGHT, "[DISP-P0-2a] TEAR-CHECK SYNC_HEIGHT 0x611 -> 0x628 (1576)")
    patch_word(VA_VBIF_NRT_W0, ORIG_VBIF_NRT_W0, NEW_VBIF_NRT_W0, "[DISP-P2-2a] VBIF_NRT guard: mov w0, #0")
    patch_word(VA_VBIF_NRT_W1, ORIG_VBIF_NRT_W1, NEW_VBIF_NRT_W1, "[DISP-P2-2b] VBIF_NRT guard: ret")
    patch_word(VA_IFPC_HYST, ORIG_IFPC_HYST, NEW_IFPC_HYST, "[GPU-2 Tier C1] IFPC Hysteresis 0x1680 (300us) -> 0x9600 (2000us @ 19.2MHz)")
    patch_word(VA_KM11_MOV, ORIG_KM11_MOV, NEW_KM11_MOV, "[GPU-2 Tier C2 / KM-11a] GMEM Preempt mov w24, #0x1500000 -> #0xe00000 (14 MiB)")
    patch_word(VA_KM11_LIT, ORIG_KM11_LIT, NEW_KM11_LIT, "[GPU-2 Tier C2 / KM-11b] GMEM Preempt literal 0x01500000 -> 0x00e00000 (14 MiB)")

    # 3k. NEW v123 Refresh-Rate Switch (DRR) Black Screen Fixes (Patches A, B, C)
    v123_drr = build_v123_drr_patches()
    patch_word(
        image_base + RVA_SEAMLESS_HOOK,
        ORIG_SEAMLESS_HOOK,
        enc_b(RVA_SEAMLESS_HOOK, RVA_CAVE_SEAMLESS_P1),
        f"[v123 Patch A] ds_commitDisplayLevel -> b CAVE_SEAMLESS (0x{image_base + RVA_CAVE_SEAMLESS_P1:x})",
    )
    patch_word(
        image_base + RVA_POSTMODE_HOOK,
        ORIG_POSTMODE_HOOK,
        enc_b(RVA_POSTMODE_HOOK, RVA_CAVE_CMD_NO_INTF),
        f"[v123 Patch B] displayPostModeSetOps -> b CAVE_CMD_NO_INTF_SETUP (0x{image_base + RVA_CAVE_CMD_NO_INTF:x})",
    )

    for name in ("CAVE_SEAMLESS_P1", "CAVE_SEAMLESS_P2", "CAVE_CMD_NO_INTF", "CAVE_AUTOREF_CLR", "CAVE_TEAR_UPDATE", "SWITCH_HX8874_FPS"):
        rva, blob = v123_drr[name]
        check_zero_overlap(rva, rva + len(blob), f"[v123 DRR] {name}")
        fo = pe.get_offset_from_rva(rva)
        assert fo is not None
        if name != "SWITCH_HX8874_FPS":
            assert bytes(buf[fo : fo + len(blob)]) == b"\x00" * len(blob), f"[v123 DRR] {name} @ 0x{rva:x} not zero slack!"
        else:
            # Fail-closed check of SwitchHx8874Fps prologue + epilogue before replacing
            assert struct.unpack_from("<I", buf, fo)[0] == 0xA9BC7BFD
            assert struct.unpack_from("<I", buf, fo + SWITCH_FPS_LEN - 4)[0] == 0xD65F03C0
        buf[fo : fo + len(blob)] = blob
        print(f"  [v123 DRR] {name:18s} @ 0x{image_base + rva:09x} (foff 0x{fo:x}, {len(blob):3d} B)")

    print(
        f"  [PASS] Zero-Overlap Guard: {len(checked_ranges)} ranges x "
        f"(EDID_EXT1 + DVRT={len(prot['dvrt_ranges'])}, .reloc={len(prot['reloc_ranges'])}, "
        f"IAT={len(prot['iat_ranges'])}, GFIDS={len(cfg_rvas)}) = 0 unexpected overlaps!"
    )

    # 4. Run np05j_re_mcp preflight audit across ALL patch ranges + direct tool_patch_preflight_audit on ALL v123 sites!
    print(f"[4/8] Running np05j_re_mcp preflight audit across all {len(checked_ranges)} v123 patch ranges...")
    pe_re = re_mcp.PEImage(str(SRC_V78_SYS))
    re_dvrt = pe_re.dvrt_info()
    iat_rva, iat_sz = pe_re.dirs.get("IAT", (0, 0))
    direct_audit_rvas = {
        RVA_SEAMLESS_HOOK,
        RVA_CAVE_SEAMLESS_P1,
        RVA_CAVE_SEAMLESS_P2,
        RVA_POSTMODE_HOOK,
        RVA_CAVE_CMD_NO_INTF,
        RVA_CAVE_AUTOREF,
        RVA_CAVE_TEAR_UPD,
        RVA_SWITCH_FPS,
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
    print(f"[5/8] Verified 13-section PE (pre-sign CheckSum=0x{chk:08x}, DVRT 12:0x30B0 intact)")

    # 6. Clone complete 65-file v122 prod package -> out/qcdx8480_prod_v123/ (isolated copies, NO hardlinks!)
    print(f"[6/8] Cloning untouched 65-file v122 package -> {OUT_DIR} & signing qcdxkm8480.sys v123...")
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    skip_rels = {"qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"}
    for src_f in sorted(SRC_V122_DIR.rglob("*"), key=lambda p: str(p.relative_to(SRC_V122_DIR)).lower()):
        if not src_f.is_file():
            continue
        rel = src_f.relative_to(SRC_V122_DIR)
        assert "av1e" not in rel.as_posix().lower(), f"AV1E file unexpectedly present: {rel}"
        if rel.as_posix() in skip_rels:
            continue
        dst_f = OUT_DIR / rel
        dst_f.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_f, dst_f)

    sign_pe_with_np05j_ca(
        out_unsigned,
        OUT_SYS,
        f"NP05J SM8750P EL1 qcdxkm8480.sys v{DRIVER_VER_STR} (VPU35-v123 + DRR-BlackScreenFix-ABC)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(OUT_SYS)])
    verify_standby_guard_disasm(OUT_SYS, va_disp_guard, sz_disp_guard)
    verify_dp_phy_v120_disasm(OUT_SYS, syms)
    signed_chk = verify_v123_capstone_and_invariants(OUT_SYS, syms)
    unicorn_passed = verify_unicorn_drr_suite(OUT_SYS)
    sys_sha = sha256_file(OUT_SYS)
    print(f"      qcdxkm8480.sys v123 SHA256 = {sys_sha} ({OUT_SYS.stat().st_size:,} B, CheckSum=0x{signed_chk:08X})")

    # 7. Update qcdx8480.inf (UTF-16LE+BOM+CRLF) + rebuild CatalogVersion 2.0 qcdx8480.cat
    print("[7/8] Updating qcdx8480.inf (DriverVer .123, all v122 keys preserved) & rebuilding qcdx8480.cat...")
    inf_v122_txt, inf_enc = read_inf_raw(SRC_V122_DIR / "qcdx8480.inf")
    assert inf_enc == "utf-16le-bom", f"Unexpected v122 INF encoding: {inf_enc}"
    inf_v123_txt = transform_v123_inf(inf_v122_txt)

    out_inf = OUT_DIR / "qcdx8480.inf"
    write_inf_raw(out_inf, inf_v123_txt, inf_enc)
    rt_txt, rt_enc = read_inf_raw(out_inf)
    assert rt_enc == "utf-16le-bom" and rt_txt.replace("\r\n", "\n") == inf_v123_txt.replace("\r\n", "\n")

    INF_DIFF_PATH.write_text(
        "".join(
            difflib.unified_diff(
                inf_v122_txt.replace("\r\n", "\n").splitlines(keepends=True),
                inf_v123_txt.replace("\r\n", "\n").splitlines(keepends=True),
                fromfile="out/qcdx8480_prod_v122/qcdx8480.inf",
                tofile="out/qcdx8480_prod_v123/qcdx8480.inf",
            )
        ),
        encoding="utf-8",
    )

    main_hwids = extract_inf_hwids(inf_v123_txt)
    main_entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    assert len(main_entries) == 61, f"Expected 61 catalog entries, got {len(main_entries)}"
    out_cat = OUT_DIR / "qcdx8480.cat"
    build_signed_cat_v2(main_entries, main_hwids, str(out_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    # 8. Full cryptographic & bit-identity verification across ALL 65 files + v122 immutability
    print("[8/8] Verifying CatalogVersion 2.0 membership on ALL 40/40 PEs + 21/21 non-PEs + 2/2 CRD + v122 immutability...")
    run_ossl(["verify", "-CAfile", str(CA_CRT), "-in", str(out_cat)])
    out_crd_cat = OUT_DIR / "qcdxext_crd8480" / "qcdxext_crd8480.cat"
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

    all_v123_files = sorted(
        [p for p in OUT_DIR.rglob("*") if p.is_file()],
        key=lambda x: str(x.relative_to(OUT_DIR)).lower(),
    )
    all_v122_rels = sorted(
        [p.relative_to(SRC_V122_DIR).as_posix() for p in SRC_V122_DIR.rglob("*") if p.is_file()],
        key=str.lower,
    )
    all_v123_rels = [p.relative_to(OUT_DIR).as_posix() for p in all_v123_files]
    assert all_v123_rels == all_v122_rels and len(all_v123_files) == 65

    changed_files = []
    unchanged_count = 0
    sha_lines = []
    manifest_rows = []
    for p in all_v123_files:
        rel = p.relative_to(OUT_DIR).as_posix()
        d123 = sha256_file(p)
        d122 = sha256_file(SRC_V122_DIR / rel)
        sha_lines.append(f"{d123}  {rel}")
        manifest_rows.append({"path": rel, "size": p.stat().st_size, "sha256": d123, "changed_vs_v122": d123 != d122})
        if d123 != d122:
            changed_files.append(rel)
        else:
            unchanged_count += 1
    assert sorted(changed_files) == sorted(skip_rels), f"Unexpected changed files vs v122: {changed_files}"
    assert unchanged_count == 62

    # Post-build v122 immutability check
    assert sha256_file(SRC_V122_DIR / "qcdxkm8480.sys") == EXPECTED_V122_SYS_SHA256
    assert sha256_file(SRC_V122_DIR / "qcdx8480.inf") == EXPECTED_V122_INF_SHA256
    assert sha256_file(SRC_V122_DIR / "qcdx8480.cat") == EXPECTED_V122_CAT_SHA256

    SHA256SUMS_PATH.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    AUDIT_JSON.write_text(
        json.dumps(
            {
                "target_version": DRIVER_VER_STR,
                "target_date": DRIVER_DATE,
                "input_kmd_pe": str(SRC_V78_SYS),
                "input_kmd_sha256": sha256_file(SRC_V78_SYS),
                "baseline_v122_dir": str(SRC_V122_DIR),
                "output_dir": str(OUT_DIR),
                "total_files": len(all_v123_files),
                "changed_files_vs_v122": sorted(changed_files),
                "unchanged_bit_identical_vs_v122": unchanged_count,
                "unicorn_drr_tests_passed": unicorn_passed,
                "qcdxkm8480_sys": {
                    "size": OUT_SYS.stat().st_size,
                    "sha256": sys_sha,
                    "presign_checksum": f"0x{chk:08x}",
                    "signed_checksum": f"0x{signed_chk:08x}",
                    "xlat_blob_bytes": len(xlat_blob),
                    "xlat_headroom_bytes": XLAT_MAX_SIZE_O2 - len(xlat_blob),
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
        f"  Package dir:     {OUT_DIR} (65 files: 40/40 PE -catalog PASS, 21/21 non-PE PASS, CRD PASS)\n"
        f"  Changed vs v122: 3 files ({', '.join(sorted(changed_files))}); 62/65 bit-identical to v122\n"
        f"  Unicorn DRR:     {unicorn_passed}/{unicorn_passed} tests PASSED\n"
        f"  qcdxkm8480.sys:  {sys_sha} ({OUT_SYS.stat().st_size:,} B, CheckSum=0x{signed_chk:08X})\n"
        f"  qcdx8480.inf:    {sha256_file(out_inf)} ({out_inf.stat().st_size:,} B)\n"
        f"  qcdx8480.cat:    {sha256_file(out_cat)} ({out_cat.stat().st_size:,} B)\n"
        f"  INF diff:        {INF_DIFF_PATH}\n"
        f"  SHA256SUMS.txt:  {SHA256SUMS_PATH}\n"
        f"  Audit JSON:      {AUDIT_JSON}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
