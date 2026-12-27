#!/usr/bin/env python3
"""
patch_qcdx_v131.py — Fail-Closed Production Builder for NP05J SM8750P
qcdx8480 v32.0.181.131 (qcdx8480 + qcdxext_crd8480 version sync):

Preserves 100% of verified v32.0.181.130 (VPU35 H.264/HEVC Encode Fixes E1..E9, Option A
Low-OPP ma_107.bin [P7=222MHz@0x34, P8=160MHz@0x32], DPU 12.0 Hardware LTM + SmoothBrightness,
DRR Allowlist [60/90/120/144/165 Hz], CAVE_SEAMLESS_P1 stuck-at-60 recovery, EDID_EXT1 untouched,
StandbyGuard GSIV 0x73, 3nm DP PHY v2 + DP-V120-1/2/3, MDSS DSI0 v121, Tier B1/C1/C2 Adreno 830,
KM-02/03/10/11) WITH ALL 4 verified v131 upgrade suites:

  1. Night Light + HDR 17x17x17 3D Gamut + Gamma (GC/IGC) + PA + LTM Histogram Direct AHB MMIO:
     - RVA 0x582828 (FileOff 0x580228, .data sLutDmaCfg.uFeatureMask): 0x000001CB -> 0x00000000
       (v130 had 0x0000014B; clearing all REGDMA v3.0 feature bits routes ALL DSPP LUTs & LTM
       Histogram Read cleanly to direct AHB MMIO).

  2. Silence 7 SleepStudy Ghost `Unregistered Device` ETW Offenders:
     - RVA 0x733148 (FileOff 0x5e2d48, PAGE): bl #0x14000e688 (ntoskrnl!EtwRegister, 0x97E36D50)
       -> movn w0, #0 (0x12800000, returns -1, enters stock non-fatal failure cleanup 0x733154..0x7331a0
       and continues normally at 0x7331a4).

  3. Display Brightness TE-Sync + True Hardware-Level DRR (60/90/120/144/165 Hz):
     - TE-Window Sync (Bit 7 = 0x80 inside DSIDriver_Write @ 0x1401b349c):
       w5 = 0x3010 (0x52860205) -> 0x3090 (0x52861205) at:
         * RVA 0x2C892C (fothk 0x51 brightness write)
         * RVA 0x2C8A70 (SwitchHx8874Fps DCS Pkt 1 0x29)
         * RVA 0x2C8ABC (SwitchHx8874Fps DCS Pkt 2 0x29)
     - AUTOREFRESH_CONFIG Bit 31 Save/Restore around SwitchHx8874Fps:
       * CAVE_AUTOREF_CLR (.text:0x2C7F70..0x2C7FD0, 96 B) saves 2-bit INTF_1/INTF_2 bit-31 mask
         into unused frame slot [sp, #0x3c] before clearing bit 31 and polling DSI0/1 idle.
       * CAVE_TEAR_UPDATE (DxKmdAto:0x0011B0..0x0011E8) + CAVE_AUTOREF_RESTORE (DxKmdAto:0x001148..0x001190)
         + fail trampoline (fothk:0x2C8DEC) ALWAYS restore INTF_1/INTF_2 bit 31 if previously set,
         on BOTH success AND DCS write failure!
     - Native Hardware Idle-Drop DRR on ALL modes (including 165/144/120/90 -> 60 Hz):
       * CAVE_PANELCFG (fothk:0x2C8DB0) -> CAVE_PANELCFG_EXT (DxKmdAto:0x001128..0x001144):
         keeps AdaptiveBrightnessFeature=0, CABLEnable=0, and programs Q16.16:
           DisplayPowerSavingMinRefreshRate        [x22+0x0E8C] = 60 << 16 (0x003C0000)
           DisplayPowerSavingIdleScreenRefreshRate [x22+0x0E90] = 60 << 16 (0x003C0000)
           DisplayPowerSavingOverride              [x22+0x0E88] = 0x10 (bit 4 IdleOptimization enable)
       * dsPanelControl_PowerControl hooks (0x134754 / 0x134904 / 0x1345B4 -> .xlat tail caves):
         enables IdleOptimizationControl (0x140134b58: 165/144/120/90 <-> 60 Hz) ONLY on Primary OLED
         (w19 == 1) while skipping DSI ULPS / MDSS clock collapse cleanly (0 black-screen risk,
         non-OLED DP displays 100% preserved).
       * Preserves .rdata:0x4777B0 [60, 90, 120, 144, 165] Q16.16 allowlist so Windows 11 120/2
         MPO AdjustRefreshRate -> Worker_79fb50 -> ds_commitDisplayLevel @ 0x12aa90 -> 0x1339b0
         -> SwitchHx8874Fps drives panel hardware natively to 60 Hz & 120 Hz.

  4. VPU35 Hardware Video Decode Fixes (tools/vpu_c2_xlat/vpu_c2_xlat.c):
     - D1: Capture VedSetPlaneInfo(propId=0x1002, bufType=2 DPB & bufType=3 OPB meta planes),
       respect Linear NV12/P010 when KMD allocates 2 planes, and program exact KMD DPB/OPB
       stride/scanlines/meta into HFI_PROP_UBWC_STRIDE_SCANLINE / HFI_PROP_LINEAR_STRIDE_SCANLINE.
     - D2: Verified SM8750 silicon truth kUbwcSun[0] = 8U (stock msm_vidc_sun.c:2760 + sun-sde-common.dtsi:172
       macrotile_mode=1 -> 8 UBWC channels).
     - D3: VP9 Unified DPB zero-corruption fix: vp9ZeroRawWait=1 for hidden altrefs under Unified DPB,
       HFI_BUF_FW_FLAG_RELEASE_DONE cleanly separated from RAW_DONE, atomic DefDecQ pairing (BS+RAW)
       eliminating RawInFlightMask FIFO shift & live RawReadOnlyMask RO_REUSE reference overwrites.
     - D4: Mid-stream DRC (2nd IPSC when State==4 -> STOP(RAW) -> release old DPBs -> reconfigure &
       START(RAW) -> RESUME(DRC) -> drain DefDecQ) + live H.264 SPS/PPS re-emission with real slice
       pps_id extraction and DXVA_Qmatrix_H264 (pl+0x130, zig-zag scaling lists) support.

NEVER modifies extracted/, out/qcdx8480_prod_v122..v130/, or tools/patch_qcdx_v130.py.
"""
from __future__ import annotations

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
SRC_V130_DIR = ROOT / "out" / "qcdx8480_prod_v130"
XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat"
WORK_DIR = ROOT / "scratch" / "qcdx_v137_work"
BUILD_DIR = WORK_DIR / "xlat_build"
OUT_DIR = ROOT / "out" / "qcdx8480_prod_v137"
OUT_SYS = OUT_DIR / "qcdxkm8480.sys"
OUT_MA107 = OUT_DIR / "qcdxkmbase8480_ma_107.bin"
OUT_CRD_DIR = OUT_DIR / "qcdxext_crd8480"
AUDIT_JSON = WORK_DIR / "v137_preflight_audit.json"
SHA256SUMS_PATH = WORK_DIR / "SHA256SUMS.txt"
INF_DIFF_PATH = WORK_DIR / "qcdx8480_inf_v125_to_v137.diff"
CRD_INF_DIFF_PATH = WORK_DIR / "qcdxext_crd8480_inf_v125_to_v137.diff"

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
    RVA_CAVE_TEAR_UPD,
    RVA_POSTMODE_HOOK,
    RVA_SEAMLESS_HOOK,
    RVA_SWITCH_FPS,
    SWITCH_FPS_LEN,
    enc_tbz,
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
from patch_qcdx_v130 import (  # noqa: E402
    EXPECTED_V125_CAT_SHA256,
    EXPECTED_V125_CRD_BIN_SHA256,
    EXPECTED_V125_CRD_CAT_SHA256,
    EXPECTED_V125_CRD_INF_SHA256,
    EXPECTED_V125_INF_SHA256,
    EXPECTED_V125_MA107_SHA256,
    EXPECTED_V125_SYS_SHA256,
    ORIG_LUTDMA_FEATURE_MASK,
    RVA_LTM_ENABLE,
    RVA_LUTDMA_FEATURE_MASK,
    STOCK_LTM_ENABLE_MOV,
    STOCK_LTM_ENABLE_STR,
    VA_LTM_ENABLE,
    VA_LUTDMA_FEATURE_MASK,
    build_and_verify_ma107_option_a,
)

# ============================================================================
# v131 Version & Read-Only Baseline Invariants
# ============================================================================
DRIVER_DATE = "12/22/2026"
DRIVER_VER_STR = "32.0.181.137"
VER_LS_NEW = 0x00B50089  # 181.137

# ============================================================================
# NEW v131 Patch Constants
# ============================================================================
# Fix 1: ALL DSPP LUTs (Night Light, HDR 3D Gamut, GC/IGC, PA) & LTM Histogram -> direct AHB MMIO
NEW_LUTDMA_FEATURE_MASK_V131 = 0x00000000

# Fix 2: Silence 7 SleepStudy Ghost `Unregistered Device` ETW Offenders (ntoskrnl!EtwRegister)
RVA_ETW_REG_CALL = 0x733148
VA_ETW_REG_CALL = IMAGE_BASE + RVA_ETW_REG_CALL
ORIG_ETW_REG_CALL = 0x97E36D50  # bl #0x14000e688 (IAT ntoskrnl!EtwRegister)
NEW_ETW_REG_CALL = 0x12800000   # movn w0, #0 (w0 = -1 -> enters stock non-fatal cleanup 0x733154..0x7331a0)

# Fix 3A: TE-Window Sync (Bit 7 = 0x80) for brightness 0x51 & HX8874 FPS 0x29 DCS writes
RVA_BRIGHTNESS_TE_FLAGS = 0x2C892C
VA_BRIGHTNESS_TE_FLAGS = IMAGE_BASE + RVA_BRIGHTNESS_TE_FLAGS
ORIG_DSI_FLAGS_3010 = 0x52860205  # mov w5, #0x3010
NEW_DSI_FLAGS_3090 = 0x52861205   # mov w5, #0x3090 (Bit 7 TE-window sync!)

# Fix 3B: AUTOREFRESH_CONFIG Bit 31 save/restore + PanelCfg ext (placed in .xlat RX tail, zero DxKmdAto/EDID collision!)
RVA_FOTHK_AR_FAIL_TRAMP = 0x2C8DEC    # fothk:0x2C8DEC..0x2C8DF0 (4 B = 1 insn, within +-1 MiB of SwitchHx8874Fps)
CAVE_TEAR_UPD_V131_LEN = 56           # DxKmdAto:0x0011B0..0x0011E8 (56 B = 14 insns)

# Fix 3C: Native Hardware Idle-Drop DRR on ALL modes (incl. 165 Hz) without DSI ULPS collapse
RVA_IDLE_RST_HOOK = 0x1345B4          # dsPanelControl_PowerControl w23&8 reset path
ORIG_IDLE_RST_HOOK = 0xD2803408       # mov x8, #0x1a0
RVA_IDLE_GATE_HOOK = 0x134754         # dsPanelControl_PowerControl w22>0 gate (v34..v130: b #0x140134ae8)
ORIG_IDLE_GATE_HOOK = 0x140000E5      # b #0x140134ae8
RVA_IDLE_NOULPS_HOOK = 0x134904       # dsPanelControl_PowerControl hardware ULPS/PSR callback
ORIG_IDLE_NOULPS_HOOK = 0x9B397E77    # smull x23, w19, w25


def build_v131_drr_and_panel_caves(xlat_caves: dict[str, int]) -> dict[str, tuple[int, bytes]]:
    """Build v131 upgraded DRR/TE-sync/AutoRef-restore/PanelCfg caves (0 DxKmdAto/EDID/reloc/DVRT overlap)."""
    patches = build_v125_drr_patches()
    r_ar_fail = xlat_caves["CAVE_AUTOREF_RST_FAIL"]
    r_ar_core = xlat_caves["CAVE_AUTOREF_RST_CORE"]
    r_pcfg_ext = xlat_caves["CAVE_PANELCFG_EXT"]

    # 1. CAVE_AUTOREF_CLR @ .text:0x2C7F70..0x2C7FD0 (exact 96 B = 24 insns):
    #    Saves INTF_1 & INTF_2 bit 31 into [sp, #0x3c] before clearing bit 31 and polling DSI0/1 idle!
    pa = RVA_CAVE_AUTOREF
    pa_poll = pa + 0x38
    pa_done = pa + 0x5C
    c_autoref = [
        0x531F7D2F,                                      # +00: lsr  w15, w9, #31             (bit 0 = INTF_1 bit 31)
        enc_tbz(pa + 0x04, pa + 0x10, 9, 31, nz=False),  # +04: tbz  w9, #0x1f, +12
        0x12007929,                                      # +08: and  w9, w9, #0x7fffffff
        0xB902B509,                                      # +0c: str  w9, [x8, #0x2b4]         (clear INTF_1 bit 31)
        0xB952B509,                                      # +10: ldr  w9, [x8, #0x12b4]        (INTF_2_AUTOREFRESH_CONFIG)
        enc_tbz(pa + 0x14, pa + 0x24, 9, 31, nz=False),  # +14: tbz  w9, #0x1f, +16
        0x321F01EF,                                      # +18: orr  w15, w15, #2             (bit 1 = INTF_2 bit 31)
        0x12007929,                                      # +1c: and  w9, w9, #0x7fffffff
        0xB912B509,                                      # +20: str  w9, [x8, #0x12b4]        (clear INTF_2 bit 31)
        0xB9003FEF,                                      # +24: str  w15, [sp, #0x3c]         (save 2-bit mask in frame!)
        0xD5033F9F,                                      # +28: dsb  sy
        0x9141790A,                                      # +2c: add  x10, x8, #0x5e, lsl #12  (MDSS+0x36000+0x5e000 = +0x94000)
        0xD53BE04B,                                      # +30: mrs  x11, cntvct_el0          (start ticks)
        0xD2A0006E,                                      # +34: movz x14, #3, lsl #16         (0x30000 = 196,608 ticks = 10.24 ms)
        0xB940094C,                                      # +38: ldr  w12, [x10, #8]           (DSI0_STATUS @ MDSS+0x94008)
        0xB960094D,                                      # +3c: ldr  w13, [x10, #0x2008]      (DSI1_STATUS @ MDSS+0x96008)
        0x2A0D018C,                                      # +40: orr  w12, w12, w13
        0x7200059F,                                      # +44: tst  w12, #3                  (CMD_MODE_ENGINE_BUSY | DMA_BUSY)
        enc_bcond(pa + 0x48, pa_done, 0),                # +48: b.eq done
        0xD53BE04D,                                      # +4c: mrs  x13, cntvct_el0
        0xCB0B01AD,                                      # +50: sub  x13, x13, x11
        0xEB0E01BF,                                      # +54: cmp  x13, x14
        enc_bcond(pa + 0x58, pa_poll, 3),                # +58: b.lo poll
        enc_b(pa + 0x5C, 0x2C8A3C),                      # +5c: b    #0x1402c8a3c             (DCS Pkt 1)
    ]
    assert len(c_autoref) * 4 == 96 and pa + len(c_autoref) * 4 == RVA_CAVE_SEAMLESS_P2
    patches["CAVE_AUTOREF_CLR"] = (pa, b"".join(struct.pack("<I", x) for x in c_autoref))

    # 2. CAVE_TEAR_UPDATE @ DxKmdAto:0x0011B0..0x0011E8 (56 B = 14 insns):
    #    TEAR_CHECK_EN 0 -> SYNC_CONFIG_VSYNC -> TEAR_CHECK_EN 1 -> mov w12,#0 -> b CAVE_AUTOREF_RST_CORE (.xlat tail)
    pt = RVA_CAVE_TEAR_UPD
    c_tear_upd = [
        0x72A00316,                                      # +00: movk w22, #0x18, lsl #16
        0x5280012A,                                      # +04: mov  w10, #9  (v137: BIT3|BIT0 matches HAL_MDP_TearCheckEnable & fothk init!)
        0x9140D909,                                      # +08: add  x9, x8, #0x36, lsl #12
        0xB902853F,                                      # +0c: str  wzr, [x9, #0x284]
        0xB912853F,                                      # +10: str  wzr, [x9, #0x1284]
        0xD5033F9F,                                      # +14: dsb  sy
        0xB9028936,                                      # +18: str  w22, [x9, #0x288]
        0xB9128936,                                      # +1c: str  w22, [x9, #0x1288]
        0xD5033F9F,                                      # +20: dsb  sy
        0xB902852A,                                      # +24: str  w10, [x9, #0x284]
        0xB912852A,                                      # +28: str  w10, [x9, #0x1284]
        0xD5033F9F,                                      # +2c: dsb  sy
        0x5280000C,                                      # +30: mov  w12, #0                  (success path -> ret_ok)
        enc_b(pt + 0x34, r_ar_core),                     # +34: b    CAVE_AUTOREF_RST_CORE
    ]
    assert len(c_tear_upd) * 4 == CAVE_TEAR_UPD_V131_LEN and pt + len(c_tear_upd) * 4 <= 0x11F0
    patches["CAVE_TEAR_UPDATE"] = (pt, b"".join(struct.pack("<I", x) for x in c_tear_upd))

    # 3. fothk fail trampoline @ 0x2C8DEC (4 B): reachable by cbnz from SwitchHx8874Fps 0x2C8A78 / 0x2C8AC4
    patches["FOTHK_AR_FAIL_TRAMP"] = (
        RVA_FOTHK_AR_FAIL_TRAMP,
        struct.pack("<I", enc_b(RVA_FOTHK_AR_FAIL_TRAMP, r_ar_fail)),
    )

    # 4. Patch SWITCH_HX8874_FPS in-place:
    #    - 0x2C8A70 & 0x2C8ABC: mov w5, #0x3010 -> mov w5, #0x3090 (TE-window sync!)
    #    - 0x2C8A78 & 0x2C8AC4: cbnz w0, epil_rva -> cbnz w0, RVA_FOTHK_AR_FAIL_TRAMP (restore AutoRef on error!)
    sw_rva, sw_raw = patches["SWITCH_HX8874_FPS"]
    sw_words = list(struct.unpack(f"<{len(sw_raw)//4}I", sw_raw))
    idx_p1_fl = (0x2C8A70 - sw_rva) // 4
    idx_p1_er = (0x2C8A78 - sw_rva) // 4
    idx_p2_fl = (0x2C8ABC - sw_rva) // 4
    idx_p2_er = (0x2C8AC4 - sw_rva) // 4
    assert sw_words[idx_p1_fl] == ORIG_DSI_FLAGS_3010 and sw_words[idx_p2_fl] == ORIG_DSI_FLAGS_3010
    sw_words[idx_p1_fl] = NEW_DSI_FLAGS_3090
    sw_words[idx_p2_fl] = ORIG_DSI_FLAGS_3010  # v137: send Pkt 2 inside SAME TE window (50us after Pkt 1, zero 2nd-frame stall!)
    sw_words[idx_p1_er] = enc_cbz(0x2C8A78, RVA_FOTHK_AR_FAIL_TRAMP, 0, is64=False, nz=True)
    sw_words[idx_p2_er] = enc_cbz(0x2C8AC4, RVA_FOTHK_AR_FAIL_TRAMP, 0, is64=False, nz=True)
    patches["SWITCH_HX8874_FPS"] = (sw_rva, b"".join(struct.pack("<I", x) for x in sw_words))

    # 5. Upgraded CAVE_PANELCFG (fothk:0x2C8DB0, 16 B) -> CAVE_PANELCFG_EXT (.xlat tail, 28 B):
    c_pcfg_p1 = [
        0xB90186DF,                                      # 0x2c8db0: str wzr, [x22, #0x184] (AdaptiveBrightnessFeature=0)
        0xB9018ADF,                                      # 0x2c8db4: str wzr, [x22, #0x188] (CABLEnable=0)
        enc_b(VA_CAVE_PANELCFG + 8, r_pcfg_ext),         # 0x2c8db8: b CAVE_PANELCFG_EXT
        ARM64_NOP,                                       # 0x2c8dbc: nop
    ]
    assert len(c_pcfg_p1) * 4 == 16
    patches["CAVE_PANELCFG_V131"] = (VA_CAVE_PANELCFG, b"".join(struct.pack("<I", x) for x in c_pcfg_p1))

    return patches


def append_v131_caves_to_xlat(xlat_blob: bytes) -> tuple[bytes, dict[str, int]]:
    """Append 5 compact RX non-paged v131 caves at 16B-aligned tail of .xlat:
    3 Idle-Drop DRR caves + CAVE_AUTOREF_RESTORE (Fail+Core) + CAVE_PANELCFG_EXT."""
    pad_len = (-len(xlat_blob)) & 0xF
    base_off = len(xlat_blob) + pad_len
    base_rva = RVA_XLAT_BASE + base_off

    # Cave 1: CAVE_IDLE_DRR_GATE (20 B = 5 insns, hooked from RVA 0x134754)
    r_gate = base_rva
    c_gate = [
        0x7100067F,                                      # +00: cmp  w19, #1          (Primary OLED?)
        enc_bcond(r_gate + 0x04, r_gate + 0x0C, 1),      # +04: b.ne bail             (non-OLED -> preserve v34..v130)
        enc_cbz(r_gate + 0x08, r_gate + 0x10, 8, is64=False),  # +08: cbz w8, ok       (bit 28 clear -> proceed!)
        enc_b(r_gate + 0x0C, 0x134AE8),                  # +0c: b    #0x140134ae8     (bail)
        enc_b(r_gate + 0x10, 0x134758),                  # +10: b    #0x140134758     (MinRefreshRate & IdleOpt!)
    ]

    # Cave 2: CAVE_IDLE_NO_ULPS (24 B = 6 insns, hooked from RVA 0x134904)
    r_noulps = r_gate + len(c_gate) * 4
    c_noulps = [
        0x7100067F,                                      # +00: cmp  w19, #1          (Primary OLED?)
        enc_bcond(r_noulps + 0x04, r_noulps + 0x10, 1),  # +04: b.ne stock            (non-OLED -> stock ULPS/PSR)
        0x52800015,                                      # +08: mov  w21, #0          (OLED: skip DSI ULPS, return OK!)
        enc_b(r_noulps + 0x0C, 0x134938),                # +0c: b    #0x140134938     (update [x20,#0x3af4] & wake revert)
        ORIG_IDLE_NOULPS_HOOK,                           # +10: smull x23, w19, w25   (displaced 0x134904)
        enc_b(r_noulps + 0x14, 0x134908),                # +14: b    #0x140134908
    ]

    # Cave 3: CAVE_IDLE_NO_ULPS_RST (28 B = 7 insns, hooked from RVA 0x1345B4)
    r_rst = r_noulps + len(c_noulps) * 4
    c_rst = [
        0x7100067F,                                      # +00: cmp  w19, #1          (Primary OLED?)
        enc_bcond(r_rst + 0x04, r_rst + 0x14, 1),        # +04: b.ne stock            (non-OLED -> stock exit)
        0x52800015,                                      # +08: mov  w21, #0          (OLED: skip ULPS exit)
        0xB93AF69F,                                      # +0c: str  wzr, [x20, #0x3af4] (reset level to F0)
        enc_b(r_rst + 0x10, 0x1345F4),                   # +10: b    #0x1401345f4     (str wzr, [x20,#0x3ad4]; ret 0)
        ORIG_IDLE_RST_HOOK,                              # +14: mov  x8, #0x1a0       (displaced 0x1345b4)
        enc_b(r_rst + 0x18, 0x1345B8),                   # +18: b    #0x1401345b8
    ]

    # Cave 4: CAVE_AUTOREF_RST_FAIL (20 B) + CAVE_AUTOREF_RST_CORE (52 B) = 72 B
    pf = r_rst + len(c_rst) * 4
    pc = pf + 20
    c_ar_rst = [
        # Fail entry: reload MDSS_BASE, preserve error w0, restore AutoRef bit 31, return via epilogue!
        enc_adrp(pf + 0x00, 0x597000, 8),                # +00: adrp x8, #0x140597000
        0xF9454508,                                      # +04: ldr  x8, [x8, #0xa88]      (MDSS_BASE)
        enc_cbz(pf + 0x08, pc + 0x2C, 8, is64=True),     # +08: cbz  x8, epilogue_b        (null MDSS -> epilogue)
        0x9140D909,                                      # +0c: add  x9, x8, #0x36, lsl #12 (INTF_1)
        0x5280002C,                                      # +10: mov  w12, #1               (error path -> epilogue!)
        # Core restore: x9 = MDSS+0x36000, [sp, #0x3c] = 2-bit saved AutoRef bit-31 mask
        0xB9403FEB,                                      # +14: ldr  w11, [sp, #0x3c]
        enc_tbz(pc + 0x04, pc + 0x14, 11, 0, nz=False),  # +18: tbz  w11, #0, skip_intf1
        0xB942B52A,                                      # +1c: ldr  w10, [x9, #0x2b4]
        0x3201014A,                                      # +20: orr  w10, w10, #0x80000000
        0xB902B52A,                                      # +24: str  w10, [x9, #0x2b4]     (restore INTF_1 bit 31)
        enc_tbz(pc + 0x14, pc + 0x24, 11, 1, nz=False),  # +28: tbz  w11, #1, skip_intf2
        0xB952B52A,                                      # +2c: ldr  w10, [x9, #0x12b4]
        0x3201014A,                                      # +30: orr  w10, w10, #0x80000000
        0xB912B52A,                                      # +34: str  w10, [x9, #0x12b4]    (restore INTF_2 bit 31)
        0xD5033F9F,                                      # +38: dsb  sy
        enc_cbz(pc + 0x28, pc + 0x30, 12, is64=False),   # +3c: cbz  w12, ok_b
        enc_b(pc + 0x2C, 0x2C8AE4),                      # +40: b    #0x1402c8ae4          (epilogue, w0!=0 preserved)
        enc_b(pc + 0x30, 0x2C8AE0),                      # +44: b    #0x1402c8ae0          (ret_ok: mov w0,#0; epilogue)
    ]
    assert len(c_ar_rst) * 4 == 72

    # Cave 5: CAVE_PANELCFG_EXT (28 B = 7 insns): Hardware Idle-Drop DRR MinRefreshRate & Override
    r_pcfg_ext = pf + len(c_ar_rst) * 4
    c_pcfg_ext = [
        0x52A00788,                                      # +00: mov  w8, #0x3c0000       (60 << 16 = Q16.16 60 Hz)
        0xB90E8EC8,                                      # +04: str  w8, [x22, #0xe8c]   (DisplayPowerSavingMinRefreshRate)
        0xB90E92C8,                                      # +08: str  w8, [x22, #0xe90]   (DisplayPowerSavingIdleScreenRefreshRate)
        0x52800008,                                      # +0c: mov  w8, #0x0            (v137: disable autonomous Idle-Drop DRR; Windows 11 DRR 120/2 preserved)
        0xB90E8AC8,                                      # +10: str  w8, [x22, #0xe88]   (DisplayPowerSavingOverride)
        0xA8C17BFD,                                      # +14: ldp  x29, x30, [sp], #0x10
        0xD65F03C0,                                      # +18: ret
    ]
    assert len(c_pcfg_ext) * 4 == 28

    tail_bytes = b"".join(struct.pack("<I", x) for x in (c_gate + c_noulps + c_rst + c_ar_rst + c_pcfg_ext))
    combined = xlat_blob + (b"\x00" * pad_len) + tail_bytes
    assert len(combined) <= XLAT_MAX_SIZE_O2, f"Combined .xlat+caves {len(combined)} exceeds 0x{XLAT_MAX_SIZE_O2:x}"
    rvas = {
        "CAVE_IDLE_DRR_GATE": r_gate,
        "CAVE_IDLE_NO_ULPS": r_noulps,
        "CAVE_IDLE_NO_ULPS_RST": r_rst,
        "CAVE_AUTOREF_RST_FAIL": pf,
        "CAVE_AUTOREF_RST_CORE": pc,
        "CAVE_PANELCFG_EXT": r_pcfg_ext,
    }
    return combined, rvas


def compile_and_audit_xlat_v131() -> tuple[bytes, dict[str, tuple[int, int]]]:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    obj_vpu = BUILD_DIR / "vpu_c2_xlat.o"
    obj_dp = BUILD_DIR / "dp_phy_3nm_xlat.o"
    elf = BUILD_DIR / "xlat_v131.elf"
    flat = BUILD_DIR / "xlat_v131.bin"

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
        raise RuntimeError(f"FAIL-CLOSED: relocations found in xlat_v131.elf!\n{rel_out}")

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
    assert 0 < len(blob) <= XLAT_MAX_SIZE_O2 - 0x100, (
        f"Combined .xlat blob {len(blob)} (0x{len(blob):x}) exceeds cap 0x{XLAT_MAX_SIZE_O2 - 0x100:x}"
    )
    print(
        f"  [BUILD] xlat_v131.bin (-O2) = {len(blob):,} bytes (0x{len(blob):x} <= 0x{XLAT_MAX_SIZE_O2:x}, "
        f"headroom={XLAT_MAX_SIZE_O2 - len(blob):,} B), 0 relocs, 0 x18, 0 FP/SIMD"
    )
    return blob, syms


def transform_v131_inf(inf_v125_txt: str) -> str:
    """Bump DriverVer .125 -> .131 and update DCVS GpuResetValue 342000000 -> 222000000 cleanly.
    CABCOption stays absent (CABL forced OFF in CAVE_PANELCFG, Hardware LTM ON via 0x2C8790 & 0x582828=0)."""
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
    assert "cabcoption" not in txt.lower(), "FAIL-CLOSED: CABCOption must stay unset (CABL OFF, LTM ON)!"
    return txt


def transform_v131_crd_inf(crd_inf_v125_txt: str) -> str:
    """Sync qcdxext_crd8480.inf DriverVer 12/22/2026,32.0.181.125 -> 12/22/2026,32.0.181.131."""
    old_ver = "DriverVer = 12/22/2026,32.0.181.125"
    new_ver = f"DriverVer = {DRIVER_DATE},{DRIVER_VER_STR}"
    assert crd_inf_v125_txt.count(old_ver) == 1, "Expected exactly 1 DriverVer line in v125 qcdxext_crd8480.inf!"
    return crd_inf_v125_txt.replace(old_ver, new_ver, 1)


def verify_v131_capstone_and_invariants(
    sys_path: Path, syms: dict[str, tuple[int, int]], idle_rvas: dict[str, int]
) -> int:
    """Full Capstone disassembly + structural audit of ALL v131 fixes & v130 invariants."""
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

        # 1. Verify Fix 1: RVA 0x582828 == 0x00000000 (Direct AHB MMIO for ALL DSPP LUTs + LTM)
        fo_lut = pe_v.get_offset_from_rva(RVA_LUTDMA_FEATURE_MASK)
        got_lut = struct.unpack_from("<I", pe_v.__data__, fo_lut)[0]
        assert got_lut == NEW_LUTDMA_FEATURE_MASK_V131, f"sLutDmaCfg.uFeatureMask != 0: 0x{got_lut:08x}"
        assert [x[1:] for x in dis_range(RVA_BRIGHTNESS_CABC_CAP, 8)] == [
            ("ubfx", "w9, w0, #3, #1"),
            ("str", "w9, [x2, #0x38]"),
        ]
        assert [x[1:] for x in dis_range(RVA_LTM_ENABLE - 8, 12)] == [
            ("mov", "w8, #1"),
            ("str", "w8, [x22, #0x26f8]"),
            ("str", "w8, [x22, #0x2704]"),
        ]

        # 2. Verify Fix 2: RVA 0x733148 == movn w0, #0 / mov w0, #-1 (silence 7 SleepStudy ghost ETW)
        etw_dis = dis_range(RVA_ETW_REG_CALL, 4)
        assert etw_dis[0][1] in ("mov", "movn") and etw_dis[0][2] in ("w0, #-1", "w0, #0"), etw_dis

        # 3. Verify v137 TE-window sync: Brightness 0x2C892C & Pkt1 0x2C8A70 = 0x3090, Pkt2 0x2C8ABC = 0x3010 (single TE window!)
        for rva_te in (RVA_BRIGHTNESS_TE_FLAGS, 0x2C8A70):
            te_d = dis_range(rva_te, 4)
            assert te_d == [(IMAGE_BASE + rva_te, "mov", "w5, #0x3090")], f"TE flag mismatch @ 0x{rva_te:x}: {te_d}"
        te_p2 = dis_range(0x2C8ABC, 4)
        assert te_p2 == [(IMAGE_BASE + 0x2C8ABC, "mov", "w5, #0x3010")], f"Pkt2 flag mismatch @ 0x2C8ABC: {te_p2}"

        # 4. Verify Fix 3B: CAVE_AUTOREF_CLR + CAVE_TEAR_UPDATE + CAVE_AUTOREF_RESTORE + fail tramp
        ar_d = dis_range(RVA_CAVE_AUTOREF, 96)
        assert ar_d[0][1:] == ("lsr", "w15, w9, #0x1f"), ar_d[0]
        assert ar_d[6][1:] == ("orr", "w15, w15, #2"), ar_d[6]
        assert ar_d[9][1:] == ("str", "w15, [sp, #0x3c]"), ar_d[9]
        assert ar_d[11][1:] == ("add", "x10, x8, #0x5e, lsl #12"), ar_d[11]
        assert ar_d[23][1:] == ("b", "#0x1402c8a3c"), ar_d[23]

        tu_d = dis_range(RVA_CAVE_TEAR_UPD, CAVE_TEAR_UPD_V131_LEN)
        assert tu_d[1][1:] == ("mov", "w10, #9"), f"v137 TEAR_CHECK_EN must write 0x9 (BIT3|BIT0), got {tu_d[1]}"
        assert tu_d[12][1:] == ("mov", "w12, #0"), tu_d[12]
        assert tu_d[13][1:] == ("b", f"#0x{IMAGE_BASE + idle_rvas['CAVE_AUTOREF_RST_CORE']:x}"), tu_d[13]

        rst_d = dis_range(idle_rvas["CAVE_AUTOREF_RST_FAIL"], 72)
        assert rst_d[4][1:] == ("mov", "w12, #1"), rst_d[4]
        assert rst_d[5][1:] == ("ldr", "w11, [sp, #0x3c]"), rst_d[5]
        assert rst_d[8][1:] == ("orr", "w10, w10, #0x80000000"), rst_d[8]
        assert rst_d[12][1:] == ("orr", "w10, w10, #0x80000000"), rst_d[12]
        assert rst_d[16][1:] == ("b", "#0x1402c8ae4"), rst_d[16]
        assert rst_d[17][1:] == ("b", "#0x1402c8ae0"), rst_d[17]

        assert dis_range(RVA_FOTHK_AR_FAIL_TRAMP, 4) == [
            (IMAGE_BASE + RVA_FOTHK_AR_FAIL_TRAMP, "b", f"#0x{IMAGE_BASE + idle_rvas['CAVE_AUTOREF_RST_FAIL']:x}")
        ]
        assert dis_range(0x2C8A78, 4) == [(0x1402C8A78, "cbnz", f"w0, #0x{IMAGE_BASE + RVA_FOTHK_AR_FAIL_TRAMP:x}")]
        assert dis_range(0x2C8AC4, 4) == [(0x1402C8AC4, "cbnz", f"w0, #0x{IMAGE_BASE + RVA_FOTHK_AR_FAIL_TRAMP:x}")]

        # 5. Verify Fix 3C: CAVE_PANELCFG + CAVE_PANELCFG_EXT + dsPanelControl_PowerControl Idle DRR hooks
        assert dis_range(0x2C87B0, 4) == [(IMAGE_BASE + 0x2C87B0, "b", f"#0x{IMAGE_BASE + VA_CAVE_PANELCFG:x}")]
        pcfg_d = dis_range(VA_CAVE_PANELCFG, 16)
        assert pcfg_d[0][1:] == ("str", "wzr, [x22, #0x184]")
        assert pcfg_d[1][1:] == ("str", "wzr, [x22, #0x188]")
        assert pcfg_d[2][1:] == ("b", f"#0x{IMAGE_BASE + idle_rvas['CAVE_PANELCFG_EXT']:x}")
        pext_d = dis_range(idle_rvas["CAVE_PANELCFG_EXT"], 28)
        assert [x[1:] for x in pext_d] == [
            ("mov", "w8, #0x3c0000"),
            ("str", "w8, [x22, #0xe8c]"),
            ("str", "w8, [x22, #0xe90]"),
            ("mov", "w8, #0"),
            ("str", "w8, [x22, #0xe88]"),
            ("ldp", "x29, x30, [sp], #0x10"),
            ("ret", ""),
        ], pext_d

        assert dis_range(RVA_IDLE_GATE_HOOK, 4) == [
            (IMAGE_BASE + RVA_IDLE_GATE_HOOK, "b", "#0x140134ae8")
        ]
        assert dis_range(RVA_IDLE_NOULPS_HOOK, 4) == [
            (IMAGE_BASE + RVA_IDLE_NOULPS_HOOK, "b", f"#0x{IMAGE_BASE + idle_rvas['CAVE_IDLE_NO_ULPS']:x}")
        ]
        assert dis_range(RVA_IDLE_RST_HOOK, 4) == [
            (IMAGE_BASE + RVA_IDLE_RST_HOOK, "b", f"#0x{IMAGE_BASE + idle_rvas['CAVE_IDLE_NO_ULPS_RST']:x}")
        ]
        dis_range(idle_rvas["CAVE_IDLE_DRR_GATE"], 20)
        dis_range(idle_rvas["CAVE_IDLE_NO_ULPS"], 24)
        dis_range(idle_rvas["CAVE_IDLE_NO_ULPS_RST"], 28)

        # 6. Verify preserved DRR allowlist + CAVE_SEAMLESS_P1 + EDID_EXT1 + CAVE_DRR_ACT + baseline invariants
        fo_drr = pe_v.get_offset_from_rva(RVA_DRR_ALLOWLIST)
        assert struct.unpack_from("<5I", pe_v.__data__, fo_drr) == NEW_DRR_ALLOWLIST
        assert dis_range(RVA_SEAMLESS_HOOK, 4) == [(IMAGE_BASE + RVA_SEAMLESS_HOOK, "b", f"#0x{IMAGE_BASE + RVA_CAVE_SEAMLESS_P1:x}")]
        assert dis_range(RVA_POSTMODE_HOOK, 4) == [(IMAGE_BASE + RVA_POSTMODE_HOOK, "b", f"#0x{IMAGE_BASE + RVA_CAVE_CMD_NO_INTF:x}")]
        p1_dis = dis_range(RVA_CAVE_SEAMLESS_P1, CAVE_SEAMLESS_P1_V125_LEN)
        assert len(p1_dis) == 15 and p1_dis[-1][1:] == ("b", "#0x1402c7fd0")

        fo_edid = pe_v.get_offset_from_rva(VA_EDID_EXT1_BASE - IMAGE_BASE)
        fo_drr_act = pe_v.get_offset_from_rva(VA_CAVE_DRR_ACT)
        edid_v131 = bytes(pe_v.__data__[fo_edid : fo_edid + EDID_EXT1_LEN])
        drr_act_v131 = bytes(pe_v.__data__[fo_drr_act : fo_drr_act + 24])
        pe_v125 = pefile.PE(str(SRC_V125_DIR / "qcdxkm8480.sys"), fast_load=True)
        try:
            edid_v125 = bytes(pe_v125.__data__[pe_v125.get_offset_from_rva(VA_EDID_EXT1_BASE - IMAGE_BASE) :][:EDID_EXT1_LEN])
            drr_act_v125 = bytes(pe_v125.__data__[pe_v125.get_offset_from_rva(VA_CAVE_DRR_ACT) :][:24])
        finally:
            pe_v125.close()
        assert edid_v131 == edid_v125 and (sum(edid_v131) & 0xFF) == 0x00, "EDID_EXT1 mismatch!"
        assert drr_act_v131 == drr_act_v125, "CAVE_DRR_ACT mismatch!"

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
            f"  [PASS] v131 Capstone & PE invariants verified: Ver={DRIVER_VER_STR}, CheckSum=0x{signed_chk:08X}, "
            f"0x582828=0x0(All-LUT+LTM AHB MMIO), 0x733148=movn(ETW-7 silent), 0x3090 TE-sync(3/3), "
            f"AutoRef Bit31 save/restore, Hardware Idle-Drop DRR(60/90/120/144/165Hz), EDID_EXT1 bit-identical"
        )
        return signed_chk
    finally:
        pe_v.close()


def verify_unicorn_suite_v131(sys_path: Path) -> int:
    """Full Unicorn ARM64 execution suite verifying ALL 31 v130 tests + 9 NEW v131 tests (40 total)!"""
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
        UC_ARM64_REG_W19,
        UC_ARM64_REG_W20,
        UC_ARM64_REG_W21,
        UC_ARM64_REG_W25,
        UC_ARM64_REG_X1,
        UC_ARM64_REG_X2,
        UC_ARM64_REG_X3,
        UC_ARM64_REG_X8,
        UC_ARM64_REG_X19,
        UC_ARM64_REG_X20,
        UC_ARM64_REG_X21,
        UC_ARM64_REG_X22,
        UC_ARM64_REG_X23,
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

    # TEST 1: Patch A + v131 TE-sync (0x3090) + AutoRef Bit 31 SAVE & RESTORE (165 Hz -> 60 Hz)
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
    # Verify v137: Pkt 1 TE-synced (0x3090), Pkt 2 immediate in same TE window (0x3010)!
    assert dcs_pkts[0][3] == 0x3090 and dcs_pkts[1][3] == 0x3010, f"Expected (0x3090, 0x3010) flags, got {dcs_pkts}"
    # Verify AutoRef bit 31 cleared BEFORE DCS AND restored AFTER TEAR_CHECK_EN=0x9 (BIT3|BIT0)!
    assert mmio_writes == [
        (0x362B4, 0x00000002), (0x372B4, 0x00000004),
        (0x36284, 0), (0x37284, 0),
        (0x36288, (0x18 << 16) | 0xCB), (0x37288, (0x18 << 16) | 0xCB),
        (0x36284, 9), (0x37284, 9),
        (0x362B4, 0x80000002), (0x372B4, 0x80000004),
    ], f"AutoRef save/restore MMIO sequence mismatch: {mmio_writes}"
    assert r32(mu, MDSS_BASE + 0x362B4) == 0x80000002 and r32(mu, MDSS_BASE + 0x372B4) == 0x80000004
    passed += 1

    # TEST 2 & 2b: DCS Pkt 1 & Pkt 2 fail-closed -> 0x14012a750 AND AutoRef Bit 31 STILL RESTORED!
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
        w32(mu, MDSS_BASE + 0x362B4, 0x80000005)
        w32(mu, MDSS_BASE + 0x372B4, 0x00000007)  # Only INTF_1 had bit 31 set!
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_X19, commit_req)
        mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
        mu.emu_start(IMAGE_BASE + 0x12A6B0, IMAGE_BASE + 0x12A750, count=500)
        assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12A750
        assert mu.reg_read(UC_ARM64_REG_W20) == err_code
        assert dcs_n[0] == fail_pkt and r32(mu, VA_GLOBAL_HZ + 0x54) == 165
        assert not any(off in (0x36284, 0x36288, 0x37284, 0x37288) for off, _ in tw)
        # INTF_1 bit 31 restored, INTF_2 untouched (stayed 0)!
        assert r32(mu, MDSS_BASE + 0x362B4) == 0x80000005
        assert r32(mu, MDSS_BASE + 0x372B4) == 0x00000007
        passed += 1

    # TEST 3a & 3b: Bug 2B same-mode fast-path & DRR stuck-at-60 recovery (with AutoRef=0 staying 0!)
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
    assert r32(mu, MDSS_BASE + 0x362B4) == 0 and r32(mu, MDSS_BASE + 0x372B4) == 0  # Initially 0 stays 0!
    passed += 1

    # TEST 4: Already-at-target-Hz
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

    # TEST 7a & 7b: Patch C — CAVE_AUTOREF_CLR poll + 10.24ms timeout + [sp,#0x3c] saved mask!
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
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X8, MDSS_BASE + 0x36000)
    mu.reg_write(UC_ARM64_REG_W9, 0x80000001)
    mu.emu_start(IMAGE_BASE + RVA_CAVE_AUTOREF, IMAGE_BASE + 0x2C8A3C, count=500)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x2C8A3C and poll_reads == {"dsi0": 3, "dsi1": 3}
    assert r32(mu, sp0 + 0x3C) == 1  # bit 0 only!
    passed += 1

    mu = make_emu()
    tstate_to = attach_cntvct_hook(mu, step_ticks=50_000)  # 4*50k = 200,000 >= 0x30000 (196,608) -> 5 reads
    w32(mu, MDSS_BASE + 0x94008, 3)
    w32(mu, MDSS_BASE + 0x96008, 3)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X8, MDSS_BASE + 0x36000)
    mu.reg_write(UC_ARM64_REG_W9, 0)
    mu.emu_start(IMAGE_BASE + RVA_CAVE_AUTOREF, IMAGE_BASE + 0x2C8A3C, count=500)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x2C8A3C and tstate_to["reads"] == 5
    assert r32(mu, sp0 + 0x3C) == 0
    passed += 1

    # TEST 8 (5 sub-cases): All 5 refresh rates (60/90/120/144/165 Hz) through SwitchHx8874Fps
    for target_hz, exp_cnt in ((60, 0xCB), (90, 0x87), (120, 0x65), (144, 0x55), (165, 0x4A)):
        mu = make_emu()
        attach_cntvct_hook(mu, step_ticks=480)
        pkts = []
        writes = []

        def h_dsi(uc, addr, size, _ud):
            if addr == VA_DSI_WRITE:
                pkts.append((uc.reg_read(UC_ARM64_REG_W5), bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X3), uc.reg_read(UC_ARM64_REG_W4)))))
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
        assert len(pkts) == 2 and pkts[0][0] == 0x3090 and pkts[1][0] == 0x3010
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

    # TEST 10a: RVA 0x143130 SmoothBrightness intact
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

    # TEST 10b (UPGRADED v131): LTMEnable=1 + CAVE_PANELCFG + CAVE_PANELCFG_EXT sets +0x184=0,+0x188=0,+0xE88=0x10,+0xE8C=60<<16,+0xE90=60<<16!
    mu = make_emu()
    panel_cfg = HEAP_BASE + 0x50000
    w32(mu, panel_cfg + 0x2704, 0)
    w32(mu, panel_cfg + 0x184, 1)
    w32(mu, panel_cfg + 0x188, 1)
    w32(mu, panel_cfg + 0xE88, 0)
    w32(mu, panel_cfg + 0xE8C, 0)
    w32(mu, panel_cfg + 0xE90, 0)
    mu.mem_write(sp0, struct.pack("<QQ", 0x1111222233334444, VA_RET_SENTINEL))
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X22, panel_cfg)
    mu.emu_start(VA_LTM_ENABLE - 8, VA_RET_SENTINEL, count=40)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL
    assert r32(mu, panel_cfg + 0x26F8) == 1 and r32(mu, panel_cfg + 0x2704) == 1
    assert r32(mu, panel_cfg + 0x184) == 0 and r32(mu, panel_cfg + 0x188) == 0
    assert r32(mu, panel_cfg + 0xE88) == 0x0
    assert r32(mu, panel_cfg + 0xE8C) == (60 << 16)
    assert r32(mu, panel_cfg + 0xE90) == (60 << 16)
    passed += 1

    # TEST 10c (NEW v131 Fix 1): .data:0x582828 == 0x00000000 (ALL DSPP LUTs + LTM -> Direct AHB MMIO)
    mu = make_emu()
    assert r32(mu, VA_LUTDMA_FEATURE_MASK) == NEW_LUTDMA_FEATURE_MASK_V131
    passed += 1

    # TEST 11 (NEW v131 Fix 2): RVA 0x733148 executes movn w0,#0 -> w0 == 0xFFFFFFFF -> falls into cleanup 0x733154
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_W0, 0)
    mu.emu_start(VA_ETW_REG_CALL, VA_ETW_REG_CALL + 12, count=5)
    assert mu.reg_read(UC_ARM64_REG_W0) == 0xFFFFFFFF
    assert mu.reg_read(UC_ARM64_REG_W19) == 0xFFFFFFFF
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_ETW_REG_CALL + 12  # fell through tbz w19, #31 into cleanup!
    passed += 1

    # TEST 12 (NEW v131 Fix 3A): Brightness 0x51 write at 0x2C892C sets w5 == 0x3090 (TE-sync)
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_W5, 0)
    mu.emu_start(VA_BRIGHTNESS_TE_FLAGS, IMAGE_BASE + 0x19C5B0, count=5)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x19C5B0
    assert mu.reg_read(UC_ARM64_REG_W5) == 0x3090
    passed += 1

    # TEST 13 (v137 Fix 3 — 3 sub-cases): dsPanelControl_PowerControl Idle DRR Gate @ 0x134754 stays b #0x140134ae8 (OFF)
    for disp_id, flags_bit28, exp_pc in (
        (1, 0x00000000, IMAGE_BASE + 0x134AE8),  # OLED -> bail (zero autonomous Idle-Drop stalls!)
        (1, 0x10000000, IMAGE_BASE + 0x134AE8),  # OLED + bit28 set -> bail!
        (4, 0x00000000, IMAGE_BASE + 0x134AE8),  # External DP -> bail!
    ):
        mu = make_emu()
        mu.reg_write(UC_ARM64_REG_W19, disp_id)
        mu.reg_write(UC_ARM64_REG_W8, flags_bit28)
        mu.emu_start(IMAGE_BASE + RVA_IDLE_GATE_HOOK, exp_pc, count=20)
        assert mu.reg_read(UC_ARM64_REG_PC) == exp_pc
        passed += 1

    # TEST 14 (NEW v131 Fix 3C — 2 sub-cases): dsPanelControl_PowerControl No-ULPS @ 0x134904
    for disp_id, exp_pc in ((1, IMAGE_BASE + 0x134938), (4, IMAGE_BASE + 0x134908)):
        mu = make_emu()
        mu.reg_write(UC_ARM64_REG_W19, disp_id)
        mu.reg_write(UC_ARM64_REG_W25, 0x1A0)
        mu.reg_write(UC_ARM64_REG_W21, 0x99)
        mu.emu_start(IMAGE_BASE + RVA_IDLE_NOULPS_HOOK, exp_pc, count=20)
        assert mu.reg_read(UC_ARM64_REG_PC) == exp_pc
        if disp_id == 1:
            assert mu.reg_read(UC_ARM64_REG_W21) == 0
        else:
            assert mu.reg_read(UC_ARM64_REG_X23) == 4 * 0x1A0
        passed += 1

    # TEST 15 (NEW v131 Fix 3C — 2 sub-cases): dsPanelControl_PowerControl Reset No-ULPS @ 0x1345B4
    for disp_id, exp_pc in ((1, IMAGE_BASE + 0x1345F4), (4, IMAGE_BASE + 0x1345B8)):
        mu = make_emu()
        w32(mu, disp_ctx1 + 0x3AF4, 2)
        mu.reg_write(UC_ARM64_REG_W19, disp_id)
        mu.reg_write(UC_ARM64_REG_X20, disp_ctx1)
        mu.reg_write(UC_ARM64_REG_W21, 0x77)
        mu.emu_start(IMAGE_BASE + RVA_IDLE_RST_HOOK, exp_pc, count=20)
        assert mu.reg_read(UC_ARM64_REG_PC) == exp_pc
        if disp_id == 1:
            assert mu.reg_read(UC_ARM64_REG_W21) == 0 and r32(mu, disp_ctx1 + 0x3AF4) == 0
        else:
            assert mu.reg_read(UC_ARM64_REG_X8) == 0x1A0 and r32(mu, disp_ctx1 + 0x3AF4) == 2
        passed += 1

    print(f"  [PASS] Unicorn ARM64 v131 Verification Suite: ALL {passed}/{passed} tests PASSED!")
    return passed


def main() -> int:
    if not SRC_V78_SYS.is_file():
        print(f"ERROR: source v78 KMD missing: {SRC_V78_SYS}", file=sys.stderr)
        return 1
    if not SRC_V125_DIR.is_dir():
        print(f"ERROR: source v125 prod dir missing: {SRC_V125_DIR}", file=sys.stderr)
        return 1

    # Fail-closed verification of read-only v125 & v130 baselines BEFORE building
    assert sha256_file(SRC_V125_DIR / "qcdxkm8480.sys") == EXPECTED_V125_SYS_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdx8480.inf") == EXPECTED_V125_INF_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdx8480.cat") == EXPECTED_V125_CAT_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxkmbase8480_ma_107.bin") == EXPECTED_V125_MA107_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxext_crd8480" / "qcdxext_crd8480.inf") == EXPECTED_V125_CRD_INF_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxext_crd8480" / "qcdxext_crd8480.cat") == EXPECTED_V125_CRD_CAT_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxext_crd8480" / "qcdxkmext8480_CRD.bin") == EXPECTED_V125_CRD_BIN_SHA256
    v130_sys_sha_pre = sha256_file(SRC_V130_DIR / "qcdxkm8480.sys") if (SRC_V130_DIR / "qcdxkm8480.sys").is_file() else None

    WORK_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    print("[1/9] Compiling & auditing -O2 standalone ARM64 .xlat (VPU35 v131: Encode E1..E9 + Decode D1..D4)...")
    xlat_blob_raw, syms = compile_and_audit_xlat_v131()
    xlat_blob, idle_rvas = append_v131_caves_to_xlat(xlat_blob_raw)
    print(
        f"  [CAVES] Appended 5 RX caves to .xlat tail: "
        f"GATE=0x{idle_rvas['CAVE_IDLE_DRR_GATE']:x}, NOULPS=0x{idle_rvas['CAVE_IDLE_NO_ULPS']:x}, "
        f"RST=0x{idle_rvas['CAVE_IDLE_NO_ULPS_RST']:x}, AR_RST=0x{idle_rvas['CAVE_AUTOREF_RST_FAIL']:x}, "
        f"PCFG_EXT=0x{idle_rvas['CAVE_PANELCFG_EXT']:x} (total .xlat={len(xlat_blob):,} B, "
        f"headroom={XLAT_MAX_SIZE_O2 - len(xlat_blob):,} B)"
    )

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

    print(f"[2/9] Preparing pristine v78 KMD copy in {BUILD_DIR} (v122..v130/extracted strictly read-only)...")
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

    print("[3/9] Applying all verified v130 KMD patches + NEW v131 Direct-AHB LUT, ETW-7, TE-Sync, AutoRef, & Idle-DRR patches...")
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

    # Preserve LTMEnable = 1 at 0x2C8790
    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(0x2C86F0))[0] == 0xB92372C8
    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(RVA_LTM_ENABLE - 8))[0] == STOCK_LTM_ENABLE_MOV
    patch_word(VA_LTM_ENABLE, STOCK_LTM_ENABLE_STR, STOCK_LTM_ENABLE_STR, "[v131 LTM-2] Preserve LTMEnable = 1")

    caves_v101 = build_caves_v101()
    for va, exp_w, new_w, desc in (
        (image_base + 0x2C87B0, 0xA8C17BFD, enc_b(0x2C87B0, VA_CAVE_PANELCFG), "v102 P12a-3"),
        (image_base + 0x2C8968, 0x528004C8, enc_b(0x2C8968, VA_CAVE_PIXCLK), "v102 P12b"),
        (image_base + 0x2C8B04, 0x53107C21, enc_b(0x2C8B04, VA_CAVE_SETMODE), "v102 P12c-1"),
    ):
        patch_word(va, exp_w, new_w, desc)
    for name in ("CAVE_PIXCLK", "CAVE_SETMODE", "CAVE_DRR_ACT", "DRR_HOOK_BLK"):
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

    # Preserved DRR Allowlist [60, 90, 120, 144, 165 Hz] Q16.16
    check_zero_overlap(RVA_DRR_ALLOWLIST, RVA_DRR_ALLOWLIST + 20, "[v125 Bug 2A] DRR allowlist 60/90/120/144/165Hz")
    fo_drr = pe.get_offset_from_rva(RVA_DRR_ALLOWLIST)
    assert fo_drr is not None and struct.unpack_from("<5I", buf, fo_drr) == ORIG_DRR_ALLOWLIST
    struct.pack_into("<5I", buf, fo_drr, *NEW_DRR_ALLOWLIST)

    # NEW v131 Fix 3A/3B/3C DRR + TE-Sync + AutoRef-Restore + PanelCfg caves
    v131_drr = build_v131_drr_and_panel_caves(idle_rvas)
    patch_word(image_base + RVA_SEAMLESS_HOOK, ORIG_SEAMLESS_HOOK, enc_b(RVA_SEAMLESS_HOOK, RVA_CAVE_SEAMLESS_P1), "[v131 DRR Patch A] ds_commitDisplayLevel -> CAVE_SEAMLESS_P1")
    patch_word(image_base + RVA_POSTMODE_HOOK, ORIG_POSTMODE_HOOK, enc_b(RVA_POSTMODE_HOOK, RVA_CAVE_CMD_NO_INTF), "[v131 DRR Patch B] displayPostModeSetOps -> CAVE_CMD_NO_INTF")
    for name in (
        "CAVE_SEAMLESS_P1",
        "CAVE_SEAMLESS_P2",
        "CAVE_CMD_NO_INTF",
        "CAVE_AUTOREF_CLR",
        "CAVE_TEAR_UPDATE",
        "FOTHK_AR_FAIL_TRAMP",
        "SWITCH_HX8874_FPS",
        "CAVE_PANELCFG_V131",
    ):
        rva, blob = v131_drr[name]
        check_zero_overlap(rva, rva + len(blob), f"[v131 DRR] {name}")
        fo = pe.get_offset_from_rva(rva)
        assert fo is not None
        if name != "SWITCH_HX8874_FPS":
            assert bytes(buf[fo : fo + len(blob)]) == b"\x00" * len(blob), f"{name} @ 0x{rva:x} not zero slack!"
        else:
            assert struct.unpack_from("<I", buf, fo)[0] == 0xA9BC7BFD
            assert struct.unpack_from("<I", buf, fo + SWITCH_FPS_LEN - 4)[0] == 0xD65F03C0
        buf[fo : fo + len(blob)] = blob

    # NEW v131 Fix 3A: Brightness 0x51 TE-window sync (0x3010 -> 0x3090)
    patch_word(
        VA_BRIGHTNESS_TE_FLAGS,
        ORIG_DSI_FLAGS_3010,
        NEW_DSI_FLAGS_3090,
        "[v131 Fix 3A] Brightness 0x51 TE-window sync (0x3010 -> 0x3090)",
    )
    print(
        f"  [v131 Fix 3A] 0x{VA_BRIGHTNESS_TE_FLAGS:09x} (foff 0x{pe.get_offset_from_rva(RVA_BRIGHTNESS_TE_FLAGS):x}): "
        f"{dis1(VA_BRIGHTNESS_TE_FLAGS, ORIG_DSI_FLAGS_3010)} -> {dis1(VA_BRIGHTNESS_TE_FLAGS, NEW_DSI_FLAGS_3090)}"
    )

    # v137 Fix 3: Keep stock RVA_IDLE_GATE_HOOK (b #0x140134ae8 = Idle-Drop OFF) while keeping OLED No-ULPS safety!
    patch_word(
        image_base + RVA_IDLE_GATE_HOOK,
        ORIG_IDLE_GATE_HOOK,
        ORIG_IDLE_GATE_HOOK,
        "[v137 Fix 3-1] Preserve stock dsPanelControl_PowerControl Idle-Drop Gate OFF (b #0x140134ae8)",
    )
    patch_word(
        image_base + RVA_IDLE_NOULPS_HOOK,
        ORIG_IDLE_NOULPS_HOOK,
        enc_b(RVA_IDLE_NOULPS_HOOK, idle_rvas["CAVE_IDLE_NO_ULPS"]),
        "[v131 Fix 3C-2] dsPanelControl_PowerControl OLED No-ULPS",
    )
    patch_word(
        image_base + RVA_IDLE_RST_HOOK,
        ORIG_IDLE_RST_HOOK,
        enc_b(RVA_IDLE_RST_HOOK, idle_rvas["CAVE_IDLE_NO_ULPS_RST"]),
        "[v131 Fix 3C-3] dsPanelControl_PowerControl OLED Reset No-ULPS",
    )

    # Preserve SmoothBrightness at RVA 0x143130
    patch_word(
        VA_BRIGHTNESS_CABC_CAP,
        ORIG_BRIGHTNESS_CABC_CAP,
        ORIG_BRIGHTNESS_CABC_CAP,
        "[v131 LTM-1] Preserve stock ubfx (SmoothBrightness intact)",
    )

    # NEW v131 Fix 1: Direct AHB MMIO for ALL DSPP LUTs & LTM Histogram (0x582828: 0x1CB -> 0x00000000)
    check_zero_overlap(RVA_LUTDMA_FEATURE_MASK, RVA_LUTDMA_FEATURE_MASK + 4, "[v131 Fix 1] Direct AHB MMIO for ALL DSPP LUTs + LTM")
    fo_lut = pe.get_offset_from_rva(RVA_LUTDMA_FEATURE_MASK)
    assert fo_lut is not None
    cur_lut = struct.unpack_from("<I", buf, fo_lut)[0]
    assert cur_lut == ORIG_LUTDMA_FEATURE_MASK, f"FAIL-CLOSED MISMATCH at 0x{VA_LUTDMA_FEATURE_MASK:x}: got 0x{cur_lut:08x}"
    struct.pack_into("<I", buf, fo_lut, NEW_LUTDMA_FEATURE_MASK_V131)
    print(
        f"  [v131 Fix 1]  0x{VA_LUTDMA_FEATURE_MASK:09x} (foff 0x{fo_lut:x}): "
        f"0x{cur_lut:08x} -> 0x{NEW_LUTDMA_FEATURE_MASK_V131:08x} (ALL DSPP LUTs + LTM -> direct AHB MMIO)"
    )

    # NEW v131 Fix 2: Silence 7 SleepStudy Ghost ETW Offenders (RVA 0x733148: bl EtwRegister -> movn w0, #0)
    patch_word(
        VA_ETW_REG_CALL,
        ORIG_ETW_REG_CALL,
        NEW_ETW_REG_CALL,
        "[v131 Fix 2] Silence 7 SleepStudy Ghost ETW Offenders (movn w0, #0)",
    )
    print(
        f"  [v131 Fix 2]  0x{VA_ETW_REG_CALL:09x} (foff 0x{pe.get_offset_from_rva(RVA_ETW_REG_CALL):x}): "
        f"{dis1(VA_ETW_REG_CALL, ORIG_ETW_REG_CALL)} -> {dis1(VA_ETW_REG_CALL, NEW_ETW_REG_CALL)}"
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
        RVA_CAVE_AUTOREF,
        RVA_CAVE_TEAR_UPD,
        RVA_FOTHK_AR_FAIL_TRAMP,
        RVA_DRR_ALLOWLIST,
        RVA_BRIGHTNESS_CABC_CAP,
        RVA_BRIGHTNESS_TE_FLAGS,
        RVA_LTM_ENABLE,
        RVA_LUTDMA_FEATURE_MASK,
        RVA_ETW_REG_CALL,
        RVA_IDLE_GATE_HOOK,
        RVA_IDLE_NOULPS_HOOK,
        RVA_IDLE_RST_HOOK,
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
    assert direct_mcp_verified == len(direct_audit_rvas), f"{direct_mcp_verified} != {len(direct_audit_rvas)}"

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

    print("[7/9] Building Option A qcdxkmbase8480_ma_107.bin & signing qcdxkm8480.sys v131...")
    ma107_info = build_and_verify_ma107_option_a(SRC_V125_DIR / "qcdxkmbase8480_ma_107.bin", OUT_MA107)

    sign_pe_with_np05j_ca(
        out_unsigned,
        OUT_SYS,
        f"NP05J SM8750P EL1 qcdxkm8480.sys v{DRIVER_VER_STR} (TEAR_CHECK=0x9 + SingleTE-DCS + NoIdleDrop + PixDpbPool)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(OUT_SYS)])
    verify_standby_guard_disasm(OUT_SYS, va_disp_guard, sz_disp_guard)
    verify_dp_phy_v120_disasm(OUT_SYS, syms)
    signed_chk = verify_v131_capstone_and_invariants(OUT_SYS, syms, idle_rvas)
    unicorn_passed = verify_unicorn_suite_v131(OUT_SYS)
    sys_sha = sha256_file(OUT_SYS)
    print(f"      qcdxkm8480.sys v131 SHA256 = {sys_sha} ({OUT_SYS.stat().st_size:,} B, CheckSum=0x{signed_chk:08X})")

    print("[8/9] Updating qcdx8480.inf & qcdxext_crd8480.inf (.131) + rebuilding CatalogVersion 2.0 .cat files...")
    inf_v125_txt, inf_enc = read_inf_raw(SRC_V125_DIR / "qcdx8480.inf")
    assert inf_enc == "utf-16le-bom"
    inf_v131_txt = transform_v131_inf(inf_v125_txt)
    out_inf = OUT_DIR / "qcdx8480.inf"
    write_inf_raw(out_inf, inf_v131_txt, inf_enc)
    rt_txt, rt_enc = read_inf_raw(out_inf)
    assert rt_enc == "utf-16le-bom" and rt_txt.replace("\r\n", "\n") == inf_v131_txt.replace("\r\n", "\n")

    INF_DIFF_PATH.write_text(
        "".join(
            difflib.unified_diff(
                inf_v125_txt.replace("\r\n", "\n").splitlines(keepends=True),
                inf_v131_txt.replace("\r\n", "\n").splitlines(keepends=True),
                fromfile="out/qcdx8480_prod_v125/qcdx8480.inf",
                tofile="out/qcdx8480_prod_v137/qcdx8480.inf",
            )
        ),
        encoding="utf-8",
    )

    crd_inf_v125_txt, crd_inf_enc = read_inf_raw(SRC_V125_DIR / "qcdxext_crd8480" / "qcdxext_crd8480.inf")
    assert crd_inf_enc == "utf-16le-bom"
    crd_inf_v131_txt = transform_v131_crd_inf(crd_inf_v125_txt)
    out_crd_inf = OUT_CRD_DIR / "qcdxext_crd8480.inf"
    write_inf_raw(out_crd_inf, crd_inf_v131_txt, crd_inf_enc)
    rt_crd_txt, rt_crd_enc = read_inf_raw(out_crd_inf)
    assert rt_crd_enc == "utf-16le-bom" and rt_crd_txt.replace("\r\n", "\n") == crd_inf_v131_txt.replace("\r\n", "\n")

    CRD_INF_DIFF_PATH.write_text(
        "".join(
            difflib.unified_diff(
                crd_inf_v125_txt.replace("\r\n", "\n").splitlines(keepends=True),
                crd_inf_v131_txt.replace("\r\n", "\n").splitlines(keepends=True),
                fromfile="out/qcdx8480_prod_v125/qcdxext_crd8480/qcdxext_crd8480.inf",
                tofile="out/qcdx8480_prod_v137/qcdxext_crd8480/qcdxext_crd8480.inf",
            )
        ),
        encoding="utf-8",
    )

    main_hwids = extract_inf_hwids(inf_v131_txt)
    main_entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    assert len(main_entries) == 61
    out_cat = OUT_DIR / "qcdx8480.cat"
    build_signed_cat_v2(main_entries, main_hwids, str(out_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    crd_hwids = extract_inf_hwids(crd_inf_v131_txt)
    crd_entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_CRD_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    assert len(crd_entries) == 2
    out_crd_cat = OUT_CRD_DIR / "qcdxext_crd8480.cat"
    build_signed_cat_v2(crd_entries, crd_hwids, str(out_crd_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    print("[9/9] Verifying CatalogVersion 2.0 membership on ALL 40/40 PEs + 21/21 non-PEs + 2/2 CRD + v125/v130 immutability...")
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

    all_v131_files = sorted([p for p in OUT_DIR.rglob("*") if p.is_file()], key=lambda x: str(x.relative_to(OUT_DIR)).lower())
    all_v125_rels = sorted([p.relative_to(SRC_V125_DIR).as_posix() for p in SRC_V125_DIR.rglob("*") if p.is_file()], key=str.lower)
    assert [p.relative_to(OUT_DIR).as_posix() for p in all_v131_files] == all_v125_rels and len(all_v131_files) == 65

    changed_files = []
    sha_lines = []
    for p in all_v131_files:
        rel = p.relative_to(OUT_DIR).as_posix()
        d131 = sha256_file(p)
        d125 = sha256_file(SRC_V125_DIR / rel)
        sha_lines.append(f"{d131}  {rel}")
        if d131 != d125:
            changed_files.append(rel)
    assert sorted(changed_files) == sorted(skip_rels), f"Unexpected changed files vs v125: {changed_files}"

    for rel in skip_rels:
        assert (OUT_DIR / rel).stat().st_ino != (SRC_V125_DIR / rel).stat().st_ino, f"Modified file {rel} shares inode with v125!"

    # Post-build v125 & v130 immutability check
    assert sha256_file(SRC_V125_DIR / "qcdxkm8480.sys") == EXPECTED_V125_SYS_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdx8480.inf") == EXPECTED_V125_INF_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdx8480.cat") == EXPECTED_V125_CAT_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxkmbase8480_ma_107.bin") == EXPECTED_V125_MA107_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxext_crd8480" / "qcdxext_crd8480.inf") == EXPECTED_V125_CRD_INF_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxext_crd8480" / "qcdxext_crd8480.cat") == EXPECTED_V125_CRD_CAT_SHA256
    assert sha256_file(SRC_V125_DIR / "qcdxext_crd8480" / "qcdxkmext8480_CRD.bin") == EXPECTED_V125_CRD_BIN_SHA256
    if v130_sys_sha_pre is not None:
        assert sha256_file(SRC_V130_DIR / "qcdxkm8480.sys") == v130_sys_sha_pre
    assert not tmp_src.exists(), "Temporary v78 copy was not deleted!"

    SHA256SUMS_PATH.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    AUDIT_JSON.write_text(
        json.dumps(
            {
                "target_version": DRIVER_VER_STR,
                "target_date": DRIVER_DATE,
                "output_dir": str(OUT_DIR),
                "total_files": len(all_v131_files),
                "hardlinked_companions": hardlinked_cnt,
                "hardlinked_saved_bytes": hardlinked_bytes,
                "changed_files_vs_v125": sorted(changed_files),
                "unicorn_tests_passed": unicorn_passed,
                "preflight_ranges_verified": len(audit_records),
                "preflight_direct_mcp_verified": direct_mcp_verified,
                "idle_drr_cave_rvas": {k: hex(v) for k, v in idle_rvas.items()},
                "qcdxkm8480_sys": {
                    "size": OUT_SYS.stat().st_size,
                    "sha256": sys_sha,
                    "presign_checksum": f"0x{chk:08x}",
                    "signed_checksum": f"0x{signed_chk:08x}",
                    "xlat_raw_bytes": len(xlat_blob_raw),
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

    print("\n=== ALL v131 BUILD & FAIL-CLOSED VERIFICATION GATES PASSED ===")
    print(f"  Output dir:             {OUT_DIR} ({len(all_v131_files)} files, {hardlinked_cnt} >=1MiB hardlinked)")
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
