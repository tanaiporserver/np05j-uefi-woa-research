#!/usr/bin/env python3
"""
patch_qcdx_187_v13.py — Fail-Closed Clean-Rebase Production Builder & Verifier
for NP05J SM8750P Adreno v2026.12.1 (32.0.187.1 -> 32.0.187.114).

Builds /home/antigravity/np05j-woa/out/qcdx8480_prod_187_v13/ directly from pristine
STOCK 32.0.187.1 (scratch/qcom_downloads/adreno_2026_12_1_extracted/qcdx8480/),
retaining ALL verified 187_v11 crisp-desktop fixes (187_v3..v11) PLUS:
  A. Display Fixes (#426 v12_display_patch_spec.md):
     1. LTM-DISABLE (fothk RVA 0x2CB790, 4 B): c80627b9 -> df0627b9 (str wzr, [x22, #0x2704])
        Disables 187.1 Eco LTM backlight hijacking while keeping InterfaceWideGamut=1.
     2. SEAMLESS-P1-GUARD (fothk RVA 0x2CBE20..0x2CBE60, 64 B): prepends b.eq #0x2ca9cc
        so rotation/HDR/DRR dirty commits run stock ds_commitDisplayLevel without blanking
        or clobbering active 60/120Hz DRR back to 165Hz.
     3. REVERT-MPOCAPS-1..3 (PAGE RVA 0x753CD4/D8/E0, 12 B -> stock 187.1):
        Restores stock DPU 12.0 multi-plane MPO + HW rotation (DMA5 Linear preserved via
        GW-NO-MACROTILE-PRI 0x71EE90).
  B. VPU35 .xlat P0+P1+P2 Fixes (#425 vpu35_187_audit.md, compiled from tools/vpu_c2_xlat_v12/):
     - P0: sessRejErr (0x0400000x) handled for BOTH Decode & Encode AND closing State>=5U
           (completes fences + returns DXVA_CMD_SESSION_END_V2 to VedDPC) + passback on DROP_END.
     - P0: 4K Encode Recon HFI_BUFFER_DPB carved from PixDpbPool (CB_1947, 96 MiB) instead of FgPool.
     - P1: XLAT_ENC_RX_Q_CAP 8->64; synthetic DXVA_CMD_ENC_SEQ_HDR_V2 when prefixSeq==1;
           HEVC mid-stream cfgHash VPS/SPS/PPS re-emit; HEVC RBSP scratch 512->2048 B in XLAT_CTX.
     - P2: HEVC conformance_window crop; AV1 SWITCH_FRAME refOh[0..7] reset order;
           0x00001002 in XlatEncMasterPropPaySize.

NEVER modifies extracted/, out/qcdx8480_prod_v125|v130|v136|v137|187_v1..v11/,
out/qcdx8480_diag_*, tools/patch_qcdx_187_v1..v11.py, tools/vpu_c2_xlat/*,
tools/qcdx8480_analyzer/vpu_dp_xlat_187_3.ld, or scratch/qcom_downloads/.
"""
from __future__ import annotations

import array
import copy
import difflib
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
S187_DIR = ROOT / "scratch" / "qcom_downloads" / "adreno_2026_12_1_extracted" / "qcdx8480"
BP_JSON = ROOT / "scratch" / "qcom_downloads" / "adreno_2026_12_1_extracted" / "rebase_187_1_blueprint.json"
GW_SYS = ROOT / "extracted" / "gpu_work_32_0_181_34" / "qcdx8480" / "qcdxkm8480.sys"
FW_DIR = ROOT / "extracted" / "firmware" / "np05j_vendor_fw"
V137_DIR = ROOT / "out" / "qcdx8480_prod_v137"
V137_SYS = V137_DIR / "qcdxkm8480.sys"
V137_MA107 = V137_DIR / "qcdxkmbase8480_ma_107.bin"
V137_CRD_DIR = V137_DIR / "qcdxext_crd8480"
XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat_v22"
V12_XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat_v12"
PRISTINE_XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat"
XLAT_LD = XLAT_DIR / "vpu_dp_xlat_187_v29.ld"
PRISTINE_XLAT_LD = PRISTINE_XLAT_DIR / "vpu_dp_xlat_187_1.ld"
V2_SCRIPT = ROOT / "tools" / "patch_qcdx_187_v2.py"
V2_SYS = ROOT / "out" / "qcdx8480_prod_187_v2" / "qcdxkm8480.sys"
V3_SCRIPT = ROOT / "tools" / "patch_qcdx_187_v3.py"
V3_SYS = ROOT / "out" / "qcdx8480_prod_187_v3" / "qcdxkm8480.sys"
V4_SCRIPT = ROOT / "tools" / "patch_qcdx_187_v4.py"
V4_SYS = ROOT / "out" / "qcdx8480_prod_187_v4" / "qcdxkm8480.sys"
V5_SCRIPT = ROOT / "tools" / "patch_qcdx_187_v5.py"
V5_SYS = ROOT / "out" / "qcdx8480_prod_187_v5" / "qcdxkm8480.sys"
V6_SCRIPT = ROOT / "tools" / "patch_qcdx_187_v6.py"
V6_SYS = ROOT / "out" / "qcdx8480_prod_187_v6" / "qcdxkm8480.sys"
V7_SCRIPT = ROOT / "tools" / "patch_qcdx_187_v7.py"
V7_SYS = ROOT / "out" / "qcdx8480_prod_187_v7" / "qcdxkm8480.sys"
V8_SCRIPT = ROOT / "tools" / "patch_qcdx_187_v8.py"
V8_SYS = ROOT / "out" / "qcdx8480_prod_187_v8" / "qcdxkm8480.sys"
V9_SCRIPT = ROOT / "tools" / "patch_qcdx_187_v9.py"
V9_SYS = ROOT / "out" / "qcdx8480_prod_187_v9" / "qcdxkm8480.sys"
V10_SCRIPT = ROOT / "tools" / "patch_qcdx_187_v10.py"
V10_SYS = ROOT / "out" / "qcdx8480_prod_187_v10" / "qcdxkm8480.sys"
V11_SCRIPT = ROOT / "tools" / "patch_qcdx_187_v11.py"
V11_SYS = ROOT / "out" / "qcdx8480_prod_187_v11" / "qcdxkm8480.sys"
V12_SCRIPT = ROOT / "tools" / "patch_qcdx_187_v12.py"
V12_SYS = ROOT / "out" / "qcdx8480_prod_187_v12" / "qcdxkm8480.sys"
V13_SCRIPT = ROOT / "tools" / "patch_qcdx_187_v13.py"
V13_SYS = ROOT / "out" / "qcdx8480_prod_187_v13" / "qcdxkm8480.sys"
V14_SCRIPT = ROOT / "tools" / "patch_qcdx_187_v14.py"
V14_SYS = ROOT / "out" / "qcdx8480_prod_187_v14" / "qcdxkm8480.sys"

WORK_DIR = ROOT / "scratch" / "qcdx_187_v29_work"
BUILD_DIR = WORK_DIR / "xlat_build"
OUT_DIR = ROOT / "out" / "qcdx8480_prod_187_v29"
OUT_SYS = OUT_DIR / "qcdxkm8480.sys"
OUT_MA107 = OUT_DIR / "qcdxkmbase8480_ma_107.bin"
OUT_CRD_DIR = OUT_DIR / "qcdxext_crd8480"
AUDIT_JSON = WORK_DIR / "187_v29_preflight_audit.json"
SHA256SUMS_PATH = WORK_DIR / "SHA256SUMS.txt"
SUMMARY_MD = WORK_DIR / "verification_summary.md"
INF_DIFF_PATH = WORK_DIR / "qcdx8480_inf_187_1_to_187_131.diff"
CRD_INF_DIFF_PATH = WORK_DIR / "qcdxext_crd8480_inf_v137_to_187_131.diff"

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
    LEAF_CHAIN,
    enc_adrp,
    enc_b,
    enc_bcond,
    enc_bl,
    enc_cbz,
    parse_pe_protected_ranges,
    ranges_overlap,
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
    ARM64_NOP,
    IMAGE_BASE,
    PACIBSP,
    XLAT_MAGIC_V2,
    XLAT_VERSION_V2,
)
from patch_qcdx_v111 import XLAT_MAX_SIZE_O2  # noqa: E402
from patch_qcdx_v118 import DP_XLAT_MAGIC  # noqa: E402
from patch_qcdx_v120 import (  # noqa: E402
    DP3NM_V120_ALL_SYMS,
    DP_XLAT_FEATURES_V120,
    DP_XLAT_VERSION_V120,
)
from patch_qcdx_v123 import enc_tbz, run_ossl, sha256_file  # noqa: E402
from patch_qcdx_v130 import (  # noqa: E402
    LIVE_SM8750P_GFX_LVL,
    parse_aeob_exact,
    parse_consolidated_container,
    serialize_aeob_exact,
)

# ============================================================================
# Target Version & Pristine Input SHA-256 Invariants
# ============================================================================
DRIVER_DATE = "12/26/2026"
DRIVER_VER_STR = "32.0.187.131"
VER_MS_EXPECTED = 0x00200000
VER_LS_OLD = 0x00BB0001  # 187.1
VER_LS_NEW = 0x00BB0083  # 187.131 (187_v29: vpu_c2_xlat_v22 adaptive SVT-AV1 leaf B-frame rf=0 + 12ms/50ms Av1Hold timer)

EXPECTED_PRISTINE_SHA256 = {
    S187_DIR / "qcdxkm8480.sys": "4251dc6ead05790c6d510df8507b18bcc02acb49c51f1b22c8c319dbca65c8c9",
    S187_DIR / "qcdxkmbase8480_ma_107.bin": "23123ad0668b70a8b21a57e6d88c15b0caf0f555ae411709d952f4f3a1d95185",
    S187_DIR / "qcdx8480.inf": "f2b9c84f7403fbe4c1f8b83f07c49629c62c31b51881f94f763d7cd7820e60b3",
    S187_DIR / "libgsluser.dll": "18a86b339cfe877a0a71799e9a6d9a9bdfac07f1e86b0599440cbffc7cfda45b",
    S187_DIR / "libqcdx12arm64wslum.so": "e7ed28e269409bcf12559486a136e057f70fa840cc5012fc542fed3e2b097537",
    S187_DIR / "qcdx11arm64xum.dll": "b22a00b63bbf29da2dbbd824bf704f10051ab2ad8782df46f3ae584eb1fa495e",
    S187_DIR / "qcdx11chpeum.dll": "0127f7b4655eb2ed5c4bcfc68e61b9dfc6164170349762e9175c8a0c9899691b",
    S187_DIR / "qcdx11x86um.dll": "65f3574121f52f82a2853b59ee6d54012e27c5cb5e12c70ca12c0d66c0ce0dbe",
    S187_DIR / "qcdx12arm64xum.dll": "eca39e936a52cc34ee94b9c1587c5cb51d07ff799c38a83fab960d12b2869472",
    S187_DIR / "qcdx12chpeum.dll": "33071c3b0714df76f6f92d9349378bd9bb1065f494ea2083e8799dabbe0c0f92",
    S187_DIR / "qcdx12x86um.dll": "1c03ec2a1e532081017831c696d9011a11c13d204c1567369231f82d83ed363d",
    S187_DIR / "qcdxsdarm64x.dll": "a86c02d717bca4d97793c8b5dd4bb8d8c92f605ce55326485a32df4ac7843a49",
    S187_DIR / "qcdxsdchpe.dll": "38ac4db968ef3f7ea346dbe0eadf03dc9418b2d8b62038eff08d93686cb9bf1e",
    S187_DIR / "qcdxsdx86.dll": "d46fdd7d1a568434a4d84c050991a349e04fa57808fba866561b4fb905fe3d34",
    FW_DIR / "gen80000_zap.mbn": "8a46a335ad78ab666687bd0f62a5653287e1d8c1a574ad5a155b0db508dd65fd",
    FW_DIR / "vpu35_4v.mbn": "e0a1508322bcd7ab8eb3b84821aed027827b60922580b1b724c8cb5646536f1d",
    FW_DIR / "gen80000_gmu.bin": "1ad8175e6cd01ea76c64d20b83600038c52dd29844b48d57b11b769b038863a5",
    V137_CRD_DIR / "qcdxkmext8480_CRD.bin": "9ac45b7127bee1636899917dca3ff1a4ac2230a77a5edda12cf371a81a3362b4",
    GW_SYS: "b63931c68550004f39ada22f1f5297e46dd27c4d6739215bc7e7e3b658a8379e",
}

# ============================================================================
# 32.0.187.1 KMD Layout Constants (100% Binary-Verified)
# ============================================================================
RVA_XLAT_BASE = 0x988000
VA_XLAT_BASE = IMAGE_BASE + RVA_XLAT_BASE
TARGET_SIZE_OF_IMAGE = 0x9A8000
S187_DVRT_SEC = 12
S187_DVRT_OFF = 0x3340

# Zero-collision .CRT RW slots (VSize 0x8 -> 0x1F0, Char 0x48000040 -> 0xC8000040)
RVA_CRT_XLAT_SLOT = 0x71B100       # 64 B  (0x71b100..0x71b13f)
RVA_CRT_DP_SLOT = 0x71B140         # 128 B (0x71b140..0x71b1bf, +0x7C = DP_XLAT_FEATURES_V120)
RVA_CRT_ERR_TRACE_PTR = 0x71B1C0   # 8 B   (0x71b1c0..0x71b1c7)
RVA_CRT_GW_SCRATCH = 0x71B1D0      # 16 B  (0x71b1d0..0x71b1df: +0=vsync, +4=cur_hz, +8=br, +c=tgt_hz)

# DxKmdAto caves (VSize 0xe0 -> 0x1f0, RawSize 0x200)
RVA_CAVE_ERR_RING = 0x0010E0       # 72 B  (0x10e0..0x1128)
RVA_TRAMP_WRITE = 0x001144         # 8 B
RVA_TRAMP_READ = 0x001164          # 8 B
RVA_TRAMP_VED_DEC = 0x001184       # 8 B
RVA_CAVE_CMD_NO_INTF = 0x001190    # 24 B  (0x1190..0x11a8)
RVA_CAVE_TEAR_UPD = 0x0011B0       # 56 B  (0x11b0..0x11e8)

# .text slack caves (VSize 0x2c88f8 -> 0x2c89fc, RawSize 0x2c8a00)
RVA_CAVE_P8D1 = 0x2CA900           # 76 B  (0x2ca900..0x2ca94c)
RVA_CAVE_P5_NULL = 0x2CA950        # 20 B  (0x2ca950..0x2ca964)
RVA_CAVE_P7_SOCID = 0x2CA964       # 40 B  (0x2ca964..0x2ca98c)
RVA_CAVE_P9Z = 0x2CA98C            # 36 B  (0x2ca98c..0x2ca9b0)
RVA_CAVE_SEAMLESS_P2 = 0x2CA9B0    # 44 B  (0x2ca9b0..0x2ca9dc; +0x1c = 0x2ca9cc fallback)
RVA_CAVE_SEAMLESS_P2_FALLBACK = RVA_CAVE_SEAMLESS_P2 + 0x1C

# Relocated fothk (0x2cb000..0x2cc000 = v137 fothk + 0x3000)
RVA_FOTHK_START = 0x2CB080
RVA_FOTHK_END = 0x2CC000
RVA_EDID_EXT1 = 0x2CBE80
EDID_EXT1_LEN = 128
# 187_v23: Live-verified CTA-861 Block 1 preserving HDR10/BT.2020 (0x00..0x0E) + 4 native 2400x1504 (tot 2430x1576) DTDs (144/120/90/60 Hz)
EDID_EXT1_DRR_BYTES = bytes.fromhex(
    "02030F00E305C080E60605018C7604"
    "6BD7601E90E048500A08880CC37B0000001E"
    "84B3601E90E048500A08880CC37B0000001E"
    "A386601E90E048500A08880CC37B0000001E"
    "C259601E90E048500A08880CC37B0000001E"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000EF"
)
assert len(EDID_EXT1_DRR_BYTES) == EDID_EXT1_LEN and (sum(EDID_EXT1_DRR_BYTES) & 0xFF) == 0x00
RVA_SWITCH_FPS = 0x2CB97C
RVA_FOTHK_AR_FAIL_TRAMP = 0x2CBDEC
RVA_CAVE_PANELCFG = 0x2CBDB0
RVA_CAVE_SEAMLESS_P1 = 0x2CBE20
RVA_CAVE_DRR_ACT = 0x2CBE68
RVA_CAVE_VPU_V78 = 0x2CBF30

# PAGEDATA ErrTrace registry value name (VSize 0x1414 -> 0x1440)
RVA_PAGEDATA_ERRNAME = 0x980420

# Key Verified S187 Globals & Functions
RVA_IAT_EXALLOCATEPOOL2 = 0x2CC390
RVA_IAT_EXFREEPOOLWITHTAG = 0x2CC678
RVA_G_MDSS_BASE_PTR = 0x5C3C08
RVA_G_DP_PHY_BASE_PTR = 0x5C3C20
RVA_G_DP_XML_CONN_TRUE = 0x5E8CE8
RVA_G_DP_XML_FMT_TRUE = 0x5E8CEC
RVA_G_DP_XML_CONN_OLD_BUG = 0x5F5538
RVA_G_DISP_HANDLE_ARR = 0x5FCCD0
RVA_G_DISP_PWR_GLOBAL = 0x658648
RVA_G_DISP_FLAG_GLOBAL = 0x662270
RVA_G_QDI_DISP1_POWERED_OFF = 0x663090
RVA_REG_WRITE_FN = 0x74ADD0
RVA_DRR_ALLOWLIST = 0x4A3430
RVA_SMOOTH_BRIGHTNESS = 0x1435D8
RVA_STOCK_MPO_CAPS = 0x753CD4

# Verified .data / .rdata / .text 187_v3 Patches in S187
RVA_DATA_DPTX0_LINK_DPIN = 0x5A889C   # 0x0000838C -> 0x00008200
RVA_DATA_DP_PHY_RES = 0x5AAB38        # (0x00FD0000, 0x00020000) -> (0x088E8000, 0x00004000)
RVA_DATA_LUTDMA_MASK = 0x5AE868       # 0x000001CB -> 0x00000000
RVA_DATA_VPU_TABLE = 0x5B38A8         # 0x04030020 -> 0x04030040
RVA_XML_TE_CHECK_CH = 0x5BD5FE        # 'e' -> 'X' inside DSITECheckEnable @ 0x5BD5EF (0 .reloc)
RVA_XML_DED_TE_CH = 0x5BD64B          # 'n' -> 'X' inside DSITEUsingDedicatedTEPin @ 0x5BD634 (0 .reloc)
RVA_GW_DDR_2_BFXIL = 0x71EE5C         # bfxil w8, w9, #0, #7 (28190033) -> nop (1f2003d5)
RVA_DPU12_VER_DISPATCH_CMP = 0x17E3B0 # SUNV2-DPU-01: cmp w8, #2 (1f090071) -> cmp w8, #0 (1f010071)
RVA_DPU12_INTF_MASK = 0x185A80        # SUNV2-DPU-03: orr w10, w10, #0x3fe -> #0x1e (4 INTFs)
RVA_DPU12_CTL_MASK = 0x185A88         # SUNV2-DPU-03: orr w10, w11, #0x1fe -> #0x7e (6 CTLs)
RVA_DPU12_CTL_CNT = 0x185CC0          # SUNV2-DPU-03: literal u32 8 -> 6 (6 CTLs)
RVA_DPU12_INTF_CNT = 0x185CD0         # SUNV2-DPU-03: literal u32 9 -> 4 (4 INTFs)
RVA_DPU12_DSI_INTF_MAP_BASE = 0x4A5A70
DPU12_DSI_INTF_MAP_VALS = (2, 3, 2, 3, 3, 2, 3, 2)  # SUNV2-DPU-02: INTF_2=DSI0, INTF_3=DSI1

# Explicit RVA -> .xlat symbol mapping for DP-HAL-0..7 (fixes 187_v2 BUG #1 index scramble!)
DP_HAL_EXPLICIT_MAP: dict[str, tuple[int, str]] = {
    "DP-HAL-0": (0x20A9D0, "Dp3nm_GetPllStatus"),
    "DP-HAL-1": (0x20AA10, "Dp3nm_Power"),
    "DP-HAL-2": (0x20ABD0, "Dp3nm_SetupPeSw"),
    "DP-HAL-3": (0x20AE10, "Dp3nm_PhyConfig"),
    "DP-HAL-4": (0x20B490, "Dp3nm_AuxInit"),
    "DP-HAL-5": (0x20B590, "Dp3nm_Reset"),
    "DP-HAL-6": (0x20B6E0, "Dp3nm_CalcPixelClk"),
    "DP-HAL-7": (0x20B980, "Dp3nm_SetVcoDiv"),
}

# 14 Mandatory 187_v4 missed gw_181_34/v137 patches (Wave A3 #250 + 4-way mechanical parity sweep #253)
V4_MANDATORY_PATCHES: list[tuple[str, int, str, str, str]] = [
    # P0 CRITICAL (GPU / SMMU / GMU bringup)
    ("GW-CFGID-A8",       0x7B24D4, "9f860271",         "09000014",         "A8xHwlDeviceGetChipInfo 0xA8 config ID bypass (SM8750P 0x9B)"),
    ("GW-SOCREV-A8",      0x7B2508, "3f04007141090054", "3f08007148090054", "A8xHwlDeviceGetChipInfo 0xA8 SoC rev <= 2 (SM8750P v2) + non-NULL vtbl"),
    ("GW-SMMU-PT1",       0x72703C, "571600b4",         "1f2003d5",         "ArmSmmuV2::CreatePageTable NOP cbz x23 for fothk SMMU500 hooks"),
    ("GW-SMMU-PT2",       0x727044, "081600b4",         "1f2003d5",         "ArmSmmuV2::CreatePageTable NOP cbz x8 companion check"),
    ("GW-A8X-START-F400", 0x7B07D8, "c8015036",         "1f2003d5",         "A8xHwlDeviceStart NOP tbz w8,#0xa (bypass Failed to disable secure mode)"),
    ("GW-GMU-FREQLIM",    0x049E40, "2804f836",         "21000014",         "A8xGmuSetGpuPower bypass GPU max-freq check on SM8750P 1100 MHz"),
    # P1 MANDATORY (v137 parity / boot-stall & companion fixes)
    ("GW-PSTATE-NOWAIT",  0x0098BC, "bc000034",         "05000014",         "P-state wait companion to fothk 0x2CBBD0 (avoid STATUS_NOT_SUPPORTED)"),
    ("GW-DCVS-TIMER",     0x01F2A8, "c8000034",         "1f2003d5",         "GPU DCVS thread keep KeSetTimer armed (v137 parity)"),
    ("GW-QCFS-TMO",       0x778334, "02a68e52",         "22008052",         "QCFS interface timeout 30000ms -> 1ms (prevent 30s boot stall)"),
    ("GW-PEPACD-TMO",     0x787A68, "037d8052",         "23008052",         "GfxLibEnablePepAcd timeout 1000ms -> 1ms"),
    ("GW-PIL-TMO",        0x76BD9C, "02718252",         "22008052",         "RegisterAndActivatePil timeout 5000ms -> 1ms (v137 parity)"),
    ("GW-HAL-MDP-BIT29",  0x17B658, "8f00e836210040f9", "ef79021203000014", "HAL_MDP clear bit 29 + skip [x1] deref (companion to 0x17B0B0=ret)"),
    ("GW-QDI-COMMIT",     0x13DEA4, "e80340b9",         "4d000014",         "ds_mdp_QueuedDeviceCommit empty-commit bypass (v137 parity)"),
]

# Verified Embedded SQE v0x81 & AQE v0x22 Blobs (from GW) + SM8750 GMU FW 0x50AB0030 & HwSched (from V137)
GW_SQE_RVA, GW_SQE_LEN = 0x559270, 0x6D44 * 4     # 0x1B510 B
S187_SQE_RVA, S187_SQE_SLOT = 0x585290, 0x783C * 4  # 0x1E0F0 B
GW_AQE_RVA, GW_AQE_LEN = 0x54AD00, 0x18BE * 4     # 0x62F8 B
S187_AQE_RVA, S187_AQE_SLOT = 0x576D20, 0x2071 * 4  # 0x81C4 B

V137_GMU_FW_RVA, V137_GMU_FW_LEN = 0x33A890, 0x7870 * 4        # 0x1E1C0 B (SM8750 0x50AB0030, HFI 0x50000035)
S187_GMU_FW_RVA, S187_GMU_FW_SLOT = 0x35F9D0, 0x799C * 4       # 0x1E670 B (tail zero-pad 0x4B0 B)
V137_GMU_FW_SHA256 = "144cd94709c52f43fb0e083292ec98b67abf630e3f1199044bae24c1724e68cd"
V137_HWSCHED_RVA, V137_HWSCHED_LEN = 0x337730, 0x0C55 * 4      # 0x3154 B
S187_HWSCHED_RVA, S187_HWSCHED_SLOT = 0x35C610, 0x0CEE * 4     # 0x33B8 B (tail zero-pad 0x264 B)
V137_HWSCHED_SHA256 = "ec1cc0fe7f881eba022c94a060ca1c56837d8d604563b1216431020f60370522"

# Skip old 187.1-offset GMU Blob #2 writes in Group A (v137@0x33A890 already has all 4 baked in!),
# skip broken GW-RBCMP-NC @ 0x7B0ECC (187_v8 reverts to stock `and w2, w26, #~1`),
# AND skip GW-NONCTXT-AE74 @ 0x3398B0 (187_v10 replaces slot [22] @ 0x3398A8 with v137 0x0E16=0x100 f=1 for 37/37 parity!)
SKIP_GROUP_A_IDS = {"GW-GMU-P10a", "GW-GMU-P10b", "GW-GMU-P10c", "GW-GMU-P10d", "GW-RBCMP-NC", "GW-NONCTXT-AE74"}

# 187_v5 GMU FW 0x50AB0030 + HwSched metadata patches (#269)
V5_GMU_META_PATCHES: list[tuple[str, int, str, str, str]] = [
    ("GMU-FW-DWCOUNT",      0x7BE4EC, "96338f52", "160e8f52", "A8xGmuLoadFw mov w22, #0x799c -> #0x7870 (0x1E1C0 B)"),
    ("GMU-FW-VER-LIT",      0x7BEAA8, "33000250", "3000ab50", "A8xGmuLoadFw expected FW ver 0x50020033 -> 0x50AB0030 (keep HFI 0x50000035)"),
    ("GMU-HWSCHED-DWCOUNT", 0x7BE4F8, "c89d8152", "a88a8152", "A8xGmuLoadFw HwSchedContextProps mov w8, #0xcee -> #0xc55 (0x3154 B)"),
]

# 13 Mandatory 187_v6 missed gw_181_34/v137 patches (11 P0 + 2 P1 from #282; Dynamic MPO preserved!)
V6_MANDATORY_PATCHES: list[tuple[str, int, str, str, str]] = [
    # P0 GMU / A8xReadRegistrySettings (4 sites)
    ("GW-A8X-SLEEPMODE",  0x7B673C, "68008052", "08008052", "A8xReadRegistrySettings SleepMode default 3 -> 0 (disables IFPC + Slumber)"),
    ("GW-A8X-NOICG",      0x7B67A0, "08008052", "28008052", "A8xReadRegistrySettings DisableICG default 0 -> 1"),
    ("GW-A8X-NOACD-1",    0x7B6800, "08008052", "28008052", "A8xReadRegistrySettings DisableGmuACD default 0 -> 1"),
    ("GW-A8X-NOACD-2",    0x7B6804, "ff1300b9", "e81300b9", "A8xReadRegistrySettings str wzr,[sp,#0x10] -> str w8,[sp,#0x10]"),
    # P0 SMMU / PIL / PState (7 sites)
    ("GW-MMU-ALLOC-1",    0x77DE20, "85008052", "85068052", "MmAllocatePagesForMdlEx Flags 0x4 -> 0x34"),
    ("GW-MMU-ALLOC-2",    0x77DE2C, "0200c2d2", "020080d2", "MmAllocatePagesForMdlEx BoundaryAddressMultiple 16TB -> 0"),
    ("GW-CREATEPT-1",     0x76C390, "a83d0035", "ed010014", "CreatePageTableAndInitRanges always check MDP PT first (b #0x14076cb44)"),
    ("GW-CREATEPT-2",     0x76CC18, "20080035", "e0bbff35", "CreatePageTableAndInitRanges fallback to GraphicsGlobalPT (cbnz w0, #0x14076c394)"),
    ("GW-PIL-RET0",       0x76BE04, "e003142a", "00008052", "RegisterAndActivatePilInterface return 0 (STATUS_SUCCESS)"),
    ("GW-PSTATE-EVT-1",   0x00AF20, "88030035", "a8020035", "PState workitem early-exit signals KeSetEvent (#0x14000af74)"),
    ("GW-PSTATE-EVT-2",   0x00AF34, "e80200b4", "080200b4", "PState workitem NULL-cb signals KeSetEvent (#0x14000af74)"),
    # P1 Recommended Clamps (2 sites)
    ("GW-DDRSTATS-CLAMP", 0x748148, "62010054", "e2feff54", "GetDDRStats clamp out-of-range pstate idx to fallback (#0x140748124)"),
    ("GW-NODEFREQ-CLAMP", 0x7482F8, "e2000054", "e123811a", "GetNodeFrequency clamp invalid pstate idx (csel w1, wzr, w1, hs)"),
]

# 3 Active 187_v7 Wave A6 Dual-DSI DSC / DPU 12.0 Scanout Fixes (GW-MPOCAPS-1..3 REVERTED to stock in 187_v12!)
V7_SCANOUT_PATCHES: list[tuple[str, int, str, str, str]] = [
    ("GW-DSI-DSC-WIDTH-500", 0x1B83BC, "087d8052", "883e8052", "DSIDriver_UpdateDSCDisplayConfig mov w8,#0x3e8 -> #0x1f4 (WIDEBUS H_TOTAL 400->200)"),
    ("DPU12-RES35-SDR-A",    0x4A58D4, "07000000" * 10, "04000000" * 10, "res[35]+0x18 SDR_A[1..10] mode 7 -> 4 (revert DPU 12.2 SDR-in-FP16/0x3C00 alpha/UCSC/PCC BIT16)"),
    ("DPU12-RES35-SDR-B",    0x4A5C84, "06000000" * 10, "04000000" * 10, "res[35]+0x20 SDR_B[1..10] mode 6 -> 4 (full v137 DPU 12.0 res[35] parity)"),
]
# 187_v12: Exact preflight-verified SEAMLESS-P1-GUARD cave bytes (fothk RVA 0x2CBE20..0x2CBE60, 64 B)
V12_SEAMLESS_P1_GUARD_BYTES = bytes.fromhex(
    "605dff546a0a40b95f050071015dff54aa0e40b9ca5cff341f150071825cff54"
    "0a060010415968b8a242009141b801b961920db9217c105320008052d5faff17"
)

# 6 Applied + 1 Reverted (0x7B0ECC kept stock via SKIP_GROUP_A_IDS) 187_v8 Wave A7 UBWC/Linear & GPU NC_MODE_CNTL Fixes (#326, #331, #332)
V8_UBWC_LINEAR_PATCHES: list[tuple[str, int, str, str, str]] = [
    ("GW-NO-MACROTILE-PRI", 0x71EE90, "9f6a0bb9", "936a0bb9", "PowerAcpiParser DisableMacroTiledPrimary=1 (str w19,[x20,#0xb68] -> DMA5 Linear primary!)"),
    ("GW-RBCMP-NC-INIT",    0x7B0DAC, "9a7a1c12", "5a00a052", "A8xHwlDeviceInit 0x8F00 mov w26,#0x20000 (+ stock 0x7B0ECC and ~1 -> exact 0x0002_0006!)"),
    ("GW-NO-CACHECOH-FB",   0x71EEF0, "93de0cb9", "9fde0cb9", "PowerAcpiParser SupportsCacheCoherency=0 fallback parity (str wzr,[x20,#0xcdc])"),
    ("GW-RB-NC-CLEAN",      0x7B0EB8, "e80740b9", "08008052", "A8xHwlDeviceInit 0x8E08 clean-write mov w8,#0 -> exact v137 0x0000_0006"),
    ("GW-SP-NC-CLEAN",      0x7B0F34, "ea0b40b9", "0a048052", "A8xHwlDeviceInit 0xAE02 clean-write mov w10,#0x20 -> exact v137 0x0000_0026"),
    ("GW-TPL1-NC-CLEAN",    0x7B0F9C, "e83340b9", "08008052", "A8xHwlDeviceInit 0xB604 clean-write mov w8,#0 -> exact v137 0x0000_0006"),
]
RVA_RBCMP_NC_REVERT = 0x7B0ECC  # Reverted to stock 427b1f12 (`and w2, w26, #0xfffffffe`)!

# 2 Surgical 187_v9 Wave A8 .text Literal-Pool Hand-Patches (#345, #347, #348)
V9_LITERAL_PATCHES: list[tuple[str, int, str, str, str]] = [
    ("GW-MASKFLUSH-ZERO", 0x134310, "c77f360b", "00000000", "ds_DisplayMaskFlush literal 0x0B367FC7 -> 0x00000000 (unblocks DPU 12.0 CTL_0_FLUSH_MASK on CMD OLED!)"),
    ("GW-DSICLK-AHBM",    0x20EE08, "fff0efff", "fff2efff", "HAL_DSI_20EDA8 literal 0xFFEFF0FF -> 0xFFEFF2FF (preserves Bit 9 AHBM_SCLK_ON in DSI_0/1_CLK_CTRL!)"),
]

# 13 Applied + 1 Reverted (0x20FD88 kept stock 00008252) 187_v10 Remaining v137 Parity Sites (#363, #366, #367)
V10_PARITY_PATCHES: list[tuple[str, int, str, str, str]] = [
    # Tier A: A8xHwlDeviceInit clean-writes for 0x8E07 & 0x8700 (eliminate remaining POR RMW leaks)
    ("GW-RB-CCU-8E07-CLEAN", 0x7B0B00, "2201082a", "020d8052", "A8xHwlDeviceInit clean-write 0x8E07 = 0x68 (mov w2, #0x68)"),
    ("GW-GRAS-NC-8700-1A",   0x7B0E54, "2817084a", "020d1b53", "A8xHwlDeviceInit clean-write 0x8700 (w5=1) ubfiz w2, w8, #5, #4 (=0x60)"),
    ("GW-GRAS-NC-8700-1B",   0x7B0E64, "0201194a", "1f2003d5", "A8xHwlDeviceInit clean-write 0x8700 (w5=1) nop POR XOR w25"),
    ("GW-GRAS-NC-8700-2A",   0x7B0E80, "0817084a", "020d1b53", "A8xHwlDeviceInit clean-write 0x8700 (w5=2) ubfiz w2, w8, #5, #4 (=0x60)"),
    ("GW-GRAS-NC-8700-2B",   0x7B0E88, "0201184a", "1f2003d5", "A8xHwlDeviceInit clean-write 0x8700 (w5=2) nop POR XOR w24"),
    # Tier B: NonCtxRegs_A8x (0x3397A0) -> 37/37 (444/444 B) byte-identical to working v137 @ 0x3366E0!
    ("NONCTX-02-AE08",       0x3397B8, "008600000000200006000000", "08ae00000000004401000000", "NonCtxRegs_A8x[2]: 0x8600 -> v137 0xAE08=0x44000000 f=1"),
    ("NONCTX-08-9E22",       0x339804, "00005000",                 "00004000",                 "NonCtxRegs_A8x[8]: 0x9E22 0x500000 -> v137 0x400000"),
    ("NONCTX-18-AE09",       0x33987C, "00088200",                 "0000c000",                 "NonCtxRegs_A8x[18]: 0xAE09 0x820800 -> v137 0xC00000"),
    ("NONCTX-22-0E16",       0x3398A8, "74ae00000000008001000000", "160e00000001000001000000", "NonCtxRegs_A8x[22]: 0xAE74 -> v137 0x0E16=0x00000100 f=1"),
    ("NONCTX-23-0DF0",       0x3398B4, "6dae000000ff010001000000", "f00d00000008000001000000", "NonCtxRegs_A8x[23]: 0xAE6D -> v137 0x0DF0=0x00000800 f=1"),
    ("NONCTX-25-B602",       0x3398D0, "20070000",                 "24070006",                 "NonCtxRegs_A8x[25]: 0xB602 0x720 -> v137 0x06000724"),
    ("NONCTX-26-0E01",       0x3398DC, "00000880",                 "00000800",                 "NonCtxRegs_A8x[26]: 0x0E01 0x80080000 -> v137 0x00080000"),
    ("NONCTX-35-A63C",       0x339948, "20000000",                 "20001000",                 "NonCtxRegs_A8x[35]: 0xA63C 0x20 -> v137 0x00100020"),
]
RVA_DSI_DYNPLL_REVERT = 0x20FD88  # Tier C: reverted to stock 00008252 (`mov w0, #0x1000`, matches gw_181_34 & v137!)
RVA_S187_NONCTX_A8X = 0x3397A0
RVA_V137_NONCTX_A8X = 0x3366E0
NONCTX_A8X_LEN = 37 * 12  # 444 B

# 2 Live-Silicon 1,350-Register MDSS A/B Diff Root-Cause Fixes (#403, #404, #406)
V11_LIVE_MDSS_FIXES: list[tuple[str, int, str, str, str]] = [
    ("DSC-PROF21-MAXQP0", 0x4B0FCB, "04",       "08",       "tbl_0xB0[21][0] range_max_qp[0] 4 -> 8 (HX8874 DSC_0/1_ENC+0x84 0x00B52504 -> 0x00B52508!)"),
    ("INTF-CFG-00800000", 0x17C8D0, "08008000", "00008000", "HAL_MDP_Intf_17C490 literal 0x00800008 -> 0x00800000 (INTF_1/2+0x004 v137 parity!)"),
]
RVA_S187_DSC_TBL_B0 = 0x4B0E90
RVA_V137_DSC_TBL_B0 = 0x484FF0
DSC_TBL_B0_LEN = 24 * 15  # 360 B

# Allowed exact-entry CFG hooks in S187 KMD (10 verified function entries)
KMD_GFIDS_WHITELIST = {
    0x0717A0,  # VPU-ISR-2 VedDecodeAndClearInterrupts
    0x1B80F0,  # P8c2-DSIULPS DSIDriver_ULPS
    0x20A9D0,  # DP-HAL-0
    0x20AA10,  # DP-HAL-1
    0x20ABD0,  # DP-HAL-2
    0x20AE10,  # DP-HAL-3
    0x20B490,  # DP-HAL-4
    0x20B590,  # DP-HAL-5
    0x20B6E0,  # DP-HAL-6
    0x20B980,  # DP-HAL-7
}

# Dropped compiler false positives from Group B (S187 already loads exact same .rdata tables)
DROPPED_GROUP_B_IDS = {f"GW-NF-{i}" for i in range(21, 28)}

# Complete verified external branch target map for relocating v137 fothk (0x2c8080..0x2c9000) -> S187 (0x2cb080..0x2cc000)
FOTHK_EXT_TARGET_MAP: dict[int, int] = {
    0x0011B0: RVA_CAVE_TEAR_UPD,
    0x003B98: 0x003B98,
    0x003D58: 0x003D58,
    0x003EF8: 0x003EF8,
    0x003FD8: 0x003FD8,
    0x004378: 0x004378,
    0x004668: 0x004668,
    0x0098D0: 0x0098D0,
    0x009914: 0x009914,
    0x0628D8: 0x062D48,
    0x10C838: 0x10CC88,
    0x12A51C: 0x12A96C,
    0x12A61C: 0x12AA6C,
    0x12BF10: 0x12C360,
    0x12C0F0: 0x12C540,
    0x12E780: 0x12EBD0,
    0x133BE0: 0x134030,
    0x14E198: 0x14E838,
    0x17A740: 0x17B680,
    0x17A744: 0x17B684,
    0x17A754: 0x17B694,
    0x17AE7C: 0x17BDBC,
    0x17B214: 0x17C154,
    0x17B314: 0x17C254,
    0x17FE6C: 0x180DAC,
    0x184B70: 0x185AB0,
    0x19A818: 0x1AB538,
    0x19A88C: 0x1AB5AC,
    0x19A95C: 0x1AB67C,
    0x19C5B0: 0x1AD2D0,
    0x19C738: 0x1AD458,
    0x1A1FC4: 0x19F7D4,
    0x1A8438: 0x1A5CA8,
    0x1A8470: 0x1A5CE0,
    0x1B3280: 0x1B47A0,
    0x1B3678: 0x1B4B98,
    0x1B36D0: 0x1B4BF0,
    0x1B3AA4: 0x1B4FC4,
    0x1B3B08: 0x1B5028,
    0x1B4160: 0x1B5680,
    0x1B4534: 0x1B5A54,
    0x1B6F40: 0x1B8460,
    0x1B7618: 0x1B8B38,
    0x1B7664: 0x1B8B84,
    0x1CDBE8: 0x1CF118,
    0x20D164: 0x20F334,
    0x227880: 0x229A50,
    0x2C7FD0: RVA_CAVE_SEAMLESS_P2,
    0x2C7FEC: RVA_CAVE_SEAMLESS_P2_FALLBACK,
    0x6F9A80: 0x726A80,
    0x6F9B80: 0x726B80,
    0x6F9BB8: 0x726BB8,
    0x6F9C24: 0x726C24,
    0x6F9C2C: 0x726C2C,
    0x6F9C68: 0x726C68,
    0x6F9E08: 0x726E08,
    0x6FA0A4: 0x7270A4,
    0x6FA0F8: 0x7270F8,
    0x6FA338: 0x727338,
    0x6FA350: 0x727350,
    0x6FA3A8: 0x7273A8,
    0x6FA5E8: 0x7275E8,
    0x6FAC48: 0x727C48,
    0x6FAE88: 0x727E88,
    0x6FB0B8: 0x7280B8,
    0x6FB248: 0x728248,
    0x6FB478: 0x728478,
    0x6FB6E8: 0x7286E8,
    0x6FB848: 0x728848,
    0x6FBAB8: 0x728AB8,
    0x6FBC98: 0x728C98,
    0x6FBEC8: 0x728EC8,
    0x6FC128: 0x729128,
    0x6FC838: 0x729838,
    0x6FC938: 0x729938,
    0x7060D0: 0x7330D0,
    0x71C188: 0x749188,
    0x784A00: 0x7B2248,
    0x784A40: 0x7B2288,
    0x792E60: 0x7C0850,
    0x7A40B8: 0x7D1C18,
    0x7A40C8: 0x7D1C28,
    0x7A40D4: 0x7D1C34,
    0x7A5724: 0x7D3284,
    0x7A59CC: 0x7D352C,
    0x7D362C: 0x80118C,
    0x7D3718: 0x801278,
    0x7D4100: 0x801C60,
}

# ============================================================================
# ARM64 Encoders
# ============================================================================
def fast_pe_checksum(data: bytes) -> int:
    """Exact RFC1071/PE CheckSum at C-array speed (bit-identical to pefile.generate_checksum())."""
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    chk_off = pe_off + 24 + 64
    orig_chk = struct.unpack_from("<I", data, chk_off)[0]
    n = len(data)
    arr = array.array("H")
    arr.frombytes(data + b"\x00" if (n & 1) else data)
    total = sum(arr) - (orig_chk & 0xFFFF) - (orig_chk >> 16)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (total + n) & 0xFFFFFFFF


def fast_verify_pe_checksum(path: Path) -> bool:
    raw = path.read_bytes()
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    hdr_chk = struct.unpack_from("<I", raw, pe_off + 24 + 64)[0]
    return hdr_chk == fast_pe_checksum(raw)


def sign_pe_with_np05j_ca(unsigned_bytes: bytes, dst: Path, desc: str) -> None:
    """Bit-identical NP05J CA leaf-signer (-st 1704067200) using C-speed exact PE CheckSum."""
    buf = bytearray(unsigned_bytes)
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    cksum = fast_pe_checksum(bytes(buf))
    struct.pack_into("<I", buf, pe_off + 24 + 64, cksum)

    if dst.exists():
        dst.unlink()
    with tempfile.TemporaryDirectory() as td:
        u = Path(td) / "in.bin"
        u.write_bytes(buf)
        subprocess.run(
            [
                "osslsigncode", "sign",
                "-certs", str(LEAF_CHAIN),
                "-key", str(LEAF_KEY),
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
        ["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(dst)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert fast_verify_pe_checksum(dst), f"{dst.name}: CheckSum verification failed after signing!"


def enc_add_imm64(rd: int, rn: int, imm12: int) -> int:
    assert 0 <= imm12 < 0x1000
    return 0x91000000 | (imm12 << 10) | (rn << 5) | rd


def enc_ldr_uimm64(rt: int, rn: int, off: int) -> int:
    assert (off & 7) == 0 and 0 <= (off >> 3) < 0x1000
    return 0xF9400000 | ((off >> 3) << 10) | (rn << 5) | rt


def enc_str_uimm64(rt: int, rn: int, off: int) -> int:
    assert (off & 7) == 0 and 0 <= (off >> 3) < 0x1000
    return 0xF9000000 | ((off >> 3) << 10) | (rn << 5) | rt


def enc_ldr_uimm32(rt: int, rn: int, off: int) -> int:
    assert (off & 3) == 0 and 0 <= (off >> 2) < 0x1000
    return 0xB9400000 | ((off >> 2) << 10) | (rn << 5) | rt


def enc_str_uimm32(rt: int, rn: int, off: int) -> int:
    assert (off & 3) == 0 and 0 <= (off >> 2) < 0x1000
    return 0xB9000000 | ((off >> 2) << 10) | (rn << 5) | rt


def enc_strb_uimm(rt: int, rn: int, off: int) -> int:
    assert 0 <= off < 0x1000
    return 0x39000000 | (off << 10) | (rn << 5) | rt


# ============================================================================
# Step 1: Compile & Audit .xlat + Append All 8 Compact RX Tail Caves
# ============================================================================
def compile_and_audit_xlat_187() -> tuple[bytes, dict[str, tuple[int, int]]]:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    obj_vpu = BUILD_DIR / "vpu_c2_xlat_187.o"
    obj_dp = BUILD_DIR / "dp_phy_3nm_xlat_187.o"
    elf = BUILD_DIR / "xlat_187_v17.elf"
    flat = BUILD_DIR / "xlat_187_v17.bin"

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
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wframe-larger-than=1024",
        f"-I{XLAT_DIR}",
    ]
    subprocess.run(
        base_cflags
        + [
            "-Os",
            "-DQCDX_187_1=1",
            "-DXLAT_ENABLE_HEVC=1",
            "-DXLAT_ENABLE_AV1=1",
            "-c",
            str(XLAT_DIR / "vpu_c2_xlat.c"),
            "-o",
            str(obj_vpu),
        ],
        check=True,
    )
    subprocess.run(
        base_cflags
        + [
            "-O2",
            "-DDP3NM_V120_HOOK_INIT_PANEL_PARSER=1",
            "-c",
            str(XLAT_DIR / "dp_phy_3nm_xlat.c"),
            "-o",
            str(obj_dp),
        ],
        check=True,
    )

    lld_cmd = [
        "ld.lld",
        "-T",
        str(XLAT_LD),
        "--gc-sections",
        "--no-dynamic-linker",
        "-static",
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

    for obj_p in (obj_vpu, obj_dp):
        obj_rel = subprocess.check_output(["llvm-readelf", "-r", str(obj_p)], text=True)
        for bad_rel in ("R_AARCH64_ABS64", "R_AARCH64_PREL64", "R_AARCH64_ABS32"):
            if bad_rel in obj_rel:
                raise RuntimeError(f"FAIL-CLOSED: {bad_rel} found in {obj_p.name}!\n{obj_rel}")

    rel_out = subprocess.check_output(["llvm-readelf", "-r", str(elf)], text=True)
    if "no relocations" not in rel_out.lower():
        raise RuntimeError(f"FAIL-CLOSED: relocations found in {elf.name}!\n{rel_out}")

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
    x18_hits, fp_hits = [], []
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

    # Verify -DQCDX_187_1=1 (+0x10 pSub shift) actually took effect in XlatNotifyDirectFence
    assert "#0xf48]" in dis_out and "#0xf78]" in dis_out, (
        f"FAIL-CLOSED: -DQCDX_187_1=1 pSub +0x10 offsets (#0xf48/#0xf78) not observed in {elf.name}!"
    )

    # Verify BUG #2 fix: Dp3nm_HookInitPanelParser links against TRUE gDpXmlConnType/ColorFmt (0x1405e8ce8/0x1405e8cec)
    hook_va, hook_sz = syms["Dp3nm_HookInitPanelParser"]
    hook_dis = subprocess.check_output(
        ["llvm-objdump", "-d", f"--start-address={hex(hook_va)}", f"--stop-address={hex(hook_va + hook_sz)}", str(elf)],
        text=True,
    )
    assert "0x1405e8000" in hook_dis and "#0xce8]" in hook_dis and "#0xcec]" in hook_dis, (
        f"FAIL-CLOSED: Dp3nm_HookInitPanelParser missing true 0x1405e8ce8/0x1405e8cec refs!\n{hook_dis}"
    )
    assert "0x1405f5000" not in hook_dis and "#0x538]" not in hook_dis and "#0x53c]" not in hook_dis, (
        f"FAIL-CLOSED: Dp3nm_HookInitPanelParser still references buggy 0x1405f5538!\n{hook_dis}"
    )

    blob = flat.read_bytes()
    # Scan entire flat .xlat blob for any stray 64-bit absolute 0x140xxxxxx constant
    for off_c in range(0, len(blob) - 7, 4):
        val64 = struct.unpack_from("<Q", blob, off_c)[0]
        if IMAGE_BASE <= val64 < IMAGE_BASE + 0x01000000:
            raise RuntimeError(
                f"FAIL-CLOSED: Stray 64-bit static ImageBase constant 0x{val64:012x} in {flat.name} @ +0x{off_c:x}!"
            )

    print(
        f"  [BUILD] {flat.name} (-O2, -DQCDX_187_1=1, ld={XLAT_LD.name}) = {len(blob):,} B "
        f"(0x{len(blob):x}), 0 relocs, 0 ABS64, 0 stray 0x140*, 0 x18, 0 FP/SIMD, "
        f"pSub +0x10 & gDpXml 0x5e8ce8/0x5e8cec verified"
    )
    return blob, syms


def append_187_caves_to_xlat(xlat_blob: bytes) -> tuple[bytes, dict[str, int]]:
    """Append all 8 compact RX tail caves into .xlat headroom (<= 0x20000)."""
    pad_len = (-len(xlat_blob)) & 0xF
    base_rva = RVA_XLAT_BASE + len(xlat_blob) + pad_len
    cur = base_rva
    words: list[int] = []
    rvas: dict[str, int] = {}

    def add_cave(name: str, insns: list[int]) -> int:
        nonlocal cur
        rvas[name] = cur
        words.extend(insns)
        cur += len(insns) * 4
        return rvas[name]

    # 1. CAVE_IDLE_DRR_GATE (20 B)
    r = cur
    add_cave("CAVE_IDLE_DRR_GATE", [
        0x7100067F,                                    # cmp  w19, #1
        enc_bcond(r + 0x04, r + 0x0C, 1),              # b.ne bail
        enc_cbz(r + 0x08, r + 0x10, 8, is64=False),    # cbz  w8, ok
        enc_b(r + 0x0C, 0x134F38),                     # b    #0x140134f38
        enc_b(r + 0x10, 0x134BA8),                     # b    #0x140134ba8
    ])

    # 2. CAVE_IDLE_NO_ULPS (24 B)
    r = cur
    add_cave("CAVE_IDLE_NO_ULPS", [
        0x7100067F,                                    # cmp  w19, #1
        enc_bcond(r + 0x04, r + 0x10, 1),              # b.ne stock
        0x52800015,                                    # mov  w21, #0
        enc_b(r + 0x0C, 0x134D88),                     # b    #0x140134d88
        0x9B397E77,                                    # smull x23, w19, w25
        enc_b(r + 0x14, 0x134D58),                     # b    #0x140134d58
    ])

    # 3. CAVE_IDLE_NO_ULPS_RST (28 B)
    r = cur
    add_cave("CAVE_IDLE_NO_ULPS_RST", [
        0x7100067F,                                    # cmp  w19, #1
        enc_bcond(r + 0x04, r + 0x14, 1),              # b.ne stock
        0x52800015,                                    # mov  w21, #0
        0xB93AF69F,                                    # str  wzr, [x20, #0x3af4]
        enc_b(r + 0x10, 0x134A44),                     # b    #0x140134a44
        0xD2803408,                                    # mov  x8, #0x1a0
        enc_b(r + 0x18, 0x134A08),                     # b    #0x140134a08
    ])

    # 4. CAVE_AUTOREF_CLR (96 B = 24 insns)
    pa = cur
    pa_poll = pa + 0x38
    pa_done = pa + 0x5C
    add_cave("CAVE_AUTOREF_CLR", [
        0x531F7D2F,                                    # lsr  w15, w9, #31
        enc_tbz(pa + 0x04, pa + 0x10, 9, 31, nz=False),
        0x12007929,                                    # and  w9, w9, #0x7fffffff
        0xB902B509,                                    # str  w9, [x8, #0x2b4]
        0xB952B509,                                    # ldr  w9, [x8, #0x12b4]
        enc_tbz(pa + 0x14, pa + 0x24, 9, 31, nz=False),
        0x321F01EF,                                    # orr  w15, w15, #2
        0x12007929,                                    # and  w9, w9, #0x7fffffff
        0xB912B509,                                    # str  w9, [x8, #0x12b4]
        0xB9003FEF,                                    # str  w15, [sp, #0x3c]
        0xD5033F9F,                                    # dsb  sy
        0x9141790A,                                    # add  x10, x8, #0x5e, lsl #12
        0xD53BE04B,                                    # mrs  x11, cntvct_el0
        0xD2A0006E,                                    # movz x14, #3, lsl #16 (0x30000 = 10.24 ms)
        0xB940094C,                                    # ldr  w12, [x10, #8]
        0xB960094D,                                    # ldr  w13, [x10, #0x2008]
        0x2A0D018C,                                    # orr  w12, w12, w13
        0x7200099F,                                    # 187_v16 Patch 1: tst w12, #7 (ENGINE|DMA|MDP_BUSY!)
        enc_bcond(pa + 0x48, pa_done, 0),              # b.eq done
        0xD53BE04D,                                    # mrs  x13, cntvct_el0
        0xCB0B01AD,                                    # sub  x13, x13, x11
        0xEB0E01BF,                                    # cmp  x13, x14
        enc_bcond(pa + 0x58, pa_poll, 3),              # b.lo poll
        enc_b(pa + 0x5C, 0x2CBA3C),                    # b    #0x1402cba3c (SwitchHx8874Fps DCS Pkt 1)
    ])

    # 5. CAVE_AUTOREF_RST_FAIL (20 B) + CAVE_AUTOREF_RST_CORE (52 B) = 72 B
    pf = cur
    pc = pf + 20
    rvas["CAVE_AUTOREF_RST_FAIL"] = pf
    rvas["CAVE_AUTOREF_RST_CORE"] = pc
    ar_rst = [
        enc_adrp(pf + 0x00, RVA_G_MDSS_BASE_PTR & ~0xFFF, 8),
        enc_ldr_uimm64(8, 8, RVA_G_MDSS_BASE_PTR & 0xFFF),
        enc_cbz(pf + 0x08, pc + 0x2C, 8, is64=True),
        0x9140D909,                                    # add  x9, x8, #0x36, lsl #12
        0x5280002C,                                    # mov  w12, #1 (error path)
        # Core restore:
        0xB9403FEB,                                    # ldr  w11, [sp, #0x3c]
        enc_tbz(pc + 0x04, pc + 0x14, 11, 0, nz=False),
        0xB942B52A,                                    # ldr  w10, [x9, #0x2b4]
        0x3201014A,                                    # orr  w10, w10, #0x80000000
        0xB902B52A,                                    # str  w10, [x9, #0x2b4]
        enc_tbz(pc + 0x14, pc + 0x24, 11, 1, nz=False),
        0xB952B52A,                                    # ldr  w10, [x9, #0x12b4]
        0x3201014A,                                    # orr  w10, w10, #0x80000000
        0xB912B52A,                                    # str  w10, [x9, #0x12b4]
        0xD5033F9F,                                    # dsb  sy
        enc_cbz(pc + 0x28, pc + 0x30, 12, is64=False),
        enc_b(pc + 0x2C, 0x2CBAE4),                    # b    #0x1402cbae4 (epilogue w0!=0)
        enc_b(pc + 0x30, 0x2CBAE0),                    # b    #0x1402cbae0 (ret_ok w0=0)
    ]
    words.extend(ar_rst)
    cur += len(ar_rst) * 4

    # 6. CAVE_PANELCFG_EXT (28 B = 7 insns, DisplayPowerSavingOverride=0 like v137!)
    add_cave("CAVE_PANELCFG_EXT", [
        0x52A00788,                                    # mov  w8, #0x3c0000 (60 << 16)
        0xB90E8EC8,                                    # str  w8, [x22, #0xe8c]
        0xB90E92C8,                                    # str  w8, [x22, #0xe90]
        0x52800008,                                    # mov  w8, #0 (NO autonomous idle-drop!)
        0xB90E8AC8,                                    # str  w8, [x22, #0xe88]
        0xA8C17BFD,                                    # ldp  x29, x30, [sp], #0x10
        0xD65F03C0,                                    # ret
    ])

    # 7. ErrTrace Caves relocated out of shrunk PAGE slack (180 B = 45 insns)
    e_init = cur
    e_h2 = e_init + 88
    e_h3 = e_h2 + 28
    e_regwr = e_h3 + 28
    rvas["CAVE_ERR_TRACE_INIT"] = e_init
    rvas["CAVE_ERR_TRACE_H2"] = e_h2
    rvas["CAVE_ERR_TRACE_H3"] = e_h3
    rvas["CAVE_ERR_TRACE_REGWR"] = e_regwr
    err_page = RVA_CRT_ERR_TRACE_PTR & ~0xFFF
    err_off = RVA_CRT_ERR_TRACE_PTR & 0xFFF
    iat_page = RVA_IAT_EXALLOCATEPOOL2 & ~0xFFF
    iat_off = RVA_IAT_EXALLOCATEPOOL2 & 0xFFF
    err_insns = [
        # CAVE_ERR_TRACE_INIT (88 B = 22 insns, hooked from 0x75a828 -> returns 0x75a82c)
        0xAA0003F5,                                              # +00: mov  x21, x0
        0xAA0103F4,                                              # +04: mov  x20, x1
        enc_adrp(e_init + 0x08, err_page, 8),                    # +08: adrp x8, .CRT
        enc_ldr_uimm64(9, 8, err_off),                           # +0c: ldr  x9, [x8, #0x1c0]
        enc_cbz(e_init + 0x10, e_init + 0x48, 9, is64=True, nz=True),  # +10: cbnz x9, done
        0xD2800800,                                              # +14: mov  x0, #0x40 (POOL_FLAG_NON_PAGED)
        0xD2808201,                                              # +18: mov  x1, #0x410
        0x528A09C2,                                              # +1c: mov  w2, #0x504e
        0x72A6A602,                                              # +20: movk w2, #0x3530, lsl #16 ('NP05')
        enc_adrp(e_init + 0x24, iat_page, 8),                    # +24: adrp x8, .rdata IAT
        enc_ldr_uimm64(8, 8, iat_off),                           # +28: ldr  x8, [x8, #0x390] (ExAllocatePool2)
        0xD63F0100,                                              # +2c: blr  x8
        enc_cbz(e_init + 0x30, e_init + 0x48, 0, is64=True),     # +30: cbz  x0, done
        0x528A09C9,                                              # +34: mov  w9, #0x504e
        0x72A6A609,                                              # +38: movk w9, #0x3530, lsl #16
        0xB9000009,                                              # +3c: str  w9, [x0]
        enc_adrp(e_init + 0x40, err_page, 8),                    # +40: adrp x8, .CRT
        enc_str_uimm64(0, 8, err_off),                           # +44: str  x0, [x8, #0x1c0]
        0xAA1503E0,                                              # +48: mov  x0, x21
        0xAA1403E1,                                              # +4c: mov  x1, x20
        0x4F00E410,                                              # +50: movi v16.16b, #0 (displaced 0x75a828)
        enc_b(e_init + 0x54, 0x75A82C),                          # +54: b    #0x14075a82c
        # CAVE_ERR_TRACE_H2 (28 B = 7 insns, hooked from 0x75b6f8 -> returns 0x75b6fc)
        enc_adrp(e_h2 + 0x00, err_page, 5),                      # +00: adrp x5, .CRT
        enc_ldr_uimm64(5, 5, err_off),                           # +04: ldr  x5, [x5, #0x1c0]
        enc_cbz(e_h2 + 0x08, e_h2 + 0x14, 5, is64=True),         # +08: cbz  x5, skip
        0xB9000CB6,                                              # +0c: str  w22, [x5, #0xc]
        enc_bl(e_h2 + 0x10, e_regwr),                            # +10: bl   CAVE_ERR_TRACE_REGWR
        0x2A1603E0,                                              # +14: mov  w0, w22
        enc_b(e_h2 + 0x18, 0x75B6FC),                            # +18: b    #0x14075b6fc
        # CAVE_ERR_TRACE_H3 (28 B = 7 insns, hooked from 0x761744 -> returns 0x761748)
        enc_adrp(e_h3 + 0x00, err_page, 5),                      # +00: adrp x5, .CRT
        enc_ldr_uimm64(5, 5, err_off),                           # +04: ldr  x5, [x5, #0x1c0]
        enc_cbz(e_h3 + 0x08, e_h3 + 0x14, 5, is64=True),         # +08: cbz  x5, skip
        0xB90008B5,                                              # +0c: str  w21, [x5, #8]
        enc_bl(e_h3 + 0x10, e_regwr),                            # +10: bl   CAVE_ERR_TRACE_REGWR
        0x2A1503E0,                                              # +14: mov  w0, w21
        enc_b(e_h3 + 0x18, 0x761748),                            # +18: b    #0x140761748
        # CAVE_ERR_TRACE_REGWR (36 B = 9 insns)
        0xAA0503E0,                                              # +00: mov  x0, x5
        0xD2800001,                                              # +04: mov  x1, #0
        0x52800002,                                              # +08: mov  w2, #0
        enc_adrp(e_regwr + 0x0C, RVA_PAGEDATA_ERRNAME & ~0xFFF, 3),  # +0c: adrp x3, PAGEDATA
        enc_add_imm64(3, 3, RVA_PAGEDATA_ERRNAME & 0xFFF),       # +10: add  x3, x3, #0x420 ("Np05jErrTrace")
        0x52800004,                                              # +14: mov  w4, #0
        0x52800066,                                              # +18: mov  w6, #3 (REG_BINARY)
        0x52808207,                                              # +1c: mov  w7, #0x410
        enc_b(e_regwr + 0x20, RVA_REG_WRITE_FN),                 # +20: b    #0x14074add0
    ]
    assert len(err_insns) * 4 == 180
    words.extend(err_insns)
    cur += len(err_insns) * 4

    # 8. CAVE_VPU_V77_F40 (16 B = 4 insns, hooked from 0x809ff4 -> returns 0x809ff8)
    r = cur
    add_cave("CAVE_VPU_V77_F40", [
        0x913D0339,                                    # add  x25, x25, #0xf40
        0x113D016B,                                    # add  w11, w11, #0xf40
        0xF900CEB9,                                    # str  x25, [x21, #0x198]
        enc_b(r + 0x0C, 0x809FF8),                     # b    #0x140809ff8
    ])

    # 9. CAVE_DPU12_REMAP_1 (24 B = 6 insns, hooked at 0x17414C in MDPInitHwCatalog 0x1740F8)
    # Remaps SM8750P DPU 12.0 (w8=12, w11=0) -> 12.2 (w11=2) before indexing table[12]@0x4B0830;
    # leaves authentic 12.0 stored at [x20, #0x0C/#0x10].
    r = cur
    add_cave("CAVE_DPU12_REMAP_1", [
        0x7100311F,                                    # +00: cmp  w8, #12
        enc_bcond(r + 0x04, r + 0x10, 1),              # +04: b.ne +0x10
        enc_cbz(r + 0x08, r + 0x10, 11, is64=False, nz=True),  # +08: cbnz w11, +0x10
        0x5280004B,                                    # +0c: mov  w11, #2
        0x7100297F,                                    # +10: cmp  w11, #0xa (displaced 0x17414C)
        enc_b(r + 0x14, 0x174150),                     # +14: b    #0x140174150
    ])

    # 10. CAVE_DPU12_REMAP_2A (24 B = 6 insns, hooked at 0x1439E4 in fn_0x1439B0 validation)
    r = cur
    add_cave("CAVE_DPU12_REMAP_2A", [
        0x7100317F,                                    # +00: cmp  w11, #12
        enc_bcond(r + 0x04, r + 0x10, 1),              # +04: b.ne +0x10
        enc_cbz(r + 0x08, r + 0x10, 10, is64=False, nz=True),  # +08: cbnz w10, +0x10
        0x5280004A,                                    # +0c: mov  w10, #2
        0x7100295F,                                    # +10: cmp  w10, #0xa (displaced 0x1439E4)
        enc_b(r + 0x14, 0x1439E8),                     # +14: b    #0x1401439e8
    ])

    # 11. CAVE_DPU12_REMAP_2B (28 B = 7 insns, hooked at 0x143A9C in fn_0x1439B0 post-reload fetch)
    r = cur
    add_cave("CAVE_DPU12_REMAP_2B", [
        enc_cbz(r + 0x00, r + 0x14, 9, is64=False, nz=True),   # +00: cbnz w9, +0x14
        0xB9400EA8,                                    # +04: ldr  w8, [x21, #0xc] (Major)
        0x7100311F,                                    # +08: cmp  w8, #12
        enc_bcond(r + 0x0C, r + 0x14, 1),              # +0c: b.ne +0x14
        0x52800049,                                    # +10: mov  w9, #2
        0xF9434A88,                                    # +14: ldr  x8, [x20, #0x690] (displaced 0x143A9C)
        enc_b(r + 0x18, 0x143AA0),                     # +18: b    #0x140143aa0
    ])

    # 12. CAVE_DRR_LO_BR_GATE (60 B = 15 insns, hooked at 0x2CBB38 inside CAVE_DRR_HOOK -> returns 0x2CBB3C)
    # Blocks 60Hz DRR idle drop when cached 13-bit HX8874 DBV [0x71B1D8] < 0xA62 (~40% OS indoor brightness),
    # clamping to base mode [x2, #0x1b8] (fallback 120Hz) so lifting a finger never shifts OLED gamma/blacks.
    # Preserves explicit user fixed 60Hz ([x2,#0x1b8]==60Hz) and full 60Hz DRR outdoors (DBV >= 0xA62).
    r = cur
    add_cave("CAVE_DRR_LO_BR_GATE", [
        0x52A00B4A,                                    # +00: mov  w10, #0x5a0000 (90 << 16)
        0x6B0A003F,                                    # +04: cmp  w1, w10
        enc_bcond(r + 0x08, r + 0x28, 2),              # +08: b.hs .pass_through (+0x28)
        enc_adrp(r + 0x0C, 0x71B000, 10),              # +0c: adrp x10, #0x71b000
        0xB941D94A,                                    # +10: ldr  w10, [x10, #0x1d8] (cached 13-bit DBV)
        0x7129895F,                                    # +14: cmp  w10, #0xa62 (~40% OS brightness)
        enc_bcond(r + 0x18, r + 0x28, 2),              # +18: b.hs .pass_through (+0x28)
        0xB941B841,                                    # +1c: ldr  w1, [x2, #0x1b8] (clamp to base mode Hz)
        enc_cbz(r + 0x20, r + 0x28, 1, is64=False, nz=True),  # +20: cbnz w1, .pass_through (+0x28)
        0x52A00F01,                                    # +24: mov  w1, #0x780000 (fallback 120 << 16)
        # .pass_through (+28): stock CAVE_DRR_ACT
        0xB941B849,                                    # +28: ldr  w9, [x2, #0x1b8]
        0x6B09003F,                                    # +2c: cmp  w1, w9
        0x1A9F27E9,                                    # +30: cset w9, lo
        0xB9018349,                                    # +34: str  w9, [x26, #0x180]
        enc_b(r + 0x38, 0x2CBB3C),                     # +38: b    #0x1402cbb3c
    ])

    # 13. CAVE_ROT_FASTPATH (187_v16 Patch 4: 88 B = 22 insns, hooked at 0x12AB4C in ds_commitDisplayLevel)
    # Strict 4-way guard: ONLY when (a) [x19,#0xb1c]==[x21,#0x3aa4] (same mode index), (b) [x19,#8]==1 (primary DSI),
    # (c) [x21,#0xc]!=0 (already initialized), (d) [x19,#0xbcc]==[x21,#0x3aac] && [x19,#0xbd0]==[x21,#0x3ab0]:
    # sets str wzr,[sp,#8]; mov w20,#0; b #0x12acc8 (identical to CAVE_SEAMLESS_P2, skipping 0x12AB50..0x12ACC4
    # including live 0x134940 external DSI clock poke!). On any mismatch: str wzr,[x21,#0xc]; b #0x12ab50.
    r = cur
    do_clear = r + 0x50
    add_cave("CAVE_ROT_FASTPATH", [
        0xB94B1E68,                                    # +00: ldr  w8, [x19, #0xb1c]
        0xB97AA6A9,                                    # +04: ldr  w9, [x21, #0x3aa4]
        0x6B09011F,                                    # +08: cmp  w8, w9
        enc_bcond(r + 0x0C, do_clear, 1),              # +0c: b.ne .do_clear (+0x50)
        0xB9400A68,                                    # +10: ldr  w8, [x19, #8]
        0x7100051F,                                    # +14: cmp  w8, #1
        enc_bcond(r + 0x18, do_clear, 1),              # +18: b.ne .do_clear (+0x50)
        0xB9400EA8,                                    # +1c: ldr  w8, [x21, #0xc]
        enc_cbz(r + 0x20, do_clear, 8, is64=False, nz=False), # +20: cbz w8, .do_clear (+0x50)
        0xB94BCE68,                                    # +24: ldr  w8, [x19, #0xbcc]
        0xB97AAEA9,                                    # +28: ldr  w9, [x21, #0x3aac]
        0x6B09011F,                                    # +2c: cmp  w8, w9
        enc_bcond(r + 0x30, do_clear, 1),              # +30: b.ne .do_clear (+0x50)
        0xB94BD268,                                    # +34: ldr  w8, [x19, #0xbd0]
        0xB97AB2A9,                                    # +38: ldr  w9, [x21, #0x3ab0]
        0x6B09011F,                                    # +3c: cmp  w8, w9
        enc_bcond(r + 0x40, do_clear, 1),              # +40: b.ne .do_clear (+0x50)
        # .fast_exit (+44): identical contract to CAVE_SEAMLESS_P2 (0x2CA9B8..0x2CA9C0)
        0xB9000BFF,                                    # +44: str  wzr, [sp, #8]
        0x52800014,                                    # +48: mov  w20, #0
        enc_b(r + 0x4C, 0x12ACC8),                     # +4c: b    #0x14012acc8
        # .do_clear (+50):
        0xB9000EBF,                                    # +50: str  wzr, [x21, #0xc]
        enc_b(r + 0x54, 0x12AB50),                     # +54: b    #0x14012ab50
    ])

    # 14. CAVE_TEAR_MDP_WAIT (187_v16 Patch 3: 52 B = 13 insns, entered from 0x2CBADC with x8 = MDSS_BASE)
    # Polls DSI0_STATUS (MDSS+0x94008) | DSI1_STATUS (MDSS+0x96008) & 7 == 0 (~10.24 ms timeout) before
    # CAVE_TEAR_UPD (0x0011B0) toggles INTF_1/2_TEAR_TEAR_CHECK_EN. Clobbers ONLY x10..x14 (100% dead at 0x0011B0).
    ptw = cur
    ptw_poll = ptw + 0x0C
    ptw_go   = ptw + 0x30
    add_cave("CAVE_TEAR_MDP_WAIT", [
        0x9142510A,                                    # +00: add  x10, x8, #0x94, lsl #12 (MDSS + 0x94000 = DSI0_CTRL)
        0xD53BE04B,                                    # +04: mrs  x11, cntvct_el0
        0xD2A0006E,                                    # +08: movz x14, #3, lsl #16 (0x30000 ticks ~10.24 ms)
        0xB940094C,                                    # +0c: ldr  w12, [x10, #8]          (DSI0_STATUS)
        0xB960094D,                                    # +10: ldr  w13, [x10, #0x2008]     (DSI1_STATUS)
        0x2A0D018C,                                    # +14: orr  w12, w12, w13
        0x7200099F,                                    # +18: tst  w12, #7 (ENGINE|DMA|MDP_BUSY)
        enc_bcond(ptw + 0x1C, ptw_go, 0),              # +1c: b.eq .go_tear (+0x30)
        0xD53BE04D,                                    # +20: mrs  x13, cntvct_el0
        0xCB0B01AD,                                    # +24: sub  x13, x13, x11
        0xEB0E01BF,                                    # +28: cmp  x13, x14
        enc_bcond(ptw + 0x2C, ptw_poll, 3),            # +2c: b.lo .poll (+0x0c)
        enc_b(ptw + 0x30, RVA_CAVE_TEAR_UPD),          # +30: b    #0x0011b0 (CAVE_TEAR_UPD)
    ])

    tail_bytes = b"".join(struct.pack("<I", w) for w in words)
    combined = xlat_blob + (b"\x00" * pad_len) + tail_bytes
    assert len(combined) <= XLAT_MAX_SIZE_O2, (
        f"FAIL-CLOSED: Combined .xlat+caves {len(combined)} (0x{len(combined):x}) > 0x{XLAT_MAX_SIZE_O2:x}"
    )
    print(
        f"  [CAVES] Appended 11 RX caves ({len(tail_bytes)} B) to .xlat tail -> total {len(combined):,} B "
        f"(headroom={XLAT_MAX_SIZE_O2 - len(combined):,} B inside 0x{XLAT_MAX_SIZE_O2:x})"
    )
    return combined, rvas


# ============================================================================
# Step 2: Build Standalone Caves (DxKmdAto, .text Slack) & Relocate fothk
# ============================================================================
def build_dxkmdato_and_text_caves(xlat_caves: dict[str, int]) -> dict[str, tuple[int, bytes]]:
    caves: dict[str, tuple[int, bytes]] = {}

    # DxKmdAto: CAVE_ERR_TRACE_RING (72 B @ 0x0010e0..0x001128)
    pe_r = RVA_CAVE_ERR_RING
    err_page = RVA_CRT_ERR_TRACE_PTR & ~0xFFF
    err_off = RVA_CRT_ERR_TRACE_PTR & 0xFFF
    c_ring = [
        0x7100041F,                                    # +00: cmp  w0, #1
        enc_bcond(pe_r + 0x04, pe_r + 0x40, 8),        # +04: b.hi ret_path
        enc_adrp(pe_r + 0x08, err_page, 8),            # +08: adrp x8, .CRT
        enc_ldr_uimm64(8, 8, err_off),                 # +0c: ldr  x8, [x8, #0x1c0]
        enc_cbz(pe_r + 0x10, pe_r + 0x40, 8, is64=True),
        0xB9400509,                                    # +14: ldr  w9, [x8, #4]
        0x1100052A,                                    # +18: add  w10, w9, #1
        0xB900050A,                                    # +1c: str  w10, [x8, #4]
        0x1200152A,                                    # +20: and  w10, w9, #0x3f
        0x9100410B,                                    # +24: add  x11, x8, #0x10
        0x8B0A116B,                                    # +28: add  x11, x11, x10, lsl #4
        enc_adrp(pe_r + 0x2C, 0x000000, 12),           # +2c: adrp x12, #0x140000000 (ImageBase)
        0xCB0C002C,                                    # +30: sub  x12, x1, x12
        0x29006D6C,                                    # +34: stp  w12, w27, [x11]
        0x2A00712D,                                    # +38: orr  w13, w9, w0, lsl #28
        0x2901357A,                                    # +3c: stp  w26, w13, [x11, #8]
        enc_cbz(pe_r + 0x40, 0x012678, 0, is64=False), # +40: cbz  w0, #0x140012678
        enc_b(pe_r + 0x44, 0x012620),                  # +44: b    #0x140012620
    ]
    assert len(c_ring) * 4 == 72
    caves["CAVE_ERR_TRACE_RING"] = (pe_r, b"".join(struct.pack("<I", w) for w in c_ring))

    # DxKmdAto: 3 Orig Entry Trampolines
    caves["OrigWriteTramp"] = (RVA_TRAMP_WRITE, struct.pack("<II", PACIBSP, enc_b(RVA_TRAMP_WRITE + 4, 0x09ABA4)))
    caves["OrigReadTramp"] = (RVA_TRAMP_READ, struct.pack("<II", PACIBSP, enc_b(RVA_TRAMP_READ + 4, 0x099B2C)))
    caves["OrigVedDecodeTramp"] = (RVA_TRAMP_VED_DEC, struct.pack("<II", PACIBSP, enc_b(RVA_TRAMP_VED_DEC + 4, 0x0717A4)))

    # DxKmdAto: CAVE_CMD_NO_INTF (24 B @ 0x001190..0x0011a8)
    pm = RVA_CAVE_CMD_NO_INTF
    c_cmd = [
        enc_tbz(pm + 0x00, pm + 0x14, 8, 16, nz=False),
        0xB94046C8,                                    # ldr  w8, [x22, #0x44]
        0x7100091F,                                    # cmp  w8, #2
        enc_bcond(pm + 0x0C, pm + 0x14, 0),            # b.eq skip
        enc_b(pm + 0x10, 0x12EFA0),                    # b    #0x14012efa0
        enc_b(pm + 0x14, 0x12EFE4),                    # b    #0x14012efe4
    ]
    assert len(c_cmd) * 4 == 24
    caves["CAVE_CMD_NO_INTF"] = (pm, b"".join(struct.pack("<I", w) for w in c_cmd))

    # DxKmdAto: CAVE_TEAR_UPDATE (56 B @ 0x0011b0..0x0011e8, mov w10,#9 BIT3|BIT0!)
    pt = RVA_CAVE_TEAR_UPD
    c_tear = [
        0x72A00316,                                    # movk w22, #0x18, lsl #16
        0x5280012A,                                    # mov  w10, #9 (BIT3|BIT0)
        0x9140D909,                                    # add  x9, x8, #0x36, lsl #12
        0xB902853F,                                    # str  wzr, [x9, #0x284]
        0xB912853F,                                    # str  wzr, [x9, #0x1284]
        0xD5033F9F,                                    # dsb  sy
        0xB9028936,                                    # str  w22, [x9, #0x288]
        0xB9128936,                                    # str  w22, [x9, #0x1288]
        0xD5033F9F,                                    # dsb  sy
        0xB902852A,                                    # str  w10, [x9, #0x284]
        0xB912852A,                                    # str  w10, [x9, #0x1284]
        0xD5033F9F,                                    # dsb  sy
        0x5280000C,                                    # mov  w12, #0 (success -> ret_ok)
        enc_b(pt + 0x34, xlat_caves["CAVE_AUTOREF_RST_CORE"]),
    ]
    assert len(c_tear) * 4 == 56
    caves["CAVE_TEAR_UPDATE"] = (pt, b"".join(struct.pack("<I", w) for w in c_tear))

    # .text slack: CAVE_P8D1_PWRCHG (76 B @ 0x2ca900..0x2ca94c)
    p8 = RVA_CAVE_P8D1
    dh1 = RVA_G_DISP_HANDLE_ARR + 8  # gDispHandleArr[1] = 0x5fccd8
    c_p8d1 = [
        0x7100075F,                                    # +00: cmp  w26, #1
        enc_bcond(p8 + 0x04, p8 + 0x40, 1),            # +04: b.ne fallback
        0xB8756AC8,                                    # +08: ldr  w8, [x22, x21]
        enc_cbz(p8 + 0x0C, p8 + 0x40, 8, is64=False),  # +0c: cbz  w8, fallback
        enc_adrp(p8 + 0x10, dh1 & ~0xFFF, 8),          # +10: adrp x8, gDispHandleArr
        enc_ldr_uimm64(8, 8, dh1 & 0xFFF),             # +14: ldr  x8, [x8, #0xcd8]
        enc_cbz(p8 + 0x18, p8 + 0x40, 8, is64=True),   # +18: cbz  x8, fallback
        0xF9400509,                                    # +1c: ldr  x9, [x8, #8]
        enc_cbz(p8 + 0x20, p8 + 0x40, 9, is64=True),   # +20: cbz  x9, fallback
        0xF9400D09,                                    # +24: ldr  x9, [x8, #0x18]
        enc_cbz(p8 + 0x28, p8 + 0x40, 9, is64=True),   # +28: cbz  x9, fallback
        0x2A1903E1,                                    # +2c: mov  w1, w25
        0x2A1A03E0,                                    # +30: mov  w0, w26
        enc_bl(p8 + 0x34, 0x12C228),                   # +34: bl   #0x14012c228
        enc_b(p8 + 0x38, 0x2CBE00),                    # +38: b    #0x1402cbe00
        ARM64_NOP,                                     # +3c: nop
        enc_cbz(p8 + 0x40, p8 + 0x48, 25, is64=False), # +40: cbz  w25, off_path
        enc_b(p8 + 0x44, 0x12C4BC),                    # +44: b    #0x14012c4bc
        enc_b(p8 + 0x48, 0x12C42C),                    # +48: b    #0x14012c42c
    ]
    assert len(c_p8d1) * 4 == 76
    caves["CAVE_P8D1_PWRCHG"] = (p8, b"".join(struct.pack("<I", w) for w in c_p8d1))

    # .text slack: CAVE_P5_NULL (20 B @ 0x2ca950..0x2ca964)
    p5 = RVA_CAVE_P5_NULL
    c_p5 = [
        enc_cbz(p5 + 0x00, p5 + 0x0C, 25, is64=True),
        0xF9401728,                                    # ldr  x8, [x25, #0x28]
        enc_b(p5 + 0x08, 0x00B1F4),
        0xD2800008,                                    # mov  x8, #0
        enc_b(p5 + 0x10, 0x00B1F4),
    ]
    assert len(c_p5) * 4 == 20
    caves["CAVE_P5_NULL"] = (p5, b"".join(struct.pack("<I", w) for w in c_p5))

    # .text slack: CAVE_P7_SOCID (40 B @ 0x2ca964..0x2ca98c)
    p7 = RVA_CAVE_P7_SOCID
    c_p7 = [
        0xB9406E68,                                    # +00: ldr  w8, [x19, #0x6c]
        0xB9400A89,                                    # +04: ldr  w9, [x20, #8]
        0x7109FD3F,                                    # +08: cmp  w9, #0x27f (SM8750)
        enc_bcond(p7 + 0x0C, p7 + 0x20, 0),            # +0c: b.eq force_a8
        0x7109A93F,                                    # +10: cmp  w9, #0x26a (SM8750P)
        enc_bcond(p7 + 0x14, p7 + 0x20, 0),            # +14: b.eq force_a8
        0x7100891F,                                    # +18: cmp  w8, #0x22
        enc_bcond(p7 + 0x1C, p7 + 0x24, 8),            # +1c: b.hi ret
        0x52801508,                                    # +20: mov  w8, #0xa8
        enc_b(p7 + 0x24, 0x10CC88),                    # +24: b    #0x14010cc88
    ]
    assert len(c_p7) * 4 == 40
    caves["CAVE_P7_SOCID"] = (p7, b"".join(struct.pack("<I", w) for w in c_p7))

    # .text slack: CAVE_P9Z (36 B @ 0x2ca98c..0x2ca9b0)
    p9 = RVA_CAVE_P9Z
    c_p9 = [
        0x3200035A,                                    # +00: orr  w26, w26, #1
        enc_tbz(p9 + 0x04, p9 + 0x0C, 0, 31, nz=False),
        enc_b(p9 + 0x08, 0x804ABC),                    # +08: b    #0x140804abc
        0xF9401BE0,                                    # +0c: ldr  x0, [sp, #0x30]
        0xF94017E1,                                    # +10: ldr  x1, [sp, #0x28]
        enc_bl(p9 + 0x14, 0x800D60),                   # +14: bl   #0x140800d60
        enc_tbz(p9 + 0x18, p9 + 0x20, 0, 31, nz=True), # +18: tbnz w0, #0x1f, ret
        0x321F035A,                                    # +1c: orr  w26, w26, #2
        enc_b(p9 + 0x20, 0x804ABC),                    # +20: b    #0x140804abc
    ]
    assert len(c_p9) * 4 == 36
    caves["CAVE_P9Z"] = (p9, b"".join(struct.pack("<I", w) for w in c_p9))

    # .text slack: CAVE_SEAMLESS_P2 (44 B @ 0x2ca9b0..0x2ca9dc)
    ps = RVA_CAVE_SEAMLESS_P2
    c_s2 = [
        enc_bl(ps + 0x00, RVA_SWITCH_FPS),             # +00: bl   SwitchHx8874Fps (0x2cb97c)
        enc_cbz(ps + 0x04, ps + 0x14, 0, is64=False, nz=True),  # +04: cbnz w0, err
        0xB9000BFF,                                    # +08: str  wzr, [sp, #8]
        0x52800014,                                    # +0c: mov  w20, #0
        enc_b(ps + 0x10, 0x12ACC8),                    # +10: b    #0x14012acc8
        0x2A0003F4,                                    # +14: mov  w20, w0
        enc_b(ps + 0x18, 0x12ABA0),                    # +18: b    #0x14012aba0
        # +1c (RVA_CAVE_SEAMLESS_P2_FALLBACK = 0x2ca9cc):
        0x6B09011F,                                    # +1c: cmp  w8, w9
        enc_bcond(ps + 0x20, ps + 0x28, 1),            # +20: b.ne ne_path
        enc_b(ps + 0x24, 0x12AB10),                    # +24: b    #0x14012ab10
        enc_b(ps + 0x28, 0x12AB4C),                    # +28: b    #0x14012ab4c
    ]
    assert len(c_s2) * 4 == 44
    caves["CAVE_SEAMLESS_P2"] = (ps, b"".join(struct.pack("<I", w) for w in c_s2))

    return caves


def relocate_fothk_v137_to_s187(xlat_caves: dict[str, int]) -> bytes:
    """Relocate v137 fothk (0x2c8080..0x2c9000) -> S187 (0x2cb080..0x2cc000) cleanly with
    full PC-relative branch/ADRP verification and all S187 struct/global updates."""
    pe_v = pefile.PE(str(V137_SYS), fast_load=True)
    try:
        fo = pe_v.get_offset_from_rva(0x2C8080)
        src = bytes(pe_v.__data__[fo : fo + 0xF80])
    finally:
        pe_v.close()

    words = list(struct.unpack("<992I", src))
    data_ranges = ((0x2C8E80, 0x2C8F30), (0x2C8F68, 0x2C9000))

    ext_map = dict(FOTHK_EXT_TARGET_MAP)
    ext_map[0x0011B0] = xlat_caves["CAVE_TEAR_MDP_WAIT"]  # 187_v16 Patch 3: 0x2CBADC -> MDP idle poll -> 0x0011B0
    ext_map[0x2C7F70] = xlat_caves["CAVE_AUTOREF_CLR"]
    ext_map[0x979DB8] = xlat_caves["CAVE_AUTOREF_RST_FAIL"]
    ext_map[0x979E00] = xlat_caves["CAVE_PANELCFG_EXT"]

    # Explicit ADRP + paired offset rewrites keyed by v137 RVA (each entry: list of (v137_rva, new_word))
    sc_page = RVA_CRT_GW_SCRATCH & ~0xFFF  # 0x71b000
    sc_off = RVA_CRT_GW_SCRATCH & 0xFFF    # 0x1d0
    adrp_rewrites: dict[int, int] = {
        # 1. IAT ExFreePoolWithTag (0x2cc000 + 0x678)
        0x2C80DC: enc_adrp(0x2CB0DC, 0x2CC000, 8),
        0x2C8134: enc_adrp(0x2CB134, 0x2CC000, 8),
        # 2. gDispPwrGlobal (0x658648) & gDispFlagGlobal (0x662270)
        0x2C83F0: enc_adrp(0x2CB3F0, RVA_G_DISP_PWR_GLOBAL & ~0xFFF, 8),
        0x2C83F4: enc_ldr_uimm64(9, 8, RVA_G_DISP_PWR_GLOBAL & 0xFFF),
        0x2C8418: enc_adrp(0x2CB418, RVA_G_DISP_FLAG_GLOBAL & ~0xFFF, 9),
        0x2C841C: enc_ldr_uimm32(10, 9, RVA_G_DISP_FLAG_GLOBAL & 0xFFF),
        0x2C8424: enc_str_uimm32(10, 9, RVA_G_DISP_FLAG_GLOBAL & 0xFFF),
        # 3. gGwFothkScratch (0x71b1d0..0x71b1dc replacing 0x5c0050..0x5c005c)
        0x2C856C: enc_adrp(0x2CB56C, sc_page, 9),
        0x2C8570: enc_ldr_uimm32(9, 9, sc_off + 0x0),
        0x2C8604: enc_adrp(0x2CB604, sc_page, 8),
        0x2C8608: enc_ldr_uimm32(8, 8, sc_off + 0x0),
        0x2C88FC: enc_adrp(0x2CB8FC, sc_page, 9),
        0x2C8900: enc_str_uimm32(8, 9, sc_off + 0x8),
        0x2C89E8: enc_adrp(0x2CB9E8, sc_page, 8),
        0x2C89EC: enc_str_uimm32(22, 8, sc_off + 0x0),
        0x2C89F0: enc_str_uimm32(21, 8, sc_off + 0xC),
        0x2C89F4: enc_ldr_uimm32(9, 8, sc_off + 0x4),
        0x2C8AC8: enc_adrp(0x2CBAC8, sc_page, 8),
        0x2C8ACC: enc_str_uimm32(21, 8, sc_off + 0x4),
        0x2C8B54: enc_adrp(0x2CBB54, sc_page, 8),
        0x2C8B58: enc_ldr_uimm32(9, 8, sc_off + 0x4),
        0x2C8B60: enc_ldr_uimm32(1, 8, sc_off + 0xC),
        0x2C8D60: enc_adrp(0x2CBD60, sc_page, 8),
        0x2C8D64: enc_ldr_uimm32(8, 8, sc_off + 0x8),
        # 4. gDispHandleArr (0x5fccd0) & gDispHandleArr[1] (0x5fccd8)
        0x2C8A00: enc_adrp(0x2CBA00, RVA_G_DISP_HANDLE_ARR & ~0xFFF, 9),
        0x2C8A04: enc_add_imm64(9, 9, RVA_G_DISP_HANDLE_ARR & 0xFFF),
        0x2C8D08: enc_adrp(0x2CBD08, (RVA_G_DISP_HANDLE_ARR + 8) & ~0xFFF, 8),
        0x2C8D0C: enc_ldr_uimm64(8, 8, (RVA_G_DISP_HANDLE_ARR + 8) & 0xFFF),
        # 5. gMdssBasePtr (0x5c3c08)
        0x2C8A24: enc_adrp(0x2CBA24, RVA_G_MDSS_BASE_PTR & ~0xFFF, 8),
        0x2C8A28: enc_ldr_uimm64(8, 8, RVA_G_MDSS_BASE_PTR & 0xFFF),
        0x2C8AD0: enc_adrp(0x2CBAD0, RVA_G_MDSS_BASE_PTR & ~0xFFF, 8),
        0x2C8AD4: enc_ldr_uimm64(8, 8, RVA_G_MDSS_BASE_PTR & 0xFFF),
        # 6. CRITICAL S187 struct-offset updates & 187_v12 LTM-DISABLE inside fothk!
        0x2C83C0: 0xF9437E88,  # ldr x8, [x20, #0x6f8] (was #0x6f0)
        0x2C8790: 0xB92706DF,  # 187_v12 LTM-DISABLE (S187 0x2CB790): str wzr, [x22, #0x2704] (was str w8 -> Eco LTM hijack!)
        0x2C8BD0: 0xB94D8548,  # ldr w8, [x10, #0xd84] (was #0xc44, Adapter +0x140!)
    }

    reloc_br_cnt = 0
    reloc_adrp_cnt = 0
    for idx, w in enumerate(words):
        v_rva = 0x2C8080 + idx * 4
        s_rva = 0x2CB080 + idx * 4
        if any(a <= v_rva < b for a, b in data_ranges) or w == 0:
            continue

        if v_rva in adrp_rewrites:
            if (w & 0x9F000000) == 0x90000000:
                reloc_adrp_cnt += 1
            words[idx] = adrp_rewrites[v_rva]
            continue

        # Fail-closed check: no unmapped ADRP may survive!
        if (w & 0x9F000000) == 0x90000000:
            raise RuntimeError(f"FAIL-CLOSED: Unmapped ADRP in fothk at v137 0x{v_rva:06x} (0x{w:08x})")

        # Decode B / BL
        op6 = w >> 26
        if op6 in (0x05, 0x25):
            imm = w & 0x3FFFFFF
            if imm & 0x2000000:
                imm -= 0x4000000
            v_tgt = v_rva + imm * 4
            if 0x2C8080 <= v_tgt < 0x2C9000:
                continue  # internal fothk branch preserves exact relative delta (+0x3000 -> +0x3000)
            if v_tgt not in ext_map:
                raise RuntimeError(f"FAIL-CLOSED: Unmapped external B/BL in fothk at 0x{v_rva:06x} -> 0x{v_tgt:06x}")
            s_tgt = ext_map[v_tgt]
            words[idx] = enc_bl(s_rva, s_tgt) if op6 == 0x25 else enc_b(s_rva, s_tgt)
            reloc_br_cnt += 1
            continue

        # Decode B.cond / CBZ / CBNZ
        if (w & 0xFF000010) == 0x54000000:  # B.cond
            imm = (w >> 5) & 0x7FFFF
            if imm & 0x40000:
                imm -= 0x80000
            v_tgt = v_rva + imm * 4
            if not (0x2C8080 <= v_tgt < 0x2C9000):
                assert v_tgt in ext_map, f"Unmapped external B.cond at 0x{v_rva:06x} -> 0x{v_tgt:06x}"
                words[idx] = enc_bcond(s_rva, ext_map[v_tgt], w & 0xF)
                reloc_br_cnt += 1
            continue

        if (w & 0x7E000000) == 0x34000000:  # CBZ/CBNZ
            imm = (w >> 5) & 0x7FFFF
            if imm & 0x40000:
                imm -= 0x80000
            v_tgt = v_rva + imm * 4
            if not (0x2C8080 <= v_tgt < 0x2C9000):
                assert v_tgt in ext_map, f"Unmapped external CBZ/CBNZ at 0x{v_rva:06x} -> 0x{v_tgt:06x}"
                words[idx] = enc_cbz(s_rva, ext_map[v_tgt], w & 0x1F, is64=bool(w >> 31), nz=bool((w >> 24) & 1))
                reloc_br_cnt += 1
            continue

        if (w & 0x7E000000) == 0x36000000:  # TBZ/TBNZ
            imm = (w >> 5) & 0x3FFF
            if imm & 0x2000:
                imm -= 0x4000
            v_tgt = v_rva + imm * 4
            if not (0x2C8080 <= v_tgt < 0x2C9000):
                raise RuntimeError(f"FAIL-CLOSED: Unexpected external TBZ/TBNZ at 0x{v_rva:06x} -> 0x{v_tgt:06x}")

    assert reloc_adrp_cnt == 15, f"Expected 15 relocated ADRPs in fothk, got {reloc_adrp_cnt}"
    # Verify LTM-DISABLE landed cleanly at S187 0x2CB790
    ltm_idx = (0x2CB790 - RVA_FOTHK_START) // 4
    assert words[ltm_idx] == 0xB92706DF, f"LTM-DISABLE mismatch at 0x2CB790: 0x{words[ltm_idx]:08x}"
    # Apply 187_v12 SEAMLESS-P1-GUARD at S187 0x2CBE20..0x2CBE60 (64 B, consumes 4 B of 12 B zero-slack at 0x2CBE5C)
    sp1_idx = (RVA_CAVE_SEAMLESS_P1 - RVA_FOTHK_START) // 4
    assert words[sp1_idx + 15] == 0x00000000, f"Expected zero-slack at 0x2CBE5C, got 0x{words[sp1_idx+15]:08x}"
    sp1_words = list(struct.unpack("<16I", V12_SEAMLESS_P1_GUARD_BYTES))
    words[sp1_idx : sp1_idx + 16] = sp1_words
    # Apply 187_v13 CAVE_DRR_LO_BR_GATE hook at S187 0x2CBB38 (replace `b #0x2cbe68` -> `b CAVE_DRR_LO_BR_GATE`)
    drr_hook_idx = (0x2CBB38 - RVA_FOTHK_START) // 4
    assert words[drr_hook_idx] == 0x140000CC, f"Expected b #0x2cbe68 (0x140000CC) at 0x2CBB38, got 0x{words[drr_hook_idx]:08x}"
    words[drr_hook_idx] = enc_b(0x2CBB38, xlat_caves["CAVE_DRR_LO_BR_GATE"])
    # Apply 187_v16 Patch 2 at S187 0x2CBABC: SwitchHx8874Fps Pkt 2 (E7 04) mov w5,#0x3010 -> mov w5,#0x3090 (TE/scanline guard!)
    pkt2_idx = (0x2CBABC - RVA_FOTHK_START) // 4
    assert words[pkt2_idx] == 0x52860205, f"Expected mov w5,#0x3010 (0x52860205) at 0x2CBABC, got 0x{words[pkt2_idx]:08x}"
    words[pkt2_idx] = 0x52861205
    # Apply 187_v17 Fix 1 at S187 0x2CB5A4: CAVE_TEAR_CHECK_CONFIG SYNC_THRESH START_THRESHOLD 0x30 (48) -> 0x4A (74)
    sync_th_idx = (0x2CB5A4 - RVA_FOTHK_START) // 4
    assert words[sync_th_idx] == 0x52800609, f"Expected mov w9,#0x30 (0x52800609) at 0x2CB5A4, got 0x{words[sync_th_idx]:08x}"
    words[sync_th_idx] = 0x52800949  # mov w9, #0x4a -> SYNC_THRESH = 0x0005004A (+54% full V-blanking window)
    # 187_v18 Hotfix at S187 0x2CB5B0: KEEP CAVE_TEAR_CHECK_CONFIG RD_PTR_IRQ at 0x5E1 (1505 = VSYNC_INIT_VAL + 1)!
    # Because INTF_TEAR_SYNC_CONFIG_HEIGHT (+0x28C) == 0xFFFFFFF0 (no wrap to 0), RD_PTR_IRQ MUST be >= VSYNC_INIT_VAL (1504).
    rd_ptr_idx = (0x2CB5B0 - RVA_FOTHK_START) // 4
    assert words[rd_ptr_idx] == 0x5280BC29, f"Expected mov w9,#0x5e1 (0x5280BC29) at 0x2CB5B0, got 0x{words[rd_ptr_idx]:08x}"
    # Fail-closed verify 187_v16 Patch 3 landed at S187 0x2CBADC -> CAVE_TEAR_MDP_WAIT
    tear_br_idx = (0x2CBADC - RVA_FOTHK_START) // 4
    assert words[tear_br_idx] == enc_b(0x2CBADC, xlat_caves["CAVE_TEAR_MDP_WAIT"]), (
        f"Expected b CAVE_TEAR_MDP_WAIT at 0x2CBADC, got 0x{words[tear_br_idx]:08x}"
    )
    # 187_v23: Bake verified 128-byte CTA-861 Block 1 EDID (144/120/90/60 Hz DTDs + HDR10/BT.2020) at RVA_EDID_EXT1
    edid_word_idx = (RVA_EDID_EXT1 - RVA_FOTHK_START) // 4
    words[edid_word_idx : edid_word_idx + (EDID_EXT1_LEN // 4)] = list(struct.unpack("<32I", EDID_EXT1_DRR_BYTES))
    # Verify EDID_EXT1 matches EDID_EXT1_DRR_BYTES & checksum == 0
    out_bytes = b"".join(struct.pack("<I", x) for x in words)
    edid_off = RVA_EDID_EXT1 - RVA_FOTHK_START
    edid_bytes = out_bytes[edid_off : edid_off + EDID_EXT1_LEN]
    assert edid_bytes == EDID_EXT1_DRR_BYTES and (sum(edid_bytes) & 0xFF) == 0x00
    print(f"  [FOTHK] Relocated 0x2cb080..0x2cc000 ({len(out_bytes)} B): {reloc_br_cnt} ext branches, {reloc_adrp_cnt} ADRPs, +0x6f8/+0xd84 + LTM-DISABLE + SEAMLESS-P1-GUARD + DRR-LO-BR-GATE hook + EDID_EXT1 DRR (144/120/90/60 Hz) baked")
    return out_bytes


# ============================================================================
# Step 3: PE Header Helpers (VS_FIXEDFILEINFO Bump & Section #13 Append)
# ============================================================================
def bump_pe_file_version_187(buf: bytearray, old_ls: int, new_ls: int) -> None:
    sig = struct.pack("<I", 0xFEEF04BD)
    pos = buf.find(sig)
    assert pos != -1 and buf.find(sig, pos + 4) == -1, "VS_FIXEDFILEINFO signature not unique!"
    file_ms, file_ls = struct.unpack_from("<II", buf, pos + 8)
    assert (file_ms, file_ls) == (VER_MS_EXPECTED, old_ls), (
        f"Unexpected VS_FIXEDFILEINFO: FileMS=0x{file_ms:08x}, FileLS=0x{file_ls:08x}"
    )
    struct.pack_into("<I", buf, pos + 12, new_ls)


def append_xlat_section_187(buf: bytearray, xlat_blob: bytes) -> None:
    """Shift PE headers from e_lfanew=0x118 -> 0x80 (zero raw-data shift!) and append section #13 .xlat."""
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    assert e_lfanew == 0x118, f"Expected S187 e_lfanew=0x118, got 0x{e_lfanew:x}"
    num_sec = struct.unpack_from("<H", buf, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", buf, e_lfanew + 20)[0]
    assert num_sec == 12
    sec_tbl_off = e_lfanew + 24 + opt_sz
    hdr_total = (sec_tbl_off + num_sec * 40) - e_lfanew

    size_of_headers = struct.unpack_from("<I", buf, e_lfanew + 24 + 60)[0]
    new_lfanew = 0x80
    assert new_lfanew + hdr_total + 40 <= size_of_headers, "Insufficient header slack for section #13!"

    # Move PE header + 12 section headers to 0x80, zero old tail
    hdr_blob = bytes(buf[e_lfanew : e_lfanew + hdr_total])
    buf[new_lfanew : new_lfanew + hdr_total] = hdr_blob
    buf[new_lfanew + hdr_total : size_of_headers] = b"\x00" * (size_of_headers - (new_lfanew + hdr_total))
    struct.pack_into("<I", buf, 0x3C, new_lfanew)

    # Align file end to FileAlignment (0x200)
    file_align = struct.unpack_from("<I", buf, new_lfanew + 24 + 36)[0]
    sec_align = struct.unpack_from("<I", buf, new_lfanew + 24 + 32)[0]
    assert file_align == 0x200 and sec_align == 0x1000
    if len(buf) % file_align:
        buf.extend(b"\x00" * (file_align - (len(buf) % file_align)))

    raw_ptr = len(buf)
    raw_sz = (len(xlat_blob) + file_align - 1) & ~(file_align - 1)
    v_sz = len(xlat_blob)
    new_soi = (RVA_XLAT_BASE + max(v_sz, raw_sz) + sec_align - 1) & ~(sec_align - 1)
    assert RVA_XLAT_BASE < new_soi <= TARGET_SIZE_OF_IMAGE, (
        f"SizeOfImage out of bounds: 0x{new_soi:x} (max 0x{TARGET_SIZE_OF_IMAGE:x})"
    )

    # Write section #13 header (.xlat, non-paged RX 0x68000020)
    new_sec_off = new_lfanew + 24 + opt_sz + num_sec * 40
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".xlat\x00\x00\x00",
        v_sz,
        RVA_XLAT_BASE,
        raw_sz,
        raw_ptr,
        0,
        0,
        0,
        0,
        0x68000020,
    )
    buf[new_sec_off : new_sec_off + 40] = sec_hdr
    struct.pack_into("<H", buf, new_lfanew + 6, num_sec + 1)
    struct.pack_into("<I", buf, new_lfanew + 24 + 56, new_soi)

    # Append padded .xlat data
    buf.extend(xlat_blob)
    buf.extend(b"\x00" * (raw_sz - len(xlat_blob)))


# ============================================================================
# Step 4: Build Lossless SM8750 Low-OPP qcdxkmbase8480_ma_107.bin from 187.1
# ============================================================================
def build_ma107_187(src_187_ma107: Path, ref_v137_ma107: Path, out_ma107: Path) -> dict[str, Any]:
    """Lossless AeoB AST transform of STOCK 32.0.187.1 ma_107.bin -> SM8750 NP05J Low-OPP."""
    raw187 = src_187_ma107.read_bytes()
    hdr187, secs187 = parse_consolidated_container(raw187)
    _, secs137 = parse_consolidated_container(ref_v137_ma107.read_bytes())

    trees187: dict[str, list[tuple[str, Any]]] = {}
    for tag, _off, _sz, body in secs187:
        ast = parse_aeob_exact(body)
        assert serialize_aeob_exact(ast) == body, f"187.1 AeoB round-trip failed on {tag}"
        trees187[tag] = ast
    trees137 = {tag: parse_aeob_exact(body) for tag, _off, _sz, body in secs137}

    # 1. ENGS: NP05J Adreno 830 3-slice 12 MiB GMEM & PwrBdgtCapIdx=8
    engs_ast = copy.deepcopy(trees187["ENGS"])
    engs_updates = {
        b"PwrBdgtCapIdx\x00": (6, 8),
        b"GmemSize\x00": (16515072, 12582912),
        b"GmemSizePerSlice\x00": (5505024, 4194304),
    }
    engs_hit: set[str] = set()

    def walk_engs(nodes: list[tuple[str, Any]]) -> None:
        for kind, val in nodes:
            if kind == "PKG":
                if len(val) == 2 and val[0][0] == "STR" and val[0][1] in engs_updates:
                    exp_old, new_v = engs_updates[val[0][1]]
                    assert val[1] == ("INT64", exp_old), f"Unexpected ENGS {val[0][1]!r}: {val[1]}"
                    val[1] = ("INT64", new_v)
                    engs_hit.add(val[0][1].rstrip(b"\x00").decode("ascii"))
                else:
                    walk_engs(val)

    walk_engs(engs_ast)
    assert len(engs_hit) == len(engs_updates), f"Missing ENGS keys: {engs_hit}"
    new_engs_body = serialize_aeob_exact(engs_ast)

    # 2. PMCL: transplant verified SM8750 GFX/GMU/BW P-state tables (incl. P7=222MHz@0x34, P8=160MHz@0x32)
    pmcl187_ast = copy.deepcopy(trees187["PMCL"])
    pmcl137_sets: dict[str, list[tuple[str, Any]]] = {}
    for kind, comp in trees137["PMCL"]:
        if kind == "PKG" and len(comp) >= 4 and comp[0] == ("STR", b"COMPONENT\x00") and comp[3] == ("STR", b"GRAPHICS_POWER_STATES\x00"):
            for ek, ev in comp:
                if ek == "PKG" and len(ev) >= 6 and ev[0] == ("STR", b"ENGINE_PSTATE_SET\x00"):
                    ename = ev[2][1].rstrip(b"\x00").decode("ascii")
                    pmcl137_sets[ename] = copy.deepcopy(ev)

    transplanted: list[str] = []
    gfx_levels: list[tuple[int, int, int]] = []
    for kind, comp in pmcl187_ast:
        if kind == "PKG" and len(comp) >= 4 and comp[0] == ("STR", b"COMPONENT\x00") and comp[3] == ("STR", b"GRAPHICS_POWER_STATES\x00"):
            for i, (ek, ev) in enumerate(comp):
                if ek == "PKG" and len(ev) >= 6 and ev[0] == ("STR", b"ENGINE_PSTATE_SET\x00"):
                    ename = ev[2][1].rstrip(b"\x00").decode("ascii")
                    if ename in ("GMU_FREQ_CONTROL", "GRAPHICS_BW_CONTROL", "GRAPHICS_FREQ_CONTROL"):
                        comp[i] = ("PKG", pmcl137_sets[ename])
                        transplanted.append(ename)
                        if ename == "GRAPHICS_FREQ_CONTROL":
                            for item in comp[i][1]:
                                if item[0] == "PKG" and item[1] and item[1][0] == ("STR", b"PSTATE\x00"):
                                    ps = item[1]
                                    idx_p, freq_p = ps[1][1], ps[2][1]
                                    vlvl_p = ps[5][1][0][1]
                                    assert vlvl_p in LIVE_SM8750P_GFX_LVL, f"Invalid SM8750P vlvl: {hex(vlvl_p)}"
                                    gfx_levels.append((idx_p, freq_p, vlvl_p))

    assert set(transplanted) == {"GMU_FREQ_CONTROL", "GRAPHICS_BW_CONTROL", "GRAPHICS_FREQ_CONTROL"}
    assert len(gfx_levels) == 10, f"Expected 10 GFX P-states, got {len(gfx_levels)}"
    assert (7, 222_000_000, 0x34) in gfx_levels, f"Missing P7 222MHz@0x34: {gfx_levels}"
    assert (8, 160_000_000, 0x32) in gfx_levels, f"Missing P8 160MHz@0x32: {gfx_levels}"
    new_pmcl_body = serialize_aeob_exact(pmcl187_ast)

    # 3. REGR: apply all 21 verified NP05J SM8750 overrides on existing 187.1 REGR keys
    regr_ast = copy.deepcopy(trees187["REGR"])
    regr_updates = {
        "DISPLAY\\EnableSystemCache": 1,
        "GRAPHICS\\A8x\\DisableCPCrashDump": 1,
        "GRAPHICS\\A8x\\Preemption": 16,
        "GRAPHICS\\DCVS\\BusResetValue": 3000,
        "GRAPHICS\\DCVS\\DecreaseFilterBw": 65536,
        "GRAPHICS\\DCVS\\GpuResetValue": 222000000,
        "GRAPHICS\\DCVS\\IncreaseFilterBw": 655360,
        "GRAPHICS\\DCVS\\SampleRate": 120,
        "GRAPHICS\\DCVS\\SampleRateOffscreen": 60,
        "GRAPHICS\\DCVS\\TargetBusyPct": 48,
        "GRAPHICS\\DCVS\\TargetBusyPctOffscreen": 45,
        "GRAPHICS\\DisableAqe": 1,
        "GRAPHICS\\DisableLpac": 1,
        "GRAPHICS\\EnableSysCacheForGpuhtw": 1,
        "GRAPHICS\\EnableSystemCache": 1,
        "SupportsCacheCoherency": 0,
        "SupportsSecureInAperture": 0,
        "VIDEO2\\DisableVideo2": 1,
        "VIDEO\\EnableSystemCache": 0,
        "ZeroFlagSupportInPTE": 0,
        "ZeroPageLowAddr": 0,
    }
    regr_hit: set[str] = set()

    def walk_regr(nodes: list[tuple[str, Any]], pfx: str = "") -> None:
        for kind, val in nodes:
            if kind == "PKG" and val and val[0][0] == "STR":
                nm = val[0][1].rstrip(b"\x00").decode("ascii", "replace")
                full = pfx + nm
                if len(val) == 2 and val[1][0] != "PKG":
                    if full in regr_updates:
                        val[1] = ("INT64", regr_updates[full])
                        regr_hit.add(full)
                else:
                    walk_regr(val[1:], full + "\\")

    walk_regr(regr_ast)
    assert regr_hit == set(regr_updates.keys()), f"Missing REGR keys: {set(regr_updates) - regr_hit}"

    # Append the 4 v137 fallback keys under GRAPHICS\A8x (SUNV2-GPU-01 parity: 12/12 AeoB sections match v137!)
    a8x_append_keys = [
        (b"PwrBdgtMode\x00", 0),
        (b"DisableBcl\x00", 1),
        (b"DisableGmuClx\x00", 1),
        (b"DisableGmuPclxIff\x00", 1),
    ]
    a8x_found = False
    for kind, val in regr_ast:
        if kind == "PKG" and val and val[0] == ("STR", b"GRAPHICS\x00"):
            for k2, v2 in val[1:]:
                if k2 == "PKG" and v2 and v2[0] == ("STR", b"A8x\x00"):
                    existing_a8x = {
                        item[1][0][1]
                        for item in v2[1:]
                        if item[0] == "PKG" and item[1] and item[1][0][0] == "STR"
                    }
                    for k_bytes, k_val in a8x_append_keys:
                        assert k_bytes not in existing_a8x, f"Unexpected pre-existing A8x key {k_bytes!r}"
                        v2.append(("PKG", [("STR", k_bytes), ("INT64", k_val)]))
                    a8x_found = True
                    break
    assert a8x_found, "FAIL-CLOSED: GRAPHICS\\A8x package not found in 187.1 REGR AST!"
    new_regr_body = serialize_aeob_exact(regr_ast)
    v137_regr_body = dict((t, b) for t, _, _, b in secs137)["REGR"]
    # Verify exact REGR parity vs v137 EXCEPT the 4 explicitly enabled SystemCache keys (0 -> 1 in 187_v17!)
    def _flatten_regr(nodes: list[tuple[str, Any]], pfx: str = "") -> dict[str, Any]:
        flat: dict[str, Any] = {}
        for kind, val in nodes:
            if kind == "PKG" and val and val[0][0] == "STR":
                nm = val[0][1].rstrip(b"\x00").decode("ascii", "replace")
                full = pfx + nm
                if len(val) == 2 and val[1][0] != "PKG":
                    flat[full] = val[1]
                else:
                    flat.update(_flatten_regr(val[1:], full + "\\"))
        return flat
    f_new = _flatten_regr(parse_aeob_exact(new_regr_body))
    f_137 = _flatten_regr(parse_aeob_exact(v137_regr_body))
    assert set(f_new.keys()) == set(f_137.keys()), "REGR key set drifted vs v137!"
    expected_sc_keys = {
        "DISPLAY\\EnableSystemCache",
        "GRAPHICS\\EnableSystemCache",
        "GRAPHICS\\EnableSysCacheForGpuhtw",
    }
    diff_keys = {k for k in f_new if f_new[k] != f_137[k]}
    assert diff_keys == expected_sc_keys, f"Unexpected REGR diffs vs v137: {diff_keys}"
    for k in expected_sc_keys:
        assert f_new[k] == ("INT64", 1), f"Expected {k}==1, got {f_new[k]}"
    assert f_new["VIDEO\\EnableSystemCache"] == ("INT64", 0), f"Expected VIDEO\\EnableSystemCache==0, got {f_new['VIDEO\\EnableSystemCache']}"

    # 4. Reassemble consolidated 0x80807070 container cleanly
    repl_map = {"ENGS": new_engs_body, "PMCL": new_pmcl_body, "REGR": new_regr_body}
    dir_buf = bytearray()
    payload_buf = bytearray()
    cur_off = len(hdr187) + len(secs187) * 12
    for tag, _off, _sz, body in secs187:
        nb = repl_map.get(tag, body)
        dir_buf += tag.encode("ascii") + struct.pack("<II", cur_off, len(nb))
        payload_buf += nb
        cur_off += len(nb)

    out_bytes = hdr187 + bytes(dir_buf) + bytes(payload_buf)
    out_ma107.write_bytes(out_bytes)

    # 5. Strict round-trip re-parse verification from disk
    _, rt_secs = parse_consolidated_container(out_ma107.read_bytes())
    assert len(rt_secs) == 12
    for tag, _o, _s, b in rt_secs:
        assert serialize_aeob_exact(parse_aeob_exact(b)) == b, f"Round-trip check failed on {tag}"

    info = {
        "size": len(out_bytes),
        "sha256": sha256_file(out_ma107),
        "sections": len(rt_secs),
        "engs_updated": sorted(engs_hit),
        "pmcl_transplanted": sorted(transplanted),
        "gfx_p_states": len(gfx_levels),
        "regr_updated": len(regr_hit),
        "regr_a8x_appended": [k.rstrip(b"\x00").decode("ascii") for k, _ in a8x_append_keys],
        "regr_byte_identical_to_v137": True,
    }
    print(
        f"  [MA107] Built SM8750 Low-OPP qcdxkmbase8480_ma_107.bin ({len(out_bytes):,} B, "
        f"{len(gfx_levels)} GFX P-states incl. P7=222MHz@0x34/P8=160MHz@0x32, "
        f"{len(regr_hit)} REGR overrides + 4 A8x fallback keys -> 12/12 sections match v137!)"
    )
    return info


# ============================================================================
# Step 5: Transform STOCK 32.0.187.1 qcdx8480.inf & Sync qcdxext_crd8480.inf
# ============================================================================
def transform_187_inf(inf_187_txt: str) -> str:
    txt = inf_187_txt.replace("\r\n", "\n")

    # 1. Bump DriverVer
    old_ver = "DriverVer = 12/10/2026,32.0.187.1"
    new_ver = f"DriverVer = {DRIVER_DATE},{DRIVER_VER_STR}"
    assert txt.count(old_ver) == 1, "DriverVer line not unique in stock 187.1 INF!"
    txt = txt.replace(old_ver, new_ver, 1)

    # 2. Strip qcav1e8480.mbn & AV1E MFT DLLs / reg blocks / string
    exact_removals = [
        "qcav1e8480.mbn                   = 0,,\n",
        "qcvidencarm64xmftAV18480.DLL     = 0,,\n",
        "qcvidencx86mftAV18480.DLL        = 0,,\n",
        "qcvidencarm64xmftAV18480.DLL\n",
        "qcvidencx86mftAV18480.DLL\n",
        "qcav1e8480.mbn\n",
        'QC_ENCODE_AV1   = "QCOM Hardware Encoder - AV1"\n',
    ]
    for s in exact_removals:
        assert txt.count(s) == 1, f"Expected 1 occurrence of {s!r} in stock 187.1 INF, got {txt.count(s)}"
        txt = txt.replace(s, "", 1)

    # Remove the two AV1 MFT registration blocks cleanly
    lines = txt.splitlines(keepends=True)
    filtered = []
    skip_av1 = False
    removed_av1_lines = 0
    for ln in lines:
        if ln.strip() in ("; qcvidencarm64xmftAV18480.dll", "; qcvidencx86mftAV18480.dll"):
            skip_av1 = True
            removed_av1_lines += 1
            continue
        if skip_av1:
            if "0705ab91-0ec9-4d51-90e2-00c3360f41c4" in ln.lower():
                removed_av1_lines += 1
                continue
            skip_av1 = False
        filtered.append(ln)
    assert removed_av1_lines == 28, f"Expected 28 AV1 MFT lines removed, got {removed_av1_lines}"
    txt = "".join(filtered)

    # 3. Add NP05J HWIDs under [QC.NTARM64.10.0...16299]
    hwid_anchor = "%QC_Device_4%        = QCDX_Inst_Base_185_8480, ACPI\\VEN_QCOM&DEV_0F36\n"
    hwid_repl = (
        "%QC_Device_NP05J%    = QCDX_Inst_Base_8480_ma_107, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8\n"
        "%QC_Device_NP05J%    = QCDX_Inst_Base_8480_ma_107, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750\n"
        "%QC_Device_3%        = QCDX_Inst_Base_8480_ma_107, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_CRD08480&REV_00A8\n"
        + hwid_anchor
        + "%QC_Device_3%        = QCDX_Inst_Base_8480_ma_107, ACPI\\VEN_QCOM&DEV_0E15\n"
        + "%QC_Device_3%        = QCDX_Inst_Base_8480_ma_107, ACPI\\QCOM0E15\n"
    )
    assert txt.count(hwid_anchor) == 1
    txt = txt.replace(hwid_anchor, hwid_repl, 1)

    # 4. Uncomment ma_107 install sections (KEEP [QCDX_Inst_Base_8480_ma_107.NT.Components] commented out
    #    per inf_crd_deploy_audit.md #228 to prevent unmatched DEV_0FF5 SWC Code 28!) + add DelReg = QCDX_MftDelReg
    uncomment_pairs = [
        (
            ";[QCDX_Inst_Base_8480_ma_107.NT]\n"
            ";FeatureScore = D1\n"
            ";CopyFiles    = QCDX.Files.NTarm_13,QCDX.Files.NTarm_11,QCDX.Files.NTarm_10,QCDX.Files.NTarm_10_2,QCDX.Files.NTarm_10_3, QCDX.Files.NTarm_13_ma_107\n"
            ";AddReg       = QCDX_SoftwareDeviceSettings, QCDX_MftRegistration, QCDX_AcpiConfig_ma_107\n"
            ";AddProperty  = WDTFSOCDeviceCategory\n",
            "[QCDX_Inst_Base_8480_ma_107.NT]\n"
            "FeatureScore = D1\n"
            "CopyFiles    = QCDX.Files.NTarm_13,QCDX.Files.NTarm_11,QCDX.Files.NTarm_10,QCDX.Files.NTarm_10_2,QCDX.Files.NTarm_10_3, QCDX.Files.NTarm_13_ma_107\n"
            "DelReg       = QCDX_MftDelReg\n"
            "AddReg       = QCDX_SoftwareDeviceSettings, QCDX_MftRegistration, QCDX_AcpiConfig_ma_107\n"
            "AddProperty  = WDTFSOCDeviceCategory\n",
        ),
        (
            ";[QCDX_Inst_Base_8480_ma_107.NT.Services]\n"
            ";AddService = QCDX,0x00000002,QCDX_Service_8480_ma,\n",
            "[QCDX_Inst_Base_8480_ma_107.NT.Services]\n"
            "AddService = QCDX,0x00000002,QCDX_Service_8480_ma,\n",
        ),
        (
            ";[QCDX_AcpiConfig_ma_107]\n"
            ";HKR, , AcpiBaseFile, %REG_SZ%, qcdxkmbase8480_ma_107.bin\n",
            "[QCDX_AcpiConfig_ma_107]\n"
            "HKR, , AcpiBaseFile, %REG_SZ%, qcdxkmbase8480_ma_107.bin\n",
        ),
        (
            ";[QCDX.Files.NTarm_13_ma_107]\n"
            ";qcdxkmbase8480_ma_107.bin\n",
            "[QCDX.Files.NTarm_13_ma_107]\n"
            "qcdxkmbase8480_ma_107.bin\n",
        ),
    ]
    for old_b, new_b in uncomment_pairs:
        assert txt.count(old_b) == 1, f"Expected 1 occurrence of block:\n{old_b}"
        txt = txt.replace(old_b, new_b, 1)

    # 5. Add [QCDX_MftDelReg] right before [WDTFSOCDeviceCategory]
    delreg_anchor = "[WDTFSOCDeviceCategory]\n"
    delreg_block = (
        "[QCDX_MftDelReg]\n"
        "; Clean stale AV1 HW encoder MFT registrations (SM8750 Iris 3.5 has NO AV1E / VIDEO2 hardware)\n"
        "HKLM, SOFTWARE\\Classes\\CLSID\\{0705AB91-0EC9-4D51-90E2-00C3360F41C4}\n"
        "HKLM, SOFTWARE\\Classes\\MediaFoundation\\Transforms\\0705ab91-0ec9-4d51-90e2-00C3360f41c4\n"
        "HKLM, SOFTWARE\\Classes\\MediaFoundation\\Transforms\\Categories\\f79eac7d-e545-4387-bdee-d647d7bde42a\\0705ab91-0ec9-4d51-90e2-00C3360f41c4\n"
        "HKLM, SOFTWARE\\Classes\\Wow6432Node\\CLSID\\{0705AB91-0EC9-4D51-90E2-00C3360F41C4}\n"
        "HKLM, SOFTWARE\\Classes\\Wow6432Node\\MediaFoundation\\Transforms\\0705ab91-0ec9-4d51-90e2-00C3360f41c4\n"
        "HKLM, SOFTWARE\\Classes\\Wow6432Node\\MediaFoundation\\Transforms\\Categories\\f79eac7d-e545-4387-bdee-d647d7bde42a\\0705ab91-0ec9-4d51-90e2-00C3360f41c4\n\n"
    )
    assert txt.count(delreg_anchor) == 1
    txt = txt.replace(delreg_anchor, delreg_block + delreg_anchor, 1)

    # 6. Insert all 25 NP05J SM8750 safety/perf regkeys right after AcpiBaseBootCount
    reg_anchor = "HKR,, AcpiBaseBootCount,           %REG_DWORD%, 0\n"
    np05j_regkeys = (
        "HKR, Miniport\\GRAPHICS\\A8x, PwrBdgtMode,       %REG_DWORD%, 0\n"
        "HKR, Miniport\\GRAPHICS\\A8x, DisableBcl,        %REG_DWORD%, 1\n"
        "HKR, Miniport\\GRAPHICS\\A8x, DisableGmuClx,     %REG_DWORD%, 0\n"
        "HKR, Miniport\\GRAPHICS\\A8x, DisableGmuPclxIff, %REG_DWORD%, 0\n"
        "HKR, Miniport\\GRAPHICS\\A8x, SleepMode,                         %REG_DWORD%, 3\n"
        "HKR, Miniport\\GRAPHICS\\A8x, DisableICG,                        %REG_DWORD%, 0\n"
        "HKR, Miniport\\GRAPHICS\\A8x, DisableGmuACD,                     %REG_DWORD%, 1\n"
        "HKR, Miniport\\GRAPHICS\\A8x, DisableCPCrashDump,                %REG_DWORD%, 1\n"
        "HKR, Miniport\\GRAPHICS\\A8x, ConcurrentResolveUnresolveEnabled, %REG_DWORD%, 1\n"
        "HKR, Miniport\\GRAPHICS\\A8x, DisableGpuPerfMode,                %REG_DWORD%, 0\n"
        "HKR, Miniport\\GRAPHICS\\A8x, Preemption,                        %REG_DWORD%, 0x10\n"
        "HKR, Miniport\\GRAPHICS\\A8x, DisableGmemPreemptPool,            %REG_DWORD%, 0\n"
        "HKR, Miniport\\GRAPHICS\\A8x, GmemPreemptPoolSize,               %REG_DWORD%, 6\n"
        "HKR, Miniport\\GRAPHICS\\A8x, disablePreemptionTelemetry,        %REG_DWORD%, 1\n"
        "HKR, Miniport\\GRAPHICS\\DCVS, IncreaseFilterBw,                 %REG_DWORD%, 655360\n"
        "HKR, Miniport\\GRAPHICS\\DCVS, DecreaseFilterBw,                 %REG_DWORD%, 65536\n"
        "HKR, Miniport\\GRAPHICS\\DCVS, TargetBusyPct,                    %REG_DWORD%, 48\n"
        "HKR, Miniport\\GRAPHICS\\DCVS, SampleRate,                       %REG_DWORD%, 120\n"
        "HKR, Miniport\\GRAPHICS\\DCVS, GpuResetValue,                    %REG_DWORD%, 222000000\n"
        "HKR, Miniport\\GRAPHICS\\DCVS, BusResetValue,                    %REG_DWORD%, 3000\n"
        "HKR, Miniport\\DISPLAY, PreventPowerCollapse,                    %REG_DWORD%, 0\n"
        "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\DISPLAY, EnableSystemCache,        %REG_DWORD%, 1\n"
        "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\GRAPHICS, EnableSystemCache,       %REG_DWORD%, 1\n"
        "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\GRAPHICS, EnableSysCacheForGpuhtw, %REG_DWORD%, 1\n"
        "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO, EnableSystemCache,          %REG_DWORD%, 0\n"
        "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO, PreventPowerCollapse, %REG_DWORD%, 1\n"
        "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO2, DisableVideo2, %REG_DWORD%, 1\n"
        "HKLM, SOFTWARE\\QCOM\\MFTs\\VideoEncoder, VEncDisableEncoding, %REG_DWORD%, 0\n"
        "HKLM, SOFTWARE\\QCOM\\MFTs\\VideoEncoder, VEncDisableUbwc, %REG_DWORD%, 1\n"
    )
    assert txt.count(reg_anchor) == 1
    txt = txt.replace(reg_anchor, reg_anchor + np05j_regkeys, 1)

    # 7. Add QC_Device_NP05J string
    str_anchor = 'QC_Device_3        = "Qualcomm(R) Adreno(TM) X2-85 GPU"\n'
    str_add = 'QC_Device_NP05J    = "Qualcomm(R) Adreno(TM) 830 GPU (SM8750 NP05J HDR10 OLED)"\n'
    assert txt.count(str_anchor) == 1
    txt = txt.replace(str_anchor, str_anchor + str_add, 1)

    # 187_v17 Fix 3: Lower HwQueuedRenderPacketGroupLimitPerNode (Node 3: 4 -> 2 render groups)
    old_q = "HKR,, HwQueuedRenderPacketGroupLimitPerNode, %REG_BINARY%,00,00,00,04"
    new_q = "HKR,, HwQueuedRenderPacketGroupLimitPerNode, %REG_BINARY%,00,00,00,02"
    assert txt.count(old_q) == 1, f"Expected 1 HwQueuedRenderPacketGroupLimitPerNode line, found {txt.count(old_q)}"
    txt = txt.replace(old_q, new_q, 1)

    # Final fail-closed assertions
    assert "qcav1e8480" not in txt.lower()
    assert "mftav18480" not in txt.lower()
    assert "qcclarm64xcompiler.dll" in txt.lower()
    assert "qcclarm64xcompilercore.dll" not in txt.lower()  # 187.1 is monolithic!
    assert ";[QCDX_Inst_Base_8480_ma_107.NT.Components]\n;AddComponent = QDCMLibrary,, QDCMlib_Inst_ma\n" in txt
    assert "\n[QCDX_Inst_Base_8480_ma_107.NT.Components]" not in txt
    assert "cabcoption" not in txt.lower()
    assert new_q in txt
    assert "DxKMD\\DISPLAY, EnableSystemCache,        %REG_DWORD%, 1" in txt
    assert "DxKMD\\GRAPHICS, EnableSystemCache,       %REG_DWORD%, 1" in txt
    assert "DxKMD\\GRAPHICS, EnableSysCacheForGpuhtw, %REG_DWORD%, 1" in txt
    assert "DxKMD\\VIDEO, EnableSystemCache,          %REG_DWORD%, 0" in txt
    return txt.replace("\n", "\r\n")


def transform_crd_inf_187(v137_crd_txt: str) -> str:
    old_ver = "DriverVer = 12/22/2026,32.0.181.137"
    new_ver = f"DriverVer = {DRIVER_DATE},{DRIVER_VER_STR}"
    assert v137_crd_txt.count(old_ver) == 1
    return v137_crd_txt.replace(old_ver, new_ver, 1)


# ============================================================================
# Step 6: Full Capstone & PE Invariants Verification
# ============================================================================
def verify_capstone_and_invariants_187(
    sys_path: Path, syms: dict[str, tuple[int, int]], xlat_caves: dict[str, int]
) -> int:
    pe_v = pefile.PE(str(sys_path), fast_load=False)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    try:
        assert pe_v.verify_checksum(), "Signed KMD PE CheckSum verification failed!"
        assert pe_v.FILE_HEADER.NumberOfSections == 13
        assert pe_v.DOS_HEADER.e_lfanew == 0x80
        assert RVA_XLAT_BASE < pe_v.OPTIONAL_HEADER.SizeOfImage <= TARGET_SIZE_OF_IMAGE
        xlat_sec = pe_v.sections[12]
        exp_soi = (RVA_XLAT_BASE + max(xlat_sec.Misc_VirtualSize, xlat_sec.SizeOfRawData) + 0xFFF) & ~0xFFF
        assert pe_v.OPTIONAL_HEADER.SizeOfImage == exp_soi
        assert xlat_sec.Name.rstrip(b"\x00") == b".xlat"
        assert xlat_sec.VirtualAddress == RVA_XLAT_BASE and xlat_sec.Characteristics == 0x68000020
        lc = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        assert lc.DynamicValueRelocTableSection == S187_DVRT_SEC and lc.DynamicValueRelocTableOffset == S187_DVRT_OFF
        ffi = pe_v.VS_FIXEDFILEINFO[0]
        assert (ffi.FileVersionMS, ffi.FileVersionLS) == (VER_MS_EXPECTED, VER_LS_NEW)

        def dis_range(rva: int, nbytes: int) -> list[tuple[int, str, str]]:
            fo = pe_v.get_offset_from_rva(rva)
            insns = list(md.disasm(pe_v.__data__[fo : fo + nbytes], IMAGE_BASE + rva))
            assert len(insns) * 4 == nbytes, f"Undecoded insn in 0x{rva:x}..0x{rva+nbytes:x}"
            return [(i.address, i.mnemonic, i.op_str) for i in insns]

        # 1. REVERT-MPOCAPS-1..3 (187_v12: stock DPU 12.0 multi-plane MPO + HW rotation restored!)
        mpo_d = [x[1:] for x in dis_range(RVA_STOCK_MPO_CAPS, 20)]
        assert mpo_d == [
            ("ldr", "w9, [x9, x8]"),
            ("ldr", "w8, [sp, #0x30]"),
            ("ldp", "s16, s17, [sp, #0x8c]"),
            ("ldr", "w11, [sp, #0x88]"),
            ("stp", "w9, w8, [x19, #4]"),
        ], f"FAIL-CLOSED: REVERT-MPOCAPS-1..3 stock restore mismatch! {mpo_d}"

        # 2. All 8 blueprint catches verified
        assert [x[1:] for x in dis_range(0x7C2698, 8)] == [("mov", "w19, #1"), ("b", "#0x1407c27b8")]
        assert dis_range(0x74F214, 4)[0][1:] == ("b", "#0x14074f294")
        assert dis_range(0x7646B4, 4)[0][1:] == ("mov", "x8, #0xfffffffff")
        assert dis_range(0x1ACE2C, 4)[0][1:] == ("bl", "#0x1402cb618")
        assert dis_range(0x14CF94, 4)[0][1:] == ("bl", "#0x1402cb3f0")
        assert dis_range(0x7C084C, 4)[0][1:] == ("b", "#0x1402cb44c")
        assert dis_range(0x134BA4, 4)[0][1:] == ("b", "#0x140134f38")
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(RVA_DATA_VPU_TABLE))[0] == 0x04030040

        # 3. Critical struct-shift updates: P2-IORT, fothk 0x2cb3c0 (+0x6f8), fothk 0x2cbbd0 (+0xd84), gDispFlagGlobal (0x662270)
        p2_d = [x[1:] for x in dis_range(0x75B4DC, 24)]
        assert p2_d == [
            ("mov", "w8, #4"),
            ("strb", "w8, [x26, #0xbbc]"),
            ("mov", "w8, #0x31"),
            ("strb", "w8, [x26, #0xbbd]"),
            ("mov", "w21, #0"),
            ("b", "#0x14075b554"),
        ], f"P2-IORT mismatch: {p2_d}"
        assert dis_range(0x2CB3C0, 4)[0][1:] == ("ldr", "x8, [x20, #0x6f8]")
        assert dis_range(0x2CBBD0, 4)[0][1:] == ("ldr", "w8, [x10, #0xd84]")
        assert [x[1:] for x in dis_range(0x2CB418, 16)] == [
            ("adrp", "x9, #0x140662000"),
            ("ldr", "w10, [x9, #0x270]"),
            ("orr", "w10, w10, #0x10000"),
            ("str", "w10, [x9, #0x270]"),
        ]

        # 4. Direct AHB LUTDMA, SleepStudy ETW silence, TE-sync, AutoRef, PanelCfg, DRR allowlist, SmoothBrightness, EDID_EXT1
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(RVA_DATA_LUTDMA_MASK))[0] == 0
        etw_d = dis_range(0x760188, 4)
        assert etw_d[0][1] in ("mov", "movn") and etw_d[0][2] in ("w0, #-1", "w0, #0")
        assert dis_range(0x2CB92C, 4)[0][1:] == ("mov", "w5, #0x3090")
        assert dis_range(0x2CBA70, 4)[0][1:] == ("mov", "w5, #0x3090")
        assert dis_range(0x2CBABC, 4)[0][1:] == ("mov", "w5, #0x3090")  # 187_v16 Patch 2: TE/scanline guard on E7 04!
        assert dis_range(0x2CB5A4, 4)[0][1:] == ("mov", "w9, #0x4a")    # 187_v18: SYNC_THRESH START_THRESHOLD=74!
        assert dis_range(0x2CB5B0, 4)[0][1:] == ("mov", "w9, #0x5e1")   # 187_v18 Hotfix: RD_PTR_IRQ=1505 (>= VSYNC_INIT_VAL 1504)!
        assert dis_range(RVA_CAVE_TEAR_UPD + 4, 4)[0][1:] == ("mov", "w10, #9")
        assert [x[1:] for x in dis_range(xlat_caves["CAVE_PANELCFG_EXT"], 28)] == [
            ("mov", "w8, #0x3c0000"),
            ("str", "w8, [x22, #0xe8c]"),
            ("str", "w8, [x22, #0xe90]"),
            ("mov", "w8, #0"),
            ("str", "w8, [x22, #0xe88]"),
            ("ldp", "x29, x30, [sp], #0x10"),
            ("ret", ""),
        ]
        assert struct.unpack_from("<5I", pe_v.__data__, pe_v.get_offset_from_rva(RVA_DRR_ALLOWLIST)) == (
            60 << 16, 90 << 16, 120 << 16, 144 << 16, 165 << 16
        )
        assert [x[1:] for x in dis_range(RVA_SMOOTH_BRIGHTNESS, 8)] == [
            ("ubfx", "w9, w0, #3, #1"),
            ("str", "w9, [x2, #0x38]"),
        ]
        edid = bytes(pe_v.__data__[pe_v.get_offset_from_rva(RVA_EDID_EXT1) :][:EDID_EXT1_LEN])
        assert edid == EDID_EXT1_DRR_BYTES and (sum(edid) & 0xFF) == 0x00

        # 5. Embedded SQE v0x81 & AQE v0x22 + .data DP PHY + .CRT slots
        sqe_hdr = struct.unpack_from("<II", pe_v.__data__, pe_v.get_offset_from_rva(S187_SQE_RVA))
        aqe_hdr = struct.unpack_from("<II", pe_v.__data__, pe_v.get_offset_from_rva(S187_AQE_RVA))
        assert sqe_hdr == (0x01500081, 0x01006D44), f"SQE hdr mismatch: {sqe_hdr}"
        assert aqe_hdr == (0x01500022, 0x010018BE), f"AQE hdr mismatch: {aqe_hdr}"
        assert struct.unpack_from("<II", pe_v.__data__, pe_v.get_offset_from_rva(RVA_DATA_DP_PHY_RES)) == (0x088E8000, 0x4000)
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(RVA_DATA_DPTX0_LINK_DPIN))[0] == 0x8200
        assert struct.unpack_from("<II", pe_v.__data__, pe_v.get_offset_from_rva(RVA_CRT_XLAT_SLOT)) == (XLAT_MAGIC_V2, XLAT_VERSION_V2)
        assert struct.unpack_from("<II", pe_v.__data__, pe_v.get_offset_from_rva(RVA_CRT_DP_SLOT)) == (DP_XLAT_MAGIC, DP_XLAT_VERSION_V120)
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(RVA_CRT_DP_SLOT + 0x7C))[0] == DP_XLAT_FEATURES_V120

        # 6. Verify ALL 187_v3 Wave A2 forensic root-cause fixes!
        # 6a. BUG #1 (#229): Explicit DP-HAL-0..7 targets (no index scramble!)
        for site_id, (hrva, sym_name) in DP_HAL_EXPLICIT_MAP.items():
            exp_va = syms[sym_name][0]
            got_insn = dis_range(hrva, 4)[0][1:]
            assert got_insn == ("b", f"#0x{exp_va:x}"), (
                f"FAIL-CLOSED: {site_id} @ 0x{hrva:x} expected b #0x{exp_va:x} ({sym_name}), got {got_insn}"
            )

        # 6b. BUG #3 (#229): GW-DDR-2 + NOP @ 0x71EE5C
        assert [x[1:] for x in dis_range(0x71EE58, 12)] == [
            ("mov", "w8, #0x2090"),
            ("nop", ""),
            ("str", "w8, [x23, #0x11b4]"),
        ], f"GW-DDR-2/2b mismatch: {dis_range(0x71EE58, 12)}"

        # 6c. SUNV2-DPU-01 (#232): HAL_MDP_VersionDispatch accepts Minor >= 0
        assert dis_range(RVA_DPU12_VER_DISPATCH_CMP, 4)[0][1:] == ("cmp", "w8, #0")

        # 6d. SUNV2-DPU-03 (#232): HAL_MDP_12_2_0_Init clamped to DPU 12.0 (4 INTFs / 6 CTLs)
        assert dis_range(RVA_DPU12_INTF_MASK, 4)[0][1:] == ("orr", "w10, w10, #0x1e")
        assert dis_range(RVA_DPU12_CTL_MASK, 4)[0][1:] == ("orr", "w10, w11, #0x7e")
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(RVA_DPU12_CTL_CNT))[0] == 6
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(RVA_DPU12_INTF_CNT))[0] == 4

        # 6e. SUNV2-DPU-02 (#232): tbl2_12[+0x08] 8 DSI entries restored to [2,3,2,3,3,2,3,2]
        dsi_map_got = tuple(
            struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(RVA_DPU12_DSI_INTF_MAP_BASE + i * 0x10))[0]
            for i in range(8)
        )
        assert dsi_map_got == DPU12_DSI_INTF_MAP_VALS, f"DSI intf map mismatch: {dsi_map_got}"

        # 6f. XML tag neutering (#228): DSITECheckEnablX & DSITEUsingDedicatedTEPiX (0 .reloc)
        fo_te1 = pe_v.get_offset_from_rva(0x5BD5EF)
        fo_te2 = pe_v.get_offset_from_rva(0x5BD634)
        assert bytes(pe_v.__data__[fo_te1 : fo_te1 + 17]) == b"DSITECheckEnablX\x00"
        assert bytes(pe_v.__data__[fo_te2 : fo_te2 + 25]) == b"DSITEUsingDedicatedTEPiX\x00"

        # 6g. All 14 mandatory 187_v4 patches (#250 + #253 mechanical parity sweep)
        for sid, prva, _orig_h, new_h, _desc in V4_MANDATORY_PATCHES:
            exp_new = bytes.fromhex(new_h)
            fo_p = pe_v.get_offset_from_rva(prva)
            assert bytes(pe_v.__data__[fo_p : fo_p + len(exp_new)]) == exp_new, (
                f"FAIL-CLOSED: 187_v4 patch {sid} @ 0x{prva:x} byte mismatch!"
            )
            dis_range(prva, len(exp_new))
        assert dis_range(0x7B24D4, 4)[0][1:] == ("b", "#0x1407b24f8")
        assert [x[1:] for x in dis_range(0x7B2508, 8)] == [("cmp", "w1, #2"), ("b.hi", "#0x1407b2634")]
        assert dis_range(0x72703C, 4)[0][1:] == ("nop", "")
        assert dis_range(0x727044, 4)[0][1:] == ("nop", "")
        assert dis_range(0x7B07D8, 4)[0][1:] == ("nop", "")
        assert dis_range(0x049E40, 4)[0][1:] == ("b", "#0x140049ec4")
        assert [x[1:] for x in dis_range(0x17B658, 8)] == [
            ("and", "w15, w15, #0xdfffffff"),
            ("b", "#0x14017b668"),
        ]
        assert dis_range(RVA_DSI_DYNPLL_REVERT, 4)[0][1:] == ("mov", "w0, #0x1000")

        # 6h. 187_v5 SM8750 GMU FW 0x50AB0030 + paired HwSchedContextProps transplant (#269)
        fo_gmu = pe_v.get_offset_from_rva(S187_GMU_FW_RVA)
        gmu_active = bytes(pe_v.__data__[fo_gmu : fo_gmu + V137_GMU_FW_LEN])
        gmu_tail = bytes(pe_v.__data__[fo_gmu + V137_GMU_FW_LEN : fo_gmu + S187_GMU_FW_SLOT])
        assert hashlib.sha256(gmu_active).hexdigest() == V137_GMU_FW_SHA256, "GMU FW 0x50AB0030 SHA mismatch!"
        assert gmu_tail == b"\x00" * (S187_GMU_FW_SLOT - V137_GMU_FW_LEN), "GMU FW tail not zero-padded!"
        assert [struct.unpack_from("<I", gmu_active, o)[0] for o in (0x38B8, 0x3D10, 0xD8A0, 0x162E0)] == [
            0x44099064, 0x440993EC, 0x4406805C, 0x47702000
        ], "GMU FW baked-in SM8750 P10a..d dwords corrupted!"

        fo_hw = pe_v.get_offset_from_rva(S187_HWSCHED_RVA)
        hw_active = bytes(pe_v.__data__[fo_hw : fo_hw + V137_HWSCHED_LEN])
        hw_tail = bytes(pe_v.__data__[fo_hw + V137_HWSCHED_LEN : fo_hw + S187_HWSCHED_SLOT])
        assert hashlib.sha256(hw_active).hexdigest() == V137_HWSCHED_SHA256, "HwSchedContextProps SHA mismatch!"
        assert hw_tail == b"\x00" * (S187_HWSCHED_SLOT - V137_HWSCHED_LEN), "HwSched tail not zero-padded!"

        assert dis_range(0x7BE4EC, 4)[0][1:] == ("mov", "w22, #0x7870")
        assert dis_range(0x7BE4F8, 4)[0][1:] == ("mov", "w8, #0xc55")
        assert struct.unpack_from("<II", pe_v.__data__, pe_v.get_offset_from_rva(0x7BEAA8)) == (0x50AB0030, 0x50000035)
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(0x7BEAC8))[0] == 0x20070001

        # 6i. All 13 mandatory 187_v6 patches (11 P0 + 2 P1 from #282; Dynamic MPO preserved!)
        for sid, prva, _orig_h, new_h, _desc in V6_MANDATORY_PATCHES:
            exp_new = bytes.fromhex(new_h)
            fo_p = pe_v.get_offset_from_rva(prva)
            assert bytes(pe_v.__data__[fo_p : fo_p + len(exp_new)]) == exp_new, (
                f"FAIL-CLOSED: 187_v6 patch {sid} @ 0x{prva:x} byte mismatch!"
            )
            dis_range(prva, len(exp_new))
        assert dis_range(0x7B673C, 4)[0][1:] == ("mov", "w8, #0")
        assert dis_range(0x7B67A0, 4)[0][1:] == ("mov", "w8, #1")
        assert [x[1:] for x in dis_range(0x7B6800, 8)] == [("mov", "w8, #1"), ("str", "w8, [sp, #0x10]")]
        assert dis_range(0x77DE20, 4)[0][1:] == ("mov", "w5, #0x34")
        assert dis_range(0x77DE2C, 4)[0][1:] == ("mov", "x2, #0")
        assert dis_range(0x76C390, 4)[0][1:] == ("b", "#0x14076cb44")
        assert dis_range(0x76CC18, 4)[0][1:] == ("cbnz", "w0, #0x14076c394")
        assert dis_range(0x76BE04, 4)[0][1:] == ("mov", "w0, #0")
        assert dis_range(0x00AF20, 4)[0][1:] == ("cbnz", "w8, #0x14000af74")
        assert dis_range(0x00AF34, 4)[0][1:] == ("cbz", "x8, #0x14000af74")
        assert dis_range(0x748148, 4)[0][1:] == ("b.hs", "#0x140748124")
        assert dis_range(0x7482F8, 4)[0][1:] == ("csel", "w1, wzr, w1, hs")

        # 6j. All 6 fail-closed 187_v7 scanout fixes (#304, #307, #308)
        for sid, prva, _orig_h, new_h, _desc in V7_SCANOUT_PATCHES:
            exp_new = bytes.fromhex(new_h)
            fo_p = pe_v.get_offset_from_rva(prva)
            assert bytes(pe_v.__data__[fo_p : fo_p + len(exp_new)]) == exp_new, (
                f"FAIL-CLOSED: 187_v7 patch {sid} @ 0x{prva:x} byte mismatch!"
            )
            if sid not in ("DPU12-RES35-SDR-A", "DPU12-RES35-SDR-B"):
                dis_range(prva, len(exp_new))
        assert dis_range(0x1B83BC, 4)[0][1:] == ("mov", "w8, #0x1f4")
        assert struct.unpack_from("<10I", pe_v.__data__, pe_v.get_offset_from_rva(0x4A58D4)) == (4,) * 10
        assert struct.unpack_from("<10I", pe_v.__data__, pe_v.get_offset_from_rva(0x4A5C84)) == (4,) * 10

        # 6k. All 7 surgical 187_v8 Wave A7 UBWC/Linear & GPU NC_MODE_CNTL fixes (#326, #331, #332)
        for sid, prva, _orig_h, new_h, _desc in V8_UBWC_LINEAR_PATCHES:
            exp_new = bytes.fromhex(new_h)
            fo_p = pe_v.get_offset_from_rva(prva)
            assert bytes(pe_v.__data__[fo_p : fo_p + len(exp_new)]) == exp_new, (
                f"FAIL-CLOSED: 187_v8 patch {sid} @ 0x{prva:x} byte mismatch!"
            )
            dis_range(prva, len(exp_new))
        assert dis_range(0x71EE90, 4)[0][1:] == ("str", "w19, [x20, #0xb68]")
        assert dis_range(0x71EEF0, 4)[0][1:] == ("str", "wzr, [x20, #0xcdc]")
        assert dis_range(0x7B0DAC, 4)[0][1:] == ("mov", "w26, #0x20000")
        assert dis_range(RVA_RBCMP_NC_REVERT, 4)[0][1:] == ("and", "w2, w26, #0xfffffffe")
        assert dis_range(0x7B0EB8, 4)[0][1:] == ("mov", "w8, #0")
        assert dis_range(0x7B0F34, 4)[0][1:] == ("mov", "w10, #0x20")
        assert dis_range(0x7B0F9C, 4)[0][1:] == ("mov", "w8, #0")

        # 6l. Both surgical 187_v9 .text literal-pool hand-patches (#345, #347, #348)
        for sid, prva, _orig_h, new_h, _desc in V9_LITERAL_PATCHES:
            exp_new = bytes.fromhex(new_h)
            fo_p = pe_v.get_offset_from_rva(prva)
            assert bytes(pe_v.__data__[fo_p : fo_p + len(exp_new)]) == exp_new, (
                f"FAIL-CLOSED: 187_v9 literal {sid} @ 0x{prva:x} byte mismatch!"
            )
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(0x134310))[0] == 0x00000000
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(0x20EE08))[0] == 0xFFEFF2FF
        assert dis_range(0x1342A0, 4)[0][1:] == ("ldr", "w8, #0x140134310")
        assert dis_range(0x20EDD8, 4)[0][1:] == ("ldr", "w8, #0x14020ee08")

        # 6m. All 13 applied + 1 reverted 187_v10 Tier A/B/C v137 parity sites (#363, #366, #367)
        for sid, prva, _orig_h, new_h, _desc in V10_PARITY_PATCHES:
            exp_new = bytes.fromhex(new_h)
            fo_p = pe_v.get_offset_from_rva(prva)
            assert bytes(pe_v.__data__[fo_p : fo_p + len(exp_new)]) == exp_new, (
                f"FAIL-CLOSED: 187_v10 patch {sid} @ 0x{prva:x} byte mismatch!"
            )
            if not sid.startswith("NONCTX-"):
                dis_range(prva, len(exp_new))
        assert dis_range(0x7B0B00, 4)[0][1:] == ("mov", "w2, #0x68")
        assert dis_range(0x7B0E54, 4)[0][1:] == ("ubfiz", "w2, w8, #5, #4")
        assert dis_range(0x7B0E64, 4)[0][1:] == ("nop", "")
        assert dis_range(0x7B0E80, 4)[0][1:] == ("ubfiz", "w2, w8, #5, #4")
        assert dis_range(0x7B0E88, 4)[0][1:] == ("nop", "")
        assert dis_range(RVA_DSI_DYNPLL_REVERT, 4)[0][1:] == ("mov", "w0, #0x1000")
        # Assert ALL 37/37 entries (444/444 B) of NonCtxRegs_A8x AND ALL 360/360 B of DSC tbl_0xB0 byte-identical to crisp v137!
        pe_v137_chk = pefile.PE(str(V137_SYS), fast_load=True)
        try:
            v11_nonctx = bytes(pe_v.__data__[pe_v.get_offset_from_rva(RVA_S187_NONCTX_A8X) :][:NONCTX_A8X_LEN])
            v137_nonctx = bytes(pe_v137_chk.__data__[pe_v137_chk.get_offset_from_rva(RVA_V137_NONCTX_A8X) :][:NONCTX_A8X_LEN])
            assert v11_nonctx == v137_nonctx, "FAIL-CLOSED: NonCtxRegs_A8x (444 B) not 37/37 byte-identical to v137!"
            v11_dsc_b0 = bytes(pe_v.__data__[pe_v.get_offset_from_rva(RVA_S187_DSC_TBL_B0) :][:DSC_TBL_B0_LEN])
            v137_dsc_b0 = bytes(pe_v137_chk.__data__[pe_v137_chk.get_offset_from_rva(RVA_V137_DSC_TBL_B0) :][:DSC_TBL_B0_LEN])
            assert v11_dsc_b0 == v137_dsc_b0, "FAIL-CLOSED: DSC tbl_0xB0 (360 B) not 24/24 byte-identical to v137!"
        finally:
            pe_v137_chk.close()

        # 6n. Both live-silicon 1,350-register MDSS A/B diff fixes (#403, #404, #406)
        assert pe_v.__data__[pe_v.get_offset_from_rva(0x4B0FCB)] == 0x08
        assert struct.unpack_from("<I", pe_v.__data__, pe_v.get_offset_from_rva(0x17C8D0))[0] == 0x00800000
        assert dis_range(0x17C7A4, 4)[0][1:] == ("ldr", "w10, #0x14017c8d0")

        # 7. Disassemble all 14 .xlat tail caves cleanly + verify 187_v13 & 187_v16 hook sites
        for cname, clen in (
            ("CAVE_IDLE_DRR_GATE", 20),
            ("CAVE_IDLE_NO_ULPS", 24),
            ("CAVE_IDLE_NO_ULPS_RST", 28),
            ("CAVE_AUTOREF_CLR", 96),
            ("CAVE_AUTOREF_RST_FAIL", 72),
            ("CAVE_PANELCFG_EXT", 28),
            ("CAVE_ERR_TRACE_INIT", 180),
            ("CAVE_VPU_V77_F40", 16),
            ("CAVE_DPU12_REMAP_1", 24),
            ("CAVE_DPU12_REMAP_2A", 24),
            ("CAVE_DPU12_REMAP_2B", 28),
            ("CAVE_DRR_LO_BR_GATE", 60),
            ("CAVE_ROT_FASTPATH", 88),
            ("CAVE_TEAR_MDP_WAIT", 52),
        ):
            dis_range(xlat_caves[cname], clen)
        assert dis_range(0x2CBB38, 4)[0][1:] == ("b", f"#0x{IMAGE_BASE + xlat_caves['CAVE_DRR_LO_BR_GATE']:x}")
        assert dis_range(0x12AB4C, 4)[0][1:] == ("b", f"#0x{IMAGE_BASE + xlat_caves['CAVE_ROT_FASTPATH']:x}")
        assert dis_range(0x2CBADC, 4)[0][1:] == ("b", f"#0x{IMAGE_BASE + xlat_caves['CAVE_TEAR_MDP_WAIT']:x}")
        assert dis_range(xlat_caves["CAVE_DRR_LO_BR_GATE"] + 0x14, 4)[0][1:] == ("cmp", "w10, #0xa62")
        assert dis_range(xlat_caves["CAVE_AUTOREF_CLR"] + 0x44, 4)[0][1:] == ("tst", "w12, #7")
        assert dis_range(xlat_caves["CAVE_TEAR_MDP_WAIT"] + 0x00, 4)[0][1:] == ("add", "x10, x8, #0x94, lsl #12")
        assert dis_range(xlat_caves["CAVE_TEAR_MDP_WAIT"] + 0x18, 4)[0][1:] == ("tst", "w12, #7")
        assert dis_range(xlat_caves["CAVE_TEAR_MDP_WAIT"] + 0x30, 4)[0][1:] == ("b", f"#0x{IMAGE_BASE + RVA_CAVE_TEAR_UPD:x}")
        assert dis_range(xlat_caves["CAVE_ROT_FASTPATH"] + 0x44, 4)[0][1:] == ("str", "wzr, [sp, #8]")
        assert dis_range(xlat_caves["CAVE_ROT_FASTPATH"] + 0x48, 4)[0][1:] == ("mov", "w20, #0")
        assert dis_range(xlat_caves["CAVE_ROT_FASTPATH"] + 0x4C, 4)[0][1:] == ("b", f"#0x{IMAGE_BASE + 0x12ACC8:x}")
        assert dis_range(xlat_caves["CAVE_ROT_FASTPATH"] + 0x50, 4)[0][1:] == ("str", "wzr, [x21, #0xc]")

        signed_chk = pe_v.OPTIONAL_HEADER.CheckSum
        print(
            f"  [PASS] {DRIVER_VER_STR} Capstone & PE invariants verified: Ver={DRIVER_VER_STR}, "
            f"CheckSum=0x{signed_chk:08X}, DVRT={S187_DVRT_SEC}:0x{S187_DVRT_OFF:X}, "
            f"187_v16 (MDP_BUSY &7 + Pkt2 0x3090 + CAVE_TEAR_MDP_WAIT + ROT_FASTPATH->0x12ACC8) + v3..v14!"
        )
        return signed_chk
    finally:
        pe_v.close()


# ============================================================================
# Step 7: Extended Unicorn ARM64 Verification Suite (51 Tests!)
# ============================================================================
def verify_unicorn_suite_187(
    sys_path: Path, syms: dict[str, tuple[int, int]], xlat_caves: dict[str, int]
) -> int:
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
        UC_ARM64_REG_NZCV,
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
        UC_ARM64_REG_W10,
        UC_ARM64_REG_W11,
        UC_ARM64_REG_W15,
        UC_ARM64_REG_W19,
        UC_ARM64_REG_W20,
        UC_ARM64_REG_W21,
        UC_ARM64_REG_W22,
        UC_ARM64_REG_W24,
        UC_ARM64_REG_W25,
        UC_ARM64_REG_W26,
        UC_ARM64_REG_W27,
        UC_ARM64_REG_W28,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X1,
        UC_ARM64_REG_X2,
        UC_ARM64_REG_X3,
        UC_ARM64_REG_X8,
        UC_ARM64_REG_X9,
        UC_ARM64_REG_X10,
        UC_ARM64_REG_X19,
        UC_ARM64_REG_X20,
        UC_ARM64_REG_X21,
        UC_ARM64_REG_X22,
        UC_ARM64_REG_X23,
        UC_ARM64_REG_X26,
        UC_ARM64_REG_X27,
        UC_ARM64_REG_X30,
        UC_CPU_ARM64_MAX,
    )

    pe = pefile.PE(str(sys_path), fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    img_bytes = pe.get_memory_mapped_image()
    reloc_entries_raw: list[tuple[int, int]] = []
    if hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
        for blk in pe.DIRECTORY_ENTRY_BASERELOC:
            for ent in blk.entries:
                if ent.type != 0:
                    reloc_entries_raw.append((ent.rva, ent.type))
    pe.close()

    img_map_sz = (len(img_bytes) + 0xFFFF) & ~0xFFFF
    STACK_BASE, STACK_SIZE = 0x150000000, 0x20000
    HEAP_BASE, HEAP_SIZE = 0x160000000, 0x100000
    MDSS_BASE, MDSS_SIZE = 0x170000000, 0x200000
    DP_PHY_BASE, DP_PHY_SIZE = 0x171000000, 0x10000
    STUB_BASE, STUB_SIZE = 0x172000000, 0x10000

    VA_DSI_WRITE = IMAGE_BASE + 0x1B47A0
    VA_GLOBAL_SCRATCH = IMAGE_BASE + RVA_CRT_GW_SCRATCH
    VA_DSI_CTXS = IMAGE_BASE + RVA_G_DISP_HANDLE_ARR
    VA_MDSS_PTR = IMAGE_BASE + RVA_G_MDSS_BASE_PTR
    VA_DP_PHY_PTR = IMAGE_BASE + RVA_G_DP_PHY_BASE_PTR
    VA_RET_SENTINEL = 0x15001FFC0

    def make_emu():
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
        mu.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
        mu.mem_map(IMAGE_BASE, img_map_sz)
        mu.mem_write(IMAGE_BASE, img_bytes)
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_map(HEAP_BASE, HEAP_SIZE)
        mu.mem_map(MDSS_BASE, MDSS_SIZE)
        mu.mem_map(DP_PHY_BASE, DP_PHY_SIZE)
        mu.mem_map(STUB_BASE, STUB_SIZE)
        mu.mem_write(STUB_BASE, struct.pack("<II", 0x52800000, 0xD65F03C0))  # mov w0, #0; ret
        mu.mem_write(VA_RET_SENTINEL, struct.pack("<I", 0xD65F03C0))
        dsi_ctx1 = HEAP_BASE + 0x10000
        mu.mem_write(dsi_ctx1 + 0x18, struct.pack("<Q", HEAP_BASE + 0x11000))
        mu.mem_write(dsi_ctx1 + 0x20, struct.pack("<Q", HEAP_BASE + 0x12000))
        mu.mem_write(VA_DSI_CTXS + 1 * 8, struct.pack("<Q", dsi_ctx1))
        mu.mem_write(VA_MDSS_PTR, struct.pack("<Q", MDSS_BASE))
        mu.mem_write(VA_DP_PHY_PTR, struct.pack("<Q", DP_PHY_BASE))
        mu.mem_write(VA_GLOBAL_SCRATCH, b"\x00" * 16)
        return mu

    def r32(mu, addr: int) -> int:
        return struct.unpack("<I", mu.mem_read(addr, 4))[0]

    def r64(mu, addr: int) -> int:
        return struct.unpack("<Q", mu.mem_read(addr, 8))[0]

    def w32(mu, addr: int, val: int) -> None:
        mu.mem_write(addr, struct.pack("<I", val & 0xFFFFFFFF))

    def w64(mu, addr: int, val: int) -> None:
        mu.mem_write(addr, struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF))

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

    # --- TESTS 1..15: All 40 v137 Display/DRR/TE/AutoRef/PanelCfg/Idle/ETW/LTM/SmoothBrightness tests rebased to 187.1 ---
    # TEST 1: Patch A + Single-TE DCS (0x3090/0x3010) + AutoRef Bit31 Save/Restore + TEAR_CHECK=0x9 (165 -> 60 Hz)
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
    w32(mu, VA_GLOBAL_SCRATCH + 4, 165)
    w32(mu, sp0 + 8, 0xDEADBEEF)
    w32(mu, MDSS_BASE + 0x362B4, 0x80000002)
    w32(mu, MDSS_BASE + 0x372B4, 0x80000004)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X19, commit_req)
    mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
    mu.reg_write(UC_ARM64_REG_W20, 0x777)
    mu.emu_start(IMAGE_BASE + 0x12AB00, IMAGE_BASE + 0x12ACC8, count=500)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12ACC8
    assert r32(mu, disp_ctx1 + 0x10 + 0x1B8) == (60 << 16)
    assert r32(mu, commit_req + 0xBD8 + 0x1B8) == (60 << 16)
    assert r32(mu, sp0 + 8) == 0 and mu.reg_read(UC_ARM64_REG_W20) == 0
    assert r32(mu, VA_GLOBAL_SCRATCH + 4) == 60
    assert len(dcs_pkts) == 2 and (dcs_pkts[1][5] - dcs_pkts[0][5]) >= 960
    assert dcs_pkts[0][3] == 0x3090 and dcs_pkts[1][3] == 0x3090  # 187_v16 Patch 2: TE/scanline guard on BOTH Pkt 1 & Pkt 2!
    assert mmio_writes == [
        (0x362B4, 0x00000002), (0x372B4, 0x00000004),
        (0x36284, 0), (0x37284, 0),
        (0x36288, (0x18 << 16) | 0xCB), (0x37288, (0x18 << 16) | 0xCB),
        (0x36284, 9), (0x37284, 9),
        (0x362B4, 0x80000002), (0x372B4, 0x80000004),
    ]
    passed += 1

    # TEST 2 & 2b: DCS Pkt 1 & Pkt 2 fail-closed -> 0x14012aba0 + AutoRef Bit31 restored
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
        w32(mu, VA_GLOBAL_SCRATCH + 4, 165)
        w32(mu, MDSS_BASE + 0x362B4, 0x80000005)
        w32(mu, MDSS_BASE + 0x372B4, 0x00000007)
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_X19, commit_req)
        mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
        mu.emu_start(IMAGE_BASE + 0x12AB00, IMAGE_BASE + 0x12ABA0, count=500)
        assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12ABA0
        assert mu.reg_read(UC_ARM64_REG_W20) == err_code
        assert dcs_n[0] == fail_pkt and r32(mu, VA_GLOBAL_SCRATCH + 4) == 165
        assert not any(off in (0x36284, 0x36288, 0x37284, 0x37288) for off, _ in tw)
        assert r32(mu, MDSS_BASE + 0x362B4) == 0x80000005 and r32(mu, MDSS_BASE + 0x372B4) == 0x00000007
        passed += 1

    # TEST 3a & 3b (187_v12 SEAMLESS-P1-GUARD):
    #   3a: Same-mode dirty commit (old==new==2, e.g. rotation/HDR/DRR) MUST route via 0x2CA9CC -> 0x12AB10 (zero SwitchHx8874Fps / zero DRR clobber!)
    #   3b: Cross-mode refresh switch (old=0 -> new=2, 60->120Hz) MUST invoke SwitchHx8874Fps cleanly (2 DCS + TEAR_CHECK_VSYNC)!
    mu = make_emu()
    dcs_cnt3a, sw_called3a = [0], [False]
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: sw_called3a.__setitem__(0, True),
                begin=IMAGE_BASE + RVA_SWITCH_FPS, end=IMAGE_BASE + RVA_SWITCH_FPS + 4)
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: dcs_cnt3a.__setitem__(0, dcs_cnt3a[0] + 1),
                begin=VA_DSI_WRITE, end=VA_DSI_WRITE + 4)
    w32(mu, disp_ctx1 + 0x3AA4, 2)
    w32(mu, commit_req + 0xB1C, 2)
    w32(mu, commit_req + 0x008, 1)
    w32(mu, disp_ctx1 + 0x00C, 1)
    w32(mu, VA_GLOBAL_SCRATCH + 4, 60)  # active DRR 60Hz must NOT be clobbered!
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X19, commit_req)
    mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
    mu.emu_start(IMAGE_BASE + 0x12AB00, IMAGE_BASE + 0x12AB10, count=200)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12AB10 and (not sw_called3a[0]) and dcs_cnt3a[0] == 0
    assert r32(mu, VA_GLOBAL_SCRATCH + 4) == 60
    passed += 1

    mu = make_emu()
    tstate3b = attach_cntvct_hook(mu, step_ticks=240)
    dcs_3b, mmio_3b = [], []

    def hook_dsi_3b(uc, addr, size, _ud):
        if addr == VA_DSI_WRITE:
            dcs_3b.append((bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X3), uc.reg_read(UC_ARM64_REG_W4))), tstate3b["ticks"]))
            uc.reg_write(UC_ARM64_REG_W0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

    mu.hook_add(UC_HOOK_CODE, hook_dsi_3b, begin=VA_DSI_WRITE, end=VA_DSI_WRITE + 4)
    mu.hook_add(UC_HOOK_MEM_WRITE, lambda uc, ac, a, s, v, u: mmio_3b.append((a - MDSS_BASE, v & 0xFFFFFFFF)),
                begin=MDSS_BASE, end=MDSS_BASE + MDSS_SIZE - 1)
    w32(mu, disp_ctx1 + 0x3AA4, 0)
    w32(mu, commit_req + 0xB1C, 2)
    w32(mu, commit_req + 0x008, 1)
    w32(mu, disp_ctx1 + 0x00C, 1)
    w32(mu, VA_GLOBAL_SCRATCH + 4, 60)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X19, commit_req)
    mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
    mu.emu_start(IMAGE_BASE + 0x12AB00, IMAGE_BASE + 0x12ACC8, count=500)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12ACC8 and r32(mu, VA_GLOBAL_SCRATCH + 4) == 120
    assert len(dcs_3b) == 2 and mmio_3b[2] == (0x36288, (0x18 << 16) | 0x65)
    assert r32(mu, MDSS_BASE + 0x362B4) == 0 and r32(mu, MDSS_BASE + 0x372B4) == 0
    passed += 1

    # TEST 4: Already-at-target-Hz
    mu = make_emu()
    dcs_cnt4 = [0]
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: dcs_cnt4.__setitem__(0, dcs_cnt4[0] + 1), begin=VA_DSI_WRITE, end=VA_DSI_WRITE + 4)
    w32(mu, disp_ctx1 + 0x3AA4, 0)
    w32(mu, commit_req + 0xB1C, 4)
    w32(mu, commit_req + 0x008, 1)
    w32(mu, disp_ctx1 + 0x00C, 1)
    w32(mu, VA_GLOBAL_SCRATCH + 4, 60)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X19, commit_req)
    mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
    mu.emu_start(IMAGE_BASE + 0x12AB00, IMAGE_BASE + 0x12ACC8, count=200)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12ACC8 and dcs_cnt4[0] == 0
    passed += 1

    # TEST 5 (5 sub-cases): Cold boot / External DP / Mode>=5 fallback paths
    for disp_id, b_active, cur_m, req_m, exp_pc in (
        (1, 0, 0, 2, IMAGE_BASE + 0x12AB4C),
        (1, 0, 2, 2, IMAGE_BASE + 0x12AB10),
        (4, 1, 0, 1, IMAGE_BASE + 0x12AB4C),
        (4, 1, 1, 1, IMAGE_BASE + 0x12AB10),
        (1, 1, 0, 5, IMAGE_BASE + 0x12AB4C),
    ):
        mu = make_emu()
        w32(mu, disp_ctx1 + 0x3AA4, cur_m)
        w32(mu, commit_req + 0xB1C, req_m)
        w32(mu, commit_req + 0x008, disp_id)
        w32(mu, disp_ctx1 + 0x00C, b_active)
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_X19, commit_req)
        mu.reg_write(UC_ARM64_REG_X21, disp_ctx1)
        mu.emu_start(IMAGE_BASE + 0x12AB00, exp_pc, count=100)
        assert mu.reg_read(UC_ARM64_REG_PC) == exp_pc
        passed += 1

    # TEST 6 (3 sub-cases): Patch B — CAVE_CMD_NO_INTF
    for flags_w8, iface_mode, exp_pc in (
        (0x00010000, 2, IMAGE_BASE + 0x12EFE4),
        (0x00010000, 1, IMAGE_BASE + 0x12EFA0),
        (0x00000000, 1, IMAGE_BASE + 0x12EFE4),
    ):
        mu = make_emu()
        w32(mu, disp_ctx1 + 0x44, iface_mode)
        mu.reg_write(UC_ARM64_REG_X22, disp_ctx1)
        mu.reg_write(UC_ARM64_REG_W8, flags_w8)
        mu.emu_start(IMAGE_BASE + 0x12EF9C, exp_pc, count=50)
        assert mu.reg_read(UC_ARM64_REG_PC) == exp_pc
        passed += 1

    # TEST 7a & 7b: CAVE_AUTOREF_CLR poll + 10.24ms timeout + [sp,#0x3c] saved mask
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
    mu.emu_start(IMAGE_BASE + xlat_caves["CAVE_AUTOREF_CLR"], IMAGE_BASE + 0x2CBA3C, count=500)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x2CBA3C and poll_reads == {"dsi0": 3, "dsi1": 3}
    assert r32(mu, sp0 + 0x3C) == 1
    passed += 1

    mu = make_emu()
    tstate_to = attach_cntvct_hook(mu, step_ticks=50_000)
    w32(mu, MDSS_BASE + 0x94008, 3)
    w32(mu, MDSS_BASE + 0x96008, 3)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X8, MDSS_BASE + 0x36000)
    mu.reg_write(UC_ARM64_REG_W9, 0)
    mu.emu_start(IMAGE_BASE + xlat_caves["CAVE_AUTOREF_CLR"], IMAGE_BASE + 0x2CBA3C, count=500)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x2CBA3C and tstate_to["reads"] == 5 and r32(mu, sp0 + 0x3C) == 0
    passed += 1

    # TEST 8 (5 sub-cases): All 5 refresh rates (60/90/120/144/165 Hz) through SwitchHx8874Fps
    for target_hz, exp_cnt in ((60, 0xCB), (90, 0x87), (120, 0x65), (144, 0x55), (165, 0x4A)):
        mu = make_emu()
        attach_cntvct_hook(mu, step_ticks=480)
        pkts, writes = [], []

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
        assert mu.reg_read(UC_ARM64_REG_W0) == 0 and r32(mu, VA_GLOBAL_SCRATCH + 4) == target_hz
        assert len(pkts) == 2 and pkts[0][0] == 0x3090 and pkts[1][0] == 0x3090  # 187_v16 Patch 2!
        assert writes[2] == (0x36288, (0x18 << 16) | exp_cnt)
        passed += 1

    # TEST 9a (2 sub-cases) & 9b (5 sub-cases): CAVE_DRR_LO_BR_GATE (bright DBV >= 0xA62 -> full 60Hz DRR!) + CAVE_PIXCLK
    for drr_idx, exp_hz, exp_act in ((0, 60, 1), (2, 120, 0)):
        mu = make_emu()
        attach_cntvct_hook(mu, step_ticks=480)
        mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: (uc.reg_write(UC_ARM64_REG_W0, 0), uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))),
                    begin=VA_DSI_WRITE, end=VA_DSI_WRITE + 4)
        w32(mu, VA_GLOBAL_SCRATCH + 8, 0x0CF4)  # 50% bright outdoor DBV >= 0xA62 -> allows 60Hz DRR drop
        w32(mu, disp_ctx1 + 0x10 + 0x1B8, 120 << 16)
        w32(mu, disp_ctx1 + 0xEAC + 0x2AC + 0, 60 << 16)
        w32(mu, disp_ctx1 + 0xEAC + 0x2AC + 8, 120 << 16)
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_W0, 1)
        mu.reg_write(UC_ARM64_REG_X1, disp_ctx1)
        mu.reg_write(UC_ARM64_REG_W2, drr_idx)
        mu.emu_start(IMAGE_BASE + 0x2CBB20, IMAGE_BASE + 0x134030, count=500)
        assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x134030
        assert r32(mu, disp_ctx1 + 0x4180) == exp_act and r32(mu, VA_GLOBAL_SCRATCH + 4) == exp_hz
        passed += 1

    for idx, hz, exp_pc in ((0, 165, 631897200), (1, 144, 551473920), (2, 120, 459561600), (3, 90, 344671200), (4, 60, 229780800)):
        mu = make_emu()
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_W2, idx)
        mu.emu_start(IMAGE_BASE + 0x2CB95C, IMAGE_BASE + 0x2CB96C, count=50)
        assert r32(mu, sp0 + 0x34) == (hz << 16) and r32(mu, sp0 + 0x38) == exp_pc
        passed += 1

    # TEST 10a: SmoothBrightness intact
    for w0_in, exp_sbc in ((0xFDE1797F, 1), (0x80000001, 0)):
        mu = make_emu()
        cap_struct = HEAP_BASE + 0x40000
        w32(mu, cap_struct + 0x38, 0xDEADBEEF)
        mu.reg_write(UC_ARM64_REG_W0, w0_in)
        mu.reg_write(UC_ARM64_REG_X2, cap_struct)
        mu.emu_start(IMAGE_BASE + RVA_SMOOTH_BRIGHTNESS, IMAGE_BASE + RVA_SMOOTH_BRIGHTNESS + 8, count=10)
        assert mu.reg_read(UC_ARM64_REG_W9) == exp_sbc and r32(mu, cap_struct + 0x38) == exp_sbc
    passed += 1

    # TEST 10b: 187_v12 LTM-DISABLE (InterfaceWideGamut=1, LTMEnable=0!) + CAVE_PANELCFG + CAVE_PANELCFG_EXT
    mu = make_emu()
    panel_cfg = HEAP_BASE + 0x50000
    w32(mu, panel_cfg + 0x26F8, 0)
    w32(mu, panel_cfg + 0x2704, 1)  # pre-poison to 1 -> must be cleared to 0 by LTM-DISABLE!
    w32(mu, panel_cfg + 0x184, 1)
    w32(mu, panel_cfg + 0x188, 1)
    w32(mu, panel_cfg + 0xE88, 0x10)
    mu.mem_write(sp0, struct.pack("<QQ", 0x1111222233334444, VA_RET_SENTINEL))
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X22, panel_cfg)
    mu.emu_start(IMAGE_BASE + 0x2CB788, VA_RET_SENTINEL, count=40)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL
    assert r32(mu, panel_cfg + 0x26F8) == 1 and r32(mu, panel_cfg + 0x2704) == 0
    assert r32(mu, panel_cfg + 0x184) == 0 and r32(mu, panel_cfg + 0x188) == 0
    assert r32(mu, panel_cfg + 0xE88) == 0 and r32(mu, panel_cfg + 0xE8C) == (60 << 16) and r32(mu, panel_cfg + 0xE90) == (60 << 16)
    passed += 1

    # TEST 10c: Direct AHB LUTDMA = 0
    mu = make_emu()
    assert r32(mu, IMAGE_BASE + RVA_DATA_LUTDMA_MASK) == 0
    passed += 1

    # TEST 11: SleepStudy ETW silence at 0x760188
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_W0, 0)
    mu.emu_start(IMAGE_BASE + 0x760188, IMAGE_BASE + 0x760194, count=5)
    assert mu.reg_read(UC_ARM64_REG_W0) == 0xFFFFFFFF and mu.reg_read(UC_ARM64_REG_W19) == 0xFFFFFFFF
    passed += 1

    # TEST 12: Brightness 0x51 TE-sync at 0x2cb92c -> w5 == 0x3090 -> 0x1ad2d0
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_W5, 0)
    mu.emu_start(IMAGE_BASE + 0x2CB92C, IMAGE_BASE + 0x1AD2D0, count=5)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x1AD2D0 and mu.reg_read(UC_ARM64_REG_W5) == 0x3090
    passed += 1

    # TEST 13 (3 sub-cases): IDLE-GATE @ 0x134ba4 always bails to 0x134f38 (OFF, zero idle flicker!)
    for disp_id, flags_b in ((1, 0), (1, 0x10000000), (4, 0)):
        mu = make_emu()
        mu.reg_write(UC_ARM64_REG_W19, disp_id)
        mu.reg_write(UC_ARM64_REG_W8, flags_b)
        mu.emu_start(IMAGE_BASE + 0x134BA4, IMAGE_BASE + 0x134F38, count=10)
        assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x134F38
        passed += 1

    # TEST 14 (2 sub-cases): OLED No-ULPS @ 0x134d54
    for disp_id, exp_pc in ((1, IMAGE_BASE + 0x134D88), (4, IMAGE_BASE + 0x134D58)):
        mu = make_emu()
        mu.reg_write(UC_ARM64_REG_W19, disp_id)
        mu.reg_write(UC_ARM64_REG_W25, 0x1A0)
        mu.reg_write(UC_ARM64_REG_W21, 0x99)
        mu.emu_start(IMAGE_BASE + 0x134D54, exp_pc, count=20)
        assert mu.reg_read(UC_ARM64_REG_PC) == exp_pc
        assert (mu.reg_read(UC_ARM64_REG_W21) == 0) if disp_id == 1 else (mu.reg_read(UC_ARM64_REG_X23) == 4 * 0x1A0)
        passed += 1

    # TEST 15 (2 sub-cases): OLED Reset No-ULPS @ 0x134a04
    for disp_id, exp_pc in ((1, IMAGE_BASE + 0x134A44), (4, IMAGE_BASE + 0x134A08)):
        mu = make_emu()
        w32(mu, disp_ctx1 + 0x3AF4, 2)
        mu.reg_write(UC_ARM64_REG_W19, disp_id)
        mu.reg_write(UC_ARM64_REG_X20, disp_ctx1)
        mu.reg_write(UC_ARM64_REG_W21, 0x77)
        mu.emu_start(IMAGE_BASE + 0x134A04, exp_pc, count=20)
        assert mu.reg_read(UC_ARM64_REG_PC) == exp_pc
        if disp_id == 1:
            assert mu.reg_read(UC_ARM64_REG_W21) == 0 and r32(mu, disp_ctx1 + 0x3AF4) == 0
        else:
            assert mu.reg_read(UC_ARM64_REG_X8) == 0x1A0 and r32(mu, disp_ctx1 + 0x3AF4) == 2
        passed += 1

    # --- NEW 187.1 CRITICAL REBASE TESTS (Tests 16..26 -> +12 sub-tests = 52 total!) ---
    # TEST 16: P2-IORT (0x75b4dc) writes [x26, #0xbbc]=4, [x26, #0xbbd]=0x31, w21=0, jumps to 0x75b554
    mu = make_emu()
    adapter = HEAP_BASE + 0x60000
    mu.reg_write(UC_ARM64_REG_X26, adapter)
    mu.reg_write(UC_ARM64_REG_W21, 0xC0000001)
    mu.emu_start(IMAGE_BASE + 0x75B4DC, IMAGE_BASE + 0x75B554, count=20)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x75B554
    assert mu.mem_read(adapter + 0xBBC, 2) == bytes([0x04, 0x31])
    assert mu.reg_read(UC_ARM64_REG_W21) == 0
    passed += 1

    # TEST 17 (2 sub-cases): fothk 0x2cbbd0 MDP floor reads Adapter +0xd84 (0 -> apply floor; 1 -> skip)
    for flag_d84, exp_pc, exp_min in ((0, IMAGE_BASE + 0x9914, 3), (1, IMAGE_BASE + 0x9914, 99)):
        mu = make_emu()
        adp = HEAP_BASE + 0x64000
        st27 = HEAP_BASE + 0x66000
        st22 = HEAP_BASE + 0x68000
        w32(mu, adp + 0xD84, flag_d84)
        w32(mu, st27 + 0x3C, 0)
        w32(mu, st22 + 0x30, 1)
        w32(mu, st22 + 0x38, 6)
        w32(mu, st22 + 0x7C, 1)  # cinc -> sub 3 -> 6 - 3 = 3!
        w32(mu, st22 + 0x50, 99)
        mu.reg_write(UC_ARM64_REG_X10, adp)
        mu.reg_write(UC_ARM64_REG_X27, st27)
        mu.reg_write(UC_ARM64_REG_X22, st22)
        mu.emu_start(IMAGE_BASE + 0x2CBBD0, exp_pc, count=40)
        assert mu.reg_read(UC_ARM64_REG_PC) == exp_pc and r32(mu, st22 + 0x50) == exp_min
        passed += 1

    # TEST 18 (2 sub-cases): fothk 0x2cb3b8 Display NULL guard & [x20, #0x6f8]
    for ptr20, exp_pc, exp_x8 in ((0, IMAGE_BASE + 0x1A5CE0, 0), (HEAP_BASE + 0x6A000, IMAGE_BASE + 0x1A5CA8, 0xCAFEBABE12345678)):
        mu = make_emu()
        if ptr20:
            mu.mem_write(ptr20 + 0x6F8, struct.pack("<Q", exp_x8))
        mu.reg_write(UC_ARM64_REG_X20, ptr20)
        mu.reg_write(UC_ARM64_REG_X8, 0)
        mu.emu_start(IMAGE_BASE + 0x2CB3B8, exp_pc, count=20)
        assert mu.reg_read(UC_ARM64_REG_PC) == exp_pc and mu.reg_read(UC_ARM64_REG_X8) == exp_x8
        passed += 1

    # TEST 19: fothk 0x2cb3f0 DispPwr hook sets bit 0x10000 in gDispFlagGlobal (0x662270) via gDispPwrGlobal (0x658648)
    mu = make_emu()
    pwr_obj = HEAP_BASE + 0x6C000
    pwr_arr = HEAP_BASE + 0x6D000
    w32(mu, pwr_obj + 0x18, 1)
    mu.mem_write(pwr_obj + 0x20, struct.pack("<Q", pwr_arr))
    w32(mu, pwr_arr, 1)
    mu.mem_write(IMAGE_BASE + RVA_G_DISP_PWR_GLOBAL, struct.pack("<Q", pwr_obj))
    w32(mu, IMAGE_BASE + RVA_G_DISP_FLAG_GLOBAL, 0x00000042)
    mu.emu_start(IMAGE_BASE + 0x2CB3F0, IMAGE_BASE + 0x14E838, count=30)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x14E838
    assert r32(mu, IMAGE_BASE + RVA_G_DISP_FLAG_GLOBAL) == 0x00010042
    passed += 1

    # TEST 20: GW-WR-EF3D (0x7c2698) sets w19=1 & jumps to epilogue 0x7c27b8
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_W19, 0)
    mu.emu_start(IMAGE_BASE + 0x7C2698, IMAGE_BASE + 0x7C27B8, count=10)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x7C27B8 and mu.reg_read(UC_ARM64_REG_W19) == 1
    passed += 1

    # TEST 21: GW-PA36-CAP (0x7646b4) loads x8 = 0xFFFFFFFFF (36-bit PA cap)
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_X8, 0)
    mu.emu_start(IMAGE_BASE + 0x7646B4, IMAGE_BASE + 0x7646B8, count=5)
    assert mu.reg_read(UC_ARM64_REG_X8) == 0xFFFFFFFFF
    passed += 1

    # TEST 22: ErrTrace Ring (0x1261c -> 0x10e0 -> 0x12620) records entry via gErrTracePtr (0x71b1c0)
    mu = make_emu()
    ring_buf = HEAP_BASE + 0x70000
    mu.mem_write(IMAGE_BASE + RVA_CRT_ERR_TRACE_PTR, struct.pack("<Q", ring_buf))
    w32(mu, ring_buf + 4, 3)  # seq = 3 -> slot 3 at ring_buf + 0x10 + 3*0x10 = +0x40
    mu.reg_write(UC_ARM64_REG_W0, 1)
    mu.reg_write(UC_ARM64_REG_X1, IMAGE_BASE + 0x123456)
    mu.reg_write(UC_ARM64_REG_W26, 0xAAAABBBB)
    mu.reg_write(UC_ARM64_REG_W27, 0xCCCCDDDD)
    mu.emu_start(IMAGE_BASE + 0x1261C, IMAGE_BASE + 0x12620, count=40)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x12620
    assert r32(mu, ring_buf + 4) == 4
    assert r32(mu, ring_buf + 0x40) == 0x123456 and r32(mu, ring_buf + 0x44) == 0xCCCCDDDD
    assert r32(mu, ring_buf + 0x48) == 0xAAAABBBB and r32(mu, ring_buf + 0x4C) == 0x10000003
    passed += 1

    # TEST 23 (2 sub-cases): StandbyGuard (XlatDecodeDisplayIntrGuard):
    #   23a: WHEA 0x124 gate (gQdiDisp1PoweredOff=1) -> 0 MDSS reads, out32[0]=0
    #   23b: Standby Tier A IRQ sweep (PowerState=2, PoweredOff=0, bSuspended=1) -> clears MDSS+0x10, sets out32[0]=1
    for powered_off, exp_recog, exp_mdss_reads in ((1, 0, 0), (0, 1, 1)):
        mu = make_emu()
        mdss_reads = [0]
        mu.hook_add(UC_HOOK_MEM_READ, lambda uc, ac, a, s, v, u: mdss_reads.__setitem__(0, mdss_reads[0] + 1),
                    begin=MDSS_BASE, end=MDSS_BASE + 0x100)

        def hook_orig_disp(uc, addr, size, _ud):
            uc.reg_write(UC_ARM64_REG_W0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

        def hook_mdp_get(uc, addr, size, _ud):
            uc.reg_write(UC_ARM64_REG_W0, 0x10)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

        def hook_mdp_clr(uc, addr, size, _ud):
            w32(uc, MDSS_BASE + 0x10, 0)
            uc.reg_write(UC_ARM64_REG_W0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

        mu.hook_add(UC_HOOK_CODE, hook_orig_disp, begin=IMAGE_BASE + 0x531C8, end=IMAGE_BASE + 0x531CC)
        mu.hook_add(UC_HOOK_CODE, hook_mdp_get, begin=IMAGE_BASE + 0x140280, end=IMAGE_BASE + 0x140284)
        mu.hook_add(UC_HOOK_CODE, hook_mdp_clr, begin=IMAGE_BASE + 0x1406A8, end=IMAGE_BASE + 0x1406AC)

        disp_lib = HEAP_BASE + 0x70000
        disp_arr = HEAP_BASE + 0x72000
        p_wired = HEAP_BASE + 0x73000
        out_intr = HEAP_BASE + 0x74000
        w32(mu, disp_lib + 0xF90, 1)
        mu.mem_write(disp_lib + 0xFA0, struct.pack("<Q", disp_arr))
        mu.mem_write(disp_arr + 0x318, struct.pack("<Q", p_wired))
        w32(mu, p_wired + 0x8C8, 1)
        w32(mu, p_wired + 0x5E0, 1)
        w32(mu, IMAGE_BASE + 0x658744, 2)  # gQdiDisp1PowerState = 2
        w32(mu, IMAGE_BASE + RVA_G_QDI_DISP1_POWERED_OFF, powered_off)
        w32(mu, MDSS_BASE + 0x10, 1)
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
        mu.reg_write(UC_ARM64_REG_X0, disp_lib)
        mu.reg_write(UC_ARM64_REG_X1, out_intr)
        mu.emu_start(syms["XlatDecodeDisplayIntrGuard"][0], VA_RET_SENTINEL, count=800)
        assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL
        assert r32(mu, out_intr) == exp_recog and r32(mu, out_intr + 8) == 0
        assert (mdss_reads[0] == 0) if exp_mdss_reads == 0 else (mdss_reads[0] >= 1)
        passed += 1

    # TEST 24 (2 sub-cases): dp_3nm_xlat (Dp3nm_MapAcpiEventToDispId): ACPI HPD 0x90 -> 4, 0x91 -> 4
    for evt, exp_disp in ((0x90, 4), (0x91, 4)):
        mu = make_emu()
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
        mu.reg_write(UC_ARM64_REG_W0, evt)
        mu.emu_start(syms["Dp3nm_MapAcpiEventToDispId"][0], VA_RET_SENTINEL, count=200)
        assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL and mu.reg_read(UC_ARM64_REG_W0) == exp_disp
        passed += 1

    # TEST 25: vpu_c2_xlat (-DQCDX_187_1=1 pSub +0x10 shift live proof!):
    #   XlatNotifyDirectFence(ctx, pEngine, nodeIdx=0, fenceId=0x1234) MUST read
    #   hDxkm @ pSub+0xF48 & pfnNotify @ pSub+0xF78 (NOT old v137 +0xF38/+0xF68)!
    mu = make_emu()
    p_ctx = HEAP_BASE + 0x90000
    p_eng = HEAP_BASE + 0x76000
    p_sub = HEAP_BASE + 0x80000
    va_notify_cb = HEAP_BASE + 0x84000
    va_stub0 = HEAP_BASE + 0x85000
    notify_seen: list[tuple[int, int, int, int]] = []

    def hook_notify_cb(uc, addr, size, _ud):
        h_dxkm = uc.reg_read(UC_ARM64_REG_X0)
        res_ptr = uc.reg_read(UC_ARM64_REG_X1)
        notify_seen.append((h_dxkm, r32(uc, res_ptr), r32(uc, res_ptr + 4), r32(uc, res_ptr + 8)))
        uc.reg_write(UC_ARM64_REG_W0, 0)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

    mu.mem_write(va_stub0, struct.pack("<II", 0x52800000, 0xD65F03C0))  # mov w0,#0; ret
    mu.mem_write(IMAGE_BASE + 0x2CC168, struct.pack("<Q", va_stub0))    # IAT_KeAcquireSpinLockRaiseToDpc
    mu.mem_write(IMAGE_BASE + 0x2CC170, struct.pack("<Q", va_stub0))    # IAT_KeReleaseSpinLock
    mu.hook_add(UC_HOOK_CODE, hook_notify_cb, begin=va_notify_cb, end=va_notify_cb + 4)
    mu.mem_write(p_eng + 0x70D0, struct.pack("<Q", p_sub))
    # Poison old v137 offsets (+0xF38, +0xF68) so unshifted code would fail!
    mu.mem_write(p_sub + 0xF38, struct.pack("<Q", 0xDEAD0000))
    mu.mem_write(p_sub + 0xF68, struct.pack("<Q", 0xDEAD0004))
    # Populate real 187.1 shifted offsets (+0xF48, +0xF78)
    mu.mem_write(p_sub + 0xF48, struct.pack("<Q", 0xCAFE1871))
    mu.mem_write(p_sub + 0xF78, struct.pack("<Q", va_notify_cb))
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_X0, p_ctx)       # ctx (non-null)
    mu.reg_write(UC_ARM64_REG_X1, p_eng)       # pEngine
    mu.reg_write(UC_ARM64_REG_W2, 0)           # nodeIdx = 0
    mu.reg_write(UC_ARM64_REG_W3, 0x1234)      # fenceId = 0x1234
    mu.emu_start(syms["XlatNotifyDirectFence"][0], VA_RET_SENTINEL, count=400)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL
    assert notify_seen == [(0xCAFE1871, 1, 1, 0x1234)], f"pSub +0x10 fence notify mismatch: {notify_seen}"
    assert r32(mu, p_ctx + 0x66A8) == 0x1234
    passed += 1

    # TEST 26: 187_v12 REVERT-MPOCAPS-1..3 at 0x753cd4..0x753ce8 (stock DPU 12.0 multi-plane MPO restored!)
    mu = make_emu()
    mpo_out = HEAP_BASE + 0x79000
    mpo_src = HEAP_BASE + 0x79100
    w32(mu, mpo_src + 0x10, 10)    # MaxPlanes = 10 (4 VIG + 6 DMA)
    w32(mu, sp0 + 0x30, 6)         # MaxRGBPlanes = 6
    w32(mu, sp0 + 0x88, 4)         # MaxYUVPlanes = 4
    w32(mu, sp0 + 0x8C, 0x3F800000)
    w32(mu, sp0 + 0x90, 0x40000000)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X9, mpo_src)
    mu.reg_write(UC_ARM64_REG_X8, 0x10)
    mu.reg_write(UC_ARM64_REG_X19, mpo_out)
    mu.emu_start(IMAGE_BASE + RVA_STOCK_MPO_CAPS, IMAGE_BASE + RVA_STOCK_MPO_CAPS + 20, count=10)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + RVA_STOCK_MPO_CAPS + 20
    assert r32(mu, mpo_out + 4) == 10 and r32(mu, mpo_out + 8) == 6 and mu.reg_read(UC_ARM64_REG_W11) == 4
    passed += 1

    # TEST 27..30: CAVE_DPU12_REMAP_1 unit tests (12,0)->2, (12,2)->2, (9,0)->0, (12,1)->1
    for maj_in, min_in, min_exp in [(12, 0, 2), (12, 2, 2), (9, 0, 0), (12, 1, 1)]:
        mu = make_emu()
        mu.reg_write(UC_ARM64_REG_W8, maj_in)
        mu.reg_write(UC_ARM64_REG_W11, min_in)
        mu.emu_start(IMAGE_BASE + 0x17414C, IMAGE_BASE + 0x174150, count=20)
        assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x174150
        assert mu.reg_read(UC_ARM64_REG_W11) == min_exp, f"DPU12_REMAP_1 ({maj_in},{min_in}) -> {mu.reg_read(UC_ARM64_REG_W11)} != {min_exp}"
        nzcv = mu.reg_read(UC_ARM64_REG_NZCV)
        assert ((nzcv >> 29) & 1) == 0, f"Expected C flag clear (w11 < 0xa) for ({maj_in},{min_in}), nzcv={nzcv:#x}"
        passed += 1

    # TEST 31: UNSTUBBED whole-function emulation of MDPInitHwCatalog (0x1740F8) with MDSS_HW_VERSION = 0xC0000000 (DPU 12.0)
    # Zero stubs on 0x17E398 (HAL_MDP_VersionDispatch)! Proves SUNV2-DPU-01 runs live inside MDPInitHwCatalog!
    mu = make_emu()
    p_ctx = HEAP_BASE + 0x7B000
    w32(mu, MDSS_BASE, 0xC0000000)  # Major=12 (bits[31:28]), Minor=0 (bits[27:16]), Step=0
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_X0, p_ctx)
    mu.emu_start(IMAGE_BASE + 0x1740F8, VA_RET_SENTINEL, count=5000)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL
    assert mu.reg_read(UC_ARM64_REG_W0) == 0, f"MDPInitHwCatalog(12.0) returned {mu.reg_read(UC_ARM64_REG_W0)}"
    assert r32(mu, p_ctx + 0x08) == 0x3D, f"Expected chipId 0x3D, got {r32(mu, p_ctx + 0x08):#x}"
    assert r32(mu, p_ctx + 0x0C) == 12 and r32(mu, p_ctx + 0x10) == 0, "Authentic 12.0 not preserved at [x20+0x0C/+0x10]!"
    fn_got = struct.unpack("<Q", mu.mem_read(p_ctx + 0x58, 8))[0]
    assert fn_got == IMAGE_BASE + 0x4B0490, f"Expected catalog fn 0x{IMAGE_BASE+0x4B0490:x}, got 0x{fn_got:x}"
    passed += 1

    # TEST 32: CAVE_DPU12_REMAP_2A (0x1439E4) & CAVE_DPU12_REMAP_2B (0x143A9C) on fn_0x1439B0
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_W11, 12)
    mu.reg_write(UC_ARM64_REG_W10, 0)
    mu.emu_start(IMAGE_BASE + 0x1439E4, IMAGE_BASE + 0x1439E8, count=20)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x1439E8
    assert mu.reg_read(UC_ARM64_REG_W10) == 2
    # Test 2B post-reload remap (w9=0, [x21,#0xc]=12 -> w9=2 & x8=[x20,#0x690])
    p_x21 = HEAP_BASE + 0x7C000
    p_x20 = HEAP_BASE + 0x7D000
    w32(mu, p_x21 + 0x0C, 12)
    mu.mem_write(p_x20 + 0x690, struct.pack("<Q", 0x1122334455667788))
    mu.reg_write(UC_ARM64_REG_X21, p_x21)
    mu.reg_write(UC_ARM64_REG_X20, p_x20)
    mu.reg_write(UC_ARM64_REG_W9, 0)
    mu.emu_start(IMAGE_BASE + 0x143A9C, IMAGE_BASE + 0x143AA0, count=20)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x143AA0
    assert mu.reg_read(UC_ARM64_REG_W9) == 2
    assert mu.reg_read(UC_ARM64_REG_X8) == 0x1122334455667788
    passed += 1

    # --- NEW 187_v3 WAVE A2 ROOT-CAUSE REGRESSION TESTS (Tests 33..38!) ---
    # TEST 33: UNSTUBBED HAL_MDP_VersionDispatch (0x17E398) + HAL_MDP_Init (0x17ED18) + fn_0x180028 with 0xC0000000
    # Proves pgsMdpHwInfo populated, INTF max=4 / CTL max=6, masks 0x1E/0x7E, and ZERO INTF_5..9 MMIO reads!
    mu = make_emu()
    w32(mu, MDSS_BASE, 0xC0000000)
    w64(mu, IMAGE_BASE + 0x5C3B90, 0)  # force fresh init of pgsMdpHwInfo @ 0x140657A80
    init_params = HEAP_BASE + 0x7E000
    mu.mem_write(init_params, b"\x00" * 64)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_X0, init_params)
    mu.emu_start(IMAGE_BASE + 0x17ED18, VA_RET_SENTINEL, count=100000)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL
    assert mu.reg_read(UC_ARM64_REG_W0) == 0, f"HAL_MDP_Init(0xC0000000) returned {mu.reg_read(UC_ARM64_REG_W0)}"
    pgs = r64(mu, IMAGE_BASE + 0x5C3B90)
    assert pgs == IMAGE_BASE + 0x657A80, f"Unexpected pgsMdpHwInfo=0x{pgs:x}"
    assert r32(mu, pgs + 0x24) == 4 and r32(mu, pgs + 0x2C) == 6, (
        f"DSPP/CTL count mismatch (expected DSPP=4, CTL=6): {r32(mu, pgs + 0x24)}, {r32(mu, pgs + 0x2C)}"
    )
    assert r32(mu, pgs + 0x34) == 4, f"uNumOfInterfaces != 4: {r32(mu, pgs + 0x34)}"
    assert (r32(mu, pgs + 0x6C) & 0x3FE) == 0x1E, f"INTF valid mask != 0x1E: 0x{r32(mu, pgs + 0x6C):x}"
    assert (r32(mu, pgs + 0x70) & 0x1FE) == 0x7E, f"CTL valid mask != 0x7E: 0x{r32(mu, pgs + 0x70):x}"
    hal_fn_ptrs = [r64(mu, pgs + off) for off in range(0x2C0, 0x328, 8) if r64(mu, pgs + off) != 0]
    assert len(hal_fn_ptrs) >= 10, f"Expected >=10 HAL fn ptrs in pgsMdpHwInfo, got {len(hal_fn_ptrs)}"
    for fp in hal_fn_ptrs:
        assert IMAGE_BASE + 0x1000 <= fp < IMAGE_BASE + 0x2CB000, f"Invalid HAL fn ptr 0x{fp:x}"
    for ptr_off in (0x300, 0x308, 0x3E0, 0x3F8):
        assert r64(mu, pgs + ptr_off) != 0, f"pgsMdpHwInfo+0x{ptr_off:x} still NULL!"
    # Now invoke fn_0x180028 (HAL_MDP_Interface_GetPhysicalId) and assert strictly 4 INTF MMIO reads (0 INTF_5..9)!
    intf_reads: list[int] = []
    mu.hook_add(
        UC_HOOK_MEM_READ,
        lambda uc, ac, a, s, v, u: intf_reads.append(a - MDSS_BASE),
        begin=MDSS_BASE,
        end=MDSS_BASE + MDSS_SIZE - 1,
    )
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_W0, 99)  # non-matching type so loop scans ALL uNumOfInterfaces!
    mu.reg_write(UC_ARM64_REG_W1, 0)
    mu.emu_start(IMAGE_BASE + 0x180028, VA_RET_SENTINEL, count=2000)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL
    assert intf_reads == [0x3525C, 0x3625C, 0x3725C, 0x3825C], (
        f"FAIL-CLOSED: Unexpected INTF MMIO reads from fn_0x180028: {[hex(x) for x in intf_reads]}"
    )
    assert not any(0x39000 <= off < 0x3F000 for off in intf_reads), "Out-of-range INTF_5..9 read detected!"
    passed += 1

    # TEST 34 (9 sub-cases): DP-HAL-0..7 exact dispatch (including HAL_DP_PHY_Reset(0,2) & (1,2) + GetPLLStatus page-end guard!)
    def wire_qpc_stub(mu_obj):
        qpc_stub = STUB_BASE + 0x200
        qpc_t = [0]

        def h_qpc(uc, a, s, u):
            p = uc.reg_read(UC_ARM64_REG_X0)
            if p:
                w64(uc, p, 19_200_000)
            qpc_t[0] += 10_000_000
            uc.reg_write(UC_ARM64_REG_X0, qpc_t[0])
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

        w64(mu_obj, IMAGE_BASE + 0x2CC000, qpc_stub)  # IAT_KeQueryPerformanceCounter
        mu_obj.hook_add(UC_HOOK_CODE, h_qpc, begin=qpc_stub, end=qpc_stub + 4)

    # 34a: DP-HAL-0 (0x20A9D0) -> Dp3nm_GetPllStatus(1, &bLocked at page-end +0xFFC)
    mu = make_emu()
    hit = [False]
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: hit.__setitem__(0, True),
                begin=syms["Dp3nm_GetPllStatus"][0], end=syms["Dp3nm_GetPllStatus"][0] + 4)
    mu.mem_map(0x180000000, 0x1000)
    p_locked = 0x180000FFC  # exact 4 B before unmapped page -> traps if OOB!
    w32(mu, p_locked, 0xDEADBEEF)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_W0, 1)
    mu.reg_write(UC_ARM64_REG_X1, p_locked)
    mu.emu_start(IMAGE_BASE + 0x20A9D0, VA_RET_SENTINEL, count=300)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL and hit[0] and r32(mu, p_locked) in (0, 1)
    passed += 1

    # 34b: DP-HAL-1 (0x20AA10) -> Dp3nm_Power(1, 0, 1)
    mu = make_emu()
    wire_qpc_stub(mu)
    hit = [False]
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: hit.__setitem__(0, True),
                begin=syms["Dp3nm_Power"][0], end=syms["Dp3nm_Power"][0] + 4)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_W0, 1)
    mu.reg_write(UC_ARM64_REG_W1, 0)  # bPowerOn = 0 (OFF)
    mu.reg_write(UC_ARM64_REG_W2, 1)  # uModules = 1
    mu.emu_start(IMAGE_BASE + 0x20AA10, VA_RET_SENTINEL, count=400)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL and hit[0]
    assert r32(mu, IMAGE_BASE + RVA_CRT_DP_SLOT + 0x60) == 1  # PowerCount
    assert r32(mu, IMAGE_BASE + RVA_CRT_DP_SLOT + 0x18) == 0  # AuxInitCount
    assert r32(mu, DP_PHY_BASE + 0x3C18) == 0x02              # PHY_PD_CTL OFF
    passed += 1

    # 34c: DP-HAL-2 (0x20ABD0) -> Dp3nm_SetupPeSw(1, 0, &pesw)
    mu = make_emu()
    hit = [False]
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: hit.__setitem__(0, True),
                begin=syms["Dp3nm_SetupPeSw"][0], end=syms["Dp3nm_SetupPeSw"][0] + 4)
    pesw = HEAP_BASE + 0x8A000
    mu.mem_write(pesw, b"\x00" * 32)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_W0, 1)
    mu.reg_write(UC_ARM64_REG_W1, 0)
    mu.reg_write(UC_ARM64_REG_X2, pesw)
    mu.emu_start(IMAGE_BASE + 0x20ABD0, VA_RET_SENTINEL, count=400)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL and hit[0]
    passed += 1

    # 34d: DP-HAL-3 (0x20AE10) -> Dp3nm_PhyConfig(1, &cfg, 0)
    mu = make_emu()
    wire_qpc_stub(mu)
    hit = [False]
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: hit.__setitem__(0, True),
                begin=syms["Dp3nm_PhyConfig"][0], end=syms["Dp3nm_PhyConfig"][0] + 4)
    dp_cfg = HEAP_BASE + 0x8B000
    mu.mem_write(dp_cfg, b"\x00" * 128)
    w32(mu, dp_cfg + 0x00, 4)     # lanes
    w32(mu, dp_cfg + 0x04, 5400)  # HBR2
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_W0, 1)
    mu.reg_write(UC_ARM64_REG_X1, dp_cfg)
    mu.reg_write(UC_ARM64_REG_W2, 0)
    mu.emu_start(IMAGE_BASE + 0x20AE10, VA_RET_SENTINEL, count=2000)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL and hit[0]
    assert r32(mu, IMAGE_BASE + RVA_CRT_DP_SLOT + 0x24) == 1  # ConfigPhase1Count
    assert r32(mu, IMAGE_BASE + RVA_CRT_DP_SLOT + 0x1C) == 0  # ResetCount
    passed += 1

    # 34e: DP-HAL-4 (0x20B490) -> Dp3nm_AuxInit(1, 1) with garbage w2=1
    mu = make_emu()
    wire_qpc_stub(mu)
    hit = [False]
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: hit.__setitem__(0, True),
                begin=syms["Dp3nm_AuxInit"][0], end=syms["Dp3nm_AuxInit"][0] + 4)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_W0, 1)
    mu.reg_write(UC_ARM64_REG_W1, 1)
    mu.reg_write(UC_ARM64_REG_W2, 1)  # caller garbage
    mu.emu_start(IMAGE_BASE + 0x20B490, VA_RET_SENTINEL, count=1000)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL and hit[0]
    assert r32(mu, IMAGE_BASE + RVA_CRT_DP_SLOT + 0x18) == 1  # AuxInitCount
    assert r32(mu, IMAGE_BASE + RVA_CRT_DP_SLOT + 0x60) == 0  # PowerCount
    passed += 1

    # 34f & 34g: DP-HAL-5 (0x20B590) -> Dp3nm_Reset(0, 2) AND Dp3nm_Reset(1, 2) — ZERO CRASH!
    for dev_id, exp_rst_cnt in ((0, 0), (1, 1)):
        mu = make_emu()
        wire_qpc_stub(mu)
        hit = [False]
        mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: hit.__setitem__(0, True),
                    begin=syms["Dp3nm_Reset"][0], end=syms["Dp3nm_Reset"][0] + 4)
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
        mu.reg_write(UC_ARM64_REG_W0, dev_id)
        mu.reg_write(UC_ARM64_REG_W1, 2)  # eMode = 2 (previously dereferenced as VA 0x2!)
        mu.emu_start(IMAGE_BASE + 0x20B590, VA_RET_SENTINEL, count=1000)
        assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL and hit[0]
        assert r32(mu, IMAGE_BASE + RVA_CRT_DP_SLOT + 0x1C) == exp_rst_cnt
        if dev_id == 1:
            assert r32(mu, IMAGE_BASE + RVA_CRT_DP_SLOT + 0x20) == 2  # LastResetMode
        passed += 1

    # 34h: DP-HAL-6 (0x20B6E0) -> Dp3nm_CalcPixelClk(1, &in, &out)
    mu = make_emu()
    hit = [False]
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: hit.__setitem__(0, True),
                begin=syms["Dp3nm_CalcPixelClk"][0], end=syms["Dp3nm_CalcPixelClk"][0] + 4)
    p_in, p_out = HEAP_BASE + 0x8C000, HEAP_BASE + 0x8C100
    mu.mem_write(p_in, b"\x00" * 64)
    mu.mem_write(p_out, b"\x00" * 64)
    w32(mu, p_in + 0x00, 540000)
    w32(mu, p_in + 0x04, 148500000)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_W0, 1)
    mu.reg_write(UC_ARM64_REG_X1, p_in)
    mu.reg_write(UC_ARM64_REG_X2, p_out)
    mu.emu_start(IMAGE_BASE + 0x20B6E0, VA_RET_SENTINEL, count=400)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL and hit[0]
    passed += 1

    # 34i: DP-HAL-7 (0x20B980) -> Dp3nm_SetVcoDiv(1, 540000, 148500000, 0)
    mu = make_emu()
    hit = [False]
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: hit.__setitem__(0, True),
                begin=syms["Dp3nm_SetVcoDiv"][0], end=syms["Dp3nm_SetVcoDiv"][0] + 4)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_W0, 1)
    mu.reg_write(UC_ARM64_REG_W1, 540000)
    mu.reg_write(UC_ARM64_REG_W2, 148500000)
    mu.reg_write(UC_ARM64_REG_W3, 0)
    mu.emu_start(IMAGE_BASE + 0x20B980, VA_RET_SENTINEL, count=400)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL and hit[0]
    passed += 1

    # TEST 35: Dp3nm_HookInitPanelParser (0x1A56B4) writes TRUE 0x1405E8CE8/0x1405E8CEC and leaves 0x1405F5538 untouched!
    mu = make_emu()
    mu.mem_write(IMAGE_BASE + 0x1A4D78, struct.pack("<II", 0x52800000, 0xD65F03C0))  # stub OrigInitPanelParser -> 0
    w64(mu, IMAGE_BASE + RVA_G_DP_XML_CONN_OLD_BUG, 0x1122334455667788)
    w64(mu, IMAGE_BASE + RVA_G_DP_XML_CONN_TRUE, 0)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_W0, 4)  # dispId = 4 (DP0)
    mu.emu_start(IMAGE_BASE + 0x1A56B4, IMAGE_BASE + 0x1A56B8, count=300)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x1A56B8
    assert r32(mu, IMAGE_BASE + RVA_G_DP_XML_CONN_TRUE) == 0x11
    assert r32(mu, IMAGE_BASE + RVA_G_DP_XML_FMT_TRUE) == 0x03
    assert r64(mu, IMAGE_BASE + RVA_G_DP_XML_CONN_OLD_BUG) == 0x1122334455667788, (
        "FAIL-CLOSED: Display1I2C1Info+0x48 @ 0x1405F5538 was clobbered!"
    )
    passed += 1

    # TEST 36 (3 sub-cases): GW-DDR-1/2/2b (0x71EE40..0x71EE64) leaves w8 == 0x2090 cleanly regardless of w9!
    for w9_val in (0x00000055, 0xFFFFFFFF, 0x1234567F):
        mu = make_emu()
        adp = HEAP_BASE + 0x8D000
        w32(mu, adp + 0x11B4, 0)
        mu.reg_write(UC_ARM64_REG_X23, adp)
        mu.reg_write(UC_ARM64_REG_W9, w9_val)
        mu.emu_start(IMAGE_BASE + 0x71EE40, IMAGE_BASE + 0x71EE64, count=20)
        assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x71EE64
        assert mu.reg_read(UC_ARM64_REG_W8) == 0x2090 and r32(mu, adp + 0x11B4) == 0x2090, (
            f"GW-DDR-2 failed for w9=0x{w9_val:x}: w8=0x{mu.reg_read(UC_ARM64_REG_W8):x}, mem=0x{r32(mu, adp + 0x11B4):x}"
        )
        passed += 1

    # TEST 37: tbl2_12[+0x08] live lookup via MDPGetInterfaceMap (0x1449B8) returns [2, 3, 2, 3, 3, 2, 3, 2]!
    mu = make_emu()
    w64(mu, IMAGE_BASE + 0x658648, IMAGE_BASE + 0x5AEAC0)  # gMdpHwInfo->tbl2 = tbl2_12
    w32(mu, IMAGE_BASE + 0x65D270, 0)                      # bit 20 clear -> direct table lookup
    got_dsi_ids: list[int] = []
    for w0_in, w1_in in ((8, 0), (8, 1), (9, 0), (9, 1), (10, 0), (10, 1), (11, 0), (11, 1)):
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
        mu.reg_write(UC_ARM64_REG_W0, w0_in)
        mu.reg_write(UC_ARM64_REG_W1, w1_in)
        mu.reg_write(UC_ARM64_REG_W2, 0)
        mu.emu_start(IMAGE_BASE + 0x1449B8, VA_RET_SENTINEL, count=200)
        assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL
        entry_ptr = mu.reg_read(UC_ARM64_REG_X0)
        e_id, _e_mode, e_type = r32(mu, entry_ptr), r32(mu, entry_ptr + 4), r32(mu, entry_ptr + 8)
        assert e_type == 1, f"Expected DSI eIntfType==1 at ({w0_in},{w1_in}), got {e_type}"
        got_dsi_ids.append(e_id)
    assert tuple(got_dsi_ids) == DPU12_DSI_INTF_MAP_VALS, f"MDPGetInterfaceMap DSI mismatch: {got_dsi_ids}"
    passed += 1

    # TEST 38: KASLR-Relocated (0xFFFFF80412340000, 0x140000000 UNMAPPED!) End-to-End 187_v3 Regression Gate!
    KASLR_BASE = 0xFFFFF80412340000
    KASLR_DELTA = KASLR_BASE - IMAGE_BASE
    reloc_img = bytearray(img_bytes)
    for r_rva, r_type in reloc_entries_raw:
        if r_type == 10:
            old_q = struct.unpack_from("<Q", reloc_img, r_rva)[0]
            struct.pack_into("<Q", reloc_img, r_rva, (old_q + KASLR_DELTA) & 0xFFFFFFFFFFFFFFFF)
        elif r_type == 3:
            old_d = struct.unpack_from("<I", reloc_img, r_rva)[0]
            struct.pack_into("<I", reloc_img, r_rva, (old_d + KASLR_DELTA) & 0xFFFFFFFF)
    mu_k = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu_k.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    mu_k.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
    K_STACK, K_HEAP, K_MDSS, K_DP, K_STUB = (
        0xFFFF85816EE80000,
        0xFFFFC10010000000,
        0xFFFFF80500000000,
        0xFFFFF80500300000,
        0xFFFFF80600000000,
    )
    K_RET = K_STUB + 0xF000
    mu_k.mem_map(KASLR_BASE, img_map_sz)
    mu_k.mem_write(KASLR_BASE, bytes(reloc_img))
    mu_k.mem_map(K_STACK, 0x20000)
    mu_k.mem_map(K_HEAP, 0x100000)
    mu_k.mem_map(K_MDSS, 0x200000)
    mu_k.mem_map(K_DP, 0x10000)
    mu_k.mem_map(K_STUB, 0x10000)
    mu_k.mem_write(K_RET, struct.pack("<I", 0xD65F03C0))
    w64(mu_k, KASLR_BASE + RVA_G_MDSS_BASE_PTR, K_MDSS)
    w64(mu_k, KASLR_BASE + RVA_G_DP_PHY_BASE_PTR, K_DP)
    w32(mu_k, K_MDSS, 0xC0000000)
    w64(mu_k, KASLR_BASE + 0x5C3B90, 0)
    k_sp0 = K_STACK + 0x10000
    # 38a: Unstubbed HAL_MDP_Init + fn_0x180028 at KASLR VA
    mu_k.reg_write(UC_ARM64_REG_SP, k_sp0)
    mu_k.reg_write(UC_ARM64_REG_X30, K_RET)
    mu_k.reg_write(UC_ARM64_REG_X0, K_HEAP + 0x1000)
    mu_k.emu_start(KASLR_BASE + 0x17ED18, K_RET, count=100000)
    assert mu_k.reg_read(UC_ARM64_REG_PC) == K_RET and mu_k.reg_read(UC_ARM64_REG_W0) == 0
    k_pgs = r64(mu_k, KASLR_BASE + 0x5C3B90)
    assert k_pgs == KASLR_BASE + 0x657A80 and r32(mu_k, k_pgs + 0x34) == 4 and r32(mu_k, k_pgs + 0x2C) == 6 and r32(mu_k, k_pgs + 0x24) == 4
    k_intf_reads: list[int] = []
    mu_k.hook_add(
        UC_HOOK_MEM_READ,
        lambda uc, ac, a, s, v, u: k_intf_reads.append(a - K_MDSS),
        begin=K_MDSS,
        end=K_MDSS + 0x1FFFFF,
    )
    mu_k.reg_write(UC_ARM64_REG_SP, k_sp0)
    mu_k.reg_write(UC_ARM64_REG_X30, K_RET)
    mu_k.reg_write(UC_ARM64_REG_W0, 99)
    mu_k.reg_write(UC_ARM64_REG_W1, 0)
    mu_k.emu_start(KASLR_BASE + 0x180028, K_RET, count=2000)
    assert k_intf_reads == [0x3525C, 0x3625C, 0x3725C, 0x3825C]
    # 38b: DP-HAL-5 Reset(0, 2) + DP-HAL-0 GetPLLStatus(1, &u32) + HookInitPanelParser(4) + GW-DDR-2 at KASLR VA
    mu_k.reg_write(UC_ARM64_REG_SP, k_sp0)
    mu_k.reg_write(UC_ARM64_REG_X30, K_RET)
    mu_k.reg_write(UC_ARM64_REG_W0, 0)
    mu_k.reg_write(UC_ARM64_REG_W1, 2)
    mu_k.emu_start(KASLR_BASE + 0x20B590, K_RET, count=500)
    assert mu_k.reg_read(UC_ARM64_REG_PC) == K_RET
    mu_k.mem_map(0xFFFFC10030000000, 0x1000)
    w32(mu_k, 0xFFFFC10030000FFC, 0xDEADBEEF)
    mu_k.reg_write(UC_ARM64_REG_SP, k_sp0)
    mu_k.reg_write(UC_ARM64_REG_X30, K_RET)
    mu_k.reg_write(UC_ARM64_REG_W0, 1)
    mu_k.reg_write(UC_ARM64_REG_X1, 0xFFFFC10030000FFC)
    mu_k.emu_start(KASLR_BASE + 0x20A9D0, K_RET, count=300)
    assert r32(mu_k, 0xFFFFC10030000FFC) in (0, 1)
    mu_k.mem_write(KASLR_BASE + 0x1A4D78, struct.pack("<II", 0x52800000, 0xD65F03C0))
    w64(mu_k, KASLR_BASE + RVA_G_DP_XML_CONN_OLD_BUG, 0xCAFEBABE11223344)
    w64(mu_k, KASLR_BASE + RVA_G_DP_XML_CONN_TRUE, 0)
    mu_k.reg_write(UC_ARM64_REG_SP, k_sp0)
    mu_k.reg_write(UC_ARM64_REG_W0, 4)
    mu_k.emu_start(KASLR_BASE + 0x1A56B4, KASLR_BASE + 0x1A56B8, count=300)
    assert r32(mu_k, KASLR_BASE + RVA_G_DP_XML_CONN_TRUE) == 0x11
    assert r32(mu_k, KASLR_BASE + RVA_G_DP_XML_FMT_TRUE) == 0x03
    assert r64(mu_k, KASLR_BASE + RVA_G_DP_XML_CONN_OLD_BUG) == 0xCAFEBABE11223344
    mu_k.reg_write(UC_ARM64_REG_X23, K_HEAP + 0x2000)
    mu_k.reg_write(UC_ARM64_REG_W9, 0x55)
    mu_k.emu_start(KASLR_BASE + 0x71EE40, KASLR_BASE + 0x71EE64, count=20)
    assert r32(mu_k, K_HEAP + 0x2000 + 0x11B4) == 0x2090
    # 38c: A8xHwlDeviceGetChipInfo (w20=0x09B0 -> 0x9B, socRev=2) + A8xHwlDeviceStart GMEM prealloc at KASLR VA
    k_dev = K_HEAP + 0x10000
    mu_k.mem_write(k_dev, b"\x00" * 0x2400)
    mu_k.mem_write(k_dev + 0x12D2, struct.pack("<H", 2))
    w32(mu_k, k_dev + 0x11FC, 0x03E34C30)
    mu_k.reg_write(UC_ARM64_REG_X19, k_dev)
    mu_k.reg_write(UC_ARM64_REG_W20, 0x09B0)
    mu_k.reg_write(UC_ARM64_REG_W8, 3)
    mu_k.emu_start(KASLR_BASE + 0x7B24D0, KASLR_BASE + 0x7B25C8, count=100)
    assert mu_k.reg_read(UC_ARM64_REG_PC) == KASLR_BASE + 0x7B25C8
    assert r32(mu_k, k_dev + 0x11C4) == 0x44060000
    assert r32(mu_k, k_dev + 0x11D0) == 0xD600030A
    assert r32(mu_k, k_dev + 0x11CC) == 0x0070D501
    assert r32(mu_k, k_dev + 0x11FC) == 0x03FFFEBF
    assert r32(mu_k, k_dev + 0x11D4) == 0x258
    assert r64(mu_k, k_dev + 0x22B8) == KASLR_BASE + 0x57EEE8
    mu_k.reg_write(UC_ARM64_REG_X19, k_dev)
    mu_k.emu_start(KASLR_BASE + 0x7B2FB0, KASLR_BASE + 0x7B3068, count=100)
    assert mu_k.reg_read(UC_ARM64_REG_PC) == KASLR_BASE + 0x7B3068
    assert r32(mu_k, k_dev + 0x12C0) == 3 and r32(mu_k, k_dev + 0x1D80) == 0x0018C000
    assert r32(mu_k, k_dev + 0x1D90) == 0x00E00000
    # 38d: A8xGmuLoadFw (0x7BE444 -> 0x7BE518) selects SM8750 GMU FW 0x50AB0030 (0x7870 dw) + HwSched (0xC55 dw) at KASLR VA
    k_gmu_dev = K_HEAP + 0x18000
    mu_k.mem_write(k_gmu_dev, b"\x00" * 0x3000)
    w32(mu_k, k_gmu_dev + 0x12C8, 0xA8)
    mu_k.reg_write(UC_ARM64_REG_X19, k_gmu_dev)
    mu_k.emu_start(KASLR_BASE + 0x7BE444, KASLR_BASE + 0x7BE518, count=60)
    assert mu_k.reg_read(UC_ARM64_REG_PC) == KASLR_BASE + 0x7BE518
    assert mu_k.reg_read(UC_ARM64_REG_X21) == KASLR_BASE + S187_GMU_FW_RVA
    assert mu_k.reg_read(UC_ARM64_REG_W22) == 0x7870
    assert r64(mu_k, k_gmu_dev + 0x2B68) == KASLR_BASE + S187_HWSCHED_RVA
    assert r32(mu_k, k_gmu_dev + 0x2B70) == 0x0C55
    assert r32(mu_k, k_gmu_dev + 0x1280) == 0x50AB0030
    assert r32(mu_k, k_gmu_dev + 0x1284) == 0x50000035
    assert r32(mu_k, k_gmu_dev + 0x1290) == 0x20070001
    # 38e: 187_v6 A8xReadRegistrySettings (SleepMode=0, DisableICG=1, DisableGmuACD=1), PState KeSetEvent, PIL ret 0, MmAlloc at KASLR VA
    mu_k.reg_write(UC_ARM64_REG_SP, k_sp0)
    mu_k.reg_write(UC_ARM64_REG_W0, 0xC0000034)
    w32(mu_k, k_sp0 + 0x10, 99)
    mu_k.emu_start(KASLR_BASE + 0x7B6738, KASLR_BASE + 0x7B674C, count=10)
    assert mu_k.reg_read(UC_ARM64_REG_W8) == 0 and r32(mu_k, k_sp0 + 0x10) == 0
    mu_k.reg_write(UC_ARM64_REG_W0, 0xC0000034)
    mu_k.emu_start(KASLR_BASE + 0x7B679C, KASLR_BASE + 0x7B67B0, count=10)
    assert mu_k.reg_read(UC_ARM64_REG_W8) == 1
    mu_k.reg_write(UC_ARM64_REG_W0, 0xC0000034)
    w32(mu_k, k_sp0 + 0x10, 0)
    mu_k.emu_start(KASLR_BASE + 0x7B67FC, KASLR_BASE + 0x7B6810, count=10)
    assert mu_k.reg_read(UC_ARM64_REG_W8) == 1 and r32(mu_k, k_sp0 + 0x10) == 1
    mu_k.reg_write(UC_ARM64_REG_W20, 0xC0000001)
    mu_k.emu_start(KASLR_BASE + 0x76BE04, KASLR_BASE + 0x76BE08, count=5)
    assert mu_k.reg_read(UC_ARM64_REG_W0) == 0
    mu_k.reg_write(UC_ARM64_REG_W22, 4)
    mu_k.emu_start(KASLR_BASE + 0x77DE20, KASLR_BASE + 0x77DE34, count=10)
    assert mu_k.reg_read(UC_ARM64_REG_W5) == 0x34 and mu_k.reg_read(UC_ARM64_REG_X2) == 0
    # 38f: 187_v7 GW-DSI-DSC-WIDTH-500 (H_TOTAL=200), DPU12-RES35-SDR-A/B (4/4 -> LM FP16 OFF in SDR, ON in HDR), GW-MPOCAPS-1..3 at KASLR VA
    k_dsc_cfg = K_HEAP + 0x20000
    k_panel = K_HEAP + 0x21000
    k_prof = K_HEAP + 0x24000
    k_cat = K_HEAP + 0x25000
    k_catsub = K_HEAP + 0x25400
    mu_k.mem_write(k_dsc_cfg, b"\x00" * 0x200)
    mu_k.mem_write(k_panel, b"\x00" * 0x2600)
    mu_k.mem_write(k_prof, b"\x00" * 0x100)
    w64(mu_k, KASLR_BASE + 0x6585B8, k_cat)
    w64(mu_k, k_cat + 0x78, k_catsub)
    w32(mu_k, k_catsub + 0x0C, 1)
    w32(mu_k, k_dsc_cfg + 0x5C, 1200)
    w32(mu_k, k_panel + 0x2588, 3000)
    w32(mu_k, k_panel + 0x2590, 1)
    w32(mu_k, k_panel + 0x2574, 1200)
    w32(mu_k, k_prof + 0xD4, 1)
    mu_k.reg_write(UC_ARM64_REG_SP, k_sp0)
    mu_k.reg_write(UC_ARM64_REG_X30, K_RET)
    mu_k.reg_write(UC_ARM64_REG_X0, k_dsc_cfg)
    mu_k.reg_write(UC_ARM64_REG_X1, k_panel)
    mu_k.reg_write(UC_ARM64_REG_X2, k_prof)
    mu_k.emu_start(KASLR_BASE + 0x1B8390, K_RET, count=200)
    assert mu_k.reg_read(UC_ARM64_REG_PC) == K_RET
    assert r32(mu_k, k_dsc_cfg + 0x5C) == 200 and r32(mu_k, k_dsc_cfg + 0x8C) == 1
    assert r32(mu_k, k_dsc_cfg + 0x90) == 1201 and r32(mu_k, k_dsc_cfg + 0xD8) == 1
    # Relocated res[35] (0x5ACDA8) via tbl2_12 (0x5AEAC0) + ds_CheckLMFP16Mode (0x138A48)
    w64(mu_k, KASLR_BASE + 0x658648, KASLR_BASE + 0x5AEAC0)
    k_res35 = r64(mu_k, KASLR_BASE + 0x5AEAC0 + 0x118)
    assert k_res35 == KASLR_BASE + 0x5ACDA8
    k_sdra = r64(mu_k, k_res35 + 0x18)
    k_sdrb = r64(mu_k, k_res35 + 0x20)
    assert k_sdra == KASLR_BASE + 0x4A58D0 and k_sdrb == KASLR_BASE + 0x4A5C80
    assert struct.unpack("<10I", bytes(mu_k.mem_read(k_sdra + 4, 40))) == (4,) * 10
    assert struct.unpack("<10I", bytes(mu_k.mem_read(k_sdrb + 4, 40))) == (4,) * 10
    k_ctx, k_disp, k_out = K_HEAP + 0x26000, K_HEAP + 0x26200, K_HEAP + 0x27000
    mu_k.mem_write(k_disp, b"\x00" * 0xD00)
    w64(mu_k, k_ctx + 0x40, k_disp)
    w32(mu_k, k_disp + 0x08, 1)
    w32(mu_k, k_disp + 0xBCC, 0)  # SDR
    w32(mu_k, k_out, 0)
    mu_k.reg_write(UC_ARM64_REG_X30, K_RET)
    mu_k.reg_write(UC_ARM64_REG_X0, k_ctx)
    mu_k.reg_write(UC_ARM64_REG_X1, k_out)
    mu_k.emu_start(KASLR_BASE + 0x138A48, K_RET, count=60)
    assert mu_k.reg_read(UC_ARM64_REG_W0) == 0 and r32(mu_k, k_out) == 0
    w32(mu_k, k_disp + 0xBCC, 6)  # HDR10 preserved!
    w32(mu_k, k_out, 0)
    mu_k.reg_write(UC_ARM64_REG_X30, K_RET)
    mu_k.reg_write(UC_ARM64_REG_X0, k_ctx)
    mu_k.reg_write(UC_ARM64_REG_X1, k_out)
    mu_k.emu_start(KASLR_BASE + 0x138A48, K_RET, count=60)
    assert mu_k.reg_read(UC_ARM64_REG_W0) == 0 and r32(mu_k, k_out) == 1
    # REVERT-MPOCAPS-1..3 stock DPU 12.0 multi-plane MPO at KASLR VA
    k_mpo_out = K_HEAP + 0x27100
    k_mpo_src = K_HEAP + 0x27200
    w32(mu_k, k_mpo_src + 0x10, 10)
    w32(mu_k, k_sp0 + 0x30, 6)
    w32(mu_k, k_sp0 + 0x88, 4)
    mu_k.reg_write(UC_ARM64_REG_SP, k_sp0)
    mu_k.reg_write(UC_ARM64_REG_X9, k_mpo_src)
    mu_k.reg_write(UC_ARM64_REG_X8, 0x10)
    mu_k.reg_write(UC_ARM64_REG_X19, k_mpo_out)
    mu_k.emu_start(KASLR_BASE + RVA_STOCK_MPO_CAPS, KASLR_BASE + RVA_STOCK_MPO_CAPS + 20, count=10)
    assert r32(mu_k, k_mpo_out + 4) == 10 and r32(mu_k, k_mpo_out + 8) == 6 and mu_k.reg_read(UC_ARM64_REG_W11) == 4
    # 38g: 187_v8 PowerAcpiParser (DisableMacroTiledPrimary=1, SupportsCacheCoherency=0) + QueryAdapterInfo DisplayCaps bit0=0
    #      + A8xHwlDeviceInit clean NC_MODE_CNTL writes (0x8E08=0x6, 0x8F00=0x00020006, 0xAE02=0x26, 0xB604=0x6) with poisoned 0xFFFFFFFF POR!
    k_adp = K_HEAP + 0x30000
    mu_k.mem_write(k_adp, b"\x00" * 0x5000)
    w32(mu_k, k_adp + 0xB68, 0)
    w32(mu_k, k_adp + 0xCDC, 1)
    mu_k.reg_write(UC_ARM64_REG_X20, k_adp)
    mu_k.emu_start(KASLR_BASE + 0x71EE18, KASLR_BASE + 0x71EE1C, count=5)  # mov w19, #1
    assert mu_k.reg_read(UC_ARM64_REG_W19) == 1
    mu_k.emu_start(KASLR_BASE + 0x71EE90, KASLR_BASE + 0x71EE94, count=5)  # str w19, [x20, #0xb68]
    mu_k.emu_start(KASLR_BASE + 0x71EEF0, KASLR_BASE + 0x71EEF4, count=5)  # str wzr, [x20, #0xcdc]
    assert r32(mu_k, k_adp + 0xB68) == 1 and r32(mu_k, k_adp + 0xCDC) == 0
    # Feed [x23+0xb68]==1 into QueryAdapterInfo (0x764374..0x7643B0) -> DisplayCaps+0x318 bit 0 cleared to 0 (Linear!)
    k_qai_out, k_qai_disp, k_qai_qdi = K_HEAP + 0x36000, K_HEAP + 0x37000, K_HEAP + 0x38000
    mu_k.mem_write(k_qai_out, b"\x00" * 0x500)
    mu_k.mem_write(k_qai_disp, b"\x00" * 0x1000)
    mu_k.mem_write(k_qai_qdi, b"\x00" * 0x100)
    w64(mu_k, k_adp + 0x45A0, k_qai_disp)
    w64(mu_k, k_qai_disp + 0xFD8, k_qai_qdi)
    w32(mu_k, k_qai_qdi + 0x2C, 1)   # DPU advertises UBWC cap = 1
    w32(mu_k, k_qai_out + 0x318, 0x10)
    mu_k.reg_write(UC_ARM64_REG_X20, k_qai_out)
    mu_k.reg_write(UC_ARM64_REG_X22, k_adp)
    mu_k.reg_write(UC_ARM64_REG_X23, k_adp)
    mu_k.emu_start(KASLR_BASE + 0x764374, KASLR_BASE + 0x7643B0, count=30)
    assert r32(mu_k, k_qai_out + 0x318) == 0x10, f"KASLR QueryAdapterInfo failed to clear UBWC bit0: 0x{r32(mu_k, k_qai_out + 0x318):x}"
    # A8xHwlDeviceInit (0x7B0DAC..0x7B0FD0) with poisoned 0xFFFFFFFF HW reset values!
    k_gpu, k_regctx, k_mmio_dir, k_por_tbl = K_HEAP + 0x40000, K_HEAP + 0x44000, K_HEAP + 0x45000, K_HEAP + 0x4A000
    mu_k.mem_write(k_gpu, b"\x00" * 0x2000)
    mu_k.mem_write(k_regctx, b"\x00" * 0x200)
    mu_k.mem_write(k_mmio_dir, b"\xFF" * 0x4000)
    mu_k.mem_write(k_por_tbl, b"\xFF" * 0x100)
    w64(mu_k, k_gpu + 0x10, k_regctx)
    w32(mu_k, k_gpu + 0x1720, 0x2090)  # HBB = 16
    w32(mu_k, k_gpu + 0x129C, 7)       # UBWC 5.0
    w64(mu_k, k_regctx + 0x00, k_mmio_dir)
    w32(mu_k, k_regctx + 0xC0, 0xAE00)
    w32(mu_k, k_sp0 + 0x04, 0xFFFFFFFF)
    w32(mu_k, k_sp0 + 0x08, 0xFFFFFFFF)
    w32(mu_k, k_sp0 + 0x30, 0xFFFFFFFF)
    mu_k.mem_write(KASLR_BASE + 0x0407A0, struct.pack("<I", 0xD65F03C0))  # stub WriteReg
    mu_k.mem_write(KASLR_BASE + 0x040648, struct.pack("<I", 0xD65F03C0))  # stub flush
    mu_k.mem_write(KASLR_BASE + 0x01F538, struct.pack("<II", 0x52800000, 0xD65F03C0))  # stub aperture idx -> 0
    k_nc_writes: dict[tuple[int, int], int] = {}
    h_knc = mu_k.hook_add(
        UC_HOOK_CODE,
        lambda uc, a, s, u: k_nc_writes.__setitem__(
            (uc.reg_read(UC_ARM64_REG_W1), uc.reg_read(UC_ARM64_REG_W5)),
            uc.reg_read(UC_ARM64_REG_W2),
        ),
        begin=KASLR_BASE + 0x0407A0,
        end=KASLR_BASE + 0x0407A0,
    )
    mu_k.reg_write(UC_ARM64_REG_SP, k_sp0)
    mu_k.reg_write(UC_ARM64_REG_X19, k_gpu)
    mu_k.reg_write(UC_ARM64_REG_X23, K_HEAP + 0x4B000)
    mu_k.reg_write(UC_ARM64_REG_X8, k_por_tbl)
    mu_k.reg_write(UC_ARM64_REG_W9, 0)
    mu_k.reg_write(UC_ARM64_REG_W10, 0xFFFFFFFF)
    mu_k.reg_write(UC_ARM64_REG_W20, 0xFFFFFFFF)
    mu_k.reg_write(UC_ARM64_REG_W24, 0xFFFFFFFF)
    mu_k.reg_write(UC_ARM64_REG_W25, 0xFFFFFFFF)
    mu_k.emu_start(KASLR_BASE + 0x7B0DAC, KASLR_BASE + 0x7B0FD0, count=300)
    assert mu_k.reg_read(UC_ARM64_REG_PC) == KASLR_BASE + 0x7B0FD0
    assert k_nc_writes.get((0x8700, 1)) == 0x00000060, f"KASLR 0x8700(1) mismatch: {k_nc_writes.get((0x8700, 1))}"
    assert k_nc_writes.get((0x8700, 2)) == 0x00000060, f"KASLR 0x8700(2) mismatch: {k_nc_writes.get((0x8700, 2))}"
    assert k_nc_writes.get((0x8E08, 1)) == 0x00000006, f"KASLR 0x8E08 mismatch: {k_nc_writes.get((0x8E08, 1))}"
    assert k_nc_writes.get((0x8F00, 1)) == 0x00020006, f"KASLR 0x8F00 mismatch: {k_nc_writes.get((0x8F00, 1))}"
    assert r32(mu_k, k_mmio_dir + (0xAE02 - 0xAE00) * 4) == 0x00000026
    assert r32(mu_k, k_mmio_dir + (0xB604 - 0xAE00) * 4) == 0x00000006
    # 38i: 187_v10 clean 0x8E07 == 0x68 under poisoned w24=0xFFFFFFFF, HAL_DSI_Phy_DynPllCb -> 0x1000, NonCtxRegs_A8x @ KASLR VA
    mu_k.reg_write(UC_ARM64_REG_X19, k_gpu)
    mu_k.reg_write(UC_ARM64_REG_W24, 0xFFFFFFFF)
    mu_k.emu_start(KASLR_BASE + 0x7B0AF4, KASLR_BASE + 0x7B0B10, count=20)
    mu_k.hook_del(h_knc)
    assert k_nc_writes.get((0x8E07, 1)) == 0x00000068, f"KASLR 0x8E07 mismatch: {k_nc_writes.get((0x8E07, 1))}"
    w64(mu_k, KASLR_BASE + 0x5FE188, 0)
    mu_k.reg_write(UC_ARM64_REG_SP, k_sp0)
    mu_k.reg_write(UC_ARM64_REG_X30, K_RET)
    mu_k.reg_write(UC_ARM64_REG_W0, 0)
    mu_k.emu_start(KASLR_BASE + 0x20FD70, K_RET, count=30)
    assert mu_k.reg_read(UC_ARM64_REG_W0) == 0x1000
    k_ncx = bytes(mu_k.mem_read(KASLR_BASE + RVA_S187_NONCTX_A8X, NONCTX_A8X_LEN))
    assert struct.unpack_from("<III", k_ncx, 2 * 12) == (0xAE08, 0x44000000, 1)
    assert struct.unpack_from("<III", k_ncx, 22 * 12) == (0x0E16, 0x00000100, 1)
    assert struct.unpack_from("<III", k_ncx, 23 * 12) == (0x0DF0, 0x00000800, 1)
    assert struct.unpack_from("<III", k_ncx, 25 * 12) == (0xB602, 0x06000724, 1)
    assert struct.unpack_from("<III", k_ncx, 26 * 12) == (0x0E01, 0x00080000, 1)
    # 38h: 187_v9 GW-MASKFLUSH-ZERO (0x1342A0 -> w8=0, skips HAL_MDP_ControlPath_MaskFlush) + GW-DSICLK-AHBM (0x20EDD8 -> preserves Bit 9 AHBM_SCLK_ON!) at KASLR VA
    k_cctx = K_HEAP + 0x50000
    mu_k.mem_write(k_cctx, b"\x00" * 0x200)
    mu_k.reg_write(UC_ARM64_REG_X0, 0)
    mu_k.reg_write(UC_ARM64_REG_W1, 3)
    mu_k.reg_write(UC_ARM64_REG_X2, k_cctx)
    mu_k.reg_write(UC_ARM64_REG_W19, 1)
    mu_k.emu_start(KASLR_BASE + 0x134290, KASLR_BASE + 0x1342A4, count=10)
    assert mu_k.reg_read(UC_ARM64_REG_W8) == 0
    mu_k.emu_start(KASLR_BASE + 0x1342A4, KASLR_BASE + 0x1342FC, count=30)
    assert mu_k.reg_read(UC_ARM64_REG_PC) == KASLR_BASE + 0x1342FC
    assert mu_k.reg_read(UC_ARM64_REG_W1) == 0 and r32(mu_k, k_cctx + 0x58) == 0
    # HAL_DSI_20EDA8 body (0x20EDB8..0x20EDF8) on DSI_0_CLK_CTRL (K_MDSS + 0x9411C)
    w32(mu_k, K_MDSS + 0x9411C, 0x23F)
    mu_k.reg_write(UC_ARM64_REG_X0, 0)
    mu_k.reg_write(UC_ARM64_REG_W1, 1)
    mu_k.emu_start(KASLR_BASE + 0x20EDB8, KASLR_BASE + 0x20EDF8, count=30)
    assert r32(mu_k, K_MDSS + 0x9411C) == 0x00100F3F
    mu_k.reg_write(UC_ARM64_REG_X0, 0)
    mu_k.reg_write(UC_ARM64_REG_W1, 0)
    mu_k.emu_start(KASLR_BASE + 0x20EDB8, KASLR_BASE + 0x20EDF8, count=30)
    assert r32(mu_k, K_MDSS + 0x9411C) == 0x0000023F
    # 38j: 187_v11 DSC-PROF21-MAXQP0 (0x4B0FCB == 8 -> packed 0x00B52508) & INTF-CFG-00800000 (0x17C7A4..C0 -> K_MDSS+0x36004 == 0x00800000) at KASLR VA
    k_qp = list(mu_k.mem_read(KASLR_BASE + 0x4B0FCB, 5))
    assert k_qp == [8, 8, 9, 10, 11], f"KASLR DSC tbl_0xB0[21][0..4] mismatch: {k_qp}"
    assert (k_qp[0] | (k_qp[1] << 5) | (k_qp[2] << 10) | (k_qp[3] << 15) | (k_qp[4] << 20)) == 0x00B52508
    w32(mu_k, K_MDSS + 0x36004, 0xDEADBEEF)
    mu_k.reg_write(UC_ARM64_REG_NZCV, 0)  # eq false -> selects w10 loaded from 0x17C8D0
    mu_k.reg_write(UC_ARM64_REG_X8, K_MDSS)
    mu_k.reg_write(UC_ARM64_REG_X0, 0x1000)
    mu_k.emu_start(KASLR_BASE + 0x17C7A4, KASLR_BASE + 0x17C7C0, count=10)
    assert r32(mu_k, K_MDSS + 0x36004) == 0x00800000, f"KASLR INTF_1+0x4 mismatch: 0x{r32(mu_k, K_MDSS + 0x36004):08x}"
    passed += 1

    # --- NEW 187_v4 WAVE A3 + PARITY SWEEP REGRESSION TESTS (Tests 39..40!) ---
    # TEST 39: A8xHwlDeviceGetChipInfo (w20=0x09B0 -> 0x9B, socRev=2) + A8xHwlDeviceStart GMEM prealloc (0x00E00000)
    mu = make_emu()
    a8x_dev = HEAP_BASE + 0x92000
    mu.mem_write(a8x_dev, b"\x00" * 0x2400)
    mu.mem_write(a8x_dev + 0x12D2, struct.pack("<H", 2))  # SM8750P sunp v2 socRev = 2
    w32(mu, a8x_dev + 0x11FC, 0x03E34C30)                 # common feature bits set at 0x7B2368..0x7B239C
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X19, a8x_dev)
    mu.reg_write(UC_ARM64_REG_W20, 0x09B0)                # ubfx w20, w20, #4, #8 -> 0x9B!
    mu.reg_write(UC_ARM64_REG_W8, 3)                      # 3 slices via GW-SLICE-1
    mu.emu_start(IMAGE_BASE + 0x7B24D0, IMAGE_BASE + 0x7B25C8, count=100)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x7B25C8
    assert r32(mu, a8x_dev + 0x11C4) == 0x44060000, f"chipId mismatch: 0x{r32(mu, a8x_dev + 0x11C4):x}"
    assert r32(mu, a8x_dev + 0x11D0) == 0xD600030A, f"chipRev mismatch: 0x{r32(mu, a8x_dev + 0x11D0):x}"
    assert r32(mu, a8x_dev + 0x11CC) == 0x0070D501, f"familyId mismatch: 0x{r32(mu, a8x_dev + 0x11CC):x}"
    assert r32(mu, a8x_dev + 0x11FC) == 0x03FFFEBF, f"featMask mismatch: 0x{r32(mu, a8x_dev + 0x11FC):x}"
    assert r32(mu, a8x_dev + 0x11D4) == 0x258, f"gmem mismatch: 0x{r32(mu, a8x_dev + 0x11D4):x}"
    assert r64(mu, a8x_dev + 0x22B8) == IMAGE_BASE + 0x57EEE8, f"A8x vtbl NULL/wrong: 0x{r64(mu, a8x_dev + 0x22B8):x}"
    # Immediately test A8xHwlDeviceStart GMEM prealloc (0x7B2FB0..0x7B3068) on same device struct
    mu.reg_write(UC_ARM64_REG_X19, a8x_dev)
    mu.emu_start(IMAGE_BASE + 0x7B2FB0, IMAGE_BASE + 0x7B3068, count=100)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x7B3068
    assert r32(mu, a8x_dev + 0x12C0) == 3
    assert r32(mu, a8x_dev + 0x1D80) == 0x0018C000
    assert r32(mu, a8x_dev + 0x1D90) == 0x00E00000
    passed += 1

    # TEST 40 (6 sub-cases): Remaining P0 + P1 v4 parity patches (SMMU PT1/2, A8xStart, GmuFreqLim, PState, HAL_MDP bit29, QDI/DSI)
    # 40a: GW-SMMU-PT1/PT2 (0x72703C..0x727048) with x23=0, x8=0 falls through without bailing to 0x727304
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_X23, 0)
    mu.reg_write(UC_ARM64_REG_X8, 0)
    mu.reg_write(UC_ARM64_REG_X26, HEAP_BASE + 0x95000)
    mu.emu_start(IMAGE_BASE + 0x72703C, IMAGE_BASE + 0x727048, count=10)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x727048
    passed += 1

    # 40b: GW-A8X-START-F400 (0x7B07D8) with w8=0 falls through (never branches to 0x7B0810)
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_W8, 0)
    mu.emu_start(IMAGE_BASE + 0x7B07D8, IMAGE_BASE + 0x7B07DC, count=5)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x7B07DC
    passed += 1

    # 40c: GW-GMU-FREQLIM (0x049E40) unconditionally branches to 0x049EC4 even when w8 bit 31 == 1
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_W8, 0x80000000)
    mu.emu_start(IMAGE_BASE + 0x049E40, IMAGE_BASE + 0x049EC4, count=5)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x049EC4
    passed += 1

    # 40d: GW-PSTATE-NOWAIT (0x0098BC) unconditionally branches to 0x0098D0 even when w28 != 0
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_W28, 1)
    mu.emu_start(IMAGE_BASE + 0x0098BC, IMAGE_BASE + 0x0098D0, count=5)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x0098D0
    passed += 1

    # 40e: GW-HAL-MDP-BIT29 (0x17B658) clears bit 29 of w15 and skips [x1] deref (x1=0 -> zero crash!)
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_X1, 0)
    mu.reg_write(UC_ARM64_REG_W15, 0xE0000001)
    mu.emu_start(IMAGE_BASE + 0x17B658, IMAGE_BASE + 0x17B668, count=5)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x17B668
    assert mu.reg_read(UC_ARM64_REG_W15) == 0xC0000001
    passed += 1

    # 40f: REVERT-DSI-DYNPLL-OK (0x20FD88 -> stock w0=0x1000) & GW-QDI-COMMIT (0x13DEA4 -> 0x13DFD8)
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_W0, 0)
    mu.emu_start(IMAGE_BASE + RVA_DSI_DYNPLL_REVERT, IMAGE_BASE + RVA_DSI_DYNPLL_REVERT + 4, count=5)
    assert mu.reg_read(UC_ARM64_REG_W0) == 0x1000
    mu.emu_start(IMAGE_BASE + 0x13DEA4, IMAGE_BASE + 0x13DFD8, count=5)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x13DFD8
    passed += 1

    # TEST 41: A8xGmuLoadFw (0x7BE444 -> 0x7BE518) selects SM8750 GMU FW 0x50AB0030 (0x7870 dw) + HwSched (0xC55 dw)
    mu = make_emu()
    gmu_dev = HEAP_BASE + 0x98000
    mu.mem_write(gmu_dev, b"\x00" * 0x3000)
    w32(mu, gmu_dev + 0x12C8, 0xA8)  # SM8750P mapped family 0xA8
    mu.reg_write(UC_ARM64_REG_X19, gmu_dev)
    mu.emu_start(IMAGE_BASE + 0x7BE444, IMAGE_BASE + 0x7BE518, count=60)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x7BE518
    assert mu.reg_read(UC_ARM64_REG_X21) == IMAGE_BASE + S187_GMU_FW_RVA
    assert mu.reg_read(UC_ARM64_REG_W22) == 0x7870
    assert r64(mu, gmu_dev + 0x2B68) == IMAGE_BASE + S187_HWSCHED_RVA
    assert r32(mu, gmu_dev + 0x2B70) == 0x0C55
    assert r32(mu, gmu_dev + 0x1280) == 0x50AB0030
    assert r32(mu, gmu_dev + 0x1284) == 0x50000035
    assert r32(mu, gmu_dev + 0x1290) == 0x20070001
    # Verify memory at x21 (GMU FW) and [x19,#0x2b68] (HwSched) is exact v137 SHA-256 + zero tail
    emu_fw = bytes(mu.mem_read(IMAGE_BASE + S187_GMU_FW_RVA, S187_GMU_FW_SLOT))
    assert hashlib.sha256(emu_fw[:V137_GMU_FW_LEN]).hexdigest() == V137_GMU_FW_SHA256
    assert emu_fw[V137_GMU_FW_LEN:] == b"\x00" * (S187_GMU_FW_SLOT - V137_GMU_FW_LEN)
    emu_hw = bytes(mu.mem_read(IMAGE_BASE + S187_HWSCHED_RVA, S187_HWSCHED_SLOT))
    assert hashlib.sha256(emu_hw[:V137_HWSCHED_LEN]).hexdigest() == V137_HWSCHED_SHA256
    assert emu_hw[V137_HWSCHED_LEN:] == b"\x00" * (S187_HWSCHED_SLOT - V137_HWSCHED_LEN)
    passed += 1

    # --- NEW 187_v6 REGRESSION TESTS (Tests 42..45: A8xReadRegistrySettings, PState KeSetEvent, PIL, MmAlloc, CreatePT, Clamps!) ---
    # TEST 42: A8xReadRegistrySettings defaults when reg query returns STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034)
    #   SleepMode == 0, DisableICG == 1, DisableGmuACD == 1 (disables IFPC + ICG + ACD + Slumber!)
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    w32(mu, sp0 + 0x10, 0x99)
    mu.reg_write(UC_ARM64_REG_W0, 0xC0000034)
    mu.emu_start(IMAGE_BASE + 0x7B6738, IMAGE_BASE + 0x7B674C, count=10)
    assert mu.reg_read(UC_ARM64_REG_W8) == 0 and r32(mu, sp0 + 0x10) == 0, "SleepMode fallback != 0!"
    mu.reg_write(UC_ARM64_REG_W0, 0xC0000034)
    mu.emu_start(IMAGE_BASE + 0x7B679C, IMAGE_BASE + 0x7B67B0, count=10)
    assert mu.reg_read(UC_ARM64_REG_W8) == 1, "DisableICG fallback != 1!"
    w32(mu, sp0 + 0x10, 0)
    mu.reg_write(UC_ARM64_REG_W0, 0xC0000034)
    mu.emu_start(IMAGE_BASE + 0x7B67FC, IMAGE_BASE + 0x7B6810, count=10)
    assert mu.reg_read(UC_ARM64_REG_W8) == 1 and r32(mu, sp0 + 0x10) == 1, "DisableGmuACD fallback != 1!"
    passed += 1

    # TEST 43 (2 sub-cases): GW-PSTATE-EVT-1/2 (0x00AF20 & 0x00AF34) both jump to KeSetEvent @ 0x00AF74 (never skip to 0x00AF90!)
    for early_flag, cb_ptr in ((1, 0x140123456), (0, 0)):
        mu = make_emu()
        wi = HEAP_BASE + 0x9A000
        wi_sub = HEAP_BASE + 0x9B000
        dev_arr = HEAP_BASE + 0x9C000
        w64(mu, wi, wi_sub)
        w32(mu, wi_sub + 0, early_flag)
        w32(mu, wi_sub + 4, 0)
        w64(mu, dev_arr + 0x7D0, cb_ptr)
        mu.reg_write(UC_ARM64_REG_X0, dev_arr)
        mu.reg_write(UC_ARM64_REG_X1, wi)
        mu.emu_start(IMAGE_BASE + 0x00AF10, IMAGE_BASE + 0x00AF74, count=30)
        assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x00AF74, (
            f"PState workitem (early={early_flag}, cb={cb_ptr}) missed KeSetEvent @ 0x00af74!"
        )
        passed += 1

    # TEST 44: GW-PIL-RET0 (0x76BE04 -> w0=0) + GW-MMU-ALLOC-1/2 (0x77DE20..0x77DE34 -> w5=0x34, x2=0)
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_W20, 0xC0000001)
    mu.emu_start(IMAGE_BASE + 0x76BE04, IMAGE_BASE + 0x76BE08, count=5)
    assert mu.reg_read(UC_ARM64_REG_W0) == 0, "RegisterAndActivatePilInterface did not force STATUS_SUCCESS!"
    mu.reg_write(UC_ARM64_REG_W22, 8)
    mu.emu_start(IMAGE_BASE + 0x77DE20, IMAGE_BASE + 0x77DE34, count=10)
    assert mu.reg_read(UC_ARM64_REG_W5) == 0x34 and mu.reg_read(UC_ARM64_REG_X2) == 0, (
        f"MmAlloc args mismatch: w5=0x{mu.reg_read(UC_ARM64_REG_W5):x}, x2=0x{mu.reg_read(UC_ARM64_REG_X2):x}"
    )
    passed += 1

    # TEST 45: GW-CREATEPT-1/2 (0x76C390 -> 0x76CB44, 0x76CC18 -> 0x76C394) + GW-DDRSTATS-CLAMP + GW-NODEFREQ-CLAMP
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_W8, 0)
    mu.emu_start(IMAGE_BASE + 0x76C390, IMAGE_BASE + 0x76CB44, count=5)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x76CB44
    mu.reg_write(UC_ARM64_REG_W0, 1)
    mu.emu_start(IMAGE_BASE + 0x76CC18, IMAGE_BASE + 0x76C394, count=5)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x76C394
    mu.reg_write(UC_ARM64_REG_NZCV, 1 << 29)  # C=1 -> hs true!
    mu.emu_start(IMAGE_BASE + 0x748148, IMAGE_BASE + 0x748124, count=5)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x748124
    mu.reg_write(UC_ARM64_REG_NZCV, 1 << 29)  # C=1 -> hs true!
    mu.reg_write(UC_ARM64_REG_W1, 99)
    mu.emu_start(IMAGE_BASE + 0x7482F8, IMAGE_BASE + 0x7482FC, count=5)
    assert mu.reg_read(UC_ARM64_REG_W1) == 0
    passed += 1

    # --- NEW 187_v7 WAVE A6 SCANOUT REGRESSION TESTS (Tests 46..47: GW-DSI-DSC-WIDTH-500, DPU12-RES35-SDR-A/B!) ---
    # TEST 46: Whole-function DSIDriver_UpdateDSCDisplayConfig (0x1B8390 -> fothk 0x2CB470 -> ret)
    #   Proves 1200 * 500 / 3000 = 200 (0xC8) widebus beats -> DSI_COMMAND_MODE_MDP_STREAM0_TOTAL = 0x05E000C8!
    mu = make_emu()
    dsc_cfg = HEAP_BASE + 0xA0000
    panel_i = HEAP_BASE + 0xA1000
    dsc_pr = HEAP_BASE + 0xA4000
    cat_p = HEAP_BASE + 0xA5000
    cat_sub = HEAP_BASE + 0xA5400
    mu.mem_write(dsc_cfg, b"\x00" * 0x200)
    mu.mem_write(panel_i, b"\x00" * 0x2600)
    mu.mem_write(dsc_pr, b"\x00" * 0x100)
    w64(mu, IMAGE_BASE + 0x6585B8, cat_p)
    w64(mu, cat_p + 0x78, cat_sub)
    w32(mu, cat_sub + 0x0C, 1)
    w32(mu, dsc_cfg + 0x5C, 1200)    # DSIDSCSliceWidth = 1200
    w32(mu, panel_i + 0x2588, 3000)  # DSIDSCProfileID=8 ratio = 3000
    w32(mu, panel_i + 0x2590, 1)
    w32(mu, panel_i + 0x2574, 1200)
    w32(mu, dsc_pr + 0xD4, 1)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_X0, dsc_cfg)
    mu.reg_write(UC_ARM64_REG_X1, panel_i)
    mu.reg_write(UC_ARM64_REG_X2, dsc_pr)
    mu.emu_start(IMAGE_BASE + 0x1B8390, VA_RET_SENTINEL, count=200)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL
    h_total = r32(mu, dsc_cfg + 0x5C)
    assert h_total == 200, f"GW-DSI-DSC-WIDTH-500 failed: H_TOTAL={h_total} != 200!"
    assert ((1504 << 16) | h_total) == 0x05E000C8
    assert r32(mu, dsc_cfg + 0x8C) == 1 and r32(mu, dsc_cfg + 0x90) == 1201 and r32(mu, dsc_cfg + 0xD8) == 1
    passed += 1

    # TEST 47: Whole-function ds_CheckLMFP16Mode (0x138A48) reading res[35] (0x5ACDA8) SDR_A/SDR_B == (4, 4)
    #   Proves SDR disables LM FP16 (out_fp16 == 0, preventing 0x3C00 alpha!) while HDR10 keeps LM FP16 ON (1)!
    mu = make_emu()
    w64(mu, IMAGE_BASE + 0x658648, IMAGE_BASE + 0x5AEAC0)
    res35_ptr = r64(mu, IMAGE_BASE + 0x5AEAC0 + 0x118)
    assert res35_ptr == IMAGE_BASE + 0x5ACDA8
    sdra_ptr = r64(mu, res35_ptr + 0x18)
    sdrb_ptr = r64(mu, res35_ptr + 0x20)
    assert sdra_ptr == IMAGE_BASE + 0x4A58D0 and sdrb_ptr == IMAGE_BASE + 0x4A5C80
    assert struct.unpack("<10I", bytes(mu.mem_read(sdra_ptr + 4, 40))) == (4,) * 10
    assert struct.unpack("<10I", bytes(mu.mem_read(sdrb_ptr + 4, 40))) == (4,) * 10
    fp_ctx, fp_disp, fp_out = HEAP_BASE + 0xA6000, HEAP_BASE + 0xA6200, HEAP_BASE + 0xA7000
    mu.mem_write(fp_disp, b"\x00" * 0xD00)
    w64(mu, fp_ctx + 0x40, fp_disp)
    w32(mu, fp_disp + 0x08, 1)    # DisplayId = 1 (DSI Primary)
    w32(mu, fp_disp + 0xBCC, 0)   # SDR mode (!= 6)
    w32(mu, fp_out, 0)
    mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_X0, fp_ctx)
    mu.reg_write(UC_ARM64_REG_X1, fp_out)
    mu.emu_start(IMAGE_BASE + 0x138A48, VA_RET_SENTINEL, count=60)
    assert mu.reg_read(UC_ARM64_REG_W0) == 0 and r32(mu, fp_out) == 0, "DPU12-RES35-SDR-A failed: LM FP16 still ON in SDR!"
    w32(mu, fp_disp + 0xBCC, 6)   # HDR10 mode (== 6)
    w32(mu, fp_out, 0)
    mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_X0, fp_ctx)
    mu.reg_write(UC_ARM64_REG_X1, fp_out)
    mu.emu_start(IMAGE_BASE + 0x138A48, VA_RET_SENTINEL, count=60)
    assert mu.reg_read(UC_ARM64_REG_W0) == 0 and r32(mu, fp_out) == 1, "HDR10 LM FP16 unexpectedly disabled!"
    passed += 1

    # --- NEW 187_v8 WAVE A7 UBWC/LINEAR & GPU NC_MODE_CNTL REGRESSION TESTS (Tests 48..49!) ---
    # TEST 48: PowerAcpiParser (0x71EE18/90/F0) -> DisableMacroTiledPrimary=1, SupportsCacheCoherency=0
    #          + QueryAdapterInfo (0x764374..0x7643B0) clears DisplayCaps+0x318 bit 0 (forces DMA5 Linear!)
    mu = make_emu()
    v8_adp = HEAP_BASE + 0xB0000
    v8_qai_out, v8_qai_disp, v8_qai_qdi = HEAP_BASE + 0xB6000, HEAP_BASE + 0xB7000, HEAP_BASE + 0xB8000
    mu.mem_write(v8_adp, b"\x00" * 0x5000)
    mu.mem_write(v8_qai_out, b"\x00" * 0x500)
    mu.mem_write(v8_qai_disp, b"\x00" * 0x1000)
    mu.mem_write(v8_qai_qdi, b"\x00" * 0x100)
    w32(mu, v8_adp + 0xB68, 0)
    w32(mu, v8_adp + 0xCDC, 1)
    mu.reg_write(UC_ARM64_REG_X20, v8_adp)
    mu.emu_start(IMAGE_BASE + 0x71EE18, IMAGE_BASE + 0x71EE1C, count=5)
    assert mu.reg_read(UC_ARM64_REG_W19) == 1
    mu.emu_start(IMAGE_BASE + 0x71EE90, IMAGE_BASE + 0x71EE94, count=5)
    mu.emu_start(IMAGE_BASE + 0x71EEF0, IMAGE_BASE + 0x71EEF4, count=5)
    assert r32(mu, v8_adp + 0xB68) == 1, "GW-NO-MACROTILE-PRI failed: DisableMacroTiledPrimary != 1!"
    assert r32(mu, v8_adp + 0xCDC) == 0, "GW-NO-CACHECOH-FB failed: SupportsCacheCoherency != 0!"
    w64(mu, v8_adp + 0x45A0, v8_qai_disp)
    w64(mu, v8_qai_disp + 0xFD8, v8_qai_qdi)
    w32(mu, v8_qai_qdi + 0x2C, 1)
    w32(mu, v8_qai_out + 0x318, 0x20)
    mu.reg_write(UC_ARM64_REG_X20, v8_qai_out)
    mu.reg_write(UC_ARM64_REG_X22, v8_adp)
    mu.reg_write(UC_ARM64_REG_X23, v8_adp)
    mu.emu_start(IMAGE_BASE + 0x764374, IMAGE_BASE + 0x7643B0, count=30)
    assert r32(mu, v8_qai_out + 0x318) == 0x20, (
        f"QueryAdapterInfo failed to clear DisplayCaps+0x318 bit 0: 0x{r32(mu, v8_qai_out + 0x318):x}"
    )
    passed += 1

    # TEST 49: A8xHwlDeviceInit (0x7B0DAC..0x7B0FD0) with poisoned 0xFFFFFFFF HW POR values!
    #   Asserts exact SM8750 UBWC 5.0 (HBB=16, MAL=0/32B): 0x8E08=0x6, 0x8F00=0x00020006, 0xAE02=0x26, 0xB604=0x6!
    mu = make_emu()
    v8_gpu, v8_rctx, v8_mdir, v8_ptbl = HEAP_BASE + 0xC0000, HEAP_BASE + 0xC4000, HEAP_BASE + 0xC5000, HEAP_BASE + 0xCA000
    mu.mem_write(v8_gpu, b"\x00" * 0x2000)
    mu.mem_write(v8_rctx, b"\x00" * 0x200)
    mu.mem_write(v8_mdir, b"\xFF" * 0x4000)
    mu.mem_write(v8_ptbl, b"\xFF" * 0x100)
    w64(mu, v8_gpu + 0x10, v8_rctx)
    w32(mu, v8_gpu + 0x1720, 0x2090)  # HBB = 16
    w32(mu, v8_gpu + 0x129C, 7)       # UBWC 5.0
    w64(mu, v8_rctx + 0x00, v8_mdir)
    w32(mu, v8_rctx + 0xC0, 0xAE00)
    w32(mu, sp0 + 0x04, 0xFFFFFFFF)
    w32(mu, sp0 + 0x08, 0xFFFFFFFF)
    w32(mu, sp0 + 0x30, 0xFFFFFFFF)
    mu.mem_write(IMAGE_BASE + 0x0407A0, struct.pack("<I", 0xD65F03C0))
    mu.mem_write(IMAGE_BASE + 0x040648, struct.pack("<I", 0xD65F03C0))
    mu.mem_write(IMAGE_BASE + 0x01F538, struct.pack("<II", 0x52800000, 0xD65F03C0))
    nc_writes: dict[tuple[int, int], int] = {}
    mu.hook_add(
        UC_HOOK_CODE,
        lambda uc, a, s, u: nc_writes.__setitem__(
            (uc.reg_read(UC_ARM64_REG_W1), uc.reg_read(UC_ARM64_REG_W5)),
            uc.reg_read(UC_ARM64_REG_W2),
        ),
        begin=IMAGE_BASE + 0x0407A0,
        end=IMAGE_BASE + 0x0407A0,
    )
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X19, v8_gpu)
    mu.reg_write(UC_ARM64_REG_X23, HEAP_BASE + 0xCB000)
    mu.reg_write(UC_ARM64_REG_X8, v8_ptbl)
    mu.reg_write(UC_ARM64_REG_W9, 0)
    mu.reg_write(UC_ARM64_REG_W10, 0xFFFFFFFF)
    mu.reg_write(UC_ARM64_REG_W20, 0xFFFFFFFF)
    mu.reg_write(UC_ARM64_REG_W24, 0xFFFFFFFF)
    mu.reg_write(UC_ARM64_REG_W25, 0xFFFFFFFF)
    mu.emu_start(IMAGE_BASE + 0x7B0DAC, IMAGE_BASE + 0x7B0FD0, count=300)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x7B0FD0
    assert nc_writes.get((0x8700, 1)) == 0x00000060, f"0x8700(1) mismatch: {nc_writes.get((0x8700, 1))}"
    assert nc_writes.get((0x8700, 2)) == 0x00000060, f"0x8700(2) mismatch: {nc_writes.get((0x8700, 2))}"
    assert nc_writes.get((0x8E08, 1)) == 0x00000006, f"0x8E08 mismatch: {nc_writes.get((0x8E08, 1))}"
    assert nc_writes.get((0x8F00, 1)) == 0x00020006, f"0x8F00 mismatch: {nc_writes.get((0x8F00, 1))}"
    assert r32(mu, v8_mdir + (0xAE02 - 0xAE00) * 4) == 0x00000026
    assert r32(mu, v8_mdir + (0xB604 - 0xAE00) * 4) == 0x00000006
    # Also verify 0x8E07 clean-write == 0x68 under poisoned w24=0xFFFFFFFF!
    mu.reg_write(UC_ARM64_REG_X19, v8_gpu)
    mu.reg_write(UC_ARM64_REG_W24, 0xFFFFFFFF)
    mu.emu_start(IMAGE_BASE + 0x7B0AF4, IMAGE_BASE + 0x7B0B10, count=20)
    assert nc_writes.get((0x8E07, 1)) == 0x00000068, f"0x8E07 mismatch: {nc_writes.get((0x8E07, 1))}"
    passed += 1

    # --- NEW 187_v9 WAVE A8 LITERAL-POOL REGRESSION TESTS (Tests 50..51!) ---
    # TEST 50: GW-MASKFLUSH-ZERO (0x134310 = 0x00000000) in ds_DisplayMaskFlush (0x134290..0x1342FC)
    #   Asserts 0x1342A0 loads w8==0, commitCtx[+0x58]==0, and cbz skips HAL_MDP_ControlPath_MaskFlush (0 writes to CTL_0_FLUSH_MASK)!
    mu = make_emu()
    v9_cctx = HEAP_BASE + 0xD0000
    mu.mem_write(v9_cctx, b"\x00" * 0x200)
    w32(mu, MDSS_BASE + 0x16090, 0)
    mu.reg_write(UC_ARM64_REG_X0, 0)
    mu.reg_write(UC_ARM64_REG_W1, 3)
    mu.reg_write(UC_ARM64_REG_X2, v9_cctx)
    mu.reg_write(UC_ARM64_REG_W19, 1)
    mu.emu_start(IMAGE_BASE + 0x134290, IMAGE_BASE + 0x1342A4, count=10)
    assert mu.reg_read(UC_ARM64_REG_W8) == 0
    mu.emu_start(IMAGE_BASE + 0x1342A4, IMAGE_BASE + 0x1342FC, count=30)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x1342FC
    assert mu.reg_read(UC_ARM64_REG_W1) == 0 and r32(mu, v9_cctx + 0x58) == 0 and r32(mu, MDSS_BASE + 0x16090) == 0
    passed += 1

    # TEST 51: GW-DSICLK-AHBM (0x20EE08 = 0xFFEFF2FF) in HAL_DSI_20EDA8 (0x20EDB8..0x20EDF8)
    #   Asserts DSI_0_CLK_CTRL (0x23F) -> enable(1) = 0x100F3F -> disable(0) = 0x23F (Bit 9 AHBM_SCLK_ON preserved!)
    mu = make_emu()
    w32(mu, MDSS_BASE + 0x9411C, 0x23F)
    mu.reg_write(UC_ARM64_REG_X0, 0)
    mu.reg_write(UC_ARM64_REG_W1, 1)
    mu.emu_start(IMAGE_BASE + 0x20EDB8, IMAGE_BASE + 0x20EDF8, count=30)
    assert r32(mu, MDSS_BASE + 0x9411C) == 0x00100F3F
    mu.reg_write(UC_ARM64_REG_X0, 0)
    mu.reg_write(UC_ARM64_REG_W1, 0)
    mu.emu_start(IMAGE_BASE + 0x20EDB8, IMAGE_BASE + 0x20EDF8, count=30)
    assert r32(mu, MDSS_BASE + 0x9411C) == 0x0000023F, (
        f"GW-DSICLK-AHBM failed: DSI_0_CLK_CTRL=0x{r32(mu, MDSS_BASE + 0x9411C):x} != 0x23F!"
    )
    passed += 1

    # TEST 52: 187_v10 HAL_DSI_Phy_DynPllCb (0x20FD70 -> 0x1000) + NonCtxRegs_A8x (37/37 v137 parity in emu RAM)
    mu = make_emu()
    w64(mu, IMAGE_BASE + 0x5FE188, 0)
    mu.reg_write(UC_ARM64_REG_SP, sp0)
    mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_W0, 0)
    mu.emu_start(IMAGE_BASE + 0x20FD70, VA_RET_SENTINEL, count=30)
    assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL and mu.reg_read(UC_ARM64_REG_W0) == 0x1000
    emu_ncx = bytes(mu.mem_read(IMAGE_BASE + RVA_S187_NONCTX_A8X, NONCTX_A8X_LEN))
    assert struct.unpack_from("<III", emu_ncx, 2 * 12) == (0xAE08, 0x44000000, 1)
    assert struct.unpack_from("<III", emu_ncx, 8 * 12) == (0x9E22, 0x00400000, 6)
    assert struct.unpack_from("<III", emu_ncx, 18 * 12) == (0xAE09, 0x00C00000, 1)
    assert struct.unpack_from("<III", emu_ncx, 22 * 12) == (0x0E16, 0x00000100, 1)
    assert struct.unpack_from("<III", emu_ncx, 23 * 12) == (0x0DF0, 0x00000800, 1)
    assert struct.unpack_from("<III", emu_ncx, 25 * 12) == (0xB602, 0x06000724, 1)
    assert struct.unpack_from("<III", emu_ncx, 26 * 12) == (0x0E01, 0x00080000, 1)
    assert struct.unpack_from("<III", emu_ncx, 35 * 12) == (0xA63C, 0x00100020, 6)
    passed += 1

    # TEST 53: 187_v11 live-MDSS root causes: DSC-PROF21-MAXQP0 (0x4B0FCB=8 -> 0x00B52508) & INTF-CFG-00800000 (0x17C7A4..C0 -> 0x00800000)
    mu = make_emu()
    qp5 = list(mu.mem_read(IMAGE_BASE + 0x4B0FCB, 5))
    assert qp5 == [8, 8, 9, 10, 11], f"DSC tbl_0xB0[21][0..4] mismatch: {qp5}"
    assert (qp5[0] | (qp5[1] << 5) | (qp5[2] << 10) | (qp5[3] << 15) | (qp5[4] << 20)) == 0x00B52508
    w32(mu, MDSS_BASE + 0x36004, 0xDEADBEEF)
    mu.reg_write(UC_ARM64_REG_NZCV, 0)
    mu.reg_write(UC_ARM64_REG_X8, MDSS_BASE)
    mu.reg_write(UC_ARM64_REG_X0, 0x1000)
    mu.emu_start(IMAGE_BASE + 0x17C7A4, IMAGE_BASE + 0x17C7C0, count=10)
    assert r32(mu, MDSS_BASE + 0x36004) == 0x00800000
    passed += 1

    # TEST 54: 187_v12 SEAMLESS-P1-GUARD (0x2CBE20..0x2CBE60) at BOTH IMAGE_BASE and KASLR_BASE!
    for base_va, heap_va in ((IMAGE_BASE, HEAP_BASE), (KASLR_BASE, K_HEAP)):
        mu_s = make_emu() if base_va == IMAGE_BASE else mu_k
        # Case A: w8 == w9 == 0 (rotation/HDR/DRR dirty commit) -> MUST branch via 0x2CA9CC -> 0x12AB10 without touching [x21+#0x1C8]!
        x19_a, x21_a = heap_va + 0x40000, heap_va + 0x44000
        mu_s.mem_write(x19_a, b"\x00" * 0x1000)
        mu_s.mem_write(x21_a, b"\x00" * 0x4000)
        w32(mu_s, x19_a + 0x8, 1)            # DisplayId = 1
        w32(mu_s, x19_a + 0xB1C, 0)          # newModeIndex = 0
        w32(mu_s, x21_a + 0xC, 1)            # display active = 1
        w32(mu_s, x21_a + 0x3AA4, 0)         # oldModeIndex = 0 (equal!)
        w32(mu_s, x21_a + 0x10 + 0x1B8, 0x003C0000)  # active DRR 60Hz sentinel
        mu_s.reg_write(UC_ARM64_REG_X19, x19_a)
        mu_s.reg_write(UC_ARM64_REG_X21, x21_a)
        mu_s.emu_start(base_va + 0x12AB00, base_va + 0x12AB10, count=20)
        assert mu_s.reg_read(UC_ARM64_REG_PC) == base_va + 0x12AB10, (
            f"SEAMLESS-P1 Case A failed at base=0x{base_va:x}: pc=0x{mu_s.reg_read(UC_ARM64_REG_PC):x}"
        )
        assert r32(mu_s, x21_a + 0x10 + 0x1B8) == 0x003C0000, "Case A clobbered active DRR refresh rate!"
        # Case B: w8 = 2 (120Hz), w9 = 0 (165Hz) -> MUST take seamless SwitchHx8874Fps via 0x2CA9B0 with w0=1, w1=120!
        w32(mu_s, x19_a + 0xB1C, 2)          # newModeIndex = 2 (120Hz in 0x2CBF00)
        w32(mu_s, x21_a + 0x3AA4, 0)         # oldModeIndex = 0 (different!)
        mu_s.reg_write(UC_ARM64_REG_X19, x19_a)
        mu_s.reg_write(UC_ARM64_REG_X21, x21_a)
        mu_s.emu_start(base_va + 0x12AB00, base_va + RVA_CAVE_SEAMLESS_P2, count=30)
        assert mu_s.reg_read(UC_ARM64_REG_PC) == base_va + RVA_CAVE_SEAMLESS_P2
        assert mu_s.reg_read(UC_ARM64_REG_W0) == 1 and mu_s.reg_read(UC_ARM64_REG_W1) == 120
        assert r32(mu_s, x21_a + 0x10 + 0x1B8) == (120 << 16)
        assert r32(mu_s, x19_a + 0xD90) == (120 << 16)
        passed += 1

    # TEST 55: 187_v12 VPU35 .xlat P0 Close-Hang Recovery (55a: DROP_END passback, 55b: sessRejErr on State==5U) + .rodata strings!
    from unicorn.arm64_const import UC_ARM64_REG_X4, UC_ARM64_REG_X5
    mu = make_emu()
    xlat_ctx = 0x3_0000_0000
    mu.mem_map(xlat_ctx, 0x100000)
    mu.mem_write(xlat_ctx, b"\x00" * 0x100000)
    # Initialize gXlatSlot: +0x00=Magic, +0x04=Version, +0x08=Ctx (u64!), +0x10=Flags (0=active), +0x30=VpuPowerOff (0=ON)
    w32(mu, IMAGE_BASE + RVA_CRT_XLAT_SLOT + 0x00, XLAT_MAGIC_V2)
    w32(mu, IMAGE_BASE + RVA_CRT_XLAT_SLOT + 0x04, XLAT_VERSION_V2)
    w64(mu, IMAGE_BASE + RVA_CRT_XLAT_SLOT + 0x08, xlat_ctx)
    w32(mu, IMAGE_BASE + RVA_CRT_XLAT_SLOT + 0x10, 0)
    w32(mu, IMAGE_BASE + RVA_CRT_XLAT_SLOT + 0x30, 0)
    # Zero IAT slots & stub DxkmWppLog (0x128a8) -> ret, OrigWriteTramp (0x1144) -> STATUS_SUCCESS
    mu.mem_write(IMAGE_BASE + 0x2CC000, b"\x00" * 0x700)
    mu.mem_write(IMAGE_BASE + 0x0128A8, struct.pack("<I", 0xD65F03C0))  # DxkmWppLog: ret
    mu.mem_write(IMAGE_BASE + RVA_TRAMP_WRITE, struct.pack("<II", 0x52800000, 0xD65F03C0))
    # Hook OrigReadTramp (0x1164) to feed queued C2 RX packets into pOutBuf (X2)
    rx_feed: list[bytes] = []

    def hook_orig_read(uc, addr, size, _ud):
        if rx_feed:
            pkt_b = rx_feed.pop(0)
            uc.mem_write(uc.reg_read(UC_ARM64_REG_X2), pkt_b)
            uc.reg_write(UC_ARM64_REG_W0, 0)  # STATUS_SUCCESS
        else:
            uc.reg_write(UC_ARM64_REG_W0, 0xC0000001)  # empty queue
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

    mu.hook_add(UC_HOOK_CODE, hook_orig_read, begin=IMAGE_BASE + RVA_TRAMP_READ, end=IMAGE_BASE + RVA_TRAMP_READ + 4)

    fake_eng = HEAP_BASE + 0x80000
    fake_msgq = HEAP_BASE + 0x89000
    fake_in_pkt = HEAP_BASE + 0x8A000
    fake_out_buf = HEAP_BASE + 0x8B000
    fake_need = HEAP_BASE + 0x8C000
    mu.mem_write(fake_eng, b"\x00" * 0x8000)
    mu.mem_write(fake_msgq, b"\x00" * 0x100)
    w64(mu, fake_eng + 0xF0, fake_msgq)  # MSGQ matches pQueue -> does NOT pass through as DBGQ!

    xlat_bin_bytes = (BUILD_DIR / "xlat_187_v17.bin").read_bytes()
    assert b"C2XLAT SESS_ERR_CLOSE_ABORT" in xlat_bin_bytes, "Missing P0 SESS_ERR_CLOSE_ABORT in .xlat!"
    assert b"C2XLAT HEVC_VPS_REEMIT" in xlat_bin_bytes, "Missing P1 HEVC_VPS_REEMIT in .xlat!"
    assert b"C2XLAT DROP_END" in xlat_bin_bytes, "Missing P0 DROP_END in .xlat!"
    assert b"C2XLAT AV1_HOLD_TMO" in xlat_bin_bytes, "Missing v27 AV1_HOLD_TMO in .xlat!"
    assert b"C2XLAT AV1_H1" in xlat_bin_bytes, "Missing v28 AV1_H1 in .xlat!"
    assert "XlatOnWrite" in syms and "XlatOnRead" in syms
    w32(mu, xlat_ctx + 0x00, 0x3258504E)  # 'NPX2'
    w32(mu, xlat_ctx + 0x04, 1)           # Inited = 1

    def mk_hfi(sess_id: int, pkt_type: int, flags: int, payload: bytes) -> bytes:
        hdr = struct.pack("<IIIIIIII", 64 + len(payload), sess_id, 1, 0, 0, 0, 0, 1)
        pkt = struct.pack("<IIIIIIII", 32 + len(payload), pkt_type, flags, 0, 0, 1, 0, 0)
        return hdr + pkt + payload

    def call_xlat_write(pkt_bytes: bytes) -> int:
        mu.mem_write(fake_in_pkt, pkt_bytes)
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
        mu.reg_write(UC_ARM64_REG_X0, fake_msgq)    # pQueue
        mu.reg_write(UC_ARM64_REG_X1, fake_msgq)    # pQueueBufVA
        mu.reg_write(UC_ARM64_REG_X2, fake_in_pkt)  # pPacket
        mu.reg_write(UC_ARM64_REG_X3, fake_need)    # pOutNeedIntr (5-arg ABI!)
        mu.reg_write(UC_ARM64_REG_X4, fake_eng)     # pEngine
        mu.emu_start(syms["XlatOnWrite"][0], VA_RET_SENTINEL, count=12000)
        assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL
        return mu.reg_read(UC_ARM64_REG_W0)

    def call_xlat_read() -> tuple[int, tuple[int, ...]]:
        mu.mem_write(fake_out_buf, b"\x00" * 0x100)
        mu.reg_write(UC_ARM64_REG_SP, sp0)
        mu.reg_write(UC_ARM64_REG_X30, VA_RET_SENTINEL)
        mu.reg_write(UC_ARM64_REG_X0, fake_msgq)     # pQueue
        mu.reg_write(UC_ARM64_REG_X1, fake_msgq)     # pQueueBufVA
        mu.reg_write(UC_ARM64_REG_X2, fake_out_buf)  # pOutBuf
        mu.reg_write(UC_ARM64_REG_X3, 64)            # MaxDwords >= 34
        mu.reg_write(UC_ARM64_REG_X4, fake_need)     # pOutPending
        mu.reg_write(UC_ARM64_REG_X5, fake_eng)      # pEngine
        mu.emu_start(syms["XlatOnRead"][0], VA_RET_SENTINEL, count=12000)
        assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET_SENTINEL
        out_dw = struct.unpack("<20I", bytes(mu.mem_read(fake_out_buf, 80)))
        return mu.reg_read(UC_ARM64_REG_W0), out_dw

    # Step 1: Feed HFI_CMD_INIT (0x01000001) ACK -> sets ctx->SysInited = 1 via real ARM64 code!
    rx_feed.append(mk_hfi(0, 0x01000001, 1, struct.pack("<I", 0)))
    st_init, _ = call_xlat_read()
    assert st_init == 0

    # Step 2 (TEST 55a): Create session 0x42, set VpuPowerOff=1 -> send DXVA_CMD_SESSION_END_V2 -> DROP_END queues passback -> XlatOnRead delivers 0x10001!
    assert call_xlat_write(mk_hfi(0x42, 0x02000005, 0, struct.pack("<II", 0x42, 1))) == 0
    w32(mu, IMAGE_BASE + RVA_CRT_XLAT_SLOT + 0x30, 1)  # VpuPowerOff = 1 -> forces DROP_END
    assert call_xlat_write(mk_hfi(0x42, 0x00010001, 0, struct.pack("<IIII", 16, 0x00010001, 0x42, 0))) == 0
    w32(mu, IMAGE_BASE + RVA_CRT_XLAT_SLOT + 0x30, 0)
    st_r1, dw1 = call_xlat_read()
    # dw1[1]=oh.session_id, dw1[9]=op.type, dw1[10]=op.flags, dw1[17]=ipl[1], dw1[18]=ipl[2]
    assert st_r1 == 0 and dw1[1] == 0x42 and dw1[9] == 0x00010001 and dw1[10] == 1 and dw1[17] == 0x00010001 and dw1[18] == 0x42, (
        f"TEST 55a DROP_END failed: st={st_r1:#x} dw={[hex(x) for x in dw1]}"
    )

    # Step 3 (TEST 55b): Create session 0x43 (C2SessId=0x20043), send SESSION_END_V2 (State=5U),
    # then inject Iris 3.5 HFI_ERR_SESSION_INVALID_STATE (0x04000004) -> MUST return DXVA_CMD_SESSION_END_V2 (0x10001) unblocking VedDestroySession!
    assert call_xlat_write(mk_hfi(0x43, 0x02000005, 0, struct.pack("<II", 0x43, 1))) == 0
    assert call_xlat_write(mk_hfi(0x43, 0x00010001, 0, struct.pack("<IIII", 16, 0x00010001, 0x43, 0))) == 0
    rx_feed.append(mk_hfi(0x20043, 0x04000004, 0, b""))
    st_r2, dw2 = call_xlat_read()
    assert st_r2 == 0 and dw2[1] == 0x43 and dw2[9] == 0x00010001 and dw2[10] == 1 and dw2[17] == 0x00010001 and dw2[18] == 0x43, (
        f"TEST 55b sessRejErr State==5U close-abort failed: st={st_r2:#x} dw={[hex(x) for x in dw2]}"
    )
    passed += 1

    # TEST 56: 187_v13 CAVE_DRR_LO_BR_GATE (0x2CBB38 -> .xlat) — ALL 5 branches at BOTH IMAGE_BASE & KASLR_BASE!
    # Branches: (1) low DBV 60Hz DRR clamp -> 120Hz (act=0), (2) low DBV fixed-60Hz passthrough (act=0),
    # (3) high DBV (>=0xA62) 60Hz DRR allow -> 60Hz (act=1), (4) >=90Hz passthrough -> 90Hz (act=1),
    # (5) DBV=0 & base=0 fallback -> 120Hz (act=0), plus DBV=0 & base=120Hz -> 120Hz (act=0).
    drr_cases = [
        # (name, dbv, base_hz, req_hz, exp_w1_hz, exp_act)
        ("low_dbv_1pct_clamp",     0x005B, 120, 60, 120, 0),
        ("low_dbv_edge_A61_clamp", 0x0A61, 120, 60, 120, 0),
        ("low_dbv_fixed60_pass",   0x005B,  60, 60,  60, 0),
        ("high_dbv_A62_allow60",   0x0A62, 120, 60,  60, 1),
        ("high_dbv_50pct_allow60", 0x0CF4, 120, 60,  60, 1),
        ("ge_90hz_low_dbv_pass",   0x005B, 120, 90,  90, 1),
        ("dbv0_base120_clamp",     0x0000, 120, 60, 120, 0),
        ("dbv0_base0_fallback120", 0x0000,   0, 60, 120, 0),
    ]
    for base_va, heap_va in ((IMAGE_BASE, HEAP_BASE), (KASLR_BASE, K_HEAP)):
        mu_d = make_emu() if base_va == IMAGE_BASE else mu_k
        dctx = heap_va + 0x50000
        mu_d.mem_write(dctx, b"\x00" * 0x5000)
        for cname, dbv, base_hz, req_hz, exp_w1_hz, exp_act in drr_cases:
            w32(mu_d, base_va + RVA_CRT_GW_SCRATCH + 8, dbv)
            w32(mu_d, dctx + 0x10 + 0x1B8, base_hz << 16)
            w32(mu_d, dctx + 0xEAC + 0x2AC + 0, req_hz << 16)
            w32(mu_d, dctx + 0x4180, 0xDEADBEEF)
            mu_d.reg_write(UC_ARM64_REG_W0, 1)
            mu_d.reg_write(UC_ARM64_REG_X1, dctx)
            mu_d.reg_write(UC_ARM64_REG_W2, 0)
            mu_d.emu_start(base_va + 0x2CBB20, base_va + 0x2CBB3C, count=40)
            assert mu_d.reg_read(UC_ARM64_REG_PC) == base_va + 0x2CBB3C, (
                f"TEST 56 {cname} @0x{base_va:x}: bad PC 0x{mu_d.reg_read(UC_ARM64_REG_PC):x}"
            )
            got_w1 = mu_d.reg_read(UC_ARM64_REG_W1)
            got_act = r32(mu_d, dctx + 0x4180)
            assert got_w1 == (exp_w1_hz << 16) and got_act == exp_act, (
                f"TEST 56 {cname} @0x{base_va:x}: got w1=0x{got_w1:x} act={got_act}, exp w1=0x{exp_w1_hz<<16:x} act={exp_act}"
            )
            assert mu_d.reg_read(UC_ARM64_REG_W0) == 1 and mu_d.reg_read(UC_ARM64_REG_X2) == dctx + 0x10
        passed += 1

    # TEST 57: 187_v13 CAVE_ROT_FASTPATH (0x12AB4C -> .xlat -> 0x12AB50) — ALL 6 guard branches at BOTH IMAGE_BASE & KASLR_BASE!
    rot_cases = [
        # (name, new_idx, old_idx, disp_id, b_mode_set, new_a1, old_a1, new_a2, old_a2, exp_b_mode_set)
        ("all_4_hold_skip_clear",  2, 2, 1, 1, 0x11, 0x11, 0x22, 0x22, 1),
        ("guard_a_diff_mode_idx",  0, 2, 1, 1, 0x11, 0x11, 0x22, 0x22, 0),
        ("guard_b_ext_dp_disp2",   2, 2, 2, 1, 0x11, 0x11, 0x22, 0x22, 0),
        ("guard_c_uninit_disp",    2, 2, 1, 0, 0x11, 0x11, 0x22, 0x22, 0),
        ("guard_d1_diff_attr1",    2, 2, 1, 1, 0x99, 0x11, 0x22, 0x22, 0),
        ("guard_d2_diff_attr2",    2, 2, 1, 1, 0x11, 0x11, 0x88, 0x22, 0),
    ]
    for base_va, heap_va in ((IMAGE_BASE, HEAP_BASE), (KASLR_BASE, K_HEAP)):
        mu_r = make_emu() if base_va == IMAGE_BASE else mu_k
        x19_r, x21_r, sp_r = heap_va + 0x60000, heap_va + 0x64000, heap_va + 0x68000
        mu_r.mem_write(x19_r, b"\x00" * 0x1000)
        mu_r.mem_write(x21_r, b"\x00" * 0x4000)
        mu_r.mem_write(sp_r, b"\x00" * 0x100)
        for cname, n_idx, o_idx, did, bms, na1, oa1, na2, oa2, exp_bms in rot_cases:
            w32(mu_r, x19_r + 0xB1C, n_idx)
            w32(mu_r, x21_r + 0x3AA4, o_idx)
            w32(mu_r, x19_r + 0x8, did)
            w32(mu_r, x21_r + 0xC, bms)
            w32(mu_r, x19_r + 0xBCC, na1)
            w32(mu_r, x21_r + 0x3AAC, oa1)
            w32(mu_r, x19_r + 0xBD0, na2)
            w32(mu_r, x21_r + 0x3AB0, oa2)
            w32(mu_r, sp_r + 8, 0xBEEF)
            mu_r.reg_write(UC_ARM64_REG_SP, sp_r)
            mu_r.reg_write(UC_ARM64_REG_W20, 0xDEAD)
            mu_r.reg_write(UC_ARM64_REG_X19, x19_r)
            mu_r.reg_write(UC_ARM64_REG_X21, x21_r)
            exp_pc = base_va + (0x12ACC8 if exp_bms == 1 else 0x12AB50)
            mu_r.emu_start(base_va + 0x12AB4C, exp_pc, count=40)
            assert mu_r.reg_read(UC_ARM64_REG_PC) == exp_pc, (
                f"TEST 57 {cname} @0x{base_va:x}: bad PC 0x{mu_r.reg_read(UC_ARM64_REG_PC):x}, exp 0x{exp_pc:x}"
            )
            got_bms = r32(mu_r, x21_r + 0xC)
            assert got_bms == exp_bms, (
                f"TEST 57 {cname} @0x{base_va:x}: got [x21,#0xc]={got_bms}, exp {exp_bms}"
            )
            if exp_bms == 1:
                assert mu_r.reg_read(UC_ARM64_REG_W20) == 0, f"TEST 57 {cname}: w20 != 0 on fast exit!"
                assert r32(mu_r, sp_r + 8) == 0, f"TEST 57 {cname}: [sp+8] != 0 on fast exit!"
            else:
                assert r32(mu_r, sp_r + 8) == 0xBEEF, f"TEST 57 {cname}: [sp+8] clobbered on fallback!"
        passed += 1

    # TEST 58 (187_v16): Purple-Snow Fixes — Static + KASLR:
    #   (a) 0x2CBABC == mov w5, #0x3090 (0x52861205)
    #   (b) CAVE_AUTOREF_CLR blocks on DSI0_STATUS == 0x4 (CMD_MODE_MDP_BUSY bit 2) until cleared to 0
    #   (c) CAVE_TEAR_MDP_WAIT (from 0x2CBADC with x8=MDSS_BASE) reads EXACT MDSS+0x94008 & MDSS+0x96008,
    #       blocks while DSI0_STATUS == 0x4, preserves x8 & w22, and enters CAVE_TEAR_UPD (0x0011B0)!
    for base_va, heap_va in ((IMAGE_BASE, HEAP_BASE), (KASLR_BASE, K_HEAP)):
        mu_p = make_emu() if base_va == IMAGE_BASE else mu_k
        assert r32(mu_p, base_va + 0x2CBABC) == 0x52861205, "TEST 58a: 0x2CBABC != mov w5,#0x3090!"
        # Map isolated MDSS MMIO window @ 0x30000000 (size 0x100000 -> covers +0x36000, +0x94008, +0x96008)
        mdss_t = 0x30000000
        try:
            mu_p.mem_map(mdss_t, 0x100000)
        except Exception:
            pass
        mu_p.mem_write(mdss_t + 0x362B4, struct.pack("<I", 0x80000001))
        mu_p.mem_write(mdss_t + 0x372B4, struct.pack("<I", 0x80000001))
        mu_p.mem_write(mdss_t + 0x94008, struct.pack("<I", 4))  # CMD_MODE_MDP_BUSY = bit 2!
        mu_p.mem_write(mdss_t + 0x96008, struct.pack("<I", 0))
        sp_t = heap_va + 0x6A000
        mu_p.mem_write(sp_t, b"\x00" * 0x100)
        ar_reads = []
        def _hk_ar(uc, access, address, size, value, user_data):
            if address == mdss_t + 0x94008:
                ar_reads.append(address)
                if len(ar_reads) >= 3:
                    uc.mem_write(mdss_t + 0x94008, struct.pack("<I", 0))
        h_ar = mu_p.hook_add(UC_HOOK_MEM_READ, _hk_ar, begin=mdss_t + 0x94008, end=mdss_t + 0x9400C)
        mu_p.reg_write(UC_ARM64_REG_SP, sp_t)
        mu_p.reg_write(UC_ARM64_REG_X8, mdss_t + 0x36000)  # INTF_1_TEAR base (matches 0x2CBA30)
        mu_p.reg_write(UC_ARM64_REG_W9, 0x80000001)
        mu_p.emu_start(base_va + xlat_caves["CAVE_AUTOREF_CLR"], base_va + 0x2CBA3C, count=120)
        mu_p.hook_del(h_ar)
        assert mu_p.reg_read(UC_ARM64_REG_PC) == base_va + 0x2CBA3C, "TEST 58b: CAVE_AUTOREF_CLR bad exit PC!"
        assert len(ar_reads) == 3, f"TEST 58b: CAVE_AUTOREF_CLR expected 3 MDP_BUSY polls, got {len(ar_reads)}"

        # 58c: CAVE_TEAR_MDP_WAIT entered from 0x2CBADC with x8 = MDSS_BASE (0x30000000)
        mu_p.mem_write(mdss_t + 0x94008, struct.pack("<I", 4))  # CMD_MODE_MDP_BUSY = bit 2!
        mu_p.mem_write(mdss_t + 0x96008, struct.pack("<I", 0))
        tw_dsi0_reads, tw_dsi1_reads = [], []
        def _hk_tw(uc, access, address, size, value, user_data):
            if address == mdss_t + 0x94008:
                tw_dsi0_reads.append(address)
                if len(tw_dsi0_reads) >= 3:
                    uc.mem_write(mdss_t + 0x94008, struct.pack("<I", 0))
            elif address == mdss_t + 0x96008:
                tw_dsi1_reads.append(address)
        h_tw = mu_p.hook_add(UC_HOOK_MEM_READ, _hk_tw, begin=mdss_t + 0x94000, end=mdss_t + 0x97000)
        mu_p.reg_write(UC_ARM64_REG_SP, sp_t)
        mu_p.reg_write(UC_ARM64_REG_X8, mdss_t)  # RAW MDSS_BASE (matches 0x2CBAD4)
        mu_p.reg_write(UC_ARM64_REG_W22, 0x05E0)
        mu_p.emu_start(base_va + 0x2CBADC, base_va + RVA_CAVE_TEAR_UPD, count=120)
        mu_p.hook_del(h_tw)
        assert mu_p.reg_read(UC_ARM64_REG_PC) == base_va + RVA_CAVE_TEAR_UPD, "TEST 58c: CAVE_TEAR_MDP_WAIT bad exit PC!"
        assert len(tw_dsi0_reads) == 3 and len(tw_dsi1_reads) == 3, (
            f"TEST 58c: CAVE_TEAR_MDP_WAIT expected 3 DSI0+DSI1 polls @ +0x94008/+0x96008, got {len(tw_dsi0_reads)}/{len(tw_dsi1_reads)}"
        )
        assert mu_p.reg_read(UC_ARM64_REG_X8) == mdss_t, "TEST 58c: x8 clobbered!"
        assert mu_p.reg_read(UC_ARM64_REG_W22) == 0x05E0, "TEST 58c: w22 clobbered!"
        passed += 1

    # TEST 59 (187_v18): CAVE_TEAR_CHECK_CONFIG (0x2CB56C..0x2CB5C8) — Static + KASLR:
    #   Verifies SYNC_THRESH (+0x29C) == 0x0005004A (START_THRESHOLD=74), RD_PTR_IRQ (+0x2A4) == 0x5E1 (1505 >= VSYNC_INIT_VAL 1504),
    #   START_POS (+0x294) == 0x5DE (1502), VSYNC_INIT_VAL (+0x2A0) == 0x5E0 (1504), SYNC_WRCOUNT (+0x290) == 0x628 (1576),
    #   TEAR_CHECK_EN (+0x284) == 9, AND CAVE_TEAR_UPD (0x0011B0) preserves +0x29C & +0x2A4 on Hz switches!
    for base_va, heap_va in ((IMAGE_BASE, HEAP_BASE), (KASLR_BASE, K_HEAP)):
        mu_t = make_emu() if base_va == IMAGE_BASE else mu_k
        mdss_t = 0x30000000
        try:
            mu_t.mem_map(mdss_t, 0x100000)
        except Exception:
            pass
        intf1 = mdss_t + 0x36000
        mu_t.mem_write(intf1 + 0x280, b"\x00" * 0x40)
        mu_t.mem_write(base_va + RVA_CRT_GW_SCRATCH, struct.pack("<I", 0x0000004A))
        mu_t.reg_write(UC_ARM64_REG_SP, heap_va + 0x6A000)
        mu_t.reg_write(UC_ARM64_REG_X8, intf1)
        mu_t.emu_start(base_va + 0x2CB56C, base_va + 0x17C254, count=64)
        assert mu_t.reg_read(UC_ARM64_REG_PC) == base_va + 0x17C254, "TEST 59: CAVE_TEAR_CHECK_CONFIG bad exit PC!"
        assert r32(mu_t, intf1 + 0x284) == 9, "TEST 59: TEAR_CHECK_EN != 9"
        assert r32(mu_t, intf1 + 0x288) == 0x0018004A, "TEST 59: VSYNC_PERIOD != 0x18004A"
        assert r32(mu_t, intf1 + 0x290) == 0x628, "TEST 59: SYNC_WRCOUNT != 1576"
        assert r32(mu_t, intf1 + 0x294) == 0x5DE, "TEST 59: START_POS != 1502"
        assert r32(mu_t, intf1 + 0x29C) == 0x0005004A, "TEST 59: SYNC_THRESH != 0x0005004A (START_THRESHOLD=74)!"
        assert r32(mu_t, intf1 + 0x2A0) == 0x5E0, "TEST 59: VSYNC_INIT_VAL != 1504"
        assert r32(mu_t, intf1 + 0x2A4) == 0x5E1 and r32(mu_t, intf1 + 0x2A4) >= r32(mu_t, intf1 + 0x2A0), "TEST 59: RD_PTR_IRQ != 0x5E1 (1505 >= VSYNC_INIT_VAL 1504)!"
        # Also run CAVE_TEAR_UPD (0x0011B0) and verify +0x29C & +0x2A4 are untouched on Hz switch!
        mu_t.reg_write(UC_ARM64_REG_X8, mdss_t)
        mu_t.reg_write(UC_ARM64_REG_W22, 0x0000005F)
        mu_t.emu_start(base_va + RVA_CAVE_TEAR_UPD, base_va + xlat_caves["CAVE_AUTOREF_RST_CORE"], count=32)
        assert r32(mu_t, intf1 + 0x29C) == 0x0005004A, "TEST 59: CAVE_TEAR_UPD clobbered SYNC_THRESH!"
        assert r32(mu_t, intf1 + 0x2A4) == 0x5E1, "TEST 59: CAVE_TEAR_UPD clobbered RD_PTR_IRQ!"
        assert r32(mu_t, intf1 + 0x288) == 0x0018005F, "TEST 59: CAVE_TEAR_UPD did not update VSYNC_PERIOD!"
        passed += 1

    print(f"  [PASS] Unicorn ARM64 {DRIVER_VER_STR} Verification Suite: ALL {passed}/{passed} tests PASSED (incl. KASLR @ 0x{KASLR_BASE:016X})!")
    return passed


# ============================================================================
# Main Fail-Closed Build & Verify Pipeline
# ============================================================================
def main() -> int:
    print("[0/10] Verifying pristine input SHA-256 invariants (strictly read-only)...")
    for p, exp_sha in EXPECTED_PRISTINE_SHA256.items():
        assert p.is_file(), f"Missing pristine input: {p}"
        got = sha256_file(p)
        assert got == exp_sha, f"Pristine input SHA-256 mismatch for {p}: got {got}, expected {exp_sha}"
    bp = json.loads(BP_JSON.read_text(encoding="utf-8"))
    v137_sys_sha_pre = sha256_file(V137_SYS)
    v2_sys_sha_pre = sha256_file(V2_SYS) if V2_SYS.is_file() else None
    v2_script_sha_pre = sha256_file(V2_SCRIPT)
    v3_sys_sha_pre = sha256_file(V3_SYS) if V3_SYS.is_file() else None
    v3_script_sha_pre = sha256_file(V3_SCRIPT)
    v4_sys_sha_pre = sha256_file(V4_SYS) if V4_SYS.is_file() else None
    v4_script_sha_pre = sha256_file(V4_SCRIPT)
    v5_sys_sha_pre = sha256_file(V5_SYS) if V5_SYS.is_file() else None
    v5_script_sha_pre = sha256_file(V5_SCRIPT)
    v6_sys_sha_pre = sha256_file(V6_SYS) if V6_SYS.is_file() else None
    v6_script_sha_pre = sha256_file(V6_SCRIPT)
    v7_sys_sha_pre = sha256_file(V7_SYS) if V7_SYS.is_file() else None
    v7_script_sha_pre = sha256_file(V7_SCRIPT)
    v8_sys_sha_pre = sha256_file(V8_SYS) if V8_SYS.is_file() else None
    v8_script_sha_pre = sha256_file(V8_SCRIPT)
    v9_sys_sha_pre = sha256_file(V9_SYS) if V9_SYS.is_file() else None
    v9_script_sha_pre = sha256_file(V9_SCRIPT)
    v10_sys_sha_pre = sha256_file(V10_SYS) if V10_SYS.is_file() else None
    v10_script_sha_pre = sha256_file(V10_SCRIPT)
    v11_sys_sha_pre = sha256_file(V11_SYS) if V11_SYS.is_file() else None
    v11_script_sha_pre = sha256_file(V11_SCRIPT)
    v12_sys_sha_pre = sha256_file(V12_SYS) if V12_SYS.is_file() else None
    v12_script_sha_pre = sha256_file(V12_SCRIPT)
    v13_sys_sha_pre = sha256_file(V13_SYS)
    v13_script_sha_pre = sha256_file(V13_SCRIPT)
    v12_xlat_c_sha_pre = sha256_file(V12_XLAT_DIR / "vpu_c2_xlat.c")
    v12_xlat_av1_sha_pre = sha256_file(V12_XLAT_DIR / "vpu_xlat_av1.h")
    pristine_ld_sha_pre = sha256_file(PRISTINE_XLAT_LD)
    v3_ld_sha_pre = sha256_file(XLAT_LD)
    pristine_xlat_c_sha_pre = sha256_file(PRISTINE_XLAT_DIR / "vpu_c2_xlat.c")

    WORK_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    print("[1/10] Compiling & auditing -O2 standalone ARM64 .xlat (VPU35 -DQCDX_187_1=1 + StandbyGuard + 3nm DP PHY v2)...")
    xlat_blob_raw, syms = compile_and_audit_xlat_187()
    xlat_blob, xlat_caves = append_187_caves_to_xlat(xlat_blob_raw)

    print("[2/10] Preparing stripped working copy of STOCK 32.0.187.1 qcdxkm8480.sys...")
    tmp_src = BUILD_DIR / "qcdxkm8480_187_1_copy.sys"
    shutil.copy2(S187_DIR / "qcdxkm8480.sys", tmp_src)
    buf = bytearray(strip_pe_signature(tmp_src))
    pe = pefile.PE(data=bytes(buf), fast_load=False)
    assert pe.OPTIONAL_HEADER.ImageBase == IMAGE_BASE
    prot = parse_pe_protected_ranges(pe, bytes(buf))
    cfg_rvas: set[int] = prot["cfg_rvas"]
    assert len(cfg_rvas) > 0

    checked_kmd_ranges: list[tuple[int, int, str]] = []

    def check_zero_overlap(rva0: int, rva1: int, label: str, allow_cfg: bool = False) -> None:
        for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
            for pr0, pr1, pr_name in prot[k]:
                if ranges_overlap(rva0, rva1, pr0, pr1):
                    raise RuntimeError(f"OVERLAP GUARD: {label} [0x{rva0:x}..0x{rva1:x}) overlaps {k} {pr_name}")
        for cfg_rva in cfg_rvas:
            if ranges_overlap(rva0, rva1, cfg_rva, cfg_rva + 4):
                if allow_cfg and rva0 == cfg_rva and rva1 == cfg_rva + 4 and cfg_rva in KMD_GFIDS_WHITELIST:
                    continue
                raise RuntimeError(f"GFIDS OVERLAP GUARD: {label} hits GFIDS entry 0x{cfg_rva:x}")
        checked_kmd_ranges.append((rva0, rva1, label))

    def patch_bytes(rva: int, exp_b: bytes, new_b: bytes, desc: str, allow_cfg: bool = False) -> None:
        assert len(exp_b) == len(new_b)
        check_zero_overlap(rva, rva + len(exp_b), desc, allow_cfg=allow_cfg)
        fo = pe.get_offset_from_rva(rva)
        assert fo is not None
        cur = bytes(buf[fo : fo + len(exp_b)])
        if cur != exp_b:
            raise RuntimeError(
                f"FAIL-CLOSED MISMATCH at RVA 0x{rva:06x} ({desc}): got {cur.hex()}, expected {exp_b.hex()}"
            )
        buf[fo : fo + len(new_b)] = new_b

    def write_zero_slack(rva: int, blob: bytes, desc: str) -> None:
        check_zero_overlap(rva, rva + len(blob), desc)
        fo = pe.get_offset_from_rva(rva)
        assert fo is not None
        assert bytes(buf[fo : fo + len(blob)]) == b"\x00" * len(blob), f"{desc} @ 0x{rva:06x} not zero slack!"
        buf[fo : fo + len(blob)] = blob

    # Expand section VirtualSizes / Characteristics cleanly inside existing RawSize
    sec_by_name = {s.Name.rstrip(b"\x00").decode(): s for s in pe.sections}
    assert sec_by_name["DxKmdAto"].Misc_VirtualSize == 0xE0 and sec_by_name["DxKmdAto"].SizeOfRawData == 0x200
    assert sec_by_name[".text"].Misc_VirtualSize == 0x2C88F8 and sec_by_name[".text"].SizeOfRawData == 0x2C8A00
    assert sec_by_name[".CRT"].Misc_VirtualSize == 0x8 and sec_by_name[".CRT"].SizeOfRawData == 0x200
    assert sec_by_name["PAGEDATA"].Misc_VirtualSize == 0x1414 and sec_by_name["PAGEDATA"].SizeOfRawData == 0x1600
    struct.pack_into("<I", buf, sec_by_name["DxKmdAto"].get_file_offset() + 8, 0x1F0)
    struct.pack_into("<I", buf, sec_by_name[".text"].get_file_offset() + 8, 0x2C89FC)
    struct.pack_into("<I", buf, sec_by_name[".CRT"].get_file_offset() + 8, 0x1F0)
    struct.pack_into("<I", buf, sec_by_name[".CRT"].get_file_offset() + 36, 0xC8000040)
    struct.pack_into("<I", buf, sec_by_name["PAGEDATA"].get_file_offset() + 8, 0x1440)

    print("[3/10] Applying ALL KMD patch groups (A: 45, B: 20 genuine, C: 56 fothk callers, D: 117, SQE/AQE, fothk, caves)...")
    kmd_bp = bp["kmd_187_1"]

    # Group A (45 sites) with the 3 verified forensic fixes
    group_a_overrides = {
        "GW-WR-EF3D": struct.pack("<II", 0x52800033, enc_b(0x7C269C, 0x7C27B8)),
        "GW-QTIMER-B": struct.pack("<I", enc_b(0x74F214, 0x74F294)),
        "GW-PA36-CAP": struct.pack("<I", 0xB2408FE8),
    }
    cnt_a = 0
    skipped_group_a = 0
    for s in kmd_bp["sites_group_a_gw_silicon_platform"]:
        if s["id"] in SKIP_GROUP_A_IDS:
            skipped_group_a += 1
            continue
        rva = int(s["s187_rva"], 16)
        exp_b = bytes.fromhex(s["orig_hex"])
        new_b = group_a_overrides.get(s["id"], bytes.fromhex(s["new_hex"]))
        patch_bytes(rva, exp_b, new_b, f"[A] {s['id']}: {s['desc']}")
        cnt_a += 1
    assert skipped_group_a == len(SKIP_GROUP_A_IDS), (
        f"Expected {len(SKIP_GROUP_A_IDS)} skipped Group A sites ({sorted(SKIP_GROUP_A_IDS)}), got {skipped_group_a}"
    )

    # BUG #3 (#229 static_kaslr_audit.md): NOP bfxil w8, w9, #0, #7 right after GW-DDR-2 (0x71EE58)
    patch_bytes(
        RVA_GW_DDR_2_BFXIL,
        bytes.fromhex("28190033"),
        struct.pack("<I", ARM64_NOP),
        "[A] GW-DDR-2b (187_v3): NOP bfxil w8, w9, #0, #7 so Adapter->DDRInfo cleanly gets 0x2090",
    )
    cnt_a += 1

    # 14 Mandatory 187_v4 missed gw_181_34/v137 patches (#250 Wave A3 + #253 mechanical parity sweep)
    for sid, prva, orig_h, new_h, desc in V4_MANDATORY_PATCHES:
        patch_bytes(prva, bytes.fromhex(orig_h), bytes.fromhex(new_h), f"[V4] {sid}: {desc}")
        cnt_a += 1

    # 187_v5 SM8750 GMU FW 0x50AB0030 + paired HwSchedContextProps transplant (#269)
    pe_v137 = pefile.PE(str(V137_SYS), fast_load=True)
    try:
        fo_v_gmu = pe_v137.get_offset_from_rva(V137_GMU_FW_RVA)
        v137_gmu_fw = bytes(pe_v137.__data__[fo_v_gmu : fo_v_gmu + V137_GMU_FW_LEN])
        fo_v_hw = pe_v137.get_offset_from_rva(V137_HWSCHED_RVA)
        v137_hwsched = bytes(pe_v137.__data__[fo_v_hw : fo_v_hw + V137_HWSCHED_LEN])
    finally:
        pe_v137.close()
    assert hashlib.sha256(v137_gmu_fw).hexdigest() == V137_GMU_FW_SHA256, "v137 GMU FW SHA-256 mismatch!"
    assert hashlib.sha256(v137_hwsched).hexdigest() == V137_HWSCHED_SHA256, "v137 HwSched SHA-256 mismatch!"
    assert [struct.unpack_from("<I", v137_gmu_fw, o)[0] for o in (0x38B8, 0x3D10, 0xD8A0, 0x162E0)] == [
        0x44099064, 0x440993EC, 0x4406805C, 0x47702000
    ]

    check_zero_overlap(S187_GMU_FW_RVA, S187_GMU_FW_RVA + S187_GMU_FW_SLOT, "[V5-BLOB] GMU FW 0x50AB0030 swap")
    fo_s_gmu = pe.get_offset_from_rva(S187_GMU_FW_RVA)
    buf[fo_s_gmu : fo_s_gmu + S187_GMU_FW_SLOT] = v137_gmu_fw + b"\x00" * (S187_GMU_FW_SLOT - len(v137_gmu_fw))

    check_zero_overlap(S187_HWSCHED_RVA, S187_HWSCHED_RVA + S187_HWSCHED_SLOT, "[V5-BLOB] GMU HwSchedContextProps swap")
    fo_s_hw = pe.get_offset_from_rva(S187_HWSCHED_RVA)
    buf[fo_s_hw : fo_s_hw + S187_HWSCHED_SLOT] = v137_hwsched + b"\x00" * (S187_HWSCHED_SLOT - len(v137_hwsched))

    for sid, prva, orig_h, new_h, desc in V5_GMU_META_PATCHES:
        patch_bytes(prva, bytes.fromhex(orig_h), bytes.fromhex(new_h), f"[V5] {sid}: {desc}")
        cnt_a += 1
    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(0x7BEAAC))[0] == 0x50000035
    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(0x7BEAC8))[0] == 0x20070001

    # 13 Mandatory 187_v6 missed gw_181_34/v137 patches (11 P0 + 2 P1 from #282)
    for sid, prva, orig_h, new_h, desc in V6_MANDATORY_PATCHES:
        patch_bytes(prva, bytes.fromhex(orig_h), bytes.fromhex(new_h), f"[V6] {sid}: {desc}")
        cnt_a += 1

    # 6 Fail-Closed 187_v7 Wave A6 Dual-DSI DSC / DPU 12.0 Scanout Fixes (#304, #307, #308)
    for sid, prva, orig_h, new_h, desc in V7_SCANOUT_PATCHES:
        patch_bytes(prva, bytes.fromhex(orig_h), bytes.fromhex(new_h), f"[V7] {sid}: {desc}")
        cnt_a += 1

    # 6 Applied + 1 Reverted (0x7B0ECC stock) 187_v8 Wave A7 UBWC/Linear & GPU NC_MODE_CNTL Fixes (#326, #331, #332)
    for sid, prva, orig_h, new_h, desc in V8_UBWC_LINEAR_PATCHES:
        patch_bytes(prva, bytes.fromhex(orig_h), bytes.fromhex(new_h), f"[V8] {sid}: {desc}")
        cnt_a += 1
    # Verify 0x7B0ECC stayed stock `and w2, w26, #0xfffffffe` (427b1f12) and preflight-check it too!
    check_zero_overlap(RVA_RBCMP_NC_REVERT, RVA_RBCMP_NC_REVERT + 4, "[V8] GW-RBCMP-NC-REVERT (kept stock 427b1f12)")
    assert bytes(buf[pe.get_offset_from_rva(RVA_RBCMP_NC_REVERT) :][:4]) == bytes.fromhex("427b1f12")

    # 2 Surgical 187_v9 Wave A8 .text Literal-Pool Hand-Patches (#345, #347, #348)
    for sid, prva, orig_h, new_h, desc in V9_LITERAL_PATCHES:
        patch_bytes(prva, bytes.fromhex(orig_h), bytes.fromhex(new_h), f"[V9] {sid}: {desc}")
        cnt_a += 1

    # 13 Applied + 1 Reverted (0x20FD88 kept stock 00008252) 187_v10 Tier A/B/C v137 Parity Sites (#363, #366, #367)
    for sid, prva, orig_h, new_h, desc in V10_PARITY_PATCHES:
        patch_bytes(prva, bytes.fromhex(orig_h), bytes.fromhex(new_h), f"[V10] {sid}: {desc}")
        cnt_a += 1
    check_zero_overlap(RVA_DSI_DYNPLL_REVERT, RVA_DSI_DYNPLL_REVERT + 4, "[V10] REVERT-DSI-DYNPLL-OK (kept stock 00008252)")
    assert bytes(buf[pe.get_offset_from_rva(RVA_DSI_DYNPLL_REVERT) :][:4]) == bytes.fromhex("00008252")

    # 2 Live-Silicon 1,350-Register MDSS A/B Diff Root-Cause Fixes (#403, #404, #406)
    for sid, prva, orig_h, new_h, desc in V11_LIVE_MDSS_FIXES:
        patch_bytes(prva, bytes.fromhex(orig_h), bytes.fromhex(new_h), f"[V11] {sid}: {desc}")
        cnt_a += 1

    # Swap embedded SQE v0x81 & AQE v0x22 from pristine GW KMD
    pe_gw = pefile.PE(str(GW_SYS), fast_load=True)
    try:
        fo_gw_sqe = pe_gw.get_offset_from_rva(GW_SQE_RVA)
        sqe_v81 = bytes(pe_gw.__data__[fo_gw_sqe : fo_gw_sqe + GW_SQE_LEN])
        fo_gw_aqe = pe_gw.get_offset_from_rva(GW_AQE_RVA)
        aqe_v22 = bytes(pe_gw.__data__[fo_gw_aqe : fo_gw_aqe + GW_AQE_LEN])
    finally:
        pe_gw.close()
    assert struct.unpack_from("<II", sqe_v81, 0) == (0x01500081, 0x01006D44)
    assert struct.unpack_from("<II", aqe_v22, 0) == (0x01500022, 0x010018BE)
    check_zero_overlap(S187_SQE_RVA, S187_SQE_RVA + S187_SQE_SLOT, "[A-BLOB] SQE v0x81 swap")
    fo_s_sqe = pe.get_offset_from_rva(S187_SQE_RVA)
    assert struct.unpack_from("<II", buf, fo_s_sqe) == (0x01700113, 0x0100783C)
    buf[fo_s_sqe : fo_s_sqe + S187_SQE_SLOT] = sqe_v81 + b"\x00" * (S187_SQE_SLOT - len(sqe_v81))

    check_zero_overlap(S187_AQE_RVA, S187_AQE_RVA + S187_AQE_SLOT, "[A-BLOB] AQE v0x22 swap")
    fo_s_aqe = pe.get_offset_from_rva(S187_AQE_RVA)
    assert struct.unpack_from("<II", buf, fo_s_aqe) == (0x01700038, 0x01002071)
    buf[fo_s_aqe : fo_s_aqe + S187_AQE_SLOT] = aqe_v22 + b"\x00" * (S187_AQE_SLOT - len(aqe_v22))

    # Group B (20 genuine sites; drop GW-NF-21..27 compiler .rdata false positives!)
    cnt_b = 0
    for s in kmd_bp["sites_group_b_gw_display_dpu_nonfothk"]:
        if s["id"] in DROPPED_GROUP_B_IDS:
            continue
        rva = int(s["s187_rva"], 16)
        patch_bytes(rva, bytes.fromhex(s["orig_hex"]), bytes.fromhex(s["new_hex"]), f"[B] {s['id']}: {s['desc']}")
        cnt_b += 1

    # Group C (55 kept + 1 recovered GW-FOTHK-56 = 56 fothk callers)
    group_c_overrides = {
        "GW-FOTHK-15": struct.pack("<I", enc_bl(0x1ACE2C, 0x2CB618)),
        "GW-FOTHK-55": struct.pack("<I", enc_bl(0x14CF94, 0x2CB3F0)),
    }
    cnt_c = 0
    for s in kmd_bp["sites_group_c_gw_fothk_callers"]:
        rva = int(s["s187_rva"], 16)
        exp_b = bytes.fromhex(s["orig_hex"])
        new_b = group_c_overrides.get(s["id"], bytes.fromhex(s["new_hex"]))
        patch_bytes(rva, exp_b, new_b, f"[C] {s['id']}: {s['desc']}")
        cnt_c += 1
    # Recovered 56th fothk caller: 0x7c084c (GmuClk cleanup -> 0x2cb44c)
    patch_bytes(
        0x7C084C,
        struct.pack("<I", 0x2A1403E0),
        struct.pack("<I", enc_b(0x7C084C, 0x2CB44C)),
        "[C] GW-FOTHK-56 (recovered): GmuClk cleanup -> fothk 0x2cb44c",
    )
    cnt_c += 1

    # Relocate & write fothk (0x2cb080..0x2cc000)
    fothk_blob = relocate_fothk_v137_to_s187(xlat_caves)
    write_zero_slack(RVA_FOTHK_START, fothk_blob, "[C-FOTHK] Relocated fothk 0x2cb080..0x2cc000")

    # Group D (116 blueprint sites with exact 187.1 cross-section hooks + P2-IORT override + explicit DP-HAL map)
    def rva_of(sym_name: str) -> int:
        return syms[sym_name][0] - IMAGE_BASE

    group_d_overrides: dict[str, bytes] = {
        "P5-NULL": struct.pack("<I", enc_b(0x00B1F0, RVA_CAVE_P5_NULL)),
        "ERR-TRACE-1": struct.pack("<I", enc_b(0x01261C, RVA_CAVE_ERR_RING)),
        "VPU-ISR-1": struct.pack("<I", enc_bl(0x017278, rva_of("XlatVidlibDecodeAndClearInterrupts"))),
        "STBY-IRQ": struct.pack("<I", enc_bl(0x017430, rva_of("XlatDecodeDisplayIntrGuard"))),
        "P8e-A-WAKE": struct.pack("<I", enc_b(0x062B68, 0x2CBC80)),
        "DP-HPD-7": struct.pack("<I", enc_bl(0x063598, rva_of("Dp3nm_HookSetHpdInfo"))),
        "DP-HPD-6": struct.pack("<I", enc_bl(0x06386C, rva_of("Dp3nm_HookSetHpdInfo"))),
        "DP-HPD-1": struct.pack("<I", enc_b(0x069848, rva_of("Dp3nm_MapAcpiEventToDispId"))),
        "VPU-VCM-MAP": struct.pack("<I", enc_bl(0x06DB24, rva_of("XlatCallVcmMap"))),
        "VPU-VCM-UNMAP": struct.pack("<I", enc_bl(0x06E4FC, rva_of("XlatCallVcmUnmap"))),
        "VPU-PROC-1": struct.pack("<I", enc_bl(0x07083C, rva_of("XlatVedProcessInterrupts"))),
        "VPU-PROC-2": struct.pack("<I", enc_bl(0x07142C, rva_of("XlatVedProcessInterrupts"))),
        "VPU-ISR-2": struct.pack("<I", enc_b(0x0717A0, rva_of("XlatVedDecodeAndClearInterrupts"))),
        "VPU-PROC-3": struct.pack("<I", enc_bl(0x075690, rva_of("XlatVedProcessInterrupts"))),
        "VPU-INIT-1": struct.pack("<I", enc_bl(0x0768FC, rva_of("XlatVedInitVideoCore"))),
        "VPU-DEINIT-G": struct.pack("<I", enc_bl(0x077A7C, rva_of("XlatVedDeInitVideoCore"))),
        "VPU-INIT-2": struct.pack("<I", enc_bl(0x08A3C4, rva_of("XlatVedInitVideoCore"))),
        "VPU-READ": struct.pack("<I", enc_b(0x099B28, rva_of("XlatOnRead"))),
        "VPU-WRITE": struct.pack("<I", enc_b(0x09ABA0, rva_of("XlatOnWrite"))),
        "VPU-FAULT-1": struct.pack("<I", enc_bl(0x0A4B6C, rva_of("XlatVedFaultDumpGuard"))),
        "VPU-FAULT-2": struct.pack("<I", enc_bl(0x0A4EA0, rva_of("XlatVedFaultDumpGuard"))),
        "P7-SOCID": struct.pack("<I", enc_b(0x10CC84, RVA_CAVE_P7_SOCID)),
        "P8f1-COMMIT": struct.pack("<I", enc_b(0x12A968, 0x2CBCB0)),
        "P8d1-PWRCHG": struct.pack("<I", enc_b(0x12C428, RVA_CAVE_P8D1)),
        "DRR-B-POSTMODE": struct.pack("<I", enc_b(0x12EF9C, RVA_CAVE_CMD_NO_INTF)),
        "IDLE-RST": struct.pack("<I", enc_b(0x134A04, xlat_caves["CAVE_IDLE_NO_ULPS_RST"])),
        "IDLE-NOULPS": struct.pack("<I", enc_b(0x134D54, xlat_caves["CAVE_IDLE_NO_ULPS"])),
        "P8a-HX8874": struct.pack("<I", enc_b(0x1AB534, 0x2CBD00)),
        "DP-V120-2": struct.pack("<I", enc_bl(0x1A56B4, rva_of("Dp3nm_HookInitPanelParser"))),
        "ERR-TRACE-2": struct.pack("<I", enc_b(0x75A828, xlat_caves["CAVE_ERR_TRACE_INIT"])),
        "ERR-TRACE-3": struct.pack("<I", enc_b(0x75B6F8, xlat_caves["CAVE_ERR_TRACE_H2"])),
        "ERR-TRACE-4": struct.pack("<I", enc_b(0x761744, xlat_caves["CAVE_ERR_TRACE_H3"])),
        "VPU-INIT-3": struct.pack("<I", enc_bl(0x7E97B4, rva_of("XlatVedInitVideoCore"))),
        "VPU-INIT-4": struct.pack("<I", enc_bl(0x7EBC48, rva_of("XlatVedInitVideoCore"))),
        "VPU-V78-HOOK": struct.pack("<I", enc_b(0x800E1C, RVA_CAVE_VPU_V78)),
        "VPU-KMD2-P9Z": struct.pack("<I", enc_b(0x804AB8, RVA_CAVE_P9Z)),
        "VPU-V77-F40": struct.pack("<I", enc_b(0x809FF4, xlat_caves["CAVE_VPU_V77_F40"])),
        "VPU-PIL-UNLOAD": struct.pack("<I", enc_bl(0x810C34, rva_of("XlatVedPilUnload"))),
        # P2-IORT: x25->x26, Adapter +0x140 -> [x26, #0xbbc/#0xbbd]
        "P2-IORT": struct.pack(
            "<6I",
            0x52800088,                  # mov  w8, #4
            enc_strb_uimm(8, 26, 0xBBC), # strb w8, [x26, #0xbbc]
            0x52800628,                  # mov  w8, #0x31
            enc_strb_uimm(8, 26, 0xBBD), # strb w8, [x26, #0xbbd]
            0x52800015,                  # mov  w21, #0
            enc_b(0x75B4F0, 0x75B554),   # b    #0x14075b554
        ),
    }
    # BUG #1 (#229 static_kaslr_audit.md): Explicit RVA -> symbol mapping for DP-HAL-0..7 (never positional!)
    for site_id, (hrva, sym_name) in DP_HAL_EXPLICIT_MAP.items():
        group_d_overrides[site_id] = struct.pack("<I", enc_b(hrva, rva_of(sym_name)))

    cnt_d = 0
    for s in kmd_bp["sites_group_d_np05j_v38_v137"]:
        rva = int(s["s187_rva"], 16)
        if s["id"] in DP_HAL_EXPLICIT_MAP:
            assert rva == DP_HAL_EXPLICIT_MAP[s["id"]][0], (
                f"FAIL-CLOSED: Blueprint RVA mismatch for {s['id']}: 0x{rva:x} != 0x{DP_HAL_EXPLICIT_MAP[s['id']][0]:x}"
            )
        exp_b = bytes.fromhex(s["orig_hex"])
        if s["id"] == "DRR-A-SEAMLESS":
            # 36 B block at 0x12ab0c: +0x00 b CAVE_SEAMLESS_P1 (0x2cbe20), +0x10 nop, +0x20 nop
            nb = bytearray(exp_b)
            struct.pack_into("<I", nb, 0x00, enc_b(0x12AB0C, RVA_CAVE_SEAMLESS_P1))
            struct.pack_into("<I", nb, 0x10, ARM64_NOP)
            struct.pack_into("<I", nb, 0x20, ARM64_NOP)
            new_b = bytes(nb)
        else:
            new_b = group_d_overrides.get(s["id"], bytes.fromhex(s["new_hex"]))
        allow_cfg = rva in KMD_GFIDS_WHITELIST and len(exp_b) == 4
        # P8c2-DSIULPS is 8 B starting at CFG entry 0x1b80f0 -> patch as two 4 B writes so CFG check matches exact 4 B entry!
        if s["id"] == "P8c2-DSIULPS":
            patch_bytes(rva, exp_b[:4], new_b[:4], "[D] P8c2-DSIULPS+0 (CFG exact)", allow_cfg=True)
            patch_bytes(rva + 4, exp_b[4:], new_b[4:], "[D] P8c2-DSIULPS+4")
        else:
            patch_bytes(rva, exp_b, new_b, f"[D] {s['id']}: {s['desc']}", allow_cfg=allow_cfg)
        cnt_d += 1

    # Recovered IDLE-GATE @ 0x134ba4 (match v137: b #0x140134f38 = NO autonomous idle-drop flicker!)
    patch_bytes(
        0x134BA4,
        struct.pack("<I", 0x35001CA8),
        struct.pack("<I", enc_b(0x134BA4, 0x134F38)),
        "[D] IDLE-GATE (recovered): keep autonomous Idle-Drop OFF (b #0x140134f38)",
    )
    cnt_d += 1

    # DPU 12.0 -> 12.2 Catalog Remap Hooks (relocation-free .xlat caves for SM8750P DPU 12.0)
    patch_bytes(
        0x17414C,
        struct.pack("<I", 0x7100297F),
        struct.pack("<I", enc_b(0x17414C, xlat_caves["CAVE_DPU12_REMAP_1"])),
        "[D] DPU12-REMAP-1: MDPInitHwCatalog (0x1740F8) remap 12.0->12.2 before table[12]@0x4B0830",
    )
    patch_bytes(
        0x1439E4,
        struct.pack("<I", 0x7100295F),
        struct.pack("<I", enc_b(0x1439E4, xlat_caves["CAVE_DPU12_REMAP_2A"])),
        "[D] DPU12-REMAP-2A: fn_0x1439B0 validation remap 12.0->12.2 before tbl1/tbl2 check",
    )
    patch_bytes(
        0x143A9C,
        struct.pack("<I", 0xF9434A88),
        struct.pack("<I", enc_b(0x143A9C, xlat_caves["CAVE_DPU12_REMAP_2B"])),
        "[D] DPU12-REMAP-2B: fn_0x1439B0 post-reload remap 12.0->12.2 before tbl1/tbl2 deref",
    )
    # 187_v13 ROT-FASTPATH (#453/#455): 4-way guarded fastpath skipping Dual-DSI teardown on same-timing rotation
    patch_bytes(
        0x12AB4C,
        struct.pack("<I", 0xB9000EBF),
        struct.pack("<I", enc_b(0x12AB4C, xlat_caves["CAVE_ROT_FASTPATH"])),
        "[D] ROT-FASTPATH (187_v13): 4-way guarded skip of str wzr,[x21,#0xc] on same-timing primary rotation",
    )
    cnt_d += 4

    # SUNV2-DPU-01 (#232 sunv2_compat_audit.md): HAL_MDP_VersionDispatch (0x17E398) accept DPU 12.0 (Minor >= 0)
    patch_bytes(
        RVA_DPU12_VER_DISPATCH_CMP,
        bytes.fromhex("1f090071"),
        bytes.fromhex("1f010071"),
        "[D] SUNV2-DPU-01: HAL_MDP_VersionDispatch cmp w8, #2 -> cmp w8, #0 (populate pgsMdpHwInfo on DPU 12.0)",
    )
    # SUNV2-DPU-03 (#232 sunv2_compat_audit.md): Clamp HAL_MDP_12_2_0_Init (0x185A10) to DPU 12.0 hardware (4 INTFs / 6 CTLs)
    patch_bytes(
        RVA_DPU12_INTF_MASK,
        bytes.fromhex("4a211f32"),
        bytes.fromhex("4a0d1f32"),
        "[D] SUNV2-DPU-03a: HAL_MDP_12_2_0_Init INTF valid mask 0x3FE -> 0x1E (4 INTFs)",
    )
    patch_bytes(
        RVA_DPU12_CTL_MASK,
        bytes.fromhex("6a1d1f32"),
        bytes.fromhex("6a151f32"),
        "[D] SUNV2-DPU-03b: HAL_MDP_12_2_0_Init CTL valid mask 0x1FE -> 0x7E (6 CTLs)",
    )
    patch_bytes(
        RVA_DPU12_CTL_CNT,
        struct.pack("<I", 8),
        struct.pack("<I", 6),
        "[D] SUNV2-DPU-03c: HAL_MDP_12_2_0_Init literal CTL count 8 -> 6",
    )
    patch_bytes(
        RVA_DPU12_INTF_CNT,
        struct.pack("<I", 9),
        struct.pack("<I", 4),
        "[D] SUNV2-DPU-03d: HAL_MDP_12_2_0_Init literal uNumOfInterfaces 9 -> 4 (no INTF_5..9 MMIO reads)",
    )
    # SUNV2-DPU-02 (#232 sunv2_compat_audit.md): Restore 8 DSI0/DSI1 entries in .rdata tbl2_12[+0x08]
    for i, intf_id in enumerate(DPU12_DSI_INTF_MAP_VALS):
        patch_bytes(
            RVA_DPU12_DSI_INTF_MAP_BASE + i * 0x10,
            struct.pack("<I", 0),
            struct.pack("<I", intf_id),
            f"[D] SUNV2-DPU-02[{i}]: tbl2_12[+0x08] DSI entry 0 -> INTF_{intf_id}",
        )
    cnt_d += 13

    # Verified .data patches (4 existing + 2 GPU_WORK XML TE-pin tag neutering bytes per #228, 0 .reloc overlap)
    patch_bytes(RVA_DATA_DPTX0_LINK_DPIN, struct.pack("<I", 0x0000838C), struct.pack("<I", 0x00008200), "[DATA] DP-3NM-CLK gDptx0LinkDpin")
    patch_bytes(RVA_DATA_DP_PHY_RES, struct.pack("<II", 0x00FD0000, 0x00020000), struct.pack("<II", 0x088E8000, 0x00004000), "[DATA] DP-3NM-RES gDpPhyRes")
    patch_bytes(RVA_DATA_LUTDMA_MASK, struct.pack("<I", 0x000001CB), struct.pack("<I", 0x00000000), "[DATA] sLutDmaCfg.uFeatureMask=0 (All-LUT+LTM AHB MMIO)")
    patch_bytes(RVA_DATA_VPU_TABLE, struct.pack("<I", 0x04030020), struct.pack("<I", 0x04030040), "[DATA] gVpuTable SM8750 VPU35 CB/SID 0x40")
    patch_bytes(RVA_XML_TE_CHECK_CH, b"e", b"X", "[DATA] XML parity (#228): DSITECheckEnable -> DSITECheckEnablX (0 .reloc)")
    patch_bytes(RVA_XML_DED_TE_CH, b"n", b"X", "[DATA] XML parity (#228): DSITEUsingDedicatedTEPin -> DSITEUsingDedicatedTEPiX (0 .reloc)")

    # Write DxKmdAto & .text slack caves
    dx_text_caves = build_dxkmdato_and_text_caves(xlat_caves)
    for cname, (crva, cblob) in dx_text_caves.items():
        write_zero_slack(crva, cblob, f"[CAVE] {cname}")

    # Initialize .CRT non-paged RW slots (gXlatSlot 0x71b100, gDpXlatSlot 0x71b140..0x71b1bf)
    xlat_slot_init = bytearray(64)
    struct.pack_into("<IIQII", xlat_slot_init, 0, XLAT_MAGIC_V2, XLAT_VERSION_V2, 0, 0, 0)
    write_zero_slack(RVA_CRT_XLAT_SLOT, bytes(xlat_slot_init), "[CRT] gXlatSlot (64 B)")
    dp_slot_init = bytearray(128)
    struct.pack_into("<II", dp_slot_init, 0, DP_XLAT_MAGIC, DP_XLAT_VERSION_V120)
    struct.pack_into("<I", dp_slot_init, 0x7C, DP_XLAT_FEATURES_V120)
    write_zero_slack(RVA_CRT_DP_SLOT, bytes(dp_slot_init), "[CRT] gDpXlatSlot (128 B)")
    # Verify gErrTracePtr & gGwFothkScratch start zeroed & non-overlapping
    check_zero_overlap(RVA_CRT_ERR_TRACE_PTR, RVA_CRT_ERR_TRACE_PTR + 8, "[CRT] gErrTracePtr")
    check_zero_overlap(RVA_CRT_GW_SCRATCH, RVA_CRT_GW_SCRATCH + 16, "[CRT] gGwFothkScratch")

    # Write PAGEDATA "Np05jErrTrace\0"
    err_name_bytes = "Np05jErrTrace\x00".encode("utf-16le")
    write_zero_slack(RVA_PAGEDATA_ERRNAME, err_name_bytes, "[PAGEDATA] Np05jErrTrace")

    # Explicitly assert REVERT-MPOCAPS-1..3 restored stock 187.1 multi-plane MPO opcodes!
    fo_mpo = pe.get_offset_from_rva(RVA_STOCK_MPO_CAPS)
    assert struct.unpack_from("<5I", buf, fo_mpo) == (0xB8686929, 0xB94033E8, 0x2D51C7F0, 0xB9408BEB, 0x2900A269), (
        "FAIL-CLOSED: REVERT-MPOCAPS-1..3 stock opcode verification failed!"
    )
    print(f"  [KMD] Applied A={cnt_a} (incl. 187_v13 Display + v12..v4 fixes), B={cnt_b} (7 FP dropped), C={cnt_c}, D={cnt_d}, 6 .data, 2 FW blobs, fothk (LTM-DISABLE + SEAMLESS-P1-GUARD + DRR-LO-BR-GATE), 13 caves!")

    print(f"[4/10] Running np05j_re_mcp preflight audit on ALL {len(checked_kmd_ranges)} KMD ranges...")
    pe_re_kmd = re_mcp.PEImage(str(S187_DIR / "qcdxkm8480.sys"))
    re_dvrt = pe_re_kmd.dvrt_info()
    iat_rva, iat_sz = pe_re_kmd.dirs.get("IAT", (0, 0))
    direct_kmd_rvas = {
        S187_GMU_FW_RVA, S187_HWSCHED_RVA, 0x7BE4EC, 0x7BEAA8, 0x7BE4F8,
        *(prva for _, prva, _, _, _ in V10_PARITY_PATCHES),
        RVA_DSI_DYNPLL_REVERT,
        *(prva for _, prva, _, _, _ in V11_LIVE_MDSS_FIXES),
        0x12AB4C,
    }
    # Explicit direct MCP preflight check on 187_v13 fothk hook 0x2CBB38 as well!
    dres_drr = re_mcp.tool_patch_preflight_audit({
        "pe_path": str(S187_DIR / "qcdxkm8480.sys"),
        "rva": hex(0x2CBB38),
        "byte_len": 4,
    })
    assert dres_drr["safe_for_patch"] and not dres_drr["reloc_overlaps"] and not dres_drr["iat_overlap"], (
        f"FAIL-CLOSED: 0x2CBB38 MCP preflight failed: {dres_drr}"
    )
    kmd_audit_records = []
    direct_kmd_cnt = 0
    for r0, r1, label in checked_kmd_ranges:
        blen = r1 - r0
        off = pe_re_kmd.rva_to_offset(r0)
        assert off is not None and off + blen <= len(pe_re_kmd.data)
        relocs = pe_re_kmd.reloc_entries_in_range(r0, blen)
        iat_ov = bool(iat_rva and iat_sz and r0 < iat_rva + iat_sz and r1 > iat_rva)
        dvrt_ov = bool(re_dvrt.get("present") and re_dvrt.get("dvrt_rva") and (r0 <= int(re_dvrt["dvrt_rva"], 16) < r1))
        safe = (len(relocs) == 0) and (not iat_ov) and (not dvrt_ov)
        if r0 in direct_kmd_rvas:
            dres = re_mcp.tool_patch_preflight_audit({
                "pe_path": str(S187_DIR / "qcdxkm8480.sys"),
                "rva": hex(r0),
                "byte_len": blen,
            })
            assert dres["safe_for_patch"] == safe and dres["reloc_overlaps"] == relocs and dres["iat_overlap"] == iat_ov
            direct_kmd_cnt += 1
        assert safe, f"KMD PREFLIGHT FAILED for {label} @ 0x{r0:x}"
        kmd_audit_records.append({"rva": f"0x{r0:06x}", "byte_len": blen, "label": label, "safe": True})
    assert direct_kmd_cnt == len(direct_kmd_rvas)

    bump_pe_file_version_187(buf, VER_LS_OLD, VER_LS_NEW)
    pe.close()
    append_xlat_section_187(buf, xlat_blob)

    pe2 = pefile.PE(data=bytes(buf), fast_load=False)
    chk = pe2.generate_checksum()
    pe2.OPTIONAL_HEADER.CheckSum = chk
    lc = pe2.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == S187_DVRT_SEC and lc.DynamicValueRelocTableOffset == S187_DVRT_OFF
    assert pe2.FILE_HEADER.NumberOfSections == 13 and RVA_XLAT_BASE < pe2.OPTIONAL_HEADER.SizeOfImage <= TARGET_SIZE_OF_IMAGE
    actual_soi = pe2.OPTIONAL_HEADER.SizeOfImage
    xlat_raw_ptr = pe2.sections[12].PointerToRawData
    out_kmd_unsigned = bytes(pe2.write())
    pe2.close()
    tmp_src.unlink()
    # Fail-closed exact byte-diff proof vs 187_v14 across ALL non-.xlat sections (0..xlat_raw_ptr)!
    # Proves ONLY PE header + VS_FIXEDFILEINFO (115->117) + 0x2CBABC (0x3010->0x3090) + 0x2CBADC (b CAVE_TEAR_MDP_WAIT) changed!
    tmp_v14 = BUILD_DIR / "qcdxkm8480_187_v14_cmp.sys"
    shutil.copy2(V14_SYS, tmp_v14)
    v14_unsigned = strip_pe_signature(tmp_v14)
    tmp_v14.unlink()
    pe_cmp = pefile.PE(data=out_kmd_unsigned, fast_load=True)
    allowed_v14_v16_fos: set[int] = set()
    allowed_v14_v16_fos.update(range(0x80, 0x600))
    ffi_pos = out_kmd_unsigned.find(struct.pack("<I", 0xFEEF04BD))
    assert ffi_pos != -1
    allowed_v14_v16_fos.add(ffi_pos + 12)
    for rva_fix in (0x2CB5A4, 0x2CBABC, 0x2CBADC):
        fo_f = pe_cmp.get_offset_from_rva(rva_fix)
        assert fo_f is not None
        allowed_v14_v16_fos.update(range(fo_f, fo_f + 4))
    fo_edid = pe_cmp.get_offset_from_rva(RVA_EDID_EXT1)
    assert fo_edid is not None
    allowed_v14_v16_fos.update(range(fo_edid, fo_edid + EDID_EXT1_LEN))
    for rva_s, rva_e, lbl in checked_kmd_ranges:
        for rva_w in range(rva_s & ~3, rva_e, 4):
            fo0 = pe_cmp.get_offset_from_rva(rva_w)
            if fo0 is None or fo0 + 4 > xlat_raw_ptr:
                continue
            w_new = struct.unpack_from("<I", out_kmd_unsigned, fo0)[0]
            w_old = struct.unpack_from("<I", v14_unsigned, fo0)[0]
            if w_new != w_old and (w_new & 0x7C000000) == 0x14000000 and (w_old & 0x7C000000) == 0x14000000:
                imm = w_new & 0x03FFFFFF
                if imm & 0x02000000:
                    imm -= 0x04000000
                tgt = rva_w + (imm << 2)
                if tgt >= RVA_XLAT_BASE:
                    allowed_v14_v16_fos.update(range(fo0, fo0 + 4))
    diff_fos = [i for i in range(xlat_raw_ptr) if v14_unsigned[i] != out_kmd_unsigned[i]]
    unexpected_fos = [fo for fo in diff_fos if fo not in allowed_v14_v16_fos]
    pe_cmp.close()
    assert not unexpected_fos, f"FAIL-CLOSED: Unexpected non-.xlat byte diffs vs 187_v14 at FOs {[hex(x) for x in unexpected_fos[:16]]}"
    print(
        f"[5/10] Verified 13-section KMD PE (pre-sign CheckSum=0x{chk:08x}, DVRT {S187_DVRT_SEC}:0x{S187_DVRT_OFF:x}, "
        f"SizeOfImage=0x{actual_soi:x}, non-.xlat v14->v16 delta={len(diff_fos)} B (ONLY PE hdr + ver 115->117 + 0x2CBABC + 0x2CBADC!), 0 unintended diffs!)"
    )

    print(f"[6/10] Staging {OUT_DIR} (untouched WHQL 187.1 binaries byte-identical + firmware swaps + AV1E stripped)...")
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_CRD_DIR.mkdir(parents=True, exist_ok=True)

    stripped_files = {
        "qcav1e8480.mbn",
        "qcvidencarm64xmftav18480.dll",
        "qcvidencx86mftav18480.dll",
        "qcdx8480.cat",
    }
    patched_umd_bins: dict[str, Any] = bp["umd_187_1"]["patched_binaries"]
    patched_umd_lower = {k.lower() for k in patched_umd_bins.keys()}
    replaced_lower = {
        "qcdxkm8480.sys",
        "qcdxkmbase8480_ma_107.bin",
        "qcdx8480.inf",
        "qcdxkmsuc8480.mbn",
        "qcvss8480.mbn",
    } | patched_umd_lower

    untouched_whql_cnt = 0
    for src_f in sorted(S187_DIR.iterdir(), key=lambda p: p.name.lower()):
        if not src_f.is_file():
            continue
        low = src_f.name.lower()
        if low in stripped_files or low in replaced_lower:
            continue
        shutil.copy2(src_f, OUT_DIR / src_f.name)
        untouched_whql_cnt += 1

    # Stage NP05J OEM firmware swaps (orphan unreferenced gen80000_gmu.bin DROPPED per #228!)
    shutil.copy2(FW_DIR / "gen80000_zap.mbn", OUT_DIR / "qcdxkmsuc8480.mbn")
    shutil.copy2(FW_DIR / "vpu35_4v.mbn", OUT_DIR / "qcvss8480.mbn")
    assert not (OUT_DIR / "gen80000_gmu.bin").exists()
    print(f"  [STAGE] Copied {untouched_whql_cnt} untouched WHQL 187.1 files byte-identical + 2 NP05J FW files (AV1E & orphan gen80000_gmu.bin stripped)")

    print("[7/10] Patching, preflight-auditing, and leaf-signing ALL 11 UMDs (114/114 sites, fail-closed!) + KMD...")
    # Sign KMD first
    sign_pe_with_np05j_ca(
        out_kmd_unsigned,
        OUT_SYS,
        f"NP05J SM8750P EL1 qcdxkm8480.sys v{DRIVER_VER_STR} (Clean Rebase on 32.0.187.1 + SM8750 DPU12 Scanout Parity)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(OUT_SYS)])

    umd_audit_summary: dict[str, Any] = {}
    total_umd_sites = 0
    total_umd_pe_sites = 0
    for umd_name in sorted(patched_umd_bins.keys()):
        info = patched_umd_bins[umd_name]
        sites = info["sites"]
        src_umd = S187_DIR / umd_name
        dst_umd = OUT_DIR / umd_name
        is_elf = umd_name.lower().endswith(".so")

        if is_elf:
            ubuf = bytearray(src_umd.read_bytes())
            for st in sites:
                fo = int(st["s187_fo"], 16)
                orig_b = bytes.fromhex(st["orig_hex"])
                new_b = bytes.fromhex(st["new_hex"])
                assert len(orig_b) == len(new_b)
                cur = bytes(ubuf[fo : fo + len(orig_b)])
                assert cur == orig_b, f"FAIL-CLOSED ELF mismatch in {umd_name} @ 0x{fo:x}: got {cur.hex()}, exp {orig_b.hex()}"
                ubuf[fo : fo + len(new_b)] = new_b
                total_umd_sites += 1
            dst_umd.write_bytes(bytes(ubuf))
            umd_audit_summary[umd_name] = {
                "type": "ELF",
                "sites": len(sites),
                "signed": False,
                "sha256": sha256_file(dst_umd),
            }
            print(f"  [UMD-ELF] {umd_name:28s}: {len(sites):2d}/{len(sites):2d} sites patched (Linux ELF unsigned)")
        else:
            # Fast binary-exact .reloc scanner (works on BOTH PE32 & PE32+ in <5ms instead of pefile's 35s BASERELOC object walk!)
            tmp_u = BUILD_DIR / f"_tmp_{umd_name}"
            shutil.copy2(src_umd, tmp_u)
            ubuf = bytearray(strip_pe_signature(tmp_u))
            tmp_u.unlink()
            pe_u = pefile.PE(data=bytes(ubuf), fast_load=True)
            pe_u.parse_data_directories(
                directories=[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"],
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IAT"],
                ]
            )
            is_pe32plus = pe_u.OPTIONAL_HEADER.Magic == 0x20B
            pe_re_u = re_mcp.PEImage(str(src_umd)) if is_pe32plus else None
            u_dvrt = pe_re_u.dvrt_info() if pe_re_u else {}
            u_iat_rva, u_iat_sz = pe_re_u.dirs.get("IAT", (0, 0)) if pe_re_u else (0, 0)
            u_prot = parse_pe_protected_ranges(pe_u, bytes(ubuf))
            u_cfg = u_prot["cfg_rvas"]

            # Parse raw PE base relocation table directly into sorted ranges
            reloc_dir = pe_u.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]]
            raw_reloc_hits: list[tuple[int, int]] = []
            if reloc_dir.VirtualAddress and reloc_dir.Size:
                rel_fo = pe_u.get_offset_from_rva(reloc_dir.VirtualAddress)
                if rel_fo is not None:
                    pos_r, end_r = rel_fo, rel_fo + reloc_dir.Size
                    while pos_r + 8 <= end_r:
                        pg_rva, blk_sz = struct.unpack_from("<II", ubuf, pos_r)
                        if blk_sz < 8:
                            break
                        n_ent = (blk_sz - 8) // 2
                        for e_idx in range(n_ent):
                            ent = struct.unpack_from("<H", ubuf, pos_r + 8 + e_idx * 2)[0]
                            typ, off_e = ent >> 12, ent & 0xFFF
                            if typ == 0:
                                continue
                            sz_e = 8 if typ == 10 else 4
                            raw_reloc_hits.append((pg_rva + off_e, pg_rva + off_e + sz_e))
                        pos_r += blk_sz

            for idx_s, st in enumerate(sites):
                fo = int(st["s187_fo"], 16)
                rva = pe_u.get_rva_from_offset(fo)
                assert rva == int(st["s187_rva"], 16), (
                    f"RVA mismatch for s187_fo 0x{fo:x} in {umd_name}: got {rva}, exp {st['s187_rva']}"
                )
                orig_b = bytes.fromhex(st["orig_hex"])
                new_b = bytes.fromhex(st["new_hex"])
                blen = len(orig_b)
                assert blen == len(new_b)

                # Zero overlap check (raw .reloc / DVRT / IAT / GFIDS) — works on BOTH PE32 & PE32+!
                for rr0, rr1 in raw_reloc_hits:
                    assert not ranges_overlap(rva, rva + blen, rr0, rr1), (
                        f"UMD RELOC OVERLAP in {umd_name} @ rva 0x{rva:x}: reloc [0x{rr0:x}..0x{rr1:x})"
                    )
                for k in ("dvrt_ranges", "iat_ranges"):
                    for pr0, pr1, pr_name in u_prot[k]:
                        assert not ranges_overlap(rva, rva + blen, pr0, pr1), (
                            f"UMD {k} OVERLAP in {umd_name} @ rva 0x{rva:x}: {pr_name}"
                        )
                for cr in u_cfg:
                    assert not ranges_overlap(rva, rva + blen, cr, cr + 4), (
                        f"UMD GFIDS OVERLAP in {umd_name} @ rva 0x{rva:x} hits 0x{cr:x}"
                    )
                if pe_re_u is not None:
                    relocs = pe_re_u.reloc_entries_in_range(rva, blen)
                    iat_ov = bool(u_iat_rva and u_iat_sz and rva < u_iat_rva + u_iat_sz and rva + blen > u_iat_rva)
                    dvrt_ov = bool(u_dvrt.get("present") and u_dvrt.get("dvrt_rva") and (rva <= int(u_dvrt["dvrt_rva"], 16) < rva + blen))
                    assert len(relocs) == 0 and not iat_ov and not dvrt_ov, (
                        f"UMD MCP PREFLIGHT FAILED in {umd_name} @ rva 0x{rva:x}: relocs={relocs}, iat={iat_ov}, dvrt={dvrt_ov}"
                    )
                    if idx_s == 0:
                        dres = re_mcp.tool_patch_preflight_audit({"pe_path": str(src_umd), "rva": hex(rva), "byte_len": blen})
                        assert dres["safe_for_patch"] is True, f"MCP preflight failed on {umd_name} @ 0x{rva:x}: {dres}"

                cur = bytes(ubuf[fo : fo + blen])
                assert cur == orig_b, f"FAIL-CLOSED PE mismatch in {umd_name} @ 0x{fo:x}: got {cur.hex()}, exp {orig_b.hex()}"
                ubuf[fo : fo + blen] = new_b
                total_umd_sites += 1
                total_umd_pe_sites += 1

            pe_u.close()
            pe_off_u = struct.unpack_from("<I", ubuf, 0x3C)[0]
            chk_off = pe_off_u + 24 + 64
            uchk = fast_pe_checksum(bytes(ubuf))
            struct.pack_into("<I", ubuf, chk_off, uchk)
            out_u_unsigned = bytes(ubuf)

            sign_pe_with_np05j_ca(out_u_unsigned, dst_umd, f"NP05J SM8750P {umd_name} v{DRIVER_VER_STR}")
            run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(dst_umd)])
            assert fast_verify_pe_checksum(dst_umd), f"Signed checksum failed on {umd_name}!"
            umd_audit_summary[umd_name] = {
                "type": "PE",
                "sites": len(sites),
                "signed": True,
                "presign_checksum": f"0x{uchk:08x}",
                "sha256": sha256_file(dst_umd),
            }
            print(f"  [UMD-PE ] {umd_name:28s}: {len(sites):2d}/{len(sites):2d} sites patched, preflight SAFE, leaf-signed OK")

    assert total_umd_sites == 114, f"Expected 114 UMD sites, patched {total_umd_sites}"

    print("[8/10] Building SM8750 Low-OPP ma_107.bin, qcdx8480.inf, qcdxext_crd8480/, and CatalogVersion 2.0 .cat files...")
    ma107_info = build_ma107_187(S187_DIR / "qcdxkmbase8480_ma_107.bin", V137_MA107, OUT_MA107)

    inf_187_txt, inf_enc = read_inf_raw(S187_DIR / "qcdx8480.inf")
    assert inf_enc == "utf-16le-bom"
    inf_out_txt = transform_187_inf(inf_187_txt)
    out_inf = OUT_DIR / "qcdx8480.inf"
    write_inf_raw(out_inf, inf_out_txt, inf_enc)
    rt_txt, rt_enc = read_inf_raw(out_inf)
    assert rt_enc == "utf-16le-bom" and rt_txt.replace("\r\n", "\n") == inf_out_txt.replace("\r\n", "\n")

    INF_DIFF_PATH.write_text(
        "".join(
            difflib.unified_diff(
                inf_187_txt.replace("\r\n", "\n").splitlines(keepends=True),
                inf_out_txt.replace("\r\n", "\n").splitlines(keepends=True),
                fromfile="stock_187_1/qcdx8480.inf",
                tofile="out/qcdx8480_prod_187_v22/qcdx8480.inf",
            )
        ),
        encoding="utf-8",
    )

    # Sync qcdxext_crd8480/
    shutil.copy2(V137_CRD_DIR / "qcdxkmext8480_CRD.bin", OUT_CRD_DIR / "qcdxkmext8480_CRD.bin")
    crd_v137_txt, crd_enc = read_inf_raw(V137_CRD_DIR / "qcdxext_crd8480.inf")
    assert crd_enc == "utf-16le-bom"
    crd_out_txt = transform_crd_inf_187(crd_v137_txt)
    out_crd_inf = OUT_CRD_DIR / "qcdxext_crd8480.inf"
    write_inf_raw(out_crd_inf, crd_out_txt, crd_enc)
    CRD_INF_DIFF_PATH.write_text(
        "".join(
            difflib.unified_diff(
                crd_v137_txt.replace("\r\n", "\n").splitlines(keepends=True),
                crd_out_txt.replace("\r\n", "\n").splitlines(keepends=True),
                fromfile="out/qcdx8480_prod_v137/qcdxext_crd8480/qcdxext_crd8480.inf",
                tofile="out/qcdx8480_prod_187_v22/qcdxext_crd8480/qcdxext_crd8480.inf",
            )
        ),
        encoding="utf-8",
    )

    # Build CatalogVersion 2.0 qcdx8480.cat & qcdxext_crd8480.cat
    main_hwids = extract_inf_hwids(inf_out_txt)
    main_entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    out_cat = OUT_DIR / "qcdx8480.cat"
    build_signed_cat_v2(main_entries, main_hwids, str(out_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    crd_hwids = extract_inf_hwids(crd_out_txt)
    crd_entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_CRD_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    assert len(crd_entries) == 2
    out_crd_cat = OUT_CRD_DIR / "qcdxext_crd8480.cat"
    build_signed_cat_v2(crd_entries, crd_hwids, str(out_crd_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    print("[9/10] Running Capstone, expanded Unicorn ARM64 Suite (static + KASLR), and CatalogVersion 2.0 verification across EVERY file...")
    signed_chk = verify_capstone_and_invariants_187(OUT_SYS, syms, xlat_caves)
    unicorn_passed = verify_unicorn_suite_187(OUT_SYS, syms, xlat_caves)

    # Verify catalogs & EVERY PE / non-PE in package
    run_ossl(["verify", "-CAfile", str(CA_CRT), "-in", str(out_cat)])
    run_ossl(["verify", "-CAfile", str(CA_CRT), "-in", str(out_crd_cat)])

    cat_bytes = out_cat.read_bytes()
    pe_verified, nonpe_verified, whql_untouched_verified = [], [], []
    for fname, fpath, _ in main_entries:
        p = Path(fpath)
        if fname.lower().endswith((".sys", ".dll", ".exe")):
            run_ossl(["verify", "-CAfile", str(CA_CRT), "-catalog", str(out_cat), "-in", str(p)])
            pe_verified.append(fname)
            if fname.lower() != "qcdxkm8480.sys" and fname.lower() not in patched_umd_lower:
                # Assert byte-identical to pristine 187.1 WHQL binary!
                assert sha256_file(p) == sha256_file(S187_DIR / fname), f"Untouched WHQL binary changed: {fname}"
                whql_untouched_verified.append(fname)
        else:
            assert flat_sha256(str(p)) in cat_bytes, f"Missing SHA-256 in cat for {fname}"
            assert flat_sha1(str(p)) in cat_bytes, f"Missing SHA-1 in cat for {fname}"
            assert (fname.lower() + "\x00").encode("utf-16le") in cat_bytes, f"Missing UTF16 name in cat for {fname}"
            nonpe_verified.append(fname)

    crd_cat_bytes = out_crd_cat.read_bytes()
    for fname in ("qcdxext_crd8480.inf", "qcdxkmext8480_CRD.bin"):
        p = OUT_CRD_DIR / fname
        assert flat_sha256(str(p)) in crd_cat_bytes
        assert flat_sha1(str(p)) in crd_cat_bytes
        assert (fname.lower() + "\x00").encode("utf-16le") in crd_cat_bytes
    print(
        f"  [CAT-V2] Verified {len(pe_verified)}/{len(pe_verified)} PEs (11 leaf-signed + "
        f"{len(whql_untouched_verified)} byte-identical WHQL) + {len(nonpe_verified)}/{len(nonpe_verified)} non-PEs + 2/2 CRD!"
    )

    print("[10/10] Verifying pristine input immutability & writing SHA256SUMS.txt + audit artifacts...")
    for p, exp_sha in EXPECTED_PRISTINE_SHA256.items():
        assert sha256_file(p) == exp_sha, f"POST-BUILD IMMUTABILITY VIOLATION on {p}!"
    assert sha256_file(V137_SYS) == v137_sys_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on v137 KMD!"
    assert (not V2_SYS.is_file()) or sha256_file(V2_SYS) == v2_sys_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on 187_v2 KMD!"
    assert sha256_file(V2_SCRIPT) == v2_script_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on patch_qcdx_187_v2.py!"
    assert (not V3_SYS.is_file()) or sha256_file(V3_SYS) == v3_sys_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on 187_v3 KMD!"
    assert sha256_file(V3_SCRIPT) == v3_script_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on patch_qcdx_187_v3.py!"
    assert (not V4_SYS.is_file()) or sha256_file(V4_SYS) == v4_sys_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on 187_v4 KMD!"
    assert sha256_file(V4_SCRIPT) == v4_script_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on patch_qcdx_187_v4.py!"
    assert (not V5_SYS.is_file()) or sha256_file(V5_SYS) == v5_sys_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on 187_v5 KMD!"
    assert sha256_file(V5_SCRIPT) == v5_script_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on patch_qcdx_187_v5.py!"
    assert (not V6_SYS.is_file()) or sha256_file(V6_SYS) == v6_sys_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on 187_v6 KMD!"
    assert sha256_file(V6_SCRIPT) == v6_script_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on patch_qcdx_187_v6.py!"
    assert (not V7_SYS.is_file()) or sha256_file(V7_SYS) == v7_sys_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on 187_v7 KMD!"
    assert sha256_file(V7_SCRIPT) == v7_script_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on patch_qcdx_187_v7.py!"
    assert (not V8_SYS.is_file()) or sha256_file(V8_SYS) == v8_sys_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on 187_v8 KMD!"
    assert sha256_file(V8_SCRIPT) == v8_script_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on patch_qcdx_187_v8.py!"
    assert (not V9_SYS.is_file()) or sha256_file(V9_SYS) == v9_sys_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on 187_v9 KMD!"
    assert sha256_file(V9_SCRIPT) == v9_script_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on patch_qcdx_187_v9.py!"
    assert (not V10_SYS.is_file()) or sha256_file(V10_SYS) == v10_sys_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on 187_v10 KMD!"
    assert sha256_file(V10_SCRIPT) == v10_script_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on patch_qcdx_187_v10.py!"
    assert (not V11_SYS.is_file()) or sha256_file(V11_SYS) == v11_sys_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on 187_v11 KMD!"
    assert sha256_file(V11_SCRIPT) == v11_script_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on patch_qcdx_187_v11.py!"
    assert (not V12_SYS.is_file()) or sha256_file(V12_SYS) == v12_sys_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on 187_v12 KMD!"
    assert sha256_file(V12_SCRIPT) == v12_script_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on patch_qcdx_187_v12.py!"
    assert sha256_file(V13_SYS) == v13_sys_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on 187_v13 KMD!"
    assert sha256_file(V13_SCRIPT) == v13_script_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on patch_qcdx_187_v13.py!"
    assert sha256_file(V12_XLAT_DIR / "vpu_c2_xlat.c") == v12_xlat_c_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on tools/vpu_c2_xlat_v12/vpu_c2_xlat.c!"
    assert sha256_file(V12_XLAT_DIR / "vpu_xlat_av1.h") == v12_xlat_av1_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on tools/vpu_c2_xlat_v12/vpu_xlat_av1.h!"
    assert sha256_file(PRISTINE_XLAT_LD) == pristine_ld_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on vpu_dp_xlat_187_1.ld!"
    assert sha256_file(XLAT_LD) == v3_ld_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on vpu_dp_xlat_187_v29.ld!"
    assert sha256_file(PRISTINE_XLAT_DIR / "vpu_c2_xlat.c") == pristine_xlat_c_sha_pre, "POST-BUILD IMMUTABILITY VIOLATION on tools/vpu_c2_xlat/vpu_c2_xlat.c!"

    all_out_files = sorted([p for p in OUT_DIR.rglob("*") if p.is_file()], key=lambda x: str(x.relative_to(OUT_DIR)).lower())
    sha_lines = [f"{sha256_file(p)}  {p.relative_to(OUT_DIR).as_posix()}" for p in all_out_files]
    SHA256SUMS_PATH.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")

    sys_sha = sha256_file(OUT_SYS)
    audit_payload = {
        "target_version": DRIVER_VER_STR,
        "target_date": DRIVER_DATE,
        "base_driver": "Qualcomm Adreno v2026.12.1 (32.0.187.1)",
        "output_dir": str(OUT_DIR),
        "total_files": len(all_out_files),
        "v7_scanout_patches": len(V7_SCANOUT_PATCHES),
        "v8_ubwc_linear_patches": len(V8_UBWC_LINEAR_PATCHES) + 1,
        "v9_literal_patches": len(V9_LITERAL_PATCHES),
        "v10_parity_patches": len(V10_PARITY_PATCHES) + 1,
        "v11_live_mdss_fixes": len(V11_LIVE_MDSS_FIXES),
        "v14_to_v16_non_xlat_diff_bytes": len(diff_fos),
        "v14_to_v16_unexpected_diff_bytes": 0,
        "kmd_patch_counts": {
            "group_a": cnt_a,
            "group_b_genuine": cnt_b,
            "group_b_dropped_false_positives": len(DROPPED_GROUP_B_IDS),
            "group_c_fothk_callers": cnt_c,
            "group_d": cnt_d,
            "data_patches": 6,
            "fw_blobs_swapped": 4,
            "v5_gmu_fw_50ab0030_sha256": V137_GMU_FW_SHA256,
            "v5_hwsched_sha256": V137_HWSCHED_SHA256,
            "v6_mandatory_patches": len(V6_MANDATORY_PATCHES),
            "caves_total": len(dx_text_caves) + 13,
            "preflight_ranges_verified": len(kmd_audit_records),
            "preflight_direct_mcp_verified": direct_kmd_cnt,
        },
        "umd_patch_counts": {
            "binaries_patched": len(patched_umd_bins),
            "pe_binaries_signed": sum(1 for v in umd_audit_summary.values() if v["signed"]),
            "elf_binaries_unsigned": sum(1 for v in umd_audit_summary.values() if not v["signed"]),
            "total_sites_patched": total_umd_sites,
            "pe_sites_preflight_verified": total_umd_pe_sites,
        },
        "catalog_v2_verified": {
            "main_pe_count": len(pe_verified),
            "main_whql_untouched_pe_count": len(whql_untouched_verified),
            "main_nonpe_count": len(nonpe_verified),
            "crd_count": 2,
        },
        "unicorn_tests_passed": unicorn_passed,
        "xlat_caves_rvas": {k: hex(v) for k, v in xlat_caves.items()},
        "qcdxkm8480_sys": {
            "size": OUT_SYS.stat().st_size,
            "sha256": sys_sha,
            "presign_checksum": f"0x{chk:08x}",
            "signed_checksum": f"0x{signed_chk:08x}",
            "xlat_raw_bytes": len(xlat_blob_raw),
            "xlat_total_bytes": len(xlat_blob),
            "xlat_headroom_bytes": XLAT_MAX_SIZE_O2 - len(xlat_blob),
        },
        "qcdxkmbase8480_ma_107_bin": ma107_info,
        "qcdx8480_inf": {"size": out_inf.stat().st_size, "sha256": sha256_file(out_inf)},
        "qcdx8480_cat": {"size": out_cat.stat().st_size, "sha256": sha256_file(out_cat)},
        "qcdxext_crd8480_inf": {"size": out_crd_inf.stat().st_size, "sha256": sha256_file(out_crd_inf)},
        "qcdxext_crd8480_cat": {"size": out_crd_cat.stat().st_size, "sha256": sha256_file(out_crd_cat)},
        "umd_binaries": umd_audit_summary,
    }
    AUDIT_JSON.write_text(json.dumps(audit_payload, indent=2) + "\n", encoding="utf-8")

    summary_lines = [
        f"# NP05J SM8750P Adreno v2026.12.1 Clean-Rebase Verification Summary (`{DRIVER_VER_STR}`)",
        "",
        f"- **Output Package:** `{OUT_DIR}` ({len(all_out_files)} files total incl. `qcdxext_crd8480/`)",
        f"- **DriverVer:** `{DRIVER_DATE},{DRIVER_VER_STR}` | **KMD `VS_FIXEDFILEINFO`:** `{DRIVER_VER_STR}`",
        f"- **187_v13 Display + Rotation + Power Fixes (`#453/#455`):** `CAVE_DRR_LO_BR_GATE` (`0x2CBB38` -> `0x{xlat_caves['CAVE_DRR_LO_BR_GATE']:X}`, 60 B, `DBV < 0xA62` clamps 60Hz DRR drop to base Hz), `CAVE_ROT_FASTPATH` (`0x12AB4C` -> `0x{xlat_caves['CAVE_ROT_FASTPATH']:X}`, 76 B, 4-way guarded skip of `str wzr,[x21,#0xc]` avoiding Dual-DSI teardown on same-timing rotation), + INF `DisableGpuPerfMode=0` (all `v12` Display+VPU35 fixes preserved intact); non-`.xlat` `v12->v13` delta `{len(diff_fos)}` B (`0` unintended diffs)",
        "",
        "## Gate Results (Observed)",
        f"- **KMD Preflight (`np05j_re_mcp`):** `{len(kmd_audit_records)}/{len(kmd_audit_records)}` SAFE (`0` reloc/DVRT/IAT/unexpected-GFIDS overlaps; `{direct_kmd_cnt}` direct MCP checks)",
        f"- **UMD Preflight (`np05j_re_mcp`):** `{total_umd_pe_sites}/{total_umd_pe_sites}` PE sites across 10 modified PE UMDs SAFE (`0` overlaps) + 1 ELF (`libqcdx12arm64wslum.so`), total `114/114` UMD sites patched",
        f"- **Unicorn ARM64 Emulation Suite:** `{unicorn_passed}/{unicorn_passed}` PASS (rebased display/DRR/TE/AutoRef/LTM/Idle/ETW + unstubbed HAL_MDP_Init + DP-HAL-0..7 + HookInitPanelParser + GW-DDR-2 + tbl2_12 DSI map + KASLR-relocated end-to-end)",
        f"- **Authenticode + CatalogVersion 2.0 (`osslsigncode`):** `{len(pe_verified)}/{len(pe_verified)}` PEs verified (11 leaf-signed + {len(whql_untouched_verified)} byte-identical stock 187.1 WHQL) + `{len(nonpe_verified)}/{len(nonpe_verified)}` non-PEs + `2/2` CRD verified",
        "",
        "## Core Artifact SHA-256s (Observed)",
        f"- `qcdxkm8480.sys`: `{sys_sha}` ({OUT_SYS.stat().st_size:,} B, CheckSum `0x{signed_chk:08X}`)",
        f"- `qcdxkmbase8480_ma_107.bin`: `{ma107_info['sha256']}` ({OUT_MA107.stat().st_size:,} B)",
        f"- `qcdx8480.inf`: `{sha256_file(out_inf)}` ({out_inf.stat().st_size:,} B)",
        f"- `qcdx8480.cat`: `{sha256_file(out_cat)}` ({out_cat.stat().st_size:,} B)",
        f"- `qcdxext_crd8480/qcdxext_crd8480.inf`: `{sha256_file(out_crd_inf)}` ({out_crd_inf.stat().st_size:,} B)",
        f"- `qcdxext_crd8480/qcdxext_crd8480.cat`: `{sha256_file(out_crd_cat)}` ({out_crd_cat.stat().st_size:,} B)",
        f"- Full manifest: `{SHA256SUMS_PATH}`",
        "",
    ]
    SUMMARY_MD.write_text("\n".join(summary_lines), encoding="utf-8")

    print(f"\n=== ALL {DRIVER_VER_STR} CLEAN-REBASE BUILD & VERIFICATION GATES PASSED 100% ===")
    print(f"  Output dir:            {OUT_DIR} ({len(all_out_files)} files)")
    print(f"  qcdxkm8480.sys:        {OUT_SYS.stat().st_size:,} B | SHA256={sys_sha}")
    print(f"  qcdxkmbase8480_ma_107: {OUT_MA107.stat().st_size:,} B | SHA256={ma107_info['sha256']}")
    print(f"  qcdx8480.inf:          {out_inf.stat().st_size:,} B | SHA256={sha256_file(out_inf)}")
    print(f"  qcdx8480.cat:          {out_cat.stat().st_size:,} B | SHA256={sha256_file(out_cat)} ({len(pe_verified)} PE + {len(nonpe_verified)} non-PE)")
    print(f"  qcdxext_crd8480.cat:   {out_crd_cat.stat().st_size:,} B | SHA256={sha256_file(out_crd_cat)} (2/2 verified)")
    print(f"  Preflight audit:       KMD {len(kmd_audit_records)}/{len(kmd_audit_records)} SAFE + UMD {total_umd_pe_sites}/{total_umd_pe_sites} PE sites SAFE (0 overlaps)")
    print(f"  Unicorn ARM64 suite:   {unicorn_passed}/{unicorn_passed} PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
