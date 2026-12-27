#!/usr/bin/env python3
"""
patch_qcdx_v122.py — Fail-Closed Production Builder for NP05J SM8750P
qcdx8480 v32.0.181.122:
  - GPU-1: Universal Split-DPB/OPB (HFI_PROP_OPB_ENABLE=1, 64 MiB FgPool) across ALL 4 decode codecs
           (AV1, VP9, H.264, HEVC) with 4K READONLY (0x10) fallback, strict 1-to-1 FenceDpbIdx pairing,
           VP9 bit-exact WC staging + superframe [altref + show_existing_frame(slot)], AV1 forced
           show_frame=1 on INTER/INTRA_ONLY + virtual 8-slot DPB fixes + ResetState + av1RefMisses,
           and H.264 non-mod16 frame_cropping_flag=1.
  - GPU-3: Iris VPU 3.5 Hardware Video Encode Phase 1 (H.264 + HEVC, linear VEncDisableUbwc=1):
           Node 3 (+0x70D0 Decode) vs Node 4 (+0x70D8 Encode) independent fence isolation,
           full Iris 3.5 HFI Gen2 TX/RX translation, restored [P9z-2] 6-codec table {1,2,3,4,5,7}
           (ZERO AV1E!), 52 H.264/HEVC MFT lines restored, VEncDisableEncoding=0 + VEncDisableUbwc=1.
           AV1E / VIDEO2 remains 100% disabled (KM-02 @ 0x140737304, DisableVideo2=1,
           {0705AB91-0EC9-4D51-90E2-00C3360F41C4} in [QCDX_MftDelReg], qcav1e8480.mbn & AV1E MFTs stripped).
  - GPU-2: Adreno 830 Tier B1 DCVS INF tuning (SampleRate=200, GpuResetValue=660000000,
           BusResetValue=10944, TargetBusyPct=40, DecreaseFilterBw=16384; Preemption=0x10 kept) +
           Tier C1 IFPC hysteresis (RVA 0x7939c4: 0x1680 -> 0x9600 = 2,000 us @ 19.2 MHz) +
           Tier C2 KM-11 SM8750P 14 MiB GMEM preempt record (RVA 0x785748 & 0x7864f0: 21 MiB -> 14 MiB).

Preserves 100% of verified v32.0.181.121 (Path B KMD + OLED/DRR + StandbyGuard GSIV 0x73 +
PreventPowerCollapse=1 + ULPS disabled + 3nm DP PHY v2 + DP-V120-1/2/3 + MDSS DSI0 v121 +
KM-02 + KM-03 + KM-10 + v121 qcdxext_crd8480 SM8750P PMCL untouched).

NEVER modifies out/qcdx8480_prod_v121/, out/qcdx8480_prod_v120/, extracted/, DSDT.asl,
qcpep8750/, UEFI images, or legacy patch scripts.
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
SRC_V121_DIR = ROOT / "out" / "qcdx8480_prod_v121"
XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat"
WORK_DIR = ROOT / "scratch" / "qcdx_v122_work"
BUILD_DIR = WORK_DIR / "xlat_build"
OUT_DIR = ROOT / "out" / "qcdx8480_prod_v122"
OUT_SYS = OUT_DIR / "qcdxkm8480.sys"
AUDIT_JSON = WORK_DIR / "v122_preflight_audit.json"
SHA256SUMS_PATH = WORK_DIR / "SHA256SUMS.txt"
INF_DIFF_PATH = WORK_DIR / "qcdx8480_inf_v121_to_v122.diff"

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
    CAVE_AUTOREF_INSNS,
    NEW_FPS_144_VSYNC_CNT,
    NEW_TEAR_SYNC_HEIGHT,
    NEW_VBIF_NRT_W0,
    NEW_VBIF_NRT_W1,
    ORIG_AUTOREF_HOOK,
    ORIG_FPS_144_VSYNC_CNT,
    ORIG_TEAR_SYNC_HEIGHT,
    ORIG_VBIF_NRT_W0,
    ORIG_VBIF_NRT_W1,
    VA_AUTOREF_HOOK,
    VA_CAVE_AUTOREF,
    VA_FPS_144_VSYNC_CNT,
    VA_TEAR_SYNC_HEIGHT,
    VA_VBIF_NRT_W0,
    VA_VBIF_NRT_W1,
    verify_mdss_dsi0_v121_disasm,
)

# ============================================================================
# v122 Version & Read-Only v121 Baseline Invariants
# ============================================================================
DRIVER_DATE = "12/22/2026"
DRIVER_VER_STR = "32.0.181.122"
VER_LS_NEW = 0x00B5007A  # 181.122

EXPECTED_V121_SYS_SHA256 = "786048a3a69444c7fa83a944ec0daecd4f8aca0f4b4ccef327355c696054ab22"
EXPECTED_V121_INF_SHA256 = "6a6d4fab06c4d53a504b8d645a9eaee252c0d32309929844cbfb18ac7b7e92b1"
EXPECTED_V121_CRD_BIN_SHA256 = "9ac45b7127bee1636899917dca3ff1a4ac2230a77a5edda12cf371a81a3362b4"

# ============================================================================
# NEW v122 Adreno 830 Tier C1 + Tier C2 (KM-11) KMD Patch Sites
# ============================================================================
# [GPU-2 Tier C1] IFPC Hysteresis 300 us (0x1680) -> 2,000 us (0x9600 @ 19.2 MHz)
VA_IFPC_HYST    = IMAGE_BASE + 0x7939C4  # FOff 0x6435C4 (PAGE)
ORIG_IFPC_HYST  = 0x00001680
NEW_IFPC_HYST   = 0x00009600

# [GPU-2 Tier C2 / KM-11] SM8750P 14 MiB GMEM Preempt Record (SC8480XP 21 MiB -> 14 MiB)
VA_KM11_MOV     = IMAGE_BASE + 0x785748  # FOff 0x635348 (PAGE)
ORIG_KM11_MOV   = 0x52A02A18  # mov w24, #0x1500000 (21 MiB)
NEW_KM11_MOV    = 0x52A01C18  # mov w24, #0x00e00000 (14 MiB)

VA_KM11_LIT     = IMAGE_BASE + 0x7864F0  # FOff 0x6360F0 (PAGE)
ORIG_KM11_LIT   = 0x01500000
NEW_KM11_LIT    = 0x00E00000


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


def compile_and_audit_xlat_v122() -> tuple[bytes, dict[str, tuple[int, int]]]:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    obj_vpu = BUILD_DIR / "vpu_c2_xlat.o"
    obj_dp = BUILD_DIR / "dp_phy_3nm_xlat.o"
    elf = BUILD_DIR / "xlat_v122.elf"
    flat = BUILD_DIR / "xlat_v122.bin"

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
        raise RuntimeError(f"FAIL-CLOSED: relocations found in xlat_v122.elf!\n{rel_out}")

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
        f"  [BUILD] xlat_v122.bin (-O2) = {len(blob):,} bytes (0x{len(blob):x} <= 0x{XLAT_MAX_SIZE_O2:x}, "
        f"headroom={XLAT_MAX_SIZE_O2 - len(blob):,} B), 0 relocs, 0 x18, 0 FP/SIMD"
    )
    return blob, syms


def transform_v122_inf(inf_v121_txt: str) -> str:
    """Apply fail-closed v122 INF edits: DriverVer, 52 H.264/HEVC MFT lines, DelReg cleanup (AV1E kept!),
    VEncDisableEncoding=0 + VEncDisableUbwc=1, DisableVideo2=1 kept, Tier B1 DCVS tuning (Preemption=0x10 kept)."""
    txt = inf_v121_txt

    # 1. Bump DriverVer
    old_ver = "DriverVer = 12/21/2026,32.0.181.121"
    new_ver = f"DriverVer = {DRIVER_DATE},{DRIVER_VER_STR}"
    assert txt.count(old_ver) == 1, "Expected exactly 1 DriverVer line in v121 qcdx8480.inf!"
    txt = txt.replace(old_ver, new_ver, 1)

    # 2. Uncomment ALL 52 H.264 / HEVC MFT registration lines
    mft_prefix = "; [v119 VM-P0-1 encode-gated] "
    mft_cnt = txt.count(mft_prefix)
    assert mft_cnt == 52, f"Expected exactly 52 H.264/HEVC MFT lines, found {mft_cnt}!"
    txt = txt.replace(mft_prefix, "")
    assert mft_prefix not in txt

    # 3. Clean [QCDX_MftDelReg]: remove H.264 & HEVC entries, STRICTLY KEEP all 6 AV1E entries!
    del_targets = [
        r"HKLM, SOFTWARE\Classes\CLSID\{7790EE16-08E3-426d-AADA-F96774308EA1}",
        r"HKLM, SOFTWARE\Classes\MediaFoundation\Transforms\7790ee16-08e3-426d-aada-f96774308ea1",
        r"HKLM, SOFTWARE\Classes\MediaFoundation\Transforms\Categories\f79eac7d-e545-4387-bdee-d647d7bde42a\7790ee16-08e3-426d-aada-f96774308ea1",
        r"HKLM, SOFTWARE\Classes\CLSID\{5AAFFE75-4EA4-424C-89E3-4A1E3F9A570D}",
        r"HKLM, SOFTWARE\Classes\MediaFoundation\Transforms\5AAFFE75-4EA4-424C-89E3-4A1E3F9A570D",
        r"HKLM, SOFTWARE\Classes\MediaFoundation\Transforms\Categories\f79eac7d-e545-4387-bdee-d647d7bde42a\5AAFFE75-4EA4-424C-89E3-4A1E3F9A570D",
        r"HKLM, SOFTWARE\Classes\Wow6432Node\CLSID\{7790EE16-08E3-426d-AADA-F96774308EA1}",
        r"HKLM, SOFTWARE\Classes\Wow6432Node\MediaFoundation\Transforms\7790ee16-08e3-426d-aada-f96774308ea1",
        r"HKLM, SOFTWARE\Classes\Wow6432Node\MediaFoundation\Transforms\Categories\f79eac7d-e545-4387-bdee-d647d7bde42a\7790ee16-08e3-426d-aada-f96774308ea1",
        r"HKLM, SOFTWARE\Classes\Wow6432Node\CLSID\{5AAFFE75-4EA4-424C-89E3-4A1E3F9A570D}",
        r"HKLM, SOFTWARE\Classes\Wow6432Node\MediaFoundation\Transforms\5AAFFE75-4EA4-424C-89E3-4A1E3F9A570D",
        r"HKLM, SOFTWARE\Classes\Wow6432Node\MediaFoundation\Transforms\Categories\f79eac7d-e545-4387-bdee-d647d7bde42a\5AAFFE75-4EA4-424C-89E3-4A1E3F9A570D",
    ]
    nl = "\r\n" if "\r\n" in txt else "\n"
    old_del_hdr = (
        "; Clean stale H.264 / HEVC / AV1 HW encoder MFT registrations on upgrade from v117/v118" + nl +
        "; (SM8750 Iris 3.5 has no AV1E hardware; H.264/HEVC HW encode gated by VM-P0-1 until C2 encode + Node 4)"
    )
    new_del_hdr = (
        "; Clean stale AV1 HW encoder MFT registrations (SM8750 Iris 3.5 has NO AV1E / VIDEO2 hardware)"
    )
    assert txt.count(old_del_hdr) == 1
    txt = txt.replace(old_del_hdr, new_del_hdr, 1)
    for dt in del_targets:
        line = dt + nl
        assert txt.count(line) == 1, f"Expected exactly 1 DelReg line: {dt}"
        txt = txt.replace(line, "", 1)

    # Assert ALL 6 AV1E DelReg lines are strictly preserved!
    av1e_must_keep = [
        r"HKLM, SOFTWARE\Classes\CLSID\{0705AB91-0EC9-4D51-90E2-00C3360F41C4}",
        r"HKLM, SOFTWARE\Classes\MediaFoundation\Transforms\0705ab91-0ec9-4d51-90e2-00c3360f41c4",
        r"HKLM, SOFTWARE\Classes\MediaFoundation\Transforms\Categories\f79eac7d-e545-4387-bdee-d647d7bde42a\0705ab91-0ec9-4d51-90e2-00c3360f41c4",
        r"HKLM, SOFTWARE\Classes\Wow6432Node\CLSID\{0705AB91-0EC9-4D51-90E2-00C3360F41C4}",
        r"HKLM, SOFTWARE\Classes\Wow6432Node\MediaFoundation\Transforms\0705ab91-0ec9-4d51-90e2-00c3360f41c4",
        r"HKLM, SOFTWARE\Classes\Wow6432Node\MediaFoundation\Transforms\Categories\f79eac7d-e545-4387-bdee-d647d7bde42a\0705ab91-0ec9-4d51-90e2-00c3360f41c4",
    ]
    txt_lo = txt.lower()
    for ak in av1e_must_keep:
        assert ak.lower() in txt_lo, f"FAIL-CLOSED: AV1E DelReg entry missing: {ak}"
    assert "qcav1e8480" not in txt_lo, "FAIL-CLOSED: qcav1e8480 must remain stripped!"

    # 4. Tier B1 Adreno 830 DCVS tuning (keep Preemption = 0x10 untouched!)
    assert "HKR, Miniport\\GRAPHICS\\A8x, Preemption,                        %REG_DWORD%, 0x10" in txt
    dcvs_repls = [
        (
            "HKR, Miniport\\GRAPHICS\\DCVS, DecreaseFilterBw,                 %REG_DWORD%, 65536",
            "HKR, Miniport\\GRAPHICS\\DCVS, DecreaseFilterBw,                 %REG_DWORD%, 16384",
        ),
        (
            "HKR, Miniport\\GRAPHICS\\DCVS, TargetBusyPct,                    %REG_DWORD%, 48",
            "HKR, Miniport\\GRAPHICS\\DCVS, TargetBusyPct,                    %REG_DWORD%, 40",
        ),
        (
            "HKR, Miniport\\GRAPHICS\\DCVS, SampleRate,                       %REG_DWORD%, 120",
            "HKR, Miniport\\GRAPHICS\\DCVS, SampleRate,                       %REG_DWORD%, 200",
        ),
        (
            "HKR, Miniport\\GRAPHICS\\DCVS, GpuResetValue,                    %REG_DWORD%, 342000000",
            "HKR, Miniport\\GRAPHICS\\DCVS, GpuResetValue,                    %REG_DWORD%, 660000000",
        ),
        (
            "HKR, Miniport\\GRAPHICS\\DCVS, BusResetValue,                    %REG_DWORD%, 3000",
            "HKR, Miniport\\GRAPHICS\\DCVS, BusResetValue,                    %REG_DWORD%, 10944",
        ),
    ]
    for old_l, new_l in dcvs_repls:
        assert txt.count(old_l) == 1, f"Expected exactly 1 DCVS line: {old_l}"
        txt = txt.replace(old_l, new_l, 1)

    # 5. Keep DisableVideo2 = 1; enable H.264/HEVC Encode (VEncDisableEncoding=0, VEncDisableUbwc=1)
    assert "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO2, DisableVideo2, %REG_DWORD%, 1" in txt
    old_venc = "HKLM, SOFTWARE\\QCOM\\MFTs\\VideoEncoder, VEncDisableEncoding, %REG_DWORD%, 1"
    new_venc = (
        "HKLM, SOFTWARE\\QCOM\\MFTs\\VideoEncoder, VEncDisableEncoding, %REG_DWORD%, 0" + nl +
        "HKLM, SOFTWARE\\QCOM\\MFTs\\VideoEncoder, VEncDisableUbwc, %REG_DWORD%, 1"
    )
    assert txt.count(old_venc) == 1
    txt = txt.replace(old_venc, new_venc, 1)

    return txt


def verify_v122_kmd_invariants(sys_path: Path, syms: dict[str, tuple[int, int]]) -> int:
    """Verify PE version 32.0.181.122, CheckSum, DVRT, restored [P9z-2] 6-codec table, KM-02,
    Tier C1 IFPC hysteresis, Tier C2 KM-11 14 MiB GMEM, KM-03, KM-10, Path B, and all VPU hooks."""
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

        # Restored [P9z-2]: mov w28, #6 + 6-codec table {1, 2, 3, 4, 5, 7} (ZERO AV1E!)
        fo_cnt = pe_v.get_offset_from_rva(VA_VMP01_CNT - IMAGE_BASE)
        ins_cnt = list(md.disasm(pe_v.__data__[fo_cnt : fo_cnt + 4], VA_VMP01_CNT))[0]
        assert ins_cnt.mnemonic == "mov" and ins_cnt.op_str == "w28, #6", f"Bad [P9z-2] count: {ins_cnt.mnemonic} {ins_cnt.op_str}"
        fo_tbl = pe_v.get_offset_from_rva(RVA_VMP01_TBL)
        for i, exp_ent in enumerate(VMP01_ORIG_ENTRIES):
            got_ent = struct.unpack_from("<6I", pe_v.__data__, fo_tbl + i * VMP01_ENTRY_SZ)
            assert got_ent == exp_ent, f"[P9z-2] entry[{i}] mismatch: {got_ent} != {exp_ent}"
            assert got_ent[0] in (1, 2, 3, 4, 5, 7), f"Unexpected codec id {got_ent[0]}!"

        # KM-02 VIDEO2 / AV1E skip MUST stay intact!
        fo_av1 = pe_v.get_offset_from_rva(VA_KM02_AV1E_SKIP - IMAGE_BASE)
        ins_av1 = list(md.disasm(pe_v.__data__[fo_av1 : fo_av1 + 4], VA_KM02_AV1E_SKIP))[0]
        assert ins_av1.mnemonic == "b" and int(ins_av1.op_str.lstrip("#"), 16) == 0x140737334

        # Tier C1: IFPC hysteresis = 0x9600 (2,000 us @ 19.2 MHz)
        fo_ifpc = pe_v.get_offset_from_rva(VA_IFPC_HYST - IMAGE_BASE)
        assert struct.unpack_from("<I", pe_v.__data__, fo_ifpc)[0] == NEW_IFPC_HYST

        # Tier C2 (KM-11): SM8750P 14 MiB GMEM preempt record (0x00E00000)
        fo_km11_m = pe_v.get_offset_from_rva(VA_KM11_MOV - IMAGE_BASE)
        ins_km11 = list(md.disasm(pe_v.__data__[fo_km11_m : fo_km11_m + 4], VA_KM11_MOV))[0]
        assert ins_km11.mnemonic == "mov" and ins_km11.op_str == "w24, #0xe00000", (
            f"Bad KM-11 mov @ 0x{VA_KM11_MOV:x}: {ins_km11.mnemonic} {ins_km11.op_str}"
        )
        fo_km11_l = pe_v.get_offset_from_rva(VA_KM11_LIT - IMAGE_BASE)
        assert struct.unpack_from("<I", pe_v.__data__, fo_km11_l)[0] == NEW_KM11_LIT

        # KM-03, KM-10, Path B invariants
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
            f"  [PASS] v122 PE invariants verified: Ver={DRIVER_VER_STR}, CheckSum=0x{signed_chk:08X}, "
            f"[P9z-2]=6 codecs {{1,2,3,4,5,7}} (0 AV1E), KM-02 intact, IFPC=0x9600 (2000us), KM-11=14 MiB GMEM"
        )
        return signed_chk
    finally:
        pe_v.close()


def main() -> int:
    if not SRC_V78_SYS.is_file():
        print(f"ERROR: source v78 KMD missing: {SRC_V78_SYS}", file=sys.stderr)
        return 1
    if not SRC_V121_DIR.is_dir():
        print(f"ERROR: source v121 prod dir missing: {SRC_V121_DIR}", file=sys.stderr)
        return 1

    # Fail-closed verification of read-only v121 inputs
    assert sha256_file(SRC_V121_DIR / "qcdxkm8480.sys") == EXPECTED_V121_SYS_SHA256
    assert sha256_file(SRC_V121_DIR / "qcdx8480.inf") == EXPECTED_V121_INF_SHA256
    assert sha256_file(SRC_V121_DIR / "qcdxext_crd8480" / "qcdxkmext8480_CRD.bin") == EXPECTED_V121_CRD_BIN_SHA256

    WORK_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    print("[1/8] Compiling & auditing -O2 standalone ARM64 .xlat (VPU35 v122 Decode+Encode + StandbyGuard + 3nm DP PHY)...")
    xlat_blob, syms = compile_and_audit_xlat_v122()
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

    print(f"[2/8] Preparing pristine v78 KMD copy in {BUILD_DIR} (v121/v120/extracted untouched)...")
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

    print("[3/8] Applying v121 KMD patches (restoring [P9z-2] 6 codecs) + NEW v122 Tier C1/C2 GPU patches...")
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

    # 3f. v102 OLED / DRR / PixelClock / SeamlessFPS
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

    # 3h. v119/v122 Path B P0/P1/P2 KMD patches — RESTORE [P9z-2] 6-codec table {1,2,3,4,5,7} (ZERO AV1E!)
    fo_p9z_cnt = pe.get_offset_from_rva(VA_VMP01_CNT - image_base)
    assert struct.unpack_from("<I", buf, fo_p9z_cnt)[0] == ORIG_VMP01_CNT, "Expected pristine mov w28, #6 at 0x1402C8F34!"
    fo_p9z_tbl = pe.get_offset_from_rva(RVA_VMP01_TBL)
    for i, exp_ent in enumerate(VMP01_ORIG_ENTRIES):
        assert struct.unpack_from("<6I", buf, fo_p9z_tbl + i * VMP01_ENTRY_SZ) == exp_ent
    print("  [RESTORE] [P9z-2] VA 0x1402c8f34 mov w28, #6 & RVA 0x2c8f68 {1,2,3,4,5,7} intact (H.264/HEVC Enc enabled, 0 AV1E)")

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

    # 3j. v121 INTERNAL DISPLAY0 Dual-DSI MDSS Patches ([DISP-P0-2] + [DISP-P2-2])
    patch_word(VA_TEAR_SYNC_HEIGHT, ORIG_TEAR_SYNC_HEIGHT, NEW_TEAR_SYNC_HEIGHT, "[DISP-P0-2a] TEAR-CHECK SYNC_HEIGHT 0x611 -> 0x628 (1576)")
    patch_word(VA_FPS_144_VSYNC_CNT, ORIG_FPS_144_VSYNC_CNT, NEW_FPS_144_VSYNC_CNT, "[DISP-P0-2b] SwitchHx8874Fps 144Hz vsync_cnt 0x54 -> 0x55")
    patch_word(VA_AUTOREF_HOOK, ORIG_AUTOREF_HOOK, enc_b(VA_AUTOREF_HOOK, VA_CAVE_AUTOREF), f"[DISP-P0-2c] AutoRefresh -> b CAVE_AUTOREF_CLR (0x{VA_CAVE_AUTOREF:x})")
    cave_autoref_rva = VA_CAVE_AUTOREF - image_base
    cave_autoref_len = len(CAVE_AUTOREF_INSNS) * 4
    check_zero_overlap(cave_autoref_rva, cave_autoref_rva + cave_autoref_len, "[DISP-P0-2c] CAVE_AUTOREF_CLR")
    cave_autoref_fo = pe.get_offset_from_rva(cave_autoref_rva)
    assert cave_autoref_fo is not None and bytes(buf[cave_autoref_fo : cave_autoref_fo + cave_autoref_len]) == b"\x00" * cave_autoref_len
    for i, w in enumerate(CAVE_AUTOREF_INSNS):
        struct.pack_into("<I", buf, cave_autoref_fo + i * 4, w)
    patch_word(VA_VBIF_NRT_W0, ORIG_VBIF_NRT_W0, NEW_VBIF_NRT_W0, "[DISP-P2-2a] VBIF_NRT guard: mov w0, #0")
    patch_word(VA_VBIF_NRT_W1, ORIG_VBIF_NRT_W1, NEW_VBIF_NRT_W1, "[DISP-P2-2b] VBIF_NRT guard: ret")

    # 3k. NEW v122 GPU-2 Tier C1 (IFPC Hysteresis) + Tier C2 (KM-11 14 MiB GMEM Preempt Record)
    patch_word(VA_IFPC_HYST, ORIG_IFPC_HYST, NEW_IFPC_HYST, "[GPU-2 Tier C1] IFPC Hysteresis 0x1680 (300us) -> 0x9600 (2000us @ 19.2MHz)")
    patch_word(VA_KM11_MOV, ORIG_KM11_MOV, NEW_KM11_MOV, "[GPU-2 Tier C2 / KM-11a] GMEM Preempt mov w24, #0x1500000 -> #0xe00000 (14 MiB)")
    patch_word(VA_KM11_LIT, ORIG_KM11_LIT, NEW_KM11_LIT, "[GPU-2 Tier C2 / KM-11b] GMEM Preempt literal 0x01500000 -> 0x00e00000 (14 MiB)")

    print(
        f"  [PASS] Zero-Overlap Guard: {len(checked_ranges)} ranges x "
        f"(DVRT={len(prot['dvrt_ranges'])}, .reloc={len(prot['reloc_ranges'])}, "
        f"IAT={len(prot['iat_ranges'])}, GFIDS={len(cfg_rvas)}) = 0 unexpected overlaps!"
    )

    # 4. Run np05j_re_mcp preflight audit across ALL patch ranges + direct tool_patch_preflight_audit on new v122 sites!
    print(f"[4/8] Running np05j_re_mcp preflight audit across all {len(checked_ranges)} v122 patch ranges...")
    pe_re = re_mcp.PEImage(str(SRC_V78_SYS))
    re_dvrt = pe_re.dvrt_info()
    iat_rva, iat_sz = pe_re.dirs.get("IAT", (0, 0))
    direct_audit_rvas = {
        VA_IFPC_HYST - image_base,
        VA_KM11_MOV - image_base,
        VA_KM11_LIT - image_base,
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

    # 6. Clone complete 65-file v121 prod package -> out/qcdx8480_prod_v122/ (isolated copies, NO hardlinks!)
    print(f"[6/8] Cloning untouched 65-file v121 package -> {OUT_DIR} & signing qcdxkm8480.sys v122...")
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    skip_rels = {"qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"}
    for src_f in sorted(SRC_V121_DIR.rglob("*"), key=lambda p: str(p.relative_to(SRC_V121_DIR)).lower()):
        if not src_f.is_file():
            continue
        rel = src_f.relative_to(SRC_V121_DIR)
        assert "av1e" not in rel.as_posix().lower(), f"AV1E file unexpectedly present: {rel}"
        if rel.as_posix() in skip_rels:
            continue
        dst_f = OUT_DIR / rel
        dst_f.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_f, dst_f)

    sign_pe_with_np05j_ca(
        out_unsigned,
        OUT_SYS,
        f"NP05J SM8750P EL1 qcdxkm8480.sys v{DRIVER_VER_STR} (VPU35-SplitOPB+EncP1 + TierB/C + MDSS-v121)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(OUT_SYS)])
    verify_simulation_v102(OUT_SYS)
    verify_standby_guard_disasm(OUT_SYS, va_disp_guard, sz_disp_guard)
    verify_dp_phy_v120_disasm(OUT_SYS, syms)
    verify_mdss_dsi0_v121_disasm(OUT_SYS)
    signed_chk = verify_v122_kmd_invariants(OUT_SYS, syms)
    sys_sha = sha256_file(OUT_SYS)
    print(f"      qcdxkm8480.sys v122 SHA256 = {sys_sha} ({OUT_SYS.stat().st_size:,} B, CheckSum=0x{signed_chk:08X})")

    # 7. Update qcdx8480.inf (UTF-16LE+BOM+CRLF) + rebuild CatalogVersion 2.0 qcdx8480.cat
    print("[7/8] Updating qcdx8480.inf (Encode MFTs + VEncDisableUbwc=1 + Tier B1 DCVS + DriverVer .122) & rebuilding qcdx8480.cat...")
    inf_v121_txt, inf_enc = read_inf_raw(SRC_V121_DIR / "qcdx8480.inf")
    assert inf_enc == "utf-16le-bom", f"Unexpected v121 INF encoding: {inf_enc}"
    inf_v122_txt = transform_v122_inf(inf_v121_txt)

    out_inf = OUT_DIR / "qcdx8480.inf"
    write_inf_raw(out_inf, inf_v122_txt, inf_enc)
    rt_txt, rt_enc = read_inf_raw(out_inf)
    assert rt_enc == "utf-16le-bom" and rt_txt.replace("\r\n", "\n") == inf_v122_txt.replace("\r\n", "\n")

    INF_DIFF_PATH.write_text(
        "".join(
            difflib.unified_diff(
                inf_v121_txt.replace("\r\n", "\n").splitlines(keepends=True),
                inf_v122_txt.replace("\r\n", "\n").splitlines(keepends=True),
                fromfile="out/qcdx8480_prod_v121/qcdx8480.inf",
                tofile="out/qcdx8480_prod_v122/qcdx8480.inf",
            )
        ),
        encoding="utf-8",
    )

    main_hwids = extract_inf_hwids(inf_v122_txt)
    main_entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    assert len(main_entries) == 61, f"Expected 61 catalog entries, got {len(main_entries)}"
    out_cat = OUT_DIR / "qcdx8480.cat"
    build_signed_cat_v2(main_entries, main_hwids, str(out_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    # 8. Full cryptographic & bit-identity verification across ALL 65 files
    print("[8/8] Verifying CatalogVersion 2.0 membership on ALL 40/40 PEs + 21/21 non-PEs + 2/2 CRD + bit-identity vs v121...")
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

    all_v122_files = sorted(
        [p for p in OUT_DIR.rglob("*") if p.is_file()],
        key=lambda x: str(x.relative_to(OUT_DIR)).lower(),
    )
    all_v121_rels = sorted(
        [p.relative_to(SRC_V121_DIR).as_posix() for p in SRC_V121_DIR.rglob("*") if p.is_file()],
        key=str.lower,
    )
    all_v122_rels = [p.relative_to(OUT_DIR).as_posix() for p in all_v122_files]
    assert all_v122_rels == all_v121_rels and len(all_v122_files) == 65

    changed_files = []
    unchanged_count = 0
    sha_lines = []
    manifest_rows = []
    for p in all_v122_files:
        rel = p.relative_to(OUT_DIR).as_posix()
        d122 = sha256_file(p)
        d121 = sha256_file(SRC_V121_DIR / rel)
        sha_lines.append(f"{d122}  {rel}")
        manifest_rows.append({"path": rel, "size": p.stat().st_size, "sha256": d122, "changed_vs_v121": d122 != d121})
        if d122 != d121:
            changed_files.append(rel)
        else:
            unchanged_count += 1
    assert sorted(changed_files) == sorted(skip_rels), f"Unexpected changed files vs v121: {changed_files}"
    assert unchanged_count == 62

    SHA256SUMS_PATH.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    AUDIT_JSON.write_text(
        json.dumps(
            {
                "target_version": DRIVER_VER_STR,
                "target_date": DRIVER_DATE,
                "input_kmd_pe": str(SRC_V78_SYS),
                "input_kmd_sha256": sha256_file(SRC_V78_SYS),
                "baseline_v121_dir": str(SRC_V121_DIR),
                "output_dir": str(OUT_DIR),
                "total_files": len(all_v122_files),
                "changed_files_vs_v121": sorted(changed_files),
                "unchanged_bit_identical_vs_v121": unchanged_count,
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
        f"  Changed vs v121: 3 files ({', '.join(sorted(changed_files))}); 62/65 bit-identical to v121\n"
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
