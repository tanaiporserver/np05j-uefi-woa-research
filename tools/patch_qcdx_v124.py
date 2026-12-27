#!/usr/bin/env python3
"""
patch_qcdx_v124.py — Fail-Closed Production Builder for NP05J SM8750P
qcdx8480 v32.0.181.124:

Preserves 100% of verified v32.0.181.123 (DRR Black-Screen Fixes A/B/C, EDID_EXT1 untouched,
StandbyGuard GSIV 0x73, 3nm DP PHY v2 + DP-V120-1/2/3, MDSS DSI0 v121, Tier B1/C1/C2 Adreno 830,
KM-02/03/10/11, v121 qcdxext_crd8480 SM8750P PMCL untouched) WITH 3 root-caused VPU35 fixes in
tools/vpu_c2_xlat/vpu_c2_xlat.c (0 new PE patch sites — 100% inside .xlat!):

  1. Dead-VPU 0x1003 Recovery Trap Fix (XlatVedInitVideoCore):
     - After fatal 0x0500000x (WD_TIMEOUT/FATAL), HFI_CTRL_INIT=1 & HFI_CTRL_STATUS=3 caused
       VedHandlePowerChange (0x7bdff8) to invoke XlatVedInitVideoCore(pSubEngine, 0x1003), skipping
       VedPilLoadAndReset + HFI_CMD_INIT forever (SysInited=0, WD_INTR storm, DROP_OPEN: init=0).
     - When ePowerTransType==0x1003 && !ctx->SysInited, extract pEngine=[pSubEngine+8], run
       XlatVedPilUnload(pEngine) (quiesce MMIO, collapse MVS0/MVS0C GDSC + 4-ARES + BCR via
       qcpep8750 0x002221FC, PAS_SHUTDOWN(9)), rewrite ePowerTransType=0x1001, and cold-reload VPU!

  2. VP9 1080p 0-Reset / 0-Mismatch / 0-Assert Decode Fix:
     - Keep forceVp9Show=0 (avoids synthetic superframe consuming 2 RAW slots -> +1 RAW_MISMATCH)
       while detecting native VP9 superframes in XlatStageVp9Frame.
     - Queue HFI_BUFFER_RAW on VP9 hidden altrefs under PrivDpbActive=1 (only AV1 skips RAW),
       waiting via strict FENCE_WAIT_RAW_ZERO (mode 5U) that completes 1-to-1 on
       RAW_DONE(idx=dpbIdx, data_size=0, ts=seq) or HFI_PROP_NO_OUTPUT without ever stealing
       an earlier FENCE_WAIT_RAW!

  3. H.264 / HEVC Hardware Video Encode Wire Parity (fixes ALL 6 live VFW_DBG errors):
     - Parse multi-property Master Encoder Config packet (0x00011007, nNumProperties=14,
       [pEngine+0x5308]) so 1280x720 / bitrate / profile / level / FPS / CABAC are never missed.
     - HFI_PROP_LINEAR_STRIDE_SCANLINE -> HFI_PAYLOAD_64_PACKED (13) (both Encode & Decode OPB).
     - HFI_PROP_FRAME_RATE -> HFI_PORT_BITSTREAM + HFI_PAYLOAD_Q16 (8).
     - HFI_PROP_BITSTREAM_RESOLUTION -> 16/32-aligned cw/ch + matching HFI_PROP_CROP_OFFSETS.
     - HFI_PROP_CABAC_SESSION -> HFI_PAYLOAD_U32 (1), forced 0 on Baseline + Windows profile/level maps.
     - HFI_PROP_SEQ_HEADER_MODE -> valid non-zero Iris Gen2 bitmask (1/2/6); remove invalid
       HFI_PROP_NO_OUTPUT subscription on encoder PORT_RAW.
     - Exact linear NV12 hY derivation from inUV-inY & bounded FTB buffer_size (never rounded past alloc).

NEVER modifies out/qcdx8480_prod_v123/, out/qcdx8480_prod_v122/, extracted/, Mu-Silicium/, or windows-drivers/.
"""
from __future__ import annotations

import difflib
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
SRC_V123_DIR = ROOT / "out" / "qcdx8480_prod_v123"
XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat"
WORK_DIR = ROOT / "scratch" / "qcdx_v124_work"
BUILD_DIR = WORK_DIR / "xlat_build"
OUT_DIR = ROOT / "out" / "qcdx8480_prod_v124"
OUT_SYS = OUT_DIR / "qcdxkm8480.sys"
AUDIT_JSON = WORK_DIR / "v124_preflight_audit.json"
SHA256SUMS_PATH = WORK_DIR / "SHA256SUMS.txt"
INF_DIFF_PATH = WORK_DIR / "qcdx8480_inf_v123_to_v124.diff"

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
    RVA_CAVE_TEAR_UPD,
    RVA_POSTMODE_HOOK,
    RVA_SEAMLESS_HOOK,
    RVA_SWITCH_FPS,
    SWITCH_FPS_LEN,
    build_v123_drr_patches,
    run_ossl,
    sha256_file,
    verify_unicorn_drr_suite,
)

# ============================================================================
# v124 Version & Read-Only v123 Baseline Invariants
# ============================================================================
DRIVER_DATE = "12/22/2026"
DRIVER_VER_STR = "32.0.181.124"
VER_LS_NEW = 0x00B5007C  # 181.124

EXPECTED_V123_SYS_SHA256 = "3797e3da69ad1cdedea37433225ded2f08293ba6344355aa2c40a62105d95c9f"
EXPECTED_V123_INF_SHA256 = "85fbb1177d8882836f7989134292e18a8e2370a68d8e634e42c6cf340d0b8315"
EXPECTED_V123_CAT_SHA256 = "09f5798814af69947e6b2fbbec7578058b03823d60758114a41850a5a84becb6"


def compile_and_audit_xlat_v124() -> tuple[bytes, dict[str, tuple[int, int]]]:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    obj_vpu = BUILD_DIR / "vpu_c2_xlat.o"
    obj_dp = BUILD_DIR / "dp_phy_3nm_xlat.o"
    elf = BUILD_DIR / "xlat_v124.elf"
    flat = BUILD_DIR / "xlat_v124.bin"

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
        raise RuntimeError(f"FAIL-CLOSED: relocations found in xlat_v124.elf!\n{rel_out}")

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
        f"  [BUILD] xlat_v124.bin (-O2) = {len(blob):,} bytes (0x{len(blob):x} <= 0x{XLAT_MAX_SIZE_O2:x}, "
        f"headroom={XLAT_MAX_SIZE_O2 - len(blob):,} B), 0 relocs, 0 x18, 0 FP/SIMD"
    )
    return blob, syms


def transform_v124_inf(inf_v123_txt: str) -> str:
    """Bump DriverVer .123 -> .124 cleanly while preserving 100% of v123 registry/MFT/DCVS/VPU keys."""
    old_ver = "DriverVer = 12/22/2026,32.0.181.123"
    new_ver = f"DriverVer = {DRIVER_DATE},{DRIVER_VER_STR}"
    assert inf_v123_txt.count(old_ver) == 1, "Expected exactly 1 DriverVer line in v123 qcdx8480.inf!"
    txt = inf_v123_txt.replace(old_ver, new_ver, 1)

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
        assert must_have.lower() in txt.lower(), f"FAIL-CLOSED: v123 INF key missing: {must_have}"
    assert "qcav1e8480" not in txt.lower(), "FAIL-CLOSED: qcav1e8480 must remain stripped!"
    return txt


def verify_v124_capstone_and_invariants(sys_path: Path, syms: dict[str, tuple[int, int]]) -> int:
    """Full Capstone disassembly + structural audit of ALL v124/v123/v122 invariants & XlatVedInitVideoCore."""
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

        # 1. Verify DRR Patches A, B, C & EDID_EXT1 bit-identical to v123
        assert dis_range(RVA_SEAMLESS_HOOK, 4) == [(IMAGE_BASE + RVA_SEAMLESS_HOOK, "b", f"#0x{IMAGE_BASE + RVA_CAVE_SEAMLESS_P1:x}")]
        assert dis_range(RVA_POSTMODE_HOOK, 4) == [(IMAGE_BASE + RVA_POSTMODE_HOOK, "b", f"#0x{IMAGE_BASE + RVA_CAVE_CMD_NO_INTF:x}")]
        fo_edid = pe_v.get_offset_from_rva(VA_EDID_EXT1_BASE - IMAGE_BASE)
        edid_v124 = bytes(pe_v.__data__[fo_edid : fo_edid + EDID_EXT1_LEN])
        pe_v123 = pefile.PE(str(SRC_V123_DIR / "qcdxkm8480.sys"), fast_load=True)
        try:
            fo_edid_123 = pe_v123.get_offset_from_rva(VA_EDID_EXT1_BASE - IMAGE_BASE)
            edid_v123 = bytes(pe_v123.__data__[fo_edid_123 : fo_edid_123 + EDID_EXT1_LEN])
        finally:
            pe_v123.close()
        assert edid_v124 == edid_v123 and (sum(edid_v124) & 0xFF) == 0x00, "EDID_EXT1 mismatch!"

        # 2. Verify v121/v122 invariants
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

        # 3. Verify all VPU hooks + v124 XlatVedInitVideoCore 0x1003 -> XlatVedPilUnload -> 0x1001 recovery branch!
        for call_va, exp_tgt in (
            [(VA_VED_PIL_UNLOAD_CALL, syms["XlatVedPilUnload"][0])]
            + [(va, syms["XlatVedInitVideoCore"][0]) for va, _, _ in VED_INIT_CORE_CALLS]
            + [(va, syms["XlatVedProcessInterrupts"][0]) for va, _, _ in VED_PROC_INTR_CALLS]
            + [(VA_VIDLIB_INTR_CALL, syms["XlatVidlibDecodeAndClearInterrupts"][0]),
               (VA_VED_DEINIT_CORE_CALL, syms["XlatVedDeInitVideoCore"][0])]
            + [(va, syms["XlatVedFaultDumpGuard"][0]) for va, _, _ in VED_FAULT_DUMP_CALLS]
        ):
            assert dis_range(call_va - IMAGE_BASE, 4)[0][1:] == ("bl", f"#0x{exp_tgt:x}")

        va_init, sz_init = syms["XlatVedInitVideoCore"]
        va_unload = syms["XlatVedPilUnload"][0]
        init_dis = dis_range(va_init - IMAGE_BASE, sz_init)
        has_unload_bl = any(m == "bl" and o == f"#0x{va_unload:x}" for _, m, o in init_dis)
        has_1003 = any("0x1003" in o for _, _, o in init_dis)
        has_1001 = any("0x1001" in o for _, _, o in init_dis)
        assert has_unload_bl and has_1003 and has_1001, (
            f"FAIL-CLOSED: XlatVedInitVideoCore missing 0x1003->XlatVedPilUnload->0x1001 recovery! "
            f"(unload={has_unload_bl}, 1003={has_1003}, 1001={has_1001})"
        )

        # Verify v124 marker strings exist inside .xlat section
        xlat_fo = xlat_sec.PointerToRawData
        xlat_raw = bytes(pe_v.__data__[xlat_fo : xlat_fo + xlat_sec.Misc_VirtualSize])
        for s_mark in (b"XLAT ColdRecov 0x1003->0x1001", b"C2XLAT ENC_MPROP:"):
            assert s_mark in xlat_raw, f"Missing v124 marker string in .xlat: {s_mark!r}"

        signed_chk = pe_v.OPTIONAL_HEADER.CheckSum
        print(
            f"  [PASS] v124 Capstone & PE invariants verified: Ver={DRIVER_VER_STR}, CheckSum=0x{signed_chk:08X}, "
            f"XlatVedInitVideoCore 0x1003->XlatVedPilUnload->0x1001 verified, DRR A/B/C + EDID_EXT1 intact"
        )
        return signed_chk
    finally:
        pe_v.close()


def main() -> int:
    if not SRC_V78_SYS.is_file():
        print(f"ERROR: source v78 KMD missing: {SRC_V78_SYS}", file=sys.stderr)
        return 1
    if not SRC_V123_DIR.is_dir():
        print(f"ERROR: source v123 prod dir missing: {SRC_V123_DIR}", file=sys.stderr)
        return 1

    # Fail-closed verification of read-only v123 baseline BEFORE building
    assert sha256_file(SRC_V123_DIR / "qcdxkm8480.sys") == EXPECTED_V123_SYS_SHA256
    assert sha256_file(SRC_V123_DIR / "qcdx8480.inf") == EXPECTED_V123_INF_SHA256
    assert sha256_file(SRC_V123_DIR / "qcdx8480.cat") == EXPECTED_V123_CAT_SHA256

    WORK_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    print("[1/8] Compiling & auditing -O2 standalone ARM64 .xlat (VPU35 v124: 0x1003 recov + VP9 + Enc14Prop)...")
    xlat_blob, syms = compile_and_audit_xlat_v124()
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

    print(f"[2/8] Preparing pristine v78 KMD copy in {BUILD_DIR} (v123/v122/extracted strictly read-only)...")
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

    print("[3/8] Applying all verified v123 KMD patches + updated v124 .xlat hooks (0 new PE patch sites)...")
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

    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(0x2C86F0))[0] == 0xB92372C8
    caves_v101 = build_caves_v101()
    for va, exp_w, new_w, desc in (
        (image_base + 0x2C8790, 0xB92706C8, 0xB92706DF, "v102 P12a-2"),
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

    v123_drr = build_v123_drr_patches()
    patch_word(image_base + RVA_SEAMLESS_HOOK, ORIG_SEAMLESS_HOOK, enc_b(RVA_SEAMLESS_HOOK, RVA_CAVE_SEAMLESS_P1), "[v123 Patch A]")
    patch_word(image_base + RVA_POSTMODE_HOOK, ORIG_POSTMODE_HOOK, enc_b(RVA_POSTMODE_HOOK, RVA_CAVE_CMD_NO_INTF), "[v123 Patch B]")
    for name in ("CAVE_SEAMLESS_P1", "CAVE_SEAMLESS_P2", "CAVE_CMD_NO_INTF", "CAVE_AUTOREF_CLR", "CAVE_TEAR_UPDATE", "SWITCH_HX8874_FPS"):
        rva, blob = v123_drr[name]
        check_zero_overlap(rva, rva + len(blob), f"[v123 DRR] {name}")
        fo = pe.get_offset_from_rva(rva)
        assert fo is not None
        if name != "SWITCH_HX8874_FPS":
            assert bytes(buf[fo : fo + len(blob)]) == b"\x00" * len(blob)
        else:
            assert struct.unpack_from("<I", buf, fo)[0] == 0xA9BC7BFD
            assert struct.unpack_from("<I", buf, fo + SWITCH_FPS_LEN - 4)[0] == 0xD65F03C0
        buf[fo : fo + len(blob)] = blob

    # 4. Run np05j_re_mcp preflight audit across ALL patch ranges
    print(f"[4/8] Running np05j_re_mcp preflight audit across all {len(checked_ranges)} patch ranges...")
    pe_re = re_mcp.PEImage(str(SRC_V78_SYS))
    re_dvrt = pe_re.dvrt_info()
    iat_rva, iat_sz = pe_re.dirs.get("IAT", (0, 0))
    direct_audit_rvas = {
        VA_TRY_WRITE - image_base,
        VA_TRY_READ - image_base,
        VA_VED_PIL_UNLOAD_CALL - image_base,
        RVA_SEAMLESS_HOOK,
        RVA_POSTMODE_HOOK,
        RVA_SWITCH_FPS,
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
        audit_records.append({"label": label, "rva": f"0x{rva_start:06x}", "byte_len": blen, "safe_for_patch": safe})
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
    print(f"[5/8] Verified 13-section PE (pre-sign CheckSum=0x{chk:08x}, DVRT 12:0x30B0 intact)")

    print(f"[6/8] Cloning untouched 65-file v123 package -> {OUT_DIR} & signing qcdxkm8480.sys v124...")
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    skip_rels = {"qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"}
    for src_f in sorted(SRC_V123_DIR.rglob("*"), key=lambda p: str(p.relative_to(SRC_V123_DIR)).lower()):
        if not src_f.is_file():
            continue
        rel = src_f.relative_to(SRC_V123_DIR)
        assert "av1e" not in rel.as_posix().lower()
        if rel.as_posix() in skip_rels:
            continue
        dst_f = OUT_DIR / rel
        dst_f.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_f, dst_f)

    sign_pe_with_np05j_ca(
        out_unsigned,
        OUT_SYS,
        f"NP05J SM8750P EL1 qcdxkm8480.sys v{DRIVER_VER_STR} (VPU35-v124-VP9-Encode-ColdRecov + DRR-ABC)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(OUT_SYS)])
    verify_standby_guard_disasm(OUT_SYS, va_disp_guard, sz_disp_guard)
    verify_dp_phy_v120_disasm(OUT_SYS, syms)
    signed_chk = verify_v124_capstone_and_invariants(OUT_SYS, syms)
    unicorn_passed = verify_unicorn_drr_suite(OUT_SYS)
    sys_sha = sha256_file(OUT_SYS)
    print(f"      qcdxkm8480.sys v124 SHA256 = {sys_sha} ({OUT_SYS.stat().st_size:,} B, CheckSum=0x{signed_chk:08X})")

    print("[7/8] Updating qcdx8480.inf (DriverVer .124) & rebuilding CatalogVersion 2.0 qcdx8480.cat...")
    inf_v123_txt, inf_enc = read_inf_raw(SRC_V123_DIR / "qcdx8480.inf")
    assert inf_enc == "utf-16le-bom"
    inf_v124_txt = transform_v124_inf(inf_v123_txt)
    out_inf = OUT_DIR / "qcdx8480.inf"
    write_inf_raw(out_inf, inf_v124_txt, inf_enc)
    rt_txt, rt_enc = read_inf_raw(out_inf)
    assert rt_enc == "utf-16le-bom" and rt_txt.replace("\r\n", "\n") == inf_v124_txt.replace("\r\n", "\n")

    INF_DIFF_PATH.write_text(
        "".join(
            difflib.unified_diff(
                inf_v123_txt.replace("\r\n", "\n").splitlines(keepends=True),
                inf_v124_txt.replace("\r\n", "\n").splitlines(keepends=True),
                fromfile="out/qcdx8480_prod_v123/qcdx8480.inf",
                tofile="out/qcdx8480_prod_v124/qcdx8480.inf",
            )
        ),
        encoding="utf-8",
    )

    main_hwids = extract_inf_hwids(inf_v124_txt)
    main_entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    assert len(main_entries) == 61
    out_cat = OUT_DIR / "qcdx8480.cat"
    build_signed_cat_v2(main_entries, main_hwids, str(out_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    print("[8/8] Verifying CatalogVersion 2.0 membership on ALL 40/40 PEs + 21/21 non-PEs + CRD + v123 immutability...")
    run_ossl(["verify", "-CAfile", str(CA_CRT), "-in", str(out_cat)])
    run_ossl(["verify", "-CAfile", str(CA_CRT), "-in", str(OUT_DIR / "qcdxext_crd8480" / "qcdxext_crd8480.cat")])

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

    all_v124_files = sorted([p for p in OUT_DIR.rglob("*") if p.is_file()], key=lambda x: str(x.relative_to(OUT_DIR)).lower())
    all_v123_rels = sorted([p.relative_to(SRC_V123_DIR).as_posix() for p in SRC_V123_DIR.rglob("*") if p.is_file()], key=str.lower)
    assert [p.relative_to(OUT_DIR).as_posix() for p in all_v124_files] == all_v123_rels and len(all_v124_files) == 65

    changed_files = []
    sha_lines = []
    for p in all_v124_files:
        rel = p.relative_to(OUT_DIR).as_posix()
        d124 = sha256_file(p)
        d123 = sha256_file(SRC_V123_DIR / rel)
        sha_lines.append(f"{d124}  {rel}")
        if d124 != d123:
            changed_files.append(rel)
    assert sorted(changed_files) == sorted(skip_rels), f"Unexpected changed files vs v123: {changed_files}"

    # Post-build v123 immutability check
    assert sha256_file(SRC_V123_DIR / "qcdxkm8480.sys") == EXPECTED_V123_SYS_SHA256
    assert sha256_file(SRC_V123_DIR / "qcdx8480.inf") == EXPECTED_V123_INF_SHA256
    assert sha256_file(SRC_V123_DIR / "qcdx8480.cat") == EXPECTED_V123_CAT_SHA256

    SHA256SUMS_PATH.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    AUDIT_JSON.write_text(
        json.dumps(
            {
                "target_version": DRIVER_VER_STR,
                "target_date": DRIVER_DATE,
                "output_dir": str(OUT_DIR),
                "total_files": len(all_v124_files),
                "changed_files_vs_v123": sorted(changed_files),
                "unicorn_drr_tests_passed": unicorn_passed,
                "qcdxkm8480_sys": {
                    "size": OUT_SYS.stat().st_size,
                    "sha256": sys_sha,
                    "presign_checksum": f"0x{chk:08x}",
                    "signed_checksum": f"0x{signed_chk:08x}",
                    "xlat_blob_bytes": len(xlat_blob),
                    "xlat_headroom_bytes": XLAT_MAX_SIZE_O2 - len(xlat_blob),
                },
                "qcdx8480_inf": {"size": out_inf.stat().st_size, "sha256": sha256_file(out_inf)},
                "qcdx8480_cat": {"size": out_cat.stat().st_size, "sha256": sha256_file(out_cat)},
                "preflight_audit": {
                    "total_sites": len(audit_records),
                    "direct_tool_patch_preflight_audit_sites": direct_mcp_verified,
                    "all_safe_for_patch": all(r["safe_for_patch"] for r in audit_records),
                },
            },
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )

    print(
        f"\nDONE: NP05J qcdx8480 v{DRIVER_VER_STR} built & verified!\n"
        f"  Package dir:     {OUT_DIR} (65 files: 40/40 PE -catalog PASS, 21/21 non-PE PASS, CRD PASS)\n"
        f"  Changed vs v123: 3 files ({', '.join(sorted(changed_files))}); 62/65 bit-identical to v123\n"
        f"  Unicorn DRR:     {unicorn_passed}/{unicorn_passed} tests PASSED\n"
        f"  qcdxkm8480.sys:  {sys_sha} ({OUT_SYS.stat().st_size:,} B, CheckSum=0x{signed_chk:08X})\n"
        f"  qcdx8480.inf:    {sha256_file(out_inf)} ({out_inf.stat().st_size:,} B)\n"
        f"  qcdx8480.cat:    {sha256_file(out_cat)} ({out_cat.stat().st_size:,} B)\n"
        f"  Audit JSON:      {AUDIT_JSON}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
