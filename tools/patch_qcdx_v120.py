#!/usr/bin/env python3
"""
patch_qcdx_v120.py — Fail-Closed Production Path B + USB-C DP 1.4 Alt-Mode Builder
for NP05J SM8750 (qcdx8480 v32.0.181.120).

Preserves 100% of verified v32.0.181.119 (Path B KMD + VPU35 v119 + OLED/DRR +
StandbyGuard + 3nm DP PHY v2 [72/72 regs] + DPTX0 clk 0x8200 + HPD OUT 0x91 +
VM-P0-1 + KM-02 + KM-03 + KM-10 + stripped ENGS+PMCL CRD + all 62 unchanged package files)
and applies ONLY the 3 binary-verified external DP0 (dispId=4 / EXTERNAL1) fixes:

  1. [DP-V120-1] dp_phy_3nm_xlat.c:
       - Dp3nm_MapAcpiEventToDispId: map ACPI Notify 0x90/0x91/0x94/0x95/0x96 -> dispId=4U
         (EXTERNAL1 / DP0, BIT17=1) instead of dispId=1U (INTERNAL DSI0 OLED, BIT16=1/BIT17=0).
       - Dp3nm_HookSetHpdInfo: match dispId==4U instead of dispId==1U.
  2. [DP-V120-2] VA 0x1401A7E44 (FOff 0x1A6444): bl 0x1401a7568 -> bl Dp3nm_HookInitPanelParser
       - Clears stale gDpXmlConnType (0x1405c9358) & gDpXmlColorFmt (0x1405c935c) before
         OrigInitPanelParser(dispId) so EXTERNAL2..6 (dispId 5,6,8,9,10) never inherit stale
         DP0 values (ZERO ghost targets!).
       - When dispId==4U and DSDT GPU0.ROE1 XML is absent, populates Qualcomm's own
         XML_TagDefType[15..16] defaults: DPConnectionType=0x11 (MDP_DISPLAY_CONNECT_DP_0)
         and DPColorFormat=0x03 (RGB_888_24BPP), preventing sub_1401448b0(4) from zeroing
         0x1405809f0[4] and enabling WDDM TargetId=1 (EXTERNAL1) without editing DSDT.
  3. [DP-V120-3] Restore QDI_DriverFStateChangeNotify Branch B (EXTERNAL DISPLAYS ONLY,
     guarded by 0x140062714: tbz w8, #0x11; Primary OLED Branch A 0x1400625f0..0x1400626f8
     stays 100% UNTOUCHED!) to pristine Qualcomm stock:
       - VA 0x140062720 (FOff 0x060D20): b #0x140062758  -> mov w0, #1   (0x52800020)
         (restores OpenPanelDriver(4) + BIT 1 of [gMdpPanelInfo[4]+0x3b18] required by HPD IN!)
       - VA 0x140062764 (FOff 0x060D64): b #0x1402c8c80  -> b #0x1400628d8 (0x1400005D)
       - VA 0x140062784 (FOff 0x060D84): nop             -> str w8, [x22, #0x3b18] (0xB93B1AC8)
       - VA 0x1400627A4 (FOff 0x060DA4): b #0x1400628d8  -> mov w0, w24  (0x2A1803E0)

Outputs:
  - Complete signed 65-file package: /home/antigravity/np05j-woa/out/qcdx8480_prod_v120/
  - Metadata / diffs / SHA256SUMS.txt / audit JSON (outside catalog tree):
      /home/antigravity/np05j-woa/scratch/qcdx_v120_work/

NEVER modifies out/qcdx8480_prod_v119/, extracted/, DSDT.asl, UEFI images, or legacy patch scripts.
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
SRC_V119_DIR = ROOT / "out" / "qcdx8480_prod_v119"
XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat"
WORK_DIR = ROOT / "scratch" / "qcdx_v120_work"
BUILD_DIR = WORK_DIR / "xlat_build"
OUT_DIR = ROOT / "out" / "qcdx8480_prod_v120"
OUT_CRD_DIR = OUT_DIR / "qcdxext_crd8480"
OUT_SYS = OUT_DIR / "qcdxkm8480.sys"
AUDIT_JSON = WORK_DIR / "v120_preflight_audit.json"
SHA256SUMS_PATH = WORK_DIR / "SHA256SUMS.txt"
INF_DIFF_PATH = WORK_DIR / "qcdx8480_inf_v119_to_v120.diff"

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
    parse_fixed_file_info,
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()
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
    DP3NM_ALL_SYMS,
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

# ============================================================================
# v120 Version & Baseline Invariants
# ============================================================================
DRIVER_DATE = "12/21/2026"
DRIVER_VER_STR = "32.0.181.120"
VER_LS_NEW = 0x00B50078  # 181.120

DP_XLAT_VERSION_V120 = 3
# bit0=PeSwFix, bit1=Cdiv8200, bit2=HpdOut91, bit3=QmpMask,
# bit4=DispId4Fix, bit5=Dp0XmlDefault0x11, bit6=ExtFStateRestore
DP_XLAT_FEATURES_V120 = 0x0000007F

EXPECTED_V119_INF_SHA256 = "c4c7bbfd1aab2aa19c2ec1f0f426b9c4250449317dfb4c9c3ba57c4c1c85cfb8"
EXPECTED_V119_SYS_SHA256 = "266569ec84429a749a5e4e35cb9516fd93be1614b2a5846f45f454ea5b1643ec"

# ============================================================================
# NEW v120 External DP0 (dispId=4 / EXTERNAL1) KMD Patch Sites
# ============================================================================
# Fix #2: Hook initializePanelParser(dispId) call inside DPDriver_DrvInstall (sole caller in .text)
VA_ORIG_INIT_PANEL_PARSER = IMAGE_BASE + 0x1A7568
VA_DP_XML_CONN_TYPE       = IMAGE_BASE + 0x5C9358  # XML_TagDefType[15] DPConnectionType (default 0x11)
VA_DP_XML_COLOR_FMT       = IMAGE_BASE + 0x5C935C  # XML_TagDefType[16] DPColorFormat    (default 0x03)
VA_INIT_PANEL_PARSER_CALL = IMAGE_BASE + 0x1A7E44
ORIG_INIT_PANEL_PARSER_BL = 0x97FFFDC9  # bl #0x1401a7568

# Fix #3: Restore QDI_DriverFStateChangeNotify Branch B (EXTERNAL DISPLAYS ONLY, BIT 17=1)
# (Primary OLED Branch A @ 0x1400625f0..0x1400626f8 remains 100% UNTOUCHED!)
VA_EXT_FSTATE_WAKE_SKIP   = IMAGE_BASE + 0x062720
ORIG_EXT_FSTATE_WAKE_SKIP = 0x1400000E  # b #0x140062758 (legacy [P8c3] skip)
NEW_EXT_FSTATE_WAKE_SKIP  = 0x52800020  # mov w0, #1     (pristine stock)

VA_EXT_FSTATE_WAKE_RET    = IMAGE_BASE + 0x062764
ORIG_EXT_FSTATE_WAKE_RET  = 0x14099947  # b #0x1402c8c80 (legacy v53 OLED cave)
NEW_EXT_FSTATE_WAKE_RET   = 0x1400005D  # b #0x1400628d8 (pristine stock)

VA_EXT_FSTATE_OFF_BIT2    = IMAGE_BASE + 0x062784
ORIG_EXT_FSTATE_OFF_BIT2  = ARM64_NOP   # nop            (legacy [P8c3] nop)
NEW_EXT_FSTATE_OFF_BIT2   = 0xB93B1AC8  # str w8, [x22, #0x3b18] (pristine stock)

VA_EXT_FSTATE_OFF_SKIP    = IMAGE_BASE + 0x0627A4
ORIG_EXT_FSTATE_OFF_SKIP  = 0x1400004D  # b #0x1400628d8 (legacy [P8c3] skip)
NEW_EXT_FSTATE_OFF_SKIP   = 0x2A1803E0  # mov w0, w24    (pristine stock)

# Primary OLED Branch A Invariants (MUST remain 100% UNTOUCHED!)
OLED_BRANCH_A_INVARIANTS = (
    (IMAGE_BASE + 0x062624, 0x140000AD, "b #0x1400628d8 (Primary OLED F3 skip)"),
    (IMAGE_BASE + 0x0626AC, 0x1400000D, "b #0x1400626e0 (Primary OLED F0 fast-wake)"),
    (IMAGE_BASE + 0x0626F8, 0x14099962, "b #0x1402c8c80 (Primary OLED wake cave)"),
)

DP3NM_V120_ALL_SYMS = tuple(DP3NM_ALL_SYMS) + ("Dp3nm_HookInitPanelParser",)


def run_ossl(args: list[str]) -> str:
    res = subprocess.run(["osslsigncode", *args], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"osslsigncode {' '.join(args)} FAILED (rc={res.returncode}):\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout


def compile_and_audit_xlat_v120() -> tuple[bytes, dict[str, tuple[int, int]]]:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    obj_vpu = BUILD_DIR / "vpu_c2_xlat.o"
    obj_dp = BUILD_DIR / "dp_phy_3nm_xlat.o"
    elf = BUILD_DIR / "xlat_v120.elf"
    flat = BUILD_DIR / "xlat_v120.bin"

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
        raise RuntimeError(f"FAIL-CLOSED: relocations found in xlat_v120.elf!\n{rel_out}")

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
        f"  [BUILD] xlat_v120.bin (-O2) = {len(blob):,} bytes (0x{len(blob):x} <= 0x{XLAT_MAX_SIZE_O2:x}), "
        f"0 relocs, 0 x18, 0 FP/SIMD | VPU v119 + StandbyGuard + 11 DP3NM v120 symbols verified"
    )
    for s in DP3NM_V120_ALL_SYMS:
        va, sz = syms[s]
        print(f"          {s:28s} @ 0x{va:09x} ({sz:4d} B)")
    return blob, syms


def verify_dp_phy_v120_disasm(sys_path: Path, syms: dict[str, tuple[int, int]]) -> None:
    """Verify all 18 v118 DP sites + 5 new v120 DP0 sites + dispId=4 semantics + OLED Branch A intact."""
    pe_v = pefile.PE(str(sys_path), fast_load=False)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    try:
        # 1. DP PHY PA/Size @ 0x57eaf8
        fo_res = pe_v.get_offset_from_rva(RVA_DP_PHY_RES)
        pa, sz = struct.unpack_from("<II", pe_v.__data__, fo_res)
        assert (pa, sz) == (0x088E8000, 0x00004000), f"Bad DP PHY res: (0x{pa:x}, 0x{sz:x})"

        # 2. DPTX0 link dpin clk @ 0x57c85c == 0x8200
        fo_clk = pe_v.get_offset_from_rva(RVA_DPTX0_LINK_DPIN_CLK)
        clk_val = struct.unpack_from("<I", pe_v.__data__, fo_clk)[0]
        assert clk_val == NEW_DPTX0_LINK_DPIN_CLK, f"Bad DPTX0 clk @ 0x57c85c: 0x{clk_val:x}"

        # 3. HAL_DP_PhyFxnsInit version gate NOP @ 0x205278
        fo_vg = pe_v.get_offset_from_rva(VA_DP_VER_GATE - IMAGE_BASE)
        ins_vg = list(md.disasm(pe_v.__data__[fo_vg : fo_vg + 4], VA_DP_VER_GATE))[0]
        assert ins_vg.mnemonic == "nop", f"Bad version gate @ 0x205278: {ins_vg.mnemonic} {ins_vg.op_str}"

        # 4. 8/8 HAL_DP_PhyFxnTable redirects -> .xlat
        for rva, sym_name, _ in DP3NM_HAL_HOOKS:
            va = IMAGE_BASE + rva
            fo = pe_v.get_offset_from_rva(rva)
            ins = list(md.disasm(pe_v.__data__[fo : fo + 4], va))[0]
            exp_tgt = syms[sym_name][0]
            assert ins.mnemonic == "b" and int(ins.op_str.lstrip("#"), 16) == exp_tgt, (
                f"Bad HAL redirect @ 0x{va:x}: {ins.mnemonic} {ins.op_str} != b 0x{exp_tgt:x}"
            )

        # 5. ACPI HPD IN/OUT table + masks + hooks
        fo_map = pe_v.get_offset_from_rva(VA_ACPI_MAP_ENTRY - IMAGE_BASE)
        ins_map = list(md.disasm(pe_v.__data__[fo_map : fo_map + 4], VA_ACPI_MAP_ENTRY))[0]
        assert ins_map.mnemonic == "b" and int(ins_map.op_str.lstrip("#"), 16) == syms["Dp3nm_MapAcpiEventToDispId"][0]

        fo_in_mask = pe_v.get_offset_from_rva(VA_ACPI_HPD_IN_MASK - IMAGE_BASE)
        assert struct.unpack_from("<Q", pe_v.__data__, fo_in_mask)[0] == NEW_ACPI_HPD_IN_MASK

        fo_sub = pe_v.get_offset_from_rva(VA_ACPI_HPD_OUT_SUB - IMAGE_BASE)
        ins_sub = list(md.disasm(pe_v.__data__[fo_sub : fo_sub + 4], VA_ACPI_HPD_OUT_SUB))[0]
        assert ins_sub.mnemonic == "sub" and ins_sub.op_str == "w8, w1, #0x91"

        fo_cmp = pe_v.get_offset_from_rva(VA_ACPI_HPD_OUT_CMP - IMAGE_BASE)
        ins_cmp = list(md.disasm(pe_v.__data__[fo_cmp : fo_cmp + 4], VA_ACPI_HPD_OUT_CMP))[0]
        assert ins_cmp.mnemonic == "cmp" and ins_cmp.op_str == "w8, #0x3f"

        fo_out_mask = pe_v.get_offset_from_rva(VA_ACPI_HPD_OUT_MASK - IMAGE_BASE)
        assert struct.unpack_from("<Q", pe_v.__data__, fo_out_mask)[0] == NEW_ACPI_HPD_OUT_MASK

        exp_hpd = syms["Dp3nm_HookSetHpdInfo"][0]
        for call_va in (VA_MDP_SET_HPD_IN_CALL, VA_MDP_SET_HPD_OUT_CALL):
            fo_hpd = pe_v.get_offset_from_rva(call_va - IMAGE_BASE)
            ins_hpd = list(md.disasm(pe_v.__data__[fo_hpd : fo_hpd + 4], call_va))[0]
            assert ins_hpd.mnemonic == "bl" and int(ins_hpd.op_str.lstrip("#"), 16) == exp_hpd

        # 6. [DP-V120-1] Verify Dp3nm_MapAcpiEventToDispId returns #4 (NEVER #1!) & Dp3nm_HookSetHpdInfo checks #4
        va_m, sz_m = syms["Dp3nm_MapAcpiEventToDispId"]
        fo_m = pe_v.get_offset_from_rva(va_m - IMAGE_BASE)
        map_insns = list(md.disasm(pe_v.__data__[fo_m : fo_m + sz_m], va_m))
        map_asm = [f"{i.mnemonic} {i.op_str}" for i in map_insns]
        assert any(a == "mov w0, #4" for a in map_asm), f"Dp3nm_MapAcpiEventToDispId missing 'mov w0, #4': {map_asm}"
        assert not any(a == "mov w0, #1" for a in map_asm), f"Dp3nm_MapAcpiEventToDispId still has 'mov w0, #1': {map_asm}"

        va_hk, sz_hk = syms["Dp3nm_HookSetHpdInfo"]
        fo_hk = pe_v.get_offset_from_rva(va_hk - IMAGE_BASE)
        hk_insns = list(md.disasm(pe_v.__data__[fo_hk : fo_hk + sz_hk], va_hk))
        hk_asm = [f"{i.mnemonic} {i.op_str}" for i in hk_insns]
        hk_targets = {int(i.op_str.lstrip("#"), 16) for i in hk_insns if i.mnemonic in ("b", "bl")}
        assert 0x140136098 in hk_targets, f"Dp3nm_HookSetHpdInfo missing OrigMdpSetHpdInfo (0x140136098): {hk_targets}"
        assert any("cmp w0, #4" in a for a in hk_asm), f"Dp3nm_HookSetHpdInfo missing 'cmp w0, #4': {hk_asm[:10]}"

        # 7. [DP-V120-2] Verify VA 0x1401A7E44 -> bl Dp3nm_HookInitPanelParser + body calls 0x1401a7568 & writes 0x11/0x03
        exp_ip = syms["Dp3nm_HookInitPanelParser"][0]
        fo_ip_call = pe_v.get_offset_from_rva(VA_INIT_PANEL_PARSER_CALL - IMAGE_BASE)
        ins_ip_call = list(md.disasm(pe_v.__data__[fo_ip_call : fo_ip_call + 4], VA_INIT_PANEL_PARSER_CALL))[0]
        assert ins_ip_call.mnemonic == "bl" and int(ins_ip_call.op_str.lstrip("#"), 16) == exp_ip, (
            f"Bad BL at 0x1401a7e44: {ins_ip_call.mnemonic} {ins_ip_call.op_str}"
        )
        va_ip, sz_ip = syms["Dp3nm_HookInitPanelParser"]
        fo_ip = pe_v.get_offset_from_rva(va_ip - IMAGE_BASE)
        ip_insns = list(md.disasm(pe_v.__data__[fo_ip : fo_ip + sz_ip], va_ip))
        ip_asm = [f"{i.mnemonic} {i.op_str}" for i in ip_insns]
        ip_targets = {int(i.op_str.lstrip("#"), 16) for i in ip_insns if i.mnemonic in ("b", "bl")}
        assert VA_ORIG_INIT_PANEL_PARSER in ip_targets, f"Dp3nm_HookInitPanelParser missing OrigInitPanelParser: {ip_targets}"
        assert any("#0x1405c9000" in a for a in ip_asm), f"Dp3nm_HookInitPanelParser missing page 0x1405c9000: {ip_asm}"
        assert any("#0x11" in a for a in ip_asm) and any("#3" in a for a in ip_asm), (
            f"Dp3nm_HookInitPanelParser missing 0x11/0x03 defaults: {ip_asm}"
        )

        # 8. [DP-V120-3] Verify Branch B External F-state restored & Primary OLED Branch A 100% untouched!
        for va, exp_w, exp_mn, exp_op in (
            (VA_EXT_FSTATE_WAKE_SKIP, NEW_EXT_FSTATE_WAKE_SKIP, "mov", "w0, #1"),
            (VA_EXT_FSTATE_WAKE_RET,  NEW_EXT_FSTATE_WAKE_RET,  "b",   "#0x1400628d8"),
            (VA_EXT_FSTATE_OFF_BIT2,  NEW_EXT_FSTATE_OFF_BIT2,  "str", "w8, [x22, #0x3b18]"),
            (VA_EXT_FSTATE_OFF_SKIP,  NEW_EXT_FSTATE_OFF_SKIP,  "mov", "w0, w24"),
        ):
            fo = pe_v.get_offset_from_rva(va - IMAGE_BASE)
            w = struct.unpack_from("<I", pe_v.__data__, fo)[0]
            ins = list(md.disasm(pe_v.__data__[fo : fo + 4], va))[0]
            assert w == exp_w and ins.mnemonic == exp_mn and ins.op_str == exp_op, (
                f"Bad Branch B site @ 0x{va:x}: 0x{w:08x} ({ins.mnemonic} {ins.op_str})"
            )

        for va, exp_w, desc in OLED_BRANCH_A_INVARIANTS:
            fo = pe_v.get_offset_from_rva(va - IMAGE_BASE)
            w = struct.unpack_from("<I", pe_v.__data__, fo)[0]
            assert w == exp_w, f"Primary OLED Branch A invariant BROKEN @ 0x{va:x} ({desc}): 0x{w:08x} != 0x{exp_w:08x}"

        # 9. DP_XLAT_SLOT header @ 0x6EE140 (v3 + FeatureFlags=0x7F)
        crt_sec = [s for s in pe_v.sections if s.Name.rstrip(b"\x00") == b".CRT"][0]
        assert crt_sec.Misc_VirtualSize == 0x1C0 and crt_sec.Characteristics == 0xC8000040
        fo_slot = pe_v.get_offset_from_rva(VA_DP_XLAT_SLOT - IMAGE_BASE)
        magic, ver = struct.unpack_from("<II", pe_v.__data__, fo_slot)
        feat = struct.unpack_from("<I", pe_v.__data__, fo_slot + 0x7C)[0]
        assert (magic, ver, feat) == (DP_XLAT_MAGIC, DP_XLAT_VERSION_V120, DP_XLAT_FEATURES_V120), (
            f"DP_XLAT_SLOT mismatch: magic=0x{magic:08x} ver={ver} feat=0x{feat:08x}"
        )

        print(
            "  [PASS] DP 3nm Combo PHY + External DP0 v120 verified:\n"
            "         - 18/18 v118 3nm PHY/clock/HPD-IN+OUT sites intact\n"
            "         - [DP-V120-1] MapAcpiEvent->dispId=4U (0 'mov w0,#1'), HookSetHpdInfo checks dispId==4U -> 0x140136098\n"
            "         - [DP-V120-2] 0x1401A7E44 -> bl Dp3nm_HookInitPanelParser (0x1401a7568 + 0x1405c9358=0x11/0x1405c935c=0x03)\n"
            "         - [DP-V120-3] Branch B External F-state restored (0x62720/0x62764/0x62784/0x627a4); Primary OLED Branch A 100% untouched\n"
            "         - DP_XLAT_SLOT ('DP3N' v3 FeatureFlags=0x7F @ 0x1406ee140)"
        )
    finally:
        pe_v.close()


def verify_v119_and_v120_kmd_invariants(
    sys_path: Path, syms: dict[str, tuple[int, int]]
) -> int:
    """Verify PE version 32.0.181.120, CheckSum, DVRT, v119 P0/P1/P2, Path B, and all VPU hooks."""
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
            f"  [PASS] v120 PE + v119 P0/P1/P2 + Path B + VPU invariants verified: "
            f"Ver={DRIVER_VER_STR}, CheckSum=0x{signed_chk:08X}, 13 sections, DVRT 12:0x30B0 intact"
        )
        return signed_chk
    finally:
        pe_v.close()


def main() -> int:
    if not SRC_V78_SYS.is_file():
        print(f"ERROR: source v78 KMD missing: {SRC_V78_SYS}", file=sys.stderr)
        return 1
    if not SRC_V119_DIR.is_dir():
        print(f"ERROR: source v119 prod dir missing: {SRC_V119_DIR}", file=sys.stderr)
        return 1

    # Fail-closed verification of read-only v119 inputs
    v119_inf_sha = sha256_file(SRC_V119_DIR / "qcdx8480.inf")
    v119_sys_sha = sha256_file(SRC_V119_DIR / "qcdxkm8480.sys")
    assert v119_inf_sha == EXPECTED_V119_INF_SHA256, f"v119 INF SHA mismatch: {v119_inf_sha}"
    assert v119_sys_sha == EXPECTED_V119_SYS_SHA256, f"v119 SYS SHA mismatch: {v119_sys_sha}"

    WORK_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    print("[1/8] Compiling & auditing -O2 standalone ARM64 .xlat (VPU35 v119 + StandbyGuard + 3nm DP PHY v120)...")
    xlat_blob, syms = compile_and_audit_xlat_v120()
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

    print(f"[2/8] Preparing pristine v78 KMD copy in {BUILD_DIR} (v119/extracted/DSDT untouched)...")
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

    print("[3/8] Applying 100% of v119 Path B KMD + NEW v120 External DP0 (dispId=4) patches...")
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

    # 3i. NEW v120 External DP0 (dispId=4 / EXTERNAL1) KMD patches (5 sites)
    va_ip_hook = syms["Dp3nm_HookInitPanelParser"][0]
    patch_word(
        VA_INIT_PANEL_PARSER_CALL,
        ORIG_INIT_PANEL_PARSER_BL,
        enc_bl(VA_INIT_PANEL_PARSER_CALL, va_ip_hook),
        f"[DP-V120-2] DPDriver_DrvInstall initializePanelParser -> bl Dp3nm_HookInitPanelParser (0x{va_ip_hook:x})",
    )
    patch_word(
        VA_EXT_FSTATE_WAKE_SKIP,
        ORIG_EXT_FSTATE_WAKE_SKIP,
        NEW_EXT_FSTATE_WAKE_SKIP,
        "[DP-V120-3a] Branch B (EXT-only) F0 wake: restore mov w0, #1 (enables OpenPanelDriver + BIT1)",
    )
    patch_word(
        VA_EXT_FSTATE_WAKE_RET,
        ORIG_EXT_FSTATE_WAKE_RET,
        NEW_EXT_FSTATE_WAKE_RET,
        "[DP-V120-3b] Branch B (EXT-only) F0 tail: restore b #0x1400628d8",
    )
    patch_word(
        VA_EXT_FSTATE_OFF_BIT2,
        ORIG_EXT_FSTATE_OFF_BIT2,
        NEW_EXT_FSTATE_OFF_BIT2,
        "[DP-V120-3c] Branch B (EXT-only) F3 off: restore str w8, [x22, #0x3b18]",
    )
    patch_word(
        VA_EXT_FSTATE_OFF_SKIP,
        ORIG_EXT_FSTATE_OFF_SKIP,
        NEW_EXT_FSTATE_OFF_SKIP,
        "[DP-V120-3d] Branch B (EXT-only) F3 teardown: restore mov w0, w24",
    )

    print(
        f"  [PASS] Zero-Overlap Guard: {len(checked_ranges)} ranges x "
        f"(DVRT={len(prot['dvrt_ranges'])}, .reloc={len(prot['reloc_ranges'])}, "
        f"IAT={len(prot['iat_ranges'])}, GFIDS={len(cfg_rvas)} [9 whitelisted CFG entries]) = 0 unexpected overlaps!"
    )

    # 4. Run np05j_re_mcp preflight audit across ALL patch ranges + direct tool_patch_preflight_audit on ALL 5 new v120 sites!
    print(f"[4/8] Running np05j_re_mcp preflight audit across all {len(checked_ranges)} v120 patch ranges...")
    pe_re = re_mcp.PEImage(str(SRC_V78_SYS))
    re_dvrt = pe_re.dvrt_info()
    iat_rva, iat_sz = pe_re.dirs.get("IAT", (0, 0))
    direct_audit_rvas = {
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
    print(f"[5/8] Verified 13-section PE (pre-sign CheckSum=0x{chk:08x}, DVRT 12:0x30B0 intact)")

    # 6. Clone complete 65-file v119 prod package -> out/qcdx8480_prod_v120/ (isolated copies, NO hardlinks!)
    print(f"[6/8] Cloning untouched 65-file v119 package -> {OUT_DIR} & signing qcdxkm8480.sys v120...")
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_CRD_DIR.mkdir(parents=True, exist_ok=True)

    for src_f in sorted(SRC_V119_DIR.rglob("*"), key=lambda p: str(p.relative_to(SRC_V119_DIR)).lower()):
        if not src_f.is_file():
            continue
        rel = src_f.relative_to(SRC_V119_DIR)
        if rel.as_posix() in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            continue
        dst_f = OUT_DIR / rel
        dst_f.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_f, dst_f)

    # Leaf-sign qcdxkm8480.sys v120 directly into OUT_DIR
    sign_pe_with_np05j_ca(
        out_unsigned,
        OUT_SYS,
        f"NP05J SM8750 EL1 qcdxkm8480.sys v{DRIVER_VER_STR} (PathB + VPU35-v119 + OLED/DRR + StandbyGuard + DP1.4-3nmPHY-v120)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(OUT_SYS)])
    verify_simulation_v102(OUT_SYS)
    verify_standby_guard_disasm(OUT_SYS, va_disp_guard, sz_disp_guard)
    verify_dp_phy_v120_disasm(OUT_SYS, syms)
    signed_chk = verify_v119_and_v120_kmd_invariants(OUT_SYS, syms)
    sys_sha = sha256_file(OUT_SYS)
    print(f"      qcdxkm8480.sys v120 SHA256 = {sys_sha} ({OUT_SYS.stat().st_size:,} B, CheckSum=0x{signed_chk:08X})")

    # 7. Bump qcdx8480.inf (strictly 1-line DriverVer change; UTF-16LE+BOM+CRLF) + rebuild qcdx8480.cat
    print("[7/8] Bumping qcdx8480.inf -> 12/21/2026,32.0.181.120 & rebuilding CatalogVersion 2.0 qcdx8480.cat...")
    inf_v119_txt, inf_enc = read_inf_raw(SRC_V119_DIR / "qcdx8480.inf")
    assert inf_enc == "utf-16le-bom", f"Unexpected v119 INF encoding: {inf_enc}"
    old_ver_line = "DriverVer = 12/20/2026,32.0.181.119"
    new_ver_line = f"DriverVer = {DRIVER_DATE},{DRIVER_VER_STR}"
    assert inf_v119_txt.count(old_ver_line) == 1, "Expected exactly 1 DriverVer line in v119 qcdx8480.inf!"
    inf_v120_txt = inf_v119_txt.replace(old_ver_line, new_ver_line, 1)

    out_inf = OUT_DIR / "qcdx8480.inf"
    write_inf_raw(out_inf, inf_v120_txt, inf_enc)
    rt_txt, rt_enc = read_inf_raw(out_inf)
    assert rt_enc == "utf-16le-bom" and rt_txt.replace("\r\n", "\n") == inf_v120_txt.replace("\r\n", "\n")

    diff_inf = "".join(
        difflib.unified_diff(
            inf_v119_txt.replace("\r\n", "\n").splitlines(keepends=True),
            inf_v120_txt.replace("\r\n", "\n").splitlines(keepends=True),
            fromfile="out/qcdx8480_prod_v119/qcdx8480.inf",
            tofile="out/qcdx8480_prod_v120/qcdx8480.inf",
        )
    )
    INF_DIFF_PATH.write_text(diff_inf, encoding="utf-8")

    main_hwids = extract_inf_hwids(inf_v120_txt)
    main_entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    assert len(main_entries) == 61, f"Expected 61 catalog entries, got {len(main_entries)}"
    out_cat = OUT_DIR / "qcdx8480.cat"
    build_signed_cat_v2(main_entries, main_hwids, str(out_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    # 8. Full cryptographic & bit-identity verification across ALL 65 files
    print("[8/8] Verifying CatalogVersion 2.0 membership on ALL 40/40 PEs + 21/21 non-PEs + 3/3 CRD + bit-identity vs v119...")
    run_ossl(["verify", "-CAfile", str(CA_CRT), "-in", str(out_cat)])
    out_crd_cat = OUT_CRD_DIR / "qcdxext_crd8480.cat"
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
    assert len(pe_verified) == 40 and len(nonpe_verified) == 21, (
        f"Unexpected catalog split: {len(pe_verified)} PE, {len(nonpe_verified)} non-PE"
    )

    crd_cat_bytes = out_crd_cat.read_bytes()
    for fname in ("qcdxext_crd8480.inf", "qcdxkmext8480_CRD.bin"):
        p = OUT_CRD_DIR / fname
        assert flat_sha256(str(p)) in crd_cat_bytes and flat_sha1(str(p)) in crd_cat_bytes
        assert (fname.lower() + "\x00").encode("utf-16le") in crd_cat_bytes

    # Verify exact 65-file count and 62/65 bit-identical to v119 (only qcdxkm8480.sys, qcdx8480.inf, qcdx8480.cat changed)
    all_v120_files = sorted(
        [p for p in OUT_DIR.rglob("*") if p.is_file()],
        key=lambda x: str(x.relative_to(OUT_DIR)).lower(),
    )
    all_v119_rels = sorted(
        [p.relative_to(SRC_V119_DIR).as_posix() for p in SRC_V119_DIR.rglob("*") if p.is_file()],
        key=str.lower,
    )
    all_v120_rels = [p.relative_to(OUT_DIR).as_posix() for p in all_v120_files]
    assert all_v120_rels == all_v119_rels and len(all_v120_files) == 65

    changed_files = []
    unchanged_count = 0
    sha_lines = []
    manifest_rows = []
    for p in all_v120_files:
        rel = p.relative_to(OUT_DIR).as_posix()
        d120 = sha256_file(p)
        d119 = sha256_file(SRC_V119_DIR / rel)
        sha_lines.append(f"{d120}  {rel}")
        manifest_rows.append({"path": rel, "size": p.stat().st_size, "sha256": d120, "changed_vs_v119": d120 != d119})
        if d120 != d119:
            changed_files.append(rel)
        else:
            unchanged_count += 1
    assert sorted(changed_files) == ["qcdx8480.cat", "qcdx8480.inf", "qcdxkm8480.sys"], (
        f"Unexpected changed files vs v119: {changed_files}"
    )
    assert unchanged_count == 62

    SHA256SUMS_PATH.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")

    # Save comprehensive preflight & package audit JSON
    AUDIT_JSON.write_text(
        json.dumps(
            {
                "target_version": DRIVER_VER_STR,
                "target_date": DRIVER_DATE,
                "input_kmd_pe": str(SRC_V78_SYS),
                "input_kmd_sha256": sha256_file(SRC_V78_SYS),
                "baseline_v119_dir": str(SRC_V119_DIR),
                "output_dir": str(OUT_DIR),
                "total_files": len(all_v120_files),
                "changed_files_vs_v119": changed_files,
                "unchanged_bit_identical_vs_v119": unchanged_count,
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
                "dp3nm_symbols": {s: {"va": f"0x{syms[s][0]:09x}", "size": syms[s][1]} for s in DP3NM_V120_ALL_SYMS},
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
        f"  Package dir:    {OUT_DIR} (65 files: 40/40 PE -catalog PASS, 21/21 non-PE PASS, 3/3 CRD PASS)\n"
        f"  Changed vs v119: 3 files only ({', '.join(changed_files)}); 62/65 bit-identical to v119\n"
        f"  qcdxkm8480.sys: {sys_sha} ({OUT_SYS.stat().st_size:,} B, CheckSum=0x{signed_chk:08X})\n"
        f"  qcdx8480.inf:   {sha256_file(out_inf)} ({out_inf.stat().st_size:,} B)\n"
        f"  qcdx8480.cat:   {sha256_file(out_cat)} ({out_cat.stat().st_size:,} B)\n"
        f"  SHA256SUMS.txt: {SHA256SUMS_PATH}\n"
        f"  Audit JSON:     {AUDIT_JSON}\n"
        f"  INF diff:       {INF_DIFF_PATH}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
