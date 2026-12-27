#!/usr/bin/env python3
"""
patch_qcdx_v118.py — Fail-Closed Patcher for NP05J SM8750 (v32.0.181.118):
  - 100% of v117 (Iris VPU35 C2 HFIv2 + OLED/DRR + StandbyGuard GSIV 0x73 +
    DIRQL/fault-dump/deinit guards + 3nm DP PHY v112-v117 baseline)
  - NEW v32.0.181.118 [USB-C DisplayPort 1.4 Alt-Mode Production Fixes]:
    1. dp_phy_3nm_xlat.c v2 (DP_XLAT_VERSION=2, FeatureFlags=0x0F @ .CRT+0x1BC):
       - Fixed HAL_DP_PHY_CFG +0x0C/+0x10 field order (uVoltageSwingLevel / uPreEmphasisLevel)
       - Masked all QMP/DP-PHY read-modify-write paths (& 0x03U / & 0xFFU) for live SM8750
         byte-replicated 32-bit MMIO reads
       - Added uOverrideMode==0x10 (custom LUT) and uOverrideMode==2 (scale %) parity in SetupPeSw
       - Re-asserted TXn_TX_POL_INV = 0x0A after PHY_READY in Phase 2 (dp_catalog.c:561-565)
       - Extended Dp3nm_Power power-down to handle both PHY (bit0) and PLL (bit2) cleanly
       - Extended Dp3nm_HookSetHpdInfo to track both HPD IN (0x633fc) and HPD OUT (0x63128)
    2. RVA 0x57C85C (.data): disp_cc_mdss_dptx0_link_dpin_clk offset 0x838C -> 0x8200
       (SM8750 disp_cc_mdss_dptx0_link_div_clk_src)
    3. RVA 0x063098/0x06309C/0x064478 (.text): ACPI HPD OUT switch range + 64-bit bitmask
       (sub w8, w1, #0x93 -> #0x91; cmp w8, #0x3d -> #0x3f; mask 0x2000200000000001 ->
       0x8000800000000005) so Notify(\\_SB.GPU0, 0x91) cleanly tears down DP0 HPD!
    4. RVA 0x063128 (.text): HPD OUT bl OrigMdpSetHpdInfo -> bl Dp3nm_HookSetHpdInfo
  - Outputs self-contained, preflight-audited, leaf-signed driver package strictly under:
      /home/antigravity/np05j-woa/out/qcdxkm8480_v118/
    (NEVER modifies qcdx8480_v117 or Stage5_GpuAdreno830Full).
"""
from __future__ import annotations

import json
import re
import struct
import subprocess
import sys
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
SRC_V78 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v78"
DST_V118 = ROOT / "out" / "qcdxkm8480_v118"
XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat"
BUILD_DIR = ROOT / "scratch" / "dp_altmode_work" / "v118_build"
AUDIT_JSON = ROOT / "scratch" / "dp_altmode_work" / "v118_preflight_audit.json"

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
    sha256_file,
    stage_tree_hardlink_untouched,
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

DRIVER_DATE = "12/20/2026"
DRIVER_VER_STR = "32.0.181.118"
VER_LS_NEW = 0x00B50076  # 181.118

VA_VED_PIL_UNLOAD_CALL = IMAGE_BASE + 0x7E30D4
ORIG_VED_PIL_UNLOAD_BL = 0x97FFE0E5  # bl #0x1407db468 (VedPilUnload)

# All 4 preflight-audited BL VedInitVideoCore (0x1407db5f8) callers
VED_INIT_CORE_CALLS = (
    (IMAGE_BASE + 0x7648C,  0x941D945B, "[FIX-VPU-PRE-INIT-1] VedPostResetEngine -> bl XlatVedInitVideoCore"),
    (IMAGE_BASE + 0x89F54,  0x941D45A9, "[FIX-VPU-PRE-INIT-2] .text@0x89f54 -> bl XlatVedInitVideoCore"),
    (IMAGE_BASE + 0x7BBC54, 0x94007E69, "[FIX-VPU-PRE-INIT-3] PAGE@0x7bbc54 -> bl XlatVedInitVideoCore"),
    (IMAGE_BASE + 0x7BE0E8, 0x94007544, "[FIX-VPU-PRE-INIT-4] PAGE@0x7be0e8 -> bl XlatVedInitVideoCore"),
)
# All 3 preflight-audited BL VedProcessInterrupts (0x140085978) callers
VED_PROC_INTR_CALLS = (
    (IMAGE_BASE + 0x703CC,  0x9400556B, "[FIX-VPU-IRQ-GUARD-1] .text@0x703cc -> bl XlatVedProcessInterrupts"),
    (IMAGE_BASE + 0x70FBC,  0x9400526F, "[FIX-VPU-IRQ-GUARD-2] .text@0x70fbc -> bl XlatVedProcessInterrupts"),
    (IMAGE_BASE + 0x75220,  0x940041D6, "[FIX-VPU-IRQ-GUARD-3] .text@0x75220 -> bl XlatVedProcessInterrupts"),
)

# v117 DIRQL/fault-dump/deinit 0x0AAB000C/0x0AAB0010 guards + lock-free InFlight barrier
VA_VIDLIB_INTR_CALL     = IMAGE_BASE + 0x173E8
ORIG_VIDLIB_INTR_BL     = 0x94016DD4  # bl #0x140072b38 (Vidlib_DecodeAndClearInterrupts)
VA_VED_DECODE_INTR      = IMAGE_BASE + 0x71330  # GFIDS-valid VedDecodeAndClearInterrupts (pacibsp)
VA_ORIG_VED_DECODE      = IMAGE_BASE + 0x1184   # DxKmdAto zero slack trampoline (pacibsp; b 0x140071334)
VA_VED_DEINIT_CORE_CALL = IMAGE_BASE + 0x7760C
ORIG_VED_DEINIT_CORE_BL = 0x941D9B79  # bl #0x1407de3f0 (VedDeInitVideoCore)
VED_FAULT_DUMP_CALLS = (
    (IMAGE_BASE + 0xA471C,  0x9400011D, "[FIX-VPU-FAULT-DUMP-1] .text@0xa471c -> bl XlatVedFaultDumpGuard"),
    (IMAGE_BASE + 0xA4A50,  0x94000050, "[FIX-VPU-FAULT-DUMP-2] .text@0xa4a50 -> bl XlatVedFaultDumpGuard"),
)

VA_DP_XLAT_SLOT  = IMAGE_BASE + 0x6EE140
DP_XLAT_MAGIC    = 0x4E335044  # 'DP3N'
DP_XLAT_VERSION  = 2
DP_XLAT_FEATURES = 0x0000000F  # bit0=PeSwFix, bit1=Cdiv8200, bit2=HpdOut91, bit3=QmpMask

# DP 3nm PHY + Multi-Orientation + HPD OUT patch sites (18 sites + .CRT DP_XLAT_SLOT = 19 DP sites)
RVA_DP_PHY_RES           = 0x57EAF8
RVA_DPTX0_LINK_DPIN_CLK  = 0x57C85C
ORIG_DPTX0_LINK_DPIN_CLK = 0x0000838C
NEW_DPTX0_LINK_DPIN_CLK  = 0x00008200

VA_DP_VER_GATE   = IMAGE_BASE + 0x205278
ORIG_DP_VER_GATE = 0x54000228  # b.hi #0x1402052bc

VA_ACPI_MAP_ENTRY = IMAGE_BASE + 0x693D8
ORIG_ACPI_MAP_W0  = 0x2A0003E8  # mov w8, w0

VA_ACPI_HPD_IN_MASK   = IMAGE_BASE + 0x64470
ORIG_ACPI_HPD_IN_MASK = 0x0002000000000005
NEW_ACPI_HPD_IN_MASK  = 0x0002000000000075

VA_ACPI_HPD_OUT_SUB   = IMAGE_BASE + 0x63098
ORIG_ACPI_HPD_OUT_SUB = 0x51024C28  # sub w8, w1, #0x93
NEW_ACPI_HPD_OUT_SUB  = 0x51024428  # sub w8, w1, #0x91

VA_ACPI_HPD_OUT_CMP   = IMAGE_BASE + 0x6309C
ORIG_ACPI_HPD_OUT_CMP = 0x7100F51F  # cmp w8, #0x3d
NEW_ACPI_HPD_OUT_CMP  = 0x7100FD1F  # cmp w8, #0x3f

VA_ACPI_HPD_OUT_MASK   = IMAGE_BASE + 0x64478
ORIG_ACPI_HPD_OUT_MASK = 0x2000200000000001
NEW_ACPI_HPD_OUT_MASK  = 0x8000800000000005

VA_MDP_SET_HPD_IN_CALL  = IMAGE_BASE + 0x633FC
ORIG_MDP_SET_HPD_IN_BL  = 0x94034B27  # bl #0x140136098 (OrigMdpSetHpdInfo)

VA_MDP_SET_HPD_OUT_CALL = IMAGE_BASE + 0x63128
ORIG_MDP_SET_HPD_OUT_BL = 0x94034BDC  # bl #0x140136098 (OrigMdpSetHpdInfo)

DP3NM_HAL_HOOKS = (
    (0x208C40, "Dp3nm_PhyConfig", "[DP-3NM-1] HAL_DP_PHY_Config"),
    (0x2092C0, "Dp3nm_AuxInit", "[DP-3NM-2] HAL_DP_PHY_AUX_Init"),
    (0x208A00, "Dp3nm_SetupPeSw", "[DP-3NM-3] HAL_DP_PHY_SetupPeSw"),
    (0x2093C0, "Dp3nm_Reset", "[DP-3NM-4] HAL_DP_PHY_Reset"),
    (0x208840, "Dp3nm_Power", "[DP-3NM-5] HAL_DP_PHY_Power"),
    (0x208800, "Dp3nm_GetPllStatus", "[DP-3NM-6] HAL_DP_PHY_GetPLLStatus"),
    (0x209510, "Dp3nm_CalcPixelClk", "[DP-3NM-7] HAL_DP_PHY_CalcPixelClk"),
    (0x2097B0, "Dp3nm_SetVcoDiv", "[DP-3NM-8] HAL_DP_PHY_SetVcoDiv"),
)
DP3NM_GFIDS_WHITELIST = {rva for rva, _, _ in DP3NM_HAL_HOOKS} | {0x71330}

DP3NM_ALL_SYMS = (
    "Dp3nm_PhyConfig",
    "Dp3nm_AuxInit",
    "Dp3nm_SetupPeSw",
    "Dp3nm_Reset",
    "Dp3nm_Power",
    "Dp3nm_GetPllStatus",
    "Dp3nm_CalcPixelClk",
    "Dp3nm_SetVcoDiv",
    "Dp3nm_MapAcpiEventToDispId",
    "Dp3nm_HookSetHpdInfo",
)


def compile_and_audit_xlat_v118() -> tuple[bytes, dict[str, tuple[int, int]]]:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    obj_vpu = BUILD_DIR / "vpu_c2_xlat.o"
    obj_dp = BUILD_DIR / "dp_phy_3nm_xlat.o"
    elf = BUILD_DIR / "xlat_v118.elf"
    flat = BUILD_DIR / "xlat_v118.bin"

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
        base_cflags + ["-c", str(XLAT_DIR / "dp_phy_3nm_xlat.c"), "-o", str(obj_dp)],
        check=True,
    )

    lld_cmd = [
        "ld.lld",
        "-T",
        str(XLAT_DIR / "vpu_dp_xlat_v112.ld"),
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
    for s in DP3NM_ALL_SYMS:
        lld_cmd += ["-u", s]
    lld_cmd += [str(obj_vpu), str(obj_dp), "-o", str(elf)]
    subprocess.run(lld_cmd, check=True)
    subprocess.run(["llvm-objcopy", "-O", "binary", str(elf), str(flat)], check=True)

    rel_out = subprocess.check_output(["llvm-readelf", "-r", str(elf)], text=True)
    if "no relocations" not in rel_out.lower():
        raise RuntimeError(f"FAIL-CLOSED: relocations found in xlat_v118.elf!\n{rel_out}")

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
        *DP3NM_ALL_SYMS,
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
        f"  [BUILD] xlat_v118.bin (-O2) = {len(blob):,} bytes (0x{len(blob):x} <= 0x{XLAT_MAX_SIZE_O2:x}), "
        f"0 relocs, 0 x18, 0 FP/SIMD | VPU + StandbyGuard + 10 DP3NM v2 symbols verified"
    )
    for s in DP3NM_ALL_SYMS:
        va, sz = syms[s]
        print(f"          {s:28s} @ 0x{va:09x} ({sz:4d} B)")
    return blob, syms


def verify_dp_phy_v118_disasm(sys_path: Path, syms: dict[str, tuple[int, int]]) -> None:
    """Verify all 18 v118 DP 3nm PHY / Clock / Multi-Orientation / HPD OUT sites + .CRT DP_XLAT_SLOT."""
    pe_v = pefile.PE(str(sys_path), fast_load=True)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    try:
        # 1. Resource 0x57eaf8 -> (0x088E8000, 0x00004000)
        fo_res = pe_v.get_offset_from_rva(RVA_DP_PHY_RES)
        pa_val, sz_val = struct.unpack_from("<II", pe_v.__data__, fo_res)
        assert (pa_val, sz_val) == (0x088E8000, 0x00004000), (
            f"DP PHY resource mismatch at 0x57eaf8: (0x{pa_val:08x}, 0x{sz_val:08x})"
        )

        # 2. Clock offset 0x57c85c -> 0x00008200 (SM8750 disp_cc_mdss_dptx0_link_div_clk_src)
        fo_clk = pe_v.get_offset_from_rva(RVA_DPTX0_LINK_DPIN_CLK)
        clk_val = struct.unpack_from("<I", pe_v.__data__, fo_clk)[0]
        assert clk_val == NEW_DPTX0_LINK_DPIN_CLK, (
            f"DPTX0 link dpin clk mismatch at 0x57c85c: 0x{clk_val:08x} != 0x{NEW_DPTX0_LINK_DPIN_CLK:08x}"
        )

        # 3. Version gate 0x205278 -> nop
        fo_vg = pe_v.get_offset_from_rva(VA_DP_VER_GATE - IMAGE_BASE)
        ins_vg = list(md.disasm(pe_v.__data__[fo_vg : fo_vg + 4], VA_DP_VER_GATE))[0]
        assert ins_vg.mnemonic == "nop", f"Version gate mismatch at 0x205278: {ins_vg.mnemonic} {ins_vg.op_str}"

        # 4. 8 HAL_DP_PhyFxnTable entrypoint `b Dp3nm_*` redirects
        for rva, sym_name, _ in DP3NM_HAL_HOOKS:
            fo = pe_v.get_offset_from_rva(rva)
            ins = list(md.disasm(pe_v.__data__[fo : fo + 4], IMAGE_BASE + rva))[0]
            exp_va = syms[sym_name][0]
            assert ins.mnemonic == "b" and int(ins.op_str.lstrip("#"), 16) == exp_va, (
                f"HAL hook mismatch at 0x{rva:x}: {ins.mnemonic} {ins.op_str} != 0x{exp_va:x}"
            )

        # 5. Multi-orientation / Pin C+D ACPI HPD IN + HPD OUT (0x91) sites
        fo_map = pe_v.get_offset_from_rva(VA_ACPI_MAP_ENTRY - IMAGE_BASE)
        ins_map = list(md.disasm(pe_v.__data__[fo_map : fo_map + 4], VA_ACPI_MAP_ENTRY))[0]
        exp_map = syms["Dp3nm_MapAcpiEventToDispId"][0]
        assert ins_map.mnemonic == "b" and int(ins_map.op_str.lstrip("#"), 16) == exp_map

        fo_in_mask = pe_v.get_offset_from_rva(VA_ACPI_HPD_IN_MASK - IMAGE_BASE)
        in_mask_val = struct.unpack_from("<Q", pe_v.__data__, fo_in_mask)[0]
        assert in_mask_val == NEW_ACPI_HPD_IN_MASK, f"HPD IN mask mismatch: 0x{in_mask_val:016x}"

        fo_sub = pe_v.get_offset_from_rva(VA_ACPI_HPD_OUT_SUB - IMAGE_BASE)
        ins_sub = list(md.disasm(pe_v.__data__[fo_sub : fo_sub + 4], VA_ACPI_HPD_OUT_SUB))[0]
        assert ins_sub.mnemonic == "sub" and ins_sub.op_str == "w8, w1, #0x91", (
            f"HPD OUT sub mismatch: {ins_sub.mnemonic} {ins_sub.op_str}"
        )

        fo_cmp = pe_v.get_offset_from_rva(VA_ACPI_HPD_OUT_CMP - IMAGE_BASE)
        ins_cmp = list(md.disasm(pe_v.__data__[fo_cmp : fo_cmp + 4], VA_ACPI_HPD_OUT_CMP))[0]
        assert ins_cmp.mnemonic == "cmp" and ins_cmp.op_str == "w8, #0x3f", (
            f"HPD OUT cmp mismatch: {ins_cmp.mnemonic} {ins_cmp.op_str}"
        )

        fo_out_mask = pe_v.get_offset_from_rva(VA_ACPI_HPD_OUT_MASK - IMAGE_BASE)
        out_mask_val = struct.unpack_from("<Q", pe_v.__data__, fo_out_mask)[0]
        assert out_mask_val == NEW_ACPI_HPD_OUT_MASK, f"HPD OUT mask mismatch: 0x{out_mask_val:016x}"

        exp_hpd = syms["Dp3nm_HookSetHpdInfo"][0]
        for label, call_va in (("HPD IN", VA_MDP_SET_HPD_IN_CALL), ("HPD OUT", VA_MDP_SET_HPD_OUT_CALL)):
            fo_hpd = pe_v.get_offset_from_rva(call_va - IMAGE_BASE)
            ins_hpd = list(md.disasm(pe_v.__data__[fo_hpd : fo_hpd + 4], call_va))[0]
            assert ins_hpd.mnemonic == "bl" and int(ins_hpd.op_str.lstrip("#"), 16) == exp_hpd, (
                f"{label} BL mismatch at 0x{call_va:x}: {ins_hpd.mnemonic} {ins_hpd.op_str}"
            )

        # 6. Verify Dp3nm_HookSetHpdInfo branches to OrigMdpSetHpdInfo (0x140136098)
        va_hook, sz_hook = syms["Dp3nm_HookSetHpdInfo"]
        fo_hk = pe_v.get_offset_from_rva(va_hook - IMAGE_BASE)
        hk_targets = {
            int(ins.op_str.lstrip("#"), 16)
            for ins in md.disasm(pe_v.__data__[fo_hk : fo_hk + sz_hook], va_hook)
            if ins.mnemonic in ("b", "bl")
        }
        assert 0x140136098 in hk_targets, f"Dp3nm_HookSetHpdInfo missing call to OrigMdpSetHpdInfo: {hk_targets}"

        # 7. Verify .CRT VirtualSize == 0x1C0 and DP_XLAT_SLOT header @ 0x6EE140 (v2 + FeatureFlags=0x0F)
        crt_sec = [s for s in pe_v.sections if s.Name.rstrip(b"\x00") == b".CRT"][0]
        assert crt_sec.Misc_VirtualSize == 0x1C0 and crt_sec.Characteristics == 0xC8000040
        fo_slot = pe_v.get_offset_from_rva(VA_DP_XLAT_SLOT - IMAGE_BASE)
        magic, ver = struct.unpack_from("<II", pe_v.__data__, fo_slot)
        feat = struct.unpack_from("<I", pe_v.__data__, fo_slot + 0x7C)[0]
        assert (magic, ver, feat) == (DP_XLAT_MAGIC, DP_XLAT_VERSION, DP_XLAT_FEATURES), (
            f"DP_XLAT_SLOT mismatch: magic=0x{magic:08x} ver={ver} feat=0x{feat:08x}"
        )

        print(
            "  [PASS] DP 3nm Combo PHY v118 verified: 0x57eaf8=(0x088E8000,0x4000), 0x57c85c=0x8200, "
            "0x205278=nop, 8/8 HAL_DP_PhyFxnTable redirects, 7/7 ACPI HPD IN+OUT hooks "
            "(0x693d8, 0x64470=0x75, 0x63098/9c=#0x91/#0x3f, 0x64478=0x8000800000000005, 0x633fc+0x63128), "
            "DP_XLAT_SLOT ('DP3N' v2 feat=0x0f @ 0x1406ee140)"
        )
    finally:
        pe_v.close()


def verify_final_pe_and_inf_version(sys_path: Path, inf_path: Path) -> None:
    signed_bytes = sys_path.read_bytes()
    _, fms, fls, _, pls = parse_fixed_file_info(signed_bytes)
    assert fms == VER_MS_EXPECTED
    assert fls == VER_LS_NEW, f"Signed PE dwFileVersionLS mismatch: 0x{fls:08x} != 0x{VER_LS_NEW:08x}"
    assert pls == VER_LS_NEW

    pe_v = pefile.PE(data=signed_bytes, fast_load=False)
    try:
        assert pe_v.verify_checksum(), "Signed PE CheckSum verification failed!"
        assert pe_v.FILE_HEADER.NumberOfSections == 13
        xlat_sec = pe_v.sections[12]
        assert xlat_sec.Name.rstrip(b"\x00") == b".xlat"
        assert xlat_sec.VirtualAddress == RVA_XLAT_BASE
        assert xlat_sec.Characteristics == 0x68000020
        lc = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
        ffi = pe_v.VS_FIXEDFILEINFO[0]
        assert (ffi.FileVersionMS, ffi.FileVersionLS, ffi.ProductVersionLS) == (
            VER_MS_EXPECTED,
            VER_LS_NEW,
            VER_LS_NEW,
        )
    finally:
        pe_v.close()

    inf_disk, _ = read_inf_raw(inf_path)
    expected_inf_ver = f"{DRIVER_DATE},{DRIVER_VER_STR}"
    assert expected_inf_ver in inf_disk, f"INF on disk missing {expected_inf_ver}!"
    print(
        f"  [PASS] Post-sign PE vs INF sync: 13 sections (.xlat @ 0x{VA_XLAT_BASE:x}), "
        f"fls=0x{fls:08x} == INF '{expected_inf_ver}', CheckSum valid, DVRT 12:0x30B0 intact"
    )


def main() -> int:
    if not SRC_V78.is_dir():
        print(f"ERROR: source v78 missing: {SRC_V78}", file=sys.stderr)
        return 1

    print("[1/7] Compiling & auditing -O2 standalone ARM64 .xlat (VPU35 + StandbyGuard + 3nm DP PHY v2)...")
    xlat_blob, syms = compile_and_audit_xlat_v118()
    va_on_write = syms["XlatOnWrite"][0]
    va_on_read = syms["XlatOnRead"][0]
    va_vcm_map = syms["XlatCallVcmMap"][0]
    va_vcm_unmap = syms["XlatCallVcmUnmap"][0]
    va_disp_guard, sz_disp_guard = syms["XlatDecodeDisplayIntrGuard"]
    va_pil_unload, sz_pil_unload = syms["XlatVedPilUnload"]
    va_init_core, sz_init_core = syms["XlatVedInitVideoCore"]
    va_proc_intr, sz_proc_intr = syms["XlatVedProcessInterrupts"]
    va_vidlib_intr, sz_vidlib_intr = syms["XlatVidlibDecodeAndClearInterrupts"]
    va_ved_dec_intr, sz_ved_dec_intr = syms["XlatVedDecodeAndClearInterrupts"]
    va_fault_dump, sz_fault_dump = syms["XlatVedFaultDumpGuard"]
    va_deinit_core, sz_deinit_core = syms["XlatVedDeInitVideoCore"]

    print(f"[2/7] Staging v78 -> {DST_V118} (hardlinking untouched UMD DLLs; v117/Stage5 untouched)")
    stage_tree_hardlink_untouched(SRC_V78, DST_V118)

    src_sys = SRC_V78 / "qcdxkm8480.sys"
    sys_path = DST_V118 / "qcdxkm8480.sys"
    inf_path = DST_V118 / "qcdx8480.inf"
    cat_path = DST_V118 / "qcdx8480.cat"

    buf = bytearray(strip_pe_signature(sys_path))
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

    # Verify section headers & bump DxKmdAto / .CRT VirtualSize (0x1C0) & .CRT RW permissions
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

    print("[3/7] Applying 100% of v117 base + v118 [DP 1.4 Alt-Mode 3nm QMP PHY v2 + Clock 0x8200 + HPD OUT 0x91]...")
    # 3a. VPU35 C2 HFIv2 + Display Standby Anti-Storm Guard hooks (verbatim from v117)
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

    # 3b. XLAT_CRT_SLOT (.CRT+0x100, 64 B) + DP_XLAT_SLOT (.CRT+0x140, 128 B, v2 + FeatureFlags=0x0F)
    crt_rva = VA_CRT_SLOT - image_base
    check_zero_overlap(crt_rva, crt_rva + 64, "XLAT_CRT_SLOT")
    crt_foff = pe.get_offset_from_rva(crt_rva)
    assert crt_foff is not None and all(b == 0 for b in buf[crt_foff : crt_foff + 64])
    struct.pack_into("<IIQII", buf, crt_foff, XLAT_MAGIC_V2, XLAT_VERSION_V2, 0, 0, 0)

    dp_slot_rva = VA_DP_XLAT_SLOT - image_base
    check_zero_overlap(dp_slot_rva, dp_slot_rva + 128, "DP_XLAT_SLOT")
    dp_slot_foff = pe.get_offset_from_rva(dp_slot_rva)
    assert dp_slot_foff is not None and all(b == 0 for b in buf[dp_slot_foff : dp_slot_foff + 128])
    struct.pack_into("<II", buf, dp_slot_foff, DP_XLAT_MAGIC, DP_XLAT_VERSION)
    struct.pack_into("<I", buf, dp_slot_foff + 0x7C, DP_XLAT_FEATURES)

    # 3c. [P13] VP9 PERSIST 0x880000 -> 0x8E0000
    for va, exp_w, new_w, desc in (
        (0x14080B2F0, 0x52A0111B, 0x52A011DB, "[P13-1] VP9 PERSIST mov w27, #0x880000 -> #0x8e0000"),
        (0x14080B47C, 0x52A01101, 0x52A011C1, "[P13-2] VP9 PERSIST mov w1,  #0x880000 -> #0x8e0000"),
        (0x14080B4AC, 0x52A01104, 0x52A011C4, "[P13-3] VP9 PERSIST mov w4,  #0x880000 -> #0x8e0000"),
    ):
        patch_word(va, exp_w, new_w, desc)

    # 3d. [P14] HEVC PERSIST 0x3D100 -> 0xB5100
    patch_word(0x14080B6EC, 0x1140F529, 0x1142D529, "[P14] HEVC PERSIST #0x3d,lsl#12 -> #0xb5,lsl#12")

    # 3e. [FIX-KMD1..5]
    for va, exp_w, new_w, desc in (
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

    # 3f. 100% of v102 OLED / DRR / PixelClock / SeamlessFPS patches (preserving DSIAVRSupported=1 @ 0x2C86F0!)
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
        print(f"  [CAVE ] {name:14s} @ 0x{rva:06x} ({len(blob)} B)")

    # 3g. SM8750 3nm DP PHY + DPTX0 Clock + Multi-Orientation + HPD OUT (0x91) patches (18 sites)
    #   (1) 0x57eaf8: DP PHY PA 0x00FD0000 (0x20000) -> 0x088E8000 (0x4000)
    check_zero_overlap(RVA_DP_PHY_RES, RVA_DP_PHY_RES + 8, "[DP-3NM-RES] DP PHY PA/Size")
    fo_res = pe.get_offset_from_rva(RVA_DP_PHY_RES)
    assert fo_res is not None
    cur_pa, cur_sz = struct.unpack_from("<II", buf, fo_res)
    if (cur_pa, cur_sz) != (0x00FD0000, 0x00020000):
        raise RuntimeError(f"FAIL-CLOSED MISMATCH at 0x57eaf8: (0x{cur_pa:08x}, 0x{cur_sz:08x})")
    struct.pack_into("<II", buf, fo_res, 0x088E8000, 0x00004000)
    print(f"  0x{image_base + RVA_DP_PHY_RES:x} (foff 0x{fo_res:x}): PA 0x00FD0000 sz 0x20000 -> PA 0x088E8000 sz 0x4000 | [DP-3NM-RES]")

    #   (2) NEW v118 — 0x57c85c: disp_cc_mdss_dptx0_link_dpin_clk 0x838C -> 0x8200 (SM8750)
    check_zero_overlap(RVA_DPTX0_LINK_DPIN_CLK, RVA_DPTX0_LINK_DPIN_CLK + 4, "[DP-3NM-CLK] DPTX0 link dpin clk 0x838C -> 0x8200")
    fo_clk = pe.get_offset_from_rva(RVA_DPTX0_LINK_DPIN_CLK)
    assert fo_clk is not None
    cur_clk = struct.unpack_from("<I", buf, fo_clk)[0]
    if cur_clk != ORIG_DPTX0_LINK_DPIN_CLK:
        raise RuntimeError(f"FAIL-CLOSED MISMATCH at 0x57c85c: 0x{cur_clk:08x} != 0x{ORIG_DPTX0_LINK_DPIN_CLK:08x}")
    struct.pack_into("<I", buf, fo_clk, NEW_DPTX0_LINK_DPIN_CLK)
    print(f"  0x{image_base + RVA_DPTX0_LINK_DPIN_CLK:x} (foff 0x{fo_clk:x}): 0x{cur_clk:08x} -> 0x{NEW_DPTX0_LINK_DPIN_CLK:08x} | [DP-3NM-CLK] DPTX0_LINK_DIV_CLK_SRC")

    #   (3) 0x205278: HAL_DP_PhyFxnsInit version gate (live SM8750 DP_HW_VERSION=0x10050001 v1.5.1)
    patch_word(VA_DP_VER_GATE, ORIG_DP_VER_GATE, ARM64_NOP, "[DP-3NM-VER] HAL_DP_PhyFxnsInit b.hi -> nop (v1.5.1)")

    #   (4..11) 8 CFG-valid HAL_DP_PhyFxnTable entrypoint redirects -> .xlat Dp3nm_*
    for rva, sym_name, desc in DP3NM_HAL_HOOKS:
        va = image_base + rva
        tgt_va = syms[sym_name][0]
        patch_word(
            va,
            PACIBSP,
            enc_b(va, tgt_va),
            f"{desc} -> b {sym_name} (0x{tgt_va:x})",
            allow_exact_cfg_entry=True,
        )

    #   (12..18) Multi-orientation (CC1/CC2), 2L/4L (Pin C/D), & HPD OUT (0x91) ACPI Notify hooks
    va_acpi_map = syms["Dp3nm_MapAcpiEventToDispId"][0]
    va_hpd_hook = syms["Dp3nm_HookSetHpdInfo"][0]
    patch_word(
        VA_ACPI_MAP_ENTRY,
        ORIG_ACPI_MAP_W0,
        enc_b(VA_ACPI_MAP_ENTRY, va_acpi_map),
        f"[DP-HPD-1] MapAcpiEvent -> b Dp3nm_MapAcpiEventToDispId (0x{va_acpi_map:x})",
    )
    patch_qword(
        VA_ACPI_HPD_IN_MASK,
        ORIG_ACPI_HPD_IN_MASK,
        NEW_ACPI_HPD_IN_MASK,
        "[DP-HPD-2] ACPI HPD IN 64-bit mask -> 0x0002000000000075 (0x90/94/95/96)",
    )
    patch_word(
        VA_ACPI_HPD_OUT_SUB,
        ORIG_ACPI_HPD_OUT_SUB,
        NEW_ACPI_HPD_OUT_SUB,
        "[DP-HPD-3] ACPI HPD OUT sub w8, w1, #0x93 -> #0x91",
    )
    patch_word(
        VA_ACPI_HPD_OUT_CMP,
        ORIG_ACPI_HPD_OUT_CMP,
        NEW_ACPI_HPD_OUT_CMP,
        "[DP-HPD-4] ACPI HPD OUT cmp w8, #0x3d -> #0x3f",
    )
    patch_qword(
        VA_ACPI_HPD_OUT_MASK,
        ORIG_ACPI_HPD_OUT_MASK,
        NEW_ACPI_HPD_OUT_MASK,
        "[DP-HPD-5] ACPI HPD OUT 64-bit mask -> 0x8000800000000005 (0x91/93/C0/D0)",
    )
    patch_word(
        VA_MDP_SET_HPD_IN_CALL,
        ORIG_MDP_SET_HPD_IN_BL,
        enc_bl(VA_MDP_SET_HPD_IN_CALL, va_hpd_hook),
        f"[DP-HPD-6] HPD IN  MDP_SetHpdInfo -> bl Dp3nm_HookSetHpdInfo (0x{va_hpd_hook:x})",
    )
    patch_word(
        VA_MDP_SET_HPD_OUT_CALL,
        ORIG_MDP_SET_HPD_OUT_BL,
        enc_bl(VA_MDP_SET_HPD_OUT_CALL, va_hpd_hook),
        f"[DP-HPD-7] HPD OUT MDP_SetHpdInfo -> bl Dp3nm_HookSetHpdInfo (0x{va_hpd_hook:x})",
    )

    print(
        f"  [PASS] Zero-Overlap Guard: {len(checked_ranges)} ranges x "
        f"(DVRT={len(prot['dvrt_ranges'])}, .reloc={len(prot['reloc_ranges'])}, "
        f"IAT={len(prot['iat_ranges'])}, GFIDS={len(cfg_rvas)} [9 whitelisted CFG entries]) = 0 unexpected overlaps!"
    )

    # 3h. Run np05j_re_mcp preflight audit across ALL v118 patch ranges on SRC_V78!
    # Load immutable PEImage once for all 80 ranges (exact same logic as tool_patch_preflight_audit),
    # and ALSO cross-verify all 5 new v118 sites directly through re_mcp.tool_patch_preflight_audit().
    print(f"[4/7] Running np05j_re_mcp preflight audit across all {len(checked_ranges)} v118 patch ranges...")
    pe_re = re_mcp.PEImage(str(src_sys))
    re_dvrt = pe_re.dvrt_info()
    iat_rva, iat_sz = pe_re.dirs.get("IAT", (0, 0))
    new_v118_rvas = {
        RVA_DPTX0_LINK_DPIN_CLK,
        VA_ACPI_HPD_OUT_SUB - image_base,
        VA_ACPI_HPD_OUT_CMP - image_base,
        VA_ACPI_HPD_OUT_MASK - image_base,
        VA_MDP_SET_HPD_OUT_CALL - image_base,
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
        if rva_start in new_v118_rvas:
            direct = re_mcp.tool_patch_preflight_audit({
                "pe_path": str(src_sys),
                "rva": hex(rva_start),
                "byte_len": blen,
            })
            assert direct["safe_for_patch"] == safe and direct["reloc_overlaps"] == relocs and direct["iat_overlap"] == iat_ov
            direct_mcp_verified += 1
        assert safe is True, f"PREFLIGHT FAILED for {label} @ 0x{rva_start:x}"
        assert relocs == [], f"RELOC COLLISION at {label} @ 0x{rva_start:x}: {relocs}"
        assert iat_ov is False, f"IAT COLLISION at {label} @ 0x{rva_start:x}"
        assert dvrt_ov is False, f"DVRT COLLISION at {label} @ 0x{rva_start:x}"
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
            "direct_tool_verified": rva_start in new_v118_rvas,
        })
    assert direct_mcp_verified == len(new_v118_rvas), f"Expected {len(new_v118_rvas)} direct MCP checks, got {direct_mcp_verified}"
    AUDIT_JSON.parent.mkdir(parents=True, exist_ok=True)
    AUDIT_JSON.write_text(
        json.dumps(
            {
                "input_pe": str(src_sys),
                "input_sha256": sha256_file(src_sys),
                "target_version": DRIVER_VER_STR,
                "total_sites": len(audit_records),
                "direct_tool_patch_preflight_audit_sites": direct_mcp_verified,
                "all_safe_for_patch": all(r["safe_for_patch"] for r in audit_records),
                "reloc_collisions": sum(len(r["reloc_overlaps"]) for r in audit_records),
                "iat_collisions": sum(1 for r in audit_records if r["iat_overlap"]),
                "dvrt_collisions": sum(1 for r in audit_records if r["dvrt_overlap"]),
                "sites": audit_records,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(
        f"  [PASS] np05j_re_mcp preflight audit: {len(audit_records)}/{len(audit_records)} safe_for_patch=True "
        f"({direct_mcp_verified} direct tool_patch_preflight_audit cross-verified), "
        f"0 reloc, 0 IAT, 0 DVRT -> {AUDIT_JSON}"
    )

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
    print(f"[5/7] Verified 13-section PE (CheckSum=0x{chk:08x}, DVRT 12:0x30B0 intact)")

    print("[6/7] Leaf-signing qcdxkm8480.sys (-st 1704067200) + OLED/DRR, StandbyGuard, VPU & DP 3nm v118 audits...")
    sign_pe_with_np05j_ca(
        out_unsigned,
        sys_path,
        f"NP05J SM8750 EL1 qcdxkm8480.sys v{DRIVER_VER_STR} (VPU35-O2 + OLED/DRR + StandbyGuard + DP1.4-3nmPHY-v2)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(sys_path)])
    verify_simulation_v102(sys_path)
    verify_standby_guard_disasm(sys_path, va_disp_guard, sz_disp_guard)
    verify_dp_phy_v118_disasm(sys_path, syms)

    # Verify all v117 VPU hooks preserved intact
    pe_chk = pefile.PE(str(sys_path), fast_load=True)
    md_chk = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for call_va, exp_tgt in (
        [(VA_VED_PIL_UNLOAD_CALL, va_pil_unload)]
        + [(va, va_init_core) for va, _, _ in VED_INIT_CORE_CALLS]
        + [(va, va_proc_intr) for va, _, _ in VED_PROC_INTR_CALLS]
        + [(VA_VIDLIB_INTR_CALL, va_vidlib_intr), (VA_VED_DEINIT_CORE_CALL, va_deinit_core)]
        + [(va, va_fault_dump) for va, _, _ in VED_FAULT_DUMP_CALLS]
    ):
        fo_c = pe_chk.get_offset_from_rva(call_va - IMAGE_BASE)
        ins_c = list(md_chk.disasm(pe_chk.__data__[fo_c : fo_c + 4], call_va))[0]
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
        fo_fn = pe_chk.get_offset_from_rva(fn_va - IMAGE_BASE)
        fn_tgts = {
            int(i.op_str.lstrip("#"), 16)
            for i in md_chk.disasm(pe_chk.__data__[fo_fn : fo_fn + fn_sz], fn_va)
            if i.mnemonic in ("b", "bl")
        }
        assert orig_va in fn_tgts, f"{fn_name} missing target 0x{orig_va:x}: {fn_tgts}"
    fo_vd = pe_chk.get_offset_from_rva(VA_VED_DECODE_INTR - IMAGE_BASE)
    ins_vd = list(md_chk.disasm(pe_chk.__data__[fo_vd : fo_vd + 4], VA_VED_DECODE_INTR))[0]
    assert ins_vd.mnemonic == "b" and int(ins_vd.op_str.lstrip("#"), 16) == va_ved_dec_intr
    fo_vt = pe_chk.get_offset_from_rva(VA_ORIG_VED_DECODE - IMAGE_BASE)
    ins_vt = list(md_chk.disasm(pe_chk.__data__[fo_vt : fo_vt + 8], VA_ORIG_VED_DECODE))
    assert ins_vt[0].mnemonic == "pacibsp" and ins_vt[1].mnemonic == "b" and int(ins_vt[1].op_str.lstrip("#"), 16) == VA_VED_DECODE_INTR + 4
    pe_chk.close()
    print(
        f"  [PASS] v117 VPU hooks preserved: PilUnload({sz_pil_unload}B), 4x InitVideoCore({sz_init_core}B), "
        f"3x ProcessInterrupts({sz_proc_intr}B), VidlibISR({sz_vidlib_intr}B), VedDecodeISR({sz_ved_dec_intr}B), "
        f"2x FaultDump({sz_fault_dump}B), DeInitCore({sz_deinit_core}B)"
    )
    sys_sha = sha256_file(sys_path)
    print(f"      qcdxkm8480.sys SHA256 = {sys_sha} ({sys_path.stat().st_size:,} B)")

    print(f"[7/7] Bumping INF DriverVer -> {DRIVER_VER_STR} & building signed CatalogVersion 2.0 in {DST_V118}...")
    inf_raw, inf_enc = read_inf_raw(inf_path)
    inf_new = bump_driver_ver(inf_raw, DRIVER_VER_STR, date_str=DRIVER_DATE)
    assert f"{DRIVER_DATE},{DRIVER_VER_STR}" in inf_new
    write_inf_raw(inf_path, inf_new, inf_enc)
    verify_final_pe_and_inf_version(sys_path, inf_path)

    hwids = extract_inf_hwids(inf_new)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V118.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    build_signed_cat_v2(entries, hwids, str(cat_path), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_path)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(
            ["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_path), "-in", str(DST_V118 / pe_name)]
        )
    inf_sha = sha256_file(inf_path)
    cat_sha = sha256_file(cat_path)
    print(f"      qcdx8480.inf   SHA256 = {inf_sha} ({inf_path.stat().st_size:,} B)")
    print(f"      qcdx8480.cat   SHA256 = {cat_sha} ({cat_path.stat().st_size:,} B)")
    print(f"DONE: {DST_V118} (v117 & Stage5_GpuAdreno830Full untouched)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
