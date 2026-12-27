#!/usr/bin/env python3
"""
patch_qcdx_v110.py — Fail-Closed Patcher for NP05J SM8750 Iris VPU35 Full 4-Codec
(H.264 + VP9 + HEVC + AV1) + OLED/DRR + Modern Standby MDSS GSIV 0x73 Anti-Storm Guard
(v32.0.181.110):

  v32.0.181.110 upgrades over v107:
  - [FIX-MDSS-STANDBY-IRQ]: Hooks DxKmDdiInterruptRoutine @ 0x1400175A0
    (`bl #0x52d58` -> `bl XlatDecodeDisplayIntrGuard` in non-paged `.xlat`).
    Root cause proven from live Modern Standby BSOD 0x00000133 minidump (122026-15500-01.dmp):
    [P8c3] keeps Primary OLED MDSS/DSI0 clocks alive during Modern Standby while
    WiredDisplay::HandlePowerChange (0x7A6A7C) sets bSuspended=1 (+0x8C8). When any MDSS HW IRQ
    fires on level-triggered GSIV 0x73 during Standby, DisplayLib::IsClockedOn (0x52920 ->
    WiredDisplay::IsClockedOn 0x56F60) returned 0 and skipped clearing MDSS HW status, causing a
    2.36 kHz ISR storm for 120s -> DPC_WATCHDOG_VIOLATION (0x133, Param1=1).
    XlatDecodeDisplayIntrGuard runs at DIRQL with zero overhead on active display, checks the
    WHEA 0x124 clock-refcount safety gate (gDispClkCtxPtr + 0xD1F0[0..3] > 0) before reading
    MDSS_HW_INTR_STATUS (+0x10), drains asserted Standby MDSS IRQs via QDI's DIRQL-safe
    MDP_Interrupt_Get/Clear + ExtDispInterruptClear + direct W1C MDP/INTF/TEAR/WB2 fallback,
    logs counters into XLAT_CRT_SLOT (+0x18..+0x2C), and returns Status=1 / NumDisplays=0 so
    DxKmDdiInterruptRoutine sets bRecognized=TRUE with zero DxgkCbNotifyInterrupt & zero DPC!
  - Preserves 100% of v107 VPU35 -O2/DirectFence/AV1-DRAP/Opt-DbgLog/ReadBatch +
    v100 teardown/CB_1947 safety ([P12a..f], [P13], [P14], [FIX-KMD1..5]) +
    v102 OLED/DRR/PixelClock/SeamlessFPS fixes (verified via ARM64 Capstone functional sim).
"""
from __future__ import annotations

import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
SRC_V78 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v78"
DST_V110 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v110"
STG_S5 = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full"
QCDX_DIR = STG_S5 / "qcdx8480"
CRD_DIR = STG_S5 / "qcdxext_crd8480"
XLAT_DIR = ROOT / "tools" / "vpu_c2_xlat"
BUILD_DIR = ROOT / "scratch" / "vpu_c2_xlat_v110_build"
DELTA_ZIP = ROOT / "scratch" / "qcdx_v110_delta.zip"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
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

DRIVER_DATE = "12/20/2026"
DRIVER_VER_STR = "32.0.181.110"
VER_LS_NEW = 0x00B5006E  # 181.110
XLAT_MAX_SIZE_O2 = 0x20000  # 128 KiB cap for -O2 standalone .xlat section #13

VA_DISP_INTR_CALL = IMAGE_BASE + 0x175A0
ORIG_DISP_INTR_BL = 0x9400EDEE  # bl #0x52d58 (DisplayLibrary::DecodeAndClearInterrupt)


def compile_and_audit_xlat_o2() -> tuple[bytes, int, int, int, int, int, int]:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    obj = BUILD_DIR / "vpu_c2_xlat.o"
    elf = BUILD_DIR / "vpu_c2_xlat.elf"
    flat = BUILD_DIR / "vpu_c2_xlat.bin"

    clang_cmd = [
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
        "-DXLAT_ENABLE_HEVC=1",
        "-DXLAT_ENABLE_AV1=1",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wframe-larger-than=1024",
        "-c",
        str(XLAT_DIR / "vpu_c2_xlat.c"),
        "-o",
        str(obj),
    ]
    subprocess.run(clang_cmd, check=True)

    lld_cmd = [
        "ld.lld",
        "-T",
        str(XLAT_DIR / "vpu_c2_xlat_xlat.ld"),
        "--gc-sections",
        "--no-dynamic-linker",
        "-static",
        str(obj),
        "-o",
        str(elf),
    ]
    subprocess.run(lld_cmd, check=True)
    subprocess.run(["llvm-objcopy", "-O", "binary", str(elf), str(flat)], check=True)

    rel_out = subprocess.check_output(["llvm-readelf", "-r", str(elf)], text=True)
    if "no relocations" not in rel_out.lower():
        raise RuntimeError(f"FAIL-CLOSED: relocations found in vpu_c2_xlat.elf!\n{rel_out}")

    nm_out = subprocess.check_output(["llvm-nm", "-S", "-n", str(elf)], text=True)
    syms: dict[str, tuple[int, int]] = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            syms[parts[3]] = (int(parts[0], 16), int(parts[1], 16))
        elif len(parts) >= 3:
            syms[parts[2]] = (int(parts[0], 16), 0)
    va_on_write = syms.get("XlatOnWrite", (None, 0))[0]
    va_on_read = syms.get("XlatOnRead", (None, 0))[0]
    va_vcm_map = syms.get("XlatCallVcmMap", (None, 0))[0]
    va_vcm_unmap = syms.get("XlatCallVcmUnmap", (None, 0))[0]
    va_disp_guard, sz_disp_guard = syms.get("XlatDecodeDisplayIntrGuard", (None, 0))
    assert va_on_write == VA_XLAT_BASE, f"Expected XlatOnWrite at 0x{VA_XLAT_BASE:x}, got {va_on_write}"
    assert va_on_read is not None and va_on_read > VA_XLAT_BASE
    assert va_vcm_map is not None and va_vcm_map > VA_XLAT_BASE
    assert va_vcm_unmap is not None and va_vcm_unmap > VA_XLAT_BASE
    assert va_disp_guard is not None and va_disp_guard > VA_XLAT_BASE and sz_disp_guard > 0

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
        f"Translator blob size {len(blob)} (0x{len(blob):x}) exceeds .xlat cap 0x{XLAT_MAX_SIZE_O2:x}"
    )
    print(
        f"  [BUILD] vpu_c2_xlat.bin (-O2) = {len(blob):,} bytes (0x{len(blob):x} <= 0x{XLAT_MAX_SIZE_O2:x}), "
        f"0 relocs, 0 x18, 0 FP/SIMD | OnWrite=0x{va_on_write:x} OnRead=0x{va_on_read:x} "
        f"VcmMap=0x{va_vcm_map:x} VcmUnmap=0x{va_vcm_unmap:x} DispGuard=0x{va_disp_guard:x} ({sz_disp_guard} B)"
    )
    return blob, va_on_write, va_on_read, va_vcm_map, va_vcm_unmap, va_disp_guard, sz_disp_guard


def verify_standby_guard_disasm(sys_path: Path, va_disp_guard: int, sz_disp_guard: int) -> None:
    """Verify final signed PE hook at 0x175a0 and all PC-relative targets inside XlatDecodeDisplayIntrGuard."""
    pe_v = pefile.PE(str(sys_path), fast_load=True)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    try:
        fo_hook = pe_v.get_offset_from_rva(0x175A0)
        ins_hook = list(md.disasm(pe_v.__data__[fo_hook : fo_hook + 4], IMAGE_BASE + 0x175A0))[0]
        assert ins_hook.mnemonic == "bl" and int(ins_hook.op_str.lstrip("#"), 16) == va_disp_guard, (
            f"Hook mismatch at 0x1400175a0: {ins_hook.mnemonic} {ins_hook.op_str} != 0x{va_disp_guard:x}"
        )

        guard_rva = va_disp_guard - IMAGE_BASE
        fo_guard = pe_v.get_offset_from_rva(guard_rva)
        assert fo_guard is not None
        code = pe_v.__data__[fo_guard : fo_guard + sz_disp_guard]
        bl_targets: set[int] = set()
        adrp_pages: set[int] = set()
        seen_ret = False
        for ins in md.disasm(code, va_disp_guard):
            if ins.mnemonic == "bl":
                bl_targets.add(int(ins.op_str.lstrip("#"), 16))
            elif ins.mnemonic == "adrp":
                parts = ins.op_str.split(",")
                if len(parts) == 2:
                    adrp_pages.add(int(parts[1].strip().lstrip("#"), 16))
            elif ins.mnemonic == "ret":
                seen_ret = True
        assert seen_ret, "Did not see RET in XlatDecodeDisplayIntrGuard!"
        expected_bls = {
            0x140052D58,  # OrigDisplayDecodeAndClearIntr
            0x14013FDD8,  # OrigMdpInterruptGet
            0x140140200,  # OrigMdpInterruptClear
            0x140135258,  # OrigExtDispInterruptClear
            0x14017BE80,  # OrigHalMdpCheckIntfValid
            0x14017ABE8,  # OrigHalMdpGetIntfBaseOffset
        }
        missing_bls = expected_bls - bl_targets
        assert not missing_bls, f"Missing BL calls in XlatDecodeDisplayIntrGuard: {[hex(x) for x in missing_bls]}"
        expected_pages = {0x140597000, 0x14062C000, 0x140636000, 0x1406DC000, 0x1406EE000}
        missing_pages = expected_pages - adrp_pages
        assert not missing_pages, f"Missing ADRP pages in XlatDecodeDisplayIntrGuard: {[hex(x) for x in missing_pages]}"
        print(
            f"  [PASS] MDSS Standby GSIV 0x73 Guard verified: 0x1400175a0 -> bl 0x{va_disp_guard:x}, "
            f"all 6 QDI/HAL BL targets + 5 PC-relative data pages (MDSS/QDI_PWR/QDI_OFF/CLK/CRT) intact"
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
        f"fls=0x{fls:08x} == INF '{expected_inf_ver}', DVRT 12:0x30B0 intact"
    )


def main() -> int:
    if not SRC_V78.is_dir():
        print(f"ERROR: source v78 missing: {SRC_V78}", file=sys.stderr)
        return 1

    print("[1/8] Compiling & auditing -O2 standalone ARM64 .xlat (VPU35 + MDSS Standby IRQ Guard)...")
    xlat_blob, va_on_write, va_on_read, va_vcm_map, va_vcm_unmap, va_disp_guard, sz_disp_guard = compile_and_audit_xlat_o2()

    print(f"[2/8] Staging v78 -> {DST_V110} (hardlinking untouched UMD DLLs)")
    stage_tree_hardlink_untouched(SRC_V78, DST_V110)

    sys_path = DST_V110 / "qcdxkm8480.sys"
    inf_path = DST_V110 / "qcdx8480.inf"
    cat_path = DST_V110 / "qcdx8480.cat"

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

    def check_zero_overlap(rva_start: int, rva_end: int, label: str) -> None:
        for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
            for pr_start, pr_end, pr_name in prot[k]:
                if ranges_overlap(rva_start, rva_end, pr_start, pr_end):
                    raise RuntimeError(
                        f"OVERLAP GUARD: {label} [0x{rva_start:x}..0x{rva_end:x}) overlaps {k} {pr_name}"
                    )
        for cfg_rva in cfg_rvas:
            if ranges_overlap(rva_start, rva_end, cfg_rva, cfg_rva + 4):
                raise RuntimeError(
                    f"GFIDS OVERLAP GUARD: {label} [0x{rva_start:x}..0x{rva_end:x}) hits GFIDS entry 0x{cfg_rva:x}"
                )
        checked_ranges.append((rva_start, rva_end, label))

    def patch_word(va: int, exp_w: int, new_w: int, desc: str) -> None:
        rva = va - image_base
        check_zero_overlap(rva, rva + 4, desc)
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

    # Verify section headers & bump DxKmdAto / .CRT VirtualSize & .CRT RW permissions BEFORE shifting PE headers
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
    struct.pack_into("<I", buf, crt_sec.get_file_offset() + 8, 0x140)
    struct.pack_into("<I", buf, crt_sec.get_file_offset() + 36, 0xC8000040)

    print("[3/8] Applying VPU35 [P12..14, FIX-KMD1..5] + v102 OLED/DRR + v110 [FIX-MDSS-STANDBY-IRQ-LIVEGATE]...")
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
    ):
        patch_word(va, exp_w, new_w, desc)

    # 3b. XLAT_CRT_SLOT in .CRT+0x100 (VA 0x1406EE100, 64 B zeroed + header initialized)
    crt_rva = VA_CRT_SLOT - image_base
    check_zero_overlap(crt_rva, crt_rva + 64, "XLAT_CRT_SLOT")
    crt_foff = pe.get_offset_from_rva(crt_rva)
    assert crt_foff is not None and all(b == 0 for b in buf[crt_foff : crt_foff + 64])
    struct.pack_into("<IIQII", buf, crt_foff, XLAT_MAGIC_V2, XLAT_VERSION_V2, 0, 0, 0)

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
        check_zero_overlap(rva, rva + len(blob), f"v102 {name}")
        fo = pe.get_offset_from_rva(rva)
        buf[fo : fo + len(blob)] = blob
        print(f"  [CAVE ] {name:14s} @ 0x{rva:06x} ({len(blob)} B)")

    print(
        f"  [PASS] Zero-Overlap Guard: {len(checked_ranges)} ranges x "
        f"(DVRT={len(prot['dvrt_ranges'])}, .reloc={len(prot['reloc_ranges'])}, "
        f"IAT={len(prot['iat_ranges'])}, GFIDS={len(cfg_rvas)}) = 0 overlaps!"
    )

    bump_pe_version(buf, VER_LS_OLD, VER_LS_NEW)
    pe.close()

    # 3g. Append PE Section #13 `.xlat` (Option A, e_lfanew=0x80, DVRT 12:0x30B0 untouched)
    append_xlat_section_option_a(buf, xlat_blob)

    pe2 = pefile.PE(data=bytes(buf), fast_load=False)
    chk = pe2.generate_checksum()
    pe2.OPTIONAL_HEADER.CheckSum = chk
    lc = pe2.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
    assert pe2.FILE_HEADER.NumberOfSections == 13
    out_unsigned = bytes(pe2.write())
    pe2.close()
    print(f"[4/8] Verified 13-section PE (CheckSum=0x{chk:08x}, DVRT 12:0x30B0 intact)")

    print("[5/8] Leaf-signing qcdxkm8480.sys (-st 1704067200) + ARM64 OLED/DRR & Standby Guard checks...")
    sign_pe_with_np05j_ca(
        out_unsigned,
        sys_path,
        f"NP05J SM8750 EL1 qcdxkm8480.sys v{DRIVER_VER_STR} (VPU35-O2 + OLED/DRR + MDSS Standby IRQ Guard)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(sys_path)])
    verify_simulation_v102(sys_path)
    verify_standby_guard_disasm(sys_path, va_disp_guard, sz_disp_guard)
    sys_sha = sha256_file(sys_path)
    print(f"      qcdxkm8480.sys SHA256 = {sys_sha}")

    print(f"[6/8] Bumping INF DriverVer -> {DRIVER_VER_STR} & building CatalogVersion 2.0...")
    inf_raw, inf_enc = read_inf_raw(inf_path)
    inf_new = bump_driver_ver(inf_raw, DRIVER_VER_STR, date_str=DRIVER_DATE)
    assert f"{DRIVER_DATE},{DRIVER_VER_STR}" in inf_new
    write_inf_raw(inf_path, inf_new, inf_enc)
    verify_final_pe_and_inf_version(sys_path, inf_path)

    hwids = extract_inf_hwids(inf_new)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V110.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    build_signed_cat_v2(entries, hwids, str(cat_path), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_path)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(
            ["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_path), "-in", str(DST_V110 / pe_name)]
        )
    cat_sha = sha256_file(cat_path)
    print(f"      qcdx8480.cat   SHA256 = {cat_sha}")

    print("[7/8] Syncing into Stage5_GpuAdreno830Full (qcdx8480 + qcdxext_crd8480)...")
    for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
        shutil.copy2(DST_V110 / fn, QCDX_DIR / fn)

    crd_inf = CRD_DIR / "qcdxext_crd8480.inf"
    ctxt, cenc = read_inf_raw(crd_inf)
    ctxt = bump_driver_ver(ctxt, DRIVER_VER_STR, date_str=DRIVER_DATE)
    write_inf_raw(crd_inf, ctxt, cenc)
    crd_entries = [
        (f.name, str(f), False)
        for f in sorted(CRD_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    crd_cat = CRD_DIR / "qcdxext_crd8480.cat"
    build_signed_cat_v2(crd_entries, extract_inf_hwids(ctxt), str(crd_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(crd_cat)])

    print(f"[8/8] Building fast-upload delta zip -> {DELTA_ZIP}")
    DELTA_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if DELTA_ZIP.exists():
        DELTA_ZIP.unlink()
    with zipfile.ZipFile(DELTA_ZIP, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(DST_V110 / fn, arcname=fn)
    print(f"DONE: {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
