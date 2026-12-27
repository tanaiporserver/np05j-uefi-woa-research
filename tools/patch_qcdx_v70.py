#!/usr/bin/env python3
"""
patch_qcdx_v70.py — Surgical pilot upgrade of qcdxkm8480.sys (v32.0.181.69 -> v32.0.181.70)
fixing SM8750 Iris VPU35 (vpu35_4v.mbn) cold-boot Watchdog (A2HWD) / HFI_CTRL_STATUS=0x3
and enabling full A2HCPU + A2HWD interrupt delivery + SFR diagnostics:

Root Cause Proven via Live v69 Trace (scratch/vpu69_hwdec.etl + vpu69_seq_decoded.txt):
  - At cold boot (+18.198s), `HFI_CMD_INIT` succeeded, then `VedInitVideoCore` called
    `VedSetMVPCoreGDSCPowerOff (0x1000)` + `VedCheckAndEnablePowerPlaneV2 (0x03000002 IFPC)`.
  - Immediately afterwards (before any decode test), Xtensa fired Watchdog (`WRAPPER_INTR_STATUS=0x0F`,
    `HFI_CTRL_STATUS=0x3`, A2H packet `0x05000003`), killing the core before `VedCmdStartSession`.
  - Meanwhile, `vedInitPlatformConfigs (0x1407c4bbc)` set `nIntrMask = 0x7F` (masking BOTH bit 2
    A2HCPU and bit 3 A2HWD on Iris 3.5 `0xB0010`), and `0x140086734` only unmasked bit 2 (`0xFFFFFFFB`),
    leaving bit 3 (`A2HWD`) masked so `VedISR` never ran `0x1400775cc (SFR Data:)` at fault time!
  - Fixes:
    * [P9o-1] `0x1407c4bbc`: `mov w8, #0x7f` -> `mov w8, #0x73` (unmask A2HCPU bit 2 + A2HWD bit 3
      from cold boot, exact match to msm_vidc_iris35.c:157 `mask_val &= ~(0x8 | 0x4)`).
    * [P9o-2] `0x140086734`: `mov w8, #-5` (0xFFFFFFFB) -> `mov w8, #-13` (0xFFFFFFF3, keep A2HWD unmasked),
      plus `0x140085c14`: `cmn w8, #5` -> `cmn w8, #13`.
    * [P9p]   `VedCheckAndEnablePowerPlaneV2` (`0x1407e9da0..0x1407e9da4`, after full PAC/SEH prologue):
      `mov w24, #0; b #0x1407eab1c` (skip `0x03000002` autonomous IFPC power collapse).
    * [P9q]   `0x1407dd5ac` & `0x1407dd6dc` (`VedInitVideoCore` cold boot `bl VedSetMVPCoreGDSCPowerOff`):
      `mov w0, #0` (keep Core 0 `mvs0` powered ON matching Linux msm_vidc_iris35.c).
  - Never modifies Stage 1-5 production staging tree (out/np05j_driver_staging/).
"""
from __future__ import annotations

import hashlib
import shutil
import struct
import sys
import zipfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
SRC_V69 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v69"
DST_V70 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v70"
DELTA_ZIP = ROOT / "scratch" / "qcdx_v70_delta.zip"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
from adapt_gpu_work_np05j import (  # noqa: E402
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


def enc_bl(pc: int, target: int) -> int:
    delta = target - pc
    assert (delta & 3) == 0 and -(1 << 27) <= delta < (1 << 27)
    return 0x94000000 | ((delta >> 2) & 0x03FFFFFF)


def enc_b(pc: int, target: int) -> int:
    delta = target - pc
    assert (delta & 3) == 0 and -(1 << 27) <= delta < (1 << 27)
    return 0x14000000 | ((delta >> 2) & 0x03FFFFFF)


PATCHES = [
    # (VA, expected_word, new_word, label)
    (
        0x1407C4BBC,
        0x52800FE8,  # mov w8, #0x7f
        0x52800E68,  # mov w8, #0x73 (unmask bit 2 A2HCPU + bit 3 A2HWD)
        "[P9o-1] Unmask A2HCPU+A2HWD in Venus810 nIntrMask (0x7f -> 0x73)",
    ),
    (
        0x140086734,
        0x12800088,  # mov w8, #-5 (0xFFFFFFFB)
        0x12800188,  # mov w8, #-13 (0xFFFFFFF3)
        "[P9o-2] Keep A2HWD unmasked alongside A2HCPU on SubmitCommand (0xfffffffb -> 0xfffffff3)",
    ),
    (
        0x140085C14,
        0x3100151F,  # cmn w8, #5
        0x3100351F,  # cmn w8, #13
        "[P9o-3] Match cmn check to 0xfffffff3",
    ),
    (
        0x1407E9DA0,
        0xAA0003FA,  # mov x26, x0
        0x52800018,  # mov w24, #0
        "[P9p-1] Skip VedCheckAndEnablePowerPlaneV2 (0x03000002 IFPC): mov w24, #0",
    ),
    (
        0x1407E9DA4,
        0x91401359,  # add x25, x26, #4, lsl #12
        enc_b(0x1407E9DA4, 0x1407EAB1C),
        "[P9p-2] Skip VedCheckAndEnablePowerPlaneV2: b epilogue 0x1407eab1c",
    ),
    (
        0x1407DD5AC,
        enc_bl(0x1407DD5AC, 0x1407EFCA0),
        0x52800000,  # mov w0, #0
        "[P9q-1] Skip VedSetMVPCoreGDSCPowerOff in VedInitVideoCore (keep Core 0 ON)",
    ),
    (
        0x1407DD6DC,
        enc_bl(0x1407DD6DC, 0x1407EFCA0),
        0x52800000,  # mov w0, #0
        "[P9q-2] Skip VedSetMVPCoreGDSCPowerOff secondary path in VedInitVideoCore",
    ),
]


def bump_pe_version(data: bytearray, old_ls: int, new_ls: int) -> None:
    sig = struct.pack("<I", 0xFEEF04BD)
    idx = data.find(sig)
    assert idx != -1
    fms, fls, pms, pls = struct.unpack_from("<4I", data, idx + 8)
    assert fms == 0x00200000 and fls == old_ls, f"Unexpected FileVersion: {hex(fms)}:{hex(fls)}"
    struct.pack_into("<I", data, idx + 12, new_ls)
    if pls == old_ls:
        struct.pack_into("<I", data, idx + 20, new_ls)
    print(f"  [VER] Bumped PE VS_FIXEDFILEINFO {hex(old_ls)} -> {hex(new_ls)}")


def main() -> None:
    assert SRC_V69.is_dir(), f"Missing {SRC_V69}"
    if DST_V70.exists():
        shutil.rmtree(DST_V70)
    shutil.copytree(SRC_V69, DST_V70)

    kmd_p = DST_V70 / "qcdxkm8480.sys"
    raw = bytearray(strip_pe_signature(kmd_p))
    pe = pefile.PE(data=bytes(raw), fast_load=False)
    ib = pe.OPTIONAL_HEADER.ImageBase
    assert ib == 0x140000000
    prot = parse_pe_protected_ranges(pe, bytes(raw))
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    for va, exp_w, new_w, label in PATCHES:
        rva = va - ib
        off = pe.get_offset_from_rva(rva)
        cur_w = struct.unpack_from("<I", raw, off)[0]
        assert cur_w == exp_w, f"{label} mismatch at {hex(va)}: got {hex(cur_w)}, exp {hex(exp_w)}"
        for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
            for b0, b1, desc in prot[k]:
                assert not ranges_overlap(rva, rva + 4, b0, b1), f"OVERLAP {label} vs {k} {desc}"
        struct.pack_into("<I", raw, off, new_w)
        i_old = next(md.disasm(struct.pack("<I", cur_w), va))
        i_new = next(md.disasm(struct.pack("<I", new_w), va))
        print(f"  [PATCH] 0x{va:x} {label}: {i_old.mnemonic} {i_old.op_str} -> {i_new.mnemonic} {i_new.op_str}")

    print(
        f"[PASS] Zero-Overlap Guard: {len(PATCHES)} sites x "
        f"(DVRT={len(prot['dvrt_ranges'])}, RELOC={len(prot['reloc_ranges'])}, IAT={len(prot['iat_ranges'])})"
    )

    bump_pe_version(raw, 0x00B50045, 0x00B50046)
    pe.close()

    pe2 = pefile.PE(data=bytes(raw), fast_load=False)
    chk = pe2.generate_checksum()
    pe2.OPTIONAL_HEADER.CheckSum = chk
    lc = pe2.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
    out_unsigned = bytearray(pe2.write())
    pe2.close()

    sign_pe_with_np05j_ca(
        bytes(out_unsigned),
        kmd_p,
        "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.70 (Iris VPU35 A2H+WD Unmask + No-IFPC Core0 ON)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(kmd_p)])
    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    vv = pe_v.VS_FIXEDFILEINFO[0]
    assert (vv.FileVersionMS, vv.FileVersionLS) == (0x00200000, 0x00B50046)
    pe_v.close()
    sha = hashlib.sha256(kmd_p.read_bytes()).hexdigest()[:16].upper()
    print(f"[PASS] qcdxkm8480.sys v32.0.181.70 signed & DVRT-verified! CheckSum={hex(chk)} SHA256={sha}")

    inf_p = DST_V70 / "qcdx8480.inf"
    txt, enc = read_inf_raw(inf_p)
    txt = bump_driver_ver(txt, "32.0.181.70", date_str="12/18/2026")
    assert "QCDX_MftRegistration, QCDX_AcpiConfig_ma_107" in txt
    assert "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO, PreventPowerCollapse, %REG_DWORD%, 1" in txt
    assert "12/18/2026,32.0.181.70" in txt
    write_inf_raw(inf_p, txt, enc)

    hwids = extract_inf_hwids(txt)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V70.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    cat_p = DST_V70 / "qcdx8480.cat"
    build_signed_cat_v2(entries, hwids, str(cat_p), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(DST_V70 / pe_name)])
    print(f"[CAT OK] qcdx8480_v70/qcdx8480.cat ({len(entries)} entries, DriverVer=12/18/2026,32.0.181.70)")

    if DELTA_ZIP.exists():
        DELTA_ZIP.unlink()
    with zipfile.ZipFile(DELTA_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(DST_V70 / fn, fn)
    print(f"[ZIP OK] {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
