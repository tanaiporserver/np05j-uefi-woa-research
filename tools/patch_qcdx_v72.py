#!/usr/bin/env python3
"""
patch_qcdx_v72.py — Surgical pilot upgrade of qcdxkm8480.sys (v32.0.181.71 -> v32.0.181.72)
fixing the cold-boot VIDC_IRQ (IRQ 206) interrupt storm that silenced VedISR on v71:

Root Cause Proven via Live v71 Trace (scratch/vpu71/vpu71_seq.etl + vpu71_hwdec.etl):
  - In v70/v71, `[P9o-1]` changed `vedInitPlatformConfigs` `nIntrMask` from `0x7F` -> `0x73`,
    unmasking bit 2 (`A2HCPU`) BEFORE `VedInitVideoCore` finished polled init (`bInitialized=FALSE`).
  - That caused 78 consecutive unhandled level-triggered interrupts (`Ignoring interrupt, Engine is
    not initialized`) + `Unknown/Ignore interrupt (0x04, nFirmwareSyncId=0x12345678)` returning FALSE
    without clearing `CPU_CS_A2HSOFTINTCLR`, tripping Windows GICv3/DxgKrnl interrupt-storm disable
    on IRQ 206 (`VIDC_IRQ`)!
  - As a result, when `H264DecodeFrame` submitted frame 0 (`vpu71_hwdec.etl +1.007s`), ZERO `VedISR`
    ever fired for 9.6 seconds until TDR fired.

Fixes (2 instructions total):
  * [P9o-1 fix] `0x1407C4BBC`: `mov w8, #0x73` -> `mov w8, #0x77`
                (keep bit 2 `A2HCPU` MASKED during polled cold-boot init -> ZERO interrupt storm,
                while keeping bit 3 `A2HWD` UNMASKED; `SubmitCommand` `[P9o-2]` already sets
                `0xFFFFFFF3` to unmask BOTH `A2HCPU` + `A2HWD` when `nFirmwareSyncId` is valid).
  * [P9t]       `0x1400774A0`: `tbz w8, #6, #0x1400775ac` -> `nop` (`0xD503201F`)
                (unconditionally drain Xtensa DebugQ to WPP alongside `SFR Data:` if Watchdog fires).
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
SRC_V71 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v71"
DST_V72 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v72"
DELTA_ZIP = ROOT / "scratch" / "qcdx_v72_delta.zip"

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

PATCHES = [
    (
        0x1407C4BBC,
        0x52800E68,  # mov w8, #0x73
        0x52800EE8,  # mov w8, #0x77 (mask bit 2 A2HCPU during polled boot init, keep bit 3 A2HWD unmasked)
        "[P9o-1 fix] Mask A2HCPU during polled init (0x73 -> 0x77) to prevent 78x boot IRQ storm; keep A2HWD unmasked",
    ),
    (
        0x1400774A0,
        0x36300868,  # tbz w8, #6, #0x1400775ac (verified via disasm)
        0xD503201F,  # nop
        "[P9t] Always drain Xtensa DebugQ alongside SFR Data: on Watchdog/Fatal",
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
    assert SRC_V71.is_dir(), f"Missing {SRC_V71}"
    if DST_V72.exists():
        shutil.rmtree(DST_V72)
    shutil.copytree(SRC_V71, DST_V72)

    kmd_p = DST_V72 / "qcdxkm8480.sys"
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

    bump_pe_version(raw, 0x00B50047, 0x00B50048)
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
        "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.72 (Iris VPU35 Zero-Storm IRQ 0x77 + Always-DebugQ + Keep-F0 + D3 Fix)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(kmd_p)])
    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    vv = pe_v.VS_FIXEDFILEINFO[0]
    assert (vv.FileVersionMS, vv.FileVersionLS) == (0x00200000, 0x00B50048)
    pe_v.close()
    sha = hashlib.sha256(kmd_p.read_bytes()).hexdigest()[:16].upper()
    print(f"[PASS] qcdxkm8480.sys v32.0.181.72 signed & DVRT-verified! CheckSum={hex(chk)} SHA256={sha}")

    inf_p = DST_V72 / "qcdx8480.inf"
    txt, enc = read_inf_raw(inf_p)
    txt = bump_driver_ver(txt, "32.0.181.72", date_str="12/18/2026")
    assert "QCDX_MftRegistration, QCDX_AcpiConfig_ma_107" in txt
    assert "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO, PreventPowerCollapse, %REG_DWORD%, 1" in txt
    assert "12/18/2026,32.0.181.72" in txt
    write_inf_raw(inf_p, txt, enc)

    hwids = extract_inf_hwids(txt)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V72.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    cat_p = DST_V72 / "qcdx8480.cat"
    build_signed_cat_v2(entries, hwids, str(cat_p), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(DST_V72 / pe_name)])
    print(f"[CAT OK] qcdx8480_v72/qcdx8480.cat ({len(entries)} entries, DriverVer=12/18/2026,32.0.181.72)")

    if DELTA_ZIP.exists():
        DELTA_ZIP.unlink()
    with zipfile.ZipFile(DELTA_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(DST_V72 / fn, fn)
    print(f"[ZIP OK] {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
