#!/usr/bin/env python3
"""
patch_qcdx_v68.py — Surgical pilot upgrade of qcdxkm8480.sys (v32.0.181.67 -> v32.0.181.68)
fixing SM8750 Iris VPU35 (vpu35_4v.mbn / vfw-3.5:rel0022) idle F0 <-> F1/F2 transitions:

Root Cause Proven via Sequential Boot ETL (scratch/vpu67_seq_decoded.txt) + ARM64 Disassembly:
  - Cold boot (`Done:VedInitVideoCore:ePowerTransType 0x00001000`) PASSED 100% with zero errors
    and unlocked all 6 hardware decode profiles (H.264 / HEVC Main / HEVC Main10 / VP9 8+10b / AV1).
  - 19 ms after cold boot, Windows PoFx idled GPU0 Comp #2 (`F0 -> F2`, `ePowerTransType = 0x2002`).
    `VedDeInitVideoCore` polled `WRAPPER_TZ_CPU_STATUS (0xC0010)` & `HFI_CTRL_STATUS (0xA004C)`
    for 335 ms and timed out (`VIDEO FATAL:Timeout happened polling for WFI and CTRL_STATUS`),
    then `qcpep8750` collapsed `mvs0c_gdsc`, causing subsequent `F2 -> F0` wake (`0x1002`) to fail
    in `VedHfiReset` (`core is set to unrecoverable state`) because SM8750 Xtensa requires full PIL
    re-auth after `mvs0c_gdsc` collapse.
  - Fix [P9l] (1 insn in `VedHandlePowerChange` at VA 0x1407be9ec):
      `bl #0x1407de3f0` (VedDeInitVideoCore) -> `mov w0, #0` (0x52800000)
    Paired with `qcpep8750 v6.11.6.0` (keeps `mvs0c` warm while gating `mvs0` clocks and letting
    `mvs0_gdsc` HW_CTRL=1 IFPC auto-collapse the codec hardware core):
      * `F0 -> F1/F2`: clears active masks, ensures `mvs0` is collapsed via `VedSetMVPCoreGDSCPowerOff`,
        returns `STATUS_SUCCESS` immediately with zero 335 ms timeout and zero `VIDEO FATAL`.
      * `F1/F2 -> F0`: reads live `nHfiCtrlInit`/`nHfiCtrlStatus` (!= 0), selects Qualcomm's native
        fast warm-resume `ePowerTransType = 0x1003` (skips `VedHfiReset`, `HFI_CTRL_INIT`, and
        `HFI_CMD_INIT`), completing in <0.1 ms ready for real hardware bitstream decode!
  - Also adds `HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO, PreventPowerCollapse, %REG_DWORD%, 1`
    in pilot `qcdx8480.inf` as defense-in-depth (Qualcomm's native `EngineCbAllowPowerCollapse` guard).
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
SRC_V67 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v67"
DST_V68 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v68"
DELTA_ZIP = ROOT / "scratch" / "qcdx_v68_delta.zip"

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


PATCHES = [
    # (VA, expected_word, new_word, label)
    (
        0x1407BE9EC,
        enc_bl(0x1407BE9EC, 0x1407DE3F0),
        0x52800000,
        "[P9l] Skip VedDeInitVideoCore in VedHandlePowerChange F0->F1/F2 (mov w0, #0; keep mvs0c warm for 0x1003 fast resume)",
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
    assert SRC_V67.is_dir(), f"Missing {SRC_V67}"
    if DST_V68.exists():
        shutil.rmtree(DST_V68)
    shutil.copytree(SRC_V67, DST_V68)

    kmd_p = DST_V68 / "qcdxkm8480.sys"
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

    print(f"[PASS] Zero-Overlap Guard: {len(PATCHES)} sites x (DVRT={len(prot['dvrt_ranges'])}, RELOC={len(prot['reloc_ranges'])}, IAT={len(prot['iat_ranges'])})")

    bump_pe_version(raw, 0x00B50043, 0x00B50044)
    pe.close()

    pe2 = pefile.PE(data=bytes(raw), fast_load=False)
    chk = pe2.generate_checksum()
    pe2.OPTIONAL_HEADER.CheckSum = chk
    lc = pe2.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0
    out_unsigned = bytearray(pe2.write())
    pe2.close()

    sign_pe_with_np05j_ca(bytes(out_unsigned), kmd_p, "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.68 (Iris VPU35 Warm Idle F1/F2)")
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(kmd_p)])
    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    vv = pe_v.VS_FIXEDFILEINFO[0]
    assert (vv.FileVersionMS, vv.FileVersionLS) == (0x00200000, 0x00B50044)
    pe_v.close()
    sha = hashlib.sha256(kmd_p.read_bytes()).hexdigest()[:16].upper()
    print(f"[PASS] qcdxkm8480.sys v32.0.181.68 signed & DVRT-verified! CheckSum={hex(chk)} SHA256={sha}")

    inf_p = DST_V68 / "qcdx8480.inf"
    txt, enc = read_inf_raw(inf_p)
    txt = bump_driver_ver(txt, "32.0.181.68", date_str="12/18/2026")
    # Add defense-in-depth VIDEO PreventPowerCollapse registry key under SOFTWARE\QCOM\Drivers\DxKMD\VIDEO
    anchor = "HKR, Miniport\\DISPLAY, PreventPowerCollapse,                    %REG_DWORD%, 1"
    add_line = "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO, PreventPowerCollapse, %REG_DWORD%, 1"
    assert anchor in txt, "Missing DISPLAY PreventPowerCollapse anchor in INF"
    if add_line not in txt:
        txt = txt.replace(anchor, anchor + "\r\n" + add_line, 1)
    assert "QCDX_MftRegistration, QCDX_AcpiConfig_ma_107" in txt
    assert "12/18/2026,32.0.181.68" in txt
    assert add_line in txt
    write_inf_raw(inf_p, txt, enc)

    hwids = extract_inf_hwids(txt)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V68.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    cat_p = DST_V68 / "qcdx8480.cat"
    build_signed_cat_v2(entries, hwids, str(cat_p), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(DST_V68 / pe_name)])
    print(f"[CAT OK] qcdx8480_v68/qcdx8480.cat ({len(entries)} entries, DriverVer=12/18/2026,32.0.181.68)")

    if DELTA_ZIP.exists():
        DELTA_ZIP.unlink()
    with zipfile.ZipFile(DELTA_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(DST_V68 / fn, fn)
    print(f"[ZIP OK] {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
