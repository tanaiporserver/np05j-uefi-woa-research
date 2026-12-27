#!/usr/bin/env python3
"""
patch_qcdx_v79.py — Surgical pilot upgrade of qcdxkm8480.sys (v32.0.181.78 -> v32.0.181.79):
  ARCHITECTURAL BREAKTHROUGH — NATIVE WINDOWS DXVA HFIv1 ON SM8750 IRIS VPU35 (vpu35_4v.mbn):

  Root Cause Proven via Live Decode Trace (scratch/vpu78/vpu78_dec1.etl) + Xtensa Firmware
  Reverse Engineering of SM8750 `vpu35_4v.mbn` (`vfw-3.5:rel0022`) vs SC8480XP `qcvss8480.mbn`:
    1. On v78, `VedInitVideoCore` (HFIv2) succeeded cleanly (`CTRL_STATUS=0x40000001`,
       `SFR="Init SFR msg, NOT an error\\n"`), and all 10 D3D11 Video Decoder profiles exposed.
    2. On first H.264 decode session (`SubmitCommand` engine 3 fence 1), `qcdxkm8480` in HFIv2
       mode sent SC8480XP-v3.6-only `0x02000005` + `0x00011007` + `0x00011008`, which have ZERO
       handlers in SM8750 `vpu35_4v.mbn`, immediately triggering `0x05000003 (HFI_SYS_ERROR_FATAL)`
       and Watchdog flood (`0x0b`).
    3. Disassembly of `vpu35_4v.mbn` `init_sfr` (`0x04abb9..0x04abfe`) + `VenusHostDriver_driverTaskFunction`
       (`0x0aaa8d..0x0aaa96`) + `dxva_venus.c` (`0x0aaf77..0x0ab380`) proved:
         * `vpu35_4v.mbn` has the COMPLETE native Windows DXVA HFIv1 engine compiled in
           (`dx_ProcessCommand`, `dx_SysGetProperty`, `VenusDX:SyncProcess`, `HFI_CMD_SYS_INIT` 0x10001,
            `HFI_CMD_SYS_GET_PROPERTY` 0x10006, `HFI_CMD_SYS_SESSION_INIT` 0x10007,
            `HFI_CMD_SYS_SYNC_PROCESS` 0x1000b, `StartActiveFence V1` 0x110003,
            `CloseActiveFence V1` 0x110004, `DECODE_FRAME` 0x11001, `ENCODE_FRAME` 0x11002,
            `0x00111000..0x00111007`).
         * `init_sfr()` selects the protocol using the LOW 12 BITS of `CPU_CS +0x5C (HFI_SFR_ADDR)`:
             - `(HFI_SFR_ADDR & 0xFFFFF000)` = 4KB-aligned SFR buffer address (`0xDF061000`)
             - `(HFI_SFR_ADDR & 0xFFF) == 1` (`0xDF061001`) -> returns `1` -> **WINDOWS DXVA HFIv1 MODE!**
             - `(HFI_SFR_ADDR & 0xFFF) != 1` (`0xDF061000`) -> returns `2` -> Android C2 HFIv2 mode!
    4. Meanwhile, `qcdxkm8480.sys` ALREADY contains the complete native Windows DXVA HFIv1 stack
       (`VedHfiSysInit`, `Venus610/640` vtable `x13+0x380`, `bIsHfiV2=0`), gated only by
       `cmp w9, #0x88` (`0x1407bb0c0`) and `add x9, x13, #0x4c0` (`0x1407c4b4c`)!

  FIX [P10] (7 instructions total, fail-closed, Zero-Overlap Guard + DVRT 12:0x30B0):
    1. `0x1407E9DB4` (SFR cave): `add w11, w11, #0xf40` -> `add w11, w11, #0xf41`
       Writes `0xDF061001` to `CPU_CS +0x5C` (4KB-aligned SFR `0xDF061000` + bit 0 = HFIv1 DXVA!).
    2. `0x1407BB0C0` (`VedStartEngine`): `cmp w9, #0x88` -> `cmp wzr, #1`
       Selects all 7 native HFIv1 system functions (`VedHfiSysInit`, etc.).
    3. `0x1407C4B4C` (`vedInitPlatformConfigs` Venus810): `add x9, x13, #0x4c0` -> `add x9, x13, #0x380`
       Selects native HFIv1 session/packet vtable (`bIsHfiV2=0`, `StartActiveFence V1`, `6XHT`)
       while preserving SM8750 `Venus810` 8 MiB FW SMMU map, `nIntrMask=0x77`, and SM8750 perf tables.
    4. `0x1407E80C8..0x1407E80CC` (`VedCheckAndEnablePowerPlane` V1): `mov w19, #0; b #0x1407e9d18`
       Cleanly skips IFPC power-plane override (matching [P9p] for V2).
    5. `0x1407EAB98..0x1407EAB9C` (`VedCheckAndEnableFWFeatures` V1): `mov w27, #0; b #0x1407eb080`
       Cleanly skips `HFI_CMD_SYS_SET_FEATURES` (matching [P9m] for V2).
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
SRC_V78 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v78"
DST_V79 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v79"
DELTA_ZIP = ROOT / "scratch" / "qcdx_v79_delta.zip"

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

PATCHES = [
    (
        0x1407E9DB4,
        0x113D016B,  # add w11, w11, #0xf40  (0xDF061000)
        0x113D056B,  # add w11, w11, #0xf41  (0xDF061001 -> SFR=0xDF061000 + DXVA HFIv1 flag!)
        "[P10a] CPU_CS+0x5C = 0xDF061001 (4KB SFR + vpu35_4v.mbn Windows DXVA HFIv1 mode!)",
    ),
    (
        0x1407BB0C0,
        0x7102213F,  # cmp w9, #0x88
        0x713FFD3F,  # cmp w9, #0xfff (0xA1/0xA8 < 0xFFF -> signed lt always TRUE -> HFIv1 sys ops!)
        "[P10b] VedStartEngine: select native HFIv1 sys ops (VedHfiSysInit etc.)",
    ),
    (
        0x1407C4B4C,
        0x911301A9,  # add x9, x13, #0x4c0 (HFIv2 vtable, bIsHfiV2=1)
        0x910E01A9,  # add x9, x13, #0x380 (HFIv1 vtable, bIsHfiV2=0, StartActiveFence V1)
        "[P10c] vedInitPlatformConfigs Venus810: select native HFIv1 session/packet vtable",
    ),
    (
        0x1407E80C8,
        0xAA0003F8,  # mov x24, x0
        0x52800013,  # mov w19, #0
        "[P10d-1] VedCheckAndEnablePowerPlane V1: return 0 (keep qcpep8750 mvs0 power control)",
    ),
    (
        0x1407E80CC,
        0xF9000BE0,  # str x0, [sp, #0x10]
        enc_b(0x1407E80CC, 0x1407E9D18),
        "[P10d-2] VedCheckAndEnablePowerPlane V1: b #0x1407e9d18 (full cookie+PAC epilogue)",
    ),
    (
        0x1407EAB98,
        0xAA0003F7,  # mov x23, x0
        0x5280001B,  # mov w27, #0
        "[P10e-1] VedCheckAndEnableFWFeatures V1: return 0 (skip HFI_CMD_SYS_SET_FEATURES)",
    ),
    (
        0x1407EAB9C,
        0xA901FFFF,  # stp xzr, xzr, [sp, #0x18]
        enc_b(0x1407EAB9C, 0x1407EB080),
        "[P10e-2] VedCheckAndEnableFWFeatures V1: b #0x1407eb080 (full cookie+PAC epilogue)",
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
    assert SRC_V78.is_dir(), f"Missing {SRC_V78}"
    if DST_V79.exists():
        shutil.rmtree(DST_V79)
    shutil.copytree(SRC_V78, DST_V79)

    kmd_p = DST_V79 / "qcdxkm8480.sys"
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

    bump_pe_version(raw, 0x00B5004E, 0x00B5004F)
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
        "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.79 (Native Windows DXVA HFIv1 mode via SFR=0xDF061001 + VedHfiSysInit + HFIv1 vtable)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(kmd_p)])
    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    vv = pe_v.VS_FIXEDFILEINFO[0]
    assert (vv.FileVersionMS, vv.FileVersionLS) == (0x00200000, 0x00B5004F)
    pe_v.close()
    sha = hashlib.sha256(kmd_p.read_bytes()).hexdigest()[:16].upper()
    print(f"[PASS] qcdxkm8480.sys v32.0.181.79 signed & DVRT-verified! CheckSum={hex(chk)} SHA256={sha}")

    inf_p = DST_V79 / "qcdx8480.inf"
    txt, enc = read_inf_raw(inf_p)
    txt = bump_driver_ver(txt, "32.0.181.79", date_str="12/18/2026")
    assert "QCDX_MftRegistration, QCDX_AcpiConfig_ma_107" in txt
    assert "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO, PreventPowerCollapse, %REG_DWORD%, 1" in txt
    assert "12/18/2026,32.0.181.79" in txt
    write_inf_raw(inf_p, txt, enc)

    hwids = extract_inf_hwids(txt)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V79.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    cat_p = DST_V79 / "qcdx8480.cat"
    build_signed_cat_v2(entries, hwids, str(cat_p), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(DST_V79 / pe_name)])
    print(f"[CAT OK] qcdx8480_v79/qcdx8480.cat ({len(entries)} entries, DriverVer=12/18/2026,32.0.181.79)")

    if DELTA_ZIP.exists():
        DELTA_ZIP.unlink()
    with zipfile.ZipFile(DELTA_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(DST_V79 / fn, fn)
    print(f"[ZIP OK] {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
