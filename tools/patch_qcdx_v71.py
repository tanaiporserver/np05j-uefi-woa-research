#!/usr/bin/env python3
"""
patch_qcdx_v71.py — Surgical pilot upgrade of qcdxkm8480.sys (v32.0.181.70 -> v32.0.181.71)
fixing BOTH:
  1) SM8750 Iris VPU35 F0->F2->F0 Warmboot failure (`VedTzWarmboot` / `TZ_SUBSYS_STATE_RESUME` ->
     `0xFFCFFFEF`, marking core unrecoverable & putting VedISR into `Powerstate: 0x00002001`),
  2) Windows Restart black-screen hang caused by `VedDeInitVideoCore` on D3/Shutdown (`0x2004`)
     and StopDevice (`0x2000`).

Root Cause Proven via Live v70 Trace (scratch/vpu70/vpu70_seq.etl + vpu70_hwdec3.etl):
  - At cold boot (+18.062s), `VedInitVideoCore (0x1000)` succeeded cleanly (`HFI_CMD_INIT response
    success`, 0 Watchdog, 0 FATAL).
  - 18 ms later (+18.080s), `VedHandlePowerChange` transitioned `F0 -> F2 (0x2002)` and cleared
    `PowerOnMask` (`[x22+0x7378]`) and `ClockOnMask` (`[x22+0x737c]`) to 0, causing `VedISR` to
    ignore subsequent interrupts (`Powerstate: 0x00002001`).
  - On first decode (`F2 -> F0`), `VedHandlePowerChange` saw `PowerOnMask == 0` and called
    `VedInitVideoCore (0x1002)` -> `VedTzWarmboot (TZ_SUBSYS_STATE_RESUME)` -> `0xFFCFFFEF`
    -> `core is set to unrecoverable state`.
  - Meanwhile, on Windows Restart after VPU fault/TDR, `qcdxkm8480` D3/Shutdown (`0x1407E4E9C`)
    and StopDevice (`0x14006B75C`) still called `VedDeInitVideoCore (0x2004 / 0x2000)`, hanging
    before Event 13 / `PEP_NOTIFY_PPM_ENTER_SYSTEM_STATE`.

Fixes (3 instructions total):
  * [P9r]   `0x1407BDCC4` (`VedHandlePowerChange`): `cbnz w12, #0x1407be30c` -> `cbnz w12, #0x1407be2a8`
            (clean no-op exit on `NewState != 0`, releasing mutex `[x22+0x38]` and returning 0 while
            keeping `PowerOnMask=1, ClockOnMask=1, PowerState=F0` so `F2->F0` hits Qualcomm's own
            `0x1407BE0DC` fast-path skipping `VedInitVideoCore`/`VedTzWarmboot` and `VedISR` stays live).
  * [P9s-1] `0x1407E4E9C`: `bl #0x1407de3f0` (`VedDeInitVideoCore(0x2004)` on D3/Shutdown) -> `mov w0, #0`.
  * [P9s-2] `0x14006B75C`: `bl #0x1407de3f0` (`VedDeInitVideoCore(0x2000)` on StopDevice) -> `mov w0, #0`.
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
SRC_V70 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v70"
DST_V71 = ROOT / "out" / "iris_vpu35_pilot" / "qcdx8480_v71"
DELTA_ZIP = ROOT / "scratch" / "qcdx_v71_delta.zip"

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


def enc_cbnz_w(pc: int, target: int, reg: int) -> int:
    delta = target - pc
    assert (delta & 3) == 0 and -(1 << 20) <= delta < (1 << 20)
    return 0x35000000 | (((delta >> 2) & 0x7FFFF) << 5) | (reg & 0x1F)


PATCHES = [
    (
        0x1407BDCC4,
        enc_cbnz_w(0x1407BDCC4, 0x1407BE30C, 12),
        enc_cbnz_w(0x1407BDCC4, 0x1407BE2A8, 12),
        "[P9r] Keep VPU F0 PowerOnMask/ClockOnMask active on F0->F1/F2 (skip VedTzWarmboot 0x1002 + keep VedISR live)",
    ),
    (
        0x1407E4E9C,
        enc_bl(0x1407E4E9C, 0x1407DE3F0),
        0x52800000,  # mov w0, #0
        "[P9s-1] Skip VedDeInitVideoCore(0x2004) on D3/Shutdown (prevent Windows Restart black-screen hang)",
    ),
    (
        0x14006B75C,
        enc_bl(0x14006B75C, 0x1407DE3F0),
        0x52800000,  # mov w0, #0
        "[P9s-2] Skip VedDeInitVideoCore(0x2000) on StopDevice (prevent unload/restart hang)",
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
    assert SRC_V70.is_dir(), f"Missing {SRC_V70}"
    if DST_V71.exists():
        shutil.rmtree(DST_V71)
    shutil.copytree(SRC_V70, DST_V71)

    kmd_p = DST_V71 / "qcdxkm8480.sys"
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

    bump_pe_version(raw, 0x00B50046, 0x00B50047)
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
        "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.71 (Iris VPU35 Keep-F0 No-Warmboot + D3 Restart-Hang Fix)",
    )
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(kmd_p)])
    pe_v = pefile.PE(str(kmd_p), fast_load=False)
    lc_v = pe_v.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc_v.DynamicValueRelocTableSection == 12 and lc_v.DynamicValueRelocTableOffset == 0x30B0
    vv = pe_v.VS_FIXEDFILEINFO[0]
    assert (vv.FileVersionMS, vv.FileVersionLS) == (0x00200000, 0x00B50047)
    pe_v.close()
    sha = hashlib.sha256(kmd_p.read_bytes()).hexdigest()[:16].upper()
    print(f"[PASS] qcdxkm8480.sys v32.0.181.71 signed & DVRT-verified! CheckSum={hex(chk)} SHA256={sha}")

    inf_p = DST_V71 / "qcdx8480.inf"
    txt, enc = read_inf_raw(inf_p)
    txt = bump_driver_ver(txt, "32.0.181.71", date_str="12/18/2026")
    assert "QCDX_MftRegistration, QCDX_AcpiConfig_ma_107" in txt
    assert "HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO, PreventPowerCollapse, %REG_DWORD%, 1" in txt
    assert "12/18/2026,32.0.181.71" in txt
    write_inf_raw(inf_p, txt, enc)

    hwids = extract_inf_hwids(txt)
    entries = [
        (f.name, str(f), False)
        for f in sorted(DST_V71.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    cat_p = DST_V71 / "qcdx8480.cat"
    build_signed_cat_v2(entries, hwids, str(cat_p), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
    for pe_name in ("qcdxkm8480.sys", "qcdx11arm64xum.dll", "qcdx12arm64xum.dll"):
        run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(DST_V71 / pe_name)])
    print(f"[CAT OK] qcdx8480_v71/qcdx8480.cat ({len(entries)} entries, DriverVer=12/18/2026,32.0.181.71)")

    if DELTA_ZIP.exists():
        DELTA_ZIP.unlink()
    with zipfile.ZipFile(DELTA_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fn in ("qcdxkm8480.sys", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(DST_V71 / fn, fn)
    print(f"[ZIP OK] {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
