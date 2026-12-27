#!/usr/bin/env python3
"""Isolated ARM64 OLED PEP lab packages. Never change the installed or staged PEP."""

import argparse
import hashlib
import json
import shutil
from pathlib import Path

import capstone
import pefile
from build_custom_wdf_linux import (
    CERT_DIR,
    DRIVERS,
    WDK_ROOT,
    WIN_DRV,
    build_kmdf,
    run_checked,
)
from qcdx8480_analyzer.build_cat_v2 import build_signed_cat_v2

ROOT = Path(__file__).resolve().parents[1]


def build(native, coord=False, v311=False):
    coord = coord or v311
    native = native or coord
    name = "qcpep8750" if native else "Np05jStubPep"
    lab = ROOT / "out" / ("qcpep8750_oled_v30" if native else "oled_standby_v30")
    if coord:
        lab = ROOT / "out" / ("qcpep8750_v311" if v311 else "qcpep8750_v31")
    src, pkg = WIN_DRV / name, lab / name
    pkg.mkdir(parents=True, exist_ok=True)
    (lab / "Common").mkdir(exist_ok=True)
    for hdr in ("Np05jOledStandby.h", "Np05jOledWdf.h", "Np05jOledWorker.h"):
        shutil.copyfile(WIN_DRV / "Common" / hdr, lab / "Common" / hdr)
    driver = next(d.copy() for d in DRIVERS if d["name"] == name)
    driver["cflags"] = [*driver.get("cflags", []), "-DNP05J_OLED_STANDBY=1"]
    if coord:
        driver["cflags"].append("-DNP05J_COORD_S0IX=1")
    if v311:
        driver["cflags"].append("-DNP05J_V311=1")
    if native:
        for subdir in driver["extra_includes"]:
            shutil.copytree(src / subdir, pkg / subdir, dirs_exist_ok=True)
    shutil.copyfile(src / (name + ".c"), pkg / (name + ".c"))
    old, new = ("6.0.5.0", "6.0.6.0") if native else ("5.2.0.0", "5.3.0.0")
    if coord:
        new = "6.1.1.0" if v311 else "6.1.0.0"
    rc = (src / (name + ".rc")).read_text()
    inf_text = (src / (name + ".inf")).read_text()
    assert old in inf_text and old.replace(".", ",") in rc
    rc = rc.replace(old, new).replace(old.replace(".", ","), new.replace(".", ","))
    inf_text = inf_text.replace(old, new)
    if native:
        reset = "EnablePepDirectPsciReset,0x00010003,1"
        assert reset in inf_text and "12/15/2026," + new in inf_text
        inf_text = inf_text.replace(
            reset,
            "EnablePepDirectPsciReset,0x00010001,1"
            if v311
            else "EnablePepDirectPsciReset,0x00010003,0",
        )
        if coord:
            old_flag = "EnableCoordS0ix,0x00010003,0"
            assert inf_text.count(old_flag) == 1
            inf_text = inf_text.replace(old_flag, "EnableCoordS0ix,0x00010001,1")
            inf_text = inf_text.replace(
                "(qcpep8750)",
                "(qcpep8750 v31.1 PEP WFI)"
                if v311
                else "(qcpep8750 v31 coordinated idle lab)",
            )
        else:
            inf_text = inf_text.replace("(qcpep8750)", "(qcpep8750 OLED Lab)")
    else:
        inf_text = inf_text.replace("12/14/2026,", "12/15/2026,").replace(
            "Minimal Stub Power Engine Plug-in", "Native OLED Standby PEP (Lab)"
        )
    (pkg / (name + ".rc")).write_text(rc)
    (pkg / (name + ".inf")).write_text(inf_text.replace("\n", "\r\n"))
    # Use an existing WDK overlay read-only. No UMDF compatibility edits.
    kit = tuple(WDK_ROOT / d / "c" for d in ("wdk", "sdk", "sdk_arm64")) + (
        WDK_ROOT / "vfs_overlay.json",
    )
    (info,) = build_kmdf([driver], lab, lab / "obj", kit)
    sys, inf, cat = (pkg / (name + ext) for ext in (".sys", ".inf", ".cat"))
    pe = pefile.PE(str(sys))
    version = pe.VS_FIXEDFILEINFO[0]
    a, b, c, d = map(int, new.split("."))
    assert (version.FileVersionMS, version.FileVersionLS) == (
        (a << 16) | b,
        (c << 16) | d,
    )
    dis = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    dis.skipdata = True
    calls = []
    for sec in pe.sections:
        if not sec.IMAGE_SCN_MEM_EXECUTE:
            continue
        code = sec.get_data()
        for offset in range(0, len(code) - 3, 4):
            word = int.from_bytes(code[offset : offset + 4], "little")
            if word & 0xFFE0001F in (0xD4000002, 0xD4000003):
                calls.append((sec.VirtualAddress + offset, word))
    if v311:
        assert len(calls) == 1 and calls[0][1] == 0xD4000003, calls
        rva = calls[0][0]
        # Reject any change to the final reset helper until its arguments
        # and barriers have been re-audited against the signed PE.
        body = pe.get_data(rva - 28, 32)
        context = list(dis.disasm_lite(body, rva - 28))
        assert [(i[2], i[3]) for i in context] == [
            ("mov", "w0, #9"),
            ("mov", "x1, xzr"),
            ("mov", "x2, xzr"),
            ("mov", "x3, xzr"),
            ("movk", "w0, #0x8400, lsl #16"),
            ("dsb", "sy"),
            ("isb", ""),
            ("smc", "#0"),
        ], context
        print(f"ARM64 {name} v{new}, one SYSTEM_RESET call at RVA {rva:#x}, no HVC")
        for a, _, op, operands in context:
            print(f"  {a:#x} {op} {operands}")
    else:
        assert not calls, calls
        print(f"ARM64 {name} v{new}, no SMC/HVC in executable sections")
    ca = CERT_DIR / "np05j_testsign.crt"
    build_signed_cat_v2(
        [(p.name, str(p), False) for p in (sys, inf)],
        [r"ACPI\QCOM0F17", r"ACPI\VEN_QCOM&DEV_0F17"],
        str(cat),
        str(CERT_DIR / "np05j_leaf.crt"),
        str(CERT_DIR / "np05j_leaf.key"),
        str(ca),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca), "-in", str(cat)])
    run_checked(
        [
            "osslsigncode",
            "verify",
            "-CAfile",
            str(ca),
            "-catalog",
            str(cat),
            "-in",
            str(sys),
        ]
    )
    # osslsigncode 2.8 cannot parse standalone INF input. Check both flat
    # subject identifiers inside the signed catalog, as used by SetupAPI.
    for alg in ("sha1", "sha256"):
        assert hashlib.new(alg, inf.read_bytes()).digest() in cat.read_bytes()
    print("CAT signature, SYS catalog, INF SHA-1 and SHA-256 members verified")
    (lab / "build.json").write_text(json.dumps(info, indent=2))
    stage = lab / "stage" / name
    stage.mkdir(parents=True, exist_ok=True)
    for p in (sys, inf, cat):
        shutil.copyfile(p, stage / p.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--qcpep8750", action="store_true", help="build the native SM8750 S0ix lab PEP"
    )
    parser.add_argument(
        "--v31",
        action="store_true",
        help="build isolated qcpep8750 with coordinated idle and RPMh v4",
    )
    parser.add_argument(
        "--v311",
        action="store_true",
        help="v31.1 native WFI and confirmed final restart only",
    )
    args = parser.parse_args()
    build(args.qcpep8750, args.v31, args.v311)
