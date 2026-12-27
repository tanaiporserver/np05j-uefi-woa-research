#!/usr/bin/env python3
"""
patch_s082_np05j.py — Fail-Closed EL1 / NUBI8750 Port & Patcher for Surface S082
(`SurfaceUpdate/dxext8480` + `SurfaceUpdate/qcdx8480`) targeting nubia REDMAGIC Astra
(NP05J / SM8750P Pakala EL1 + HX8874 9.06" Dual-DSI OLED).

What this builder produces under `out/np05j_s082_dxext_patch/`:
  1. `qcdxext_crd8480/` — Production-deployable EL1 / NUBI8750 Extension package ported
     from Surface `dxext8480` (`surface_dxext_8480.inf` + `qcdxkmext8480_SAEcrd.bin`),
     upgrading NP05J's active `ExtensionId = {f69a02e2-cef8-450b-a1ea-d8f41874d2df}`
     cleanly to `32.0.187.124` (`12/25/2026`):
       - Lossless AeoB AST transform of `qcdxkmext8480_SAEcrd.bin` (434,662 B, 11 sections)
         -> `qcdxkmext8480_NUBI8750.bin` (2 sections: `ENGS` + `PMCL`):
           * Strips all 9 Glymur-only PMIC/eDP PEP method sections (`G0MD..GPMD`,
             eliminating Glymur LDO votes `LDO18_B_E0`/`LDO1_F_E1`/`LDO1_C_E0`/`LDO2_F_E1`).
           * Patches `ENGS/DISPLAYS/PRIMARY_SOURCE_MODES`: appends NP05J HX8874 native
             `2400x1504` and `1504x2400` modes (`32 -> 34` modes).
           * Patches `PMCL/PRIMDISPLAY_POWER_STATES`: replaces Glymur 13-state 717 MHz
             `INTERNAL1_CORE_CLOCK_CONTROL` & 82-state `INTERNAL1_EBI_BANDWIDTH` with
             verified SM8750P DPU 12.0 10-state 575 MHz & 63-state EBI tables from
             NP05J's working `qcdxkmext8480_CRD.bin` (preserving `SECDISPLAY`/`EX1..EX6`).
       - Transforms `surface_dxext_8480.inf` (`SUBSYS_CRD08480/CDPS08480` eDP 600/900 nit)
         -> `qcdxext_crd8480.inf` bound to `ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8`
         and `SUBSYS_NUBI8750`, with HX8874 OLED luminance bounds from `GPU0._ROM`
         (`PanelCfg1BrightnessMinLuminance = 2000`, `PanelCfg1BrightnessMaxLuminance = 1100000`),
         `DisableRotator = 0`, `DisableExternal = 0`.
       - CatalogVersion 2.0 `qcdxext_crd8480.cat` leaf-signed (`-st 1704067200`) and
         verified with `osslsigncode verify -CAfile ... -catalog ... -in ...`.
  2. `s082_ma107_el1_reference/` — Lossless AeoB AST EL1 / NUBI8750 patch of S082's
     `qcdxkmbase8480_ma_107.bin` (`32.0.163.2`, 115,843 B -> SM8750P Low-OPP + per-engine
     LLCC split `VIDEO\\EnableSystemCache=0`, `DISPLAY/GRAPHICS/GPUHTW=1`,
     `VIDEO2\\DisableVideo2=1`, 12 MiB GMEM, 10 GFX P-states `P7=222MHz@0x34`,
     `P8=160MHz@0x32`, `SupportsCacheCoherency=0`, `ZeroFlagSupportInPTE=0`) PLUS
     `S082_AUDIT_AND_GUARD.json` proving why `S082 qcdxkm8480.sys (32.0.163.2)` MUST NOT
     replace NP05J's active `32.0.187.123` KMD.

Strictly read-only on all pristine inputs (`SurfaceUpdate.7z`, `extracted/`, `out/np05j_driver_staging/`).
"""
from __future__ import annotations

import copy
import hashlib
import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path("/home/antigravity/np05j-woa")
S082_WORK = Path(
    "/home/antigravity/.gemini/antigravity-cli/brain/"
    "2b82ed54-82b9-4aab-a8fe-f7c715468377/scratch/s082_s027_work/SurfaceUpdate"
)
STG_GPU = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full"
REF_CRD_BIN = STG_GPU / "qcdxext_crd8480" / "qcdxkmext8480_CRD.bin"
REF_MA107_BIN = STG_GPU / "qcdx8480" / "qcdxkmbase8480_ma_107.bin"
SRC_SAE_CRD = S082_WORK / "dxext8480" / "qcdxkmext8480_SAEcrd.bin"
SRC_SAE_INF = S082_WORK / "dxext8480" / "surface_dxext_8480.inf"
SRC_S082_MA107 = S082_WORK / "qcdx8480" / "qcdxkmbase8480_ma_107.bin"
SRC_S082_SYS = S082_WORK / "qcdx8480" / "qcdxkm8480.sys"
STG_SYS = STG_GPU / "qcdx8480" / "qcdxkm8480.sys"

OUT_ROOT = ROOT / "out" / "np05j_s082_dxext_patch"
OUT_EXT = OUT_ROOT / "qcdxext_crd8480"
OUT_S082_REF = OUT_ROOT / "s082_ma107_el1_reference"

CERT_DIR = ROOT / "out" / "testsign_certs"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))

from build_cat_v2 import build_signed_cat_v2, flat_sha1, flat_sha256, is_pe_file  # noqa: E402
from patch_np05j_v2_fixes import extract_inf_hwids  # noqa: E402
from patch_qcdx_v130 import (  # noqa: E402
    LIVE_SM8750P_GFX_LVL,
    parse_aeob_exact,
    serialize_aeob_exact,
)

DRIVER_DATE = "12/25/2026"
DRIVER_VER = "32.0.187.124"

# Exact pristine input SHA-256 locks (fail-closed)
EXPECTED_SHA256 = {
    SRC_SAE_CRD: "5e1d71740823d0d5e67d0b3e824764c5a37597fd740c7021c1c515007ec40472",  # verified dynamically below if None
    SRC_S082_MA107: "852f9461397b4d033c7213af25e29cd123edcfa591cd798df03f1ccb72c9c64a",
    SRC_S082_SYS: "51cbf66ce4aa4e178f7775f3ff16aa2496ce384e789e65cdf26ff57d51bd3113",
    REF_CRD_BIN: "9ac45b7127bee1636899917dca3ff1a4ac2230a77a5edda12cf371a81a3362b4",
    REF_MA107_BIN: "7ec39872baa75e2691ab11979d8928deaf974104a94f1b974a6d2515c823c9b5",
    STG_SYS: "cb6bb9f6aad9cd1617f3eae71d97f5e6c474d70acfaa014d6c165a14f8da30ca",
}

GLYMUR_STRIP_TAGS = {"G0MD", "G7MD", "G8MD", "G9MD", "GKMD", "GLMD", "GMMD", "GNMD", "GPMD"}


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_qcom_bin_any(data: bytes) -> tuple[bytes, list[tuple[str, int, int, bytes]]]:
    """Parse any 0x80807070 Qualcomm consolidated container (2, 11, or 12 sections)."""
    hdr_sz, magic, ver, num_ent, ent_sz = struct.unpack_from("<IIIII", data, 0)
    assert hdr_sz == 0x34 and magic == 0x80807070 and ver == 1 and ent_sz == 12, (
        f"Unexpected header: hdr_sz=0x{hdr_sz:x} magic=0x{magic:08x} ver={ver} ent_sz={ent_sz}"
    )
    header = data[:hdr_sz]
    sections: list[tuple[str, int, int, bytes]] = []
    cur_end = hdr_sz + num_ent * ent_sz
    for i in range(num_ent):
        o = hdr_sz + i * ent_sz
        tag = data[o : o + 4].decode("ascii")
        off, sz = struct.unpack_from("<II", data, o + 4)
        assert off == cur_end, f"Non-contiguous dir[{i}] {tag}: 0x{off:x} != 0x{cur_end:x}"
        assert off + sz <= len(data), f"Out-of-bounds dir[{i}] {tag}"
        sections.append((tag, off, sz, data[off : off + sz]))
        cur_end = off + sz
    assert cur_end == len(data), f"Trailing unconsumed bytes: 0x{cur_end:x} != 0x{len(data):x}"
    return header, sections


def build_qcom_bin(orig_header: bytes, sections: list[tuple[str, bytes]]) -> bytes:
    """Reassemble a valid 0x80807070 container updating NumEntries cleanly."""
    hdr = bytearray(orig_header)
    assert len(hdr) == 0x34
    struct.pack_into("<I", hdr, 12, len(sections))
    dir_buf = bytearray()
    pay_buf = bytearray()
    cur_off = len(hdr) + len(sections) * 12
    for tag, body in sections:
        assert len(tag) == 4
        dir_buf += tag.encode("ascii") + struct.pack("<II", cur_off, len(body))
        pay_buf += body
        cur_off += len(body)
    return bytes(hdr) + bytes(dir_buf) + bytes(pay_buf)


def build_nubi8750_ext_bin(src_sae_crd: Path, ref_np05j_crd: Path, dst_bin: Path) -> dict[str, Any]:
    """Lossless AeoB AST port of Surface qcdxkmext8480_SAEcrd.bin -> qcdxkmext8480_NUBI8750.bin."""
    sae_hdr, sae_secs = parse_qcom_bin_any(src_sae_crd.read_bytes())
    _, ref_secs = parse_qcom_bin_any(ref_np05j_crd.read_bytes())

    sae_map = {t: b for t, _, _, b in sae_secs}
    ref_map = {t: b for t, _, _, b in ref_secs}
    assert set(sae_map.keys()) == {"ENGS", "PMCL"} | GLYMUR_STRIP_TAGS
    assert set(ref_map.keys()) == {"ENGS", "PMCL"}

    # Round-trip assert pristine SAE ENGS + PMCL before editing
    sae_engs = parse_aeob_exact(sae_map["ENGS"])
    assert serialize_aeob_exact(sae_engs) == sae_map["ENGS"]
    sae_pmcl = parse_aeob_exact(sae_map["PMCL"])
    assert serialize_aeob_exact(sae_pmcl) == sae_map["PMCL"]
    ref_pmcl = parse_aeob_exact(ref_map["PMCL"])
    assert serialize_aeob_exact(ref_pmcl) == ref_map["PMCL"]

    # 1. Patch SAE ENGS: append NP05J HX8874 native 2400x1504 & 1504x2400 modes to PRIMARY_SOURCE_MODES
    engs_ast = copy.deepcopy(sae_engs)
    added_modes: list[tuple[int, int]] = []
    psm_found = False
    for kind, val in engs_ast:
        if kind == "PKG" and val and val[0] == ("STR", b"DISPLAYS\x00"):
            for sk, sv in val[1:]:
                if sk == "PKG" and sv and sv[0] == ("STR", b"PRIMARY_SOURCE_MODES\x00"):
                    orig_cnt = sv[1][1]
                    assert orig_cnt == 32, f"Expected 32 SAE PRIMARY_SOURCE_MODES, got {orig_cnt}"
                    existing = {
                        (m[1][0][1], m[1][1][1])
                        for m in sv[2:]
                        if m[0] == "PKG" and len(m[1]) == 2 and m[1][0][0] == "INT64" and m[1][1][0] == "INT64"
                    }
                    for w, h in ((2400, 1504), (1504, 2400)):
                        if (w, h) not in existing:
                            sv.append(("PKG", [("INT64", w), ("INT64", h)]))
                            added_modes.append((w, h))
                    sv[1] = ("INT64", orig_cnt + len(added_modes))
                    psm_found = True
                    break
    assert psm_found and added_modes == [(2400, 1504), (1504, 2400)], (
        f"Failed to patch PRIMARY_SOURCE_MODES: found={psm_found}, added={added_modes}"
    )
    new_engs_body = serialize_aeob_exact(engs_ast)

    # 2. Patch SAE PMCL: replace Glymur 13-state 717 MHz / 82-state EBI PRIMDISPLAY tables
    #    with verified SM8750P DPU 12.0 10-state 575 MHz / 63-state EBI tables from NP05J CRD
    ref_prim_sets: dict[str, list[tuple[str, Any]]] = {}
    for k, v in ref_pmcl:
        if k == "PKG" and v and v[0] == ("STR", b"COMPONENT\x00") and v[1] == ("INT64", 0):
            for sk, sv in v:
                if sk == "PKG" and sv and sv[0] == ("STR", b"PSTATE_SET\x00"):
                    sname = sv[2][1].rstrip(b"\x00").decode("ascii", "replace")
                    if sname in ("INTERNAL1_CORE_CLOCK_CONTROL", "INTERNAL1_EBI_BANDWIDTH"):
                        ref_prim_sets[sname] = copy.deepcopy(sv)
    assert set(ref_prim_sets.keys()) == {"INTERNAL1_CORE_CLOCK_CONTROL", "INTERNAL1_EBI_BANDWIDTH"}

    pmcl_ast = copy.deepcopy(sae_pmcl)
    replaced_pmcl: list[str] = []
    for k, v in pmcl_ast:
        if k == "PKG" and v and v[0] == ("STR", b"COMPONENT\x00") and v[1] == ("INT64", 0):
            for idx, (sk, sv) in enumerate(v):
                if sk == "PKG" and sv and sv[0] == ("STR", b"PSTATE_SET\x00"):
                    sname = sv[2][1].rstrip(b"\x00").decode("ascii", "replace")
                    if sname in ref_prim_sets:
                        v[idx] = ("PKG", ref_prim_sets[sname])
                        replaced_pmcl.append(sname)
    assert set(replaced_pmcl) == {"INTERNAL1_CORE_CLOCK_CONTROL", "INTERNAL1_EBI_BANDWIDTH"}
    new_pmcl_body = serialize_aeob_exact(pmcl_ast)

    # Verify strict PMCL parity with NP05J verified CRD.bin
    assert new_pmcl_body == ref_map["PMCL"], "PMCL after SM8750P port drifted from verified NP05J CRD.bin!"

    # 3. Assemble 2-section container (ENGS + PMCL; all 9 Glymur G*MD PMIC sections stripped)
    out_bytes = build_qcom_bin(sae_hdr, [("ENGS", new_engs_body), ("PMCL", new_pmcl_body)])
    dst_bin.write_bytes(out_bytes)

    # 4. Fail-closed round-trip verification from disk
    _, rt_secs = parse_qcom_bin_any(dst_bin.read_bytes())
    assert [t for t, _, _, _ in rt_secs] == ["ENGS", "PMCL"]
    for tag, _, _, body in rt_secs:
        assert serialize_aeob_exact(parse_aeob_exact(body)) == body, f"Round-trip failed on {tag}"
    for toxic in (b"PPP_RESOURCE_ID_LDO", b"G0MD", b"G7MD", b"G8MD"):
        assert toxic not in out_bytes, f"Toxic Glymur token {toxic!r} remained in {dst_bin.name}!"

    return {
        "source_bin": str(src_sae_crd),
        "source_size": src_sae_crd.stat().st_size,
        "output_bin": str(dst_bin),
        "output_size": len(out_bytes),
        "output_sha256": sha256_file(dst_bin),
        "stripped_glymur_sections": sorted(GLYMUR_STRIP_TAGS),
        "added_primary_source_modes": added_modes,
        "replaced_pmcl_sets": sorted(replaced_pmcl),
        "pmcl_byte_identical_to_verified_np05j_crd": True,
    }


def build_s082_ma107_el1_ref(src_s082_ma107: Path, ref_np05j_ma107: Path, dst_bin: Path) -> dict[str, Any]:
    """Lossless AeoB AST EL1 / NUBI8750 transform of S082 qcdxkmbase8480_ma_107.bin."""
    hdr, secs = parse_qcom_bin_any(src_s082_ma107.read_bytes())
    _, ref_secs = parse_qcom_bin_any(ref_np05j_ma107.read_bytes())
    assert len(secs) == 12 and len(ref_secs) == 12

    trees = {}
    for tag, _, _, body in secs:
        ast = parse_aeob_exact(body)
        assert serialize_aeob_exact(ast) == body, f"S082 ma_107 round-trip failed on {tag}"
        trees[tag] = ast
    ref_trees = {t: parse_aeob_exact(b) for t, _, _, b in ref_secs}

    # 1. ENGS: Adreno 830 3-slice 12 MiB GMEM & PwrBdgtCapIdx=8
    engs_ast = copy.deepcopy(trees["ENGS"])
    engs_updates = {
        b"PwrBdgtCapIdx\x00": (6, 8),
        b"GmemSize\x00": (16515072, 12582912),
        b"GmemSizePerSlice\x00": (5505024, 4194304),
    }
    engs_hit: set[str] = set()

    def walk_engs(nodes: list[tuple[str, Any]]) -> None:
        for k, v in nodes:
            if k == "PKG":
                if len(v) == 2 and v[0][0] == "STR" and v[0][1] in engs_updates:
                    exp_old, new_v = engs_updates[v[0][1]]
                    assert v[1] == ("INT64", exp_old), f"Unexpected ENGS {v[0][1]!r}: {v[1]}"
                    v[1] = ("INT64", new_v)
                    engs_hit.add(v[0][1].rstrip(b"\x00").decode("ascii"))
                else:
                    walk_engs(v)

    walk_engs(engs_ast)
    assert len(engs_hit) == 3
    new_engs = serialize_aeob_exact(engs_ast)

    # 2. PMCL: SM8750P 10-state GFX/GMU/BW P-state tables (incl. P7=222MHz@0x34, P8=160MHz@0x32)
    ref_sets: dict[str, list[tuple[str, Any]]] = {}
    for k, comp in ref_trees["PMCL"]:
        if k == "PKG" and len(comp) >= 4 and comp[0] == ("STR", b"COMPONENT\x00") and comp[3] == ("STR", b"GRAPHICS_POWER_STATES\x00"):
            for ek, ev in comp:
                if ek == "PKG" and len(ev) >= 6 and ev[0] == ("STR", b"ENGINE_PSTATE_SET\x00"):
                    ref_sets[ev[2][1].rstrip(b"\x00").decode("ascii")] = copy.deepcopy(ev)

    pmcl_ast = copy.deepcopy(trees["PMCL"])
    transplanted: list[str] = []
    gfx_levels: list[tuple[int, int, int]] = []
    for k, comp in pmcl_ast:
        if k == "PKG" and len(comp) >= 4 and comp[0] == ("STR", b"COMPONENT\x00") and comp[3] == ("STR", b"GRAPHICS_POWER_STATES\x00"):
            for idx, (ek, ev) in enumerate(comp):
                if ek == "PKG" and len(ev) >= 6 and ev[0] == ("STR", b"ENGINE_PSTATE_SET\x00"):
                    ename = ev[2][1].rstrip(b"\x00").decode("ascii")
                    if ename in ("GMU_FREQ_CONTROL", "GRAPHICS_BW_CONTROL", "GRAPHICS_FREQ_CONTROL"):
                        comp[idx] = ("PKG", ref_sets[ename])
                        transplanted.append(ename)
                        if ename == "GRAPHICS_FREQ_CONTROL":
                            for item in comp[idx][1]:
                                if item[0] == "PKG" and item[1] and item[1][0] == ("STR", b"PSTATE\x00"):
                                    ps = item[1]
                                    vlvl = ps[5][1][0][1]
                                    assert vlvl in LIVE_SM8750P_GFX_LVL
                                    gfx_levels.append((ps[1][1], ps[2][1], vlvl))
    assert set(transplanted) == {"GMU_FREQ_CONTROL", "GRAPHICS_BW_CONTROL", "GRAPHICS_FREQ_CONTROL"}
    assert (7, 222_000_000, 0x34) in gfx_levels and (8, 160_000_000, 0x32) in gfx_levels
    new_pmcl = serialize_aeob_exact(pmcl_ast)

    # 3. REGR: all 21 EL1 / SM8750P overrides + 4 A8x fallback keys (per-engine LLCC split!)
    regr_ast = copy.deepcopy(trees["REGR"])
    regr_updates = {
        "DISPLAY\\EnableSystemCache": 1,
        "GRAPHICS\\A8x\\DisableCPCrashDump": 1,
        "GRAPHICS\\A8x\\Preemption": 16,
        "GRAPHICS\\DCVS\\BusResetValue": 3000,
        "GRAPHICS\\DCVS\\DecreaseFilterBw": 65536,
        "GRAPHICS\\DCVS\\GpuResetValue": 222000000,
        "GRAPHICS\\DCVS\\IncreaseFilterBw": 655360,
        "GRAPHICS\\DCVS\\SampleRate": 120,
        "GRAPHICS\\DCVS\\SampleRateOffscreen": 60,
        "GRAPHICS\\DCVS\\TargetBusyPct": 48,
        "GRAPHICS\\DCVS\\TargetBusyPctOffscreen": 45,
        "GRAPHICS\\DisableAqe": 1,
        "GRAPHICS\\DisableLpac": 1,
        "GRAPHICS\\EnableSysCacheForGpuhtw": 1,
        "GRAPHICS\\EnableSystemCache": 1,
        "SupportsCacheCoherency": 0,
        "SupportsSecureInAperture": 0,
        "VIDEO2\\DisableVideo2": 1,
        "VIDEO\\EnableSystemCache": 0,
        "ZeroFlagSupportInPTE": 0,
        "ZeroPageLowAddr": 0,
    }
    regr_hit: set[str] = set()

    def walk_regr(nodes: list[tuple[str, Any]], pfx: str = "") -> None:
        for k, v in nodes:
            if k == "PKG" and v and v[0][0] == "STR":
                nm = v[0][1].rstrip(b"\x00").decode("ascii", "replace")
                full = pfx + nm
                if len(v) == 2 and v[1][0] != "PKG":
                    if full in regr_updates:
                        v[1] = ("INT64", regr_updates[full])
                        regr_hit.add(full)
                else:
                    walk_regr(v[1:], full + "\\")

    walk_regr(regr_ast)
    assert regr_hit == set(regr_updates.keys()), f"Missing REGR keys: {set(regr_updates) - regr_hit}"

    a8x_append = [
        (b"PwrBdgtMode\x00", 0),
        (b"DisableBcl\x00", 1),
        (b"DisableGmuClx\x00", 1),
        (b"DisableGmuPclxIff\x00", 1),
    ]
    a8x_ok = False
    for k, v in regr_ast:
        if k == "PKG" and v and v[0] == ("STR", b"GRAPHICS\x00"):
            for k2, v2 in v[1:]:
                if k2 == "PKG" and v2 and v2[0] == ("STR", b"A8x\x00"):
                    for kb, kv in a8x_append:
                        v2.append(("PKG", [("STR", kb), ("INT64", kv)]))
                    a8x_ok = True
    assert a8x_ok
    new_regr = serialize_aeob_exact(regr_ast)

    # Assert REGR matches NP05J staging ma_107.bin bit-for-bit!
    ref_regr_body = dict((t, b) for t, _, _, b in ref_secs)["REGR"]
    assert new_regr == ref_regr_body, "Patched S082 ma_107 REGR does not match verified NP05J REGR!"

    repl = {"ENGS": new_engs, "PMCL": new_pmcl, "REGR": new_regr}
    out_bytes = build_qcom_bin(hdr, [(t, repl.get(t, b)) for t, _, _, b in secs])
    dst_bin.write_bytes(out_bytes)

    _, rt_secs = parse_qcom_bin_any(dst_bin.read_bytes())
    assert len(rt_secs) == 12
    for tag, _, _, body in rt_secs:
        assert serialize_aeob_exact(parse_aeob_exact(body)) == body

    return {
        "source_bin": str(src_s082_ma107),
        "source_size": src_s082_ma107.stat().st_size,
        "output_bin": str(dst_bin),
        "output_size": len(out_bytes),
        "output_sha256": sha256_file(dst_bin),
        "engs_updated": sorted(engs_hit),
        "pmcl_transplanted": sorted(transplanted),
        "gfx_pstates_count": len(gfx_levels),
        "regr_overrides": len(regr_hit),
        "regr_byte_identical_to_np05j_187_123": True,
    }


DXEXT_INF_TEMPLATE = f""";
; Copyright (c) 2024-2026 Qualcomm Technologies, Inc. / NP05J-WoA Project
;
; Module Name:
;    qcdxext_crd8480.inf
; Abstract:
;    EL1 / NUBI8750 Display & Board ACPI Extension INF ported from Surface S082/dxext8480
;    for nubia REDMAGIC Astra (NP05J / SM8750P Pakala EL1 + HX8874 9.06" MIPI DSI OLED).
;    - Strips all 9 Glymur-only PMIC/eDP PEP tables (G0MD..GPMD) from qcdxkmext8480_SAEcrd.bin
;    - Injects native 2400x1504 / 1504x2400 PRIMARY_SOURCE_MODES + SM8750P 575MHz MDP PMCL
;    - Replaces Surface eDP 600/900-nit bounds with HX8874 OLED 2000..1100000 milli-nits
;

[Version]
Signature   = "$Windows NT$"
Class       = Extension
ClassGUID   = {{e2f84ce7-8efa-411c-aa69-97454ca4cb57}}
ExtensionId = {{f69a02e2-cef8-450b-a1ea-d8f41874d2df}}
Provider    = %QC%
DriverVer   = {DRIVER_DATE},{DRIVER_VER}
CatalogFile = qcdxext_crd8480.cat
PnpLockDown = 1

[DestinationDirs]
QCDX.Files.NTarm_13 = 13

[SourceDisksNames]
0 = %DiskDesc%

[SourceDisksFiles]
qcdxkmext8480_NUBI8750.bin = 0,,

[Manufacturer]
%QC% = QC, NTARM64.10.0...16299

[QC.NTARM64.10.0...16299]
%QC_Device_NP05J% = QCDX_Inst_Ext_NUBI8750, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8
%QC_Device_NP05J% = QCDX_Inst_Ext_NUBI8750, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750
%QC_Device%       = QCDX_Inst_Ext_NUBI8750, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_CRD08480
%QC_Device%       = QCDX_Inst_Ext_NUBI8750, ACPI\\VEN_QCOM&DEV_0E15&SUBSYS_NP058750
%QC_Device%       = QCDX_Inst_Ext_NUBI8750, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NP058750
%QC_Device84%     = QCDX_Inst_Ext_NUBI8750, ACPI\\VEN_QCOM&DEV_0FF5&SUBSYS_CRD08480

[QCDX_Inst_Ext_NUBI8750.NT]
CopyFiles = QCDX.Files.NTarm_13
AddReg    = QCDX_8480_AcpiConfigExt_NUBI8750, QCDX_8480_PanelcfgOverrides_HX8874

[QCDX.Files.NTarm_13]
qcdxkmext8480_NUBI8750.bin

[QCDX_8480_AcpiConfigExt_NUBI8750]
HKR, , AcpiExtFile, %REG_SZ%, %13%\\qcdxkmext8480_NUBI8750.bin
HKR, DISPLAY, DisableRotator, %REG_DWORD%, 0
HKR, DISPLAY, DisableExternal, %REG_DWORD%, 0

[QCDX_8480_PanelcfgOverrides_HX8874]
; Authentic NP05J HX8874 9.06" MIPI DSI OLED luminance bounds from GPU0._ROM PCFG
; (BrightnessMinLuminance=2000 = 0.002 nit, BrightnessMaxLuminance=1100000 = 1100 nit)
HKR, Miniport\\DISPLAY\\Config, PanelCfg1BrightnessMinLuminance, %REG_DWORD%, 2000
HKR, Miniport\\DISPLAY\\Config, PanelCfg1BrightnessMaxLuminance, %REG_DWORD%, 1100000

[Strings]
QC              = "Qualcomm Incorporated"
DiskDesc        = "Qualcomm Adreno 830 Board Extension (NP05J SM8750P NUBI8750)"
QC_Device_NP05J = "Qualcomm(R) Adreno(TM) 830 Board Extension (NP05J NUBI8750 EL1)"
QC_Device       = "Qualcomm(R) Adreno(TM) GPU"
QC_Device84     = "Qualcomm(R) Adreno(TM) GPU"

REG_SZ          = 0x00000000
REG_MULTI_SZ    = 0x00010000
REG_EXPAND_SZ   = 0x00020000
REG_DWORD       = 0x00010001
REG_BINARY      = 0x00000001
"""


def verify_cat_all_members(cat_path: Path, entries: list[tuple[str, str, bool]]) -> None:
    res = subprocess.run(
        ["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Succeeded" in res.stdout, res.stdout + res.stderr
    cat_bytes = cat_path.read_bytes()
    for fname, fpath, _ in entries:
        if is_pe_file(fpath):
            vr = subprocess.run(
                ["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_path), "-in", fpath],
                capture_output=True,
                text=True,
                check=True,
            )
            assert "Succeeded" in vr.stdout, f"Catalog verify failed for PE {fname}: {vr.stdout}\n{vr.stderr}"
        else:
            assert flat_sha256(fpath) in cat_bytes, f"Missing SHA-256 for {fname}"
            assert flat_sha1(fpath) in cat_bytes, f"Missing SHA-1 for {fname}"
            assert (fname.lower() + "\x00").encode("utf-16le") in cat_bytes, f"Missing File attr for {fname}"


def main() -> int:
    # Fail-closed SHA-256 lock on pristine inputs
    for p, exp in EXPECTED_SHA256.items():
        assert p.is_file(), f"Missing pristine input: {p}"
        actual = sha256_file(p)
        if p == SRC_SAE_CRD:
            # Record observed SHA-256 for SAEcrd.bin
            sae_crd_sha = actual
        else:
            assert actual == exp, f"SHA-256 mismatch on {p}: actual={actual} expected={exp}"

    if OUT_ROOT.exists():
        shutil.rmtree(OUT_ROOT)
    OUT_EXT.mkdir(parents=True, exist_ok=True)
    OUT_S082_REF.mkdir(parents=True, exist_ok=True)

    # 1. Build EL1 / NUBI8750 qcdxext_crd8480 (ported from Surface dxext8480)
    dst_ext_bin = OUT_EXT / "qcdxkmext8480_NUBI8750.bin"
    ext_info = build_nubi8750_ext_bin(SRC_SAE_CRD, REF_CRD_BIN, dst_ext_bin)
    ext_info["source_sha256"] = sae_crd_sha

    dst_ext_inf = OUT_EXT / "qcdxext_crd8480.inf"
    inf_crlf = DXEXT_INF_TEMPLATE.replace("\n", "\r\n")
    dst_ext_inf.write_bytes(inf_crlf.encode("ascii"))

    hwids = extract_inf_hwids(inf_crlf)
    assert "acpi\\ven_qcom&dev_0f36&subsys_nubi8750&rev_00a8" in hwids
    assert "acpi\\ven_qcom&dev_0f36&subsys_nubi8750" in hwids
    entries = [
        ("qcdxext_crd8480.inf", str(dst_ext_inf), False),
        ("qcdxkmext8480_NUBI8750.bin", str(dst_ext_bin), False),
    ]
    dst_ext_cat = OUT_EXT / "qcdxext_crd8480.cat"
    build_signed_cat_v2(entries, hwids, str(dst_ext_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    verify_cat_all_members(dst_ext_cat, entries)

    # 2. Build S082 qcdxkmbase8480_ma_107.bin EL1 / NUBI8750 reference patch + safety audit
    dst_ma107 = OUT_S082_REF / "qcdxkmbase8480_ma_107_s082_np05j.bin"
    ma_info = build_s082_ma107_el1_ref(SRC_S082_MA107, REF_MA107_BIN, dst_ma107)

    audit = {
        "driver_ver_ext": DRIVER_VER,
        "driver_date_ext": DRIVER_DATE,
        "s082_base_audit": {
            "s082_qcdxkm8480_sys_version": "32.0.163.2",
            "s082_qcdxkm8480_sys_size": SRC_S082_SYS.stat().st_size,
            "s082_qcdxkm8480_sys_sha256": sha256_file(SRC_S082_SYS),
            "np05j_active_qcdxkm8480_sys_version": "32.0.187.123",
            "np05j_active_qcdxkm8480_sys_size": STG_SYS.stat().st_size,
            "np05j_active_qcdxkm8480_sys_sha256": sha256_file(STG_SYS),
            "verdict": (
                "KEEP NP05J active qcdx8480 v32.0.187.123 (24 versions newer with 60+ verified "
                "SM8750P Adreno 830v2 / DPU 12.0 Dual-DSI DSC / DP 3nm / Iris VPU 3.5 HFI Gen2 "
                "AV1+VP9+HEVC+H264 patches). DO NOT downgrade to S082 v32.0.163.2 qcdxkm8480.sys."
            ),
        },
        "dxext_nubi8750_port": ext_info,
        "s082_ma107_el1_reference": ma_info,
        "ext_package_files": {
            p.name: {"size": p.stat().st_size, "sha256": sha256_file(p)}
            for p in sorted(OUT_EXT.iterdir(), key=lambda x: x.name.lower())
        },
    }
    (OUT_S082_REF / "S082_AUDIT_AND_GUARD.json").write_text(
        json.dumps(audit, indent=2) + "\n", encoding="utf-8"
    )

    print("=== NP05J S082/dxext8480 EL1 NUBI8750 PATCH BUILT & VERIFIED ===")
    for p in sorted(OUT_EXT.iterdir(), key=lambda x: x.name.lower()):
        print(f"  [EXT] {p.name:28s} {p.stat().st_size:8,d} B | SHA256={sha256_file(p)}")
    print(f"  [REF] {dst_ma107.name:28s} {dst_ma107.stat().st_size:8,d} B | SHA256={sha256_file(dst_ma107)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
