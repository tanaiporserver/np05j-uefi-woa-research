#!/usr/bin/env python3
"""
assemble_qcdx_prod_v119.py — Fail-Closed Production Packager for NP05J SM8750 qcdx8480 v32.0.181.119 (Path B).

Assembles a complete, self-contained, CatalogVersion 2.0 leaf-signed Windows 11 ARM64 driver package at:
  /home/antigravity/np05j-woa/out/qcdx8480_prod_v119/
    - Top-level qcdx8480 main driver (qcdx8480.inf, qcdx8480.cat, 60 verified payload files)
    - Companion qcdxext_crd8480/ extension (qcdxext_crd8480.inf, stripped ENGS+PMCL qcdxkmext8480_CRD.bin, qcdxext_crd8480.cat)

Read-only inputs (NEVER modified):
  - Baseline v118 tree: /home/antigravity/np05j-woa/out/qcdxkm8480_v118/
  - Baseline CRD INF:   /home/antigravity/np05j-woa/out/np05j_driver_staging/Stage5_GpuAdreno830Full/qcdxext_crd8480/qcdxext_crd8480.inf
  - Track A (KMD+CRD):  /home/antigravity/np05j-woa/scratch/qcdx_v119_work/kmd_stage/
  - Track B1 (D3D/SD):  /home/antigravity/np05j-woa/scratch/qcdx_v119_work/umd_d3d_stage/
  - Track B2 (GSL):     /home/antigravity/np05j-woa/scratch/qcdx_v119_work/umd_gsl_stage/
  - NP05J TestSign CA:  /home/antigravity/np05j-woa/out/testsign_certs/

Metadata outputs (kept outside out/qcdx8480_prod_v119/ so catalog coverage stays 100% clean):
  /home/antigravity/np05j-woa/scratch/qcdx_v119_work/pkg_stage/
    - qcdx8480.inf (staged preview)
    - qcdxext_crd8480.inf (staged preview)
    - qcdx8480_inf_v118_to_v119.diff
    - qcdxext_crd8480_inf_v117_to_v119.diff
    - SHA256SUMS.txt
    - assembly_verification_report.json
"""
from __future__ import annotations

import argparse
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

ROOT = Path("/home/antigravity/np05j-woa")
SRC_V118_DIR = ROOT / "out" / "qcdxkm8480_v118"
SRC_CRD_INF = (
    ROOT
    / "out"
    / "np05j_driver_staging"
    / "Stage5_GpuAdreno830Full"
    / "qcdxext_crd8480"
    / "qcdxext_crd8480.inf"
)

WORK_DIR = ROOT / "scratch" / "qcdx_v119_work"
KMD_STAGE = WORK_DIR / "kmd_stage"
UMD_D3D_STAGE = WORK_DIR / "umd_d3d_stage"
UMD_GSL_STAGE = WORK_DIR / "umd_gsl_stage"
PKG_STAGE = WORK_DIR / "pkg_stage"
OUT_DIR = ROOT / "out" / "qcdx8480_prod_v119"
OUT_CRD_DIR = OUT_DIR / "qcdxext_crd8480"

CERT_DIR = ROOT / "out" / "testsign_certs"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2, flat_sha1, flat_sha256  # noqa: E402
from patch_np05j_v2_fixes import (  # noqa: E402
    bump_driver_ver,
    extract_inf_hwids,
    read_inf_raw,
    write_inf_raw,
)

DRIVER_DATE = "12/20/2026"
DRIVER_VER_STR = "32.0.181.119"
VER_MS_EXPECTED = 0x00200000  # 32.0
VER_LS_EXPECTED = 0x00B50077  # 181.119

# Exact expected SHA-256s of read-only baseline inputs (fail-closed)
EXPECTED_V118_INF_SHA256 = "d574328bbb4e05229d10fc896c97cc9968416af17d65d295c96d6e73457973e9"
EXPECTED_CRD_INF_SHA256 = "cfadfd34045ba4cee7f35aa66b809b6633c6cdebf143be7ff65b2142ffb100db"
EXPECTED_BASELINE_SHAS: dict[str, str] = {
    # Verified ZTE-signed SM8750 vpu35_4v.mbn
    "qcvss8480.mbn": "e0a1508322bcd7ab8eb3b84821aed027827b60922580b1b724c8cb5646536f1d",
    # Verified SM8750P 12 MiB GMEM + 1100 MHz 0xe8 OPP base config
    "qcdxkmbase8480_ma_107.bin": "b6290e2733ed7305a2d7aea1f9e2331be79570f65a9e21eb00b06e438d444257",
    # Verified Dec-9 patched ARM64X D3D12/D3D11 UMDs
    "qcdx12arm64xum.dll": "3c69a9d41478afa5968f51e2ac0d004b097f599f748e8cfce34aa959d584b248",
    "qcdx11arm64xum.dll": "11323a481a0c59c203bd5c1fd0d66ed2b58d40b6890e42ccf9180a475f442646",
}

# Dead SC8480XP/Android files stripped from v119 INF and output directory
REMOVED_DEAD_FILES_LOWER = {
    "gen80000_gmu.bin",
    "qcav1e8480.mbn",
    "qcvidencarm64xmftav18480.dll",
    "qcvidencx86mftav18480.dll",
}

# Track A / B1 / B2 staged overlays for top-level out/qcdx8480_prod_v119/
TRACK_OVERLAYS: list[tuple[str, Path, str]] = [
    # (filename, stage_dir, track_label)
    ("qcdxkm8480.sys", KMD_STAGE, "Track-A-KMD"),
    ("qcdx12chpeum.dll", UMD_D3D_STAGE, "Track-B1-D3D"),
    ("qcdx11chpeum.dll", UMD_D3D_STAGE, "Track-B1-D3D"),
    ("qcdx12x86um.dll", UMD_D3D_STAGE, "Track-B1-D3D"),
    ("qcdx11x86um.dll", UMD_D3D_STAGE, "Track-B1-D3D"),
    ("qcdxsdarm64x.dll", UMD_D3D_STAGE, "Track-B1-SD"),
    ("qcdxsdchpe.dll", UMD_D3D_STAGE, "Track-B1-SD"),
    ("qcdxsdx86.dll", UMD_D3D_STAGE, "Track-B1-SD"),
    ("libqcdx12arm64wslum.so", UMD_D3D_STAGE, "Track-B1-WSL-ELF"),
    ("libgsluser.dll", UMD_GSL_STAGE, "Track-B2-GSL"),
]

# Modified PE binaries that MUST have valid PE CheckSum + standalone NP05J leaf signature
MODIFIED_PE_NAMES = [
    "qcdxkm8480.sys",
    "libgsluser.dll",
    "qcdx12chpeum.dll",
    "qcdx11chpeum.dll",
    "qcdx12x86um.dll",
    "qcdx11x86um.dll",
    "qcdxsdarm64x.dll",
    "qcdxsdchpe.dll",
    "qcdxsdx86.dll",
]

# Mandatory 11 PE binaries explicitly required for osslsigncode verify -catalog check
MANDATORY_CATALOG_VERIFY_PES = [
    "qcdxkm8480.sys",
    "libgsluser.dll",
    "qcdx12arm64xum.dll",
    "qcdx11arm64xum.dll",
    "qcdx12chpeum.dll",
    "qcdx11chpeum.dll",
    "qcdx12x86um.dll",
    "qcdx11x86um.dll",
    "qcdxsdarm64x.dll",
    "qcdxsdchpe.dll",
    "qcdxsdx86.dll",
]

# Stale encoder MFT registry keys removed on upgrade via DelReg = QCDX_MftDelReg
MFT_DELREG_SECTION_LINES = [
    "[QCDX_MftDelReg]",
    "; Clean stale H.264 / HEVC / AV1 HW encoder MFT registrations on upgrade from v117/v118",
    "; (SM8750 Iris 3.5 has no AV1E hardware; H.264/HEVC HW encode gated by VM-P0-1 until C2 encode + Node 4)",
    r"HKLM, SOFTWARE\Classes\CLSID\{7790EE16-08E3-426d-AADA-F96774308EA1}",
    r"HKLM, SOFTWARE\Classes\MediaFoundation\Transforms\7790ee16-08e3-426d-aada-f96774308ea1",
    r"HKLM, SOFTWARE\Classes\MediaFoundation\Transforms\Categories\f79eac7d-e545-4387-bdee-d647d7bde42a\7790ee16-08e3-426d-aada-f96774308ea1",
    r"HKLM, SOFTWARE\Classes\CLSID\{5AAFFE75-4EA4-424C-89E3-4A1E3F9A570D}",
    r"HKLM, SOFTWARE\Classes\MediaFoundation\Transforms\5AAFFE75-4EA4-424C-89E3-4A1E3F9A570D",
    r"HKLM, SOFTWARE\Classes\MediaFoundation\Transforms\Categories\f79eac7d-e545-4387-bdee-d647d7bde42a\5AAFFE75-4EA4-424C-89E3-4A1E3F9A570D",
    r"HKLM, SOFTWARE\Classes\CLSID\{0705AB91-0EC9-4D51-90E2-00C3360F41C4}",
    r"HKLM, SOFTWARE\Classes\MediaFoundation\Transforms\0705ab91-0ec9-4d51-90e2-00C3360f41c4",
    r"HKLM, SOFTWARE\Classes\MediaFoundation\Transforms\Categories\f79eac7d-e545-4387-bdee-d647d7bde42a\0705ab91-0ec9-4d51-90e2-00C3360f41c4",
    r"HKLM, SOFTWARE\Classes\Wow6432Node\CLSID\{7790EE16-08E3-426d-AADA-F96774308EA1}",
    r"HKLM, SOFTWARE\Classes\Wow6432Node\MediaFoundation\Transforms\7790ee16-08e3-426d-aada-f96774308ea1",
    r"HKLM, SOFTWARE\Classes\Wow6432Node\MediaFoundation\Transforms\Categories\f79eac7d-e545-4387-bdee-d647d7bde42a\7790ee16-08e3-426d-aada-f96774308ea1",
    r"HKLM, SOFTWARE\Classes\Wow6432Node\CLSID\{5AAFFE75-4EA4-424C-89E3-4A1E3F9A570D}",
    r"HKLM, SOFTWARE\Classes\Wow6432Node\MediaFoundation\Transforms\5AAFFE75-4EA4-424C-89E3-4A1E3F9A570D",
    r"HKLM, SOFTWARE\Classes\Wow6432Node\MediaFoundation\Transforms\Categories\f79eac7d-e545-4387-bdee-d647d7bde42a\5AAFFE75-4EA4-424C-89E3-4A1E3F9A570D",
    r"HKLM, SOFTWARE\Classes\Wow6432Node\CLSID\{0705AB91-0EC9-4D51-90E2-00C3360F41C4}",
    r"HKLM, SOFTWARE\Classes\Wow6432Node\MediaFoundation\Transforms\0705ab91-0ec9-4d51-90e2-00C3360f41c4",
    r"HKLM, SOFTWARE\Classes\Wow6432Node\MediaFoundation\Transforms\Categories\f79eac7d-e545-4387-bdee-d647d7bde42a\0705ab91-0ec9-4d51-90e2-00C3360f41c4",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def run_ossl(args: list[str]) -> str:
    res = subprocess.run(["osslsigncode", *args], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"osslsigncode {' '.join(args)} FAILED (rc={res.returncode}):\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout


def transform_qcdx8480_inf(v118_text: str) -> str:
    """Deterministic, fail-closed transformation of v118 qcdx8480.inf -> Production v119 Path B."""
    lines = v118_text.replace("\r\n", "\n").split("\n")

    # Counters to fail-closed if ANY expected edit did not fire exact expected times
    counts = {
        "driver_ver": 0,
        "rm_sdf_gmu": 0,
        "rm_sdf_av1e_mbn": 0,
        "rm_sdf_av1_arm64x": 0,
        "rm_sdf_av1_x86": 0,
        "add_delreg_ma107": 0,
        "comment_h264_hevc_mft": 0,
        "rm_av1_mft_lines": 0,
        "rm_av1_mft_comments": 0,
        "insert_delreg_section": 0,
        "rm_stray_service_gmu": 0,
        "set_disable_gmu_clx": 0,
        "set_disable_gmu_pclx": 0,
        "kept_sleep_mode_3": 0,
        "kept_display_ppc_1": 0,
        "kept_video_ppc_1": 0,
        "rm_copy_av1_arm64x": 0,
        "rm_copy_av1_x86": 0,
        "rm_copy_av1e_mbn": 0,
        "rm_copy_gmu": 0,
        "rm_str_av1": 0,
    }

    section = ""
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        # Track active (uncommented) section headers
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].strip()
            if section == "WDTFSOCDeviceCategory":
                # Insert [QCDX_MftDelReg] cleanly right after [QCDX_MftRegistration]
                out.extend(MFT_DELREG_SECTION_LINES)
                out.append("")
                counts["insert_delreg_section"] += 1
            out.append(line)
            i += 1
            continue

        # 1. [Version] DriverVer bump
        if section == "Version" and stripped.lower().startswith("driverver"):
            assert stripped == "DriverVer = 12/20/2026,32.0.181.118", f"Unexpected v118 DriverVer: {line!r}"
            out.append(f"DriverVer = {DRIVER_DATE},{DRIVER_VER_STR}")
            counts["driver_ver"] += 1
            i += 1
            continue

        # 2. [SourceDisksFiles] strip gen80000_gmu.bin, qcav1e8480.mbn, AV1 MFT DLLs
        if section == "SourceDisksFiles":
            low = stripped.lower()
            if low.startswith("gen80000_gmu.bin"):
                counts["rm_sdf_gmu"] += 1
                i += 1
                continue
            if low.startswith("qcav1e8480.mbn"):
                counts["rm_sdf_av1e_mbn"] += 1
                i += 1
                continue
            if low.startswith("qcvidencarm64xmftav18480.dll"):
                counts["rm_sdf_av1_arm64x"] += 1
                i += 1
                continue
            if low.startswith("qcvidencx86mftav18480.dll"):
                counts["rm_sdf_av1_x86"] += 1
                i += 1
                continue

        # 3. [QCDX_Inst_Base_8480_ma_107.NT] add DelReg = QCDX_MftDelReg before AddReg
        if section == "QCDX_Inst_Base_8480_ma_107.NT" and stripped.startswith("AddReg"):
            assert "QCDX_MftRegistration" in stripped, f"Unexpected ma_107 AddReg: {line!r}"
            out.append("DelReg       = QCDX_MftDelReg")
            out.append(line)
            counts["add_delreg_ma107"] += 1
            i += 1
            continue

        # 4. [QCDX_MftRegistration] strip AV1E MFT blocks completely, comment H.264 & HEVC encode MFT blocks
        if section == "QCDX_MftRegistration":
            low = stripped.lower()
            if low in ("; qcvidencarm64xmftav18480.dll", "; qcvidencx86mftav18480.dll"):
                counts["rm_av1_mft_comments"] += 1
                # Also skip trailing blank line if present right after AV1 block
                i += 1
                continue
            if "0705ab91-0ec9-4d51-90e2-00c3360f41c4" in low:
                counts["rm_av1_mft_lines"] += 1
                i += 1
                continue
            if (
                stripped.startswith("HKLM,")
                and (
                    "7790ee16-08e3-426d-aada-f96774308ea1" in low
                    or "5aaffe75-4ea4-424c-89e3-4a1e3f9a570d" in low
                )
            ):
                out.append(f"; [v119 VM-P0-1 encode-gated] {line}")
                counts["comment_h264_hevc_mft"] += 1
                i += 1
                continue

        # 5. [QCDX_Service_8480] remove stray bare gen80000_gmu.bin syntax bug (KM-06)
        if section == "QCDX_Service_8480" and stripped.lower() == "gen80000_gmu.bin":
            counts["rm_stray_service_gmu"] += 1
            i += 1
            continue

        # 6. [QCDX_SoftwareDeviceSettings] GMU slumber + strict PreventPowerCollapse=1 + VIDEO2/VEnc guards
        if section == "QCDX_SoftwareDeviceSettings":
            if re.match(r"^HKR,\s*Miniport\\GRAPHICS\\A8x,\s*DisableGmuClx,\s*%REG_DWORD%,\s*1$", stripped):
                out.append("HKR, Miniport\\GRAPHICS\\A8x, DisableGmuClx,     %REG_DWORD%, 0")
                counts["set_disable_gmu_clx"] += 1
                i += 1
                continue
            if re.match(r"^HKR,\s*Miniport\\GRAPHICS\\A8x,\s*DisableGmuPclxIff,\s*%REG_DWORD%,\s*1$", stripped):
                out.append("HKR, Miniport\\GRAPHICS\\A8x, DisableGmuPclxIff, %REG_DWORD%, 0")
                counts["set_disable_gmu_pclx"] += 1
                i += 1
                continue
            if re.match(r"^HKR,\s*Miniport\\GRAPHICS\\A8x,\s*SleepMode,\s*%REG_DWORD%,\s*3$", stripped):
                counts["kept_sleep_mode_3"] += 1
                out.append(line)
                i += 1
                continue
            if re.match(r"^HKR,\s*Miniport\\DISPLAY,\s*PreventPowerCollapse,\s*%REG_DWORD%,\s*1$", stripped):
                counts["kept_display_ppc_1"] += 1
                out.append(line)
                i += 1
                continue
            if re.match(
                r"^HKLM,\s*SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO,\s*PreventPowerCollapse,\s*%REG_DWORD%,\s*1$",
                stripped,
            ):
                counts["kept_video_ppc_1"] += 1
                out.append(line)
                out.append("HKLM, SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO2, DisableVideo2, %REG_DWORD%, 1")
                out.append("HKLM, SOFTWARE\\QCOM\\MFTs\\VideoEncoder, VEncDisableEncoding, %REG_DWORD%, 1")
                i += 1
                continue

        # 7. [QCDX.Files.NTarm_13] strip AV1E MFT DLLs & qcav1e8480.mbn
        if section == "QCDX.Files.NTarm_13":
            low = stripped.lower()
            if low == "qcvidencarm64xmftav18480.dll":
                counts["rm_copy_av1_arm64x"] += 1
                i += 1
                continue
            if low == "qcvidencx86mftav18480.dll":
                counts["rm_copy_av1_x86"] += 1
                i += 1
                continue
            if low == "qcav1e8480.mbn":
                counts["rm_copy_av1e_mbn"] += 1
                i += 1
                continue

        # 8. [QCDX.Files.NTarm_11] strip dead Android gen80000_gmu.bin copy entry
        if section == "QCDX.Files.NTarm_11":
            if stripped.lower().startswith("gen80000_gmu.bin,"):
                counts["rm_copy_gmu"] += 1
                i += 1
                continue

        # 9. [Strings] strip unused QC_ENCODE_AV1 string
        if section == "Strings":
            if stripped.startswith("QC_ENCODE_AV1"):
                counts["rm_str_av1"] += 1
                i += 1
                continue

        out.append(line)
        i += 1

    expected_counts = {
        "driver_ver": 1,
        "rm_sdf_gmu": 1,
        "rm_sdf_av1e_mbn": 1,
        "rm_sdf_av1_arm64x": 1,
        "rm_sdf_av1_x86": 1,
        "add_delreg_ma107": 1,
        "comment_h264_hevc_mft": 52,  # 4 blocks (ARM64X H264/HEVC + x86 H264/HEVC) x 13 lines each
        "rm_av1_mft_lines": 26,       # 2 blocks (ARM64X AV1 + x86 AV1) x 13 lines each
        "rm_av1_mft_comments": 2,
        "insert_delreg_section": 1,
        "rm_stray_service_gmu": 1,
        "set_disable_gmu_clx": 1,
        "set_disable_gmu_pclx": 1,
        "kept_sleep_mode_3": 1,
        "kept_display_ppc_1": 1,
        "kept_video_ppc_1": 1,
        "rm_copy_av1_arm64x": 1,
        "rm_copy_av1_x86": 1,
        "rm_copy_av1e_mbn": 1,
        "rm_copy_gmu": 1,
        "rm_str_av1": 1,
    }
    for k, exp in expected_counts.items():
        if counts[k] != exp:
            raise RuntimeError(f"FAIL-CLOSED INF transform count mismatch for {k}: got {counts[k]}, expected {exp}")

    return "\n".join(out)


def audit_inf_integrity(inf_text: str, pkg_dir: Path | None = None) -> dict:
    """Parse active INF sections and fail-closed on ANY syntax, registry, or file reference error."""
    lines = inf_text.replace("\r\n", "\n").split("\n")
    sections: dict[str, list[tuple[int, str]]] = {}
    cur_sec = ""
    for lineno, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith(";"):
            continue
        # Strip inline comments outside quotes (conservative: INF strings don't embed ';')
        if s.startswith("[") and s.endswith("]"):
            cur_sec = s[1:-1].strip()
            sections.setdefault(cur_sec, [])
            continue
        sections.setdefault(cur_sec, []).append((lineno, s))

    # 1. Verify Version & CatalogFile
    ver_lines = [l for _, l in sections.get("Version", [])]
    assert f"DriverVer = {DRIVER_DATE},{DRIVER_VER_STR}" in ver_lines, "DriverVer missing/wrong in [Version]"
    assert any(l.replace(" ", "").lower() == "catalogfile=qcdx8480.cat" for l in ver_lines), "CatalogFile mismatch"

    # 2. Zero forbidden dead tokens in active lines (excluding DelReg which explicitly deletes stale AV1 GUID)
    forbidden_everywhere = ("gen80000_gmu.bin", "qcav1e8480.mbn", "qcvidencarm64xmftav18480", "qcvidencx86mftav18480", "qc_encode_av1")
    for sec_name, sec_lines in sections.items():
        for lineno, s in sec_lines:
            low = s.lower()
            for bad in forbidden_everywhere:
                assert bad not in low, f"Forbidden token {bad!r} still active at [{sec_name}] L{lineno}: {s}"
            if sec_name != "QCDX_MftDelReg":
                assert "0705ab91-0ec9-4d51-90e2-00c3360f41c4" not in low, (
                    f"Active AV1 MFT GUID outside [QCDX_MftDelReg] at [{sec_name}] L{lineno}"
                )

    # 3. Verify [QCDX_MftRegistration] has ZERO active H.264/HEVC/AV1 MFT lines, and [QCDX_MftDelReg] has all 18 deletes
    for lineno, s in sections.get("QCDX_MftRegistration", []):
        low = s.lower()
        for guid in (
            "7790ee16-08e3-426d-aada-f96774308ea1",
            "5aaffe75-4ea4-424c-89e3-4a1e3f9a570d",
            "0705ab91-0ec9-4d51-90e2-00c3360f41c4",
        ):
            assert guid not in low, f"Active encode MFT GUID {guid} in [QCDX_MftRegistration] L{lineno}"
    delreg_lines = [s for _, s in sections.get("QCDX_MftDelReg", [])]
    assert len(delreg_lines) == 18, f"Expected 18 DelReg lines, got {len(delreg_lines)}"

    # 4. Verify [QCDX_Service_*] strictly Key = Value (no bare stray filenames)
    for sec_name in ("QCDX_Service_8480", "QCDX_Service_8480_ma"):
        for lineno, s in sections.get(sec_name, []):
            assert "=" in s, f"Malformed non-KV line in [{sec_name}] L{lineno}: {s!r}"

    # 5. Verify critical [QCDX_SoftwareDeviceSettings] keys
    sw_lines = [s for _, s in sections.get("QCDX_SoftwareDeviceSettings", [])]
    required_sw_patterns = [
        (r"^HKR,\s*Miniport\\GRAPHICS\\A8x,\s*DisableGmuClx,\s*%REG_DWORD%,\s*0$", "DisableGmuClx=0"),
        (r"^HKR,\s*Miniport\\GRAPHICS\\A8x,\s*DisableGmuPclxIff,\s*%REG_DWORD%,\s*0$", "DisableGmuPclxIff=0"),
        (r"^HKR,\s*Miniport\\GRAPHICS\\A8x,\s*SleepMode,\s*%REG_DWORD%,\s*3$", "SleepMode=3"),
        (r"^HKR,\s*Miniport\\DISPLAY,\s*PreventPowerCollapse,\s*%REG_DWORD%,\s*1$", "DISPLAY\\PreventPowerCollapse=1"),
        (r"^HKLM,\s*SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO,\s*PreventPowerCollapse,\s*%REG_DWORD%,\s*1$", "VIDEO\\PreventPowerCollapse=1"),
        (r"^HKLM,\s*SOFTWARE\\QCOM\\Drivers\\DxKMD\\VIDEO2,\s*DisableVideo2,\s*%REG_DWORD%,\s*1$", "VIDEO2\\DisableVideo2=1"),
        (r"^HKLM,\s*SOFTWARE\\QCOM\\MFTs\\VideoEncoder,\s*VEncDisableEncoding,\s*%REG_DWORD%,\s*1$", "VideoEncoder\\VEncDisableEncoding=1"),
    ]
    for pat, label in required_sw_patterns:
        matches = [s for s in sw_lines if re.match(pat, s)]
        assert len(matches) == 1, f"Expected exactly 1 match for {label}, found {len(matches)}"

    # 6. Collect [SourceDisksFiles], [SignatureAttributes], CopyFiles references, [Strings]
    sdf_files: dict[str, str] = {}
    for lineno, s in sections.get("SourceDisksFiles", []):
        lhs = s.split("=", 1)[0].strip()
        assert lhs, f"Empty filename in [SourceDisksFiles] L{lineno}"
        assert lhs.lower() not in sdf_files, f"Duplicate [SourceDisksFiles] entry {lhs} L{lineno}"
        sdf_files[lhs.lower()] = lhs

    for lineno, s in sections.get("SignatureAttributes", []):
        lhs = s.split("=", 1)[0].strip()
        assert lhs.lower() in sdf_files, f"[SignatureAttributes] references missing file {lhs} L{lineno}"

    # Verify CopyFiles / AddReg / DelReg / AddProperty section references in active DDInstall sections
    sec_names_lower = {k.lower(): k for k in sections}
    active_copy_sections: set[str] = set()
    for sec_name, sec_lines in sections.items():
        if sec_name.endswith(".NT"):
            for lineno, s in sec_lines:
                if "=" not in s:
                    continue
                k, v = [p.strip() for p in s.split("=", 1)]
                kl = k.lower()
                if kl in ("copyfiles", "addreg", "delreg", "addproperty"):
                    for ref in [x.strip() for x in v.split(",") if x.strip()]:
                        assert ref.lower() in sec_names_lower, (
                            f"[{sec_name}] L{lineno} {k} references missing section [{ref}]"
                        )
                        if kl == "copyfiles":
                            active_copy_sections.add(sec_names_lower[ref.lower()])

    # Verify EVERY source filename in active CopyFiles sections exists in [SourceDisksFiles]
    copy_sources: set[str] = set()
    for csec in sorted(active_copy_sections):
        for lineno, s in sections.get(csec, []):
            parts = [p.strip() for p in s.split(",")]
            dst = parts[0]
            src = parts[1] if len(parts) > 1 and parts[1] else dst
            assert src.lower() in sdf_files, (
                f"[{csec}] L{lineno} CopyFiles source {src!r} missing from [SourceDisksFiles]"
            )
            copy_sources.add(src.lower())

    # Verify all %Token% references exist in [Strings] (excluding numeric dirids like %13%)
    strings_defined: set[str] = set()
    for _, s in sections.get("Strings", []):
        if "=" in s:
            strings_defined.add(s.split("=", 1)[0].strip().lower())
    for sec_name, sec_lines in sections.items():
        if sec_name == "Strings":
            continue
        for lineno, s in sec_lines:
            for tok in re.findall(r"%([^%\s]+)%", s):
                if tok.isdigit():
                    continue
                assert tok.lower() in strings_defined, (
                    f"Undefined string token %{tok}% at [{sec_name}] L{lineno}"
                )

    # 7. If pkg_dir provided, cross-check EVERY file on disk vs [SourceDisksFiles]
    disk_summary = {}
    if pkg_dir is not None:
        disk_files = {
            f.name.lower(): f.name
            for f in pkg_dir.iterdir()
            if f.is_file() and f.suffix.lower() not in (".inf", ".cat", ".pdb")
        }
        missing_on_disk = sorted(set(sdf_files) - set(disk_files))
        extra_on_disk = sorted(set(disk_files) - set(sdf_files))
        dead_present = sorted(set(disk_files) & REMOVED_DEAD_FILES_LOWER)
        assert not missing_on_disk, f"[SourceDisksFiles] missing on disk: {missing_on_disk}"
        assert not extra_on_disk, f"Unexpected unreferenced files in {pkg_dir}: {extra_on_disk}"
        assert not dead_present, f"Forbidden dead files still present in {pkg_dir}: {dead_present}"
        disk_summary = {
            "payload_files_on_disk": len(disk_files),
            "missing_on_disk": 0,
            "extra_on_disk": 0,
            "dead_files_present": 0,
        }

    return {
        "source_disks_files_count": len(sdf_files),
        "active_copy_sections": sorted(active_copy_sections),
        "active_copy_sources_count": len(copy_sources),
        "delreg_entries_count": len(delreg_lines),
        "hwids_count": len(extract_inf_hwids(inf_text)),
        **disk_summary,
    }


def validate_stripped_crd_bin(crd_path: Path) -> dict:
    """Fail-closed structural validation of Track A stripped qcdxkmext8480_CRD.bin (ENGS+PMCL only)."""
    data = crd_path.read_bytes()
    if len(data) < 0x4C:
        raise RuntimeError(f"Stripped CRD binary too small ({len(data)} B): {crd_path}")
    hdr_sz, magic, ver, nsec, name_len = struct.unpack_from("<5I", data, 0)
    if magic != 0x80807070 or hdr_sz != 0x34 or ver != 1:
        raise RuntimeError(
            f"Unexpected CRD header: hdr_sz={hdr_sz:#x} magic={magic:#x} ver={ver:#x}"
        )
    if nsec != 2:
        raise RuntimeError(f"Expected stripped CRD nsec==2 (ENGS+PMCL), got {nsec}")
    name = data[0x14 : 0x14 + name_len].decode("ascii", errors="strict")

    sections = []
    expected_off = hdr_sz + nsec * 12
    for idx in range(nsec):
        off_ent = hdr_sz + idx * 12
        tag_b, sec_off, sec_len = struct.unpack_from("<4sII", data, off_ent)
        tag = tag_b.decode("ascii", errors="strict")
        assert sec_off == expected_off, (
            f"CRD section {tag} offset {sec_off:#x} != expected {expected_off:#x}"
        )
        assert sec_off + sec_len <= len(data), f"CRD section {tag} overflows file"
        sec_magic = data[sec_off : sec_off + 4].decode("ascii", errors="replace")
        sections.append({"tag": tag, "offset": sec_off, "length": sec_len, "magic": sec_magic})
        expected_off = sec_off + sec_len

    assert expected_off == len(data), (
        f"CRD trailing bytes: expected total {expected_off} B, got {len(data)} B"
    )
    tags = [s["tag"] for s in sections]
    assert tags == ["ENGS", "PMCL"], f"Stripped CRD sections must be ['ENGS', 'PMCL'], got {tags}"
    for foreign in (b"G0MD", b"G7MD", b"G8MD", b"G9MD", b"GKMD", b"GLMD", b"GMMD", b"GNMD", b"GPMD"):
        assert foreign not in data, f"Foreign SC8480XP display section {foreign!r} still in CRD binary!"

    return {
        "name": name,
        "size": len(data),
        "sha256": sha256_file(crd_path),
        "sections": sections,
    }


def validate_kmd_v119(sys_path: Path) -> dict:
    """Validate Track A qcdxkm8480.sys v32.0.181.119 PE headers, CheckSum, DVRT, and signature."""
    raw = sys_path.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    try:
        assert pe.verify_checksum(), "qcdxkm8480.sys PE CheckSum FAILED!"
        assert pe.FILE_HEADER.NumberOfSections == 13, (
            f"Expected 13 sections in qcdxkm8480.sys, got {pe.FILE_HEADER.NumberOfSections}"
        )
        sec_names = [s.Name.rstrip(b"\x00").decode("ascii", "replace") for s in pe.sections]
        assert sec_names[12] == ".xlat", f"Section #13 expected .xlat, got {sec_names[12]!r}"
        lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0, (
            f"DVRT mismatch: sec={lc.DynamicValueRelocTableSection} off={lc.DynamicValueRelocTableOffset:#x}"
        )
        ffi = pe.VS_FIXEDFILEINFO[0]
        assert (ffi.FileVersionMS, ffi.FileVersionLS, ffi.ProductVersionLS) == (
            VER_MS_EXPECTED,
            VER_LS_EXPECTED,
            VER_LS_EXPECTED,
        ), (
            f"qcdxkm8480.sys FileVersion mismatch: "
            f"MS={ffi.FileVersionMS:#x} FLS={ffi.FileVersionLS:#x} PLS={ffi.ProductVersionLS:#x}"
        )
        checksum = pe.OPTIONAL_HEADER.CheckSum
    finally:
        pe.close()
    run_ossl(["verify", "-CAfile", str(CA_CRT), "-in", str(sys_path)])
    return {
        "size": len(raw),
        "sha256": sha256_file(sys_path),
        "checksum": f"0x{checksum:08x}",
        "sections": 13,
        "file_version": DRIVER_VER_STR,
        "osslsigncode_verify": "PASS",
    }


def validate_pe_signed(pe_path: Path, require_np05j_ca: bool = True) -> dict:
    pe = pefile.PE(str(pe_path), fast_load=True)
    try:
        assert pe.verify_checksum(), f"{pe_path.name} PE CheckSum verification FAILED!"
        checksum = pe.OPTIONAL_HEADER.CheckSum
    finally:
        pe.close()
    sig_status = "UNCHECKED"
    if require_np05j_ca:
        run_ossl(["verify", "-CAfile", str(CA_CRT), "-in", str(pe_path)])
        sig_status = "PASS (NP05J CA)"
    return {
        "size": pe_path.stat().st_size,
        "sha256": sha256_file(pe_path),
        "checksum": f"0x{checksum:08x}",
        "standalone_sig": sig_status,
    }


def validate_elf_aarch64(elf_path: Path) -> dict:
    hdr = elf_path.read_bytes()[:24]
    assert hdr[:4] == b"\x7fELF", f"{elf_path.name} missing ELF magic"
    assert hdr[4] == 2 and hdr[5] == 1, f"{elf_path.name} not ELF64 little-endian"
    e_machine = struct.unpack_from("<H", hdr, 18)[0]
    assert e_machine == 183, f"{elf_path.name} e_machine={e_machine} != EM_AARCH64 (183)"
    return {
        "size": elf_path.stat().st_size,
        "sha256": sha256_file(elf_path),
        "elf_class": "ELF64",
        "e_machine": "EM_AARCH64 (183)",
    }


def generate_infs_and_diffs() -> tuple[str, str, str, str]:
    """Read v118 qcdx8480.inf & Stage5 qcdxext_crd8480.inf (read-only), transform, audit, and write diffs."""
    PKG_STAGE.mkdir(parents=True, exist_ok=True)

    # 1. Main qcdx8480.inf
    src_inf = SRC_V118_DIR / "qcdx8480.inf"
    got_inf_sha = sha256_file(src_inf)
    if got_inf_sha != EXPECTED_V118_INF_SHA256:
        raise RuntimeError(
            f"FAIL-CLOSED: v118 qcdx8480.inf SHA256 mismatch: {got_inf_sha} != {EXPECTED_V118_INF_SHA256}"
        )
    inf_v118_txt, inf_enc = read_inf_raw(src_inf)
    assert inf_enc == "utf-16le-bom", f"Unexpected v118 INF encoding: {inf_enc}"
    inf_v119_txt = transform_qcdx8480_inf(inf_v118_txt)

    # Preview write + round-trip read + integrity audit
    staged_inf = PKG_STAGE / "qcdx8480.inf"
    write_inf_raw(staged_inf, inf_v119_txt, inf_enc)
    rt_txt, rt_enc = read_inf_raw(staged_inf)
    assert rt_enc == "utf-16le-bom"
    assert rt_txt.replace("\r\n", "\n") == inf_v119_txt.replace("\r\n", "\n")
    inf_audit = audit_inf_integrity(rt_txt, pkg_dir=None)

    diff_main = "".join(
        difflib.unified_diff(
            inf_v118_txt.replace("\r\n", "\n").splitlines(keepends=True),
            inf_v119_txt.replace("\r\n", "\n").splitlines(keepends=True),
            fromfile="out/qcdxkm8480_v118/qcdx8480.inf",
            tofile="out/qcdx8480_prod_v119/qcdx8480.inf",
        )
    )
    (PKG_STAGE / "qcdx8480_inf_v118_to_v119.diff").write_text(diff_main, encoding="utf-8")

    # 2. Companion qcdxext_crd8480.inf
    got_crd_sha = sha256_file(SRC_CRD_INF)
    if got_crd_sha != EXPECTED_CRD_INF_SHA256:
        raise RuntimeError(
            f"FAIL-CLOSED: Stage5 qcdxext_crd8480.inf SHA256 mismatch: {got_crd_sha} != {EXPECTED_CRD_INF_SHA256}"
        )
    crd_v117_txt, crd_enc = read_inf_raw(SRC_CRD_INF)
    assert crd_enc == "utf-16le-bom"
    crd_v119_txt = bump_driver_ver(crd_v117_txt, DRIVER_VER_STR, date_str=DRIVER_DATE)
    assert f"DriverVer = {DRIVER_DATE},{DRIVER_VER_STR}" in crd_v119_txt

    staged_crd_inf = PKG_STAGE / "qcdxext_crd8480.inf"
    write_inf_raw(staged_crd_inf, crd_v119_txt, crd_enc)
    diff_crd = "".join(
        difflib.unified_diff(
            crd_v117_txt.replace("\r\n", "\n").splitlines(keepends=True),
            crd_v119_txt.replace("\r\n", "\n").splitlines(keepends=True),
            fromfile="Stage5_GpuAdreno830Full/qcdxext_crd8480/qcdxext_crd8480.inf",
            tofile="out/qcdx8480_prod_v119/qcdxext_crd8480/qcdxext_crd8480.inf",
        )
    )
    (PKG_STAGE / "qcdxext_crd8480_inf_v117_to_v119.diff").write_text(diff_crd, encoding="utf-8")

    print(
        f"  [PASS] Cleaned qcdx8480.inf staged ({staged_inf.stat().st_size:,} B, UTF-16LE+BOM+CRLF, "
        f"{inf_audit['source_disks_files_count']} SourceDisksFiles, {inf_audit['delreg_entries_count']} DelReg, "
        f"{inf_audit['hwids_count']} HWIDs)"
    )
    print(
        f"  [PASS] Companion qcdxext_crd8480.inf staged ({staged_crd_inf.stat().st_size:,} B, "
        f"DriverVer={DRIVER_DATE},{DRIVER_VER_STR})"
    )
    return inf_v119_txt, inf_enc, crd_v119_txt, crd_enc


def main() -> int:
    ap = argparse.ArgumentParser(description="Assemble NP05J SM8750 Production qcdx8480 v32.0.181.119 package")
    ap.add_argument("--inf-only", action="store_true", help="Only generate/audit INFs and diffs in pkg_stage/")
    args = ap.parse_args()

    print(f"=== NP05J SM8750 Production qcdx8480 v{DRIVER_VER_STR} (Path B) Packager ===")
    print("[1/7] Generating & auditing cleaned Path B qcdx8480.inf + qcdxext_crd8480.inf...")
    inf_v119_txt, inf_enc, crd_v119_txt, crd_enc = generate_infs_and_diffs()

    if args.inf_only:
        print("DONE (--inf-only): INF generation, syntax audit, and unified diffs succeeded.")
        return 0

    # Verify all required Track A / B1 / B2 staged artifacts exist BEFORE touching OUT_DIR
    print("[2/7] Checking Track A / B1 / B2 staged inputs (fail-closed)...")
    missing: list[str] = []
    for fname, sdir, track in TRACK_OVERLAYS:
        p = sdir / fname
        if not p.is_file() or p.stat().st_size == 0:
            missing.append(f"{track}: {p}")
    staged_crd_bin = KMD_STAGE / "qcdxkmext8480_CRD.bin"
    if not staged_crd_bin.is_file() or staged_crd_bin.stat().st_size == 0:
        missing.append(f"Track-A-CRD: {staged_crd_bin}")
    if missing:
        print("ERROR: Missing staged peer artifacts:", file=sys.stderr)
        for m in missing:
            print(f"  - {m}", file=sys.stderr)
        return 2

    # Clean & rebuild OUT_DIR from scratch (isolated copies — NEVER hardlink into v118!)
    print(f"[3/7] Copying untouched v118 baseline payload -> {OUT_DIR} (stripping 4 dead files)...")
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_CRD_DIR.mkdir(parents=True, exist_ok=True)

    overlay_names_lower = {fn.lower() for fn, _, _ in TRACK_OVERLAYS}
    skip_from_v118 = REMOVED_DEAD_FILES_LOWER | overlay_names_lower | {"qcdx8480.inf", "qcdx8480.cat"}

    copied_baseline = 0
    for f in sorted(SRC_V118_DIR.iterdir(), key=lambda x: x.name.lower()):
        if not f.is_file():
            continue
        if f.name.lower() in skip_from_v118:
            continue
        shutil.copy2(f, OUT_DIR / f.name)
        copied_baseline += 1

    # Assert exact SHA-256 of critical untouched baseline files
    baseline_verified: dict[str, dict] = {}
    for bname, exp_sha in EXPECTED_BASELINE_SHAS.items():
        bp = OUT_DIR / bname
        assert bp.is_file(), f"Missing baseline file {bname}"
        got = sha256_file(bp)
        if got != exp_sha:
            raise RuntimeError(f"FAIL-CLOSED baseline SHA256 mismatch for {bname}: {got} != {exp_sha}")
        baseline_verified[bname] = {"size": bp.stat().st_size, "sha256": got}
    print(f"  [PASS] Copied {copied_baseline} untouched baseline files; verified 4 critical baseline SHA-256s.")

    # Overlay all 10 Track A / B1 / B2 top-level files + stripped CRD binary
    print("[4/7] Overlaying & validating Track A (KMD+CRD) + Track B1 (D3D/SD/WSL) + Track B2 (GSL)...")
    overlay_report: dict[str, dict] = {}
    for fname, sdir, track in TRACK_OVERLAYS:
        src = sdir / fname
        dst = OUT_DIR / fname
        shutil.copy2(src, dst)
        if fname == "qcdxkm8480.sys":
            info = validate_kmd_v119(dst)
        elif fname.endswith(".so"):
            info = validate_elf_aarch64(dst)
        else:
            info = validate_pe_signed(dst, require_np05j_ca=True)
        info["track"] = track
        info["source"] = str(src)
        overlay_report[fname] = info
        print(f"  [OK  ] {track:16s} {fname:26s} {info['size']:10,d} B  sha256={info['sha256'][:16]}...")

    # Companion qcdxext_crd8480/
    dst_crd_bin = OUT_CRD_DIR / "qcdxkmext8480_CRD.bin"
    shutil.copy2(staged_crd_bin, dst_crd_bin)
    crd_info = validate_stripped_crd_bin(dst_crd_bin)
    print(
        f"  [OK  ] Track-A-CRD      qcdxkmext8480_CRD.bin      {crd_info['size']:10,d} B  "
        f"sections={[s['tag'] for s in crd_info['sections']]} sha256={crd_info['sha256'][:16]}..."
    )

    # Write final INFs & run full disk-backed INF referential integrity check
    print("[5/7] Writing cleaned v119 INFs & verifying 100% disk-to-INF referential integrity...")
    out_inf = OUT_DIR / "qcdx8480.inf"
    write_inf_raw(out_inf, inf_v119_txt, inf_enc)
    inf_audit = audit_inf_integrity(inf_v119_txt, pkg_dir=OUT_DIR)
    assert inf_audit["payload_files_on_disk"] == inf_audit["source_disks_files_count"]
    print(
        f"  [PASS] qcdx8480.inf <-> disk: {inf_audit['payload_files_on_disk']}/{inf_audit['source_disks_files_count']} "
        f"exact match, 0 missing, 0 extra, 0 dead files!"
    )

    out_crd_inf = OUT_CRD_DIR / "qcdxext_crd8480.inf"
    write_inf_raw(out_crd_inf, crd_v119_txt, crd_enc)

    # Build fresh CatalogVersion 2.0 catalogs for BOTH qcdx8480 and qcdxext_crd8480
    print("[6/7] Building & signing CatalogVersion 2.0 catalogs (qcdx8480.cat + qcdxext_crd8480.cat)...")
    main_hwids = extract_inf_hwids(inf_v119_txt)
    main_entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    out_cat = OUT_DIR / "qcdx8480.cat"
    build_signed_cat_v2(main_entries, main_hwids, str(out_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    crd_hwids = extract_inf_hwids(crd_v119_txt)
    crd_entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_CRD_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    out_crd_cat = OUT_CRD_DIR / "qcdxext_crd8480.cat"
    build_signed_cat_v2(crd_entries, crd_hwids, str(out_crd_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    # Full cryptographic & catalog verification
    print("[7/7] Verifying osslsigncode signatures & CatalogVersion 2.0 membership across EVERY file...")
    run_ossl(["verify", "-CAfile", str(CA_CRT), "-in", str(out_cat)])
    run_ossl(["verify", "-CAfile", str(CA_CRT), "-in", str(out_crd_cat)])

    # Verify standalone signatures on all 9 modified PEs + Dec-9 ARM64X D3D11/D3D12 UMDs
    for pe_name in MODIFIED_PE_NAMES + ["qcdx12arm64xum.dll", "qcdx11arm64xum.dll"]:
        run_ossl(["verify", "-CAfile", str(CA_CRT), "-in", str(OUT_DIR / pe_name)])

    # Verify -catalog on EVERY PE binary (all 11 mandatory PEs + all untouched PE binaries)
    # and verify exact SHA-256 + SHA-1 + File attribute inside the signed CatalogVersion 2.0 CTL for every non-PE file!
    cat_bytes = out_cat.read_bytes()
    assert flat_sha256(str(out_inf)) in cat_bytes, "qcdx8480.inf SHA256 digest missing in qcdx8480.cat!"
    assert flat_sha1(str(out_inf)) in cat_bytes, "qcdx8480.inf SHA1 digest missing in qcdx8480.cat!"
    verified_pe_catalog_files: list[str] = []
    verified_nonpe_catalog_files: list[str] = []
    for fname, fpath, _ in main_entries:
        p = Path(fpath)
        if fname.lower().endswith((".sys", ".dll", ".exe")):
            run_ossl(["verify", "-CAfile", str(CA_CRT), "-catalog", str(out_cat), "-in", str(p)])
            verified_pe_catalog_files.append(fname)
        else:
            assert flat_sha256(str(p)) in cat_bytes, f"Flat SHA256 missing in qcdx8480.cat for {fname}"
            assert flat_sha1(str(p)) in cat_bytes, f"Flat SHA1 missing in qcdx8480.cat for {fname}"
            assert (fname.lower() + "\x00").encode("utf-16le") in cat_bytes, (
                f"File attribute missing in qcdx8480.cat for {fname}"
            )
            verified_nonpe_catalog_files.append(fname)

    # Confirm all 11 mandatory PEs were verified via osslsigncode -catalog
    for req_pe in MANDATORY_CATALOG_VERIFY_PES:
        assert req_pe in verified_pe_catalog_files, f"Mandatory PE missing from catalog verification: {req_pe}"

    # Verify CRD catalog covers both qcdxext_crd8480.inf and stripped qcdxkmext8480_CRD.bin (SHA256 + SHA1 + File)
    crd_cat_bytes = out_crd_cat.read_bytes()
    for fname, fpath, _ in crd_entries:
        assert flat_sha256(fpath) in crd_cat_bytes, f"CRD flat SHA256 missing for {fname}"
        assert flat_sha1(fpath) in crd_cat_bytes, f"CRD flat SHA1 missing for {fname}"
        assert (fname.lower() + "\x00").encode("utf-16le") in crd_cat_bytes, (
            f"CRD File attribute missing for {fname}"
        )

    total_verified_main = len(verified_pe_catalog_files) + len(verified_nonpe_catalog_files)
    print(
        f"  [PASS] CatalogVersion 2.0 verification: {len(verified_pe_catalog_files)} PE binaries osslsigncode -catalog PASS "
        f"(incl. all 11 mandatory PEs) + {len(verified_nonpe_catalog_files)} non-PE flat files SHA256+SHA1 verified "
        f"({total_verified_main}/{len(main_entries)}) + {len(crd_entries)}/{len(crd_entries)} CRD extension files PASS!"
    )

    # Generate complete SHA256SUMS.txt and JSON report in PKG_STAGE
    all_pkg_files = sorted(
        [p for p in OUT_DIR.rglob("*") if p.is_file()],
        key=lambda x: str(x.relative_to(OUT_DIR)).lower(),
    )
    sha_lines = []
    manifest_rows = []
    for p in all_pkg_files:
        rel = str(p.relative_to(OUT_DIR))
        digest = sha256_file(p)
        size = p.stat().st_size
        sha_lines.append(f"{digest}  {rel}")
        manifest_rows.append({"path": rel, "size": size, "sha256": digest})

    sha_path = PKG_STAGE / "SHA256SUMS.txt"
    sha_path.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")

    report = {
        "driver_version": DRIVER_VER_STR,
        "driver_date": DRIVER_DATE,
        "architecture_path": "Path B (KMD FamilyId=0x0070D501, RevId=0xD600030A, DDRInfo=0x2090 + libgsluser Path B)",
        "output_dir": str(OUT_DIR),
        "main_package_files_total": len(main_entries) + 1,  # + qcdx8480.cat
        "main_catalog_entries": len(main_entries),
        "main_catalog_hwids": len(main_hwids),
        "main_catalog_sha256": sha256_file(out_cat),
        "main_inf_sha256": sha256_file(out_inf),
        "crd_extension_files_total": len(crd_entries) + 1,
        "crd_catalog_sha256": sha256_file(out_crd_cat),
        "crd_inf_sha256": sha256_file(out_crd_inf),
        "crd_bin": crd_info,
        "inf_audit": inf_audit,
        "baseline_verified": baseline_verified,
        "overlays": overlay_report,
        "mandatory_catalog_verify_pes": MANDATORY_CATALOG_VERIFY_PES,
        "pe_catalog_verified_count": len(verified_pe_catalog_files),
        "nonpe_catalog_verified_count": len(verified_nonpe_catalog_files),
        "all_catalog_files_verified_count": total_verified_main,
        "total_files_in_output_tree": len(manifest_rows),
        "sha256sums_path": str(sha_path),
        "files": manifest_rows,
    }
    report_path = PKG_STAGE / "assembly_verification_report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"\nDONE: Production qcdx8480 v{DRIVER_VER_STR} assembled & verified!")
    print(f"  Output package: {OUT_DIR} ({len(manifest_rows)} total files incl. qcdxext_crd8480/)")
    print(f"  qcdx8480.inf:   {report['main_inf_sha256']} ({out_inf.stat().st_size:,} B)")
    print(f"  qcdx8480.cat:   {report['main_catalog_sha256']} ({out_cat.stat().st_size:,} B)")
    print(f"  qcdxext_crd8480.cat: {report['crd_catalog_sha256']} ({out_crd_cat.stat().st_size:,} B)")
    print(f"  SHA256SUMS:     {sha_path}")
    print(f"  Report JSON:    {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
