#!/usr/bin/env python3
"""
convert_hx8874_qdcm_win_v32.py — Convert stock Android HX8874 QDCM v3 calibration JSON
to Windows qcdxkm8480.sys v32.0.187.131 (PECO V2) schema and build signed extension package
qcdxext_qcdpps8480 v00685.13804.00043.00002 under out/hx8874_qdcm_win_v32/.

Strictly read-only on all input archives (.user_uploaded/, extracted/, staging).
Verified against ARM64 disassembly of out/qcdx8480_prod_187_v29/qcdxkm8480.sys:
  - 0x145708 ds_savePanelCalibrationData (HKR\\Miniport\\DISPLAY\\Config\\QDCMC -> DPP QCOM\\calibData.json)
  - 0x1459e0 parseQDCMModeConfigs_entry / 0x145b00 parseQDCMModeConfigs
  - 0x1977b0 QDCM_GetPanelModeDataStr (1..0x100000 B, PanelName key, <= 16 modes, no Common resolver)
  - 0x197bf0 DecodeData (pair-swap bytes: even from 0, odd from 1; uppercase hex; 2 <= len < 0x998800)
  - 0x197330 QDCM_ParseMode / 0x197590 QDCM_ParseModeAssets
  - 0x198530 GC (1..1280) / 0x198b40 Gamut (1..4913) / 0x198f00 PCC (UPPERCASE R/G/B)
  - 0x1991a0 IGC (1..385) / 0x199790 Pa (cont/hue/sat/val)
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path("/home/antigravity/np05j-woa")
BRAIN_UPLOADED = Path(
    "/home/antigravity/.gemini/antigravity-cli/brain/"
    "b7ec36df-0644-4693-ade9-0880da452447/.user_uploaded"
)
Z_ANDROID = BRAIN_UPLOADED / "uploaded_media_1798271234151.zip"
ANDROID_MEMBER = "qdcm_calib_data_HX8874_9p06_cmd_mode_panel_with_DSC.json"
EXPECTED_ANDROID_SHA256 = "b72c0fdf11ee9b8fa3b1a78a064370d9a790990428189964fb7ba3bb4a0601fe"

Z_DPPS_V431 = BRAIN_UPLOADED / "uploaded_media_1798198714148.zip"
QDCM_V431_MEMBER = "qcdxext_qcdpps8480/QDCMConfig.json"

Z_HANDOFF = BRAIN_UPLOADED / "uploaded_media_1_1798226117522.zip"
SCHEMAA_MEMBER = "np05j_display_handoff_20261226/02_qdcm_ltm_windows/calibData_SchemaA_NP05J_DeployedKMD.json"
SCHEMAB_MEMBER = "np05j_display_handoff_20261226/02_qdcm_ltm_windows/calibData_SchemaB_V2_PECO.json"

OUT_DIR = ROOT / "out" / "hx8874_qdcm_win_v32"
EXT_DIR = OUT_DIR / "qcdxext_qcdpps8480"

CERT_DIR = ROOT / "out" / "testsign_certs"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"

PANEL_NAME = "HX8874 TM"
MAX_FILE_SIZE = 0x100000  # 1,048,576 B (0x1977f4: sub w8,w1,#1; cmp w8,#0x100,lsl#12; b.hs)
MAX_ENCODED_HEX_LEN = 0x998800  # 0x197d44
MAX_MODES = 16  # 0x197860
MAX_GC_LEN = 0x500  # 1280 (0x1986dc: sub w8,w23,#1; cmp w8,#0x4ff; b.hi)
MAX_GAMUT_LEN = 0x1331  # 4913 (0x198c84: mov w8,#0x1330; sub w9,w23,#1; cmp w9,w8; b.hi)
MAX_IGC_LEN = 0x181  # 385 (0x199334: sub w8,w23,#1; cmp w8,#0x180; b.hi)
PCC_COEFF_KEYS = ("c", "r", "g", "b", "rg", "gb", "rb", "rr", "gg", "bb", "rgb")

DRIVER_DATE = "12/26/2026"
DRIVER_VER = "00685.13804.00043.00002"

MAX_LTM_LUX = 300000  # 0x493E0 (literal @ 0x16dcb0 in qcdxkm8480.sys v32.0.187.131)
MAX_LTM_TABLE_LEN = 16  # 0x10 (dsLTM_ValidateTable @ 0x16dd08)

LTM_CONFIG_XML_V32 = """\
<?xml version='1.0' encoding='utf-8'?>
<!--
  NP05J (nubia REDMAGIC Astra) HX8874 9.06" Dual-DSI OLED Calibration / DPPS LTM Config
  - Validated strictly against qcdxkm8480.sys v32.0.187.131 134-tag LTM table
    (foff 0x5b4a80..0x5b6e9d) and dsLTM_ValidateModeConfig (0x16d910..0x16ddb0).
  - DRE (feature_dre) tags intentionally omitted: 0 DRE tags in KMD table, 0 .text XREFs in qcdpps.exe.
  - Mode 0 (default / SDR): Sunlight Visibility ON at Lux >= 1000 (1000->0, 10000->128, 25000->256),
    BacklightReductionEnable=0x0 & BacklightToContrastStrEnable=0x0 (indoor OLED true-black, zero pumping).
  - Mode 1 (Mode1 / HDR10 PQ): Pure PQ EOTF, all adaptive overrides OFF.
-->
<Group id='LTMConfig'>
  <version>1</version>
  <StartOnInit>0</StartOnInit>
  <NumConfigs>2</NumConfigs>

  <!-- Mode 0: SDR MIPI DSI OLED HX8874 (Sunlight Visibility >= 1000 lux, Zero Indoor Pumping) -->
  <ConfigName>default</ConfigName>
  <BrightnessStrength>0x100</BrightnessStrength>
  <TemporalFilterSpeedStepSizeOne>0x8</TemporalFilterSpeedStepSizeOne>
  <TemporalControlTableInput>0x0 0x1E 0x32 0x80 0xA0 0x100</TemporalControlTableInput>
  <TemporalControlTableOutput>0x1 0x2 0x4 0x4 0x4 0x4</TemporalControlTableOutput>
  <TemporalControlTableLength>0x6</TemporalControlTableLength>

  <BacklightReductionTableInput>0x0 0x80 0xC0 0xE0 0xFF</BacklightReductionTableInput>
  <BacklightReductionTableOutput>0x0 0x80 0xC0 0xE0 0xFF</BacklightReductionTableOutput>
  <BacklightReductionTableLength>0x5</BacklightReductionTableLength>
  <BacklightReductionEnable>0x0</BacklightReductionEnable>

  <AmbientLightToContrastStrTableInput>0x3E8 0x2710 0x61A8</AmbientLightToContrastStrTableInput>
  <AmbientLightToContrastStrTableOutput>0x0 0x80 0x100</AmbientLightToContrastStrTableOutput>
  <AmbientLightToContrastStrTableLength>0x3</AmbientLightToContrastStrTableLength>
  <AmbientLightToContrastStrEnable>0x1</AmbientLightToContrastStrEnable>

  <BacklightToContrastStrTableInput>0x0 0x40 0x80 0xC0 0xFF</BacklightToContrastStrTableInput>
  <BacklightToContrastStrTableOutput>0x100 0x100 0x100 0x100 0x100</BacklightToContrastStrTableOutput>
  <BacklightToContrastStrTableLength>0x5</BacklightToContrastStrTableLength>
  <BacklightToContrastStrEnable>0x0</BacklightToContrastStrEnable>

  <LuxStartPoint>0x3E8</LuxStartPoint>
  <param001>256</param001>
  <param002>128</param002>
  <param003>0x5</param003>
  <param004>60</param004>
  <param005>1.2</param005>
  <param006>50</param006>
  <param007>0x8</param007>

  <!-- Mode 1: HDR10 PQ EOTF MIPI DSI OLED HX8874 (Pure PQ, All Adaptive OFF) -->
  <ConfigName1>Mode1</ConfigName1>
  <BrightnessStrength1>0x100</BrightnessStrength1>
  <TemporalFilterSpeedStepSizeOne1>0x8</TemporalFilterSpeedStepSizeOne1>
  <TemporalControlTableInput1>0x0 0x1E 0x32 0x80 0xA0 0x100</TemporalControlTableInput1>
  <TemporalControlTableOutput1>0x1 0x2 0x4 0x4 0x4 0x4</TemporalControlTableOutput1>
  <TemporalControlTableLength1>0x6</TemporalControlTableLength1>

  <BacklightReductionTableInput1>0x0 0x80 0xC0 0xE0 0xFF</BacklightReductionTableInput1>
  <BacklightReductionTableOutput1>0x0 0x80 0xC0 0xE0 0xFF</BacklightReductionTableOutput1>
  <BacklightReductionTableLength1>0x5</BacklightReductionTableLength1>
  <BacklightReductionEnable1>0x0</BacklightReductionEnable1>

  <AmbientLightToContrastStrTableInput1>0x3E8 0x2710 0x61A8</AmbientLightToContrastStrTableInput1>
  <AmbientLightToContrastStrTableOutput1>0x0 0x80 0x100</AmbientLightToContrastStrTableOutput1>
  <AmbientLightToContrastStrTableLength1>0x3</AmbientLightToContrastStrTableLength1>
  <AmbientLightToContrastStrEnable1>0x0</AmbientLightToContrastStrEnable1>

  <BacklightToContrastStrTableInput1>0x0 0x40 0x80 0xC0 0xFF</BacklightToContrastStrTableInput1>
  <BacklightToContrastStrTableOutput1>0x100 0x100 0x100 0x100 0x100</BacklightToContrastStrTableOutput1>
  <BacklightToContrastStrTableLength1>0x5</BacklightToContrastStrTableLength1>
  <BacklightToContrastStrEnable1>0x0</BacklightToContrastStrEnable1>

  <LuxStartPoint1>0x3E8</LuxStartPoint1>
  <param001_1>256</param001_1>
  <param002_1>128</param002_1>
  <param003_1>0x5</param003_1>
  <param004_1>60</param004_1>
  <param005_1>1.2</param005_1>
  <param006_1>50</param006_1>
  <param007_1>0x8</param007_1>
</Group>
"""

KMD_LTM_134_TAGS: set[str] = {"version", "StartOnInit", "NumConfigs", "DefaultLux"}
for _sfx in ("", "1", "2", "3", "4"):
    KMD_LTM_134_TAGS.update({
        f"ConfigName{_sfx}",
        f"BrightnessStrength{_sfx}",
        f"TemporalFilterSpeedStepSizeOne{_sfx}",
        f"BacklightReductionTableInput{_sfx}",
        f"BacklightReductionTableOutput{_sfx}",
        f"BacklightReductionTableLength{_sfx}",
        f"BacklightReductionEnable{_sfx}",
        f"AmbientLightToContrastStrTableInput{_sfx}",
        f"AmbientLightToContrastStrTableOutput{_sfx}",
        f"AmbientLightToContrastStrTableLength{_sfx}",
        f"AmbientLightToContrastStrEnable{_sfx}",
        f"BacklightToContrastStrTableInput{_sfx}",
        f"BacklightToContrastStrTableOutput{_sfx}",
        f"BacklightToContrastStrTableLength{_sfx}",
        f"BacklightToContrastStrEnable{_sfx}",
        f"TemporalControlTableInput{_sfx}",
        f"TemporalControlTableOutput{_sfx}",
        f"TemporalControlTableLength{_sfx}",
        f"LuxStartPoint{_sfx}",
    })
    for _i in range(1, 8):
        KMD_LTM_134_TAGS.add(f"param00{_i}" if _sfx == "" else f"param00{_i}_{_sfx}")
assert len(KMD_LTM_134_TAGS) == 134, f"Expected 134 KMD LTM tags, got {len(KMD_LTM_134_TAGS)}"

INF_TEMPLATE = """\
;
; Copyright (c) 2023-2026 Qualcomm Technologies, Inc. / NP05J-WoA Project
;
; Module Name:
;    qcdxext_qcdpps8480.inf
; Abstract:
;    Dedicated MIPI DSI OLED HX8874 Calibration & Qualcomm DPPS Extension INF for
;    nubia REDMAGIC Astra (NP05J / SM8750P EL1, VEN_QCOM DEV_0F36 SUBSYS_NUBI8750 REV_00A8):
;      - KMD-schema-valid Np05jHx8874LtmConfig.xml (SDR Sunlight Visibility >=1000 lux, BacklightReduction=0, HDR Pure PQ)
;      - Binary-verified qcdxkm8480.sys v32.0.187.131 (PECO V2) QDCMConfig.json
;        (inlined LUTs, uppercase R/G/B true identity PCC, SDR PECO modes, 3 modes <=16 cap)
;      - HX8874 luminance bounds: PanelCfg1BrightnessMinLuminance=2000, MaxLuminance=1100000
;      - LCD CABL disabled on dispId 0/1 (EnableCABL0/1=0, DisableCABL0/1=1)
;      - Native QCDPPSLibrary SoftwareComponent binding (SWC_QCDPPS8480)
;

[Version]
Signature    = "$Windows NT$"
Class        = Extension
ClassGUID    = {e2f84ce7-8efa-411c-aa69-97454ca4cb57}
ExtensionId  = {480b97a2-ba58-47c4-9979-bc8d922cc830}
Provider     = %QC%
DriverVer    = 12/26/2026,00685.13804.00043.00002
CatalogFile  = qcdxext_qcdpps8480.cat
PnpLockDown  = 1

[DestinationDirs]
QCDX.Files.NTarm_13 = 13

[SourceDisksNames]
1 = %DiskId1%

[SourceDisksFiles]
Np05jHx8874LtmConfig.xml = 1,,
QDCMConfig.json = 1,,

[Manufacturer]
%QC%         = QC, NTARM64.10.0...16299

[QC.NTARM64.10.0...16299]
%QC_Device_HX8874% = QCDPPS_Inst_Ext_HX8874, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8
%QC_Device_HX8874% = QCDPPS_Inst_Ext_HX8874, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750
%QC_Device%        = QCDPPS_Inst_Ext_HX8874, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_CRD08480&REV_00A8
%QC_Device%        = QCDPPS_Inst_Ext_HX8874, ACPI\\VEN_QCOM&DEV_0F36
%QC_Device%        = QCDPPS_Inst_Ext_HX8874, ACPI\\VEN_QCOM&DEV_0E15
%QC_Device_Pa%     = QCDPPS_Inst_Ext_Pa_HX8874, ACPI\\VEN_QCOM&DEV_0FF5

[QCDPPS_Inst_Ext_HX8874.NT]
CopyFiles     = QCDX.Files.NTarm_13
AddReg        = QCDPPS_HX8874_CalibrationConfig

[QCDPPS_Inst_Ext_Pa_HX8874.NT]
CopyFiles     = QCDX.Files.NTarm_13
AddReg        = QCDPPS_HX8874_CalibrationConfig

[QCDPPS_Inst_Ext_HX8874.NT.Components]
AddComponent = QCDPPSLibrary,, QCDPPSlib_Inst

[QCDPPS_Inst_Ext_Pa_HX8874.NT.Components]
AddComponent = QCDPPSLibrary,, QCDPPSlib_Inst_pa

[QCDPPS_HX8874_CalibrationConfig]
; Hardware DPPS LTM + binary-verified HX8874 TM QDCM factory LUTs (v32.0.187.131 PECO V2 schema)
HKR, Miniport\\DISPLAY\\Config, LTMC,  %REG_SZ%, %13%\\Np05jHx8874LtmConfig.xml
HKR, Miniport\\DISPLAY\\Config, QDCMC, %REG_SZ%, %13%\\QDCMConfig.json
; Authentic HX8874 MIPI DSI OLED luminance bounds (0.002 nit .. 1100 nit)
HKR, Miniport\\DISPLAY\\Config, PanelCfg1BrightnessMinLuminance, %REG_DWORD%, 2000
HKR, Miniport\\DISPLAY\\Config, PanelCfg1BrightnessMaxLuminance, %REG_DWORD%, 1100000
; Disable LCD CABL on internal MIPI DSI OLED (prevents DCS 0x51 pumping & near-black lift)
HKR, Miniport\\BACKLIGHT, EnableCABL0,  %REG_DWORD%, 0
HKR, Miniport\\BACKLIGHT, DisableCABL0, %REG_DWORD%, 1
HKR, Miniport\\BACKLIGHT, EnableCABL1,  %REG_DWORD%, 0
HKR, Miniport\\BACKLIGHT, DisableCABL1, %REG_DWORD%, 1

[QCDPPSlib_Inst]
ComponentIDs = SWC\\VEN_QCOM&DEV_0F36&SWC_QCDPPS8480

[QCDPPSlib_Inst_pa]
ComponentIDs = SWC\\VEN_QCOM&DEV_0FF5&SWC_QCDPPS8480

[QCDX.Files.NTarm_13]
Np05jHx8874LtmConfig.xml
QDCMConfig.json

[Strings]
REG_SZ        = 0x00000000
REG_MULTI_SZ  = 0x00010000
REG_EXPAND_SZ = 0x00020000
REG_DWORD     = 0x00010001
REG_BINARY    = 0x00000001

QC               = "Qualcomm Incorporated"
DiskId1          = "NP05J HX8874 MIPI DSI OLED Calibration & Qualcomm DPPS Extension"
QC_Device_HX8874 = "NP05J HX8874 MIPI DSI OLED Calibration & DPPS Services"
QC_Device        = "Qualcomm(R) Display Services"
QC_Device_Pa     = "Qualcomm(R) Display Services"
"""

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))

from build_cat_v2 import build_signed_cat_v2, flat_sha1, flat_sha256  # noqa: E402
from patch_np05j_v2_fixes import extract_inf_hwids  # noqa: E402


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    return sha256_bytes(p.read_bytes())


def pair_swap_bytes(buf: bytes) -> bytes:
    """Involution matching qcdxkm8480.sys DecodeData @ 0x197bf0:
    even len -> swap (0,1),(2,3)...; odd len -> keep [0], swap (1,2),(3,4)...
    """
    out = bytearray(buf)
    start = 1 if (len(out) & 1) else 0
    for i in range(start, len(out) - 1, 2):
        out[i], out[i + 1] = out[i + 1], out[i]
    return bytes(out)


def encode_data(obj: dict[str, Any]) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    enc = pair_swap_bytes(raw).hex().upper()
    assert 2 <= len(enc) < MAX_ENCODED_HEX_LEN and (len(enc) % 2 == 0)
    assert decode_data(enc) == raw
    return enc


def decode_data(hex_str: str) -> bytes:
    if not isinstance(hex_str, str):
        raise ValueError(f"Expected str, got {type(hex_str).__name__}")
    n = len(hex_str)
    if n < 2 or (n & 1) or n >= MAX_ENCODED_HEX_LEN:
        raise ValueError(f"Invalid encoded hex length={n}")
    raw = bytes.fromhex(hex_str)
    return pair_swap_bytes(raw)


def parse_csv_ints(s: str) -> list[int]:
    return [int(tok) for tok in s.split(",") if tok != ""]


def parse_gamut_tuples(s: str) -> list[str]:
    nums = parse_csv_ints(s)
    if len(nums) != MAX_GAMUT_LEN * 3:
        raise ValueError(f"Expected {MAX_GAMUT_LEN * 3} gamut ints, got {len(nums)}")
    for v in nums:
        if not (0 <= v <= 4095):
            raise ValueError(f"Gamut value out of 12-bit range: {v}")
    return [f"{nums[i]},{nums[i + 1]},{nums[i + 2]}" for i in range(0, len(nums), 3)]


def make_identity_pcc() -> dict[str, Any]:
    zero_row = {k: 0.0 for k in PCC_COEFF_KEYS}
    row_r = dict(zero_row, r=1.0)
    row_g = dict(zero_row, g=1.0)
    row_b = dict(zero_row, b=1.0)
    return {"R": row_r, "G": row_g, "B": row_b, "enable": False}


def verify_qdcm_v32(raw_bytes: bytes, label: str, panel_name: str = PANEL_NAME) -> dict[str, Any]:
    """Exact Python replica of qcdxkm8480.sys v32.0.187.131 QDCM parser rules."""
    errors: list[str] = []
    warnings: list[str] = []
    mode_reports: list[dict[str, Any]] = []
    num_calib = 0
    num_peco = 0

    if len(raw_bytes) < 1 or len(raw_bytes) > MAX_FILE_SIZE:
        errors.append(f"file size {len(raw_bytes)} outside 1..{MAX_FILE_SIZE} (0x100000)")
    if raw_bytes.startswith(b"\x1f\x8b") or raw_bytes[:10].startswith(b"compressed"):
        warnings.append("compressed container header detected")

    try:
        top = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        errors.append(f"JSON decode failed: {exc}")
        return {
            "label": label,
            "size": len(raw_bytes),
            "sha256": sha256_bytes(raw_bytes),
            "pass": False,
            "errors": errors,
            "warnings": warnings,
            "num_calib_modes": 0,
            "num_peco_modes": 0,
            "modes": [],
        }

    if panel_name not in top or not isinstance(top[panel_name], dict):
        errors.append(f"top-level panel key {panel_name!r} not found")
        return {
            "label": label,
            "size": len(raw_bytes),
            "sha256": sha256_bytes(raw_bytes),
            "pass": False,
            "errors": errors,
            "warnings": warnings,
            "num_calib_modes": 0,
            "num_peco_modes": 0,
            "modes": [],
        }

    if "Common" in top:
        warnings.append("top-level 'Common' present (ignored by Windows KMD; LUTs must be inlined)")

    panel_modes = top[panel_name]
    if len(panel_modes) > MAX_MODES:
        warnings.append(f"mode count {len(panel_modes)} > {MAX_MODES} (KMD caps at 16)")

    def decode_asset(mname: str, mdict: dict[str, Any], asset: str) -> dict[str, Any] | None:
        if asset not in mdict or not isinstance(mdict[asset], str):
            errors.append(f"[{mname}] {asset}: missing or not string")
            return None
        try:
            decoded = decode_data(mdict[asset])
            obj = json.loads(decoded.decode("utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("decoded JSON is not object")
            return obj
        except Exception as exc:
            errors.append(f"[{mname}] {asset}: DecodeData/JSON failed: {exc}")
            return None

    for mname, mdict in list(panel_modes.items())[:MAX_MODES]:
        mrep: dict[str, Any] = {"name": mname}
        if not isinstance(mdict, dict):
            errors.append(f"[{mname}] mode value is not JSON object")
            mode_reports.append(mrep)
            continue

        app = mdict.get("Applicability")
        if not isinstance(app, dict):
            errors.append(f"[{mname}] QDCM_ParseMode: missing Applicability")
            mode_reports.append(mrep)
            continue
        if not isinstance(app.get("PECO"), int) or isinstance(app.get("PECO"), bool):
            errors.append(f"[{mname}] QDCM_ParseMode: missing/invalid Applicability.PECO")
            mode_reports.append(mrep)
            continue
        if not isinstance(app.get("RenderIntent"), int) or isinstance(app.get("RenderIntent"), bool):
            errors.append(f"[{mname}] QDCM_ParseMode: missing/invalid Applicability.RenderIntent")
            mode_reports.append(mrep)
            continue
        dr = mdict.get("DynamicRange")
        if not isinstance(dr, str):
            errors.append(f"[{mname}] QDCM_ParseMode: missing/invalid DynamicRange")
            mode_reports.append(mrep)
            continue

        peco = app["PECO"]
        ri = app["RenderIntent"]
        mrep.update({"PECO": peco, "RenderIntent": ri, "DynamicRange": dr})

        if peco == 0:
            if ri != 1:
                errors.append(f"[{mname}] parseQDCMModeConfigs: unsupported RenderIntent={ri} (expected 1)")
            else:
                num_calib += 1
            # Parse all 5 assets (mask = 0xFFFFFFFF)
            gc = decode_asset(mname, mdict, "PostBlendGC")
            if gc is not None:
                for req in ("bitsRounding", "lutR", "lutG", "lutB", "enable"):
                    if req not in gc:
                        errors.append(f"[{mname}] PostBlendGC: missing {req!r}")
                if not isinstance(gc.get("bitsRounding"), int) or isinstance(gc.get("bitsRounding"), bool):
                    errors.append(f"[{mname}] PostBlendGC: invalid bitsRounding")
                if not isinstance(gc.get("enable"), bool):
                    errors.append(f"[{mname}] PostBlendGC: invalid enable bool")
                lr, lg, lb = gc.get("lutR"), gc.get("lutG"), gc.get("lutB")
                if all(isinstance(x, list) for x in (lr, lg, lb)):
                    if not (1 <= len(lr) <= MAX_GC_LEN and len(lr) == len(lg) == len(lb)):
                        errors.append(
                            f"[{mname}] PostBlendGC: bad LUT lengths R={len(lr)} G={len(lg)} B={len(lb)} (need equal 1..{MAX_GC_LEN})"
                        )
                    mrep["gc_len"] = len(lr)
                else:
                    errors.append(f"[{mname}] PostBlendGC: lutR/lutG/lutB must be int arrays (no Common refs)")

            gam = decode_asset(mname, mdict, "PostBlendGamut")
            if gam is not None:
                for req in ("mapFine", "enable"):
                    if req not in gam:
                        errors.append(f"[{mname}] PostBlendGamut: missing {req!r}")
                if not isinstance(gam.get("enable"), bool):
                    errors.append(f"[{mname}] PostBlendGamut: invalid enable bool")
                mf = gam.get("mapFine")
                if isinstance(mf, list) and 1 <= len(mf) <= MAX_GAMUT_LEN and all(isinstance(x, str) for x in mf):
                    mrep["gamut_len"] = len(mf)
                else:
                    errors.append(f"[{mname}] PostBlendGamut: missing/invalid mapFine tuple-string array (1..{MAX_GAMUT_LEN})")

            pcc = decode_asset(mname, mdict, "PostBlendPCC")
            if pcc is not None:
                for req in ("R", "G", "B", "enable"):
                    if req not in pcc:
                        errors.append(f"[{mname}] PostBlendPCC: missing uppercase {req!r}")
                if not isinstance(pcc.get("enable"), bool):
                    errors.append(f"[{mname}] PostBlendPCC: invalid enable bool")
                if all(isinstance(pcc.get(ch), dict) for ch in ("R", "G", "B")):
                    for ch in ("R", "G", "B"):
                        for ck in PCC_COEFF_KEYS:
                            v = pcc[ch].get(ck)
                            if not isinstance(v, (int, float)) or isinstance(v, bool):
                                errors.append(f"[{mname}] PostBlendPCC.{ch}: missing/invalid {ck!r}")
                    # Verify identity sanity check
                    is_id = (
                        pcc["R"].get("r") == 1.0 and pcc["G"].get("g") == 1.0 and pcc["B"].get("b") == 1.0
                        and all(
                            pcc[ch].get(ck) == 0.0
                            for ch in ("R", "G", "B")
                            for ck in PCC_COEFF_KEYS
                            if (ch, ck) not in (("R", "r"), ("G", "g"), ("B", "b"))
                        )
                    )
                    mrep["pcc_true_identity"] = is_id
                    if not is_id:
                        warnings.append(
                            f"[{mname}] PostBlendPCC is non-identity (R.r={pcc['R'].get('r')}, G.r={pcc['G'].get('r')}, G.g={pcc['G'].get('g')}, B.r={pcc['B'].get('r')}, B.b={pcc['B'].get('b')})"
                        )

            igc = decode_asset(mname, mdict, "PostBlendIGC")
            if igc is not None:
                for req in ("lutR", "lutG", "lutB", "enable"):
                    if req not in igc:
                        errors.append(f"[{mname}] PostBlendIGC: missing {req!r}")
                if not isinstance(igc.get("enable"), bool):
                    errors.append(f"[{mname}] PostBlendIGC: invalid enable bool")
                lr, lg, lb = igc.get("lutR"), igc.get("lutG"), igc.get("lutB")
                if all(isinstance(x, list) for x in (lr, lg, lb)):
                    if not (1 <= len(lr) <= MAX_IGC_LEN and len(lr) == len(lg) == len(lb)):
                        errors.append(
                            f"[{mname}] PostBlendIGC: bad LUT lengths R={len(lr)} G={len(lg)} B={len(lb)} (need equal 1..{MAX_IGC_LEN})"
                        )
                    mrep["igc_len"] = len(lr)
                else:
                    errors.append(f"[{mname}] PostBlendIGC: lutR/lutG/lutB must be int arrays (no Common refs)")

            pa = decode_asset(mname, mdict, "PostBlendPa")
            if pa is not None:
                for req in ("cont", "hue", "sat", "val"):
                    v = pa.get(req)
                    if not isinstance(v, (int, float)) or isinstance(v, bool):
                        errors.append(f"[{mname}] PostBlendPa: missing/invalid {req!r}")
                mrep["pa"] = {k: pa.get(k) for k in ("cont", "hue", "sat", "val")}
        else:
            if dr != "SDR":
                errors.append(f"[{mname}] parseQDCMModeConfigs: PECO={peco} unsupported DynamicRange={dr!r} (expected 'SDR')")
            else:
                num_peco += 1
            gam = decode_asset(mname, mdict, "PostBlendGamut")
            if gam is not None:
                for req in ("mapFine", "enable"):
                    if req not in gam:
                        errors.append(f"[{mname}] PostBlendGamut: missing {req!r}")
                if not isinstance(gam.get("enable"), bool):
                    errors.append(f"[{mname}] PostBlendGamut: invalid enable bool")
                mf = gam.get("mapFine")
                if isinstance(mf, list) and 1 <= len(mf) <= MAX_GAMUT_LEN and all(isinstance(x, str) for x in mf):
                    mrep["gamut_len"] = len(mf)
                else:
                    errors.append(f"[{mname}] PostBlendGamut: missing/invalid mapFine tuple-string array (1..{MAX_GAMUT_LEN})")

        mode_reports.append(mrep)

    return {
        "label": label,
        "size": len(raw_bytes),
        "sha256": sha256_bytes(raw_bytes),
        "pass": len(errors) == 0 and len(warnings) == 0 and num_calib >= 1,
        "errors": errors,
        "warnings": warnings,
        "total_modes": len(panel_modes),
        "num_calib_modes": num_calib,
        "num_peco_modes": num_peco,
        "modes": mode_reports,
    }


def build_config(
    gc_c1: dict[str, list[int]],
    igc_rec601: list[int],
    gamuts: dict[str, list[str]],
    primary: str,
) -> dict[str, Any]:
    assert primary in ("srgb", "p3")
    gc_obj = {
        "bitsRounding": 10,
        "lutR": gc_c1["lutR"],
        "lutG": gc_c1["lutG"],
        "lutB": gc_c1["lutB"],
        "enable": True,
    }
    igc_obj = {
        "lutR": igc_rec601,
        "lutG": igc_rec601,
        "lutB": igc_rec601,
        "enable": True,
    }
    pcc_obj = make_identity_pcc()
    pa_obj = {"cont": 0, "hue": 0, "sat": 0, "val": 0}

    enc_gc = encode_data(gc_obj)
    enc_igc = encode_data(igc_obj)
    enc_pcc = encode_data(pcc_obj)
    enc_pa = encode_data(pa_obj)
    enc_gamut = {k: encode_data({"mapFine": v, "enable": True}) for k, v in gamuts.items()}

    if primary == "srgb":
        modes = {
            "srgb_standard": {
                "Applicability": {"PECO": 0, "RenderIntent": 1},
                "DynamicRange": "SDR",
                "PostBlendGC": enc_gc,
                "PostBlendGamut": enc_gamut["3"],
                "PostBlendPCC": enc_pcc,
                "PostBlendIGC": enc_igc,
                "PostBlendPa": enc_pa,
            },
            "peco_dci_p3": {
                "Applicability": {"PECO": 1, "RenderIntent": 1},
                "DynamicRange": "SDR",
                "PostBlendGamut": enc_gamut["1"],
            },
            "peco_native": {
                "Applicability": {"PECO": 2, "RenderIntent": 1},
                "DynamicRange": "SDR",
                "PostBlendGamut": enc_gamut["2"],
            },
        }
    else:
        modes = {
            "p3_standard": {
                "Applicability": {"PECO": 0, "RenderIntent": 1},
                "DynamicRange": "SDR",
                "PostBlendGC": enc_gc,
                "PostBlendGamut": enc_gamut["1"],
                "PostBlendPCC": enc_pcc,
                "PostBlendIGC": enc_igc,
                "PostBlendPa": enc_pa,
            },
            "peco_srgb": {
                "Applicability": {"PECO": 1, "RenderIntent": 1},
                "DynamicRange": "SDR",
                "PostBlendGamut": enc_gamut["3"],
            },
            "peco_native": {
                "Applicability": {"PECO": 2, "RenderIntent": 1},
                "DynamicRange": "SDR",
                "PostBlendGamut": enc_gamut["2"],
            },
        }
    return {PANEL_NAME: modes}


def assert_lut_roundtrip(raw_bytes: bytes, gc_c1: dict[str, list[int]], igc_rec601: list[int], gamuts: dict[str, list[str]], primary: str) -> None:
    doc = json.loads(raw_bytes.decode("utf-8"))[PANEL_NAME]
    prim_name, prim_g, peco1_name, peco1_g = (
        ("srgb_standard", "3", "peco_dci_p3", "1")
        if primary == "srgb"
        else ("p3_standard", "1", "peco_srgb", "3")
    )
    pm = doc[prim_name]
    gc_dec = json.loads(decode_data(pm["PostBlendGC"]).decode("utf-8"))
    assert gc_dec["bitsRounding"] == 10 and gc_dec["enable"] is True
    for ch in ("lutR", "lutG", "lutB"):
        assert gc_dec[ch] == gc_c1[ch]
    igc_dec = json.loads(decode_data(pm["PostBlendIGC"]).decode("utf-8"))
    assert igc_dec["enable"] is True
    for ch in ("lutR", "lutG", "lutB"):
        assert igc_dec[ch] == igc_rec601
    gam_dec = json.loads(decode_data(pm["PostBlendGamut"]).decode("utf-8"))
    assert gam_dec["enable"] is True and gam_dec["mapFine"] == gamuts[prim_g]
    pcc_dec = json.loads(decode_data(pm["PostBlendPCC"]).decode("utf-8"))
    assert pcc_dec == make_identity_pcc()
    pa_dec = json.loads(decode_data(pm["PostBlendPa"]).decode("utf-8"))
    assert pa_dec == {"cont": 0, "hue": 0, "sat": 0, "val": 0}
    g1_dec = json.loads(decode_data(doc[peco1_name]["PostBlendGamut"]).decode("utf-8"))
    assert g1_dec["enable"] is True and g1_dec["mapFine"] == gamuts[peco1_g]
    g2_dec = json.loads(decode_data(doc["peco_native"]["PostBlendGamut"]).decode("utf-8"))
    assert g2_dec["enable"] is True and g2_dec["mapFine"] == gamuts["2"]


def validate_ltm_xml_v32(xml_bytes: bytes) -> dict[str, Any]:
    """Validate LTMConfig XML strictly against qcdxkm8480.sys v32.0.187.131 134-tag table
    and dsLTM_ValidateModeConfig (0x16d910..0x16ddb0) bounds.
    """
    root = ET.fromstring(xml_bytes.decode("utf-8"))
    assert root.tag == "Group" and root.attrib.get("id") == "LTMConfig", "Root must be <Group id='LTMConfig'>"
    tags: dict[str, str] = {}
    unknown_tags: list[str] = []
    for el in root:
        if el.tag not in KMD_LTM_134_TAGS:
            unknown_tags.append(el.tag)
        tags[el.tag] = (el.text or "").strip()
    assert not unknown_tags, f"Unknown LTM XML tags not in KMD 134-tag table: {unknown_tags}"
    assert int(tags["version"], 0) == 1
    assert int(tags["StartOnInit"], 0) == 0
    assert int(tags["NumConfigs"], 0) == 2
    assert tags["ConfigName"] == "default" and tags["ConfigName1"] == "Mode1"

    def parse_vec(name: str) -> list[int]:
        return [int(tok, 0) for tok in tags[name].split()]

    table_rules = (
        ("BacklightReductionTableInput", 0x200, True),
        ("BacklightReductionTableOutput", 0x200, True),
        ("AmbientLightToContrastStrTableInput", MAX_LTM_LUX, True),
        ("AmbientLightToContrastStrTableOutput", 0x100, True),
        ("BacklightToContrastStrTableInput", 0x200, True),
        ("BacklightToContrastStrTableOutput", 0x100, False),
        ("TemporalControlTableInput", 0x100, True),
        ("TemporalControlTableOutput", 0x400, True),
    )
    for sfx in ("", "1"):
        for base, max_val, mono in table_rules:
            vec = parse_vec(base + sfx)
            assert 1 <= len(vec) <= MAX_LTM_TABLE_LEN, f"{base}{sfx} len={len(vec)} > {MAX_LTM_TABLE_LEN}"
            assert all(0 <= v <= max_val for v in vec), f"{base}{sfx} out of 0..{max_val}: {vec}"
            if mono:
                assert vec == sorted(vec), f"{base}{sfx} not monotonic: {vec}"
        for base in (
            "BacklightReductionTable",
            "AmbientLightToContrastStrTable",
            "BacklightToContrastStrTable",
            "TemporalControlTable",
        ):
            ln = int(tags[base + "Length" + sfx], 0)
            assert 1 <= ln <= MAX_LTM_TABLE_LEN
            assert len(parse_vec(base + "Input" + sfx)) == ln
            assert len(parse_vec(base + "Output" + sfx)) == ln
        lux_sp = int(tags["LuxStartPoint" + sfx], 0)
        assert 0 <= lux_sp <= MAX_LTM_LUX, f"LuxStartPoint{sfx}={lux_sp} > {MAX_LTM_LUX}"
        for i in range(1, 8):
            pname = f"param00{i}" if sfx == "" else f"param00{i}_{sfx}"
            assert pname in tags, f"Missing {pname}"

    # Profile intent checks (Sunlight Visibility SDR, Pure PQ HDR, Zero Indoor Pumping)
    assert int(tags["AmbientLightToContrastStrEnable"], 0) == 1
    assert int(tags["BacklightReductionEnable"], 0) == 0
    assert int(tags["BacklightToContrastStrEnable"], 0) == 0
    assert int(tags["LuxStartPoint"], 0) == 1000
    assert int(tags["AmbientLightToContrastStrEnable1"], 0) == 0
    assert int(tags["BacklightReductionEnable1"], 0) == 0
    assert int(tags["BacklightToContrastStrEnable1"], 0) == 0
    assert int(tags["LuxStartPoint1"], 0) == 1000

    return {
        "tag_count": len(tags),
        "unknown_tags": unknown_tags,
        "dre_tags_included": False,
        "sdr": {
            "ConfigName": tags["ConfigName"],
            "BacklightReductionEnable": int(tags["BacklightReductionEnable"], 0),
            "AmbientLightToContrastStrEnable": int(tags["AmbientLightToContrastStrEnable"], 0),
            "BacklightToContrastStrEnable": int(tags["BacklightToContrastStrEnable"], 0),
            "LuxStartPoint": int(tags["LuxStartPoint"], 0),
            "AmbientLightToContrastStrTableInput": parse_vec("AmbientLightToContrastStrTableInput"),
            "AmbientLightToContrastStrTableOutput": parse_vec("AmbientLightToContrastStrTableOutput"),
        },
        "hdr": {
            "ConfigName1": tags["ConfigName1"],
            "BacklightReductionEnable1": int(tags["BacklightReductionEnable1"], 0),
            "AmbientLightToContrastStrEnable1": int(tags["AmbientLightToContrastStrEnable1"], 0),
            "BacklightToContrastStrEnable1": int(tags["BacklightToContrastStrEnable1"], 0),
            "LuxStartPoint1": int(tags["LuxStartPoint1"], 0),
        },
        "pass": True,
    }


def main() -> int:
    # 1. Read pristine inputs strictly read-only and verify SHA-256s
    with zipfile.ZipFile(Z_ANDROID, "r") as zf:
        android_raw = zf.read(ANDROID_MEMBER)
    assert sha256_bytes(android_raw) == EXPECTED_ANDROID_SHA256, "Android QDCM SHA-256 mismatch"
    android_j = json.loads(android_raw.decode("utf-8"))

    with zipfile.ZipFile(Z_DPPS_V431, "r") as zf:
        v431_qdcm_raw = zf.read(QDCM_V431_MEMBER)

    ltm_bytes = LTM_CONFIG_XML_V32.replace("\n", "\r\n").encode("utf-8")
    ltm_audit = validate_ltm_xml_v32(ltm_bytes)
    print(
        f"=== LTM XML AUDIT (v32.0.187.131 134-tag + dsLTM_ValidateModeConfig) ===\n"
        f"  [PASS] Np05jHx8874LtmConfig.xml: {len(ltm_bytes):,d} B | SHA256={sha256_bytes(ltm_bytes)[:16]}... "
        f"| tags={ltm_audit['tag_count']} unknown=0 dre=False "
        f"| SDR ALS={ltm_audit['sdr']['AmbientLightToContrastStrEnable']} "
        f"BLR={ltm_audit['sdr']['BacklightReductionEnable']} LuxStart={ltm_audit['sdr']['LuxStartPoint']} "
        f"| HDR ALS={ltm_audit['hdr']['AmbientLightToContrastStrEnable1']} "
        f"BLR={ltm_audit['hdr']['BacklightReductionEnable1']}"
    )

    with zipfile.ZipFile(Z_HANDOFF, "r") as zf:
        schema_a_raw = zf.read(SCHEMAA_MEMBER)
        schema_b_raw = zf.read(SCHEMAB_MEMBER)

    # 2. Extract and validate Android Common LUTs
    common = {k: json.loads(decode_data(v).decode("utf-8")) for k, v in android_j["Common"].items()}
    gc_c1 = {ch: parse_csv_ints(common["PostBlendGC"]["Custom"]["1"][ch]) for ch in ("lutR", "lutG", "lutB")}
    for ch, arr in gc_c1.items():
        assert len(arr) == MAX_GC_LEN, f"GC C1 {ch} len={len(arr)}"
        assert all(0 <= x <= 1023 for x in arr), f"GC C1 {ch} out of 10-bit range"

    igc_rec601 = parse_csv_ints(common["PostBlendIGC"]["Predefined"]["Rec601"])
    assert len(igc_rec601) == MAX_IGC_LEN, f"IGC Rec601 len={len(igc_rec601)}"
    assert all(0 <= x <= 65535 for x in igc_rec601), "IGC Rec601 out of uint16 range"

    gamuts = {k: parse_gamut_tuples(v) for k, v in common["PostBlendGamut"]["Custom"].items()}
    for k, arr in gamuts.items():
        assert len(arr) == MAX_GAMUT_LEN, f"Gamut C{k} len={len(arr)}"

    # Check also GC C0 and Predefined 2p2 for completeness
    gc_c0 = {ch: parse_csv_ints(common["PostBlendGC"]["Custom"]["0"][ch]) for ch in ("lutR", "lutG", "lutB")}
    assert all(len(a) == MAX_GC_LEN for a in gc_c0.values())
    gc_2p2 = parse_csv_ints(common["PostBlendGC"]["Predefined"]["2p2"])
    assert len(gc_2p2) == MAX_GC_LEN

    # 3. Convert both primary variants (sRGB primary default + P3 primary optional)
    srgb_obj = build_config(gc_c1, igc_rec601, gamuts, primary="srgb")
    p3_obj = build_config(gc_c1, igc_rec601, gamuts, primary="p3")
    srgb_bytes = json.dumps(srgb_obj, separators=(",", ":")).encode("utf-8")
    p3_bytes = json.dumps(p3_obj, separators=(",", ":")).encode("utf-8")

    assert_lut_roundtrip(srgb_bytes, gc_c1, igc_rec601, gamuts, primary="srgb")
    assert_lut_roundtrip(p3_bytes, gc_c1, igc_rec601, gamuts, primary="p3")

    # 4. Run strict v32.0.187.131 parser audit across ALL 5 files (3 old + 2 new)
    audits = [
        verify_qdcm_v32(v431_qdcm_raw, "installed_v43.1_QDCMConfig.json"),
        verify_qdcm_v32(schema_a_raw, "handoff_SchemaA_NP05J_DeployedKMD.json"),
        verify_qdcm_v32(schema_b_raw, "handoff_SchemaB_V2_PECO.json"),
        verify_qdcm_v32(srgb_bytes, "new_v43.2_QDCMConfig_sRGBPrimary.json"),
        verify_qdcm_v32(p3_bytes, "new_v43.2_QDCMConfig_P3Primary.json"),
    ]
    print("=== qcdxkm8480.sys v32.0.187.131 PARSER AUDIT ===")
    for rep in audits:
        status = "PASS" if rep["pass"] else "FAIL"
        print(
            f"  [{status}] {rep['label']}: {rep['size']:,d} B | SHA256={rep['sha256'][:16]}... "
            f"| calib={rep['num_calib_modes']} peco={rep['num_peco_modes']} "
            f"| errs={len(rep['errors'])} warns={len(rep['warnings'])}"
        )
        for e in rep["errors"][:12]:
            print(f"      ERR:  {e}")
        if len(rep["errors"]) > 12:
            print(f"      ... ({len(rep['errors']) - 12} more errors)")
        for w in rep["warnings"]:
            print(f"      WARN: {w}")

    assert audits[3]["pass"], f"sRGBPrimary failed verification: {audits[3]}"
    assert audits[4]["pass"], f"P3Primary failed verification: {audits[4]}"

    # 5. Write output directory cleanly
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    EXT_DIR.mkdir(parents=True, exist_ok=True)

    out_qdcm = OUT_DIR / "QDCMConfig.json"
    out_calib = OUT_DIR / "calibData.json"
    out_p3 = OUT_DIR / "QDCMConfig_P3Primary.json"
    out_qdcm.write_bytes(srgb_bytes)
    out_calib.write_bytes(srgb_bytes)
    out_p3.write_bytes(p3_bytes)
    assert sha256_file(out_qdcm) == sha256_file(out_calib)

    # 6. Build signed qcdxext_qcdpps8480 v00685.13804.00043.00002 extension package
    ext_qdcm = EXT_DIR / "QDCMConfig.json"
    ext_ltm = EXT_DIR / "Np05jHx8874LtmConfig.xml"
    ext_inf = EXT_DIR / "qcdxext_qcdpps8480.inf"
    ext_cat = EXT_DIR / "qcdxext_qcdpps8480.cat"

    ext_qdcm.write_bytes(srgb_bytes)
    ext_ltm.write_bytes(ltm_bytes)

    inf_crlf = INF_TEMPLATE.replace("\n", "\r\n")
    ext_inf.write_bytes(inf_crlf.encode("ascii"))
    hwids = extract_inf_hwids(inf_crlf)
    assert len(hwids) == 8, f"Expected 8 HWIDs (6 ACPI + 2 SWC), got {len(hwids)}: {hwids}"

    entries = [
        (f.name, str(f), False)
        for f in sorted(EXT_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() != ".cat"
    ]
    assert len(entries) == 3, f"Expected 3 ext files, got {entries}"

    build_signed_cat_v2(entries, hwids, str(ext_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    res = subprocess.run(
        ["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(ext_cat)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Succeeded" in res.stdout, f"osslsigncode verify failed: {res.stdout}\n{res.stderr}"

    cat_bytes = ext_cat.read_bytes()
    for fname, fpath, _ in entries:
        assert flat_sha256(fpath) in cat_bytes, f"Missing flat SHA-256 for {fname}"
        assert flat_sha1(fpath) in cat_bytes, f"Missing flat SHA-1 for {fname}"
        assert (fname.lower() + "\x00").encode("utf-16le") in cat_bytes, f"Missing File attr for {fname}"

    # 7. Write manifest
    manifest = {
        "driver_date": DRIVER_DATE,
        "driver_ver": DRIVER_VER,
        "target_kmd": "qcdxkm8480.sys v32.0.187.131 (PECO V2 schema)",
        "panel_name_key": PANEL_NAME,
        "source_android_qdcm": {
            "archive": str(Z_ANDROID),
            "member": ANDROID_MEMBER,
            "size": len(android_raw),
            "sha256": EXPECTED_ANDROID_SHA256,
            "lut_sources": {
                "PostBlendGC": "Common.PostBlendGC.Custom['1'] (1280 entries, bitsRounding=10, srgb256/dcip3_256)",
                "PostBlendIGC": "Common.PostBlendIGC.Predefined['Rec601'] (385 entries)",
                "PostBlendGamut_sRGB": "Common.PostBlendGamut.Custom['3'] (4913 tuples, srgb256)",
                "PostBlendGamut_P3": "Common.PostBlendGamut.Custom['1'] (4913 tuples, dcip3_256)",
                "PostBlendGamut_Native": "Common.PostBlendGamut.Custom['2'] (4913 tuples, srgb259/dcip3_259)",
                "PostBlendPCC": "True 3x3 identity with uppercase R/G/B keys (enable=false)",
                "PostBlendPa": "Neutral {cont:0, hue:0, sat:0, val:0}",
            },
        },
        "ltm_xml": {
            "profile": "Sunlight Visibility SDR (Lux >= 1000, BacklightReduction=0, BacklightToContrast=0) + Pure PQ HDR",
            "size": len(ltm_bytes),
            "sha256": sha256_bytes(ltm_bytes),
            "audit": ltm_audit,
        },
        "outputs": {
            "QDCMConfig.json": {"size": out_qdcm.stat().st_size, "sha256": sha256_file(out_qdcm)},
            "calibData.json": {"size": out_calib.stat().st_size, "sha256": sha256_file(out_calib)},
            "QDCMConfig_P3Primary.json": {"size": out_p3.stat().st_size, "sha256": sha256_file(out_p3)},
        },
        "ext_package": {
            p.name: {"size": p.stat().st_size, "sha256": sha256_file(p)}
            for p in sorted(EXT_DIR.iterdir(), key=lambda x: x.name.lower())
        },
        "hwids": hwids,
        "osslsigncode_verify": "Succeeded",
        "parser_audits": audits,
    }
    manifest_path = OUT_DIR / "MANIFEST_QDCM_WIN_V32.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print("\n=== OUTPUT ARTIFACTS (out/hx8874_qdcm_win_v32/) ===")
    for p in (out_qdcm, out_calib, out_p3, manifest_path):
        print(f"  {p.name:30s} {p.stat().st_size:9,d} B | SHA256={sha256_file(p)}")
    print("=== SIGNED EXTENSION (out/hx8874_qdcm_win_v32/qcdxext_qcdpps8480/) ===")
    for p in sorted(EXT_DIR.iterdir(), key=lambda x: x.name.lower()):
        print(f"  {p.name:30s} {p.stat().st_size:9,d} B | SHA256={sha256_file(p)}")
    print("ALL_CHECKS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
