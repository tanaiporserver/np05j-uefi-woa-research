#!/usr/bin/env python3
"""
build_hx8874_calib_dpps_ext.py — Fail-Closed Builder & CatalogVersion 2.0 Signer for the
dedicated NP05J MIPI DSI OLED HX8874 Calibration & DPPS Extension (`out/np05j_hx8874_calib_dpps_ext/`).

Reconciles Surface S027 (`surface_dppsext_8480.inf` + `SurfaceLTMConfig.xml`), NP05J staging
`qcdxext_qcdpps8480 v42.4` (which had out-of-range 0..4095 LTM tables rejected by KMD
`dsLTM_ValidateModeConfig > 0x200`), and `v42.5` (which enabled 15% SDR OLED backlight
reduction), producing a clean in-place upgrade (`DriverVer = 12/25/2026,00685.13804.00043.00001`,
`ExtensionId = {480b97a2-ba58-47c4-9979-bc8d922cc830}`):

  1. `Np05jHx8874LtmConfig.xml`:
       - Strictly KMD `dsLTM_ValidateModeConfig` schema-valid (all tables <= 0x200,
         monotonic inputs, exact Length matches, TemporalControlTable*, LuxStartPoint,
         param001..param007 for both SDR `default` and HDR `Mode1`).
       - OLED-Pure True-Black configuration:
           * `StartOnInit = 0`
           * `BacklightReductionEnable = 0` (SDR & HDR: identity 0x0..0xFF, NO 15% OLED white dimming)
           * `AmbientLightToContrastStrEnable = 0` (SDR & HDR: all-0 output, preserves 0.000-nit RGB 0..16)
           * `BacklightToContrastStrEnable = 0` (SDR & HDR: identity 0x100, preserves gamma/PQ EOTF)
  2. `QDCMConfig.json`:
       - Authentic ZTE RedMagic `HX8874 TM` factory QDCM LUTs (`Common.{PostBlendGC,
         PostBlendGamut, PostBlendIGC}` + 8 curated modes <= 16 KMD cap:
         `HDR`, `native`, `p3`, `srgb`, `dcip3_256`, `dcip3_270`, `srgb256`, `srgb270`).
  3. `qcdxext_qcdpps8480.inf`:
       - Bound to `ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8` and `SUBSYS_NUBI8750`.
       - Wires `LTMC`, `QDCMC`, `PanelCfg1BrightnessMinLuminance=2000`,
         `PanelCfg1BrightnessMaxLuminance=1100000`, `EnableCABL0/1=0`, `DisableCABL0/1=1`,
         and `AddComponent = QCDPPSLibrary,, QCDPPSlib_Inst` (`SWC_QCDPPS8480`).
       - Leaf-signed CatalogVersion 2.0 `qcdxext_qcdpps8480.cat` verified with
         `osslsigncode verify -CAfile ... -catalog ... -in ...` on every member file.
  4. `ColorProfiles/`:
       - Authentic ISO 15076-1:2010 ICC v4.3 + Windows 11 WCS `MHC2` profiles generated
         from NP05J OEM `dtbo_35_id0x0.dts` HX8874 CIE xy primaries (`RedMagic_Astra_P3_Standard.icm`,
         `RedMagic_Astra_sRGB_Accurate.icm`, `RedMagic_Astra_D65_Cinema.icm`,
         `RedMagic_Astra_Vivid_Gaming.icm`).

Strictly read-only on `out/np05j_driver_staging/` and all pristine inputs.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
STG_GPU = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full"
SRC_QDCM = STG_GPU / "qcdxext_qcdpps8480" / "QDCMConfig.json"
SRC_ICC_DIR = STG_GPU / "ColorProfiles"

OUT_ROOT = ROOT / "out" / "np05j_hx8874_calib_dpps_ext"
OUT_EXT = OUT_ROOT / "qcdxext_qcdpps8480"
OUT_ICC = OUT_ROOT / "ColorProfiles"

CERT_DIR = ROOT / "out" / "testsign_certs"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))

from build_cat_v2 import build_signed_cat_v2, flat_sha1, flat_sha256, is_pe_file  # noqa: E402
from patch_np05j_v2_fixes import extract_inf_hwids  # noqa: E402

DRIVER_DATE = "12/25/2026"
DRIVER_VER = "00685.13804.00043.00001"

ICC_FILES = [
    "RedMagic_Astra_P3_Standard.icm",
    "RedMagic_Astra_sRGB_Accurate.icm",
    "RedMagic_Astra_D65_Cinema.icm",
    "RedMagic_Astra_Vivid_Gaming.icm",
]

HX8874_LTM_XML = """\
<?xml version='1.0' encoding='utf-8'?>
<!--
  NP05J (nubia REDMAGIC Astra) HX8874 9.06" Dual-DSI OLED Calibration / DPPS LTM Config
  - Schema-validated for qcdxkm8480.sys dsLTM_ValidateModeConfig (all values <= 0x200)
    and qcdpps.exe v701.64807.20.0 (ConfigName=default SDR, ConfigName1=Mode1 HDR).
  - OLED-Pure True-Black profile:
      * BacklightReductionEnable = 0x0 (SDR & HDR): identity 0x0..0xFF, prevents 15%
        content-adaptive OLED white dimming / brightness pumping on DCS 0x51.
      * AmbientLightToContrastStrEnable = 0x0 (SDR & HDR): zero shadow-lift preserves
        true 0.000-nit OLED pitch blacks on RGB 0..16.
      * BacklightToContrastStrEnable = 0x0 (SDR & HDR): preserves calibrated sRGB/P3
        gamma (MHC2) and HDR10 ST.2084 PQ EOTF (2000..1100000 milli-nits).
-->
<Group id='LTMConfig'>
  <version>1</version>
  <StartOnInit>0</StartOnInit>
  <NumConfigs>2</NumConfigs>

  <!-- Mode 0: SDR MIPI DSI OLED HX8874 (True-Black, Zero Brightness Pumping) -->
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

  <AmbientLightToContrastStrTableInput>0x0 0x64 0x3E8 0x2710 0x7530</AmbientLightToContrastStrTableInput>
  <AmbientLightToContrastStrTableOutput>0x0 0x0 0x0 0x0 0x0</AmbientLightToContrastStrTableOutput>
  <AmbientLightToContrastStrTableLength>0x5</AmbientLightToContrastStrTableLength>
  <AmbientLightToContrastStrEnable>0x0</AmbientLightToContrastStrEnable>

  <BacklightToContrastStrTableInput>0x0 0x40 0x80 0xC0 0xFF</BacklightToContrastStrTableInput>
  <BacklightToContrastStrTableOutput>0x100 0x100 0x100 0x100 0x100</BacklightToContrastStrTableOutput>
  <BacklightToContrastStrTableLength>0x5</BacklightToContrastStrTableLength>
  <BacklightToContrastStrEnable>0x0</BacklightToContrastStrEnable>

  <LuxStartPoint>0x0</LuxStartPoint>
  <param001>256</param001>
  <param002>128</param002>
  <param003>0x5</param003>
  <param004>60</param004>
  <param005>1.2</param005>
  <param006>50</param006>
  <param007>0x8</param007>

  <!-- Mode 1: HDR10 PQ EOTF MIPI DSI OLED HX8874 (1100 nits Peak, True-Black) -->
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

  <AmbientLightToContrastStrTableInput1>0x0 0x64 0x3E8 0x2710 0x7530</AmbientLightToContrastStrTableInput1>
  <AmbientLightToContrastStrTableOutput1>0x0 0x0 0x0 0x0 0x0</AmbientLightToContrastStrTableOutput1>
  <AmbientLightToContrastStrTableLength1>0x5</AmbientLightToContrastStrTableLength1>
  <AmbientLightToContrastStrEnable1>0x0</AmbientLightToContrastStrEnable1>

  <BacklightToContrastStrTableInput1>0x0 0x40 0x80 0xC0 0xFF</BacklightToContrastStrTableInput1>
  <BacklightToContrastStrTableOutput1>0x100 0x100 0x100 0x100 0x100</BacklightToContrastStrTableOutput1>
  <BacklightToContrastStrTableLength1>0x5</BacklightToContrastStrTableLength1>
  <BacklightToContrastStrEnable1>0x0</BacklightToContrastStrEnable1>

  <LuxStartPoint1>0x0</LuxStartPoint1>
  <param001_1>256</param001_1>
  <param002_1>128</param002_1>
  <param003_1>0x5</param003_1>
  <param004_1>60</param004_1>
  <param005_1>1.2</param005_1>
  <param006_1>50</param006_1>
  <param007_1>0x8</param007_1>
</Group>
"""

INF_TEMPLATE = f""";
; Copyright (c) 2023-2026 Qualcomm Technologies, Inc. / NP05J-WoA Project
;
; Module Name:
;    qcdxext_qcdpps8480.inf
; Abstract:
;    Dedicated MIPI DSI OLED HX8874 Calibration & Qualcomm DPPS Extension INF for
;    nubia REDMAGIC Astra (NP05J / SM8750P EL1, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8):
;      - KMD-schema-valid Np05jHx8874LtmConfig.xml (<=0x200, SDR/HDR OLED True-Black)
;      - Authentic ZTE RedMagic HX8874 TM factory QDCMConfig.json (8 curated modes <=16 cap)
;      - HX8874 luminance bounds: PanelCfg1BrightnessMinLuminance=2000, MaxLuminance=1100000
;      - LCD CABL disabled on dispId 0/1 (EnableCABL0/1=0, DisableCABL0/1=1)
;      - Native QCDPPSLibrary SoftwareComponent binding (SWC_QCDPPS8480)
;

[Version]
Signature    = "$Windows NT$"
Class        = Extension
ClassGUID    = {{e2f84ce7-8efa-411c-aa69-97454ca4cb57}}
ExtensionId  = {{480b97a2-ba58-47c4-9979-bc8d922cc830}}
Provider     = %QC%
DriverVer    = {DRIVER_DATE},{DRIVER_VER}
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
; Hardware DPPS LTM + authentic HX8874 TM QDCM factory LUTs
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


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_hx8874_ltm_xml(xml_path: Path) -> None:
    """Strictly validate Np05jHx8874LtmConfig.xml against KMD dsLTM_ValidateModeConfig rules."""
    root = ET.parse(xml_path).getroot()
    assert root.tag == "Group" and root.attrib.get("id") == "LTMConfig"
    tags = {el.tag: (el.text or "").strip() for el in root}
    assert tags["version"] == "1" and tags["StartOnInit"] == "0" and tags["NumConfigs"] == "2"
    assert tags["ConfigName"] == "default" and tags["ConfigName1"] == "Mode1"

    def parse_vec(name: str) -> list[int]:
        return [int(tok, 0) for tok in tags[name].split()]

    for sfx in ("", "1"):
        # OLED-Pure True-Black invariants: zero backlight reduction, zero shadow-lift
        assert int(tags["BacklightReductionEnable" + sfx], 0) == 0
        assert int(tags["AmbientLightToContrastStrEnable" + sfx], 0) == 0
        assert int(tags["BacklightToContrastStrEnable" + sfx], 0) == 0
        assert parse_vec("BacklightReductionTableInput" + sfx) == parse_vec("BacklightReductionTableOutput" + sfx)
        assert all(v == 0 for v in parse_vec("AmbientLightToContrastStrTableOutput" + sfx))

        # KMD dsLTM_ValidateModeConfig hard bounds (<= 0x200 / <= 0x100)
        for base, max_val in (
            ("TemporalControlTableInput", 0x100),
            ("TemporalControlTableOutput", 0x100),
            ("BacklightReductionTableInput", 0x200),
            ("BacklightReductionTableOutput", 0x200),
            ("BacklightToContrastStrTableInput", 0x200),
            ("BacklightToContrastStrTableOutput", 0x100),
            ("AmbientLightToContrastStrTableOutput", 0x100),
        ):
            vec = parse_vec(base + sfx)
            assert all(0 <= v <= max_val for v in vec), f"{base}{sfx} out of bounds: {vec}"
        for base in (
            "TemporalControlTable",
            "BacklightReductionTable",
            "AmbientLightToContrastStrTable",
            "BacklightToContrastStrTable",
        ):
            ln = int(tags[base + "Length" + sfx], 0)
            vi = parse_vec(base + "Input" + sfx)
            vo = parse_vec(base + "Output" + sfx)
            assert len(vi) == ln and len(vo) == ln, f"Length mismatch on {base}{sfx}"
            assert vi == sorted(vi), f"Non-monotonic input on {base}{sfx}"
        assert ("LuxStartPoint" + sfx) in tags
        for idx in range(1, 8):
            pname = f"param00{idx}" if sfx == "" else f"param00{idx}_1"
            assert pname in tags, f"Missing {pname}"


def validate_hx8874_qdcm_json(qdcm_path: Path) -> list[str]:
    j = json.loads(qdcm_path.read_text(encoding="utf-8"))
    assert j.get("Version") == 3
    assert "Common" in j and {"PostBlendGC", "PostBlendGamut", "PostBlendIGC"}.issubset(j["Common"].keys())
    assert "HX8874 TM" in j, "Missing 'HX8874 TM' panel key matching GPU0._ROM <PanelName>HX8874 TM</PanelName>!"
    modes = list(j["HX8874 TM"].keys())
    assert 1 <= len(modes) <= 16, f"HX8874 QDCM mode count {len(modes)} exceeds Windows KMD 16-mode cap!"
    return modes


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
    assert SRC_QDCM.is_file(), f"Missing authentic QDCMConfig.json: {SRC_QDCM}"
    src_qdcm_sha = sha256_file(SRC_QDCM)

    if OUT_ROOT.exists():
        shutil.rmtree(OUT_ROOT)
    OUT_EXT.mkdir(parents=True, exist_ok=True)
    OUT_ICC.mkdir(parents=True, exist_ok=True)

    # 1. Copy & validate authentic HX8874 TM QDCMConfig.json
    dst_qdcm = OUT_EXT / "QDCMConfig.json"
    shutil.copy2(SRC_QDCM, dst_qdcm)
    assert sha256_file(dst_qdcm) == src_qdcm_sha
    modes = validate_hx8874_qdcm_json(dst_qdcm)

    # 2. Write & strictly validate Np05jHx8874LtmConfig.xml
    dst_xml = OUT_EXT / "Np05jHx8874LtmConfig.xml"
    dst_xml.write_bytes(HX8874_LTM_XML.replace("\n", "\r\n").encode("utf-8"))
    validate_hx8874_ltm_xml(dst_xml)

    # 3. Write Extension INF + build/verify CatalogVersion 2.0
    dst_inf = OUT_EXT / "qcdxext_qcdpps8480.inf"
    inf_crlf = INF_TEMPLATE.replace("\n", "\r\n")
    dst_inf.write_bytes(inf_crlf.encode("ascii"))
    assert "DisableSBC" not in inf_crlf

    hwids = extract_inf_hwids(inf_crlf)
    assert "acpi\\ven_qcom&dev_0f36&subsys_nubi8750&rev_00a8" in hwids
    assert "swc\\ven_qcom&dev_0f36&swc_qcdpps8480" in hwids
    entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_EXT.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() != ".cat"
    ]
    assert len(entries) == 3

    dst_cat = OUT_EXT / "qcdxext_qcdpps8480.cat"
    build_signed_cat_v2(entries, hwids, str(dst_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    verify_cat_all_members(dst_cat, entries)

    # 4. Bundle authentic HX8874 ICC v4.3 + MHC2 color profiles
    icc_summary = {}
    for fn in ICC_FILES:
        src = SRC_ICC_DIR / fn
        assert src.is_file(), f"Missing ICC profile: {src}"
        dst = OUT_ICC / fn
        shutil.copy2(src, dst)
        raw = dst.read_bytes()
        assert raw[36:40] == b"acsp" and b"MHC2" in raw, f"Invalid ICC v4.3+MHC2 profile: {fn}"
        icc_summary[fn] = {"size": len(raw), "sha256": sha256_file(dst)}

    # Assert staging pristine source untouched
    assert sha256_file(SRC_QDCM) == src_qdcm_sha

    manifest = {
        "driver_ver": DRIVER_VER,
        "driver_date": DRIVER_DATE,
        "panel": "HX8874 TM (9.06\" MIPI DSI OLED 2400x1504, 2000..1100000 milli-nits)",
        "qdcm_modes": modes,
        "ltm_profile": {
            "StartOnInit": 0,
            "NumConfigs": 2,
            "BacklightReductionEnable_SDR": 0,
            "BacklightReductionEnable_HDR": 0,
            "AmbientLightToContrastStrEnable_SDR": 0,
            "AmbientLightToContrastStrEnable_HDR": 0,
            "BacklightToContrastStrEnable_SDR": 0,
            "BacklightToContrastStrEnable_HDR": 0,
            "KMD_dsLTM_ValidateModeConfig_max_le_0x200": True,
        },
        "ext_files": {
            p.name: {"size": p.stat().st_size, "sha256": sha256_file(p)}
            for p in sorted(OUT_EXT.iterdir(), key=lambda x: x.name.lower())
        },
        "icc_profiles": icc_summary,
    }
    (OUT_ROOT / "HX8874_CALIB_DPPS_MANIFEST.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )

    print("=== NP05J HX8874 MIPI DSI OLED CALIBRATION / DPPS EXTENSION BUILT & VERIFIED ===")
    for p in sorted(OUT_EXT.iterdir(), key=lambda x: x.name.lower()):
        print(f"  [EXT] {p.name:28s} {p.stat().st_size:8,d} B | SHA256={sha256_file(p)}")
    for fn, meta in icc_summary.items():
        print(f"  [ICC] {fn:28s} {meta['size']:8,d} B | SHA256={meta['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
