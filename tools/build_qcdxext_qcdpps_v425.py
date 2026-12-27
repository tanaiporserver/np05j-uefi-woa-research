#!/usr/bin/env python3
"""
build_qcdxext_qcdpps_v425.py — Fail-Closed Builder & CatalogVersion 2.0 Signer for
NP05J SM8750P qcdxext_qcdpps8480 v00685.13804.00042.00005 (`out/qcdxext_qcdpps_v425/`):

  - Copies authentic QDCMConfig.json unchanged from
    out/np05j_driver_staging/Stage5_GpuAdreno830Full/qcdxext_qcdpps8480/QDCMConfig.json
  - Writes schema-valid LTMConfig.xml matching KMD dsLTM_ValidateModeConfig (0x16CB60,
    max <= 0x200) and qcdpps.exe (ConfigName=default SDR, ConfigName1=Mode1 HDR,
    BacklightReductionEnable=0x1 in SDR / 0x0 in HDR, AmbientLightToContrastStrEnable=0x0
    for OLED True-Black safety, TemporalControlTable*, LuxStartPoint, param001..param007)
  - Writes qcdxext_qcdpps8480.inf (DriverVer = 12/22/2026,00685.13804.00042.00005,
    EnableCABL0/1=0, DisableCABL0/1=1, LTMC/QDCMC, no DisableSBC1)
  - Generates & PKCS#7-signs CatalogVersion 2.0 qcdxext_qcdpps8480.cat and verifies
    with osslsigncode verify + flat SHA-256/SHA-1 membership for all 3 files.

NEVER modifies out/np05j_driver_staging/.
"""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
SRC_DIR = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full" / "qcdxext_qcdpps8480"
OUT_DIR = ROOT / "out" / "qcdxext_qcdpps_v425"
CERT_DIR = ROOT / "out" / "testsign_certs"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))

from build_cat_v2 import build_signed_cat_v2, flat_sha1, flat_sha256  # noqa: E402
from patch_np05j_v2_fixes import extract_inf_hwids  # noqa: E402

LTM_CONFIG_XML = """\
<?xml version='1.0' encoding='utf-8'?>
<Group id='LTMConfig'>
  <version>1</version>
  <StartOnInit>0</StartOnInit>
  <NumConfigs>2</NumConfigs>

  <!-- SDR Content-Adaptive Brightness (Windows Desktop/Dynamic/Dimmed -> modeType=2) -->
  <ConfigName>default</ConfigName>
  <BrightnessStrength>0x100</BrightnessStrength>
  <TemporalFilterSpeedStepSizeOne>0x8</TemporalFilterSpeedStepSizeOne>
  <TemporalControlTableInput>0x0 0x1E 0x32 0x80 0xA0 0x100</TemporalControlTableInput>
  <TemporalControlTableOutput>0x1 0x2 0x4 0x4 0x4 0x4</TemporalControlTableOutput>
  <TemporalControlTableLength>0x6</TemporalControlTableLength>

  <!-- 0x0..0xFF scale (KMD validator rejects >0x200!). ~15% max reduction on bright scenes -->
  <BacklightReductionTableInput>0x0 0x80 0xC0 0xE0 0xFF</BacklightReductionTableInput>
  <BacklightReductionTableOutput>0x0 0x6D 0xA3 0xBE 0xD9</BacklightReductionTableOutput>
  <BacklightReductionTableLength>0x5</BacklightReductionTableLength>
  <BacklightReductionEnable>0x1</BacklightReductionEnable>

  <!-- OLED True-Black Guard: 0 contrast lift keeps RGB 0..16 pitch black while bl_scale still adapts -->
  <AmbientLightToContrastStrTableInput>0x0 0x64 0x3E8 0x2710 0x7530</AmbientLightToContrastStrTableInput>
  <AmbientLightToContrastStrTableOutput>0x0 0x0 0x0 0x0 0x0</AmbientLightToContrastStrTableOutput>
  <AmbientLightToContrastStrTableLength>0x5</AmbientLightToContrastStrTableLength>
  <AmbientLightToContrastStrEnable>0x0</AmbientLightToContrastStrEnable>

  <BacklightToContrastStrTableInput>0x0 0x40 0x80 0xC0 0xFF</BacklightToContrastStrTableInput>
  <BacklightToContrastStrTableOutput>0x100 0x100 0x100 0x100 0x100</BacklightToContrastStrTableOutput>
  <BacklightToContrastStrTableLength>0x5</BacklightToContrastStrTableLength>
  <BacklightToContrastStrEnable>0x1</BacklightToContrastStrEnable>

  <LuxStartPoint>0x0</LuxStartPoint>
  <param001>256</param001>
  <param002>128</param002>
  <param003>0x5</param003>
  <param004>60</param004>
  <param005>1.2</param005>
  <param006>50</param006>
  <param007>0x8</param007>

  <!-- HDR Mode (Windows HDR + LTM -> modeType=3): BacklightReduction OFF for accurate PQ EOTF -->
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
  <BacklightToContrastStrEnable1>0x1</BacklightToContrastStrEnable1>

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

INF_TEMPLATE = """\
;
; Copyright (c) 2023-2026 Qualcomm Technologies, Inc. / NP05J RedMagic OLED Tuning
;
; Module Name:
;    qcdxext_qcdpps8480.inf
; Abstract:
;    Inf Extension file for Qualcomm DPPS + ZTE RedMagic HX8874 OLED True-Black Hardware LTM
;    (v42.5: SDR default BacklightReduction=1 + OLED True-Black guard, HDR Mode1 isolated,
;     CABL disabled on dispId 0/1, authentic QDCMConfig.json).
;

[Version]
Signature    = "$Windows NT$"
Class        = Extension
ClassGUID    = {e2f84ce7-8efa-411c-aa69-97454ca4cb57}
ExtensionId  = {480b97a2-ba58-47c4-9979-bc8d922cc830}
Provider     = %QC%
DriverVer    = 12/22/2026,00685.13804.00042.00005
CatalogFile  = qcdxext_qcdpps8480.cat
PnpLockDown  = 1

[DestinationDirs]
QCDX.Files.NTarm_13 = 13

[SourceDisksNames]
1 = %DiskId1%

[SourceDisksFiles]
LTMConfig.xml = 1,,
QDCMConfig.json = 1,,

[Manufacturer]
%QC%         = QC, NTARM64.10.0...16299

[QC.NTARM64.10.0...16299]
%QC_Device%    = QCDPPS_Inst_Ext_Base, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8
%QC_Device%    = QCDPPS_Inst_Ext_Base, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750
%QC_Device%    = QCDPPS_Inst_Ext_Base, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_CRD08480&REV_00A8
%QC_Device%    = QCDPPS_Inst_Ext_Base, ACPI\\VEN_QCOM&DEV_0F36
%QC_Device%    = QCDPPS_Inst_Ext_Base, ACPI\\VEN_QCOM&DEV_0E15
%QC_Device_Pa% = QCDPPS_Inst_Ext_Pa_Base, ACPI\\VEN_QCOM&DEV_0FF5

[QCDPPS_Inst_Ext_Base.NT]
CopyFiles     = QCDX.Files.NTarm_13
AddReg        = QCDPPS_LTMConfig

[QCDPPS_Inst_Ext_Pa_Base.NT]
CopyFiles     = QCDX.Files.NTarm_13
AddReg        = QCDPPS_LTMConfig

[QCDPPS_Inst_Ext_Base.NT.Components]
AddComponent = QCDPPSLibrary,, QCDPPSlib_Inst

[QCDPPS_Inst_Ext_Pa_Base.NT.Components]
AddComponent = QCDPPSLibrary,, QCDPPSlib_Inst_pa

[QCDPPS_LTMConfig]
HKR, Miniport\\DISPLAY\\Config, LTMC,  %REG_SZ%, %13%\\LTMConfig.xml
HKR, Miniport\\DISPLAY\\Config, QDCMC, %REG_SZ%, %13%\\QDCMConfig.json
HKR, Miniport\\BACKLIGHT, EnableCABL0,  %REG_DWORD%, 0
HKR, Miniport\\BACKLIGHT, DisableCABL0, %REG_DWORD%, 1
HKR, Miniport\\BACKLIGHT, EnableCABL1,  %REG_DWORD%, 0
HKR, Miniport\\BACKLIGHT, DisableCABL1, %REG_DWORD%, 1

[QCDPPSlib_Inst]
ComponentIDs = SWC\\VEN_QCOM&DEV_0F36&SWC_QCDPPS8480

[QCDPPSlib_Inst_pa]
ComponentIDs = SWC\\VEN_QCOM&DEV_0FF5&SWC_QCDPPS8480

[QCDX.Files.NTarm_13]
LTMConfig.xml
QDCMConfig.json

[Strings]
REG_SZ        = 0x00000000
REG_MULTI_SZ  = 0x00010000
REG_EXPAND_SZ = 0x00020000
REG_DWORD     = 0x00010001
REG_BINARY    = 0x00000001

QC           = "Qualcomm Incorporated"
DiskId1      = "Qualcomm DPPS & RedMagic HX8874 OLED Hardware LTM Calibration"
QC_Device    = "Qualcomm(R) Display Services"
QC_Device_Pa = "Qualcomm(R) Display Services"
"""


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_ltm_xml(xml_path: Path) -> None:
    """Strictly validate LTMConfig.xml against qcdpps.exe and KMD dsLTM_ValidateModeConfig rules."""
    root = ET.parse(xml_path).getroot()
    assert root.tag == "Group" and root.attrib.get("id") == "LTMConfig"
    tags = {el.tag: (el.text or "").strip() for el in root}
    assert tags["version"] == "1" and tags["StartOnInit"] == "0" and tags["NumConfigs"] == "2"
    assert tags["ConfigName"] == "default" and tags["ConfigName1"] == "Mode1"
    assert int(tags["BacklightReductionEnable"], 0) == 1
    assert int(tags["BacklightReductionEnable1"], 0) == 0
    assert int(tags["AmbientLightToContrastStrEnable"], 0) == 0
    assert int(tags["AmbientLightToContrastStrEnable1"], 0) == 0

    def parse_vec(name: str) -> list[int]:
        return [int(tok, 0) for tok in tags[name].split()]

    for sfx in ("", "1"):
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
            assert all(0 <= v <= max_val for v in vec), f"{base}{sfx} out of bounds (>0x{max_val:x}): {vec}"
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
            assert vi == sorted(vi), f"Non-monotonic input table {base}{sfx}"
        assert ("LuxStartPoint" + sfx) in tags
        for idx in range(1, 8):
            pname = f"param00{idx}" if sfx == "" else f"param00{idx}_1"
            assert pname in tags, f"Missing {pname}"


def main() -> int:
    src_qdcm = SRC_DIR / "QDCMConfig.json"
    assert src_qdcm.is_file(), f"Missing source QDCMConfig.json: {src_qdcm}"
    src_qdcm_sha = sha256_file(src_qdcm)

    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    dst_qdcm = OUT_DIR / "QDCMConfig.json"
    shutil.copy2(src_qdcm, dst_qdcm)
    assert sha256_file(dst_qdcm) == src_qdcm_sha

    dst_xml = OUT_DIR / "LTMConfig.xml"
    dst_xml.write_bytes(LTM_CONFIG_XML.replace("\n", "\r\n").encode("utf-8"))
    validate_ltm_xml(dst_xml)

    dst_inf = OUT_DIR / "qcdxext_qcdpps8480.inf"
    inf_crlf = INF_TEMPLATE.replace("\n", "\r\n")
    dst_inf.write_bytes(inf_crlf.encode("ascii"))
    assert "DisableSBC" not in inf_crlf

    hwids = extract_inf_hwids(inf_crlf)
    assert len(hwids) == 8, f"Expected 8 HWIDs (6 ACPI + 2 SWC), got {len(hwids)}: {hwids}"
    entries = [
        (f.name, str(f), False)
        for f in sorted(OUT_DIR.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() != ".cat"
    ]
    assert len(entries) == 3

    dst_cat = OUT_DIR / "qcdxext_qcdpps8480.cat"
    build_signed_cat_v2(entries, hwids, str(dst_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    res = subprocess.run(
        ["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(dst_cat)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Succeeded" in res.stdout

    cat_bytes = dst_cat.read_bytes()
    for fname, fpath, _ in entries:
        assert flat_sha256(fpath) in cat_bytes, f"Missing SHA-256 for {fname}"
        assert flat_sha1(fpath) in cat_bytes, f"Missing SHA-1 for {fname}"
        assert (fname.lower() + "\x00").encode("utf-16le") in cat_bytes, f"Missing File attr for {fname}"

    # Verify staging source untouched
    assert sha256_file(src_qdcm) == src_qdcm_sha

    print("=== qcdxext_qcdpps_v425 (00685.13804.00042.00005) BUILT & VERIFIED ===")
    for p in sorted(OUT_DIR.iterdir(), key=lambda x: x.name.lower()):
        print(f"  {p.name:26s} {p.stat().st_size:8,d} B | SHA256={sha256_file(p)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
