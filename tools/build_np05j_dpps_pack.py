#!/usr/bin/env python3
"""
build_np05j_dpps_pack.py — Builds the NP05J SM8750 Hardware Color Pipeline
(Qualcomm DPPS: qcdpps8480 + qcdxext_qcdpps8480 Extension INF) using:
  1. Authentic NP05J HX8874 OLED QDCM calibration JSON extracted from vendor.img
     (`/etc/display/qdcm_calib_data_HX8874_9p06_cmd_mode_panel_with_DSC.json`),
     pruned to <= 16 modes (8 curated modes: native, p3, srgb, HDR, dcip3_256/258,
     srgb256/258) to respect the Windows KMD 16-mode buffer limit.
  2. Windows QDI Schema `LTMConfig.xml` (`<Group id='LTMConfig'>`, `<StartOnInit>1</StartOnInit>`,
     `default` + `Mode1` HDR+LTM — OLED backlight reduction disabled so true OLED dimming works).
  3. Extension INF (`Class=Extension`, `AddComponent=QCDPPSLibrary`) binding both
     `LTMC` and `QDCMC` under `HKR, Miniport\\DISPLAY\\Config`, with Leaf-signed
     Microsoft CatalogVersion 2.0 `.cat` verified via `osslsigncode verify -catalog`.
"""

import json
import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, "/home/antigravity/np05j-woa/tools/qcdx8480_analyzer")
import build_cat_v2  # noqa: E402

ROOT = Path("/home/antigravity/np05j-woa")
SP171771 = ROOT / "extracted" / "hp_sc8480" / "unpacked" / "sp171771" / "src" / "Driver"
SRC_QDCM = (
    ROOT
    / "extracted"
    / "np05j_vendor_extract"
    / "display"
    / "qdcm_calib_data_HX8874_9p06_cmd_mode_panel_with_DSC.json"
)
SRC_DPPS = SP171771 / "qcdpps8480"
SRC_EXT = SP171771 / "qcdxext_qcdpps8480"

OUT_ROOT = ROOT / "out" / "gpu_adreno830_build"
OUT_DPPS = OUT_ROOT / "qcdpps8480"
OUT_EXT = OUT_ROOT / "qcdxext_qcdpps8480"

# Keep <= 16 curated NP05J HX8874 OLED modes (Windows KMD caps QDCM modes at 16!)
KEEP_MODES = [
    "native",
    "p3",
    "srgb",
    "HDR",
    "dcip3_256",
    "dcip3_258",
    "srgb256",
    "srgb258",
]

NP05J_LTM_XML = """<?xml version='1.0' encoding='utf-8'?>

<Group id='LTMConfig'>
\t<version>1</version>
\t<StartOnInit>1</StartOnInit>
\t<NumConfigs>2</NumConfigs>

\t\t<ConfigName>default</ConfigName>
\t\t<BrightnessStrength>0x100</BrightnessStrength>
\t\t<TemporalFilterSpeedStepSizeOne>0x8</TemporalFilterSpeedStepSizeOne>
\t\t<TemporalControlTableInput>0x0 0x1E 0x32 0x80 0xA0 0x100</TemporalControlTableInput>
\t\t<TemporalControlTableOutput>0x1 0x2 0x4 0x4 0x4 0x4</TemporalControlTableOutput>
\t\t<TemporalControlTableLength>0x6</TemporalControlTableLength>

\t\t<!-- OLED: disable LCD backlight reduction to preserve true 0-nit blacks -->
\t\t<BacklightReductionTableInput>0x0 0x80 0xC0 0xE0 0xFF</BacklightReductionTableInput>
\t\t<BacklightReductionTableOutput>0x0 0x80 0xC0 0xE0 0xFF</BacklightReductionTableOutput>
\t\t<BacklightReductionTableLength>0x5</BacklightReductionTableLength>
\t\t<BacklightReductionEnable>0x0</BacklightReductionEnable>

\t\t<AmbientLightToContrastStrTableInput>0x0 0x64 0x3E8 0x2710 0x7530</AmbientLightToContrastStrTableInput>
\t\t<AmbientLightToContrastStrTableOutput>0x0 0x20 0x080 0x0100 0x100</AmbientLightToContrastStrTableOutput>
\t\t<AmbientLightToContrastStrTableLength>0x5</AmbientLightToContrastStrTableLength>
\t\t<AmbientLightToContrastStrEnable>0x1</AmbientLightToContrastStrEnable>

\t\t<BacklightToContrastStrTableInput>0x0 0x40 0x80 0xC0 0xFF</BacklightToContrastStrTableInput>
\t\t<BacklightToContrastStrTableOutput>0x100 0x100 0x100 0x100 0x100</BacklightToContrastStrTableOutput>
\t\t<BacklightToContrastStrTableLength>0x5</BacklightToContrastStrTableLength>
\t\t<BacklightToContrastStrEnable>0x1</BacklightToContrastStrEnable>

\t\t<LuxStartPoint>0x0</LuxStartPoint>
\t\t<param001>256</param001>
\t\t<param002>128</param002>
\t\t<param003>0x5</param003>
\t\t<param004>60</param004>
\t\t<param005>1.2</param005>
\t\t<param006>50</param006>
\t\t<param007>0x8</param007>

\t\t<!-- HDR10 + LTM Mode (HX8874 OLED 1050 nits peak) -->
\t\t<ConfigName1>Mode1</ConfigName1>
\t\t<BrightnessStrength1>0x100</BrightnessStrength1>
\t\t<TemporalFilterSpeedStepSizeOne1>0x8</TemporalFilterSpeedStepSizeOne1>
\t\t<TemporalControlTableInput1>0x0 0x1E 0x32 0x80 0xA0 0x100</TemporalControlTableInput1>
\t\t<TemporalControlTableOutput1>0x1 0x2 0x4 0x4 0x4 0x4</TemporalControlTableOutput1>
\t\t<TemporalControlTableLength1>0x6</TemporalControlTableLength1>

\t\t<BacklightReductionTableInput1>0x0 0x80 0xC0 0xE0 0xFF</BacklightReductionTableInput1>
\t\t<BacklightReductionTableOutput1>0x0 0x80 0xC0 0xE0 0xFF</BacklightReductionTableOutput1>
\t\t<BacklightReductionTableLength1>0x5</BacklightReductionTableLength1>
\t\t<BacklightReductionEnable1>0x0</BacklightReductionEnable1>

\t\t<AmbientLightToContrastStrTableInput1>0x0 0x64 0x3E8 0x2710 0x7530</AmbientLightToContrastStrTableInput1>
\t\t<AmbientLightToContrastStrTableOutput1>0x0 0x0 0x0 0x40 0x80</AmbientLightToContrastStrTableOutput1>
\t\t<AmbientLightToContrastStrTableLength1>0x5</AmbientLightToContrastStrTableLength1>
\t\t<AmbientLightToContrastStrEnable1>0x1</AmbientLightToContrastStrEnable1>

\t\t<BacklightToContrastStrTableInput1>0x0 0x40 0x80 0xC0 0xFF</BacklightToContrastStrTableInput1>
\t\t<BacklightToContrastStrTableOutput1>0x100 0x100 0x100 0x100 0x100</BacklightToContrastStrTableOutput1>
\t\t<BacklightToContrastStrTableLength1>0x5</BacklightToContrastStrTableLength1>
\t\t<BacklightToContrastStrEnable1>0x1</BacklightToContrastStrEnable1>

\t\t<LuxStartPoint1>0x0</LuxStartPoint1>
\t\t<param001_1>256</param001_1>
\t\t<param002_1>128</param002_1>
\t\t<param003_1>0x5</param003_1>
\t\t<param004_1>60</param004_1>
\t\t<param005_1>1.2</param005_1>
\t\t<param006_1>50</param006_1>
\t\t<param007_1>0x8</param007_1>

</Group>
"""

NP05J_EXT_INF = """;   Copyright (c) 2023-2026 Qualcomm Technologies, Inc. / NP05J-WoA
;   Qualcomm Windows WDDM Display Color Pipeline Extension INF (NP05J HX8874 OLED)

[Version]
Signature       = "$Windows NT$"
Class           = Extension
ClassGUID       = {e2f84ce7-8efa-411c-aa69-97454ca4cb57}
ExtensionId     = {480b97a2-ba58-47c4-9979-bc8d922cc830}
Provider        = %QC%
DriverVer       = 01/27/2026,00685.13804.00040.00001
CatalogFile     = qcdxext_qcdpps8480.cat
PnpLockDown     = 1

[DestinationDirs]
QCDX.Files.NTarm_13 = 13

[SourceDisksNames]
1 = %DiskId1%

[SourceDisksFiles]
LTMConfig.xml   = 1,,
QDCMConfig.json = 1,,

[Manufacturer]
%QC% = QC, NTARM64.10.0...16299

[QC.NTARM64.10.0...16299]
%QC_Device%     = QCDPPS_Inst_Ext_Base, ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_CRD08480&REV_00A8
%QC_Device%     = QCDPPS_Inst_Ext_Base, ACPI\\VEN_QCOM&DEV_0F36
%QC_Device_Pa%  = QCDPPS_Inst_Ext_Pa_Base, ACPI\\VEN_QCOM&DEV_0FF5

[QCDPPS_Inst_Ext_Base.NT]
CopyFiles = QCDX.Files.NTarm_13
AddReg    = QCDPPS_ColorConfig

[QCDPPS_Inst_Ext_Pa_Base.NT]
CopyFiles = QCDX.Files.NTarm_13
AddReg    = QCDPPS_ColorConfig

[QCDPPS_Inst_Ext_Base.NT.Components]
AddComponent = QCDPPSLibrary,,QCDPPSlib_Inst

[QCDPPS_Inst_Ext_Pa_Base.NT.Components]
AddComponent = QCDPPSLibrary,,QCDPPSlib_Inst_pa

[QCDPPS_ColorConfig]
HKR, Miniport\\DISPLAY\\Config, LTMC,  %REG_SZ%, %13%\\LTMConfig.xml
HKR, Miniport\\DISPLAY\\Config, QDCMC, %REG_SZ%, %13%\\QDCMConfig.json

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

QC            = "Qualcomm Incorporated"
DiskId1       = "Qualcomm DPPS Display Color Pipeline (NP05J HX8874 OLED)"
QC_Device     = "Qualcomm(R) Display Color Pipeline (NP05J HX8874 QDCM/LTM)"
QC_Device_Pa  = "Qualcomm(R) Display Services"
"""


def main() -> None:
    print("=== Building NP05J DPPS (QDCM <=16 Modes + QDI LTM + Signed Cat v2) ===")
    # 1. Stage untouched WHQL qcdpps8480 service component
    if OUT_DPPS.exists():
        shutil.rmtree(OUT_DPPS)
    shutil.copytree(SRC_DPPS, OUT_DPPS)
    print(f"  [OK] Staged WHQL qcdpps8480 ({(OUT_DPPS / 'ARM64' / 'qcdpps.exe').stat().st_size} B)")

    # 2. Build NP05J qcdxext_qcdpps8480 extension package
    if OUT_EXT.exists():
        shutil.rmtree(OUT_EXT)
    OUT_EXT.mkdir(parents=True, exist_ok=True)

    # Prune authentic NP05J HX8874 QDCM JSON to <= 16 modes
    raw_qdcm = json.loads(SRC_QDCM.read_text(encoding="utf-8"))
    panel_key = "HX8874_9p06_cmd_mode_panel_with_DSC"
    assert panel_key in raw_qdcm, f"Missing panel key {panel_key}"
    orig_modes = raw_qdcm[panel_key]
    pruned_modes = {}
    for m in KEEP_MODES:
        assert m in orig_modes, f"Missing mode {m} in NP05J HX8874 QDCM JSON"
        pruned_modes[m] = orig_modes[m]
    assert len(pruned_modes) <= 16, f"Mode count {len(pruned_modes)} exceeds Windows KMD 16-mode cap!"

    out_qdcm = {
        "COPYRIGHT": raw_qdcm.get("COPYRIGHT", ""),
        "Version": raw_qdcm.get("Version", 3),
        "Common": raw_qdcm["Common"],
        panel_key: pruned_modes,
    }
    qdcm_out_path = OUT_EXT / "QDCMConfig.json"
    qdcm_out_path.write_text(json.dumps(out_qdcm, separators=(",", ":")), encoding="utf-8")
    print(
        f"  [OK] Pruned NP05J HX8874 QDCMConfig.json: {len(orig_modes)} -> {len(pruned_modes)} modes "
        f"(<=16 cap) ({qdcm_out_path.stat().st_size:,} B)"
    )

    # Write Windows QDI Schema LTMConfig.xml
    ltm_out_path = OUT_EXT / "LTMConfig.xml"
    ltm_out_path.write_text(NP05J_LTM_XML.replace("\n", "\r\n"), encoding="utf-8")
    print(f"  [OK] Generated Windows QDI LTMConfig.xml ({ltm_out_path.stat().st_size:,} B)")

    # Write UTF-16LE Extension INF
    inf_out_path = OUT_EXT / "qcdxext_qcdpps8480.inf"
    inf_out_path.write_bytes(NP05J_EXT_INF.replace("\n", "\r\n").encode("utf-16"))
    print(f"  [OK] Generated qcdxext_qcdpps8480.inf (binds LTMC + QDCMC)")

    # Generate & verify signed Microsoft CatalogVersion 2.0 .cat
    cat_out_path = OUT_EXT / "qcdxext_qcdpps8480.cat"
    cert_dir = ROOT / "out" / "testsign_certs"
    cat_entries = [
        ("qcdxext_qcdpps8480.inf", str(inf_out_path), False),
        ("LTMConfig.xml", str(ltm_out_path), False),
        ("QDCMConfig.json", str(qdcm_out_path), False),
    ]
    build_cat_v2.build_signed_cat_v2(
        cat_entries,
        [
            "acpi\\ven_qcom&dev_0f36&subsys_crd08480&rev_00a8",
            "acpi\\ven_qcom&dev_0f36",
            "acpi\\ven_qcom&dev_0ff5",
        ],
        str(cat_out_path),
        str(cert_dir / "np05j_leaf.crt"),
        str(cert_dir / "np05j_leaf.key"),
        str(cert_dir / "np05j_testsign.crt"),
    )
    print(f"  [PASS] qcdxext_qcdpps8480.cat v2 ({cat_out_path.stat().st_size} B) signed & verified!")


if __name__ == "__main__":
    main()
