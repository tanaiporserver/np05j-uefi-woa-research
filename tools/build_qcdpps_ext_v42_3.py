#!/usr/bin/env python3
"""
build_qcdpps_ext_v42_3.py — Rebuild & sign NP05J qcdxext_qcdpps8480 (v685.13804.42.3)
with authentic HX8874 TM QDCMConfig.json (8 curated modes: HDR/native/p3/srgb/dcip3_256/270)
and OLED-calibrated LTMConfig.xml enabling BOTH:
  - Ambient-light-driven Local Tone Mapping (AmbientLightToContrastStrEnable=1)
  - Gentle OLED Content-Adaptive Brightness Control (BacklightReductionEnable=1, zero black crush)
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
STAGE5_EXT = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full" / "qcdxext_qcdpps8480"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2  # noqa: E402

LTM_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!--
 * RedMagic Astra (NP05J) HX8874 OLED LTM & Content-Adaptive Brightness Config (QDI Schema)
 * Enables real-time ALS -> LTM Contrast + gentle OLED Content-Adaptive Backlight Reduction
-->
<Group id="LTMConfig">
    <version>1</version>
    <StartOnInit>TRUE</StartOnInit>
    <NumConfigs>2</NumConfigs>
    <DefaultLux>300</DefaultLux>
    <ConfigName>RedMagic_HX8874_SDR</ConfigName>
    <BrightnessStrength>128</BrightnessStrength>
    <TemporalFilterSpeedStepSizeOne>8</TemporalFilterSpeedStepSizeOne>
    <BacklightReductionTableInput>0 1024 2048 3072 3584 4095</BacklightReductionTableInput>
    <BacklightReductionTableOutput>0 1024 1945 2840 3320 3920</BacklightReductionTableOutput>
    <BacklightReductionTableLength>6</BacklightReductionTableLength>
    <BacklightReductionEnable>1</BacklightReductionEnable>
    <AmbientLightToContrastStrTableInput>0 100 1000 10000 25000</AmbientLightToContrastStrTableInput>
    <AmbientLightToContrastStrTableOutput>0 32 128 200 256</AmbientLightToContrastStrTableOutput>
    <AmbientLightToContrastStrTableLength>5</AmbientLightToContrastStrTableLength>
    <AmbientLightToContrastStrEnable>1</AmbientLightToContrastStrEnable>
    <BacklightToContrastStrTableInput>0 1024 2048 3072 4095</BacklightToContrastStrTableInput>
    <BacklightToContrastStrTableOutput>255 255 255 255 255</BacklightToContrastStrTableOutput>
    <BacklightToContrastStrTableLength>5</BacklightToContrastStrTableLength>
    <BacklightToContrastStrEnable>1</BacklightToContrastStrEnable>
    <ConfigName1>RedMagic_HX8874_HDR</ConfigName1>
    <BrightnessStrength1>96</BrightnessStrength1>
    <TemporalFilterSpeedStepSizeOne1>8</TemporalFilterSpeedStepSizeOne1>
    <BacklightReductionTableInput1>0 1024 2048 3072 3584 4095</BacklightReductionTableInput1>
    <BacklightReductionTableOutput1>0 1024 2048 3072 3584 4095</BacklightReductionTableOutput1>
    <BacklightReductionTableLength1>6</BacklightReductionTableLength1>
    <BacklightReductionEnable1>0</BacklightReductionEnable1>
    <AmbientLightToContrastStrTableInput1>0 100 1000 10000 25000</AmbientLightToContrastStrTableInput1>
    <AmbientLightToContrastStrTableOutput1>0 0 32 112 192</AmbientLightToContrastStrTableOutput1>
    <AmbientLightToContrastStrTableLength1>5</AmbientLightToContrastStrTableLength1>
    <AmbientLightToContrastStrEnable1>1</AmbientLightToContrastStrEnable1>
    <BacklightToContrastStrTableInput1>0 1024 2048 3072 4095</BacklightToContrastStrTableInput1>
    <BacklightToContrastStrTableOutput1>255 255 255 255 255</BacklightToContrastStrTableOutput1>
    <BacklightToContrastStrTableLength1>5</BacklightToContrastStrTableLength1>
    <BacklightToContrastStrEnable1>0</BacklightToContrastStrEnable1>
</Group>
"""

EXT_INF = """;
; Copyright (c) 2023-2026 Qualcomm Technologies, Inc. / NP05J RedMagic Tuning
;
; Module Name:
;    qcdxext_qcdpps8480.inf
; Abstract:
;    Inf Extension file for Qualcomm DPPS + ZTE RedMagic HX8874 LTM/CABC & QDCM Calibration.
;
[Version]
Signature    = "$Windows NT$"
Class        = Extension
ClassGUID    = {e2f84ce7-8efa-411c-aa69-97454ca4cb57}
ExtensionId  = {480b97a2-ba58-47c4-9979-bc8d922cc830}
Provider     = %QC%
DriverVer    = 12/17/2026,00685.13804.00042.00003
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
HKR, Miniport\\BACKLIGHT, EnableCABL0,  %REG_DWORD%, 1
HKR, Miniport\\BACKLIGHT, DisableCABL0, %REG_DWORD%, 0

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
DiskId1      = "Qualcomm DPPS & RedMagic HX8874 Calibration Service"
QC_Device    = "Qualcomm(R) Display Services"
QC_Device_Pa = "Qualcomm(R) Display Services"
"""


def main() -> None:
    ltm_p = STAGE5_EXT / "LTMConfig.xml"
    qdcm_p = STAGE5_EXT / "QDCMConfig.json"
    inf_p = STAGE5_EXT / "qcdxext_qcdpps8480.inf"
    cat_p = STAGE5_EXT / "qcdxext_qcdpps8480.cat"

    assert qdcm_p.exists(), f"Missing {qdcm_p}"
    j = json.loads(qdcm_p.read_text(encoding="utf-8"))
    assert "HX8874 TM" in j and len(j["HX8874 TM"]) <= 16, "Unexpected QDCMConfig.json schema"

    ltm_p.write_text(LTM_XML.replace("\n", "\r\n"), encoding="utf-8")
    inf_p.write_bytes(EXT_INF.replace("\n", "\r\n").encode("utf-16"))

    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    if cat_p.exists():
        cat_p.unlink()
    build_signed_cat_v2(
        [
            ("qcdxext_qcdpps8480.inf", str(inf_p), False),
            ("LTMConfig.xml", str(ltm_p), False),
            ("QDCMConfig.json", str(qdcm_p), False),
        ],
        [
            "acpi\\ven_qcom&dev_0f36&subsys_nubi8750&rev_00a8",
            "acpi\\ven_qcom&dev_0f36&subsys_nubi8750",
            "acpi\\ven_qcom&dev_0f36&subsys_crd08480&rev_00a8",
            "acpi\\ven_qcom&dev_0f36",
            "acpi\\ven_qcom&dev_0e15",
            "acpi\\ven_qcom&dev_0ff5",
        ],
        str(cat_p),
        str(leaf_crt),
        str(leaf_key),
        str(CA_CRT),
    )

    res = subprocess.run(
        ["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)],
        capture_output=True, text=True,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    print(f"  [PASS] qcdxext_qcdpps8480 v685.13804.42.3 built & verified! (QDCM modes={list(j['HX8874 TM'].keys())})")


if __name__ == "__main__":
    main()
