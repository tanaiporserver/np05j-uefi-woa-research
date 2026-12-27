#!/usr/bin/env python3
"""
build_qcdpps_ext_v42_4.py — Rebuild & sign NP05J qcdxext_qcdpps8480 (v685.13804.42.4)
for OLED brightness stability and true 0-nit black contrast on HX8874 9.06" Dual-DSI OLED:
  - Disables LCD CABL completely (EnableCABL0=0, DisableCABL0=1, EnableCABL1=0, DisableCABL1=1)
    so CABL never pumps DBV (DCS 0x51) or lifts near-black pixels with LCD gamma compensation.
  - Disables OLED-hostile LTM shadow lifting & backlight reduction in LTMConfig.xml
    (StartOnInit=FALSE, BacklightReductionEnable=0, AmbientLightToContrastStrEnable=0,
    BacklightToContrastStrEnable=0, identity LUTs).
  - Keeps authentic HX8874 TM QDCMConfig.json intact.
  - Rebuilds & verifies CatalogVersion 2.0 qcdxext_qcdpps8480.cat.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
STAGE5_EXT = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full" / "qcdxext_qcdpps8480"
GPU_BUILD_EXT = ROOT / "out" / "gpu_adreno830_build" / "qcdxext_qcdpps8480"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2  # noqa: E402

LTM_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!--
 * RedMagic Astra (NP05J) HX8874 OLED True-Black LTM Config (v42.4 — QDI Schema)
 * OLED-safe: disables LTM shadow-lift & content-adaptive backlight reduction so
 * OLED brightness stays rock-solid and RGB 0..16 stays true 0-nit pitch black.
-->
<Group id="LTMConfig">
    <version>1</version>
    <StartOnInit>FALSE</StartOnInit>
    <NumConfigs>2</NumConfigs>
    <DefaultLux>300</DefaultLux>
    <ConfigName>RedMagic_HX8874_SDR</ConfigName>
    <BrightnessStrength>0</BrightnessStrength>
    <TemporalFilterSpeedStepSizeOne>1</TemporalFilterSpeedStepSizeOne>
    <BacklightReductionTableInput>0 1024 2048 3072 3584 4095</BacklightReductionTableInput>
    <BacklightReductionTableOutput>0 1024 2048 3072 3584 4095</BacklightReductionTableOutput>
    <BacklightReductionTableLength>6</BacklightReductionTableLength>
    <BacklightReductionEnable>0</BacklightReductionEnable>
    <AmbientLightToContrastStrTableInput>0 100 1000 10000 25000</AmbientLightToContrastStrTableInput>
    <AmbientLightToContrastStrTableOutput>0 0 0 0 0</AmbientLightToContrastStrTableOutput>
    <AmbientLightToContrastStrTableLength>5</AmbientLightToContrastStrTableLength>
    <AmbientLightToContrastStrEnable>0</AmbientLightToContrastStrEnable>
    <BacklightToContrastStrTableInput>0 1024 2048 3072 4095</BacklightToContrastStrTableInput>
    <BacklightToContrastStrTableOutput>0 0 0 0 0</BacklightToContrastStrTableOutput>
    <BacklightToContrastStrTableLength>5</BacklightToContrastStrTableLength>
    <BacklightToContrastStrEnable>0</BacklightToContrastStrEnable>
    <ConfigName1>RedMagic_HX8874_HDR</ConfigName1>
    <BrightnessStrength1>0</BrightnessStrength1>
    <TemporalFilterSpeedStepSizeOne1>1</TemporalFilterSpeedStepSizeOne1>
    <BacklightReductionTableInput1>0 1024 2048 3072 3584 4095</BacklightReductionTableInput1>
    <BacklightReductionTableOutput1>0 1024 2048 3072 3584 4095</BacklightReductionTableOutput1>
    <BacklightReductionTableLength1>6</BacklightReductionTableLength1>
    <BacklightReductionEnable1>0</BacklightReductionEnable1>
    <AmbientLightToContrastStrTableInput1>0 100 1000 10000 25000</AmbientLightToContrastStrTableInput1>
    <AmbientLightToContrastStrTableOutput1>0 0 0 0 0</AmbientLightToContrastStrTableOutput1>
    <AmbientLightToContrastStrTableLength1>5</AmbientLightToContrastStrTableLength1>
    <AmbientLightToContrastStrEnable1>0</AmbientLightToContrastStrEnable1>
    <BacklightToContrastStrTableInput1>0 1024 2048 3072 4095</BacklightToContrastStrTableInput1>
    <BacklightToContrastStrTableOutput1>0 0 0 0 0</BacklightToContrastStrTableOutput1>
    <BacklightToContrastStrTableLength1>5</BacklightToContrastStrTableLength1>
    <BacklightToContrastStrEnable1>0</BacklightToContrastStrEnable1>
</Group>
"""

EXT_INF = """;
; Copyright (c) 2023-2026 Qualcomm Technologies, Inc. / NP05J RedMagic OLED Tuning
;
; Module Name:
;    qcdxext_qcdpps8480.inf
; Abstract:
;    Inf Extension file for Qualcomm DPPS + ZTE RedMagic HX8874 OLED True-Black Config
;    (CABL disabled, LTM shadow-lift disabled, authentic QDCMConfig.json).
;
[Version]
Signature    = "$Windows NT$"
Class        = Extension
ClassGUID    = {e2f84ce7-8efa-411c-aa69-97454ca4cb57}
ExtensionId  = {480b97a2-ba58-47c4-9979-bc8d922cc830}
Provider     = %QC%
DriverVer    = 12/19/2026,00685.13804.00042.00004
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
DiskId1      = "Qualcomm DPPS & RedMagic HX8874 OLED True-Black Calibration"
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

    if GPU_BUILD_EXT.is_dir():
        for fn in ("LTMConfig.xml", "QDCMConfig.json", "qcdxext_qcdpps8480.inf", "qcdxext_qcdpps8480.cat"):
            shutil.copy2(STAGE5_EXT / fn, GPU_BUILD_EXT / fn)

    cat_sha = hashlib.sha256(cat_p.read_bytes()).hexdigest().upper()
    print(f"  [PASS] qcdxext_qcdpps8480 v685.13804.42.4 built & verified! (CABL=OFF, LTM=OFF)")
    print(f"         qcdxext_qcdpps8480.cat: {cat_p.stat().st_size:,} B  SHA256={cat_sha}")


if __name__ == "__main__":
    main()
