#!/usr/bin/env python3
"""
build_adc1_8750_bin.py — Authentic SM8750P (sun / ZTE NP05J) Qualcomm AeoB ADC1.bin
Builder, Verifier & qcadc8750 Package Synchronizer.

Observed Binary Schema (reverse-engineered from SC8480XP qcadc8480/ADC1.bin [12,648 B],
Kailua SM8550 ADC1.bin [9,639 B], and Ghidra decompilation of qcadc8480.sys):
  Container: Qualcomm 'AeoB' (ACPI Evaluated Object Binary, magic 0x426F6541 LE)
    Header (12 B): <4s "AeoB", u32 total_size, u32 root_count (11)
    TLV nodes: 0x0000=INT(u64 LE), 0x0001=STR(ASCII+NUL), 0x0003=PKG
    (Signed 32-bit temperatures in SYTB/DTTB/XTTB/VTCH are zero-extended u32 -> u64.)

  11 Top-Level Root Packages (exact qcadc8480.sys tag contract):
    1. HWGN: [1, [hw_gen=3 (ADC5-Gen3 SDAM), num_sdams=2 (0x9000 & 0x9100)]]
    2. SDAM: [1, [1]]
    3. GENP: [1, [1, 28900, 1875000, 16384, 500000, 67, 0, 0]]
             (PMK8550 ADC7: full_scale_code=28900 [0x70E4] -> 1.875 V, 14-bit ratiometric max=16384)
    4. VGIO: [0]  (ADC5-Gen3 SDAM uses PBS internal GPIO routing)
    5. VTGN: [1, [2, 2, 28900, 1875000, 16384, 0, 0]]
    6. CHAN: [N, [[name, hw_ch, hw_settle, fast_avg, dec_ratio, cal_method,
                   scale_num, scale_den, scale_fcn, asid, pull_up_ohms, table_name], ...]]
    7. SYTB: [34, [[ohms, milli_c_u32], ...]]   (100k NTC standard table, -40..125 C)
    8. DTTB: [11, [[mv, milli_c_u32], ...]]     (PMIC die temp table, -60..140 C)
    9. XTTB: [168, [[ohms, milli_c_1024_u32], ...]] (100k XO therm high-res table)
   10. VTCH: [M, [[name, hw_ch, asid, hw_settle, fast_avg, meas_interval_us, meas_idx,
                   cal_method, scale_num, scale_den, scale_fcn, pull_up_ohms,
                   table_name, min_temp_u32, max_temp_u32], ...]]  (M <= 15 hard driver limit)
   11. VTMT: [1, [11, 1, 5]]

SM8750P Silicon Truth Sources (ZTE NP05J / RedMagic Astra):
  - extracted/dtbo_dts/dtbo_35_id0x0.dts:1921-2164 (pmk8550@0/vadc@9000, compatible="qcom,spmi-adc5-gen3")
  - extracted/xbl_dtbs/xbl_cfg_1.dts (spmi-vadc@92)
  - windows-drivers/qcadc8750/qcadc8750.h:144-180 (live-verified APID=593 SDAM0 0x9000 9-channel table)
  - Mu-Silicium/Silicium-ACPI/Platforms/ZTE/np05j/DSDT.asl:3724,3790 (Device ADC0, _HID="QCOM0F11";
    ADC1.bin is ACPI-path-independent so it works identically for \\_SB.ADC0 or \\_SB.ADC1)
"""
from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))

from build_smmc_8750_bin import (  # noqa: E402
    enc_aeob,
    enc_int,
    enc_pkg,
    enc_str,
    parse_aeob,
    reencode_tree,
)
from build_cat_v2 import build_signed_cat_v2  # noqa: E402

DRV_DIR = ROOT / "windows-drivers" / "qcadc8750"
OUT_PKG_DIR = ROOT / "out" / "qcadc8750_adc1"
CERT_DIR = ROOT / "out" / "testsign_certs"

# Calibration & scaling constants (Observed in qcadc8480.sys FUN_140002738 & qcadc8750.h)
CAL_RATIOMETRIC = 1
CAL_ABSOLUTE = 2

SCALE_VOLTAGE = 0   # "NULL" -> uV / mV
SCALE_DIE_TEMP = 1  # "DTTB" -> milli-degC
SCALE_THERM = 2     # "SYTB" / "XTTB" -> milli-degC

# PMK8550 ADC5-Gen3 (ADC7) hardware parameters (live-verified on NP05J + Kailua PMK8550 ADC1.bin)
PMK8550_HW_GEN = 3            # ADC5-Gen3 SDAM
PMK8550_NUM_SDAMS = 2         # SDAM0 (0x9000) + SDAM1 (0x9100), dtbo_35_id0x0.dts:1923
PMK8550_FULL_SCALE_CODE = 28900    # 0x70E4 -> 1.875 V full scale
PMK8550_FULL_SCALE_UV = 1875000    # 1.875 V in uV
PMK8550_RATIO_CODE_MAX = 16384     # 14-bit ADC7 ratiometric code ceiling (qcadc8750.h:147)
PMK8550_POLL_TIMEOUT_US = 500000
PMK8550_MAX_SDAM_CH = 67

# Verified Qualcomm 100k NTC thermistor table (SYTB, 34 pts: Ohms -> milli-degC)
# Byte-exact match across SM8550 (Kailua) and SC8480XP (Glymur) reference ADC1.bin
SYTB_TABLE: List[Tuple[int, int]] = [
    (4251000, -40000), (3004900, -35000), (2148900, -30000), (1553800, -25000), (1135300, -20000), (837800, -15000),
    (624100, -10000), (469100, -5000), (355600, 0), (271800, 5000), (209400, 10000), (162500, 15000),
    (127000, 20000), (100000, 25000), (79200, 30000), (63200, 35000), (50700, 40000), (40900, 45000),
    (33200, 50000), (27100, 55000), (22200, 60000), (18300, 65000), (15200, 70000), (12600, 75000),
    (10600, 80000), (8890, 85000), (7500, 90000), (6360, 95000), (5410, 100000), (4620, 105000),
    (3970, 110000), (3420, 115000), (2950, 120000), (2560, 125000),
]

# Verified Qualcomm PMIC Die Temp table (DTTB, 11 pts: mV -> milli-degC)
DTTB_TABLE: List[Tuple[int, int]] = [
    (433, -60000), (473, -40000), (512, -20000), (551, 0), (590, 20000), (629, 40000),
    (667, 60000), (706, 80000), (744, 100000), (782, 120000), (820, 140000),
]

# Verified Qualcomm 100k XO Thermistor high-resolution table (XTTB, 168 pts: Ohms -> 1024-scaled degC)
XTTB_TABLE: List[Tuple[int, int]] = [
    (4250657, -40960), (3962085, -39936), (3694875, -38912), (3447322, -37888), (3217867, -36864), (3005082, -35840),
    (2807660, -34816), (2624405, -33792), (2454218, -32768), (2296094, -31744), (2149108, -30720), (2012414, -29696),
    (1885232, -28672), (1766846, -27648), (1656598, -26624), (1553884, -25600), (1458147, -24576), (1368873, -23552),
    (1285590, -22528), (1207863, -21504), (1135290, -20480), (1067501, -19456), (1004155, -18432), (944935, -17408),
    (889550, -16384), (837731, -15360), (789229, -14336), (743813, -13312), (701271, -12288), (661405, -11264),
    (624032, -10240), (588982, -9216), (556100, -8192), (525239, -7168), (496264, -6144), (469050, -5120),
    (443480, -4096), (419448, -3072), (396851, -2048), (375597, -1024), (355598, 0), (336775, 1024),
    (319052, 2048), (302359, 3072), (286630, 4096), (271806, 5120), (257829, 6144), (244646, 7168),
    (232209, 8192), (220471, 9216), (209390, 10240), (198926, 11264), (189040, 12288), (179698, 13312),
    (170868, 14336), (162519, 15360), (154622, 16384), (147150, 17408), (140079, 18432), (133385, 19456),
    (127046, 20480), (121042, 21504), (115352, 22528), (109960, 23552), (104848, 24576), (100000, 25600),
    (95402, 26624), (91038, 27648), (86897, 28672), (82965, 29696), (79232, 30720), (75686, 31744),
    (72316, 32768), (69114, 33792), (66070, 34816), (63176, 35840), (60423, 36864), (57804, 37888),
    (55312, 38912), (52940, 39936), (50681, 40960), (48531, 41984), (46482, 43008), (44530, 44032),
    (42670, 45056), (40897, 46080), (39207, 47104), (37595, 48128), (36057, 49152), (34590, 50176),
    (33190, 51200), (31853, 52224), (30577, 53248), (29358, 54272), (28194, 55296), (27082, 56320),
    (26020, 57344), (25004, 58368), (24033, 59392), (23104, 60416), (22216, 61440), (21367, 62464),
    (20554, 63488), (19776, 64512), (19031, 65536), (18318, 66560), (17636, 67584), (16982, 68608),
    (16355, 69632), (15755, 70656), (15180, 71680), (14628, 72704), (14099, 73728), (13592, 74752),
    (13106, 75776), (12640, 76800), (12192, 77824), (11762, 78848), (11350, 79872), (10954, 80896),
    (10574, 81920), (10209, 82944), (9858, 83968), (9521, 84992), (9197, 86016), (8886, 87040),
    (8587, 88064), (8299, 89088), (8023, 90112), (7757, 91136), (7501, 92160), (7254, 93184),
    (7017, 94208), (6789, 95232), (6570, 96256), (6358, 97280), (6155, 98304), (5959, 99328),
    (5770, 100352), (5588, 101376), (5412, 102400), (5243, 103424), (5080, 104448), (4923, 105472),
    (4771, 106496), (4625, 107520), (4484, 108544), (4348, 109568), (4217, 110592), (4090, 111616),
    (3968, 112640), (3850, 113664), (3736, 114688), (3626, 115712), (3519, 116736), (3417, 117760),
    (3317, 118784), (3221, 119808), (3129, 120832), (3039, 121856), (2952, 122880), (2868, 123904),
    (2787, 124928), (2709, 125952), (2633, 126976), (2560, 128000), (2489, 129024), (2420, 130048),
]

# Authentic SM8750P (NP05J) PMK8550 ADC5-Gen3 SDAM Channel Table (23 silicon-verified channels)
# Every (asid, hw_ch) matches dtbo_35_id0x0.dts vadc@9000 (L1933-2164) & qcadc8750.h (L170-180).
# Tuple: (Name, HwCh, HwSettleIdx, FastAvg, DecRatio, CalMethod, ScaleNum, ScaleDen, ScaleFcn, Asid, PullUp, Table)
SM8750_NP05J_VADC_CHANNELS: List[Tuple[str, int, int, int, int, int, int, int, int, int, int, str]] = [
    # Core power & primary PMIC die temps (PMK8550 SID=0, PM8550 SID=1)
    ("VPH_PWR",                0x8E, 0, 0, 2, CAL_ABSOLUTE,    1, 3, SCALE_VOLTAGE,  1,      0, "NULL"),
    ("PMIC_TEMP_PM_A_E0",      0x03, 0, 0, 2, CAL_ABSOLUTE,    1, 1, SCALE_DIE_TEMP, 0,      0, "DTTB"),
    ("PMIC_TEMP_PM_B_E0",      0x03, 0, 0, 2, CAL_ABSOLUTE,    1, 1, SCALE_DIE_TEMP, 1,      0, "DTTB"),
    # PMK8550 XO Thermistor (0x044, settle=200us idx=2 per dtbo_35:2042 + qcadc8750.h:173)
    ("XO_THERM",               0x44, 2, 0, 2, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    0, 100000, "XTTB"),
    ("XO_THERM_GPS",           0x44, 2, 2, 2, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    0, 100000, "XTTB"),
    # PM8550 (SID=1) System NTC Thermistors (dtbo_35:1975-2036, settle=0xc8=200us -> idx=2)
    ("PM8550_SKIN_THERM",      0x44, 2, 0, 2, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    1, 100000, "SYTB"),
    ("PM8550_CAM_FLASH_THERM", 0x45, 2, 0, 2, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    1, 100000, "SYTB"),
    ("PM8550_WLAN_THERM",      0x46, 2, 0, 2, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    1, 100000, "SYTB"),
    ("PM8550_PA_THERM1",       0x47, 2, 0, 2, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    1, 100000, "SYTB"),
    ("PM8550_REAR_TOF_THERM",  0x48, 2, 0, 2, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    1, 100000, "SYTB"),
    ("PM8550_PA_THERM2",       0x4A, 2, 0, 2, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    1, 100000, "SYTB"),
    ("PM8550_SIDEKEY_THERM",   0x4B, 2, 0, 2, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    1, 100000, "SYTB"),
    # PMIH010X Charger PMIC (SID=7) Thermistors, Die Temp & Power Rails (dtbo_35:2047-2108)
    ("PMIH010X_USB_THERM",     0x47, 2, 0, 2, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    7, 100000, "SYTB"),
    ("PMIH010X_WLS_THERM",     0x4D, 2, 0, 2, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    7, 100000, "SYTB"),
    ("PMIH010X_ALPS_THERM",    0x5E, 2, 0, 2, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    7, 100000, "SYTB"),
    ("PMIH010X_DIE_TEMP",      0x03, 0, 0, 2, CAL_ABSOLUTE,    1, 1, SCALE_DIE_TEMP, 7,      0, "DTTB"),
    ("PMIH010X_VPH_PWR",       0x8E, 0, 0, 2, CAL_ABSOLUTE,    1, 3, SCALE_VOLTAGE,  7,      0, "NULL"),
    ("PMIH010X_VBAT_SNS",      0x8F, 0, 0, 2, CAL_ABSOLUTE,    1, 3, SCALE_VOLTAGE,  7,      0, "NULL"),
    # Companion PM8550VE / PM8550VS Die Temps on SPMI Bus 0 (dtbo_35:2135-2163)
    ("PM8550VE_D_DIE_TEMP",    0x03, 0, 0, 2, CAL_ABSOLUTE,    1, 1, SCALE_DIE_TEMP, 3,      0, "DTTB"),
    ("PM8550VS_F_DIE_TEMP",    0x03, 0, 0, 2, CAL_ABSOLUTE,    1, 1, SCALE_DIE_TEMP, 5,      0, "DTTB"),
    ("PM8550VE_G_DIE_TEMP",    0x03, 0, 0, 2, CAL_ABSOLUTE,    1, 1, SCALE_DIE_TEMP, 6,      0, "DTTB"),
    ("PM8550VE_I_DIE_TEMP",    0x03, 0, 0, 2, CAL_ABSOLUTE,    1, 1, SCALE_DIE_TEMP, 8,      0, "DTTB"),
    ("PM8550VS_J_DIE_TEMP",    0x03, 0, 0, 2, CAL_ABSOLUTE,    1, 1, SCALE_DIE_TEMP, 9,      0, "DTTB"),
]

# Authentic SM8750P (NP05J) ADC-TM Thermal Monitor Channels (14 channels <= 15 hard limit in qcadc8480.sys)
# Covers all 11 qcom,adc-tm-type=<1> channels in dtbo_35_id0x0.dts + 3 primary PMIC die temps.
# Tuple: (Name, HwCh, Asid, HwSettleIdx, FastAvg, MeasIntUs, MeasIdx, CalMethod, ScaleNum, ScaleDen, ScaleFcn, PullUp, Table, MinMC, MaxMC)
SM8750_NP05J_VTCH_CHANNELS: List[Tuple[str, int, int, int, int, int, int, int, int, int, int, int, str, int, int]] = [
    ("PM8550_SKIN_THERM",      0x44, 1, 2, 0, 1000000, 0, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    100000, "SYTB", -40000, 125000),
    ("PM8550_CAM_FLASH_THERM", 0x45, 1, 2, 0, 1000000, 0, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    100000, "SYTB", -40000, 125000),
    ("PM8550_WLAN_THERM",      0x46, 1, 2, 0, 1000000, 0, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    100000, "SYTB", -40000, 125000),
    ("PM8550_PA_THERM1",       0x47, 1, 2, 0, 1000000, 0, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    100000, "SYTB", -40000, 125000),
    ("PM8550_REAR_TOF_THERM",  0x48, 1, 2, 0, 1000000, 0, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    100000, "SYTB", -40000, 125000),
    ("PM8550_PA_THERM2",       0x4A, 1, 2, 0, 1000000, 0, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    100000, "SYTB", -40000, 125000),
    ("PM8550_SIDEKEY_THERM",   0x4B, 1, 2, 0, 1000000, 0, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    100000, "SYTB", -40000, 125000),
    ("XO_THERM",               0x44, 0, 2, 0, 1000000, 0, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    100000, "XTTB", -40960, 130048),
    ("PMIH010X_USB_THERM",     0x47, 7, 2, 0, 1000000, 0, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    100000, "SYTB", -40000, 125000),
    ("PMIH010X_WLS_THERM",     0x4D, 7, 2, 0, 1000000, 0, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    100000, "SYTB", -40000, 125000),
    ("PMIH010X_ALPS_THERM",    0x5E, 7, 2, 0, 1000000, 0, CAL_RATIOMETRIC, 1, 1, SCALE_THERM,    100000, "SYTB", -40000, 125000),
    ("PMIC_TEMP_PM_A_E0",      0x03, 0, 0, 0, 1000000, 0, CAL_ABSOLUTE,    1, 1, SCALE_DIE_TEMP,      0, "DTTB", -60000, 140000),
    ("PMIC_TEMP_PM_B_E0",      0x03, 1, 0, 0, 1000000, 0, CAL_ABSOLUTE,    1, 1, SCALE_DIE_TEMP,      0, "DTTB", -60000, 140000),
    ("PMIH010X_DIE_TEMP",      0x03, 7, 0, 0, 1000000, 0, CAL_ABSOLUTE,    1, 1, SCALE_DIE_TEMP,      0, "DTTB", -60000, 140000),
]

# Required 9 live-verified channels from windows-drivers/qcadc8750/qcadc8750.h:170-180
REQUIRED_QCADC8750_REGIDS = {
    0x144: "pm8550_skin_therm",
    0x146: "pm8550_wlan_therm",
    0x044: "pmk8550_xo_therm",
    0x747: "pmih010x_usb_therm",
    0x003: "pmk8550_die_temp",
    0x103: "pm8550_die_temp",
    0x147: "pm8550_pa_therm1",
    0x14B: "pm8550_sidekey_therm",
    0x18E: "pm8550_vph_pwr",
}


def s32_to_u64(val: int) -> int:
    """Qualcomm ADC AeoB encodes negative int32 temperatures as zero-extended uint32 in uint64 TLV."""
    return val & 0xFFFFFFFF


def enc_table(tag: str, pts: List[Tuple[int, int]]) -> bytes:
    rows = [enc_pkg([enc_int(s32_to_u64(x)), enc_int(s32_to_u64(y))]) for x, y in pts]
    return enc_pkg([enc_str(tag), enc_int(len(pts)), enc_pkg(rows)])


def build_sm8750_adc1() -> bytes:
    """Build authentic SM8750P (NP05J PMK8550 ADC5-Gen3 SDAM) AeoB ADC1.bin."""
    hwgn = enc_pkg([
        enc_str("HWGN"),
        enc_int(1),
        enc_pkg([enc_int(PMK8550_HW_GEN), enc_int(PMK8550_NUM_SDAMS)]),
    ])
    sdam = enc_pkg([
        enc_str("SDAM"),
        enc_int(1),
        enc_pkg([enc_int(1)]),
    ])
    genp = enc_pkg([
        enc_str("GENP"),
        enc_int(1),
        enc_pkg([
            enc_int(1),
            enc_int(PMK8550_FULL_SCALE_CODE),
            enc_int(PMK8550_FULL_SCALE_UV),
            enc_int(PMK8550_RATIO_CODE_MAX),
            enc_int(PMK8550_POLL_TIMEOUT_US),
            enc_int(PMK8550_MAX_SDAM_CH),
            enc_int(0),
            enc_int(0),
        ]),
    ])
    vgio = enc_pkg([
        enc_str("VGIO"),
        enc_int(0),
    ])
    vtgn = enc_pkg([
        enc_str("VTGN"),
        enc_int(1),
        enc_pkg([
            enc_int(2),
            enc_int(2),
            enc_int(PMK8550_FULL_SCALE_CODE),
            enc_int(PMK8550_FULL_SCALE_UV),
            enc_int(PMK8550_RATIO_CODE_MAX),
            enc_int(0),
            enc_int(0),
        ]),
    ])

    chan_nodes = []
    for (name, hw_ch, settle, favg, dec, cal, snum, sden, sfcn, asid, pu, tbl) in SM8750_NP05J_VADC_CHANNELS:
        chan_nodes.append(enc_pkg([
            enc_str(name),
            enc_int(hw_ch),
            enc_int(settle),
            enc_int(favg),
            enc_int(dec),
            enc_int(cal),
            enc_int(snum),
            enc_int(sden),
            enc_int(sfcn),
            enc_int(asid),
            enc_int(pu),
            enc_str(tbl),
        ]))
    chan = enc_pkg([enc_str("CHAN"), enc_int(len(chan_nodes)), enc_pkg(chan_nodes)])

    sytb = enc_table("SYTB", SYTB_TABLE)
    dttb = enc_table("DTTB", DTTB_TABLE)
    xttb = enc_table("XTTB", XTTB_TABLE)

    vtch_nodes = []
    for (name, hw_ch, asid, settle, favg, mint, midx, cal, snum, sden, sfcn, pu, tbl, tmin, tmax) in SM8750_NP05J_VTCH_CHANNELS:
        vtch_nodes.append(enc_pkg([
            enc_str(name),
            enc_int(hw_ch),
            enc_int(asid),
            enc_int(settle),
            enc_int(favg),
            enc_int(mint),
            enc_int(midx),
            enc_int(cal),
            enc_int(snum),
            enc_int(sden),
            enc_int(sfcn),
            enc_int(pu),
            enc_str(tbl),
            enc_int(s32_to_u64(tmin)),
            enc_int(s32_to_u64(tmax)),
        ]))
    vtch = enc_pkg([enc_str("VTCH"), enc_int(len(vtch_nodes)), enc_pkg(vtch_nodes)])

    vtmt = enc_pkg([
        enc_str("VTMT"),
        enc_int(1),
        enc_pkg([enc_int(11), enc_int(1), enc_int(5)]),
    ])

    return enc_aeob([hwgn, sdam, genp, vgio, vtgn, chan, sytb, dttb, xttb, vtch, vtmt])


def verify_adc1(blob: bytes) -> List[Any]:
    """Strict self-verification: round-trip AeoB + SM8750P PMK8550 silicon invariants."""
    tree = parse_aeob(blob)
    rt = reencode_tree(tree)
    assert rt == blob, "AeoB round-trip re-encode mismatch!"

    tags = [r[0] for r in tree]
    expected_tags = ["HWGN", "SDAM", "GENP", "VGIO", "VTGN", "CHAN", "SYTB", "DTTB", "XTTB", "VTCH", "VTMT"]
    assert tags == expected_tags, f"Unexpected root tags: {tags}"
    by_tag = {r[0]: r for r in tree}

    # Check HWGN, GENP, VTGN
    assert by_tag["HWGN"] == ["HWGN", 1, [3, 2]]
    assert by_tag["SDAM"] == ["SDAM", 1, [1]]
    assert by_tag["GENP"] == ["GENP", 1, [1, 28900, 1875000, 16384, 500000, 67, 0, 0]]
    assert by_tag["VGIO"] == ["VGIO", 0]
    assert by_tag["VTGN"] == ["VTGN", 1, [2, 2, 28900, 1875000, 16384, 0, 0]]
    assert by_tag["VTMT"] == ["VTMT", 1, [11, 1, 5]]

    # Check CHAN & VTCH tables and PMIC SID allowlist (NP05J Bus 0 SIDs: 0,1,3,5,6,7,8,9)
    valid_sids = {0, 1, 3, 5, 6, 7, 8, 9}
    valid_tables = {"NULL", "SYTB", "DTTB", "XTTB"}

    chans = by_tag["CHAN"][2]
    assert by_tag["CHAN"][1] == len(chans) == len(SM8750_NP05J_VADC_CHANNELS)
    emitted_regids = set()
    for ch in chans:
        assert len(ch) == 12, f"Bad CHAN record len: {ch}"
        asid, hw_ch, tbl = ch[9], ch[1], ch[11]
        assert asid in valid_sids, f"Invalid SM8750P PMIC SID {asid} in CHAN {ch[0]}"
        assert tbl in valid_tables, f"Invalid table {tbl} in CHAN {ch[0]}"
        emitted_regids.add((asid << 8) | hw_ch)

    missing_req = set(REQUIRED_QCADC8750_REGIDS) - emitted_regids
    assert not missing_req, f"Missing required qcadc8750.h channels: {[hex(x) for x in missing_req]}"

    vtchs = by_tag["VTCH"][2]
    assert by_tag["VTCH"][1] == len(vtchs) <= 15, f"VTCH count {len(vtchs)} exceeds qcadc8480.sys limit 15!"
    for v in vtchs:
        assert len(v) == 15, f"Bad VTCH record len: {v}"
        asid, tbl = v[2], v[12]
        assert asid in valid_sids, f"Invalid SM8750P PMIC SID {asid} in VTCH {v[0]}"
        assert tbl in valid_tables and tbl != "NULL", f"Invalid table {tbl} in VTCH {v[0]}"

    assert by_tag["SYTB"][1] == len(by_tag["SYTB"][2]) == 34
    assert by_tag["DTTB"][1] == len(by_tag["DTTB"][2]) == 11
    assert by_tag["XTTB"][1] == len(by_tag["XTTB"][2]) == 168

    sha = hashlib.sha256(blob).hexdigest()
    print(f"[PASS] SM8750P ADC1.bin AeoB round-trip & silicon audit PASS ({len(blob)} B, roots={len(tree)}, SHA256={sha})")
    print(f"       HWGN=Gen3/2-SDAM | GENP=28900/1875000uV/16384 | CHAN={len(chans)} | VTCH={len(vtchs)} (<=15) | SYTB=34 DTTB=11 XTTB=168")
    return tree


def update_qcadc8750_package(blob: bytes, drv_dir: Path, out_dir: Path) -> None:
    """Write ADC1.bin, update qcadc8750.inf (700.1.0.2), regenerate signed Cat v2, and verify."""
    sys_path = drv_dir / "qcadc8750.sys"
    inf_path = drv_dir / "qcadc8750.inf"
    cat_path = drv_dir / "qcadc8750.cat"
    adc_drv_path = drv_dir / "ADC1.bin"

    if not sys_path.is_file() or not inf_path.is_file():
        raise FileNotFoundError(f"Missing qcadc8750.sys or qcadc8750.inf in {drv_dir}")

    # 1. Write ADC1.bin to both windows-drivers/qcadc8750/ and out/qcadc8750_adc1/
    adc_drv_path.write_bytes(blob)
    out_dir.mkdir(parents=True, exist_ok=True)
    adc_out_path = out_dir / "ADC1.bin"
    adc_out_path.write_bytes(blob)

    # 2. Update windows-drivers/qcadc8750/qcadc8750.inf cleanly and idempotently
    raw_inf = inf_path.read_text(encoding="utf-8")
    assert re.search(r"(?m)^DefaultDestDir\s*=\s*13\b", raw_inf), "Expected DefaultDestDir = 13 in qcadc8750.inf"

    inf_txt = re.sub(
        r"(?m)^DriverVer\s*=.*$",
        "DriverVer   = 12/22/2026,700.1.0.2",
        raw_inf,
    )

    if not re.search(r"(?m)^ADC1\.bin\s*=\s*1\b", inf_txt):
        inf_txt = re.sub(
            r"(?m)^(qcadc8750\.sys\s*=\s*1[^\n]*)$",
            r"\1\nADC1.bin      = 1",
            inf_txt,
        )

    if not re.search(r"(?ms)^\[Drivers_Dir\]\s*\n(?:[^\[]*\n)?ADC1\.bin\s*$", inf_txt):
        inf_txt = re.sub(
            r"(?ms)(^\[Drivers_Dir\]\s*\nqcadc8750\.sys)\n",
            r"\1\nADC1.bin\n",
            inf_txt,
        )

    if 'HKR,Parameters,"BinaryPath"' not in inf_txt:
        inf_txt = re.sub(
            r"(?m)^(HKR,,Security,,.*)$",
            r'\1\nHKR,Parameters,"BinaryPath",0x00000000,"%13%\\ADC1.bin"',
            inf_txt,
        )

    assert "DriverVer   = 12/22/2026,700.1.0.2" in inf_txt
    assert re.search(r"(?m)^ADC1\.bin\s*=\s*1\b", inf_txt)
    assert re.search(r"(?ms)^\[Drivers_Dir\]\s*\nqcadc8750\.sys\s*\nADC1\.bin\b", inf_txt)
    assert 'HKR,Parameters,"BinaryPath",0x00000000,"%13%\\ADC1.bin"' in inf_txt

    inf_path.write_text(inf_txt, encoding="utf-8", newline="\n")

    # 3. Regenerate signed CatalogVersion 2.0 covering qcadc8750.sys + qcadc8750.inf + ADC1.bin
    entries: List[Tuple[str, str, bool]] = [
        ("qcadc8750.sys", str(sys_path), True),
        ("qcadc8750.inf", str(inf_path), False),
        ("ADC1.bin", str(adc_drv_path), False),
    ]
    hwids = [
        r"ACPI\VEN_QCOM&DEV_0F11&SUBSYS_NUBI8750",
        r"ACPI\QCOM0F11",
    ]
    build_signed_cat_v2(
        entries,
        hwids,
        str(cat_path),
        str(CERT_DIR / "np05j_leaf.crt"),
        str(CERT_DIR / "np05j_leaf.key"),
        str(CERT_DIR / "np05j_testsign.crt"),
    )

    # 4. Verify with osslsigncode verify -catalog
    r = subprocess.run(
        [
            "osslsigncode", "verify",
            "-CAfile", str(CERT_DIR / "np05j_testsign.crt"),
            "-catalog", str(cat_path),
            "-in", str(sys_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if r.returncode != 0 or ("Succeeded" not in r.stdout and "Succeeded" not in r.stderr):
        raise RuntimeError(f"qcadc8750.cat verification failed:\n{r.stdout}\n{r.stderr}")

    # 5. Mirror full verified package to out/qcadc8750_adc1/
    for src in (sys_path, inf_path, cat_path):
        shutil.copy2(src, out_dir / src.name)

    print(f"[PASS] Updated & CatalogVersion 2.0 verified: {drv_dir}")
    print(f"[PASS] Mirrored verified package to:         {out_dir}")
    for f in (adc_drv_path, sys_path, inf_path, cat_path):
        print(f"       {f.name:<16s} {f.stat().st_size:7d} B  SHA256={hashlib.sha256(f.read_bytes()).hexdigest()}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build & verify authentic SM8750P AeoB ADC1.bin")
    ap.add_argument("--verify-ref", type=Path, default=None, help="Optional reference 8480 ADC1.bin for byte-exact round-trip check")
    ap.add_argument("--bin-only", type=Path, default=None, help="Only write ADC1.bin to given path (skip INF/CAT sync)")
    ap.add_argument("--drv-dir", type=Path, default=DRV_DIR)
    ap.add_argument("--out-dir", type=Path, default=OUT_PKG_DIR)
    args = ap.parse_args()

    if args.verify_ref:
        ref = args.verify_ref.read_bytes()
        assert reencode_tree(parse_aeob(ref)) == ref, "Reference ADC1.bin round-trip failed!"
        print(f"[PASS] Reference ADC1.bin round-trip 100% byte-exact ({len(ref)} B, SHA256={hashlib.sha256(ref).hexdigest()})")

    blob = build_sm8750_adc1()
    verify_adc1(blob)

    if args.bin_only:
        args.bin_only.parent.mkdir(parents=True, exist_ok=True)
        args.bin_only.write_bytes(blob)
        print(f"[OK] Wrote {args.bin_only}")
    else:
        update_qcadc8750_package(blob, args.drv_dir, args.out_dir)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
