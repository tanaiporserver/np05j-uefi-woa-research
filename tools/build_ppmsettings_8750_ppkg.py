#!/usr/bin/env python3
"""
build_ppmsettings_8750_ppkg.py — Reproducible Linux builder for native ZTE sun SM8750P
PPMSettings-8750Profiles.wd.ppkg (Windows 11 ARM64 Provisioning Package).

Exact structural & WIM-metadata parity with Qualcomm PPMSettings-8480Profiles.wd.ppkg
and PPMSettings-8380Profiles.wd.ppkg, tuned natively for:
  - Qualcomm SM8750P ("sun" / "Pakala") 6x Oryon Perf (CLU0, Class 0, 384..3532 MHz, dyn=238)
                                      + 2x Oryon Prime (CLU1, Class 1, 614..4320 MHz, dyn=588)
  - nubia REDMAGIC Astra (NP05J, 9.06" 165 Hz Dual-DSI OLED, active fan, 243 Hz HW touch)
  - KEP5 Unlocked Asymmetric Core Parking (default, paired with UEFI KEP5 + qcpep8750 v6.14.0.0+):
      DefaultOverlayAcPowerScheme = 00000000-0000-0000-0000-000000000000 (Native Windows Balanced)
      DefaultOverlayDcPowerScheme = 00000000-0000-0000-0000-000000000000 (Native Windows Balanced)
      4-slider SM8750P Mobile Tablet PPM: BetterBattery, Balanced, BetterPerformance, MaxPerformance
      Balanced: CPMinCores=16/16, CPMinCores1=0/0, CpLatencyHintUnpark=67/50, CpLatencyHintUnpark1=50/0
      SoftParkLatency=1000/1000, PerfTimeCheck=25/30, PerfBoostMode=EfficientEnabled(3)
      Multimedia: PerfLatencyHint=55/55, PerfLatencyHint1=0/0, CPMaxCores1=50/0
      Utility/Background: CPMaxCores1=0/0
    (Pass --legacy-no-park to build the legacy Gunyah EL2 100/100 no-park table.)

Requires: wimlib-imagex
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

PACKAGE_GUID = "8750a5d0-9b3e-4e7a-a1c8-050500008750"
PACKAGE_NAME = "NP05J.Power.Settings.SM8750P"
PACKAGE_VERSION = "1.0"
PACKAGE_ALTITUDE = "1000"
SETTINGS_GROUP_BASE = "8750a066-7ca2-5bd8-8371-225eddaf8750"
SETTINGS_GROUP_NP05J = "8750a066-7ca2-5bd8-8371-225eddaf8750_0"
SETTINGS_GROUP_CTRL = "87502240-1eea-5e6c-ba1c-3c21cd688750"

SOC_PATTERN_BASE = "pattern:(.*Snapdragon\\.Sun\\.8750.*)"
SOC_PATTERN_NP05J = "pattern:(.*Snapdragon\\.Sun\\.8750\\.ZTE\\.NP05J.*)"

DEFAULT_OVERLAY_BALANCED_GUID = "00000000-0000-0000-0000-000000000000"

SCHEME_GUIDS = {
    "BetterBatteryLifeOverlay": "961cc777-2547-4f9d-8174-7d86181b8a7a",
    "Balanced": "381b4222-f694-41f0-9685-ff5bb260df2e",
    "BetterPerformanceOverlay": "3af9b8d9-7c97-431d-ad78-34a8bfea439f",
    "MaxPerformanceOverlay": "ded574b5-45a0-4f42-8737-46345c09c238",
}

PROFILE_GUIDS = {
    "Multimedia": "0c3d5326-944b-4aab-8ad8-fe422a0e50e0",
    "Eco": "336c7511-f109-4172-bb3a-3ea51f815ada",
    "Utility": "33cc3a0d-45ee-43ca-86c4-695bfc9a313b",
    "Default": "DefaultPowerSchemeValues",
    "EntryLevelPerf": "a4a61b5f-f42c-4d23-b3ab-5c27df9f0f18",
    "Background": "c04a802d-2205-4910-ae98-3b51e3bb72f2",
    "Constrained": "ee1e4f72-e368-46b1-b3c6-5048b11c2dbd",
}

ENUM_ALIAS_TO_INT = {
    "SchedulingPolicy": {
        "All processors": 0,
        "Performant processors": 1,
        "Prefer performant processors": 2,
        "Efficient processors": 3,
        "Prefer efficient processors": 4,
        "Automatic": 5,
    },
    "ShortSchedulingPolicy": {
        "All processors": 0,
        "Performant processors": 1,
        "Prefer performant processors": 2,
        "Efficient processors": 3,
        "Prefer efficient processors": 4,
        "Automatic": 5,
    },
    "PerfIncreasePolicy": {
        "Ideal": 0,
        "Single": 1,
        "Rocket": 2,
        "IdealAggressive": 3,
    },
    "PerfIncreasePolicy1": {
        "Ideal": 0,
        "Single": 1,
        "Rocket": 2,
        "IdealAggressive": 3,
    },
    "PerfDecreasePolicy": {
        "Ideal": 0,
        "Single": 1,
        "Rocket": 2,
        "IdealAggressive": 3,
    },
    "PerfDecreasePolicy1": {
        "Ideal": 0,
        "Single": 1,
        "Rocket": 2,
        "IdealAggressive": 3,
    },
    "PerfBoostMode": {
        "Disabled": 0,
        "Enabled": 1,
        "Aggressive": 2,
        "EfficientEnabled": 3,
        "EfficientAggressive": 4,
    },
    "ModuleUnparkPolicy": {
        "Default": 0,
        "Module round robin Policy": 1,
        "Module sequential policy": 2,
    },
}


def pack_u32_le(a: int, b: int, c: int, d: int) -> int:
    for v in (a, b, c, d):
        assert 0 <= v <= 100, f"threshold out of range: {v}"
    return struct.unpack("<I", bytes([a, b, c, d]))[0]


def pack_ext_b64(vals: list[int]) -> str:
    for v in vals:
        assert 0 <= v <= 100, f"threshold out of range: {v}"
    return base64.b64encode(bytes(vals)).decode("ascii")


# SM8750P sun 6x Perf (CLU0, dyn=238) + 2x Prime (CLU1, dyn=588 = 2.47x) Mobile Tablet Hetero Thresholds
HETERO_DEC_LIST = {
    0: pack_u32_le(70, 78, 82, 82),  # Tier 0: Eco / Balanced DC
    1: pack_u32_le(58, 68, 74, 74),  # Tier 1: Balanced AC / BetterPerf DC
    2: pack_u32_le(44, 56, 64, 64),  # Tier 2: BetterPerf AC / MaxPerf DC
    3: pack_u32_le(25, 40, 50, 50),  # Tier 3: MaxPerf AC (Rise / Diablo)
}
HETERO_DEC_EXT = {
    10: pack_ext_b64([70, 78, 78, 78, 78, 78, 82]),  # Eco & Constrained
}

HETERO_INC_LIST = {
    0: pack_u32_le(85, 92, 95, 95),  # Tier 0: Eco / Balanced DC
    1: pack_u32_le(72, 82, 88, 88),  # Tier 1: Balanced AC / BetterPerf DC
    2: pack_u32_le(58, 70, 78, 78),  # Tier 2: BetterPerf AC / MaxPerf DC
    3: pack_u32_le(40, 55, 65, 65),  # Tier 3: MaxPerf AC (Rise / Diablo)
}
HETERO_INC_EXT = {
    10: pack_ext_b64([85, 92, 92, 92, 92, 92, 95]),  # Eco & Constrained
}

# Variant 0: Base SM8750P sun (6+2 Oryon Gen 2 + KEP5 Unlocked Asymmetric Core Parking + Mobile Tablet PPM)
BASE_SCHEMES: dict[str, dict[str, dict[str, tuple[int | str | None, int | str | None]]]] = {
    "Balanced": {
        "Multimedia": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (50, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "LatencyHintEpp": (0, 0),
            "LatencyHintEpp1": (0, 0),
            "MaxFrequency": (1900, 1700),
            "MaxFrequency1": (1500, 1200),
            "PerfLatencyHint": (55, 55),
            "PerfLatencyHint1": (0, 0),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Eco": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (50, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "MaxFrequency": (1516, 1324),
            "MaxFrequency1": (1497, 1228),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Utility": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (0, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "MaxFrequency": (1516, 1324),
            "MaxFrequency1": (0, 0),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Default": {
            "CPDecreaseTime": (2, 1),
            "CPDistribution": (80, 90),
            "CPHeadroom": (50, 50),
            "CPIncreaseTime": (1, 2),
            "CpLatencyHintUnpark": (67, 50),
            "CpLatencyHintUnpark1": (50, 0),
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (100, 100),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "HeteroClass0FloorPerf": (0, 0),
            "HeteroClass1InitialPerf": (45, 40),
            "HeteroDecreaseThreshold": (1, 0),
            "HeteroDecreaseTime": (1, 1),
            "HeteroIncreaseThreshold": (1, 0),
            "HeteroIncreaseTime": (2, 2),
            "MaxPerformance": (100, 100),
            "MaxPerformance1": (100, 88),
            "MinPerformance": (0, 0),
            "MinPerformance1": (0, 0),
            "ModuleUnparkPolicy": ("Module sequential policy", "Module sequential policy"),
            "PerfBoostMode": ("EfficientEnabled", "EfficientEnabled"),
            "PerfDecreasePolicy": ("Ideal", "Ideal"),
            "PerfDecreasePolicy1": ("Ideal", "Ideal"),
            "PerfDecreaseThreshold": (48, 55),
            "PerfDecreaseThreshold1": (58, 65),
            "PerfDecreaseTime": (1, 1),
            "PerfDecreaseTime1": (1, 1),
            "PerfIncreasePolicy": ("Ideal", "Ideal"),
            "PerfIncreasePolicy1": ("Ideal", "Ideal"),
            "PerfIncreaseThreshold": (65, 72),
            "PerfIncreaseThreshold1": (75, 80),
            "PerfIncreaseTime": (1, 1),
            "PerfIncreaseTime1": (2, 2),
            "PerfLatencyHint": (62, 55),
            "PerfLatencyHint1": (35, 25),
            "PerfTimeCheck": (25, 30),
            "SchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
            "ShortSchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
            "SoftParkLatency": (1000, 1000),
        },
        "EntryLevelPerf": {
            "MaxFrequency": (0, 2707),
            "MaxFrequency1": (0, 3379),
            "SchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
            "ShortSchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
        },
        "Background": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (0, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "MaxFrequency": (0, 1516),
            "MaxFrequency1": (0, 1497),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Constrained": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (50, 50),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "HeteroClass1InitialPerf": (45, 45),
            "HeteroDecreaseThreshold": (10, 10),
            "HeteroIncreaseThreshold": (10, 10),
            "MaxPerformance": (78, 78),
            "MaxPerformance1": (58, 58),
            "MinPerformance": (0, 0),
            "MinPerformance1": (0, 0),
            "SchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
            "ShortSchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
        },
    },
    "BetterBatteryLifeOverlay": {
        "Multimedia": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (50, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "LatencyHintEpp": (0, 0),
            "LatencyHintEpp1": (0, 0),
            "MaxFrequency": (1900, 1700),
            "MaxFrequency1": (1500, 1200),
            "PerfLatencyHint": (55, 55),
            "PerfLatencyHint1": (0, 0),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Eco": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (0, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "MaxFrequency": (1132, 1132),
            "MaxFrequency1": (960, 960),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Utility": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (0, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "MaxFrequency": (1132, 1132),
            "MaxFrequency1": (0, 0),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Default": {
            "CPDecreaseTime": (2, 1),
            "CPDistribution": (90, 90),
            "CPHeadroom": (50, 55),
            "CPIncreaseTime": (2, 2),
            "CpLatencyHintUnpark": (50, 33),
            "CpLatencyHintUnpark1": (0, 0),
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (50, 50),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "HeteroClass0FloorPerf": (0, 0),
            "HeteroClass1InitialPerf": (35, 30),
            "HeteroDecreaseThreshold": (0, 0),
            "HeteroDecreaseTime": (1, 1),
            "HeteroIncreaseThreshold": (0, 0),
            "HeteroIncreaseTime": (2, 2),
            "MaxPerformance": (75, 65),
            "MaxPerformance1": (60, 50),
            "MinPerformance": (0, 0),
            "MinPerformance1": (0, 0),
            "ModuleUnparkPolicy": ("Module sequential policy", "Module sequential policy"),
            "PerfBoostMode": ("Disabled", "Disabled"),
            "PerfDecreasePolicy": ("Ideal", "Ideal"),
            "PerfDecreasePolicy1": ("Ideal", "Ideal"),
            "PerfDecreaseThreshold": (55, 60),
            "PerfDecreaseThreshold1": (60, 65),
            "PerfDecreaseTime": (1, 1),
            "PerfDecreaseTime1": (1, 1),
            "PerfIncreasePolicy": ("Ideal", "Ideal"),
            "PerfIncreasePolicy1": ("Ideal", "Ideal"),
            "PerfIncreaseThreshold": (75, 80),
            "PerfIncreaseThreshold1": (80, 85),
            "PerfIncreaseTime": (1, 2),
            "PerfIncreaseTime1": (2, 2),
            "PerfLatencyHint": (50, 45),
            "PerfLatencyHint1": (0, 0),
            "PerfTimeCheck": (30, 30),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "SoftParkLatency": (1000, 1000),
        },
        "EntryLevelPerf": {
            "MaxFrequency": (1900, 1900),
            "MaxFrequency1": (2035, 2035),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Background": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (0, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "MaxFrequency": (1132, 1132),
            "MaxFrequency1": (1228, 1228),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
    },
    "BetterPerformanceOverlay": {
        "Multimedia": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (50, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "LatencyHintEpp": (0, 0),
            "LatencyHintEpp1": (0, 0),
            "MaxFrequency": (1900, 1700),
            "MaxFrequency1": (1500, 1200),
            "PerfLatencyHint": (55, 55),
            "PerfLatencyHint1": (0, 0),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Eco": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (50, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "MaxFrequency": (1708, 1516),
            "MaxFrequency1": (1497, 1228),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Utility": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (0, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "MaxFrequency": (1708, 1516),
            "MaxFrequency1": (0, 0),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Default": {
            "CPDecreaseTime": (2, 1),
            "CPDistribution": (75, 85),
            "CPHeadroom": (40, 45),
            "CPIncreaseTime": (1, 1),
            "CpLatencyHintUnpark": (83, 67),
            "CpLatencyHintUnpark1": (50, 50),
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (100, 100),
            "CPMinCores": (33, 16),
            "CPMinCores1": (0, 0),
            "HeteroClass0FloorPerf": (0, 0),
            "HeteroClass1InitialPerf": (55, 50),
            "HeteroDecreaseThreshold": (2, 1),
            "HeteroDecreaseTime": (1, 1),
            "HeteroIncreaseThreshold": (2, 1),
            "HeteroIncreaseTime": (1, 2),
            "MaxPerformance": (100, 100),
            "MaxPerformance1": (100, 95),
            "MinPerformance": (0, 0),
            "MinPerformance1": (0, 0),
            "ModuleUnparkPolicy": ("Module sequential policy", "Module sequential policy"),
            "PerfBoostMode": ("EfficientEnabled", "EfficientEnabled"),
            "PerfDecreasePolicy": ("Ideal", "Ideal"),
            "PerfDecreasePolicy1": ("Ideal", "Ideal"),
            "PerfDecreaseThreshold": (40, 48),
            "PerfDecreaseThreshold1": (50, 55),
            "PerfDecreaseTime": (1, 1),
            "PerfDecreaseTime1": (1, 1),
            "PerfIncreasePolicy": ("Ideal", "Ideal"),
            "PerfIncreasePolicy1": ("Ideal", "Ideal"),
            "PerfIncreaseThreshold": (55, 65),
            "PerfIncreaseThreshold1": (65, 72),
            "PerfIncreaseTime": (1, 1),
            "PerfIncreaseTime1": (1, 2),
            "PerfLatencyHint": (72, 65),
            "PerfLatencyHint1": (50, 40),
            "PerfTimeCheck": (20, 25),
            "SchedulingPolicy": ("Automatic", "Prefer efficient processors"),
            "ShortSchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
            "SoftParkLatency": (1000, 1000),
        },
        "EntryLevelPerf": {
            "MaxFrequency": (0, 2918),
            "MaxFrequency1": (0, 3648),
            "SchedulingPolicy": ("Automatic", "Prefer efficient processors"),
            "ShortSchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
        },
        "Background": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (0, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "MaxFrequency": (0, 1516),
            "MaxFrequency1": (0, 1497),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
    },
    "MaxPerformanceOverlay": {
        "Multimedia": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (50, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "LatencyHintEpp": (0, 0),
            "LatencyHintEpp1": (0, 0),
            "MaxFrequency": (1900, 1700),
            "MaxFrequency1": (1500, 1200),
            "PerfLatencyHint": (55, 55),
            "PerfLatencyHint1": (0, 0),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Eco": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (50, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "MaxFrequency": (1900, 1900),
            "MaxFrequency1": (0, 0),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Utility": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (0, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "MaxFrequency": (1900, 1900),
            "MaxFrequency1": (0, 0),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Default": {
            "CPDecreaseTime": (2, 1),
            "CPDistribution": (70, 80),
            "CPHeadroom": (25, 35),
            "CPIncreaseTime": (1, 1),
            "CpLatencyHintUnpark": (100, 100),
            "CpLatencyHintUnpark1": (100, 50),
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (100, 100),
            "CPMinCores": (100, 33),
            "CPMinCores1": (100, 0),
            "HeteroClass0FloorPerf": (0, 0),
            "HeteroClass1InitialPerf": (70, 55),
            "HeteroDecreaseThreshold": (3, 2),
            "HeteroDecreaseTime": (1, 1),
            "HeteroIncreaseThreshold": (3, 2),
            "HeteroIncreaseTime": (1, 1),
            "MaxPerformance": (100, 100),
            "MaxPerformance1": (100, 100),
            "MinPerformance": (5, 0),
            "MinPerformance1": (0, 0),
            "ModuleUnparkPolicy": ("Module round robin Policy", "Module sequential policy"),
            "PerfBoostMode": ("Enabled", "EfficientEnabled"),
            "PerfDecreasePolicy": ("Ideal", "Ideal"),
            "PerfDecreasePolicy1": ("Ideal", "Ideal"),
            "PerfDecreaseThreshold": (35, 42),
            "PerfDecreaseThreshold1": (40, 50),
            "PerfDecreaseTime": (1, 1),
            "PerfDecreaseTime1": (1, 1),
            "PerfIncreasePolicy": ("IdealAggressive", "Ideal"),
            "PerfIncreasePolicy1": ("IdealAggressive", "Ideal"),
            "PerfIncreaseThreshold": (45, 55),
            "PerfIncreaseThreshold1": (55, 65),
            "PerfIncreaseTime": (1, 1),
            "PerfIncreaseTime1": (1, 1),
            "PerfLatencyHint": (85, 75),
            "PerfLatencyHint1": (75, 60),
            "PerfTimeCheck": (15, 20),
            "SchedulingPolicy": ("Prefer performant processors", "Automatic"),
            "ShortSchedulingPolicy": ("Prefer performant processors", "Prefer efficient processors"),
            "SoftParkLatency": (1000, 1000),
        },
        "EntryLevelPerf": {
            "MaxFrequency": (0, 0),
            "MaxFrequency1": (0, 0),
            "SchedulingPolicy": ("Prefer performant processors", "Prefer efficient processors"),
            "ShortSchedulingPolicy": ("Prefer performant processors", "Prefer efficient processors"),
        },
        "Background": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (0, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "MaxFrequency": (0, 0),
            "MaxFrequency1": (0, 0),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
    },
}

# Variant 1: ZTE NP05J REDMAGIC Astra Mobile Tablet PPM Override (strictly aligned with Base SM8750P Mobile PPM;
# never reverts Balanced to PerfTimeCheck=16, PerfLatencyHint=78, or SoftParkLatency=100)
NP05J_OVERRIDE_SCHEMES: dict[str, dict[str, dict[str, tuple[int | str | None, int | str | None]]]] = {
    "Balanced": {
        "Default": {
            "CPDecreaseTime": (2, 1),
            "CPIncreaseTime": (1, 2),
            "CpLatencyHintUnpark": (67, 50),
            "CpLatencyHintUnpark1": (50, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "PerfLatencyHint": (62, 55),
            "PerfLatencyHint1": (35, 25),
            "PerfTimeCheck": (25, 30),
            "SoftParkLatency": (1000, 1000),
        },
    },
    "BetterBatteryLifeOverlay": {
        "Default": {
            "CPDecreaseTime": (2, 1),
            "CPIncreaseTime": (2, 2),
            "CpLatencyHintUnpark": (50, 33),
            "CpLatencyHintUnpark1": (0, 0),
            "CPMaxCores1": (50, 50),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "PerfLatencyHint": (50, 45),
            "PerfLatencyHint1": (0, 0),
            "PerfTimeCheck": (30, 30),
            "SoftParkLatency": (1000, 1000),
        },
    },
    "BetterPerformanceOverlay": {
        "Default": {
            "CPDecreaseTime": (2, 1),
            "CPIncreaseTime": (1, 1),
            "CpLatencyHintUnpark": (83, 67),
            "CpLatencyHintUnpark1": (50, 50),
            "CPMinCores": (33, 16),
            "CPMinCores1": (0, 0),
            "PerfLatencyHint": (72, 65),
            "PerfLatencyHint1": (50, 40),
            "PerfTimeCheck": (20, 25),
            "SoftParkLatency": (1000, 1000),
        },
    },
    "MaxPerformanceOverlay": {
        "Default": {
            "CPDecreaseTime": (2, 1),
            "CPIncreaseTime": (1, 1),
            "CpLatencyHintUnpark": (100, 100),
            "CpLatencyHintUnpark1": (100, 50),
            "CPMinCores": (100, 33),
            "CPMinCores1": (100, 0),
            "MinPerformance": (5, 0),
            "MinPerformance1": (0, 0),
            "PerfLatencyHint": (85, 75),
            "PerfLatencyHint1": (75, 60),
            "PerfTimeCheck": (15, 20),
            "SoftParkLatency": (1000, 1000),
        },
    },
}


def make_legacy_no_park_schemes(
    schemes: dict[str, dict[str, dict[str, tuple[int | str | None, int | str | None]]]]
) -> dict[str, dict[str, dict[str, tuple[int | str | None, int | str | None]]]]:
    out = copy.deepcopy(schemes)
    for profiles in out.values():
        for settings in profiles.values():
            for k in ("CPMinCores", "CPMinCores1", "CPMaxCores", "CPMaxCores1"):
                if k in settings:
                    settings[k] = (100, 100)
            if "CPDecreaseTime" in settings:
                settings["CPDecreaseTime"] = (1, 1)
            if "SoftParkLatency" in settings:
                settings["SoftParkLatency"] = (1000, 1000)
    return out


def to_provxml_int(setting: str, val: int | str) -> int:
    if isinstance(val, int):
        return val
    return ENUM_ALIAS_TO_INT[setting][val]


def write_xml(path: Path, text: str, bom: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    crlf = text.replace("\r\n", "\n").replace("\n", "\r\n")
    raw = (b"\xef\xbb\xbf" if bom else b"") + crlf.encode("utf-8")
    path.write_bytes(raw)


def render_provxml_policy(
    schemes: dict[str, dict[str, dict[str, tuple[int | str | None, int | str | None]]]],
    include_defs: bool,
) -> str:
    lines = [
        '<?xml version="1.0" encoding="utf-8" standalone="yes"?>',
        "<wap-provisioningdoc>",
        '  <characteristic type="MCSF">',
        '    <characteristic type="Power">',
        '      <characteristic type="Policy">',
    ]
    if include_defs:
        lines += [
            '        <characteristic type="Definitions">',
            '          <characteristic type="Processor">',
            '            <characteristic type="HeteroDecreaseThreshold">',
            '              <characteristic type="List">',
        ]
        for k, v in sorted(HETERO_DEC_LIST.items()):
            lines += [
                f'                <characteristic type="{k}">',
                f'                  <parm name="Value" value="{v}" datatype="integer" />',
                "                </characteristic>",
            ]
        lines += [
            "              </characteristic>",
            '              <characteristic type="ListExtended">',
        ]
        for k, v in sorted(HETERO_DEC_EXT.items()):
            lines += [
                f'                <characteristic type="{k}">',
                f'                  <parm name="Value" value="{v}" datatype="binary" />',
                "                </characteristic>",
            ]
        lines += [
            "              </characteristic>",
            "            </characteristic>",
            '            <characteristic type="HeteroIncreaseThreshold">',
            '              <characteristic type="List">',
        ]
        for k, v in sorted(HETERO_INC_LIST.items()):
            lines += [
                f'                <characteristic type="{k}">',
                f'                  <parm name="Value" value="{v}" datatype="integer" />',
                "                </characteristic>",
            ]
        lines += [
            "              </characteristic>",
            '              <characteristic type="ListExtended">',
        ]
        for k, v in sorted(HETERO_INC_EXT.items()):
            lines += [
                f'                <characteristic type="{k}">',
                f'                  <parm name="Value" value="{v}" datatype="binary" />',
                "                </characteristic>",
            ]
        lines += [
            "              </characteristic>",
            "            </characteristic>",
            "          </characteristic>",
            "        </characteristic>",
        ]

    lines += [
        '        <characteristic type="Settings">',
        '          <characteristic type="Processor">',
        '            <characteristic type="SchemePersonality">',
    ]
    for scheme_alias, profiles in schemes.items():
        s_guid = SCHEME_GUIDS[scheme_alias]
        lines.append(f'              <characteristic type="{s_guid}">')
        for prof_alias, settings in profiles.items():
            p_guid = PROFILE_GUIDS[prof_alias]
            lines.append(f'                <characteristic type="{p_guid}">')
            for sname, (ac, dc) in settings.items():
                lines.append(f'                  <characteristic type="{sname}">')
                if ac is not None:
                    lines.append(
                        f'                    <parm name="AcValue" value="{to_provxml_int(sname, ac)}" datatype="integer" />'
                    )
                if dc is not None:
                    lines.append(
                        f'                    <parm name="DcValue" value="{to_provxml_int(sname, dc)}" datatype="integer" />'
                    )
                lines.append("                  </characteristic>")
            lines.append("                </characteristic>")
        lines.append("              </characteristic>")

    lines += [
        "            </characteristic>",
        "          </characteristic>",
        "        </characteristic>",
        "      </characteristic>",
        "    </characteristic>",
        "  </characteristic>",
        "</wap-provisioningdoc>",
    ]
    return "\n".join(lines) + "\n"


def render_provxml_controls() -> str:
    return (
        '<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n'
        "<wap-provisioningdoc>\n"
        '  <characteristic type="MCSF">\n'
        '    <characteristic type="Power">\n'
        '      <characteristic type="Controls">\n'
        f'        <parm name="DefaultOverlayAcPowerScheme" value="{DEFAULT_OVERLAY_BALANCED_GUID}" datatype="string" />\n'
        f'        <parm name="DefaultOverlayDcPowerScheme" value="{DEFAULT_OVERLAY_BALANCED_GUID}" datatype="string" />\n'
        "      </characteristic>\n"
        "    </characteristic>\n"
        "  </characteristic>\n"
        "</wap-provisioningdoc>\n"
    )


def render_customizations_xml(
    base_schemes: dict,
    np05j_schemes: dict,
    legacy_no_park: bool,
) -> str:
    mode_note = "Legacy No-Park 100/100" if legacy_no_park else "KEP5 Unlocked Asymmetric Core Parking 16/0/50"
    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        "<WindowsCustomizations>",
        '  <PackageConfig xmlns="urn:schemas-Microsoft-com:Windows-ICD-Package-Config.v1.0">',
        f"    <ID>{{{PACKAGE_GUID}}}</ID>",
        f"    <Name>{PACKAGE_NAME}</Name>",
        f"    <Version>{PACKAGE_VERSION}</Version>",
        "    <OwnerType>SiliconVendor</OwnerType>",
        "    <Rank>0</Rank>",
        f"    <Notes>Native ZTE REDMAGIC Astra NP05J SM8750P sun 6+2 Oryon Gen 2 PPM Profiles ({mode_note})</Notes>",
        "  </PackageConfig>",
        '  <Settings xmlns="urn:schemas-microsoft-com:windows-provisioning">',
        "    <Customizations>",
        "      <Targets>",
        '        <Target Id="QC_Sun_8750_Base">',
        "          <TargetState>",
        f'            <Condition Name="SocIdentifier" Value="{SOC_PATTERN_BASE}" />',
        "          </TargetState>",
        "        </Target>",
        '        <Target Id="ZTE_NP05J_SM8750P">',
        "          <TargetState>",
        f'            <Condition Name="SocIdentifier" Value="{SOC_PATTERN_NP05J}" />',
        "          </TargetState>",
        "        </Target>",
        "      </Targets>",
    ]

    def emit_variant(target_id: str, schemes: dict, include_defs: bool, include_controls: bool) -> None:
        lines.extend(
            [
                "      <Variant>",
                "        <TargetRefs>",
                f'          <TargetRef Id="{target_id}" />',
                "        </TargetRefs>",
                "        <Settings>",
                "          <Power>",
            ]
        )
        if include_controls:
            lines.extend(
                [
                    "            <Controls>",
                    f"              <DefaultOverlayAcPowerScheme>{DEFAULT_OVERLAY_BALANCED_GUID}</DefaultOverlayAcPowerScheme>",
                    f"              <DefaultOverlayDcPowerScheme>{DEFAULT_OVERLAY_BALANCED_GUID}</DefaultOverlayDcPowerScheme>",
                    "            </Controls>",
                ]
            )
        lines.append("            <Policy>")
        if include_defs:
            lines.extend(
                [
                    "              <Definitions>",
                    "                <Processor>",
                    "                  <HeteroDecreaseThreshold>",
                    "                    <List>",
                ]
            )
            for k, v in sorted(HETERO_DEC_LIST.items()):
                lines.extend([f'                      <Entry Id="{k}">', f"                        <Value>{v}</Value>", "                      </Entry>"])
            lines.extend(["                    </List>", "                    <ListExtended>"])
            for k, v in sorted(HETERO_DEC_EXT.items()):
                lines.extend([f'                      <Entry Id="{k}">', f"                        <Value>{v}</Value>", "                      </Entry>"])
            lines.extend(
                [
                    "                    </ListExtended>",
                    "                  </HeteroDecreaseThreshold>",
                    "                  <HeteroIncreaseThreshold>",
                    "                    <List>",
                ]
            )
            for k, v in sorted(HETERO_INC_LIST.items()):
                lines.extend([f'                      <Entry Id="{k}">', f"                        <Value>{v}</Value>", "                      </Entry>"])
            lines.extend(["                    </List>", "                    <ListExtended>"])
            for k, v in sorted(HETERO_INC_EXT.items()):
                lines.extend([f'                      <Entry Id="{k}">', f"                        <Value>{v}</Value>", "                      </Entry>"])
            lines.extend(
                [
                    "                    </ListExtended>",
                    "                  </HeteroIncreaseThreshold>",
                    "                </Processor>",
                    "              </Definitions>",
                ]
            )

        lines.extend(["              <Settings>", "                <Processor>", "                  <SchemePersonality>"])
        for scheme_alias, profiles in schemes.items():
            lines.append(f'                    <Profile SchemeAlias="{scheme_alias}">')
            for prof_alias, settings in profiles.items():
                lines.append(f'                      <Setting ProfileAlias="{prof_alias}">')
                for sname, (ac, dc) in settings.items():
                    lines.append(f"                        <{sname}>")
                    if ac is not None:
                        lines.append(f"                          <AcValue>{ac}</AcValue>")
                    if dc is not None:
                        lines.append(f"                          <DcValue>{dc}</DcValue>")
                    lines.append(f"                        </{sname}>")
                lines.append("                      </Setting>")
            lines.append("                    </Profile>")
        lines.extend(
            [
                "                  </SchemePersonality>",
                "                </Processor>",
                "              </Settings>",
                "            </Policy>",
                "          </Power>",
                "        </Settings>",
                "      </Variant>",
            ]
        )

    emit_variant("QC_Sun_8750_Base", base_schemes, include_defs=True, include_controls=False)
    emit_variant("ZTE_NP05J_SM8750P", np05j_schemes, include_defs=False, include_controls=True)

    lines.extend(["    </Customizations>", "  </Settings>", "</WindowsCustomizations>"])
    return "\n".join(lines) + "\n"


def audit_legacy_no_park_invariants(provxml_path: Path) -> None:
    root = ET.parse(provxml_path).getroot()
    for ch in root.iter("characteristic"):
        ctype = ch.attrib.get("type", "")
        if ctype in ("CPMinCores", "CPMinCores1", "CPMaxCores", "CPMaxCores1"):
            for parm in ch.findall("parm"):
                val = int(parm.attrib["value"])
                if val != 100:
                    raise AssertionError(
                        f"LEGACY NO-PARK VIOLATION in {provxml_path.name}: {ctype}.{parm.attrib['name']}={val} != 100!"
                    )


def _extract_provxml_map(provxml_path: Path) -> dict[tuple[str, str, str], dict[str, int]]:
    out: dict[tuple[str, str, str], dict[str, int]] = {}
    root = ET.parse(provxml_path).getroot()
    sp = root.find(".//characteristic[@type='SchemePersonality']")
    assert sp is not None, f"Missing SchemePersonality in {provxml_path.name}"
    for scheme_el in sp.findall("characteristic"):
        s_guid = scheme_el.attrib["type"]
        for prof_el in scheme_el.findall("characteristic"):
            p_guid = prof_el.attrib["type"]
            for set_el in prof_el.findall("characteristic"):
                sname = set_el.attrib["type"]
                vals = {p.attrib["name"]: int(p.attrib["value"]) for p in set_el.findall("parm")}
                out[(s_guid, p_guid, sname)] = vals
    return out


def audit_unlocked_kep5_invariants(p0_path: Path, p1_path: Path, p2_path: Path) -> None:
    m0 = _extract_provxml_map(p0_path)
    m1 = _extract_provxml_map(p1_path)

    # 1. Anchor invariant: CPU0 must NEVER be parked (CPMinCores >= 16 everywhere)
    for m, fname in ((m0, p0_path.name), (m1, p1_path.name)):
        for (sg, pg, sname), vals in m.items():
            if sname == "CPMinCores":
                for k, v in vals.items():
                    if v < 16 or v > 100:
                        raise AssertionError(f"Anchor invariant violated in {fname}: {sg}/{pg}/{sname}.{k}={v}")

    bal = SCHEME_GUIDS["Balanced"]
    eco = SCHEME_GUIDS["BetterBatteryLifeOverlay"]
    bpr = SCHEME_GUIDS["BetterPerformanceOverlay"]
    mxp = SCHEME_GUIDS["MaxPerformanceOverlay"]
    dfn = PROFILE_GUIDS["Default"]
    con = PROFILE_GUIDS["Constrained"]
    mmd = PROFILE_GUIDS["Multimedia"]
    utl = PROFILE_GUIDS["Utility"]
    bkg = PROFILE_GUIDS["Background"]

    expected_p0 = {
        (bal, dfn, "CPMinCores"):           {"AcValue": 16,   "DcValue": 16},
        (bal, dfn, "CPMinCores1"):          {"AcValue": 0,    "DcValue": 0},
        (bal, dfn, "CPIncreaseTime"):       {"AcValue": 1,    "DcValue": 2},
        (bal, dfn, "CPDecreaseTime"):       {"AcValue": 2,    "DcValue": 1},
        (bal, dfn, "CpLatencyHintUnpark"):  {"AcValue": 67,   "DcValue": 50},
        (bal, dfn, "CpLatencyHintUnpark1"): {"AcValue": 50,   "DcValue": 0},
        (bal, dfn, "SoftParkLatency"):      {"AcValue": 1000, "DcValue": 1000},
        (bal, dfn, "PerfTimeCheck"):        {"AcValue": 25,   "DcValue": 30},
        (bal, dfn, "PerfBoostMode"):        {"AcValue": 3,    "DcValue": 3},
        (bal, dfn, "PerfIncreasePolicy"):   {"AcValue": 0,    "DcValue": 0},
        (bal, dfn, "PerfIncreasePolicy1"):  {"AcValue": 0,    "DcValue": 0},
        (bal, dfn, "PerfLatencyHint"):      {"AcValue": 62,   "DcValue": 55},
        (bal, dfn, "PerfLatencyHint1"):     {"AcValue": 35,   "DcValue": 25},
        (bal, dfn, "MaxPerformance1"):      {"AcValue": 100,  "DcValue": 88},
        (bal, mmd, "PerfLatencyHint"):      {"AcValue": 55,   "DcValue": 55},
        (bal, mmd, "PerfLatencyHint1"):     {"AcValue": 0,    "DcValue": 0},
        (bal, mmd, "MaxFrequency"):         {"AcValue": 1900, "DcValue": 1700},
        (bal, mmd, "MaxFrequency1"):        {"AcValue": 1500, "DcValue": 1200},
        (bal, mmd, "CPMaxCores1"):          {"AcValue": 50,   "DcValue": 0},
        (bal, utl, "CPMaxCores1"):          {"AcValue": 0,    "DcValue": 0},
        (bal, bkg, "CPMaxCores1"):          {"AcValue": 0,    "DcValue": 0},
        (bal, con, "CPMinCores"):           {"AcValue": 16,   "DcValue": 16},
        (bal, con, "CPMinCores1"):          {"AcValue": 0,    "DcValue": 0},
        (bal, con, "CPMaxCores1"):          {"AcValue": 50,   "DcValue": 50},
        (eco, dfn, "CPMinCores"):           {"AcValue": 16,   "DcValue": 16},
        (eco, dfn, "CPMinCores1"):          {"AcValue": 0,    "DcValue": 0},
        (eco, dfn, "CPMaxCores1"):          {"AcValue": 50,   "DcValue": 50},
        (eco, dfn, "CpLatencyHintUnpark"):  {"AcValue": 50,   "DcValue": 33},
        (eco, dfn, "CpLatencyHintUnpark1"): {"AcValue": 0,    "DcValue": 0},
        (eco, dfn, "SoftParkLatency"):      {"AcValue": 1000, "DcValue": 1000},
        (eco, dfn, "PerfBoostMode"):        {"AcValue": 0,    "DcValue": 0},
        (bpr, dfn, "CPMinCores"):           {"AcValue": 33,   "DcValue": 16},
        (bpr, dfn, "CPMinCores1"):          {"AcValue": 0,    "DcValue": 0},
        (bpr, dfn, "CpLatencyHintUnpark"):  {"AcValue": 83,   "DcValue": 67},
        (bpr, dfn, "CpLatencyHintUnpark1"): {"AcValue": 50,   "DcValue": 50},
        (bpr, dfn, "SoftParkLatency"):      {"AcValue": 1000, "DcValue": 1000},
        (bpr, dfn, "PerfTimeCheck"):        {"AcValue": 20,   "DcValue": 25},
        (bpr, dfn, "PerfBoostMode"):        {"AcValue": 3,    "DcValue": 3},
        (mxp, dfn, "CPMinCores"):           {"AcValue": 100,  "DcValue": 33},
        (mxp, dfn, "CPMinCores1"):          {"AcValue": 100,  "DcValue": 0},
        (mxp, dfn, "CpLatencyHintUnpark1"): {"AcValue": 100,  "DcValue": 50},
        (mxp, dfn, "SoftParkLatency"):      {"AcValue": 1000, "DcValue": 1000},
        (mxp, dfn, "PerfBoostMode"):        {"AcValue": 1,    "DcValue": 3},
        (mxp, dfn, "MinPerformance"):       {"AcValue": 5,    "DcValue": 0},
    }
    for key, exp in expected_p0.items():
        got = m0.get(key)
        if got != exp:
            raise AssertionError(f"Unlocked PPKG mismatch in {p0_path.name} for {key}: got={got} expected={exp}")

    expected_p1 = {
        (bal, dfn, "CPMinCores"):           {"AcValue": 16,   "DcValue": 16},
        (bal, dfn, "CPMinCores1"):          {"AcValue": 0,    "DcValue": 0},
        (bal, dfn, "PerfTimeCheck"):        {"AcValue": 25,   "DcValue": 30},
        (bal, dfn, "PerfLatencyHint"):      {"AcValue": 62,   "DcValue": 55},
        (bal, dfn, "SoftParkLatency"):      {"AcValue": 1000, "DcValue": 1000},
        (eco, dfn, "CPMinCores"):           {"AcValue": 16,   "DcValue": 16},
        (eco, dfn, "CPMinCores1"):          {"AcValue": 0,    "DcValue": 0},
        (eco, dfn, "CPMaxCores1"):          {"AcValue": 50,   "DcValue": 50},
        (bpr, dfn, "CPMinCores"):           {"AcValue": 33,   "DcValue": 16},
        (bpr, dfn, "CPMinCores1"):          {"AcValue": 0,    "DcValue": 0},
        (mxp, dfn, "CPMinCores"):           {"AcValue": 100,  "DcValue": 33},
        (mxp, dfn, "CPMinCores1"):          {"AcValue": 100,  "DcValue": 0},
    }
    for key, exp in expected_p1.items():
        got = m1.get(key)
        if got != exp:
            raise AssertionError(f"Unlocked PPKG mismatch in {p1_path.name} for {key}: got={got} expected={exp}")

    # Verify Native Windows Balanced default overlay on BOTH AC and DC in 2__Power_Controls.provxml
    croot = ET.parse(p2_path).getroot()
    ctrl_parms = {p.attrib["name"]: p.attrib["value"] for p in croot.findall(".//characteristic[@type='Controls']/parm")}
    assert ctrl_parms.get("DefaultOverlayAcPowerScheme") == DEFAULT_OVERLAY_BALANCED_GUID, f"Bad AC overlay: {ctrl_parms}"
    assert ctrl_parms.get("DefaultOverlayDcPowerScheme") == DEFAULT_OVERLAY_BALANCED_GUID, f"Bad DC overlay: {ctrl_parms}"


def build_ppkg(output_path: Path, keep_tree: Path | None = None, legacy_no_park: bool = False) -> None:
    wimlib = shutil.which("wimlib-imagex")
    if not wimlib:
        raise RuntimeError("wimlib-imagex not found in PATH")

    base_schemes = make_legacy_no_park_schemes(BASE_SCHEMES) if legacy_no_park else BASE_SCHEMES
    np05j_schemes = make_legacy_no_park_schemes(NP05J_OVERRIDE_SCHEMES) if legacy_no_park else NP05J_OVERRIDE_SCHEMES

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ppkg8750_") as tmp:
        root = Path(tmp) / "tree"
        # 1. CommonSettings (exact Qualcomm layout)
        write_xml(
            root / "CommonSettings" / "CommonSettings.xml",
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<Elements Type="CommonSettings">\n'
            '  <Element Index="1">\n'
            "  </Element>\n"
            "</Elements>\n",
            bom=False,
        )
        write_xml(
            root / "CommonSettings" / "1" / "AnswerFile.xml",
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<Settings xmlns="urn:schemas-microsoft-com:windows-provisioning" />\n',
            bom=True,
        )

        # 2. Multivariant container
        write_xml(
            root / "Multivariant" / "Multivariant.xml",
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<Elements Type="Multivariant">\n'
            '  <Element Index="0">\n'
            "  </Element>\n"
            "</Elements>\n",
            bom=False,
        )
        write_xml(
            root / "Multivariant" / "0" / "customizations.xml",
            render_customizations_xml(base_schemes, np05j_schemes, legacy_no_park),
            bom=True,
        )
        write_xml(
            root / "Multivariant" / "0" / "MasterDatastore.xml",
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<ConfigurationSourceList Version="1.0">\n'
            '  <ConfigurationSource Name="RunTime" Path="$(_prov)\\RunTime.xml">\n'
            "    <EventList>\n"
            '      <Event Name="RunTime" />\n'
            "    </EventList>\n"
            "  </ConfigurationSource>\n"
            "</ConfigurationSourceList>\n",
            bom=True,
        )
        write_xml(
            root / "Multivariant" / "0" / "Prov" / "RunTime.xml",
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<ConfigurationSource Version="1.0">\n'
            f'  <ConfigurationSet Type="provxml" SettingsGroup="{SETTINGS_GROUP_BASE}" Data="$(_prov)\\RunTime\\0__Power_Policy.provxml" SocIdentifier="{SOC_PATTERN_BASE}" />\n'
            f'  <ConfigurationSet Type="provxml" SettingsGroup="{SETTINGS_GROUP_NP05J}" Data="$(_prov)\\RunTime\\1__Power_Policy.provxml" SocIdentifier="{SOC_PATTERN_NP05J}" />\n'
            f'  <ConfigurationSet Type="provxml" SettingsGroup="{SETTINGS_GROUP_CTRL}" Data="$(_prov)\\RunTime\\2__Power_Controls.provxml" SocIdentifier="{SOC_PATTERN_NP05J}" />\n'
            "</ConfigurationSource>\n",
            bom=True,
        )
        p0 = root / "Multivariant" / "0" / "Prov" / "RunTime" / "0__Power_Policy.provxml"
        p1 = root / "Multivariant" / "0" / "Prov" / "RunTime" / "1__Power_Policy.provxml"
        p2 = root / "Multivariant" / "0" / "Prov" / "RunTime" / "2__Power_Controls.provxml"
        write_xml(p0, render_provxml_policy(base_schemes, include_defs=True), bom=True)
        write_xml(p1, render_provxml_policy(np05j_schemes, include_defs=False), bom=True)
        write_xml(p2, render_provxml_controls(), bom=True)

        # Strict XML parse + Core Parking invariant checks on EVERY generated XML file
        xml_files = sorted(root.rglob("*.xml")) + sorted(root.rglob("*.provxml"))
        for xf in xml_files:
            ET.parse(xf)
        if legacy_no_park:
            audit_legacy_no_park_invariants(p0)
            audit_legacy_no_park_invariants(p1)
        else:
            audit_unlocked_kep5_invariants(p0, p1, p2)

        if keep_tree is not None:
            if keep_tree.exists():
                shutil.rmtree(keep_tree)
            shutil.copytree(root, keep_tree)

        if output_path.exists():
            output_path.unlink()

        subprocess.run(
            [
                wimlib,
                "capture",
                str(root),
                str(output_path),
                PACKAGE_NAME,
                "",
                "--compress=XPRESS",
                "--chunk-size=32K",
                "--no-acls",
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # Stamp exact Windows ProvEngine WIM XML metadata properties
        notes = (
            f"VERSION=10.0.26100.1;Source=CLI;;TargetSkus=Invalid;"
            f"EncryptPackage=False;SignPackage=False;PackageID={PACKAGE_GUID};"
        )
        props = {
            "NAME": PACKAGE_NAME,
            "DESCRIPTION": "",
            "NOTES": notes,
            "AUTHOR": "NP05J-WoA",
            "VERSION": PACKAGE_VERSION,
            "ALTITUDE": PACKAGE_ALTITUDE,
            "RESETCLEAR": "0",
            "PACKAGEID": f"{{{PACKAGE_GUID}}}",
        }
        info_cmd = [wimlib, "info", str(output_path), "1"]
        for k, v in props.items():
            info_cmd.append(f"--image-property={k}={v}")
        subprocess.run(info_cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        # Verify WIM integrity
        subprocess.run([wimlib, "verify", str(output_path)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    sha = hashlib.sha256(output_path.read_bytes()).hexdigest()
    mode_tag = "LEGACY-NO-PARK(100/100)" if legacy_no_park else "UNLOCKED-KEP5(16/0/50)"
    print(f"[OK] Built {output_path} ({output_path.stat().st_size} bytes) [{mode_tag}]")
    print(f"     SHA-256: {sha}")
    print(f"     HeteroInc: {HETERO_INC_LIST} | Ext10={HETERO_INC_EXT[10]}")
    print(f"     HeteroDec: {HETERO_DEC_LIST} | Ext10={HETERO_DEC_EXT[10]}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build native ZTE sun SM8750P PPMSettings-8750Profiles.wd.ppkg")
    ap.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "out" / "ppmsettings_8750" / "PPMSettings-8750Profiles.wd.ppkg",
        help="Output .ppkg path",
    )
    ap.add_argument("--keep-tree", type=Path, default=None, help="Optional directory to keep expanded XML tree")
    ap.add_argument(
        "--legacy-no-park",
        action="store_true",
        help="Build legacy 100/100 no-park table for non-KEP5 UEFI builds",
    )
    args = ap.parse_args()
    build_ppkg(args.output, args.keep_tree, legacy_no_park=args.legacy_no_park)
    return 0


if __name__ == "__main__":
    sys.exit(main())
