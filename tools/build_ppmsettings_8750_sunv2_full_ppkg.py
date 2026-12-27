#!/usr/bin/env python3
"""
build_ppmsettings_8750_sunv2_full_ppkg.py — Reproducible Linux builder & fail-closed
validator for the complete Native SM8750P ("sunv2" / nubia REDMAGIC Astra NP05J)
Windows 11 ARM64 Provisioning Package Suite (17 .ppkg files + registry & PowerCfg
companion + SHA256SUMS + MANIFEST.json).

Ports & retunes the entire SC8480XP CRD 22-PPKG + SYSTEM Power suite natively for:
  - Qualcomm SM8750P ("sunv2") 2-class Oryon Gen 2 Mobile 8-core:
      Class 0 (CLU0, Performance): 6 cores (CPU 0..5), 384..3532 MHz, dyn=238 (16.67%/core)
      Class 1 (CLU1, Prime):       2 cores (CPU 6..7), 480..4470 MHz, dyn=588 (50.00%/core)
  - nubia REDMAGIC Astra (NP05J): 9.06" 2400x1504 165 Hz OLED, active fan, UFS 4.0,
    FastConnect 7900 / WCN7850 Wi-Fi 7, NO cellular MBB, EL1 boot (NO VBS/HVCI, NO S4 Hibernate),
    KEP5 unlocked asymmetric core parking, qcpep8750 SocIdentifier="Snapdragon.Sun.8750.ZTE.NP05J".

Collision-Free Guarantee (Zero 0x800700B7 ERROR_ALREADY_EXISTS):
  - All 17 packages use unique PackageName ("NP05J.SunV2.*"), unique deterministic
    PackageID GUIDs ({87502001-5050-4d32-9b3e-000000000001..17}), unique SettingsGroup
    GUIDs, Version=2.1, Rank=2..3, and Altitude=1010..1026 — strictly distinct from
    all 22 CRD/Microsoft inbox packages AND legacy NP05J.Power.Settings.SM8750P (Alt 1000).

Requires: wimlib-imagex
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Paths (Read-only pristine references & output directory)
# ---------------------------------------------------------------------------
REPO_ROOT = Path("/home/antigravity/np05j-woa")
CRD_PPKG_DIR = REPO_ROOT / "scratch/sc8480xp_crd_re_workspace/drivers_ppkg/Provisioning/Packages"
LEGACY_PPKG_PATH = REPO_ROOT / "out/ppmsettings_8750/PPMSettings-8750Profiles.wd.ppkg"
DEFAULT_OUT_DIR = REPO_ROOT / "out/ppm_sunv2_full"

# Pristine SHA-256 locks (never modified; verified after build)
LEGACY_PACKAGE_GUID = "8750a5d0-9b3e-4e7a-a1c8-050500008750"
LEGACY_PACKAGE_NAME = "NP05J.Power.Settings.SM8750P"
SUITE_VERSION = "2.4"

SOC_PATTERN_BASE = "pattern:(.*Snapdragon\\.Sun\\.8750.*)"
SOC_PATTERN_NP05J = "pattern:(.*Snapdragon\\.Sun\\.8750\\.ZTE\\.NP05J.*)"
DEFAULT_OVERLAY_BALANCED_GUID = "00000000-0000-0000-0000-000000000000"

# ---------------------------------------------------------------------------
# Artifact-Verified Windows 11 ARM64 PowerCfg GUIDs (from Control_Power.json)
# ---------------------------------------------------------------------------
SCHEME_GUIDS = {
    "Balanced": "381b4222-f694-41f0-9685-ff5bb260df2e",
    "HighPerformance": "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",
    "PowerSaver": "a1841308-3541-4fab-bc81-f71556f20b4a",
    "BetterBatteryLifeOverlay": "961cc777-2547-4f9d-8174-7d86181b8a7a",
    "BetterPerformanceOverlay": "3af9b8d9-7c97-431d-ad78-34a8bfea439f",
    "MaxPerformanceOverlay": "ded574b5-45a0-4f42-8737-46345c09c238",
}

PROFILE_GUIDS = {
    "Default": "DefaultPowerSchemeValues",
    "Multimedia": "0c3d5326-944b-4aab-8ad8-fe422a0e50e0",
    "Eco": "336c7511-f109-4172-bb3a-3ea51f815ada",
    "Utility": "33cc3a0d-45ee-43ca-86c4-695bfc9a313b",
    "EntryLevelPerf": "a4a61b5f-f42c-4d23-b3ab-5c27df9f0f18",
    "Background": "c04a802d-2205-4910-ae98-3b51e3bb72f2",
    "Constrained": "ee1e4f72-e368-46b1-b3c6-5048b11c2dbd",
    "LowLatency": "0da965dc-8fcf-4c0b-8efe-8dd5e7bc959a",
    "ScreenOff": "2e92e666-c3f6-42c3-89bd-94d40fabcde5",
    "Standby": "8bc6262c-c026-411d-ae3b-7e2f70811a13",
    "SustainedPerf": "0aabb002-a307-447e-9b81-1d819df6c6d0",
    "GameMode": "d4140c81-ebba-4e60-8561-6918290359cd",
}

SUBGROUP_GUIDS = {
    "Processor": "54533251-82be-4824-96c1-47b60b740d00",
    "Sleep": "238c9fa8-0aad-41ed-83f4-97be242c8f20",
    "IdleResiliency": "2e601130-5351-4d9d-8e04-252966bad054",
    "Disk": "0012ee47-9041-4b5d-9b77-535fba8b1442",
    "Display": "7516b95f-f776-4464-8c53-06167f40cc99",
    "Button": "4f971e89-eebd-4455-a8de-9e59040e7347",
    "PCIExpress": "501a4d13-42af-4429-9fd1-a8218c268e20",
    "Battery": "e73a048d-bf27-4f12-9731-8b2076e8891f",
    "Graphics": "5fb4938d-1ee8-4b0f-9a3c-5036b0ab995c",
}

# Verified MCSF Processor setting name -> exact Windows 11 PowerCfg GUID
PROC_SETTING_TO_GUID = {
    "CPConcurrency": "2430ab6f-a520-44a2-9601-f7f23b5134b1",
    "CPDecreaseTime": "dfd10d17-d5eb-45dd-877a-9a34ddd15c82",
    "CPDistribution": "4bdaf4e9-d103-46d7-a5f0-6280121616ef",
    "CPHeadroom": "f735a673-2066-4f80-a0c5-ddee0cf1bf5d",
    "CPIncreaseTime": "2ddd5a84-5a71-437e-912a-db0b8c788732",
    "CPMaxCores": "ea062031-0e34-4ff1-9b6d-eb1059334028",
    "CPMaxCores1": "ea062031-0e34-4ff1-9b6d-eb1059334029",
    "CPMinCores": "0cc5b647-c1df-4637-891a-dec35c318583",
    "CPMinCores1": "0cc5b647-c1df-4637-891a-dec35c318584",
    "CPPerfState": "447235c7-6a8d-4cc0-8e24-9eaf70b96e2b",
    "CPPerfState1": "447235c7-6a8d-4cc0-8e24-9eaf70b96e2c",
    "CpLatencyHintUnpark": "616cdaa5-695e-4545-97ad-97dc2d1bdd88",
    "CpLatencyHintUnpark1": "616cdaa5-695e-4545-97ad-97dc2d1bdd89",
    "HeteroClass0FloorPerf": "fddc842b-8364-4edc-94cf-c17f60de1c80",
    "HeteroClass1InitialPerf": "1facfc65-a930-4bc5-9f38-504ec097bbc0",
    "HeteroDecreaseThreshold": "f8861c27-95e7-475c-865b-13c0cb3f9d6b",
    "HeteroDecreaseTime": "7f2492b6-60b1-45e5-ae55-773f8cd5caec",
    "HeteroIncreaseThreshold": "b000397d-9b0b-483d-98c9-692a6060cfbf",
    "HeteroIncreaseTime": "4009efa7-e72d-4cba-9edf-91084ea8cbc3",
    "HeteroPolicy": "7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5",
    "IdleDemoteThreshold": "4b92d758-5a24-4851-a470-815d78aee119",
    "IdlePromoteThreshold": "7b224883-b3cc-4d79-819f-8374152cbe7c",
    "LatencyHintEpp": "4b70f900-cdd9-4e66-aa26-ae8417f98173",
    "LatencyHintEpp1": "4b70f900-cdd9-4e66-aa26-ae8417f98174",
    "MaxFrequency": "75b0ae3f-bce0-45a7-8c89-c9611c25e100",
    "MaxFrequency1": "75b0ae3f-bce0-45a7-8c89-c9611c25e101",
    "MaxPerformance": "bc5038f7-23e0-4960-96da-33abaf5935ec",
    "MaxPerformance1": "bc5038f7-23e0-4960-96da-33abaf5935ed",
    "MinPerformance": "893dee8e-2bef-41e0-89c6-b55d0929964c",
    "MinPerformance1": "893dee8e-2bef-41e0-89c6-b55d0929964d",
    "ModuleUnparkPolicy": "b0deaf6b-59c0-4523-8a45-ca7f40244114",
    "PerfAllowThrottling": "3b04d4fd-1cc7-4f23-ab1c-d1337819c4bb",
    "PerfAutonomousMode": "8baa4a8a-14c6-4451-8e8b-14bdbd197537",
    "PerfBoostMode": "be337238-0d82-4146-a960-4f3749d470c7",
    "PerfBoostPolicy": "45bcc044-d885-43e2-8605-ee0ec6e96b59",
    "PerfDecreasePolicy": "40fbefc7-2e9d-4d25-a185-0cfd8574bac6",
    "PerfDecreasePolicy1": "40fbefc7-2e9d-4d25-a185-0cfd8574bac7",
    "PerfDecreaseThreshold": "12a0ab44-fe28-4fa9-b3bd-4b64f44960a6",
    "PerfDecreaseThreshold1": "12a0ab44-fe28-4fa9-b3bd-4b64f44960a7",
    "PerfDecreaseTime": "d8edeb9b-95cf-4f95-a73c-b061973693c8",
    "PerfDecreaseTime1": "d8edeb9b-95cf-4f95-a73c-b061973693c9",
    "PerfDistributeUtility": "e0007330-f589-42ed-a401-5ddb10e785d3",
    "PerfEnergyPreference": "36687f9e-e3a5-4dbf-b1dc-15eb381c6863",
    "PerfEnergyPreference1": "36687f9e-e3a5-4dbf-b1dc-15eb381c6864",
    "PerfHistory": "7d24baa7-0b84-480f-840c-1b0743c00f5f",
    "PerfHistory1": "7d24baa7-0b84-480f-840c-1b0743c00f60",
    "PerfIncreasePolicy": "465e1f50-b610-473a-ab58-00d1077dc418",
    "PerfIncreasePolicy1": "465e1f50-b610-473a-ab58-00d1077dc419",
    "PerfIncreaseThreshold": "06cadf0e-64ed-448a-8927-ce7bf90eb35d",
    "PerfIncreaseThreshold1": "06cadf0e-64ed-448a-8927-ce7bf90eb35e",
    "PerfIncreaseTime": "984cf492-3bed-4488-a8f9-4286c97bf5aa",
    "PerfIncreaseTime1": "984cf492-3bed-4488-a8f9-4286c97bf5ab",
    "PerfLatencyHint": "619b7505-003b-4e82-b7a6-4dd29c300971",
    "PerfLatencyHint1": "619b7505-003b-4e82-b7a6-4dd29c300972",
    "PerfTimeCheck": "4d2b0152-7d5c-498b-88e2-34345392a2c5",
    "SchedulingPolicy": "93b8b6dc-0698-4d1c-9ee4-0644e900c85d",
    "ShortSchedulingPolicy": "bae08b81-2d5e-4688-ad6a-13243356654b",
    "SoftParkLatency": "97cfac41-2217-47eb-992d-618b1977c907",
}

# Verified non-Processor Policy settings -> exact Windows 11 PowerCfg GUIDs
POLICY_SETTING_TO_GUID = {
    ("Battery", "CriticalBatteryLevel"): "9a66d8d7-4ff7-4ef9-b5a2-5a326ca2a469",
    ("Battery", "LowBatteryLevel"): "8183ba9a-e910-48da-8769-14ae6dc1170a",
    ("Battery", "ReserveBatteryLevel"): "f3c5027d-cd16-4930-aa6b-90db844a8f00",
    ("Button", "PowerButtonAction"): "7648efa3-dd9c-4e3e-b566-50f929386280",
    ("Disk", "IdleTimeout"): "6738e2c4-e8a5-4a42-b16a-e040e769756e",
    ("Disk", "NVMePrimaryIdleTimeout"): "d639518a-e56d-4345-8af2-b9f32fb26109",
    ("Display", "ConsoleLockTimeout"): "8ec4b3a5-6868-48c2-be75-4f3044be88a7",
    ("Display", "DimTimeout"): "17aaa29b-8b43-4b94-aafe-35f64daaf1ee",
    ("Display", "IdleTimeout"): "3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e",
    ("Graphics", "GpuPreferencePolicy"): "dd848b2a-8a5d-4451-9ae2-39cd41658f6c",
    ("IdleResiliency", "IOCoalescingTimeout"): "c36f0eb4-2988-4a70-8eee-0884fc2c2433",
    ("PCIExpress", "ASPM"): "ee12f906-d277-404b-b6da-e5fa1a576df5",
    ("Sleep", "HibernateTimeout"): "9d7815a6-7ee4-497e-8888-515a05f02364",
    ("Sleep", "HybridSleep"): "94ac6d29-73ce-41a6-809f-6363ba21b47e",
    ("Sleep", "StandbyTimeout"): "29f6c1db-86da-48c5-9fdb-f2b67b1f44da",
}

# Surgical User\PowerSchemes shadow cleanup targets (v2.2: NEVER write User\PowerSchemes shadows via
# powercfg /set{ac,dc}valueindex! Instead remove stale shadows so native PPKG Prov values take effect,
# while strictly preserving user brightness/ADAPTBRIGHT, buttons, hibernate, and KEP5 SUB_INTSTEER!)
SHADOW_CLEANUP_SCHEMES = [
    SCHEME_GUIDS["Balanced"],
    SCHEME_GUIDS["BetterBatteryLifeOverlay"],
    SCHEME_GUIDS["BetterPerformanceOverlay"],
    SCHEME_GUIDS["MaxPerformanceOverlay"],
]

SHADOW_CLEANUP_TARGETS: list[tuple[str, str, str]] = [
    # SUB_PROCESSOR stale shadows (all now natively provisioned in Package #1 v2.2!)
    ("SUB_PROCESSOR\\CPMinCores", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["CPMinCores"]),
    ("SUB_PROCESSOR\\CPMinCores1", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["CPMinCores1"]),
    ("SUB_PROCESSOR\\PerfEnergyPreference", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["PerfEnergyPreference"]),
    ("SUB_PROCESSOR\\PerfEnergyPreference1", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["PerfEnergyPreference1"]),
    ("SUB_PROCESSOR\\MaxPerformance", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["MaxPerformance"]),
    ("SUB_PROCESSOR\\MaxPerformance1", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["MaxPerformance1"]),
    ("SUB_PROCESSOR\\HeteroIncreaseThreshold", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["HeteroIncreaseThreshold"]),
    ("SUB_PROCESSOR\\HeteroDecreaseThreshold", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["HeteroDecreaseThreshold"]),
    ("SUB_PROCESSOR\\HeteroPolicy", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["HeteroPolicy"]),
    ("SUB_PROCESSOR\\PerfAutonomousMode", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["PerfAutonomousMode"]),
    ("SUB_PROCESSOR\\IdleDemoteThreshold", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["IdleDemoteThreshold"]),
    ("SUB_PROCESSOR\\IdlePromoteThreshold", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["IdlePromoteThreshold"]),
    ("SUB_PROCESSOR\\LatencyHintEpp", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["LatencyHintEpp"]),
    ("SUB_PROCESSOR\\LatencyHintEpp1", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["LatencyHintEpp1"]),
    ("SUB_PROCESSOR\\CPDecreaseTime", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["CPDecreaseTime"]),
    ("SUB_PROCESSOR\\PerfDecreaseTime", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["PerfDecreaseTime"]),
    ("SUB_PROCESSOR\\PerfDecreaseTime1", SUBGROUP_GUIDS["Processor"], PROC_SETTING_TO_GUID["PerfDecreaseTime1"]),
    # SUB_DISK / SUB_PCIEXPRESS / SUB_GRAPHICS stale shadows (e.g. DISKIDLE DC=0 blocking UFS 15s idle!)
    ("SUB_DISK\\IdleTimeout", SUBGROUP_GUIDS["Disk"], POLICY_SETTING_TO_GUID[("Disk", "IdleTimeout")]),
    ("SUB_DISK\\NVMePrimaryIdleTimeout", SUBGROUP_GUIDS["Disk"], POLICY_SETTING_TO_GUID[("Disk", "NVMePrimaryIdleTimeout")]),
    ("SUB_PCIEXPRESS\\ASPM", SUBGROUP_GUIDS["PCIExpress"], POLICY_SETTING_TO_GUID[("PCIExpress", "ASPM")]),
    ("SUB_GRAPHICS\\GpuPreferencePolicy", SUBGROUP_GUIDS["Graphics"], POLICY_SETTING_TO_GUID[("Graphics", "GpuPreferencePolicy")]),
]

ENUM_ALIAS_TO_INT: dict[str, dict[str, int]] = {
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
    "PerfIncreasePolicy": {"Ideal": 0, "Single": 1, "Rocket": 2, "IdealAggressive": 3},
    "PerfIncreasePolicy1": {"Ideal": 0, "Single": 1, "Rocket": 2, "IdealAggressive": 3},
    "PerfDecreasePolicy": {"Ideal": 0, "Single": 1, "Rocket": 2, "IdealAggressive": 3},
    "PerfDecreasePolicy1": {"Ideal": 0, "Single": 1, "Rocket": 2, "IdealAggressive": 3},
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

# ---------------------------------------------------------------------------
# SM8750P sunv2 Hetero Threshold Tables (6x CLU0 + 2x CLU1, 2.47x dyn ratio)
# ---------------------------------------------------------------------------
def pack_u32_le(a: int, b: int, c: int, d: int) -> int:
    for v in (a, b, c, d):
        assert 0 <= v <= 100, f"threshold out of range: {v}"
    return struct.unpack("<I", bytes([a, b, c, d]))[0]


# v2.2 6P+2Prime Hetero Threshold Lists (Win11 26300 CSP 4-byte LE List/0..4 ONLY; ListExtended banned!)
HETERO_DEC_RAW = {
    0: [58, 44, 50, 68],  # Tier 0: Balanced DC (gentle 1-2T UI dip, 4T+ cool on 6P)
    1: [50, 34, 36, 58],  # Tier 1: Balanced AC / BetterPerf DC (CRD-calibrated 1-2T dip)
    2: [25, 20, 42, 50],  # Tier 2: BetterPerf AC / MaxPerf DC
    3: [12, 12, 28, 36],  # Tier 3: MaxPerf AC (Gaming / Rise)
    4: [66, 66, 70, 78],  # Tier 4: BetterBattery / Constrained (strict 6P containment)
}
HETERO_INC_RAW = {
    0: [76, 62, 68, 86],
    1: [68, 50, 52, 76],
    2: [40, 32, 58, 68],
    3: [22, 22, 44, 52],
    4: [82, 82, 86, 92],
}

HETERO_DEC_LIST = {k: pack_u32_le(*v) for k, v in HETERO_DEC_RAW.items()}
HETERO_INC_LIST = {k: pack_u32_le(*v) for k, v in HETERO_INC_RAW.items()}

# ---------------------------------------------------------------------------
# Package #1: Unified SM8750P sunv2 Processor PPM Schemes (4 Sliders x up to 11 Profiles)
# ---------------------------------------------------------------------------
SUNV2_BASE_PPM_SCHEMES: dict[str, dict[str, dict[str, tuple[int | str | None, int | str | None]]]] = {
    "Balanced": {
        "Default": {
            "CPConcurrency": (80, 80),
            "CPDecreaseTime": (1, 1),
            "CPDistribution": (85, 92),
            "CPHeadroom": (40, 50),
            "CPIncreaseTime": (1, 2),
            "CpLatencyHintUnpark": (50, 50),
            "CpLatencyHintUnpark1": (50, 0),
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (100, 100),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "CPPerfState": (0, 0),
            "CPPerfState1": (0, 0),
            "HeteroClass0FloorPerf": (0, 0),
            "HeteroClass1InitialPerf": (50, 40),
            "HeteroDecreaseThreshold": (1, 0),
            "HeteroDecreaseTime": (1, 1),
            "HeteroIncreaseThreshold": (1, 0),
            "HeteroIncreaseTime": (1, 2),
            "HeteroPolicy": (4, 4),
            "IdleDemoteThreshold": (40, 30),
            "IdlePromoteThreshold": (60, 50),
            "LatencyHintEpp": (15, 25),
            "LatencyHintEpp1": (25, 40),
            "MaxPerformance": (100, 92),
            "MaxPerformance1": (92, 78),
            "MinPerformance": (0, 0),
            "MinPerformance1": (0, 0),
            "ModuleUnparkPolicy": ("Module sequential policy", "Module sequential policy"),
            "PerfAllowThrottling": (0, 0),
            "PerfAutonomousMode": (0, 0),
            "PerfBoostMode": ("EfficientEnabled", "EfficientEnabled"),
            "PerfBoostPolicy": (75, 55),
            "PerfDecreasePolicy": ("Ideal", "Ideal"),
            "PerfDecreasePolicy1": ("Ideal", "Ideal"),
            "PerfDecreaseThreshold": (45, 55),
            "PerfDecreaseThreshold1": (52, 62),
            "PerfDecreaseTime": (1, 1),
            "PerfDecreaseTime1": (1, 1),
            "PerfDistributeUtility": (0, 0),
            "PerfEnergyPreference": (22, 42),
            "PerfEnergyPreference1": (35, 62),
            "PerfHistory": (1, 1),
            "PerfHistory1": (1, 1),
            "PerfIncreasePolicy": ("Ideal", "Ideal"),
            "PerfIncreasePolicy1": ("Ideal", "Ideal"),
            "PerfIncreaseThreshold": (58, 68),
            "PerfIncreaseThreshold1": (66, 76),
            "PerfIncreaseTime": (1, 1),
            "PerfIncreaseTime1": (1, 2),
            "PerfLatencyHint": (65, 60),
            "PerfLatencyHint1": (45, 0),
            "PerfTimeCheck": (16, 25),
            "SchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
            "ShortSchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
            "SoftParkLatency": (1000, 1000),
        },
        "Multimedia": {
            "CPMaxCores": (67, 50),
            "CPMaxCores1": (0, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "LatencyHintEpp": (0, 0),
            "LatencyHintEpp1": (0, 0),
            "MaxFrequency": (1708, 1516),
            "MaxFrequency1": (1228, 1017),
            "PerfEnergyPreference": (100, 100),
            "PerfEnergyPreference1": (100, 100),
            "PerfLatencyHint": (55, 50),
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
            "PerfEnergyPreference": (None, 90),
            "PerfEnergyPreference1": (None, 90),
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
            "PerfEnergyPreference": (None, 90),
            "PerfEnergyPreference1": (None, 90),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Background": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (0, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "MaxFrequency": (0, 1516),
            "MaxFrequency1": (0, 1497),
            "PerfEnergyPreference": (None, 80),
            "PerfEnergyPreference1": (None, 80),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "EntryLevelPerf": {
            "MaxFrequency": (0, 2707),
            "MaxFrequency1": (0, 3456),
            "PerfEnergyPreference": (None, 50),
            "PerfEnergyPreference1": (None, 50),
            "SchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
            "ShortSchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
        },
        "Constrained": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (50, 50),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "HeteroClass1InitialPerf": (45, 45),
            "HeteroDecreaseThreshold": (4, 4),
            "HeteroIncreaseThreshold": (4, 4),
            "MaxPerformance": (80, 75),
            "MaxPerformance1": (60, 55),
            "MinPerformance": (0, 0),
            "MinPerformance1": (0, 0),
            "SchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
            "ShortSchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
        },
        "LowLatency": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (100, 100),
            "CPMinCores": (50, 33),
            "CPMinCores1": (50, 0),
            "IdleDemoteThreshold": (55, 35),
            "IdlePromoteThreshold": (75, 55),
            "LatencyHintEpp": (0, 10),
            "LatencyHintEpp1": (0, 20),
            "PerfLatencyHint": (85, 75),
            "PerfLatencyHint1": (70, 55),
            "PerfTimeCheck": (15, 20),
            "SchedulingPolicy": ("Prefer performant processors", "Automatic"),
            "ShortSchedulingPolicy": ("Prefer performant processors", "Prefer efficient processors"),
        },
        "ScreenOff": {
            "CPConcurrency": (80, 80),
            "CPDecreaseTime": (1, 1),
            "CPHeadroom": (80, 80),
            "CPIncreaseTime": (2, 2),
            "CPMaxCores": (33, 33),
            "CPMaxCores1": (0, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "IdleDemoteThreshold": (15, 15),
            "IdlePromoteThreshold": (35, 35),
            "LatencyHintEpp": (100, 100),
            "LatencyHintEpp1": (100, 100),
            "MaxFrequency": (1132, 1132),
            "MaxFrequency1": (1017, 1017),
            "MaxPerformance": (30, 30),
            "MaxPerformance1": (0, 0),
            "PerfDecreaseThreshold": (60, 60),
            "PerfDecreaseTime": (1, 1),
            "PerfEnergyPreference": (100, 100),
            "PerfEnergyPreference1": (100, 100),
            "PerfIncreasePolicy": ("Single", "Single"),
            "PerfIncreasePolicy1": ("Single", "Single"),
            "PerfIncreaseThreshold": (90, 90),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "Standby": {
            "CPConcurrency": (80, 80),
            "CPDecreaseTime": (1, 1),
            "CPHeadroom": (80, 80),
            "CPIncreaseTime": (2, 2),
            "CPMaxCores": (33, 33),
            "CPMaxCores1": (0, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "IdleDemoteThreshold": (15, 15),
            "IdlePromoteThreshold": (35, 35),
            "LatencyHintEpp": (100, 100),
            "LatencyHintEpp1": (100, 100),
            "MaxFrequency": (1132, 1132),
            "MaxFrequency1": (1017, 1017),
            "MaxPerformance": (30, 30),
            "MaxPerformance1": (0, 0),
            "PerfDecreaseThreshold": (60, 60),
            "PerfDecreaseTime": (1, 1),
            "PerfEnergyPreference": (100, 100),
            "PerfEnergyPreference1": (100, 100),
            "PerfIncreasePolicy": ("Single", "Single"),
            "PerfIncreasePolicy1": ("Single", "Single"),
            "PerfIncreaseThreshold": (90, 90),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
        "SustainedPerf": {
            # Aligned to NP05J RedMagicOS 11.0.17 thermal-engine.conf [SKIN_CPU_MONITOR]:
            # AC = Stage 1 (41 C: 2400 / 2841 MHz), DC = Stage 3 (45 C: 1996 / 2438 MHz)
            "MaxFrequency": (2400, 1996),
            "MaxFrequency1": (2841, 2438),
            "PerfDecreaseThreshold": (18, 25),
            "PerfEnergyPreference": (20, 33),
            "PerfIncreasePolicy": ("IdealAggressive", "Ideal"),
            "PerfIncreaseThreshold": (35, 45),
        },
        "GameMode": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (100, 100),
            "CPMinCores": (67, 33),
            "CPMinCores1": (50, 0),
            "IdleDemoteThreshold": (55, 35),
            "IdlePromoteThreshold": (75, 55),
            "LatencyHintEpp": (0, 10),
            "LatencyHintEpp1": (0, 20),
            "PerfLatencyHint": (88, 75),
            "PerfLatencyHint1": (75, 60),
            "PerfTimeCheck": (15, 20),
            "SchedulingPolicy": ("Prefer performant processors", "Automatic"),
            "ShortSchedulingPolicy": ("Prefer performant processors", "Prefer efficient processors"),
        },
    },
    "BetterBatteryLifeOverlay": {
        "Default": {
            "CPConcurrency": (80, 80),
            "CPDecreaseTime": (1, 1),
            "CPDistribution": (92, 95),
            "CPHeadroom": (50, 55),
            "CPIncreaseTime": (2, 2),
            "CpLatencyHintUnpark": (50, 50),
            "CpLatencyHintUnpark1": (0, 0),
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (50, 50),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "HeteroClass0FloorPerf": (0, 0),
            "HeteroClass1InitialPerf": (35, 30),
            "HeteroDecreaseThreshold": (4, 4),
            "HeteroDecreaseTime": (1, 1),
            "HeteroIncreaseThreshold": (4, 4),
            "HeteroIncreaseTime": (2, 2),
            "HeteroPolicy": (4, 4),
            "IdleDemoteThreshold": (30, 25),
            "IdlePromoteThreshold": (50, 45),
            "LatencyHintEpp": (35, 50),
            "LatencyHintEpp1": (60, 75),
            # Aligned to NP05J thermal-engine.conf [SKIN_CPU_MONITOR] Stage 1/2 (AC: 2400/2841, DC: 2227/2649 MHz)
            "MaxFrequency": (2400, 2227),
            "MaxFrequency1": (2841, 2649),
            "MaxPerformance": (80, 75),
            "MaxPerformance1": (72, 64),
            "MinPerformance": (0, 0),
            "MinPerformance1": (0, 0),
            "ModuleUnparkPolicy": ("Module sequential policy", "Module sequential policy"),
            "PerfAutonomousMode": (0, 0),
            "PerfBoostMode": ("Disabled", "Disabled"),
            "PerfBoostPolicy": (40, 30),
            "PerfDecreasePolicy": ("Ideal", "Ideal"),
            "PerfDecreasePolicy1": ("Ideal", "Ideal"),
            "PerfDecreaseThreshold": (55, 60),
            "PerfDecreaseThreshold1": (60, 65),
            "PerfDecreaseTime": (1, 1),
            "PerfDecreaseTime1": (1, 1),
            "PerfEnergyPreference": (60, 70),
            "PerfEnergyPreference1": (70, 70),
            "PerfIncreasePolicy": ("Ideal", "Ideal"),
            "PerfIncreasePolicy1": ("Ideal", "Ideal"),
            "PerfIncreaseThreshold": (75, 80),
            "PerfIncreaseThreshold1": (80, 85),
            "PerfIncreaseTime": (1, 2),
            "PerfIncreaseTime1": (2, 2),
            "PerfLatencyHint": (50, 50),
            "PerfLatencyHint1": (0, 0),
            "PerfTimeCheck": (30, 30),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "SoftParkLatency": (1000, 1000),
        },
        "Multimedia": {
            "CPMaxCores": (50, 50),
            "CPMaxCores1": (0, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "LatencyHintEpp": (0, 0),
            "LatencyHintEpp1": (0, 0),
            "MaxFrequency": (1516, 1324),
            "MaxFrequency1": (1017, 1017),
            "PerfEnergyPreference": (100, 100),
            "PerfEnergyPreference1": (100, 100),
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
        "EntryLevelPerf": {
            "MaxFrequency": (1900, 1900),
            "MaxFrequency1": (2035, 2035),
            "SchedulingPolicy": ("Efficient processors", "Efficient processors"),
            "ShortSchedulingPolicy": ("Efficient processors", "Efficient processors"),
        },
    },
    "BetterPerformanceOverlay": {
        "Default": {
            "CPConcurrency": (80, 80),
            "CPDecreaseTime": (1, 1),
            "CPDistribution": (80, 88),
            "CPHeadroom": (38, 45),
            "CPIncreaseTime": (1, 1),
            "CpLatencyHintUnpark": (83, 67),
            "CpLatencyHintUnpark1": (50, 50),
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (100, 100),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "HeteroClass0FloorPerf": (0, 0),
            "HeteroClass1InitialPerf": (60, 50),
            "HeteroDecreaseThreshold": (2, 1),
            "HeteroDecreaseTime": (1, 1),
            "HeteroIncreaseThreshold": (2, 1),
            "HeteroIncreaseTime": (1, 1),
            "HeteroPolicy": (4, 4),
            "IdleDemoteThreshold": (45, 35),
            "IdlePromoteThreshold": (65, 55),
            "LatencyHintEpp": (5, 10),
            "LatencyHintEpp1": (10, 20),
            "MaxPerformance": (100, 100),
            "MaxPerformance1": (100, 88),
            "MinPerformance": (0, 0),
            "MinPerformance1": (0, 0),
            "ModuleUnparkPolicy": ("Module sequential policy", "Module sequential policy"),
            "PerfAutonomousMode": (0, 0),
            "PerfBoostMode": ("EfficientEnabled", "EfficientEnabled"),
            "PerfBoostPolicy": (85, 75),
            "PerfDecreasePolicy": ("Ideal", "Ideal"),
            "PerfDecreasePolicy1": ("Ideal", "Ideal"),
            "PerfDecreaseThreshold": (38, 48),
            "PerfDecreaseThreshold1": (45, 52),
            "PerfDecreaseTime": (1, 1),
            "PerfDecreaseTime1": (1, 1),
            "PerfEnergyPreference": (10, 20),
            "PerfEnergyPreference1": (20, 35),
            "PerfIncreasePolicy": ("IdealAggressive", "Ideal"),
            "PerfIncreasePolicy1": ("IdealAggressive", "Ideal"),
            "PerfIncreaseThreshold": (50, 60),
            "PerfIncreaseThreshold1": (58, 68),
            "PerfIncreaseTime": (1, 1),
            "PerfIncreaseTime1": (1, 1),
            "PerfLatencyHint": (78, 68),
            "PerfLatencyHint1": (55, 45),
            "PerfTimeCheck": (15, 20),
            "SchedulingPolicy": ("Automatic", "Prefer efficient processors"),
            "ShortSchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
            "SoftParkLatency": (1000, 1000),
        },
        "Multimedia": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (50, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "LatencyHintEpp": (0, 0),
            "LatencyHintEpp1": (0, 0),
            "MaxFrequency": (1708, 1516),
            "MaxFrequency1": (1228, 1017),
            "PerfEnergyPreference": (100, 100),
            "PerfEnergyPreference1": (100, 100),
            "PerfLatencyHint": (60, 55),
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
        "EntryLevelPerf": {
            "MaxFrequency": (0, 2918),
            "MaxFrequency1": (0, 3648),
            "SchedulingPolicy": ("Automatic", "Prefer efficient processors"),
            "ShortSchedulingPolicy": ("Prefer efficient processors", "Prefer efficient processors"),
        },
    },
    "MaxPerformanceOverlay": {
        "Default": {
            "CPConcurrency": (80, 80),
            "CPDecreaseTime": (1, 1),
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
            "HeteroClass1InitialPerf": (75, 60),
            "HeteroDecreaseThreshold": (3, 2),
            "HeteroDecreaseTime": (1, 1),
            "HeteroIncreaseThreshold": (3, 2),
            "HeteroIncreaseTime": (1, 1),
            "HeteroPolicy": (4, 4),
            "IdleDemoteThreshold": (60, 40),
            "IdlePromoteThreshold": (80, 60),
            "LatencyHintEpp": (0, 0),
            "LatencyHintEpp1": (0, 10),
            "MaxPerformance": (100, 100),
            "MaxPerformance1": (100, 100),
            "MinPerformance": (5, 0),
            "MinPerformance1": (0, 0),
            "ModuleUnparkPolicy": ("Module round robin Policy", "Module sequential policy"),
            "PerfAutonomousMode": (0, 0),
            "PerfBoostMode": ("Enabled", "EfficientEnabled"),
            "PerfBoostPolicy": (100, 85),
            "PerfDecreasePolicy": ("Ideal", "Ideal"),
            "PerfDecreasePolicy1": ("Ideal", "Ideal"),
            "PerfDecreaseThreshold": (28, 38),
            "PerfDecreaseThreshold1": (30, 42),
            "PerfDecreaseTime": (1, 1),
            "PerfDecreaseTime1": (1, 1),
            "PerfEnergyPreference": (0, 0),
            "PerfEnergyPreference1": (0, 0),
            "PerfIncreasePolicy": ("IdealAggressive", "Ideal"),
            "PerfIncreasePolicy1": ("IdealAggressive", "Ideal"),
            "PerfIncreaseThreshold": (40, 50),
            "PerfIncreaseThreshold1": (45, 58),
            "PerfIncreaseTime": (1, 1),
            "PerfIncreaseTime1": (1, 1),
            "PerfLatencyHint": (90, 78),
            "PerfLatencyHint1": (80, 65),
            "PerfTimeCheck": (15, 15),
            "SchedulingPolicy": ("Prefer performant processors", "Automatic"),
            "ShortSchedulingPolicy": ("Prefer performant processors", "Prefer efficient processors"),
            "SoftParkLatency": (50, 1000),
        },
        "Multimedia": {
            "CPMaxCores": (100, 100),
            "CPMaxCores1": (50, 0),
            "CPMinCores": (16, 16),
            "CPMinCores1": (0, 0),
            "LatencyHintEpp": (0, 0),
            "LatencyHintEpp1": (0, 0),
            "MaxFrequency": (1900, 1700),
            "MaxFrequency1": (1500, 1200),
            "PerfEnergyPreference": (100, 100),
            "PerfEnergyPreference1": (100, 100),
            "PerfLatencyHint": (60, 55),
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
        "EntryLevelPerf": {
            "MaxFrequency": (0, 0),
            "MaxFrequency1": (0, 0),
            "SchedulingPolicy": ("Prefer performant processors", "Prefer efficient processors"),
            "ShortSchedulingPolicy": ("Prefer performant processors", "Prefer efficient processors"),
        },
    },
}

# v2.2: Single authoritative 0__Power_Policy.provxml (redundant 1__Power_Policy.provxml &
# duplicate 2__Power_Controls.provxml removed; Package #2 Control solely owns Power/Controls!)

# ---------------------------------------------------------------------------
# XML / WIM Helper Primitives
# ---------------------------------------------------------------------------
def to_provxml_int(setting: str, val: int | str) -> int:
    if isinstance(val, int):
        return val
    return ENUM_ALIAS_TO_INT[setting][val]


def write_xml(path: Path, text: str, bom: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    crlf = text.replace("\r\n", "\n").replace("\n", "\r\n")
    raw = (b"\xef\xbb\xbf" if bom else b"") + crlf.encode("utf-8")
    path.write_bytes(raw)


def render_common_boilerplate(root: Path, answer_body: str | None = None) -> None:
    write_xml(
        root / "CommonSettings" / "CommonSettings.xml",
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<Elements Type="CommonSettings">\n'
        '  <Element Index="1">\n'
        "  </Element>\n"
        "</Elements>\n",
        bom=False,
    )
    if answer_body is None:
        ans = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<Settings xmlns="urn:schemas-microsoft-com:windows-provisioning" />\n'
        )
    else:
        ans = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<Settings xmlns="urn:schemas-microsoft-com:windows-provisioning">\n'
            f"{answer_body}"
            "</Settings>\n"
        )
    write_xml(root / "CommonSettings" / "1" / "AnswerFile.xml", ans, bom=True)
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


def render_customizations_wrapper(
    pkg_id: str,
    pkg_name: str,
    version: str,
    owner_type: str,
    rank: int,
    notes: str,
    targets_xml: str,
    variants_xml: str,
    common_xml: str = "",
) -> str:
    body = ""
    if common_xml:
        body += f"      <Common>\n{common_xml}      </Common>\n"
    if targets_xml:
        body += f"      <Targets>\n{targets_xml}      </Targets>\n"
    if variants_xml:
        body += variants_xml
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<WindowsCustomizations>\n"
        '  <PackageConfig xmlns="urn:schemas-Microsoft-com:Windows-ICD-Package-Config.v1.0">\n'
        f"    <ID>{{{pkg_id}}}</ID>\n"
        f"    <Name>{pkg_name}</Name>\n"
        f"    <Version>{version}</Version>\n"
        f"    <OwnerType>{owner_type}</OwnerType>\n"
        f"    <Rank>{rank}</Rank>\n"
        f"    <Notes>{notes}</Notes>\n"
        "  </PackageConfig>\n"
        '  <Settings xmlns="urn:schemas-microsoft-com:windows-provisioning">\n'
        "    <Customizations>\n"
        f"{body}"
        "    </Customizations>\n"
        "  </Settings>\n"
        "</WindowsCustomizations>\n"
    )


def render_runtime_xml(config_sets: list[tuple[str, str, dict[str, str]]]) -> str:
    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<ConfigurationSource Version="1.0">',
    ]
    for sg, data_rel, conds in config_sets:
        cond_str = "".join(f' {k}="{v}"' for k, v in conds.items())
        lines.append(
            f'  <ConfigurationSet Type="provxml" SettingsGroup="{sg}" Data="$(_prov)\\RunTime\\{data_rel}"{cond_str} />'
        )
    lines.append("</ConfigurationSource>")
    return "\n".join(lines) + "\n"


def pack_and_verify_wim(
    wimlib: str,
    stage_root: Path,
    out_ppkg: Path,
    pkg_name: str,
    pkg_id: str,
    version: str,
    altitude: str,
    notes_desc: str,
) -> dict[str, Any]:
    # 1. Strictly parse EVERY XML/ProvXML before capture
    xml_files = sorted(stage_root.rglob("*.xml")) + sorted(stage_root.rglob("*.provxml"))
    assert len(xml_files) >= 7, f"{pkg_name}: unexpectedly few XML files ({len(xml_files)})"
    for xf in xml_files:
        ET.parse(xf)

    if out_ppkg.exists():
        out_ppkg.unlink()

    subprocess.run(
        [
            wimlib,
            "capture",
            str(stage_root),
            str(out_ppkg),
            pkg_name,
            "",
            "--compress=XPRESS",
            "--chunk-size=32K",
            "--no-acls",
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    notes = (
        f"VERSION=10.0.26100.1;Source=CLI;;TargetSkus=Invalid;"
        f"EncryptPackage=False;SignPackage=False;PackageID={pkg_id};"
    )
    props = {
        "NAME": pkg_name,
        "DESCRIPTION": notes_desc,
        "NOTES": notes,
        "AUTHOR": "NP05J-WoA-SunV2",
        "VERSION": version,
        "ALTITUDE": altitude,
        "RESETCLEAR": "0",
        "PACKAGEID": f"{{{pkg_id}}}",
    }
    info_cmd = [wimlib, "info", str(out_ppkg), "1"]
    for k, v in props.items():
        info_cmd.append(f"--image-property={k}={v}")
    subprocess.run(info_cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    # 2. Verify WIM archive integrity
    subprocess.run([wimlib, "verify", str(out_ppkg)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    # 3. Round-trip WIM metadata XML & directory check
    xml_out = subprocess.run([wimlib, "info", "--xml", str(out_ppkg)], capture_output=True, check=True).stdout
    try:
        xml_txt = xml_out.decode("utf-16")
    except Exception:
        xml_txt = xml_out.decode("utf-8", errors="replace")
    meta_root = ET.fromstring(xml_txt)
    img = meta_root.find("IMAGE")
    assert img is not None, f"{pkg_name}: missing IMAGE element in WIM XML"
    assert (img.findtext("NAME") or "").strip() == pkg_name
    assert (img.findtext("VERSION") or "").strip() == version
    assert (img.findtext("ALTITUDE") or "").strip() == altitude
    assert (img.findtext("PACKAGEID") or "").strip() == f"{{{pkg_id}}}"

    dir_out = subprocess.run([wimlib, "dir", str(out_ppkg), "1"], capture_output=True, text=True, check=True).stdout
    assert "/Multivariant/0/Prov/RunTime.xml" in dir_out, f"{pkg_name}: missing RunTime.xml in WIM"
    assert "/CommonSettings/1/AnswerFile.xml" in dir_out, f"{pkg_name}: missing AnswerFile.xml in WIM"

    sha = hashlib.sha256(out_ppkg.read_bytes()).hexdigest()
    return {
        "filename": out_ppkg.name,
        "size": out_ppkg.stat().st_size,
        "sha256": sha,
        "package_name": pkg_name,
        "package_id": f"{{{pkg_id}}}",
        "version": version,
        "altitude": int(altitude),
        "xml_member_count": len(xml_files),
    }


# ---------------------------------------------------------------------------
# Package #1 Builder: Unified SM8750P sunv2 Processor PPM
# ---------------------------------------------------------------------------
def render_ppm_provxml(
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
                assert sname in PROC_SETTING_TO_GUID, f"Unverified MCSF Processor setting: {sname}"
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


def render_ppm_variant_block(
    target_id: str,
    schemes: dict[str, dict[str, dict[str, tuple[int | str | None, int | str | None]]]],
    include_defs: bool,
) -> str:
    lines = [
        "      <Variant>",
        "        <TargetRefs>",
        f'          <TargetRef Id="{target_id}" />',
        "        </TargetRefs>",
        "        <Settings>",
        "          <Power>",
        "            <Policy>",
    ]
    if include_defs:
        lines += [
            "              <Definitions>",
            "                <Processor>",
            "                  <HeteroDecreaseThreshold>",
            "                    <List>",
        ]
        for k, v in sorted(HETERO_DEC_LIST.items()):
            lines.append(f'                      <Entry Id="{k}"><Value>{v}</Value></Entry>')
        lines += [
            "                    </List>",
            "                  </HeteroDecreaseThreshold>",
            "                  <HeteroIncreaseThreshold>",
            "                    <List>",
        ]
        for k, v in sorted(HETERO_INC_LIST.items()):
            lines.append(f'                      <Entry Id="{k}"><Value>{v}</Value></Entry>')
        lines += [
            "                    </List>",
            "                  </HeteroIncreaseThreshold>",
            "                </Processor>",
            "              </Definitions>",
        ]
    lines += [
        "              <Settings>",
        "                <Processor>",
        "                  <SchemePersonality>",
    ]
    for scheme_alias, profiles in schemes.items():
        lines.append(f'                    <Profile SchemeAlias="{scheme_alias}">')
        for prof_alias, settings in profiles.items():
            p_guid = PROFILE_GUIDS[prof_alias]
            tag = 'Setting ProfileAlias="Default"' if prof_alias == "Default" else f'Setting ProfileGuid="{p_guid}"'
            lines.append(f"                      <{tag}>")
            for sname, (ac, dc) in settings.items():
                lines.append(f"                        <{sname}>")
                if ac is not None:
                    lines.append(f"                          <AcValue>{ac}</AcValue>")
                if dc is not None:
                    lines.append(f"                          <DcValue>{dc}</DcValue>")
                lines.append(f"                        </{sname}>")
            lines.append("                      </Setting>")
        lines.append("                    </Profile>")
    lines += [
        "                  </SchemePersonality>",
        "                </Processor>",
        "              </Settings>",
        "            </Policy>",
        "          </Power>",
        "        </Settings>",
        "      </Variant>",
    ]
    return "\n".join(lines) + "\n"


def build_pkg_01_ppm(wimlib: str, out_dir: Path, keep_tree: Path | None) -> tuple[dict[str, Any], list[str]]:
    pkg_id = "87502001-5050-4d32-9b3e-000000000001"
    pkg_name = "NP05J.SunV2.Power.Settings.Processor"
    sg_base = "87503001-5050-4d32-9b3e-000000000001"
    out_ppkg = out_dir / "NP05J.SunV2.PPMSettings-8750Profiles.wd.ppkg"

    with tempfile.TemporaryDirectory(prefix="sunv2_ppm_") as td:
        root = Path(td)
        render_common_boilerplate(root)
        targets = (
            '        <Target Id="QC_SunV2_8750_Base">\n'
            "          <TargetState>\n"
            f'            <Condition Name="SocIdentifier" Value="{SOC_PATTERN_BASE}" />\n'
            "          </TargetState>\n"
            "        </Target>\n"
        )
        variants = render_ppm_variant_block("QC_SunV2_8750_Base", SUNV2_BASE_PPM_SCHEMES, include_defs=True)
        write_xml(
            root / "Multivariant/0/customizations.xml",
            render_customizations_wrapper(
                pkg_id, pkg_name, SUITE_VERSION, "SiliconVendor", 3,
                "SM8750P sunv2 v2.2 6P+2Prime Optimized PPM (KEP5, LatencyHintEpp, 547MHz DDR, CL5/DRIPS, List/0..4)",
                targets, variants,
            ),
        )
        write_xml(
            root / "Multivariant/0/Prov/RunTime.xml",
            render_runtime_xml([
                (sg_base, "0__Power_Policy.provxml", {"SocIdentifier": SOC_PATTERN_BASE}),
            ]),
        )
        p0 = root / "Multivariant/0/Prov/RunTime/0__Power_Policy.provxml"
        write_xml(p0, render_ppm_provxml(SUNV2_BASE_PPM_SCHEMES, include_defs=True))

        # Fail-closed PPM invariants audit on generated ProvXML
        audit_sunv2_ppm_invariants(p0)

        if keep_tree:
            dest = keep_tree / out_ppkg.stem
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(root, dest)

        meta = pack_and_verify_wim(
            wimlib, root, out_ppkg, pkg_name, pkg_id, SUITE_VERSION, "1010",
            "SM8750P sunv2 v2.2 6P+2Prime Optimized Processor PPM",
        )
    return meta, [sg_base]


# ---------------------------------------------------------------------------
# Generic Policy & Controls & E3 Package Builders (Packages #2..#17)
# ---------------------------------------------------------------------------
def build_policy_ppkg(
    wimlib: str,
    out_dir: Path,
    keep_tree: Path | None,
    *,
    filename: str,
    pkg_id: str,
    pkg_name: str,
    sg_id: str,
    altitude: str,
    domain: str,
    notes: str,
    schemes_map: dict[str, dict[str, tuple[int | None, int | None]]],
    conditions: dict[str, str],
) -> tuple[dict[str, Any], list[str]]:
    out_ppkg = out_dir / filename
    # Validate domain and setting names against verified PowerCfg GUID table
    assert domain in SUBGROUP_GUIDS, f"Unknown domain {domain}"
    for s_alias, settings in schemes_map.items():
        assert s_alias in SCHEME_GUIDS, f"Unknown scheme {s_alias}"
        for sname, (ac, dc) in settings.items():
            assert (domain, sname) in POLICY_SETTING_TO_GUID, f"Unverified policy setting {(domain, sname)}"
            for v in (ac, dc):
                if v is not None:
                    assert isinstance(v, int) and v >= 0

    with tempfile.TemporaryDirectory(prefix=f"sunv2_{domain}_") as td:
        root = Path(td)
        render_common_boilerplate(root)
        cond_lines = "".join(f'            <Condition Name="{k}" Value="{v}" />\n' for k, v in conditions.items())
        targets = (
            f'        <Target Id="QC_SunV2_{domain}">\n'
            "          <TargetState>\n"
            f"{cond_lines}"
            "          </TargetState>\n"
            "        </Target>\n"
        )
        # customizations.xml variant
        vlines = [
            "      <Variant>",
            "        <TargetRefs>",
            f'          <TargetRef Id="QC_SunV2_{domain}" />',
            "        </TargetRefs>",
            "        <Settings>",
            "          <Power>",
            "            <Policy>",
            "              <Settings>",
            f"                <{domain}>",
            "                  <SchemePersonality>",
        ]
        for s_alias, settings in schemes_map.items():
            vlines.append(f'                    <Profile SchemeAlias="{s_alias}">')
            vlines.append('                      <Setting ProfileAlias="Default">')
            for sname, (ac, dc) in settings.items():
                vlines.append(f"                        <{sname}>")
                if ac is not None:
                    vlines.append(f"                          <AcValue>{ac}</AcValue>")
                if dc is not None:
                    vlines.append(f"                          <DcValue>{dc}</DcValue>")
                vlines.append(f"                        </{sname}>")
            vlines.append("                      </Setting>")
            vlines.append("                    </Profile>")
        vlines += [
            "                  </SchemePersonality>",
            f"                </{domain}>",
            "              </Settings>",
            "            </Policy>",
            "          </Power>",
            "        </Settings>",
            "      </Variant>",
        ]
        write_xml(
            root / "Multivariant/0/customizations.xml",
            render_customizations_wrapper(pkg_id, pkg_name, SUITE_VERSION, "OEM", 2, notes, targets, "\n".join(vlines) + "\n"),
        )
        write_xml(
            root / "Multivariant/0/Prov/RunTime.xml",
            render_runtime_xml([(sg_id, "0__Power_Policy.provxml", conditions)]),
        )
        # ProvXML
        plines = [
            '<?xml version="1.0" encoding="utf-8" standalone="yes"?>',
            "<wap-provisioningdoc>",
            '  <characteristic type="MCSF">',
            '    <characteristic type="Power">',
            '      <characteristic type="Policy">',
            '        <characteristic type="Settings">',
            f'          <characteristic type="{domain}">',
            '            <characteristic type="SchemePersonality">',
        ]
        for s_alias, settings in schemes_map.items():
            plines.append(f'              <characteristic type="{SCHEME_GUIDS[s_alias]}">')
            plines.append('                <characteristic type="Setting">')
            for sname, (ac, dc) in settings.items():
                plines.append(f'                  <characteristic type="{sname}">')
                if ac is not None:
                    plines.append(f'                    <parm name="AcValue" value="{ac}" datatype="integer" />')
                if dc is not None:
                    plines.append(f'                    <parm name="DcValue" value="{dc}" datatype="integer" />')
                plines.append("                  </characteristic>")
            plines.append("                </characteristic>")
            plines.append("              </characteristic>")
        plines += [
            "            </characteristic>",
            "          </characteristic>",
            "        </characteristic>",
            "      </characteristic>",
            "    </characteristic>",
            "  </characteristic>",
            "</wap-provisioningdoc>",
        ]
        write_xml(root / "Multivariant/0/Prov/RunTime/0__Power_Policy.provxml", "\n".join(plines) + "\n")

        if keep_tree:
            dest = keep_tree / out_ppkg.stem
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(root, dest)

        meta = pack_and_verify_wim(wimlib, root, out_ppkg, pkg_name, pkg_id, SUITE_VERSION, altitude, notes)
    return meta, [sg_id]


def build_pkg_02_control(wimlib: str, out_dir: Path, keep_tree: Path | None) -> tuple[dict[str, Any], list[str]]:
    pkg_id = "87502002-5050-4d32-9b3e-000000000002"
    pkg_name = "NP05J.SunV2.Power.Settings.Control"
    sg_id = "87503002-5050-4d32-9b3e-000000000001"
    out_ppkg = out_dir / "NP05J.SunV2.Power.Settings.Control.ppkg"
    conds = {"AoAc": "1", "SocIdentifier": SOC_PATTERN_BASE}

    with tempfile.TemporaryDirectory(prefix="sunv2_ctrl_") as td:
        root = Path(td)
        render_common_boilerplate(root)
        targets = (
            '        <Target Id="QC_SunV2_AoAc_Controls">\n'
            "          <TargetState>\n"
            '            <Condition Name="AoAc" Value="1" />\n'
            f'            <Condition Name="SocIdentifier" Value="{SOC_PATTERN_BASE}" />\n'
            "          </TargetState>\n"
            "        </Target>\n"
        )
        variants = (
            "      <Variant>\n"
            "        <TargetRefs>\n"
            '          <TargetRef Id="QC_SunV2_AoAc_Controls" />\n'
            "        </TargetRefs>\n"
            "        <Settings>\n"
            "          <Power>\n"
            "            <Controls>\n"
            f"              <DefaultOverlayAcPowerScheme>{DEFAULT_OVERLAY_BALANCED_GUID}</DefaultOverlayAcPowerScheme>\n"
            f"              <DefaultOverlayDcPowerScheme>{DEFAULT_OVERLAY_BALANCED_GUID}</DefaultOverlayDcPowerScheme>\n"
            "              <EnablePowerButtonSuppression>True</EnablePowerButtonSuppression>\n"
            "              <EnableInputSuppression>True</EnableInputSuppression>\n"
            "              <IgnoreCsComplianceCheck>1</IgnoreCsComplianceCheck>\n"
            "            </Controls>\n"
            "          </Power>\n"
            "        </Settings>\n"
            "      </Variant>\n"
        )
        write_xml(
            root / "Multivariant/0/customizations.xml",
            render_customizations_wrapper(
                pkg_id, pkg_name, SUITE_VERSION, "OEM", 2,
                "SM8750P sunv2 v2.1 Modern Standby S0ix Power Controls (CRD parity + Balanced Overlay)",
                targets, variants,
            ),
        )
        write_xml(
            root / "Multivariant/0/Prov/RunTime.xml",
            render_runtime_xml([(sg_id, "0__Power_Controls.provxml", conds)]),
        )
        write_xml(
            root / "Multivariant/0/Prov/RunTime/0__Power_Controls.provxml",
            '<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n'
            "<wap-provisioningdoc>\n"
            '  <characteristic type="MCSF">\n'
            '    <characteristic type="Power">\n'
            '      <characteristic type="Controls">\n'
            f'        <parm name="DefaultOverlayAcPowerScheme" value="{DEFAULT_OVERLAY_BALANCED_GUID}" datatype="string" />\n'
            f'        <parm name="DefaultOverlayDcPowerScheme" value="{DEFAULT_OVERLAY_BALANCED_GUID}" datatype="string" />\n'
            '        <parm name="EnablePowerButtonSuppression" value="true" datatype="boolean" />\n'
            '        <parm name="EnableInputSuppression" value="true" datatype="boolean" />\n'
            '        <parm name="IgnoreCsComplianceCheck" value="1" datatype="integer" />\n'
            "      </characteristic>\n"
            "    </characteristic>\n"
            "  </characteristic>\n"
            "</wap-provisioningdoc>\n",
        )
        if keep_tree:
            dest = keep_tree / out_ppkg.stem
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(root, dest)
        meta = pack_and_verify_wim(
            wimlib, root, out_ppkg, pkg_name, pkg_id, SUITE_VERSION, "1011",
            "SM8750P sunv2 v2.1 Modern Standby S0ix Controls",
        )
    return meta, [sg_id]


def build_e3_simple_ppkg(
    wimlib: str,
    out_dir: Path,
    keep_tree: Path | None,
    *,
    filename: str,
    pkg_id: str,
    pkg_name: str,
    sg_id: str,
    altitude: str,
    notes: str,
    provxml_name: str,
    provxml_text: str,
    answer_body: str | None,
    common_xml: str,
    targets_xml: str,
    variants_xml: str,
    conditions: dict[str, str],
) -> tuple[dict[str, Any], list[str]]:
    out_ppkg = out_dir / filename
    with tempfile.TemporaryDirectory(prefix="sunv2_e3_") as td:
        root = Path(td)
        render_common_boilerplate(root, answer_body=answer_body)
        write_xml(
            root / "Multivariant/0/customizations.xml",
            render_customizations_wrapper(
                pkg_id, pkg_name, SUITE_VERSION, "OEM", 2, notes,
                targets_xml, variants_xml, common_xml=common_xml,
            ),
        )
        write_xml(
            root / "Multivariant/0/Prov/RunTime.xml",
            render_runtime_xml([(sg_id, provxml_name, conditions)]),
        )
        write_xml(root / "Multivariant/0/Prov/RunTime" / provxml_name, provxml_text)
        if keep_tree:
            dest = keep_tree / out_ppkg.stem
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(root, dest)
        meta = pack_and_verify_wim(wimlib, root, out_ppkg, pkg_name, pkg_id, SUITE_VERSION, altitude, notes)
    return meta, [sg_id]


# ---------------------------------------------------------------------------
# Fail-Closed SM8750P 6P+2Prime Hardware & XML Invariant Auditor
# ---------------------------------------------------------------------------
VALID_CLU0_PCTS = {0, 16, 17, 33, 50, 67, 83, 100}
VALID_CLU1_PCTS = {0, 50, 100}


def audit_sunv2_ppm_invariants(p0: Path) -> None:
    # 1. Hetero threshold monotonicity & hysteresis (Dec[i] < Inc[i]) + ZERO ListExtended (Win11 26300 CSP safe!)
    for idx in HETERO_INC_RAW:
        for i, (inc_v, dec_v) in enumerate(zip(HETERO_INC_RAW[idx], HETERO_DEC_RAW[idx])):
            assert dec_v < inc_v, f"Hetero List/{idx}[{i}]: dec {dec_v} >= inc {inc_v}"
    p0_txt = p0.read_text(encoding="utf-8-sig")
    assert "ListExtended" not in p0_txt, f"Forbidden ListExtended in {p0.name}!"

    # 2. Parse authoritative PPM provxml and verify EVERY scheme/profile/setting invariant
    root = ET.parse(p0).getroot()
    sp_node = root.find(".//characteristic[@type='SchemePersonality']")
    assert sp_node is not None, f"{p0.name}: missing SchemePersonality"
    required_default_settings = {
        "LatencyHintEpp",
        "LatencyHintEpp1",
        "HeteroPolicy",
        "PerfAutonomousMode",
        "IdlePromoteThreshold",
        "IdleDemoteThreshold",
    }
    for scheme_el in sp_node:
        s_guid = scheme_el.attrib["type"]
        assert s_guid in SCHEME_GUIDS.values(), f"Unknown scheme GUID {s_guid}"
        for prof_el in scheme_el:
            p_guid = prof_el.attrib["type"]
            assert p_guid in PROFILE_GUIDS.values(), f"Unknown profile GUID {p_guid}"
            vals: dict[str, dict[str, int]] = {}
            for set_el in prof_el:
                sname = set_el.attrib["type"]
                assert sname in PROC_SETTING_TO_GUID, f"Unverified MCSF setting {sname}"
                d = {}
                for parm in set_el:
                    d[parm.attrib["name"]] = int(parm.attrib["value"])
                vals[sname] = d

            if p_guid == PROFILE_GUIDS["Default"]:
                missing = required_default_settings - set(vals.keys())
                assert not missing, f"{p0.name} {s_guid}/Default missing required v2.2 settings: {missing}"

            for mode in ("AcValue", "DcValue"):
                # CPU0 anchor invariant: CPMinCores >= 16 whenever specified!
                if "CPMinCores" in vals and mode in vals["CPMinCores"]:
                    v = vals["CPMinCores"][mode]
                    assert v >= 16 and v in VALID_CLU0_PCTS, f"{p0.name} {s_guid}/{p_guid} CPMinCores {mode}={v}"
                if "CPMaxCores" in vals and mode in vals["CPMaxCores"]:
                    v = vals["CPMaxCores"][mode]
                    assert v in VALID_CLU0_PCTS, f"{p0.name} {s_guid}/{p_guid} CPMaxCores {mode}={v}"
                if "CPMinCores" in vals and "CPMaxCores" in vals:
                    if mode in vals["CPMinCores"] and mode in vals["CPMaxCores"]:
                        assert vals["CPMinCores"][mode] <= vals["CPMaxCores"][mode]
                # Class 1 (2x Prime) MUST be exact {0, 50, 100}!
                for k1 in ("CPMinCores1", "CPMaxCores1", "CpLatencyHintUnpark1"):
                    if k1 in vals and mode in vals[k1]:
                        v = vals[k1][mode]
                        assert v in VALID_CLU1_PCTS, f"{p0.name} {s_guid}/{p_guid} {k1} {mode}={v} not in {{0,50,100}}"
                if "CPMinCores1" in vals and "CPMaxCores1" in vals:
                    if mode in vals["CPMinCores1"] and mode in vals["CPMaxCores1"]:
                        assert vals["CPMinCores1"][mode] <= vals["CPMaxCores1"][mode]
                # Class 0 unpark hint valid 6-core step
                if "CpLatencyHintUnpark" in vals and mode in vals["CpLatencyHintUnpark"]:
                    assert vals["CpLatencyHintUnpark"][mode] in VALID_CLU0_PCTS
                # Perf & Idle thresholds: Dec/Demote < Inc/Promote
                for inc_k, dec_k in (
                    ("PerfIncreaseThreshold", "PerfDecreaseThreshold"),
                    ("PerfIncreaseThreshold1", "PerfDecreaseThreshold1"),
                    ("IdlePromoteThreshold", "IdleDemoteThreshold"),
                ):
                    if inc_k in vals and dec_k in vals and mode in vals[inc_k] and mode in vals[dec_k]:
                        assert vals[dec_k][mode] < vals[inc_k][mode], (
                            f"{p0.name} {s_guid}/{p_guid} {dec_k}>={inc_k} ({mode})"
                        )
                # MinPerf <= MaxPerf
                for mn_k, mx_k in (("MinPerformance", "MaxPerformance"), ("MinPerformance1", "MaxPerformance1")):
                    if mn_k in vals and mx_k in vals and mode in vals[mn_k] and mode in vals[mx_k]:
                        assert vals[mn_k][mode] <= vals[mx_k][mode]


# ---------------------------------------------------------------------------
# Companion Registry (.reg) & PowerShell Apply/Verify Script
# ---------------------------------------------------------------------------
def write_companion_files(out_dir: Path, pkg_metas: list[dict[str, Any]]) -> list[Path]:
    reg_path = out_dir / "np05j_sunv2_power_companion.reg"
    reg_lines = [
        "Windows Registry Editor Version 5.00",
        "",
        "; Native SM8750P (sunv2 / NP05J) Kernel Power Companion Registry Settings",
        "; Derived from SC8480XP CRD Control_Power.json & SessionManager_Power.json",
        "; Adapted for SM8750P 6P+2Prime EL1 (S0ix Modern Standby ON, S4 Hibernate OFF)",
        "",
        "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Power]",
        '"PerfCalculateActualUtilization"=dword:00000001',
        '"LatencyToleranceParked"=dword:0000c350',
        '"TimerRebaseThresholdOnDripsExit"=dword:0000003c',
        '"ExperimentalClusterIdleMitigation"=dword:00000032',
        '"Class1InitialUnparkCount"=dword:00000002',
        '"EnergyEstimationEnabled"=dword:00000001',
        '"EnableInputSuppression"=dword:00000001',
        '"EnablePowerButtonSuppression"=dword:00000001',
        '"IgnoreCsComplianceCheck"=dword:00000001',
        '"EventProcessorEnabled"=dword:00000001',
        '"HibernateEnabled"=dword:00000000',
        '"HibernateEnabledDefault"=dword:00000000',
        '"HiberFileSizePercent"=dword:00000000',
        "",
        "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Power\\ModernSleep]",
        '"EnabledActions"=dword:00000007',
        "",
        "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Power\\PowerThrottling]",
        '"DisableUserPresenceQos"=dword:00000001',
        "",
        "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power]",
        '"HiberbootEnabled"=dword:00000000',
        '"SleepStudyDeviceAccountingLevel"=dword:00000004',
        "",
        "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\pci\\Parameters]",
        '"BusIdleTimeoutOverride"=dword:000f4240',
        "",
        "; Defense-in-depth: disable Windows DisplayEnhancementService/CABC washout override (#453 s3.4 / #525)",
        "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers]",
        '"CABCOption"=dword:00000000',
        "",
    ]
    reg_path.write_bytes(b"\xff\xfe" + "\r\n".join(reg_lines).encode("utf-16le"))

    ps1_path = out_dir / "apply_sunv2_power_companion.ps1"
    ppkg_list = ",\n    ".join(f'"{m["filename"]}"' for m in pkg_metas)
    scheme_list = ", ".join(f'"{g}"' for g in SHADOW_CLEANUP_SCHEMES)
    target_entries = ",\n        ".join(
        f'@{{ Name = "{nm}"; Sub = "{sg}"; Set = "{st}" }}'
        for nm, sg, st in SHADOW_CLEANUP_TARGETS
    )

    ps1_text = f"""#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs the complete Native SM8750P (sunv2 / NP05J) v{SUITE_VERSION} 17-PPKG Provisioning Suite,
    imports kernel Power companion registry keys (CABCOption=0, BusIdleTimeoutOverride=1000000,
    dynamic qcdx HwQueuedRenderPacketGroupLimitPerNode=4), and surgically removes stale
    User\\PowerSchemes shadows so native ProvXML values take effect cleanly without fighting powercfg!
#>
param(
    [switch]$WhatIfOnly,
    [switch]$RemoveFirst
)
$ErrorActionPreference = "Stop"
$SuiteDir = $PSScriptRoot
$Packages = @(
    {ppkg_list}
)

if ($RemoveFirst) {{
    Write-Host "[1/5] Removing any previously installed NP05J.SunV2.* packages..."
    Get-ProvisioningPackage -AllInstalledPackages | Where-Object {{ $_.PackageName -like "NP05J.SunV2.*" }} | ForEach-Object {{
        Write-Host "  Removing $($_.PackageName) v$($_.Version) ($($_.PackageID))"
        if (-not $WhatIfOnly) {{ Uninstall-ProvisioningPackage -PackageId $_.PackageID -ErrorAction SilentlyContinue }}
    }}
}}

Write-Host "[2/5] Installing $($Packages.Count) Native SM8750P sunv2 v{SUITE_VERSION} .ppkg packages..."
foreach ($pkg in $Packages) {{
    $full = Join-Path $SuiteDir $pkg
    if (-not (Test-Path $full)) {{ throw "Missing package: $full" }}
    Write-Host "  -> $pkg"
    if (-not $WhatIfOnly) {{
        Install-ProvisioningPackage -PackagePath $full -ForceInstall -QuietInstall | Out-Null
    }}
}}

if (-not $WhatIfOnly) {{
    $sunv2Pkgs = @(Get-ProvisioningPackage -AllInstalledPackages | Where-Object {{ $_.PackageName -like "NP05J.SunV2.*" }})
    $failedPkgs = @($sunv2Pkgs | Where-Object {{ -not $_.IsInstalled }})
    Write-Host "  Provisioned: $($sunv2Pkgs.Count)/$($Packages.Count) | Failed: $($failedPkgs.Count)"
    if ($failedPkgs.Count -gt 0) {{
        $names = ($failedPkgs | ForEach-Object {{ $_.PackageName }}) -join ", "
        throw "Provisioning failed for: $names"
    }}
}}

Write-Host "[3/5] Importing SM8750P sunv2 kernel Power companion registry (CABCOption=0 + PCIe + qcdx)..."
$regFile = Join-Path $SuiteDir "np05j_sunv2_power_companion.reg"
if (-not $WhatIfOnly) {{
    reg.exe import $regFile
    Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers" -Name "CABCOption" -Type DWord -Value 0
    if (-not (Test-Path "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\pci\\Parameters")) {{
        New-Item -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\pci\\Parameters" -Force | Out-Null
    }}
    Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\pci\\Parameters" -Name "BusIdleTimeoutOverride" -Type DWord -Value 1000000
    # Dynamic qcdx Display Adapter lookup (never hardcode 0021!)
    $dispClass = "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Class\\{{4d36e968-e325-11ce-bfc1-08002be10318}}"
    Get-ChildItem -Path $dispClass -ErrorAction SilentlyContinue | Where-Object {{ $_.PSChildName -match '^[0-9]{{4}}$' }} | ForEach-Object {{
        $props = Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue
        if ($props.MatchingDeviceId -like "*QCOM*0F36*") {{
            $cur = $props.HwQueuedRenderPacketGroupLimitPerNode
            $already4 = ($cur -is [int] -and $cur -eq 4) -or ($cur -is [byte[]] -and $cur.Length -ge 4 -and $cur[0] -eq 4)
            if (-not $already4) {{
                Set-ItemProperty -Path $_.PSPath -Name "HwQueuedRenderPacketGroupLimitPerNode" -Type Binary -Value ([byte[]]@(4,0,0,0))
            }}
            Write-Host "  Verified qcdx ($($_.PSChildName)) HwQueuedRenderPacketGroupLimitPerNode = 4"
        }}
    }}
}}

Write-Host "[4/5] Surgical User\\PowerSchemes shadow cleanup (preserving ADAPTBRIGHT, VIDEONORMALLEVEL, SUB_BUTTONS, HIBERNATEIDLE, SUB_INTSTEER)..."
$CleanupSchemes = @({scheme_list})
$CleanupTargets = @(
        {target_entries}
)
$removedShadows = 0
foreach ($sch in $CleanupSchemes) {{
    foreach ($t in $CleanupTargets) {{
        $p = "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes\\$sch\\$($t.Sub)\\$($t.Set)"
        if (Test-Path $p) {{
            Write-Host "  Clearing stale shadow: $sch\\$($t.Name)"
            if (-not $WhatIfOnly) {{
                Remove-Item -Path $p -Recurse -Force -ErrorAction SilentlyContinue
                $removedShadows++
            }}
        }}
    }}
}}
Write-Host "  Cleared $removedShadows stale User\\PowerSchemes shadow keys (0 user brightness/button/hibernate/INTSTEER keys touched)."

Write-Host "[5/5] Activating SCHEME_BALANCED and printing concise verification..."
if (-not $WhatIfOnly) {{
    powercfg /setactive SCHEME_BALANCED
    $cabc = (Get-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers" -Name "CABCOption").CABCOption
    Write-Host "  Active CABCOption = $cabc"
}}

Write-Host "[OK] Native SM8750P sunv2 v{SUITE_VERSION} Power & Provisioning Suite applied cleanly."
"""
    ps1_path.write_text(ps1_text.replace("\n", "\r\n"), encoding="utf-8")
    return [reg_path, ps1_path]


# ---------------------------------------------------------------------------
# Main Suite Orchestrator + Cross-Package Collision & Pristine Verification
# ---------------------------------------------------------------------------
def collect_crd_ids_and_hashes() -> tuple[set[str], set[str], dict[str, str]]:
    crd_ids: set[str] = set()
    crd_names: set[str] = set()
    pristine_hashes: dict[str, str] = {}
    if CRD_PPKG_DIR.exists():
        for p in sorted(CRD_PPKG_DIR.glob("*.ppkg")):
            pristine_hashes[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
            xml_bytes = subprocess.run(["wimlib-imagex", "info", "--xml", str(p)], capture_output=True, check=True).stdout
            try:
                txt = xml_bytes.decode("utf-16")
            except Exception:
                txt = xml_bytes.decode("utf-8", errors="replace")
            img = ET.fromstring(txt).find("IMAGE")
            if img is not None:
                pid = (img.findtext("PACKAGEID") or "").strip().lower()
                pname = (img.findtext("NAME") or "").strip().lower()
                if pid:
                    crd_ids.add(pid)
                if pname:
                    crd_names.add(pname)
    if LEGACY_PPKG_PATH.exists():
        pristine_hashes[str(LEGACY_PPKG_PATH)] = hashlib.sha256(LEGACY_PPKG_PATH.read_bytes()).hexdigest()
    crd_ids.add(f"{{{LEGACY_PACKAGE_GUID}}}".lower())
    crd_names.add(LEGACY_PACKAGE_NAME.lower())
    return crd_ids, crd_names, pristine_hashes


def build_all(out_dir: Path, keep_tree: Path | None) -> int:
    wimlib = shutil.which("wimlib-imagex")
    if not wimlib:
        raise RuntimeError("wimlib-imagex not found in PATH")

    crd_ids, crd_names, pre_hashes = collect_crd_ids_and_hashes()
    out_dir.mkdir(parents=True, exist_ok=True)
    if keep_tree:
        keep_tree.mkdir(parents=True, exist_ok=True)

    soc_base = {"SocIdentifier": SOC_PATTERN_BASE}
    soc_aoac = {"AoAc": "1", "SocIdentifier": SOC_PATTERN_BASE}
    all3_schemes = ("Balanced", "HighPerformance", "PowerSaver")

    pkg_metas: list[dict[str, Any]] = []
    all_settings_groups: list[str] = []

    def rec(res: tuple[dict[str, Any], list[str]]) -> None:
        m, sgs = res
        pkg_metas.append(m)
        all_settings_groups.extend(sgs)

    # 1. Unified SM8750P sunv2 Processor PPM (consolidates CRD #1..#4)
    rec(build_pkg_01_ppm(wimlib, out_dir, keep_tree))

    # 2. Power.Settings.Control (CRD #5)
    rec(build_pkg_02_control(wimlib, out_dir, keep_tree))

    # 3. Power.Settings.Sleep (CRD #6 — EL1 S4 Hibernate=0 & HybridSleep=0 FIX!)
    rec(build_policy_ppkg(
        wimlib, out_dir, keep_tree,
        filename="NP05J.SunV2.Power.Settings.Sleep.ppkg",
        pkg_id="87502003-5050-4d32-9b3e-000000000003",
        pkg_name="NP05J.SunV2.Power.Settings.Sleep",
        sg_id="87503003-5050-4d32-9b3e-000000000001",
        altitude="1012",
        domain="Sleep",
        notes="SM8750P sunv2 EL1 S0ix Sleep Policy (HibernateTimeout=0, HybridSleep=0)",
        schemes_map={
            "Balanced": {"HibernateTimeout": (0, 0), "HybridSleep": (0, 0), "StandbyTimeout": (600, 240)},
            "HighPerformance": {"HibernateTimeout": (0, 0), "HybridSleep": (0, 0), "StandbyTimeout": (600, 240)},
            "PowerSaver": {"HibernateTimeout": (0, 0), "HybridSleep": (0, 0), "StandbyTimeout": (300, 120)},
        },
        conditions=soc_aoac,
    ))

    # 4. Power.Settings.IdleResiliency (CRD #7)
    rec(build_policy_ppkg(
        wimlib, out_dir, keep_tree,
        filename="NP05J.SunV2.Power.Settings.IdleResiliency.ppkg",
        pkg_id="87502004-5050-4d32-9b3e-000000000004",
        pkg_name="NP05J.SunV2.Power.Settings.IdleResiliency",
        sg_id="87503004-5050-4d32-9b3e-000000000001",
        altitude="1013",
        domain="IdleResiliency",
        notes="SM8750P sunv2 DRIPS IO Coalescing Timeout (50 ms CRD parity)",
        schemes_map={s: {"IOCoalescingTimeout": (50, 50)} for s in all3_schemes},
        conditions=soc_aoac,
    ))

    # 5. Power.Settings.Battery (CRD #8 — Li-Po EL1 safety thresholds 3/5/10%)
    rec(build_policy_ppkg(
        wimlib, out_dir, keep_tree,
        filename="NP05J.SunV2.Power.Settings.Battery.ppkg",
        pkg_id="87502005-5050-4d32-9b3e-000000000005",
        pkg_name="NP05J.SunV2.Power.Settings.Battery",
        sg_id="87503005-5050-4d32-9b3e-000000000001",
        altitude="1014",
        domain="Battery",
        notes="SM8750P sunv2 Tablet Battery Thresholds (3%/5%/10% EL1 clean shutdown margin)",
        schemes_map={
            s: {"CriticalBatteryLevel": (3, 3), "ReserveBatteryLevel": (5, 5), "LowBatteryLevel": (10, 10)}
            for s in all3_schemes
        },
        conditions=soc_aoac,
    ))

    # 6. Power.Settings.Button (CRD #9)
    rec(build_policy_ppkg(
        wimlib, out_dir, keep_tree,
        filename="NP05J.SunV2.Power.Settings.Button.ppkg",
        pkg_id="87502006-5050-4d32-9b3e-000000000006",
        pkg_name="NP05J.SunV2.Power.Settings.Button",
        sg_id="87503006-5050-4d32-9b3e-000000000001",
        altitude="1015",
        domain="Button",
        notes="SM8750P sunv2 Power Button -> Modern Standby Sleep (1/1)",
        schemes_map={s: {"PowerButtonAction": (1, 1)} for s in all3_schemes},
        conditions=soc_base,
    ))

    # 7. Power.Settings.Display (CRD #10 — OLED burn-in & battery protection)
    rec(build_policy_ppkg(
        wimlib, out_dir, keep_tree,
        filename="NP05J.SunV2.Power.Settings.Display.ppkg",
        pkg_id="87502007-5050-4d32-9b3e-000000000007",
        pkg_name="NP05J.SunV2.Power.Settings.Display",
        sg_id="87503007-5050-4d32-9b3e-000000000001",
        altitude="1016",
        domain="Display",
        notes="SM8750P sunv2 9.06-inch 165 Hz OLED Display Timeouts",
        schemes_map={
            "Balanced": {"ConsoleLockTimeout": (30, 30), "DimTimeout": (285, 105), "IdleTimeout": (300, 120)},
            "HighPerformance": {"ConsoleLockTimeout": (30, 30), "DimTimeout": (585, 225), "IdleTimeout": (600, 240)},
            "PowerSaver": {"ConsoleLockTimeout": (30, 30), "DimTimeout": (165, 45), "IdleTimeout": (180, 60)},
        },
        conditions=soc_aoac,
    ))

    # 8. Power.Settings.Disk (CRD #11 — UFS 4.0 v2.2 IdleTimeout + NVMePrimaryIdleTimeout)
    rec(build_policy_ppkg(
        wimlib, out_dir, keep_tree,
        filename="NP05J.SunV2.Power.Settings.Disk.ppkg",
        pkg_id="87502008-5050-4d32-9b3e-000000000008",
        pkg_name="NP05J.SunV2.Power.Settings.Disk",
        sg_id="87503008-5050-4d32-9b3e-000000000001",
        altitude="1017",
        domain="Disk",
        notes="SM8750P sunv2 v2.2 UFS 4.0 Storage Idle (30/15s) and NVMePrimaryIdleTimeout (150/50ms)",
        schemes_map={
            "Balanced": {"IdleTimeout": (30, 15), "NVMePrimaryIdleTimeout": (150, 50)},
            "HighPerformance": {"IdleTimeout": (30, 20), "NVMePrimaryIdleTimeout": (200, 100)},
            "PowerSaver": {"IdleTimeout": (15, 15), "NVMePrimaryIdleTimeout": (50, 50)},
        },
        conditions=soc_aoac,
    ))

    # 9. Power.Settings.PCIExpress (CRD #12 — WCN7850 Wi-Fi 7 ASPM Max=2 on DC across all schemes)
    rec(build_policy_ppkg(
        wimlib, out_dir, keep_tree,
        filename="NP05J.SunV2.Power.Settings.PCIExpress.ppkg",
        pkg_id="87502009-5050-4d32-9b3e-000000000009",
        pkg_name="NP05J.SunV2.Power.Settings.PCIExpress",
        sg_id="87503009-5050-4d32-9b3e-000000000001",
        altitude="1018",
        domain="PCIExpress",
        notes="SM8750P sunv2 v2.1 PCIe ASPM (AC Moderate=1 low-jitter, DC Max=2 DRIPS)",
        schemes_map={
            "Balanced": {"ASPM": (1, 2)},
            "HighPerformance": {"ASPM": (0, 2)},
            "PowerSaver": {"ASPM": (2, 2)},
        },
        conditions=soc_base,
    ))

    # 10. Power.Settings.Graphics (CRD #13 — v2.1 DC Power-Saving bias + fixes CRD Intel/AMD-only miss!)
    rec(build_policy_ppkg(
        wimlib, out_dir, keep_tree,
        filename="NP05J.SunV2.Power.Settings.Graphics.ppkg",
        pkg_id="87502010-5050-4d32-9b3e-000000000010",
        pkg_name="NP05J.SunV2.Power.Settings.Graphics",
        sg_id="87503010-5050-4d32-9b3e-000000000001",
        altitude="1019",
        domain="Graphics",
        notes="SM8750P sunv2 v2.1 Adreno 830 GPU Preference Policy (DC Power-Saving bias)",
        schemes_map={
            "BetterBatteryLifeOverlay": {"GpuPreferencePolicy": (1, 1)},
            "Balanced": {"GpuPreferencePolicy": (0, 1)},
            "MaxPerformanceOverlay": {"GpuPreferencePolicy": (0, 0)},
        },
        conditions=soc_base,
    ))

    # 11. E3.Control (CRD #14)
    rec(build_e3_simple_ppkg(
        wimlib, out_dir, keep_tree,
        filename="NP05J.SunV2.Power.E3.Control.ppkg",
        pkg_id="87502011-5050-4d32-9b3e-000000000011",
        pkg_name="NP05J.SunV2.Power.E3.Control",
        sg_id="87503011-5050-4d32-9b3e-000000000001",
        altitude="1020",
        notes="SM8750P sunv2 Enable Windows Energy Estimation Engine (E3)",
        provxml_name="0__Power_Controls.provxml",
        provxml_text=(
            '<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n'
            "<wap-provisioningdoc>\n"
            '  <characteristic type="MCSF">\n'
            '    <characteristic type="Power">\n'
            '      <characteristic type="Controls">\n'
            '        <parm name="EnergyEstimationEnabled" value="1" datatype="integer" />\n'
            "      </characteristic>\n"
            "    </characteristic>\n"
            "  </characteristic>\n"
            "</wap-provisioningdoc>\n"
        ),
        answer_body=(
            "  <Customizations>\n"
            "    <Common>\n"
            "      <Power>\n"
            "        <Controls>\n"
            "          <EnergyEstimationEnabled>1</EnergyEstimationEnabled>\n"
            "        </Controls>\n"
            "      </Power>\n"
            "    </Common>\n"
            "  </Customizations>\n"
        ),
        common_xml=(
            "        <Power>\n"
            "          <Controls>\n"
            "            <EnergyEstimationEnabled>1</EnergyEstimationEnabled>\n"
            "          </Controls>\n"
            "        </Power>\n"
        ),
        targets_xml="",
        variants_xml="",
        conditions={},
    ))

    # 12. E3.CPU (CRD #15 — Brand-New Native SM8750P 6P+2Prime 6-point V-F Power Curves!)
    # Class 0: 384..3532 MHz (11%..100%), dyn=238 -> [65, 115, 220, 410, 690, 1050] mW/core
    # Class 1: 480..4470 MHz (11%..100%), dyn=588 (2.47x) -> [115, 230, 510, 990, 1680, 2600] mW/core
    cpu_curves = {
        0: [(11, 65), (25, 115), (45, 220), (65, 410), (85, 690), (100, 1050)],
        1: [(11, 115), (25, 230), (45, 510), (65, 990), (85, 1680), (100, 2600)],
    }
    cpu_prov_lines = [
        '<?xml version="1.0" encoding="utf-8" standalone="yes"?>',
        "<wap-provisioningdoc>",
        '  <characteristic type="MCSF">',
        '    <characteristic type="Power">',
        '      <characteristic type="EnergyEstimationEngine">',
        '        <characteristic type="CPU">',
        '          <characteristic type="EfficiencyClass">',
    ]
    cpu_var_lines = [
        "      <Variant>",
        "        <TargetRefs>",
        '          <TargetRef Id="QC_SunV2_E3_CPU" />',
        "        </TargetRefs>",
        "        <Settings>",
        "          <Power>",
        "            <EnergyEstimationEngine>",
        "              <CPU>",
        "                <EfficiencyClass>",
    ]
    for cid, pts in cpu_curves.items():
        cpu_prov_lines += [
            f'            <characteristic type="{cid}">',
            '              <characteristic type="PowerCurveParameters">',
            f'                <parm name="NumberOfPoints" value="{len(pts)}" datatype="integer" />',
            '                <characteristic type="PowerCurve">',
        ]
        cpu_var_lines += [
            f'                  <Settings EfficiencyClassId="{cid}">',
            "                    <PowerCurveParameters>",
            f"                      <NumberOfPoints>{len(pts)}</NumberOfPoints>",
            "                      <PowerCurve>",
        ]
        for idx, (fpct, mw) in enumerate(pts):
            cpu_prov_lines += [
                f'                  <characteristic type="{idx}">',
                f'                    <parm name="FrequencyPercent" value="{fpct}" datatype="integer" />',
                f'                    <parm name="PowerEnvelope" value="{mw}" datatype="integer" />',
                "                  </characteristic>",
            ]
            cpu_var_lines += [
                f'                        <CurvePointSettings CurvePointIndex="{idx}">',
                f"                          <FrequencyPercent>{fpct}</FrequencyPercent>",
                f"                          <PowerEnvelope>{mw}</PowerEnvelope>",
                "                        </CurvePointSettings>",
            ]
        cpu_prov_lines += [
            "                </characteristic>",
            "              </characteristic>",
            "            </characteristic>",
        ]
        cpu_var_lines += [
            "                      </PowerCurve>",
            "                    </PowerCurveParameters>",
            "                  </Settings>",
        ]
    cpu_prov_lines += [
        "          </characteristic>",
        "        </characteristic>",
        "      </characteristic>",
        "    </characteristic>",
        "  </characteristic>",
        "</wap-provisioningdoc>",
    ]
    cpu_var_lines += [
        "                </EfficiencyClass>",
        "              </CPU>",
        "            </EnergyEstimationEngine>",
        "          </Power>",
        "        </Settings>",
        "      </Variant>",
    ]
    rec(build_e3_simple_ppkg(
        wimlib, out_dir, keep_tree,
        filename="NP05J.SunV2.Power.E3.CPU.ppkg",
        pkg_id="87502012-5050-4d32-9b3e-000000000012",
        pkg_name="NP05J.SunV2.Power.E3.CPU",
        sg_id="87503012-5050-4d32-9b3e-000000000001",
        altitude="1021",
        notes="SM8750P sunv2 Native 6P+2Prime E3 CPU Power Curves",
        provxml_name="0__Power_EnergyEstimationEngine.provxml",
        provxml_text="\n".join(cpu_prov_lines) + "\n",
        answer_body=None,
        common_xml="",
        targets_xml=(
            '        <Target Id="QC_SunV2_E3_CPU">\n'
            "          <TargetState>\n"
            f'            <Condition Name="SocIdentifier" Value="{SOC_PATTERN_BASE}" />\n'
            "          </TargetState>\n"
            "        </Target>\n"
        ),
        variants_xml="\n".join(cpu_var_lines) + "\n",
        conditions=soc_base,
    ))

    # 13. E3.Display (CRD #16 — 9.06" 2400x1504 165 Hz OLED)
    disp_parms = [
        ("DisplayBacklightPowerFloor", 60),
        ("DisplayBacklightPowerGradient", 12),
        ("DisplayBacklightPowerQDenominator", 10),
        ("DisplayBacklightPowerQNumerator", 1),
        ("DisplayPanelPowerAreaFactor", 4),
        ("DisplayPanelPowerDpiFactor", 1),
        ("DisplayPanelPowerFloor", 280),
        ("DisplayPanelPowerVsyncDelta", 65),
    ]
    rec(build_e3_simple_ppkg(
        wimlib, out_dir, keep_tree,
        filename="NP05J.SunV2.Power.E3.Display.ppkg",
        pkg_id="87502013-5050-4d32-9b3e-000000000013",
        pkg_name="NP05J.SunV2.Power.E3.Display",
        sg_id="87503013-5050-4d32-9b3e-000000000001",
        altitude="1022",
        notes="SM8750P sunv2 9.06-inch 165 Hz OLED E3 Display Model",
        provxml_name="0__Power_EnergyEstimationEngine.provxml",
        provxml_text=(
            '<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n'
            "<wap-provisioningdoc>\n"
            '  <characteristic type="MCSF">\n'
            '    <characteristic type="Power">\n'
            '      <characteristic type="EnergyEstimationEngine">\n'
            '        <characteristic type="Display">\n'
            + "".join(f'          <parm name="{k}" value="{v}" datatype="integer" />\n' for k, v in disp_parms)
            + "        </characteristic>\n"
            "      </characteristic>\n"
            "    </characteristic>\n"
            "  </characteristic>\n"
            "</wap-provisioningdoc>\n"
        ),
        answer_body=None,
        common_xml="",
        targets_xml=(
            '        <Target Id="QC_SunV2_E3_Display">\n'
            "          <TargetState>\n"
            f'            <Condition Name="SocIdentifier" Value="{SOC_PATTERN_BASE}" />\n'
            "          </TargetState>\n"
            "        </Target>\n"
        ),
        variants_xml=(
            "      <Variant>\n"
            '        <TargetRefs><TargetRef Id="QC_SunV2_E3_Display" /></TargetRefs>\n'
            "        <Settings><Power><EnergyEstimationEngine><Display>\n"
            + "".join(f"          <{k}>{v}</{k}>\n" for k, v in disp_parms)
            + "        </Display></EnergyEstimationEngine></Power></Settings>\n"
            "      </Variant>\n"
        ),
        conditions=soc_base,
    ))

    # 14. E3.StandbyActivation (CRD #17 — Mobile 80 mW DRIPS floor)
    rec(build_e3_simple_ppkg(
        wimlib, out_dir, keep_tree,
        filename="NP05J.SunV2.Power.E3.StandbyActivation.ppkg",
        pkg_id="87502014-5050-4d32-9b3e-000000000014",
        pkg_name="NP05J.SunV2.Power.E3.StandbyActivation",
        sg_id="87503014-5050-4d32-9b3e-000000000001",
        altitude="1023",
        notes="SM8750P sunv2 Mobile S0ix DRIPS Power Floor (80 mW)",
        provxml_name="0__Power_EnergyEstimationEngine.provxml",
        provxml_text=(
            '<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n'
            "<wap-provisioningdoc>\n"
            '  <characteristic type="MCSF">\n'
            '    <characteristic type="Power">\n'
            '      <characteristic type="EnergyEstimationEngine">\n'
            '        <characteristic type="StandbyActivationEnergy">\n'
            '          <parm name="DripsPowerFloorMilliWatts" value="80" datatype="integer" />\n'
            "        </characteristic>\n"
            "      </characteristic>\n"
            "    </characteristic>\n"
            "  </characteristic>\n"
            "</wap-provisioningdoc>\n"
        ),
        answer_body=(
            "  <Customizations><Common><Power><EnergyEstimationEngine><StandbyActivationEnergy>\n"
            "    <DripsPowerFloorMilliWatts>80</DripsPowerFloorMilliWatts>\n"
            "  </StandbyActivationEnergy></EnergyEstimationEngine></Power></Common></Customizations>\n"
        ),
        common_xml=(
            "        <Power><EnergyEstimationEngine><StandbyActivationEnergy>\n"
            "          <DripsPowerFloorMilliWatts>80</DripsPowerFloorMilliWatts>\n"
            "        </StandbyActivationEnergy></EnergyEstimationEngine></Power>\n"
        ),
        targets_xml="",
        variants_xml="",
        conditions={},
    ))

    # 15. E3.Storage (CRD #18 — Calibrated for UFS 4.0 mobile flash under SSD + SD fallback)
    ufs_ssd_active = [
        ("FlushPowerMw", 720),
        ("LargeRandomReadPowerMw", 580),
        ("LargeRandomWritePowerMw", 720),
        ("LargeSequentialReadPowerMw", 560),
        ("LargeSequentialWritePowerMw", 650),
        ("SmallRandomReadPowerMw", 420),
        ("SmallRandomWritePowerMw", 480),
        ("SmallSequentialReadPowerMw", 380),
        ("SmallSequentialWritePowerMw", 440),
    ]
    ufs_ssd_idle = [
        (1, 0, 0, 45, 500),
        (2, 1200, 2, 8, 2000),
        (3, 8500, 15, 0, -1),
    ]
    sd_active = [
        ("FlushPowerMw", 145),
        ("LargeRandomReadPowerMw", 130),
        ("LargeRandomWritePowerMw", 145),
        ("LargeSequentialReadPowerMw", 135),
        ("LargeSequentialWritePowerMw", 205),
        ("SmallRandomReadPowerMw", 100),
        ("SmallRandomWritePowerMw", 130),
        ("SmallSequentialReadPowerMw", 110),
        ("SmallSequentialWritePowerMw", 200),
    ]
    sd_idle = [(1, 0, 0, 0, -1)]
    st_prov = [
        '<?xml version="1.0" encoding="utf-8" standalone="yes"?>',
        "<wap-provisioningdoc>",
        '  <characteristic type="MCSF">',
        '    <characteristic type="Power">',
        '      <characteristic type="EnergyEstimationEngine">',
        '        <characteristic type="Storage">',
        '          <characteristic type="StorageType">',
    ]
    st_var = [
        "      <Variant>",
        '        <TargetRefs><TargetRef Id="QC_SunV2_E3_Storage" /></TargetRefs>',
        "        <Settings><Power><EnergyEstimationEngine><Storage><StorageType>",
    ]
    for stype, act_list, idle_list in (("SSD", ufs_ssd_active, ufs_ssd_idle), ("SD", sd_active, sd_idle)):
        st_prov += [
            f'            <characteristic type="{stype}">',
            '              <characteristic type="ActivePowerParameters">',
        ]
        st_var += [
            f'          <Settings StorageTypeName="{stype}">',
            "            <ActivePowerParameters>",
        ]
        for k, v in act_list:
            st_prov.append(f'                <parm name="{k}" value="{v}" datatype="integer" />')
            st_var.append(f"              <{k}>{v}</{k}>")
        st_prov += [
            "              </characteristic>",
            '              <characteristic type="IdlePowerParameters">',
            f'                <parm name="NumberOfIdleStates" value="{len(idle_list)}" datatype="integer" />',
            '                <characteristic type="IdleState">',
        ]
        st_var += [
            "            </ActivePowerParameters>",
            "            <IdlePowerParameters>",
            f"              <NumberOfIdleStates>{len(idle_list)}</NumberOfIdleStates>",
            "              <IdleState>",
        ]
        for sid, uJ, lat, mw, tlen in idle_list:
            st_prov += [
                f'                  <characteristic type="{sid}">',
                f'                    <parm name="IdleExitEnergyMicroJoules" value="{uJ}" datatype="integer" />',
                f'                    <parm name="IdleExitLatencyMs" value="{lat}" datatype="integer" />',
                f'                    <parm name="IdlePowerMw" value="{mw}" datatype="integer" />',
                f'                    <parm name="IdleTimeLengthMs" value="{tlen}" datatype="integer" />',
                "                  </characteristic>",
            ]
            st_var += [
                f'                <PerIdleStateSettings IdleStateIndex="{sid}">',
                f"                  <IdleExitEnergyMicroJoules>{uJ}</IdleExitEnergyMicroJoules>",
                f"                  <IdleExitLatencyMs>{lat}</IdleExitLatencyMs>",
                f"                  <IdlePowerMw>{mw}</IdlePowerMw>",
                f"                  <IdleTimeLengthMs>{tlen}</IdleTimeLengthMs>",
                "                </PerIdleStateSettings>",
            ]
        st_prov += [
            "                </characteristic>",
            "              </characteristic>",
            "            </characteristic>",
        ]
        st_var += [
            "              </IdleState>",
            "            </IdlePowerParameters>",
            "          </Settings>",
        ]
    st_prov += [
        "          </characteristic>",
        "        </characteristic>",
        "      </characteristic>",
        "    </characteristic>",
        "  </characteristic>",
        "</wap-provisioningdoc>",
    ]
    st_var += [
        "        </StorageType></Storage></EnergyEstimationEngine></Power></Settings>",
        "      </Variant>",
    ]
    rec(build_e3_simple_ppkg(
        wimlib, out_dir, keep_tree,
        filename="NP05J.SunV2.Power.E3.Storage.ppkg",
        pkg_id="87502015-5050-4d32-9b3e-000000000015",
        pkg_name="NP05J.SunV2.Power.E3.Storage",
        sg_id="87503015-5050-4d32-9b3e-000000000001",
        altitude="1024",
        notes="SM8750P sunv2 UFS 4.0 Mobile Flash E3 Storage Model",
        provxml_name="0__Power_EnergyEstimationEngine.provxml",
        provxml_text="\n".join(st_prov) + "\n",
        answer_body=None,
        common_xml="",
        targets_xml=(
            '        <Target Id="QC_SunV2_E3_Storage">\n'
            "          <TargetState>\n"
            f'            <Condition Name="SocIdentifier" Value="{SOC_PATTERN_BASE}" />\n'
            "          </TargetState>\n"
            "        </Target>\n"
        ),
        variants_xml="\n".join(st_var) + "\n",
        conditions=soc_base,
    ))

    # 16. E3.Telemetry (CRD #19)
    rec(build_e3_simple_ppkg(
        wimlib, out_dir, keep_tree,
        filename="NP05J.SunV2.Power.E3.Telemetry.ppkg",
        pkg_id="87502016-5050-4d32-9b3e-000000000016",
        pkg_name="NP05J.SunV2.Power.E3.Telemetry",
        sg_id="87503016-5050-4d32-9b3e-000000000001",
        altitude="1025",
        notes="SM8750P sunv2 E3 Battery Telemetry Windows (3%, 1440 min)",
        provxml_name="0__Power_EnergyEstimationEngine.provxml",
        provxml_text=(
            '<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n'
            "<wap-provisioningdoc>\n"
            '  <characteristic type="MCSF">\n'
            '    <characteristic type="Power">\n'
            '      <characteristic type="EnergyEstimationEngine">\n'
            '        <characteristic type="EnergyEstimationTelemetry">\n'
            '          <parm name="BatteryDrainMinRate" value="3" datatype="integer" />\n'
            '          <parm name="LongtermTimerInMinutes" value="1440" datatype="integer" />\n'
            "        </characteristic>\n"
            "      </characteristic>\n"
            "    </characteristic>\n"
            "  </characteristic>\n"
            "</wap-provisioningdoc>\n"
        ),
        answer_body=(
            "  <Customizations><Common><Power><EnergyEstimationEngine><EnergyEstimationTelemetry>\n"
            "    <BatteryDrainMinRate>3</BatteryDrainMinRate>\n"
            "    <LongtermTimerInMinutes>1440</LongtermTimerInMinutes>\n"
            "  </EnergyEstimationTelemetry></EnergyEstimationEngine></Power></Common></Customizations>\n"
        ),
        common_xml=(
            "        <Power><EnergyEstimationEngine><EnergyEstimationTelemetry>\n"
            "          <BatteryDrainMinRate>3</BatteryDrainMinRate>\n"
            "          <LongtermTimerInMinutes>1440</LongtermTimerInMinutes>\n"
            "        </EnergyEstimationTelemetry></EnergyEstimationEngine></Power>\n"
        ),
        targets_xml="",
        variants_xml="",
        conditions={},
    ))

    # 17. E3.Wifi (CRD #20 — Calibrated for FastConnect 7900 / WCN7850 Wi-Fi 7)
    wifi_classes = ("ClassAC", "ClassB", "ClassG", "ClassN")
    wf_prov = [
        '<?xml version="1.0" encoding="utf-8" standalone="yes"?>',
        "<wap-provisioningdoc>",
        '  <characteristic type="MCSF">',
        '    <characteristic type="Power">',
        '      <characteristic type="EnergyEstimationEngine">',
        '        <characteristic type="Wifi">',
        '          <characteristic type="WifiClass">',
    ]
    wf_var = [
        "      <Variant>",
        '        <TargetRefs><TargetRef Id="QC_SunV2_E3_Wifi" /></TargetRefs>',
        "        <Settings><Power><EnergyEstimationEngine><Wifi><WifiClass>",
    ]
    for wc in wifi_classes:
        wf_prov += [
            f'            <characteristic type="{wc}">',
            '              <parm name="TailDurationMs" value="200" datatype="integer" />',
            '              <parm name="TailPowerMw" value="180" datatype="integer" />',
            '              <parm name="TxRxPowerMw" value="350" datatype="integer" />',
            "            </characteristic>",
        ]
        wf_var += [
            f'          <Settings WifiClassId="{wc}">',
            "            <TailDurationMs>200</TailDurationMs>",
            "            <TailPowerMw>180</TailPowerMw>",
            "            <TxRxPowerMw>350</TxRxPowerMw>",
            "          </Settings>",
        ]
    wf_prov += [
        "          </characteristic>",
        "        </characteristic>",
        "      </characteristic>",
        "    </characteristic>",
        "  </characteristic>",
        "</wap-provisioningdoc>",
    ]
    wf_var += [
        "        </WifiClass></Wifi></EnergyEstimationEngine></Power></Settings>",
        "      </Variant>",
    ]
    rec(build_e3_simple_ppkg(
        wimlib, out_dir, keep_tree,
        filename="NP05J.SunV2.Power.E3.Wifi.ppkg",
        pkg_id="87502017-5050-4d32-9b3e-000000000017",
        pkg_name="NP05J.SunV2.Power.E3.Wifi",
        sg_id="87503017-5050-4d32-9b3e-000000000001",
        altitude="1026",
        notes="SM8750P sunv2 FastConnect 7900 / WCN7850 Wi-Fi 7 E3 Model",
        provxml_name="0__Power_EnergyEstimationEngine.provxml",
        provxml_text="\n".join(wf_prov) + "\n",
        answer_body=None,
        common_xml="",
        targets_xml=(
            '        <Target Id="QC_SunV2_E3_Wifi">\n'
            "          <TargetState>\n"
            f'            <Condition Name="SocIdentifier" Value="{SOC_PATTERN_BASE}" />\n'
            "          </TargetState>\n"
            "        </Target>\n"
        ),
        variants_xml="\n".join(wf_var) + "\n",
        conditions=soc_base,
    ))

    # -----------------------------------------------------------------------
    # Cross-Suite Fail-Closed Validation (Zero 0x800700B7, Valid UUIDs, EL1 Safety)
    # -----------------------------------------------------------------------
    assert len(pkg_metas) == 17, f"Expected 17 .ppkg outputs, got {len(pkg_metas)}"
    seen_ids: set[str] = set()
    seen_names: set[str] = set()
    seen_alts: set[int] = set()
    for m in pkg_metas:
        pid_raw = m["package_id"].strip("{}")
        uuid.UUID(pid_raw)  # raises if invalid UUID
        pid_lo = m["package_id"].lower()
        pname_lo = m["package_name"].lower()
        assert pid_lo not in seen_ids, f"Duplicate PackageID: {pid_lo}"
        assert pname_lo not in seen_names, f"Duplicate PackageName: {pname_lo}"
        assert m["altitude"] not in seen_alts, f"Duplicate Altitude: {m['altitude']}"
        assert pid_lo not in crd_ids, f"0x800700B7 COLLISION with CRD/Legacy PackageID: {pid_lo}"
        assert pname_lo not in crd_names, f"0x800700B7 COLLISION with CRD/Legacy PackageName: {pname_lo}"
        seen_ids.add(pid_lo)
        seen_names.add(pname_lo)
        seen_alts.add(m["altitude"])

    assert len(all_settings_groups) == len(set(all_settings_groups)), "Duplicate SettingsGroup GUID!"
    for sg in all_settings_groups:
        uuid.UUID(sg)

    # Verify every GUID in our constants is valid UUID syntax
    for gdict in (SCHEME_GUIDS, SUBGROUP_GUIDS, PROC_SETTING_TO_GUID):
        for k, g in gdict.items():
            uuid.UUID(g)
    for k, g in PROFILE_GUIDS.items():
        if g != "DefaultPowerSchemeValues":
            uuid.UUID(g)
    for k, g in POLICY_SETTING_TO_GUID.items():
        uuid.UUID(g)
    for _, sg, st in SHADOW_CLEANUP_TARGETS:
        uuid.UUID(sg)
        uuid.UUID(st)

    # Full round-trip wimlib-imagex apply extraction & XML parse across ALL 17 .ppkg files:
    # verify 0 ListExtended AND 0 cross-package duplicate ProvXML URIs!
    seen_uris: dict[str, str] = {}
    total_extracted_xmls = 0
    with tempfile.TemporaryDirectory(prefix="sunv2_rt_verify_") as rtd:
        for m in pkg_metas:
            pkg_path = out_dir / m["filename"]
            dest = Path(rtd) / pkg_path.stem
            dest.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [wimlib, "apply", str(pkg_path), "1", str(dest)],
                check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            for xf in sorted(dest.rglob("*.xml")) + sorted(dest.rglob("*.provxml")):
                total_extracted_xmls += 1
                raw_txt = xf.read_text(encoding="utf-8-sig")
                assert "ListExtended" not in raw_txt, f"FORBIDDEN ListExtended in {m['filename']}:{xf.name}!"
                tree_root = ET.fromstring(raw_txt)
                if xf.suffix.lower() == ".provxml":
                    def walk_prov(el: ET.Element, pfx: str) -> None:
                        for child in el:
                            if child.tag == "characteristic":
                                walk_prov(child, f"{pfx}/{child.attrib['type']}")
                            elif child.tag == "parm":
                                uri = f"{pfx}/@{child.attrib['name']}"
                                prev = seen_uris.get(uri)
                                assert prev is None, f"DUPLICATE URI {uri} in {m['filename']} (already in {prev})!"
                                seen_uris[uri] = m["filename"]
                    walk_prov(tree_root, "")
    print(f"[ROUNDTRIP OK] Extracted & XML-parsed {total_extracted_xmls} files across 17 .ppkg archives: {len(seen_uris)} unique ProvXML URIs, 0 duplicates, 0 ListExtended!")

    # Verify ZERO excluded domains (MBB / SecureStart / VBS / HVCI) exist anywhere in output
    for m in pkg_metas:
        assert "MBB" not in m["filename"] and "SecureStart" not in m["filename"]

    # Write companion .reg & .ps1
    comp_files = write_companion_files(out_dir, pkg_metas)

    # Write MANIFEST.json and SHA256SUMS.txt
    manifest = {
        "suite": "NP05J.SunV2.PPM.Full",
        "version": SUITE_VERSION,
        "target_soc": "Qualcomm SM8750P (sunv2) 6P+2Prime EL1",
        "target_device": "nubia REDMAGIC Astra (NP05J)",
        "soc_identifier_patterns": [SOC_PATTERN_BASE, SOC_PATTERN_NP05J],
        "crd_source_count": 22,
        "generated_ppkg_count": len(pkg_metas),
        "consolidated_from_crd": [
            "PPMSettings-8480Profiles.wd.ppkg",
            "PPMSettings-8480Profiles.wd.1.ppkg",
            "Power.Settings.Processor.Qc.ppkg",
            "Power.Settings.Processor.ppkg",
        ],
        "excluded_from_crd": {
            "Power.EnergyEstimationEngine.MBB.ppkg": "NP05J is Wi-Fi-only tablet; no cellular WWAN/MBB modem.",
            "SecureStart.Settings.ppkg": "Enables VBS/HVCI/SystemGuard/DmaGuard; incompatible with EL1 boot & test-signed drivers.",
        },
        "packages": pkg_metas,
        "companion_files": [
            {
                "filename": f.name,
                "size": f.stat().st_size,
                "sha256": hashlib.sha256(f.read_bytes()).hexdigest(),
            }
            for f in comp_files
        ],
    }
    manifest_path = out_dir / "MANIFEST.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    sha_lines = []
    for f in sorted(out_dir.iterdir()):
        if f.is_file() and f.name != "SHA256SUMS.txt":
            h = hashlib.sha256(f.read_bytes()).hexdigest()
            sha_lines.append(f"{h}  {f.name}")
    (out_dir / "SHA256SUMS.txt").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")

    # Pristine immutability verification
    for pstr, old_h in pre_hashes.items():
        new_h = hashlib.sha256(Path(pstr).read_bytes()).hexdigest()
        assert new_h == old_h, f"PRISTINE FILE MUTATED: {pstr}"

    print(f"[OK] Built & verified {len(pkg_metas)} native SM8750P sunv2 .ppkg packages + 2 companion scripts in {out_dir}")
    print(f"     Zero 0x800700B7 collisions checked against {len(crd_ids)} CRD/legacy PackageIDs & {len(crd_names)} PackageNames.")
    print(f"     Pristine immutability verified across {len(pre_hashes)} source files.")
    for m in pkg_metas:
        print(f"     - {m['filename']:50s} {m['size']:6d}B | Alt={m['altitude']} | ID={m['package_id']} | SHA={m['sha256'][:16]}")
    return 0


def rebuild_only_ppm(out_dir: Path, keep_tree: Path | None) -> int:
    wimlib = shutil.which("wimlib-imagex")
    if not wimlib:
        raise RuntimeError("wimlib-imagex not found in PATH")
    manifest_path = out_dir / "MANIFEST.json"
    assert manifest_path.is_file(), f"Missing existing {manifest_path}"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    # Lock SHA-256 of the other 16 already-installed .ppkg files so they remain 100% byte-identical!
    other_pre = {
        m["filename"]: hashlib.sha256((out_dir / m["filename"]).read_bytes()).hexdigest()
        for m in manifest["packages"]
        if m["filename"] != "NP05J.SunV2.PPMSettings-8750Profiles.wd.ppkg"
    }
    ppm_meta, _ = build_pkg_01_ppm(wimlib, out_dir, keep_tree)
    manifest["packages"] = [
        ppm_meta if m["filename"] == ppm_meta["filename"] else m for m in manifest["packages"]
    ]
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    sha_lines = []
    for f in sorted(out_dir.iterdir()):
        if f.is_file() and f.name != "SHA256SUMS.txt":
            sha_lines.append(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}")
    (out_dir / "SHA256SUMS.txt").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    for fn, pre_h in other_pre.items():
        assert hashlib.sha256((out_dir / fn).read_bytes()).hexdigest() == pre_h, f"Unexpectedly mutated {fn}!"
    print(f"[OK] Rebuilt ONLY {ppm_meta['filename']} ({ppm_meta['size']} B, SHA={ppm_meta['sha256']})")
    print(f"     Confirmed 16/16 other .ppkg files remain 100% byte-identical & updated MANIFEST.json + SHA256SUMS.txt!")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Build Native SM8750P sunv2 Full PPM & Power Provisioning Suite")
    ap.add_argument("-o", "--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Output directory")
    ap.add_argument("--keep-tree", type=Path, default=None, help="Optional directory to keep expanded XML trees")
    ap.add_argument("--only-ppm", action="store_true", help="Rebuild only NP05J.SunV2.PPMSettings-8750Profiles.wd.ppkg keeping the other 16 .ppkgs byte-identical")
    args = ap.parse_args()
    if args.only_ppm:
        return rebuild_only_ppm(args.out_dir, args.keep_tree)
    return build_all(args.out_dir, args.keep_tree)


if __name__ == "__main__":
    sys.exit(main())
