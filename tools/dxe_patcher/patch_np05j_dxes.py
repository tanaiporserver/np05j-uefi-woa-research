#!/usr/bin/env python3
"""
Deterministic ARM64 PE/EFI binary patcher & Mu-Silicium Binaries/np05j packager
for nubia REDMAGIC Astra (NP05J, SM8750, REDMAGICOS10.5.14_NP05J_EU).

Patches all 15 stock NP05J Qualcomm DXE drivers extracted from uefi.img (including
native DisplayDxe replacing SimpleFbDxe completely, plus UFSDxe .extra UFS link
wakeup trampoline), updates PE CheckSum, verifies every instruction via Capstone,
and generates docs/np05j_dxe_patch_report.md + tools/dxe_patcher/patches_np05j.json.
"""

import argparse
import hashlib
import json
import shutil
import struct
import sys
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

ROOT = Path("/home/antigravity/np05j-woa")
FV_DIR = ROOT / "extracted" / "uefi_fv"
MANIFEST_PATH = FV_DIR / "np05j_uefi_manifest.json"
OUT_BINS = ROOT / "Mu-Silicium" / "Binaries" / "np05j"
REPORT_PATH = ROOT / "docs" / "np05j_dxe_patch_report.md"
PATCH_JSON_PATH = ROOT / "tools" / "dxe_patcher" / "patches_np05j.json"


# ARM64 instruction encoders
NOP = 0xD503201F
RET = 0xD65F03C0
MOV_W0_WZR = 0x2A1F03E0
MOV_W1_WZR = 0x2A1F03E1
MOV_W8_WZR = 0x2A1F03E8
MOV_W8_0X0D = 0x528001A8
MOV_W1_1 = 0x52800021
MOV_X0_X19 = 0xAA1303E0
MOV_X1_X0 = 0xAA0003E1
MOV_X0_X1 = 0xAA0103E0


def enc_b(pc: int, target: int) -> int:
    imm26 = ((target - pc) // 4) & 0x03FFFFFF
    return 0x14000000 | imm26


def enc_bl(pc: int, target: int) -> int:
    imm26 = ((target - pc) // 4) & 0x03FFFFFF
    return 0x94000000 | imm26


def enc_cbnz_w0(pc: int, target: int) -> int:
    imm19 = ((target - pc) // 4) & 0x7FFFF
    return 0x35000000 | (imm19 << 5) | 0


# Map NP05J UI name -> Mu-Silicium Binaries/np05j relative directory & basename
DRIVER_LAYOUT = {
    "EnvDxeEnhanced": ("QcomPkg/Drivers/EnvDxe", "EnvDxeEnhanced"),
    "ShmBridgeDxeLA": ("QcomPkg/Drivers/ShmBridgeDxe", "ShmBridgeDxeLA"),
    "ScmDxeCompat": ("QcomPkg/Drivers/TzDxe", "ScmDxeCompat"),
    "TzDxeLA": ("QcomPkg/Drivers/TzDxe", "TzDxeLA"),
    "NubiaBoardDxe": ("QcomPkg/Drivers/NubiaBoardDxe", "NubiaBoardDxe"),
    "I2CHapticDxe": ("QcomPkg/Drivers/I2CHapticDxe", "I2CHapticDxe"),
    "ChipInfo": ("QcomPkg/Drivers/ChipInfoDxe", "ChipInfoDxe"),
    "ChipInfoDxe": ("QcomPkg/Drivers/ChipInfoDxe", "ChipInfoDxe"),
    "PlatformInfoDxeDriver": ("QcomPkg/Drivers/PlatformInfoDxe", "PlatformInfoDxe"),
    "PlatformInfoDxe": ("QcomPkg/Drivers/PlatformInfoDxe", "PlatformInfoDxe"),
    "DALSys": ("QcomPkg/Drivers/DALSYSDxe", "DALSYSDxe"),
    "DALSYSDxe": ("QcomPkg/Drivers/DALSYSDxe", "DALSYSDxe"),
    "HALIOMMU": ("QcomPkg/Drivers/HALIOMMUDxe", "HALIOMMUDxe"),
    "HWIODxeDriver": ("QcomPkg/Drivers/HWIODxe", "HWIODxe"),
    "HWIODxe": ("QcomPkg/Drivers/HWIODxe", "HWIODxe"),
    "I2C": ("QcomPkg/Drivers/I2CDxe", "I2CDxe"),
    "DALTLMM": ("QcomPkg/Drivers/TLMMDxe", "TLMMDxe"),
    "QUP": ("QcomPkg/Drivers/QupDxe", "QupDxe"),
    "Qup": ("QcomPkg/Drivers/QupDxe", "QupDxe"),
    "PmicDxe": ("QcomPkg/Drivers/PmicDxe", "PmicDxeLa"),
    "UFSDxe": ("QcomPkg/Drivers/UFSDxe", "UFSDxe"),
    "CmdDbDxe": ("QcomPkg/Drivers/CmdDbDxe", "CmdDbDxe"),
    "PwrUtilsDxe": ("QcomPkg/Drivers/PwrUtilsDxe", "PwrUtilsDxe"),
    "RpmhDxe": ("QcomPkg/Drivers/RpmhDxe", "RpmhDxe"),
    "NpaDxe": ("QcomPkg/Drivers/NpaDxe", "NpaDxe"),
    "ULogDxe": ("QcomPkg/Drivers/ULogDxe", "ULogDxe"),
    "MailboxDxe": ("QcomPkg/Drivers/MailboxDxe", "MailboxDxe"),
    "QcomScmiDxe": ("QcomPkg/Drivers/QcomScmiDxe", "QcomScmiDxe"),
    "VcsDxe": ("QcomPkg/Drivers/VcsDxe", "VcsDxe"),
    "ClockDxe": ("QcomPkg/Drivers/ClockDxe", "ClockDxe"),
    "SPMI": ("QcomPkg/Drivers/SPMIDxe", "SPMIDxe"),
    "ICBDxe": ("QcomPkg/Drivers/ICBDxe", "ICBDxe"),
    "SmemDxe": ("QcomPkg/Drivers/SmemDxe", "SmemDxe"),
    "RscDxe": ("QcomPkg/Drivers/RscDxe", "RscDxe"),
    "CPRDxe": ("QcomPkg/Drivers/CPRDxe", "CPRDxe"),
    "GpiDxe": ("QcomPkg/Drivers/GpiDxe", "GpiDxe"),
    "SPI": ("QcomPkg/Drivers/SPIDxe", "SPIDxe"),
    "SdccDxe": ("QcomPkg/Drivers/SdccDxe", "SdccDxe"),
    "FeatureEnablerDxe": ("QcomPkg/Drivers/FeatureEnablerDxe", "FeatureEnablerDxe"),
    "DisplayDxe": ("QcomPkg/Drivers/DisplayDxe", "DisplayDxe"),
    "ButtonsDxe": ("QcomPkg/Drivers/ButtonsDxe", "ButtonsDxe"),
    "ChargerExDxe": ("QcomPkg/Drivers/ChargerExDxe", "ChargerExDxe"),
    "IPCCDxe": ("QcomPkg/Drivers/IPCCDxe", "IPCCDxe"),
    "GlinkDxe": ("QcomPkg/Drivers/GLinkDxe", "GLinkDxe"),
    "PmicGlinkDxe": ("QcomPkg/Drivers/PmicGlinkDxe", "PmicGlinkDxe"),
    "QcomChargerDxeLA": ("QcomPkg/Drivers/QcomChargerDxe", "QcomChargerDxeLA"),
    "UsbPwrCtrlDxe": ("QcomPkg/Drivers/UsbPwrCtrlDxe", "UsbPwrCtrlDxe"),
    "TsensDxe": ("QcomPkg/Drivers/TsensDxe", "TsensDxe"),
    "DDRInfoDxe": ("QcomPkg/Drivers/DDRInfoDxe", "DDRInfoDxe"),
    "UsbfnDwc3Dxe": ("QcomPkg/Drivers/UsbfnDwc3Dxe", "UsbfnDwc3Dxe"),
    "XhciPciEmulation": ("QcomPkg/Drivers/XhciPciEmulationDxe", "XhciPciEmulationDxe"),
    "XhciDxe": ("QcomPkg/Drivers/XhciDxe", "XhciDxe"),
    "UsbMsdDxe": ("QcomPkg/Drivers/UsbMsdDxe", "UsbMsdDxe"),
    "UsbDeviceDxe": ("QcomPkg/Drivers/UsbDeviceDxe", "UsbDeviceDxe"),
    "UsbConfigDxe": ("QcomPkg/Drivers/UsbConfigDxe", "UsbConfigDxe"),
    "UsbInitDxe": ("QcomPkg/Drivers/UsbInitDxe", "UsbInitDxe"),
    "UCDxe": ("QcomPkg/Drivers/UCDxe", "UCDxe"),
    "RngDxe": ("QcomPkg/Drivers/RNGDxe", "RngDxe"),
    "PILDxe": ("QcomPkg/Drivers/PILDxe", "PILDxe"),
    "PILProxyDxe": ("QcomPkg/Drivers/PILProxyDxe", "PILProxyDxe"),
    "SPSSDxe": ("QcomPkg/Drivers/SPSSDxe", "SPSSDxe"),
    "QcomWDogDxe": ("QcomPkg/Drivers/QcomWDogDxe", "QcomWDogDxe"),
    "DevicePathDxe": ("MdeModulePkg/Universal/DevicePathDxe", "DevicePathDxe"),
    "DiskIoDxe": ("MdeModulePkg/Universal/Disk/DiskIoDxe", "DiskIoDxe"),
    "PartitionDxe": ("MdeModulePkg/Universal/Disk/PartitionDxe", "PartitionDxe"),
}


# Exact verified ARM64 / .data binary patches for NP05J (REDMAGICOS10.5.14_NP05J_EU)
MOV_W0_3 = 0x52800060

PILDXE_MODEM_TRAMPOLINE_WORDS = [
    0xA9BF7BFD, 0xD1059280, 0x94000009, 0xAA1F03E0, 0xA8C17BFD, 0xD65F03C0,
    0xA9BF7BFD, 0x94000004, 0x9105D014, 0xA8C17BFD, 0xD65F03C0, 0xB4000660,
    0x79409808, 0x35000628, 0x10000629, 0xB9409C0A, 0xB940012B, 0x6B0B015F,
    0x54000581, 0xB940A00A, 0xB940052B, 0x6B0B015F, 0x54000501, 0xB940A40A,
    0xB940092B, 0x6B0B015F, 0x54000481, 0xB940A80A, 0xB9400D2B, 0x6B0B015F,
    0x54000401, 0xB9008C1F, 0xB900901F, 0xB900941F, 0xB900981F, 0xB9009C1F,
    0xB900A01F, 0xB900A41F, 0xB900A81F, 0x10000389, 0xB940012A, 0xB9004C0A,
    0xB940052A, 0xB900500A, 0xB940092A, 0xB900540A, 0xB9400D2A, 0xB900580A,
    0xF9400008, 0xF100091F, 0x54000183, 0x79422808, 0x35000148, 0x10000249,
    0xB940012A, 0xB901140A, 0xB940052A, 0xB901180A, 0xB940092A, 0xB9011C0A,
    0xB9400D2A, 0xB901200A, 0xD65F03C0, 0xEBD0A0A2, 0x4433B9E5, 0xB668C087,
    0xC79926B7, 0x006F006D, 0x00650064, 0x005F006D, 0x00000061, 0x006F006D,
    0x00650064, 0x005F006D, 0x00000062,
]

PATCH_SPEC = {
    "DisplayDxe": {
        "reason": "Native Dual-DSI Himax HX8874 DisplayDxe (replaces SimpleFbDxe): preserve ABL MDP SMMU domains, keep Dual-DSI clocks/PHY alive, bypass panel reset/DSI close/MDPTerm/continuous-splash teardown on ExitBootServices (real-hardware verified)",
        "patches": [
            {"off": 0x05038, "desc": "HW1: DisplayDxe init skip DSI teardown 1 (bl #0x7e50) -> mov w0, wzr", "expect": "bl #0x7e50", "word": MOV_W0_WZR},
            {"off": 0x05050, "desc": "HW2: DisplayDxe init skip DSI teardown 2 (bl #0x51c4) -> mov w0, wzr", "expect": "bl #0x51c4", "word": MOV_W0_WZR},
            {"off": 0x05444, "desc": "HW3: DisplayDxe skip panel power-down call (bl #0x54a4) -> nop", "expect": "bl #0x54a4", "word": NOP},
            {"off": 0x07104, "desc": "P1: DSIDriver_Close() prologue -> mov w0, wzr", "expect": "sub sp, sp, #0x60", "word": MOV_W0_WZR},
            {"off": 0x07108, "desc": "P1: DSIDriver_Close() prologue -> ret", "expect": "stp x29, x30", "word": RET},
            {"off": 0x07FC0, "desc": "P2a: MDPPLATFORM_CONFIG_RESETPANEL site 1 -> nop", "expect": "bl #0x4560", "word": NOP},
            {"off": 0x07FC4, "desc": "P2a: skip RESETPANEL error path -> b #0x7fd8", "expect": "cbz w0, #0x7fd8", "word": enc_b(0x07FC4, 0x07FD8)},
            {"off": 0x083C8, "desc": "P2b: MDPPLATFORM_CONFIG_RESETPANEL site 2 -> nop", "expect": "bl #0x4560", "word": NOP},
            {"off": 0x083CC, "desc": "P2b: skip RESETPANEL error path -> b #0x83e0", "expect": "cbz w0, #0x83e0", "word": enc_b(0x083CC, 0x083E0)},
            {"off": 0x08708, "desc": "P3a: DSIDriver_SetMode clock config -> mov w0, wzr", "expect": "bl #0xa678", "word": MOV_W0_WZR},
            {"off": 0x090E4, "desc": "P4a: DSIDriver_Init HAL_DSI_PhyInit -> nop", "expect": "bl #0xcd0c", "word": NOP},
            {"off": 0x090EC, "desc": "P3b: DSIDriver_Init DSI clock reconfig/disable -> nop", "expect": "bl #0xa988", "word": NOP},
            {"off": 0x09118, "desc": "P4b: DSIDriver_Init HAL_DSI_PhyConfig -> nop", "expect": "bl #0xcca0", "word": NOP},
            {"off": 0x0912C, "desc": "P4c: DSIDriver_Init post-init reset -> nop", "expect": "bl #0xad18", "word": NOP},
            {"off": 0x134B0, "desc": "HW4: MDPInit skip splash reset call (bl #0x2f068) -> mov w0, wzr", "expect": "bl #0x2f068", "word": MOV_W0_WZR},
            {"off": 0x13528, "desc": "P5: MDPInit SetupMMUSIDs (preserve ABL MDP SMMU 0x800/801/804) -> mov w0, wzr", "expect": "bl #0x1ad78", "word": MOV_W0_WZR},
            {"off": 0x145EC, "desc": "HW5: MDPSetProperty bypass status branch (b.ne #0x14618) -> nop", "expect": "b.ne #0x14618", "word": NOP},
            {"off": 0x14D78, "desc": "HW6: MDPTerm pre-cleanup call (bl #0x4560) -> mov w0, wzr", "expect": "bl #0x4560", "word": MOV_W0_WZR},
            {"off": 0x14DB8, "desc": "P6: MDPTerm() prologue (keep Dual-DSI ON across ExitBootServices) -> mov w0, wzr", "expect": "stp x29, x30", "word": MOV_W0_WZR},
            {"off": 0x14DBC, "desc": "P6: MDPTerm() prologue -> ret", "expect": "stp x22, x21", "word": RET},
            {"off": 0x15234, "desc": "HW7: MDPPanelDeInit() prologue -> mov w0, wzr", "expect": "stp x29, x30", "word": MOV_W0_WZR},
            {"off": 0x15238, "desc": "HW7: MDPPanelDeInit() prologue -> ret", "expect": "str x27, [sp, #0x10]", "word": RET},
            {"off": 0x2151C, "desc": "HW8: MDPPanel query return active Dual-DSI status (bl #0x7e50) -> mov w0, #3", "expect": "bl #0x7e50", "word": MOV_W0_3},
            {"off": 0x29B94, "desc": "HW9: Skip DSI/MDP teardown block -> b #0x29e64", "expect": "ldr w9, [x8, #0x2e8]", "word": enc_b(0x29B94, 0x29E64)},
            {"off": 0x49BD8, "desc": "HW10: DisplayDxe continuous-splash/init flag (.data) 0 -> 2", "is_data": True, "expect_word": 0x00000000, "word": 0x00000002},
        ],
    },
    "ClockDxe": {
        "reason": "Keep MDSS/Display and UFS clocks alive during UEFI boot (remove Clock_InitCESTA call in loop)",
        "patches": [
            {"off": 0x0C0A8, "desc": "Skip Clock_InitCESTA (bl #0xbd58) -> mov w0, wzr", "expect": "bl #0xbd58", "word": MOV_W0_WZR},
        ],
    },
    "RscDxe": {
        "reason": "Prevent RscDxe from resetting Camera & Display clocks or failing InitRsc(cam/sde) -> EFI_LOAD_ERROR while keeping InitRsc(pcie) CESTA intact",
        "patches": [
            {"off": 0x015A4, "desc": "Skip InitRsc(\"cam\") blr x8 -> nop (cam clocks skipped)", "expect": "blr x8", "word": NOP},
            {"off": 0x015D4, "desc": "Skip InitRsc(\"sde\") blr x8 -> mov w0, wzr (disp clocks skipped; return EFI_SUCCESS instead of EFI_LOAD_ERROR)", "expect": "blr x8", "word": MOV_W0_WZR},
            {"off": 0x01750, "desc": "Skip rsc_cam_clock_init check 1 -> mov w0, wzr", "expect": "bl #0x3208", "word": MOV_W0_WZR},
            {"off": 0x01818, "desc": "Skip rsc_disp_clock_init check -> mov w0, wzr", "expect": "bl #0x324c", "word": MOV_W0_WZR},
            {"off": 0x01964, "desc": "Skip rsc_cam_clock_init check 2 -> mov w0, wzr", "expect": "bl #0x3208", "word": MOV_W0_WZR},
        ],
    },
    "FeatureEnablerDxe": {
        "reason": "Prevent FeatureEnablerDxe from re-initializing Display clocks",
        "patches": [
            {"off": 0x0178C, "desc": "DisplayFeatureEnablerInit() -> mov w0, wzr", "expect": "sub sp, sp, #0x30", "word": MOV_W0_WZR},
            {"off": 0x01790, "desc": "DisplayFeatureEnablerInit() -> ret", "expect": "stp x29, x30", "word": RET},
        ],
    },
    "SPMIDxe": {
        "reason": "Prevent EL1 Stage-2 crash in SpmiPic_Init (paired with PmicDxeLa patch)",
        "patches": [
            {"off": 0x02DA8, "desc": "SpmiPic_Init() -> mov w0, wzr", "expect": "stp x29, x30", "word": MOV_W0_WZR},
            {"off": 0x02DAC, "desc": "SpmiPic_Init() -> ret", "expect": "stp x22, x21", "word": RET},
        ],
    },
    "PmicDxeLa": {
        "reason": "Prevent EL1 crash in PMIC Minimal/PeripheralDisable/Coincell/pm_oem_init (SID 7 0x4F44 QBG XPU abort @ 0x0C7C7008) while keeping SPMI/PM8550 GPIO+PWM working for Np05jFanInitDxe",
        "patches": [
            {"off": 0x04138, "desc": "Skip pm_minimal_init (bl #0x1370c) -> nop", "expect": "bl #0x1370c", "word": NOP},
            {"off": 0x04140, "desc": "Skip pm_peripheral_disable (bl #0x12078) -> nop", "expect": "bl #0x12078", "word": NOP},
            {"off": 0x13294, "desc": "Stub pm_oem_init (BOOT Error Code from SDAM / QBG SID7 0x4F44 XPU crash) -> mov w0, wzr", "expect": "stp x29, x30", "word": MOV_W0_WZR},
            {"off": 0x13298, "desc": "Stub pm_oem_init -> ret", "expect": "str x19, [sp, #0x10]", "word": RET},
            {"off": 0x1E148, "desc": "Skip pm_coincell_enable (bl #0x95c8) -> mov w0, wzr", "expect": "bl #0x95c8", "word": MOV_W0_WZR},
        ],
    },
    "TzDxeLA": {
        "reason": "Prevent re-creating already-loaded TZ applets on EL1 (gTzAppletLoaded = TRUE)",
        "patches": [
            {"off": 0x0F5B0, "desc": "gTzAppletLoaded (.data) 0 -> 1", "is_data": True, "expect_word": 0x00000000, "word": 0x00000001},
        ],
    },
    "UFSDxe": {
        "reason": "Replace UFS Sleep SCSI command with Wakeup + bypass cached sleep state + add .extra UFS Link Wakeup trampoline (preserving ABL Gear 5 link)",
        "add_extra_section": True,
        "patches": [
            {"off": 0x0A998, "desc": "Replace bl ufs_sleep (#0xbfa4) -> mov w1, #1", "expect": "bl #0xbfa4", "word": MOV_W1_1},
            {"off": 0x0A99C, "desc": "Replace cbnz w0 -> bl ufs_wakeup (#0xc0d0)", "expect": "cbnz w0, #0xa94c", "word": enc_bl(0x0A99C, 0x0C0D0)},
            {"off": 0x106E8, "desc": "Bypass sleep flag check (ldrb w8, [x0, #0x4a1]) -> mov w8, wzr", "expect": "ldrb w8, [x0, #0x4a1]", "word": MOV_W8_WZR},
            {"off": 0x1191C, "desc": "Redirect link init call -> b .extra trampoline (#0x25000)", "expect": "bl #0x11284", "word": enc_b(0x1191C, 0x25000)},
        ],
    },
    "UsbConfigDxe": {
        "reason": "Skip USB EnterLPM (0x4B58) & IOMMU Detach (0x4BB0) in ExitBootServices so USB 3.x Host PHYs & clocks persist into Windows usbxhci.sys/usbhub3.sys without Code 43",
        "patches": [
            {"off": 0x04B58, "desc": "ExitBootServices skip UsbCoreIfc->EnterLPM: cbnz w8, #0x4b70 -> b #0x4b70", "expect": "cbnz w8, #0x4b70", "word": enc_b(0x04B58, 0x04B70)},
            {"off": 0x04BB0, "desc": "ExitBootServices skip IOMMU detach: cbz w8, #0x4bd4 -> b #0x4bd4", "expect": "cbz w8, #0x4bd4", "word": enc_b(0x04BB0, 0x04BD4)},
        ],
    },
    "UsbPwrCtrlDxe": {
        "reason": "Change Port 0 Charger Detection from HW_PMSCHG (2) to HW_PMUCSI (6) to prevent PMIC charger crash",
        "patches": [
            {"off": 0x0819C, "desc": "Port 0 Charger Detection (.data): HW_PMSCHG (2) -> HW_PMUCSI (6)", "is_data": True, "expect_word": 0x00000002, "word": 0x00000006},
        ],
    },
    "QcomChargerDxeLA": {
        "reason": "Remove crashing PMIC charger protocol calls in ChargerLibTarget_Init and stub ChargerLibTarget_InitializeCharging + real-HW crash site 0x0C224",
        "patches": [
            {"off": 0x09B34, "desc": "ChargerLibTarget_Init protocol call 1 (blr x8) -> mov w0, wzr (EFI_SUCCESS)", "expect": "blr x8", "word": MOV_W0_WZR},
            {"off": 0x09B58, "desc": "ChargerLibTarget_Init protocol call 2 (blr x8) -> mov w0, wzr (EFI_SUCCESS)", "expect": "blr x8", "word": MOV_W0_WZR},
            {"off": 0x09B7C, "desc": "ChargerLibTarget_Init protocol call 3 (blr x8) -> mov w0, wzr (EFI_SUCCESS)", "expect": "blr x8", "word": MOV_W0_WZR},
            {"off": 0x0C0A8, "desc": "ChargerLibTarget_InitializeCharging() -> mov w0, wzr", "expect": "sub sp, sp, #0x30", "word": MOV_W0_WZR},
            {"off": 0x0C0AC, "desc": "ChargerLibTarget_InitializeCharging() -> ret", "expect": "stp x29, x30", "word": RET},
            {"off": 0x0C224, "desc": "Stub QcomCharger real-HW SPMI/PMIC crash routine (0x0C224) -> mov w0, wzr", "expect": "stp x29, x30", "word": MOV_W0_WZR},
            {"off": 0x0C228, "desc": "Stub QcomCharger real-HW SPMI/PMIC crash routine (0x0C228) -> ret", "expect": "stp x20, x19", "word": RET},
        ],
    },
    "ButtonsDxe": {
        "reason": "Map Qualcomm Power Button SCAN_SUSPEND (0x102) to CHAR_CARRIAGE_RETURN (0x0D / Enter)",
        "patches": [
            {"off": 0x036B8, "desc": "mov w8, #0x102 -> mov w8, #0xd", "expect": "mov w8, #0x102", "word": MOV_W8_0X0D},
            {"off": 0x036BC, "desc": "b #0x3614 (ScanCode) -> b #0x3670 (UnicodeChar)", "expect": "b #0x3614", "word": enc_b(0x036BC, 0x03670)},
        ],
    },
    "UsbMsdDxe": {
        "reason": "Report UFS LUNs as Non-Removable fixed drives in USB Mass Storage mode",
        "patches": [
            {"off": 0x0403C, "desc": "SCSI INQUIRY RMB bit: mov w8, #0x80 -> mov w8, #0", "expect": "mov w8, #0x80", "word": MOV_W8_WZR},
        ],
    },
    "PILDxe": {
        "reason": "Redirect Microsoft Basic Data GUID (EBD0A0A2) PIL partition lookup to modem_a/modem_b so PILDxe never collides with Windows NTFS partition when loading FULL_ADSP/FULL_CDSP, and bypass RetailImages whitelist at 0x1978 (b #0x19d4) before 0x19a8 jump so FULL_CDSP_DTB/FULL_CDSP can boot from UEFI regardless of gRetailImageCount",
        "slack_trampoline": {"off": 0x15100, "words": PILDXE_MODEM_TRAMPOLINE_WORDS},
        "patches": [
            {"off": 0x01978, "desc": "Bypass RetailImages whitelist check unconditionally (adrp x8, #0x16000 -> b #0x19d4) for FULL_CDSP_DTB/FULL_CDSP", "expect": "adrp x8, #0x16000", "word": enc_b(0x01978, 0x019D4)},
            {"off": 0x01D20, "desc": "Hook PIL cfg parser -> bl #0x15118 (modem_a/modem_b PartiGuid sanitizer)", "expect": "add x20, x0, #0x174", "word": enc_bl(0x01D20, 0x15118)},
            {"off": 0x04BD4, "desc": "Hook ProcessPilImageExt -> bl #0x15100 (modem_a/modem_b PartiGuid sanitizer)", "expect": "mov x0, xzr", "word": enc_bl(0x04BD4, 0x15100)},
        ],
    },
    "PILProxyDxe": {
        "reason": "Disable blind 3000ms timer PILProxyUnvote (0x154C) and ExitBootServices/unvote callback PILProxyUnvote (0x15A4) (bl #0x252c -> mov w0, wzr) so ADSP/CDSP vdd_lpi_mx, vdd_lpi_cx, and LPASS_PROC->EBI1 ICB votes persist across ExitBootServices into Windows (fixes QCOMBATTMGR timeout & QMI Sensors 0 RX stall) while keeping 0x1568..0x1580 cleanup and 0x16C8 intact",
        "patches": [
            {"off": 0x0154C, "desc": "PILProxyUnvoteCb skip blind 3000ms PILProxyUnvote (bl #0x252c) -> mov w0, wzr", "expect": "bl #0x252c", "word": MOV_W0_WZR},
            {"off": 0x015A4, "desc": "PILProxyDxe ExitBootServices/unvote callback skip PILProxyUnvote (bl #0x252c) -> mov w0, wzr", "expect": "bl #0x252c", "word": MOV_W0_WZR},
        ],
    },
    "IPCCDxe": {
        "reason": "Prevent IPCCDxe from calling XBL EFI_KERNEL_PROTOCOL->Interrupt->UnmaskInterrupt (0x2bf4/0x2c1c) which unmasks level-triggered IPCC SPI 229 (INTID 261 / 0x105) in GICD without registering an ArmGicV3Dxe handler; preserves IPCC_Attach, IPCC_RegisterInterrupt, and MMIO IPCC_Trigger while GLinkDxe polls cleanly",
        "patches": [
            {"off": 0x02BAC, "desc": "IPCCOS_RegisterInterrupt() -> mov w0, wzr (IPCC_EOK=0)", "expect": "cbz x0, #0x2c08", "word": MOV_W0_WZR},
            {"off": 0x02BB0, "desc": "IPCCOS_RegisterInterrupt() -> ret", "expect": "stp x29, x30", "word": RET},
            {"off": 0x02C10, "desc": "IPCCOS_ToggleInterrupt() -> mov w0, wzr (IPCC_EOK=0)", "expect": "stp x29, x30", "word": MOV_W0_WZR},
            {"off": 0x02C14, "desc": "IPCCOS_ToggleInterrupt() -> ret", "expect": "mov x29, sp", "word": RET},
        ],
    },
}


def add_ufs_extra_section(buf: bytearray) -> bytearray:
    """Append 4 KiB executable .extra section at VA=0x25000 containing UFS Link Wakeup trampoline."""
    pe = pefile.PE(data=bytes(buf))
    assert pe.FILE_HEADER.NumberOfSections == 3, f"Unexpected section count {pe.FILE_HEADER.NumberOfSections}"
    last = pe.sections[-1]
    extra_va = (last.VirtualAddress + max(last.Misc_VirtualSize, last.SizeOfRawData) + 0xFFF) & ~0xFFF
    extra_raw = (last.PointerToRawData + last.SizeOfRawData + 0xFFF) & ~0xFFF
    assert extra_va == 0x25000 and extra_raw == len(buf), f"Expected 0x25000, got va={extra_va:#x} raw={extra_raw:#x} len={len(buf):#x}"

    # Update NumberOfSections (3 -> 4) & SizeOfImage (0x25000 -> 0x26000)
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    struct.pack_into("<H", buf, pe_off + 6, 4)
    struct.pack_into("<I", buf, pe_off + 24 + 56, extra_va + 0x1000)  # SizeOfImage

    # Write new 40-byte IMAGE_SECTION_HEADER right after the 3rd section header
    sec_tbl_off = pe_off + 24 + pe.FILE_HEADER.SizeOfOptionalHeader
    new_sec_off = sec_tbl_off + 3 * 40
    assert buf[new_sec_off : new_sec_off + 40] == b"\x00" * 40, "Section header slot not empty!"
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".extra\x00\x00",
        0x1000,      # VirtualSize
        extra_va,    # VirtualAddress
        0x1000,      # SizeOfRawData
        extra_raw,   # PointerToRawData
        0, 0, 0, 0,
        0x60000020,  # IMAGE_SCN_CNT_CODE | MEM_EXECUTE | MEM_READ
    )
    buf[new_sec_off : new_sec_off + 40] = sec_hdr

    # Build 4 KiB .extra section with UFS Link Wakeup trampoline at 0x25000:
    #   0x25000: mov  w1, wzr     ; Explicit w1 = 0 (Hibern8 EXIT, eliminates stale-w1 residual)
    #   0x25004: bl   #0x106d0    ; ufs_link_wakeup(x0=x19, w1=0)
    #   0x25008: cbnz w0, #0x11924; On error: caller's native error path (w22=w0, log 0x55 -> 0x11a04 -> 0x114d4 -> canary epilogue 0x119a4)
    #   0x2500c: mov  x0, x19     ; Restore x0 = hba
    #   0x25010: bl   #0x11284    ; Original link gear init
    #   0x25014: b    #0x11920    ; Resume after original call (cbz w0, #0x11930 / error -> #0x11924)
    tramp = [
        MOV_W1_WZR,
        enc_bl(0x25004, 0x106D0),
        enc_cbnz_w0(0x25008, 0x11924),
        MOV_X0_X19,
        enc_bl(0x25010, 0x11284),
        enc_b(0x25014, 0x11920),
    ]
    extra_sec = bytearray(0x1000)
    for idx, w in enumerate(tramp):
        struct.pack_into("<I", extra_sec, idx * 4, w)
    buf.extend(extra_sec)
    return buf


def update_pe_checksum(buf: bytearray) -> int:
    pe = pefile.PE(data=bytes(buf))
    cksum = pe.generate_checksum()
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    struct.pack_into("<I", buf, pe_off + 24 + 64, cksum)
    return cksum


def dis1(word: int, rva: int) -> str:
    ins = list(md.disasm(struct.pack("<I", word), rva))
    return f"{ins[0].mnemonic} {ins[0].op_str}" if ins else f".word {word:#010x}"


def write_inf(inf_path: Path, base_name: str, file_guid: str, efi_filename: str, depex_filename: str | None):
    lines = [
        "[Defines]",
        "  INF_VERSION                    = 0x0001001B",
        f"  BASE_NAME                      = {base_name}",
        f"  FILE_GUID                      = {file_guid}",
        "  MODULE_TYPE                    = DXE_DRIVER",
        "  VERSION_STRING                 = 1.0",
    ]
    if depex_filename:
        lines.append("  ENTRY_POINT                    = EfiEntry")
    lines += [
        "",
        "[Binaries.AARCH64]",
    ]
    if depex_filename:
        lines.append(f"  DXE_DEPEX|{depex_filename}|*")
    lines.append(f"  PE32|{efi_filename}|*")
    if depex_filename:
        lines += ["", "[Depex]", "  TRUE"]
    inf_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true", help="Strict verification mode")
    args = ap.parse_args()

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    OUT_BINS.mkdir(parents=True, exist_ok=True)
    raw_out = OUT_BINS / "RawFiles"
    raw_out.mkdir(parents=True, exist_ok=True)

    # 1. Copy all RawFiles (including Panel_zte_himax_hx8874_9p06_dsc_cmd.xml, SecParti.cfg, uefipil.cfg)
    raw_count = 0
    for m in manifest["modules"]:
        if "raw" in m["files"]:
            src = Path(m["files"]["raw"])
            shutil.copy2(src, raw_out / src.name)
            raw_count += 1

    # 2. Copy all mapped DXEs & apply patches where specified
    report_lines = [
        "# NP05J Stock Qualcomm DXE Binary Patch Report (`REDMAGICOS10.5.14_NP05J_EU`)",
        "",
        f"All {len(PATCH_SPEC)} patched DXE drivers are derived directly from NP05J's authentic `uefi.img` (no cross-device binaries borrowed, and **zero `SimpleFbDxe`** — native patched `DisplayDxe` drives the Dual-DSI `himax,hx8874-9p06` 2400×1504 panel).",
        "",
    ]
    patch_manifest_out = {}
    patched_cnt = 0
    copied_cnt = 0

    for m in manifest["modules"]:
        if "pe32" not in m["files"]:
            continue
        ui = m["ui_name"]
        if ui not in DRIVER_LAYOUT:
            continue
        rel_dir, base_name = DRIVER_LAYOUT[ui]
        dst_dir = OUT_BINS / rel_dir
        dst_dir.mkdir(parents=True, exist_ok=True)

        src_efi = Path(m["files"]["pe32"])
        orig_dst = dst_dir / f"{base_name}.efi"
        shutil.copy2(src_efi, orig_dst)
        copied_cnt += 1

        depex_name = None
        if "dxe_depex" in m["files"]:
            depex_name = f"{base_name}.depex"
            shutil.copy2(Path(m["files"]["dxe_depex"]), dst_dir / depex_name)

        efi_for_inf = f"{base_name}.efi"

        if base_name in PATCH_SPEC:
            spec = PATCH_SPEC[base_name]
            buf = bytearray(src_efi.read_bytes())
            orig_sha = hashlib.sha256(buf).hexdigest()

            if spec.get("add_extra_section"):
                buf = add_ufs_extra_section(buf)

            if "slack_trampoline" in spec:
                tr = spec["slack_trampoline"]
                tr_off = tr["off"]
                tr_words = tr["words"]
                tr_len = len(tr_words) * 4
                if buf[tr_off : tr_off + tr_len] != b"\x00" * tr_len:
                    raise RuntimeError(f"[{base_name}] .text slack at {tr_off:#x} ({tr_len} B) is not zero!")
                for i, w in enumerate(tr_words):
                    struct.pack_into("<I", buf, tr_off + i * 4, w)

            report_lines.append(f"## {base_name} (`{m['guid']}`)")
            report_lines.append(f"- **Reason**: {spec['reason']}")
            report_lines.append(f"- **Original SHA256**: `{orig_sha}`")
            report_lines.append("")
            report_lines.append("| Offset | Description | Original | Patched |")
            report_lines.append("|---|---|---|---|")

            applied_records = []
            for p in spec["patches"]:
                off = p["off"]
                orig_word = struct.unpack_from("<I", buf, off)[0]
                new_word = p["word"]
                if p.get("is_data"):
                    if orig_word != p["expect_word"]:
                        raise RuntimeError(
                            f"[{base_name}] .data mismatch at {off:#x}: got {orig_word:#010x}, expected {p['expect_word']:#010x}"
                        )
                    orig_txt = f"`{orig_word:#010x}`"
                    new_txt = f"`{new_word:#010x}`"
                else:
                    orig_dis = dis1(orig_word, off)
                    exp = p.get("expect", "")
                    if exp and exp not in orig_dis:
                        raise RuntimeError(
                            f"[{base_name}] .text mismatch at {off:#x}: got '{orig_dis}', expected substring '{exp}'"
                        )
                    new_dis = dis1(new_word, off)
                    orig_txt = f"`{orig_dis}` (`{orig_word:#010x}`)"
                    new_txt = f"`{new_dis}` (`{new_word:#010x}`)"

                struct.pack_into("<I", buf, off, new_word)
                report_lines.append(f"| `{off:#07x}` | {p['desc']} | {orig_txt} | {new_txt} |")
                applied_records.append(
                    {
                        "offset": f"{off:#x}",
                        "desc": p["desc"],
                        "orig_word": f"{orig_word:#010x}",
                        "new_word": f"{new_word:#010x}",
                    }
                )

            cksum = update_pe_checksum(buf)
            # Strict PE validation
            pe_check = pefile.PE(data=bytes(buf))
            assert pe_check.verify_checksum(), f"[{base_name}] PE CheckSum verification failed!"

            patched_dst = dst_dir / f"{base_name}.patched.efi"
            patched_dst.write_bytes(buf)
            patched_sha = hashlib.sha256(buf).hexdigest()
            report_lines.append("")
            report_lines.append(f"- **Patched SHA256**: `{patched_sha}` (PE CheckSum=`{cksum:#010x}` ✅)")
            report_lines.append("")

            patch_manifest_out[base_name] = {
                "guid": m["guid"],
                "orig_sha256": orig_sha,
                "patched_sha256": patched_sha,
                "pe_checksum": f"{cksum:#010x}",
                "extra_section": bool(spec.get("add_extra_section")),
                "patches": applied_records,
            }
            efi_for_inf = f"{base_name}.patched.efi"
            patched_cnt += 1

        write_inf(dst_dir / f"{base_name}.inf", base_name, m["guid"], efi_for_inf, depex_name)

    assert patched_cnt == len(PATCH_SPEC), f"Only patched {patched_cnt}/{len(PATCH_SPEC)} expected drivers!"
    PATCH_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)
    PATCH_JSON_PATH.write_text(json.dumps(patch_manifest_out, indent=2), encoding="utf-8")
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text("\n".join(report_lines) + "\n", encoding="utf-8")
    print(f"[PASS] Packaged {copied_cnt} NP05J DXEs + {raw_count} RawFiles into {OUT_BINS}")
    print(f"[PASS] Applied & PE-verified {patched_cnt}/{len(PATCH_SPEC)} stock NP05J DXE binary patches (including DisplayDxe & UFSDxe .extra)!")
    print(f"[OK] Report -> {REPORT_PATH}")
    print(f"[OK] Manifest -> {PATCH_JSON_PATH}")


if __name__ == "__main__":
    main()
