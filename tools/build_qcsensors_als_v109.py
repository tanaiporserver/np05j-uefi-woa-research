#!/usr/bin/env python3
"""
build_qcsensors_als_v109.py — Fail-closed Adaptive Brightness (ALS) fix for
qcSensors8480.dll (v685.13804.10.7 -> v685.13804.10.9) on NP05J (SM8750P).

Fixes two critical Auto-Brightness bugs discovered in v685.13804.10.8:
  1. STK3A8X runs in ON_CHANGE (StreamType == 1) mode, so a real lighting step
     (e.g. lights on 5 -> 150 lux, walking outdoors 100 -> 2000 lux, covering
     sensor 200 -> 0 lux) emits only ONE sample. The v10.8 1-tick AGC spike
     filter permanently dropped single-sample steps waiting for a 2nd sample
     that never arrives.
  2. The v10.8 spike filter executed BEFORE the dark-room transition check
     ((new_lux == 0.0f) != (last_reported_lux == 0.0f)), making dark-room
     drops unreachable.

v10.9 filter pipeline (cave_als_filter_and_report @ PAGE 0x200328, 54 insns / 216 B):
  0. Glitch guard FIRST (even before initialized): drop NaN, < 0.0f, > 200000.0f, +/-Inf.
  1. First valid sample (state.initialized == 0): report immediately.
  2. Dark-room transition FIRST: (new_lux == 0.0f) != (last_reported_lux == 0.0f) -> report immediately.
  3. Interval gate: honors m_DataIntervalMs (with backward clock jump guard), AND allows
     major lighting steps (delta >= max(15.0f, last * 0.5f)) after >= 250 ms anti-flicker
     floor so slow Windows DisplayEnhancementService CRI (e.g. 3000 ms) never drops a
     single-sample ON_CHANGE lighting switch forever.
  4. Dual-threshold gate: delta >= max(last_reported_lux * pct_thresh, abs_thresh).
  5. Commit state & tail-branch to SensorsCxSensorDataReady (0x08e518).

Preserves all v10.8 hooks & caves:
  - 10-point OLED ALR_CURVE_10PT in .rdata zero slack (0x24a6e8)
  - CAmbientLight ctor: default m_DataIntervalMs 100 -> 250 ms, m_FifoSize 300 -> 0
  - InitPropertyValues: m_pThresholds count 1 -> 2, cave_init_als_props (0x1eef30)
  - CStdSensor::RestartSensorReading: cave_restart_sensor (0x1eefc8)
  - CSensor::StartSensorReading (ON_CHANGE): cave_start_sensor_reset (0x1eeff0)
  - CAmbientLight::HandleStreamIndication: cave_als_filter_and_report (0x200328)

Read-only inputs (NEVER modified):
  - out/np05j_driver_staging/Stage4_SubsysPilAudioPower/qcSensors8480_WHQL/qcSensors8480.dll
    (v685.13804.10.7, SHA-256 77aa5c4212c306ae8fef9b63e58b48c4438313bdc9042c39a9c8fa691ea1d5ad)
  - out/np05j_driver_staging/Stage4_SubsysPilAudioPower/qcSensors8480_WHQL/qcSensors8480.inf
  - out/np05j_driver_staging/Stage4_SubsysPilAudioPower/qcSensorsConfigCrd8480_nosensor_WHQL/pakala_stk3a8x.json

Outputs (all written exclusively to out/qcsensors_als_v109/):
  - qcSensors8480.dll  (patched, CheckSum-fixed, leaf-signed)
  - qcSensors8480.inf  (DriverVer = 12/22/2026,685.13804.10.9)
  - qcSensors8480.cat  (CatalogVersion 2.0, PKCS#7 leaf-signed, exact INF HWIDs)
  - pakala_stk3a8x.json (owner sns_stk3a8x, fac_cal bias 0.0)
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"
CHAIN_PEM = CERT_DIR / "np05j_leaf_chain.pem"

SRC_SENS_DIR = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower" / "qcSensors8480_WHQL"
SRC_CFG_DIR = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower" / "qcSensorsConfigCrd8480_nosensor_WHQL"
OUT_DIR = ROOT / "out" / "qcsensors_als_v109"

EXPECTED_V107_SHA256 = "77aa5c4212c306ae8fef9b63e58b48c4438313bdc9042c39a9c8fa691ea1d5ad"

# Verified RVAs in qcSensors8480.dll v685.13804.10.7
RVA_ALR_CURVE_DATA = 0x24A6E8      # .rdata zero slack (80 B = 20 x u32)
RVA_CAVE_INIT_PROPS = 0x1EEF30     # .text zero slack (152 B = 38 insns)
RVA_CAVE_RESTART = 0x1EEFC8        # .text zero slack (40 B = 10 insns)
RVA_CAVE_START_RESET = 0x1EEFF0    # .text zero slack (12 B = 3 insns)
RVA_CAVE_ALS_FILTER = 0x200328     # PAGE (RX) zero slack (216 B = 54 insns, 0x200328..0x200400)
RVA_ALS_STATE_BSS = 0x250280       # .data (.bss tail, 32 B, past orig VSize 0x250240)

RVA_GUID_CATEGORY_LIGHT = 0x20E828
RVA_PKEY_ABSDIFF = 0x20E8F0
RVA_IAT_INIT_PROPVAR_FLOAT = 0x2012B8
RVA_SENSORSCX_DATA_READY = 0x08E518
RVA_GET_STREAM_TYPE = 0x11C7A0
RVA_RESTART_RET_SUCCESS = 0x11B164
RVA_RESTART_RESUME = 0x11B03C
RVA_START_RESUME = 0x106A40

ALR_CURVE_10PT = [
    6, 0,
    12, 5,
    20, 20,
    28, 60,
    38, 150,
    50, 350,
    64, 800,
    78, 2000,
    92, 5000,
    100, 12000,
]

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import (  # noqa: E402
    build_signed_cat_v2,
    flat_sha1,
    flat_sha256,
    pe_authenticode_sha1,
    pe_authenticode_sha256,
)


# ---------------------------------------------------------------------------
# Minimal, strictly range-checked ARM64 instruction encoders
# ---------------------------------------------------------------------------
COND = {
    "eq": 0x0, "ne": 0x1, "hs": 0x2, "cs": 0x2, "lo": 0x3, "cc": 0x3,
    "mi": 0x4, "pl": 0x5, "vs": 0x6, "vc": 0x7, "hi": 0x8, "ls": 0x9,
    "ge": 0xA, "lt": 0xB, "gt": 0xC, "le": 0xD, "al": 0xE,
}


def _chk_reg(r: int, allow_sp_zr: bool = True) -> int:
    hi = 31 if allow_sp_zr else 30
    assert 0 <= r <= hi, f"invalid reg {r}"
    return r


def enc_b(pc: int, target: int, link: bool = False) -> int:
    diff = target - pc
    assert diff % 4 == 0, f"unaligned branch 0x{pc:x} -> 0x{target:x}"
    imm26 = diff >> 2
    assert -(1 << 25) <= imm26 < (1 << 25), f"branch out of range: 0x{pc:x} -> 0x{target:x}"
    op = 0x94000000 if link else 0x14000000
    return op | (imm26 & 0x03FFFFFF)


def enc_bl(pc: int, target: int) -> int:
    return enc_b(pc, target, link=True)


def enc_b_cond(pc: int, target: int, cond: str) -> int:
    diff = target - pc
    assert diff % 4 == 0
    imm19 = diff >> 2
    assert -(1 << 18) <= imm19 < (1 << 18), f"b.{cond} out of range"
    return 0x54000000 | ((imm19 & 0x7FFFF) << 5) | COND[cond]


def enc_cbz(pc: int, target: int, rt: int, is64: bool = True, nz: bool = False) -> int:
    diff = target - pc
    assert diff % 4 == 0
    imm19 = diff >> 2
    assert -(1 << 18) <= imm19 < (1 << 18)
    op = (0x80000000 if is64 else 0x00000000) | (0x35000000 if nz else 0x34000000)
    return op | ((imm19 & 0x7FFFF) << 5) | _chk_reg(rt)


def enc_adrp(pc: int, target_page: int, rd: int) -> int:
    assert (target_page & 0xFFF) == 0, f"ADRP target not page-aligned: 0x{target_page:x}"
    delta_pages = (target_page >> 12) - (pc >> 12)
    assert -(1 << 20) <= delta_pages < (1 << 20), f"ADRP out of range: 0x{pc:x} -> 0x{target_page:x}"
    imm = delta_pages & 0x1FFFFF
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | _chk_reg(rd)


def enc_add_imm(rd: int, rn: int, imm12: int, is64: bool = True) -> int:
    assert 0 <= imm12 <= 0xFFF
    op = 0x91000000 if is64 else 0x11000000
    return op | (imm12 << 10) | (_chk_reg(rn) << 5) | _chk_reg(rd)


def enc_sub_reg(rd: int, rn: int, rm: int, is64: bool = True) -> int:
    op = 0xCB000000 if is64 else 0x4B000000
    return op | (_chk_reg(rm) << 16) | (_chk_reg(rn) << 5) | _chk_reg(rd)


def enc_cmp_imm(rn: int, imm12: int, is64: bool = True) -> int:
    assert 0 <= imm12 <= 0xFFF
    op = 0xF100001F if is64 else 0x7100001F
    return op | (imm12 << 10) | (_chk_reg(rn) << 5)


def enc_cmp_reg(rn: int, rm: int, is64: bool = True) -> int:
    op = 0xEB00001F if is64 else 0x6B00001F
    return op | (_chk_reg(rm) << 16) | (_chk_reg(rn) << 5)


def enc_cset(rd: int, cond: str, is64: bool = False) -> int:
    inv = COND[cond] ^ 1
    op = 0x9A9F07E0 if is64 else 0x1A9F07E0
    return op | (inv << 12) | _chk_reg(rd)


def enc_mul(rd: int, rn: int, rm: int, is64: bool = True) -> int:
    op = 0x9B007C00 if is64 else 0x1B007C00
    return op | (_chk_reg(rm) << 16) | (_chk_reg(rn) << 5) | _chk_reg(rd)


def enc_movz(rd: int, imm16: int, shift: int = 0, is64: bool = False) -> int:
    assert 0 <= imm16 <= 0xFFFF
    assert shift in (0, 16, 32, 48) and (is64 or shift in (0, 16))
    hw = shift // 16
    op = 0xD2800000 if is64 else 0x52800000
    return op | (hw << 21) | (imm16 << 5) | _chk_reg(rd)


def enc_movk(rd: int, imm16: int, shift: int = 0, is64: bool = False) -> int:
    assert 0 <= imm16 <= 0xFFFF
    assert shift in (0, 16, 32, 48) and (is64 or shift in (0, 16))
    hw = shift // 16
    op = 0xF2800000 if is64 else 0x72800000
    return op | (hw << 21) | (imm16 << 5) | _chk_reg(rd)


def enc_ldr_uimm(rt: int, rn: int, offset: int, width: int = 64) -> int:
    scale = {16: 1, 32: 2, 64: 3}[width]
    assert offset >= 0 and (offset & ((1 << scale) - 1)) == 0
    imm12 = offset >> scale
    assert imm12 <= 0xFFF
    op = {16: 0x79400000, 32: 0xB9400000, 64: 0xF9400000}[width]
    return op | (imm12 << 10) | (_chk_reg(rn) << 5) | _chk_reg(rt)


def enc_str_uimm(rt: int, rn: int, offset: int, width: int = 64) -> int:
    scale = {16: 1, 32: 2, 64: 3}[width]
    assert offset >= 0 and (offset & ((1 << scale) - 1)) == 0
    imm12 = offset >> scale
    assert imm12 <= 0xFFF
    op = {16: 0x79000000, 32: 0xB9000000, 64: 0xF9000000}[width]
    return op | (imm12 << 10) | (_chk_reg(rn) << 5) | _chk_reg(rt)


def enc_ldr_fp_uimm(vt: int, rn: int, offset: int, width: int = 32) -> int:
    scale = {32: 2, 64: 3, 128: 4}[width]
    assert offset >= 0 and (offset & ((1 << scale) - 1)) == 0
    imm12 = offset >> scale
    assert imm12 <= 0xFFF
    op = {32: 0xBD400000, 64: 0xFD400000, 128: 0x3DC00000}[width]
    return op | (imm12 << 10) | (_chk_reg(rn) << 5) | _chk_reg(vt)


def enc_str_fp_uimm(vt: int, rn: int, offset: int, width: int = 32) -> int:
    scale = {32: 2, 64: 3, 128: 4}[width]
    assert offset >= 0 and (offset & ((1 << scale) - 1)) == 0
    imm12 = offset >> scale
    assert imm12 <= 0xFFF
    op = {32: 0xBD000000, 64: 0xFD000000, 128: 0x3D800000}[width]
    return op | (imm12 << 10) | (_chk_reg(rn) << 5) | _chk_reg(vt)


def enc_stur_q(vt: int, rn: int, simm9: int) -> int:
    assert -256 <= simm9 <= 255
    return 0x3C800000 | ((simm9 & 0x1FF) << 12) | (_chk_reg(rn) << 5) | _chk_reg(vt)


def enc_fmov_s_from_w(sd: int, wn: int) -> int:
    return 0x1E270000 | (_chk_reg(wn) << 5) | _chk_reg(sd)


def enc_fmov_s_imm(sd: int, val: float) -> int:
    # ARM64 8-bit FP immediate: (-1)^sign * 2^(exp-3) * (1 + mant/16), exp in [-3..4]
    bits = struct.unpack("<I", struct.pack("<f", val))[0]
    sign = (bits >> 31) & 1
    exp = ((bits >> 23) & 0xFF) - 127
    frac = bits & 0x7FFFFF
    assert -3 <= exp <= 4 and (frac & 0x7FFFF) == 0, f"{val} not encodable as ARM64 fmov imm8"
    mant4 = frac >> 19
    exp_ieee = (bits >> 23) & 0xFF
    b_bit = ((exp_ieee >> 7) ^ 1) & 1
    cd = exp_ieee & 0x3
    imm8 = (sign << 7) | (b_bit << 6) | (cd << 4) | mant4
    return 0x1E201000 | (imm8 << 13) | _chk_reg(sd)


def enc_fsub_s(sd: int, sn: int, sm: int) -> int:
    return 0x1E203800 | (_chk_reg(sm) << 16) | (_chk_reg(sn) << 5) | _chk_reg(sd)


def enc_fmul_s(sd: int, sn: int, sm: int) -> int:
    return 0x1E200800 | (_chk_reg(sm) << 16) | (_chk_reg(sn) << 5) | _chk_reg(sd)


def enc_fabs_s(sd: int, sn: int) -> int:
    return 0x1E20C000 | (_chk_reg(sn) << 5) | _chk_reg(sd)


def enc_fmaxnm_s(sd: int, sn: int, sm: int) -> int:
    return 0x1E206800 | (_chk_reg(sm) << 16) | (_chk_reg(sn) << 5) | _chk_reg(sd)


def enc_fcmp_s(sn: int, sm: int) -> int:
    return 0x1E202000 | (_chk_reg(sm) << 16) | (_chk_reg(sn) << 5)


def enc_fcmp_s_zero(sn: int) -> int:
    return 0x1E202008 | (_chk_reg(sn) << 5)


def enc_br(rn: int) -> int:
    return 0xD61F0000 | (_chk_reg(rn) << 5)


def enc_ret(rn: int = 30) -> int:
    return 0xD65F0000 | (_chk_reg(rn) << 5)


# ---------------------------------------------------------------------------
# Two-pass mini assembler for caves with label resolution
# ---------------------------------------------------------------------------
class CaveAsm:
    def __init__(self, base_rva: int):
        self.base_rva = base_rva
        self.items: list = []
        self.labels: dict[str, int] = {}

    def label(self, name: str) -> None:
        assert name not in self.labels, f"duplicate label {name}"
        self.labels[name] = self.base_rva + 4 * len(self.items)

    def emit(self, fn_or_word) -> None:
        self.items.append(fn_or_word)

    def assemble(self) -> bytes:
        out = bytearray()
        for idx, item in enumerate(self.items):
            pc = self.base_rva + 4 * idx
            word = item(pc, self.labels) if callable(item) else item
            out += struct.pack("<I", word)
        return bytes(out)


def build_cave_init_als_props(base_rva: int) -> bytes:
    """Leaf + BTI-safe IAT tail-call cave called via BL from 0x09a8e0."""
    a = CaveAsm(base_rva)
    # x9 = this ([sp, #0x10]); caller sp untouched!
    a.emit(enc_ldr_uimm(9, 31, 0x10, 64))
    a.emit(lambda pc, L: enc_cbz(pc, L["ret"], 9, is64=True, nz=False))
    a.emit(lambda pc, L: enc_adrp(pc, RVA_GUID_CATEGORY_LIGHT & ~0xFFF, 11))

    # (a) Category = GUID_SensorCategory_Light (0x20e828) -> *(CLSID**)(m_pEnumProps + 0x58)
    a.emit(enc_ldr_uimm(8, 9, 0x30, 64))
    a.emit(lambda pc, L: enc_cbz(pc, L["range"], 8, is64=True, nz=False))
    a.emit(enc_ldr_uimm(8, 8, 0x58, 64))
    a.emit(lambda pc, L: enc_cbz(pc, L["range"], 8, is64=True, nz=False))
    a.emit(enc_add_imm(10, 11, RVA_GUID_CATEGORY_LIGHT & 0xFFF, is64=True))
    a.emit(enc_ldr_fp_uimm(0, 10, 0, 128))
    a.emit(enc_str_fp_uimm(0, 8, 0, 128))

    # (b) If m_ExtraCalCount ([this+0x2f8]) == 0 && RangeMax ([m_pDataFieldProps+0x88]) <= 4096.0f -> 65535.0f
    a.label("range")
    a.emit(enc_ldr_uimm(8, 9, 0x2F8, 32))
    a.emit(lambda pc, L: enc_cbz(pc, L["wake"], 8, is64=False, nz=True))
    a.emit(enc_ldr_uimm(8, 9, 0x48, 64))
    a.emit(lambda pc, L: enc_cbz(pc, L["wake"], 8, is64=True, nz=False))
    a.emit(enc_ldr_fp_uimm(0, 8, 0x88, 32))
    a.emit(enc_movz(10, 0x4580, shift=16, is64=False))  # 4096.0f = 0x45800000
    a.emit(enc_fmov_s_from_w(1, 10))
    a.emit(enc_fcmp_s(0, 1))
    a.emit(lambda pc, L: enc_b_cond(pc, L["wake"], "hi"))  # skip if > 4096.0f or NaN
    a.emit(enc_movz(10, 0xFF00, shift=0, is64=False))
    a.emit(enc_movk(10, 0x477F, shift=16, is64=False))  # 65535.0f = 0x477fff00
    a.emit(enc_str_uimm(10, 8, 0x88, 32))

    # (c) WakeCapable = VARIANT_FALSE (0) at *(u16*)(m_pSensorProperties + 0x1a8)
    a.label("wake")
    a.emit(enc_ldr_uimm(8, 9, 0x38, 64))
    a.emit(lambda pc, L: enc_cbz(pc, L["thresh"], 8, is64=True, nz=False))
    a.emit(enc_str_uimm(31, 8, 0x1A8, 16))  # strh wzr, [x8, #0x1a8]

    # (d) m_pThresholds->List[1]: PKEY_AbsDiff (0x20e8f0) @ +0x38, InitPropVariantFromFloat(2.0f, +0x50)
    a.label("thresh")
    a.emit(enc_ldr_uimm(8, 9, 0x50, 64))
    a.emit(lambda pc, L: enc_cbz(pc, L["ret"], 8, is64=True, nz=False))
    a.emit(enc_add_imm(10, 11, RVA_PKEY_ABSDIFF & 0xFFF, is64=True))
    a.emit(enc_ldr_fp_uimm(0, 10, 0, 128))
    a.emit(enc_stur_q(0, 8, 0x38))
    a.emit(enc_ldr_uimm(10, 10, 0x10, 32))
    a.emit(enc_str_uimm(10, 8, 0x48, 32))
    a.emit(enc_add_imm(0, 8, 0x50, is64=True))
    a.emit(enc_fmov_s_imm(0, 2.0))
    a.emit(lambda pc, L: enc_adrp(pc, RVA_IAT_INIT_PROPVAR_FLOAT & ~0xFFF, 16))
    a.emit(enc_ldr_uimm(16, 16, RVA_IAT_INIT_PROPVAR_FLOAT & 0xFFF, 64))
    a.emit(enc_br(16))  # BTI-safe IAT tail-call -> returns directly to caller 0x09a8e4

    a.label("ret")
    a.emit(enc_ret())
    return a.assemble()


def build_cave_restart_sensor(base_rva: int) -> bytes:
    """In-frame hook jumped to via B from CStdSensor::RestartSensorReading @ 0x11b038."""
    a = CaveAsm(base_rva)
    a.emit(enc_ldr_uimm(0, 31, 0x38, 64))                   # x0 = this
    a.emit(enc_add_imm(0, 0, 0x98, is64=True))              # x0 = &this->m_Attributes
    a.emit(lambda pc, L: enc_bl(pc, RVA_GET_STREAM_TYPE))   # x0 = get_stream_type()
    a.emit(enc_cmp_imm(0, 1, is64=True))                    # StreamType == 1 (ON_CHANGE)?
    a.emit(lambda pc, L: enc_b_cond(pc, L["do_restart"], "ne"))
    a.emit(lambda pc, L: enc_adrp(pc, RVA_ALS_STATE_BSS & ~0xFFF, 8))
    a.emit(enc_str_uimm(31, 8, RVA_ALS_STATE_BSS & 0xFFF, 32))  # state.initialized = 0
    a.emit(lambda pc, L: enc_b(pc, RVA_RESTART_RET_SUCCESS))    # return STATUS_SUCCESS
    a.label("do_restart")
    a.emit(enc_ldr_uimm(8, 31, 0x38, 64))                   # displaced insn @ 0x11b038
    a.emit(lambda pc, L: enc_b(pc, RVA_RESTART_RESUME))     # resume normal stop+start
    return a.assemble()


def build_cave_start_sensor_reset(base_rva: int) -> bytes:
    """Hook jumped to via B from CSensor::StartSensorReading (ON_CHANGE branch) @ 0x106770."""
    a = CaveAsm(base_rva)
    a.emit(lambda pc, L: enc_adrp(pc, RVA_ALS_STATE_BSS & ~0xFFF, 8))
    a.emit(enc_str_uimm(31, 8, RVA_ALS_STATE_BSS & 0xFFF, 32))  # state.initialized = 0
    a.emit(lambda pc, L: enc_b(pc, RVA_START_RESUME))           # resume 0x106a40
    return a.assemble()


def build_cave_als_filter_and_report(base_rva: int) -> bytes:
    """Leaf / tail-call ON_CHANGE-safe ALS glitch guard + dark-room + interval + dual-threshold filter.

    Called via BL from CAmbientLight::HandleStreamIndication @ 0x09b12c.
    Preserves x0 (SensorInstance), x1 (SensorData), sp, x30, and all callee-saved regs.
    Uses exactly 54 ARM64 instructions (216 B), fitting 0x200328..0x200400 in PAGE zero slack.

    AlsFilterState layout @ RVA_ALS_STATE_BSS (0x250280, page offset 0x280):
      +0x00 (page +0x280): uint32_t initialized
      +0x04 (page +0x284): float    last_reported_lux
      +0x08 (page +0x288): uint64_t last_reported_ft
    """
    st_off = RVA_ALS_STATE_BSS & 0xFFF
    assert (st_off & 0x7) == 0, f"AlsFilterState offset 0x{st_off:x} must be 8-byte aligned"

    a = CaveAsm(base_rva)

    # 0. Sanity / physical glitch guard FIRST (runs even when initialized == 0):
    #    Drop if NaN, new_lux < 0.0f (-Inf), or new_lux > 200000.0f (+Inf).
    a.emit(enc_ldr_fp_uimm(0, 31, 0x38, 32))               # s0 = new_lux
    a.emit(enc_fcmp_s_zero(0))                             # NaN -> NZCV=0011 (lt=T); <0 -> 1000 (lt=T)
    a.emit(lambda pc, L: enc_b_cond(pc, L["drop"], "lt"))  # drop if new_lux < 0.0f, -Inf, or NaN
    a.emit(enc_cset(14, "eq", is64=False))                 # w14 = (new_lux == 0.0f) [b.lt preserves NZCV]
    a.emit(enc_movz(12, 0x5000, shift=0, is64=False))      # 200000.0f = 0x48435000
    a.emit(enc_movk(12, 0x4843, shift=16, is64=False))
    a.emit(enc_fmov_s_from_w(1, 12))                       # s1 = 200000.0f
    a.emit(enc_fcmp_s(0, 1))                               # >200000.0f or +Inf -> NZCV=0010 (hi=T)
    a.emit(lambda pc, L: enc_b_cond(pc, L["drop"], "hi"))  # drop if new_lux > 200000.0f or +Inf

    # 1. Load &als_state page base, now_ft, initialized
    a.emit(lambda pc, L: enc_adrp(pc, RVA_ALS_STATE_BSS & ~0xFFF, 8))
    a.emit(enc_ldr_uimm(10, 31, 0x60, 64))                 # x10 = now_ft
    a.emit(enc_ldr_uimm(11, 8, st_off + 0x00, 32))         # w11 = state.initialized
    a.emit(lambda pc, L: enc_cbz(pc, L["first_report"], 11, is64=False, nz=False))

    # 2. Dark-room immediate transition check FIRST:
    #    (new_lux == 0.0f) != (last_reported_lux == 0.0f) -> report immediately!
    a.emit(enc_ldr_fp_uimm(1, 8, st_off + 0x04, 32))       # s1 = state.last_reported_lux
    a.emit(enc_fcmp_s_zero(1))
    a.emit(enc_cset(12, "eq", is64=False))                 # w12 = (last_reported_lux == 0.0f)
    a.emit(enc_cmp_reg(14, 12, is64=False))                # (new == 0.0f) != (last == 0.0f)?
    a.emit(lambda pc, L: enc_b_cond(pc, L["do_report"], "ne"))

    # 3. Precompute delta = fabsf(new_lux - last_reported_lux)
    a.emit(enc_fsub_s(4, 0, 1))                            # s4 = new_lux - last_reported_lux
    a.emit(enc_fabs_s(4, 4))                               # s4 = delta

    # 4. Interval gate:
    #    - Backward clock jump (now_ft < last_reported_ft) -> interval_ok (never wedge)
    #    - elapsed >= m_DataIntervalMs * 10000 -> interval_ok
    #    - elapsed < m_DataIntervalMs * 10000:
    #        if elapsed >= 250 ms AND delta >= max(15.0f, last_reported_lux * 0.5f)
    #          -> interval_ok (so slow Windows 3000 ms CRI never permanently drops a single-sample
    #             ON_CHANGE room-light switch or indoor<->outdoor jump, while <250 ms flicker is blocked)
    #        else -> drop
    a.emit(enc_ldr_uimm(9, 31, 0x30, 64))                  # x9 = this (CAmbientLight*)
    a.emit(enc_ldr_uimm(11, 8, st_off + 0x08, 64))         # x11 = state.last_reported_ft
    a.emit(enc_cmp_reg(10, 11, is64=True))                 # now_ft vs last_reported_ft
    a.emit(lambda pc, L: enc_b_cond(pc, L["interval_ok"], "lo"))
    a.emit(enc_sub_reg(11, 10, 11, is64=True))             # x11 = elapsed (100 ns ticks)
    a.emit(enc_ldr_uimm(12, 9, 0xF0, 32))                  # x12 = (u64)this->m_DataIntervalMs
    a.emit(enc_movz(13, 10000, shift=0, is64=True))        # x13 = 10000 ticks/ms
    a.emit(enc_mul(12, 12, 13, is64=True))                 # x12 = min_dt
    a.emit(enc_cmp_reg(11, 12, is64=True))                 # elapsed >= min_dt?
    a.emit(lambda pc, L: enc_b_cond(pc, L["interval_ok"], "hs"))
    a.emit(enc_movz(12, 250, shift=0, is64=True))          # 250 ms anti-flicker floor
    a.emit(enc_mul(12, 12, 13, is64=True))                 # x12 = 2,500,000 ticks (250 ms)
    a.emit(enc_cmp_reg(11, 12, is64=True))                 # elapsed < 250 ms?
    a.emit(lambda pc, L: enc_b_cond(pc, L["drop"], "lo"))
    a.emit(enc_fmov_s_imm(2, 0.5))                         # s2 = 0.5f
    a.emit(enc_fmul_s(2, 1, 2))                            # s2 = last_reported_lux * 0.5f
    a.emit(enc_fmov_s_imm(3, 15.0))                        # s3 = 15.0f
    a.emit(enc_fmaxnm_s(2, 2, 3))                          # s2 = major_step = max(15.0f, last * 0.5f)
    a.emit(enc_fcmp_s(4, 2))                               # delta < major_step?
    a.emit(lambda pc, L: enc_b_cond(pc, L["drop"], "lt"))

    # 5. Dual-threshold gate: delta >= fmaxf(last_reported_lux * pct_thresh, abs_thresh)
    a.label("interval_ok")
    a.emit(enc_ldr_uimm(11, 9, 0x50, 64))                  # x11 = this->m_pThresholds
    a.emit(lambda pc, L: enc_cbz(pc, L["do_report"], 11, is64=True, nz=False))
    a.emit(enc_ldr_fp_uimm(2, 11, 0x28, 32))               # s2 = pct_thresh
    a.emit(enc_ldr_fp_uimm(3, 11, 0x58, 32))               # s3 = abs_thresh
    a.emit(enc_fmul_s(2, 1, 2))                            # s2 = last_reported_lux * pct_thresh
    a.emit(enc_fmaxnm_s(2, 2, 3))                          # s2 = thresh
    a.emit(enc_fcmp_s(4, 2))                               # delta < thresh?
    a.emit(lambda pc, L: enc_b_cond(pc, L["drop"], "lt"))

    # 6. Commit & tail-branch to SensorsCxSensorDataReady (0x08e518)
    a.label("first_report")
    a.emit(enc_movz(11, 1, shift=0, is64=False))
    a.emit(enc_str_uimm(11, 8, st_off + 0x00, 32))         # state.initialized = 1
    a.label("do_report")
    a.emit(enc_str_fp_uimm(0, 8, st_off + 0x04, 32))       # state.last_reported_lux = new_lux
    a.emit(enc_str_uimm(10, 8, st_off + 0x08, 64))         # state.last_reported_ft = now_ft
    a.emit(lambda pc, L: enc_b(pc, RVA_SENSORSCX_DATA_READY))

    a.label("drop")
    a.emit(enc_ret())
    return a.assemble()


# ---------------------------------------------------------------------------
# Machine-code ARM64 emulator for direct verification of built PE cave bytes
# ---------------------------------------------------------------------------
def _f32(v: float) -> float:
    return struct.unpack("<f", struct.pack("<f", v))[0]


def _f32_to_u32(v: float) -> int:
    return struct.unpack("<I", struct.pack("<f", v))[0]


def _u32_to_f32(u: int) -> float:
    return struct.unpack("<f", struct.pack("<I", u & 0xFFFFFFFF))[0]


def _sign_ext(val: int, bits: int) -> int:
    if val & (1 << (bits - 1)):
        return val - (1 << bits)
    return val


class MiniArm64Emu:
    """Executes actual assembled ARM64 cave machine code directly against simulated memory."""

    def __init__(self, image_base: int, code_map: dict[int, bytes], ro_map: dict[int, bytes]):
        self.ib = image_base
        self.mem: dict[int, bytearray] = {}
        for rva, b in code_map.items():
            self.map_bytes(image_base + rva, b)
        for rva, b in ro_map.items():
            self.map_bytes(image_base + rva, b)
        self.x = [0] * 32      # x[31] == SP
        self.v = [bytearray(16) for _ in range(32)]
        self.nzcv = (0, 0, 0, 0)  # N, Z, C, V

    def map_bytes(self, addr: int, data: bytes) -> None:
        self.mem[addr] = bytearray(data)

    def _locate(self, addr: int, size: int) -> tuple[bytearray, int]:
        for base, buf in self.mem.items():
            if base <= addr and addr + size <= base + len(buf):
                return buf, addr - base
        raise MemoryError(f"Unmapped access at 0x{addr:x} (size={size})")

    def read_bytes(self, addr: int, size: int) -> bytes:
        buf, off = self._locate(addr, size)
        return bytes(buf[off : off + size])

    def write_bytes(self, addr: int, data: bytes) -> None:
        buf, off = self._locate(addr, len(data))
        buf[off : off + len(data)] = data

    def read_u(self, addr: int, size: int) -> int:
        fmt = {2: "<H", 4: "<I", 8: "<Q"}[size]
        return struct.unpack(fmt, self.read_bytes(addr, size))[0]

    def write_u(self, addr: int, val: int, size: int) -> None:
        fmt = {2: "<H", 4: "<I", 8: "<Q"}[size]
        self.write_bytes(addr, struct.pack(fmt, val & ((1 << (8 * size)) - 1)))

    def get_s(self, reg: int) -> float:
        return struct.unpack("<f", self.v[reg][:4])[0]

    def set_s(self, reg: int, val: float) -> None:
        self.v[reg][:] = b"\x00" * 16
        self.v[reg][:4] = struct.pack("<f", _f32(val))

    def _cond_holds(self, cond: int) -> bool:
        n, z, c, v = self.nzcv
        base = cond >> 1
        if base == 0: res = (z == 1)
        elif base == 1: res = (c == 1)
        elif base == 2: res = (n == 1)
        elif base == 3: res = (v == 1)
        elif base == 4: res = (c == 1 and z == 0)
        elif base == 5: res = (n == v)
        elif base == 6: res = (z == 0 and n == v)
        else: res = True
        return (not res) if (cond & 1) and cond != 0xF else res

    def _set_cmp_flags(self, a: int, b: int, bits: int) -> None:
        mask = (1 << bits) - 1
        ua, ub = a & mask, b & mask
        res = (ua - ub) & mask
        n = (res >> (bits - 1)) & 1
        z = 1 if res == 0 else 0
        c = 1 if ua >= ub else 0
        sa, sb, sr = _sign_ext(ua, bits), _sign_ext(ub, bits), _sign_ext(res, bits)
        v = 1 if ((sa >= 0 and sb < 0 and sr < 0) or (sa < 0 and sb >= 0 and sr >= 0)) else 0
        self.nzcv = (n, z, c, v)

    def _set_fcmp_flags(self, a: float, b: float) -> None:
        if math.isnan(a) or math.isnan(b):
            self.nzcv = (0, 0, 1, 1)
        elif a == b:
            self.nzcv = (0, 1, 1, 0)
        elif a < b:
            self.nzcv = (1, 0, 0, 0)
        else:
            self.nzcv = (0, 0, 1, 0)

    def run(self, start_va: int, stop_vas: set[int], hooks: dict[int, callable] | None = None, max_steps: int = 500) -> int:
        pc = start_va
        hooks = hooks or {}
        for _ in range(max_steps):
            if pc in stop_vas:
                return pc
            if pc in hooks:
                pc = hooks[pc](self)
                continue
            w = self.read_u(pc, 4)
            nxt = pc + 4
            # RET
            if (w & 0xFFFFFC1F) == 0xD65F0000:
                rn = (w >> 5) & 0x1F
                nxt = self.x[rn]
            # BR
            elif (w & 0xFFFFFC1F) == 0xD61F0000:
                rn = (w >> 5) & 0x1F
                nxt = self.x[rn]
            # B / BL
            elif (w & 0x7C000000) == 0x14000000:
                imm26 = _sign_ext(w & 0x03FFFFFF, 26)
                if w & 0x80000000:
                    self.x[30] = pc + 4
                nxt = pc + (imm26 << 2)
            # B.cond
            elif (w & 0xFF000010) == 0x54000000:
                cond = w & 0xF
                imm19 = _sign_ext((w >> 5) & 0x7FFFF, 19)
                if self._cond_holds(cond):
                    nxt = pc + (imm19 << 2)
            # CBZ / CBNZ
            elif (w & 0x7E000000) == 0x34000000:
                is64 = bool(w >> 31)
                nz = bool((w >> 24) & 1)
                rt = w & 0x1F
                imm19 = _sign_ext((w >> 5) & 0x7FFFF, 19)
                val = self.x[rt] if is64 else (self.x[rt] & 0xFFFFFFFF)
                if (val != 0) if nz else (val == 0):
                    nxt = pc + (imm19 << 2)
            # ADRP
            elif (w & 0x9F000000) == 0x90000000:
                rd = w & 0x1F
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7FFFF
                imm = _sign_ext((immhi << 2) | immlo, 21)
                if rd != 31:
                    self.x[rd] = ((pc & ~0xFFF) + (imm << 12)) & 0xFFFFFFFFFFFFFFFF
            # ADD imm (64)
            elif (w & 0xFF800000) == 0x91000000:
                rd, rn = w & 0x1F, (w >> 5) & 0x1F
                imm12 = (w >> 10) & 0xFFF
                sh = 12 if ((w >> 22) & 1) else 0
                self.x[rd] = (self.x[rn] + (imm12 << sh)) & 0xFFFFFFFFFFFFFFFF
            # SUB reg (64)
            elif (w & 0xFFE0FC00) == 0xCB000000:
                rd, rn, rm = w & 0x1F, (w >> 5) & 0x1F, (w >> 16) & 0x1F
                a = 0 if rn == 31 else self.x[rn]
                b = 0 if rm == 31 else self.x[rm]
                if rd != 31:
                    self.x[rd] = (a - b) & 0xFFFFFFFFFFFFFFFF
            # CMP imm (SUBS zr, rn, #imm12)
            elif (w & 0x7F80001F) == 0x7100001F:
                bits = 64 if (w >> 31) else 32
                rn = (w >> 5) & 0x1F
                imm12 = (w >> 10) & 0xFFF
                sh = 12 if ((w >> 22) & 1) else 0
                self._set_cmp_flags(self.x[rn], imm12 << sh, bits)
            # CMP reg (SUBS zr, rn, rm)
            elif (w & 0x7FE0FC1F) == 0x6B00001F:
                bits = 64 if (w >> 31) else 32
                rn, rm = (w >> 5) & 0x1F, (w >> 16) & 0x1F
                a = 0 if rn == 31 else self.x[rn]
                b = 0 if rm == 31 else self.x[rm]
                self._set_cmp_flags(a, b, bits)
            # CSINC / CSET (32/64)
            elif (w & 0x7FE00C00) == 0x1A800400:
                is64 = bool(w >> 31)
                rd, rn, rm = w & 0x1F, (w >> 5) & 0x1F, (w >> 16) & 0x1F
                cond = (w >> 12) & 0xF
                va = 0 if rn == 31 else self.x[rn]
                vb = 0 if rm == 31 else self.x[rm]
                res = va if self._cond_holds(cond) else (vb + 1)
                if rd != 31:
                    self.x[rd] = res & (0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF)
            # MUL (MADD rd, rn, rm, xzr)
            elif (w & 0x7FE0FC00) == 0x1B007C00:
                is64 = bool(w >> 31)
                rd, rn, rm = w & 0x1F, (w >> 5) & 0x1F, (w >> 16) & 0x1F
                a = 0 if rn == 31 else self.x[rn]
                b = 0 if rm == 31 else self.x[rm]
                mask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF
                if rd != 31:
                    self.x[rd] = ((a & mask) * (b & mask)) & mask
            # MOVZ / MOVK
            elif (w & 0x5F800000) == 0x52800000:
                is64 = bool(w >> 31)
                is_k = bool((w >> 29) & 1)
                hw = (w >> 21) & 3
                imm16 = (w >> 5) & 0xFFFF
                rd = w & 0x1F
                if rd != 31:
                    if is_k:
                        cur = self.x[rd] & (0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF)
                        cur &= ~(0xFFFF << (16 * hw))
                        self.x[rd] = cur | (imm16 << (16 * hw))
                    else:
                        self.x[rd] = imm16 << (16 * hw)
            # LDR / STR unsigned imm (GPR 16/32/64)
            elif (w & 0x3F000000) == 0x39000000:
                size_bits = (w >> 30) & 3
                is_ldr = bool((w >> 22) & 1)
                imm12 = (w >> 10) & 0xFFF
                rn, rt = (w >> 5) & 0x1F, w & 0x1F
                nbytes = 1 << size_bits
                addr = self.x[rn] + (imm12 << size_bits)
                if is_ldr:
                    val = self.read_u(addr, nbytes)
                    if rt != 31:
                        self.x[rt] = val
                else:
                    val = 0 if rt == 31 else self.x[rt]
                    self.write_u(addr, val, nbytes)
            # LDR / STR unsigned imm (FP S/D/Q)
            elif (w & 0x3F000000) == 0x3D000000:
                size_bits = (w >> 30) & 3
                opc = (w >> 22) & 3
                is_ldr = bool(opc & 1)
                scale = 4 if (size_bits == 0 and opc >= 2) else size_bits
                nbytes = 1 << scale
                imm12 = (w >> 10) & 0xFFF
                rn, vt = (w >> 5) & 0x1F, w & 0x1F
                addr = self.x[rn] + (imm12 << scale)
                if is_ldr:
                    b = self.read_bytes(addr, nbytes)
                    self.v[vt][:] = b"\x00" * 16
                    self.v[vt][:nbytes] = b
                else:
                    self.write_bytes(addr, bytes(self.v[vt][:nbytes]))
            # STUR Qt, [Xn, #simm9]
            elif (w & 0xFFE00C00) == 0x3C800000:
                simm9 = _sign_ext((w >> 12) & 0x1FF, 9)
                rn, vt = (w >> 5) & 0x1F, w & 0x1F
                self.write_bytes(self.x[rn] + simm9, bytes(self.v[vt][:16]))
            # FMOV Sd, Wn
            elif (w & 0xFFFFFC00) == 0x1E270000:
                rn, sd = (w >> 5) & 0x1F, w & 0x1F
                val = 0 if rn == 31 else (self.x[rn] & 0xFFFFFFFF)
                self.set_s(sd, _u32_to_f32(val))
            # FMOV Sd, #imm8
            elif (w & 0xFFE01FE0) == 0x1E201000:
                sd = w & 0x1F
                imm8 = (w >> 13) & 0xFF
                sign = (imm8 >> 7) & 1
                b = (imm8 >> 6) & 1
                cd = (imm8 >> 4) & 3
                mant = imm8 & 0xF
                exp_ieee = (((b ^ 1) << 7) | (b * 0x7C) | cd) & 0xFF
                bits = (sign << 31) | (exp_ieee << 23) | (mant << 19)
                self.set_s(sd, _u32_to_f32(bits))
            # FSUB S
            elif (w & 0xFFE0FC00) == 0x1E203800:
                sd, sn, sm = w & 0x1F, (w >> 5) & 0x1F, (w >> 16) & 0x1F
                self.set_s(sd, _f32(self.get_s(sn) - self.get_s(sm)))
            # FMUL S
            elif (w & 0xFFE0FC00) == 0x1E200800:
                sd, sn, sm = w & 0x1F, (w >> 5) & 0x1F, (w >> 16) & 0x1F
                self.set_s(sd, _f32(self.get_s(sn) * self.get_s(sm)))
            # FABS S
            elif (w & 0xFFFFFC00) == 0x1E20C000:
                sd, sn = w & 0x1F, (w >> 5) & 0x1F
                self.set_s(sd, _f32(abs(self.get_s(sn))))
            # FMAXNM S
            elif (w & 0xFFE0FC00) == 0x1E206800:
                sd, sn, sm = w & 0x1F, (w >> 5) & 0x1F, (w >> 16) & 0x1F
                a, b = self.get_s(sn), self.get_s(sm)
                if math.isnan(a): res = b
                elif math.isnan(b): res = a
                else: res = max(a, b)
                self.set_s(sd, _f32(res))
            # FCMP Sn, Sm / #0.0
            elif (w & 0xFFE0FC17) == 0x1E202000:
                sn, sm = (w >> 5) & 0x1F, (w >> 16) & 0x1F
                is_zero = bool((w >> 3) & 1)
                a = self.get_s(sn)
                b = 0.0 if is_zero else self.get_s(sm)
                self._set_fcmp_flags(a, b)
            else:
                raise NotImplementedError(f"Unsupported insn 0x{w:08x} at 0x{pc:x}")
            pc = nxt
        raise RuntimeError(f"Emulator exceeded max_steps={max_steps}")


def verify_caves_by_emulation(dll_bytes: bytes) -> None:
    """Load the ACTUAL patched DLL bytes and unit-test all 4 caves on the ARM64 emulator."""
    pe = pefile.PE(data=dll_bytes, fast_load=False)
    ib = pe.OPTIONAL_HEADER.ImageBase

    def read_rva(rva: int, n: int) -> bytes:
        fo = pe.get_offset_from_rva(rva)
        return dll_bytes[fo : fo + n]

    code_map = {
        RVA_CAVE_INIT_PROPS: read_rva(RVA_CAVE_INIT_PROPS, 152),
        RVA_CAVE_RESTART: read_rva(RVA_CAVE_RESTART, 40),
        RVA_CAVE_START_RESET: read_rva(RVA_CAVE_START_RESET, 12),
        RVA_CAVE_ALS_FILTER: read_rva(RVA_CAVE_ALS_FILTER, 216),
    }
    ro_map = {
        RVA_GUID_CATEGORY_LIGHT: read_rva(RVA_GUID_CATEGORY_LIGHT, 16),
        RVA_PKEY_ABSDIFF: read_rva(RVA_PKEY_ABSDIFF, 20),
        RVA_ALR_CURVE_DATA: read_rva(RVA_ALR_CURVE_DATA, 80),
    }

    tests_passed = 0

    def mark_pass(name: str) -> None:
        nonlocal tests_passed
        tests_passed += 1
        print(f"    [PASS #{tests_passed:02d}] {name}")

    # --- Test 0: Verify 10-point ALR curve bytes in .rdata ---
    got_curve = list(struct.unpack("<20I", ro_map[RVA_ALR_CURVE_DATA]))
    assert got_curve == ALR_CURVE_10PT, f"ALR curve mismatch: {got_curve}"
    mark_pass("10-point OLED ALR_CURVE_10PT verified in .rdata (0x24a6e8)")

    # --- Test 1: cave_init_als_props ---
    FAKE_INIT_FLOAT = 0x180999000
    FAKE_RET = 0x18009A8E4
    STACK = 0x70000000
    THIS = 0x60000000
    ENUM_P = 0x60010000
    GUID_BUF = 0x60011000
    SENS_P = 0x60020000
    DF_P = 0x60030000
    THRESH_P = 0x60040000

    def run_init_props(extra_cal: int, orig_range_max: float, null_ptrs: bool = False):
        emu = MiniArm64Emu(ib, code_map, ro_map)
        emu.map_bytes(ib + RVA_IAT_INIT_PROPVAR_FLOAT, struct.pack("<Q", FAKE_INIT_FLOAT))
        emu.map_bytes(STACK, b"\x00" * 0x100)
        emu.map_bytes(THIS, b"\x00" * 0x400)
        emu.map_bytes(ENUM_P, b"\x00" * 0x100)
        emu.map_bytes(GUID_BUF, b"\xAA" * 16)
        emu.map_bytes(SENS_P, b"\x00" * 0x200)
        emu.map_bytes(DF_P, b"\x00" * 0x100)
        emu.map_bytes(THRESH_P, b"\x00" * 0x100)

        emu.write_u(STACK + 0x10, 0 if null_ptrs else THIS, 8)
        emu.write_u(THIS + 0x30, ENUM_P, 8)
        emu.write_u(ENUM_P + 0x58, GUID_BUF, 8)
        emu.write_u(THIS + 0x38, SENS_P, 8)
        emu.write_u(SENS_P + 0x1A8, 0xFFFF, 2)  # VARIANT_TRUE initially
        emu.write_u(THIS + 0x48, DF_P, 8)
        emu.write_u(DF_P + 0x88, _f32_to_u32(orig_range_max), 4)
        emu.write_u(THIS + 0x50, THRESH_P, 8)
        emu.write_u(THIS + 0x2F8, extra_cal, 4)

        init_float_calls = []

        def hook_init_float(e: MiniArm64Emu) -> int:
            pvar_ptr = e.x[0]
            flt_val = e.get_s(0)
            init_float_calls.append((pvar_ptr, flt_val))
            e.write_u(pvar_ptr + 0, 4, 2)  # VT_R4
            e.write_u(pvar_ptr + 8, _f32_to_u32(flt_val), 4)
            return e.x[30]

        emu.x[31] = STACK
        emu.x[30] = FAKE_RET
        end_pc = emu.run(ib + RVA_CAVE_INIT_PROPS, {FAKE_RET}, {FAKE_INIT_FLOAT: hook_init_float})
        assert end_pc == FAKE_RET
        assert emu.x[31] == STACK, "SP leaked in cave_init_als_props!"
        return emu, init_float_calls

    emu, calls = run_init_props(extra_cal=0, orig_range_max=4096.0)
    assert emu.read_bytes(GUID_BUF, 16) == ro_map[RVA_GUID_CATEGORY_LIGHT]
    assert _u32_to_f32(emu.read_u(DF_P + 0x88, 4)) == 65535.0
    assert emu.read_u(SENS_P + 0x1A8, 2) == 0
    assert emu.read_bytes(THRESH_P + 0x38, 20) == ro_map[RVA_PKEY_ABSDIFF]
    assert calls == [(THRESH_P + 0x50, 2.0)]
    assert emu.read_u(THRESH_P + 0x50, 2) == 4 and _u32_to_f32(emu.read_u(THRESH_P + 0x58, 4)) == 2.0
    mark_pass("cave_init_als_props normal (Category=Light, RangeMax 4096->65535, WakeCapable=0, AbsDiff=2.0)")

    emu, _ = run_init_props(extra_cal=2, orig_range_max=3000.0)
    assert _u32_to_f32(emu.read_u(DF_P + 0x88, 4)) == 3000.0
    emu, _ = run_init_props(extra_cal=0, orig_range_max=10000.0)
    assert _u32_to_f32(emu.read_u(DF_P + 0x88, 4)) == 10000.0
    emu, calls = run_init_props(extra_cal=0, orig_range_max=1000.0, null_ptrs=True)
    assert calls == []
    mark_pass("cave_init_als_props guards (extra_cal preserve, >4096 preserve, NULL this guard)")

    # --- Test 2: cave_als_filter_and_report + cave_restart_sensor + cave_start_sensor_reset ---
    emu = MiniArm64Emu(ib, code_map, ro_map)
    BSS_VA = ib + RVA_ALS_STATE_BSS
    emu.map_bytes(BSS_VA, b"\x00" * 32)
    emu.map_bytes(STACK, b"\x00" * 0x100)
    emu.map_bytes(THIS, b"\x00" * 0x200)
    emu.map_bytes(THRESH_P, b"\x00" * 0x100)
    emu.write_u(THIS + 0xF0, 250, 4)                    # m_DataIntervalMs = 250 ms
    emu.write_u(THIS + 0x50, THRESH_P, 8)               # m_pThresholds
    emu.write_u(THRESH_P + 0x28, _f32_to_u32(0.25), 4)  # pct_thresh = 0.25
    emu.write_u(THRESH_P + 0x58, _f32_to_u32(2.0), 4)   # abs_thresh = 2.0

    RET_DROP = 0x18009B130
    REPORT_TARGET = ib + RVA_SENSORSCX_DATA_READY
    SENT_X0 = 0xDEADBEEF11223344
    SENT_X1 = 0xCAFEBABE55667788

    def feed_raw_u32(lux_u32: int, ms: int) -> bool:
        ft = 133_000_000_000_000_000 + ms * 10000
        emu.write_u(STACK + 0x30, THIS, 8)
        emu.write_u(STACK + 0x38, lux_u32, 4)
        emu.write_u(STACK + 0x60, ft, 8)
        emu.x[0] = SENT_X0
        emu.x[1] = SENT_X1
        emu.x[30] = RET_DROP
        emu.x[31] = STACK
        pc = emu.run(ib + RVA_CAVE_ALS_FILTER, {RET_DROP, REPORT_TARGET})
        assert emu.x[31] == STACK, "SP corrupted in filter cave!"
        assert emu.x[0] == SENT_X0 and emu.x[1] == SENT_X1, "x0/x1 clobbered in filter cave!"
        return pc == REPORT_TARGET

    def feed_sample(lux: float, ms: int) -> bool:
        return feed_raw_u32(_f32_to_u32(lux), ms)

    def reset_via_start() -> None:
        emu.x[31] = STACK
        end_pc = emu.run(ib + RVA_CAVE_START_RESET, {ib + RVA_START_RESUME})
        assert end_pc == ib + RVA_START_RESUME
        assert emu.read_u(BSS_VA + 0x00, 4) == 0, "StartSensorReading reset did not clear initialized!"

    # 2a. Glitch guard BEFORE initialized == 0 (NaN, sNaN, -qNaN, negative, -Inf, +Inf, >200000)
    for bad_u32 in (
        0x7FC00000,               # +qNaN
        0x7F800001,               # +sNaN
        0xFFC00000,               # -qNaN
        0xFF800000,               # -Inf
        0x7F800000,               # +Inf
        _f32_to_u32(-0.001),      # negative
        _f32_to_u32(-100.0),      # negative
        _f32_to_u32(200000.1),    # just above 200k lux ceiling
        _f32_to_u32(1_000_000.0), # out of range
    ):
        assert feed_raw_u32(bad_u32, 0) is False, f"Glitch 0x{bad_u32:08x} was not dropped!"
        assert emu.read_u(BSS_VA + 0x00, 4) == 0, f"Glitch 0x{bad_u32:08x} corrupted initialized!"
    mark_pass("Glitch guard before init: qNaN/sNaN/-qNaN/+-Inf/neg/>200000 all dropped, initialized stays 0")

    # 2b. Single-sample room lights ON: 5 -> 150 lux (m_DataIntervalMs = 250 ms)
    assert feed_sample(5.0, 0) is True
    assert emu.read_u(BSS_VA + 0x00, 4) == 1
    assert _u32_to_f32(emu.read_u(BSS_VA + 0x04, 4)) == 5.0
    assert feed_sample(150.0, 300) is True, "Single-sample 5 -> 150 lux must pass immediately!"
    assert _u32_to_f32(emu.read_u(BSS_VA + 0x04, 4)) == 150.0
    mark_pass("Single-sample lights ON (5 -> 150 lux @ 250ms interval): accepted on sample #1")

    # 2c. Single-sample room lights ON under slow Windows DES CRI (m_DataIntervalMs = 3000 ms)
    reset_via_start()
    emu.write_u(THIS + 0xF0, 3000, 4)  # Windows DisplayEnhancementService 3000 ms CRI
    assert feed_sample(5.0, 1000) is True
    assert feed_sample(150.0, 1100) is False, "<250ms flicker floor must still block 100ms burst"
    assert feed_sample(150.0, 1300) is True, "Major step 5 -> 150 lux after >=250ms must bypass slow 3000ms CRI!"
    assert _u32_to_f32(emu.read_u(BSS_VA + 0x04, 4)) == 150.0
    mark_pass("Single-sample lights ON under 3000ms CRI (5 -> 150 lux): blocked <250ms, accepted @ 300ms")

    # 2d. Single-sample walking outdoors: 100 -> 2000 lux (both 250ms and 3000ms CRI)
    reset_via_start()
    emu.write_u(THIS + 0xF0, 250, 4)
    assert feed_sample(100.0, 2000) is True
    assert feed_sample(2000.0, 2300) is True, "Single-sample 100 -> 2000 lux (250ms CRI) must pass!"
    assert _u32_to_f32(emu.read_u(BSS_VA + 0x04, 4)) == 2000.0

    reset_via_start()
    emu.write_u(THIS + 0xF0, 3000, 4)
    assert feed_sample(100.0, 3000) is True
    assert feed_sample(2000.0, 3300) is True, "Single-sample 100 -> 2000 lux (3000ms CRI, dt=300ms) must pass!"
    assert _u32_to_f32(emu.read_u(BSS_VA + 0x04, 4)) == 2000.0
    mark_pass("Single-sample walking outdoors (100 -> 2000 lux): accepted on sample #1 (250ms & 3000ms CRI)")

    # 2e. Single-sample dark-room drop (100 -> 0 lux) & exit (0 -> 500 lux) — FIRST, even under 3000ms CRI & <250ms!
    reset_via_start()
    emu.write_u(THIS + 0xF0, 3000, 4)
    assert feed_sample(100.0, 4000) is True
    assert feed_sample(0.0, 4050) is True, "Single-sample dark-room drop 100 -> 0 lux must pass immediately!"
    assert _u32_to_f32(emu.read_u(BSS_VA + 0x04, 4)) == 0.0
    assert feed_sample(0.0, 4100) is False, "Repeated 0 -> 0 lux (50ms) must be suppressed!"
    assert feed_sample(0.0, 9000) is False, "Repeated 0 -> 0 lux (5000ms) must be suppressed!"
    assert feed_sample(500.0, 9050) is True, "Single-sample dark-room exit 0 -> 500 lux must pass immediately!"
    assert _u32_to_f32(emu.read_u(BSS_VA + 0x04, 4)) == 500.0
    mark_pass("Single-sample dark-room enter (100 -> 0) & exit (0 -> 500) + 0 -> 0 suppression")

    # 2f. Single-sample steep dim-down non-zero (500 -> 50 lux) under 3000ms CRI + 1.0 <-> 0.0 sub-abs_thresh dark transitions
    assert feed_sample(50.0, 9350) is True, "Single-sample steep dim 500 -> 50 lux @ 300ms must pass!"
    assert _u32_to_f32(emu.read_u(BSS_VA + 0x04, 4)) == 50.0
    reset_via_start()
    emu.write_u(THIS + 0xF0, 250, 4)
    assert feed_sample(1.0, 10000) is True
    assert feed_sample(0.0, 10050) is True, "1.0 -> 0.0 (< abs_thresh=2.0) must pass via dark-room check!"
    assert feed_sample(1.0, 10100) is True, "0.0 -> 1.0 (< abs_thresh=2.0) must pass via dark-room check!"
    mark_pass("Steep non-zero dim (500 -> 50) & sub-abs_thresh dark transitions (1.0 <-> 0.0)")

    # 2g. Interval gate honors m_DataIntervalMs for moderate changes (both 250ms & 3000ms CRI)
    reset_via_start()
    emu.write_u(THIS + 0xF0, 250, 4)
    assert feed_sample(100.0, 20000) is True
    assert feed_sample(130.0, 20100) is False, "100 -> 130 @ 100ms (< 250ms) must drop!"
    assert feed_sample(130.0, 20250) is True, "100 -> 130 @ 250ms must pass!"

    reset_via_start()
    emu.write_u(THIS + 0xF0, 3000, 4)
    assert feed_sample(100.0, 30000) is True
    assert feed_sample(130.0, 30500) is False, "Moderate 30% drift @ 500ms must honor 3000ms CRI!"
    assert feed_sample(130.0, 33000) is True, "Moderate 30% drift @ 3000ms must pass!"
    mark_pass("Interval gate honors m_DataIntervalMs for moderate drifts (250ms & 3000ms CRI)")

    # 2h. Tiny < threshold noise rejection (pct_thresh at high lux, abs_thresh at low lux)
    reset_via_start()
    emu.write_u(THIS + 0xF0, 250, 4)
    assert feed_sample(500.0, 40000) is True
    assert feed_sample(624.0, 41000) is False, "delta=124 < pct_thresh(125) must drop!"
    assert feed_sample(625.0, 42000) is True, "delta=125 >= pct_thresh(125) must pass!"

    reset_via_start()
    assert feed_sample(4.0, 45000) is True
    assert feed_sample(5.9, 46000) is False, "delta=1.9 < abs_thresh(2.0) must drop!"
    assert feed_sample(6.0, 47000) is True, "delta=2.0 >= abs_thresh(2.0) must pass!"
    mark_pass("Dual-threshold noise rejection (pct_thresh @ 500 lux, abs_thresh @ 4 lux)")

    # 2i. Glitch guard AFTER initialized == 1 + exact boundary 200000.0f + -0.0f
    reset_via_start()
    assert feed_sample(100.0, 50000) is True
    for bad_u32 in (
        0x7FC00000,               # +qNaN
        0x7F800001,               # +sNaN
        0xFFC00000,               # -qNaN
        0xFF800000,               # -Inf
        0x7F800000,               # +Inf
        _f32_to_u32(-0.5),
        _f32_to_u32(200000.1),
        _f32_to_u32(500000.0),
    ):
        assert feed_raw_u32(bad_u32, 55000) is False
        assert _u32_to_f32(emu.read_u(BSS_VA + 0x04, 4)) == 100.0, "Glitch clobbered last_reported_lux!"
    assert feed_sample(200000.0, 56000) is True, "Exact upper bound 200000.0 lux must pass!"
    assert _u32_to_f32(emu.read_u(BSS_VA + 0x04, 4)) == 200000.0
    assert feed_raw_u32(0x80000000, 56050) is True, "-0.0f should be treated as 0.0f dark transition!"
    mark_pass("Post-init glitch guard (no state clobber), 200000.0f exact bound, and -0.0f handling")

    # 2j. Backward clock jump guard
    reset_via_start()
    assert feed_sample(625.0, 60000) is True
    assert feed_sample(900.0, 50) is True, "Backward clock jump must not wedge filter!"
    assert feed_sample(1200.0, 150) is False, "Normal interval gating resumes after clock jump!"
    assert feed_sample(1200.0, 300) is True
    mark_pass("Backward clock jump guard (no wedging, interval resumes cleanly)")

    # 2k. Dynamic threshold & interval updates + NULL m_pThresholds guard
    reset_via_start()
    emu.write_u(THIS + 0xF0, 500, 4)                    # 500 ms
    emu.write_u(THRESH_P + 0x58, _f32_to_u32(5.0), 4)   # abs_thresh = 5.0
    assert feed_sample(1.0, 70000) is True
    assert feed_sample(7.0, 70300) is False             # 300ms < 500ms, delta=6 < major_step=15 -> drop
    assert feed_sample(5.5, 70600) is False             # dt=600ms >= 500ms, delta=4.5 < 5.0 -> drop
    assert feed_sample(6.0, 70900) is True              # dt=900ms >= 500ms, delta=5.0 >= 5.0 -> pass

    emu.write_u(THIS + 0x50, 0, 8)                      # NULL m_pThresholds guard
    assert feed_sample(6.1, 71500) is True              # NULL thresholds -> report without fault
    emu.write_u(THIS + 0x50, THRESH_P, 8)               # restore
    mark_pass("Dynamic m_DataIntervalMs / abs_thresh update & NULL m_pThresholds guard")

    # 2l. cave_restart_sensor: StreamType=0 (STREAMING) vs StreamType=1 (ON_CHANGE) reset
    stream_type_ret = [0]

    def hook_get_stream_type(e: MiniArm64Emu) -> int:
        assert e.x[0] == THIS + 0x98, f"Expected &this->m_Attributes (0x{THIS+0x98:x}), got 0x{e.x[0]:x}"
        e.x[0] = stream_type_ret[0]
        return e.x[30]

    emu.write_u(STACK + 0x38, THIS, 8)
    emu.x[31] = STACK
    assert emu.read_u(BSS_VA + 0x00, 4) == 1
    end_pc = emu.run(
        ib + RVA_CAVE_RESTART,
        {ib + RVA_RESTART_RESUME, ib + RVA_RESTART_RET_SUCCESS},
        {ib + RVA_GET_STREAM_TYPE: hook_get_stream_type},
    )
    assert end_pc == ib + RVA_RESTART_RESUME
    assert emu.x[8] == THIS, "Displaced ldr x8, [sp, #0x38] failed!"
    assert emu.read_u(BSS_VA + 0x00, 4) == 1, "STREAMING restart should not clear ALS state!"

    stream_type_ret[0] = 1  # ON_CHANGE
    emu.x[31] = STACK
    end_pc = emu.run(
        ib + RVA_CAVE_RESTART,
        {ib + RVA_RESTART_RESUME, ib + RVA_RESTART_RET_SUCCESS},
        {ib + RVA_GET_STREAM_TYPE: hook_get_stream_type},
    )
    assert end_pc == ib + RVA_RESTART_RET_SUCCESS
    assert emu.read_u(BSS_VA + 0x00, 4) == 0, "ON_CHANGE restart must clear ALS initialized!"
    assert feed_sample(12.0, 71510) is True, "Immediate sample after ON_CHANGE RestartSensorReading must report!"
    mark_pass("cave_restart_sensor (STREAMING preserves state; ON_CHANGE resets initialized & returns SUCCESS)")

    pe.close()
    print(f"  [EMU PASS] All {tests_passed} ARM64 machine-code emulation test groups passed with 0 failures!")


# ---------------------------------------------------------------------------
# Build, Sign, Verify helpers
# ---------------------------------------------------------------------------
def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def read_inf(p: Path) -> tuple[str, str, bytes]:
    raw = p.read_bytes()
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16le"), "utf-16le", b"\xff\xfe"
    if b"\x00" in raw[:64]:
        return raw.decode("utf-16le"), "utf-16le", b""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8"), "utf-8", b"\xef\xbb\xbf"
    return raw.decode("utf-8"), "utf-8", b""


def extract_inf_hwids(inf_text: str) -> list[str]:
    hwids: list[str] = []
    in_models = False
    for line in inf_text.splitlines():
        s = line.split(";", 1)[0].strip()
        if not s:
            continue
        if s.startswith("[") and s.endswith("]"):
            sec = s[1:-1].strip().lower()
            in_models = sec.startswith("sensor_device")
            continue
        if in_models and "," in s:
            hwid = s.split(",", 1)[1].strip().lower()
            if hwid and hwid not in hwids:
                hwids.append(hwid)
    return hwids


def verify_pe_hygiene(pe: pefile.PE, ranges: list[tuple[str, int, int]]) -> None:
    """Verify zero .reloc, IAT, and DVRT collisions across all patched/cave RVAs."""
    if hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
        for block in pe.DIRECTORY_ENTRY_BASERELOC:
            for e in block.entries:
                if e.type == 0:
                    continue
                for name, start, length in ranges:
                    if start <= e.rva < start + length:
                        raise AssertionError(f"RELOC collision at 0x{e.rva:x} inside {name}")
    iat_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IAT"]]
    if iat_dd.VirtualAddress and iat_dd.Size:
        i0, i1 = iat_dd.VirtualAddress, iat_dd.VirtualAddress + iat_dd.Size
        for name, start, length in ranges:
            if not (start + length <= i0 or start >= i1):
                raise AssertionError(f"IAT collision inside {name}")
    if hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG"):
        lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        if getattr(lc, "DynamicValueRelocTableSection", 0) != 0:
            raise AssertionError("Unexpected DVRT present!")


def main() -> None:
    src_dll = SRC_SENS_DIR / "qcSensors8480.dll"
    src_inf = SRC_SENS_DIR / "qcSensors8480.inf"
    src_json = SRC_CFG_DIR / "pakala_stk3a8x.json"

    for p in (src_dll, src_inf, src_json, CA_CRT, LEAF_CRT, LEAF_KEY, CHAIN_PEM):
        assert p.is_file(), f"Missing required input: {p}"

    # Fail-closed input integrity check
    got_sha = sha256_file(src_dll)
    assert got_sha == EXPECTED_V107_SHA256, (
        f"FAIL-CLOSED input SHA-256 mismatch!\n  got:      {got_sha}\n  expected: {EXPECTED_V107_SHA256}"
    )
    print(f"[1/7] Verified pristine read-only v10.7 input SHA-256 = {got_sha}")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_dll = OUT_DIR / "qcSensors8480.dll"
    out_inf = OUT_DIR / "qcSensors8480.inf"
    out_cat = OUT_DIR / "qcSensors8480.cat"
    out_json = OUT_DIR / "pakala_stk3a8x.json"

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        stripped = tdp / "stripped.dll"
        patched = tdp / "patched.dll"
        signed = tdp / "signed.dll"

        run_checked(["osslsigncode", "remove-signature", "-in", str(src_dll), "-out", str(stripped)])
        buf = bytearray(stripped.read_bytes())
        pe = pefile.PE(data=bytes(buf), fast_load=False)
        ib = pe.OPTIONAL_HEADER.ImageBase

        # Fail-closed section flags & slack verification
        secs = {s.Name.rstrip(b"\x00").decode("ascii"): s for s in pe.sections}
        assert secs[".text"].Characteristics & 0x20000000, ".text not executable!"
        assert secs["PAGE"].Characteristics & 0x20000000, "PAGE not executable!"
        assert (secs[".data"].Characteristics & 0xC0000000) == 0xC0000000, ".data not RW!"
        assert secs[".text"].Misc_VirtualSize == 0x1EDF2C and secs[".text"].SizeOfRawData == 0x1EE000
        assert secs["PAGE"].Misc_VirtualSize == 0x011324 and secs["PAGE"].SizeOfRawData == 0x011400
        assert secs[".rdata"].Misc_VirtualSize == 0x0496E6 and secs[".rdata"].SizeOfRawData == 0x049800
        assert secs[".data"].Misc_VirtualSize == 0x005240 and secs[".data"].SizeOfRawData == 0x002800
        assert secs[".pdata"].VirtualAddress == 0x251000
        assert RVA_ALS_STATE_BSS >= secs[".data"].VirtualAddress + secs[".data"].Misc_VirtualSize
        assert RVA_ALS_STATE_BSS + 32 <= secs[".pdata"].VirtualAddress

        # Verify GUID & PKEY constants exist at expected RVAs
        g_light = uuid.UUID(bytes_le=bytes(buf[pe.get_offset_from_rva(RVA_GUID_CATEGORY_LIGHT):][:16]))
        assert str(g_light).upper() == "17A665C0-9063-4216-B202-5C7A255E18CE", f"Unexpected GUID @ 0x20e828: {g_light}"
        fo_pk = pe.get_offset_from_rva(RVA_PKEY_ABSDIFF)
        g_pk = uuid.UUID(bytes_le=bytes(buf[fo_pk : fo_pk + 16]))
        pid_pk = struct.unpack_from("<I", buf, fo_pk + 16)[0]
        assert str(g_pk).upper() == "C458F8A7-4AE8-4777-9607-2E9BDD65110A" and pid_pk == 64

        # Build caves
        alr_curve_bytes = struct.pack("<20I", *ALR_CURVE_10PT)
        cave_init = build_cave_init_als_props(RVA_CAVE_INIT_PROPS)
        cave_restart = build_cave_restart_sensor(RVA_CAVE_RESTART)
        cave_start = build_cave_start_sensor_reset(RVA_CAVE_START_RESET)
        cave_filter = build_cave_als_filter_and_report(RVA_CAVE_ALS_FILTER)

        assert RVA_CAVE_INIT_PROPS + len(cave_init) <= RVA_CAVE_RESTART
        assert RVA_CAVE_RESTART + len(cave_restart) <= RVA_CAVE_START_RESET
        assert RVA_CAVE_START_RESET + len(cave_start) <= 0x1EF000
        assert RVA_CAVE_ALS_FILTER + len(cave_filter) <= 0x200400, (
            f"cave_filter overflowed PAGE slack: {len(cave_filter)} B > {0x200400 - RVA_CAVE_ALS_FILTER} B"
        )
        assert RVA_ALR_CURVE_DATA + len(alr_curve_bytes) <= 0x24A800

        # Build inline hook patches: (rva, expected_bytes, new_bytes, desc)
        hook_alr_new = struct.pack(
            "<3I",
            enc_movz(1, 20, shift=0, is64=False),
            enc_adrp(0x09A6DC, RVA_ALR_CURVE_DATA & ~0xFFF, 8),
            enc_add_imm(0, 8, RVA_ALR_CURVE_DATA & 0xFFF, is64=True),
        )
        hooks = [
            (0x09A6D8, bytes.fromhex("c1008052680b00b000610491"), hook_alr_new,
             "ALR curve: 6->20 elements @ .rdata 0x24a6e8 (10-pt OLED curve)"),
            (0x099BE0, bytes.fromhex("880c8052"), struct.pack("<I", enc_movz(8, 250, 0, False)),
             "CAmbientLight ctor: default m_DataIntervalMs 100 -> 250 ms"),
            (0x099C10, bytes.fromhex("88258052"), struct.pack("<I", enc_movz(8, 0, 0, False)),
             "CAmbientLight ctor: m_FifoSize 300 -> 0"),
            (0x09A054, bytes.fromhex("22008052"), struct.pack("<I", enc_movz(2, 2, 0, False)),
             "InitPropertyValues: m_pThresholds count 1 -> 2"),
            (0x09A8E0, bytes.fromhex("1f2003d5"), struct.pack("<I", enc_bl(0x09A8E0, RVA_CAVE_INIT_PROPS)),
             "InitPropertyValues: bl cave_init_als_props (0x1eef30)"),
            (0x09B12C, bytes.fromhex("fbccff97"), struct.pack("<I", enc_bl(0x09B12C, RVA_CAVE_ALS_FILTER)),
             "HandleStreamIndication: bl cave_als_filter_and_report (0x200328)"),
            (0x11B038, bytes.fromhex("e81f40f9"), struct.pack("<I", enc_b(0x11B038, RVA_CAVE_RESTART)),
             "CStdSensor::RestartSensorReading: b cave_restart_sensor (0x1eefc8)"),
            (0x106770, bytes.fromhex("b4000014"), struct.pack("<I", enc_b(0x106770, RVA_CAVE_START_RESET)),
             "CSensor::StartSensorReading(ON_CHANGE): b cave_start_sensor_reset (0x1eeff0)"),
        ]

        caves = [
            ("alr_curve_10pt (.rdata)", RVA_ALR_CURVE_DATA, alr_curve_bytes, False),
            ("cave_init_als_props (.text)", RVA_CAVE_INIT_PROPS, cave_init, True),
            ("cave_restart_sensor (.text)", RVA_CAVE_RESTART, cave_restart, True),
            ("cave_start_sensor_reset (.text)", RVA_CAVE_START_RESET, cave_start, True),
            ("cave_als_filter_and_report (PAGE)", RVA_CAVE_ALS_FILTER, cave_filter, True),
        ]

        # Hygiene check (.reloc, IAT, DVRT) across ALL sites + caves + .bss
        all_ranges = [(d, r, len(n)) for r, _, n, d in hooks]
        all_ranges += [(lbl, r, len(b)) for lbl, r, b, _ in caves]
        all_ranges.append(("als_state (.bss)", RVA_ALS_STATE_BSS, 32))
        verify_pe_hygiene(pe, all_ranges)
        print("[2/7] PE hygiene passed: 0 .reloc / IAT / DVRT collisions")

        # Apply caves (fail-closed: verify every single byte is 0x00 before writing!)
        print("[3/7] Writing caves into verified zero slack:")
        for lbl, rva, blob, is_code in caves:
            fo = pe.get_offset_from_rva(rva)
            orig = bytes(buf[fo : fo + len(blob)])
            assert all(x == 0 for x in orig), f"FAIL-CLOSED: non-zero bytes in cave {lbl} @ 0x{rva:06x}!"
            buf[fo : fo + len(blob)] = blob
            print(f"  [CAVE] {lbl:36s} RVA 0x{rva:06x}..0x{rva+len(blob):06x} (fo 0x{fo:06x}, {len(blob)} B)")

        # Apply hooks (fail-closed: verify exact expected bytes before writing!)
        print("[4/7] Applying inline hooks (fail-closed before/after Capstone verification):")
        for rva, exp, new, desc in hooks:
            assert len(exp) == len(new) and len(exp) % 4 == 0
            fo = pe.get_offset_from_rva(rva)
            cur = bytes(buf[fo : fo + len(exp)])
            assert cur == exp, (
                f"FAIL-CLOSED mismatch at RVA 0x{rva:06x} (fo 0x{fo:06x}): "
                f"got {cur.hex()}, expected {exp.hex()}"
            )
            before_s = "; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in md.disasm(cur, ib + rva))
            after_ins = list(md.disasm(new, ib + rva))
            assert len(after_ins) == len(new) // 4, f"Capstone failed to decode hook at 0x{rva:06x}"
            after_s = "; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in after_ins)
            buf[fo : fo + len(new)] = new
            print(f"  0x{rva:06x}: [{before_s}] -> [{after_s}]  ({desc})")

        # Disassemble EVERY code cave via Capstone & verify 100% decode completeness
        print("\n=== Full Capstone Disassembly of All Code Caves ===")
        for lbl, rva, blob, is_code in caves:
            if not is_code:
                continue
            print(f"\n--- {lbl} @ RVA 0x{rva:06x} ({len(blob)} B, {len(blob)//4} insns) ---")
            insns = list(md.disasm(blob, ib + rva))
            assert len(insns) == len(blob) // 4, f"Capstone decode count mismatch in {lbl}!"
            for ins in insns:
                print(f"  0x{ins.address - ib:06x}: {ins.bytes.hex()}  {ins.mnemonic:8s} {ins.op_str}")
        pe.close()

        # Write patched PE, bump Misc_VirtualSize for caves + .bss state, recompute CheckSum
        patched.write_bytes(bytes(buf))
        pe2 = pefile.PE(str(patched), fast_load=False)
        for s in pe2.sections:
            nm = s.Name.rstrip(b"\x00").decode("ascii")
            if nm == ".text":
                s.Misc_VirtualSize = 0x1EE000
            elif nm == "PAGE":
                s.Misc_VirtualSize = 0x011400
            elif nm == ".rdata":
                s.Misc_VirtualSize = 0x049800
            elif nm == ".data":
                s.Misc_VirtualSize = 0x0052C0  # extends .bss to 0x2502c0 inside existing page 0x250000..0x251000
        pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
        pe2.write(str(patched))
        pe2.close()

        # Re-read patched PE and verify CheckSum + run full ARM64 machine-code emulator test suite!
        patched_bytes = patched.read_bytes()
        pe3 = pefile.PE(data=patched_bytes, fast_load=False)
        assert pe3.verify_checksum(), "Patched PE CheckSum invalid!"
        print(f"\n[5/7] Patched PE CheckSum verified: 0x{pe3.OPTIONAL_HEADER.CheckSum:06x}")
        pe3.close()

        verify_caves_by_emulation(patched_bytes)

        # Leaf-sign qcSensors8480.dll
        run_checked([
            "osslsigncode", "sign",
            "-certs", str(CHAIN_PEM),
            "-key", str(LEAF_KEY),
            "-h", "sha256",
            "-st", "1704067200",
            "-n", "NP05J SM8750 qcSensors8480.dll v685.13804.10.9 (ALS Curve + ON_CHANGE Filter + Glitch Guard)",
            "-in", str(patched),
            "-out", str(signed),
        ])
        run_checked(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(signed)])
        shutil.copy2(signed, out_dll)
        print("[6/7] Leaf-signed & osslsigncode-verified qcSensors8480.dll")

    # Update INF DriverVer -> 12/22/2026,685.13804.10.9
    inf_txt, inf_enc, inf_bom = read_inf(src_inf)
    new_inf_txt, n = re.subn(
        r"(?im)^(DriverVer\s*=\s*)[^\r\n]+",
        r"\g<1>12/22/2026,685.13804.10.9",
        inf_txt,
        count=1,
    )
    assert n == 1, "DriverVer not found in qcSensors8480.inf"
    out_inf.write_bytes(inf_bom + new_inf_txt.encode(inf_enc))

    # Extract exact HWIDs from qcSensors8480.inf and assert expected list
    hwids = extract_inf_hwids(new_inf_txt)
    assert hwids == ["acpi\\qcom1006", "acpi\\qcom1048"], f"Unexpected INF HWIDs: {hwids}"
    print(f"  [INF] DriverVer = 12/22/2026,685.13804.10.9 | HWIDs = {hwids}")

    # Build & verify CatalogVersion 2.0 .cat
    if out_cat.exists():
        out_cat.unlink()
    build_signed_cat_v2(
        [
            ("qcSensors8480.inf", str(out_inf), False),
            ("qcSensors8480.dll", str(out_dll), True),
        ],
        hwids,
        str(out_cat),
        str(LEAF_CRT),
        str(LEAF_KEY),
        str(CA_CRT),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(out_cat)])
    run_checked(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(out_cat), "-in", str(out_dll)])
    # Verify exact SHA-256 & SHA-1 member digests for BOTH qcSensors8480.dll and qcSensors8480.inf inside the signed .cat
    cat_raw = out_cat.read_bytes()
    for label, digest in [
        ("qcSensors8480.dll Authenticode SHA-256", pe_authenticode_sha256(str(out_dll))),
        ("qcSensors8480.dll Authenticode SHA-1",   pe_authenticode_sha1(str(out_dll))),
        ("qcSensors8480.inf Flat SHA-256",         flat_sha256(str(out_inf))),
        ("qcSensors8480.inf Flat SHA-1",           flat_sha1(str(out_inf))),
    ]:
        assert digest in cat_raw, f"Missing {label} digest in {out_cat}!"
    print("  [CAT] CatalogVersion 2.0 signature + catalog-verify (DLL) + INF/DLL SHA-256 & SHA-1 CTL members verified!")

    # Clean pakala_stk3a8x.json (fail-closed)
    raw_json = src_json.read_text(encoding="utf-8")
    parsed_before = json.loads(raw_json)
    assert parsed_before["stk3a8x_0_platform"][".als"]["owner"] == "sns_tmd3702"
    assert parsed_before["stk3a8x_0_platform"][".als"][".fac_cal"]["bias"]["data"] == "5000.0"

    cleaned_json, n1 = re.subn(r'"owner":\s*"sns_tmd3702"', '"owner": "sns_stk3a8x"', raw_json, count=1)
    assert n1 == 1, "Failed to replace owner sns_tmd3702"
    cleaned_json, n2 = re.subn(
        r'("bias"\s*:\s*\{\s*"type"\s*:\s*"flt"\s*,\s*"ver"\s*:\s*"0"\s*,\s*"data"\s*:\s*)"5000\.0"',
        r'\g<1>"0.0"',
        cleaned_json,
        count=1,
    )
    assert n2 == 1, "Failed to replace bias 5000.0"
    parsed_after = json.loads(cleaned_json)
    assert parsed_after["stk3a8x_0_platform"][".als"]["owner"] == "sns_stk3a8x"
    assert parsed_after["stk3a8x_0_platform"][".als"][".fac_cal"]["bias"]["data"] == "0.0"
    out_json.write_text(cleaned_json, encoding="utf-8")
    print("[7/7] Cleaned & JSON-validated pakala_stk3a8x.json")

    # Verify read-only input untouched
    assert sha256_file(src_dll) == EXPECTED_V107_SHA256

    print("\n=== Deliverable Summary (out/qcsensors_als_v109/) ===")
    for p in (out_dll, out_inf, out_cat, out_json):
        print(f"  {p}  ({p.stat().st_size:,} B)  SHA256={sha256_file(p)}")


if __name__ == "__main__":
    main()
