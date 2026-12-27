#!/usr/bin/env python3
"""
build_bsrc_spi_8750_bin.py — Authentic SM8750P (sun / ZTE NP05J) Qualcomm AeoB
BSRC_SPI.bin & BSRC_QSPI.bin Builder, Verifier & qcspi8480 Package Synchronizer.

Observed Binary Schema (reverse-engineered from SC8480XP qcspi8480_WHQL/{BSRC_SPI.bin,BSRC_QSPI.bin}
and Kailua SM8550/{BSRC_SPI.bin,BSRC_QSPI.bin}, 100% pure AeoB TLV types 0x0000/0x0001/0x0003):
  Header (12 B): <4s "AeoB", u32 total_size, u32 root_count (16 SM8750P SPI SEs)
  Each Active Root DEVICE:
    PKG ["DEVICE", acpi_path,
      PKG ["COMPONENT", 0,
        PKG ["FSTATE", 0],
        PKG ["DISCOVERABLE_PSTATE", "CLOCK", se_clk_name]
      ],
      PKG ["DSTATE", 0,
        PKG ["BUSARB", [3, "ICBID_MASTER_QUP_<w>", "ICBID_SLAVE_EBI1", 153600000, 1666]],
        PKG ["BUSARB", [3, "ICBID_MASTER_APPSS_PROC", "ICBID_SLAVE_QUP_<w>", 148000000, 50000000]],
        PKG ["BUSARB", [3, "ICBID_MASTER_QUP_CORE_<w>", "ICBID_SLAVE_QUP_CORE_<w>", 5000, 3000]],
        PKG ["CLOCK", [wrap_core_clk, 1]],
        PKG ["CLOCK", [wrap_core_2x_clk, 1]],
        PKG ["CLOCK", [wrap_m_ahb_clk, 1]],
        PKG ["CLOCK", [wrap_s_ahb_clk, 1]],
        PKG ["CLOCK", [se_clk_name, 1]],
        (optional QSPI ref clk: PKG ["CLOCK", ["gcc_qupv3_wrap1_qspi_ref_clk", 1]]),
        PKG ["TLMMGPIO", [gpio, 1, func_sel, dir, pull, drive]], ...
      ],
      PKG ["DSTATE", 1],
      PKG ["DSTATE", 2],
      PKG ["DSTATE", 3,
        PKG ["CLOCK", [se_clk_name, 2]],
        (optional QSPI ref clk off),
        PKG ["CLOCK", [wrap_s_ahb_clk, 2]],
        PKG ["CLOCK", [wrap_m_ahb_clk, 2]],
        PKG ["CLOCK", [wrap_core_clk, 2]],
        PKG ["CLOCK", [wrap_core_2x_clk, 2]],
        PKG ["BUSARB", [3, "ICBID_MASTER_APPSS_PROC", "ICBID_SLAVE_QUP_<w>", 0, 0]],
        PKG ["BUSARB", [3, "ICBID_MASTER_QUP_<w>", "ICBID_SLAVE_EBI1", 0, 0]],
        PKG ["BUSARB", [3, "ICBID_MASTER_QUP_CORE_<w>", "ICBID_SLAVE_QUP_CORE_<w>", 0, 0]],
        PKG ["TLMMGPIO", [gpio, 0, func_sel, 0, pull, 0]], ...
      ]
    ]
  Each Non-QSPI Root DEVICE in BSRC_QSPI.bin (matching SC8480XP BSRC_QSPI.bin):
    PKG ["DEVICE", acpi_path]

SM8750P (sun / ZTE NP05J) Silicon Truth Sources:
  - extracted/dts/vendor_boot_5.dts:
      * qupv3_0_i2c_hub@9c0000: I2C-ONLY hub (10 I2C SEs; NO SPI, NO gcc_qupv3_wrap0_s*_clk!)
      * qupv3_1@ac0000 (se_base=0x00A80000, SE0..SE7 -> qupv3_se0..7): GPIOs 32..63
      * qupv3_2@8c0000 (se_base=0x00880000, SE0..SE7 -> qupv3_se8..15): GPIOs 0..31
  - extracted/xbl_dtbs/xbl_cfg_1.dts:
      * Exact TLMM mux function numbers (including qup2_se4 GPIO18/19 func=2,
        qup1_se2 QSPI IO2/IO3 GPIO134/135 func=2, qup2_se2 QSPI IO2/IO3 GPIO13/15 func=3,
        qup2_se5 Q2SPI doorbell GPIO23 func=2)
  - extracted/uefi_fv/efi/ClockDxe.efi & SPI.efi:
      * Verified exact GCC clock names: gcc_qupv3_wrap{1,2}_core{,_2x}_clk,
        gcc_qupv3_wrap_{1,2}_{m,s}_ahb_clk, gcc_qupv3_wrap{1,2}_s{0..7}_clk,
        gcc_qupv3_wrap1_qspi_ref_clk
  - Mu-Silicium/Silicium-ACPI/Platforms/ZTE/np05j/DSDT.asl:1861-1884:
      * Device (SPI4) [_HID="QCOM0F0E", _UID=0x04] & TP00 @ 0x00A90000 = QUPv3_1 SE4
        -> 0-based ACPI naming \\_SB.SPI0..\\_SB.SPI7 = QUPv3_1 SE0..7 (\\_SB.SPI4 = 0x00A90000!)
        -> \\_SB.SPI8..\\_SB.SP15 = QUPv3_2 SE0..7 (\\_SB.SP13 = 0x00894000 qupv3_se13_q2spi!)
"""
from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

ROOT = Path("/home/antigravity/np05j-woa")
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))

from build_smmc_8750_bin import (  # noqa: E402
    ACTION_VOTE_OFF,
    ACTION_VOTE_ON,
    enc_aeob,
    enc_int,
    enc_pkg,
    enc_str,
    parse_aeob,
    reencode_tree,
)
from build_cat_v2 import build_signed_cat_v2  # noqa: E402

SRC_QCSPI_DIR = ROOT / "out" / "np05j_driver_staging" / "Stage2_CoreBusGpioUsbCThermal" / "qcspi8480_WHQL"
OUT_PKG_DIR = ROOT / "out" / "qcspi8750_bsrc"
CERT_DIR = ROOT / "out" / "testsign_certs"
AEOB_C_DIR = ROOT / "windows-drivers" / "qcpep8750"

# Exact SM8750P QUPv3 clock allowlist verified directly from extracted/uefi_fv/efi/ClockDxe.efi
SM8750_VERIFIED_QUP_CLOCKS = {
    "gcc_qupv3_wrap1_core_clk",
    "gcc_qupv3_wrap1_core_2x_clk",
    "gcc_qupv3_wrap_1_m_ahb_clk",
    "gcc_qupv3_wrap_1_s_ahb_clk",
    "gcc_qupv3_wrap1_qspi_ref_clk",
    *{f"gcc_qupv3_wrap1_s{i}_clk" for i in range(8)},
    "gcc_qupv3_wrap2_core_clk",
    "gcc_qupv3_wrap2_core_2x_clk",
    "gcc_qupv3_wrap_2_m_ahb_clk",
    "gcc_qupv3_wrap_2_s_ahb_clk",
    *{f"gcc_qupv3_wrap2_s{i}_clk" for i in range(8)},
}


@dataclass(frozen=True)
class PinDef:
    gpio: int
    func: int
    dir_active: int  # 0 = INPUT (MISO/bidir), 1 = OUTPUT (MOSI/CLK/CS)
    pull: int = 1    # 1 = PULL_DOWN (matches reference BSRC_SPI/BSRC_QSPI)
    drive: int = 0   # 0 = 2mA (matches 8480 BSRC_SPI/BSRC_QSPI)


@dataclass(frozen=True)
class Sm8750SpiSe:
    acpi_path: str
    wrap_id: int     # 1 (qupv3_1 @ 0x00AC0000) or 2 (qupv3_2 @ 0x008C0000)
    se_idx: int      # 0..7 within wrapper
    base_pa: int
    # 4-wire SPI pins in exact MISO(L0), MOSI(L1), CLK(L2), CS(L3) order
    spi_pins: Tuple[PinDef, PinDef, PinDef, PinDef]
    # Optional QSPI/Q2SPI pin list (if None -> non-QSPI SE, bare DEVICE stub in BSRC_QSPI.bin)
    qspi_pins: Optional[Tuple[PinDef, ...]] = None
    qspi_extra_clk: Optional[str] = None
    note: str = ""


# Exact 16 SM8750P SPI Serial Engines verified against vendor_boot_5.dts + xbl_cfg_1.dts + ClockDxe.efi + DSDT.asl
SM8750_SPI_TABLE: List[Sm8750SpiSe] = [
    # --- QUPv3_1 (TOP_QUP_1 @ 0x00AC0000, SE wrapper 0x00A80000..0x00A9C000, GPIOs 32..63) ---
    Sm8750SpiSe(
        r"\_SB.SPI0", 1, 0, 0x00A80000,
        (PinDef(32, 1, 0), PinDef(33, 1, 1), PinDef(34, 1, 1), PinDef(35, 1, 1)),
    ),
    Sm8750SpiSe(
        r"\_SB.SPI1", 1, 1, 0x00A84000,
        (PinDef(36, 1, 0), PinDef(37, 1, 1), PinDef(38, 1, 1), PinDef(39, 1, 1)),
    ),
    Sm8750SpiSe(
        r"\_SB.SPI2", 1, 2, 0x00A88000,
        (PinDef(40, 1, 0), PinDef(41, 1, 1), PinDef(42, 1, 1), PinDef(43, 1, 1)),
        # QSPI 6-pin: IO2=GPIO134(f2), IO3=GPIO135(f2) + L0..L3=GPIO40..43(f1) + gcc_qupv3_wrap1_qspi_ref_clk
        # (Note: GPIO40..43 are TZ-reserved on NP05J; schema matches silicon xbl_cfg_1.dts qup1_se2_l0..l5)
        qspi_pins=(
            PinDef(134, 2, 0), PinDef(135, 2, 0),
            PinDef(40, 1, 0), PinDef(41, 1, 0), PinDef(42, 1, 0), PinDef(43, 1, 0),
        ),
        qspi_extra_clk="gcc_qupv3_wrap1_qspi_ref_clk",
        note="QUP1_SE2 (QSPI-capable in silicon; GPIOs 40..43 TZ-reserved on NP05J)",
    ),
    Sm8750SpiSe(
        r"\_SB.SPI3", 1, 3, 0x00A8C000,
        (PinDef(44, 1, 0), PinDef(45, 1, 1), PinDef(46, 1, 1), PinDef(47, 1, 1)),
    ),
    Sm8750SpiSe(
        r"\_SB.SPI4", 1, 4, 0x00A90000,
        (PinDef(48, 1, 0), PinDef(49, 1, 1), PinDef(50, 1, 1), PinDef(51, 1, 1)),
        note="NP05J DSDT.asl Device (SPI4) / Synaptics TCM Touch Bus (0x00A90000, GPIOs 48..51)",
    ),
    Sm8750SpiSe(
        r"\_SB.SPI5", 1, 5, 0x00A94000,
        (PinDef(52, 1, 0), PinDef(53, 1, 1), PinDef(54, 1, 1), PinDef(55, 1, 1)),
    ),
    Sm8750SpiSe(
        r"\_SB.SPI6", 1, 6, 0x00A98000,
        (PinDef(56, 1, 0), PinDef(57, 1, 1), PinDef(58, 1, 1), PinDef(59, 1, 1)),
    ),
    Sm8750SpiSe(
        r"\_SB.SPI7", 1, 7, 0x00A9C000,
        (PinDef(60, 1, 0), PinDef(61, 1, 1), PinDef(62, 1, 1), PinDef(63, 1, 1)),
    ),
    # --- QUPv3_2 (TOP_QUP_2 @ 0x008C0000, SE wrapper 0x00880000..0x0089C000, GPIOs 0..31) ---
    Sm8750SpiSe(
        r"\_SB.SPI8", 2, 0, 0x00880000,
        (PinDef(0, 1, 0), PinDef(1, 1, 1), PinDef(2, 1, 1), PinDef(3, 1, 1)),
    ),
    Sm8750SpiSe(
        r"\_SB.SPI9", 2, 1, 0x00884000,
        (PinDef(4, 1, 0), PinDef(5, 1, 1), PinDef(6, 1, 1), PinDef(7, 1, 1)),
    ),
    Sm8750SpiSe(
        r"\_SB.SP10", 2, 2, 0x00888000,
        (PinDef(8, 1, 0), PinDef(9, 1, 1), PinDef(10, 1, 1), PinDef(11, 1, 1)),
        # QSPI 6-pin: IO2=GPIO13(f3), IO3=GPIO15(f3) + L0..L3=GPIO8..11(f1) (xbl_cfg_1.dts qup2_se2_l0..l5)
        qspi_pins=(
            PinDef(13, 3, 0), PinDef(15, 3, 0),
            PinDef(8, 1, 0), PinDef(9, 1, 0), PinDef(10, 1, 0), PinDef(11, 1, 0),
        ),
        note="QUP2_SE2 (QSPI-capable: IO2=GPIO13 f3, IO3=GPIO15 f3)",
    ),
    Sm8750SpiSe(
        r"\_SB.SP11", 2, 3, 0x0088C000,
        (PinDef(12, 1, 0), PinDef(13, 1, 1), PinDef(14, 1, 1), PinDef(15, 1, 1)),
    ),
    Sm8750SpiSe(
        r"\_SB.SP12", 2, 4, 0x00890000,
        # Observed in xbl_cfg_1.dts:581-599: qup2_se4_l2=GPIO18 func=2, qup2_se4_l3=GPIO19 func=2!
        (PinDef(16, 1, 0), PinDef(17, 1, 1), PinDef(18, 2, 1), PinDef(19, 2, 1)),
        note="QUP2_SE4 (GPIO18/19 use TLMM func=2 per xbl_cfg_1.dts)",
    ),
    Sm8750SpiSe(
        r"\_SB.SP13", 2, 5, 0x00894000,
        (PinDef(20, 1, 0), PinDef(21, 1, 1), PinDef(22, 1, 1), PinDef(23, 1, 1)),
        # Q2SPI mode (vendor_boot_5.dts qupv3_se13_q2spi + dtbo_35): L0..L2=GPIO20..22(f1), L6 doorbell=GPIO23(f2)
        qspi_pins=(
            PinDef(20, 1, 0), PinDef(21, 1, 0), PinDef(22, 1, 0), PinDef(23, 2, 0),
        ),
        note="QUP2_SE5 (qupv3_se13_q2spi in vendor_boot_5.dts & dtbo_35: doorbell GPIO23 func=2)",
    ),
    Sm8750SpiSe(
        r"\_SB.SP14", 2, 6, 0x00898000,
        (PinDef(24, 1, 0), PinDef(25, 1, 1), PinDef(26, 1, 1), PinDef(27, 1, 1)),
    ),
    Sm8750SpiSe(
        r"\_SB.SP15", 2, 7, 0x0089C000,
        (PinDef(28, 1, 0), PinDef(29, 1, 1), PinDef(30, 1, 1), PinDef(31, 1, 1)),
    ),
]


def enc_clock(name: str, action: int) -> bytes:
    return enc_pkg([enc_str("CLOCK"), enc_pkg([enc_str(name), enc_int(action)])])


def enc_busarb(master: str, slave: str, ib: int, ab: int) -> bytes:
    return enc_pkg([
        enc_str("BUSARB"),
        enc_pkg([enc_int(3), enc_str(master), enc_str(slave), enc_int(ib), enc_int(ab)]),
    ])


def enc_tlmmgpio(gpio: int, enable: int, func: int, direction: int, pull: int, drive: int) -> bytes:
    return enc_pkg([
        enc_str("TLMMGPIO"),
        enc_pkg([
            enc_int(gpio),
            enc_int(enable),
            enc_int(func),
            enc_int(direction),
            enc_int(pull),
            enc_int(drive),
        ]),
    ])


def encode_se_device(se: Sm8750SpiSe, pins: Sequence[PinDef], extra_clk: Optional[str] = None) -> bytes:
    w = se.wrap_id
    se_clk = f"gcc_qupv3_wrap{w}_s{se.se_idx}_clk"
    core_clk = f"gcc_qupv3_wrap{w}_core_clk"
    core2x_clk = f"gcc_qupv3_wrap{w}_core_2x_clk"
    m_ahb_clk = f"gcc_qupv3_wrap_{w}_m_ahb_clk"
    s_ahb_clk = f"gcc_qupv3_wrap_{w}_s_ahb_clk"

    master_qup = f"ICBID_MASTER_QUP_{w}"
    slave_qup = f"ICBID_SLAVE_QUP_{w}"
    master_core = f"ICBID_MASTER_QUP_CORE_{w}"
    slave_core = f"ICBID_SLAVE_QUP_CORE_{w}"

    comp0 = enc_pkg([
        enc_str("COMPONENT"),
        enc_int(0),
        enc_pkg([enc_str("FSTATE"), enc_int(0)]),
        enc_pkg([enc_str("DISCOVERABLE_PSTATE"), enc_str("CLOCK"), enc_str(se_clk)]),
    ])

    # D0 Active: Bus votes -> Clocks ON -> TLMM GPIOs active
    d0_children = [
        enc_str("DSTATE"),
        enc_int(0),
        enc_busarb(master_qup, "ICBID_SLAVE_EBI1", 153600000, 1666),
        enc_busarb("ICBID_MASTER_APPSS_PROC", slave_qup, 148000000, 50000000),
        enc_busarb(master_core, slave_core, 5000, 3000),
        enc_clock(core_clk, ACTION_VOTE_ON),
        enc_clock(core2x_clk, ACTION_VOTE_ON),
        enc_clock(m_ahb_clk, ACTION_VOTE_ON),
        enc_clock(s_ahb_clk, ACTION_VOTE_ON),
        enc_clock(se_clk, ACTION_VOTE_ON),
    ]
    if extra_clk:
        d0_children.append(enc_clock(extra_clk, ACTION_VOTE_ON))
    for p in pins:
        d0_children.append(enc_tlmmgpio(p.gpio, 1, p.func, p.dir_active, p.pull, p.drive))

    # D3 Sleep: Clocks OFF (reverse order) -> Bus votes 0 -> TLMM GPIOs sleep (matches reference BSRC order)
    d3_children = [
        enc_str("DSTATE"),
        enc_int(3),
    ]
    if extra_clk:
        d3_children.append(enc_clock(extra_clk, ACTION_VOTE_OFF))
    d3_children.extend([
        enc_clock(se_clk, ACTION_VOTE_OFF),
        enc_clock(s_ahb_clk, ACTION_VOTE_OFF),
        enc_clock(m_ahb_clk, ACTION_VOTE_OFF),
        enc_clock(core_clk, ACTION_VOTE_OFF),
        enc_clock(core2x_clk, ACTION_VOTE_OFF),
        enc_busarb("ICBID_MASTER_APPSS_PROC", slave_qup, 0, 0),
        enc_busarb(master_qup, "ICBID_SLAVE_EBI1", 0, 0),
        enc_busarb(master_core, slave_core, 0, 0),
    ])
    # Reference BSRC_SPI swaps adjacent pin pairs in D3 (MOSI, MISO, CS, CLK); emit clean sleep entries for all pins
    if len(pins) == 4:
        d3_pins = [pins[1], pins[0], pins[3], pins[2]]
    else:
        d3_pins = list(pins[:2]) + [pins[3], pins[2], pins[5], pins[4]] if len(pins) == 6 else list(pins)
    for p in d3_pins:
        d3_children.append(enc_tlmmgpio(p.gpio, 0, p.func, 0, p.pull, 0))

    return enc_pkg([
        enc_str("DEVICE"),
        enc_str(se.acpi_path),
        comp0,
        enc_pkg(d0_children),
        enc_pkg([enc_str("DSTATE"), enc_int(1)]),
        enc_pkg([enc_str("DSTATE"), enc_int(2)]),
        enc_pkg(d3_children),
    ])


def build_sm8750_bsrc_spi() -> bytes:
    """Build authentic SM8750P BSRC_SPI.bin (16 full QUPv3_1 + QUPv3_2 SPI devices)."""
    return enc_aeob([encode_se_device(se, se.spi_pins) for se in SM8750_SPI_TABLE])


def build_sm8750_bsrc_qspi() -> bytes:
    """Build authentic SM8750P BSRC_QSPI.bin (QSPI/Q2SPI-capable SEs populated, others bare DEVICE stubs)."""
    nodes = []
    for se in SM8750_SPI_TABLE:
        if se.qspi_pins is not None:
            nodes.append(encode_se_device(se, se.qspi_pins, extra_clk=se.qspi_extra_clk))
        else:
            nodes.append(enc_pkg([enc_str("DEVICE"), enc_str(se.acpi_path)]))
    return enc_aeob(nodes)


def verify_bsrc_blob(label: str, blob: bytes, expect_active: int) -> None:
    tree = parse_aeob(blob)
    rt = reencode_tree(tree)
    assert rt == blob, f"{label}: AeoB round-trip re-encode mismatch!"
    assert len(tree) == 16, f"{label}: Expected 16 SM8750P QUPv3 SPI roots, got {len(tree)}"

    active = 0
    all_clks = set()
    spi4_seen = False
    for dev in tree:
        assert dev[0] == "DEVICE"
        path = dev[1]
        if len(dev) == 2:
            continue
        active += 1
        comp = dev[2]
        assert comp[0] == "COMPONENT" and comp[1] == 0
        pstate = comp[3]
        assert pstate[0] == "DISCOVERABLE_PSTATE" and pstate[1] == "CLOCK"
        all_clks.add(pstate[2])

        d0 = dev[3]
        d3 = dev[6]
        assert d0[0] == "DSTATE" and d0[1] == 0
        assert d3[0] == "DSTATE" and d3[1] == 3
        for item in d0[2:] + d3[2:]:
            if item[0] == "CLOCK":
                all_clks.add(item[1][0])
            elif item[0] == "BUSARB":
                assert "QUP_0" not in item[1][1] and "QUP_0" not in item[1][2], f"Phantom QUP_0 ICB in {path}!"

        if path == r"\_SB.SPI4":
            spi4_seen = True
            d0_clks = [x[1][0] for x in d0[2:] if x[0] == "CLOCK"]
            d0_gpios = [(x[1][0], x[1][2]) for x in d0[2:] if x[0] == "TLMMGPIO"]
            assert "gcc_qupv3_wrap1_s4_clk" in d0_clks, f"SPI4 wrong SE clock: {d0_clks}"
            assert d0_gpios == [(48, 1), (49, 1), (50, 1), (51, 1)], f"SPI4 wrong GPIOs: {d0_gpios}"

    assert active == expect_active, f"{label}: expected {expect_active} active devices, got {active}"
    if expect_active == 16:
        assert spi4_seen, "Missing \\_SB.SPI4 in BSRC_SPI.bin!"

    bad_clks = all_clks - SM8750_VERIFIED_QUP_CLOCKS
    assert not bad_clks, f"{label}: unverified / non-SM8750P clock names found: {sorted(bad_clks)}"

    sha = hashlib.sha256(blob).hexdigest()
    print(f"[PASS] {label:<14s} verified ({len(blob):5d} B, roots={len(tree)}, active={active:2d}, clocks={len(all_clks):2d}, SHA256={sha})")


def verify_with_qcpep_aeob_parser(spi_path: Path, qspi_path: Path) -> None:
    """Compile and execute windows-drivers/qcpep8750/core/AeobParser.c against both generated blobs."""
    aeob_c = AEOB_C_DIR / "core" / "AeobParser.c"
    if not aeob_c.is_file():
        print("[WARN] AeobParser.c not found; skipping C parser verification")
        return

    harness_c = r'''
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include "AeobParser.h"

static int check_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "open fail: %s\n", path); return 1; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf || fread(buf, 1, (size_t)sz, f) != (size_t)sz) { fclose(f); free(buf); return 2; }
    fclose(f);

    NP05J_AEOB_GRAPH graph;
    NP05J_AEOB_TABLE tbl;
    int rc_g = NpAeobParseGraph(&graph, buf, (uint32_t)sz);
    int rc_t = NpAeobParseBuffer(&tbl, buf, (uint32_t)sz);
    free(buf);
    printf("[AeobParser.c] %s: ParseGraph=%d (Valid=%d Roots=%u DevStored=%u Bytes=%u) ParseBuffer=%d (Valid=%d Rules=%u)\n",
           path, rc_g, graph.Valid ? 1 : 0, graph.RootCount, graph.DeviceCount, graph.TotalBytes,
           rc_t, tbl.Valid ? 1 : 0, tbl.RuleCount);
    if (rc_g != NP_OK || !graph.Valid || rc_t != NP_OK || !tbl.Valid) return 3;
    return 0;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (check_file(argv[i]) != 0) return 1;
    }
    return 0;
}
'''
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        h_c = td_p / "test_aeob_bsrc.c"
        exe = td_p / "test_aeob_bsrc"
        h_c.write_text(harness_c, encoding="utf-8")
        cc = shutil.which("gcc") or shutil.which("clang")
        if not cc:
            print("[WARN] No host C compiler; skipping AeobParser.c verification")
            return
        cmd = [
            cc, "-std=c11", "-Wall", "-Wextra",
            f"-I{AEOB_C_DIR / 'core'}",
            f"-I{AEOB_C_DIR / 'include'}",
            str(h_c), str(aeob_c),
            "-o", str(exe),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if r.returncode != 0:
            raise RuntimeError(f"AeobParser.c host compile failed:\n{r.stdout}\n{r.stderr}")
        r2 = subprocess.run([str(exe), str(spi_path), str(qspi_path)], capture_output=True, text=True, check=False)
        if r2.returncode != 0:
            raise RuntimeError(f"AeobParser.c validation failed:\n{r2.stdout}\n{r2.stderr}")
        for line in r2.stdout.strip().splitlines():
            print(f"[PASS] {line}")


def build_package(spi_blob: bytes, qspi_blob: bytes, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    spi_path = out_dir / "BSRC_SPI.bin"
    qspi_path = out_dir / "BSRC_QSPI.bin"
    spi_path.write_bytes(spi_blob)
    qspi_path.write_bytes(qspi_blob)

    verify_with_qcpep_aeob_parser(spi_path, qspi_path)

    src_sys = SRC_QCSPI_DIR / "qcspi8480.sys"
    src_inf = SRC_QCSPI_DIR / "qcspi8480.inf"
    if not src_sys.is_file() or not src_inf.is_file():
        raise FileNotFoundError(f"Missing qcspi8480 source files in {SRC_QCSPI_DIR}")

    dst_sys = out_dir / "qcspi8480.sys"
    dst_inf = out_dir / "qcspi8480.inf"
    dst_cat = out_dir / "qcspi8480.cat"

    shutil.copy2(src_sys, dst_sys)
    raw_inf = src_inf.read_bytes()
    enc = "utf-16" if raw_inf[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
    inf_txt = raw_inf.decode(enc)
    inf_txt = re.sub(
        r"(?m)^DriverVer\s*=.*$",
        "DriverVer = 12/22/2026,685.13804.20.1",
        inf_txt,
    )
    assert "BSRC_SPI.bin = 1" in inf_txt and "BSRC_QSPI.bin = 1" in inf_txt
    assert "%13%\\BSRC_SPI.bin" in inf_txt and "%13%\\BSRC_QSPI.bin" in inf_txt
    dst_inf.write_bytes(inf_txt.replace("\r\n", "\n").replace("\n", "\r\n").encode(enc))

    entries: List[Tuple[str, str, bool]] = [
        ("qcspi8480.sys", str(dst_sys), True),
        ("qcspi8480.inf", str(dst_inf), False),
        ("BSRC_SPI.bin", str(spi_path), False),
        ("BSRC_QSPI.bin", str(qspi_path), False),
    ]
    build_signed_cat_v2(
        entries,
        [r"ACPI\QCOM0F0E"],
        str(dst_cat),
        str(CERT_DIR / "np05j_leaf.crt"),
        str(CERT_DIR / "np05j_leaf.key"),
        str(CERT_DIR / "np05j_testsign.crt"),
    )

    r = subprocess.run(
        [
            "osslsigncode", "verify",
            "-CAfile", str(CERT_DIR / "np05j_testsign.crt"),
            "-catalog", str(dst_cat),
            "-in", str(dst_sys),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if r.returncode != 0 or ("Succeeded" not in r.stdout and "Succeeded" not in r.stderr):
        raise RuntimeError(f"qcspi8480.cat verification failed:\n{r.stdout}\n{r.stderr}")

    print(f"[PASS] Packaged & CatalogVersion 2.0 verified: {out_dir}")
    for f in (spi_path, qspi_path, dst_sys, dst_inf, dst_cat):
        print(f"       {f.name:<16s} {f.stat().st_size:7d} B  SHA256={hashlib.sha256(f.read_bytes()).hexdigest()}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build & verify authentic SM8750P AeoB BSRC_SPI.bin & BSRC_QSPI.bin")
    ap.add_argument("--out-dir", type=Path, default=OUT_PKG_DIR)
    ap.add_argument("--verify-ref-dir", type=Path, default=None, help="Optional dir with reference BSRC_SPI.bin & BSRC_QSPI.bin")
    args = ap.parse_args()

    if args.verify_ref_dir:
        for fn in ("BSRC_SPI.bin", "BSRC_QSPI.bin"):
            raw = (args.verify_ref_dir / fn).read_bytes()
            assert reencode_tree(parse_aeob(raw)) == raw, f"Reference {fn} round-trip failed!"
            print(f"[PASS] Reference {fn:<13s} round-trip 100% byte-exact ({len(raw)} B, SHA256={hashlib.sha256(raw).hexdigest()})")

    spi_blob = build_sm8750_bsrc_spi()
    qspi_blob = build_sm8750_bsrc_qspi()
    verify_bsrc_blob("BSRC_SPI.bin", spi_blob, expect_active=16)
    verify_bsrc_blob("BSRC_QSPI.bin", qspi_blob, expect_active=3)
    build_package(spi_blob, qspi_blob, args.out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
