#!/usr/bin/env python3
"""
build_acpi.py — Single-Source-of-Truth ACPI Builder & Verifier for Qualcomm SM8750 (Pakala)
and nubia REDMAGIC Astra (NP05J) Staged DSDT (Stages 1-6).

1. Generates Pakala/AcpiBuildConfig.h (`NP05J_ACPI_STAGE`, `NP05J_ACPI_S0IX`,
   `NP05J_ENABLE_GIC_ITS`, `NP05J_GTDT_MMIO_QTMR`).
2. Compiles ALL 7 native EDK2 `.aslc` files (`FADT`, `MADT`, `GTDT`, `PPTT`, `DBG2`, `MCFG`, `IORT`)
   directly using Clang + MdePkg headers into checksum-valid `.aml`, regenerates
   `Pakala/Decompiled/*.dsl` via `iasl -d`, and asserts all production EL1 invariants!
3. Preprocesses and compiles `DSDT.asl` with `iasl -tc -we` (Stages 1-6) + round-trip verification.
"""

import argparse
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MU_ROOT = ROOT / "Mu-Silicium"
MDE_INC = MU_ROOT / "Mu_Basecore" / "MdePkg" / "Include"
MDE_A64_INC = MDE_INC / "AArch64"
ACPI_ROOT = MU_ROOT / "Silicium-ACPI"
PAKALA_DIR = ACPI_ROOT / "Silicon" / "Qualcomm" / "Pakala"
NP05J_DIR = ACPI_ROOT / "Platforms" / "ZTE" / "np05j"
CLANG = shutil.which("clang-18") or shutil.which("clang") or "clang-18"

ASLC_MAP = [
    ("FACP", "FADT.aslc"),
    ("APIC", "MADT.aslc"),
    ("GTDT", "GTDT.aslc"),
    ("PPTT", "PPTT.aslc"),
    ("DBG2", "DBG2.aslc"),
    ("MCFG", "MCFG.aslc"),
    ("IORT", "IORT.aslc"),
]

# Synthetic EDK2 FixedPcd shim matching PakalaPkg.dsc.inc / SiliciumPkg.dsc.inc / ArmPkg.dec
PCD_SHIM_H = r"""
#ifndef _NP05J_HOST_PCD_SHIM_H_
#define _NP05J_HOST_PCD_SHIM_H_

#include <Uefi.h>

#define _PCD_VALUE_PcdAcpiDefaultOemTableId       0x2020414C414B4150ULL
#define _PCD_VALUE_PcdAcpiDefaultOemRevision      0x00008750U
#define _PCD_VALUE_PcdAcpiDefaultCreatorId        0x4C495350U
#define _PCD_VALUE_PcdAcpiDefaultCreatorRevision  0x00000042U
#define _PCD_VALUE_PcdGicDistributorBase          0x0000000016000000ULL
#define _PCD_VALUE_PcdGicRedistributorsBase       0x0000000016080000ULL
#define _PCD_VALUE_PcdArmArchTimerSecIntrNum      29U
#define _PCD_VALUE_PcdArmArchTimerIntrNum         30U
#define _PCD_VALUE_PcdArmArchTimerHypIntrNum      26U
#define _PCD_VALUE_PcdArmArchTimerVirtIntrNum     27U
#define _PCD_VALUE_PcdArmArchTimerHypVirtIntrNum  28U

#undef FixedPcdGet32
#undef FixedPcdGet64
#define FixedPcdGet32(TokenName)  ((UINT32)_PCD_VALUE_##TokenName)
#define FixedPcdGet64(TokenName)  ((UINT64)_PCD_VALUE_##TokenName)

#endif
"""


def run_checked(cmd: list[str], cwd: Path | None = None):
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] Command failed: {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def write_acpi_build_config(stage: int, s0ix: bool, enable_its: bool, enable_qtmr: bool, enable_msi_frame: bool, reset_reg: bool = True) -> None:
    cfg_h = PAKALA_DIR / "AcpiBuildConfig.h"
    cfg_h.write_text(
        "/** @file\n"
        "  AcpiBuildConfig.h — Build-time ACPI feature flags for Pakala/NP05J .aslc tables.\n"
        "  Generated automatically by tools/build_acpi.py.\n"
        "**/\n"
        "#ifndef PAKALA_ACPI_BUILD_CONFIG_H_\n"
        "#define PAKALA_ACPI_BUILD_CONFIG_H_\n\n"
        f"#define NP05J_ACPI_STAGE            {stage}\n"
        f"#define NP05J_ACPI_S0IX             {1 if s0ix else 0}\n"
        f"#define NP05J_FADT_RESET_REG_SUP    {1 if reset_reg else 0}\n"
        f"#define NP05J_ENABLE_GIC_ITS        {1 if enable_its else 0}\n"
        f"#define NP05J_ENABLE_GIC_MSI_FRAME  {1 if (enable_msi_frame and not enable_its) else 0}\n"
        f"#define NP05J_GTDT_MMIO_QTMR        {1 if enable_qtmr else 0}\n\n"
        "#endif\n",
        encoding="utf-8",
    )


def compile_fixed_tables(stage: int = 5, s0ix: bool = False, enable_its: bool = False, enable_qtmr: bool = False, enable_msi_frame: bool = True, reset_reg: bool = True):
    print(
        f"=== Compiling Pakala Native .aslc Fixed ACPI Tables "
        f"(stage={stage}, s0ix={s0ix}, reset_reg={reset_reg}, its={enable_its}, msi_frame={enable_msi_frame and not enable_its}, qtmr={enable_qtmr}) ==="
    )
    write_acpi_build_config(
        stage=stage,
        s0ix=s0ix,
        enable_its=enable_its,
        enable_qtmr=enable_qtmr,
        enable_msi_frame=enable_msi_frame,
        reset_reg=reset_reg,
    )

    dec_dir = PAKALA_DIR / "Decompiled"
    dec_dir.mkdir(exist_ok=True)

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        # Create fake Library/PcdLib.h so `#include <Library/PcdLib.h>` resolves to our exact PCD shim
        (tdp / "Library").mkdir()
        (tdp / "Library" / "PcdLib.h").write_text(PCD_SHIM_H, encoding="utf-8")

        emitter_c = tdp / "emit_main.c"
        emitter_c.write_text(
            "#include <stdio.h>\n"
            "#include <stdint.h>\n"
            "extern void *ReferenceAcpiTable;\n"
            "int main(int argc, char **argv) {\n"
            "  uint8_t *p = (uint8_t *)ReferenceAcpiTable;\n"
            "  uint32_t len = *(uint32_t *)(p + 4);\n"
            "  p[9] = 0;\n"
            "  uint8_t sum = 0;\n"
            "  for (uint32_t i = 0; i < len; i++) sum += p[i];\n"
            "  p[9] = (uint8_t)(0 - sum);\n"
            "  FILE *f = fopen(argv[1], \"wb\");\n"
            "  if (!f) return 2;\n"
            "  fwrite(p, 1, len, f);\n"
            "  fclose(f);\n"
            "  return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        emitter_o = tdp / "emit_main.o"
        run_checked([CLANG, "-O2", "-c", str(emitter_c), "-o", str(emitter_o)])

        for name, aslc_name in ASLC_MAP:
            aslc_path = PAKALA_DIR / aslc_name
            assert aslc_path.is_file(), f"Missing native EDK2 .aslc table: {aslc_path}"
            obj = tdp / f"{name}.o"
            exe = tdp / f"emit_{name}"
            aml_out = PAKALA_DIR / f"{name}.aml"

            run_checked([
                CLANG,
                "-O2",
                "-x", "c",
                "-fshort-wchar",
                "-I", str(tdp),
                "-I", str(PAKALA_DIR),
                "-I", str(MDE_INC),
                "-I", str(MDE_A64_INC),
                "-include", str(tdp / "Library" / "PcdLib.h"),
                "-c", str(aslc_path),
                "-o", str(obj),
            ])
            run_checked([CLANG, str(obj), str(emitter_o), "-o", str(exe)])
            run_checked([str(exe), str(aml_out)])

            raw = aml_out.read_bytes()
            assert len(raw) > 36 and raw[:4] == name.encode("ascii"), f"Bad signature in {aml_out}"
            assert (sum(raw) & 0xFF) == 0, f"Bad ACPI checksum in {aml_out}"

            # Disassemble directly from the compiled .aslc binary and sync Pakala/Decompiled/<NAME>.dsl!
            tmp_aml = tdp / f"{name}.aml"
            shutil.copy2(aml_out, tmp_aml)
            run_checked(["iasl", "-d", str(tmp_aml)], cwd=tdp)
            dec_dsl = tdp / f"{name}.dsl"
            assert dec_dsl.exists(), f"iasl -d failed for {name}"
            ftxt = dec_dsl.read_text(encoding="utf-8", errors="ignore")
            shutil.copy2(dec_dsl, dec_dir / f"{name}.dsl")

            # Strict per-table production EL1 invariant assertions
            if name == "FACP":
                assert "PM Profile : 08" in ftxt, "FACP PM Profile MUST be 08 (Tablet)!"
                if reset_reg:
                    assert "Reset Register Supported (V2) : 1" in ftxt, "FACP missing Reset Register Supported = 1!"
                    assert "Address : 000000000C264000" in ftxt, "FACP ResetReg MUST point to SM8750 MPM_PS_HOLD 0x0C264000!"
                else:
                    assert "Reset Register Supported (V2) : 0" in ftxt, "FACP expected Reset Register Supported = 0 (--no-reset-reg)!"
                    assert "Address : 0000000000000000" in ftxt, "FACP ResetReg MUST be zeroed when --no-reset-reg!"
                assert "Value to cause reset : 00" in ftxt, "FACP ResetValue MUST be 0x00!"
                assert "Hardware Reduced (V5) : 1" in ftxt, "FACP missing Hardware Reduced = 1!"
                exp_s0 = "Low Power S0 Idle (V5) : 1" if s0ix else "Low Power S0 Idle (V5) : 0"
                assert exp_s0 in ftxt, f"FACP expected {exp_s0}!"
            elif name == "APIC":
                assert struct.pack("<Q", 0x16000000) in raw
                if enable_its:
                    assert struct.pack("<Q", 0x16040000) in raw, "MADT missing GICv3 ITS 0x16040000!"
                    assert len(raw) == 744, f"Expected MADT length 744 with ITS, got {len(raw)}"
                elif enable_msi_frame:
                    assert struct.pack("<Q", 0x16040000) not in raw, "MADT must NOT contain ITS when using GIC MSI Frame!"
                    assert struct.pack("<Q", 0x16010000) in raw, "MADT GIC MSI Frame must target SM8750 GICA MBI alias 0x16010000!"
                    assert len(raw) == 748, f"Expected MADT length 748 with GIC MSI Frame, got {len(raw)}"
                    assert "Generic MSI Frame" in ftxt, "MADT missing Type 0x0D Generic MSI Frame!"
                    assert "Select SPI : 1" in ftxt, "MADT GIC MSI Frame must set Select SPI = 1 (zero boot MMIO)!"
                    assert "SPI Count : 0020" in ftxt and "SPI Base : 0340" in ftxt, "MADT GIC MSI Frame SPI range mismatch!"
                else:
                    assert len(raw) == 724, f"Expected MADT length 724 without ITS/MSI Frame, got {len(raw)}"
            elif name == "MCFG":
                assert struct.pack("<Q", 0x40000000) in raw, "MCFG BaseAddress MUST be 0x40000000!"
                assert struct.pack("<Q", 0x40100000) not in raw, "Stale MCFG 0x40100000 detected!"
            elif name == "DBG2":
                assert struct.pack("<Q", 0x0A600000) in raw and b"\\_SB.URS0\x00" in raw, "DBG2 must target DWC3 USB 0x0A600000 \\_SB.URS0!"
                assert struct.pack("<HH", 0x8003, 0x5143) in raw, "DBG2 must use PortType=0x8003 Subtype=0x5143!"
            elif name == "IORT":
                assert struct.pack("<Q", 0x15000000) not in raw, "EL1 FATAL: apps_smmu 0x15000000 leaked into IORT!"
                assert raw[8] == 0x03, f"IORT Header Revision={raw[8]:#x} != 0x03 (DEN0049E)!"
                if stage >= 5:
                    koff = raw.find(struct.pack("<Q", 0x03DA0000))
                    assert koff != -1, "IORT missing SM8750 kgsl_smmu 0x03DA0000!"
                    kspan = struct.unpack_from("<Q", raw, koff + 8)[0]
                    assert kspan == 0x40000, (
                        f"IORT kgsl_smmu Span={kspan:#x} != 0x40000 "
                        f"(256 KiB = Global + CB0..CB24 @ +0x20000; 0x20000 clips CBs -> black screen)!"
                    )
                    kflags = struct.unpack_from("<I", raw, koff + 20)[0]
                    assert kflags == 0x3, f"IORT kgsl_smmu Flags={kflags:#x} != 0x3 (COHACC_OVERRIDE | DVM)!"
                    nsg_irpt = struct.unpack_from("<I", raw, koff + 44)[0]
                    nsg_cfg_irpt = struct.unpack_from("<I", raw, koff + 52)[0]
                    assert nsg_irpt == 706 and nsg_cfg_irpt == 706, (
                        f"IORT kgsl_smmu NSgIrpt={nsg_irpt} NSgCfgIrpt={nsg_cfg_irpt} (expected 706)!"
                    )
                    assert b"\\_SB.GPU0\x00" in raw, "IORT missing \\_SB.GPU0 Named Component!"
                    assert struct.pack("<I", 0x030A0000) not in raw, (
                        "EL1 FATAL: non-HLOS CP_P ARID 0x030A0000 (SID 2) leaked into IORT!"
                    )
                    for arid in (0x03030000, 0x03030020, 0x03030040, 0x03030060, 0x03030080):
                        assert struct.pack("<I", arid) in raw, f"IORT missing GPU0 HLOS ARID {arid:#010x}!"
                else:
                    assert struct.pack("<Q", 0x03DA0000) not in raw, f"Stage {stage} IORT should omit Stage 5 kgsl_smmu!"
                if stage >= 3 and enable_its:
                    assert struct.pack("<I", 0x1400) in raw and struct.pack("<I", 0x1401) in raw, "IORT missing PCI0 RC->ITS 0x1400/0x1401 map!"
                else:
                    assert struct.pack("<I", 0x1400) not in raw and struct.pack("<I", 0x1401) not in raw, "IORT must omit ITS mappings when disabled or Stage < 3!"
            elif name == "GTDT":
                assert struct.unpack_from("<II", raw, 96) == (0, 0), "GTDT VirtualPL2TimerGSIV/Flags must be 0 on EL1 Gunyah!"
                if enable_qtmr:
                    assert struct.pack("<Q", 0x16801000) in raw
                else:
                    assert struct.pack("<Q", 0x16801000) not in raw
            elif name == "PPTT":
                assert len(raw) == 0x340, f"Unexpected PPTT length {len(raw):#x} (expected 0x340)"
                # Cluster0 @ 0x70 -> ACPI0010 CLU0 (_UID=0x10); Cluster1 @ 0x88 -> ACPI0010 CLU1 (_UID=0x11)
                c0_flags, c0_parent, c0_uid, c0_nres, c0_res0 = struct.unpack_from("<IIIII", raw, 0x70 + 4)
                c1_flags, c1_parent, c1_uid, c1_nres, c1_res0 = struct.unpack_from("<IIIII", raw, 0x88 + 4)
                assert (c0_flags, c0_parent, c0_uid, c0_nres, c0_res0) == (0x12, 0x5C, 0x10, 1, 0x24), (
                    f"PPTT Cluster0 mismatch: flags={c0_flags:#x} parent={c0_parent:#x} uid={c0_uid:#x} res={c0_res0:#x}"
                )
                assert (c1_flags, c1_parent, c1_uid, c1_nres, c1_res0) == (0x12, 0x5C, 0x11, 1, 0x40), (
                    f"PPTT Cluster1 mismatch: flags={c1_flags:#x} parent={c1_parent:#x} uid={c1_uid:#x} res={c1_res0:#x}"
                )
                # All 18 Cache nodes (2x cluster L2 + 16x private L1) MUST have NextLevelOfCache == 0
                # so Windows HalpAcpiProcessPptt reports shared cluster L2 without fabricating per-core L2 + phantom L3
                poff, cache_cnt = 36, 0
                while poff + 2 <= len(raw):
                    ptype, plen = raw[poff], raw[poff + 1]
                    if ptype == 1:
                        nxt = struct.unpack_from("<I", raw, poff + 8)[0]
                        assert nxt == 0, f"PPTT Cache@{poff:#x} NextLevelOfCache={nxt:#x} != 0 (causes duplicate L2+L3!)"
                        cache_cnt += 1
                    poff += plen
                assert cache_cnt == 18, f"Expected 18 PPTT cache nodes (2 L2 + 16 L1), got {cache_cnt}"

            print(f"  [PASS] {aslc_name:10s} -> {name}.aml ({len(raw):3d} B) + Decompiled/{name}.dsl synced & verified")


def compile_dsdt_stage(stage: int, install_default: bool = False, enable_its: bool = False, oled_standby: bool = False, coord_s0ix: bool = False, vpu_pilot: bool = False):
    src = NP05J_DIR / "DSDT.asl"
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        pp_asl = tdp / f"DSDT_stage{stage}.asl"
        res = subprocess.run(
            [
                "cpp",
                "-P",
                f"-DNP05J_ACPI_STAGE={stage}",
                f"-DNP05J_OLED_STANDBY={int(oled_standby)}",
                f"-DNP05J_COORD_S0IX={int(coord_s0ix and stage == 5)}",
                f"-DNP05J_VPU_PILOT={int(vpu_pilot and stage == 5)}",
                f"-DNP05J_ENABLE_GIC_ITS={1 if enable_its else 0}",
                str(src),
                str(pp_asl),
            ],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            print(res.stderr, file=sys.stderr)
            sys.exit(res.returncode)

        out_prefix = NP05J_DIR / f"DSDT_stage{stage}"
        # -vw 3102: Qualcomm qcipcc8480.sys (binary-verified @ 0x140002b24) invokes
        #           IPCC._DSM with ArgumentCount=2 (2 integers, no UUID).
        # -vw 3101: Qualcomm qcdxkm8480.sys (binary-verified @ 0x14018a91c: mov w1, #3) invokes
        #           GPU0._ROM with ArgumentCount=3 (Offset, Length, PanelId), matching all QC WoA DSDTs.
        run_checked(["iasl", "-tc", "-we", "-vw", "3101", "-vw", "3102", "-p", str(out_prefix), str(pp_asl)])
        aml = NP05J_DIR / f"DSDT_stage{stage}.aml"
        hex_c = NP05J_DIR / f"DSDT_stage{stage}.hex"
        if hex_c.exists():
            hex_c.unlink()
        assert aml.exists() and aml.stat().st_size > 64

        # Round-trip disassemble verify
        tmp_aml = tdp / f"DSDT_stage{stage}.aml"
        shutil.copy2(aml, tmp_aml)
        run_checked(["iasl", "-d", str(tmp_aml)], cwd=tdp)
        dsl_txt = (tdp / f"DSDT_stage{stage}.dsl").read_text(encoding="utf-8")
        # Sanity assertions per stage
        assert "Device (CLU0)" in dsl_txt and "Device (CLU1)" in dsl_txt and '"ACPI0010"' in dsl_txt, (
            "DSDT missing ACPI0010 Cluster Containers CLU0/CLU1!"
        )
        assert "CPU0" in dsl_txt and "UFS0" in dsl_txt and "URS0" in dsl_txt and "USB0" in dsl_txt and "UFN0" in dsl_txt and "PEP0" in dsl_txt
        assert "_CST" not in dsl_txt and "NCC.C4" not in dsl_txt, "EL1 forbidden _CST or PSCI deep-sleep state found!"
        assert "_LPI" in dsl_txt and "0x00000000FFFFFFFF" in dsl_txt and "NCC.C1" in dsl_txt, "Missing EL1-safe WFI-only _LPI!"
        assert "Device (LLCC)" not in dsl_txt, "Forbidden hardcoded-Glymur LLCC device found!"
        assert "QCOM0F83" not in dsl_txt, "Forbidden Glymur qcsyscache8480 (QCOM0F83) device found!"
        assert "Device (PPX0)" not in dsl_txt, "Forbidden second-PEP PPX0 device found!"
        assert "QCOM0F9D" not in dsl_txt, "Forbidden SC8480XP qcusbcucsi8480 (QCOM0F9D) device found!"
        assert "QCOM0C6D" not in dsl_txt, "Forbidden Glymur USB4/QCOM0C6D device found!"
        assert "QCOM0F20" not in dsl_txt, "Forbidden SSDD (QCOM0F20) device found (breaks ADSP Audio/Battery)!"
        standby = oled_standby and stage == 5
        assert ("PNP0D80" in dsl_txt) == standby
        assert ("11e00d56-ce64-47ce-837b-1f898f9aa461" in dsl_txt.lower()) == standby
        aml_raw = aml.read_bytes()
        rpmh = bytes.fromhex("86 09 00 00 00 00 3f 0c 00 04 00 00")
        assert aml_raw.count(rpmh) == int(standby and coord_s0ix), "unexpected RPMh stats resource"
        sosi_off = aml_raw.find(b"\x08SOSI\x0e")
        assert 0 <= sosi_off and (sosi_off + 14) <= 0x1000, (
            f"Stage {stage} DSDT missing Name(SOSI, QWORD) inside first 0x1000 bytes (off={sosi_off})!"
        )
        if stage >= 1:
            for dev in (
                "TP00", "THRM", "HAP0", "BTN0", "BTNS", "ACPI0011",
                "fa6bd625-9ce8-470d-a2c7-b3ca36c4282e",
                "IPCC", "RPEN", "GLNK", "ABD", "QCOM1045", "I2C5", "PMGL", "GEPT", "UPAN", "USBN", "LKST",
                "Device (UCSI)", "USBC000", "PNP0CA0", "6f8398c2-7ca4-11e4-ad36-631042b5008f",
                "PNP0CA1", "QCOMFFE1", "BATT",
            ):
                assert dev in dsl_txt, f"Stage {stage} missing expected device/method {dev}!"
            if stage <= 5:
                assert "RGB0" in dsl_txt, f"Stage {stage} missing RGB0 (AW22xxx + TFA9874)!"
                assert "Device (SPMI)" not in dsl_txt, f"Stage {stage} must NOT expose SPMI (0x0C400000 XPU)!"
            if stage <= 4:
                assert "NB7G" not in dsl_txt and "I2C5.ROP0" not in dsl_txt, f"Stage {stage} PMGL must NOT reference dead I2C5!"
        if stage == 1:
            assert "PNP0C0A" not in dsl_txt and "ACPI0003" not in dsl_txt, "Stage 1 must NOT have dummy battery/AC!"
        if stage >= 2:
            assert "GIO0" in dsl_txt and "SPI4" in dsl_txt and "TP00" in dsl_txt and "THRM" in dsl_txt
            assert "921b0fd4-567c-43a0-bb14-2648f7b2a18c" in dsl_txt, "GIO0 missing qcgpio PDC _DSM!"
            assert "98b9b2a4-1663-4a5f-82f2-c6c99a394726" in dsl_txt, "GIO0 missing qcgpio TLMM _DSM!"
            assert "PDCV" in dsl_txt and "CIPR" in dsl_txt, "GIO0 missing PDCV/CIPR!"
        if stage >= 3:
            assert "PCI0" in dsl_txt and "BTH0" in dsl_txt
        if stage >= 4:
            for dev in ("IPCC", "RPEN", "GLNK", "IPCR", "PIL0", "TREE", "ADSS", "ADSP", "ADRD", "TFTP", "I2C3", "TFA0", "RGB0"):
                assert dev in dsl_txt, f"Stage {stage} missing expected device {dev}!"
        if stage >= 5:
            for dev in ("GPU0", "0x44050001", "CHDV", "_LID", "SMMU", "PDSR", "BTA0", "AUDP", "SENS", "SENN", "SEND", "AOS0", "RNG0", "QCE0", "CDSS", "NSP0", "CSWT", "NB7G", "SPSS", "SPU0", "LLC0", "QCOM8783", "0x26800000", "0x26C00000"):
                assert dev in dsl_txt, f"Stage {stage} missing expected device {dev}!"
            if stage == 5:
                assert "SPOK" in dsl_txt, "Stage 5 missing SPOK fail-closed gate!"
                assert "DPOK" in dsl_txt, "Stage 5 missing DPOK fail-closed gate!"
            assert (
                b"<BrightnessRangeLevel0>2000 986700 500 2</BrightnessRangeLevel0>" in aml_raw
                or b"<BrightnessRangeLevel0>2000 1100000 500 2</BrightnessRangeLevel0>" in aml_raw
            ), (
                f"Stage {stage} DSDT missing smooth WDDM Brightness3 millinit XML!"
            )
            assert b"29 80 00 00 9c e7 01 00 00 00" in aml_raw, (
                f"Stage {stage} DSDT missing HX8874 DDIC hardware dimming command!"
            )
        if stage >= 6:
            for dev in ("I2C3", "TFA0", "EVA0", "NSP0", "SPMI", "SPU0", "PNP0CA2"):
                assert dev in dsl_txt, f"Stage {stage} missing expected token {dev}!"

        if install_default:
            shutil.copy2(aml, NP05J_DIR / "DSDT.aml")
            dec_dir = NP05J_DIR / "Decompiled"
            dec_dir.mkdir(exist_ok=True)
            shutil.copy2(tdp / f"DSDT_stage{stage}.dsl", dec_dir / "DSDT.dsl")

        print(f"  [PASS] DSDT Stage {stage} ({aml.stat().st_size} bytes) — 0 errors, 0 warnings, round-trip verified")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", type=int, default=1, choices=[0, 1, 2, 3, 4, 5, 6], help="Active DSDT.aml & IORT stage to install")
    ap.add_argument("--oled-standby", action="store_true",
                    help="Stage 5 lab only: PEP0 notifications for the native HX8874 standby profile")
    ap.add_argument("--coord-s0ix", action="store_true",
                    help="Stage 5 qcpep8750 lab only, expose the read-only RPMh statistics resource")
    ap.add_argument("--vpu-pilot", "--vpu", dest="vpu_pilot", action="store_true",
                    help="Stage 5 Iris VPU35 pilot only: expose SCM0/PIL0/TREE alongside Stage 5 GPU0")
    ap.add_argument("--s0ix", action="store_true", help="Enable FACP Low Power S0 Idle (Bit 21)")
    ap.add_argument("--enable-reset-reg", action="store_true",
                    help="Opt-in legacy ACPI ResetReg (0x0C264000 MPM_PS_HOLD); default OFF (Glymur PSCI-first parity)")
    ap.add_argument("--no-reset-reg", action="store_true",
                    help="Glymur FACP parity (now default): clear RESET_REG_SUP (bit 10) & zero ResetReg so HAL uses PSCI_SYSTEM_RESET first")
    ap.add_argument("--enable-its", action="store_true", help="Opt-in: enable GICv3 ITS 0x16040000 in MADT/IORT")
    ap.add_argument("--no-its", action="store_true", help="Disable GICv3 ITS in MADT/IORT (EL1 INTx default)")
    ap.add_argument("--enable-msi-frame", action="store_true", help="Enable Type 0x0D MSI Frame 0x16010000 (default when ITS=0; Select SPI=1, zero CPU MMIO, fixes WCN7861 Code 12)")
    ap.add_argument("--no-msi-frame", action="store_true", help="Disable MADT Type 0x0D GIC MSI Frame (INTx-only debug mode)")
    ap.add_argument("--enable-qtmr", action="store_true", help="Opt-in: enable MMIO QTMR GT Block in GTDT (WARNING: hangs EL1 Gunyah!)")
    ap.add_argument("--no-qtmr", action="store_true", help="Disable MMIO QTMR GT Block in GTDT (EL1 default)")
    ap.add_argument("--verify-all", action="store_true", help="Compile & verify all 6 DSDT stages")
    args = ap.parse_args()

    if args.oled_standby and args.stage != 5:
        ap.error("--oled-standby requires --stage 5")
    if args.coord_s0ix and not (args.stage == 5 and args.oled_standby and args.s0ix):
        ap.error("--coord-s0ix requires --stage 5 --oled-standby --s0ix")
    if args.vpu_pilot and args.stage != 5:
        ap.error("--vpu-pilot requires --stage 5")
    enable_its = bool(args.enable_its and not args.no_its)
    enable_msi_frame = bool((not args.no_msi_frame) and (not enable_its))
    enable_qtmr = bool(args.enable_qtmr and not args.no_qtmr)
    reset_reg = bool(args.enable_reset_reg and not args.no_reset_reg)
    compile_fixed_tables(
        stage=args.stage,
        s0ix=args.s0ix,
        enable_its=enable_its,
        enable_qtmr=enable_qtmr,
        enable_msi_frame=enable_msi_frame,
        reset_reg=reset_reg,
    )
    print("=== Compiling NP05J Staged DSDT (Stages 1-6) ===")
    stages = [1, 2, 3, 4, 5, 6] if args.verify_all else [args.stage]
    for st in stages:
        compile_dsdt_stage(st, install_default=(st == args.stage), enable_its=enable_its,
                           oled_standby=args.oled_standby, coord_s0ix=args.coord_s0ix,
                           vpu_pilot=args.vpu_pilot)
    print(
        f"[PASS] All ACPI tables compiled cleanly! Active default DSDT.aml = Stage {args.stage} "
        f"(s0ix={args.s0ix}, reset_reg={reset_reg}, vpu_pilot={args.vpu_pilot}, its={enable_its}, msi_frame={enable_msi_frame}, qtmr={enable_qtmr})."
    )


if __name__ == "__main__":
    main()
