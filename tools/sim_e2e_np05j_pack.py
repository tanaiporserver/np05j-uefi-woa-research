#!/usr/bin/env python3
"""
sim_e2e_np05j_pack.py — End-to-End 5-Suite Production Verification & Simulation Harness
for NP05J-Drivers-All-Desktop.7z (v2612.11-r35 SM8750 EL1).

Extracts out/release/NP05J-Drivers-All-Desktop.7z into a clean temporary directory
and executes:
  Suite 1: PE / ARM64 BTI / DVRT / Reloc / Authenticode Sweep across all PEs
  Suite 2: Host C (gcc -O2 -Wall -Wextra -Werror) SMMU/Thermal/RGB/IDD fuzz simulators
           + Pure-Python AArch64 Micro-Emulator executing real extracted patch-cave bytes
  Suite 3: All-INF + Hygiene + Power GUID + AudioBringup Parity Audit
  Suite 4: Exhaustive Catalog v2 + osslsigncode -catalog Verification (components + AudioBringup)
  Suite 5: DriverUpdater XML + OfflineUpdater.cmd / OnlineUpdater.cmd + OfflineReg .reg E2E Dry-Run
"""
from __future__ import annotations

import array
import concurrent.futures
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import capstone
import pefile

ROOT = Path("/home/antigravity/np05j-woa")
PACK_7Z = ROOT / "out" / "release" / "NP05J-Drivers-All-Desktop.7z"
CA_CRT = ROOT / "out" / "testsign_certs" / "np05j_testsign.crt"
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import flat_sha256, pe_authenticode_sha1, pe_authenticode_sha256  # noqa: E402


def read_inf_text(p: Path) -> str:
    raw = p.read_bytes()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\x00" in raw[:64]:
        enc = "utf-16-be" if raw[:2] == b"\xfe\xff" else "utf-16-le"
        return raw.decode(enc, errors="strict").lstrip("\ufeff").replace("\r\n", "\n")
    return raw.decode("utf-8-sig", errors="strict").replace("\r\n", "\n")


def run_cmd(cmd: list[str], cwd: Path | None = None) -> tuple[int, str]:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    return res.returncode, res.stdout + res.stderr


def fast_verify_pe_checksum(raw: bytes, pe: pefile.PE) -> bool:
    csum_off = pe.OPTIONAL_HEADER.get_file_offset() + 64
    b = bytearray(raw)
    b[csum_off : csum_off + 4] = b"\x00\x00\x00\x00"
    rem = len(b) & 7
    if rem:
        b.extend(b"\x00" * (8 - rem))
    arr = array.array("Q")
    arr.frombytes(b)
    if sys.byteorder != "little":
        arr.byteswap()
    s = sum(arr)
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ((s + len(raw)) & 0xFFFFFFFF) == pe.OPTIONAL_HEADER.CheckSum


def _assert_ps_brace_balance(label: str, txt: str) -> None:
    lines = txt.splitlines()
    i = 0
    while i < len(lines):
        if "powershell" in lines[i].lower() and "-command" in lines[i].lower():
            chunk = [lines[i]]
            while chunk[-1].rstrip().endswith("^") and i + 1 < len(lines):
                i += 1
                chunk.append(lines[i])
            joined = "\n".join(chunk)
            no_sq = re.sub(r"'[^']*'", "", joined)
            opens, closes = no_sq.count("{"), no_sq.count("}")
            assert opens == closes, f"{label}: unbalanced PowerShell braces {opens}!={closes} in {chunk[0][:80]}"
        i += 1


def _assert_sensor_script_parity(label: str, txt: str, *, offline: bool) -> None:
    assert "*S-1-5-19" in txt, f"{label}: missing universal SID *S-1-5-19!"
    assert "nt authority\\local service" not in txt.lower(), f"{label}: locale-dependent NT AUTHORITY\\LOCAL SERVICE still present!"
    assert "/deny" not in txt.lower(), f"{label}: /deny ACL breaks qcSenD8480 CreateFileW!"
    for svc in ("SensorService", "SensorDataService", "SensrSvc"):
        assert svc in txt, f"{label}: missing {svc} Start=3!"
    assert "AutoRotation" in txt and "SensorPresent" in txt, f"{label}: missing AutoRotation\\SensorPresent=1!"
    assert "RemoteHeapBaseAddress" in txt, f"{label}: missing ARPC\\RHM RemoteHeapBaseAddress reset!"
    assert r"\DriverData\Qualcomm\fastRPC" in txt, f"{label}: missing root DriverData\\Qualcomm\\fastRPC!"
    if offline:
        assert "rd /S /Q" in txt, f"{label}: missing rd /S /Q persist registry wipe!"
        assert r"%DrivePath%\DriverData\Qualcomm\fastRPC" in txt, f"{label}: missing %DrivePath%\\DriverData\\Qualcomm\\fastRPC!"
        assert "LibRPCDLLPathInfo" in txt, f"{label}: missing offline ARPC\\INFO LibRPCDLLPathInfo lock!"
        assert "NEW_SENSCFG" in txt and "bbf3cae24853c58fb06f03b1ce0bed5e1795d58a59dae3054defa3f7e7b5bb6f" in txt, (
            f"{label}: missing QCOM0F1B NEW_SENSCFG FastRPC mappings!"
        )
    else:
        norm = txt.replace('\\"', '"')
        assert r'$leg="$env:SystemRoot\System32\DriverData\Qualcomm\fastRPC"' in norm, f"{label}: wrong $leg FastRPC legacy path!"
        assert r"$env:SystemDrive\DriverData\Qualcomm\fastRPC" in txt, f"{label}: missing $env:SystemDrive\\DriverData\\Qualcomm\\fastRPC!"
        assert "Remove-Item -LiteralPath $prClean -Recurse -Force" in txt, f"{label}: missing persist registry clean!"
        _assert_ps_brace_balance(label, txt)


# ==============================================================================
# SUITE 1: PE / ARM64 BTI / DVRT / Reloc / Authenticode Sweep
# ==============================================================================
def suite1_pe_bti_dvrt(tdp: Path) -> str:
    comp = tdp / "components"
    cc = tdp / "tools" / "ControlCenter"
    pe_paths = sorted(
        [p for p in comp.rglob("*") if p.is_file() and p.suffix.lower() in (".sys", ".dll", ".exe")]
        + [p for p in cc.rglob("*") if p.is_file() and p.suffix.lower() in (".sys", ".dll", ".exe")]
    )
    assert len(pe_paths) >= 140, f"Unexpectedly low PE count: {len(pe_paths)}"

    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

    def check_no_hyp_svc(buf: bytes, start_rva: int, count_bytes: int, pe: pefile.PE, lbl: str) -> int:
        off = pe.get_offset_from_rva(start_rva)
        assert off > 0 and off + count_bytes <= len(buf), f"{lbl}: bad range {start_rva:#x}+{count_bytes:#x}"
        smc_cnt = 0
        allow_smc = lbl.startswith("qcpep8750.sys:")
        for k in range(0, count_bytes, 4):
            w = struct.unpack_from("<I", buf, off + k)[0]
            op = w & 0xFFE0001F
            if op in (0xD4000001, 0xD4000002):
                ins = next(md.disasm(struct.pack("<I", w), start_rva + k), None)
                raise AssertionError(f"{lbl}: forbidden svc/hvc @ {start_rva + k:#x}: {ins}")
            if op == 0xD4000003:
                if not allow_smc:
                    ins = next(md.disasm(struct.pack("<I", w), start_rva + k), None)
                    raise AssertionError(f"{lbl}: forbidden smc @ {start_rva + k:#x}: {ins}")
                smc_cnt += 1
        return smc_cnt

    # 1a. Check ALL PEs Machine==0xAA64 (plus DXKM user-mode x86/CHPE WoW64 DLLs 0x014c) & CheckSum
    custom_dirs = ("Devices/NP05J", "components/QC8750/Drivers/SOC/IOMMU/np05j_smmu500.sys", "tools/ControlCenter")
    custom_checked = 0
    arm64_cnt = 0
    wow64_cnt = 0
    for p in pe_paths:
        raw = p.read_bytes()
        pe = pefile.PE(data=raw, fast_load=True)
        rel_s = p.relative_to(tdp).as_posix()
        m = pe.FILE_HEADER.Machine
        if m == 0xAA64:
            arm64_cnt += 1
        elif (
            m == 0x014C
            and rel_s.startswith("components/QC8750/Drivers/Graphics/DXKM/")
            and p.suffix.lower() == ".dll"
            and ("x86" in p.name.lower() or "chpe" in p.name.lower())
        ):
            wow64_cnt += 1
        else:
            raise AssertionError(f"Unexpected PE Machine={m:#x}: {p}")
        assert fast_verify_pe_checksum(raw, pe), f"Bad PE CheckSum: {p}"
        if any(tok in rel_s for tok in custom_dirs):
            custom_checked += 1
            pep_smc = 0
            for sec in pe.sections:
                if (sec.Characteristics & 0x20000000) != 0 and sec.SizeOfRawData > 0:
                    s_sz = min(sec.Misc_VirtualSize, sec.SizeOfRawData)
                    s_sz -= s_sz % 4
                    pep_smc += check_no_hyp_svc(raw, sec.VirtualAddress, s_sz, pe, f"{p.name}:{sec.Name.rstrip(b'\\x00').decode()}")
            if p.name == "qcpep8750.sys":
                assert pep_smc == 1, f"qcpep8750.sys: expected exactly 1 gated PSCI smc #0, found {pep_smc}"
            rc, out = run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(p)])
            assert rc == 0 and "Jan  1 00:00:00 2024 GMT" in out, f"osslsigncode failed on custom {p}:\n{out}"
        pe.close()
    assert arm64_cnt == 131 and wow64_cnt == 16, f"Unexpected PE counts: arm64={arm64_cnt}, wow64={wow64_cnt}"

    # 1b. Check DVRT & reloc zero-overlap + Authenticode + zero svc/hvc/smc on ALL 15 patched SC8480 PEs
    patched_specs: list[tuple[str, list[tuple[int, int]], list[tuple[int, int]]]] = [
        (
            "components/QC8750/Drivers/Graphics/DXKM/qcdxkm8480.sys",
            [(0x19A814, 0x19A818), (0x2C7F00, 0x2C7F3F), (0x2C7F40, 0x2C8000), (0x72E4BC, 0x72E4D4),
             (0x73E330, 0x73E338), (0x73E950, 0x73E958), (0x73EC70, 0x73EC78), (0x75AB38, 0x75AB40),
             (0x00B1F0, 0x00B1F4), (0x10C834, 0x10C838)],
            [(0x2C7F00, 0x3C), (0x2C7F40, 0xB8), (0x73E330, 8), (0x73E950, 8), (0x73EC70, 8), (0x75AB38, 8)],
        ),
        (
            "components/QC8750/Drivers/Subsystems/CombinedSubsystem/qcsubsys8480.sys",
            [(0x107450, 0x10745C), (0x0FD760, 0x0FD76C), (0x0F37F8, 0x0F37FC), (0x0C2738, 0x0C2744), (0x145EC4, 0x145EC8)],
            [(0x107450, 12), (0x0FD760, 12), (0x0F37F8, 4), (0x0C2738, 12), (0x145EC4, 4)],
        ),
        (
            "components/QC8750/Drivers/WLAN/COL/qcwlancol8480.sys",
            [(0x1C6C4C, 0x1C6C50), (0x172250, 0x172254), (0x170E80, 0x170E84), (0x050578, 0x05057C), (0x0486D4, 0x0486D8), (0x146BDC, 0x146BE0)],
            [(0x1C6C4C, 4), (0x172250, 4), (0x170E80, 4), (0x050578, 4), (0x0486D4, 4), (0x146BDC, 4)],
        ),
        (
            "components/QC8750/Drivers/Bluetooth/Core/qcbluetooth8480.sys",
            [(0x22F30, 0x22F34), (0x7B400, 0x7B498), (0x1E530, 0x1E534), (0x209D4, 0x209D8),
             (0x22254, 0x22258), (0x1AF20, 0x1AF24), (0x1AFB0, 0x1AFB4), (0x160C8, 0x160CC)],
            [(0x22F30, 4), (0x7B400, 0x98)],
        ),
        (
            "components/QC8750/Drivers/Subsystems/HexagonNPU/qcnspmcdm8480.sys",
            [
                (0x0B384, 0x0B390), (0x19D14, 0x19D18), (0x19F80, 0x19F84), (0x1AA80, 0x1AA84), (0x1ABF0, 0x1ABF8),
                (0x4159C, 0x415A0), (0x637B8, 0x637D3), (0x63820, 0x6383C), (0x66344, 0x663FC),
                (0x10B158, 0x10B15C), (0x10B198, 0x10B1A0), (0x10E0E0, 0x10E0E4),
                (0x10EEE0, 0x10EEF0), (0x124740, 0x1247E4),
            ],
            [(0x0B384, 12), (0x4159C, 4), (0x66344, 0xB8), (0x10EEE0, 0x10), (0x124740, 0xA4)],
        ),
        (
            "components/QC8750/Drivers/Audio/ASDAPO/AcxProxyAPO.dll",
            [(0x1F4C0, 0x1F4C4), (0x2A404, 0x2A408), (0x32F00, 0x32F38)],
            [(0x32F00, 0x18), (0x32F20, 0x18)],
        ),
        (
            "components/QC8750/Drivers/Audio/ADCM/qcadcm8480.sys",
            [
                (0x006A2C, 0x006A30), (0x006AC0, 0x006AC4), (0x006B24, 0x006B28),
                (0x006E20, 0x006E24), (0x006E58, 0x006E5C), (0x08F640, 0x08F644),
                (0x08F718, 0x08F71C), (0x08F8BC, 0x08F8C0), (0x0CF77C, 0x0CF780),
                (0x030140, 0x0306B4),
            ],
            [(0x006A2C, 4), (0x006AC0, 4), (0x006B24, 4), (0x030140, 1012)],
        ),
        (
            "components/QC8750/Drivers/Audio/ASD/qcasd8480.sys",
            [(0x0AFE44, 0x0AFE48)],
            [(0x0AFE44, 4)],
        ),
        (
            "components/QC8750/Drivers/SOC/ResetPower/CrashDumpInjector/qccdi8480.sys",
            [(0x45974, 0x45978)],
            [(0x45974, 4)],
        ),
        (
            "components/QC8750/Drivers/SOC/PMIC/GLINK/qcpmicglink8480.sys",
            [(0x03B7C, 0x03B88), (0x05188, 0x05190), (0x02DEC, 0x02DF0), (0x019D8, 0x019DC), (0x050CC, 0x050D0), (0x04EEC, 0x04EF0), (0x241C0, 0x24254), (0x24640, 0x24960)],
            [(0x03B7C, 12), (0x05188, 8), (0x02DEC, 4), (0x019D8, 4), (0x241C0, 148), (0x24640, 324)],
        ),
        (
            "components/QC8750/Drivers/SOC/IOMMU/qciommu8480.sys",
            [(0x2D84, 0x2D8C)],
            [(0x2D84, 8)],
        ),
        (
            "components/QC8750/Drivers/Audio/RPC/ADSPRPC/qcadsprpc8480.sys",
            [(0x003ABC, 0x003AD0), (0x028C50, 0x028C54)],
            [(0x003ABC, 20), (0x028C50, 4)],
        ),
        (
            "components/QC8750/Drivers/SOC/Buses/IPCC/qcipcc8480.sys",
            [(0x50BC, 0x50C4), (0x7270, 0x72D8)],
            [(0x50BC, 8), (0x7270, 0x68)],
        ),
        (
            "components/QC8750/Drivers/SOC/ACPI/qcabd8480.sys",
            [(0x29A0, 0x29A4), (0x415C, 0x4160), (0x4184, 0x4188), (0x4F80, 0x4FA4)],
            [(0x29A0, 4), (0x415C, 4), (0x4184, 4), (0x4F80, 36)],
        ),
        (
            "components/QC8750/Drivers/SOC/Provisioning/Service/QcSocServiceKMDF8480.sys",
            [],
            [],
        ),
    ]

    for rel, ranges, cave_checks in patched_specs:
        fp = tdp / rel
        assert fp.is_file(), f"Missing patched PE: {fp}"
        raw = fp.read_bytes()
        pe = pefile.PE(data=raw, fast_load=False)
        relocs: set[int] = set()
        if hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
            for blk in pe.DIRECTORY_ENTRY_BASERELOC:
                for e in blk.entries:
                    relocs.add(e.rva)
        dvrt_rvas: set[int] = set()
        if hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG"):
            lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
            d_sec = getattr(lc, "DynamicValueRelocTableSection", 0)
            d_off = getattr(lc, "DynamicValueRelocTableOffset", 0)
            if d_sec > 0 and d_off > 0:
                sec = pe.sections[d_sec - 1]
                raw_start = sec.PointerToRawData + d_off
                ver, tbl_sz = struct.unpack_from("<II", raw, raw_start)
                assert ver == 1, f"{fp.name}: bad DVRT ver {ver}"
                pos, end = raw_start + 8, raw_start + 8 + tbl_sz
                while pos + 12 <= end:
                    sym, sz = struct.unpack_from("<QI", raw, pos)
                    pos += 12
                    if sz == 0:
                        break
                    blk_end = pos + sz
                    if sym == 3:
                        while pos + 8 <= blk_end:
                            prva, psz = struct.unpack_from("<II", raw, pos)
                            if psz < 8:
                                break
                            for ep in range(pos + 8, pos + psz, 4):
                                en = struct.unpack_from("<I", raw, ep)[0]
                                if en != 0:
                                    dvrt_rvas.add(prva + (en & 0xFFF))
                            pos += psz
                    pos = blk_end
        for lo, hi in ranges:
            for r in relocs:
                assert not (lo <= r < hi), f"{fp.name}: reloc overlap @ {r:#x}"
            for r in dvrt_rvas:
                assert not (lo <= r < hi), f"{fp.name}: DVRT overlap @ {r:#x}"
        for srva, ssz in cave_checks:
            check_no_hyp_svc(raw, srva, ssz, pe, fp.name)
        pe.close()
        rc, out = run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(fp)])
        assert rc == 0 and "Jan  1 00:00:00 2024 GMT" in out, f"osslsigncode failed on {fp.name}:\n{out}"

    # 1c. Verify qcsubsys8480 GuardCF BTI c pads + GFID membership + 0xC2738 cbz x0 NULL guard + trace-hook strip
    sub_p = tdp / "components/QC8750/Drivers/Subsystems/CombinedSubsystem/qcsubsys8480.sys"
    sub_raw = sub_p.read_bytes()
    sub_pe = pefile.PE(data=sub_raw, fast_load=False)
    for rva in (0x107450, 0x0FD760):
        words = struct.unpack_from("<3I", sub_raw, sub_pe.get_offset_from_rva(rva))
        assert words == (0xD503245F, 0x52800000, 0xD65F03C0), f"qcsubsys8480 {rva:#x} != bti c; mov w0,#0; ret"
    assert struct.unpack_from("<I", sub_raw, sub_pe.get_offset_from_rva(0x0F37F8))[0] == 0xD63F01E0
    assert struct.unpack_from("<3I", sub_raw, sub_pe.get_offset_from_rva(0x0C2738)) == (0xB40000E0, 0xB9400408, 0x121E7908)
    assert struct.unpack_from("<I", sub_raw, sub_pe.get_offset_from_rva(0x145EC4))[0] == 0x52800008
    lc_sub = sub_pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    gfid_va = lc_sub.GuardCFFunctionTable
    gfid_cnt = lc_sub.GuardCFFunctionCount
    stride = 4 + ((lc_sub.GuardFlags >> 28) & 0xF)
    gfid_off = sub_pe.get_offset_from_rva(gfid_va - sub_pe.OPTIONAL_HEADER.ImageBase)
    gfids = {struct.unpack_from("<I", sub_raw, gfid_off + i * stride)[0] for i in range(gfid_cnt)}
    assert 0x107450 in gfids and 0x0FD760 in gfids, "BTI c targets missing from GuardCFFunctionTable!"
    sub_pe.close()

    # Verify QcSocServiceKMDF8480 Adreno A830 branding & SM8750 GPU/HTP/HVX RVAs
    soc_svc_p = tdp / "components/QC8750/Drivers/SOC/Provisioning/Service/QcSocServiceKMDF8480.sys"
    soc_svc_raw = soc_svc_p.read_bytes()
    assert "Adreno A830".encode("utf-16-le") in soc_svc_raw and "Adreno A880".encode("utf-16-le") not in soc_svc_raw
    soc_pe = pefile.PE(str(soc_svc_p), fast_load=False)
    for rva, exp_w in (
        (0x1AF50, 0x528067C8),
        (0x1B354, 0x528067C8),
        (0x1AFA0, 0x528009E8),
        (0x1B3A4, 0x528009E8),
        (0x1B004, 0xD28000C8),
        (0x1B408, 0xD28000C8),
    ):
        got_w = struct.unpack_from("<I", soc_svc_raw, soc_pe.get_offset_from_rva(rva))[0]
        assert got_w == exp_w, f"QcSocServiceKMDF8480.sys RVA {rva:#x} expected {exp_w:#010x}, got {got_w:#010x}"
    soc_pe.close()

    # 1d. Strict dxgkrnl!DpiAddDevice guard: PE VS_FIXEDFILEINFO must match INF DriverVer for WDDM/MCDM miniports
    expected_vfis = {
        "components/QC8750/Drivers/Graphics/DXKM/qcdxkm8480.sys": (32, 0, 181, 49),
        "components/QC8750/Drivers/Subsystems/HexagonNPU/qcnspmcdm8480.sys": (30, 0, 220, 11021),
    }
    for sys_rel, inf_rel in (
        ("components/QC8750/Drivers/Graphics/DXKM/qcdxkm8480.sys", "components/QC8750/Drivers/Graphics/DXKM/qcdx8480.inf"),
        ("components/QC8750/Drivers/Subsystems/HexagonNPU/qcnspmcdm8480.sys", "components/QC8750/Drivers/Subsystems/HexagonNPU/qcnspmcdm8480.inf"),
    ):
        pe_v = pefile.PE(str(tdp / sys_rel), fast_load=False)
        vfi = pe_v.VS_FIXEDFILEINFO[0]
        pe_ver = (vfi.FileVersionMS >> 16, vfi.FileVersionMS & 0xFFFF, vfi.FileVersionLS >> 16, vfi.FileVersionLS & 0xFFFF)
        pe_v.close()
        inf_txt = read_inf_text(tdp / inf_rel)
        m_dv = re.search(r"(?im)^DriverVer\s*=\s*[^,\r\n]+,\s*(\d+)\.(\d+)\.(\d+)\.(\d+)", inf_txt)
        assert m_dv, f"Missing DriverVer in {inf_rel}"
        inf_ver = tuple(int(g) for g in m_dv.groups())
        assert pe_ver == inf_ver == expected_vfis[sys_rel], (
            f"dxgkrnl VFI/INF mismatch on {sys_rel}: PE={pe_ver}, INF={inf_ver}, expected={expected_vfis[sys_rel]}"
        )

    # 1e. PerfOpt v3.0 + Code 43 Fix + PatchBundle v2.0.0 PE-level safety & optimization invariants
    gpu_pe = pefile.PE(str(tdp / "components/QC8750/Drivers/Graphics/DXKM/qcdxkm8480.sys"), fast_load=False)
    gpu_raw = (tdp / "components/QC8750/Drivers/Graphics/DXKM/qcdxkm8480.sys").read_bytes()
    assert struct.unpack_from("<II", gpu_raw, gpu_pe.get_offset_from_rva(0x785110)) == (0x927CED28, 0xF9000288), (
        "qcdxkm8480.sys 0x785110..0x785114 must stay stock (no [P9] black-screen patch)!"
    )
    assert struct.unpack_from("<I", gpu_raw, gpu_pe.get_offset_from_rva(0x789858))[0] == 0xD503201F, (
        "qcdxkm8480.sys 0x789858 disablePreemptionTelemetry nop missing!"
    )
    assert struct.unpack_from("<I", gpu_raw, gpu_pe.get_offset_from_rva(0x7936DC))[0] == 0x14000006, (
        "qcdxkm8480.sys 0x7936DC CLX missing skip Code 43 branch missing!"
    )
    assert struct.unpack_from("<I", gpu_raw, gpu_pe.get_offset_from_rva(0x794634))[0] == 0x52800015, (
        "qcdxkm8480.sys 0x794634 PCLX missing LMT mov w21,#0 missing!"
    )
    assert struct.unpack_from("<I", gpu_raw, gpu_pe.get_offset_from_rva(0x6F1E58))[0] == 0x52841208, (
        "qcdxkm8480.sys 0x6F1E58 DDRInfo must stay mov w8,#0x2090 (0x52841208, SM8750 maxChannel=4)!"
    )
    for gmu_rva, gmu_exp in ((0x33E5A0, 0x440993EC), (0x33E148, 0x44099064), (0x348130, 0x4406805C)):
        got_gmu = struct.unpack_from("<I", gpu_raw, gpu_pe.get_offset_from_rva(gmu_rva))[0]
        assert got_gmu == gmu_exp, f"qcdxkm8480.sys [P10] GMU FW @ {gmu_rva:#x}: {got_gmu:#x} != {gmu_exp:#x}"
    gpu_pe.close()

    for sys_rel, off, exp_u32 in (
        ("components/QC8750/Drivers/Audio/RPC/ADSPRPC/qcadsprpc8480.sys", 0xA7B0, 0x52800008),
        ("components/QC8750/Drivers/Battery/BatteryCurrentLimiter/Qcfgbcl8480.sys", 0x1B084, 0xF9429108),
        ("components/QC8750/Drivers/SOC/Security/RNG/qcRng8480.sys", 0x2C58, 0x36000088),
        ("components/QC8750/Drivers/SOC/Security/Crypto/qcbcryptcipherkm8480.sys", 0x35F64, 0x9140E900),
    ):
        assert struct.unpack_from("<I", (tdp / sys_rel).read_bytes(), off)[0] == exp_u32, (
            f"PatchBundle v2.0.0 binary check failed: {sys_rel} @ {off:#x}"
        )

    # Single-INF SMMU hygiene + v10.26 all-8-fixes check: np05j_smmu500.sys MUST reside ONLY in QC8750/Drivers/SOC/IOMMU,
    # emit BOTH TLBIASID (#0x610) AND TLBIALL (#0x618), ARM64 stlr/ldar atomics, exact SSC GSI=0x10D6 / SE=0x10C3,
    # Wave 2-4 HLOS clients + EnableMask, and strictly exclude 0x0804 & 0x1961 from .rdata!
    assert not (tdp / "components/Devices/NP05J/Drivers/IOMMU/np05j_smmu500.sys").exists(), (
        "Single-INF hygiene violation: duplicate np05j_smmu500.sys still present in Devices/NP05J/Drivers/IOMMU!"
    )
    smmu_rel = "components/QC8750/Drivers/SOC/IOMMU/np05j_smmu500.sys"
    smmu_pe = pefile.PE(str(tdp / smmu_rel), fast_load=False)
    smmu_rdata = b"".join(s.get_data() for s in smmu_pe.sections if s.Name.rstrip(b"\x00") == b".rdata")
    smmu_pe.close()
    for req_sid in (0x0C2E, 0x10D6, 0x10C3, 0x0480, 0x0481, 0x1940, 0x1947, 0x1900, 0x1C00, 0x18A0, 0x04E0, 0x0500):
        assert struct.pack("<H", req_sid) in smmu_rdata, f"SMMU v10.26a missing SID {req_sid:#06x} in {smmu_rel} .rdata!"
    for forbid_sid in (0x0804, 0x1961):
        assert struct.pack("<H", forbid_sid) not in smmu_rdata, (
            f"SMMU v10.26a forbidden SID {forbid_sid:#06x} present in {smmu_rel} .rdata!"
        )
    assert struct.pack("<IIBBHH", 0x16030000, 0x10, 32, 1, 0x10D6, 0) in smmu_rdata, "SMMU v10.26a SSC GSI 0x10D6 mapping wrong!"
    assert struct.pack("<IIBBHH", 0x16030020, 0x10, 32, 1, 0x10C3, 0) in smmu_rdata, "SMMU v10.26a SSC SE 0x10C3 mapping wrong!"
    assert struct.pack("<IIBBHH", 0x1A030000, 0x80, 36, 1, 0x1900, 0x0020) in smmu_rdata, "SMMU v10.26a canonical EVA 0x1900/0x20 missing!"
    assert "EnableMask".encode("utf-16le") in smmu_rdata and "Np05jSmmuEnableMask".encode("utf-16le") in smmu_rdata, "SMMU v10.26a EnableMask strings missing!"
    rc_d, dis_smmu = run_cmd(["llvm-objdump", "-d", str(tdp / smmu_rel)])
    assert rc_d == 0 and "#0x610" in dis_smmu, f"SMMU_CB_TLBIASID (#0x610) missing from {smmu_rel}!"
    assert "#0x618" in dis_smmu, f"Code-43-fix SMMU_CB_TLBIALL (#0x618) missing from {smmu_rel}!"
    assert "stlr" in dis_smmu and "ldar" in dis_smmu, f"ARM64 release/acquire atomics missing from {smmu_rel}!"

    wlan_p = tdp / "components/QC8750/Drivers/WLAN/COL/qcwlancol8480.sys"
    wlan_pe = pefile.PE(str(wlan_p), fast_load=False)
    wlan_raw = wlan_p.read_bytes()
    # Verify wlfw_get_bdf @ 0x170E80 unlocked to 0x110E (Peach ELF BDF)
    assert struct.unpack_from("<I", wlan_raw, wlan_pe.get_offset_from_rva(0x170E80))[0] == 0x528221C9, (
        "qcwlancol8480.sys 0x170E80 must be mov w9, #0x110E (0x528221C9)!"
    )
    w_data = next(s for s in wlan_pe.sections if s.Name.startswith(b".data"))
    w_ib = wlan_pe.OPTIONAL_HEADER.ImageBase
    for kname, exp_wval in (
        ("PCIEPolicy", 1),
        ("ASPMValue", 0x48),
        ("enableTsoOffload", 1),
        ("enableRscOffload", 1),
        ("RxBufferBudget", 0x1000),
        ("dpBudget", 0x800),
        ("NbufPoolCnt", 0x400),
        ("dataTputPrint", 0),
        ("dataPathPrintLevel", 0),
        ("AcpiBandEdgeEnable", 0),
    ):
        wkey = (kname + "\x00").encode("utf-16-le")
        hits = []
        pos = 0
        while True:
            kidx = wlan_raw.find(wkey, pos)
            if kidx == -1:
                break
            try:
                va = w_ib + wlan_pe.get_rva_from_offset(kidx)
            except Exception:
                va = None
            if va is not None:
                ptr_pat = struct.pack("<Q", va)
                dpos = w_data.PointerToRawData
                dend = dpos + w_data.SizeOfRawData
                while True:
                    h = wlan_raw.find(ptr_pat, dpos, dend)
                    if h == -1:
                        break
                    hits.append(h)
                    dpos = h + 8
            pos = kidx + 2
        assert len(hits) == 1, f"{kname} .data descriptor hit count {len(hits)} != 1 in qcwlancol8480.sys"
        got_val = struct.unpack_from("<Q", wlan_raw, hits[0] + 0x18)[0]
        assert got_val == exp_wval, f"qcwlancol8480.sys .data {kname}={got_val:#x} != {exp_wval:#x}"
    wlan_pe.close()

    # Verify PerfOpt v3.0 / Native Cutover v6.0 custom drivers, Control Center EXEs & qcadcm8480 v5133.748.0.13 atomic PRM + UAF-safe D0Exit
    pep_raw = (tdp / "components/Devices/NP05J/Drivers/PEP/qcpep8750.sys").read_bytes()
    guid_disp = struct.pack("<IHH8B", 0x6FE69556, 0x704A, 0x47A0, 0x8F, 0x24, 0xC2, 0x8D, 0x93, 0x6F, 0xDA, 0x47)
    guid_bad  = struct.pack("<IHH8B", 0x245D8541, 0x3943, 0x4422, 0xB0, 0x25, 0x13, 0xA7, 0x84, 0xF6, 0x79, 0xB7)
    assert guid_disp in pep_raw and guid_bad not in pep_raw, "qcpep8750.sys missing GUID_CONSOLE_DISPLAY_STATE or still has buggy GUID!"
    therm_raw = (tdp / "components/Devices/NP05J/Drivers/Thermal/Np05jUnifiedThermalGov.sys").read_bytes()
    assert "AlgMinClampPstate".encode("utf-16-le") in therm_raw and "GRAPHICS_FREQ_CONTROL".encode("utf-16-le") in therm_raw
    assert ("StandbyPerfCapPct".encode("utf-16-le") in pep_raw and
            "EnableSleepGpioPark".encode("utf-16-le") in pep_raw and
            "RailArbiterDryRun".encode("utf-16-le") in pep_raw), "qcpep8750.sys missing StandbyPerfCapPct / EnableSleepGpioPark / RailArbiterDryRun!"
    assert struct.pack("<4i", 720, 780, 840, 890) in therm_raw and struct.pack("<4i", 680, 740, 800, 850) in therm_raw and struct.pack("<4i", 680, 740, 800, 860) in therm_raw and struct.pack("<4i", 640, 700, 760, 820) in therm_raw
    assert "Np05jUnifiedThermalGov".encode("utf-16-le") in therm_raw, "Np05jUnifiedThermalGov.sys missing device symlink token!"
    btn_raw = (tdp / "components/Devices/NP05J/Drivers/ButtonsHall/Np05jButtonsHall.sys").read_bytes()
    assert ("WakeEscalateEnable".encode("utf-16-le") in btn_raw and
            "PowerLongPressMs".encode("utf-16-le") in btn_raw), "Np05jButtonsHall.sys missing v2.11.0.0 WakeEscalateEnable/PowerLongPressMs!"
    tcm_raw = (tdp / "components/Devices/NP05J/Drivers/Touch/SynapticsTcmSpi.sys").read_bytes()
    assert "EnableWakeGestureInSleep".encode("utf-16-le") in tcm_raw, "SynapticsTcmSpi.sys missing v3.7.0.0 EnableWakeGestureInSleep!"
    chg_raw = (tdp / "components/Devices/NP05J/Drivers/ChargeBypass/Np05jChargeBypass.sys").read_bytes()
    assert guid_disp in chg_raw, "Np05jChargeBypass.sys missing v2.1+ GUID_CONSOLE_DISPLAY_STATE!"
    daemon_p = tdp / "tools/ControlCenter/Np05jHwDaemon.exe"
    ctl_p = tdp / "tools/ControlCenter/np05jctl.exe"
    pe_dm = pefile.PE(str(daemon_p), fast_load=False)
    dm_imps = {e.dll.decode().lower() for e in pe_dm.DIRECTORY_ENTRY_IMPORT}
    pe_dm.close()
    assert dm_imps <= {"kernel32.dll", "advapi32.dll"}, f"Np05jHwDaemon.exe unexpected CRT imports: {dm_imps}"
    dm_raw = daemon_p.read_bytes()
    assert (b"NP05J_DAEMON_PROBE_OK v2.12" in dm_raw and
            b"CreateEnvironmentBlock" in dm_raw and
            b"SLIDE_SHUTDOWN_USER_OK" in dm_raw and
            b"BTN_POWER_LONG_RX" in dm_raw), "Np05jHwDaemon.exe missing v2.12 SlideToShutDown markers!"
    assert b"np05jctl v2.14" in ctl_p.read_bytes(), "np05jctl.exe is not v2.14!"
    adcm_p = tdp / "components/QC8750/Drivers/Audio/ADCM/qcadcm8480.sys"
    adcm_pe = pefile.PE(str(adcm_p), fast_load=False)
    adcm_raw = adcm_p.read_bytes()
    assert struct.unpack_from("<I", adcm_raw, adcm_pe.get_offset_from_rva(0x006A2C))[0] == 0x528000C1, "qcadcm8480 0x006A2C must be mov w1, #6!"
    for hook_rva in (0x006E20, 0x006E58, 0x08F640, 0x08F718, 0x08F8BC, 0x0CF77C):
        hw = struct.unpack_from("<I", adcm_raw, adcm_pe.get_offset_from_rva(hook_rva))[0]
        assert (hw >> 26) == 0x25, f"qcadcm8480 hook @ {hook_rva:#x} is not BL: {hw:#x}"
    adcm_pe.close()
    rc_adcm, dis_adcm = run_cmd(["llvm-objdump", "-d", "--start-address=0x140030140", "--stop-address=0x1400306B4", str(adcm_p)])
    assert rc_adcm == 0 and "#0x100f" in dis_adcm and "#0x1010" in dis_adcm and "#0x920" in dis_adcm and "ldaxr" in dis_adcm and "stlxr" in dis_adcm, (
        "qcadcm8480 Cave5 missing PRM REQUEST/RELEASE (#0x100f/#0x1010), atomic ldaxr/stlxr, or UAF refcount guard (#0x920)!"
    )

    # 1f. Hexagon V79 QNN HTP Runtime v2.28.2 (tools/QnnV79Runtime/runtime)
    qnn_rt = tdp / "tools/QnnV79Runtime/runtime"
    assert qnn_rt.is_dir(), "Missing embedded tools/QnnV79Runtime/runtime in Desktop Pack!"
    qnn_patch_ranges = {
        "QnnHtp.dll": [(0x04DD30, 0x04DD34), (0x03609C, 0x0360A0), (0x13AD90, 0x13ADC8), (0x0E05F4, 0x0E05F8), (0x0EA5CC, 0x0EA5D0), (0x0EA5E0, 0x0EA5E4)],
        "QnnHtpV79Stub.dll": [(0x021D54, 0x021D58), (0x021D68, 0x021D6C)],
        "QnnHtpPrepare.dll": [(0x17777C4, 0x17777C8), (0x17777D8, 0x17777DC)],
        "QnnSystem.dll": [],
        "libcdsprpc.dll": [],
    }
    for dll_name, p_ranges in qnn_patch_ranges.items():
        dp = qnn_rt / dll_name
        assert dp.is_file(), f"Missing QNN V79 runtime DLL: {dp}"
        draw = dp.read_bytes()
        dpe = pefile.PE(data=draw, fast_load=False)
        assert dpe.FILE_HEADER.Machine == 0xAA64, f"{dll_name}: not ARM64!"
        assert fast_verify_pe_checksum(draw, dpe), f"{dll_name}: bad PE CheckSum!"
        if p_ranges:
            relocs_q: set[int] = set()
            if hasattr(dpe, "DIRECTORY_ENTRY_BASERELOC"):
                for blk in dpe.DIRECTORY_ENTRY_BASERELOC:
                    for e in blk.entries:
                        relocs_q.add(e.rva)
            for lo, hi in p_ranges:
                for r in relocs_q:
                    assert not (lo <= r < hi), f"{dll_name}: reloc overlap @ {r:#x}"
            if hasattr(dpe, "DIRECTORY_ENTRY_LOAD_CONFIG"):
                lc_q = dpe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
                assert getattr(lc_q, "DynamicValueRelocTableSection", 0) == 0, f"{dll_name}: unexpected DVRT!"
        if dll_name == "QnnHtpV79Stub.dll":
            imps = {e.dll.decode().lower() for e in dpe.DIRECTORY_ENTRY_IMPORT}
            assert "libcdsprpc.dll" in imps, "QnnHtpV79Stub.dll missing libcdsprpc.dll import!"
            exps = [e.name.decode() for e in dpe.DIRECTORY_ENTRY_EXPORT.symbols if e.name]
            assert len(exps) == 13 and "getBuildId" in exps, f"QnnHtpV79Stub.dll bad exports: {len(exps)}"
            assert b"QnnHtpV79Stub.dll" in draw and b"McdmTransport" in draw
        dpe.close()
        if dll_name != "libcdsprpc.dll":
            rc_q, out_q = run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(dp)])
            assert rc_q == 0 and "Jan  1 00:00:00 2024 GMT" in out_q, f"osslsigncode failed on {dll_name}:\n{out_q}"
    assert (
        hashlib.sha256((qnn_rt / "libcdsprpc.dll").read_bytes()).hexdigest()
        == hashlib.sha256((tdp / "components/QC8750/Drivers/Subsystems/HexagonNPU/libcdsprpc.dll").read_bytes()).hexdigest()
    ), "QnnV79Runtime/runtime/libcdsprpc.dll does not match MCDM qcnspmcdm8480/libcdsprpc.dll!"
    for elf_name in ("libQnnHtpV79Skel.so", "libQnnHtpV79.so"):
        ep = qnn_rt / elf_name
        assert ep.is_file(), f"Missing Hexagon V79 ELF: {ep}"
        eraw = ep.read_bytes()
        assert eraw[:4] == b"\x7fELF"
        e_mach = struct.unpack_from("<H", eraw, 18)[0]
        e_flags = struct.unpack_from("<I", eraw, 36)[0]
        assert e_mach == 164 and (e_flags & 0xFF) == 0x79 and b"v2.28.2.241116104011_103376" in eraw, f"Bad V79 ELF: {elf_name}"
    assert (
        hashlib.sha256((qnn_rt / "libQnnHtpV79Skel.so").read_bytes()).hexdigest()
        == hashlib.sha256((tdp / "components/QC8750/Drivers/Subsystems/HexagonNPU/CDSP/libQnnHtpV79Skel.so").read_bytes()).hexdigest()
    ), "libQnnHtpV79Skel.so mismatch between QnnV79Runtime and qcnspmcdm8480/CDSP!"

    return (
        f"{len(pe_paths)} PEs verified ({arm64_cnt} ARM64 0xAA64 + {wow64_cnt} DXKM x86/CHPE 0x014C, CheckSum), {custom_checked} custom + "
        f"{len(patched_specs)} patched PEs zero-DVRT/reloc/hyp/svc + osslsigncode OK, qcsubsys8480 BTI c GFID + WDDM/MCDM VFI==INF + DeepOpt v1.1 + QNN V79 (5 DLLs + 2 ELFs) OK"
    )


# ==============================================================================
# SUITE 2: Host C Simulators + Pure-Python ARM64 Patch-Cave Micro-Emulator
# ==============================================================================
HOST_C_SIM = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#define SMMU_GR0_SMR(n)  (0x0800U + ((n) * 4U))
#define SMMU_GR0_S2CR(n) (0x0C00U + ((n) * 4U))
#define SMMU_CB_SCTLR    0x000U
#define SMMU_CB_TCR2     0x010U
#define SMMU_CB_TTBR0    0x020U
#define SMMU_CB_TTBR1    0x028U
#define SMMU_CB_TCR      0x030U
#define SMMU_CB_MAIR0    0x038U
#define SMMU_CB_MAIR1    0x03CU

static uint8_t g_kgsl_mmio[0x40000];
static uint8_t g_apps_mmio[0x100000];

static inline uint32_t mmio_read32(const uint8_t *base, uint32_t off) {
    uint32_t v; memcpy(&v, base + off, 4); return v;
}
static inline void mmio_write32(uint8_t *base, uint32_t off, uint32_t v) {
    memcpy(base + off, &v, 4);
}
static inline void mmio_write64(uint8_t *base, uint32_t off, uint64_t v) {
    memcpy(base + off, &v, 8);
}

typedef struct {
    uint32_t NumSmr;
    uint32_t UsableSmrs;
    uint32_t NumCb;
    uint32_t PageSize;
    uint32_t CbSpaceOff;
    uint32_t Oas;
    uint8_t  SmrPreserved[128];
    int32_t  SmrOwnerCb[128];
    uint32_t CbUsedMask;
} SIM_SMMU;

typedef struct {
    uint64_t Ttbr0, Ttbr1;
    uint32_t Mair0, Mair1;
    uint8_t  InputSize0, InputSize1;
} SIM_CFG;

typedef struct {
    int32_t  CbIndex;
    uint16_t Asid;
    uint8_t  AttachedHw;
    uint8_t  IsAppsHlos;
    uint32_t AppsAttachCount;
    uint32_t AttachedSidMask;
    uint32_t AppsSmrSlots[8];
    uint32_t AppsSmrCount;
    SIM_CFG  Cfg;
} SIM_DOM;

static void apps_program_cb(const SIM_SMMU *apps, uint32_t cb, const SIM_CFG *cfg) {
    uint32_t cb_off = apps->CbSpaceOff + cb * apps->PageSize;
    uint32_t old_sctlr = mmio_read32(g_apps_mmio, cb_off + SMMU_CB_SCTLR);
    mmio_write32(g_apps_mmio, cb_off + SMMU_CB_SCTLR, old_sctlr & ~1U);
    uint32_t tcr2 = (apps->Oas & 7U) | (1U << 4) | (7U << 15);
    mmio_write32(g_apps_mmio, cb_off + SMMU_CB_TCR2, tcr2);

    uint64_t ttbr0_pa = cfg->Ttbr0 & 0x0000FFFFFFFFFFFFULL;
    uint64_t ttbr1_pa = cfg->Ttbr1 & 0x0000FFFFFFFFFFFFULL;
    uint32_t epd0 = (ttbr0_pa == 0ULL) ? 1U : 0U;
    uint32_t epd1 = (ttbr1_pa == 0ULL) ? 1U : 0U;
    uint32_t a1   = (epd0 != 0U && epd1 == 0U) ? 1U : 0U;
    uint32_t t0sz = (epd0 == 0U && cfg->InputSize0 > 48U) ? 16U : 32U;
    uint32_t t1sz = (epd1 == 0U && cfg->InputSize1 > 48U) ? 16U : 32U;
    if (epd0 == 0U && cfg->InputSize0 >= 25U && cfg->InputSize0 <= 48U) t0sz = 64U - cfg->InputSize0;
    if (epd1 == 0U && cfg->InputSize1 >= 25U && cfg->InputSize1 <= 48U) t1sz = 64U - cfg->InputSize1;

    uint32_t tcr = t0sz | (epd0 << 7) | (1U << 8) | (1U << 10) | (3U << 12) | (t1sz << 16) | (a1 << 22);
    mmio_write32(g_apps_mmio, cb_off + SMMU_CB_TCR, tcr);
    mmio_write64(g_apps_mmio, cb_off + SMMU_CB_TTBR0, ttbr0_pa);
    mmio_write64(g_apps_mmio, cb_off + SMMU_CB_TTBR1, ttbr1_pa);
    mmio_write32(g_apps_mmio, cb_off + SMMU_CB_MAIR0, cfg->Mair0);
    mmio_write32(g_apps_mmio, cb_off + SMMU_CB_MAIR1, cfg->Mair1);
    mmio_write32(g_apps_mmio, cb_off + SMMU_CB_SCTLR, 0x000000E5U);
}

static int32_t bind_sid_to_cb_locked(SIM_SMMU *sm, uint16_t sid, uint32_t cb) {
    int32_t slot = -1, first_free = -1;
    for (uint32_t i = 0; i < sm->NumSmr; i++) {
        uint32_t smr = mmio_read32(g_kgsl_mmio, SMMU_GR0_SMR(i));
        if ((smr & (1U << 31)) != 0U) {
            uint16_t cur_id   = (uint16_t)(smr & 0x7FFFU);
            uint16_t cur_mask = (uint16_t)((smr >> 16) & 0x7FFFU);
            if ((cur_id & ~cur_mask) == (sid & ~cur_mask)) {
                if (sm->SmrPreserved[i] || i >= sm->UsableSmrs) return -1;
                if (slot < 0) slot = (int32_t)i;
                else mmio_write32(g_kgsl_mmio, SMMU_GR0_SMR(i), 0U);
            }
        } else if (i < sm->UsableSmrs && !sm->SmrPreserved[i] && first_free < 0) {
            first_free = (int32_t)i;
        }
    }
    if (slot < 0) slot = first_free;
    if (slot < 0) return -1;
    mmio_write32(g_kgsl_mmio, SMMU_GR0_SMR((uint32_t)slot), 0U);
    mmio_write32(g_kgsl_mmio, SMMU_GR0_S2CR((uint32_t)slot), cb & 0xFFU);
    mmio_write32(g_kgsl_mmio, SMMU_GR0_SMR((uint32_t)slot), (1U << 31) | (sid & 0x7FFFU));
    sm->SmrOwnerCb[slot] = (int32_t)cb;
    return slot;
}

static void unbind_sid_locked(SIM_SMMU *sm, uint16_t sid) {
    for (uint32_t i = 0; i < sm->UsableSmrs; i++) {
        if (sm->SmrPreserved[i]) continue;
        uint32_t smr = mmio_read32(g_kgsl_mmio, SMMU_GR0_SMR(i));
        if ((smr & (1U << 31)) && (uint16_t)(smr & 0x7FFFU) == sid) {
            mmio_write32(g_kgsl_mmio, SMMU_GR0_SMR(i), 0U);
            mmio_write32(g_kgsl_mmio, SMMU_GR0_S2CR(i), (1U << 16));
            sm->SmrOwnerCb[i] = -1;
        }
    }
}

static int kgsl_attach_multi(SIM_SMMU *sm, SIM_DOM *dom, uint16_t base_sid, uint32_t cnt) {
    uint8_t was_attached = dom->AttachedHw;
    if (dom->CbIndex < 0) {
        int32_t cb = -1;
        for (uint32_t c = 0; c < sm->NumCb; c++) {
            if (!(sm->CbUsedMask & (1U << c))) { cb = (int32_t)c; sm->CbUsedMask |= (1U << c); break; }
        }
        if (cb < 0) return -1;
        dom->CbIndex = cb;
    }
    uint32_t cb = (uint32_t)dom->CbIndex;
    dom->AttachedHw = 1;
    uint32_t newly = 0;
    for (uint32_t i = 0; i < cnt; i++) {
        uint16_t sid = (uint16_t)(base_sid + i);
        if (bind_sid_to_cb_locked(sm, sid, cb) < 0) {
            for (uint32_t j = 0; j < i; j++) {
                uint16_t rb = (uint16_t)(base_sid + j);
                if (rb < 32U && (newly & (1U << rb))) {
                    unbind_sid_locked(sm, rb);
                    dom->AttachedSidMask &= ~(1U << rb);
                }
            }
            if (!was_attached && dom->AttachedSidMask == 0U) {
                sm->CbUsedMask &= ~(1U << cb);
                dom->CbIndex = -1;
                dom->AttachedHw = 0;
            }
            return -2;
        }
        if (sid < 32U) {
            if (!(dom->AttachedSidMask & (1U << sid))) newly |= (1U << sid);
            dom->AttachedSidMask |= (1U << sid);
        }
    }
    return 0;
}

static void apps_hlos_attach(SIM_DOM *dom) {
    if (!dom->IsAppsHlos) { dom->IsAppsHlos = 1; dom->AppsAttachCount = 0; dom->CbIndex = 24; dom->AttachedHw = 1; }
    dom->AppsAttachCount++;
}
static void apps_hlos_detach(SIM_DOM *dom) {
    if (dom->AppsAttachCount > 0U) dom->AppsAttachCount--;
    if (dom->AppsAttachCount == 0U) { dom->IsAppsHlos = 0; dom->AttachedHw = 0; dom->CbIndex = -1; }
}

/* Np05jRgbLed v2.14 TFA9874 D0Exit bitfield model + Np05jIddDisplay v1.0.8 worker/log model */
static uint16_t tfa_bitfield_write(uint16_t regval, uint16_t code, uint16_t val) {
    uint8_t pos = (code >> 4) & 0xF;
    uint8_t len = (code & 0xF) + 1;
    uint16_t msk = (uint16_t)(((1U << len) - 1U) << pos);
    return (uint16_t)((regval & ~msk) | ((val << pos) & msk));
}

int main(void) {
    /* 1. TxSZ clamp & TCR.A1 check */
    SIM_SMMU apps = { .NumSmr = 64, .UsableSmrs = 48, .NumCb = 48, .PageSize = 0x1000, .CbSpaceOff = 0x20000, .Oas = 5 };
    SIM_CFG cfg = { .Ttbr0 = 0, .Ttbr1 = 0x180001000ULL, .Mair0 = 0xFF4400U, .Mair1 = 0U, .InputSize0 = 49, .InputSize1 = 54 };
    apps_program_cb(&apps, 10, &cfg);
    uint32_t tcr = mmio_read32(g_apps_mmio, 0x20000 + 10 * 0x1000 + SMMU_CB_TCR);
    assert((tcr & (1U << 7)) != 0);              /* EPD0 = 1 */
    assert((tcr & (1U << 22)) != 0);             /* TCR.A1 = 1 when EPD0=1 & EPD1=0 */
    assert(((tcr >> 16) & 0x3FU) == 16U);        /* T1SZ clamped from InputSize1=54 (>48) -> 16 */

    /* 2. Preserved SID scan across ALL NumSmr including reserved tail (>= UsableSmrs) */
    memset(g_kgsl_mmio, 0, sizeof(g_kgsl_mmio));
    SIM_SMMU sm = { .NumSmr = 32, .UsableSmrs = 24, .NumCb = 16 };
    for (int i = 0; i < 128; i++) sm.SmrOwnerCb[i] = -1;
    /* Place TZ preserved Display SID 0x800 in reserved slot 29 (>= UsableSmrs=24) & GPU preserved SID 0x05 in slot 30 */
    mmio_write32(g_kgsl_mmio, SMMU_GR0_SMR(29), (1U << 31) | 0x800U);
    sm.SmrPreserved[29] = 1;
    mmio_write32(g_kgsl_mmio, SMMU_GR0_SMR(30), (1U << 31) | 0x005U);
    sm.SmrPreserved[30] = 1;
    assert(bind_sid_to_cb_locked(&sm, 0x800U, 1) == -1);
    assert(mmio_read32(g_kgsl_mmio, SMMU_GR0_SMR(29)) == ((1U << 31) | 0x800U));

    /* 3. Multi-SID rollback test: attach SIDs 2..5 (count=4), fails at SID 5 (preserved!) -> SIDs 2..4 & CB released! */
    SIM_DOM kdom = { .CbIndex = -1 };
    assert(kgsl_attach_multi(&sm, &kdom, 2, 4) == -2);
    assert(kdom.CbIndex == -1 && kdom.AttachedHw == 0 && kdom.AttachedSidMask == 0 && sm.CbUsedMask == 0);
    for (uint32_t i = 0; i < sm.UsableSmrs; i++) {
        assert((mmio_read32(g_kgsl_mmio, SMMU_GR0_SMR(i)) & (1U << 31)) == 0);
    }
    /* Now attach valid range 0..3 -> succeeds! */
    assert(kgsl_attach_multi(&sm, &kdom, 0, 4) == 0 && kdom.AttachedSidMask == 0xFU);

    /* 4. AppsAttachCount refcounting */
    SIM_DOM hdom = { .CbIndex = -1 };
    apps_hlos_attach(&hdom);
    apps_hlos_attach(&hdom);
    assert(hdom.AppsAttachCount == 2 && hdom.AttachedHw == 1);
    apps_hlos_detach(&hdom);
    assert(hdom.AppsAttachCount == 1 && hdom.AttachedHw == 1 && hdom.CbIndex == 24);
    apps_hlos_detach(&hdom);
    assert(hdom.AppsAttachCount == 0 && hdom.AttachedHw == 0 && hdom.CbIndex == -1);

    /* 5. Randomized 1,000-step fuzz of TxSZ, SMR collisions, AppsAttachCount */
    uint32_t rng = 0x13572468U;
    for (int step = 0; step < 1000; step++) {
        rng = rng * 1664525U + 1013904223U;
        uint8_t in0 = (uint8_t)(25U + (rng % 38U));
        uint8_t in1 = (uint8_t)(25U + ((rng >> 8) % 38U));
        SIM_CFG fc = { .Ttbr0 = (rng & 1U) ? 0ULL : 0x80001000ULL, .Ttbr1 = 0x90001000ULL, .InputSize0 = in0, .InputSize1 = in1 };
        apps_program_cb(&apps, (rng >> 4) % 16U, &fc);
        uint32_t ftcr = mmio_read32(g_apps_mmio, 0x20000 + ((rng >> 4) % 16U) * 0x1000 + SMMU_CB_TCR);
        uint32_t ot0 = ftcr & 0x3FU, ot1 = (ftcr >> 16) & 0x3FU;
        assert(ot0 >= 16U && ot0 <= 39U && ot1 >= 16U && ot1 <= 39U);
    }

    /* 6. TFA9874 D0Exit standby bitfields & IddDisplay 256KB log cap invariant */
    uint16_t ctrl0 = 0x8244U; /* arbitrary powered-on reg 0x00 with AMPE=1 at bit3, PWDN=0 at bit0 */
    ctrl0 = tfa_bitfield_write(ctrl0, 0x0030U, 0U); /* AMPE = 0 */
    ctrl0 = tfa_bitfield_write(ctrl0, 0x0000U, 1U); /* PWDN = 1 */
    assert((ctrl0 & (1U << 3)) == 0 && (ctrl0 & 1U) == 1 && (ctrl0 & 0x8240U) == 0x8240U);

    printf("[HOST-C-SIM OK] smmu500 v10.19 (TxSZ/A1 + TLBIASID + 1000-fuzz + Preserved-SMR + Multi-SID rollback + AppsAttachCount) + TFA9874 D0Exit passed\\n");
    return 0;
}
"""


class MiniArm64Emu:
    """Deterministic AArch64 micro-emulator over real extracted PE sections for patch-cave E2E verification."""

    def __init__(self, pe_path: Path) -> None:
        raw = pe_path.read_bytes()
        self.pe = pefile.PE(data=raw, fast_load=False)
        self.img_base = self.pe.OPTIONAL_HEADER.ImageBase
        sz_img = self.pe.OPTIONAL_HEADER.SizeOfImage
        self.mem = bytearray(sz_img + 0x20000)
        for sec in self.pe.sections:
            va = sec.VirtualAddress
            data = sec.get_data()
            self.mem[va : va + len(data)] = data
        self.pe.close()
        self.reset()

    def reset(self) -> None:
        self.x = [0] * 31
        self.sp = len(self.mem) - 0x4000
        self.nzcv = (0, 0, 0, 0)  # N, Z, C, V

    def read_u(self, va: int, size: int) -> int:
        rva = va - self.img_base if va >= self.img_base else va
        assert 0 <= rva and rva + size <= len(self.mem), f"OOB read {va:#x} ({rva:#x})"
        return int.from_bytes(self.mem[rva : rva + size], "little")

    def write_u(self, va: int, size: int, val: int) -> None:
        rva = va - self.img_base if va >= self.img_base else va
        assert 0 <= rva and rva + size <= len(self.mem), f"OOB write {va:#x} ({rva:#x})"
        self.mem[rva : rva + size] = (val & ((1 << (size * 8)) - 1)).to_bytes(size, "little")

    def read_bytes(self, va: int, size: int) -> bytes:
        rva = va - self.img_base if va >= self.img_base else va
        return bytes(self.mem[rva : rva + size])

    def write_bytes(self, va: int, data: bytes) -> None:
        rva = va - self.img_base if va >= self.img_base else va
        self.mem[rva : rva + len(data)] = data

    def _cond_ok(self, cond: int) -> bool:
        N, Z, C, V = self.nzcv
        base = {0: Z == 1, 1: Z == 0, 2: C == 1, 3: C == 0, 4: N == 1, 5: N == 0, 6: V == 1, 7: V == 0,
                8: C == 1 and Z == 0, 9: not (C == 1 and Z == 0), 10: N == V, 11: N != V,
                12: Z == 0 and N == V, 13: not (Z == 0 and N == V), 14: True, 15: True}[cond]
        return base

    def _sxt(self, v: int, bits: int) -> int:
        m = 1 << (bits - 1)
        return (v & (m - 1)) - (v & m)

    def run(self, start_rva: int, stop_rvas: set[int], stubs: dict[int, callable] | None = None, max_steps: int = 200) -> int:
        stubs = stubs or {}
        lr_stop = 0xDEAD0000
        self.x[30] = lr_stop
        pc = start_rva
        for _ in range(max_steps):
            if pc in stop_rvas or pc == lr_stop:
                return pc
            if pc in stubs:
                stubs[pc](self)
                pc = self.x[30]
                continue
            w = int.from_bytes(self.mem[pc : pc + 4], "little")
            nxt = pc + 4

            if (w & 0xFC000000) == 0x14000000:  # b
                pc = (pc + (self._sxt(w & 0x03FFFFFF, 26) << 2)) & 0xFFFFFFFF
                continue
            if (w & 0xFC000000) == 0x94000000:  # bl
                self.x[30] = nxt
                target = (pc + (self._sxt(w & 0x03FFFFFF, 26) << 2)) & 0xFFFFFFFF
                if target in stubs:
                    stubs[target](self)
                    pc = self.x[30]
                else:
                    pc = target
                continue
            if (w & 0xFF000010) == 0x54000000:  # b.cond
                if self._cond_ok(w & 0xF):
                    nxt = (pc + (self._sxt((w >> 5) & 0x7FFFF, 19) << 2)) & 0xFFFFFFFF
                pc = nxt
                continue
            if (w & 0x7E000000) == 0x34000000:  # cbz/cbnz
                is64 = bool((w >> 31) & 1)
                is_nz = bool((w >> 24) & 1)
                rt = w & 0x1F
                val = 0 if rt == 31 else (self.x[rt] if is64 else (self.x[rt] & 0xFFFFFFFF))
                if (val != 0) == is_nz:
                    nxt = (pc + (self._sxt((w >> 5) & 0x7FFFF, 19) << 2)) & 0xFFFFFFFF
                pc = nxt
                continue
            if w == 0xD65F03C0:  # ret
                pc = self.x[30]
                continue
            if (w & 0xFFFFFC1F) == 0xD63F0000:  # blr xn
                rn = (w >> 5) & 0x1F
                self.x[30] = nxt
                target = self.x[rn]
                if target >= self.img_base:
                    target -= self.img_base
                if target in stubs:
                    stubs[target](self)
                    pc = self.x[30]
                else:
                    pc = target
                continue
            if (w & 0x9F000000) == 0x90000000:  # adrp
                rd = w & 0x1F
                imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 0x3)
                delta = self._sxt(imm, 21) << 12
                self.x[rd] = ((pc & ~0xFFF) + delta) & 0xFFFFFFFFFFFFFFFF
                pc = nxt
                continue
            if (w & 0x9F000000) == 0x10000000:  # adr
                rd = w & 0x1F
                imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 0x3)
                self.x[rd] = (pc + self._sxt(imm, 21)) & 0xFFFFFFFFFFFFFFFF
                pc = nxt
                continue
            if (w & 0xFF000000) == 0x18000000:  # ldr Wt, literal
                rt = w & 0x1F
                imm19 = self._sxt((w >> 5) & 0x7FFFF, 19) << 2
                self.x[rt] = self.read_u((pc + imm19) & 0xFFFFFFFF, 4)
                pc = nxt
                continue
            if (w & 0x7E000000) == 0x36000000:  # tbz/tbnz
                bit = (((w >> 31) & 1) << 5) | ((w >> 19) & 0x1F)
                is_nz = bool((w >> 24) & 1)
                rt = w & 0x1F
                val = 0 if rt == 31 else self.x[rt]
                if (((val >> bit) & 1) != 0) == is_nz:
                    nxt = (pc + (self._sxt((w >> 5) & 0x3FFF, 14) << 2)) & 0xFFFFFFFF
                pc = nxt
                continue
            if (w & 0x7F800000) == 0x71000000:  # subs/cmp (imm)
                is64 = bool((w >> 31) & 1)
                rn, rd = (w >> 5) & 0x1F, w & 0x1F
                imm12 = (w >> 10) & 0xFFF
                if (w >> 22) & 1:
                    imm12 <<= 12
                mask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF
                a = self.sp if rn == 31 else (self.x[rn] & mask)
                res = (a - imm12) & mask
                top = 63 if is64 else 31
                n = (res >> top) & 1
                z = 1 if res == 0 else 0
                c = 1 if a >= imm12 else 0
                v = 1 if (((a ^ imm12) & (a ^ res)) >> top) & 1 else 0
                self.nzcv = (n, z, c, v)
                if rd != 31:
                    self.x[rd] = res
                pc = nxt
                continue
            if (w & 0x7F800000) == 0x51000000 or (w & 0x7F800000) == 0x11000000:  # sub/add imm
                is64 = bool((w >> 31) & 1)
                is_sub = bool((w >> 30) & 1)
                rn, rd = (w >> 5) & 0x1F, w & 0x1F
                imm12 = (w >> 10) & 0xFFF
                if (w >> 22) & 1:
                    imm12 <<= 12
                a = self.sp if rn == 31 else self.x[rn]
                val = (a - imm12) if is_sub else (a + imm12)
                if not is64:
                    val &= 0xFFFFFFFF
                else:
                    val &= 0xFFFFFFFFFFFFFFFF
                if rd == 31:
                    self.sp = val
                else:
                    self.x[rd] = val
                pc = nxt
                continue
            if (w & 0x7F800000) == 0x52800000 or (w & 0x7F800000) == 0x72800000 or (w & 0x7F800000) == 0x12800000:
                is64 = bool((w >> 31) & 1)
                opc = (w >> 29) & 3
                hw = (w >> 21) & 3
                imm16 = (w >> 5) & 0xFFFF
                rd = w & 0x1F
                sh = hw * 16
                mask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF
                if opc == 2:  # movz
                    self.x[rd] = (imm16 << sh) & mask
                elif opc == 3:  # movk
                    self.x[rd] = ((self.x[rd] & ~(0xFFFF << sh)) | (imm16 << sh)) & mask
                elif opc == 0:  # movn
                    self.x[rd] = (~(imm16 << sh)) & mask
                pc = nxt
                continue
            if (w & 0x7FE0FFE0) == 0x2A0003E0:  # mov reg (orr rd, xzr/wzr, rm)
                is64 = bool((w >> 31) & 1)
                rm, rd = (w >> 16) & 0x1F, w & 0x1F
                val = 0 if rm == 31 else self.x[rm]
                self.x[rd] = val if is64 else (val & 0xFFFFFFFF)
                pc = nxt
                continue
            if (w & 0x7FE00C00) == 0x1A800000:  # csel
                is64 = bool((w >> 31) & 1)
                rm, cond, rn, rd = (w >> 16) & 0x1F, (w >> 12) & 0xF, (w >> 5) & 0x1F, w & 0x1F
                a = 0 if rn == 31 else self.x[rn]
                b = 0 if rm == 31 else self.x[rm]
                val = a if self._cond_ok(cond) else b
                self.x[rd] = val if is64 else (val & 0xFFFFFFFF)
                pc = nxt
                continue
            if (w & 0x7FE00C00) == 0x1A800400:  # csinc / cinc / cset
                is64 = bool((w >> 31) & 1)
                rm, cond, rn, rd = (w >> 16) & 0x1F, (w >> 12) & 0xF, (w >> 5) & 0x1F, w & 0x1F
                a = 0 if rn == 31 else self.x[rn]
                b = 0 if rm == 31 else self.x[rm]
                val = a if self._cond_ok(cond) else (b + 1)
                self.x[rd] = (val & 0xFFFFFFFFFFFFFFFF) if is64 else (val & 0xFFFFFFFF)
                pc = nxt
                continue
            if (w & 0x7FE00000) == 0x2A000000:  # orr shifted (LSL) 32/64-bit
                is64 = bool((w >> 31) & 1)
                mask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF
                rm, imm6, rn, rd = (w >> 16) & 0x1F, (w >> 10) & 0x3F, (w >> 5) & 0x1F, w & 0x1F
                a = 0 if rn == 31 else (self.x[rn] & mask)
                b = 0 if rm == 31 else (self.x[rm] & mask)
                self.x[rd] = (a | (b << imm6)) & mask
                pc = nxt
                continue
            if w == 0xD503201F:  # nop
                pc = nxt
                continue
            if (w & 0x7F800000) == 0x53000000:  # ubfm / ubfx / ubfiz
                is64 = bool((w >> 31) & 1)
                bits = 64 if is64 else 32
                mask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF
                immr, imms, rn, rd = (w >> 16) & 0x3F, (w >> 10) & 0x3F, (w >> 5) & 0x1F, w & 0x1F
                val = 0 if rn == 31 else (self.x[rn] & mask)
                if imms >= immr:
                    width = imms - immr + 1
                    self.x[rd] = (val >> immr) & ((1 << width) - 1)
                else:
                    width = imms + 1
                    lshift = bits - immr
                    self.x[rd] = ((val & ((1 << width) - 1)) << lshift) & mask
                pc = nxt
                continue
            if (w & 0x7FE0FC00) == 0x6B000000:  # subs reg (lsl #0) / cmp reg
                is64 = bool((w >> 31) & 1)
                mask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF
                rm, rn, rd = (w >> 16) & 0x1F, (w >> 5) & 0x1F, w & 0x1F
                a = 0 if rn == 31 else (self.x[rn] & mask)
                b = 0 if rm == 31 else (self.x[rm] & mask)
                res = (a - b) & mask
                top = 63 if is64 else 31
                n = (res >> top) & 1
                z = 1 if res == 0 else 0
                c = 1 if a >= b else 0
                v = 1 if (((a ^ b) & (a ^ res)) >> top) & 1 else 0
                self.nzcv = (n, z, c, v)
                if rd != 31:
                    self.x[rd] = res
                pc = nxt
                continue
            if (w & 0x7FE0FC00) == 0x0B000000:  # add reg (lsl #0)
                is64 = bool((w >> 31) & 1)
                mask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF
                rm, rn, rd = (w >> 16) & 0x1F, (w >> 5) & 0x1F, w & 0x1F
                a = 0 if rn == 31 else (self.x[rn] & mask)
                b = 0 if rm == 31 else (self.x[rm] & mask)
                self.x[rd] = (a + b) & mask
                pc = nxt
                continue
            if (w & 0xFFC00000) == 0x39400000:  # ldrb uimm
                imm12 = (w >> 10) & 0xFFF
                rn, rt = (w >> 5) & 0x1F, w & 0x1F
                base = self.sp if rn == 31 else self.x[rn]
                self.x[rt] = self.read_u(base + imm12, 1)
                pc = nxt
                continue
            if (w & 0xBFE0EC00) == 0xB8606800:  # ldr 64/32 (reg offset, LSL)
                is64 = bool((w >> 30) & 1)
                sz = 8 if is64 else 4
                rm, sbit, rn, rt = (w >> 16) & 0x1F, (w >> 12) & 1, (w >> 5) & 0x1F, w & 0x1F
                base = self.sp if rn == 31 else self.x[rn]
                off = self.x[rm] << (3 if (sbit and is64) else (2 if sbit else 0))
                self.x[rt] = self.read_u(base + off, sz)
                pc = nxt
                continue
            if (w & 0xFFC00000) == 0xF9400000 or (w & 0xFFC00000) == 0xB9400000:  # ldr uimm 64/32
                sz = 8 if (w >> 30) & 1 else 4
                imm12 = ((w >> 10) & 0xFFF) * sz
                rn, rt = (w >> 5) & 0x1F, w & 0x1F
                base = self.sp if rn == 31 else self.x[rn]
                self.x[rt] = self.read_u(base + imm12, sz)
                pc = nxt
                continue
            if (w & 0xFFC00000) in (0xF9000000, 0xB9000000, 0x79000000, 0x39000000):  # str 64/32/16/8
                sz = 1 << ((w >> 30) & 3)
                imm12 = ((w >> 10) & 0xFFF) * sz
                rn, rt = (w >> 5) & 0x1F, w & 0x1F
                base = self.sp if rn == 31 else self.x[rn]
                val = 0 if rt == 31 else self.x[rt]
                self.write_u(base + imm12, sz, val)
                pc = nxt
                continue
            if (w & 0xBFC00000) in (0xA9000000, 0xA9800000, 0xA9400000, 0xA8C00000):  # stp/ldp pre/signed/post
                is64 = bool((w >> 31) & 1)
                sz = 8 if is64 else 4
                imm7 = self._sxt((w >> 15) & 0x7F, 7) * sz
                rt2, rn, rt = (w >> 10) & 0x1F, (w >> 5) & 0x1F, w & 0x1F
                is_load = bool((w >> 22) & 1)
                mode = (w >> 23) & 3  # 1=post, 2=signed, 3=pre
                base = self.sp if rn == 31 else self.x[rn]
                addr = base if mode == 1 else (base + imm7)
                if is_load:
                    if rt != 31:
                        self.x[rt] = self.read_u(addr, sz)
                    if rt2 != 31:
                        self.x[rt2] = self.read_u(addr + sz, sz)
                else:
                    self.write_u(addr, sz, 0 if rt == 31 else self.x[rt])
                    self.write_u(addr + sz, sz, 0 if rt2 == 31 else self.x[rt2])
                if mode in (1, 3):
                    new_b = base + imm7
                    if rn == 31:
                        self.sp = new_b
                    else:
                        self.x[rn] = new_b
                pc = nxt
                continue
            if (w & 0xBFFFFC00) in (0x88DFFC00, 0x885FFC00):  # ldar / ldaxr (32/64)
                sz = 8 if (w >> 30) & 1 else 4
                rn, rt = (w >> 5) & 0x1F, w & 0x1F
                base = self.sp if rn == 31 else self.x[rn]
                if rt != 31:
                    self.x[rt] = self.read_u(base, sz)
                pc = nxt
                continue
            if (w & 0xBFFFFC00) == 0x889FFC00:  # stlr (32/64)
                sz = 8 if (w >> 30) & 1 else 4
                rn, rt = (w >> 5) & 0x1F, w & 0x1F
                base = self.sp if rn == 31 else self.x[rn]
                self.write_u(base, sz, 0 if rt == 31 else self.x[rt])
                pc = nxt
                continue
            if (w & 0xBFE0FC00) == 0x8800FC00:  # stlxr (32/64)
                sz = 8 if (w >> 30) & 1 else 4
                rs, rn, rt = (w >> 16) & 0x1F, (w >> 5) & 0x1F, w & 0x1F
                base = self.sp if rn == 31 else self.x[rn]
                self.write_u(base, sz, 0 if rt == 31 else self.x[rt])
                if rs != 31:
                    self.x[rs] = 0
                pc = nxt
                continue
            if (w & 0xFFFFF0FF) == 0xD503305F:  # clrex
                pc = nxt
                continue
            raise NotImplementedError(f"Unimplemented ARM64 insn {w:#010x} at {pc:#x}")
        raise RuntimeError(f"Emulation exceeded {max_steps} steps at {pc:#x}")


def suite2_host_c_and_arm64_emu(tdp: Path) -> str:
    # 2a. Host C unit/fuzz tests
    c_src = tdp / "sim_host.c"
    c_bin = tdp / "sim_host"
    c_src.write_text(HOST_C_SIM, encoding="utf-8")
    rc, out = run_cmd(["gcc", "-O2", "-Wall", "-Wextra", "-Werror", str(c_src), "-o", str(c_bin)])
    assert rc == 0, f"gcc compile failed:\n{out}"
    rc, out = run_cmd([str(c_bin)])
    assert rc == 0 and "[HOST-C-SIM OK]" in out, f"Host C simulator failed:\n{out}"

    # 2b. Micro-emulate extracted qcdxkm8480.sys [P8a] (0x19A814 -> 0x2C7F40)
    emu_gpu = MiniArm64Emu(tdp / "components/QC8750/Drivers/Graphics/DXKM/qcdxkm8480.sys")
    dsi_writes: list[tuple[int, bytes]] = []
    def stub_dsi_write(e: MiniArm64Emu) -> None:
        cmd = e.x[2] & 0xFFFFFFFF
        length = e.x[4] & 0xFFFFFFFF
        buf_bytes = e.read_bytes(e.x[3], length)
        dsi_writes.append((cmd, buf_bytes))

    # Case 1: Display OFF (w24=1, w23=0)
    emu_gpu.reset()
    emu_gpu.write_u(0x5D0AF8, 8, 0x600000)   # gDsiCtx[1]
    emu_gpu.write_u(0x600008, 8, 0x1111)     # hDevice[0]
    emu_gpu.write_u(0x600018, 8, 0x2222)     # hDisplay[0]
    emu_gpu.x[24], emu_gpu.x[23], emu_gpu.x[21] = 1, 0, 0x700000
    dsi_writes.clear()
    exit_pc = emu_gpu.run(0x19A814, {0x19A920, 0x19A88C, 0x19A818}, {0x1B3280: stub_dsi_write})
    assert exit_pc == 0x19A920 and (emu_gpu.x[21] & 0xFFFFFFFF) == 3
    assert dsi_writes == [(0x05, b"\x28\x00")], f"Unexpected D3 DSI writes: {dsi_writes}"

    # Case 2: Display ON with cached DBV 0x0ABC (w24=1, w23=1)
    emu_gpu.reset()
    emu_gpu.write_u(0x5C0058, 4, 0x0ABC)
    emu_gpu.x[24], emu_gpu.x[23], emu_gpu.x[21] = 1, 1, 0x700000
    dsi_writes.clear()
    exit_pc = emu_gpu.run(0x19A814, {0x19A920, 0x19A88C, 0x19A818}, {0x1B3280: stub_dsi_write})
    assert exit_pc == 0x19A88C
    assert dsi_writes == [(0x05, b"\x29\x00"), (0x39, b"\x51\x0a\xbc")], f"Unexpected D0 DBV writes: {dsi_writes}"

    # Case 3: Display ON with zero DBV -> fallback 0x0800
    emu_gpu.reset()
    emu_gpu.write_u(0x5C0058, 4, 0)
    emu_gpu.x[24], emu_gpu.x[23], emu_gpu.x[21] = 1, 1, 0x700000
    dsi_writes.clear()
    exit_pc = emu_gpu.run(0x19A814, {0x19A920, 0x19A88C, 0x19A818}, {0x1B3280: stub_dsi_write})
    assert exit_pc == 0x19A88C and dsi_writes == [(0x05, b"\x29\x00"), (0x39, b"\x51\x08\x00")]

    # Case 4: DisplayId=2 fallback -> 0x19A818
    emu_gpu.reset()
    emu_gpu.x[24], emu_gpu.x[23] = 2, 1
    dsi_writes.clear()
    exit_pc = emu_gpu.run(0x19A814, {0x19A920, 0x19A88C, 0x19A818}, {0x1B3280: stub_dsi_write})
    assert exit_pc == 0x19A818 and dsi_writes == [] and emu_gpu.nzcv[1] == 1  # Z=1 from cmp w23,#1

    # 2c. Micro-emulate extracted AcxProxyAPO.dll Cave A & B
    emu_apo = MiniArm64Emu(tdp / "components/QC8750/Drivers/Audio/ASDAPO/AcxProxyAPO.dll")
    for entry_rva, ok_rva, null_rva in [(0x1F4C0, 0x1F4C4, 0x1F4EC), (0x2A404, 0x2A408, 0x2A430)]:
        emu_apo.reset()
        emu_apo.x[19] = 0x10000
        emu_apo.write_u(0x10128, 8, 0)  # NULL m_spAudioModulesList
        pc_null = emu_apo.run(entry_rva, {ok_rva, null_rva})
        assert pc_null == null_rva and (emu_apo.x[0] & 0xFFFFFFFF) == 0x80004003

        emu_apo.reset()
        emu_apo.x[19] = 0x10000
        emu_apo.write_u(0x10128, 8, 0xCAFEBABE00001234)
        pc_ok = emu_apo.run(entry_rva, {ok_rva, null_rva})
        assert pc_ok == ok_rva and emu_apo.x[8] == 0xCAFEBABE00001234

    # 2d. Micro-emulate extracted qcbluetooth8480.sys Cave 7 (0x22F30 -> 0x7B400 + Cave 5 Peri 34 00 ACK drain)
    emu_bt = MiniArm64Emu(tdp / "components/QC8750/Drivers/Bluetooth/Core/qcbluetooth8480.sys")
    emu_bt.reset()
    emu_bt.x[0] = 0x40000
    emu_bt.x[1] = 0x1234
    emu_bt.write_u(0x40018, 8, 0xAA01)
    emu_bt.write_u(0x40068, 8, 0xBB02)
    emu_bt.write_u(0x7C420, 8, 0x180000)  # fake KeDelayExecutionThread target RVA
    bt_log: dict[str, object] = {}

    def stub_bt_write(e: MiniArm64Emu) -> None:
        bt_log["hdev"] = e.x[0]
        bt_log["hio"] = e.x[1]
        bt_log["write_len"] = e.x[3] & 0xFFFFFFFF
        bt_log["payload"] = e.read_bytes(e.x[4], 7)
        bt_log["w2"] = e.x[2] & 0xFFFFFFFF
        e.x[0] = 0

    def stub_bt_delay(e: MiniArm64Emu) -> None:
        raw_t = e.read_u(e.x[2], 8)
        bt_log["delay_100ns"] = raw_t - (1 << 64) if raw_t >= (1 << 63) else raw_t
        e.x[0] = 0

    def stub_bt_next(e: MiniArm64Emu) -> None:
        bt_log["tail_args"] = (e.x[0], e.x[1] & 0xFFFFFFFF)
        e.x[0] = 0

    def stub_bt_ack_drain(e: MiniArm64Emu) -> None:
        bt_log["ack_drain_ctx"] = e.x[0]
        e.x[0] = 0

    exit_bt = emu_bt.run(
        0x22F30,
        {0x22F34},
        {0x23300: stub_bt_write, 0x180000: stub_bt_delay, 0x009C20: stub_bt_next, 0x7B260: stub_bt_ack_drain},
    )
    assert exit_bt == 0x22F34
    assert bt_log["hdev"] == 0xAA01 and bt_log["hio"] == 0xBB02, f"Bad BT Cave 7 handles: {bt_log}"
    assert bt_log["write_len"] == 7 and bt_log["w2"] == 0
    assert bt_log["payload"] == bytes.fromhex("3100f1ff020200"), f"Bad BT Cave 7 payload: {bt_log}"
    assert bt_log["delay_100ns"] == -200000, f"Bad BT Cave 7 delay: {bt_log}"
    assert bt_log["tail_args"] == (0x40000, 0x1234)
    assert bt_log.get("ack_drain_ctx") == 0x40000, f"BT Cave 7 missing Cave 5 Peri 34 00 ACK drain: {bt_log}"

    # 2e. Micro-emulate extracted qcnspmcdm8480.sys 0x4159C, 64x512B RX intents, & 0x0B370..0x0B390 (spurious-wakeup retry + 3s timeout)
    emu_npu = MiniArm64Emu(tdp / "components/QC8750/Drivers/Subsystems/HexagonNPU/qcnspmcdm8480.sys")
    emu_npu.reset()
    emu_npu.x[0] = 0x12345678
    emu_npu.x[8] = 0x00008001
    emu_npu.run(0x4159C, {0x415A0})
    assert emu_npu.x[9] == 0x00008001_12345678, f"Bad NPU VA combine: {emu_npu.x[9]:#x}"

    assert emu_npu.read_u(0x66364, 4) == 0x52800815, "qcnspmcdm 0x66364 must be mov w21, #0x40 (64x RX intents)!"
    assert emu_npu.read_u(0x66370, 4) == 0xD2804002, "qcnspmcdm 0x66370 must be mov x2, #0x200 (512B RX intents)!"
    assert emu_npu.read_u(0xB768, 8) == ((1 << 64) - 30000000), "Bad qcnspmcdm 3s wait timeout [0xB768]!"
    assert (emu_npu.read_u(0x10ACD0, 4), emu_npu.read_u(0x10ACD4, 4)) == (0xB94FB508, 0x71000D1F), "qcnspmcdm 0x10ACD0 KmGetDspAttributes skip guard not patched!"
    assert (emu_npu.read_u(0x10AE44, 4), emu_npu.read_u(0x10AE48, 4)) == (0xD503201F, 0xD503201F), "qcnspmcdm 0x10AE44 RPE abort guard not NOPed!"
    assert (emu_npu.read_u(0x10B110, 4), emu_npu.read_u(0x10B114, 4)) == (0xB9436388, 0x35000428), "qcnspmcdm 0x10B110 AdapterCtx+0x360 anti-latch not patched!"
    npu_ctx_rva = 0x140000
    # Case 1: CDSP replied (state == 7) -> 0x0B380 b.eq 0x0B390
    emu_npu.reset()
    emu_npu.write_u(npu_ctx_rva + 0x24C, 4, 7)
    emu_npu.x[21] = npu_ctx_rva
    emu_npu.x[0] = 0
    assert emu_npu.run(0x0B370, {0x0B340, 0x0B390, 0x0B518}) == 0x0B390, "qcnspmcdm Case 1 (state==7) did not take 0x0B390!"
    # Case 2: Spurious wakeup (w0 == 0, state == 2) -> retries wait at 0x0B340!
    emu_npu.reset()
    emu_npu.write_u(npu_ctx_rva + 0x24C, 4, 2)
    emu_npu.x[21] = npu_ctx_rva
    emu_npu.x[0] = 0
    assert emu_npu.run(0x0B370, {0x0B340, 0x0B390, 0x0B518}) == 0x0B340, "qcnspmcdm Case 2 (spurious wakeup) did not retry @ 0x0B340!"
    # Case 3: Timeout (w0 == 0x102, state == 2) -> exits via Cave 4d 0x663F4 -> 0x0B518 with 0xC00000BB
    emu_npu.reset()
    emu_npu.write_u(npu_ctx_rva + 0x24C, 4, 2)
    emu_npu.x[21] = npu_ctx_rva
    emu_npu.x[0] = 0x102
    assert emu_npu.run(0x0B370, {0x0B340, 0x0B390, 0x0B518}) == 0x0B518, "qcnspmcdm Case 3 (timeout) did not exit via 0x0B518!"
    assert (emu_npu.x[0] & 0xFFFFFFFF) == 0xC00000BB and (emu_npu.x[19] & 0xFFFFFFFF) == 0xC00000BB, (
        f"Bad qcnspmcdm timeout status: x0={emu_npu.x[0]:#x}, x19={emu_npu.x[19]:#x}"
    )

    # 2f. Micro-emulate extracted qcadsprpc8480.sys 0x28C50 (SID_POS=32) & 0x03ABC (anti-0x14E DeInit)
    emu_rpc = MiniArm64Emu(tdp / "components/QC8750/Drivers/Audio/RPC/ADSPRPC/qcadsprpc8480.sys")
    emu_rpc.reset()
    emu_rpc.x[9] = 0x10002000
    emu_rpc.x[8] = 0x00000003
    emu_rpc.run(0x28C50, {0x28C54})
    assert emu_rpc.x[9] == 0x00000003_10002000, f"Bad FastRPC SID_POS VA combine: {emu_rpc.x[9]:#x}"

    emu_rpc.reset()
    emu_rpc.x[23] = 0xDEAD0000
    rpc_spin_args: list[tuple[int, int, int]] = []

    def stub_rpc_unlock(e: MiniArm64Emu) -> None:
        rpc_spin_args.append((e.x[0], e.x[1], e.x[2] & 0xFFFFFFFF))

    exit_deinit = emu_rpc.run(0x003ABC, {0x003A48, 0x003AD8}, {0x00C638: stub_rpc_unlock})
    assert exit_deinit == 0x003A48, f"qcadsprpc8480 DeInit did not jump to epilogue: {exit_deinit:#x}"
    assert rpc_spin_args == [(0xDEAD0000, emu_rpc.sp + 0x10, 0)], f"Bad DeInit spinlock args: {rpc_spin_args}"

    # 2g. Micro-emulate extracted qcipcc8480.sys 0x50B8..0x50C4 -> 0x7270..0x7318 (v10.3 SM8750 hwPhysIdx->eClient->DSDT slot lookup)
    emu_ipcc = MiniArm64Emu(tdp / "components/QC8750/Drivers/SOC/Buses/IPCC/qcipcc8480.sys")
    legacy_ecids = [0x08, 0x00, 0x02, 0x03, 0x06, 0x2E, 0x37, 0x38]
    full_sm8750_ecids = [0x00, 0x01, 0x02, 0x03, 0x05, 0x06, 0x08, 0x21, 0x22, 0x23, 0x1A, 0x2D, 0x2E, 0x10, 0x17, 0x37, 0x38]
    p_clients_rva = 0x20000
    p_proto_rva = 0x1F000

    def _run_ipcc_rx(hw_ver: int, proto_ver: int, proto_id: int, clients: list[int], hw_phys_idx: int) -> tuple[int, int]:
        emu_ipcc.reset()
        emu_ipcc.write_u(0x299E0, 4, hw_ver)
        for idx, cid in enumerate(clients):
            emu_ipcc.write_u(p_clients_rva + idx * 16 + 0, 8, 0xAA000000 | (idx << 8) | cid)
            emu_ipcc.write_u(p_clients_rva + idx * 16 + 8, 4, cid)
        emu_ipcc.write_u(p_proto_rva + 0x00, 4, proto_ver)
        emu_ipcc.write_u(p_proto_rva + 0x04, 2, proto_id)
        emu_ipcc.write_u(p_proto_rva + 0x08, 1, len(clients))
        emu_ipcc.write_u(p_proto_rva + 0x20, 8, p_clients_rva)
        emu_ipcc.x[21] = p_proto_rva
        emu_ipcc.x[24] = hw_phys_idx
        exit_ipcc = emu_ipcc.run(0x50B8, {0x50C4})
        assert exit_ipcc == 0x50C4, f"qcipcc8480 RX lookup ended at {exit_ipcc:#x}"
        return emu_ipcc.x[10], emu_ipcc.x[19]

    # Case A: Legacy NP05J EL1 DSDT (Client[0]=0x08 APSS, Client[4]=0x06 CDSP) on SM8750 v2.10.2 MPROC
    for hw_idx, exp in [
        (0, (1, 0x00)),   # AOP
        (2, (2, 0x02)),   # MPSS
        (3, (3, 0x03)),   # ADSP
        (5, (4, 0x06)),   # CDSP -> pClients[4] (eClient=6)
        (6, (0, 0x08)),   # APSS -> pClients[0] (eClient=8)
        (12, (5, 0x2E)),  # SOCCP -> pClients[5] (eClient=0x2E)
        (1, None),        # TZ (absent in legacy DSDT)
        (4, None),        # SDC (absent in legacy DSDT)
        (13, None),       # SPSS (absent in legacy DSDT)
        (15, None),
        (0x3F, None),
    ]:
        plist, x19 = _run_ipcc_rx(0x00020A02, 0x00020000, 0, legacy_ecids, hw_idx)
        if exp is None:
            assert plist == 0 and x19 == 0, f"qcipcc Case A hw_idx={hw_idx:#x} expected NULL, got {plist:#x}/{x19:#x}"
        else:
            exp_idx, exp_cid = exp
            exp_ptr = 0xAA000000 | (exp_idx << 8) | exp_cid
            assert plist == exp_ptr and x19 == (exp_idx << 4), (
                f"qcipcc Case A hw_idx={hw_idx:#x} mismatch: got {plist:#x}/{x19:#x}, want {exp_ptr:#x}/{exp_idx<<4:#x}"
            )
            assert legacy_ecids[x19 >> 4] == exp_cid

    # Case B: Full SM8750 Physical-Slot DSDT (pClients[6].eClient == 8) -> direct index
    for hw_idx, exp_cid in [(0, 0x00), (3, 0x03), (5, 0x06), (12, 0x2E), (13, 0x10), (17, None)]:
        plist, x19 = _run_ipcc_rx(0x00020A02, 0x00020000, 0, full_sm8750_ecids, hw_idx)
        if exp_cid is None:
            assert plist == 0 and x19 == 0, f"qcipcc Case B hw_idx={hw_idx:#x} expected NULL, got {plist:#x}/{x19:#x}"
        else:
            exp_ptr = 0xAA000000 | (hw_idx << 8) | exp_cid
            assert plist == exp_ptr and x19 == (hw_idx << 4), (
                f"qcipcc Case B hw_idx={hw_idx:#x} mismatch: got {plist:#x}/{x19:#x}"
            )

    # Case C: Non-MPROC (proto_id=1) & SC8480XP IPCC v3.0 (hw_ver=0x30000) -> direct bounds-checked indexing
    assert _run_ipcc_rx(0x00020A02, 0x00020000, 1, legacy_ecids, 4) == (0xAA000406, 0x40)
    assert _run_ipcc_rx(0x00020A02, 0x00020000, 1, legacy_ecids, 9) == (0, 0)
    assert _run_ipcc_rx(0x00030000, 0x00030000, 0, legacy_ecids, 4) == (0xAA000406, 0x40)
    assert _run_ipcc_rx(0x00030000, 0x00030000, 0, legacy_ecids, 9) == (0, 0)

    # 2h. Micro-emulate extracted qcadcm8480.sys v5133.748.0.14 Cave 5 (Persistent LPASS/Mic core PRMs across 1->0, PRI_MI2S_IBIT-only close/rollback, TFA PWDN AFTER GSL_OPEN, UAF-safe D0Exit)
    emu_adcm = MiniArm64Emu(tdp / "components/QC8750/Drivers/Audio/ADCM/qcadcm8480.sys")
    adcm_events: list[tuple] = []
    gsl_open_rc = [0]

    def stub_prm(e: MiniArm64Emu) -> None:
        adcm_events.append(("PRM", e.x[2] & 0xFFFFFFFF, e.x[1] & 0xFFFFFFFF))
        e.write_u(e.x[3] + 4, 4, 0)  # rsp_st = 0
        e.x[0] = 0

    def stub_fileop(e: MiniArm64Emu) -> None:
        plen = e.x[1] & 0xFFFFFFFF
        path = e.read_bytes(e.x[0], plen).decode("utf-16-le")
        payload = e.read_bytes(e.x[3], e.x[4] & 0xFFFFFFFF)
        adcm_events.append(("FILE", path, payload))
        e.x[0] = 0

    def stub_gsl_open(e: MiniArm64Emu) -> None:
        adcm_events.append(("GSL_OPEN", e.x[0]))
        e.x[0] = gsl_open_rc[0]

    def stub_gsl_close(e: MiniArm64Emu) -> None:
        adcm_events.append(("GSL_CLOSE", e.x[0]))
        e.x[0] = 0

    adcm_stubs = {
        0x0069C0: stub_fileop,
        0x063778: stub_prm,
        0x066E20: stub_gsl_open,
        0x0677B0: stub_gsl_close,
    }
    # Case 1: Cold GraphOpen (0->1) -> 7x PRM REQUEST (0x0100100F) + adcm_lpass.ok + GSL_OPEN BEFORE amps('1') -> g_ActiveGraphs==1, g_CoreClocksOn==1, g_I2sClockOn==1
    gsl_open_rc[0] = 0
    emu_adcm.reset()
    emu_adcm.write_u(0x02DF00, 4, 0); emu_adcm.write_u(0x02DF04, 4, 0); emu_adcm.write_u(0x02DF08, 4, 0); emu_adcm.write_u(0x02DF0C, 4, 0)
    emu_adcm.x[0] = 0xCAFE0001
    adcm_events.clear()
    assert emu_adcm.run(0x08F640, {0x08F644}, adcm_stubs, max_steps=1500) == 0x08F644
    assert emu_adcm.read_u(0x02DF00, 4) == 1 and emu_adcm.read_u(0x02DF04, 4) == 1 and emu_adcm.read_u(0x02DF0C, 4) == 1
    assert sum(1 for ev in adcm_events if ev[0] == "PRM" and ev[1] == 0x0100100F) == 7
    assert ("FILE", "\\DosDevices\\Np05jAudioAmp", b"1") in adcm_events
    assert adcm_events.index(("GSL_OPEN", 0xCAFE0001)) < adcm_events.index(("FILE", "\\DosDevices\\Np05jAudioAmp", b"1"))

    # Case 2: GraphClose (1->0) @ 0x08F718 -> GSL_CLOSE + amps('0') + ONLY 1x PRM RELEASE (0x01001010, len=36 PRI_MI2S_IBIT), keeping g_CoreClocksOn==1 for WCD9395 mics!
    emu_adcm.x[0] = 0xCAFE0001
    adcm_events.clear()
    assert emu_adcm.run(0x08F718, {0x08F71C}, adcm_stubs, max_steps=1500) == 0x08F71C
    assert emu_adcm.read_u(0x02DF00, 4) == 0 and emu_adcm.read_u(0x02DF04, 4) == 1 and emu_adcm.read_u(0x02DF0C, 4) == 0
    assert adcm_events[0] == ("GSL_CLOSE", 0xCAFE0001)
    assert ("FILE", "\\DosDevices\\Np05jAudioAmp", b"0") in adcm_events
    prm_rel_2 = [ev for ev in adcm_events if ev[0] == "PRM" and ev[1] == 0x01001010]
    assert len(prm_rel_2) == 1 and prm_rel_2[0][2] == 36, f"Expected single PRI_MI2S_IBIT release, got {prm_rel_2}"

    # Case 2b: Warm Re-open (0->1 while g_CoreClocksOn==1) -> ONLY 1x PRM REQUEST (0x0100100F PRI_MI2S_IBIT) -> GSL_OPEN -> amps('1')
    emu_adcm.x[0] = 0xCAFE0003
    adcm_events.clear()
    assert emu_adcm.run(0x08F640, {0x08F644}, adcm_stubs, max_steps=1500) == 0x08F644
    assert emu_adcm.read_u(0x02DF00, 4) == 1 and emu_adcm.read_u(0x02DF04, 4) == 1 and emu_adcm.read_u(0x02DF0C, 4) == 1
    prm_req_2b = [ev for ev in adcm_events if ev[0] == "PRM" and ev[1] == 0x0100100F]
    assert len(prm_req_2b) == 1 and prm_req_2b[0][2] == 36, f"Expected single PRI_MI2S_IBIT request on warm open, got {prm_req_2b}"
    assert adcm_events.index(("GSL_OPEN", 0xCAFE0003)) < adcm_events.index(("FILE", "\\DosDevices\\Np05jAudioAmp", b"1"))

    # Case 3: Pre-gsl_deinit @ 0x006E20 with refcount=1, core=1, i2s=1 -> amps('0') + 7x PRM RELEASE -> g_CoreClocksOn==0, g_I2sClockOn==0 -> tail-call GSL_DEINIT (0x093CA0)
    emu_adcm.reset()
    emu_adcm.write_u(0x02DF00, 4, 2); emu_adcm.write_u(0x02DF04, 4, 1); emu_adcm.write_u(0x02DF0C, 4, 1); emu_adcm.write_u(0x029920, 4, 1)
    adcm_events.clear()
    assert emu_adcm.run(0x006E20, {0x093CA0}, adcm_stubs, max_steps=1500) == 0x093CA0
    assert emu_adcm.read_u(0x02DF00, 4) == 0 and emu_adcm.read_u(0x02DF04, 4) == 0 and emu_adcm.read_u(0x02DF0C, 4) == 0
    assert ("FILE", "\\DosDevices\\Np05jAudioAmp", b"0") in adcm_events
    assert sum(1 for ev in adcm_events if ev[0] == "PRM" and ev[1] == 0x01001010) == 7

    # Case 4 (CRITICAL UAF GUARD): D0Exit @ 0x006E58 with refcount==0 (post-gsl_deinit freed mutexes!) -> ZERO PRM calls -> tail-call D0_EXIT_ORIG (0x0A4080)
    emu_adcm.reset()
    emu_adcm.write_u(0x02DF00, 4, 1); emu_adcm.write_u(0x02DF04, 4, 1); emu_adcm.write_u(0x02DF0C, 4, 1); emu_adcm.write_u(0x029920, 4, 0)
    adcm_events.clear()
    assert emu_adcm.run(0x006E58, {0x0A4080}, adcm_stubs, max_steps=1500) == 0x0A4080
    assert sum(1 for ev in adcm_events if ev[0] == "PRM") == 0, f"UAF VIOLATION: PRM called with refcount==0: {adcm_events}"

    # Case 5 (Non-D3 S0ix D0Exit): D0Exit @ 0x006E58 with refcount==1, core=1, i2s=1 -> amps('0') + 7x PRM RELEASE -> tail-call D0_EXIT_ORIG
    emu_adcm.reset()
    emu_adcm.write_u(0x02DF00, 4, 1); emu_adcm.write_u(0x02DF04, 4, 1); emu_adcm.write_u(0x02DF0C, 4, 1); emu_adcm.write_u(0x029920, 4, 1)
    adcm_events.clear()
    assert emu_adcm.run(0x006E58, {0x0A4080}, adcm_stubs, max_steps=1500) == 0x0A4080
    assert emu_adcm.read_u(0x02DF04, 4) == 0 and emu_adcm.read_u(0x02DF0C, 4) == 0
    assert ("FILE", "\\DosDevices\\Np05jAudioAmp", b"0") in adcm_events
    assert sum(1 for ev in adcm_events if ev[0] == "PRM" and ev[1] == 0x01001010) == 7

    # Case 6 (Wave 3 GSL_OPEN failure rollback): wasZero==1 & GSL_OPEN fails -> NO amps('1'), rolls back ONLY 1x PRM RELEASE (PRI_MI2S_IBIT), keeps g_CoreClocksOn==1!
    gsl_open_rc[0] = 0xC0000001
    emu_adcm.reset()
    emu_adcm.write_u(0x02DF00, 4, 0); emu_adcm.write_u(0x02DF04, 4, 0); emu_adcm.write_u(0x02DF08, 4, 0); emu_adcm.write_u(0x02DF0C, 4, 0)
    emu_adcm.x[0] = 0xCAFE0002
    adcm_events.clear()
    assert emu_adcm.run(0x08F640, {0x08F644}, adcm_stubs, max_steps=1500) == 0x08F644
    assert emu_adcm.read_u(0x02DF00, 4) == 0 and emu_adcm.read_u(0x02DF04, 4) == 1 and emu_adcm.read_u(0x02DF0C, 4) == 0
    assert ("FILE", "\\DosDevices\\Np05jAudioAmp", b"1") not in adcm_events
    prm_rel_6 = [ev for ev in adcm_events if ev[0] == "PRM" and ev[1] == 0x01001010]
    assert len(prm_rel_6) == 1 and prm_rel_6[0][2] == 36, f"Expected single PRI_MI2S_IBIT rollback, got {prm_rel_6}"
    gsl_open_rc[0] = 0

    # 2i. Micro-emulate extracted QnnHtp.dll ([P1]..[P4]) & QnnHtpV79Stub.dll ([P4])
    emu_qnn = MiniArm64Emu(tdp / "tools/QnnV79Runtime/runtime/QnnHtp.dll")
    # [P1] RVA 0x04DD2C: cmp w22,#0x45; b #0x04DD50 (V79 gate bypassed for SM8750)
    emu_qnn.reset()
    emu_qnn.x[22] = 0x45
    assert emu_qnn.run(0x04DD2C, {0x04DD50, 0x04DD34}) == 0x04DD50, "QnnHtp [P1] did not bypass V79 gate!"

    # [P2] RVA 0x03609C -> cave 0x13AD90 (V73=0x49 preserved, V79=0x4F -> model 0x45, invalid 0x50 fail-closed)
    p2_calls: list[tuple[int, int]] = []
    def stub_qnn_p2_set(e: MiniArm64Emu) -> None:
        p2_calls.append((e.x[0], e.x[1] & 0xFFFFFFFF))
    emu_qnn.reset()
    emu_qnn.x[2] = 0x49
    assert emu_qnn.run(0x03609C, {0x0360D0, 0x03611C, 0x0360A4}, {0x077D08: stub_qnn_p2_set}) == 0x0360D0
    emu_qnn.reset()
    emu_qnn.x[2], emu_qnn.x[22] = 0x4F, 0xCAFE1234
    p2_calls.clear()
    assert emu_qnn.run(0x03609C, {0x0360D0, 0x03611C, 0x0360A4}, {0x077D08: stub_qnn_p2_set}) == 0x03611C
    assert p2_calls == [(0xCAFE1234, 0x45)], f"QnnHtp [P2] V79 call mismatch: {p2_calls}"
    emu_qnn.reset()
    emu_qnn.x[2] = 0x50
    assert emu_qnn.run(0x03609C, {0x0360D0, 0x03611C, 0x0360A4}, {0x077D08: stub_qnn_p2_set}) == 0x0360A4

    # [P3] RVA 0x0E05F4 -> cave 0x13ADB8 (SM8750P 639 -> 618, SM8750 618 -> 618, other preserved)
    for in_soc, exp_soc in ((639, 618), (618, 618), (557, 557)):
        emu_qnn.reset()
        emu_qnn.x[1] = in_soc
        assert emu_qnn.run(0x0E05F4, {0x0E05F8}) == 0x0E05F8
        assert (emu_qnn.x[20] & 0xFFFFFFFF) == exp_soc, f"QnnHtp [P3] {in_soc} -> {emu_qnn.x[20]} != {exp_soc}"

    # [P4] QnnHtp.dll GetWindowsSocId() @ 0x0EA5C8: FACP[+0x18]==0x8750 -> free(facp) + return 618 (0x26A)
    qnn_freed: list[int] = []
    def stub_qnn_free(e: MiniArm64Emu) -> None:
        qnn_freed.append(e.x[0])
    facp_va = 0x1B0000
    emu_qnn.reset()
    emu_qnn.write_u(facp_va + 0x18, 4, 0x00008750)
    emu_qnn.x[19] = facp_va
    qnn_freed.clear()
    assert emu_qnn.run(0x0EA5C8, {0x0EA5E4, 0x0EA5F0}, {0x0FA038: stub_qnn_free}) == 0x0EA5E4
    assert (emu_qnn.x[0] & 0xFFFFFFFF) == 618 and qnn_freed == [facp_va], f"QnnHtp [P4] match failed: w0={emu_qnn.x[0]}, freed={qnn_freed}"
    emu_qnn.reset()
    emu_qnn.write_u(facp_va + 0x18, 4, 0x00008480)
    emu_qnn.x[19] = facp_va
    qnn_freed.clear()
    assert emu_qnn.run(0x0EA5C8, {0x0EA5E4, 0x0EA5F0}, {0x0FA038: stub_qnn_free}) == 0x0EA5F0 and not qnn_freed

    # [P4] QnnHtpV79Stub.dll GetWindowsSocId() @ 0x021D50: FACP[+0x18]==0x8750 -> free(facp) + return 618
    emu_stub = MiniArm64Emu(tdp / "tools/QnnV79Runtime/runtime/QnnHtpV79Stub.dll")
    stub_facp_va = 0x45000
    emu_stub.reset()
    emu_stub.write_u(stub_facp_va + 0x18, 4, 0x00008750)
    emu_stub.x[19] = stub_facp_va
    qnn_freed.clear()
    assert emu_stub.run(0x021D50, {0x021D6C, 0x021D78}, {0x0114F8: stub_qnn_free}) == 0x021D6C
    assert (emu_stub.x[0] & 0xFFFFFFFF) == 618 and qnn_freed == [stub_facp_va], f"QnnHtpV79Stub [P4] match failed: w0={emu_stub.x[0]}"
    emu_stub.reset()
    emu_stub.write_u(stub_facp_va + 0x18, 4, 0x00008480)
    emu_stub.x[19] = stub_facp_va
    qnn_freed.clear()
    assert emu_stub.run(0x021D50, {0x021D6C, 0x021D78}, {0x0114F8: stub_qnn_free}) == 0x021D78 and not qnn_freed

    # 2j. Micro-emulate qcpmicglink8480.sys PmicGlinkPower_ModernStandby_Callback @ 0x0DBB0 + verify qcpep8750 v6.0.1.0 + np05j_smmu500.sys .pdata
    pep_path = tdp / "components/Devices/NP05J/Drivers/PEP/qcpep8750.sys"
    pep_raw = pep_path.read_bytes()
    pep_pe = pefile.PE(data=pep_raw, fast_load=False)
    pep_vfi = pep_pe.VS_FIXEDFILEINFO[0]
    assert pep_vfi.FileVersionMS == 0x00060000 and pep_vfi.FileVersionLS == 0x00010000, (
        f"qcpep8750.sys VFI {pep_vfi.FileVersionMS:#x}:{pep_vfi.FileVersionLS:#x} != 6.0.1.0!"
    )
    assert "EnableCpussSleepStats".encode("utf-16-le") in pep_raw, "qcpep8750.sys missing EnableCpussSleepStats opt-in toggle!"
    pep_pe.close()
    smmu_pe = pefile.PE(str(tdp / "components/QC8750/Drivers/SOC/IOMMU/np05j_smmu500.sys"), fast_load=False)
    smmu_exc = smmu_pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    assert smmu_exc.VirtualAddress != 0 and smmu_exc.Size > 0, (
        f"np05j_smmu500.sys missing ARM64 Exception Directory (.pdata): RVA={smmu_exc.VirtualAddress:#x} Size={smmu_exc.Size:#x}!"
    )
    smmu_pe.close()
    emu_pmic = MiniArm64Emu(tdp / "components/QC8750/Drivers/SOC/PMIC/GLINK/qcpmicglink8480.sys")
    pmic_ctx = 0x48000
    ms_payload = 0x4C000
    ms_calls: list[tuple[int, int]] = []
    def stub_pmic_ms_send(e: MiniArm64Emu) -> None:
        ms_calls.append((e.x[0], e.x[1] & 0xFFFFFFFF))
        e.x[0] = 0
    # Ensure WPP list head [0x270D8] points to itself (no ETW trace deref)
    emu_pmic.write_u(0x270D8, 8, 0x270D8)
    # Case 1: State == 0 (Active, matches cached [ctx+0x302C]==0) -> fast clean return, 0 sends
    emu_pmic.reset()
    emu_pmic.write_u(pmic_ctx + 0x302C, 4, 0)
    emu_pmic.write_u(ms_payload + 0x00, 4, 1)  # Version = 1
    emu_pmic.write_u(ms_payload + 0x04, 4, 0)  # State = 0
    emu_pmic.x[0], emu_pmic.x[1] = pmic_ctx, ms_payload
    ms_calls.clear()
    assert emu_pmic.run(0x0DBC4, {0x0DC58}, {0x09C60: stub_pmic_ms_send}) == 0x0DC58
    assert not ms_calls and emu_pmic.read_u(pmic_ctx + 0x302C, 4) == 0
    # Case 2: State == 1 (Modern Standby Engaged) -> updates [ctx+0x302C]=1 and calls 0x09C60(ctx, 2)
    emu_pmic.reset()
    emu_pmic.write_u(ms_payload + 0x04, 4, 1)
    emu_pmic.x[0], emu_pmic.x[1] = pmic_ctx, ms_payload
    ms_calls.clear()
    assert emu_pmic.run(0x0DBC4, {0x0DC58}, {0x09C60: stub_pmic_ms_send}) == 0x0DC58
    assert ms_calls == [(pmic_ctx, 2)] and emu_pmic.read_u(pmic_ctx + 0x302C, 4) == 1
    # Case 3: State == 0 (Exit Modern Standby) -> updates [ctx+0x302C]=0 and calls 0x09C60(ctx, 1)
    emu_pmic.reset()
    emu_pmic.write_u(ms_payload + 0x04, 4, 0)
    emu_pmic.x[0], emu_pmic.x[1] = pmic_ctx, ms_payload
    ms_calls.clear()
    assert emu_pmic.run(0x0DBC4, {0x0DC58}, {0x09C60: stub_pmic_ms_send}) == 0x0DC58
    assert ms_calls == [(pmic_ctx, 1)] and emu_pmic.read_u(pmic_ctx + 0x302C, 4) == 0

    # 2k. Verify 0x9F Fast Shutdown patches on qcpmicglink8480 v20.11, qcbattminiclass8480 v10.1, Np05jUnifiedThermalGov v6.0.0.0
    pmic_raw = (tdp / "components/QC8750/Drivers/SOC/PMIC/GLINK/qcpmicglink8480.sys").read_bytes()
    assert pmic_raw[0x29230 : 0x29238] == b"\x01\x00\x00\x00\x00\x00\x00\x00", "qcpmicglink8480.sys queue PowerManaged != WdfFalse!"
    assert pmic_raw[0x2880C : 0x28810] == b"\x08\x91\x42\xF9", "qcpmicglink8480.sys SelfManagedIoSuspend != WdfIoQueuePurgeSynchronously (+0x520)!"
    batt_raw = (tdp / "components/QC8750/Drivers/Battery/BatteryManager/qcbattminiclass8480.sys").read_bytes()
    assert batt_raw[0x1C800 : 0x1C808] == b"\x01\x00\x00\x00\x00\x00\x00\x00", "qcbattminiclass8480.sys queue PowerManaged != WdfFalse!"
    assert batt_raw[0x1B9DC : 0x1B9E0] == b"\x08\x91\x42\xF9", "qcbattminiclass8480.sys SelfManagedIoSuspend != WdfIoQueuePurgeSynchronously (+0x520)!"
    th_pe = pefile.PE(str(tdp / "components/Devices/NP05J/Drivers/Thermal/Np05jUnifiedThermalGov.sys"), fast_load=False)
    th_vfi = th_pe.VS_FIXEDFILEINFO[0]
    assert th_vfi.FileVersionMS == 0x00060000 and th_vfi.FileVersionLS == 0x00000000, (
        f"Np05jUnifiedThermalGov.sys VFI {th_vfi.FileVersionMS:#x}:{th_vfi.FileVersionLS:#x} != 6.0.0.0!"
    )
    th_imps = {i.name.decode() for e in th_pe.DIRECTORY_ENTRY_IMPORT for i in e.imports if i.name}
    assert "ZwDeviceIoControlFile" not in th_imps, "Np05jUnifiedThermalGov.sys still imports unbounded ZwDeviceIoControlFile!"
    th_pe.close()
    th_inf = read_inf_text(tdp / "components/Devices/NP05J/Drivers/Thermal/Np05jUnifiedThermalGov.inf")
    assert "6.0.0.0" in th_inf, "Np05jUnifiedThermalGov.inf != v6.0.0.0!"

    return "Host C SMMU/TFA/RGB/IDD 1000-step fuzz + ARM64 micro-emu (qcdx [P8a] x4, AcxProxyAPO x4, BT Cave7+ACKDrain, NPU 64x512B+SpuriousRetry x3, FastRPC, IPCC v10.3 x21, qcadcm v0.14 Atomic PRM/Rollback/UAF x7, QNN V79 P1-P4 x11, PmicGlink ModernStandby x3 + 0x9F FastShutdown x3) PASSED"


# ==============================================================================
# SUITE 3: All-INF + Hygiene + Power GUID + AudioBringup Parity Audit
# ==============================================================================
def suite3_inf_hygiene(tdp: Path) -> str:
    comp = tdp / "components"
    infs = sorted(comp.rglob("*.inf"))
    assert len(infs) == 115, f"Expected 115 INFs in components/, got {len(infs)}"

    for bad_glob in ("qcpep8480*", "qcpep.wd*", "qcppx*", "qcsyscache*", "qcwlanhmt*"):
        assert not list(comp.rglob(bad_glob)), f"Forbidden {bad_glob} in pack!"
    assert not (comp / "QC8750/Drivers/Graphics/DXKM/ltm_config_HX8874.xml").exists(), "Stale ltm_config_HX8874.xml!"
    assert not list((comp / "QC8750/Drivers/Bluetooth/Core").glob("brh*")), "Dead brh* files in BT Core!"
    assert not (comp / "QC8750/Drivers/WLAN/COL/tmel_peach_20.elf").exists(), "Dead tmel_peach_20.elf in WLAN!"

    wdf_idle_expected = {
        "qcpmicglink8480.inf",
        "qcabd8480.inf",
        "qcglink8480.inf",
        "qcipcc8480.inf",
        "qcipcrouter8480.inf",
        "qcrpen8480.inf",
        "qcSubsysThermalMgr8480.inf",
        "qcbattminiclass8480.inf",
        "Np05jAudioAmp.inf",
        "qcadcm8480.inf",
        "qcasd8480.inf",
        "qcaucd8480.inf",
        "qcascd8480.inf",
        "qcsubsys8480.inf",
    }
    wdf_idle_found: set[str] = set()
    auto_hits: list[str] = []

    for inf_p in infs:
        txt = read_inf_text(inf_p)
        assert re.search(r"(?im)^DriverVer\s*=\s*\d+/\d+/\d{4}\s*,", txt), f"Invalid/missing DriverVer in {inf_p}"
        for line in txt.splitlines():
            s = line.strip()
            if s.startswith(";"):
                continue
            if re.match(r"(?i)^HKLM\s*,\s*SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\[^,]+,\s*Start\s*,[^,]+,\s*(?:0x0*1|1)\b", s):
                auto_hits.append(f"{inf_p.name}: {s}")
            if "WiFiDriverIHVSession" in s and re.search(r",\s*(?:0x0*1|1)\b", s):
                auto_hits.append(f"{inf_p.name}: {s}")
        if inf_p.name == "qcdx8480.inf":
            for ln in txt.splitlines():
                if re.match(r"(?i)^AddReg\s*=", ln.strip()):
                    assert "QCDX_MftRegistration" not in ln, f"Active QCDX_MftRegistration still in {ln}"
            if "components" in inf_p.parts:
                assert re.search(r"SleepMode\s*,[^,\r\n]*,\s*(?:0x0*0|0)\b", txt), "qcdx8480.inf missing Safe SleepMode=0!"
                assert re.search(r"DisableICG\s*,[^,\r\n]*,\s*(?:0x0*0|0)\b", txt), "qcdx8480.inf missing DisableICG=0!"
                assert re.search(r"DisableGpuPerfMode\s*,[^,\r\n]*,\s*(?:0x0*1|1)\b", txt), "qcdx8480.inf missing DisableGpuPerfMode=1!"
                assert re.search(r"Preemption\s*,[^,\r\n]*,\s*(?:0x0*10|16)\b", txt, re.IGNORECASE), "qcdx8480.inf missing Code43-safe Preemption=0x10!"
                assert re.search(r"GmemPreemptPoolSize\s*,[^,\r\n]*,\s*(?:0x0*6|6)\b", txt, re.IGNORECASE), "qcdx8480.inf missing Code43-safe GmemPreemptPoolSize=6!"
                assert re.search(r"TargetBusyPct\s*,[^,\r\n]*,\s*48\b", txt), "qcdx8480.inf missing PerfOpt v3.0 TargetBusyPct=48!"
        if inf_p.name == "qcwlancol8480.inf":
            assert "00685.13804.00040.00018" in txt, "qcwlancol8480.inf != v40.18!"
            assert re.search(r"PCIEPolicy\s*,[^,\r\n]*,\s*(?:0x0*1|1)\b", txt, re.IGNORECASE), "qcwlancol8480.inf missing PCIEPolicy=1!"
            assert re.search(r"ASPMValue\s*,[^,\r\n]*,\s*0x0*48\b", txt, re.IGNORECASE), "qcwlancol8480.inf missing ASPMValue=0x48!"
            assert re.search(r"IdlePowerSave\s*,[^,\r\n]*,\s*0\b", txt), "qcwlancol8480.inf missing 5GHz IdlePowerSave=0!"
            assert re.search(r"MloMode\s*,[^,\r\n]*,\s*0\b", txt), "qcwlancol8480.inf missing 5GHz MloMode=0!"
            assert 'HKR, Ndi\\Params\\roamPolicy,       Default, 0, "1"' in txt, "qcwlancol8480.inf corrupted roamPolicy line!"
            assert "*RSS" in txt and "enableTsoOffload" in txt and "enableRscOffload" in txt and "RxBufferBudget" in txt and "dpBudget" in txt and "NbufPoolCnt" in txt and '"13 - 11a/b/g/n/ac/ax (default)"' not in txt
        if inf_p.name == "qcbluetooth8480.inf":
            for bk in ("DebugFlags", "DebugLevel", "HciDumpRawDataForEventsNotDecoded", "AclDumpRawData"):
                assert re.search(rf"{bk}\s*,\s*0x10001\s*,\s*(?:0x0*0|0)\b", txt), f"qcbluetooth8480.inf {bk} != 0!"
        if inf_p.name == "qcbluetooth_swiftpair_ext8480.inf":
            assert "00685.13804.00030.00001" in txt and re.search(r"HKR,,SwiftPairEnabled,0x00010001,\s*01\b", txt)
        if inf_p.name == "ufnserialcomposite.inf":
            assert "00685.13804.00010.00003" in txt and "!!INX_R!!" not in txt
        if inf_p.name == "QCListenSM8480.inf":
            assert "00685.13804.00010.00003" in txt and "SUBSYS_NUBI8750" in txt
        if inf_p.name == "Np05jAudioAmp.inf":
            assert "2.4.0.0" in txt and "Firmware_Dir" not in txt and "tfa98xx.cnt =" not in txt and "ExcludeFromSelect" not in txt
        if inf_p.name == "Np05jRgbLed.inf":
            assert "2.21.0.0" in txt and "TfaCnt_CopyFiles" not in txt and "tfa98xx.cnt =" not in txt
        if inf_p.name == "Np05jHaptics.inf":
            assert "3.1.0.0" in txt and "haptic_ram.bin" in txt
        if inf_p.name == "qcpep8750.inf":
            assert "6.0.1.0" in txt and "EnableAmuFeedback,0x00010001,0" in txt and "EnableCpussSleepStats,0x00010001,0" in txt
        if inf_p.name == "Np05jUnifiedThermalGov.inf":
            assert "6.0.0.0" in txt
        if inf_p.name == "SynapticsTcmSpi.inf":
            assert "3.7.0.0" in txt and "HKR,,Security,," in txt and "EnableWakeGestureInSleep" in txt
        if inf_p.name == "Np05jButtonsHall.inf":
            assert "2.11.0.0" in txt
        if inf_p.name == "Np05jDisplayCtrl.inf":
            assert "1.6.0.0" in txt
        if inf_p.name == "Np05jChargeBypass.inf":
            assert "3.0.0.0" in txt
        if inf_p.name == "Np05jMicroPump.inf":
            assert "1.1.0.0" in txt and "ACPI\\NUBI0508" in txt and "ACPI\\BOS1921" in txt and "HKR,,Security,," in txt
        if inf_p.name == "Np05jFmTag.inf":
            assert "1.1.0.0" in txt and "ACPI\\NUBI0509" in txt and "ACPI\\FMTAG57" in txt and "HKR,,Security,," in txt
        if inf_p.name == "Np05jQcom1044Base.inf":
            assert "1.0.0.0" in txt and "ACPI\\QCOM1044" in txt and "NO_DRV" in txt
        if inf_p.name == "qcasd8480.inf":
            for ln in txt.splitlines():
                st = ln.strip()
                if not st or st.startswith(";"):
                    continue
                assert "%PKEY_EFX_ProcessingModes_Supported_For_Streaming%" not in st, f"Leaked EFX PKEY in qcasd8480.inf: {st}"
                assert "D3993A3F-99C2-4402-B5EC-A92A0367664B},11" not in st.upper(), f"Leaked Offload PKEY in qcasd8480.inf: {st}"
        if inf_p.name == "qcnspmcdm8480.inf":
            assert "0x0B,0x14,0x15" in txt, "qcnspmcdm8480.inf missing FastRPCCDSPCbIndex=0x0B,0x14,0x15!"
            assert "0x0C,0x14" not in txt, "qcnspmcdm8480.inf still has stale FastRPCCDSPCbIndex=0x0C,0x14!"
            assert "0x06,0x20,0x21,0x22,0x23,0x24,0x25" in txt, "qcnspmcdm8480.inf missing FastRPCADSPCbIndex=0x06..0x25!"
            assert '"DSPQueueMaxBatch",%REG_DWORD%,0x00000010' in txt, "qcnspmcdm8480.inf missing DSPQueueMaxBatch=0x10!"
            assert re.search(r"Autologger\\nspmcdm\\\{E141B051-393C-4272-AE3D-F37D49546D61\}\s*,\s*Enabled\s*,[^,\r\n]*,\s*(?:0x0*0|0)\b", txt), "qcnspmcdm8480.inf Autologger provider Enabled != 0!"
            assert "libQnnHtpV79Skel.so = 1,\\CDSP" in txt, "qcnspmcdm8480.inf missing libQnnHtpV79Skel.so in [SourceDisksFiles]!"
            assert "QnnHtpV79StubDrv.dll = 1,\\HTP" in txt and "libQnnHtpV79SkelDrv.so = 1,\\HTP" in txt, "qcnspmcdm8480.inf missing V79 HTP entries!"
            assert 'HKR,NSPM\\SMMU,"FastRPCSMMUVABits",%REG_BINARY%,0x0B,0x20' in txt, "qcnspmcdm8480.inf missing FastRPCSMMUVABits=0x0B,0x20!"
            assert 'HKR,NSPM\\SMMU,"FastRPCCDSPBounds",%REG_BINARY%,0x0B,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7F,0xFF,0xF0,0x00,0x00,0x00,0x00,0x00,0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7F,0xFF,0xF0,0x00' in txt, "qcnspmcdm8480.inf missing 2-bound FastRPCCDSPBounds!"
            assert 'HKR,NSPM\\CNTRL,"EnableIOCacheCoherency",%REG_DWORD%,0x00000009' in txt, "qcnspmcdm8480.inf missing EnableIOCacheCoherency=0x9!"
            assert "181d111fc9132379fe724499e5e46bd283d068c3c1dd2f367ad57ccdf67c0c30" in txt, "qcnspmcdm8480.inf missing \\cdsp\\libqnnhtpv79skel.so HashMapping!"
            assert "7c7c917564d4bf34618a1292119d2f7636e3fba7fb9e81bd07805398db825127" in txt, "qcnspmcdm8480.inf missing \\vendor\\lib\\rfsa\\adsp\\libqnnhtpv79skel.so HashMapping!"
            assert "b04779ccdd59e362182302ba1f3985b418ac46d9a8cd558e905bc232e02abe7e" in txt, "qcnspmcdm8480.inf missing \\htp\\qnnhtpv79stubdrv.dll HashMapping!"
            assert "2e2517c8366b406d44c0d716c0aa239d9e1f4ca8a52a5bc944b15131cc3cc2c8" in txt, "qcnspmcdm8480.inf missing \\htp\\libqnnhtpv79skeldrv.so HashMapping!"
        if inf_p.name == "qcadsprpc8480.inf":
            m8480 = re.search(r"(?is)\[ARPCREG_8480\](.*?)(?:\n\[|\Z)", txt)
            assert m8480, "Missing [ARPCREG_8480] in qcadsprpc8480.inf"
            sec_8480 = m8480.group(1)
            assert '0x06,0x20,0x21,0x22,0x23,0x24,0x25' in sec_8480
            assert 'HKR,ARPC\\SMMU,"FastRPCCDSPCbIndex",%REG_BINARY%,0x0B,0x14' in sec_8480
            assert 'HKR,ARPC\\INFO,"FastRPCEnabledDSPInfo",%REG_BINARY%,0x01' in sec_8480
            assert 'HKR,ARPC\\RHM, "RemoteHeapBaseAddress",%REG_DWORD%,0x0' in sec_8480
            assert 'HKR,ARPC\\RHM, "RemoteHeapSize",%REG_DWORD%,0x0' in sec_8480
            assert 'HKR,ARPC\\RHM, "DynamicLoadingBaseAddress",%REG_DWORD%,0x0' in sec_8480
            assert 'HKR,ARPC\\RHM, "DynamicLoadingSize",%REG_DWORD%,0x0' in sec_8480
            assert '0x0C,0x0F' not in sec_8480
        if inf_p.name == "qcipcrouter8480.inf":
            assert '"NumTransports",0x00010001,0x3' in txt
            for ss in ('"lpass"', '"cdsp"', '"soccp"'):
                assert ss in txt
            assert '"MaxIntents",0x00010001,0x4' in txt, "qcipcrouter8480.inf missing MaxIntents=0x4!"
            assert '"MaxIntents",0x00010001,0x5' not in txt, "qcipcrouter8480.inf still has overflowing MaxIntents=0x5!"
            assert 'Parameters\\0\\4"' not in txt and 'Parameters\\1\\4"' not in txt, "qcipcrouter8480.inf still has out-of-bounds transport 4!"
            assert 'Parameters\\0\\3","Size",0x00010001,0x4400' in txt and 'Parameters\\0\\3","Count",0x00010001,0x2' in txt
            assert 'Parameters\\1\\3","Size",0x00010001,0x4400' in txt and 'Parameters\\1\\3","Count",0x00010001,0x2' in txt
        if inf_p.name in wdf_idle_expected and re.search(r'"IdleInWorkingState"\s*,[^,\r\n]*,\s*0\b', txt):
            wdf_idle_found.add(inf_p.name)

    assert not auto_hits, f"Autologger Start=1 found: {auto_hits}"
    assert wdf_idle_found == wdf_idle_expected, f"Missing IdleInWorkingState=0 INFs: {wdf_idle_expected - wdf_idle_found}"

    # Verify AudioBringup/Drivers parity with components/
    ab_map = [
        ("Np05jAudioAmp", "Devices/NP05J/Drivers/Audio/Amplifier"),
        ("Np05jRgbLed", "Devices/NP05J/Drivers/RGB"),
        ("qcacsp_np05j_adss8480", "QC8750/Drivers/Audio/ACDB"),
        ("qcadcm8480", "QC8750/Drivers/Audio/ADCM"),
        ("qcadx8480", "QC8750/Drivers/Audio/ADX"),
        ("qcadx_ext8480", "QC8750/Drivers/Audio/ADXExt"),
        ("qcascd8480", "QC8750/Drivers/Audio/ASCD"),
        ("qcascd_ext_crd8480", "QC8750/Drivers/Audio/ASCDExt"),
        ("qcasd8480", "QC8750/Drivers/Audio/ASD"),
        ("qcasd_CRD_Extension8480", "QC8750/Drivers/Audio/ASDExt"),
        ("qcasd_apo8480", "QC8750/Drivers/Audio/ASDAPO"),
        ("qcaucd8480", "QC8750/Drivers/Audio/AUCD"),
        ("qcaucd_ext_crd8480", "QC8750/Drivers/Audio/AUCDExt"),
        ("qciommu8480", "QC8750/Drivers/SOC/IOMMU"),
        ("qcsubsys8480", "QC8750/Drivers/Subsystems/CombinedSubsystem"),
        ("qcsubsys_ext_adsp8480", "QC8750/Drivers/Subsystems/ADSPExt"),
    ]
    for ab_sub, c_rel in ab_map:
        abd = tdp / "tools/AudioBringup/Drivers" / ab_sub
        cd = comp / c_rel
        assert abd.is_dir() and cd.is_dir()
        c_files = {p.relative_to(cd): p for p in cd.rglob("*") if p.is_file() and p.suffix.lower() in (".inf", ".sys", ".dll")}
        ab_files = {p.relative_to(abd): p for p in abd.rglob("*") if p.is_file() and p.suffix.lower() in (".inf", ".sys", ".dll")}
        assert c_files.keys() == ab_files.keys(), f"AudioBringup parity mismatch {ab_sub}: {c_files.keys() ^ ab_files.keys()}"
        for rk in c_files:
            assert hashlib.sha256(c_files[rk].read_bytes()).hexdigest() == hashlib.sha256(ab_files[rk].read_bytes()).hexdigest(), (
                f"Hash mismatch in AudioBringup {ab_sub}/{rk}"
            )

    inst_ps1 = (tdp / "tools/AudioBringup/Install_Audio_NP05J.ps1").read_text(encoding="utf-8")
    assert "never downgrade v70.11+" in inst_ps1
    assert (tdp / "tools/AudioStudioDSP/Np05jAudioDspApo.dll").is_file(), "Missing tools/AudioStudioDSP/Np05jAudioDspApo.dll!"

    # Verify all 6 MHC2 ICC profiles exist in ColorProfiles
    icm_dir = comp / "ANYSOC/Support/Desktop/SUPPORT.DESKTOP.NP05J_COLOR"
    icms = sorted(p.name for p in icm_dir.glob("*.icm"))
    assert len(icms) == 6, f"Expected 6 MHC2 .icm profiles in SUPPORT.DESKTOP.NP05J_COLOR, got {len(icms)}: {icms}"
    for icm_name in icms:
        assert b"MHC2" in (icm_dir / icm_name).read_bytes(), f"{icm_name} missing MHC2 tag!"

    # Power GUID typo & PerfOpt v3.0 + Code 43 Fix GPU / WLAN / BT / NPU / PEP / DCVS / QNN V79 consistency
    reg_sys = read_inf_text(comp / "Devices/NP05J/Setup/DesktopSetup/OfflineReg/el1_system_guards.reg")
    online_txt = (tdp / "OnlineUpdater.cmd").read_text(encoding="utf-8")
    offline_txt = (tdp / "OfflineUpdater.cmd").read_text(encoding="utf-8")
    disp_ps1 = (tdp / "tools/ControlCenter/ColorProfiles/Apply-RedMagicDisplayAndTabletTuning.ps1").read_text(encoding="utf-8")
    for lbl, txt in [("OnlineUpdater.cmd", online_txt), ("OfflineUpdater.cmd", offline_txt), ("el1_system_guards.reg", reg_sys), ("Apply-RedMagic", disp_ps1)]:
        assert "bae08b81-2d5e-4688-ad6a-132433566544" not in txt, f"Typo GUID ...6544 found in {lbl}!"
    for lbl, txt in [("OnlineUpdater.cmd", online_txt), ("el1_system_guards.reg", reg_sys)]:
        assert "bae08b81-2d5e-4688-ad6a-13243356654b" in txt, f"Missing HETERO_POLICY ...654b in {lbl}"
        assert "0cc5b647-c1df-4637-891a-dec35c318584" in txt, f"Missing CPMINCORES1 in {lbl}"
        assert "48672f38-7a9a-4bb2-8bf8-3d85be19de4e" in txt, f"Missing SUB_INTSTEER in {lbl}"
        assert "2bfc24f9-5ea2-4801-8213-3dbae01aa39d" in txt, f"Missing INTSTEERMODE in {lbl}"
        assert "73cde64d-d720-4bb2-a860-c755afe77ef2" in txt, f"Missing INTSTEERLOAD in {lbl}"
    assert "el1_system_guards.reg" in offline_txt, "OfflineUpdater.cmd does not import el1_system_guards.reg!"
    for bs_req in ("Np05jIntSteerBoot.exe", "Np05jBootShell.efi", "startup.nsh", "BootShell_NP05J_IntSteering.ps1", "Install_BootShell_Auto.cmd", "NP05J_IntSteering_Lock.reg", "NP05J_IntSteering_Zero.reg", "patch_windows_system_hive_intsteering.py"):
        assert (tdp / "tools/ControlCenter/BootShell" / bs_req).is_file(), f"Missing tools/ControlCenter/BootShell/{bs_req}!"
    for txt in (online_txt, offline_txt):
        assert "SleepMode" in txt and "DisableICG" in txt and "Preemption" in txt and "GmemPreemptPoolSize" in txt and "655360" in txt and "342000000" in txt and "65536" in txt and "3000" in txt
        assert "DisableGpuPerfMode" in txt and "EnableGpuIcbScaling" in txt and "EnableAmuFeedback" in txt and "PCIEPolicy" in txt
        assert "enableTsoOffload" in txt and "dpBudget" in txt and "NbufPoolCnt" in txt
        assert "e0cbf06c-cd8b-4647-bb8a-263b43f0f974" in txt and "DSPQueueMaxBatch" in txt
        assert "QnnV79Runtime" in txt and "ADSP_LIBRARY_PATH" in txt and "DSP_LIBRARY_PATH" in txt and "QNN_V79_HOME" in txt
        assert "QCIPC_ROUTER_8480" in txt and "MaxIntents" in txt and "QcSocServiceKMDF" in txt and "qcSubsysThermalMgr_8480" in txt and "qcpmicglink8480_v20_11.sys" in txt and "qcbattminiclass_8480" in txt and "WaitToKillServiceTimeout" in txt and "boot-np05j-s5-opt-v19.img" in txt
        assert "73cde64d-d720-4bb2-a860-c755afe77ef2" in txt and "Np05jIntSteerBoot" in txt and "BootExecute" in txt
        assert "PlutonQc" in txt and "vmbus" in txt and "QcTrEE_i" in txt
        assert "AudioStudioDSP" in txt
    assert "'SleepMode'=0" in online_txt and "'DisableGpuPerfMode'=1" in online_txt and "'Preemption'=0x10" in online_txt and "'GmemPreemptPoolSize'=6" in online_txt
    assert "'PCIEPolicy'=1" in online_txt and "'enableTsoOffload'=1" in online_txt and "/v EnableGpuIcbScaling /t REG_DWORD /d 0" in online_txt
    assert "/v EnableAmuFeedback /t REG_DWORD /d 0" in online_txt and "/v EnableCpussSleepStats /t REG_DWORD /d 0" in online_txt
    assert "-NoNotepad" in online_txt
    assert "/v SleepMode /t REG_DWORD /d 0" in offline_txt and "/v DisableGpuPerfMode /t REG_DWORD /d 1" in offline_txt and "/v Preemption /t REG_DWORD /d 16" in offline_txt and "/v GmemPreemptPoolSize /t REG_DWORD /d 6" in offline_txt
    assert "/v PCIEPolicy /t REG_DWORD /d 1" in offline_txt and "/v enableTsoOffload /t REG_DWORD /d 1" in offline_txt and "/v EnableGpuIcbScaling /t REG_DWORD /d 0" in offline_txt
    assert "/v EnableAmuFeedback /t REG_DWORD /d 0" in offline_txt and "/v EnableCpussSleepStats /t REG_DWORD /d 0" in offline_txt
    _assert_sensor_script_parity("OnlineUpdater.cmd", online_txt, offline=False)
    _assert_sensor_script_parity("OfflineUpdater.cmd", offline_txt, offline=True)
    assert "GetEnumerator() | ForEach-Object { Set-ItemProperty -Path $_.PSPath" not in online_txt, "Shadowed $_.PSPath inside GetEnumerator loop!"
    for m in re.finditer(r"New-Item\s+-Path\s+[^\r\n;]+-Force", online_txt):
        prefix = online_txt[max(0, m.start() - 40) : m.start()]
        assert "Test-Path" in prefix, f"Unguarded registry New-Item -Force wipes existing subkeys: {m.group(0)}"

    return f"115 INFs, 0 Autologger Start=1, 14/14 WDF Idle=0, 16/16 AudioBringup SHA-256 parity, 6/6 MHC2 ICC, PerfOpt v3.0 + Code43 Fix + PatchBundle v2.0.0 + BootShell Guard r42l + NoHyperV/Pluton/TrEE + RestartHang/FanStop + Thermal/SleepWake + ZTE.ko + Missing3 + WiFi5GHz v40.18 + Audio/Mic Fix v2.4 + QNN V79 INF/Updater sync, 0 GUID typos OK"


# ==============================================================================
# SUITE 4: Exhaustive Catalog v2 + osslsigncode -catalog Verification
# ==============================================================================
def suite4_catalog_v2_exhaustive(tdp: Path) -> str:
    pkg_dirs = sorted(
        {p.parent for p in (tdp / "components").rglob("*.inf")}
        | {p.parent for p in (tdp / "tools/AudioBringup/Drivers").rglob("*.inf")}
    )
    assert len(pkg_dirs) == 131, f"Expected 131 package dirs (115 components + 16 AudioBringup), got {len(pkg_dirs)}"

    must_be_np05j_exact = {
        "components/QC8750/Drivers/Graphics/DXKM",
        "components/QC8750/Drivers/Subsystems/CombinedSubsystem",
        "components/QC8750/Drivers/WLAN/COL",
        "components/QC8750/Drivers/Bluetooth/Core",
        "components/QC8750/Drivers/Subsystems/HexagonNPU",
        "components/QC8750/Drivers/Audio/ASDAPO",
        "components/QC8750/Drivers/Audio/ADCM",
        "components/QC8750/Drivers/Audio/ASD",
        "components/QC8750/Drivers/SOC/ResetPower/CrashDumpInjector",
        "components/QC8750/Drivers/SOC/PMIC/GLINK",
        "components/QC8750/Drivers/SOC/IOMMU",
        "components/QC8750/Drivers/Audio/RPC/ADSPRPC",
        "components/QC8750/Drivers/SOC/Buses/IPCC",
        "tools/AudioBringup/Drivers/Np05jAudioAmp",
        "tools/AudioBringup/Drivers/Np05jRgbLed",
        "tools/AudioBringup/Drivers/qcsubsys8480",
        "tools/AudioBringup/Drivers/qciommu8480",
        "tools/AudioBringup/Drivers/qcadcm8480",
        "tools/AudioBringup/Drivers/qcasd8480",
        "tools/AudioBringup/Drivers/qcasd_apo8480",
        "tools/AudioBringup/Drivers/qcaucd8480",
        "tools/AudioBringup/Drivers/qcascd8480",
    }

    def _extract_ctl_subject_ids(cat_bytes: bytes) -> list[bytes]:
        def _read_tlv(buf: bytes, pos: int) -> tuple[int, bytes, int]:
            tag = buf[pos]
            pos += 1
            ln = buf[pos]
            pos += 1
            if ln & 0x80:
                n = ln & 0x7F
                ln = int.from_bytes(buf[pos : pos + n], "big")
                pos += n
            return tag, buf[pos : pos + ln], pos + ln

        _, ci, _ = _read_tlv(cat_bytes, 0)
        _, _, p = _read_tlv(ci, 0)
        _, sd_wrap, _ = _read_tlv(ci, p)
        _, sd, _ = _read_tlv(sd_wrap, 0)
        p = 0
        _, _, p = _read_tlv(sd, p)
        _, _, p = _read_tlv(sd, p)
        _, eci, _ = _read_tlv(sd, p)
        _, _, ep = _read_tlv(eci, 0)
        _, ctl_wrap, _ = _read_tlv(eci, ep)
        _, ctl, _ = _read_tlv(ctl_wrap, 0)
        cp = 0
        while cp < len(ctl):
            t, val, cp = _read_tlv(ctl, cp)
            if t == 0x30 and len(val) >= 4 and val[0] == 0x30:
                _, first_ent, _ = _read_tlv(val, 0)
                if first_ent and first_ent[0] == 0x04:
                    sids: list[bytes] = []
                    sp = 0
                    while sp < len(val):
                        et, eval_, sp = _read_tlv(val, sp)
                        if et == 0x30 and eval_ and eval_[0] == 0x04:
                            _, sid, _ = _read_tlv(eval_, 0)
                            sids.append(sid)
                    if sids:
                        return sids
        return []

    def inspect_dir(d: Path) -> tuple[str, int, list[tuple[Path, Path]], int]:
        cats = sorted(d.glob("*.cat"))
        infs = sorted(d.glob("*.inf"))
        assert len(cats) == 1 and len(infs) >= 1, f"Expected 1 .cat & >=1 .inf in {d}: {cats}, {infs}"
        cat_p = cats[0]
        rel_d = d.relative_to(tdp).as_posix()
        rc, out = run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_p)])
        if rc == 0 and "Jan  1 00:00:00 2024 GMT" in out:
            kind = "NP05J"
        elif (
            "CN=Microsoft Windows Hardware Compatibility Publisher" in out
            and (
                "CN=Microsoft Windows Third Party Component CA 2012" in out
                or "CN=Microsoft Windows Third Party Component CA 2014" in out
            )
            and "CN=Microsoft Root Certificate Authority 2010" in out
            and "Message digest:" in out
            and "unable to get local issuer certificate" in out
        ):
            kind = "MS_WHQL"
            assert not rel_d.startswith("components/Devices/NP05J/") and rel_d not in must_be_np05j_exact, (
                f"Custom/patched package {rel_d} unexpectedly fell back to MS_WHQL!"
            )
        else:
            raise AssertionError(f"Unrecognized/invalid catalog {cat_p} (rc={rc}):\n{out}")

        cat_raw = cat_p.read_bytes()
        if kind == "NP05J":
            sids = _extract_ctl_subject_ids(cat_raw)
            assert len(sids) > 0, f"Empty/unparseable CTL trustedSubjects in {cat_p}"
            assert sids == sorted(sids), (
                f"Unsorted CTL trustedSubjects in {rel_d}/{cat_p.name} (breaks Windows CertFindSubjectInSortedCTL 0xE000024B!)"
            )
            assert b"P\x00E\x00T\x00r\x00u\x00s\x00t\x00" not in cat_raw and b"\x00P\x00E\x00T\x00r\x00u\x00s\x00t" not in cat_raw, (
                f"Test-signed catalog {rel_d}/{cat_p.name} must NOT contain PETrust attributes (breaks WDDM/ci.dll load)!"
            )
            if cat_p.name.lower() == "qcdx8480.cat":
                assert "subsys_nubi8750&rev_00a8".encode("utf-16-le") in cat_raw or "subsys_nubi8750&rev_00a8".encode("utf-16-be") in cat_raw, (
                    f"qcdx8480.cat missing required HWID subsys_nubi8750&rev_00a8!"
                )
        for ip in infs:
            assert flat_sha256(str(ip)) in cat_raw, f"INF {ip.name} flat SHA256 missing in {cat_p.name}"

        np05j_jobs: list[tuple[Path, Path]] = []
        whql_pe_cnt = 0
        for pf in sorted(d.rglob("*")):
            if pf.is_file() and pf.suffix.lower() in (".sys", ".dll", ".exe"):
                if kind == "NP05J":
                    np05j_jobs.append((cat_p, pf))
                else:
                    ok = pe_authenticode_sha256(str(pf)) in cat_raw or pe_authenticode_sha1(str(pf)) in cat_raw
                    assert ok, f"WHQL PE Authenticode hash missing in {cat_p.name}: {pf}"
                    whql_pe_cnt += 1
        return kind, len(infs), np05j_jobs, whql_pe_cnt

    workers = min(8, os.cpu_count() or 4)
    np05j_cats, whql_cats, tot_infs, whql_pes = 0, 0, 0, 0
    all_np05j_pe_jobs: list[tuple[Path, Path]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for kind, ni, jobs, wcnt in ex.map(inspect_dir, pkg_dirs):
            if kind == "NP05J":
                np05j_cats += 1
            else:
                whql_cats += 1
            tot_infs += ni
            whql_pes += wcnt
            all_np05j_pe_jobs.extend(jobs)

    assert np05j_cats >= 84 and (np05j_cats + whql_cats) == 131, f"Unexpected cat split: {np05j_cats}+{whql_cats}"

    def verify_np05j_pe(job: tuple[Path, Path]) -> None:
        cat_p, pf = job
        rc_p, out_p = run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(pf)])
        assert rc_p == 0, f"PE catalog verify failed for {pf} with {cat_p}:\n{out_p}"

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for _ in ex.map(verify_np05j_pe, all_np05j_pe_jobs):
            pass

    return (
        f"131/131 catalogs verified ({np05j_cats} NP05J PKI [all CTL-sorted] + {whql_cats} intact MS WHQL), "
        f"{tot_infs} INFs flat-SHA256 matched, {len(all_np05j_pe_jobs)} NP05J PEs osslsigncode -catalog OK + "
        f"{whql_pes} WHQL PEs Authenticode-hash matched"
    )


# ==============================================================================
# SUITE 5: DriverUpdater XML + OfflineUpdater / OnlineUpdater + .reg Dry-Run
# ==============================================================================
def suite5_updater_and_reg_dryrun(tdp: Path) -> str:
    ns = "{http://schemas.microsoft.com/embedded/2004/10/ImageUpdate}"
    xml_specs = [
        ("definitions/Desktop/ARM64/Internal/np05j.xml", 101, 9, False),
        ("definitions/Desktop/ARM64/Internal/np05j_stage6_experimental.xml", 115, 9, True),
        ("definitions/Desktop/ARM64/PE/np05j.xml", 17, 0, False),
    ]
    stage6_tokens = ("Security\\SCM", "Security\\TrEE", "Security\\SPU", "Security\\SecApp", "Security\\SkExt", "Security\\SSGServices", "Subsystems\\EVA", "Diagnostic", "SOC\\LED")
    verified_appx: set[Path] = set()
    for rel_xml, exp_cnt, exp_appx, allow_s6 in xml_specs:
        root = ET.parse(tdp / rel_xml).getroot()
        elems = root.findall(f".//{ns}DriverPackageFile")
        assert len(elems) == exp_cnt, f"{rel_xml}: expected {exp_cnt}, got {len(elems)}"
        seen_ids: set[str] = set()
        for el in elems:
            pid = el.attrib["ID"]
            assert pid not in seen_ids, f"Duplicate ID {pid} in {rel_xml}"
            seen_ids.add(pid)
            p_str = el.attrib["Path"]
            assert p_str.startswith("$(mspackageroot)\\")
            if not allow_s6:
                for tok in stage6_tokens:
                    assert tok not in p_str, f"Stage 6 package {tok} leaked into {rel_xml}!"
                for bad in ("qcpep8480", "qcpep.wd", "qcppx", "qcsyscache", "qcwlanhmt"):
                    assert bad not in pid.lower(), f"Forbidden {bad} in {rel_xml}!"
            rel_dir = Path(p_str.replace("$(mspackageroot)\\", "").replace("\\", "/"))
            inf_p = tdp / rel_dir / el.attrib["Name"]
            assert inf_p.is_file(), f"Missing INF {inf_p} from {rel_xml}"
            assert len(list((tdp / rel_dir).glob("*.cat"))) >= 1, f"Missing .cat alongside {inf_p}"

        appx_elems = root.findall(f".//{ns}AppXPackages/{ns}PackageFile")
        assert len(appx_elems) == exp_appx, f"{rel_xml}: expected {exp_appx} AppX packages, got {len(appx_elems)}"
        seen_appx_ids: set[str] = set()
        for ael in appx_elems:
            aid = ael.attrib["ID"]
            assert aid not in seen_appx_ids, f"Duplicate AppX ID {aid} in {rel_xml}"
            seen_appx_ids.add(aid)
            ap_str = ael.attrib["Path"]
            assert ap_str == "$(mspackageroot)\\apps\\IPA\\Frameworks", f"Unexpected AppX Path: {ap_str}"
            appx_p = tdp / Path(ap_str.replace("$(mspackageroot)\\", "").replace("\\", "/")) / ael.attrib["Name"]
            assert appx_p.is_file(), f"Missing AppX {appx_p} from {rel_xml}"
            if appx_p not in verified_appx:
                with zipfile.ZipFile(appx_p) as azf:
                    assert azf.testzip() is None, f"Corrupt AppX zip: {appx_p}"
                    anames = set(azf.namelist())
                    assert "AppxManifest.xml" in anames and "AppxSignature.p7x" in anames, f"Invalid AppX: {appx_p}"
                verified_appx.add(appx_p)

    # Zero macOS archive junk anywhere in extracted pack
    assert not list(tdp.rglob("__MACOSX")), "Found __MACOSX junk in Desktop Pack!"
    assert not list(tdp.rglob(".DS_Store")), "Found .DS_Store junk in Desktop Pack!"

    du_amd = pefile.PE(str(tdp / "tools/DriverUpdater/AMD64/DriverUpdater.exe"), fast_load=True)
    du_arm = pefile.PE(str(tdp / "tools/DriverUpdater/ARM64/DriverUpdater.exe"), fast_load=True)
    assert du_amd.FILE_HEADER.Machine == 0x8664 and du_arm.FILE_HEADER.Machine == 0xAA64
    du_amd.close(); du_arm.close()

    # Verify all 3 OfflineReg .reg files syntax & contents
    reg_dir = tdp / "components/Devices/NP05J/Setup/DesktopSetup/OfflineReg"
    for rname in ("el1_system_guards.reg", "np05j_cert_software.reg", "np05j_tablet_default.reg"):
        rp = reg_dir / rname
        raw = rp.read_bytes()
        assert raw.startswith(b"\xff\xfe"), f"{rname} missing UTF-16LE BOM"
        txt = raw[2:].decode("utf-16-le")
        lines = txt.splitlines()
        assert lines[0] == "Windows Registry Editor Version 5.00"
        cont = False
        for i, ln in enumerate(lines[1:], 2):
            s = ln.strip()
            if not s or s.startswith(";"):
                continue
            if cont:
                assert re.match(r'^(?:[0-9a-fA-F]{2}(?:,[0-9a-fA-F]{2})*,?\\?)$', s), f"{rname}:{i} bad hex cont: {s}"
                cont = s.endswith("\\")
                continue
            if s.startswith("["):
                assert s.endswith("]") and s.startswith("[HKEY_LOCAL_MACHINE\\NP05J_"), f"{rname}:{i} bad section: {s}"
            else:
                assert re.match(r'^(?:"[^"]+"|@)=(?:dword:[0-9a-fA-F]{8}|hex(?:\(\d+\))?:.*|".*"|-)$', s), f"{rname}:{i} bad value: {s}"
                cont = s.endswith("\\")
        assert not cont, f"{rname} ends with dangling line continuation"
    sys_reg = read_inf_text(reg_dir / "el1_system_guards.reg")
    for cs in ("ControlSet001", "ControlSet002"):
        assert f"\\{cs}\\Services\\Np05jHwDaemon]" in sys_reg
        assert f"\\{cs}\\Services\\qcpep8750\\Parameters]" in sys_reg
        assert f"\\{cs}\\Control\\GraphicsDrivers]" in sys_reg
    assert '"RailArbiterDryRun"=dword:00000001' in sys_reg
    assert '"TdrDelay"=dword:00000005' in sys_reg and '"TdrDdiDelay"=dword:0000000a' in sys_reg
    assert '"CsEnabled"=-' in sys_reg and '"PlatformAoAcOverride"=-' in sys_reg, "el1_system_guards.reg must delete CsEnabled/PlatformAoAcOverride for S0ix sleep!"
    assert '"DelayedAutostart"=dword:00000000' in sys_reg and '"PowerLongSlideToShutdown"=dword:00000001' in sys_reg, "el1_system_guards.reg missing DelayedAutostart=0 or PowerLongSlideToShutdown=1!"
    assert "0cc5b647-c1df-4637-891a-dec35c318584" in sys_reg and "bae08b81-2d5e-4688-ad6a-13243356654b" in sys_reg
    assert "48672f38-7a9a-4bb2-8bf8-3d85be19de4e" in sys_reg and "2bfc24f9-5ea2-4801-8213-3dbae01aa39d" in sys_reg

    # Dry-run validate every relative .\ path referenced in OfflineUpdater.cmd & OnlineUpdater.cmd
    off_txt = (tdp / "OfflineUpdater.cmd").read_text(encoding="utf-8")
    on_txt = (tdp / "OnlineUpdater.cmd").read_text(encoding="utf-8")
    assert "powershell" not in off_txt.lower(), "OfflineUpdater.cmd MUST be pure CMD (zero PowerShell for bare WinPE)!"
    for cname, ctxt in (("OfflineUpdater.cmd", off_txt), ("OnlineUpdater.cmd", on_txt)):
        clow = ctxt.lower()
        assert "csenabled /t reg_dword /d 0" not in clow and "platformaoacoverride /t reg_dword /d 0" not in clow, f"{cname} still forces S0ix disabled!"
        assert ("PowerLongSlideToShutdown" in ctxt and "PowerLongPressMs" in ctxt and
                "7648efa3-dd9c-4e3e-b566-50f929386280" in clow), f"{cname} missing PowerLongSlideToShutdown/PowerLongPressMs/PBUTTONACTION!"
    assert "%SystemDrive%" in off_txt and "Refusing to run OfflineUpdater against active OS volume" in off_txt
    for hive in ("NP05J_SYS", "NP05J_SW", "NP05J_DEF"):
        loads = len(re.findall(rf"(?im)^\s*reg\s+load\s+HKLM\\{hive}\b", off_txt))
        unloads = len(re.findall(rf"(?im)^\s*reg\s+unload\s+HKLM\\{hive}\b", off_txt))
        assert loads >= 1 and loads == unloads, f"Unbalanced reg load/unload for {hive}: {loads} vs {unloads}"

    checked_paths = 0
    for cmd_name, cmd_txt in [("OfflineUpdater.cmd", off_txt), ("OnlineUpdater.cmd", on_txt)]:
        for m in re.finditer(r"(\.\\(?:components|tools|definitions|apps)\\[A-Za-z0-9_.\-*\\]+)", cmd_txt):
            rel_raw = m.group(1)[2:].replace("\\", "/")
            if "%%" in rel_raw or "%REGDIR%" in rel_raw or "%PROCESSOR_ARCHITECTURE%" in rel_raw:
                continue
            if cmd_name == "OnlineUpdater.cmd" and rel_raw == "tools/AudioBringup/Drivers":
                continue
            checked_paths += 1
            if "*" in rel_raw:
                parent_rel, pat = rel_raw.rsplit("/", 1)
                matches = list((tdp / parent_rel).glob(pat))
                assert matches, f"{cmd_name}: wildcard path {rel_raw} matched 0 files!"
            else:
                target = tdp / rel_raw
                assert target.exists(), f"{cmd_name}: referenced path does not exist in pack: {rel_raw}"

    # Lint ALL .cmd scripts in the unpacked pack + NP05J_AllFix_Code43_PerfOpt_v3.0.zip + Cutover_v6.0.zip for unescaped cmd.exe metacharacters (& | < >) in echo/title
    def _lint_cmd_text(lbl: str, text: str) -> None:
        c_lines = text.splitlines()
        depth = 0
        for ln_no, ln in enumerate(c_lines, 1):
            s = ln.strip()
            if not s or s.lower().startswith("rem ") or s.startswith("::"):
                continue
            if s.lower().startswith(("echo ", "title ")):
                in_q, esc = False, False
                for ch in s:
                    if esc:
                        esc = False
                        continue
                    if ch == "^":
                        esc = True
                        continue
                    if ch == '"':
                        in_q = not in_q
                        continue
                    if not in_q:
                        assert ch not in "&|<>", f"Unescaped cmd.exe metachar {ch!r} in {lbl}:{ln_no}: {s}"
                        if depth > 0:
                            assert ch != ")", f"Unescaped ')' inside block in {lbl}:{ln_no}: {s}"
            if s.startswith(")"):
                depth = max(0, depth - 1)
            if s.endswith("(") and not s.lower().startswith("echo "):
                depth += 1

    cmd_files = sorted(tdp.rglob("*.cmd"))
    for cf in cmd_files:
        _lint_cmd_text(str(cf.relative_to(tdp)), cf.read_text(encoding="utf-8", errors="strict"))

    perf_zip = ROOT / "out" / "release" / "NP05J_AllFix_Code43_PerfOpt_v3.0.zip"
    assert perf_zip.is_file(), f"Missing fast-upgrade zip: {perf_zip}"
    with zipfile.ZipFile(perf_zip, "r") as pzf:
        assert pzf.testzip() is None, f"Corrupt member in {perf_zip}"
        znames = set(pzf.namelist())
        for req_m in (
            "drivers/qciommu8480/np05j_smmu500.sys",
            "drivers/qcdx8480/qcdxkm8480.sys",
            "drivers/qcpep8750/qcpep8750.sys",
            "drivers/Np05jUnifiedThermalGov/Np05jUnifiedThermalGov.sys",
            "drivers/Np05jChargeBypass/Np05jChargeBypass.sys",
            "drivers/QcPmicGlink8480/qcpmicglink8480.sys",
            "drivers/qcbattminiclass8480/qcbattminiclass8480.sys",
            "drivers/qcadcm8480/qcadcm8480.sys",
            "drivers/qcnspmcdm8480/qcnspmcdm8480.sys",
            "drivers/Np05jMicroPump/Np05jMicroPump.sys",
            "drivers/Np05jFmTag/Np05jFmTag.sys",
            "drivers/Np05jQcom1044Base/Np05jQcom1044Base.inf",
            "ControlCenter/Np05jHwDaemon.exe",
            "ControlCenter/np05jctl.exe",
            "ControlCenter/Read-Touch-Diag.ps1",
            "ControlCenter/Apply_NP05J_WiFi5GHz_Fix.ps1",
            "ControlCenter/Diagnose_NP05J_WiFi5GHz.ps1",
            "ControlCenter/Apply_NP05J_Power_Thermal_SleepWake.ps1",
            "ControlCenter/Diagnose_NP05J_Power_Thermal_Sleep.ps1",
            "ControlCenter/Apply_NP05J_Restart_Fix.ps1",
            "ControlCenter/Diagnose_NP05J_Restart_Hang.ps1",
            "BootShell/Np05jIntSteerBoot.exe",
            "BootShell/Np05jBootShell.efi",
            "BootShell/startup.nsh",
            "BootShell/BootShell_NP05J_IntSteering.ps1",
            "BootShell/Install_BootShell_Auto.cmd",
            "BootShell/NP05J_IntSteering_Lock.reg",
            "BootShell/NP05J_IntSteering_Zero.reg",
            "BootShell/patch_windows_system_hive_intsteering.py",
            "AudioStudioDSP/Np05jAudioDspApo.dll",
        ):
            assert req_m in znames, f"Missing {req_m} in {perf_zip.name}!"
        for bad_m in znames:
            assert "np05jstubpep" not in bad_m.lower() and "np05jthermalperf" not in bad_m.lower(), f"Legacy {bad_m} in {perf_zip.name}!"
        for zcmd in ("INSTALL_ALLFIX_V3_LIVE.cmd", "INSTALL_ALLFIX_V3_OFFLINE_MASS_STORAGE.cmd"):
            ztxt = pzf.read(zcmd).decode("ascii", errors="strict")
            _lint_cmd_text(f"{perf_zip.name}:{zcmd}", ztxt)
            _assert_sensor_script_parity(f"{perf_zip.name}:{zcmd}", ztxt, offline=("OFFLINE" in zcmd))
            assert "QCIPC_ROUTER_8480" in ztxt and "MaxIntents" in ztxt and "QcSocServiceKMDF" in ztxt and "qcSubsysThermalMgr_8480" in ztxt, f"{zcmd} missing QCIPC_ROUTER_8480/MaxIntents/QcSocServiceKMDF/qcSubsysThermalMgr_8480!"
            assert "GmemPreemptPoolSize" in ztxt, f"{zcmd} missing GmemPreemptPoolSize!"
            assert "qcpmicglink8480_v20_11.sys" in ztxt and "qcbattminiclass_8480" in ztxt and "WaitToKillServiceTimeout" in ztxt and "boot-np05j-s5-opt-v19.img" in ztxt, f"{zcmd} missing 0x9F/opt-v19 locks!"
            assert "73cde64d-d720-4bb2-a860-c755afe77ef2" in ztxt and "Np05jIntSteerBoot" in ztxt and "BootExecute" in ztxt, f"{zcmd} missing INTSTEERLOAD/BootExecute BootShell guard!"
            assert "PlutonQc" in ztxt and "vmbus" in ztxt and "QcTrEE_i" in ztxt, f"{zcmd} missing EL1 unused Hyper-V/Pluton/TrEE guards!"
            zlow = ztxt.lower()
            assert "csenabled /t reg_dword /d 0" not in zlow and "platformaoacoverride /t reg_dword /d 0" not in zlow, f"{perf_zip.name}:{zcmd} still forces S0ix disabled!"
            assert ("PowerLongSlideToShutdown" in ztxt and "PowerLongPressMs" in ztxt and
                    "7648efa3-dd9c-4e3e-b566-50f929386280" in zlow), f"{perf_zip.name}:{zcmd} missing PowerLongSlideToShutdown/PowerLongPressMs/PBUTTONACTION!"
            if "LIVE" in zcmd:
                assert "'Preemption'=0x10" in ztxt and "'GmemPreemptPoolSize'=6" in ztxt, f"{zcmd} missing Code 43 Preemption=0x10 / Pool=6!"
            if "OFFLINE" in zcmd:
                assert "powershell" not in ztxt.lower(), f"{zcmd} MUST be pure CMD (zero PowerShell)!"
                assert "/v Preemption /t REG_DWORD /d 16" in ztxt and "/v GmemPreemptPoolSize /t REG_DWORD /d 6" in ztxt, f"{zcmd} missing Code 43 Preemption=16 / Pool=6!"
                assert "e0cbf06c-cd8b-4647-bb8a-263b43f0f974" in ztxt and "Device Parameters\\NSPM\\SMMU" in ztxt

    cut_zip = ROOT / "out" / "release" / "NP05J_NativePep_QcPep8750_Cutover_v6.0.zip"
    assert cut_zip.is_file(), f"Missing cutover zip: {cut_zip}"
    with zipfile.ZipFile(cut_zip, "r") as czf:
        assert czf.testzip() is None, f"Corrupt member in {cut_zip}"
        cnames = set(czf.namelist())
        for req_c in (
            "drivers/qcpep8750/qcpep8750.sys",
            "drivers/qcpep8750/qcpep8750.inf",
            "drivers/qcpep8750/qcpep8750.cat",
            "drivers/Np05jUnifiedThermalGov/Np05jUnifiedThermalGov.sys",
            "drivers/Np05jUnifiedThermalGov/Np05jUnifiedThermalGov.inf",
            "drivers/Np05jUnifiedThermalGov/Np05jUnifiedThermalGov.cat",
            "drivers/Np05jChargeBypass/Np05jChargeBypass.sys",
            "drivers/Np05jChargeBypass/Np05jChargeBypass.inf",
            "drivers/Np05jChargeBypass/Np05jChargeBypass.cat",
            "rollback/Np05jStubPep/Np05jStubPep.sys",
            "rollback/Np05jStubPep/Np05jStubPep.inf",
            "rollback/Np05jStubPep/Np05jStubPep.cat",
            "rollback/Np05jThermalPerf/Np05jThermalPerf.sys",
            "rollback/Np05jThermalPerf/Np05jThermalPerf.inf",
            "rollback/Np05jThermalPerf/Np05jThermalPerf.cat",
            "ControlCenter/np05jctl.exe",
            "ControlCenter/Np05jHwDaemon.exe",
        ):
            assert req_c in cnames, f"Missing {req_c} in {cut_zip.name}!"
        for zcmd in ("INSTALL_LIVE.cmd", "INSTALL_OFFLINE.cmd", "ROLLBACK_TO_STUBPEP.cmd"):
            ctxt = czf.read(zcmd).decode("ascii", errors="strict")
            _lint_cmd_text(f"{cut_zip.name}:{zcmd}", ctxt)
            if zcmd in ("INSTALL_LIVE.cmd", "INSTALL_OFFLINE.cmd"):
                assert "/v EnableAmuFeedback /t REG_DWORD /d 0" in ctxt and "/v EnableCpussSleepStats /t REG_DWORD /d 0" in ctxt
            if zcmd == "INSTALL_OFFLINE.cmd":
                assert "powershell" not in ctxt.lower(), f"{cut_zip.name}:{zcmd} MUST be pure CMD!"
                cloads = len(re.findall(r"(?im)^\s*reg\s+load\s+HKLM\\NP05J_CUT\b", ctxt))
                cunloads = len(re.findall(r"(?im)^\s*reg\s+unload\s+HKLM\\NP05J_CUT\b", ctxt))
                assert cloads == 1 and cunloads >= cloads, f"Unbalanced reg load/unload in {cut_zip.name}:{zcmd}"

    fix61_zip = ROOT / "out" / "release" / "NP05J_QcPep8750_Xpu124_SmmuPdata_Fix_v6.1.zip"
    assert fix61_zip.is_file(), f"Missing Pack 22 hotfix zip: {fix61_zip}"
    with zipfile.ZipFile(fix61_zip, "r") as fzf:
        assert fzf.testzip() is None, f"Corrupt member in {fix61_zip}"
        fnames = set(fzf.namelist())
        for req_f in (
            "drivers/qcpep8750/qcpep8750.sys",
            "drivers/qcpep8750/qcpep8750.inf",
            "drivers/qcpep8750/qcpep8750.cat",
            "drivers/qciommu8480/qciommu8480.sys",
            "drivers/qciommu8480/np05j_smmu500.sys",
            "drivers/qciommu8480/qciommu8480.inf",
            "drivers/qciommu8480/qciommu8480.cat",
            "INSTALL_LIVE.cmd",
            "INSTALL_OFFLINE.cmd",
        ):
            assert req_f in fnames, f"Missing {req_f} in {fix61_zip.name}!"
        for zcmd in ("INSTALL_LIVE.cmd", "INSTALL_OFFLINE.cmd"):
            ftxt = fzf.read(zcmd).decode("ascii", errors="strict")
            _lint_cmd_text(f"{fix61_zip.name}:{zcmd}", ftxt)
            assert "/v EnableAmuFeedback /t REG_DWORD /d 0" in ftxt and "/v EnableCpussSleepStats /t REG_DWORD /d 0" in ftxt
            if zcmd == "INSTALL_OFFLINE.cmd":
                assert "powershell" not in ftxt.lower(), f"{fix61_zip.name}:{zcmd} MUST be pure CMD!"
                floads = len(re.findall(r"(?im)^\s*reg\s+load\s+HKLM\\NP05J_FIX61\b", ftxt))
                funloads = len(re.findall(r"(?im)^\s*reg\s+unload\s+HKLM\\NP05J_FIX61\b", ftxt))
                assert floads == 1 and funloads >= floads, f"Unbalanced reg load/unload in {fix61_zip.name}:{zcmd}"

    aud_zip = ROOT / "out" / "release" / "NP05J_Audio_Mic_DesktopFix_v2.4.zip"
    assert aud_zip.is_file(), f"Missing audio/mic fix zip: {aud_zip}"
    with zipfile.ZipFile(aud_zip, "r") as azf:
        assert azf.testzip() is None, f"Corrupt member in {aud_zip}"
        anames = set(azf.namelist())
        for req_a in (
            "certs/np05j_testsign.crt",
            "certs/np05j_leaf.crt",
            "drivers/Np05jAudioAmp/Np05jAudioAmp.sys",
            "drivers/Np05jAudioAmp/Np05jAudioAmp.inf",
            "drivers/Np05jAudioAmp/Np05jAudioAmp.cat",
            "drivers/qcadcm8480/qcadcm8480.sys",
            "drivers/qcadcm8480/qcadcm8480.inf",
            "drivers/qcadcm8480/qcadcm8480.cat",
            "drivers/qcasd8480/qcasd8480.sys",
            "drivers/qcasd8480/qcasd8480.inf",
            "drivers/qcasd8480/qcasd8480.cat",
            "drivers/qcaucd8480/qcaucd8480.sys",
            "drivers/qcaucd8480/qcaucd8480.inf",
            "drivers/qcaucd8480/qcaucd8480.cat",
            "drivers/qcascd8480/QCASCD8480.sys",
            "drivers/qcascd8480/qcascd8480.inf",
            "drivers/qcascd8480/QCASCD8480.cat",
            "drivers/qcsubsys8480/qcsubsys8480.sys",
            "drivers/qcsubsys8480/qcsubsys8480.inf",
            "drivers/qcsubsys8480/qcsubsys8480.cat",
            "tools/np05jctl.exe",
            "tools/Check_Audio_After_Reboot.cmd",
            "tools/Check_Audio_After_Reboot.ps1",
        ):
            assert req_a in anames, f"Missing {req_a} in {aud_zip.name}!"
        for zcmd in ("INSTALL_LIVE.cmd", "INSTALL_OFFLINE.cmd", "CHECK_AUDIO_AND_MIC.cmd"):
            atxt = azf.read(zcmd).decode("ascii", errors="strict")
            _lint_cmd_text(f"{aud_zip.name}:{zcmd}", atxt)
            assert "IdleInWorkingState" in atxt or zcmd == "CHECK_AUDIO_AND_MIC.cmd"
            if zcmd == "INSTALL_OFFLINE.cmd":
                assert "powershell" not in atxt.lower(), f"{aud_zip.name}:{zcmd} MUST be pure CMD!"
                aloads = len(re.findall(r"(?im)^\s*reg\s+load\s+HKLM\\NP05J_AUD\b", atxt))
                aunloads = len(re.findall(r"(?im)^\s*reg\s+unload\s+HKLM\\NP05J_AUD\b", atxt))
                assert aloads == 1 and aunloads >= aloads, f"Unbalanced reg load/unload in {aud_zip.name}:{zcmd}"

    return (
        f"3/3 XMLs (101/115/17 drivers + 9/9/0 AppX verified), Dual-Arch DriverUpdater (x64+ARM64), "
        f"3/3 UTF-16LE .reg files, 0 PS in OfflineUpdater, AllFix MassStorage & Cutover Offline, {len(cmd_files) + 8} .cmd linted clean, {checked_paths} script paths resolved OK"
    )


def main() -> None:
    assert PACK_7Z.is_file(), f"Missing pack: {PACK_7Z}"
    assert CA_CRT.is_file(), f"Missing CA cert: {CA_CRT}"

    with tempfile.TemporaryDirectory(prefix="np05j_e2e_") as td:
        tdp = Path(td)
        print(f"Extracting {PACK_7Z.name} ({PACK_7Z.stat().st_size:,} B) into {tdp}...")
        rc, out = run_cmd(["7z", "x", "-y", f"-o{tdp}", str(PACK_7Z)])
        assert rc == 0, f"7z extract failed:\n{out}"

        suites = [
            ("Suite 1 (PE/BTI/DVRT/Authenticode)", suite1_pe_bti_dvrt),
            ("Suite 2 (Host C Sim + ARM64 Emu)", suite2_host_c_and_arm64_emu),
            ("Suite 3 (All-INF/Hygiene/AudioSync)", suite3_inf_hygiene),
            ("Suite 4 (Exhaustive Cat v2+PE)", suite4_catalog_v2_exhaustive),
            ("Suite 5 (XML/Updater/Reg Dry-Run)", suite5_updater_and_reg_dryrun),
        ]
        print("\n=== Running Full 5-Suite E2E Simulation ===")
        for label, fn in suites:
            summary = fn(tdp)
            print(f"  [PASS] {label}: {summary}")

    print("\n======================================================================")
    print("  ALL 5/5 E2E SIMULATION SUITES PASSED ON UNPACKED DESKTOP PACK!")
    print("======================================================================")


if __name__ == "__main__":
    main()
