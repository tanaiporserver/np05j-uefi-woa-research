#!/usr/bin/env python3
"""
build_npu_v79_from_rom.py — Build complete, exact-build-matched (v2.28.2.241116104011_103376)
SM8750 / SM8750P Hexagon V79 QNN HTP Runtime for Windows 11 ARM64 (NP05J):

  Sources (100% exact QAIRT build v2.28.2.241116104011_103376):
    1. Authentic NP05J ROM vendor.img:/lib/rfsa/adsp/libQnnHtpV79Skel.so (EM_QDSP6, e_flags=0x79)
       + vendor.img:/lib64/libQnnHtpV79.so (EM_QDSP6, e_flags=0x79)
    2. Official Microsoft PyPI onnxruntime_qnn-1.20.1-cp311-cp311-win_arm64.whl (v2.28.2.241116104011_103376):
       - QnnHtpV73Stub.dll -> adapted cleanly to QnnHtpV79Stub.dll (ARM64 McdmTransport, 0 CRC32 mismatch, exact 13 exports)
       - QnnHtp.dll        -> 3 surgical, 100% Capstone-verified V79/SM8750P patches:
           [P1] RVA 0x04DD30: b.ne #0x4dd50 -> b #0x4dd50 (removes "SM8750 hexagon v79 not enabled" gate)
           [P2] RVA 0x03609C -> .text slack 0x13AD90: maps custom arch 0x4f (V79) -> SoC model 0x45 (SM8750)
           [P3] RVA 0x0E05F4 -> .text slack 0x13ADB0: maps SocId 639 (0x27F SM8750P) -> 618 (0x26A SM8750)
       - QnnHtpPrepare.dll (native SM8750/SM8750P + pack_4bit_weights_v79 built-in!)
       - QnnSystem.dll

  Outputs:
    - Syncs libQnnHtpV79Skel.so into Stage4_SubsysPilAudioPower/qcnspmcdm8480/CDSP/ & rebuilds qcnspmcdm8480.cat
    - Builds out/release/NP05J_NPU_HexagonV79_QNN_Runtime_v2.28.2.zip (Live Windows + USB Mass Storage Offline!)
"""
import hashlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
ROM_V79 = ROOT / "extracted" / "qnn_v79_rom"
ORT_120_WHL = Path("/home/antigravity/.gemini/antigravity-cli/brain/baad7678-19d0-4913-8f09-90d6659f3e71/scratch/ort_qnn_1.20.1.whl")
NPU_STAGE = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower" / "qcnspmcdm8480"
OUT_BUILD = ROOT / "out" / "npu_v79_runtime_build"
OUT_RELEASE = ROOT / "out" / "release"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def enc_b(src_rva: int, dst_rva: int) -> int:
    diff = dst_rva - src_rva
    assert diff % 4 == 0
    imm = diff >> 2
    assert -(1 << 25) <= imm < (1 << 25), f"b out of 26-bit range: {src_rva:#x} -> {dst_rva:#x}"
    return 0x14000000 | (imm & 0x03FFFFFF)


def enc_bl(src_rva: int, dst_rva: int) -> int:
    return enc_b(src_rva, dst_rva) | 0x80000000


def enc_bcond(src_rva: int, dst_rva: int, cond: int) -> int:
    diff = dst_rva - src_rva
    assert diff % 4 == 0
    imm = diff >> 2
    assert -(1 << 18) <= imm < (1 << 18), f"b.cond out of 19-bit range: {src_rva:#x} -> {dst_rva:#x}"
    return 0x54000000 | ((imm & 0x7FFFF) << 5) | (cond & 0xF)


def verify_v79_elf(p: Path) -> None:
    hdr = p.read_bytes()[:52]
    assert hdr[:4] == b"\x7fELF", f"Not ELF: {p}"
    e_mach = struct.unpack_from("<H", hdr, 18)[0]
    e_flags = struct.unpack_from("<I", hdr, 36)[0]
    assert e_mach == 164 and (e_flags & 0xFF) == 0x79, f"Not Hexagon V79: mach={e_mach}, flags={e_flags:#x}"
    assert b"v2.28.2.241116104011_103376" in p.read_bytes(), f"Unexpected build ID in {p.name}"
    print(f"  [ELF OK] {p.name}: EM_QDSP6 (164), e_flags={e_flags:#x} (Hexagon V79), v2.28.2.241116104011_103376, {p.stat().st_size:,} B")


def sign_pe_leaf(src_unsigned: Path, dst_signed: Path, desc: str) -> None:
    ca_crt = CERT_DIR / "np05j_testsign.crt"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    if dst_signed.exists():
        dst_signed.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(chain_pem), "-key", str(leaf_key),
        "-h", "sha256", "-st", "1704067200",
        "-n", desc,
        "-in", str(src_unsigned), "-out", str(dst_signed),
    ])
    v = run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(dst_signed)])
    assert "Jan  1 00:00:00 2024 GMT" in v
    pe = pefile.PE(str(dst_signed), fast_load=False)
    assert pe.verify_checksum(), f"CheckSum failed on {dst_signed.name}"
    pe.close()


def build_qnn_htp_v79_dll(raw_qnn_htp: bytes, out_dll: Path) -> None:
    print("\n=== [1/3] Patching & signing QnnHtp.dll (v2.28.2.241116104011_103376 -> SM8750/SM8750P Hexagon V79 Unlock) ===")
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        in_p = tdp / "QnnHtp.orig.dll"
        stripped = tdp / "QnnHtp.stripped.dll"
        patched = tdp / "QnnHtp.patched.dll"
        in_p.write_bytes(raw_qnn_htp)
        res = subprocess.run(["osslsigncode", "remove-signature", "-in", str(in_p), "-out", str(stripped)], capture_output=True)
        buf = bytearray((stripped if res.returncode == 0 else in_p).read_bytes())

        pe = pefile.PE(data=bytes(buf), fast_load=False)
        base = pe.OPTIONAL_HEADER.ImageBase

        def r2f(rva: int) -> int:
            off = pe.get_offset_from_rva(rva)
            assert off is not None
            return off

        # Verify .text tail slack 0x13AD90..0x13ADC8 is clean zeroed memory & zero reloc overlap
        CAVE_P2 = 0x13AD90
        CAVE_P3 = 0x13ADB8
        assert all(b == 0 for b in buf[r2f(CAVE_P2):r2f(CAVE_P2) + 0x40]), ".text slack not zero!"

        relocs = set()
        if hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
            for blk in pe.DIRECTORY_ENTRY_BASERELOC:
                for e in blk.entries:
                    relocs.add(e.rva)

        # Build caves
        # [P2] Custom arch switch: handle both V73 (0x49->0x3c) and V79 (0x4f->0x45 SM8750)
        # Note: use short inverted b.cond (+8) + 26-bit b because 0x13AD90 -> 0x360D0 exceeds 19-bit b.cond range (+/-1 MiB)!
        p2_words = [
            0x7101245F,                                # +0x00: cmp w2, #0x49 (V73)
            enc_bcond(CAVE_P2 + 4, CAVE_P2 + 12, 1),   # +0x04: b.ne +8 (0x13ad9c)
            enc_b(CAVE_P2 + 8, 0x360D0),               # +0x08: b 0x360d0 (X1E80100)
            0x71013C5F,                                # +0x0C: cmp w2, #0x4f (V79)
            enc_bcond(CAVE_P2 + 16, CAVE_P2 + 24, 0),  # +0x10: b.eq +8 (0x13ada8)
            enc_b(CAVE_P2 + 20, 0x360A4),              # +0x14: b 0x360a4 (Unsupported HTP Arch)
            0x528008A1,                                # +0x18: mov w1, #0x45 (SM8750)
            0xAA1603E0,                                # +0x1C: mov x0, x22
            enc_bl(CAVE_P2 + 32, 0x77D08),             # +0x20: bl 0x77d08
            enc_b(CAVE_P2 + 36, 0x3611C),              # +0x24: b 0x3611c
        ]
        assert CAVE_P2 + len(p2_words) * 4 == CAVE_P3
        # [P3] SocId lookup 0x0E05F4: map SM8750P (639=0x27F) -> SM8750 (618=0x26A)
        p3_words = [
            0x7109FC3F,                                # +0x00: cmp w1, #0x27f (SM8750P = 639)
            0x52804D48,                                # +0x04: mov w8, #0x26a (SM8750  = 618)
            0x1A810114,                                # +0x08: csel w20, w8, w1, eq
            enc_b(CAVE_P3 + 12, 0x0E05F8),             # +0x0C: b 0xe05f8
        ]

        patches = [
            # [P1] Bypass artificial "SM8750 hexagon v79 not enabled" check at 0x04DD30
            (0x04DD30, 0x54000101, enc_b(0x04DD30, 0x04DD50), "P1: bypass SM8750 V79 disabled gate"),
            # [P2] Redirect custom arch > 0x45 check to V73+V79 cave
            (0x03609C, 0x7101245F, enc_b(0x03609C, CAVE_P2),  "P2: branch to V73+V79 custom arch cave"),
            # [P3] Map SM8750P (639) -> SM8750 (618) in SocId lookup
            (0x0E05F4, 0x2A0103F4, enc_b(0x0E05F4, CAVE_P3),  "P3: branch to SM8750P->SM8750 SocId cave"),
            # [P4] Fix GetWindowsSocId() on NP05J UEFI (PPTT rev3 has no Type-2 ID node -> returned 0!):
            #      Match FACP.OemRevision == 0x8750 (NP05J Pakala) -> return SocId 618 (0x26A = SM8750)!
            (0x0EA5CC, 0x52903009, 0x5290EA09,                "P4a: GetWindowsSocId FACP OemRev 0x8180 -> 0x8750"),
            (0x0EA5E0, 0x528032A0, 0x52804D40,                "P4b: GetWindowsSocId return 0x195 -> 0x26a (618 SM8750)"),
            # [P5] Skip doubled '.so?qnn_skel_handle_invoke&_modver=1.0&_dom=' append fallthrough when ADSP_LIBRARY_PATH is set
            (0x00F700, 0xF9409748, enc_b(0x00F700, 0x00F86C), "P5: skip doubled QnnHtpV79Skel URI append at 0x00F700 -> 0x00F86C"),
        ]
        for i, w in enumerate(p2_words):
            patches.append((CAVE_P2 + i * 4, 0, w, f"P2 cave+{i*4:#x}"))
        for i, w in enumerate(p3_words):
            patches.append((CAVE_P3 + i * 4, 0, w, f"P3 cave+{i*4:#x}"))

        for rva, exp, new, lbl in patches:
            for rr in range(rva, rva + 4):
                assert rr not in relocs, f"Reloc overlap at {rr:#x} ({lbl})"
            o = r2f(rva)
            cur = struct.unpack_from("<I", buf, o)[0]
            assert cur == exp, f"{lbl} @ {rva:#x}: expected {exp:#010x}, got {cur:#010x}"
            struct.pack_into("<I", buf, o, new)

        # Bump .text Misc_VirtualSize so Windows loader maps 0x13AD90..0x13ADC8 cleanly
        tsec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"][0]
        new_vsz = 0x139DC8  # VA 0x1000 + 0x139DC8 = 0x13ADC8 <= RawSz 0x139E00
        assert new_vsz <= tsec.SizeOfRawData
        struct.pack_into("<I", buf, tsec.get_file_offset() + 8, new_vsz)
        pe.close()

        # Verify Capstone disassembly of all 5 patch sites + exact branch target assertions
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        pe2 = pefile.PE(data=bytes(buf), fast_load=False)
        all_disasm = []
        for lbl, rva, sz in [
            ("P1", 0x04DD2C, 8),
            ("P2_hook", 0x03609C, 4),
            ("P2_cave", CAVE_P2, len(p2_words) * 4),
            ("P3_hook", 0x0E05F4, 4),
            ("P3_cave", CAVE_P3, len(p3_words) * 4),
            ("P4_socid", 0x0EA5C8, 28),
            ("P5_uri_dedup", 0x00F700, 4),
        ]:
            code = pe2.get_data(rva, sz)
            insns = list(md.disasm(code, base + rva))
            assert len(insns) * 4 == sz, f"Bad ARM64 insn in {lbl}"
            print(f"  [{lbl}]")
            for ins in insns:
                line = f"{ins.address:#x}: {ins.mnemonic:8s} {ins.op_str}"
                all_disasm.append(line)
                print(f"    {line}")
        joined = "\n".join(all_disasm)
        for expected_tok in ("#0x18004dd50", "#0x18013ad90", "#0x1800360d0", "#0x1800360a4", "#0x180077d08", "#0x18003611c", "#0x18013adb8", "#0x1800e05f8", "w9, #0x8750", "w0, #0x26a", "#0x18000f86c"):
            assert expected_tok in joined, f"Missing expected disasm token {expected_tok}!"
        pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
        pe2.write(str(patched))
        pe2.close()

        sign_pe_leaf(patched, out_dll, "NP05J SM8750/P Hexagon V79 QnnHtp.dll v2.28.2")
        print(f"  [PASS] {out_dll.name} ({out_dll.stat().st_size:,} B) P1+P2+P3+P4+P5 CheckSum + osslsigncode=PASS")


def build_qnn_htp_v79_stub_dll(raw_v73_stub: bytes, out_dll: Path) -> None:
    print("\n=== [2/4] Adapting & signing QnnHtpV79Stub.dll (v2.28.2 ARM64 McdmTransport + [P4] FACP 0x8750->618) ===")
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        in_p = tdp / "V73Stub.orig.dll"
        stripped = tdp / "V73Stub.stripped.dll"
        patched = tdp / "V79Stub.patched.dll"
        in_p.write_bytes(raw_v73_stub)
        res = subprocess.run(["osslsigncode", "remove-signature", "-in", str(in_p), "-out", str(stripped)], capture_output=True)
        buf = bytearray((stripped if res.returncode == 0 else in_p).read_bytes())

        # Verify exact build ID & McdmTransport presence, and cleanly update PE export DLL name string
        assert b"v2.28.2.241116104011_103376" in buf
        assert b"McdmTransport" in buf
        old_name = b"QnnHtpV73Stub.dll\x00"
        new_name = b"QnnHtpV79Stub.dll\x00"
        cnt = buf.count(old_name)
        assert cnt >= 1, "Export DLL name QnnHtpV73Stub.dll not found!"
        buf = bytearray(bytes(buf).replace(old_name, new_name))

        pe = pefile.PE(data=bytes(buf), fast_load=False)
        assert pe.FILE_HEADER.Machine == 0xAA64
        relocs = {e.rva for blk in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []) for e in blk.entries}
        # [P4] GetWindowsSocId() @ 0x021D54 / 0x021D68: FACP.OemRev 0x8750 -> SocId 618 (0x26A)
        for rva, exp, new in ((0x021D54, 0x52903009, 0x5290EA09), (0x021D68, 0x528032A0, 0x52804D40)):
            assert all(rr not in relocs for rr in range(rva, rva + 4)), f"Reloc overlap at {rva:#x}"
            off = pe.get_offset_from_rva(rva)
            cur = struct.unpack_from("<I", buf, off)[0]
            assert cur == exp, f"Stub P4 @ {rva:#x}: expected {exp:#010x}, got {cur:#010x}"
            struct.pack_into("<I", buf, off, new)
        pe.close()

        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        pe2 = pefile.PE(data=bytes(buf), fast_load=False)
        dis = "\n".join(f"{i.mnemonic} {i.op_str}" for i in md.disasm(pe2.get_data(0x021D50, 28), pe2.OPTIONAL_HEADER.ImageBase + 0x021D50))
        assert "w9, #0x8750" in dis and "w0, #0x26a" in dis, f"Bad Stub P4 disasm:\n{dis}"
        exps = sorted(e.name.decode() for e in pe2.DIRECTORY_ENTRY_EXPORT.symbols if e.name)
        assert len(exps) == 13 and "stubLoadTransportFuncs" in exps and "getBuildId" in exps
        pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
        pe2.write(str(patched))
        pe2.close()

        sign_pe_leaf(patched, out_dll, "NP05J SM8750 Hexagon V79 QnnHtpV79Stub.dll v2.28.2")
        print(f"  [PASS] {out_dll.name} ({out_dll.stat().st_size:,} B, {len(exps)} exports, McdmTransport=1, P4=0x8750->618) CheckSum + osslsigncode=PASS")


def build_qnn_htp_prepare_dll(raw_prep: bytes, out_dll: Path) -> None:
    print("\n=== [3/4] Patching & signing QnnHtpPrepare.dll ([P4] FACP 0x8750->618) ===")
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        in_p = tdp / "Prep.orig.dll"
        stripped = tdp / "Prep.stripped.dll"
        patched = tdp / "Prep.patched.dll"
        in_p.write_bytes(raw_prep)
        res = subprocess.run(["osslsigncode", "remove-signature", "-in", str(in_p), "-out", str(stripped)], capture_output=True)
        buf = bytearray((stripped if res.returncode == 0 else in_p).read_bytes())

        pe = pefile.PE(data=bytes(buf), fast_load=False)
        assert pe.FILE_HEADER.Machine == 0xAA64
        relocs = {e.rva for blk in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []) for e in blk.entries}
        for rva, exp, new in ((0x17777C4, 0x52903009, 0x5290EA09), (0x17777D8, 0x528032A0, 0x52804D40)):
            assert all(rr not in relocs for rr in range(rva, rva + 4)), f"Reloc overlap at {rva:#x}"
            off = pe.get_offset_from_rva(rva)
            cur = struct.unpack_from("<I", buf, off)[0]
            assert cur == exp, f"Prepare P4 @ {rva:#x}: expected {exp:#010x}, got {cur:#010x}"
            struct.pack_into("<I", buf, off, new)
        pe.close()

        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        pe2 = pefile.PE(data=bytes(buf), fast_load=False)
        dis = "\n".join(f"{i.mnemonic} {i.op_str}" for i in md.disasm(pe2.get_data(0x17777C0, 28), pe2.OPTIONAL_HEADER.ImageBase + 0x17777C0))
        assert "w9, #0x8750" in dis and "w0, #0x26a" in dis, f"Bad Prepare P4 disasm:\n{dis}"
        pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
        pe2.write(str(patched))
        pe2.close()

        sign_pe_leaf(patched, out_dll, "NP05J SM8750 Hexagon V79 QnnHtpPrepare.dll v2.28.2")
        print(f"  [PASS] {out_dll.name} ({out_dll.stat().st_size:,} B, P4=0x8750->618) CheckSum + osslsigncode=PASS")


INSTALL_LIVE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J (SM8750P) Hexagon V79 QNN HTP Runtime Installer (v2.28.2)

net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

set "BASE=%~dp0"
set "DEST=C:\QNN_V79"
echo ============================================================================
echo  NP05J (SM8750 / SM8750P) Hexagon V79 QNN HTP Runtime Installer (v2.28.2)
echo  - Authentic NP05J ROM libQnnHtpV79Skel.so (EM_QDSP6, e_flags=0x79)
echo  - Matched v2.28.2.241116104011_103376 Windows ARM64 McdmTransport Stack:
echo      QnnHtp.dll (P1-P4 V79/FACP 0x8750 to 618) + QnnHtpV79Stub.dll +
echo      QnnHtpPrepare.dll (FACP 0x8750 to 618) + QnnSystem.dll +
echo      MCDM libcdsprpc.dll (d3dkmt FastRPC client)
echo ============================================================================
echo.

certutil -addstore -f Root "%BASE%certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher "%BASE%certs\np05j_leaf.crt" >nul

if not exist "%DEST%" mkdir "%DEST%"
copy /Y "%BASE%runtime\*" "%DEST%\" >nul
if exist "%BASE%Test_NPU_V79.ps1" copy /Y "%BASE%Test_NPU_V79.ps1" "%DEST%\Test_NPU_V79.ps1" >nul
copy /Y "%BASE%runtime\libQnnHtpV79Skel.so" "%SystemRoot%\System32\libQnnHtpV79Skel.so" >nul
copy /Y "%BASE%runtime\QnnHtpV79Stub.dll" "%SystemRoot%\System32\QnnHtpV79Stub.dll" >nul
copy /Y "%BASE%runtime\libcdsprpc.dll" "%SystemRoot%\System32\libcdsprpc.dll" >nul

for /D %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcnspmcdm8480.inf_*") do (
    if exist "%%~F\CDSP" (
        copy /Y "%BASE%runtime\libQnnHtpV79Skel.so" "%%~F\CDSP\libQnnHtpV79Skel.so" >nul
        echo   [CDSP OK] Synced libQnnHtpV79Skel.so to %%~F\CDSP\
    )
)

setx /M ADSP_LIBRARY_PATH "C:\QNN_V79;C:\Windows\System32" >nul
setx /M DSP_LIBRARY_PATH "C:\QNN_V79;C:\Windows\System32" >nul
setx /M QNN_V79_HOME "C:\QNN_V79" >nul

echo.
echo [DONE] Hexagon V79 QNN HTP Runtime installed to C:\QNN_V79 + System32 + CDSP DriverStore!
echo Run Test_NPU_V79.ps1 to verify live NPU V79 detection and ONNX Runtime QNN EP setup.
pause
"""

INSTALL_OFFLINE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J (SM8750P) Hexagon V79 NPU Runtime - Mass Storage Offline Installer

net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    exit /b
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install_NPU_V79_MassStorage.ps1" %*
echo.
pause
"""

INSTALL_OFFLINE_PS1 = r"""param(
    [string]$TargetDrive = ""
)
$ErrorActionPreference = "Stop"
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$HostSysDrive = ($env:SystemDrive).TrimEnd('\').ToUpper()

$Candidates = @()
foreach ($vol in Get-Volume | Where-Object { $_.DriveLetter }) {
    $dl = "$($vol.DriveLetter):".ToUpper()
    if ($dl -eq $HostSysDrive) { continue }
    if (Test-Path (Join-Path "$dl\" "Windows\System32\config\SYSTEM")) {
        $score = 0
        if (Test-Path (Join-Path "$dl\" "Windows\System32\drivers\Np05jStubPep*.sys")) { $score += 10 }
        if (Test-Path (Join-Path "$dl\" "Windows\System32\DriverStore\FileRepository\qcnspmcdm8480.inf_*")) { $score += 10 }
        $Candidates += [PSCustomObject]@{ Drive = $dl; Label = $vol.FileSystemLabel; Score = $score }
    }
}

if ([string]::IsNullOrWhiteSpace($TargetDrive)) {
    if ($Candidates.Count -gt 0) {
        $best = ($Candidates | Sort-Object -Property Score -Descending | Select-Object -First 1).Drive
        $Candidates | Sort-Object -Property Score -Descending | ForEach-Object {
            Write-Host ("  [{0}] Label='{1}' (score={2})" -f $_.Drive, $_.Label, $_.Score)
        }
        $inp = Read-Host "Enter NP05J Windows drive letter (Enter for $best)"
        if ([string]::IsNullOrWhiteSpace($inp)) { $TargetDrive = $best } else { $TargetDrive = $inp }
    } else {
        $TargetDrive = Read-Host "Enter NP05J Windows drive letter (e.g. E)"
    }
}

$TargetDrive = $TargetDrive.Trim().TrimEnd('\').TrimEnd(':').ToUpper() + ":"
if ($TargetDrive -eq $HostSysDrive) { throw "Refusing to run against host drive $HostSysDrive!" }

$WinRoot = "$TargetDrive\"
$DestQnn = Join-Path $WinRoot "QNN_V79"
$Sys32   = Join-Path $WinRoot "Windows\System32"
$RepoDir = Join-Path $Sys32 "DriverStore\FileRepository"
$Runtime = Join-Path $BaseDir "runtime"

New-Item -Path $DestQnn -ItemType Directory -Force | Out-Null
Copy-Item (Join-Path $Runtime "*") $DestQnn -Force
Copy-Item (Join-Path $Runtime "libQnnHtpV79Skel.so") (Join-Path $Sys32 "libQnnHtpV79Skel.so") -Force
Copy-Item (Join-Path $Runtime "QnnHtpV79Stub.dll") (Join-Path $Sys32 "QnnHtpV79Stub.dll") -Force
Copy-Item (Join-Path $Runtime "libcdsprpc.dll") (Join-Path $Sys32 "libcdsprpc.dll") -Force
Write-Host "[OK] Installed Hexagon V79 QNN Runtime + MCDM libcdsprpc.dll -> $DestQnn and $Sys32" -ForegroundColor Green

$repos = Get-ChildItem $RepoDir -Directory -Filter "qcnspmcdm8480.inf_*" -ErrorAction SilentlyContinue
foreach ($r in $repos) {
    $cdsp = Join-Path $r.FullName "CDSP"
    if (Test-Path $cdsp) {
        Copy-Item (Join-Path $Runtime "libQnnHtpV79Skel.so") (Join-Path $cdsp "libQnnHtpV79Skel.so") -Force
        Write-Host "[OK] Synced libQnnHtpV79Skel.so -> $cdsp" -ForegroundColor Green
    }
}

$SysHive = Join-Path $Sys32 "config\SYSTEM"
$HiveMount = "HKLM\NP05J_NPUV79_SYS"
& reg.exe unload $HiveMount 2>$null | Out-Null
& reg.exe load $HiveMount "$SysHive"
if ($LASTEXITCODE -ne 0) { throw "Failed to mount offline SYSTEM hive!" }

try {
    foreach ($cs in (Get-ChildItem "HKLM:\NP05J_NPUV79_SYS" | Where-Object { $_.PSChildName -match "^ControlSet\d{3}$" })) {
        $envKey = "$($cs.PSPath)\Control\Session Manager\Environment"
        if (Test-Path $envKey) {
            Set-ItemProperty -Path $envKey -Name "ADSP_LIBRARY_PATH" -Type ExpandString -Value "C:\QNN_V79;C:\Windows\System32"
            Set-ItemProperty -Path $envKey -Name "DSP_LIBRARY_PATH" -Type ExpandString -Value "C:\QNN_V79;C:\Windows\System32"
            Set-ItemProperty -Path $envKey -Name "QNN_V79_HOME" -Type String -Value "C:\QNN_V79"
            Write-Host "[OK] Set ADSP_LIBRARY_PATH + DSP_LIBRARY_PATH in $($cs.PSChildName)" -ForegroundColor Green
        }
    }
}
finally {
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
    Start-Sleep -Milliseconds 500
    $unloaded = $false
    for ($try = 1; $try -le 5; $try++) {
        & reg.exe unload $HiveMount 2>$null
        if ($LASTEXITCODE -eq 0) { $unloaded = $true; break }
        [GC]::Collect()
        Start-Sleep -Milliseconds 500
    }
    if ($unloaded) {
        Write-Host "[OK] Offline SYSTEM hive unloaded cleanly! Safe to eject $TargetDrive." -ForegroundColor Green
    } else {
        Write-Host "[WARN] reg unload busy - run: reg unload $HiveMount" -ForegroundColor Red
    }
}
"""

TEST_V79_PS1 = r"""Write-Host "=== NP05J Hexagon V79 NPU Runtime Verification ===" -ForegroundColor Cyan
$npu = Get-PnpDevice | Where-Object { $_.InstanceId -like "*0FF0*" }
$npu | Format-Table Status, FriendlyName, InstanceId -AutoSize

Write-Host "`nChecking C:\QNN_V79 files:" -ForegroundColor Yellow
Get-ChildItem "C:\QNN_V79" -ErrorAction SilentlyContinue | Format-Table Name, Length -AutoSize

Write-Host "Testing QNN V79 DLL loading + getBuildId + QnnInterface_getProviders..." -ForegroundColor Yellow
$code = @"
using System;
using System.Runtime.InteropServices;
public static class QnnProbe {
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool SetDllDirectory(string path);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr LoadLibrary(string path);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr GetProcAddress(IntPtr h, string name);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] public delegate int GetBuildIdDel(out IntPtr id);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] public delegate int GetProvidersDel(out IntPtr list, out uint count);
    public static string CheckBuildId(string path) {
        IntPtr h = LoadLibrary(path);
        if (h == IntPtr.Zero) return "LoadLibrary failed: Win32=" + Marshal.GetLastWin32Error();
        IntPtr fn = GetProcAddress(h, "getBuildId");
        if (fn == IntPtr.Zero) return "loaded (no getBuildId)";
        var d = (GetBuildIdDel)Marshal.GetDelegateForFunctionPointer(fn, typeof(GetBuildIdDel));
        IntPtr ptr;
        int rc = d(out ptr);
        return "rc=" + rc + " buildId=" + (ptr != IntPtr.Zero ? Marshal.PtrToStringAnsi(ptr) : "null");
    }
    public static string CheckProviders(string path) {
        IntPtr h = LoadLibrary(path);
        if (h == IntPtr.Zero) return "LoadLibrary failed: Win32=" + Marshal.GetLastWin32Error();
        IntPtr fn = GetProcAddress(h, "QnnInterface_getProviders");
        if (fn == IntPtr.Zero) return "QnnInterface_getProviders not found";
        var d = (GetProvidersDel)Marshal.GetDelegateForFunctionPointer(fn, typeof(GetProvidersDel));
        IntPtr list; uint cnt;
        int rc = d(out list, out cnt);
        return "rc=" + rc + " providers=" + cnt;
    }
}
"@
Add-Type -TypeDefinition $code
[void][QnnProbe]::SetDllDirectory("C:\QNN_V79")
Write-Host "  libcdsprpc.dll    -> handle=$([QnnProbe]::LoadLibrary('C:\QNN_V79\libcdsprpc.dll'))" -ForegroundColor Green
Write-Host "  QnnHtpV79Stub.dll -> $([QnnProbe]::CheckBuildId('C:\QNN_V79\QnnHtpV79Stub.dll'))" -ForegroundColor Green
Write-Host "  QnnHtp.dll        -> $([QnnProbe]::CheckBuildId('C:\QNN_V79\QnnHtp.dll')) | $([QnnProbe]::CheckProviders('C:\QNN_V79\QnnHtp.dll'))" -ForegroundColor Green
Write-Host "  QnnHtpPrepare.dll -> handle=$([QnnProbe]::LoadLibrary('C:\QNN_V79\QnnHtpPrepare.dll'))" -ForegroundColor Green
Write-Host "  QnnSystem.dll     -> handle=$([QnnProbe]::LoadLibrary('C:\QNN_V79\QnnSystem.dll'))" -ForegroundColor Green
Write-Host "`nFor full ONNX Runtime NPU V79 inference in Python ARM64:" -ForegroundColor Cyan
Write-Host "  1) pip install onnxruntime-qnn==1.20.1"
Write-Host "  2) Copy C:\QNN_V79\*.dll and C:\QNN_V79\libQnnHtpV79Skel.so into onnxruntime\capi\"
Write-Host "  3) Run InferenceSession(..., providers=['QNNExecutionProvider'], provider_options=[{'backend_path':'C:\\QNN_V79\\QnnHtp.dll'}])"
"""


def update_qcnspmcdm_inf_for_v79_skel(inf_p: Path) -> None:
    raw = inf_p.read_bytes()
    enc = "utf-16-le" if (raw.startswith(b"\xff\xfe") or b"\x00" in raw[:64]) else "utf-8"
    bom = b"\xff\xfe" if raw.startswith(b"\xff\xfe") else (b"\xef\xbb\xbf" if raw.startswith(b"\xef\xbb\xbf") else b"")
    txt = raw[len(bom):].decode(enc).replace("\r\n", "\n")

    if "libQnnHtpV79Skel.so = 1,\\CDSP" not in txt:
        anchor1 = "fastrpc_shell_3 = 1,\\CDSP"
        assert anchor1 in txt, f"Missing {anchor1} in {inf_p.name}"
        txt = txt.replace(anchor1, anchor1 + "\nlibQnnHtpV79Skel.so = 1,\\CDSP", 1)

    if "\nlibQnnHtpV79Skel.so\n" not in txt:
        anchor2 = "\nfastrpc_shell_3\n"
        assert anchor2 in txt, f"Missing {anchor2!r} in {inf_p.name}"
        txt = txt.replace(anchor2, anchor2 + "libQnnHtpV79Skel.so\n", 1)

    h_cdsp = hashlib.sha256(r"\cdsp\libqnnhtpv79skel.so".encode("utf-8")).hexdigest()
    h_vend = hashlib.sha256(r"\vendor\lib\rfsa\adsp\libqnnhtpv79skel.so".encode("utf-8")).hexdigest()
    if h_cdsp not in txt:
        anchor3 = "hkr,mappings\\cdsp\\default\\ca3ebfcf44dc5579552c88a8dc81d7af0fdfa6a795b9c74a0e828f34ea55904e,\"remote\",%reg_sz%,\\cdsp\\fastrpc_shell_3"
        assert anchor3 in txt, f"Missing HashMapping_CDSP anchor in {inf_p.name}"
        add_map = (
            f"\n\n; NP05J SM8750 CDSP V79 libQnnHtpV79Skel.so -> \\cdsp\\libqnnhtpv79skel.so\n"
            f"HKR,Mappings\\CDSP\\Default\\{h_cdsp},\"Local\",%REG_SZ%, %13%\\CDSP\\libQnnHtpV79Skel.so\n"
            f"hkr,mappings\\cdsp\\default\\{h_cdsp},\"remote\",%reg_sz%,\\cdsp\\libqnnhtpv79skel.so\n"
            f"\n; NP05J SM8750 CDSP V79 libQnnHtpV79Skel.so -> \\vendor\\lib\\rfsa\\adsp\\libqnnhtpv79skel.so\n"
            f"HKR,Mappings\\CDSP\\Default\\{h_vend},\"Local\",%REG_SZ%, %13%\\CDSP\\libQnnHtpV79Skel.so\n"
            f"hkr,mappings\\cdsp\\default\\{h_vend},\"remote\",%reg_sz%,\\vendor\\lib\\rfsa\\adsp\\libqnnhtpv79skel.so"
        )
        txt = txt.replace(anchor3, anchor3 + add_map, 1)

    inf_p.write_bytes(bom + txt.replace("\n", "\r\n").encode(enc))


def main() -> None:
    if OUT_BUILD.exists():
        shutil.rmtree(OUT_BUILD)
    OUT_BUILD.mkdir(parents=True, exist_ok=True)
    OUT_RELEASE.mkdir(parents=True, exist_ok=True)

    rom_skel = ROM_V79 / "libQnnHtpV79Skel.so"
    rom_dsp  = ROM_V79 / "libQnnHtpV79.so"
    verify_v79_elf(rom_skel)
    verify_v79_elf(rom_dsp)

    with zipfile.ZipFile(ORT_120_WHL) as zf:
        raw_htp  = zf.read("onnxruntime/capi/QnnHtp.dll")
        raw_stub = zf.read("onnxruntime/capi/QnnHtpV73Stub.dll")
        raw_prep = zf.read("onnxruntime/capi/QnnHtpPrepare.dll")
        raw_sys  = zf.read("onnxruntime/capi/QnnSystem.dll")

    out_htp  = OUT_BUILD / "QnnHtp.dll"
    out_stub = OUT_BUILD / "QnnHtpV79Stub.dll"
    out_prep = OUT_BUILD / "QnnHtpPrepare.dll"
    out_sys  = OUT_BUILD / "QnnSystem.dll"
    out_skel = OUT_BUILD / "libQnnHtpV79Skel.so"
    out_dsp  = OUT_BUILD / "libQnnHtpV79.so"
    out_rpc  = OUT_BUILD / "libcdsprpc.dll"

    build_qnn_htp_v79_dll(raw_htp, out_htp)
    build_qnn_htp_v79_stub_dll(raw_stub, out_stub)
    build_qnn_htp_prepare_dll(raw_prep, out_prep)

    with tempfile.TemporaryDirectory() as td:
        sys_u = Path(td) / "QnnSystem.unsigned.dll"
        sys_u.write_bytes(raw_sys)
        sign_pe_leaf(sys_u, out_sys, "NP05J SM8750 Hexagon V79 QnnSystem.dll v2.28.2")

    shutil.copy2(rom_skel, out_skel)
    shutil.copy2(rom_dsp, out_dsp)

    # Bundle authentic MCDM FastRPC client libcdsprpc.dll (d3dkmt=True) from qcnspmcdm8480
    mcdm_rpc = NPU_STAGE / "libcdsprpc.dll"
    assert mcdm_rpc.is_file() and mcdm_rpc.stat().st_size > 500_000, f"Missing MCDM libcdsprpc.dll: {mcdm_rpc}"
    shutil.copy2(mcdm_rpc, out_rpc)

    # 4. Sync libQnnHtpV79Skel.so into Stage4 qcnspmcdm8480/CDSP/ + update INF + rebuild Cat v2
    print("\n=== [4/4] Registering CDSP/libQnnHtpV79Skel.so in qcnspmcdm8480.inf + Cat v2 + Release ZIP ===")
    cdsp_dst = NPU_STAGE / "CDSP" / "libQnnHtpV79Skel.so"
    shutil.copy2(rom_skel, cdsp_dst)
    inf_p = NPU_STAGE / "qcnspmcdm8480.inf"
    update_qcnspmcdm_inf_for_v79_skel(inf_p)

    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    entries = []
    for p in sorted(NPU_STAGE.rglob("*")):
        if p.is_file() and p.suffix.lower() != ".cat":
            entries.append((str(p.relative_to(NPU_STAGE)).replace("/", "\\"), str(p), False))
    cat_p = NPU_STAGE / "qcnspmcdm8480.cat"
    npu_hwids = [
        "acpi\\ven_qcom&dev_0ff0&subsys_nubi8750",
        "acpi\\ven_qcom&dev_0ff0",
        "acpi\\qcom0ff0",
    ]
    build_signed_cat_v2(entries, npu_hwids, str(cat_p), str(leaf_crt), str(leaf_key), str(ca_crt))
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_p), "-in", str(NPU_STAGE / "qcnspmcdm8480.sys")])
    assert flat_sha256(str(inf_p)) in cat_p.read_bytes(), "qcnspmcdm8480.inf SHA256 missing in catalog!"
    print(f"  [STAGE4 OK] Registered CDSP/libQnnHtpV79Skel.so in INF + verified {len(entries)}-file qcnspmcdm8480.cat")

    # Verify all installer scripts are 100% pure ASCII!
    for sname, stxt in [
        ("Install_NPU_V79_Live.cmd", INSTALL_LIVE_CMD),
        ("Install_NPU_V79_MassStorage.cmd", INSTALL_OFFLINE_CMD),
        ("Install_NPU_V79_MassStorage.ps1", INSTALL_OFFLINE_PS1),
        ("Test_NPU_V79.ps1", TEST_V79_PS1),
    ]:
        assert all(ord(c) < 128 for c in stxt), f"Non-ASCII in {sname}!"

    zip_path = OUT_RELEASE / "NP05J_NPU_HexagonV79_QNN_Runtime_v2.28.2.zip"
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("Install_NPU_V79_Live.cmd", INSTALL_LIVE_CMD.replace("\n", "\r\n"))
        zf.writestr("Install_NPU_V79_MassStorage.cmd", INSTALL_OFFLINE_CMD.replace("\n", "\r\n"))
        zf.writestr("Install_NPU_V79_MassStorage.ps1", INSTALL_OFFLINE_PS1.replace("\n", "\r\n"))
        zf.writestr("Test_NPU_V79.ps1", TEST_V79_PS1.replace("\n", "\r\n"))
        zf.write(ca_crt, "certs/np05j_testsign.crt")
        zf.write(leaf_crt, "certs/np05j_leaf.crt")
        for f in (out_skel, out_dsp, out_stub, out_htp, out_prep, out_sys, out_rpc):
            zf.write(f, f"runtime/{f.name}")
    with zipfile.ZipFile(zip_path, "r") as zf_chk:
        assert zf_chk.testzip() is None, f"CRC error in {zip_path.name}!"

    sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    print(f"\n[RELEASE OK] {zip_path} ({zip_path.stat().st_size:,} B)")
    print(f"  SHA-256: {sha}")


if __name__ == "__main__":
    main()
