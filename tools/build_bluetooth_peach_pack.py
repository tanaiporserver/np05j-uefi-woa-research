#!/usr/bin/env python3
r"""
build_bluetooth_peach_pack.py — Build & Verify NP05J SM8750 WCN7861 "Peach" Bluetooth Driver Pack v1.3.

Packages 4 signed, fail-closed verified ARM64 driver packages + 1-click installer & diagnostic:
  1. Np05jStubPep v4.7.0.0   (ACPI\QCOM0F17 — EL1 PPM + SMEM + PLD_PEP + UAR1 0x0011E77C RCG + Telemetry)
  2. qcuart8480 v30.1        (ACPI\QCOM0F16 — EnableDma=0 GENI FIFO PIO + accept UartSerialBus Rev 1 & V2 Rev 2)
  3. qcbluetooth8480 v30.3   (ACPI\VEN_QCOM&DEV_0F6B&SUBSYS_NUBI8750 — Peach 0x21->0x20 patch,
                              fix Win11 26100 WdfRegistryCreateKey KEY_READ->KEY_READ|KEY_WRITE (0x20019->0x2001F),
                              bypass WiPower 0xFC1F 0x1D query (0x14001e0f0 -> b 0x14001e2d8),
                              brhbtfw20.tlv -> clnbtfw20.tlv, brhbtnv20.bin -> clnbtnv20.bin,
                              EL1 INF tuning: BaudRate=3000000, RadioGPIOControled=0, WlanCoexEnabled=0,
                              A2dpOffloadEnabled=0, DeepSleepPEPNotificationEnabled=0, RadioRtD2Enabled=0)
  4. qcbluetooth_swiftpair_ext8480 (SUBSYS_NUBI8750 Swift Pair extension)
"""

import hashlib
import os
import pefile
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))

from build_custom_wdf_linux import (
    BUILD_DIR,
    CERT_DIR,
    CLANG_CL,
    KIT_VER,
    KMDF_VER,
    LLD_LINK,
    WIN_DRV,
    ensure_wdk_nuget,
    run_checked,
    verify_kmdf_sys,
)
from build_cat_v2 import build_signed_cat_v2, is_pe_file

STAGE_SRC = ROOT / "out" / "np05j_driver_staging"
WORK_DIR = ROOT / "out" / "bt_peach_v1_stage"
OUT_ZIP = ROOT / "out" / "release" / "NP05J_Bluetooth_Peach_v1.3.zip"


def get_signing_creds() -> tuple[Path, Path, Path]:
    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"
    sign_key = leaf_key if (leaf_key.exists() and chain_pem.exists()) else (CERT_DIR / "np05j_testsign.key")
    sign_crt = chain_pem if (leaf_key.exists() and chain_pem.exists()) else ca_crt
    assert ca_crt.exists() and sign_key.exists() and sign_crt.exists(), "Missing NP05J signing certs!"
    return ca_crt, sign_crt, sign_key


def build_np05j_stub_pep_v45(ca_crt: Path, sign_crt: Path, sign_key: Path, dst_dir: Path) -> None:
    print("=== [1/4] Compiling & Signing Np05jStubPep.sys v4.7.0.0 ===")
    wdk_c, sdk_c, _sdk_arm64_c, vfs_path = ensure_wdk_nuget()
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    name = "Np05jStubPep"
    src_c = WIN_DRV / name / f"{name}.c"
    src_inf = WIN_DRV / name / f"{name}.inf"
    obj_file = BUILD_DIR / f"{name}.obj"
    unsigned_sys = BUILD_DIR / f"{name}.unsigned.sys"
    final_sys = WIN_DRV / name / f"{name}.sys"

    compile_cmd = [
        CLANG_CL,
        "--target=aarch64-pc-windows-msvc",
        "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs_path),
        "/c", "/kernel", "/O2", "/Oi", "/Gy", "/Zl", "/TC", "/GS", "/guard:cf",
        "-Wno-pragma-pack", "-Wno-microsoft-anon-tag",
        "-Wno-ignored-attributes", "-Wno-unknown-pragmas",
        "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1", "-D_KERNEL_MODE=1",
        "-DNTDDI_VERSION=0x0A00000C", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
        "-DPOOL_NX_OPTIN=1",
        "-DKMDF_VERSION_MAJOR=1", "-DKMDF_VERSION_MINOR=33",
        '-DWDF_TYPE_DEFAULT_SECTION_NAME=".rdata"',
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "km"),
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "km" / "crt"),
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "shared"),
        "-imsvc", str(wdk_c / "Include" / "wdf" / "kmdf" / KMDF_VER),
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "ucrt"),
        f"/Fo{obj_file}",
        str(src_c),
    ]
    run_checked(compile_cmd)

    km_lib = wdk_c / "Lib" / KIT_VER / "km" / "ARM64"
    kmdf_lib = wdk_c / "Lib" / "wdf" / "kmdf" / "ARM64" / KMDF_VER
    link_cmd = [
        LLD_LINK,
        "/MACHINE:ARM64",
        "/SUBSYSTEM:NATIVE,10.00",
        "/DRIVER",
        "/ENTRY:FxDriverEntry",
        "/NODEFAULTLIB",
        "/OPT:REF", "/OPT:ICF",
        "/RELEASE",
        "/INTEGRITYCHECK",
        "/GUARD:CF",
        "/TSAWARE:NO",
        "/MERGE:_TEXT=.text",
        "/MERGE:_PAGE=PAGE",
        "/MERGE:.impcall=.rdata",
        "/SECTION:.text,ERP",
        "/SECTION:.rdata,RP",
        "/SECTION:.data,RWP",
        "/SECTION:.pdata,RP",
        "/SECTION:INIT,ERD",
        f"/OUT:{unsigned_sys}",
        str(obj_file),
        str(kmdf_lib / "wdfdriverentry.lib"),
        str(kmdf_lib / "wdfldr.lib"),
        str(km_lib / "ntoskrnl.lib"),
        str(km_lib / "hal.lib"),
        str(km_lib / "bufferoverflowfastfailk.lib"),
        str(km_lib / "libcntpr.lib"),
    ]
    run_checked(link_cmd)

    if final_sys.exists():
        final_sys.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(sign_crt),
        "-key", str(sign_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", f"NP05J SM8750 EL1 Custom WDF {name}.sys",
        "-in", str(unsigned_sys),
        "-out", str(final_sys),
    ])

    info = verify_kmdf_sys(final_sys, ca_crt)
    assert b"Uar1PwrCtrlCount" in final_sys.read_bytes().decode("utf-16le", "ignore").encode("ascii", "ignore") or \
           "Uar1PwrCtrlCount".encode("utf-16le") in final_sys.read_bytes(), "Missing UAR1 telemetry in Np05jStubPep.sys!"
    print(f"  [PASS] Np05jStubPep.sys v4.5.0.0 ({info['size_bytes']:,} B, CheckSum={info['pe_checksum']}, KMDF={info['kmdf_version']})")

    dst_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(final_sys, dst_dir / "Np05jStubPep.sys")
    shutil.copy2(src_inf, dst_dir / "Np05jStubPep.inf")
    cat_path = dst_dir / "Np05jStubPep.cat"
    build_signed_cat_v2(
        entries=[
            ("Np05jStubPep.inf", str(dst_dir / "Np05jStubPep.inf"), False),
            ("Np05jStubPep.sys", str(dst_dir / "Np05jStubPep.sys"), True),
        ],
        hwids=["acpi\\qcom0f17", "acpi\\ven_qcom&dev_0f17"],
        out_cat=str(cat_path),
        leaf_cert=str(sign_crt),
        leaf_key=str(sign_key),
        ca_cert=str(ca_crt),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(cat_path)])
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_path), "-in", str(dst_dir / "Np05jStubPep.sys")])
    print(f"  [PASS] Np05jStubPep.cat verified via osslsigncode -catalog")


def stage_qcuart(ca_crt: Path, sign_crt: Path, sign_key: Path, dst_dir: Path) -> None:
    print("=== [2/4] Patching & Signing qcuart8480 v685.13804.30.1 (UartSerialBus Rev 1|2 + FIFO PIO) ===")
    src_dir = STAGE_SRC / "Stage2_CoreBusGpioUsbCThermal" / "qcuart8480"
    dst_dir.mkdir(parents=True, exist_ok=True)
    for fn in ["qcuart8480.inf", "qcuart8480.sys",
               "BSRC_UART_2Wire_1.bin", "BSRC_UART_2Wire_2.bin",
               "BSRC_UART_4Wire_1.bin", "BSRC_UART_4Wire_2.bin"]:
        shutil.copy2(src_dir / fn, dst_dir / fn)

    # 1. Remove old Authenticode signature before patching PE .text
    sys_path = dst_dir / "qcuart8480.sys"
    unsigned_path = dst_dir / "qcuart8480.unsigned.sys"
    patched_path = dst_dir / "qcuart8480.patched.sys"
    run_checked(["osslsigncode", "remove-signature", "-in", str(sys_path), "-out", str(unsigned_path)])

    # 2. Patch RVA 0x11568 (UartSerialBus descriptor RevisionId check):
    #    Original: 0x140011564: ldrb w8, [x24, #0xb] ; cmp w8, #1 ; b.ne #0x140011738
    #    Patched : 0x140011564: ldrb w8, [x24, #0xb] ; cmp w8, #2 ; b.hi #0x140011738
    #    Accepts BOTH ACPI UartSerialBus (RevisionId=1) AND UartSerialBusV2 (RevisionId=2)!
    pe = pefile.PE(str(unsigned_path))
    foff = pe.get_offset_from_rva(0x11564)
    pe.close()

    buf = bytearray(unsigned_path.read_bytes())
    orig_seq = bytes.fromhex("082f40391f050071610e0054")
    new_seq  = bytes.fromhex("082f40391f090071680e0054")
    assert bytes(buf[foff:foff + 12]) == orig_seq, (
        f"Unexpected bytes at qcuart8480 RVA 0x11564 (foff {foff:#x}): {buf[foff:foff+12].hex()}"
    )
    buf[foff:foff + 12] = new_seq
    patched_path.write_bytes(buf)

    # 3. Recompute PE OptionalHeader CheckSum
    pe2 = pefile.PE(str(patched_path))
    pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
    pe2.write(str(patched_path))
    pe2.close()

    # 4. Authenticode sign patched qcuart8480.sys
    sys_path.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(sign_crt),
        "-key", str(sign_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 Patched qcuart8480.sys (UartSerialBus Rev 1|2)",
        "-in", str(patched_path),
        "-out", str(sys_path),
    ])
    unsigned_path.unlink()
    patched_path.unlink()

    # 5. Bump qcuart8480.inf DriverVer -> 12/10/2026,00685.13804.00030.00001 so pnputil upgrades oem95.inf
    inf_path = dst_dir / "qcuart8480.inf"
    inf_raw = inf_path.read_bytes()
    is_u16 = inf_raw.startswith((b"\xff\xfe", b"\xfe\xff"))
    inf_txt = inf_raw.decode("utf-16") if is_u16 else inf_raw.decode("utf-8")
    assert 'Instance\\14,"EnableDma",%REG_DWORD%, 0x0' in inf_txt, "qcuart8480 Instance\\14 EnableDma must be 0!"
    assert "ACPI\\QCOM0F16" in inf_txt
    new_inf, cnt = re.subn(r"DriverVer\s*=\s*[^\r\n]+", "DriverVer = 12/10/2026,00685.13804.00030.00001", inf_txt)
    assert cnt == 1, f"Expected 1 DriverVer in qcuart8480.inf, got {cnt}"
    inf_path.write_bytes(new_inf.encode("utf-16") if is_u16 else new_inf.encode("utf-8"))

    # 6. Build & verify signed Catalog v2 covering all qcuart8480 files
    cat_entries = [
        (p.name, str(p), is_pe_file(str(p)))
        for p in sorted(dst_dir.iterdir())
        if p.is_file() and p.suffix.lower() != ".cat"
    ]
    cat_path = dst_dir / "qcuart8480.cat"
    build_signed_cat_v2(
        entries=cat_entries,
        hwids=["acpi\\qcom0f16"],
        out_cat=str(cat_path),
        leaf_cert=str(sign_crt),
        leaf_key=str(sign_key),
        ca_cert=str(ca_crt),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(sys_path)])
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(cat_path)])
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_path), "-in", str(sys_path)])
    print(f"  [PASS] qcuart8480.sys v30.1 patched (RVA 0x11568 Rev 1|2) + signed + catalog verified ({len(cat_entries)} files)")


def stage_qcbluetooth_peach_v302(ca_crt: Path, sign_crt: Path, sign_key: Path, dst_dir: Path) -> None:
    print("=== [3/4] Patching & Signing qcbluetooth8480_WHQL v685.13804.30.3 (Peach EL1 + RegFix + NoWiPower) ===")
    src_dir = STAGE_SRC / "Stage3_WlanBtPcie" / "qcbluetooth8480_WHQL"
    dst_dir.mkdir(parents=True, exist_ok=True)

    # Copy all driver files EXCEPT the 4.6 MB .pdb and old .cat
    copied = []
    for p in sorted(src_dir.iterdir()):
        if not p.is_file():
            continue
        if p.suffix.lower() in (".pdb", ".cat"):
            continue
        shutil.copy2(p, dst_dir / p.name)
        copied.append(p.name)

    # Verify authentic NP05J Peach v2.0 firmware staged as clnbtfw20.tlv / clnbtnv20.bin
    fw_path = dst_dir / "clnbtfw20.tlv"
    nv_path = dst_dir / "clnbtnv20.bin"
    assert fw_path.exists() and fw_path.stat().st_size == 219520, f"Unexpected clnbtfw20.tlv size: {fw_path.stat().st_size}"
    assert nv_path.exists() and nv_path.stat().st_size == 13399, f"Unexpected clnbtnv20.bin size: {nv_path.stat().st_size}"
    fw_hdr = fw_path.read_bytes()[:24]
    prod_id, rom_ver, patch_ver = struct.unpack_from("<HHH", fw_hdr, 16)
    assert prod_id == 0x21 and rom_ver == 0x200, f"Expected Peach ProdId=0x21 ROM=0x200, got 0x{prod_id:x}/0x{rom_ver:x}"
    print(f"  [PASS] Verified Peach FW clnbtfw20.tlv: ProdId=0x{prod_id:x} ROM=0x{rom_ver:x} Patch=0x{patch_ver:x}")

    # Patch qcbluetooth8480.sys (keeps existing Peach 0x21->0x20 patches + adds v30.3 fixes):
    #   A. Win11 26100 WdfRegistryCreateKey fix: KEY_READ (0x20019) -> KEY_READ|KEY_WRITE (0x2001F)
    #      at RVAs 0x14010, 0x355f0, 0x35878 so DriverDeviceAdd/ReadReg actually loads all INF Parameters!
    #   B. Unconditionally bypass WiPower query (0xFC1F 0x1D, unsupported on WCN7861 Peach):
    #      RVA 0x1e0f0: cbz w8, #0x14001e2d8 (480f0034) -> b #0x14001e2d8 (7a000014)
    sys_path = dst_dir / "qcbluetooth8480.sys"
    unsigned_path = dst_dir / "qcbluetooth8480.unsigned.sys"
    patched_path = dst_dir / "qcbluetooth8480.patched.sys"
    run_checked(["osslsigncode", "remove-signature", "-in", str(sys_path), "-out", str(unsigned_path)])

    pe = pefile.PE(str(unsigned_path))
    patches = [
        (0x14010, struct.pack("<I", 0x00020019), struct.pack("<I", 0x0002001F), "DriverDeviceAdd KEY_READ->KEY_RW"),
        (0x355f0, struct.pack("<I", 0x00020019), struct.pack("<I", 0x0002001F), "ReadRegStr KEY_READ->KEY_RW"),
        (0x35878, struct.pack("<I", 0x00020019), struct.pack("<I", 0x0002001F), "ReadRegDword KEY_READ->KEY_RW"),
        (0x1e0f0, bytes.fromhex("480f0034"),     bytes.fromhex("7a000014"),     "Bypass WiPower 0xFC1F 0x1D"),
    ]
    buf = bytearray(unsigned_path.read_bytes())
    for rva, old_b, new_b, desc in patches:
        foff = pe.get_offset_from_rva(rva)
        cur = bytes(buf[foff:foff + len(old_b)])
        assert cur == old_b, f"Patch {desc} @ RVA {rva:#x} (foff {foff:#x}) mismatch: got {cur.hex()}, expected {old_b.hex()}"
        buf[foff:foff + len(new_b)] = new_b
    pe.close()
    patched_path.write_bytes(buf)

    pe2 = pefile.PE(str(patched_path))
    pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
    pe2.write(str(patched_path))
    pe2.close()

    sys_path.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(sign_crt),
        "-key", str(sign_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 WCN7861 Peach qcbluetooth8480.sys v30.3",
        "-in", str(patched_path),
        "-out", str(sys_path),
    ])
    unsigned_path.unlink()
    patched_path.unlink()
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(sys_path)])

    # Tune qcbluetooth8480.inf for rock-solid SM8750 EL1 operation (UTF-16LE with BOM)
    inf_path = dst_dir / "qcbluetooth8480.inf"
    inf_txt = inf_path.read_bytes().decode("utf-16")

    replacements = [
        (r"DriverVer\s*=\s*[^\r\n]+", "DriverVer = 12/10/2026,00685.13804.00030.00003"),
        (r"HKR,Parameters,BaudRate,0x10001,\d+", "HKR,Parameters,BaudRate,0x10001,3000000"),
        (r"HKR,Parameters,DefaultBaudRate,0x10001,\d+", "HKR,Parameters,DefaultBaudRate,0x10001,115200"),
        (r"HKR,Parameters,RadioGPIOControled,0x10001,\d+", "HKR,Parameters,RadioGPIOControled,0x10001,0"),
        (r"HKR,Parameters,WlanCoexEnabled,0x10001,\d+", "HKR,Parameters,WlanCoexEnabled,0x10001,0"),
        (r"HKR,Parameters,LTECoexEnabled,0x10001,\d+", "HKR,Parameters,LTECoexEnabled,0x10001,0"),
        (r"HKR,Parameters,A2dpOffloadEnabled,0x10001,\d+", "HKR,Parameters,A2dpOffloadEnabled,0x10001,0"),
        (r"HKR,Parameters,DeepSleepPEPNotificationEnabled,0x10001,\d+", "HKR,Parameters,DeepSleepPEPNotificationEnabled,0x10001,0"),
        (r"HKR,Parameters,RadioRtD2Enabled,0x10001,\d+", "HKR,Parameters,RadioRtD2Enabled,0x10001,0"),
        (r"HKR,Parameters,SWInBandSleepEnabled,0x10001,\d+", "HKR,Parameters,SWInBandSleepEnabled,0x10001,1"),
    ]
    for pat, repl in replacements:
        new_txt, cnt = re.subn(pat, repl, inf_txt)
        assert cnt == 1, f"Expected 1 match for {pat} in qcbluetooth8480.inf, got {cnt}"
        inf_txt = new_txt

    assert "ACPI\\VEN_QCOM&DEV_0F6B&SUBSYS_NUBI8750" in inf_txt
    assert "ACPI\\QCOM0F6B" in inf_txt
    inf_path.write_bytes(inf_txt.encode("utf-16"))

    # Rebuild signed Catalog v2 covering every file in qcbluetooth8480_WHQL
    cat_entries = [
        (p.name, str(p), is_pe_file(str(p)))
        for p in sorted(dst_dir.iterdir())
        if p.is_file() and p.suffix.lower() != ".cat"
    ]
    cat_path = dst_dir / "qcbluetooth8480.cat"
    build_signed_cat_v2(
        entries=cat_entries,
        hwids=["acpi\\qcom0f6b", "acpi\\ven_qcom&dev_0f6b&subsys_nubi8750"],
        out_cat=str(cat_path),
        leaf_cert=str(sign_crt),
        leaf_key=str(sign_key),
        ca_cert=str(ca_crt),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(cat_path)])
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_path), "-in", str(sys_path)])
    print(f"  [PASS] qcbluetooth8480 v30.3 ({len(cat_entries)} files, RegFix 0x2001F + NoWiPower + Peach FW 219520B + NV 13399B)")


def stage_swiftpair(ca_crt: Path, dst_dir: Path) -> None:
    print("=== [4/4] Staging & Verifying qcbluetooth_swiftpair_ext8480_WHQL ===")
    src_dir = STAGE_SRC / "Stage3_WlanBtPcie" / "qcbluetooth_swiftpair_ext8480_WHQL"
    dst_dir.mkdir(parents=True, exist_ok=True)
    for p in sorted(src_dir.iterdir()):
        if p.is_file():
            shutil.copy2(p, dst_dir / p.name)
    inf_txt = (dst_dir / "qcbluetooth_swiftpair_ext8480.inf").read_bytes().decode("utf-16", "ignore")
    if "NUBI8750" not in inf_txt:
        inf_txt = (dst_dir / "qcbluetooth_swiftpair_ext8480.inf").read_text(encoding="utf-8", errors="ignore")
    assert "NUBI8750" in inf_txt, "SwiftPair extension missing SUBSYS_NUBI8750!"
    cat_path = dst_dir / "qcbluetooth_swiftpair_ext8480.cat"
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(cat_path)])
    print("  [PASS] qcbluetooth_swiftpair_ext8480.cat verified")


INSTALL_CMD = r"""@echo off
setlocal
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator elevation...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo ===========================================================================
echo  NP05J SM8750 WCN7861 "Peach" Bluetooth Bring-Up Pack v1.3
echo  (Np05jStubPep v4.7 + qcuart8480 v30.1 + qcbluetooth8480 v30.3 RegFix)
echo ===========================================================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install_Bluetooth_NP05J.ps1"
echo.
echo Diagnostic report saved to: %USERPROFILE%\Desktop\np05j_bt_diag.txt
pause
"""

INSTALL_PS1 = r"""$ErrorActionPreference = 'Continue'
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Desktop = [Environment]::GetFolderPath('Desktop')
$Report  = Join-Path $Desktop 'np05j_bt_diag.txt'
$Lines   = New-Object System.Collections.Generic.List[string]

function Log([string]$Msg) {
    Write-Host $Msg
    $Lines.Add($Msg)
}

Log "=== NP05J SM8750 WCN7861 Peach Bluetooth Bring-Up v1.3 Report ==="
Log ("Generated: " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Log ("BaseDir  : " + $BaseDir)
Log ""

# 1. Inspect live DSDT BTEN flag via Win32 GetSystemFirmwareTable('ACPI', 'DSDT')
Log "=== [1] Live Booted ACPI DSDT BTEN / UAR1 / BTH0 Check ==="
try {
    $sig = @'
using System;
using System.Runtime.InteropServices;
public static class Np05jAcpiBt {
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern uint GetSystemFirmwareTable(uint prov, uint id, byte[] buf, uint sz);
    public static byte[] ReadTable(string tag) {
        uint prov = 0x41435049; // 'ACPI'
        uint id   = (uint)(tag[0] | (tag[1] << 8) | (tag[2] << 16) | (tag[3] << 24));
        uint sz   = GetSystemFirmwareTable(prov, id, null, 0);
        if (sz == 0) return null;
        byte[] b  = new byte[sz];
        if (GetSystemFirmwareTable(prov, id, b, sz) == 0) return null;
        return b;
    }
}
'@
    if (-not ('Np05jAcpiBt' -as [type])) { Add-Type -TypeDefinition $sig -ErrorAction Stop }
    $dsdt = [Np05jAcpiBt]::ReadTable('DSDT')
    if ($dsdt -ne $null -and $dsdt.Length -gt 64) {
        $btenState = 'NOT_FOUND'
        $lim = [Math]::Min($dsdt.Length - 10, 4096)
        for ($i = 36; $i -le $lim; $i++) {
            if ($dsdt[$i] -eq 0x08 -and $dsdt[$i+1] -eq 0x42 -and $dsdt[$i+2] -eq 0x54 -and
                $dsdt[$i+3] -eq 0x45 -and $dsdt[$i+4] -eq 0x4E -and $dsdt[$i+5] -eq 0x0C) {
                $val = [BitConverter]::ToUInt32($dsdt, $i + 6)
                $tag = [System.Text.Encoding]::ASCII.GetString($dsdt, $i + 6, 4)
                $btenState = ("0x{0:X8} ('{1}') @ +0x{2:X}" -f $val, $tag, $i)
                break
            }
        }
        Log ("  Live DSDT: Len={0} BTEN={1}" -f $dsdt.Length, $btenState)
    } else {
        Log "  Live DSDT: <unavailable>"
    }
} catch {
    Log ("  Live DSDT check error: " + $_.Exception.Message)
}
Log ""

# 1b. Restore clean stock BTH0 software key parameters directly via DEVPKEY_Device_Driver
$bthDrvKey = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F6B\0' -KeyName 'DEVPKEY_Device_Driver' -ErrorAction SilentlyContinue).Data
if ($bthDrvKey) {
    $bp = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$bthDrvKey\Parameters"
    if (Test-Path $bp) {
        Set-ItemProperty -Path $bp -Name 'SWInBandSleepEnabled' -Type DWord -Value 1 -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'ExplicitRtsWakeup' -Type DWord -Value 1 -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'HandleOffWipower' -Type DWord -Value 0 -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'DebugFlags' -Type DWord -Value ([int][uint32]0xC000C000) -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'DebugLevel' -Type DWord -Value 0x0001FFFF -ErrorAction SilentlyContinue
        Log ("  Restored clean stock BTH0 Parameters at $bp")
    }
}

# 2. Install the 4 signed EL1-safe Bluetooth driver packages (upgrades qcbluetooth8480 -> 30.3!)
Log "=== [2] Installing 4 Signed WCN7861 Bluetooth Packages via pnputil ==="
$Packages = @(
    'Np05jStubPep\Np05jStubPep.inf',
    'qcuart8480\qcuart8480.inf',
    'qcbluetooth8480_WHQL\qcbluetooth8480.inf',
    'qcbluetooth_swiftpair_ext8480_WHQL\qcbluetooth_swiftpair_ext8480.inf'
)
foreach ($rel in $Packages) {
    $infPath = Join-Path $BaseDir $rel
    Log ("--- pnputil /add-driver $rel /install ---")
    if (Test-Path $infPath) {
        $out = & pnputil.exe /add-driver $infPath /install 2>&1
        foreach ($l in $out) { Log ("  " + $l) }
    } else {
        Log ("  ERROR: Missing " + $infPath)
    }
}
Log ""

# 3. Ensure Bluetooth services are running, rescan, and cycle BTH0 if needed
Log "=== [3] Enabling Bluetooth Services, Rescanning & Starting BTH0 ==="
foreach ($svcName in @('bthserv', 'BTAGService')) {
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne 'Running') {
            try { Start-Service -Name $svcName -ErrorAction SilentlyContinue } catch {}
        }
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        Log ("  Service {0,-14}: {1}" -f $svcName, $svc.Status)
    } else {
        Log ("  Service {0,-14}: <not present>" -f $svcName)
    }
}
$scan = & pnputil.exe /scan-devices 2>&1
foreach ($l in $scan) { Log ("  scan: " + $l) }
Start-Sleep -Seconds 3

$bthDev = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match 'QCOM0F6B|DEV_0F6B' }
foreach ($d in $bthDev) {
    if ($d.Status -ne 'OK') {
        Log ("  Cycling " + $d.InstanceId + " (Status=" + $d.Status + ")...")
        $d1 = & pnputil.exe /disable-device $d.InstanceId 2>&1
        foreach ($l in $d1) { if ($l.ToString().Trim()) { Log ("    dis: " + $l) } }
        Start-Sleep -Seconds 1
        $e1 = & pnputil.exe /enable-device $d.InstanceId 2>&1
        foreach ($l in $e1) { if ($l.ToString().Trim()) { Log ("    ena: " + $l) } }
        Start-Sleep -Seconds 8
    }
}
Log ""

# 4. Inspect Np05jStubPep v4.7 UAR1 RCG Telemetry
Log "=== [4] Np05jStubPep UAR1 RCG Telemetry (HKLM:\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters) ==="
$pepReg = 'HKLM:\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters'
if (Test-Path $pepReg) {
    $p = Get-ItemProperty -Path $pepReg -ErrorAction SilentlyContinue
    Log ("  Uar1RegCount={0} Uar1PwrCtrlCount={1} LastReq={2} LastIdx={3} LastCmd=0x{4:X8} LastCfg=0x{5:X8} Timeouts={6}" -f `
        $p.Uar1RegCount, $p.Uar1PwrCtrlCount, $p.Uar1LastReq, $p.Uar1LastIdx, `
        ([uint32]($p.Uar1LastCmd -as [uint32])), ([uint32]($p.Uar1LastCfg -as [uint32])), $p.Uar1Timeouts)
} else {
    Log "  <Parameters key not written yet>"
}
Log ""

# 5. Inspect Bluetooth, UART, PEP, and Radio PnP Devices
Log "=== [5] Bluetooth / UART / PEP PnP Devices ==="
$btDevs = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object {
    $_.Class -eq 'Bluetooth' -or
    $_.InstanceId -match 'QCOM0F16|QCOM0F6B|DEV_0F6B|QCOM0F17|BTH\\|BTHENUM' -or
    $_.FriendlyName -match 'Bluetooth|Qualcomm\(R\) Bus|Stub Power Engine'
} | Sort-Object Class, InstanceId
foreach ($d in $btDevs) {
    $ver = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
    $inf = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction SilentlyContinue).Data
    $prob = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
    $pstat = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_ProblemStatus' -ErrorAction SilentlyContinue).Data
    Log ("  [{0,-7}] {1} | Class={2} | Prob={3} (0x{4:X}) | Ver={5} | Inf={6} | Id={7}" -f `
        $d.Status, $d.FriendlyName, $d.Class, $prob, ([uint32]($pstat -as [uint32])), $ver, $inf, $d.InstanceId)
}
Log ""

# 6. Check Windows Radio / BTHPORT Registry (BT MAC Address & HCI Version)
Log "=== [6] BTHPORT Radio Parameters (BDADDR / HCI / LMP Version) ==="
$bthPortReg = 'HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters'
if (Test-Path $bthPortReg) {
    $bp = Get-ItemProperty -Path $bthPortReg -ErrorAction SilentlyContinue
    if ($bp.LocalName) {
        $ln = [System.Text.Encoding]::UTF8.GetString($bp.LocalName).Trim([char]0)
        Log ("  LocalName: " + $ln)
    }
    $keysDir = Join-Path $bthPortReg 'Keys'
    if (Test-Path $keysDir) {
        $radios = Get-ChildItem -Path $keysDir -ErrorAction SilentlyContinue
        foreach ($r in $radios) { Log ("  BTHPORT Radio MAC Key: " + $r.PSChildName) }
    }
    $devReg = 'HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices'
    if (Test-Path $devReg) {
        $paired = Get-ChildItem -Path $devReg -ErrorAction SilentlyContinue
        Log ("  Paired devices count: " + ($paired | Measure-Object).Count)
    }
} else {
    Log "  <BTHPORT\Parameters not present yet>"
}
Log ""

# 7. Recent Bluetooth / UART System Events
Log "=== [7] Recent Bluetooth / qcuart / Kernel-PnP System Events (last 20) ==="
try {
    $evts = Get-WinEvent -FilterHashtable @{ LogName='System'; StartTime=(Get-Date).AddMinutes(-30) } -ErrorAction SilentlyContinue |
        Where-Object { $_.ProviderName -match 'BTH|Bluetooth|qcuart|qcbluetooth|Kernel-PnP' -or $_.Message -match 'QCOM0F16|QCOM0F6B|Bluetooth|BTHPORT|qcuart' } |
        Select-Object -First 20
    if ($evts) {
        foreach ($e in $evts) {
            $msg = ($e.Message -replace "[\r\n]+", " ").Trim()
            if ($msg.Length -gt 220) { $msg = $msg.Substring(0, 220) + "..." }
            Log ("  [{0}] Id={1} {2}: {3}" -f $e.TimeCreated.ToString('HH:mm:ss'), $e.Id, $e.ProviderName, $msg)
        }
    } else {
        Log "  <No matching events in last 30 min>"
    }
} catch {
    Log ("  Event query error: " + $_.Exception.Message)
}
Log ""

# 8. Safety Check: ALL Present Non-OK PnP Devices (GPU / OLED / Wi-Fi 7 / Audio / Mic MUST stay OK!)
Log "=== [8] Safety Check: Present Non-OK PnP Devices (GPU/OLED/Wi-Fi/Audio/Mic Must Stay OK) ==="
$bad = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'OK' }
if ($bad) {
    foreach ($d in $bad) {
        $prob = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
        Log ("  [{0,-7}] {1} | Prob={2} | Id={3}" -f $d.Status, $d.FriendlyName, $prob, $d.InstanceId)
    }
} else {
    Log "  [ALL CLEAR] 0 Present Non-OK PnP devices!"
}

# 9. Auto WPP Fallback Capture ONLY if ACPI\QCOM0F6B\0 is still not OK
$bthCheck = Get-PnpDevice -InstanceId 'ACPI\QCOM0F6B\0' -ErrorAction SilentlyContinue
if ($bthCheck -and $bthCheck.Status -ne 'OK') {
    Log ""
    Log "=== [9] Auto WPP Fallback Capture (BTH0 not OK yet) ==="
    $provFile = Join-Path $env:TEMP 'np05j_bt_prov_v12.txt'
    $etlPath  = Join-Path $Desktop 'np05j_bt_v12_wpp.etl'
    $provText = "{C484A08D-41CE-4CD6-AF73-06F987827ACE} 0xffffffff 5`r`n{A77E292C-44CF-4821-907A-93AC09231A2D} 0xffffffff 5`r`n{CE22E47E-2675-49C8-9D20-790BDACA429B} 0xffffffff 5`r`n"
    [System.IO.File]::WriteAllText($provFile, $provText, [System.Text.Encoding]::ASCII)
    if (Test-Path $etlPath) { Remove-Item $etlPath -Force -ErrorAction SilentlyContinue }
    & logman.exe stop np05jbt -ets 2>&1 | Out-Null
    $st = & logman.exe start np05jbt -pf $provFile -o $etlPath -bs 64 -nb 16 64 -ets 2>&1
    Log ("  logman start: " + (($st | ForEach-Object { $_.ToString().Trim() } | Where-Object { $_ }) -join ' | '))
    & pnputil.exe /disable-device "ACPI\QCOM0F6B\0" 2>&1 | Out-Null
    Start-Sleep -Seconds 1
    & pnputil.exe /enable-device "ACPI\QCOM0F6B\0" 2>&1 | Out-Null
    Start-Sleep -Seconds 5
    & logman.exe stop np05jbt -ets 2>&1 | Out-Null
    if (Test-Path $etlPath) {
        $eb = [System.IO.File]::ReadAllBytes($etlPath)
        Log ("  ETL Size: " + $eb.Length + " bytes (" + $etlPath + ")")
        $ms = New-Object System.IO.MemoryStream
        $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionMode]::Compress)
        $gz.Write($eb, 0, $eb.Length)
        $gz.Close()
        $gzBytes = $ms.ToArray()
        $ms.Close()
        if ($gzBytes.Length -le 262144) {
            $b64 = [Convert]::ToBase64String($gzBytes)
            Log "=== ETL_GZIP_BASE64_BEGIN ==="
            for ($off = 0; $off -lt $b64.Length; $off += 100) {
                $len = [Math]::Min(100, $b64.Length - $off)
                Log ($b64.Substring($off, $len))
            }
            Log "=== ETL_GZIP_BASE64_END ==="
        }
    }
}

$Lines | Set-Content -Path $Report -Encoding UTF8
Log ""
Log "Done! Saved diagnostic report to $Report"
"""


def main():
    ca_crt, sign_crt, sign_key = get_signing_creds()
    if WORK_DIR.exists():
        shutil.rmtree(WORK_DIR)
    WORK_DIR.mkdir(parents=True, exist_ok=True)

    build_np05j_stub_pep_v45(ca_crt, sign_crt, sign_key, WORK_DIR / "Np05jStubPep")
    stage_qcuart(ca_crt, sign_crt, sign_key, WORK_DIR / "qcuart8480")
    stage_qcbluetooth_peach_v302(ca_crt, sign_crt, sign_key, WORK_DIR / "qcbluetooth8480_WHQL")
    stage_swiftpair(ca_crt, WORK_DIR / "qcbluetooth_swiftpair_ext8480_WHQL")

    # Write 1-click installer (.cmd with strict CRLF, .ps1 UTF-8)
    (WORK_DIR / "Install_Bluetooth_NP05J.cmd").write_bytes(INSTALL_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii"))
    (WORK_DIR / "Install_Bluetooth_NP05J.ps1").write_text(INSTALL_PS1, encoding="utf-8")

    # Pack release ZIP
    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if OUT_ZIP.exists():
        OUT_ZIP.unlink()
    file_count = 0
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for root, _dirs, files in os.walk(WORK_DIR):
            for fn in sorted(files):
                fp = Path(root) / fn
                arc = fp.relative_to(WORK_DIR).as_posix()
                zf.write(fp, arc)
                file_count += 1

    raw = OUT_ZIP.read_bytes()
    md5 = hashlib.md5(raw).hexdigest()
    sha256 = hashlib.sha256(raw).hexdigest()
    print(f"\n[PASS] Built {OUT_ZIP.name}: {len(raw):,} bytes ({file_count} files)")
    print(f"       MD5    = {md5}")
    print(f"       SHA256 = {sha256}")


if __name__ == "__main__":
    main()
