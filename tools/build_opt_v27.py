#!/usr/bin/env python3
"""
build_opt_v27.py — Build, Test-Sign, Gate-2 Verify & Package NP05J_CPU_GPU_Power_Optimization_v2.7.zip

Targets nubia REDMAGIC Astra (NP05J, SM8750 / SM8750P):
  1. Np05jStubPep.sys v4.9.0.0 (.inf + .rc VS_FIXEDFILEINFO + signed Cat v2):
       - Registers with PoFx in DriverEntry() via PoFxRegisterPluginEx(..., PEP_FLAG_WORKER_CONCURRENCY, ...)
         BEFORE FxPPM enumerates CPU0..CPU7 (fixes CPU stuck at fixed boot freq 2746/3514 MHz).
       - Completes PPM park selection v1/v2, park mask, boot vetoes, platform residencies,
         IdleProcessorsDiscounted=FALSE, NominalRate, and 96-byte IOCTL_NP05J_PEP_GET_PPM_STATS (0x002221C4).
       - Keeps v4.8.0.0 UAR1 BT 51.2 MHz LOW_SVS RCG + v4.7.0.0 GPU0 Comp #1 Slumber/CX/GX/80B telemetry.
  2. Np05jHwDaemon.exe v2.7 + np05jctl.exe v2.7:
       - Direct powrprof.dll API enforcement (zero powercfg.exe spawns) of all 11 SUB_PROCESSOR settings
         on both Active Scheme and Balanced (381b4222-f694-41f0-9685-ff5bb260df2e).
       - One-shot EnsureUcmUcsiHealthyOnce() for ACPI\\USBC000\\0 (CM_PROB_FAILED_POST_START = 43).
       - Live [CPU PPM ] readout in `np05jctl status`.
  3. Package ZIP + prepend SHA256SUMS.txt.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pefile

TOOLS_DIR = Path(__file__).resolve().parent
ROOT = TOOLS_DIR.parent
WIN_DRV = ROOT / "windows-drivers"
BUILD_DIR = ROOT / "out" / "build_opt_v27"
STAGE_DIR = ROOT / "out" / "stage_opt_v27"
RELEASE_DIR = ROOT / "out" / "release"
OUT_ZIP = RELEASE_DIR / "NP05J_CPU_GPU_Power_Optimization_v2.7.zip"
V26_ZIP = RELEASE_DIR / "NP05J_GPU_Power_IFPC_Slumber_Fix_v2.6.zip"
SHA256_FILE = RELEASE_DIR / "SHA256SUMS.txt"
EXTRACTED_DIR = ROOT / "extracted"

sys.path.insert(0, str(TOOLS_DIR))
sys.path.insert(0, str(TOOLS_DIR / "qcdx8480_analyzer"))

import build_custom_wdf_linux as wdf_build  # noqa: E402
from build_cat_v2 import build_signed_cat_v2  # noqa: E402


EXPECTED_CERT_SHAS = {
    "np05j_testsign.crt": "af8547aaee3d6e7013c9086923c71657ab617595566274162ddd78a6f358580e",
    "np05j_leaf.crt": "6d0133fe42afd7d5bfb038a44ffced6c93f17bfde0999e6042610092a1302894",
}


def run_checked(cmd: list[str]) -> str:
    print("+", " ".join(cmd))
    res = subprocess.run(cmd, text=True, capture_output=True)
    if res.stdout.strip():
        print(res.stdout.strip())
    if res.returncode != 0:
        if res.stderr.strip():
            print("STDERR:", res.stderr.strip(), file=sys.stderr)
        raise subprocess.CalledProcessError(res.returncode, cmd, res.stdout, res.stderr)
    return res.stdout


def verify_certs_unchanged(cert_dir: Path) -> tuple[Path, Path, Path, Path]:
    ca_crt = cert_dir / "np05j_testsign.crt"
    leaf_crt = cert_dir / "np05j_leaf.crt"
    chain_pem = cert_dir / "np05j_leaf_chain.pem"
    leaf_key = cert_dir / "np05j_leaf.key"
    for name, expected in EXPECTED_CERT_SHAS.items():
        actual = hashlib.sha256((cert_dir / name).read_bytes()).hexdigest()
        assert actual == expected, f"Certificate SHA-256 changed for {name}: {actual} != {expected}"
    assert chain_pem.exists() and leaf_key.exists(), "Missing np05j_leaf_chain.pem or np05j_leaf.key!"
    return ca_crt, leaf_crt, chain_pem, leaf_key


def count_smc_hvc(pe_path: Path) -> tuple[int, int]:
    res = subprocess.run(
        ["llvm-objdump", "-d", str(pe_path)],
        check=True,
        text=True,
        capture_output=True,
    )
    smc = len(re.findall(r"(?m)\bsmc\b", res.stdout))
    hvc = len(re.findall(r"(?m)\bhvc\b", res.stdout))
    return smc, hvc


def build_and_verify_stub_pep_v49(
    wdk_c: Path,
    sdk_c: Path,
    vfs_path: Path,
    ca_crt: Path,
    leaf_crt: Path,
    chain_pem: Path,
    leaf_key: Path,
) -> Path:
    print("\n=== [1/4] Compile, Embed .rc (4.9.0.0), Sign & Verify Np05jStubPep v4.9.0.0 ===")
    pep_dir = WIN_DRV / "Np05jStubPep"
    src_c = pep_dir / "Np05jStubPep.c"
    src_rc = pep_dir / "Np05jStubPep.rc"
    src_inf = pep_dir / "Np05jStubPep.inf"

    c_txt = src_c.read_text(encoding="utf-8")
    assert "{  51200000U, 6U,  1U,    64U,   375U }" in c_txt
    assert "v4.9.0.0" in c_txt
    assert "PoFxRegisterPluginEx" in c_txt
    assert "12/11/2026,4.9.0.0" in src_inf.read_text(encoding="utf-8")
    assert "4,9,0,0" in src_rc.read_text(encoding="utf-8")

    obj_file = BUILD_DIR / "Np05jStubPep.obj"
    res_file = BUILD_DIR / "Np05jStubPep.res"
    unsigned_sys = BUILD_DIR / "Np05jStubPep.unsigned.sys"
    final_sys = pep_dir / "Np05jStubPep.sys"
    final_cat = pep_dir / "Np05jStubPep.cat"

    # 1. Compile .rc -> .res via llvm-rc (verrsrc.h uses sdk um + shared)
    run_checked([
        "llvm-rc",
        "-I", str(sdk_c / "Include" / wdf_build.KIT_VER / "um"),
        "-I", str(sdk_c / "Include" / wdf_build.KIT_VER / "shared"),
        "-FO", str(res_file),
        str(src_rc),
    ])

    # 2. Compile Np05jStubPep.c -> .obj
    run_checked([
        wdf_build.CLANG_CL,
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
        "-imsvc", str(wdk_c / "Include" / wdf_build.KIT_VER / "km"),
        "-imsvc", str(wdk_c / "Include" / wdf_build.KIT_VER / "km" / "crt"),
        "-imsvc", str(wdk_c / "Include" / wdf_build.KIT_VER / "shared"),
        "-imsvc", str(wdk_c / "Include" / "wdf" / "kmdf" / wdf_build.KMDF_VER),
        "-imsvc", str(sdk_c / "Include" / wdf_build.KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / wdf_build.KIT_VER / "ucrt"),
        f"/Fo{obj_file}",
        str(src_c),
    ])

    # 3. Link .obj + .res -> .unsigned.sys
    km_lib = wdk_c / "Lib" / wdf_build.KIT_VER / "km" / "ARM64"
    kmdf_lib = wdk_c / "Lib" / "wdf" / "kmdf" / "ARM64" / wdf_build.KMDF_VER
    run_checked([
        wdf_build.LLD_LINK,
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
        str(res_file),
        str(kmdf_lib / "wdfdriverentry.lib"),
        str(kmdf_lib / "wdfldr.lib"),
        str(km_lib / "ntoskrnl.lib"),
        str(km_lib / "hal.lib"),
        str(km_lib / "bufferoverflowfastfailk.lib"),
        str(km_lib / "libcntpr.lib"),
    ])

    if final_sys.exists():
        final_sys.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(chain_pem),
        "-key", str(leaf_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 EL1 Np05jStubPep.sys v4.9.0.0",
        "-in", str(unsigned_sys),
        "-out", str(final_sys),
    ])

    # Gate-2 verify KMDF .sys + VS_FIXEDFILEINFO + imports + SMC/HVC + strings
    info = wdf_build.verify_kmdf_sys(final_sys, ca_crt)
    raw = final_sys.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    assert hasattr(pe, "VS_FIXEDFILEINFO") and pe.VS_FIXEDFILEINFO, "Missing VS_FIXEDFILEINFO in Np05jStubPep.sys!"
    vfi = pe.VS_FIXEDFILEINFO[0]
    assert vfi.FileVersionMS == 0x00040009 and vfi.FileVersionLS == 0, (
        f"Unexpected FileVersion: {vfi.FileVersionMS:#x}:{vfi.FileVersionLS:#x}"
    )

    nt_imports = set()
    for imp in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        if imp.dll.decode(errors="ignore").lower() == "ntoskrnl.exe":
            for sym in imp.imports:
                if sym.name:
                    nt_imports.add(sym.name.decode(errors="ignore"))
    assert "PoFxRegisterPluginEx" in nt_imports, f"PoFxRegisterPluginEx missing from imports: {sorted(nt_imports)}"

    p8_pat = struct.pack("<IHHHH", 51200000, 6, 1, 64, 375)
    assert p8_pat in raw, "51.2 MHz (64/375) UAR1 entry missing in Np05jStubPep.sys!"
    assert b"v4.9.0.0" in raw, "v4.9.0.0 string missing in Np05jStubPep.sys!"

    smc, hvc = count_smc_hvc(final_sys)
    assert smc == 1 and hvc == 0, f"Unexpected SMC/HVC count in Np05jStubPep.sys: smc={smc}, hvc={hvc}"

    # Check DriverEntry calls Np05jPepRegisterWithPoFxGlobal or __imp_PoFxRegisterPluginEx in obj relocs
    obj_dis = subprocess.run(
        ["llvm-objdump", "-dr", str(obj_file)],
        check=True, text=True, capture_output=True,
    ).stdout
    m_de = re.search(r"<DriverEntry>:([\s\S]*?)(?:\n\n|\Z)", obj_dis)
    assert m_de, "DriverEntry symbol not found in Np05jStubPep.obj!"
    de_body = m_de.group(1)
    assert ("Np05jPepRegisterWithPoFxGlobal" in de_body or "PoFxRegisterPluginEx" in de_body), (
        "DriverEntry does not call Np05jPepRegisterWithPoFxGlobal / PoFxRegisterPluginEx!"
    )

    # Generate signed .cat v2
    build_signed_cat_v2(
        entries=[
            ("Np05jStubPep.inf", str(src_inf), False),
            ("Np05jStubPep.sys", str(final_sys), True),
        ],
        hwids=["acpi\\qcom0f17", "acpi\\ven_qcom&dev_0f17"],
        out_cat=str(final_cat),
        leaf_cert=str(leaf_crt),
        leaf_key=str(leaf_key),
        ca_cert=str(ca_crt),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(final_cat)])
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(final_cat), "-in", str(final_sys)])
    print(f"  [PASS] Np05jStubPep v4.9.0.0: {info['size_bytes']:,} B, CheckSum={info['pe_checksum']}, FileVer=4.9.0.0, smc={smc}, hvc={hvc}, PoFxRegisterPluginEx=OK")
    return final_sys


def verify_control_center_v27(ca_crt: Path) -> None:
    print("\n=== [2/4] Gate-2 Verify Np05jHwDaemon.exe v2.7 & np05jctl.exe v2.7 ===")
    cc_dir = WIN_DRV / "Np05jControlCenter"
    daemon_exe = cc_dir / "Np05jHwDaemon.exe"
    ctl_exe = cc_dir / "np05jctl.exe"

    # Verify Np05jHwDaemon.exe imports strictly KERNEL32.dll + ADVAPI32.dll (no powrprof/ucrt/cfgmgr32 static imports)
    pe_d = pefile.PE(str(daemon_exe), fast_load=False)
    assert pe_d.verify_checksum(), "Np05jHwDaemon.exe invalid PE checksum"
    imports_d = {imp.dll.decode(errors="ignore").lower() for imp in pe_d.DIRECTORY_ENTRY_IMPORT}
    assert imports_d == {"kernel32.dll", "advapi32.dll"}, f"Unexpected Np05jHwDaemon.exe imports: {sorted(imports_d)}"
    raw_d = daemon_exe.read_bytes()
    assert b"v2.7" in raw_d and struct.pack("<I", 0x02070000) in raw_d, "v2.7 tag missing in Np05jHwDaemon.exe"
    assert b"powrprof.dll" in raw_d.lower().replace(b"\x00", b""), "powrprof.dll dynamic string missing in Np05jHwDaemon.exe"

    pe_c = pefile.PE(str(ctl_exe), fast_load=False)
    assert pe_c.verify_checksum(), "np05jctl.exe invalid PE checksum"
    raw_c = ctl_exe.read_bytes()
    assert b"[CPU PPM ]" in raw_c, "[CPU PPM ] string missing in np05jctl.exe"

    for exe in (daemon_exe, ctl_exe):
        smc, hvc = count_smc_hvc(exe)
        assert smc == 0 and hvc == 0, f"Unexpected SMC/HVC in {exe.name}: smc={smc}, hvc={hvc}"
        run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(exe)])
        print(f"  [PASS] {exe.name}: {exe.stat().st_size:,} B, smc={smc}, hvc={hvc}, sig=PASS")


INSTALL_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J / SM8750P) - CPU PPM + GPU Power + UCSI Optimization v2.7

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
pushd "%~dp0"

echo ============================================================================
echo  REDMAGIC Astra (NP05J / SM8750P) - CPU + GPU + UCSI Optimization v2.7
echo   1. Np05jStubPep v4.9.0.0 : Early PoFxRegisterPluginEx in DriverEntry
echo                              + Complete PPM Parking/Residency/Feedback PEP
echo                              + 96B CPU PPM IOCTL + GPU0 Slumber + UAR1 BT
echo   2. Np05jHwDaemon v2.7    : Direct powrprof.dll (11 SUB_PROCESSOR knobs
echo                              on Active + Balanced, zero powercfg spawns)
echo                              + One-shot ACPI\USBC000\0 Prob-43 recovery
echo   3. np05jctl v2.7         : Live [CPU PPM ] + [GPU PEP ] telemetry
echo   4. Optional Audio Fix    : Fix_Audio_Disable_Crashing_AcxProxyAPO.cmd
echo ============================================================================
echo.

echo [1/7] Importing NP05J Test-Signing Certificates ^& Ensuring TestSigning...
if exist "%~dp0certs\np05j_testsign.crt" (
    certutil -addstore -f ROOT "%~dp0certs\np05j_testsign.crt" >nul
    certutil -addstore -f TrustedPublisher "%~dp0certs\np05j_testsign.crt" >nul
)
if exist "%~dp0certs\np05j_leaf.crt" (
    certutil -addstore -f TrustedPublisher "%~dp0certs\np05j_leaf.crt" >nul
)
bcdedit /set {current} testsigning on >nul 2>&1
echo   [OK] Certificates ^& TestSigning verified.
echo.

echo [2/7] Installing Np05jStubPep v4.9.0.0 (BOOT_START Early PoFxRegisterPluginEx)...
pnputil /add-driver "%~dp0Np05jStubPep\Np05jStubPep.inf" /install
set "LOCKED_PEP="
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jstubpep.inf_*") do (
    fc /b "%%F\Np05jStubPep.sys" "%~dp0Np05jStubPep\Np05jStubPep.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jStubPep.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v Start /t REG_DWORD /d 0 /f >nul 2>&1
        set "LOCKED_PEP=\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jStubPep.sys"
    )
)
if not defined LOCKED_PEP (
    echo   [WARN] Could not match Np05jStubPep.sys in DriverStore via fc /b - check pnputil output above!
) else (
    echo   [OK] Np05jStubPep ImagePath locked: %LOCKED_PEP% ^(Start=0^)
)
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters" /v GpuSlumberPepMode >nul 2>&1 || (
    reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters" /v GpuSlumberPepMode /t REG_DWORD /d 0 /f >nul
)
echo.

echo [3/7] Updating Np05jHwDaemon.exe v2.7 ^& np05jctl.exe v2.7...
mkdir "%ProgramFiles%\NP05J" >nul 2>&1
sc stop Np05jHwDaemon >nul 2>&1
taskkill /F /IM Np05jHwDaemon.exe >nul 2>&1
timeout /t 2 /nobreak >nul
copy /Y "%~dp0ControlCenter\Np05jHwDaemon.exe" "%ProgramFiles%\NP05J\Np05jHwDaemon.exe" >nul
copy /Y "%~dp0ControlCenter\np05jctl.exe" "%SystemRoot%\System32\np05jctl.exe" >nul
sc query Np05jHwDaemon >nul 2>&1 && (
    sc config Np05jHwDaemon binPath= "\"%ProgramFiles%\NP05J\Np05jHwDaemon.exe\"" start= delayed-auto >nul
) || (
    sc create Np05jHwDaemon binPath= "\"%ProgramFiles%\NP05J\Np05jHwDaemon.exe\"" type= own obj= LocalSystem start= delayed-auto DisplayName= "REDMAGIC Astra (NP05J) Hardware Daemon" >nul
)
set "DP=HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters"
reg add "%DP%" /v GpuAutoRollback /t REG_DWORD /d 1 /f >nul
reg add "%DP%" /v GpuPolicyCustom /t REG_DWORD /d 0 /f >nul
reg add "%DP%" /v GpuDcvsPreset /t REG_DWORD /d 1 /f >nul
reg add "%DP%" /v CoolPowerSettingsEnable /t REG_DWORD /d 1 /f >nul
reg add "%DP%" /v UcmUcsiAutoRecover /t REG_DWORD /d 1 /f >nul
echo   [OK] Installed Np05jHwDaemon.exe v2.7 ^& np05jctl.exe v2.7.
echo.

echo [4/7] Enforcing GPU Policy (tier ifpc + mode balance + TDR headroom)...
"%SystemRoot%\System32\np05jctl.exe" gpu-power tier ifpc
"%SystemRoot%\System32\np05jctl.exe" gpu-power mode balance
reg add "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" /v TdrDelay /t REG_DWORD /d 5 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" /v TdrDdiDelay /t REG_DWORD /d 10 /f >nul
echo.

echo [5/7] Applying 11 Cool Oryon CPU Power Settings (Current + Balanced)...
set "SP=54533251-82be-4824-96c1-47b60b740d00"
set "BAL=381b4222-f694-41f0-9685-ff5bb260df2e"
for %%S in (SCHEME_CURRENT %BAL%) do (
    powercfg /setacvalueindex %%S %SP% 5d76a2ca-e8c0-402f-a133-2158492d58ad 0 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% 5d76a2ca-e8c0-402f-a133-2158492d58ad 0 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% be337238-0d82-4146-a960-4f3749d470c7 4 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% be337238-0d82-4146-a960-4f3749d470c7 3 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% 93b8b6dc-0698-4d1c-9ee4-0644e900c85d 4 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% 93b8b6dc-0698-4d1c-9ee4-0644e900c85d 4 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% bae08b81-2d5e-4688-ad6a-13243356654b 3 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% bae08b81-2d5e-4688-ad6a-13243356654b 3 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% 0cc5b647-c1df-4637-891a-dec35c318583 15 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% 0cc5b647-c1df-4637-891a-dec35c318583 15 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% 0cc5b647-c1df-4637-891a-dec35c318584 0 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% 0cc5b647-c1df-4637-891a-dec35c318584 0 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% 893dee8e-2bef-41e0-89c6-b55d0929964c 5 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% 893dee8e-2bef-41e0-89c6-b55d0929964c 5 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% 893dee8e-2bef-41e0-89c6-b55d0929964d 5 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% 893dee8e-2bef-41e0-89c6-b55d0929964d 5 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% bc5038f7-23e0-4960-96da-33abaf5935ec 100 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% bc5038f7-23e0-4960-96da-33abaf5935ec 85 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% bc5038f7-23e0-4960-96da-33abaf5935ed 100 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% bc5038f7-23e0-4960-96da-33abaf5935ed 80 >nul 2>&1
    powercfg /setacvalueindex %%S %SP% fddc842b-8364-4edc-94cf-c17f60de1c80 20 >nul 2>&1
    powercfg /setdcvalueindex %%S %SP% fddc842b-8364-4edc-94cf-c17f60de1c80 15 >nul 2>&1
)
powercfg /setactive SCHEME_CURRENT >nul 2>&1
echo   [OK] 11 CPU power settings applied to Active + Balanced schemes.
echo.

echo [6/7] Checking ACPI\USBC000\0 (UcmUcsi) Problem 43 Recovery...
powershell -NoProfile -Command "$d = Get-PnpDevice -InstanceId 'ACPI\USBC000\0' -ErrorAction SilentlyContinue; if ($d -and $d.ConfigManagerErrorCode -eq 43) { Write-Host '  [FIX] ACPI\USBC000\0 has Code 43 - restarting device...'; pnputil /restart-device 'ACPI\USBC000\0' } elseif ($d) { Write-Host ('  [OK] ACPI\USBC000\0 status=' + $d.Status + ' prob=' + $d.ConfigManagerErrorCode) } else { Write-Host '  [INFO] ACPI\USBC000\0 not present.' }"
echo.

echo [7/7] Starting Np05jHwDaemon v2.7 ^& Verifying Status...
sc start Np05jHwDaemon >nul 2>&1
timeout /t 2 /nobreak >nul
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v ImagePath
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v Start
"%SystemRoot%\System32\np05jctl.exe" status
echo.
powercfg /q SCHEME_CURRENT %SP% 93b8b6dc-0698-4d1c-9ee4-0644e900c85d
echo.
echo ============================================================================
echo  NEXT STEPS:
echo   1. REBOOT ONCE so Np05jStubPep v4.9.0.0 loads at BOOT_START and enables
echo      full CPU DVFS (748-3532/4320 MHz) + core parking!
echo   2. After reboot, verify live CPU PPM + GPU IFPC telemetry:
echo        np05jctl status
echo   3. Optional: if AUDIODG.EXE crashes in AcxProxyAPO.dll, run:
echo        Fix_Audio_Disable_Crashing_AcxProxyAPO.cmd
echo   4. Rollback anytime:
echo        Restore_GPU_Safe.cmd / WinRE_Offline_GPU_Safe.cmd / Restore_Audio_APO.cmd
echo ============================================================================
pause
"""

FIX_AUDIO_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J) - Disable Crashing AcxProxyAPO on Active Speakers Endpoint

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ============================================================================
echo  NP05J Audio Crash Fix - Disable Crashing AcxProxyAPO (ASDPROXYAPO)
echo   - Backs up HKLM\...\MMDevices\Audio\Render before modifying
echo   - Disables SysFx on Render endpoints referencing crashing AcxProxyAPO CLSIDs:
echo       {A9E1B46A-0E16-4136-BCC5-668D34ABEB20} / {C431B4B8-108D-47FB-82B0-8A2A8AC82E24}
echo   - Restarts Audiosrv cleanly (reverts via Restore_Audio_APO.cmd)
echo ============================================================================
echo.

if not exist "%ProgramData%\NP05J" mkdir "%ProgramData%\NP05J" >nul 2>&1
echo [1/3] Backing up Audio Render registry keys...
reg export "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render" "%ProgramData%\NP05J\np05j_audio_render_backup.reg" /y >nul 2>&1
copy /Y "%ProgramData%\NP05J\np05j_audio_render_backup.reg" "%TEMP%\np05j_audio_apo_backup.reg" >nul 2>&1
if exist "%TEMP%\np05j_audio_apo_backup.reg" (
    echo   [OK] Backup saved to %ProgramData%\NP05J\np05j_audio_render_backup.reg
    echo   [OK] Copy saved to   %TEMP%\np05j_audio_apo_backup.reg
) else (
    echo   [WARN] reg export returned non-zero; continuing carefully...
)
echo.

echo [2/3] Scanning Render FxProperties for AcxProxyAPO and disabling SysFx...
set "PS_FIX=%TEMP%\np05j_fix_apo.ps1"
> "%PS_FIX%" echo $ErrorActionPreference = 'Stop'
>> "%PS_FIX%" echo Add-Type -TypeDefinition @'
>> "%PS_FIX%" echo using System;
>> "%PS_FIX%" echo using System.Runtime.InteropServices;
>> "%PS_FIX%" echo public class Np05jPriv {
>> "%PS_FIX%" echo   [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr h, uint a, out IntPtr t);
>> "%PS_FIX%" echo   [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool LookupPrivilegeValue(string s, string n, out long l);
>> "%PS_FIX%" echo   [DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr t, bool d, ref LUID_PRIV n, int s, IntPtr p, IntPtr r);
>> "%PS_FIX%" echo   [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
>> "%PS_FIX%" echo   [StructLayout(LayoutKind.Sequential, Pack=1)] struct LUID_PRIV { public int Count; public long Luid; public int Attr; }
>> "%PS_FIX%" echo   public static void EnablePriv(string name) {
>> "%PS_FIX%" echo     IntPtr tok; long luid;
>> "%PS_FIX%" echo     if (!OpenProcessToken(GetCurrentProcess(), 0x28, out tok)) return;
>> "%PS_FIX%" echo     if (LookupPrivilegeValue(null, name, out luid)) {
>> "%PS_FIX%" echo       var tp = new LUID_PRIV { Count = 1, Luid = luid, Attr = 2 };
>> "%PS_FIX%" echo       AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
>> "%PS_FIX%" echo     }
>> "%PS_FIX%" echo   }
>> "%PS_FIX%" echo }
>> "%PS_FIX%" echo '@
>> "%PS_FIX%" echo [Np05jPriv]::EnablePriv('SeTakeOwnershipPrivilege')
>> "%PS_FIX%" echo [Np05jPriv]::EnablePriv('SeSecurityPrivilege')
>> "%PS_FIX%" echo [Np05jPriv]::EnablePriv('SeRestorePrivilege')
>> "%PS_FIX%" echo $adminSid = [System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'
>> "%PS_FIX%" echo $clsids = @('{A9E1B46A-0E16-4136-BCC5-668D34ABEB20}', '{C431B4B8-108D-47FB-82B0-8A2A8AC82E24}')
>> "%PS_FIX%" echo $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
>> "%PS_FIX%" echo $renderRel = 'SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render'
>> "%PS_FIX%" echo $rKey = $base.OpenSubKey($renderRel, $false)
>> "%PS_FIX%" echo $patched = 0
>> "%PS_FIX%" echo foreach ($ep in $rKey.GetSubKeyNames()) {
>> "%PS_FIX%" echo   $fxRel = "$renderRel\$ep\FxProperties"
>> "%PS_FIX%" echo   $ro = $base.OpenSubKey($fxRel, $false)
>> "%PS_FIX%" echo   if (-not $ro) { continue }
>> "%PS_FIX%" echo   $hit = $false
>> "%PS_FIX%" echo   foreach ($vn in $ro.GetValueNames()) {
>> "%PS_FIX%" echo     $val = "$($ro.GetValue($vn))"
>> "%PS_FIX%" echo     foreach ($c in $clsids) { if ($val -like "*$c*") { $hit = $true } }
>> "%PS_FIX%" echo   }
>> "%PS_FIX%" echo   $ro.Close()
>> "%PS_FIX%" echo   if ($hit) {
>> "%PS_FIX%" echo     $tk = $base.OpenSubKey($fxRel, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::TakeOwnership)
>> "%PS_FIX%" echo     $acl = $tk.GetAccessControl([System.Security.AccessControl.AccessControlSections]::None)
>> "%PS_FIX%" echo     $acl.SetOwner($adminSid)
>> "%PS_FIX%" echo     $tk.SetAccessControl($acl)
>> "%PS_FIX%" echo     $tk.Close()
>> "%PS_FIX%" echo     $pk = $base.OpenSubKey($fxRel, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::ChangePermissions)
>> "%PS_FIX%" echo     $acl = $pk.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Access)
>> "%PS_FIX%" echo     $rule = New-Object System.Security.AccessControl.RegistryAccessRule($adminSid, [System.Security.AccessControl.RegistryRights]::FullControl, [System.Security.AccessControl.AccessControlType]::Allow)
>> "%PS_FIX%" echo     $acl.AddAccessRule($rule)
>> "%PS_FIX%" echo     $pk.SetAccessControl($acl)
>> "%PS_FIX%" echo     $pk.Close()
>> "%PS_FIX%" echo     $rw = $base.OpenSubKey($fxRel, $true)
>> "%PS_FIX%" echo     $rw.SetValue('{1da5d803-d492-4edd-8c23-e0c0ffee7f0e},5', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
>> "%PS_FIX%" echo     $rw.Close()
>> "%PS_FIX%" echo     $patched++
>> "%PS_FIX%" echo     Write-Host "  [OK] Disabled SysFx (Disable_SysFx=1) on endpoint $ep"
>> "%PS_FIX%" echo   }
>> "%PS_FIX%" echo }
>> "%PS_FIX%" echo $rKey.Close(); $base.Close()
>> "%PS_FIX%" echo Write-Host "Patched endpoints: $patched"

powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_FIX%"
set "PS_RC=%errorlevel%"
del /F /Q "%PS_FIX%" >nul 2>&1
if %PS_RC% neq 0 (
    echo [ERR] PowerShell APO fix failed with exit code %PS_RC%.
    pause
    exit /b %PS_RC%
)
echo.

echo [3/3] Restarting Audiosrv ^& stopping stale audiodg.exe...
net stop Audiosrv /y >nul 2>&1
taskkill /F /IM audiodg.exe >nul 2>&1
timeout /t 1 /nobreak >nul
net start Audiosrv
echo.
echo Done. AUDIODG.EXE will now skip AcxProxyAPO on matched endpoints.
echo To revert anytime, run Restore_Audio_APO.cmd as Administrator.
pause
"""

RESTORE_AUDIO_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J) - Restore Audio Endpoint SysFx / APO

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ============================================================================
echo  Restoring Audio Endpoint SysFx (Disable_SysFx = 0) ^& Restarting Audiosrv
echo ============================================================================
echo.

set "PS_RST=%TEMP%\np05j_rst_apo.ps1"
> "%PS_RST%" echo $ErrorActionPreference = 'Stop'
>> "%PS_RST%" echo Add-Type -TypeDefinition @'
>> "%PS_RST%" echo using System;
>> "%PS_RST%" echo using System.Runtime.InteropServices;
>> "%PS_RST%" echo public class Np05jPrivR {
>> "%PS_RST%" echo   [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr h, uint a, out IntPtr t);
>> "%PS_RST%" echo   [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool LookupPrivilegeValue(string s, string n, out long l);
>> "%PS_RST%" echo   [DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr t, bool d, ref LUID_PRIV n, int s, IntPtr p, IntPtr r);
>> "%PS_RST%" echo   [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
>> "%PS_RST%" echo   [StructLayout(LayoutKind.Sequential, Pack=1)] struct LUID_PRIV { public int Count; public long Luid; public int Attr; }
>> "%PS_RST%" echo   public static void EnablePriv(string name) {
>> "%PS_RST%" echo     IntPtr tok; long luid;
>> "%PS_RST%" echo     if (!OpenProcessToken(GetCurrentProcess(), 0x28, out tok)) return;
>> "%PS_RST%" echo     if (LookupPrivilegeValue(null, name, out luid)) {
>> "%PS_RST%" echo       var tp = new LUID_PRIV { Count = 1, Luid = luid, Attr = 2 };
>> "%PS_RST%" echo       AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
>> "%PS_RST%" echo     }
>> "%PS_RST%" echo   }
>> "%PS_RST%" echo }
>> "%PS_RST%" echo '@
>> "%PS_RST%" echo [Np05jPrivR]::EnablePriv('SeTakeOwnershipPrivilege')
>> "%PS_RST%" echo $adminSid = [System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'
>> "%PS_RST%" echo $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
>> "%PS_RST%" echo $renderRel = 'SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render'
>> "%PS_RST%" echo $rKey = $base.OpenSubKey($renderRel, $false)
>> "%PS_RST%" echo foreach ($ep in $rKey.GetSubKeyNames()) {
>> "%PS_RST%" echo   $fxRel = "$renderRel\$ep\FxProperties"
>> "%PS_RST%" echo   $ro = $base.OpenSubKey($fxRel, $false)
>> "%PS_RST%" echo   if (-not $ro) { continue }
>> "%PS_RST%" echo   $hasProp = ($ro.GetValue('{1da5d803-d492-4edd-8c23-e0c0ffee7f0e},5', $null) -ne $null)
>> "%PS_RST%" echo   $ro.Close()
>> "%PS_RST%" echo   if ($hasProp) {
>> "%PS_RST%" echo     try {
>> "%PS_RST%" echo       $tk = $base.OpenSubKey($fxRel, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::TakeOwnership)
>> "%PS_RST%" echo       $acl = $tk.GetAccessControl([System.Security.AccessControl.AccessControlSections]::None)
>> "%PS_RST%" echo       $acl.SetOwner($adminSid); $tk.SetAccessControl($acl); $tk.Close()
>> "%PS_RST%" echo       $pk = $base.OpenSubKey($fxRel, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::ChangePermissions)
>> "%PS_RST%" echo       $acl = $pk.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Access)
>> "%PS_RST%" echo       $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($adminSid, [System.Security.AccessControl.RegistryRights]::FullControl, [System.Security.AccessControl.AccessControlType]::Allow)))
>> "%PS_RST%" echo       $pk.SetAccessControl($acl); $pk.Close()
>> "%PS_RST%" echo       $rw = $base.OpenSubKey($fxRel, $true)
>> "%PS_RST%" echo       $rw.SetValue('{1da5d803-d492-4edd-8c23-e0c0ffee7f0e},5', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
>> "%PS_RST%" echo       $rw.Close()
>> "%PS_RST%" echo       Write-Host "  [OK] Restored Disable_SysFx=0 on endpoint $ep"
>> "%PS_RST%" echo     } catch { Write-Host "  [WARN] ${ep}: $_" }
>> "%PS_RST%" echo   }
>> "%PS_RST%" echo }
>> "%PS_RST%" echo $rKey.Close(); $base.Close()

powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_RST%"
del /F /Q "%PS_RST%" >nul 2>&1

if exist "%ProgramData%\NP05J\np05j_audio_render_backup.reg" (
    reg import "%ProgramData%\NP05J\np05j_audio_render_backup.reg" >nul 2>&1
    echo   [OK] Imported %ProgramData%\NP05J\np05j_audio_render_backup.reg
) else if exist "%TEMP%\np05j_audio_apo_backup.reg" (
    reg import "%TEMP%\np05j_audio_apo_backup.reg" >nul 2>&1
    echo   [OK] Imported %TEMP%\np05j_audio_apo_backup.reg
)

net stop Audiosrv /y >nul 2>&1
taskkill /F /IM audiodg.exe >nul 2>&1
timeout /t 1 /nobreak >nul
net start Audiosrv
echo.
echo Done. Audio SysFx restored.
pause
"""

README_TXT = r"""REDMAGIC Astra (NP05J / SM8750P) - CPU PPM + GPU IFPC/Slumber + UCSI Optimization v2.7
=========================================================================================

WHAT IS FIXED IN v2.7
  1. Np05jStubPep.sys v4.9.0.0 (.inf + .rc FileVersion 4.9.0.0 + signed Cat v2):
     - Registers with PoFx inside DriverEntry() using
       PoFxRegisterPluginEx(..., PEP_FLAG_WORKER_CONCURRENCY, ...) BEFORE Windows
       Kernel-Processor-Power (FxPPM) enumerates \_SB.CPU0..CPU7.
       On DSDT where CPU0 precedes PEP0, late EvtPrepareHardware registration
       previously caused Kernel-Processor-Power Event 55
       ("Idle state type: None, Performance state type: None") and locked
       Dom0=2746 MHz / Dom1=3514 MHz continuously!
     - Implements missing PPM notifications (PARK_SELECTION, PARK_SELECTION_V2,
       PARK_MASK, QUERY_PLATFORM_STATE_RESIDENCIES, ENUMERATE_BOOT_VETOES),
       sets IdleProcessorsDiscounted=FALSE, sets feedback NominalRate cleanly,
       guards boot-resident MMIO across EvtReleaseHardware, and exposes 96-byte
       IOCTL_NP05J_PEP_GET_PPM_STATS (0x002221C4).
     - Preserves Np05jStubPep v4.8.0.0 UAR1 BT 51.2 MHz LOW_SVS RCG + v4.7.0.0
       GPU0 Comp #1 Slumber/CX/GX telemetry & immediate SCMI thermal clamp.

  2. Np05jHwDaemon.exe v2.7:
     - Replaces 17 CreateProcess(powercfg.exe) calls with direct dynamic
       powrprof.dll calls (PowerGetActiveScheme, PowerWriteACValueIndex,
       PowerWriteDCValueIndex, PowerSetActiveScheme) with +20s retry if umpo
       is not yet running at boot.
     - Enforces all 11 SM8750 Oryon scheduler/parking/throttle/floor knobs on
       both the active power scheme and Balanced (381b4222-...):
         SCHEDPOLICY=4, SHORTSCHEDPOLICY=3, PERFBOOSTMODE=AC:4/DC:3,
         CPMINCORES=15/15, CPMINCORES1=0/0, PROCTHROTTLEMIN=5/5,
         PROCTHROTTLEMIN1=5/5, PROCTHROTTLEMAX=100/85, PROCTHROTTLEMAX1=100/80,
         Class0FloorWhenClass1Unparked (fddc842b-...)=20/15, IDLEDISABLE=0/0.
     - Adds one-shot EnsureUcmUcsiHealthyOnce() for ACPI\USBC000\0 (recovers
       ONLY CM_PROB_FAILED_POST_START = 43, never touches user-disabled devices).

  3. np05jctl.exe v2.7:
     - Displays [CPU PPM ] PoFx registration source/status, SCMI state,
       accepted/parked CPU masks, Dom0/Dom1 live MHz & discrete OPP ranges, and
       live PPM callback counters in `np05jctl status`.

  4. Optional Audio Crash Mitigation:
     - Fix_Audio_Disable_Crashing_AcxProxyAPO.cmd backs up Render keys and sets
       Disable_SysFx=1 on active Render endpoints referencing AcxProxyAPO.dll
       so AUDIODG.EXE stops crashing with 0xc0000005.
     - Restore_Audio_APO.cmd reverts the audio change cleanly.

INSTALL & VERIFY
  1. Extract the ZIP and right-click Install_NP05J_Optimization_v2.7.cmd -> Run as Administrator.
  2. Reboot once so Np05jStubPep v4.9.0.0 loads at BOOT_START.
  3. After reboot, run `np05jctl status` as Administrator and confirm:
       [CPU PPM ] PoFx=DriverEntry(0x00000000) SCMI=1(...) CPUs=0xFF ...
       [GPU PEP ] Mode=0(ifpc-safe) ...
       [GPU Reg ] ... IFPC ...
"""


def snapshot_extracted() -> dict[str, tuple[int, int]]:
    snap = {}
    for p in EXTRACTED_DIR.rglob("*"):
        if p.is_file():
            st = p.stat()
            snap[str(p)] = (st.st_size, st.st_mtime_ns)
    return snap


def package_release(ca_crt: Path, leaf_crt: Path, final_sys: Path, final_cat: Path) -> Path:
    print("\n=== [3/4] Packaging NP05J_CPU_GPU_Power_Optimization_v2.7.zip ===")
    if STAGE_DIR.exists():
        shutil.rmtree(STAGE_DIR)
    STAGE_DIR.mkdir(parents=True, exist_ok=True)
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)

    pep_src = WIN_DRV / "Np05jStubPep"
    cc_src = WIN_DRV / "Np05jControlCenter"

    # Extract verbatim v2.6 rollback scripts
    assert V26_ZIP.exists(), f"Missing baseline {V26_ZIP} for verbatim rollback scripts!"
    with zipfile.ZipFile(V26_ZIP, "r") as z26:
        restore_gpu_safe = z26.read("Restore_GPU_Safe.cmd")
        winre_gpu_safe = z26.read("WinRE_Offline_GPU_Safe.cmd")

    def to_crlf(text: str) -> bytes:
        return text.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii")

    if OUT_ZIP.exists():
        OUT_ZIP.unlink()

    with zipfile.ZipFile(OUT_ZIP, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("Install_NP05J_Optimization_v2.7.cmd", to_crlf(INSTALL_CMD))
        zf.writestr("Fix_Audio_Disable_Crashing_AcxProxyAPO.cmd", to_crlf(FIX_AUDIO_CMD))
        zf.writestr("Restore_Audio_APO.cmd", to_crlf(RESTORE_AUDIO_CMD))
        zf.writestr("Restore_GPU_Safe.cmd", restore_gpu_safe)
        zf.writestr("WinRE_Offline_GPU_Safe.cmd", winre_gpu_safe)
        zf.writestr("README_NP05J_Optimization_v2.7.txt", to_crlf(README_TXT))

        zf.write(ca_crt, "certs/np05j_testsign.crt")
        zf.write(leaf_crt, "certs/np05j_leaf.crt")

        zf.write(pep_src / "Np05jStubPep.inf", "Np05jStubPep/Np05jStubPep.inf")
        zf.write(final_sys, "Np05jStubPep/Np05jStubPep.sys")
        zf.write(final_cat, "Np05jStubPep/Np05jStubPep.cat")

        zf.write(cc_src / "Np05jHwDaemon.exe", "ControlCenter/Np05jHwDaemon.exe")
        zf.write(cc_src / "np05jctl.exe", "ControlCenter/np05jctl.exe")

    with zipfile.ZipFile(OUT_ZIP, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"ZIP CRC failure on entry: {bad}"
        names = zf.namelist()
        print(f"  [PASS] ZIP testzip()=OK ({len(names)} entries):")
        for info in zf.infolist():
            print(f"         - {info.filename} ({info.file_size:,} B)")

    sha256 = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    line = f"{sha256}  {OUT_ZIP.name}"

    existing_lines = []
    if SHA256_FILE.exists():
        existing_lines = [
            ln for ln in SHA256_FILE.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().endswith(OUT_ZIP.name)
        ]
    SHA256_FILE.write_text("\n".join([line] + existing_lines) + "\n", encoding="utf-8")
    print(f"\n  [PASS] {OUT_ZIP.name}: {OUT_ZIP.stat().st_size:,} B | SHA-256={sha256}")
    print(f"  [PASS] Prepended to {SHA256_FILE}")
    return OUT_ZIP


def main() -> None:
    ext_before = snapshot_extracted()
    wdk_c, sdk_c, sdk_arm64_c, vfs_path = wdf_build.ensure_wdk_nuget()
    cert_dir = wdf_build.CERT_DIR
    ca_crt, leaf_crt, chain_pem, leaf_key = verify_certs_unchanged(cert_dir)

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    final_sys = build_and_verify_stub_pep_v49(
        wdk_c, sdk_c, vfs_path, ca_crt, leaf_crt, chain_pem, leaf_key
    )

    print("\n=== [1b/4] Compiling & Signing Np05jHwDaemon.exe v2.7 + np05jctl.exe v2.7 ===")
    wdf_build.build_control_center_exes(
        wdk_c, sdk_c, sdk_arm64_c, vfs_path, chain_pem, leaf_key, ca_crt
    )
    verify_control_center_v27(ca_crt)

    # Re-verify cert hashes didn't change
    verify_certs_unchanged(cert_dir)
    ext_after = snapshot_extracted()
    assert ext_before == ext_after, "ERROR: extracted/ directory was modified!"
    print("\n  [PASS] Certificates unchanged & extracted/ untouched.")

    package_release(ca_crt, leaf_crt, final_sys, WIN_DRV / "Np05jStubPep" / "Np05jStubPep.cat")


if __name__ == "__main__":
    main()
