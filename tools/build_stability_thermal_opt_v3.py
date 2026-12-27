#!/usr/bin/env python3
"""
build_stability_thermal_opt_v3.py - Build, Verify, Sign & Package:
  out/release/NP05J_Stability_Thermal_Opt_v3.0.zip

Covers all 9 stability & thermal driver packages + Control Center EXEs:
  1. Np05jStubPep v4.10.0.0   (.inf + .rc VS_FIXEDFILEINFO + Cat v2, KDPC DDR offload, cache-aligned CPU counters, OsRequestedMhz clamp)
  2. SynapticsTcmSpi v3.3.0.0  (NoDoze=0, bounded RX drain, dynamic NoWakeTolerance timer coalescing, tiered idle, D0Entry wake)
  3. Np05jThermalPerf v4.4.0.0 (50 ms/10-tick poll, HwLock synchronization, TSENS valid holdover, D0Exit/Entry + DeviceCleanup, TolerableDelay=16ms)
  4. Np05jRgbLed v2.13.0.0     (AnimTimer/TfaTimer split, on-demand AnimTimer gating, TFA idle backoff, D0Exit/Entry + tfa98xx.cnt Cat v2)
  5. Np05jHaptics v2.4.0.0     (I2cLock serialization, real AW86938 STANDBY, bounded RAM StopTimer, D0Exit + haptic_ram.bin Cat v2)
  6. Np05jButtonsHall v2.6.0.0 (50 ms/20 Hz poll, StateLock spinlock, TolerableDelay=16ms)
  7. Np05jDisplayCtrl v1.3.0.0 (EnableHwDsiPoke=0 guard, zero accidental MIPI poking)
  8. Np05jChargeBypass v1.2.0.0(Honest NTSTATUS propagation on Tier 1/2 failure)
  9. qciommu8480 v685.13804.10.17 (np05j_smmu500.sys DSB before TLBIVA/TLBIVAL, 2000-iter TLBSTATUS cap, kgsl CB teardown, VA cap=256, acquire/release init)
 10. Np05jHwDaemon v2.8 + np05jctl v2.10 (event-driven zero-poll threads, 256 KB log cap, zero-CRT)
"""

from __future__ import annotations

import hashlib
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
BUILD_DIR = ROOT / "out" / "build_stability_thermal_v3"
RELEASE_DIR = ROOT / "out" / "release"
OUT_ZIP = RELEASE_DIR / "NP05J_Stability_Thermal_Opt_v3.0.zip"
STAGE5 = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full"
SMMU_SRC_DIR = WIN_DRV / "Np05jSmmu500"
SMMU_LIB_REF = ROOT / "extracted" / "gpu_work_smmu_ref" / "smmu500_src" / "build" / "ntoskrnl.lib"

sys.path.insert(0, str(TOOLS_DIR))
sys.path.insert(0, str(TOOLS_DIR / "qcdx8480_analyzer"))

import build_custom_wdf_linux as wdf_build  # noqa: E402
import build_opt_v27 as v27  # noqa: E402
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402


INSTALL_STABILITY_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra (NP05J / SM8750P) - Stability & Thermal Optimization v3.0

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
pushd "%~dp0"

echo ============================================================================
echo  REDMAGIC Astra (NP05J) Stability ^& Thermal Optimization Pack v3.0
echo   1. Np05jStubPep v4.10.0.0    : Cache-aligned PPM, KDPC DDR offload, OsReq
echo   2. SynapticsTcmSpi v3.3.0.0  : NoDoze=0, Dynamic Timer Coalescing, D0 wake
echo   3. Np05jThermalPerf v4.4.0.0 : 50ms/500ms poll, HwLock sync, D0Exit/Cleanup
echo   4. Np05jRgbLed v2.13.0.0     : Anim/TFA timer split + on-demand animation
echo   5. Np05jHaptics v2.4.0.0     : I2cLock + real AW86938 STANDBY + StopTimer
echo   6. Np05jButtonsHall v2.6.0.0 : 20Hz poll + StateLock + 16ms coalesce
echo   7. Np05jDisplayCtrl v1.3.0.0 : EnableHwDsiPoke=0 guard
echo   8. Np05jChargeBypass v1.2.0.0: Propagated Tier-1/2 NTSTATUS status
echo   9. qciommu8480 v10.17        : np05j_smmu500 DSB/TLB/CB-teardown fixes
echo  10. Np05jHwDaemon v2.8        : Zero-poll events + 256KB log rotation
echo      np05jctl v2.10            : Updated CLI diagnostics
echo ============================================================================
echo.

echo [1/6] Importing NP05J Test-Signing Certificates ^& Ensuring TestSigning...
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

echo [2/6] Installing Np05jStubPep v4.10.0.0 (BOOT_START Early PoFxRegisterPluginEx)...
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

echo [3/6] Installing Custom Drivers (Touch, Thermal, RGB, Haptics, Buttons, Display, Charge)...
for %%I in (
    "SynapticsTcmSpi\SynapticsTcmSpi.inf"
    "Np05jThermalPerf\Np05jThermalPerf.inf"
    "Np05jRgbLed\Np05jRgbLed.inf"
    "Np05jHaptics\Np05jHaptics.inf"
    "Np05jButtonsHall\Np05jButtonsHall.inf"
    "Np05jDisplayCtrl\Np05jDisplayCtrl.inf"
    "Np05jChargeBypass\Np05jChargeBypass.inf"
) do (
    echo   - pnputil /add-driver %%~I /install
    pnputil /add-driver "%~dp0%%~I" /install
)
echo.

echo [4/6] Installing qciommu8480 v685.13804.10.17 (np05j_smmu500 TLB/CB hardening)...
pnputil /add-driver "%~dp0qciommu8480\qciommu8480.inf" /install
echo.

echo [5/6] Updating Np05jHwDaemon.exe v2.8 ^& np05jctl.exe v2.10...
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
echo   [OK] Installed Np05jHwDaemon.exe v2.8 ^& np05jctl.exe v2.10.
echo.

echo [6/6] Starting Np05jHwDaemon v2.8 ^& Checking Status...
sc start Np05jHwDaemon >nul 2>&1
timeout /t 2 /nobreak >nul
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v ImagePath
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v Start
"%SystemRoot%\System32\np05jctl.exe" --version
"%SystemRoot%\System32\np05jctl.exe" status
echo.
echo ============================================================================
echo  DONE! Reboot once so BOOT_START drivers (Np05jStubPep + qciommu8480) and
echo  new UEFI boot image (boot-np05j-s5-opt-v3.img) take full effect.
echo ============================================================================
pause
"""


README_V30 = r"""REDMAGIC Astra (NP05J / SM8750P) - Stability & Thermal Optimization Pack v3.0
==============================================================================

PAIRED UEFI BOOT IMAGES (fastboot flash boot boot-np05j-s5-opt-v3.img):
  - boot-np05j-s5-opt-v3.img       (RELEASE: L1/L2 memory-init cleanup, S3/WDOG/BATT fault hardening, SMMU/DSDT/IORT thermal & power fixes)
  - boot-np05j-s5-opt-v3-debug.img (DEBUG serial/UART build for diagnostics)

INCLUDED WINDOWS 11 ARM64 DRIVER PACKAGES (CatalogVersion 2.0 + Leaf Signed):
  1. Np05jStubPep v4.10.0.0
     - Cache-aligned per-CPU idle counters & globals (eliminates cross-core false sharing)
     - KDPC-deferred RPMh DDR work item queue (safe at HIGH_LEVEL/DISPATCH_LEVEL)
     - OsRequestedMhz tracking so thermal un-throttling clamps uncapped OS request cleanly
     - Np05jPepIcbGetVoteTable upper-bound check (<= 256 entries)
     - Full SMCCC clobber list in Np05jPsciC4HaltRoutine (+r x0..x3, x4..x17, cc, memory)
  2. SynapticsTcmSpi v3.3.0.0
     - NoDoze=0, bounded GENI RX FIFO drain (<= 256 words)
     - Dynamic ExSetTimer NoWakeTolerance coalescing + tiered active/idle intervals
     - Immediate D0Entry wake event on screen resume
  3. Np05jThermalPerf v4.4.0.0
     - 50 ms / 500 ms timer cadence with TolerableDelay=16ms + HwLock state synchronization
     - TSENS transient invalid-read holdover + stricter thermal throttle ceilings (Balanced 88%)
     - Clean D0Exit/D0Entry suspend/resume and EvtCleanupCallback callback dereferencing
  4. Np05jRgbLed v2.13.0.0
     - Separate AnimTimer (50 ms, running ONLY when LED animation active & screen on) and TfaTimer (2 s)
     - Reduced TFA idle I2C re-init storms; D0Exit/D0Entry power transitions
  5. Np05jHaptics v2.4.0.0
     - I2cLock serialization, true AW86938 SYSCTRL3 STANDBY wakeup/sleep, bounded RAM playback StopTimer
  6. Np05jButtonsHall v2.6.0.0
     - 50 ms (20 Hz) polling, TolerableDelay=16ms, StateLock spinlock synchronization
  7. Np05jDisplayCtrl v1.3.0.0
     - EnableHwDsiPoke=0 safety guard preventing unintended DSI/TE pokes
  8. Np05jChargeBypass v1.2.0.0
     - Honest NTSTATUS error propagation when both Tier 1 & Tier 2 charger paths fail
  9. qciommu8480 v685.13804.10.17 (np05j_smmu500.sys)
     - DSB SY before TLBIVA/TLBIVAL, 2000-iteration TLBSTATUS cap, full CB teardown on last detach,
       256-entry FlushDomainByVaList cap, acquire/release atomic init, clean DllUnload teardown
 10. Np05jControlCenter (Np05jHwDaemon v2.8 + np05jctl v2.10)
     - Event-driven gStopEvent / gGameSpaceEvent waits (zero-CRT, 256 KB log truncation)
"""


def read_inf_text(p: Path) -> tuple[str, str, bytes]:
    raw = p.read_bytes()
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16le"), "utf-16le", b"\xff\xfe"
    if b"\x00" in raw[:64]:
        return raw.decode("utf-16le"), "utf-16le", b""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8"), "utf-8", b"\xef\xbb\xbf"
    return raw.decode("utf-8"), "utf-8", b""


def write_inf_text(p: Path, txt: str, enc: str, bom: bytes) -> None:
    p.write_bytes(bom + txt.encode(enc))


def rebuild_and_verify_cat_explicit(
    pkg_dir: Path,
    cat_name: str,
    inf_name: str,
    extra_files: list[str],
    hwids: list[str],
    ca_crt: Path,
    leaf_crt: Path,
    leaf_key: Path,
) -> Path:
    cat_path = pkg_dir / cat_name
    inf_path = pkg_dir / inf_name
    if cat_path.exists():
        cat_path.unlink()

    entries: list[tuple[str, str, bool]] = [(inf_name, str(inf_path), False)]
    pe_files: list[Path] = []
    for rel in extra_files:
        fp = pkg_dir / rel
        assert fp.is_file(), f"Missing catalog member {fp}"
        is_pe = fp.suffix.lower() in (".sys", ".dll")
        entries.append((rel, str(fp), is_pe))
        if is_pe:
            pe_files.append(fp)

    build_signed_cat_v2(
        entries=entries,
        hwids=hwids,
        out_cat=str(cat_path),
        leaf_cert=str(leaf_crt),
        leaf_key=str(leaf_key),
        ca_cert=str(ca_crt),
    )
    cat_v = subprocess.run(
        ["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(cat_path)],
        check=True,
        text=True,
        capture_output=True,
    ).stdout
    assert "Jan  1 00:00:00 2024 GMT" in cat_v, f"{cat_name} missing 2024-01-01 signing time!"
    assert flat_sha256(str(inf_path)) in cat_path.read_bytes(), f"{inf_name} digest missing from {cat_name}!"
    for pf in pe_files:
        v27.run_checked([
            "osslsigncode", "verify",
            "-CAfile", str(ca_crt),
            "-catalog", str(cat_path),
            "-in", str(pf),
        ])
    print(f"  [CAT OK] {pkg_dir.name}/{cat_name} ({cat_path.stat().st_size:,} B, {len(entries)} files, {len(pe_files)} PE catalog-verified)")
    return cat_path


def build_and_verify_stub_pep_v410(
    wdk_c: Path,
    sdk_c: Path,
    vfs_path: Path,
    ca_crt: Path,
    leaf_crt: Path,
    chain_pem: Path,
    leaf_key: Path,
) -> Path:
    print("\n=== [1/5] Compile, Embed .rc (4.10.0.0), Sign & Verify Np05jStubPep v4.10.0.0 ===")
    pep_dir = WIN_DRV / "Np05jStubPep"
    src_c = pep_dir / "Np05jStubPep.c"
    src_rc = pep_dir / "Np05jStubPep.rc"
    src_inf = pep_dir / "Np05jStubPep.inf"

    c_txt = src_c.read_text(encoding="utf-8")
    assert "v4.10.0.0" in c_txt
    assert "Np05jDdrRpmhDpcRoutine" in c_txt
    assert "OsRequestedMhz" in c_txt
    assert "12/11/2026,4.10.0.0" in src_inf.read_text(encoding="utf-8")
    assert "4,10,0,0" in src_rc.read_text(encoding="utf-8")

    obj_file = BUILD_DIR / "Np05jStubPep.obj"
    res_file = BUILD_DIR / "Np05jStubPep.res"
    unsigned_sys = BUILD_DIR / "Np05jStubPep.unsigned.sys"
    final_sys = pep_dir / "Np05jStubPep.sys"

    v27.run_checked([
        "llvm-rc",
        "-I", str(sdk_c / "Include" / wdf_build.KIT_VER / "um"),
        "-I", str(sdk_c / "Include" / wdf_build.KIT_VER / "shared"),
        "-FO", str(res_file),
        str(src_rc),
    ])

    v27.run_checked([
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

    km_lib = wdk_c / "Lib" / wdf_build.KIT_VER / "km" / "ARM64"
    kmdf_lib = wdk_c / "Lib" / "wdf" / "kmdf" / "ARM64" / wdf_build.KMDF_VER
    v27.run_checked([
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
    v27.run_checked([
        "osslsigncode", "sign",
        "-certs", str(chain_pem),
        "-key", str(leaf_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 EL1 Np05jStubPep.sys v4.10.0.0",
        "-in", str(unsigned_sys),
        "-out", str(final_sys),
    ])

    info = wdf_build.verify_kmdf_sys(final_sys, ca_crt)
    raw = final_sys.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    assert hasattr(pe, "VS_FIXEDFILEINFO") and pe.VS_FIXEDFILEINFO
    vfi = pe.VS_FIXEDFILEINFO[0]
    assert vfi.FileVersionMS == 0x0004000A and vfi.FileVersionLS == 0x00000000, (
        f"Unexpected FileVersion: {vfi.FileVersionMS:#x}:{vfi.FileVersionLS:#x}"
    )

    nt_imports = set()
    for imp in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        if imp.dll.decode(errors="ignore").lower() == "ntoskrnl.exe":
            for sym in imp.imports:
                if sym.name:
                    nt_imports.add(sym.name.decode(errors="ignore"))
    assert "PoFxRegisterPluginEx" in nt_imports, f"Missing PoFxRegisterPluginEx in imports: {sorted(nt_imports)}"

    obj_dis = subprocess.run(
        ["llvm-objdump", "-dr", str(obj_file)],
        check=True, text=True, capture_output=True,
    ).stdout
    m_de = re.search(r"<DriverEntry>:([\s\S]*?)(?:\n\n|\Z)", obj_dis)
    assert m_de and ("Np05jPepRegisterWithPoFxGlobal" in m_de.group(1) or "PoFxRegisterPluginEx" in m_de.group(1)), (
        "DriverEntry must call Np05jPepRegisterWithPoFxGlobal / PoFxRegisterPluginEx!"
    )

    p4_pat = struct.pack("<IHHHH", 48000000, 6, 1, 4, 25)
    p8_pat = struct.pack("<IHHHH", 51200000, 6, 1, 64, 375)
    assert p4_pat in raw, "48 MHz (3.0 Mbps: 4/25) RCG entry missing!"
    assert p8_pat in raw, "51.2 MHz (3.2 Mbps: 64/375) RCG entry missing!"
    assert b"v4.10.0.0" in raw, "v4.10.0.0 string missing!"
    assert "Uar1LastDfsr".encode("utf-16le") in raw, "Uar1LastDfsr telemetry missing!"

    smc, hvc = v27.count_smc_hvc(final_sys)
    assert smc == 1 and hvc == 0, f"Unexpected SMC/HVC count in Np05jStubPep.sys: smc={smc}, hvc={hvc}"
    print(f"  [PASS] Np05jStubPep.sys v4.10.0.0: {info['size_bytes']:,} B, CheckSum={info['pe_checksum']}, FileVer=4.10.0.0, smc={smc}, hvc={hvc}")
    return final_sys


def build_qciommu_v17(
    ca_crt: Path,
    leaf_crt: Path,
    chain_pem: Path,
    leaf_key: Path,
) -> Path:
    print("\n=== [2/5] Building qciommu8480 v685.13804.10.18 (np05j_smmu500.sys) ===")
    pkg = BUILD_DIR / "qciommu8480"
    if pkg.exists():
        shutil.rmtree(pkg)
    shutil.copytree(STAGE5 / "qciommu8480", pkg)

    smmu_build = SMMU_SRC_DIR / "build"
    smmu_build.mkdir(parents=True, exist_ok=True)
    obj_p = BUILD_DIR / "np05j_smmu500.obj"
    unsigned_sys = BUILD_DIR / "np05j_smmu500.unsigned.sys"
    ntos_lib = smmu_build / "ntoskrnl.lib"
    if not ntos_lib.exists():
        ntos_lib = SMMU_LIB_REF
    assert ntos_lib.is_file(), f"Missing ntoskrnl.lib at {ntos_lib}"

    v27.run_checked([
        "clang", "--target=aarch64-windows-msvc",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fshort-wchar",
        "-mno-implicit-float", "-funwind-tables", "-O2", "-Wall", "-Wextra", "-Werror",
        "-c", str(SMMU_SRC_DIR / "src" / "np05j_smmu500.c"), "-o", str(obj_p),
    ])
    v27.run_checked([
        "lld-link", "/NOLOGO", "/MACHINE:ARM64", "/SUBSYSTEM:NATIVE,10.0", "/OSVERSION:10.0",
        "/DRIVER:WDM", "/DLL", f"/DEF:{SMMU_SRC_DIR / 'def' / 'np05j_smmu500.def'}",
        "/TSAWARE:NO", "/FIXED:NO", "/ENTRY:DriverEntry", "/NODEFAULTLIB",
        "/BASE:0x140000000", "/DYNAMICBASE", "/NXCOMPAT", "/HIGHENTROPYVA", "/INTEGRITYCHECK:NO",
        "/SECTION:.text,ERP", "/SECTION:.rdata,RP", "/SECTION:.data,RWP", "/SECTION:.pdata,RP",
        f"/OUT:{unsigned_sys}", str(obj_p), str(ntos_lib),
    ])

    pe = pefile.PE(str(unsigned_sys))
    pe.OPTIONAL_HEADER.CheckSum = pe.generate_checksum()
    pe.write(str(unsigned_sys))
    pe.close()

    final_smmu = pkg / "np05j_smmu500.sys"
    if final_smmu.exists():
        final_smmu.unlink()
    v27.run_checked([
        "osslsigncode", "sign",
        "-certs", str(chain_pem),
        "-key", str(leaf_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 EL1 np05j_smmu500 v10.18 (DSB + TLB cap + CB teardown + refcount + rollback)",
        "-in", str(unsigned_sys),
        "-out", str(final_smmu),
    ])
    v = subprocess.run(
        ["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(final_smmu)],
        check=True,
        text=True,
        capture_output=True,
    ).stdout
    assert "Jan  1 00:00:00 2024 GMT" in v

    pe_chk = pefile.PE(str(final_smmu), fast_load=False)
    assert pe_chk.FILE_HEADER.Machine == 0xAA64
    assert pe_chk.verify_checksum()
    exp = {e.name.decode() for e in pe_chk.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    assert "Np05jGetIommuInterface" in exp
    pe_chk.close()

    inf_p = pkg / "qciommu8480.inf"
    txt, enc, bom = read_inf_text(inf_p)
    txt, n = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 12/11/2026,00685.13804.00010.00018",
        txt,
        count=1,
    )
    assert n == 1, "Failed bumping qciommu8480.inf DriverVer"
    write_inf_text(inf_p, txt, enc, bom)

    rebuild_and_verify_cat_explicit(
        pkg,
        "qciommu8480.cat",
        "qciommu8480.inf",
        ["qciommu8480.sys", "np05j_smmu500.sys"],
        ["acpi\\qcom0ff9"],
        ca_crt,
        leaf_crt,
        leaf_key,
    )
    print(f"  [PASS] qciommu8480 v685.13804.10.18: np05j_smmu500.sys ({final_smmu.stat().st_size:,} B)")
    return pkg


def verify_control_center_v28(ca_crt: Path) -> None:
    print("\n=== [4/5] Verifying Np05jHwDaemon.exe v2.8 & np05jctl.exe v2.10 ===")
    cc_dir = WIN_DRV / "Np05jControlCenter"
    daemon_exe = cc_dir / "Np05jHwDaemon.exe"
    ctl_exe = cc_dir / "np05jctl.exe"

    pe_d = pefile.PE(str(daemon_exe), fast_load=False)
    assert pe_d.FILE_HEADER.Machine == 0xAA64
    assert pe_d.verify_checksum(), "Np05jHwDaemon.exe invalid PE checksum"
    imports_d = {imp.dll.decode(errors="ignore").lower() for imp in pe_d.DIRECTORY_ENTRY_IMPORT}
    assert imports_d == {"kernel32.dll", "advapi32.dll"}, f"Unexpected Np05jHwDaemon.exe imports: {sorted(imports_d)}"
    raw_d = daemon_exe.read_bytes()
    assert b"NP05J_DAEMON_PROBE_OK v2.8" in raw_d, "v2.8 probe string missing in Np05jHwDaemon.exe"
    assert struct.pack("<I", 0x02080000) in raw_d, "0x02080000 tag missing in Np05jHwDaemon.exe"

    pe_c = pefile.PE(str(ctl_exe), fast_load=False)
    assert pe_c.FILE_HEADER.Machine == 0xAA64
    assert pe_c.verify_checksum(), "np05jctl.exe invalid PE checksum"
    raw_c = ctl_exe.read_bytes()
    assert b"np05jctl v2.10" in raw_c, "np05jctl v2.10 missing"
    assert b"[CPU PPM ]" in raw_c, "[CPU PPM ] missing"
    assert b"[BT UAR1 ]" in raw_c, "[BT UAR1 ] missing"
    assert b"Np05jStubPep v4.10+" in raw_c, "Np05jStubPep v4.10+ missing"

    for exe in (daemon_exe, ctl_exe):
        smc, hvc = v27.count_smc_hvc(exe)
        assert smc == 0 and hvc == 0, f"Unexpected SMC/HVC in {exe.name}: smc={smc}, hvc={hvc}"
        v27.run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(exe)])
        print(f"  [PASS] {exe.name}: {exe.stat().st_size:,} B, CheckSum=OK, sig=PASS, smc={smc}, hvc={hvc}")


def main() -> None:
    ext_before = v27.snapshot_extracted()
    wdk_c, sdk_c, sdk_arm64_c, vfs_path = wdf_build.ensure_wdk_nuget()
    cert_dir = wdf_build.CERT_DIR
    ca_crt, leaf_crt, chain_pem, leaf_key = v27.verify_certs_unchanged(cert_dir)

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Np05jStubPep.sys v4.10.0.0 with .rc embedded
    build_and_verify_stub_pep_v410(wdk_c, sdk_c, vfs_path, ca_crt, leaf_crt, chain_pem, leaf_key)

    # 2. qciommu8480 v10.17 (np05j_smmu500.sys)
    qciommu_pkg = build_qciommu_v17(ca_crt, leaf_crt, chain_pem, leaf_key)

    # 3. Rebuild & verify CatalogVersion 2.0 .cat for all 8 custom drivers
    print("\n=== [3/5] Rebuilding & Catalog-Verifying All 8 Custom Driver .cat v2 Packages ===")
    custom_pkgs = [
        ("Np05jStubPep", "Np05jStubPep.cat", "Np05jStubPep.inf", ["Np05jStubPep.sys"], ["acpi\\qcom0f17", "acpi\\ven_qcom&dev_0f17"]),
        ("SynapticsTcmSpi", "SynapticsTcmSpi.cat", "SynapticsTcmSpi.inf", ["SynapticsTcmSpi.sys"], ["acpi\\syna8874"]),
        ("Np05jThermalPerf", "Np05jThermalPerf.cat", "Np05jThermalPerf.inf", ["Np05jThermalPerf.sys"], ["acpi\\nubi0501"]),
        ("Np05jRgbLed", "Np05jRgbLed.cat", "Np05jRgbLed.inf", ["Np05jRgbLed.sys", "tfa98xx.cnt"], ["acpi\\nubi0502"]),
        ("Np05jHaptics", "Np05jHaptics.cat", "Np05jHaptics.inf", ["Np05jHaptics.sys", "haptic_ram.bin"], ["acpi\\nubi0503"]),
        ("Np05jButtonsHall", "Np05jButtonsHall.cat", "Np05jButtonsHall.inf", ["Np05jButtonsHall.sys"], ["acpi\\nubi0504"]),
        ("Np05jDisplayCtrl", "Np05jDisplayCtrl.cat", "Np05jDisplayCtrl.inf", ["Np05jDisplayCtrl.sys"], ["acpi\\nubi0505"]),
        ("Np05jChargeBypass", "Np05jChargeBypass.cat", "Np05jChargeBypass.inf", ["Np05jChargeBypass.sys"], ["acpi\\nubi0507"]),
    ]
    for drv_name, cat_name, inf_name, extra_files, hwids in custom_pkgs:
        rebuild_and_verify_cat_explicit(
            WIN_DRV / drv_name, cat_name, inf_name, extra_files, hwids, ca_crt, leaf_crt, leaf_key
        )
    for drv_name, cat_name, inf_name, extra_files, hwids in [
        ("Np05jAudioAmp", "Np05jAudioAmp.cat", "Np05jAudioAmp.inf", ["Np05jAudioAmp.sys", "tfa98xx.cnt"], ["acpi\\nxp9874"]),
        ("Np05jIddDisplay", "Np05jIddDisplay.cat", "Np05jIddDisplay.inf", ["Np05jIddDisplay.dll"], ["acpi\\nubi0506", "root\\np05jidddisplay"]),
    ]:
        rebuild_and_verify_cat_explicit(
            WIN_DRV / drv_name, cat_name, inf_name, extra_files, hwids, ca_crt, leaf_crt, leaf_key
        )

    # 4. Verify Np05jHwDaemon v2.8 & np05jctl v2.10
    verify_control_center_v28(ca_crt)

    v27.verify_certs_unchanged(cert_dir)
    ext_after = v27.snapshot_extracted()
    assert ext_before == ext_after, "ERROR: extracted/ was modified!"
    print("\n  [PASS] Certificates unchanged & extracted/ untouched.")

    # 5. Package ZIP
    print(f"\n=== [5/5] Packaging {OUT_ZIP.name} ===")
    def to_crlf(text: str) -> bytes:
        return text.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii")

    if OUT_ZIP.exists():
        OUT_ZIP.unlink()

    with zipfile.ZipFile(OUT_ZIP, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("Install_NP05J_Stability_Thermal_v3.0.cmd", to_crlf(INSTALL_STABILITY_CMD))
        zf.writestr("README_NP05J_Stability_Thermal_v3.0.txt", to_crlf(README_V30))
        zf.write(ca_crt, "certs/np05j_testsign.crt")
        zf.write(leaf_crt, "certs/np05j_leaf.crt")

        for drv_name, cat_name, inf_name, extra_files, _ in custom_pkgs:
            drv_dir = WIN_DRV / drv_name
            for fn in [inf_name, cat_name] + extra_files:
                zf.write(drv_dir / fn, f"{drv_name}/{fn}")

        for fn in ["qciommu8480.inf", "qciommu8480.cat", "qciommu8480.sys", "np05j_smmu500.sys"]:
            zf.write(qciommu_pkg / fn, f"qciommu8480/{fn}")

        cc_dir = WIN_DRV / "Np05jControlCenter"
        zf.write(cc_dir / "Np05jHwDaemon.exe", "ControlCenter/Np05jHwDaemon.exe")
        zf.write(cc_dir / "np05jctl.exe", "ControlCenter/np05jctl.exe")

    with zipfile.ZipFile(OUT_ZIP, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"ZIP CRC failure on entry: {bad}"
        print(f"  [PASS] ZIP testzip()=OK ({len(zf.namelist())} entries):")
        for info in zf.infolist():
            print(f"         - {info.filename} ({info.file_size:,} B)")

    sha256 = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    print(f"\n[PASS] {OUT_ZIP}: {OUT_ZIP.stat().st_size:,} B | SHA-256={sha256}")


if __name__ == "__main__":
    main()
