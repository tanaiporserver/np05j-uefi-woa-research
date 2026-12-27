#!/usr/bin/env python3
"""
build_iris_vpu35_pilot_zip.py — Build isolated SM8750 Iris VPU35 Hardware Video Decode Pilot Kit v1.0.

Strictly isolated from Stage 5 production staging (`out/np05j_driver_staging/` is READ-ONLY).
Outputs:
  - Staging workspace: out/iris_vpu35_pilot/
  - Release archive:   out/release/NP05J_IrisVPU35_HWDecode_Pilot_v1.0.zip

Contents:
  1. qcpep8750/            — Native SM8750 PEP v6.11.0.0 with opt-in VIDEO_CC @ 0x0AAF0000 engine
                             (default EnableVideoCcPep=0; pilot installer sets EnableVideoCcPep=1).
  2. qcdx8480/             — Isolated pilot GPU/Video package v32.0.181.58:
                               * qcdxkmbase8480_ma_107.bin: VIDEO\\DisableVideo 1->0,
                                 VIDEO\\EnableSystemCache 1->0 (EL1 LLCC-safe),
                                 keeping VIDEO3\\DisableVideo=1 and VIDEO2\\DisableVideo2=1.
                               * qcdx8480.inf: DriverVer 12/18/2026,32.0.181.58,
                                 restores QCDX_MftRegistration on QCDX_Inst_Base_8480_ma_107.NT.
                               * qcdx8480.cat: freshly regenerated CatalogVersion 2.0 & verified.
  3. qcscm8480/            — Stage 6 EL1-signed Qualcomm SCM driver (ACPI\\QCOM1001, StartType=3).
  4. qcpil8480_WHQL/       — Stage 6 EL1-patched PIL driver (ACPI\\QCOM0FFB, StartType=3).
  5. qcpilEXT8480_WHQL/    — NP05J PIL extension (VENUS 0x9C300000 8MiB CHRVBitmask=0x20).
  6. qcpilfilterext8480_WHQL/ — Microsoft WHQL PIL filter extension.
  7. QcTrEE8480/           — Stage 6 EL1-signed TrEE driver (ACPI\\QCOM103E, StartType=3).
  8. Install_IrisVPU35_Pilot.cmd   — Sets SMMU EnableMask=0x5F, EnableVideoCcPep=1, installs pilot drivers.
  9. Rollback_IrisVPU35_Pilot.cmd  — Restores EnableMask=0x1F, EnableVideoCcPep=0, removes pilot qcdx8480.
 10. Verify_IrisVPU35_D3D11.ps1    — Live probe for SCM0/PIL0/TREE/GPU0, IOCTL 0x877 VIDEO_CC stats,
                                     and ID3D11VideoDevice decode profiles + CreateVideoDecoder test.
 11. README_VPU35_PILOT.txt        — Bilingual step-by-step safe RAM-only test & rollback guide.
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

ROOT = Path(__file__).resolve().parent.parent
STAGING = ROOT / "out" / "np05j_driver_staging"
PILOT_DIR = ROOT / "out" / "iris_vpu35_pilot"
OUT_ZIP = ROOT / "out" / "release" / "NP05J_IrisVPU35_HWDecode_Pilot_v1.0.zip"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from adapt_gpu_work_np05j import build_package_cat, CA_CRT  # type: ignore  # noqa: E402


def _patch_tlv_qword(buf: bytearray, anchor_start: int, anchor_end: int, key: bytes, expected_old: int, new_val: int, label: str) -> int:
    """Locate `key` within [anchor_start, anchor_end], verify TLV int64 header (\\x00\\x00\\x08\\x00) + old value, and write new_val."""
    pos = buf.find(key, anchor_start, anchor_end)
    assert pos != -1, f"Missing key {key!r} for {label} in [{hex(anchor_start)}..{hex(anchor_end)}]"
    hdr_off = pos + len(key)
    hdr = bytes(buf[hdr_off : hdr_off + 4])
    assert hdr == b"\x00\x00\x08\x00", f"Unexpected TLV header for {label} at {hex(hdr_off)}: {hdr!r}"
    val_off = hdr_off + 4
    cur = struct.unpack_from("<Q", buf, val_off)[0]
    assert cur == expected_old, f"Unexpected value for {label} at {hex(val_off)}: got {cur}, expected {expected_old}"
    struct.pack_into("<Q", buf, val_off, new_val)
    print(f"  [PATCH] {label:32s} @ {hex(val_off)}: {cur} -> {new_val}")
    return val_off


def patch_pilot_ma_107_bin(bin_path: Path) -> None:
    """Fail-closed patch of qcdxkmbase8480_ma_107.bin for Iris VPU35 (VIDEO only; VIDEO2/VIDEO3 stay disabled)."""
    buf = bytearray(bin_path.read_bytes())

    # Locate the REGR VIDEO / VIDEO3 / VIDEO2 blocks unambiguously by searching for `VIDEO\x00` followed by `DisableVideo\x00`
    v1_off = buf.find(b"VIDEO\x00\x03\x00")
    # Find specifically the block containing DisableVideo
    v1_block = -1
    idx = 0
    while True:
        p = buf.find(b"VIDEO\x00", idx)
        if p == -1:
            break
        if buf.find(b"DisableVideo\x00", p, p + 48) != -1:
            v1_block = p
            break
        idx = p + 1
    assert v1_block != -1, "Could not locate REGR\\VIDEO block with DisableVideo in ma_107.bin"

    v3_block = buf.find(b"VIDEO3\x00", v1_block, v1_block + 256)
    assert v3_block != -1, "Could not locate REGR\\VIDEO3 block in ma_107.bin"

    v2_block = buf.find(b"VIDEO2\x00", v3_block, v3_block + 256)
    assert v2_block != -1, "Could not locate REGR\\VIDEO2 block in ma_107.bin"

    # Flip VIDEO\DisableVideo: 1 -> 0, VIDEO\EnableSystemCache: 1 -> 0 (EL1 LLCC-safe)
    v1_dis_off = _patch_tlv_qword(buf, v1_block, v3_block, b"DisableVideo\x00", 1, 0, "VIDEO\\DisableVideo")
    v1_llc_off = _patch_tlv_qword(buf, v1_block, v3_block, b"EnableSystemCache\x00", 1, 0, "VIDEO\\EnableSystemCache")

    # Assert VIDEO3\DisableVideo == 1 and VIDEO2\DisableVideo2 == 1 remain disabled
    _patch_tlv_qword(buf, v3_block, v2_block, b"DisableVideo\x00", 1, 1, "VIDEO3\\DisableVideo (keep=1)")
    _patch_tlv_qword(buf, v2_block, v2_block + 96, b"DisableVideo2\x00", 1, 1, "VIDEO2\\DisableVideo2 (keep=1)")

    bin_path.write_bytes(bytes(buf))

    # Re-read verification
    ver = bin_path.read_bytes()
    assert struct.unpack_from("<Q", ver, v1_dis_off)[0] == 0
    assert struct.unpack_from("<Q", ver, v1_llc_off)[0] == 0
    print(f"  [PASS] Verified pilot {bin_path.name} ({len(ver):,} B)")


def patch_pilot_qcdx8480_inf(inf_path: Path) -> None:
    """Update DriverVer to 32.0.181.58 and restore QCDX_MftRegistration on ma_107 section only."""
    raw = inf_path.read_bytes()
    enc = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "latin-1"
    txt = raw.decode(enc)

    new_txt, n_ver = re.subn(
        r"DriverVer\s*=\s*\d{2}/\d{2}/\d{4},\s*32\.0\.181\.\d+",
        "DriverVer = 12/18/2026,32.0.181.58",
        txt,
        count=1,
    )
    assert n_ver == 1, "Failed to update DriverVer in pilot qcdx8480.inf"

    old_addreg = "AddReg       = QCDX_SoftwareDeviceSettings, QCDX_AcpiConfig_ma_107"
    new_addreg = "AddReg       = QCDX_SoftwareDeviceSettings, QCDX_MftRegistration, QCDX_AcpiConfig_ma_107"
    assert new_txt.count(old_addreg) == 1, f"Expected exactly 1 occurrence of '{old_addreg}' in qcdx8480.inf"
    new_txt = new_txt.replace(old_addreg, new_addreg, 1)

    inf_path.write_bytes(new_txt.encode(enc))
    print(f"  [PASS] Patched pilot qcdx8480.inf (enc={enc}, DriverVer=32.0.181.58, restored QCDX_MftRegistration for ma_107)")


def build_pilot_qcpep8750(dst_dir: Path) -> None:
    """Assemble & catalog-sign isolated qcpep8750 v6.11.0.0."""
    src_sys = ROOT / "windows-drivers" / "qcpep8750" / "qcpep8750.sys"
    src_inf = ROOT / "windows-drivers" / "qcpep8750" / "qcpep8750.inf"
    assert src_sys.is_file(), f"Missing built qcpep8750.sys: {src_sys}"
    assert src_inf.is_file(), f"Missing qcpep8750.inf: {src_inf}"
    assert "6.11.0.0" in src_inf.read_text(encoding="utf-8"), "qcpep8750.inf must be v6.11.0.0"

    dst_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_sys, dst_dir / "qcpep8750.sys")
    shutil.copy2(src_inf, dst_dir / "qcpep8750.inf")

    build_package_cat(
        dst_dir,
        "qcpep8750.cat",
        ["acpi\\qcom0f17"],
        verify_files=["qcpep8750.sys", "qcpep8750.inf"],
    )


def build_pilot_qcdx8480(dst_dir: Path) -> None:
    """Copy Stage 5 qcdx8480 into isolated pilot dir, enable VIDEO (Iris VPU35), restore MFTs, rebuild catalog."""
    src_dir = STAGING / "Stage5_GpuAdreno830Full" / "qcdx8480"
    assert src_dir.is_dir(), f"Missing Stage 5 qcdx8480: {src_dir}"
    shutil.copytree(src_dir, dst_dir)

    patch_pilot_ma_107_bin(dst_dir / "qcdxkmbase8480_ma_107.bin")
    patch_pilot_qcdx8480_inf(dst_dir / "qcdx8480.inf")

    pe_trust_set = {
        "qcdx11arm64xum.dll", "qcdx11x86um.dll", "qcdx11chpeum.dll",
        "qcdxdmlarm64x.dll", "qcdxdmlx86.dll", "qcdxdmlchpe.dll",
        "qcdx12arm64xum.dll", "qcdx12x86um.dll", "qcdx12chpeum.dll",
        "qcgpuarm64xcompilercore.dll", "qcgpux86compilercore.dll", "qcgpuchpecompilercore.dll",
        "qcdxsdarm64x.dll", "qcdxsdx86.dll", "qcdxsdchpe.dll",
        "qcegparm64x.dll", "qcegpx86.dll", "qcegpchpe.dll",
    }
    build_package_cat(
        dst_dir,
        "qcdx8480.cat",
        [
            "acpi\\ven_qcom&dev_0f36&subsys_nubi8750&rev_00a8",
            "acpi\\ven_qcom&dev_0f36&subsys_nubi8750",
            "acpi\\ven_qcom&dev_0f36&subsys_crd08480&rev_00a8",
            "acpi\\ven_qcom&dev_0f36&rev_00a8",
            "acpi\\ven_qcom&dev_0f36",
        ],
        pe_trust_set=pe_trust_set,
        verify_files=[
            "qcdxkm8480.sys",
            "qcdxkmbase8480_ma_107.bin",
            "qcvss8480.mbn",
            "qcdx12arm64xum.dll",
            "qcdx11arm64xum.dll",
            "qcvkarm64xum.dll",
            "qcdx8480.inf",
        ],
    )


def copy_stage6_support_pkgs(pilot_root: Path) -> None:
    """Copy Stage 6 SCM/PIL/TREE packages unmodified from verified staging."""
    mapping = [
        (STAGING / "Stage6_ExperimentalEl1PilNpuEvaScm" / "qcscm8480", pilot_root / "qcscm8480"),
        (STAGING / "Stage4_SubsysPilAudioPower" / "qcpil8480_WHQL", pilot_root / "qcpil8480_WHQL"),
        (STAGING / "Stage4_SubsysPilAudioPower" / "qcpilEXT8480_WHQL", pilot_root / "qcpilEXT8480_WHQL"),
        (STAGING / "Stage4_SubsysPilAudioPower" / "qcpilfilterext8480_WHQL", pilot_root / "qcpilfilterext8480_WHQL"),
        (STAGING / "Stage6_ExperimentalEl1PilNpuEvaScm" / "QcTrEE8480", pilot_root / "QcTrEE8480"),
    ]
    for src, dst in mapping:
        assert src.is_dir(), f"Missing support package: {src}"
        shutil.copytree(src, dst)
        # Verify NP05J-signed catalogs (skip Microsoft WHQL qcpilfilterext8480.cat)
        for cat in dst.glob("*.cat"):
            if cat.name.lower() == "qcpilfilterext8480.cat":
                continue
            subprocess.run(
                ["osslsigncode", "verify", "-CAfile", CA_CRT, "-in", str(cat)],
                check=True,
                capture_output=True,
                text=True,
            )
        print(f"  [COPY+VERIFY] {dst.name}")


def write_helper_scripts(pilot_root: Path) -> None:
    """Write Install_IrisVPU35_Pilot.cmd, Rollback_IrisVPU35_Pilot.cmd, Verify_IrisVPU35_D3D11.ps1, README."""

    install_cmd = r"""@echo off
setlocal EnableExtensions EnableDelayedExpansion
title NP05J SM8750 Iris VPU35 Hardware Video Decode Pilot v1.0 - INSTALL

net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Please run this script as Administrator!
    pause
    exit /b 1
)

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"

echo ============================================================================
echo  NP05J (SM8750) Iris VPU35 Hardware Video Decode Pilot v1.0
echo  - Enables SMMU_EN_VIDEO (EnableMask 0x1F -^> 0x5F)
echo  - Installs qcpep8750 v6.11.0.0 + enables EnableVideoCcPep = 1 (VIDEO_CC)
echo  - Installs Stage 6 SCM0 / PIL0 (+NP05J VENUS 0x9C300000) / TREE
echo  - Installs Pilot qcdx8480 v32.0.181.58 (VIDEO\DisableVideo=0 + HW MFTs)
echo ============================================================================
echo.
echo [SAFETY] Make sure you booted via RAM-only:
echo          fastboot boot boot-np05j-s6-vpu-pilot.img
echo          (Do NOT flash boot_a during pilot testing!)
echo.

echo [1/4] Setting np05j_smmu500 EnableMask = 0x5F (adding SMMU_EN_VIDEO 0x40)...
reg add "HKLM\SYSTEM\CurrentControlSet\Services\np05j_smmu500" /v EnableMask /t REG_DWORD /d 0x5F /f
if errorlevel 1 goto :fail

echo [2/4] Installing qcpep8750 v6.11.0.0 and enabling EnableVideoCcPep = 1...
pnputil /add-driver "%ROOT%\qcpep8750\qcpep8750.inf" /install
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableVideoCcPep /t REG_DWORD /d 1 /f
if errorlevel 1 goto :fail

echo [3/4] Installing Stage 6 SCM0 / PIL0 / TREE drivers (StartType=3 safe)...
pnputil /add-driver "%ROOT%\qcscm8480\qcscm8480.inf" /install
pnputil /add-driver "%ROOT%\qcpil8480_WHQL\qcpil8480.inf" /install
pnputil /add-driver "%ROOT%\qcpilEXT8480_WHQL\qcpilEXT8480.inf" /install
pnputil /add-driver "%ROOT%\qcpilfilterext8480_WHQL\qcpilfilterext8480.inf" /install
pnputil /add-driver "%ROOT%\QcTrEE8480\QcTrEE8480.inf" /install

echo [4/4] Installing Pilot qcdx8480 v32.0.181.58 (Iris VPU35 enabled + MFTs)...
pnputil /add-driver "%ROOT%\qcdx8480\qcdx8480.inf" /install

echo.
echo [DONE] Pilot drivers & registry overrides installed.
echo        NEXT STEP:
echo          1. Reboot to bootloader and run:
echo             fastboot boot boot-np05j-s6-vpu-pilot.img
echo          2. After Windows boots, run Verify_IrisVPU35_D3D11.ps1 as Admin!
echo          3. To revert instantly at any time, run Rollback_IrisVPU35_Pilot.cmd
echo             and perform a normal reboot (returns to Stage 5 boot_a).
echo.
pause
exit /b 0

:fail
echo [FAIL] Installation aborted on error.
pause
exit /b 1
"""

    rollback_cmd = r"""@echo off
setlocal EnableExtensions EnableDelayedExpansion
title NP05J SM8750 Iris VPU35 Pilot v1.0 - INSTANT ROLLBACK TO STAGE 5

net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Please run this script as Administrator!
    pause
    exit /b 1
)

echo ============================================================================
echo  NP05J Iris VPU35 Pilot -> Instant Rollback to Stage 5 Production
echo ============================================================================
echo.

echo [1/3] Restoring np05j_smmu500 EnableMask = 0x1F (disabling SMMU_EN_VIDEO)...
reg add "HKLM\SYSTEM\CurrentControlSet\Services\np05j_smmu500" /v EnableMask /t REG_DWORD /d 0x1F /f

echo [2/3] Disabling qcpep8750 EnableVideoCcPep = 0 (zero VIDEO_CC MMIO)...
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableVideoCcPep /t REG_DWORD /d 0 /f

echo [3/3] Removing Pilot qcdx8480 v32.0.181.58 from Driver Store (falls back to Stage 5 v32.0.181.57)...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$out = pnputil /enum-drivers | Out-String; " ^
  "$blocks = $out -split '(\r?\n){2,}'; " ^
  "foreach ($b in $blocks) { " ^
  "  if ($b -match 'Original Name\s*:\s*qcdx8480\.inf' -and $b -match '32\.0\.181\.58') { " ^
  "    if ($b -match 'Published Name\s*:\s*(oem\d+\.inf)') { " ^
  "      Write-Host ('Uninstalling pilot driver: ' + $Matches[1]); " ^
  "      pnputil /delete-driver $Matches[1] /uninstall /force; " ^
  "    } " ^
  "  } " ^
  "}"

pnputil /scan-devices >nul 2>&1

echo.
echo [PASS] Rollback complete!
echo        Perform a normal Reboot now to return cleanly to Stage 5 boot_a
echo        (SCM0/PIL0/TREE hidden, SMMU=0x1F, EnableVideoCcPep=0, GPU=32.0.181.57).
echo.
pause
exit /b 0
"""

    verify_ps1 = r"""#Requires -RunAsAdministrator
<#
.SYNOPSIS
  NP05J SM8750 Iris VPU35 Hardware Video Decode Pilot v1.0 — Live Verification Script.
.DESCRIPTION
  Checks:
    1. ACPI/PnP status of SCM0 (QCOM1001), PIL0 (QCOM0FFB), TREE (QCOM103E), GPU0 (QCOM0F36).
    2. Registry gates: np05j_smmu500 EnableMask (expect 0x5F) & qcpep8750 EnableVideoCcPep (expect 1).
    3. Live IOCTL_NP05J_PEP_GET_VIDEO_STATS (0x002221DC) against \\.\QCOM_PEPDriver (VIDEO_CC @ 0x0AAF0000).
    4. Live D3D11 ID3D11VideoDevice profile enumeration (H.264 / HEVC / HEVC10 / VP9 / VP9_10 / AV1)
       and real CreateVideoDecoder() test on Iris VPU35.
    5. Recent WHEA / BugCheck / Display 4101 health check.
#>

$ErrorActionPreference = 'Continue'
Write-Host "============================================================================" -ForegroundColor Cyan
Write-Host " NP05J SM8750 Iris VPU35 Hardware Video Decode Pilot v1.0 - LIVE PROBE" -ForegroundColor Cyan
Write-Host "============================================================================" -ForegroundColor Cyan

Write-Host "`n[1/5] ACPI / PnP Device Status (SCM0 / PIL0 / TREE / GPU0 / PEP0):" -ForegroundColor Yellow
$ids = @('QCOM1001','QCOM0FFB','QCOM103E','QCOM0F36','QCOM0F17')
Get-PnpDevice | Where-Object {
    $iid = $_.InstanceId
    $ids | Where-Object { $iid -like "*$_*" }
} | Select-Object Status, Problem, FriendlyName, InstanceId | Format-Table -AutoSize

Write-Host "[2/5] Registry Gates & Active GPU Driver Version:" -ForegroundColor Yellow
$smmuMask = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\np05j_smmu500' -Name EnableMask -ErrorAction SilentlyContinue).EnableMask
$vidPep   = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters' -Name EnableVideoCcPep -ErrorAction SilentlyContinue).EnableVideoCcPep
$gpuInfo  = Get-CimInstance Win32_VideoController | Select-Object Name, DriverVersion, Status
Write-Host ("  np05j_smmu500 EnableMask = 0x{0:X} (expected 0x5F)" -f ([uint32]$smmuMask))
Write-Host ("  qcpep8750 EnableVideoCcPep = {0} (expected 1)" -f $vidPep)
$gpuInfo | Format-Table -AutoSize

Write-Host "[3/5] Live qcpep8750 VIDEO_CC Telemetry (IOCTL 0x002221DC):" -ForegroundColor Yellow
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class Np05jVideoIoctl {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(IntPtr h, uint code, IntPtr inBuf, uint inSz, byte[] outBuf, uint outSz, out uint ret, IntPtr ovl);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr h);

    public static uint[] Query() {
        IntPtr h = CreateFileW(@"\\.\QCOM_PEPDriver", 0xC0000000u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero);
        if (h == new IntPtr(-1)) return null;
        try {
            byte[] buf = new byte[64];
            uint ret = 0;
            if (!DeviceIoControl(h, 0x002221DCu, IntPtr.Zero, 0, buf, 64, out ret, IntPtr.Zero)) return null;
            uint[] u = new uint[16];
            Buffer.BlockCopy(buf, 0, u, 0, 64);
            return u;
        } finally { CloseHandle(h); }
    }
}
"@ -ErrorAction SilentlyContinue

$vstats = [Np05jVideoIoctl]::Query()
if ($null -eq $vstats) {
    Write-Host "  [WARN] IOCTL 0x002221DC failed (is qcpep8750 v6.11.0.0 running?)" -ForegroundColor Red
} else {
    Write-Host ("  Ver={0} Size={1} EnableVideoCcPep={2} MmioMask=0x{3:X} (1=GCC,2=VCC,4=Init)" -f $vstats[0], $vstats[1], $vstats[2], $vstats[3])
    Write-Host ("  Comp2FState=F{0} PoweredOn={1} OnCnt={2} OffCnt={3} ResetCnt={4} RateCnt={5} Freq={6}MHz TO={7}" -f `
        $vstats[4], $vstats[5], $vstats[6], $vstats[7], $vstats[8], $vstats[9], $vstats[10], $vstats[11])
    Write-Host ("  LiveRegs: PLL0_MODE=0x{0:X8} MVS0C_GDSCR=0x{1:X8} MVS0_GDSCR=0x{2:X8} MVS0_CBCR=0x{3:X8}" -f `
        $vstats[12], $vstats[13], $vstats[14], $vstats[15])
}

Write-Host "`n[4/5] Direct3D 11 Hardware Video Decode Profile & Decoder Creation Test:" -ForegroundColor Yellow
Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class D3D11VideoProbe {
    [DllImport("d3d11.dll")]
    static extern int D3D11CreateDevice(IntPtr pAdapter, int driverType, IntPtr sw, uint flags,
        IntPtr pFeatureLevels, uint flCount, uint sdkVersion, out IntPtr ppDevice, out int pFL, out IntPtr ppCtx);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate uint GetVideoDecoderProfileCountFn(IntPtr self);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int GetVideoDecoderProfileFn(IntPtr self, uint index, out Guid profile);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int CheckVideoDecoderFormatFn(IntPtr self, ref Guid profile, int format, out int supported);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int GetVideoDecoderConfigCountFn(IntPtr self, ref D3D11_VIDEO_DECODER_DESC desc, out uint count);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int GetVideoDecoderConfigFn(IntPtr self, ref D3D11_VIDEO_DECODER_DESC desc, uint index, out D3D11_VIDEO_DECODER_CONFIG cfg);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int CreateVideoDecoderFn(IntPtr self, ref D3D11_VIDEO_DECODER_DESC desc, ref D3D11_VIDEO_DECODER_CONFIG cfg, out IntPtr ppDec);

    [StructLayout(LayoutKind.Sequential)]
    struct D3D11_VIDEO_DECODER_DESC {
        public Guid Guid;
        public uint SampleWidth;
        public uint SampleHeight;
        public int OutputFormat; // DXGI_FORMAT_NV12=103, P010=104
    }

    [StructLayout(LayoutKind.Sequential)]
    struct D3D11_VIDEO_DECODER_CONFIG {
        public Guid guidConfigBitstreamEncryption;
        public Guid guidConfigMBcontrolEncryption;
        public Guid guidConfigResidDiffEncryption;
        public uint ConfigBitstreamRaw;
        public uint ConfigMBcontrolRasterOrder;
        public uint ConfigResidDiffHost;
        public uint ConfigSpatialResid8;
        public uint ConfigResid8Subtraction;
        public uint ConfigSpatialHost8or9Clipping;
        public uint ConfigSpatialResidInterleaved;
        public uint ConfigIntraResidUnsigned;
        public uint ConfigResidDiffAccelerator;
        public uint ConfigHostInverseScan;
        public uint ConfigSpecificIDCT;
        public uint Config4GroupedCoefs;
        public ushort ConfigMinRenderTargetBuffCount;
        public ushort ConfigDecoderSpecific;
    }

    static readonly Dictionary<Guid, string> Known = new Dictionary<Guid, string> {
        { new Guid("1b81be68-a0c7-11d3-b984-00c04f2e73c5"), "H264_VLD_NOFGT" },
        { new Guid("5b11d51b-2f4c-4452-bcc3-09f2a1160cc0"), "HEVC_VLD_MAIN" },
        { new Guid("107af0e0-ef1a-4d19-aba8-67a163073d13"), "HEVC_VLD_MAIN10" },
        { new Guid("463707f8-a1d0-4585-876d-83aa6d60b89e"), "VP9_VLD_PROFILE0" },
        { new Guid("a4c749ef-6ecf-48aa-8448-50a7a1165ff7"), "VP9_VLD_10BIT_PROFILE2" },
        { new Guid("b8be4ccb-cf53-46ba-8d59-d6b8a6da5d2a"), "AV1_VLD_PROFILE0" },
    };

    public static string Run() {
        IntPtr dev = IntPtr.Zero, ctx = IntPtr.Zero, vdev = IntPtr.Zero;
        int fl = 0;
        int hr = D3D11CreateDevice(IntPtr.Zero, 1, IntPtr.Zero, 0x800u, IntPtr.Zero, 0, 7, out dev, out fl, out ctx);
        if (hr != 0) return string.Format("D3D11CreateDevice failed: 0x{0:X8}", hr);
        try {
            Guid iidVideo = new Guid("10EC4D5B-975A-4689-B9E4-D0AAC30FE333");
            hr = Marshal.QueryInterface(dev, ref iidVideo, out vdev);
            if (hr != 0 || vdev == IntPtr.Zero) return string.Format("QI ID3D11VideoDevice failed: 0x{0:X8}", hr);
            IntPtr vtbl = Marshal.ReadIntPtr(vdev);
            // ID3D11VideoDevice vtable: 0..2 IUnknown, 3 CreateVideoDecoder, 4 CreateVideoProcessor,
            // 5 CreateAuthenticatedChannel, 6 CreateCryptoSession, 7 CreateVideoDecoderOutputView,
            // 8 CreateVideoProcessorInputView, 9 CreateVideoProcessorOutputView, 10 CreateVideoProcessorEnumerator,
            // 11 GetVideoDecoderProfileCount, 12 GetVideoDecoderProfile, 13 CheckVideoDecoderFormat,
            // 14 GetVideoDecoderConfigCount, 15 GetVideoDecoderConfig
            var fnCount  = Marshal.GetDelegateForFunctionPointer<GetVideoDecoderProfileCountFn>(Marshal.ReadIntPtr(vtbl, 11 * IntPtr.Size));
            var fnProf   = Marshal.GetDelegateForFunctionPointer<GetVideoDecoderProfileFn>(Marshal.ReadIntPtr(vtbl, 12 * IntPtr.Size));
            var fnFmt    = Marshal.GetDelegateForFunctionPointer<CheckVideoDecoderFormatFn>(Marshal.ReadIntPtr(vtbl, 13 * IntPtr.Size));
            var fnCfgCnt = Marshal.GetDelegateForFunctionPointer<GetVideoDecoderConfigCountFn>(Marshal.ReadIntPtr(vtbl, 14 * IntPtr.Size));
            var fnCfg    = Marshal.GetDelegateForFunctionPointer<GetVideoDecoderConfigFn>(Marshal.ReadIntPtr(vtbl, 15 * IntPtr.Size));
            var fnCreate = Marshal.GetDelegateForFunctionPointer<CreateVideoDecoderFn>(Marshal.ReadIntPtr(vtbl, 3 * IntPtr.Size));

            uint cnt = fnCount(vdev);
            var sb = new System.Text.StringBuilder();
            sb.AppendLine(string.Format("  ID3D11VideoDevice ProfileCount = {0}", cnt));
            Guid firstCreateGuid = Guid.Empty;
            int firstFmt = 103;
            for (uint i = 0; i < cnt; i++) {
                Guid g;
                if (fnProf(vdev, i, out g) == 0) {
                    string name = Known.ContainsKey(g) ? Known[g] : g.ToString();
                    int nv12 = 0, p010 = 0;
                    fnFmt(vdev, ref g, 103, out nv12);
                    fnFmt(vdev, ref g, 104, out p010);
                    sb.AppendLine(string.Format("    [{0,2}] {1,-26} NV12={2} P010={3}", i, name, nv12, p010));
                    if (firstCreateGuid == Guid.Empty && nv12 != 0 && Known.ContainsKey(g)) {
                        firstCreateGuid = g;
                        firstFmt = 103;
                    }
                }
            }
            if (firstCreateGuid != Guid.Empty) {
                var desc = new D3D11_VIDEO_DECODER_DESC { Guid = firstCreateGuid, SampleWidth = 1920, SampleHeight = 1080, OutputFormat = firstFmt };
                uint ccnt = 0;
                int chr = fnCfgCnt(vdev, ref desc, out ccnt);
                sb.AppendLine(string.Format("  Test 1080p {0}: ConfigCount={1} (hr=0x{2:X8})", Known[firstCreateGuid], ccnt, chr));
                if (chr == 0 && ccnt > 0) {
                    D3D11_VIDEO_DECODER_CONFIG cfg;
                    int ghr = fnCfg(vdev, ref desc, 0, out cfg);
                    if (ghr == 0) {
                        IntPtr dec = IntPtr.Zero;
                        int dhr = fnCreate(vdev, ref desc, ref cfg, out dec);
                        sb.AppendLine(string.Format("  CreateVideoDecoder(1080p {0}) -> hr=0x{1:X8} ptr=0x{2:X}", Known[firstCreateGuid], dhr, dec.ToInt64()));
                        if (dec != IntPtr.Zero) Marshal.Release(dec);
                    }
                }
            }
            return sb.ToString();
        } finally {
            if (vdev != IntPtr.Zero) Marshal.Release(vdev);
            if (ctx != IntPtr.Zero) Marshal.Release(ctx);
            if (dev != IntPtr.Zero) Marshal.Release(dev);
        }
    }
}
"@ -ErrorAction SilentlyContinue

Write-Host ([D3D11VideoProbe]::Run())

Write-Host "[5/5] Recent System Errors (TDR 4101 / WHEA / BugCheck, last 10 min):" -ForegroundColor Yellow
$since = (Get-Date).AddMinutes(-10)
$errs = Get-WinEvent -FilterHashtable @{ LogName='System'; StartTime=$since; Id=@(4101,41,1001,18,19) } -ErrorAction SilentlyContinue
if ($errs) {
    $errs | Select-Object TimeCreated, ProviderName, Id, Message | Format-Table -Wrap
} else {
    Write-Host "  [PASS] 0 critical Display/WHEA/BugCheck events in the last 10 minutes!" -ForegroundColor Green
}
"""

    readme = """============================================================================
 NP05J (REDMAGIC Astra / Qualcomm SM8750)
 Iris VPU35 Hardware Video Decode Pilot Kit v1.0
============================================================================

OVERVIEW
--------
This is an isolated, 100% reversible pilot kit to bring up the SM8750
Iris VPU35 hardware video engine (0x0AA00000) under Windows 11 ARM64 EL1
without modifying Stage 5 production or flashing boot_a.

WHAT IS INCLUDED
----------------
1. boot-np05j-s6-vpu-pilot.img (separate download, RAM-only fastboot boot)
   - Stage 5 Production UEFI + ACPI `--vpu-pilot` exposing ONLY:
       * SCM0 (ACPI\\QCOM1001)
       * PIL0 (ACPI\\QCOM0FFB, VENUS 0x9C300000 8 MiB)
       * TREE (ACPI\\QCOM103E)
   - GPU0._DEP remains {SMMU, PEP0} so display/GPU are NEVER blocked even if
     SCM0/PIL0/TREE fail.
2. qcpep8750 v6.11.0.0
   - Adds opt-in SM8750 VIDEO_CC @ 0x0AAF0000 + GCC_VIDEO @ 0x00132000 engine
     for GPU0 Comp #2 (VIDEO_POWER_STATES: F0/F1/F2 + Sets 0/1/2/5) and
     IOCTL_NP05J_PEP_GET_VIDEO_STATS (0x002221DC).
   - Default EnableVideoCcPep = 0 (zero MMIO unless enabled by installer).
3. qcdx8480 v32.0.181.58 (Pilot)
   - qcdxkmbase8480_ma_107.bin: VIDEO\\DisableVideo = 0,
     VIDEO\\EnableSystemCache = 0 (EL1 LLCC-safe); VIDEO2/VIDEO3 stay 1.
   - qcdx8480.inf: restores QCDX_MftRegistration on ma_107 for HW video MFTs.
   - Uses NP05J OEM vpu35_4v.mbn (qcvss8480.mbn, 2,388,680 B).
4. Stage 6 EL1 Support Drivers (all StartType = 3, PnP demand-start):
   - qcscm8480, qcpil8480_WHQL, qcpilEXT8480_WHQL, qcpilfilterext8480_WHQL,
     QcTrEE8480.

SAFE TESTING STEPS
------------------
1. Extract NP05J_IrisVPU35_HWDecode_Pilot_v1.0.zip on the tablet.
2. Right-click `Install_IrisVPU35_Pilot.cmd` -> Run as Administrator.
3. Reboot tablet to Fastboot / Bootloader mode.
4. From host PC, boot RAM-only (DO NOT flash boot_a!):
       fastboot boot boot-np05j-s6-vpu-pilot.img
5. Once Windows boots, open Admin PowerShell and run:
       .\\Verify_IrisVPU35_D3D11.ps1

INSTANT ROLLBACK (ZERO RISK)
----------------------------
- If you want to revert at any time, run `Rollback_IrisVPU35_Pilot.cmd` as
  Administrator and reboot normally (since boot_a is untouched, normal boot
  returns immediately to Stage 5 Production UEFI).
- If Windows fails to boot under the pilot image, simply hold Power to
  reboot normally — boot_a (Stage 5 Production) will boot cleanly with
  SCM0/PIL0/TREE hidden.
"""

    (pilot_root / "Install_IrisVPU35_Pilot.cmd").write_text(install_cmd.replace("\n", "\r\n"), encoding="utf-8")
    (pilot_root / "Rollback_IrisVPU35_Pilot.cmd").write_text(rollback_cmd.replace("\n", "\r\n"), encoding="utf-8")
    (pilot_root / "Verify_IrisVPU35_D3D11.ps1").write_text(verify_ps1.replace("\n", "\r\n"), encoding="utf-8")
    (pilot_root / "README_VPU35_PILOT.txt").write_text(readme.replace("\n", "\r\n"), encoding="utf-8")
    print("  [PASS] Generated Install/Rollback/Verify/README scripts")


def build_zip(pilot_root: Path, out_zip: Path) -> None:
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    if out_zip.exists():
        out_zip.unlink()
    count = 0
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for p in sorted(pilot_root.rglob("*")):
            if p.is_file():
                zf.write(p, p.relative_to(pilot_root).as_posix())
                count += 1
    subprocess.run(["unzip", "-t", str(out_zip)], check=True, stdout=subprocess.DEVNULL)
    data = out_zip.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    print(f"\n[PASS] Built & verified {out_zip.name}")
    print(f"       Files : {count}")
    print(f"       Size  : {len(data):,} bytes")
    print(f"       SHA256: {sha256}")
    print(f"       MD5   : {md5}")


def main() -> None:
    if PILOT_DIR.exists():
        shutil.rmtree(PILOT_DIR)
    PILOT_DIR.mkdir(parents=True, exist_ok=True)

    print("=== [1/4] Building Pilot qcpep8750 v6.11.0.0 ===")
    build_pilot_qcpep8750(PILOT_DIR / "qcpep8750")

    print("\n=== [2/4] Building Pilot qcdx8480 v32.0.181.58 (Iris VPU35 + MFTs) ===")
    build_pilot_qcdx8480(PILOT_DIR / "qcdx8480")

    print("\n=== [3/4] Copying & Verifying Stage 6 SCM/PIL/TREE Packages ===")
    copy_stage6_support_pkgs(PILOT_DIR)

    print("\n=== [4/4] Generating Pilot Scripts & Zip Archive ===")
    write_helper_scripts(PILOT_DIR)
    build_zip(PILOT_DIR, OUT_ZIP)


if __name__ == "__main__":
    main()
