#!/usr/bin/env python3
r"""
build_pep_v504.py — Cross-compile, verify, sign, sync, and build instant rescue ZIP:
  Np05jStubPep.sys v5.0.4.0 (Fixes BSOD 0x7E STATUS_ACCESS_VIOLATION @ qcpmicglink8480+0xDBC8!)
  -> out/release/NP05J_StubPep_v5.0.4.0_BSOD7E_Fix.zip (~100 KB, Mass Storage Offline + Live Windows)

Root Cause Fixed:
  Np05jStubPep v5.0.0.0..v5.0.3.0 called ExNotifyCallback(\Callback\QcModernStandby, (PVOID)engaged, NULL),
  passing scalar 0 (NULL) or 1 as Argument1.
  Qualcomm qcpep8480.sys (0x1400fe694 / 0x146969168) passes a 16-byte QC_PEP_MODERN_STANDBY_PAYLOAD*
  { ULONG Version=1; ULONG State=engaged; ULONG Reserved0=0; ULONG Reserved1=0; }.
  qcpmicglink8480.sys PmicGlinkPower_ModernStandby_Callback (0x14000DBC8) executes `ldr w5, [x1, #4]`
  without a NULL check, causing immediate 0x7E / 0xC0000005 on boot (and qcsubsys8480+0xCE44 on engaged=1).
"""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

TOOLS_DIR = Path(__file__).resolve().parent
ROOT = TOOLS_DIR.parent
PEP_DIR = ROOT / "windows-drivers" / "Np05jStubPep"
BUILD_DIR = ROOT / "out" / "build_pep_v504"
STAGE_PEP = ROOT / "out" / "np05j_driver_staging" / "Stage1_Np05jStubPep" / "Np05jStubPep"
RELEASE_DIR = ROOT / "out" / "release"
CERT_DIR = ROOT / "out" / "testsign_certs"
OUT_ZIP = RELEASE_DIR / "NP05J_StubPep_v5.0.4.0_BSOD7E_Fix.zip"

sys.path.insert(0, str(TOOLS_DIR))
sys.path.insert(0, str(TOOLS_DIR / "qcdx8480_analyzer"))
import build_custom_wdf_linux as wdf_build  # noqa: E402
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402


OFFLINE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J (SM8750P) Np05jStubPep v5.0.4.0 BSOD 0x7E Rescue (Offline Mass Storage)

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    exit /b
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install_Pep_v504_MassStorage.ps1" %*
echo.
pause
"""

OFFLINE_PS1 = r"""param(
    [string]$TargetDrive = ""
)
$ErrorActionPreference = "Stop"
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$HostSysDrive = ($env:SystemDrive).TrimEnd('\').ToUpper()

Write-Host "============================================================================" -ForegroundColor Cyan
Write-Host " NP05J (SM8750P) Np05jStubPep v5.0.4.0 - BSOD 0x7E (qcpmicglink+0xDBC8) Fix" -ForegroundColor Cyan
Write-Host " Fixes \Callback\QcModernStandby 16B struct ABI (qcpep8480 / qcpmicglink)" -ForegroundColor Cyan
Write-Host "============================================================================" -ForegroundColor Cyan

$Candidates = @()
foreach ($vol in Get-Volume | Where-Object { $_.DriveLetter }) {
    $dl = "$($vol.DriveLetter):".ToUpper()
    if ($dl -eq $HostSysDrive) { continue }
    $sysHive = Join-Path "$dl\" "Windows\System32\config\SYSTEM"
    if (Test-Path $sysHive) {
        $score = 0
        if (Test-Path (Join-Path "$dl\" "Windows\System32\drivers\np05j_smmu500.sys")) { $score += 10 }
        if (Test-Path (Join-Path "$dl\" "Windows\System32\DriverStore\FileRepository\np05jstubpep.inf_*")) { $score += 10 }
        $Candidates += [PSCustomObject]@{ Drive = $dl; Label = $vol.FileSystemLabel; Score = $score }
    }
}

if ([string]::IsNullOrWhiteSpace($TargetDrive)) {
    if ($Candidates.Count -gt 0) {
        $best = ($Candidates | Sort-Object -Property Score -Descending | Select-Object -First 1).Drive
        $Candidates | Sort-Object -Property Score -Descending | ForEach-Object {
            Write-Host ("  [{0}] Label='{1}' (score={2})" -f $_.Drive, $_.Label, $_.Score)
        }
        $inp = Read-Host "`nEnter NP05J Windows drive letter (press Enter for $best)"
        if ([string]::IsNullOrWhiteSpace($inp)) { $TargetDrive = $best } else { $TargetDrive = $inp }
    } else {
        $TargetDrive = Read-Host "Enter NP05J Windows drive letter (e.g. G)"
    }
}

$TargetDrive = $TargetDrive.Trim().TrimEnd('\').TrimEnd(':').ToUpper() + ":"
if ($TargetDrive -eq $HostSysDrive) { throw "Refusing to run against host drive $HostSysDrive!" }

$WinRoot = "$TargetDrive\"
$Sys32   = Join-Path $WinRoot "Windows\System32"
$DrvDir  = Join-Path $Sys32 "drivers"
$RepoDir = Join-Path $Sys32 "DriverStore\FileRepository"
$SysHive = Join-Path $Sys32 "config\SYSTEM"
$PkgDir  = Join-Path $BaseDir "Np05jStubPep"
$PepSys  = Join-Path $PkgDir "Np05jStubPep.sys"

if (-not (Test-Path $SysHive)) { throw "Offline SYSTEM hive not found at $SysHive!" }

Write-Host "`n[1/3] Injecting Np05jStubPep v5.0.4.0 via DISM into $WinRoot ..." -ForegroundColor Cyan
& dism.exe /Image:"$WinRoot" /Add-Driver /Driver:"$PkgDir" /ForceUnsigned
if ($LASTEXITCODE -ne 0) {
    Write-Host "  [WARN] DISM returned $LASTEXITCODE (continuing with direct DriverStore + System32 sync...)" -ForegroundColor Yellow
}

Write-Host "`n[2/3] Syncing Np05jStubPep v5.0.4.0 to System32\drivers + all DriverStore copies..." -ForegroundColor Cyan
Copy-Item $PepSys (Join-Path $DrvDir "Np05jStubPep_v5_0_4.sys") -Force
Copy-Item $PepSys (Join-Path $DrvDir "Np05jStubPep.sys") -Force
foreach ($legacy in @("Np05jStubPep_v5_0.sys", "Np05jStubPep_v5_0_1.sys", "Np05jStubPep_v5_0_2.sys", "Np05jStubPep_v5_0_3.sys")) {
    $lp = Join-Path $DrvDir $legacy
    if (Test-Path $lp) {
        Copy-Item $PepSys $lp -Force
        Write-Host "  [RESCUE] Overwrote legacy $legacy with v5.0.4.0!" -ForegroundColor Green
    }
}
$repos = Get-ChildItem $RepoDir -Directory -Filter "np05jstubpep.inf_*" -ErrorAction SilentlyContinue
foreach ($r in $repos) {
    foreach ($fn in @("Np05jStubPep.sys", "Np05jStubPep.inf", "Np05jStubPep.cat")) {
        $dst = Join-Path $r.FullName $fn
        & takeown.exe /F "$dst" /A 2>$null | Out-Null
        & icacls.exe "$dst" /grant "*S-1-5-32-544:F" 2>$null | Out-Null
        Copy-Item (Join-Path $PkgDir $fn) $dst -Force
    }
    Write-Host "  [OK] Updated $($r.Name) -> v5.0.4.0" -ForegroundColor Green
}

Write-Host "`n[3/3] Locking ControlSet001 + ControlSet002 Np05jStubPep ImagePath -> Np05jStubPep_v5_0_4.sys..." -ForegroundColor Cyan
$HiveMount = "HKLM\NP05J_PEP504"
& reg.exe unload $HiveMount 2>$null | Out-Null
& reg.exe load $HiveMount "$SysHive"
if ($LASTEXITCODE -ne 0) { throw "Failed to load offline SYSTEM hive!" }

try {
    $sets = Get-ChildItem "HKLM:\NP05J_PEP504" -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -match "^ControlSet\d{3}$" }
    foreach ($cs in $sets) {
        $svc = "$($cs.PSPath)\Services\Np05jStubPep"
        New-Item -Path $svc -Force | Out-Null
        Set-ItemProperty -Path $svc -Name "ImagePath" -Type ExpandString -Value "\SystemRoot\System32\drivers\Np05jStubPep_v5_0_4.sys"
        Set-ItemProperty -Path $svc -Name "Start" -Type DWord -Value 0
        $prm = "$svc\Parameters"
        New-Item -Path $prm -Force | Out-Null
        Set-ItemProperty -Path $prm -Name "EnableGpuIcbScaling" -Type DWord -Value 0
        Set-ItemProperty -Path $prm -Name "GpuSlumberPepMode" -Type DWord -Value 0
        Write-Host "  [OK] $($cs.PSChildName)\Services\Np05jStubPep -> Np05jStubPep_v5_0_4.sys (Start=0)" -ForegroundColor Green
    }
}
finally {
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
    Start-Sleep -Milliseconds 400
    for ($try = 1; $try -le 5; $try++) {
        & reg.exe unload $HiveMount 2>$null
        if ($LASTEXITCODE -eq 0) { break }
        [GC]::Collect()
        Start-Sleep -Milliseconds 400
    }
}

Write-Host "`n[DONE] Np05jStubPep v5.0.4.0 installed on $TargetDrive! Safely eject and boot." -ForegroundColor Green
"""

LIVE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J (SM8750P) Np05jStubPep v5.0.4.0 Live Windows Upgrade

net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
pushd "%~dp0"
certutil -addstore -f ROOT ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_leaf.crt" >nul
pnputil /add-driver ".\Np05jStubPep\Np05jStubPep.inf" /install
copy /Y ".\Np05jStubPep\Np05jStubPep.sys" "%SystemRoot%\System32\drivers\Np05jStubPep_v5_0_4.sys" >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\Np05jStubPep_v5_0_4.sys" /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v Start /t REG_DWORD /d 0 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters" /v EnableGpuIcbScaling /t REG_DWORD /d 0 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters" /v GpuSlumberPepMode /t REG_DWORD /d 0 /f >nul
echo [DONE] Np05jStubPep v5.0.4.0 installed. Reboot once to activate.
pause
"""


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\n{res.stdout}\n{res.stderr}")
    return res.stdout


def main() -> None:
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)

    wdk_c, sdk_c, _, vfs_path = wdf_build.ensure_wdk_nuget()
    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"

    src_c = PEP_DIR / "Np05jStubPep.c"
    src_rc = PEP_DIR / "Np05jStubPep.rc"
    src_inf = PEP_DIR / "Np05jStubPep.inf"
    c_txt = src_c.read_text(encoding="utf-8")
    assert "v5.0.4.0" in c_txt and "ExNotifyCallback(cb, &gModernStandbyPayload, NULL);" in c_txt
    assert "12/12/2026,5.0.4.0" in src_inf.read_text(encoding="utf-8")
    assert "5,0,4,0" in src_rc.read_text(encoding="utf-8")

    obj_file = BUILD_DIR / "Np05jStubPep.obj"
    res_file = BUILD_DIR / "Np05jStubPep.res"
    unsigned_sys = BUILD_DIR / "Np05jStubPep.unsigned.sys"
    final_sys = PEP_DIR / "Np05jStubPep.sys"
    final_cat = PEP_DIR / "Np05jStubPep.cat"

    print("[1/5] Compiling Np05jStubPep.rc -> .res ...")
    run_checked([
        "llvm-rc",
        "-I", str(sdk_c / "Include" / wdf_build.KIT_VER / "um"),
        "-I", str(sdk_c / "Include" / wdf_build.KIT_VER / "shared"),
        "-FO", str(res_file),
        str(src_rc),
    ])

    print("[2/5] Cross-compiling Np05jStubPep.c v5.0.4.0 -> ARM64 .obj ...")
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

    print("[3/5] Linking Np05jStubPep.unsigned.sys (ARM64 KMDF 1.33) ...")
    km_lib = wdk_c / "Lib" / wdf_build.KIT_VER / "km" / "ARM64"
    kmdf_lib = wdk_c / "Lib" / "wdf" / "kmdf" / "ARM64" / wdf_build.KMDF_VER
    run_checked([
        wdf_build.LLD_LINK,
        "/MACHINE:ARM64", "/SUBSYSTEM:NATIVE,10.00", "/DRIVER", "/ENTRY:FxDriverEntry",
        "/NODEFAULTLIB", "/OPT:REF", "/OPT:ICF", "/RELEASE", "/INTEGRITYCHECK",
        "/GUARD:CF", "/TSAWARE:NO", "/MERGE:_TEXT=.text", "/MERGE:_PAGE=PAGE",
        "/MERGE:.impcall=.rdata", "/SECTION:.text,ERP", "/SECTION:.rdata,RP",
        "/SECTION:.data,RWP", "/SECTION:.pdata,RP", "/SECTION:INIT,ERD",
        f"/OUT:{unsigned_sys}", str(obj_file), str(res_file),
        str(kmdf_lib / "wdfdriverentry.lib"), str(kmdf_lib / "wdfldr.lib"),
        str(km_lib / "ntoskrnl.lib"), str(km_lib / "hal.lib"),
        str(km_lib / "bufferoverflowfastfailk.lib"), str(km_lib / "libcntpr.lib"),
    ])

    print("[4/5] Signing Np05jStubPep.sys v5.0.4.0 + rebuilding Cat v2 + verifying disassembly ...")
    if final_sys.exists():
        final_sys.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(chain_pem), "-key", str(leaf_key),
        "-h", "sha256", "-st", "1704067200",
        "-n", "NP05J SM8750 EL1 Np05jStubPep.sys v5.0.4.0",
        "-in", str(unsigned_sys), "-out", str(final_sys),
    ])

    info = wdf_build.verify_kmdf_sys(final_sys, ca_crt)
    raw = final_sys.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    vfi = pe.VS_FIXEDFILEINFO[0]
    assert vfi.FileVersionMS == 0x00050000 and vfi.FileVersionLS == 0x00040000, (
        f"Unexpected FileVersion: {vfi.FileVersionMS:#x}:{vfi.FileVersionLS:#x}"
    )
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    smc_cnt = hvc_cnt = 0
    for sec in pe.sections:
        if sec.Characteristics & 0x20000000:
            for ins in md.disasm(sec.get_data(), pe.OPTIONAL_HEADER.ImageBase + sec.VirtualAddress):
                if ins.mnemonic == "smc":
                    smc_cnt += 1
                elif ins.mnemonic == "hvc":
                    hvc_cnt += 1
    assert smc_cnt == 1 and hvc_cnt == 0, f"Unexpected smc/hvc: {smc_cnt}/{hvc_cnt}"
    pe.close()

    obj_dis = run_checked(["llvm-objdump", "-dr", str(obj_file)])
    m_cb = re.search(r"<Np05jModernStandbyPowerSettingCb>:([\s\S]*?)(?:\n\n|\Z)", obj_dis)
    assert m_cb and "gModernStandbyPayload" in m_cb.group(1) and "ExNotifyCallback" in m_cb.group(1), (
        "Np05jModernStandbyPowerSettingCb missing gModernStandbyPayload -> ExNotifyCallback!"
    )
    print("  [DISASM OK] Np05jModernStandbyPowerSettingCb verified passing &gModernStandbyPayload -> ExNotifyCallback")

    build_signed_cat_v2(
        [("Np05jStubPep.sys", str(final_sys), False), ("Np05jStubPep.inf", str(src_inf), False)],
        ["acpi\\qcom0f17", "acpi\\ven_qcom&dev_0f17"],
        str(final_cat), str(leaf_crt), str(leaf_key), str(ca_crt),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(final_cat), "-in", str(final_sys)])
    assert flat_sha256(str(src_inf)) in final_cat.read_bytes()

    STAGE_PEP.mkdir(parents=True, exist_ok=True)
    for fn in ("Np05jStubPep.sys", "Np05jStubPep.inf", "Np05jStubPep.cat"):
        shutil.copy2(PEP_DIR / fn, STAGE_PEP / fn)
    print(f"  [PASS] Np05jStubPep.sys v5.0.4.0 ({len(raw):,} B, CheckSum={info['pe_checksum']}, smc=1/hvc=0) -> synced to {STAGE_PEP}")

    print(f"[5/5] Packaging instant rescue ZIP {OUT_ZIP.name} ...")
    for name, txt in [
        ("Install_Pep_v504_MassStorage.cmd", OFFLINE_CMD),
        ("Install_Pep_v504_MassStorage.ps1", OFFLINE_PS1),
        ("Install_Pep_v504_Live.cmd", LIVE_CMD),
    ]:
        assert all(ord(c) < 128 for c in txt), f"Non-ASCII in {name}!"

    if OUT_ZIP.exists():
        OUT_ZIP.unlink()
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("Install_Pep_v504_MassStorage.cmd", OFFLINE_CMD.replace("\n", "\r\n"))
        zf.writestr("Install_Pep_v504_MassStorage.ps1", OFFLINE_PS1.replace("\n", "\r\n"))
        zf.writestr("Install_Pep_v504_Live.cmd", LIVE_CMD.replace("\n", "\r\n"))
        zf.write(ca_crt, "certs/np05j_testsign.crt")
        zf.write(leaf_crt, "certs/np05j_leaf.crt")
        for fn in ("Np05jStubPep.sys", "Np05jStubPep.inf", "Np05jStubPep.cat"):
            zf.write(PEP_DIR / fn, f"Np05jStubPep/{fn}")
    with zipfile.ZipFile(OUT_ZIP, "r") as zchk:
        assert zchk.testzip() is None
    sha = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    print(f"\n[RESCUE ZIP OK] {OUT_ZIP} ({OUT_ZIP.stat().st_size:,} B)")
    print(f"  SHA-256: {sha}")


if __name__ == "__main__":
    main()
