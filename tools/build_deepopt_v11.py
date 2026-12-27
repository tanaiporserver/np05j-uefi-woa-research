#!/usr/bin/env python3
"""
build_deepopt_v11.py — Compile, verify, sign, sync staging, and build v1.1 Dual-Mode
(Mass Storage Offline + Live Windows) Optimization Bundles (BlackScreenFix):
  - NP05J_DeepOpt_v1.1_MassStorage_Lite.zip (~17 MB — fast in-place GPU/NPU + DISM others)
  - NP05J_DeepOpt_v1.1_MassStorage_Full.zip (~250 MB — full GPU + NPU DISM)

Upgrades built & bundled (all black-screen & UAF regressions eliminated):
  * Np05jThermalPerf v4.5.0.0     : Live GPU Thermal Ceiling (AlgMinClampPstate DCVS watcher)
  * qcadcm8480       v5133.748.0.12: Stream-refcounted ADSP PRM 7-clock Release (0x01001010) + UAF-safe D0Exit + TFA PWDN
  * Np05jRgbLed      v2.15.0.0    : Stream-gated Dual TFA9874 wakeup/PWDN + SoundWire MMIO guard
  * Np05jAudioAmp    v2.2.0.0     : Stream-gated Dual TFA9874 wakeup/PWDN (fixed SYS_CONTROL0 bitfields)
  * Np05jStubPep     v5.0.3.0     : Display-safe PDO PoRegisterPowerSettingCallback + GPU_DDR_PERF_MODE guard
  * qcdx8480         v32.0.181.45 : Safe SleepMode=0 + DisableICG=0 + DisableGpuPerfMode=1 (NO [P9] black-screen!)
  * qcwlancol8480    v685.13804.40.14: EL1-safe PCIEPolicy=1/ASPMValue=0x48 + 4-Core RSS + HW RSC + 4096 RX
  * qciommu8480      v685.13804.10.19: AArch64 Stage-1 SMMU_CB_TLBIASID (+0x610) fix
  * QcPmicGlink8480  v685.13804.20.9 : 5s SOC cache TTL + trickle <200mW uW fix
  * qcasd8480        v5118.125.0.6   : Stripped leaked PKEY_EFX / Offload APO
  * qcnspmcdm8480    v30.0.220.11016 : FastRPCCDSPCbIndex=0x0B + VFI==INF + 0xB384 anti-hang
"""
import hashlib
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
STAGING = ROOT / "out" / "np05j_driver_staging"
WIN_DRV = ROOT / "windows-drivers"
OUT_RELEASE = ROOT / "out" / "release"
BUILD_DIR = ROOT / "out" / "deepopt_v11_build"

STAGE1_PEP   = STAGING / "Stage1_Np05jStubPep" / "Np05jStubPep"
STAGE2_THERM = STAGING / "Stage2_CoreBusGpioUsbCThermal" / "Np05jThermalPerf"
STAGE2_RGB   = STAGING / "Stage2_CoreBusGpioUsbCThermal" / "Np05jRgbLed"
STAGE3_WLAN  = STAGING / "Stage3_WlanBtPcie" / "qcwlancol8480_Enable_WHQL"
STAGE4_PMIC  = STAGING / "Stage4_SubsysPilAudioPower" / "QcPmicGlink8480_WHQL"
STAGE4_ADCM  = STAGING / "Stage4_SubsysPilAudioPower" / "qcadcm8480_NoSound_WHQL"
STAGE4_QCASD = STAGING / "Stage4_SubsysPilAudioPower" / "qcasd8480_4500_WHQL"
STAGE4_AMP   = STAGING / "Stage4_SubsysPilAudioPower" / "Np05jAudioAmp"
STAGE4_NPU   = STAGING / "Stage4_SubsysPilAudioPower" / "qcnspmcdm8480"
STAGE5_GPU   = STAGING / "Stage5_GpuAdreno830Full" / "qcdx8480"
STAGE5_IOMMU = STAGING / "Stage5_GpuAdreno830Full" / "qciommu8480"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
import build_custom_wdf_linux as wdf_build  # noqa: E402
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def count_smc_hvc(pe_path: Path) -> tuple[int, int]:
    pe = pefile.PE(str(pe_path), fast_load=True)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    smc = hvc = 0
    for s in pe.sections:
        if s.Characteristics & 0x20000000:
            for ins in md.disasm(s.get_data(), pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress):
                if ins.mnemonic == "smc":
                    smc += 1
                elif ins.mnemonic == "hvc":
                    hvc += 1
    pe.close()
    return smc, hvc


def build_kmdf_driver(
    name: str,
    stage_dir: Path,
    hwids: list[str],
    extra_libs: list[str],
    extra_files: list[str],
    wdk_c: Path,
    sdk_c: Path,
    vfs_path: Path,
    ca_crt: Path,
    leaf_crt: Path,
    chain_pem: Path,
    leaf_key: Path,
) -> None:
    print(f"\n=== Building {name} ===")
    drv_dir = WIN_DRV / name
    src_c = drv_dir / f"{name}.c"
    src_inf = drv_dir / f"{name}.inf"
    obj_file = BUILD_DIR / f"{name}.obj"
    unsigned_sys = BUILD_DIR / f"{name}.unsigned.sys"
    final_sys = drv_dir / f"{name}.sys"
    final_cat = drv_dir / f"{name}.cat"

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

    km_lib = wdk_c / "Lib" / wdf_build.KIT_VER / "km" / "ARM64"
    kmdf_lib = wdk_c / "Lib" / "wdf" / "kmdf" / "ARM64" / wdf_build.KMDF_VER
    link_cmd = [
        wdf_build.LLD_LINK,
        "/MACHINE:ARM64", "/SUBSYSTEM:NATIVE,10.00", "/DRIVER", "/ENTRY:FxDriverEntry",
        "/NODEFAULTLIB", "/OPT:REF", "/OPT:ICF", "/RELEASE", "/INTEGRITYCHECK",
        "/GUARD:CF", "/TSAWARE:NO", "/MERGE:_TEXT=.text", "/MERGE:_PAGE=PAGE",
        "/MERGE:.impcall=.rdata", "/SECTION:.text,ERP", "/SECTION:.rdata,RP",
        "/SECTION:.data,RWP", "/SECTION:.pdata,RP", "/SECTION:INIT,ERD",
        f"/OUT:{unsigned_sys}", str(obj_file),
        str(kmdf_lib / "wdfdriverentry.lib"), str(kmdf_lib / "wdfldr.lib"),
        str(km_lib / "ntoskrnl.lib"), str(km_lib / "hal.lib"),
        str(km_lib / "bufferoverflowfastfailk.lib"), str(km_lib / "libcntpr.lib"),
    ]
    for el in extra_libs:
        link_cmd.append(str(km_lib / el))
    run_checked(link_cmd)

    if final_sys.exists():
        final_sys.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(chain_pem), "-key", str(leaf_key),
        "-h", "sha256", "-st", "1704067200",
        "-n", f"NP05J SM8750 EL1 {name}.sys",
        "-in", str(unsigned_sys), "-out", str(final_sys),
    ])
    info = wdf_build.verify_kmdf_sys(final_sys, ca_crt)
    smc, hvc = count_smc_hvc(final_sys)
    assert smc == 0 and hvc == 0, f"Unexpected SMC/HVC in {name}.sys: {smc}/{hvc}"

    cat_entries = [
        (f"{name}.sys", str(final_sys), False),
        (f"{name}.inf", str(src_inf), False),
    ]
    for ef in extra_files:
        cat_entries.append((ef, str(drv_dir / ef), False))

    build_signed_cat_v2(cat_entries, hwids, str(final_cat), str(leaf_crt), str(leaf_key), str(ca_crt))
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(final_cat), "-in", str(final_sys)])
    assert flat_sha256(str(src_inf)) in final_cat.read_bytes()

    stage_dir.mkdir(parents=True, exist_ok=True)
    for fn in [f"{name}.sys", f"{name}.inf", f"{name}.cat"] + extra_files:
        shutil.copy2(drv_dir / fn, stage_dir / fn)

    print(f"  [PASS] {name}.sys ({info['size_bytes']:,} B, CheckSum={info['pe_checksum']}, smc=0/hvc=0) + Cat v2 -> synced to {stage_dir.name}")


INSTALL_OFFLINE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J (SM8750P) DeepOpt v1.1 BlackScreenFix Mass Storage Offline Installer

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Requesting Administrator privileges for DISM + offline registry mount...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    exit /b
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install_MassStorage_Offline.ps1" %*
echo.
pause
"""

INSTALL_LIVE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J (SM8750P) DeepOpt v1.1 BlackScreenFix Live Windows Installer

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

set "BASE=%~dp0"
echo ============================================================================
echo  NP05J (SM8750P) DeepOpt v1.1 BlackScreenFix Live Windows Upgrade
echo  - Np05jThermalPerf v4.5.0.0     : Live GPU Thermal Ceiling (AlgMinClampPstate)
echo  - qcadcm8480       v5133.748.0.12: Stream-Refcounted PRM Release + UAF-Safe D0Exit
echo  - Np05jRgbLed      v2.15.0.0    : Stream-Gated Dual TFA9874 + SoundWire Guard
echo  - Np05jAudioAmp    v2.2.0.0     : Stream-Gated Dual TFA9874 (Fixed Bitfields)
echo  - qcdx8480         v32.0.181.45 : Safe SleepMode=0 + DisableICG=0 + DisableGpuPerfMode=1
echo  - qcwlancol8480    v685.13804.40.14: EL1-Safe ASPM OFF (0x48) + 4-Core RSS + RSC + 4096 RX
echo  - qciommu8480      v685.13804.10.19: AArch64 Stage-1 TLBIASID (+0x610) Fix
echo  - QcPmicGlink8480  v685.13804.20.9 : 5s SOC Cache TTL + Trickle Fix + UCM-UCSI
echo  - qcasd8480        v5118.125.0.6   : Clean MFX-Only APO
echo  - qcnspmcdm8480    v30.0.220.11016 : FastRPCCDSPCbIndex=0x0B + VFI==INF + Anti-Hang
echo  - Np05jStubPep     v5.0.3.0     : Display-Safe PDO PEP + GPU_DDR_PERF_MODE Guard
echo ============================================================================
echo.

certutil -addstore -f Root "%BASE%certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher "%BASE%certs\np05j_leaf.crt" >nul

for %%D in (Np05jStubPep qciommu8480 qcdx8480 qcwlancol8480 QcPmicGlink8480 qcadcm8480 qcasd8480 qcnspmcdm8480 Np05jThermalPerf Np05jRgbLed Np05jAudioAmp) do (
    if exist "%BASE%drivers\%%D" (
        echo [INSTALL] %%D ...
        pnputil /add-driver "%BASE%drivers\%%D\*.inf" /install
    )
)

copy /Y "%BASE%drivers\Np05jStubPep\Np05jStubPep.sys" "%SystemRoot%\System32\drivers\Np05jStubPep_v5_0_3.sys" >nul
for %%P in (Np05jStubPep_v5_0.sys Np05jStubPep_v5_0_2.sys) do (
    if exist "%SystemRoot%\System32\drivers\%%P" copy /Y "%BASE%drivers\Np05jStubPep\Np05jStubPep.sys" "%SystemRoot%\System32\drivers\%%P" >nul
)
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\Np05jStubPep_v5_0_3.sys" /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters" /v EnableGpuIcbScaling /t REG_DWORD /d 0 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters" /v GpuSlumberPepMode /t REG_DWORD /d 0 /f >nul
copy /Y "%BASE%drivers\qciommu8480\np05j_smmu500.sys" "%SystemRoot%\System32\drivers\np05j_smmu500.sys" >nul
if exist "%BASE%drivers\QcPmicGlink8480\qcpmicglink8480.sys" (
    copy /Y "%BASE%drivers\QcPmicGlink8480\qcpmicglink8480.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_9.sys" >nul
    sc query qcpmicglink_8480 >nul 2>&1 && reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpmicglink_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\qcpmicglink8480_v20_9.sys" /f >nul
)

if exist "%BASE%gpu_lite\qcdxkm8480.sys" (
    if not exist "%BASE%drivers\qcdx8480" (
        echo [GPU LITE] Updating qcdxkm8480.sys + qcdx8480.inf v32.0.181.45 in-place...
        powershell -NoProfile -ExecutionPolicy Bypass -Command "$r = Get-ChildItem '$env:SystemRoot\System32\DriverStore\FileRepository' -Directory -Filter 'qcdx8480.inf_*'; foreach ($d in $r) { foreach ($fn in @('qcdxkm8480.sys','qcdxkmbase8480_ma_107.bin','qcdx8480.inf','qcdx8480.cat')) { Copy-Item (Join-Path '%BASE%gpu_lite' $fn) (Join-Path $d.FullName $fn) -Force } }; if (Test-Path '$env:SystemRoot\System32\drivers\qcdxkm8480.sys') { Copy-Item '%BASE%gpu_lite\qcdxkm8480.sys' '$env:SystemRoot\System32\drivers\qcdxkm8480.sys' -Force }"
    )
)
if exist "%BASE%npu_lite\qcnspmcdm8480.sys" (
    if not exist "%BASE%drivers\qcnspmcdm8480" (
        echo [NPU LITE] Updating qcnspmcdm8480.sys + qcnspmcdm8480.inf v30.0.220.11016 in-place...
        powershell -NoProfile -ExecutionPolicy Bypass -Command "$r = Get-ChildItem '$env:SystemRoot\System32\DriverStore\FileRepository' -Directory -Filter 'qcnspmcdm8480.inf_*'; foreach ($d in $r) { foreach ($fn in @('qcnspmcdm8480.sys','qcnspmcdm8480.inf','qcnspmcdm8480.cat')) { Copy-Item (Join-Path '%BASE%npu_lite' $fn) (Join-Path $d.FullName $fn) -Force } }"
    )
)

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$gKey = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | Where-Object { Test-Path (Join-Path $_.PSPath 'Miniport\GRAPHICS\A8x') };" ^
  "foreach ($k in $gKey) { $a8x = Join-Path $k.PSPath 'Miniport\GRAPHICS\A8x'; $dp = Join-Path $k.PSPath 'Miniport\DISPLAY'; New-Item $dp -Force | Out-Null; Set-ItemProperty $a8x -Name 'SleepMode' -Type DWord -Value 0; Set-ItemProperty $a8x -Name 'DisableICG' -Type DWord -Value 0; Set-ItemProperty $a8x -Name 'DisableGpuPerfMode' -Type DWord -Value 1; Set-ItemProperty $dp -Name 'PreventPowerCollapse' -Type DWord -Value 1; Set-ItemProperty $k.PSPath -Name 'DriverVersion' -Type String -Value '32.0.181.45'; Set-ItemProperty $k.PSPath -Name 'DriverDate' -Type String -Value '12-12-2026'; Write-Host ('  [GPU REG OK] ' + $a8x + ' (SleepMode=0, v32.0.181.45)') };" ^
  "$wKey = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | Where-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).MatchingDeviceId -like '*17cb*110e*' };" ^
  "foreach ($k in $wKey) { Set-ItemProperty $k.PSPath -Name 'PCIEPolicy' -Type DWord -Value 1; Set-ItemProperty $k.PSPath -Name 'ASPMValue' -Type DWord -Value 0x48; Set-ItemProperty $k.PSPath -Name '*RSS' -Type String -Value '1'; Set-ItemProperty $k.PSPath -Name '*NumRSSQueues' -Type String -Value '4'; Set-ItemProperty $k.PSPath -Name '*RSSProfile' -Type String -Value '4'; Set-ItemProperty $k.PSPath -Name '*RssBaseProcNumber' -Type String -Value '2'; Set-ItemProperty $k.PSPath -Name 'enableRscOffload' -Type DWord -Value 1; Set-ItemProperty $k.PSPath -Name 'RxBufferBudget' -Type DWord -Value 0x1000; Write-Host ('  [WLAN REG OK] ' + $k.PSPath + ' (PCIEPolicy=1, ASPM=0x48)') };" ^
  "$nKey = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{f01a9d53-3ff6-48d2-9f97-c8a7004be10a}' -ErrorAction SilentlyContinue | Where-Object { Test-Path (Join-Path $_.PSPath 'NSPM\SMMU') };" ^
  "foreach ($k in $nKey) { $sm = Join-Path $k.PSPath 'NSPM\SMMU'; Set-ItemProperty $sm -Name 'FastRPCCDSPCbIndex' -Type Binary -Value ([byte[]](0x0B,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E)); Set-ItemProperty $k.PSPath -Name 'DriverVersion' -Type String -Value '30.0.220.11016'; Write-Host ('  [NPU REG OK] ' + $sm) }"

echo.
echo [DONE] Please REBOOT ONCE so all 11 upgraded drivers take full effect.
pause
"""

INSTALL_OFFLINE_PS1 = r"""param(
    [string]$TargetDrive = ""
)

$ErrorActionPreference = "Stop"
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "============================================================================" -ForegroundColor Cyan
Write-Host " NP05J (SM8750P / REDMAGIC Astra) - DeepOpt v1.1 BlackScreenFix Installer" -ForegroundColor Cyan
Write-Host "============================================================================" -ForegroundColor Cyan
Write-Host "  * Np05jThermalPerf v4.5.0.0     : Live GPU Thermal Ceiling (AlgMinClampPstate)"
Write-Host "  * qcadcm8480       v5133.748.0.12: Stream-Refcounted PRM Release + UAF-Safe D0Exit"
Write-Host "  * Np05jRgbLed      v2.15.0.0    : Stream-Gated Dual TFA9874 + SoundWire Guard"
Write-Host "  * Np05jAudioAmp    v2.2.0.0     : Stream-Gated Dual TFA9874 (Fixed Bitfields)"
Write-Host "  * Adreno 830 GPU   v32.0.181.45 : Safe SleepMode=0 + DisableICG=0 + DisableGpuPerfMode=1"
Write-Host "  * Wi-Fi 7 COL      v685.13804.40.14: EL1-Safe ASPM OFF (0x48) + 4-Core RSS + RSC + 4096 RX"
Write-Host "  * ARM SMMU-500     v685.13804.10.19: AArch64 Stage-1 TLBIASID (+0x610) Fix"
Write-Host "  * PMIC GLink       v685.13804.20.9 : 5s SOC Cache TTL + Trickle Fix + UCM-UCSI"
Write-Host "  * Audio QCASD      v5118.125.0.6   : Stripped Leaked PKEY_EFX / Offload APO"
Write-Host "  * NPU MCDM         v30.0.220.11016 : FastRPCCDSPCbIndex=0x0B + VFI==INF + Anti-Hang"
Write-Host "  * Np05jStubPep     v5.0.3.0     : Display-Safe PDO PEP + GPU_DDR_PERF_MODE Guard"
Write-Host "============================================================================" -ForegroundColor Cyan
Write-Host ""

$HostSysDrive = ($env:SystemDrive).TrimEnd('\').ToUpper()
$Candidates = @()
foreach ($vol in Get-Volume | Where-Object { $_.DriveLetter }) {
    $dl = "$($vol.DriveLetter):".ToUpper()
    if ($dl -eq $HostSysDrive) { continue }
    $sysHive = Join-Path "$dl\" "Windows\System32\config\SYSTEM"
    if (Test-Path $sysHive) {
        $score = 0
        if (Test-Path (Join-Path "$dl\" "Windows\System32\drivers\Np05jStubPep*.sys")) { $score += 10 }
        if (Test-Path (Join-Path "$dl\" "Windows\System32\drivers\np05j_smmu500.sys")) { $score += 5 }
        if (Test-Path (Join-Path "$dl\" "Windows\System32\DriverStore\FileRepository\qcdx8480.inf_*")) { $score += 5 }
        $Candidates += [PSCustomObject]@{ Drive = $dl; Label = $vol.FileSystemLabel; SizeGB = [math]::Round($vol.Size / 1GB, 1); Score = $score }
    }
}

if ([string]::IsNullOrWhiteSpace($TargetDrive)) {
    if ($Candidates.Count -gt 0) {
        Write-Host "Detected offline Windows partition(s) on Mass Storage:" -ForegroundColor Yellow
        $Candidates | Sort-Object -Property Score -Descending | ForEach-Object {
            $tag = if ($_.Score -ge 5) { " <-- NP05J DETECTED" } else { "" }
            Write-Host ("  [{0}]  Label='{1}'  Size={2} GB{3}" -f $_.Drive, $_.Label, $_.SizeGB, $tag)
        }
        $best = ($Candidates | Sort-Object -Property Score -Descending | Select-Object -First 1).Drive
        $inp = Read-Host "`nEnter NP05J Windows drive letter (press Enter for $best)"
        if ([string]::IsNullOrWhiteSpace($inp)) { $TargetDrive = $best } else { $TargetDrive = $inp }
    } else {
        Write-Host "[WARN] No offline Windows partition auto-detected (make sure tablet is in UEFI Mass Storage mode)." -ForegroundColor Yellow
        $TargetDrive = Read-Host "Enter NP05J Windows drive letter (e.g. E or E:)"
    }
}

$TargetDrive = $TargetDrive.Trim().TrimEnd('\').TrimEnd(':').ToUpper() + ":"
if ($TargetDrive -eq $HostSysDrive) {
    throw "Refusing to run offline Mass Storage installer against host OS drive $HostSysDrive!"
}
$WinRoot = "$TargetDrive\"
$SysHive = Join-Path $WinRoot "Windows\System32\config\SYSTEM"
$DrvDir  = Join-Path $WinRoot "Windows\System32\drivers"
$RepoDir = Join-Path $WinRoot "Windows\System32\DriverStore\FileRepository"

if (-not (Test-Path $SysHive)) {
    throw "Offline SYSTEM hive not found at $SysHive! Check drive letter."
}

Write-Host "`n[TARGET] Installing offline to $WinRoot ..." -ForegroundColor Green

$DriversRoot = Join-Path $BaseDir "drivers"
$DismOrder = @("Np05jStubPep", "qciommu8480", "qcdx8480", "qcwlancol8480", "QcPmicGlink8480", "qcadcm8480", "qcasd8480", "qcnspmcdm8480", "Np05jThermalPerf", "Np05jRgbLed", "Np05jAudioAmp")
$step = 0
foreach ($pkg in $DismOrder) {
    $pkgPath = Join-Path $DriversRoot $pkg
    if (-not (Test-Path $pkgPath)) { continue }
    $step++
    Write-Host "`n[DISM $step] Injecting $pkg into $WinRoot ..." -ForegroundColor Cyan
    & dism.exe /Image:"$WinRoot" /Add-Driver /Driver:"$pkgPath" /ForceUnsigned
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  [WARN] DISM returned exit code $LASTEXITCODE for $pkg (continuing...)" -ForegroundColor Yellow
    } else {
        Write-Host "  [OK] DISM injected $pkg" -ForegroundColor Green
    }
}

$GpuLite = Join-Path $BaseDir "gpu_lite"
if ((Test-Path $GpuLite) -and (-not (Test-Path (Join-Path $DriversRoot "qcdx8480")))) {
    Write-Host "`n[GPU LITE] Updating qcdxkm8480.sys + qcdx8480.inf v32.0.181.45 (Safe SleepMode=0) in-place..." -ForegroundColor Cyan
    $gpuSys = Join-Path $GpuLite "qcdxkm8480.sys"
    $gpuBin = Join-Path $GpuLite "qcdxkmbase8480_ma_107.bin"
    $gpuInf = Join-Path $GpuLite "qcdx8480.inf"
    $gpuCat = Join-Path $GpuLite "qcdx8480.cat"

    $repos = Get-ChildItem $RepoDir -Directory -Filter "qcdx8480.inf_*" -ErrorAction SilentlyContinue
    if ($repos.Count -eq 0) {
        Write-Host "  [WARN] No existing qcdx8480.inf_* folder found in DriverStore; use the Full zip for first-time GPU install!" -ForegroundColor Yellow
    } else {
        foreach ($r in $repos) {
            Copy-Item $gpuSys (Join-Path $r.FullName "qcdxkm8480.sys") -Force
            if (Test-Path (Join-Path $r.FullName "qcdxkmbase8480_ma_107.bin")) {
                Copy-Item $gpuBin (Join-Path $r.FullName "qcdxkmbase8480_ma_107.bin") -Force
            }
            if (Test-Path $gpuInf) {
                Copy-Item $gpuInf (Join-Path $r.FullName "qcdx8480.inf") -Force
            }
            if (Test-Path (Join-Path $r.FullName "qcdx8480.cat")) {
                Copy-Item $gpuCat (Join-Path $r.FullName "qcdx8480.cat") -Force
            }
            Write-Host "  [OK] Updated $($r.Name) (sys + bin + inf + cat)" -ForegroundColor Green
        }
    }
    if (Test-Path (Join-Path $DrvDir "qcdxkm8480.sys")) {
        Copy-Item $gpuSys (Join-Path $DrvDir "qcdxkm8480.sys") -Force
        Write-Host "  [OK] Updated System32\drivers\qcdxkm8480.sys" -ForegroundColor Green
    }
}

$NpuLite = Join-Path $BaseDir "npu_lite"
if ((Test-Path $NpuLite) -and (-not (Test-Path (Join-Path $DriversRoot "qcnspmcdm8480")))) {
    Write-Host "`n[NPU LITE] Updating qcnspmcdm8480.sys + qcnspmcdm8480.inf v30.0.220.11016 in-place..." -ForegroundColor Cyan
    $repos = Get-ChildItem $RepoDir -Directory -Filter "qcnspmcdm8480.inf_*" -ErrorAction SilentlyContinue
    foreach ($r in $repos) {
        foreach ($fn in @("qcnspmcdm8480.sys", "qcnspmcdm8480.inf", "qcnspmcdm8480.cat")) {
            $sf = Join-Path $NpuLite $fn
            if (Test-Path $sf) { Copy-Item $sf (Join-Path $r.FullName $fn) -Force }
        }
        Write-Host "  [OK] Updated $($r.Name)" -ForegroundColor Green
    }
}

Write-Host "`n[BOOT_START] Syncing Np05jStubPep v5.0.3.0, np05j_smmu500 v10.19 & qcpmicglink8480 v20.9..." -ForegroundColor Cyan
$PepSys = Join-Path $DriversRoot "Np05jStubPep\Np05jStubPep.sys"
if (Test-Path $PepSys) {
    Copy-Item $PepSys (Join-Path $DrvDir "Np05jStubPep_v5_0_3.sys") -Force
    Copy-Item $PepSys (Join-Path $DrvDir "Np05jStubPep.sys") -Force
    foreach ($legacy in @("Np05jStubPep_v5_0.sys", "Np05jStubPep_v5_0_2.sys")) {
        if (Test-Path (Join-Path $DrvDir $legacy)) {
            Copy-Item $PepSys (Join-Path $DrvDir $legacy) -Force
            Write-Host "  [RESCUE] Overwrote legacy $legacy with display-safe v5.0.3.0!" -ForegroundColor Green
        }
    }
    Write-Host "  [OK] Copied Np05jStubPep_v5_0_3.sys" -ForegroundColor Green
}

$SmmuSys = Join-Path $DriversRoot "qciommu8480\np05j_smmu500.sys"
if (Test-Path $SmmuSys) {
    Copy-Item $SmmuSys (Join-Path $DrvDir "np05j_smmu500.sys") -Force
    Write-Host "  [OK] Copied np05j_smmu500.sys (TLBIASID +0x610 fix)" -ForegroundColor Green
}

$PmicSys = Join-Path $DriversRoot "QcPmicGlink8480\qcpmicglink8480.sys"
if (Test-Path $PmicSys) {
    Copy-Item $PmicSys (Join-Path $DrvDir "qcpmicglink8480_v20_9.sys") -Force
    Write-Host "  [OK] Copied qcpmicglink8480_v20_9.sys" -ForegroundColor Green
}

foreach ($pair in @(
    @("QcPmicGlink8480\qcpmicglink8480.sys", "qcpmicglink8480.sys"),
    @("qcadcm8480\qcadcm8480.sys", "qcadcm8480.sys")
)) {
    $srcF = Join-Path $DriversRoot $pair[0]
    $dstF = Join-Path $DrvDir $pair[1]
    if ((Test-Path $srcF) -and (Test-Path $dstF)) {
        Copy-Item $srcF $dstF -Force
        Write-Host "  [OK] Updated System32\drivers\$($pair[1])" -ForegroundColor Green
    }
}

Write-Host "`n[REGISTRY] Mounting offline SYSTEM hive ($SysHive)..." -ForegroundColor Cyan
$HiveMount = "HKLM\NP05J_OFFSYS"
& reg.exe unload $HiveMount 2>$null | Out-Null
& reg.exe load $HiveMount "$SysHive"
if ($LASTEXITCODE -ne 0) {
    throw "Failed to mount offline SYSTEM hive ($SysHive)! Exit code $LASTEXITCODE"
}

try {
    $ControlSets = Get-ChildItem "HKLM:\NP05J_OFFSYS" -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -match "^ControlSet\d{3}$" } |
        Select-Object -ExpandProperty PSPath
    if ($ControlSets.Count -eq 0) { $ControlSets = @("HKLM:\NP05J_OFFSYS\ControlSet001") }

    foreach ($cs in $ControlSets) {
        $csName = Split-Path -Leaf $cs
        Write-Host "  Updating $csName ..." -ForegroundColor Yellow

        $pepSvc = "$cs\Services\Np05jStubPep"
        New-Item -Path $pepSvc -Force | Out-Null
        Set-ItemProperty -Path $pepSvc -Name "ImagePath" -Type ExpandString -Value "\SystemRoot\System32\drivers\Np05jStubPep_v5_0_3.sys"
        Set-ItemProperty -Path $pepSvc -Name "Start" -Type DWord -Value 0
        $pepParam = "$pepSvc\Parameters"
        New-Item -Path $pepParam -Force | Out-Null
        Set-ItemProperty -Path $pepParam -Name "EnableGpuIcbScaling" -Type DWord -Value 0
        Set-ItemProperty -Path $pepParam -Name "GpuSlumberPepMode" -Type DWord -Value 0
        Write-Host "    [PEP OK] ImagePath=Np05jStubPep_v5_0_3.sys, EnableGpuIcbScaling=0, GpuSlumberPepMode=0" -ForegroundColor Green

        $pmicSvc = "$cs\Services\qcpmicglink_8480"
        if (Test-Path $pmicSvc) {
            Set-ItemProperty -Path $pmicSvc -Name "ImagePath" -Type ExpandString -Value "\SystemRoot\System32\drivers\qcpmicglink8480_v20_9.sys"
            Write-Host "    [PMIC OK] ImagePath=qcpmicglink8480_v20_9.sys" -ForegroundColor Green
        }

        $gpuCls = "$cs\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
        if (Test-Path $gpuCls) {
            foreach ($k in Get-ChildItem $gpuCls -ErrorAction SilentlyContinue) {
                $p = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
                if ($p.ProviderName -like "*Qualcomm*" -or (Test-Path (Join-Path $k.PSPath "Miniport\GRAPHICS\A8x"))) {
                    $a8x = Join-Path $k.PSPath "Miniport\GRAPHICS\A8x"
                    $dp  = Join-Path $k.PSPath "Miniport\DISPLAY"
                    New-Item -Path $a8x -Force | Out-Null
                    New-Item -Path $dp -Force | Out-Null
                    Set-ItemProperty -Path $a8x -Name "SleepMode" -Type DWord -Value 0
                    Set-ItemProperty -Path $a8x -Name "DisableICG" -Type DWord -Value 0
                    Set-ItemProperty -Path $a8x -Name "DisableGpuPerfMode" -Type DWord -Value 1
                    Set-ItemProperty -Path $dp -Name "PreventPowerCollapse" -Type DWord -Value 1
                    Set-ItemProperty -Path $k.PSPath -Name "DriverVersion" -Type String -Value "32.0.181.45"
                    Set-ItemProperty -Path $k.PSPath -Name "DriverDate" -Type String -Value "12-12-2026"
                    Write-Host "    [GPU OK] $($k.PSChildName)\Miniport\GRAPHICS\A8x -> Safe SleepMode=0, DisableICG=0, DisableGpuPerfMode=1, v32.0.181.45" -ForegroundColor Green
                }
            }
        }

        $netCls = "$cs\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
        if (Test-Path $netCls) {
            foreach ($k in Get-ChildItem $netCls -ErrorAction SilentlyContinue) {
                $p = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
                if ($p.MatchingDeviceId -like "*17cb*110e*") {
                    Set-ItemProperty -Path $k.PSPath -Name "PCIEPolicy" -Type DWord -Value 1
                    Set-ItemProperty -Path $k.PSPath -Name "ASPMValue" -Type DWord -Value 0x48
                    Set-ItemProperty -Path $k.PSPath -Name "*RSS" -Type String -Value "1"
                    Set-ItemProperty -Path $k.PSPath -Name "*NumRSSQueues" -Type String -Value "4"
                    Set-ItemProperty -Path $k.PSPath -Name "*RSSProfile" -Type String -Value "4"
                    Set-ItemProperty -Path $k.PSPath -Name "*RssBaseProcNumber" -Type String -Value "2"
                    Set-ItemProperty -Path $k.PSPath -Name "enableRscOffload" -Type DWord -Value 1
                    Set-ItemProperty -Path $k.PSPath -Name "RxBufferBudget" -Type DWord -Value 0x1000
                    Write-Host "    [WLAN OK] $($k.PSChildName) -> EL1-Safe ASPM OFF (0x48, PCIEPolicy=1) + 4-Core RSS + RSC + 4096 RX" -ForegroundColor Green
                }
            }
        }

        $npuCls = "$cs\Control\Class\{f01a9d53-3ff6-48d2-9f97-c8a7004be10a}"
        if (Test-Path $npuCls) {
            foreach ($k in Get-ChildItem $npuCls -ErrorAction SilentlyContinue) {
                $smmuKey = Join-Path $k.PSPath "NSPM\SMMU"
                if (Test-Path $smmuKey) {
                    Set-ItemProperty -Path $smmuKey -Name "FastRPCCDSPCbIndex" -Type Binary -Value ([byte[]](0x0B,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E))
                    Set-ItemProperty -Path $k.PSPath -Name "DriverVersion" -Type String -Value "30.0.220.11016"
                    Write-Host "    [NPU OK] $($k.PSChildName)\NSPM\SMMU -> FastRPCCDSPCbIndex = 0x0B (11 entries)" -ForegroundColor Green
                }
            }
        }
    }
}
finally {
    Write-Host "`n[REGISTRY] Flushing and unloading offline SYSTEM hive..." -ForegroundColor Cyan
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
        Write-Host "  [OK] Offline SYSTEM hive cleanly unloaded!" -ForegroundColor Green
    } else {
        Write-Host "  [WARN] reg unload busy - close regedit/explorer and run: reg unload $HiveMount" -ForegroundColor Red
    }
}

Write-Host ""
Write-Host "============================================================================" -ForegroundColor Green
Write-Host " MASS STORAGE OFFLINE INSTALL v1.1 (BlackScreenFix) COMPLETE!" -ForegroundColor Green
Write-Host " Safely Eject drive $TargetDrive from Windows, then reboot the NP05J tablet." -ForegroundColor Green
Write-Host "============================================================================" -ForegroundColor Green
"""


def add_common(zf: zipfile.ZipFile) -> None:
    for name, txt in [
        ("Install_MassStorage_Offline.cmd", INSTALL_OFFLINE_CMD),
        ("Install_MassStorage_Offline.ps1", INSTALL_OFFLINE_PS1),
        ("Install_Live_Windows.cmd", INSTALL_LIVE_CMD),
    ]:
        assert all(ord(c) < 128 for c in txt), f"Non-ASCII char in {name}!"
        zf.writestr(name, txt.replace("\n", "\r\n"))
    zf.write(CERT_DIR / "np05j_testsign.crt", "certs/np05j_testsign.crt")
    zf.write(CERT_DIR / "np05j_leaf.crt", "certs/np05j_leaf.crt")


def add_dir(zf: zipfile.ZipFile, src: Path, arc_prefix: str) -> None:
    for p in sorted(src.rglob("*")):
        if p.is_file():
            zf.write(p, f"{arc_prefix}/{p.relative_to(src)}")


def main() -> None:
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    OUT_RELEASE.mkdir(parents=True, exist_ok=True)

    wdk_c, sdk_c, _, vfs_path = wdf_build.ensure_wdk_nuget()
    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"

    # 1. Build the 3 newly upgraded custom WDF drivers
    build_kmdf_driver(
        "Np05jThermalPerf", STAGE2_THERM, ["acpi\\nubi0501"],
        [], [], wdk_c, sdk_c, vfs_path, ca_crt, leaf_crt, chain_pem, leaf_key,
    )
    build_kmdf_driver(
        "Np05jRgbLed", STAGE2_RGB, ["acpi\\nubi0502"],
        ["vhfkm.lib"], [], wdk_c, sdk_c, vfs_path, ca_crt, leaf_crt, chain_pem, leaf_key,
    )
    build_kmdf_driver(
        "Np05jAudioAmp", STAGE4_AMP, ["acpi\\nxp9874"],
        [], ["tfa98xx.cnt"], wdk_c, sdk_c, vfs_path, ca_crt, leaf_crt, chain_pem, leaf_key,
    )

    # Fail-closed safety assertions before bundling
    therm_raw = (STAGE2_THERM / "Np05jThermalPerf.sys").read_bytes()
    assert "AlgMinClampPstate".encode("utf-16le") in therm_raw
    assert "GRAPHICS_FREQ_CONTROL".encode("utf-16le") in therm_raw

    gpu_pe = pefile.PE(str(STAGE5_GPU / "qcdxkm8480.sys"), fast_load=False)
    gpu_raw = (STAGE5_GPU / "qcdxkm8480.sys").read_bytes()
    assert struct.unpack_from("<II", gpu_raw, gpu_pe.get_offset_from_rva(0x785110)) == (0x927CED28, 0xF9000288), (
        "ABORT: qcdxkm8480.sys has black-screen [P9] patch at 0x785110!"
    )
    gpu_pe.close()

    adcm_dis = run_checked([
        "llvm-objdump", "-d", "--start-address=0x140030140", "--stop-address=0x140030500",
        str(STAGE4_ADCM / "qcadcm8480.sys"),
    ])
    assert "#0x100f" in adcm_dis and "#0x1010" in adcm_dis and "#0x920" in adcm_dis, (
        "ABORT: qcadcm8480.sys missing PRM release or UAF-safe #0x920 refcount guard!"
    )
    assert "5133.748.0.12" in (STAGE4_ADCM / "qcadcm8480.inf").read_bytes().decode("utf-16le", errors="ignore") or \
           "5133.748.0.12" in (STAGE4_ADCM / "qcadcm8480.inf").read_bytes().decode("utf-8", errors="ignore"), (
        "ABORT: qcadcm8480.inf is not v5133.748.0.12!"
    )

    # 2. Build Lite v1.1 (~17 MB — fast download!)
    lite_zip = OUT_RELEASE / "NP05J_DeepOpt_v1.1_MassStorage_Lite.zip"
    if lite_zip.exists():
        lite_zip.unlink()
    lite_pkgs = [
        ("Np05jStubPep", STAGE1_PEP),
        ("qciommu8480", STAGE5_IOMMU),
        ("qcwlancol8480", STAGE3_WLAN),
        ("QcPmicGlink8480", STAGE4_PMIC),
        ("qcadcm8480", STAGE4_ADCM),
        ("qcasd8480", STAGE4_QCASD),
        ("Np05jThermalPerf", STAGE2_THERM),
        ("Np05jRgbLed", STAGE2_RGB),
        ("Np05jAudioAmp", STAGE4_AMP),
    ]
    with zipfile.ZipFile(lite_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        add_common(zf)
        for name, d in lite_pkgs:
            add_dir(zf, d, f"drivers/{name}")
        for fn in ("qcdxkm8480.sys", "qcdxkmbase8480_ma_107.bin", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(STAGE5_GPU / fn, f"gpu_lite/{fn}")
        for fn in ("qcnspmcdm8480.sys", "qcnspmcdm8480.inf", "qcnspmcdm8480.cat"):
            zf.write(STAGE4_NPU / fn, f"npu_lite/{fn}")
    with zipfile.ZipFile(lite_zip, "r") as zf_chk:
        assert zf_chk.testzip() is None, f"CRC error in {lite_zip.name}!"
    lite_sha = hashlib.sha256(lite_zip.read_bytes()).hexdigest()
    print(f"\n[LITE v1.1 OK] {lite_zip.name} ({lite_zip.stat().st_size:,} B) SHA256={lite_sha}")

    # 3. Build Full v1.1 (~250 MB — full GPU + NPU DISM)
    full_zip = OUT_RELEASE / "NP05J_DeepOpt_v1.1_MassStorage_Full.zip"
    if full_zip.exists():
        full_zip.unlink()
    full_pkgs = lite_pkgs[:2] + [("qcdx8480", STAGE5_GPU)] + lite_pkgs[2:6] + [("qcnspmcdm8480", STAGE4_NPU)] + lite_pkgs[6:]
    with zipfile.ZipFile(full_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        add_common(zf)
        for name, d in full_pkgs:
            add_dir(zf, d, f"drivers/{name}")
    with zipfile.ZipFile(full_zip, "r") as zf_chk:
        assert zf_chk.testzip() is None, f"CRC error in {full_zip.name}!"
    full_sha = hashlib.sha256(full_zip.read_bytes()).hexdigest()
    print(f"[FULL v1.1 OK] {full_zip.name} ({full_zip.stat().st_size:,} B) SHA256={full_sha}")


if __name__ == "__main__":
    main()
