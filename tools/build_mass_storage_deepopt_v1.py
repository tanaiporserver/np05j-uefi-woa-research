#!/usr/bin/env python3
"""
build_mass_storage_deepopt_v1.py - Build Mass Storage (USB MSC / WinPE) Offline Installer bundles:
  1. NP05J_MassStorage_DeepOpt_v1.1_BlackScreenFix.zip      (Full official DISM offline installer for all 7 packages + offline reg)
  2. NP05J_MassStorage_Lite_DeepOpt_v1.1_BlackScreenFix.zip (Fast ~16 MB offline pack: DISM for PEP/SMMU/WLAN/PMIC/Audio + in-place GPU v32.0.181.45 Safe update + offline reg)

Both packages auto-detect the mounted NP05J Windows drive (D:..Z:, never C:), rescue broken
Np05jStubPep v5.0.0.0/v5.0.2.0 and qcdx8480 v32.0.181.44 [P9] black-screen installs cleanly,
inject all signed drivers via DISM, update offline SYSTEM hive ControlSets, and cleanly verify
reg unload before ejecting Mass Storage.
"""
import hashlib
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
STAGING = ROOT / "out" / "np05j_driver_staging"
OUT_RELEASE = ROOT / "out" / "release"

STAGE1_PEP = STAGING / "Stage1_Np05jStubPep" / "Np05jStubPep"
STAGE3_WLAN = STAGING / "Stage3_WlanBtPcie" / "qcwlancol8480_Enable_WHQL"
STAGE4_PMIC = STAGING / "Stage4_SubsysPilAudioPower" / "QcPmicGlink8480_WHQL"
STAGE4_QCASD = STAGING / "Stage4_SubsysPilAudioPower" / "qcasd8480_4500_WHQL"
STAGE4_NPU = STAGING / "Stage4_SubsysPilAudioPower" / "qcnspmcdm8480"
STAGE5_GPU = STAGING / "Stage5_GpuAdreno830Full" / "qcdx8480"
STAGE5_IOMMU = STAGING / "Stage5_GpuAdreno830Full" / "qciommu8480"

INSTALL_OFFLINE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J (SM8750P) Mass Storage Offline Installer v1.1 BlackScreenFix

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

INSTALL_OFFLINE_PS1 = r"""param(
    [string]$TargetDrive = ""
)

$ErrorActionPreference = "Stop"
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "============================================================================" -ForegroundColor Cyan
Write-Host " NP05J (SM8750P) - Mass Storage Offline Installer v1.1 (BlackScreenFix)" -ForegroundColor Cyan
Write-Host "============================================================================" -ForegroundColor Cyan
Write-Host "  * Rescues PEP v5.0.0.0/v5.0.2.0 + GPU [P9] -> installs PEP v5.0.3.0 (Safe PDO)"
Write-Host "  * Adreno 830 GPU v32.0.181.45  : Safe SleepMode=0 + DisableGpuPerfMode=1 + INF sync"
Write-Host "  * Wi-Fi 7 COL    v685.13804.40.14: PCIEPolicy=1, ASPM=0x48 + 4-Core RSS + RSC + 4096 RX"
Write-Host "  * ARM SMMU-500   v685.13804.10.19: AArch64 Stage-1 TLBIASID (+0x610) Fix"
Write-Host "  * PMIC GLink     v685.13804.20.9 : 5s SOC Cache TTL + Trickle uW Fix + UCM-UCSI"
Write-Host "  * Audio QCASD    v5118.125.0.6   : Stripped Leaked PKEY_EFX / Offload APO"
Write-Host "  * NPU MCDM Reg   v30.0.220.11016 : FastRPCCDSPCbIndex 0x0C -> 0x0B + VFI==INF"
Write-Host "============================================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Detect or prompt for mounted NP05J Windows partition (never auto-select host C:)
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

# 2. DISM offline driver injection for all full driver packages under drivers\
$DriversRoot = Join-Path $BaseDir "drivers"
$DismOrder = @("Np05jStubPep", "qciommu8480", "qcdx8480", "qcwlancol8480", "QcPmicGlink8480", "qcasd8480", "qcnspmcdm8480")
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

# 2b. Lite-mode in-place GPU kernel update (ONLY runs in Lite zip where drivers\qcdx8480 is absent and gpu_lite\ is present)
$UsedGpuLite = $false
$GpuLite = Join-Path $BaseDir "gpu_lite"
if ((Test-Path $GpuLite) -and (-not (Test-Path (Join-Path $DriversRoot "qcdx8480")))) {
    Write-Host "`n[GPU LITE] Updating qcdx8480 v32.0.181.45 (Safe SleepMode=0 + DisableGpuPerfMode=1) + INF + ma_107.bin..." -ForegroundColor Cyan
    $gpuSys = Join-Path $GpuLite "qcdxkm8480.sys"
    $gpuBin = Join-Path $GpuLite "qcdxkmbase8480_ma_107.bin"
    $gpuCat = Join-Path $GpuLite "qcdx8480.cat"
    $gpuInf = Join-Path $GpuLite "qcdx8480.inf"

    $repos = Get-ChildItem $RepoDir -Directory -Filter "qcdx8480.inf_*" -ErrorAction SilentlyContinue
    if ($repos.Count -eq 0) {
        Write-Host "  [WARN] No existing qcdx8480.inf_* folder found in DriverStore; use the Full zip for first-time GPU install!" -ForegroundColor Yellow
    } else {
        foreach ($r in $repos) {
            Copy-Item $gpuSys (Join-Path $r.FullName "qcdxkm8480.sys") -Force
            Copy-Item $gpuInf (Join-Path $r.FullName "qcdx8480.inf") -Force
            if (Test-Path (Join-Path $r.FullName "qcdxkmbase8480_ma_107.bin")) {
                Copy-Item $gpuBin (Join-Path $r.FullName "qcdxkmbase8480_ma_107.bin") -Force
            }
            if (Test-Path (Join-Path $r.FullName "qcdx8480.cat")) {
                Copy-Item $gpuCat (Join-Path $r.FullName "qcdx8480.cat") -Force
            }
            $UsedGpuLite = $true
            Write-Host "  [OK] Updated $($r.Name) (sys + inf + bin + cat)" -ForegroundColor Green
        }
    }
    if (Test-Path (Join-Path $DrvDir "qcdxkm8480.sys")) {
        Copy-Item $gpuSys (Join-Path $DrvDir "qcdxkm8480.sys") -Force
        $UsedGpuLite = $true
        Write-Host "  [OK] Updated System32\drivers\qcdxkm8480.sys" -ForegroundColor Green
    }
}

# 3. Direct BOOT_START binary sync (guarantees immediate black-screen rescue + SMMU TLBIASID + PMIC v20.9)
Write-Host "`n[BOOT_START] Syncing Np05jStubPep v5.0.3.0 & np05j_smmu500 v10.19 & PMIC v20.9 to System32\drivers..." -ForegroundColor Cyan
$PepSys = Join-Path $DriversRoot "Np05jStubPep\Np05jStubPep.sys"
if (Test-Path $PepSys) {
    Copy-Item $PepSys (Join-Path $DrvDir "Np05jStubPep_v5_0_3.sys") -Force
    Copy-Item $PepSys (Join-Path $DrvDir "Np05jStubPep.sys") -Force
    foreach ($legacyPep in @("Np05jStubPep_v5_0.sys", "Np05jStubPep_v5_0_2.sys")) {
        $lp = Join-Path $DrvDir $legacyPep
        if (Test-Path $lp) {
            Copy-Item $PepSys $lp -Force
            Write-Host "  [RESCUE] Overwrote legacy $legacyPep with Safe PDO v5.0.3.0!" -ForegroundColor Green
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
    foreach ($legacyPmic in @("qcpmicglink8480.sys", "qcpmicglink8480_v20_8.sys")) {
        $pm = Join-Path $DrvDir $legacyPmic
        if (Test-Path $pm) {
            Copy-Item $PmicSys $pm -Force
            Write-Host "  [OK] Updated System32\drivers\$legacyPmic" -ForegroundColor Green
        }
    }
    Write-Host "  [OK] Copied qcpmicglink8480_v20_9.sys" -ForegroundColor Green
}

# 4. Offline SYSTEM registry hive update (all ControlSet00*)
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

        # 4a. Lock Np05jStubPep v5.0.3.0 + Display-Safe Parameters
        $pepSvc = "$cs\Services\Np05jStubPep"
        New-Item -Path $pepSvc -Force | Out-Null
        Set-ItemProperty -Path $pepSvc -Name "ImagePath" -Type ExpandString -Value "\SystemRoot\System32\drivers\Np05jStubPep_v5_0_3.sys"
        Set-ItemProperty -Path $pepSvc -Name "Start" -Type DWord -Value 0
        $pepParam = "$pepSvc\Parameters"
        New-Item -Path $pepParam -Force | Out-Null
        Set-ItemProperty -Path $pepParam -Name "EnableGpuIcbScaling" -Type DWord -Value 0
        Set-ItemProperty -Path $pepParam -Name "GpuSlumberPepMode" -Type DWord -Value 0
        Write-Host "    [PEP OK] ImagePath=Np05jStubPep_v5_0_3.sys, EnableGpuIcbScaling=0, GpuSlumberPepMode=0" -ForegroundColor Green

        # 4a2. Update qcpmicglink_8480 ImagePath to v20_9 if present
        $pmicSvc = "$cs\Services\qcpmicglink_8480"
        if (Test-Path $pmicSvc) {
            Set-ItemProperty -Path $pmicSvc -Name "ImagePath" -Type ExpandString -Value "\SystemRoot\System32\drivers\qcpmicglink8480_v20_9.sys"
            Set-ItemProperty -Path $pmicSvc -Name "Start" -Type DWord -Value 3
            Write-Host "    [PMIC OK] ImagePath=qcpmicglink8480_v20_9.sys" -ForegroundColor Green
        }

        # 4b. GPU A8x: Safe SleepMode=0 (revert [P9]), DisableICG=0, DisableGpuPerfMode=1
        $gpuCls = "$cs\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
        if (Test-Path $gpuCls) {
            foreach ($k in Get-ChildItem $gpuCls -ErrorAction SilentlyContinue) {
                $p = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
                if ($p.ProviderName -like "*Qualcomm*" -or (Test-Path (Join-Path $k.PSPath "Miniport\GRAPHICS\A8x"))) {
                    if ($UsedGpuLite) {
                        Set-ItemProperty -Path $k.PSPath -Name "DriverVersion" -Type String -Value "32.0.181.45"
                        Set-ItemProperty -Path $k.PSPath -Name "DriverDate" -Type String -Value "12-12-2026"
                    }
                    $a8x = Join-Path $k.PSPath "Miniport\GRAPHICS\A8x"
                    New-Item -Path $a8x -Force | Out-Null
                    Set-ItemProperty -Path $a8x -Name "SleepMode" -Type DWord -Value 0
                    Set-ItemProperty -Path $a8x -Name "DisableICG" -Type DWord -Value 0
                    Set-ItemProperty -Path $a8x -Name "DisableGpuPerfMode" -Type DWord -Value 1
                    Write-Host "    [GPU OK] $($k.PSChildName)\Miniport\GRAPHICS\A8x -> SleepMode=0, DisableICG=0, DisableGpuPerfMode=1" -ForegroundColor Green
                }
            }
        }

        # 4c. Wi-Fi 7 (17CB&110E): EL1-safe ASPM OFF (PCIEPolicy=1, ASPMValue=0x48) + 4-Core RSS + HW RSC + 4096 RX
        $netCls = "$cs\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
        if (Test-Path $netCls) {
            foreach ($k in Get-ChildItem $netCls -ErrorAction SilentlyContinue) {
                $p = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
                if ($p.MatchingDeviceId -like "*17cb*110e*") {
                    Set-ItemProperty -Path $k.PSPath -Name "PCIEPolicy" -Type DWord -Value 1
                    Set-ItemProperty -Path $k.PSPath -Name "ASPMValue" -Type DWord -Value 0x48
                    Set-ItemProperty -Path $k.PSPath -Name "DisableL1ssDuringDownload" -Type DWord -Value 1
                    Set-ItemProperty -Path $k.PSPath -Name "*RSS" -Type String -Value "1"
                    Set-ItemProperty -Path $k.PSPath -Name "*NumRSSQueues" -Type String -Value "4"
                    Set-ItemProperty -Path $k.PSPath -Name "*RSSProfile" -Type String -Value "4"
                    Set-ItemProperty -Path $k.PSPath -Name "*RssBaseProcNumber" -Type String -Value "2"
                    Set-ItemProperty -Path $k.PSPath -Name "enableRscOffload" -Type DWord -Value 1
                    Set-ItemProperty -Path $k.PSPath -Name "RxBufferBudget" -Type DWord -Value 0x1000
                    Write-Host "    [WLAN OK] $($k.PSChildName) -> ASPM OFF (0x48, PCIEPolicy=1) + 4-Core RSS + RSC + 4096 RX" -ForegroundColor Green
                }
            }
        }

        # 4d. NPU MCDM: FastRPCCDSPCbIndex 0x0C -> 0x0B
        $npuCls = "$cs\Control\Class\{f01a9d53-3ff6-48d2-9f97-c8a7004be10a}"
        if (Test-Path $npuCls) {
            foreach ($k in Get-ChildItem $npuCls -ErrorAction SilentlyContinue) {
                $smmuKey = Join-Path $k.PSPath "NSPM\SMMU"
                if (Test-Path $smmuKey) {
                    Set-ItemProperty -Path $smmuKey -Name "FastRPCCDSPCbIndex" -Type Binary -Value ([byte[]](0x0B,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E))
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
Write-Host " MASS STORAGE OFFLINE INSTALL COMPLETE (v1.1 BlackScreenFix)!" -ForegroundColor Green
Write-Host " Safely Eject drive $TargetDrive from Windows, then reboot the NP05J tablet." -ForegroundColor Green
Write-Host "============================================================================" -ForegroundColor Green
"""

README_TXT = r"""NP05J (SM8750P / REDMAGIC Astra) - Mass Storage Offline Installer v1.1 BlackScreenFix
=======================================================================================

HOW TO USE (from another Windows PC while NP05J is in UEFI USB Mass Storage mode):
  1. Boot NP05J into UEFI Mass Storage Mode and connect USB-C cable to your Windows PC.
  2. Wait for the NP05J Windows partition to mount (e.g. E:\ or W:\).
  3. Extract this ZIP on your PC.
  4. Right-click "Install_MassStorage_Offline.cmd" -> "Run as Administrator".
     (Or from an Admin CMD: Install_MassStorage_Offline.cmd E:)
  5. Confirm the auto-detected NP05J Windows drive letter and wait for:
       "[OK] Offline SYSTEM hive cleanly unloaded!"
  6. Safely Eject the USB Mass Storage drive on your PC, then reboot the NP05J tablet.

WHAT THIS FIXES & UPGRADES OFFLINE (v1.1 BlackScreenFix):
  - Rescues Np05jStubPep v5.0.0.0/v5.0.2.0 & GPU [P9] black screens -> PEP v5.0.3.0 (PDO PowerSetting)
  - Fixes Lite-mode in-place GPU update to copy qcdx8480.inf + sync Class DriverVersion (eliminates Code 52)
  - Adreno 830 GPU v32.0.181.45    : Safe SleepMode=0 (stock 0x785110..0x785114) + DisableGpuPerfMode=1
  - Wi-Fi 7 COL    v685.13804.40.14: EL1-safe ASPM OFF (PCIEPolicy=1, ASPMValue=0x48) + 4-Core RSS + HW RSC + 4096 RX
  - ARM SMMU-500   v685.13804.10.19: AArch64 Stage-1 TLBIASID (+0x610) Invalidation Fix
  - PMIC GLink     v685.13804.20.9 : 5s SOC Cache TTL + Trickle <200mW uW->mW Fix + UCM-UCSI Fix
  - Audio QCASD    v5118.125.0.6   : Stripped Leaked PKEY_EFX / Offload APO Entries
  - NPU MCDM       v30.0.220.11016 : FastRPCCDSPCbIndex 0x0C -> 0x0B Count Fix + VFI==INF
"""


def add_common(zf: zipfile.ZipFile) -> None:
    assert all(ord(c) < 128 for c in INSTALL_OFFLINE_CMD), "Non-ASCII in CMD!"
    assert all(ord(c) < 128 for c in INSTALL_OFFLINE_PS1), "Non-ASCII in PS1!"
    assert all(ord(c) < 128 for c in README_TXT), "Non-ASCII in README!"
    zf.writestr("Install_MassStorage_Offline.cmd", INSTALL_OFFLINE_CMD.replace("\n", "\r\n"))
    zf.writestr("Install_MassStorage_Offline.ps1", INSTALL_OFFLINE_PS1.replace("\n", "\r\n"))
    zf.writestr("README_MassStorage.txt", README_TXT.replace("\n", "\r\n"))
    zf.write(CERT_DIR / "np05j_testsign.crt", "certs/np05j_testsign.crt")
    zf.write(CERT_DIR / "np05j_leaf.crt", "certs/np05j_leaf.crt")


def add_dir(zf: zipfile.ZipFile, src: Path, arc_prefix: str) -> None:
    for p in sorted(src.rglob("*")):
        if p.is_file():
            zf.write(p, f"{arc_prefix}/{p.relative_to(src)}")


def verify_zip_crc(zip_path: Path) -> None:
    with zipfile.ZipFile(zip_path, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"Corrupt member {bad} in {zip_path.name}!"


def main() -> None:
    OUT_RELEASE.mkdir(parents=True, exist_ok=True)
    # Write standalone pure-ASCII drop-in PS1 for immediate hot-replace without re-downloading
    ps1_out = OUT_RELEASE / "Install_MassStorage_Offline.ps1"
    ps1_out.write_bytes(INSTALL_OFFLINE_PS1.replace("\n", "\r\n").encode("ascii"))
    print(f"[PS1 OK] {ps1_out.name} ({ps1_out.stat().st_size:,} B, pure ASCII)")

    # 1. Lite Express Mass Storage Pack (~16 MB - fast download!)
    lite_zip = OUT_RELEASE / "NP05J_MassStorage_Lite_DeepOpt_v1.1_BlackScreenFix.zip"
    if lite_zip.exists():
        lite_zip.unlink()
    with zipfile.ZipFile(lite_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        add_common(zf)
        for name, d in [
            ("Np05jStubPep", STAGE1_PEP),
            ("qciommu8480", STAGE5_IOMMU),
            ("qcwlancol8480", STAGE3_WLAN),
            ("QcPmicGlink8480", STAGE4_PMIC),
            ("qcasd8480", STAGE4_QCASD),
        ]:
            add_dir(zf, d, f"drivers/{name}")
        for fn in ("qcdxkm8480.sys", "qcdxkmbase8480_ma_107.bin", "qcdx8480.inf", "qcdx8480.cat"):
            zf.write(STAGE5_GPU / fn, f"gpu_lite/{fn}")
    verify_zip_crc(lite_zip)
    lite_sha = hashlib.sha256(lite_zip.read_bytes()).hexdigest()
    print(f"[LITE OK] {lite_zip.name} ({lite_zip.stat().st_size:,} B) SHA256={lite_sha}")

    # 2. Full Official DISM Mass Storage Pack (full qcdx8480 + qcnspmcdm8480 DISM packages)
    full_zip = OUT_RELEASE / "NP05J_MassStorage_DeepOpt_v1.1_BlackScreenFix.zip"
    if full_zip.exists():
        full_zip.unlink()
    with zipfile.ZipFile(full_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        add_common(zf)
        for name, d in [
            ("Np05jStubPep", STAGE1_PEP),
            ("qciommu8480", STAGE5_IOMMU),
            ("qcdx8480", STAGE5_GPU),
            ("qcwlancol8480", STAGE3_WLAN),
            ("QcPmicGlink8480", STAGE4_PMIC),
            ("qcasd8480", STAGE4_QCASD),
            ("qcnspmcdm8480", STAGE4_NPU),
        ]:
            add_dir(zf, d, f"drivers/{name}")
    verify_zip_crc(full_zip)
    full_sha = hashlib.sha256(full_zip.read_bytes()).hexdigest()
    print(f"[FULL OK] {full_zip.name} ({full_zip.stat().st_size:,} B) SHA256={full_sha}")


if __name__ == "__main__":
    main()
