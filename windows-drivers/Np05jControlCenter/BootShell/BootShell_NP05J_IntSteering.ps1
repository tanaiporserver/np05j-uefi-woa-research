<#
.SYNOPSIS
    Autonomous Windows Interrupt-Steering BootShell Guard for NP05J (SM8750P on Gunyah EL2)
.DESCRIPTION
    Configures Windows so HW SPIs (MDP INTID 115, UFS0 297, IPCC 261, PCIe MSI) are never
    re-routed while enabled & pending (avoiding Gunyah vgic_gicd_set_irouter source==NULL panic).

    -Mode Lock (Default, Recommended): Sets INTSTEERMODE=4 ("Lock Interrupt Routing"), INTSTEERLOAD=100,
                                      CPMINCORES=100, CPMINCORES1=100 across ALL power schemes.
    -Mode Zero:                       Sets INTSTEERMODE=0 ("OS Default") + CPMINCORES/1=100 (for testing).
    -Mode Cpu0:                       Sets INTSTEERMODE=5 ("Force Processor 0") + CPMINCORES/1=100.

    Supports both:
      1) Online Windows (default): applies powercfg + installs Np05jIntSteerBoot.exe into BootExecute
         + Scheduled Task + SetupComplete.cmd + ESP flag.
      2) Offline WinPE / MassStorage (-OfflineWindowsDir E:\Windows [-EspDrive S:]):
         mounts E:\Windows\System32\config\SYSTEM, writes all keys directly into active ControlSet,
         installs Np05jIntSteerBoot.exe + BootExecute + SetupComplete.cmd, and stages ESP BootShell.
#>
[CmdletBinding()]
param(
    [ValidateSet("Lock", "Zero", "Cpu0")]
    [string]$Mode = "Lock",
    [string]$OfflineWindowsDir = "",
    [string]$EspDrive = "",
    [switch]$InstallUefiBootShellChain,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

$modeMap = @{
    "Lock" = 4   # Microsoft Interrupt Steering Mode: 4 = Lock Interrupt Routing (safest for Gunyah)
    "Zero" = 0   # 0 = OS Default (explicitly sets INTSTEERMODE=0)
    "Cpu0" = 5   # 5 = Route to Processor 0
}
$steerVal = [UInt32]$modeMap[$Mode]

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BootShellRoot = Split-Path -Parent $ScriptDir
function Resolve-BootShellAsset {
    param([string]$FlatName, [string]$NestedRel)
    $p1 = Join-Path $ScriptDir $FlatName
    if (Test-Path $p1) { return $p1 }
    $p2 = Join-Path $BootShellRoot $NestedRel
    if (Test-Path $p2) { return $p2 }
    return $p1
}
$NativeExe    = Resolve-BootShellAsset "Np05jIntSteerBoot.exe" "native_bootexec\Np05jIntSteerBoot.exe"
$UefiShellEfi = Resolve-BootShellAsset "Np05jBootShell.efi"    "uefi_bootshell\Np05jBootShell.efi"
$StartupNsh   = Resolve-BootShellAsset "startup.nsh"           "uefi_bootshell\startup.nsh"

$SUB_INTSTEER = "48672f38-7a9a-4bb2-8bf8-3d85be19de4e"
$INTSTEERMODE = "2bfc24f9-5ea2-4801-8213-3dbae01aa39d"
$INTSTEERLOAD = "73cde64d-d720-4bb2-a860-c755afe77ef2"
$SUB_PROC     = "54533251-82be-4824-96c1-47b60b740d00"
$CPMINCORES   = "0cc5b647-c1df-4637-891a-dec35c318583"
$CPMINCORES1  = "0cc5b647-c1df-4637-891a-dec35c318584"
$STOCK_SCHEMES = @(
    "381b4222-f694-41f0-9685-ff5bb260df2e",
    "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",
    "a1841308-3541-4fab-bc81-f71556f20b4a"
)

function Set-RegDwordNative {
    param([string]$HivePath, [string]$Name, [UInt32]$Value)
    if ($DryRun) {
        Write-Host "[DryRun] reg add $HivePath /v $Name /t REG_DWORD /d $Value /f"
        return
    }
    & reg.exe add $HivePath /v $Name /t REG_DWORD /d $Value /f | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "reg add failed on $HivePath\$Name" }
}

function Add-BootExecuteEntry {
    param([string]$SessionMgrKey)
    if ($DryRun) {
        Write-Host "[DryRun] Ensure Np05jIntSteerBoot in $SessionMgrKey\BootExecute"
        return
    }
    $cur = @()
    try {
        $q = & reg.exe query $SessionMgrKey /v BootExecute 2>$null
        foreach ($line in $q) {
            if ($line -match "BootExecute\s+REG_MULTI_SZ\s+(.+)$") {
                $cur = ($Matches[1] -split '\\0') | Where-Object { $_.Trim() -ne "" }
            }
        }
    } catch {}
    if ($cur -notcontains "autocheck autochk *") {
        $cur = @("autocheck autochk *") + $cur
    }
    if ($cur -notcontains "Np05jIntSteerBoot") {
        $cur += "Np05jIntSteerBoot"
    }
    $joined = ($cur -join "\0")
    & reg.exe add $SessionMgrKey /v BootExecute /t REG_MULTI_SZ /d $joined /f | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed updating BootExecute" }
    Write-Host "[BOOTEXEC OK] BootExecute = $($cur -join ', ')"
}

function Write-SetupCompleteScript {
    param([string]$WinDir)
    $dir = Join-Path $WinDir "Setup\Scripts"
    $dst = Join-Path $dir "SetupComplete.cmd"
    $content = @"
@echo off
REM NP05J Autonomous Gunyah INTSTEERMODE=$steerVal ($Mode) Guard
for /f "tokens=3" %%G in ('powercfg /list 2^>nul ^| findstr /R /C:"[0-9a-fA-F-][0-9a-fA-F-]*"') do (
  powercfg /setacvalueindex %%G $SUB_INTSTEER $INTSTEERMODE $steerVal >nul 2>&1
  powercfg /setdcvalueindex %%G $SUB_INTSTEER $INTSTEERMODE $steerVal >nul 2>&1
  powercfg /setacvalueindex %%G $SUB_INTSTEER $INTSTEERLOAD 100 >nul 2>&1
  powercfg /setdcvalueindex %%G $SUB_INTSTEER $INTSTEERLOAD 100 >nul 2>&1
  powercfg /setacvalueindex %%G $SUB_PROC $CPMINCORES 100 >nul 2>&1
  powercfg /setdcvalueindex %%G $SUB_PROC $CPMINCORES 100 >nul 2>&1
  powercfg /setacvalueindex %%G $SUB_PROC $CPMINCORES1 100 >nul 2>&1
  powercfg /setdcvalueindex %%G $SUB_PROC $CPMINCORES1 100 >nul 2>&1
)
powercfg /setactive SCHEME_CURRENT >nul 2>&1
exit /b 0
"@
    if ($DryRun) {
        Write-Host "[DryRun] Would write $dst (Mode=$Mode, INTSTEERMODE=$steerVal)"
        return
    }
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Set-Content -Path $dst -Value $content -Encoding Ascii
    Write-Host "[SETUP OK] Installed $dst"
}

function Stage-EspFiles {
    param([string]$TargetEspRoot)
    $npDir = Join-Path $TargetEspRoot "EFI\NP05J"
    $flagPath = Join-Path $npDir "intsteer_guard.flag"
    if ($DryRun) {
        Write-Host "[DryRun] Stage BootShell + $flagPath on $TargetEspRoot"
        return
    }
    if (-not (Test-Path $npDir)) { New-Item -ItemType Directory -Path $npDir -Force | Out-Null }
    if (Test-Path $UefiShellEfi) { Copy-Item $UefiShellEfi (Join-Path $npDir "Np05jBootShell.efi") -Force }
    if (Test-Path $StartupNsh) {
        Copy-Item $StartupNsh (Join-Path $TargetEspRoot "startup.nsh") -Force
        Copy-Item $StartupNsh (Join-Path $npDir "startup.nsh") -Force
    }
    Set-Content -Path $flagPath -Value "MODE=$Mode`r`nINTSTEERMODE=$steerVal`r`n" -Encoding Ascii
    Write-Host "[ESP OK] Staged $flagPath and Np05jBootShell.efi"

    if ($InstallUefiBootShellChain) {
        $msBoot = Join-Path $TargetEspRoot "EFI\Microsoft\Boot\bootmgfw.efi"
        $msOrig = Join-Path $TargetEspRoot "EFI\Microsoft\Boot\bootmgfw_orig.efi"
        if ((Test-Path $msBoot) -and -not (Test-Path $msOrig) -and (Test-Path $UefiShellEfi)) {
            Copy-Item $msBoot $msOrig -Force
            Copy-Item $UefiShellEfi $msBoot -Force
            Write-Host "[ESP CHAIN OK] Preserved bootmgfw_orig.efi and chained Np05jBootShell.efi"
        }
    }
}

Write-Host "=== NP05J Autonomous INTSTEERING BootShell (Mode=$Mode, INTSTEERMODE=$steerVal) ==="

if ($OfflineWindowsDir -ne "") {
    # ---- OFFLINE WINPE / MASS-STORAGE MODE ----
    $winRoot = $OfflineWindowsDir.TrimEnd('\')
    $sysHive = Join-Path $winRoot "System32\config\SYSTEM"
    if (-not (Test-Path $sysHive)) { throw "Offline SYSTEM hive not found: $sysHive" }

    $mountName = "NP05J_OFFLINE_SYS"
    $mountRoot = "HKLM\$mountName"
    $loaded = $false
    try {
        if (-not $DryRun) {
            & reg.exe load $mountRoot $sysHive | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "reg load failed for $sysHive" }
            $loaded = $true
        }
        $curSet = "ControlSet001"
        if ($loaded) {
            $selOut = (& reg.exe query "$mountRoot\Select" /v Current 2>$null) -join " "
            if ($selOut -match "0x([0-9a-fA-F]+)") {
                $num = [Convert]::ToInt32($Matches[1], 16)
                $curSet = ("ControlSet{0:D3}" -f $num)
            }
        }
        Write-Host "[OFFLINE] Target ControlSet: $curSet"
        $csRoot = "$mountRoot\$curSet"

        # Configure BootExecute driver override + existing schemes
        Set-RegDwordNative "$csRoot\Control\NP05J\IntSteerBoot" "SteeringMode" $steerVal
        Set-RegDwordNative "$csRoot\Control\Session Manager\Power" "HiberbootEnabled" 0

        $schemesBase = "$csRoot\Control\Power\User\PowerSchemes"
        $schemeGuids = New-Object System.Collections.Generic.HashSet[string]
        foreach ($g in $STOCK_SCHEMES) { [void]$schemeGuids.Add($g.ToLowerInvariant()) }
        if ($loaded) {
            $subOut = & reg.exe query $schemesBase 2>$null
            foreach ($ln in $subOut) {
                if ($ln -match "([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$") {
                    [void]$schemeGuids.Add($Matches[1].ToLowerInvariant())
                }
            }
        }
        foreach ($sg in $schemeGuids) {
            foreach ($pair in @(
                @("$SUB_INTSTEER\$INTSTEERMODE", $steerVal),
                @("$SUB_INTSTEER\$INTSTEERLOAD", 100),
                @("$SUB_PROC\$CPMINCORES", 100),
                @("$SUB_PROC\$CPMINCORES1", 100)
            )) {
                $k = "$schemesBase\$sg\$($pair[0])"
                Set-RegDwordNative $k "ACSettingIndex" ([UInt32]$pair[1])
                Set-RegDwordNative $k "DCSettingIndex" ([UInt32]$pair[1])
            }
        }
        if (-not (Test-Path $NativeExe)) { throw "Missing native BootExecute binary: $NativeExe" }
        $dstExe = Join-Path $winRoot "System32\Np05jIntSteerBoot.exe"
        if (-not $DryRun) {
            Copy-Item $NativeExe $dstExe -Force
            if (-not (Test-Path $dstExe)) { throw "Failed copying $dstExe" }
            Write-Host "[EXE OK] Copied $dstExe"
        }
        Add-BootExecuteEntry "$csRoot\Control\Session Manager"
        Write-SetupCompleteScript $winRoot
    }
    finally {
        if ($loaded) {
            [GC]::Collect()
            [GC]::WaitForPendingFinalizers()
            & reg.exe unload $mountRoot | Out-Null
            Write-Host "[OFFLINE] Cleanly unloaded $mountRoot"
        }
    }

    if ($EspDrive -ne "") {
        $espRoot = if ($EspDrive.EndsWith(":")) { "$EspDrive\" } else { $EspDrive }
        Stage-EspFiles $espRoot
    }
    Write-Host "[DONE] Offline INTSTEER BootShell guard installed."
    return
}

# ---- ONLINE WINDOWS MODE ----
$winDir = $env:SystemRoot
if (-not $winDir) { $winDir = "C:\Windows" }

# 1. Apply immediately via powercfg across EVERY scheme
$schemeLines = & powercfg.exe /list
$allSchemes = @()
foreach ($ln in $schemeLines) {
    if ($ln -match "([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})") {
        $allSchemes += $Matches[1]
    }
}
foreach ($g in $STOCK_SCHEMES) { if ($allSchemes -notcontains $g) { $allSchemes += $g } }

foreach ($sch in $allSchemes) {
    if (-not $DryRun) {
        & powercfg.exe /setacvalueindex $sch $SUB_INTSTEER $INTSTEERMODE $steerVal | Out-Null
        & powercfg.exe /setdcvalueindex $sch $SUB_INTSTEER $INTSTEERMODE $steerVal | Out-Null
        & powercfg.exe /setacvalueindex $sch $SUB_INTSTEER $INTSTEERLOAD 100 | Out-Null
        & powercfg.exe /setdcvalueindex $sch $SUB_INTSTEER $INTSTEERLOAD 100 | Out-Null
        & powercfg.exe /setacvalueindex $sch $SUB_PROC $CPMINCORES 100 | Out-Null
        & powercfg.exe /setdcvalueindex $sch $SUB_PROC $CPMINCORES 100 | Out-Null
        & powercfg.exe /setacvalueindex $sch $SUB_PROC $CPMINCORES1 100 | Out-Null
        & powercfg.exe /setdcvalueindex $sch $SUB_PROC $CPMINCORES1 100 | Out-Null
    }
}
if (-not $DryRun) {
    & powercfg.exe /setactive SCHEME_CURRENT | Out-Null
    Write-Host "[POWERCFG OK] Applied INTSTEERMODE=$steerVal + CPMINCORES=100 across $($allSchemes.Count) schemes"
}

# 2. Install BootExecute native guard + SteeringMode override + HiberbootEnabled=0
if (-not (Test-Path $NativeExe)) { throw "Missing native BootExecute binary: $NativeExe" }
Set-RegDwordNative "HKLM\SYSTEM\CurrentControlSet\Control\NP05J\IntSteerBoot" "SteeringMode" $steerVal
Set-RegDwordNative "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" "HiberbootEnabled" 0
$dstOnlineExe = Join-Path $winDir "System32\Np05jIntSteerBoot.exe"
if (-not $DryRun) {
    Copy-Item $NativeExe $dstOnlineExe -Force
    if (-not (Test-Path $dstOnlineExe)) { throw "Failed copying $dstOnlineExe" }
}
Add-BootExecuteEntry "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager"
Write-SetupCompleteScript $winDir

# 3. Install SYSTEM AtStartup Scheduled Task as a belt-and-suspenders Win32 guard
$taskCmd = "powercfg /setacvalueindex SCHEME_CURRENT $SUB_INTSTEER $INTSTEERMODE $steerVal & powercfg /setdcvalueindex SCHEME_CURRENT $SUB_INTSTEER $INTSTEERMODE $steerVal & powercfg /setacvalueindex SCHEME_CURRENT $SUB_INTSTEER $INTSTEERLOAD 100 & powercfg /setdcvalueindex SCHEME_CURRENT $SUB_INTSTEER $INTSTEERLOAD 100 & powercfg /setactive SCHEME_CURRENT"
if (-not $DryRun) {
    & schtasks.exe /Create /TN "NP05J_Enforce_IntSteering" /TR "cmd.exe /c $taskCmd" /SC ONSTART /RU SYSTEM /RL HIGHEST /F | Out-Null
    Write-Host "[TASK OK] Scheduled Task NP05J_Enforce_IntSteering created"
}

if ($EspDrive -ne "") {
    $espRoot = if ($EspDrive.EndsWith(":")) { "$EspDrive\" } else { $EspDrive }
    Stage-EspFiles $espRoot
}
Write-Host "[DONE] Online NP05J INTSTEERING BootShell guard active."
