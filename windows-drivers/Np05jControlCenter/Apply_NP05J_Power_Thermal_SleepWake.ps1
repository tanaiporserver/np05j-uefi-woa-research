<#
.SYNOPSIS
    Apply Thermal, Battery Life, Stability & Sleep/Wake Fixes for nubia REDMAGIC Astra (NP05J / SM8750P).
.DESCRIPTION
    Configures Np05jStubPep, Np05jHwDaemon, Adreno 830 (qcdx8480), Np05jButtonsHall,
    SynapticsTcmSpi, and Windows 11 ARM64 Power Schemes with automatic registry & powercfg backup.
.PARAMETER Profile
    Balanced (Recommended), CoolBattery, Performance, or SafeFallback.
.PARAMETER DryRun
    Preview all changes without modifying Registry or Power Plans.
.PARAMETER Restore
    Path to a C:\NP05J_PowerBackup_* folder to restore previous settings.
#>
[CmdletBinding()]
param(
    [ValidateSet("Balanced", "CoolBattery", "Performance", "SafeFallback")]
    [string]$Profile = "Balanced",
    [switch]$DryRun,
    [string]$Restore = "",
    [switch]$SkipRebootPrompt,
    [switch]$EnableWlanAspmL1
)

$ErrorActionPreference = "Stop"

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Please run PowerShell as Administrator."
    }
}

function Set-RegDword {
    param([string]$RegPath, [string]$Name, [UInt32]$Value)
    if ($DryRun) {
        Write-Host "[DryRun] $RegPath -> $Name = $Value (0x$($Value.ToString('X')))"
        return
    }
    if (-not (Test-Path $RegPath)) {
        New-Item -Path $RegPath -Force | Out-Null
    }
    New-ItemProperty -Path $RegPath -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
    Write-Host "[REG OK] $RegPath -> $Name = $Value"
}

function Find-AdrenoClassKey {
    $acpiRoot = "HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI"
    if (Test-Path $acpiRoot) {
        foreach ($dev in Get-ChildItem $acpiRoot -ErrorAction SilentlyContinue) {
            if ($dev.PSChildName -like "*0F36*") {
                $inst0 = Join-Path $dev.PSPath "0"
                if (Test-Path $inst0) {
                    $drv = (Get-ItemProperty $inst0 -Name Driver -ErrorAction SilentlyContinue).Driver
                    if ($drv -and $drv -match "\\(\d{4})$") {
                        $cand = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$drv"
                        if (Test-Path $cand) { return $cand }
                    }
                }
            }
        }
    }
    $clsBase = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
    for ($i = 31; $i -ge 0; $i--) {
        $idx = $i.ToString("0000")
        $cand = Join-Path $clsBase $idx
        if ((Test-Path $cand) -and ((Get-ItemProperty $cand -Name AcpiBaseFile -ErrorAction SilentlyContinue).AcpiBaseFile)) {
            return $cand
        }
    }
    return $null
}

function Set-PowerAcDc {
    param([string]$Scheme, [string]$SubGroup, [string]$Setting, [UInt32]$AcVal, [UInt32]$DcVal, [string]$Label = "")
    if ($DryRun) {
        Write-Host "[DryRun] powercfg $Scheme $Setting AC=$AcVal DC=$DcVal ($Label)"
        return
    }
    & powercfg.exe /setacvalueindex $Scheme $SubGroup $Setting $AcVal | Out-Null
    & powercfg.exe /setdcvalueindex $Scheme $SubGroup $Setting $DcVal | Out-Null
}

Assert-Admin

# ---- Restore Mode ----
if ($Restore -ne "") {
    if (-not (Test-Path $Restore)) { throw "Backup directory not found: $Restore" }
    Write-Host "=== Restoring NP05J Power & Registry Backup from $Restore ==="
    foreach ($regFile in Get-ChildItem $Restore -Filter "*.reg") {
        Write-Host "[RESTORE REG] $($regFile.FullName)"
        if (-not $DryRun) {
            & reg.exe import $regFile.FullName
        }
    }
    $powFiles = Get-ChildItem $Restore -Filter "*.pow"
    if ($powFiles.Count -gt 0 -and -not $DryRun) {
        $manifest = Get-Content (Join-Path $Restore "backup_manifest.json") -ErrorAction SilentlyContinue | ConvertFrom-Json
        if ($manifest -and $manifest.ActiveSchemeGuid) {
            $impOut = & powercfg.exe /import $powFiles[0].FullName $manifest.ActiveSchemeGuid 2>&1
            if ($LASTEXITCODE -ne 0) {
                $impOut2 = (& powercfg.exe /import $powFiles[0].FullName 2>&1) -join " "
                if ($impOut2 -match "([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})") {
                    & powercfg.exe /setactive $Matches[1] | Out-Null
                    Write-Host "[RESTORE POW] Imported backup as new scheme $($Matches[1]) and activated it"
                } else {
                    Write-Warning "[RESTORE POW] powercfg /import returned non-zero ($impOut); keeping existing active scheme"
                }
            } else {
                & powercfg.exe /setactive $manifest.ActiveSchemeGuid | Out-Null
                Write-Host "[RESTORE POW] Restored power scheme $($manifest.ActiveSchemeGuid)"
            }
        }
    }
    Write-Host "[DONE] Restore completed. Please reboot."
    return
}

$adrenoKey = Find-AdrenoClassKey
Write-Host "=== NP05J Power / Thermal / Battery / Sleep-Wake Tuner (Profile: $Profile) ==="
Write-Host "Active Adreno GPU Class Key: $(if ($adrenoKey) { $adrenoKey } else { 'NOT FOUND (skipping Miniport keys)' })"

# ---- Automatic Backup ----
if (-not $DryRun) {
    $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $bkDir = "C:\NP05J_PowerBackup_$stamp"
    New-Item -ItemType Directory -Path $bkDir -Force | Out-Null

    $exports = @(
        @{ Path = "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters"; File = "qcpep8750_params.reg" },
        @{ Path = "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters"; File = "pep_params.reg" },
        @{ Path = "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters"; File = "daemon_params.reg" },
        @{ Path = "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters"; File = "buttonshall_params.reg" },
        @{ Path = "HKLM\SYSTEM\CurrentControlSet\Services\SynapticsTcmSpi\Parameters"; File = "touch_params.reg" },
        @{ Path = "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power"; File = "sm_power.reg" },
        @{ Path = "HKLM\SYSTEM\CurrentControlSet\Control\Power"; File = "ctl_power.reg" }
    )
    if ($adrenoKey) {
        $regNative = $adrenoKey -replace '^HKLM:\\', 'HKLM\'
        $exports += @{ Path = "$regNative\Miniport"; File = "adreno_miniport.reg" }
    }
    foreach ($ex in $exports) {
        $outF = Join-Path $bkDir $ex.File
        & reg.exe query $ex.Path > $null 2>&1
        if ($LASTEXITCODE -eq 0) {
            & reg.exe export $ex.Path $outF /y > $null 2>&1
        }
    }
    $actLine = (& powercfg.exe /getactivescheme) -join " "
    $actGuid = ""
    if ($actLine -match "([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})") {
        $actGuid = $Matches[1]
        & powercfg.exe /export (Join-Path $bkDir "active_scheme.pow") $actGuid | Out-Null
    }
    @{ Timestamp = $stamp; Profile = $Profile; ActiveSchemeGuid = $actGuid; AdrenoKey = $adrenoKey } |
        ConvertTo-Json | Out-File (Join-Path $bkDir "backup_manifest.json") -Encoding utf8
    Write-Host "[BACKUP] Saved to $bkDir"
}

# ---- Profile Matrix ----
switch ($Profile) {
    "Balanced" {
        $c4 = 1; $dynDdr = 1; $sbDdr = 1; $sbPerf = 20; $sbPrime = 0
        $gpuTier = 4; $gpuPep = 2; $sleepMode = 3; $icgDis = 0; $dcvsPreset = 1
        $gpuIcb = 1; $amuFb = 1; $coordS0ix = 1; $socStats = 1
        $gpuBusy = 48; $gpuSample = 120; $gpuDecBw = 65536
        $boostAc = 3; $boostDc = 3; $maxPerfAc = 100; $maxPerfDc = 85; $maxPrimeAc = 100; $maxPrimeDc = 80
        $connAc = 1; $connDc = 0; $monAc = 600; $monDc = 300; $slpAc = 900; $slpDc = 300
        $coolDaemonEn = 0
    }
    "CoolBattery" {
        $c4 = 1; $dynDdr = 1; $sbDdr = 1; $sbPerf = 10; $sbPrime = 0
        $gpuTier = 4; $gpuPep = 2; $sleepMode = 3; $icgDis = 0; $dcvsPreset = 0
        $gpuIcb = 1; $amuFb = 1; $coordS0ix = 1; $socStats = 1
        $gpuBusy = 62; $gpuSample = 90; $gpuDecBw = 98304
        $boostAc = 2; $boostDc = 0; $maxPerfAc = 95; $maxPerfDc = 85; $maxPrimeAc = 85; $maxPrimeDc = 75
        $connAc = 0; $connDc = 0; $monAc = 300; $monDc = 180; $slpAc = 600; $slpDc = 180
        $coolDaemonEn = 0 # Preserve DC PERFBOOSTMODE=0 & PROCTHROTTLEMAX1=75 across reboot (Gunyah guards written to all schemes!)
    }
    "Performance" {
        $c4 = 1; $dynDdr = 1; $sbDdr = 1; $sbPerf = 25; $sbPrime = 0
        $gpuTier = 4; $gpuPep = 2; $sleepMode = 3; $icgDis = 0; $dcvsPreset = 2
        $gpuIcb = 1; $amuFb = 1; $coordS0ix = 1; $socStats = 1
        $gpuBusy = 38; $gpuSample = 200; $gpuDecBw = 4915
        $boostAc = 4; $boostDc = 3; $maxPerfAc = 100; $maxPerfDc = 100; $maxPrimeAc = 100; $maxPrimeDc = 100
        $connAc = 1; $connDc = 0; $monAc = 900; $monDc = 300; $slpAc = 1800; $slpDc = 600
        $coolDaemonEn = 0
    }
    "SafeFallback" {
        $c4 = 0; $dynDdr = 0; $sbDdr = 0; $sbPerf = 50; $sbPrime = 20
        $gpuTier = 1; $gpuPep = 0; $sleepMode = 0; $icgDis = 0; $dcvsPreset = 1
        $gpuIcb = 0; $amuFb = 0; $coordS0ix = 0; $socStats = 0
        $gpuBusy = 48; $gpuSample = 120; $gpuDecBw = 65536
        $boostAc = 4; $boostDc = 2; $maxPerfAc = 100; $maxPerfDc = 95; $maxPrimeAc = 100; $maxPrimeDc = 85
        $connAc = 1; $connDc = 0; $monAc = 600; $monDc = 300; $slpAc = 900; $slpDc = 300
        $coolDaemonEn = 1
    }
}

# ---- 1. qcpep8750 (v6.10 Native PEP) & Np05jStubPep Parameters ----
foreach ($pepKey in @(
    "HKLM:\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters",
    "HKLM:\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters"
)) {
    Set-RegDword $pepKey "EnablePsciC4Retention" $c4
    Set-RegDword $pepKey "EnableDynamicDdrRpmh"  $dynDdr
    Set-RegDword $pepKey "StandbyDdrFloorEnable" $sbDdr
    Set-RegDword $pepKey "StandbyPerfCapPct"     $sbPerf
    Set-RegDword $pepKey "StandbyPrimeCapPct"    $sbPrime
    Set-RegDword $pepKey "GpuSlumberPepMode"     $gpuPep
    Set-RegDword $pepKey "EnableGpuIcbScaling"   $gpuIcb
    Set-RegDword $pepKey "EnableAmuFeedback"     $amuFb
    Set-RegDword $pepKey "EnableCoordS0ix"       $coordS0ix
    Set-RegDword $pepKey "EnableCpussSleepStats" $socStats
    Set-RegDword $pepKey "LockIntSteerNoPark"    1
    Set-RegDword $pepKey "RailArbiterDryRun"     1
    Set-RegDword $pepKey "EnableAossQmp"         0
}

# ---- 2. Np05jHwDaemon Policy Parameters ----
$daemonKey = "HKLM:\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters"
Set-RegDword "HKLM:\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon" "DelayedAutostart" 0
Set-RegDword $daemonKey "GpuPowerTier"            $gpuTier
Set-RegDword $daemonKey "GpuDcvsPreset"           $dcvsPreset
Set-RegDword $daemonKey "GpuPolicyCustom"         0
Set-RegDword $daemonKey "GpuTierMaxSafe"          4
Set-RegDword $daemonKey "GpuRollbackCount"        0
Set-RegDword $daemonKey "GpuLastRollbackFaults"   0
Set-RegDword $daemonKey "GpuAutoRollback"         1
Set-RegDword $daemonKey "CoolPowerSettingsEnable" $coolDaemonEn
Set-RegDword $daemonKey "PowerLongSlideToShutdown" 1
Set-RegDword $daemonKey "EnforceSleepButtons"     1

# ---- 3. Adreno 830 (qcdx8480) Miniport Keys ----
if ($adrenoKey) {
    $a8xKey  = Join-Path $adrenoKey "Miniport\GRAPHICS\A8x"
    $dcvsKey = Join-Path $adrenoKey "Miniport\GRAPHICS\DCVS"
    $dispKey = Join-Path $adrenoKey "Miniport\DISPLAY"
    Set-RegDword $a8xKey  "DisableICG"           $icgDis
    Set-RegDword $a8xKey  "SleepMode"            $sleepMode
    Set-RegDword $dispKey "PreventPowerCollapse" 1 # STRICT BLACK-SCREEN INVARIANT
    Set-RegDword $dcvsKey "SampleRate"           $gpuSample
    Set-RegDword $dcvsKey "TargetBusyPct"        $gpuBusy
    Set-RegDword $dcvsKey "DecreaseFilterBw"     $gpuDecBw
    if ($Profile -eq "Performance") {
        Set-RegDword $dcvsKey "IncreaseFilterBw" 1572864
        Set-RegDword $dcvsKey "GpuResetValue"    1100000000
        Set-RegDword $dcvsKey "BusResetValue"    19046
    } else {
        Set-RegDword $dcvsKey "IncreaseFilterBw" 655360
        Set-RegDword $dcvsKey "GpuResetValue"    222000000
        Set-RegDword $dcvsKey "BusResetValue"    3000
    }
}

# ---- 4. Buttons/Hall Wake & Touch Sleep Config ----
$btnKey = "HKLM:\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters"
Set-RegDword $btnKey "PowerButtonEnable"  1
Set-RegDword $btnKey "HallLidSleepEnable" 1
Set-RegDword $btnKey "PowerLongPressMs"   1500
Set-RegDword $btnKey "WakeEscalateEnable" 1

$tcmKey = "HKLM:\SYSTEM\CurrentControlSet\Services\SynapticsTcmSpi\Parameters"
Set-RegDword $tcmKey "EnableWakeGestureInSleep" 0
$curGen = (Get-ItemProperty $tcmKey -Name ConfigGeneration -ErrorAction SilentlyContinue).ConfigGeneration
if ($null -eq $curGen) { $curGen = 1 } else { $curGen = [UInt32]$curGen + 1 }
Set-RegDword $tcmKey "ConfigGeneration" $curGen

# ---- 5. Fast Startup / Modern Standby S0ix Kernel Control ----
Set-RegDword "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power" "HiberbootEnabled" 0 # S4 broken under Gunyah
Set-RegDword "HKLM:\SYSTEM\CurrentControlSet\Control\Power" "HibernateEnabled" 0
if ($DryRun) {
    Write-Host "  [DRY-RUN] Remove HKLM:\SYSTEM\CurrentControlSet\Control\Power CsEnabled & PlatformAoAcOverride (enable S0ix)"
} else {
    Remove-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Power" -Name "CsEnabled","PlatformAoAcOverride" -ErrorAction SilentlyContinue
    Write-Host "  [REG DEL] Removed stale CsEnabled / PlatformAoAcOverride (Modern Standby S0ix native via FACP)"
}

# ---- 6. Windows Power Schemes + Universal Gunyah vgic_list_irq Safety Guards ----
$BALANCED_SCHEME = "381b4222-f694-41f0-9685-ff5bb260df2e"
$SUB_PROCESSOR   = "54533251-82be-4824-96c1-47b60b740d00"
$SUB_INTSTEER    = "48672f38-7a9a-4bb2-8bf8-3d85be19de4e"
$SUB_BUTTONS     = "4f971e89-eebd-4455-a8de-9e59040e7347"
$SUB_SLEEP       = "238c9fa8-0aad-41ed-83f4-97be242c8f20"
$SUB_VIDEO       = "7516b95f-f776-4464-8c53-06167f40cc99"
$SUB_USB         = "2a737441-1930-4402-8d77-b2bebba308a3"
$SUB_DISK        = "0012ee47-9041-4b5d-9b77-535fba8b1442"
$SUB_PCIEXPRESS  = "501a4d13-42af-4429-9fd1-a8218c268e20"
$SUB_WIFI        = "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1"

$CPMINCORES      = "0cc5b647-c1df-4637-891a-dec35c318583"
$CPMINCORES1     = "0cc5b647-c1df-4637-891a-dec35c318584"
$INTSTEERMODE    = "2bfc24f9-5ea2-4801-8213-3dbae01aa39d"
$INTSTEERLOAD    = "73cde64d-d720-4bb2-a860-c755afe77ef2"

$schemeLines = & powercfg.exe /list
$allSchemes = @()
foreach ($ln in $schemeLines) {
    if ($ln -match "([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})") {
        $allSchemes += $Matches[1]
    }
}
if ($allSchemes -notcontains $BALANCED_SCHEME) { $allSchemes += $BALANCED_SCHEME }

foreach ($sch in $allSchemes) {
    # CRITICAL Gunyah EL2 vgic_list_irq stability guard on EVERY scheme!
    Set-PowerAcDc $sch $SUB_PROCESSOR $CPMINCORES   100 100 "Gunyah CPMINCORES=100"
    Set-PowerAcDc $sch $SUB_PROCESSOR $CPMINCORES1  100 100 "Gunyah CPMINCORES1=100"
    Set-PowerAcDc $sch $SUB_INTSTEER  $INTSTEERMODE 4   4   "Gunyah Lock Interrupt Routing"
    Set-PowerAcDc $sch $SUB_INTSTEER  $INTSTEERLOAD 100 100 "Gunyah INTSTEERLOAD=100"
    # Reliable Sleep & Wake buttons + disable S4 hibernate everywhere
    Set-PowerAcDc $sch $SUB_BUTTONS "7648efa3-dd9c-4e3e-b566-50f929386280" 1 1 "PBUTTONACTION=Sleep"
    Set-PowerAcDc $sch $SUB_BUTTONS "96996bc0-ad50-47ec-923b-6f41874dd9eb" 1 1 "SBUTTONACTION=Sleep"
    Set-PowerAcDc $sch $SUB_BUTTONS "5ca83367-6e45-459f-a27b-476b1d01c936" 1 1 "LIDACTION=Sleep"
    Set-PowerAcDc $sch $SUB_SLEEP   "9d7815a6-7ee4-497e-8888-515a05f02364" 0 0 "HIBERIDLE=0"
    Set-PowerAcDc $sch $SUB_SLEEP   "94ac6d29-73ce-41a6-809f-6363ba21b47e" 0 0 "HYBRIDSLEEP=0"
}

$targetScheme = if ($Profile -eq "Performance") {
    $hp = $allSchemes | Where-Object { $_ -ieq "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" }
    if ($hp) { $hp } else { $BALANCED_SCHEME }
} else {
    $BALANCED_SCHEME
}

# Processor Thermal / Battery / Stability Tuning (Smooth Ideal DVFS + Active Cooling)
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "5d76a2ca-e8c0-402f-a133-2158492d58ad" 0 0 "IDLEDISABLE=0"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "9943e905-9a30-4ec1-9b99-44dd3b76f7a2" 0 0 "IDLESTATEMAX=0"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "c4581c31-89ab-4597-8e2b-9c9cab440e6b" 50000 50000 "IDLECHECK=50ms"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "3b04d4fd-1cc7-4f23-ab1c-d1337819c4bb" 0 0 "THROTTLING=0"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "4e4450b3-6179-4e91-b8f1-5bb9938f81a1" 0 0 "PERFDUTYCYCLING=0"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "465e1f50-b610-473a-ab58-00d1077dc418" 0 0 "PERFINCPOL=Ideal"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "465e1f50-b610-473a-ab58-00d1077dc419" 0 0 "PERFINCPOL1=Ideal"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "40fbefc7-2e9d-4d25-a185-0cfd8574bac6" 0 0 "PERFDECPOL=Ideal"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "40fbefc7-2e9d-4d25-a185-0cfd8574bac7" 0 0 "PERFDECPOL1=Ideal"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "984cf492-3bed-4488-a8f9-4286c97bf5aa" 1 1 "PERFINCTIME=1"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "984cf492-3bed-4488-a8f9-4286c97bf5ab" 2 2 "PERFINCTIME1=2"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "d8edeb9b-95cf-4f95-a73c-b061973693c8" 2 2 "PERFDECTIME=2"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "d8edeb9b-95cf-4f95-a73c-b061973693c9" 2 2 "PERFDECTIME1=2"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "4d2b0152-7d5c-498b-88e2-34345392a2c5" 30 30 "PERFCHECK=30ms"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "be337238-0d82-4146-a960-4f3749d470c7" $boostAc $boostDc "PERFBOOSTMODE"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "45bcc044-d885-43e2-8605-ee0ec6e96b59" 60 50 "PERFBOOSTPOL"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "94d3a615-a899-4ac5-ae2b-e4d8f634367f" 1 1 "SYSCOOLPOL=Active"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "893dee8e-2bef-41e0-89c6-b55d0929964c" 5 5 "PROCTHROTTLEMIN"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "893dee8e-2bef-41e0-89c6-b55d0929964d" 5 5 "PROCTHROTTLEMIN1"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "bc5038f7-23e0-4960-96da-33abaf5935ec" $maxPerfAc $maxPerfDc "PROCTHROTTLEMAX"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "bc5038f7-23e0-4960-96da-33abaf5935ed" $maxPrimeAc $maxPrimeDc "PROCTHROTTLEMAX1"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "93b8b6dc-0698-4d1c-9ee4-0644e900c85d" 5 4 "SCHEDPOLICY"
Set-PowerAcDc $targetScheme $SUB_PROCESSOR "bae08b81-2d5e-4688-ad6a-13243356654b" 4 4 "SHORTSCHEDPOLICY"

# Display, Sleep, Storage, PCIe, Wi-Fi & USB Stability
Set-PowerAcDc $targetScheme $SUB_VIDEO      "3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e" $monAc $monDc "VIDEOIDLE"
Set-PowerAcDc $targetScheme $SUB_SLEEP      "29f6c1db-86da-48c5-9fdb-f2b67b1f44da" $slpAc $slpDc "STANDBYIDLE"
Set-PowerAcDc $targetScheme $SUB_SLEEP      "bd3b718a-0680-4d9d-8ab2-e1d2b4ac806d" 2 0 "RTCWAKE"
Set-PowerAcDc $targetScheme $SUB_DISK       "6738e2c4-e8a5-4a42-b16a-e040e769756e" 0 0 "DISKIDLE=Never(UFS AH8)"
Set-PowerAcDc $targetScheme $SUB_PCIEXPRESS "ee12f906-d277-404b-b6da-e5fa1a576df5" 0 0 "ASPM=Off"
Set-PowerAcDc $targetScheme $SUB_USB        "48e6b7a6-50f5-4782-a5d4-53bb8f07e226" 0 0 "USB Selective Suspend=Off"
Set-PowerAcDc $targetScheme $SUB_WIFI       "12bbebe6-58d6-4636-95bb-3217ef867c1a" 0 1 "Wi-Fi Power Saving=MaxPerf/LowPS"

if (-not $DryRun) {
    & powercfg.exe /setactive $targetScheme | Out-Null
    Write-Host "[POWER OK] Activated scheme $targetScheme (Gunyah guards enforced on $($allSchemes.Count) schemes)"
}

# ---- 7. Optional WCN7861 WLAN ASPM L1-Only Opt-In (P1-11, off by default) ----
if ($EnableWlanAspmL1) {
    $netCls = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
    $wlanMatched = 0
    if (Test-Path $netCls) {
        foreach ($sub in Get-ChildItem $netCls -ErrorAction SilentlyContinue) {
            if ($sub.PSChildName -match '^\d{4}$') {
                $id = (Get-ItemProperty $sub.PSPath -Name MatchingDeviceId -ErrorAction SilentlyContinue).MatchingDeviceId
                if ($id -and ($id -like "*VEN_17CB&DEV_110E*" -or $id -like "*VEN_17CB&DEV_1112*")) {
                    Set-RegDword $sub.PSPath "ASPMValue"  0x4A
                    Set-RegDword $sub.PSPath "PCIEPolicy" 0
                    $wlanMatched++
                }
            }
        }
    }
    if ($wlanMatched -eq 0) {
        Write-Warning "[WLAN ASPM] No WCN7861 adapter class key found; skipped."
    }
}

Write-Host ""
Write-Host "[COMPLETE] NP05J Profile '$Profile' applied cleanly."
if (-not $SkipRebootPrompt -and -not $DryRun) {
    Write-Host "NOTE: PEP/C4/DDR/GPU A8x changes require a REBOOT to take effect." -ForegroundColor Yellow
}
