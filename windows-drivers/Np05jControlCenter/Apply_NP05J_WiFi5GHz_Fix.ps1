<#
.SYNOPSIS
    Applies binary-verified 5 GHz Wi-Fi stability tuning for Nubia RedMagic Pad 3 Pro / Astra
    (NP05J, SM8750P, FastConnect 7900 / WCN7861 Peach v2.0, qcwlancol8480.sys v1.0.0.1262).

.DESCRIPTION
    Eliminates random 5 GHz Wi-Fi disconnects caused by:
      1. 802.11 PHY power-save / QPower / LPL / U-APSD sleeps without Linux cnss2 AOSS QMP voters.
      2. Mixed-security 11be rejection (RejectLegacySecBeAp=2), MLO teardown (MloMode=1),
         4096-QAM SNR cliff (EnableMCS1213=1), 160 MHz DFS channel drops (supportMode160=0x2F),
         and Dynamic SMPS MIMO chain drops (DisableDynamicSMPS=0).
      3. Low beacon-miss tolerance (bmissFirstBcnt=10, bmissFinalBcnt=10 -> raised to 24/24)
         and slow keepalive (30s -> 15s).
      4. Aggressive roaming (roamPolicy=3 -> 1), 802.11r FT drops (ftEnable=1 -> 0), and
         passive 110ms/ch DFS off-channel scans (roamDFSEnable=1 -> 0).
    All Pack 17 SM8750 EL1 PCIe0 guards (PCIEPolicy=1, ASPMValue=0x48, L1ssControlVaule=0x40A02800,
    S0IdleEnable=0, S0D3ColdEnable=0, wowEnable=0, PnPCapabilities=0x18) are strictly preserved.

.PARAMETER Profile
    Stable5G    (Default) : Wi-Fi 6 (11ax) + 80 MHz max + all power-save/bmiss/roam fixes.
    Wifi7Stable            : Keeps 11be (Wi-Fi 7) & 160 MHz enabled + all power-save/bmiss/roam fixes.
    MaxCompat              : Stable5G + disables RSC/TSO/LSO/TxBfee/HE-UL-MUMIMO for strict AP/DMA isolation.

.PARAMETER Restore
    Path to a previously exported .reg backup file to restore original registry settings.

.PARAMETER SkipAdapterRestart
    Apply settings without cycling Restart-NetAdapter immediately.
#>

#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateSet("Stable5G", "Wifi7Stable", "MaxCompat")]
    [string]$Profile = "Stable5G",

    [string]$Restore = "",

    [switch]$SkipAdapterRestart
)

$ErrorActionPreference = "Stop"
$ClassGuidPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"

function Find-Np05jWlanKey {
    $candidates = Get-ChildItem -Path $ClassGuidPath -ErrorAction Stop | Where-Object { $_.PSChildName -match '^\d{4}$' }
    foreach ($sub in $candidates) {
        $props = Get-ItemProperty -Path $sub.PSPath -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        $matchId   = ($props.MatchingDeviceId -as [string])
        $desc      = ($props.DriverDesc -as [string])
        $provider  = ($props.ProviderName -as [string])
        if (($matchId -and $matchId -match 'VEN_17CB&DEV_110E') -or
            ($provider -match 'Qualcomm' -and $desc -match 'WCN7861|Peach|FastConnect 7900|QCC2072')) {
            return @{
                SubPath  = $sub.PSPath
                Win32Key = "HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\$($sub.PSChildName)"
                NetCfgId = ($props.NetCfgInstanceId -as [string])
                Desc     = $desc
                MatchId  = $matchId
            }
        }
    }
    throw "Could not find Qualcomm WCN7861 / FastConnect 7900 (PCI\VEN_17CB&DEV_110E) adapter key under $ClassGuidPath"
}

function Set-RegDword {
    param([string]$Path, [string]$Name, [uint32]$Value)
    New-ItemProperty -Path $Path -Name $Name -Value ([int][System.BitConverter]::ToInt32([System.BitConverter]::GetBytes($Value), 0)) -PropertyType DWord -Force | Out-Null
}

function Set-RegStr {
    param([string]$Path, [string]$Name, [string]$Value)
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType String -Force | Out-Null
}

$wlan = Find-Np05jWlanKey
Write-Host "[TARGET] Adapter : $($wlan.Desc)" -ForegroundColor Cyan
Write-Host "         MatchId : $($wlan.MatchId)"
Write-Host "         RegKey  : $($wlan.Win32Key)"

if (-not [string]::IsNullOrWhiteSpace($Restore)) {
    if (-not (Test-Path -Path $Restore)) {
        throw "Backup .reg file not found: $Restore"
    }
    Write-Host "[RESTORE] Importing $Restore ..." -ForegroundColor Yellow
    & reg.exe import $Restore
    if ($LASTEXITCODE -ne 0) { throw "reg.exe import failed ($LASTEXITCODE)" }
    if (-not $SkipAdapterRestart) {
        Get-NetAdapter | Where-Object { $_.InterfaceGuid -eq $wlan.NetCfgId } | Restart-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue
    }
    Write-Host "[DONE] Restored backup successfully." -ForegroundColor Green
    exit 0
}

# 1. Timestamped automatic backup before modifying anything
$ts = Get-Date -Format "yyyyMMdd_HHmmss"
$backupPath = Join-Path -Path $PSScriptRoot -ChildPath "NP05J_WLAN_Backup_$ts.reg"
Write-Host "[BACKUP] Exporting current registry settings -> $backupPath"
& reg.exe export $wlan.Win32Key $backupPath /y | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Failed to export registry backup!" }

# 2. Binary-verified qcwlancol8480.sys DWORD parameters (shared across all 3 stability profiles)
$commonDwords = [ordered]@{
    # Power-save & beacon-sleep elimination (fixes EL1 dropouts without cnss2 wlan_pdc)
    "ProtocolPowerSave"         = 0
    "IdlePowerSave"             = 0
    "LowPowerListenEnable"      = 0
    "psQpower"                  = 0
    "gEnableModulatedDTIM"      = 0
    "gOlEnableDynamicDTIM"      = 0
    "uapsdEnabledBE"            = 0
    "uapsdEnabledBK"            = 0
    "uapsdEnabledVI"            = 0
    "uapsdEnabledVO"            = 0
    "wmmacEnable"               = 0

    # 5 GHz MIMO / MLO / 4K-QAM / mixed-security fixes
    "RejectLegacySecBeAp"       = 0
    "DisableDynamicSMPS"        = 1
    "smPowerSaveState"          = 0
    "chainMask5G"               = 0x33
    "MloMode"                   = 0
    "MloT2LMNegSupported"       = 0
    "EnableMCS1213"             = 0

    # Beacon-miss tolerance & keepalive
    "bmissFirstBcnt"            = 24
    "bmissFinalBcnt"            = 24
    "keepAliveMethod"           = 1
    "keepAliveInterval"         = 15

    # Calm roaming, disable FT & passive DFS background roam scans, prefer 5 GHz
    "ftEnable"                  = 0
    "roamDFSEnable"             = 0
    "enableRssiRoaming"         = 0
    "roamPrefer5GHz"            = 1
    "EnableBtCoexConfig"        = 1

    # Preserved Pack 17 SM8750 EL1 PCIe0 / MHI / D0 guards (DO NOT regress)
    "PCIEPolicy"                = 1
    "ASPMValue"                 = 0x48
    "L1ssControlVaule"          = 0x40A02800
    "DisableL1ssDuringDownload" = 1
    "S0IdleEnable"              = 0
    "S0D3ColdEnable"            = 0
    "D3TimingOpEnable"          = 0
    "wowEnable"                 = 0
    "PnPCapabilities"           = 0x18
    "RecoveryPolicy"            = 3
    "ForceMHIHostReset"         = 1
    "PcieLinkRetry"             = 1
}

$commonStrings = [ordered]@{
    "roamPolicy"       = "1"           # 1.Lowest roaming aggressiveness
    "StaPreferredBand" = "3"           # 5GHz Band Preferred
    "BDFileName"       = "bdwlan.elf"  # NP05J Stock BDF (=bdwlan.e08)
}

# Profile-specific overrides
$profileDwords = [ordered]@{}
$profileStrings = [ordered]@{}

switch ($Profile) {
    "Stable5G" {
        $profileStrings["StaWirelessMode"] = "13" # 11a/b/g/n/ac/ax (Wi-Fi 6 max, no 11be drops)
        $profileDwords["supportMode160"]   = 0    # Cap 5GHz at rock-solid 80 MHz
        $profileDwords["enableRscOffload"] = 1
        $profileDwords["enableTsoOffload"] = 1
        $profileStrings["*RscIPv4"]        = "1"
        $profileStrings["*RscIPv6"]        = "1"
        $profileStrings["*LsoV2IPv4"]      = "1"
        $profileStrings["*LsoV2IPv6"]      = "1"
        $profileDwords["TxBfeeEnable"]     = 1
        $profileDwords["he_ul_mumimo"]     = 3
    }
    "Wifi7Stable" {
        $profileStrings["StaWirelessMode"] = "0"    # Auto (11a/b/g/n/ac/ax/be)
        $profileDwords["supportMode160"]   = 0x2f # Allow 160 MHz
        $profileDwords["enableRscOffload"] = 1
        $profileDwords["enableTsoOffload"] = 1
        $profileStrings["*RscIPv4"]        = "1"
        $profileStrings["*RscIPv6"]        = "1"
        $profileStrings["*LsoV2IPv4"]      = "1"
        $profileStrings["*LsoV2IPv6"]      = "1"
        $profileDwords["TxBfeeEnable"]     = 1
        $profileDwords["he_ul_mumimo"]     = 3
    }
    "MaxCompat" {
        $profileStrings["StaWirelessMode"] = "13" # Wi-Fi 6 max
        $profileDwords["supportMode160"]   = 0    # Cap 80 MHz
        $profileDwords["enableRscOffload"] = 0
        $profileDwords["enableTsoOffload"] = 0
        $profileStrings["*RscIPv4"]        = "0"
        $profileStrings["*RscIPv6"]        = "0"
        $profileStrings["*LsoV2IPv4"]      = "0"
        $profileStrings["*LsoV2IPv6"]      = "0"
        $profileDwords["TxBfeeEnable"]     = 0
        $profileDwords["he_ul_mumimo"]     = 0
    }
}

Write-Host "`n[APPLY] Writing profile '$Profile' to $($wlan.Win32Key) ..." -ForegroundColor Cyan
foreach ($kv in $commonDwords.GetEnumerator())  { Set-RegDword -Path $wlan.SubPath -Name $kv.Key -Value $kv.Value }
foreach ($kv in $commonStrings.GetEnumerator()) { Set-RegStr   -Path $wlan.SubPath -Name $kv.Key -Value $kv.Value }
foreach ($kv in $profileDwords.GetEnumerator()) { Set-RegDword -Path $wlan.SubPath -Name $kv.Key -Value $kv.Value }
foreach ($kv in $profileStrings.GetEnumerator()){ Set-RegStr   -Path $wlan.SubPath -Name $kv.Key -Value $kv.Value }

# Also preserve WDF Directed Power Transition Off in Hardware Device Parameters if present
$adapterObj = Get-NetAdapter | Where-Object { $_.InterfaceGuid -eq $wlan.NetCfgId } | Select-Object -First 1
if ($adapterObj) {
    $devParamWdf = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($adapterObj.PnPDeviceID)\Device Parameters\WDF"
    if (Test-Path -Path (Split-Path $devParamWdf -Parent)) {
        if (-not (Test-Path -Path $devParamWdf)) { New-Item -Path $devParamWdf -Force | Out-Null }
        Set-RegDword -Path $devParamWdf -Name "WdfDirectedPowerTransitionEnable" -Value 0
    }
    Write-Host "[PWR]   Disabling OS Wake/Idle Power Management on '$($adapterObj.Name)' ..."
    Disable-NetAdapterPowerManagement -Name $adapterObj.Name -ErrorAction SilentlyContinue
}

# 3. Windows Power Plan: Wireless Adapter = Max Performance (0), PCIe Link State PM = Off (0)
Write-Host "[PWR]   Setting Power Plan Wireless=MaxPerf(0) and PCIe ASPM=Off(0) on AC & DC ..."
$SUB_WLAN   = "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1"
$SET_WLANPM = "12bbebe6-58d6-4636-95bb-3217ef867c1a"
$SUB_PCIE   = "501a4d13-42af-4429-9fd1-a8218c268e20"
$SET_ASPM   = "ee12f906-d277-404b-b6da-e5fa1a576df5"

& powercfg /setacvalueindex SCHEME_CURRENT $SUB_WLAN $SET_WLANPM 0
& powercfg /setdcvalueindex SCHEME_CURRENT $SUB_WLAN $SET_WLANPM 0
& powercfg /setacvalueindex SCHEME_CURRENT $SUB_PCIE $SET_ASPM 0
& powercfg /setdcvalueindex SCHEME_CURRENT $SUB_PCIE $SET_ASPM 0
& powercfg /setactive SCHEME_CURRENT

if (-not $SkipAdapterRestart -and $adapterObj) {
    Write-Host "`n[RESET] Restarting Wi-Fi adapter '$($adapterObj.Name)' ..." -ForegroundColor Yellow
    Restart-NetAdapter -Name $adapterObj.Name -Confirm:$false
    Start-Sleep -Seconds 3
}

Write-Host "`n[OK] Applied NP05J 5 GHz Stability Profile '$Profile'!" -ForegroundColor Green
Write-Host "     Backup saved to: $backupPath"
Write-Host "     To revert: .\Apply_NP05J_WiFi5GHz_Fix.ps1 -Restore `"$backupPath`""
