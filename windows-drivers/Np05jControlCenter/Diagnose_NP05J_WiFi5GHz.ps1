<#
.SYNOPSIS
    Captures 5 GHz Wi-Fi diagnostic telemetry on Nubia NP05J (SM8750P / WCN7861 Peach v2.0)
    to distinguish RF/AP deauths, beacon misses, 11be MLO drops, and PCIe/MHI firmware resets.
#>

[CmdletBinding()]
param(
    [string]$OutDir = $PSScriptRoot
)

$ErrorActionPreference = "Continue"
$ts = Get-Date -Format "yyyyMMdd_HHmmss"
$outFile = Join-Path -Path $OutDir -ChildPath "NP05J_WiFi5GHz_Diag_$ts.txt"
$sb = New-Object System.Text.StringBuilder

function Add-Section {
    param([string]$Title, [string]$Body)
    [void]$sb.AppendLine("========================================================================")
    [void]$sb.AppendLine($Title)
    [void]$sb.AppendLine("========================================================================")
    [void]$sb.AppendLine($Body)
    [void]$sb.AppendLine("")
}

Add-Section "1. WLAN Drivers & Interface State" (
    (& netsh wlan show drivers | Out-String) + "`n" +
    (& netsh wlan show interfaces | Out-String)
)

$ClassGuidPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
$keysToCheck = @(
    "DriverDesc", "DriverVersion", "BDFileName",
    "ProtocolPowerSave", "IdlePowerSave", "LowPowerListenEnable", "psQpower",
    "gEnableModulatedDTIM", "gOlEnableDynamicDTIM",
    "uapsdEnabledBE", "uapsdEnabledBK", "uapsdEnabledVI", "uapsdEnabledVO", "wmmacEnable",
    "RejectLegacySecBeAp", "DisableDynamicSMPS", "smPowerSaveState", "chainMask5G",
    "MloMode", "MloT2LMNegSupported", "EnableMCS1213", "StaWirelessMode", "supportMode160",
    "bmissFirstBcnt", "bmissFinalBcnt", "keepAliveMethod", "keepAliveInterval",
    "roamPolicy", "ftEnable", "roamDFSEnable", "enableRssiRoaming", "roamPrefer5GHz",
    "StaPreferredBand", "EnableBtCoexConfig", "enableRscOffload", "enableTsoOffload",
    "TxBfeeEnable", "he_ul_mumimo",
    "PCIEPolicy", "ASPMValue", "L1ssControlVaule", "DisableL1ssDuringDownload",
    "S0IdleEnable", "S0D3ColdEnable", "D3TimingOpEnable", "wowEnable", "PnPCapabilities",
    "RecoveryPolicy", "ForceMHIHostReset", "PcieLinkRetry"
)

$regText = New-Object System.Text.StringBuilder
foreach ($sub in (Get-ChildItem -Path $ClassGuidPath | Where-Object { $_.PSChildName -match '^\d{4}$' })) {
    $p = Get-ItemProperty -Path $sub.PSPath -ErrorAction SilentlyContinue
    if ($p -and (($p.MatchingDeviceId -match 'VEN_17CB&DEV_110E') -or ($p.DriverDesc -match 'WCN7861|Peach|FastConnect'))) {
        [void]$regText.AppendLine("Key: $($sub.Name)")
        foreach ($k in $keysToCheck) {
            $val = $p.$k
            if ($null -eq $val) { $val = "<NOT SET (driver default)>" }
            elseif ($val -is [int] -or $val -is [uint32]) { $val = "$val (0x{0:X})" -f ([uint32]$val) }
            [void]$regText.AppendLine(("  {0,-28} = {1}" -f $k, $val))
        }
    }
}
Add-Section "2. Active qcwlancol8480 Registry Parameters" ($regText.ToString())

Add-Section "3. Power Plan Wireless & PCIe Settings" (
    (& powercfg /q SCHEME_CURRENT 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 12bbebe6-58d6-4636-95bb-3217ef867c1a | Out-String) + "`n" +
    (& powercfg /q SCHEME_CURRENT 501a4d13-42af-4429-9fd1-a8218c268e20 ee12f906-d277-404b-b6da-e5fa1a576df5 | Out-String)
)

$wlanEvents = Get-WinEvent -LogName "Microsoft-Windows-WLAN-AutoConfig/Operational" -MaxEvents 40 -ErrorAction SilentlyContinue |
    Select-Object TimeCreated, Id, LevelDisplayName, Message | Format-List | Out-String
Add-Section "4. Recent WLAN-AutoConfig Operational Events (Last 40)" $wlanEvents

$sysEvents = Get-WinEvent -FilterHashtable @{ LogName = "System"; ProviderName = "*qcwlan*","*NDIS*","*pci*","*Netw*" } -MaxEvents 30 -ErrorAction SilentlyContinue |
    Select-Object TimeCreated, ProviderName, Id, LevelDisplayName, Message | Format-List | Out-String
Add-Section "5. Recent System Driver / NDIS / PCI Events (Last 30)" $sysEvents

$sb.ToString() | Out-File -FilePath $outFile -Encoding utf8
Write-Host "[OK] Diagnostic report written to: $outFile" -ForegroundColor Green
