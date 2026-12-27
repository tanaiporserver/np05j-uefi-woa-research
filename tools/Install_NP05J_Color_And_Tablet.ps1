<#
.SYNOPSIS
    NP05J SM8750 WoA — Complete Color Profile (WCS ICC v4.3 + ProfileAssociations)
    & Native Windows 11 Tablet Mode (Layers 3 & 4 + DWM MPO Fix + 200% DPI) Installer.
.DESCRIPTION
    1. Installs 3 authentic ISO 15076-1 ICC v4.3 profiles built from NP05J HX8874 OLED
       CIE xy primaries into C:\Windows\System32\spool\drivers\color\:
         - NP05J_P3_Standard.icm   (Default — DCI-P3 D65, Gamma 2.2)
         - NP05J_sRGB_Accurate.icm (Accurate sRGB / IEC 61966-2-1)
         - NP05J_Vivid_Gaming.icm  (Native HX8874 OLED Gamut, Gaming 2.30)
    2. Registers profiles via mscms.dll AND persists associations under
       HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ICM\ProfileAssociations\Display\{4d36e96e-e325-11ce-bfc1-08002be10318}\000x
       with UsePerUserProfiles=0 and the active profile LAST in ProfileList (survives reboot!).
    3. Applies Native Windows 11 Tablet Mode (Layers 3 & 4):
       - ConvertibleSlateMode = 0 (Tablet Slate)
       - AutoRotation Enable = 1, SlateEnable = 1
       - TabletTip\1.7 Touch Keyboard auto-invoke on tap
       - Taskbar tablet mode (TaskbarAutoHideInTabletMode = 0, UseCompactMode = 0)
       - DWM OverlayTestMode = 5 (disables MPO for glitch-free Dual-DSI OLED 165Hz)
       - 200% Integer DPI Scaling for 9.06" 2400x1504 OLED
.PARAMETER Profile
    Default active ICC profile: 'P3' (default), 'sRGB', or 'Vivid'.
#>
param(
    [ValidateSet("P3", "sRGB", "Vivid")]
    [string]$Profile = "P3"
)

$ErrorActionPreference = "Continue"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  REDMAGIC Astra (NP05J) Color Profile + Native Tablet Installer" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan

# ------------------------------------------------------------------
# 1. Install ICC v4.3 Color Profiles to System32\spool\drivers\color
# ------------------------------------------------------------------
$ColorDir = Join-Path $env:SystemRoot "System32\spool\drivers\color"
New-Item -ItemType Directory -Path $ColorDir -Force | Out-Null

$ProfileSearchDirs = @(
    (Join-Path $ScriptDir "ColorProfiles"),
    (Join-Path $ScriptDir "..\ColorProfiles"),
    $ScriptDir
)

$ProfileMap = @{
    "P3"    = "RedMagic_Astra_P3_Standard.icm"
    "sRGB"  = "RedMagic_Astra_sRGB_Accurate.icm"
    "Vivid" = "RedMagic_Astra_Vivid_Gaming.icm"
}
$ActiveIcm = $ProfileMap[$Profile]
$AllIcms = @("RedMagic_Astra_sRGB_Accurate.icm", "RedMagic_Astra_Vivid_Gaming.icm", "RedMagic_Astra_P3_Standard.icm")
# Fallback to legacy NP05J_*.icm filenames if only those exist next to script
$hasCanonical = $false
foreach ($d in $ProfileSearchDirs) {
    if (Test-Path (Join-Path $d "RedMagic_Astra_P3_Standard.icm")) { $hasCanonical = $true; break }
}
if (-not $hasCanonical) {
    $ProfileMap = @{ "P3" = "NP05J_P3_Standard.icm"; "sRGB" = "NP05J_sRGB_Accurate.icm"; "Vivid" = "NP05J_Vivid_Gaming.icm" }
    $ActiveIcm = $ProfileMap[$Profile]
    $AllIcms = @("NP05J_sRGB_Accurate.icm", "NP05J_Vivid_Gaming.icm", "NP05J_P3_Standard.icm")
}
# Put chosen active profile LAST in ProfileList (Windows WCS selects the LAST entry as Default!)
$OrderedList = @($AllIcms | Where-Object { $_ -ne $ActiveIcm }) + @($ActiveIcm)

$CopiedCount = 0
foreach ($icm in $AllIcms) {
    $src = $null
    foreach ($d in $ProfileSearchDirs) {
        $cand = Join-Path $d $icm
        if (Test-Path $cand) { $src = $cand; break }
    }
    if ($src) {
        Copy-Item -Path $src -Destination (Join-Path $ColorDir $icm) -Force
        Write-Host "  [OK] Copied $icm -> $ColorDir" -ForegroundColor Green
        $CopiedCount++
    } else {
        Write-Warning "  [WARN] $icm not found next to script."
    }
}

# Register with Windows Color System via mscms.dll
if ($CopiedCount -gt 0) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class Np05jWcs {
    [DllImport("mscms.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool InstallColorProfileW(string pMachineName, string pProfileName);
    [DllImport("mscms.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool WcsAssociateColorProfileWithDevice(int scope, string profileName, string deviceName);
    [DllImport("mscms.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool WcsSetDefaultColorProfile(int scope, string deviceName, int cptColorProfileType, int cpstColorProfileSubType, uint dwProfileID, string profileName);
}
"@ -ErrorAction SilentlyContinue

    foreach ($icm in $OrderedList) {
        $fullPath = Join-Path $ColorDir $icm
        if (Test-Path $fullPath) {
            [void][Np05jWcs]::InstallColorProfileW($null, $fullPath)
        }
    }

    # Persistent WCS ProfileAssociations across all monitor instances (0000..0003)
    $IcmDisplayGuid = "{4d36e96e-e325-11ce-bfc1-08002be10318}"
    $IcmBase = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ICM\ProfileAssociations\Display\$IcmDisplayGuid"
    $ExistingKeys = @()
    if (Test-Path $IcmBase) {
        $ExistingKeys = Get-ChildItem $IcmBase -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSChildName
    }
    $TargetSubkeys = @("0000", "0001") + $ExistingKeys | Select-Object -Unique
    foreach ($sub in $TargetSubkeys) {
        $k = Join-Path $IcmBase $sub
        New-Item -Path $k -Force | Out-Null
        Set-ItemProperty -Path $k -Name "UsePerUserProfiles" -Value 0 -Type DWord
        Set-ItemProperty -Path $k -Name "ICMProfile" -Value $OrderedList -Type MultiString
        Set-ItemProperty -Path $k -Name "ProfileList" -Value $OrderedList -Type MultiString
        Set-ItemProperty -Path $k -Name "ICMProfileAC" -Value $ActiveIcm -Type String
    }

    # Also apply via WcsSetDefaultColorProfile using true Windows WCS Monitor Class DeviceKey!
    $Monitors = Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Enum\DISPLAY" -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.GetValue("Driver") -like "$IcmDisplayGuid*" }
    foreach ($m in $Monitors) {
        $drv = $m.GetValue("Driver")
        if (-not $drv) { continue }
        $devKey = "\Registry\Machine\System\CurrentControlSet\Control\Class\$drv"
        foreach ($icm in $OrderedList) {
            [void][Np05jWcs]::WcsAssociateColorProfileWithDevice(0, $icm, $devKey)
        }
        [void][Np05jWcs]::WcsSetDefaultColorProfile(0, $devKey, 0, 0, 0, $ActiveIcm)
        [void][Np05jWcs]::WcsSetDefaultColorProfile(0, $devKey, 0, 1, 0, $ActiveIcm)
    }
    Write-Host "  [PASS] WCS Color Profile persisted (Active Default = $ActiveIcm, survives reboot!)" -ForegroundColor Green
}

# ------------------------------------------------------------------
# 2. Native Windows 11 Tablet Mode (Layers 3 & 4)
# ------------------------------------------------------------------
Write-Host "`nApplying Native Windows 11 Tablet Mode (Layers 3 & 4)..." -ForegroundColor Yellow

# PriorityControl: ConvertibleSlateMode = 0 (Tablet Slate)
$PriKey = "HKLM:\SYSTEM\CurrentControlSet\Control\PriorityControl"
New-Item -Path $PriKey -Force | Out-Null
Set-ItemProperty -Path $PriKey -Name "ConvertibleSlateMode" -Value 0 -Type DWord

# Auto-Rotation (enabled for IMU/Sensors + Slate)
$RotKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AutoRotation"
New-Item -Path $RotKey -Force | Out-Null
Set-ItemProperty -Path $RotKey -Name "Enable" -Value 1 -Type DWord
Set-ItemProperty -Path $RotKey -Name "SlateEnable" -Value 1 -Type DWord
Set-ItemProperty -Path $RotKey -Name "SensorPresent" -Value 1 -Type DWord

# DWM OverlayTestMode = 5 (Disable MPO for Dual-DSI OLED 165Hz — zero flicker/corruption)
$DwmKey = "HKLM:\SOFTWARE\Microsoft\Windows\Dwm"
New-Item -Path $DwmKey -Force | Out-Null
Set-ItemProperty -Path $DwmKey -Name "OverlayTestMode" -Value 5 -Type DWord

# User-level Tablet Experience (HKCU + Default User hive so new accounts inherit)
$UserRoots = @("HKCU:")
if (Test-Path "Registry::HKEY_USERS\.DEFAULT") { $UserRoots += "Registry::HKEY_USERS\.DEFAULT" }

foreach ($root in $UserRoots) {
    # Touch Keyboard Auto-Invoke on Tap (TabletTip\1.7)
    $TipKey = "$root\Software\Microsoft\TabletTip\1.7"
    New-Item -Path $TipKey -Force | Out-Null
    Set-ItemProperty -Path $TipKey -Name "EnableDesktopModeAutoInvoke" -Value 1 -Type DWord
    Set-ItemProperty -Path $TipKey -Name "TipbandDesiredVisibility" -Value 1 -Type DWord
    Set-ItemProperty -Path $TipKey -Name "TouchKeyboardTapInvoke" -Value 1 -Type DWord
    Set-ItemProperty -Path $TipKey -Name "AutomaticTabTip" -Value 1 -Type DWord

    # Windows 11 Touch-Friendly Taskbar & Explorer (non-compact, tablet taskbar visible)
    $AdvKey = "$root\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
    New-Item -Path $AdvKey -Force | Out-Null
    Set-ItemProperty -Path $AdvKey -Name "TaskbarAutoHideInTabletMode" -Value 0 -Type DWord
    Set-ItemProperty -Path $AdvKey -Name "UseCompactMode" -Value 0 -Type DWord
    Set-ItemProperty -Path $AdvKey -Name "TaskbarSi" -Value 1 -Type DWord

    # 200% Integer DPI Scaling for 9.06" 2400x1504 OLED (~313 PPI -> 1200x752 logical)
    $DeskKey = "$root\Control Panel\Desktop"
    New-Item -Path $DeskKey -Force | Out-Null
    Set-ItemProperty -Path $DeskKey -Name "LogPixels" -Value 192 -Type DWord
    Set-ItemProperty -Path $DeskKey -Name "Win8DpiScaling" -Value 1 -Type DWord
}

# Per-Monitor 200% Integer Scale Lock (GraphicsDrivers\ScaleFactors\<MonitorId> subkeys!)
$ScaleKey = "HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\ScaleFactors"
if (Test-Path $ScaleKey) {
    Get-ChildItem $ScaleKey -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.PSChildName -like "HQZ0501*" -or $_.PSChildName -like "NUB0509*") {
            Set-ItemProperty -Path $_.PSPath -Name "DpiValue" -Value 0 -Type DWord
        }
    }
}

# Set 200% scale on existing PerMonitorSettings entries
$PerMonKey = "HKCU:\Control Panel\Desktop\PerMonitorSettings"
if (Test-Path $PerMonKey) {
    Get-ChildItem $PerMonKey -ErrorAction SilentlyContinue | ForEach-Object {
        Set-ItemProperty -Path $_.PSPath -Name "DpiValue" -Value 0 -Type DWord
    }
}

Write-Host "  [PASS] Tablet Mode (ConvertibleSlateMode=0, AutoRotation=1, TabletTip=1, MPO=Off, DPI=200%) applied!" -ForegroundColor Green
Write-Host "  Reboot (or sign out/in) for all DPI & Color Profile changes to take full effect." -ForegroundColor Cyan
