# install_np05jlink.ps1 — Install NP05J USB-Device-Mode Recovery Service (Np05jLink)
# Safe defaults: DesiredRole = 6 (UCM-Auto, preserves DP Alt-Mode / Host mode).
# Does NOT auto-reboot unless -Reboot is explicitly passed.
param(
    [ValidateSet(1, 2, 6)]
    [int]$DesiredRole = 6,
    [string]$AuthToken = "",
    [switch]$Reboot
)

$ErrorActionPreference = "Stop"
$src = Join-Path $PSScriptRoot "np05jlink.exe"
$dstDir = "C:\ProgramData\Np05jLink"
$dstExe = Join-Path $dstDir "np05jlink.exe"

New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
Copy-Item -Force $src $dstExe

if (-not (Get-Service -Name "Np05jLink" -ErrorAction SilentlyContinue)) {
    sc.exe create Np05jLink binPath= "`"$dstExe`"" start= auto DisplayName= "NP05J USB Recovery Link" | Out-Host
} else {
    Stop-Service -Name "Np05jLink" -Force -ErrorAction SilentlyContinue
    sc.exe config Np05jLink binPath= "`"$dstExe`"" start= auto | Out-Host
}

$pKey = "HKLM:\SYSTEM\CurrentControlSet\Services\Np05jLink\Parameters"
New-Item -Path $pKey -Force | Out-Null
New-ItemProperty -Path $pKey -Name "DesiredRole" -PropertyType DWord -Value $DesiredRole -Force | Out-Null
New-ItemProperty -Path $pKey -Name "AutoRebootOnRoleSwitch" -PropertyType DWord -Value 0 -Force | Out-Null
if ($AuthToken -ne "") {
    New-ItemProperty -Path $pKey -Name "AuthToken" -PropertyType String -Value $AuthToken -Force | Out-Null
}

Start-Service -Name "Np05jLink"
Write-Host "[OK] Np05jLink installed & started (DesiredRole=$DesiredRole, ACPI\PNP0CA1\0)."
if ($DesiredRole -eq 2) {
    Write-Host "NOTE: USB Function mode (1209:8753) takes effect after RoleSwitchMode=2 and reboot."
}
if ($Reboot) {
    Restart-Computer -Force
}
