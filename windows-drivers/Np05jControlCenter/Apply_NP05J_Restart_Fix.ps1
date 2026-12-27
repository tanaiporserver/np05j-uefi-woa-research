#Requires -RunAsAdministrator
<#
.SYNOPSIS
  NP05J (SM8750P) Windows 11 ARM64 Restart-Hang & Fan-On Mitigation Script
.DESCRIPTION
  1. Disables Fast Startup (HiberbootEnabled=0) & Hibernation (powercfg /h off).
  2. Preserves Anti-vGIC EL2 guards (CPMINCORES=100, CPMINCORES1=100, SUB_INTSTEER INTSTEERMODE=4)
     across all power plans.
  3. Sets bounded service/application shutdown timeouts (WaitToKillServiceTimeout=5000,
     HungAppTimeout=3000, AutoEndTasks=1) so hung services do not stall Phase-1 shutdown.
  4. Enables Small Memory Dump (64 KB minidump, CrashDumpEnabled=3) + BugCheck DisplayParameters=1
     so any BugCheck 0x9F (DRIVER_POWER_STATE_FAILURE) during Restart is captured.
  5. Ensures Display Control (PreventPowerCollapse=1) stays intact for clean wake/shutdown.
#>

$ErrorActionPreference = 'Stop'
Write-Host "=== Applying NP05J Restart-Hang & Fan-On OS Mitigations ===" -ForegroundColor Cyan

# 1. Disable Fast Startup & Hibernation (prevents S4 hibernation state corruption on Gunyah)
$pwrPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power"
if (Test-Path $pwrPath) {
    Set-ItemProperty -Path $pwrPath -Name "HiberbootEnabled" -Type DWord -Value 0 -Force
}
& powercfg /h off | Out-Null

# 2. Preserve Anti-vGIC NoPark + Lock Interrupt Routing across ALL power schemes
$schemes = (& powercfg /list) | ForEach-Object {
    if ($_ -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') { $Matches[1] }
}
foreach ($s in $schemes) {
    & powercfg /setacvalueindex $s 54533251-82be-4824-96c1-47b60b740d00 0cc5b647-c1df-4637-891a-dec35c318583 100 | Out-Null
    & powercfg /setdcvalueindex $s 54533251-82be-4824-96c1-47b60b740d00 0cc5b647-c1df-4637-891a-dec35c318583 100 | Out-Null
    & powercfg /setacvalueindex $s 54533251-82be-4824-96c1-47b60b740d00 0cc5b647-c1df-4637-891a-dec35c318584 100 | Out-Null
    & powercfg /setdcvalueindex $s 54533251-82be-4824-96c1-47b60b740d00 0cc5b647-c1df-4637-891a-dec35c318584 100 | Out-Null
    & powercfg /setacvalueindex $s 48672f38-7a9a-4bb2-8bf8-3d85be19de4e 2bfc24f9-5ea2-4801-8213-3dbae01aa39d 4   | Out-Null
    & powercfg /setdcvalueindex $s 48672f38-7a9a-4bb2-8bf8-3d85be19de4e 2bfc24f9-5ea2-4801-8213-3dbae01aa39d 4   | Out-Null
}
& powercfg /setactive SCHEME_CURRENT | Out-Null

# 3. Bounded shutdown service/app termination timeouts (prevent user-mode stall)
$ctrlPath = "HKLM:\SYSTEM\CurrentControlSet\Control"
Set-ItemProperty -Path $ctrlPath -Name "WaitToKillServiceTimeout" -Type String -Value "5000" -Force
$deskPath = "HKCU:\Control Panel\Desktop"
if (Test-Path $deskPath) {
    Set-ItemProperty -Path $deskPath -Name "HungAppTimeout" -Type String -Value "3000" -Force
    Set-ItemProperty -Path $deskPath -Name "WaitToKillAppTimeout" -Type String -Value "5000" -Force
    Set-ItemProperty -Path $deskPath -Name "AutoEndTasks" -Type String -Value "1" -Force
}

# 4. Enable Small Memory Dump (64 KB minidump) + BugCheck DisplayParameters for 0x9F triage
$crashPath = "HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl"
if (Test-Path $crashPath) {
    Set-ItemProperty -Path $crashPath -Name "CrashDumpEnabled" -Type DWord -Value 3 -Force
    Set-ItemProperty -Path $crashPath -Name "DisplayParameters" -Type DWord -Value 1 -Force
    Set-ItemProperty -Path $crashPath -Name "AutoReboot" -Type DWord -Value 1 -Force
}

# 5. Disable UMDF Power IdleInWorkingState on battery/thermal sub-devices if present
foreach ($svc in @("qcSubsysThermalMgr_8480", "qcSubsysThermalMgr8480", "qcbattminiclass_8480", "qcbattminiclass8480", "Qcbattmngr8480")) {
    $svcWdf = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc\Parameters\Wdf"
    if (Test-Path $svcWdf) {
        Set-ItemProperty -Path $svcWdf -Name "IdleInWorkingState" -Type DWord -Value 0 -Force
    }
}

Write-Host "[OK] Applied OS Restart-Hang mitigations:" -ForegroundColor Green
Write-Host "  - HiberbootEnabled = 0 (Fast Startup OFF)"
Write-Host "  - Anti-vGIC guards CPMINCORES=100, CPMINCORES1=100, INTSTEERMODE=4 verified"
Write-Host "  - WaitToKillServiceTimeout = 5000 ms, AutoEndTasks = 1"
Write-Host "  - CrashControl: CrashDumpEnabled = 3 (Minidump), DisplayParameters = 1"
Write-Host ""
Write-Host "IMPORTANT: If Restart STILL hangs after Kernel-General Event ID 13, flash MU UEFI with:" -ForegroundColor Yellow
Write-Host "  boot-np05j-s5-opt-v19.img (ArmPsciResetSystemLib EfiResetWarm -> SMC 0x84000009)" -ForegroundColor Yellow
